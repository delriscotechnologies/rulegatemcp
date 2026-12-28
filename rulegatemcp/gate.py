"""Sits between an MCP client and a stdio server and enforces the rules."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .events import from_call, from_definition, from_hook, from_result
from .sigma import LEVELS, Event, Rule
from .yara import Yara

SECRET = re.compile(r"(AKIA|ASIA|gh[pousr]_|github_pat_|sk-|xox[abprs]-|eyJ)[\w\-.]{8,}")
QUIET = LEVELS[:2]
MAX_LOGGED = 500
REFUSAL = "Blocked by rulegatemcp: {}. Tell the user; do not look for a way around it."


class Policy:
    def __init__(self, rules: list[Rule], block_at: str, always: set[str], yara: Yara) -> None:
        self.always, self.yara = always, yara
        self.rules: dict[str, list[Rule]] = {}
        for rule in rules:
            self.rules.setdefault(rule.category, []).append(rule)
        self.floor = LEVELS.index(block_at)

    def evaluate(self, events: Iterable[tuple[str, Event]]) -> tuple[bool, list[tuple[Rule, Event]]]:
        hits: dict[str, tuple[Rule, Event]] = {}
        for category, event in events:
            for rule in self.rules.get(category, ()):
                if rule.id not in hits and rule.matches(event):
                    hits[rule.id] = rule, event
            if category in ("tool_call", "tool_result", "content"):
                hits |= {rule.id: (rule, {"content": note}) for rule, note in self.yara.scan(event)}
        found = sorted(hits.values(), key=lambda hit: (self.blocks(hit[0]), LEVELS.index(hit[0].level)), reverse=True)
        return bool(found) and self.blocks(found[0][0]), found

    def blocks(self, rule: Rule) -> bool:
        return LEVELS.index(rule.level) >= self.floor or rule.id in self.always


class Pins:
    """Remembers each tool definition the first time it is seen."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.load()

    def load(self) -> None:
        empty: dict[str, dict[str, str]] = {"approved": {}, "pending": {}}
        self.data = json.loads(self.path.read_text("utf-8")) if self.path.exists() else empty

    def changed(self, tool: dict[str, Any]) -> bool:
        name, digest = str(tool.get("name")), hashlib.sha256(json.dumps(tool, sort_keys=True).encode()).hexdigest()
        known = self.data["approved"].setdefault(name, digest) == digest
        if known:
            self.data["pending"].pop(name, None)
        else:
            self.data["pending"][name] = digest
        return not known

    def approve(self) -> list[str]:
        names = sorted(self.data["pending"])
        self.data["approved"].update(self.data["pending"])
        self.data["pending"] = {}
        self.save()
        return names

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.data, indent=2), "utf-8")


class Gate:
    def __init__(self, server: str, policy: Policy, pins: Pins, log: Path) -> None:
        self.server, self.policy, self.pins, self.log = server, policy, pins, log
        self.pending: dict[str, str] = {}
        self.denied: dict[str, str] = {}
        self.lock = threading.Lock()

    def record(self, kind: str, tool: str, blocked: bool, hits: list[tuple[Rule, Event]]) -> None:
        action = "block" if blocked else "alert" if any(r.level not in QUIET for r, _ in hits) else "allow"
        entry = {"time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "server": self.server,
                 "tool": tool, "event": kind, "action": action,
                 "rules": [{"id": r.id, "title": r.title, "author": r.author, "level": r.level, "tags": list(r.tags),
                            "evidence": SECRET.sub(r"\1[redacted]", json.dumps(e))[:MAX_LOGGED]}
                           for r, e in hits]}
        with self.lock, self.log.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(entry) + "\n")

    def judge(self, kind: str, tool: str, events: Iterable[tuple[str, Event]]) -> str:
        """Returns the reason to block, or an empty string."""
        try:
            blocked, hits = self.policy.evaluate(events)
        except Exception as error:
            print(f"rulegatemcp: evaluation failed: {error!r}", file=sys.stderr)
            blocked, hits = True, []
        if hits or blocked or (tool and kind != "tool_definition"):
            self.record(kind, tool, blocked, hits)
        if not blocked:
            return ""
        rule = hits[0][0] if hits else None
        return f"{rule.title} ({rule.level}, rule {rule.id} by {rule.author})" if rule else "evaluation failed"

    def outgoing(self, message: Any) -> tuple[Any, Any]:
        """Takes a client message; returns (to server, to client)."""
        if not isinstance(message, dict) or message.get("method") != "tools/call":
            return message, None
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        tool = str(params.get("name"))
        reason = self.denied.get(tool) or self.judge("tool_call", tool,
                                                     from_call(self.server, tool, params.get("arguments")))
        if reason:
            return None, {"jsonrpc": "2.0", "id": message.get("id"), "result": refusal(reason)}
        self.pending[str(message.get("id"))] = tool
        return message, None

    def incoming(self, message: Any) -> Any:
        """Takes a server message; returns what the client may see."""
        if not isinstance(message, dict) or not ("result" in message or "error" in message):
            return message
        tool, result = self.pending.pop(str(message.get("id")), ""), message.get("result")
        if not tool and isinstance(result, dict) and isinstance(result.get("tools"), list):
            self.pins.load()
            result["tools"] = [tool for tool in result["tools"] if isinstance(tool, dict) and self.admit(tool)]
            self.pins.save()
            return message
        reason = self.judge("tool_result", tool, from_result(self.server, tool, [result, message.get("error")]))
        return {"jsonrpc": "2.0", "id": message.get("id"), "result": refusal(reason)} if reason else message

    def admit(self, tool: dict[str, Any]) -> bool:
        name = str(tool.get("name"))
        reason = self.judge("tool_definition", name, from_definition(self.server, tool, self.pins.changed(tool)))
        if reason:
            self.denied[name] = reason
        else:
            self.denied.pop(name, None)
        return not reason


def refusal(reason: str) -> dict[str, Any]:
    return {"resultType": "complete", "content": [{"type": "text", "text": REFUSAL.format(reason)}], "isError": True}


def hook(gate: Gate) -> int:
    """Answers one Claude Code PreToolUse hook. Exit code 2 blocks the call."""
    try:
        call = json.loads(sys.stdin.buffer.read())
        tool, arguments = str(call["tool_name"]), dict(call["tool_input"])
    except (ValueError, KeyError, TypeError, RecursionError) as error:
        print(f"rulegatemcp: unreadable hook input: {error!r}", file=sys.stderr)
        return 2
    reason = gate.judge("tool_call", tool, from_hook(tool, arguments))
    if reason:
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                                 "permissionDecisionReason": REFUSAL.format(reason)}}))
    return 0


def run(gate: Gate, command: list[str]) -> int:
    child = subprocess.Popen([shutil.which(command[0]) or command[0], *command[1:]],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    lock = threading.Lock()

    def send(stream: Any, message: Any) -> None:
        if message is not None:
            with lock:
                stream.write(json.dumps(message).encode() + b"\n")
                stream.flush()

    def parse(line: bytes) -> list[Any]:
        try:
            data = json.loads(line)
        except (ValueError, RecursionError):
            if line.strip():
                print("rulegatemcp: dropped a line that is not JSON", file=sys.stderr)
            return []
        return data if isinstance(data, list) else [data]

    def client_to_server() -> None:
        try:
            for line in sys.stdin.buffer:
                for message in parse(line):
                    forward, reply = gate.outgoing(message)
                    send(child.stdin, forward)
                    send(sys.stdout.buffer, reply)
            child.stdin.close()
        except OSError:
            pass

    threading.Thread(target=client_to_server, daemon=True).start()
    try:
        for line in child.stdout:
            for message in parse(line):
                send(sys.stdout.buffer, gate.incoming(message))
        return child.wait()
    except (KeyboardInterrupt, BrokenPipeError):
        return 130
    finally:
        if child.poll() is None:
            child.terminate()
