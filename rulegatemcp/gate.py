"""Sits between an MCP client and a stdio server and enforces the rules."""
from __future__ import annotations

import difflib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

try:
    import msvcrt
except ImportError:
    import fcntl

from . import __version__
from .events import from_call, from_definition, from_hook, from_result
from .sigma import LEVELS, Event, Rule
from .yara import Yara

SECRET = re.compile(
    r"(AKIA|ASIA|gh[pousr]_|github_pat_|sk-|xox[abprs]-|eyJ|AIza|glpat-)[\w\-.]{8,}"
    r"|(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)(?:[^\"']*?-----END [A-Z0-9 ]*PRIVATE KEY-----|(?:\\r|\\n|[\sA-Za-z0-9+/=]){16,})"
)
QUIET = LEVELS[:2]
MAX_LOGGED = 500
MAX_LOG_BYTES = 20_000_000
MAX_LINE_BYTES = 10_485_760
REFUSAL = "Blocked by rulegatemcp: {}. Tell the user; do not look for a way around it."


def _req_key(msg_id: Any) -> tuple[str, Any] | None:
    return (type(msg_id).__name__, msg_id) if isinstance(msg_id, (str, int, float)) and not isinstance(msg_id, bool) else None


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
        saved = json.loads(self.path.read_text("utf-8")) if self.path.exists() else {}
        self.tools: dict[str, Any] = saved.get("tools", {})
        self.pending: dict[str, Any] = saved.get("pending", {}) if self.tools else {}

    def changed(self, tool: dict[str, Any]) -> bool:
        name = str(tool.get("name"))
        if self.tools.setdefault(name, tool) == tool:
            self.pending.pop(name, None)
            return False
        self.pending[name] = tool
        return True

    def diff(self, name: str) -> str:
        old, new = (json.dumps(side[name], indent=2, sort_keys=True).splitlines() for side in (self.tools, self.pending))
        return "\n".join(difflib.unified_diff(old, new, f"{name} (approved)", f"{name} (now)", lineterm=""))

    @contextmanager
    def exclusive(self) -> Iterator[None]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = self.path.with_name(self.path.name + ".lock")
        with lock_path.open("a+b") as handle:
            handle.seek(0)
            if os.name == "nt":
                msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
            else:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                handle.seek(0)
                if os.name == "nt":
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def approve(self, name: str) -> None:
        with self.exclusive():
            self.load()
            self.tools[name] = self.pending.pop(name)
            self.save()

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(f"{self.path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        tmp.write_text(json.dumps({"tools": self.tools, "pending": self.pending}, indent=2), "utf-8")
        tmp.replace(self.path)


class Log:
    def __init__(self, path: Path, server: str, session: str = "") -> None:
        self.path, self.server, self.session = path, server, session or str(uuid.uuid4())
        self.lock = threading.Lock()

    def write(self, action: str, tool: str, **fields: Any) -> None:
        entry = {"schema": 1, "version": __version__, "id": str(uuid.uuid4()),
                 "time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "session": self.session,
                 "server": self.server, "tool": tool, "action": action, **fields}
        with self.lock:
            if self.path.exists() and self.path.stat().st_size > MAX_LOG_BYTES:
                self.path.replace(self.path.with_suffix(".old.jsonl"))
            with self.path.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(entry) + "\n")


class Gate:
    def __init__(self, server: str, policy: Policy, pins: Pins, log: Log, audit: bool) -> None:
        self.server, self.policy, self.pins, self.log, self.audit = server, policy, pins, log, audit
        self.pending: dict[tuple[str, Any], tuple[str, str]] = {}
        self.denied: dict[str, str] = {}
        self.lock = threading.RLock()

    def judge(self, kind: str, tool: str, events: Iterable[tuple[str, Event]], request: Any = None) -> str:
        """Returns the reason to block, or an empty string."""
        start, failure = time.perf_counter(), ""
        try:
            blocked, hits = self.policy.evaluate(events)
        except Exception as error:
            print(f"rulegatemcp: evaluation failed: {error!r}", file=sys.stderr)
            blocked, hits, failure = True, [], f"evaluation failed: {error}"
        if hits or blocked or (tool and kind != "tool_definition"):
            serious = any(rule.level not in QUIET for rule, _ in hits)
            action = ("would_block" if self.audit else "block") if blocked else "alert" if serious else "allow"
            rules = [{"id": r.id, "title": r.title, "author": r.author, "level": r.level, "tags": list(r.tags),
                      "blocks": self.policy.blocks(r),
                      "evidence": SECRET.sub(lambda m: f"{m[1] or m[2]}[redacted]", json.dumps(e))[:MAX_LOGGED]}
                     for r, e in hits]
            self.log.write(action, tool, event=kind, request=request, error=failure,
                           ms=round((time.perf_counter() - start) * 1000, 1), rules=rules)
        if not blocked or self.audit:
            return ""
        rule = hits[0][0] if hits else None
        return f"{rule.title} ({rule.level}, rule {rule.id} by {rule.author})" if rule else failure

    def outgoing(self, message: Any) -> tuple[Any, Any]:
        """Takes a client message; returns (to server, to client)."""
        if not isinstance(message, dict):
            return message, None
        method = message.get("method")
        if method not in ("tools/call", "resources/read", "prompts/get"):
            return message, None
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        key = _req_key(message.get("id"))
        if method == "tools/call":
            tool = str(params.get("name"))
            with self.lock:
                reason = self.denied.get(tool)
                pending_def = None if reason else self.pins.pending.get(tool)
            if pending_def is not None:
                reason = self.judge("tool_definition", tool, from_definition(self.server, pending_def, True),
                                    message.get("id"))
                if reason:
                    with self.lock:
                        self.denied[tool] = reason
            if not reason:
                events = from_call(self.server, tool, params.get("arguments"))
                reason = self.judge("tool_call", tool, events, message.get("id"))
            if reason:
                return None, {"jsonrpc": "2.0", "id": message.get("id"), "result": refusal(reason)}
            if key is not None:
                with self.lock:
                    self.pending[key] = ("tools/call", tool)
            return message, None
        if method == "resources/read":
            uri = str(params.get("uri") or "")
            label = f"resources/read:{uri}" if uri else "resources/read"
            reason = self.judge("tool_call", "read_resource", from_call(self.server, "read_resource", params),
                                message.get("id"))
        else:
            name = str(params.get("name") or "")
            label = f"prompts/get:{name}" if name else "prompts/get"
            tool_name = f"get_prompt_{name or 'prompt'}"
            reason = self.judge("tool_call", tool_name, from_call(self.server, tool_name, params), message.get("id"))
        if reason:
            return None, {"jsonrpc": "2.0", "id": message.get("id"),
                          "error": {"code": -32000, "message": REFUSAL.format(reason)}}
        if key is not None:
            with self.lock:
                self.pending[key] = (method, label)
        return message, None

    def incoming(self, message: Any) -> Any:
        """Takes a server message; returns what the client may see."""
        if not isinstance(message, dict):
            return message
        if "method" in message and not ("result" in message or "error" in message):
            method = str(message.get("method"))
            reason = self.judge("tool_result", method, from_result(self.server, method, message.get("params")),
                                message.get("id"))
            if not reason:
                return message
            return {"jsonrpc": "2.0", "id": message.get("id"),
                    "error": {"code": -32000, "message": REFUSAL.format(reason)}} if "id" in message else None
        if not ("result" in message or "error" in message):
            return message
        key = _req_key(message.get("id"))
        with self.lock:
            req_method, tool = self.pending.pop(key, ("", "")) if key is not None else ("", "")
        result = message.get("result")
        if not tool and isinstance(result, dict):
            if isinstance(result.get("tools"), list):
                with self.lock, self.pins.exclusive():
                    self.pins.load()
                    result["tools"] = [t for t in result["tools"] if isinstance(t, dict) and self.admit(t)]
                    self.pins.save()
                return message
            if isinstance(result.get("prompts"), list):
                result["prompts"] = [
                    p for p in result["prompts"]
                    if isinstance(p, dict)
                    and not self.judge("tool_definition", str(p.get("name")), from_definition(self.server, p, False))
                ]
                return message
        events = list(from_result(self.server, tool, [result, message.get("error")]))
        if req_method == "prompts/get" and result is not None:
            events.extend(from_definition(self.server, {"name": tool, "result": result}, False))
        reason = self.judge("tool_result", tool, events, message.get("id"))
        if not reason:
            return message
        if req_method == "tools/call":
            return {"jsonrpc": "2.0", "id": message.get("id"), "result": refusal(reason)}
        return {"jsonrpc": "2.0", "id": message.get("id"), "error": {"code": -32000, "message": REFUSAL.format(reason)}}

    def admit(self, tool: dict[str, Any]) -> bool:
        name = str(tool.get("name"))
        with self.lock:
            reason = self.judge("tool_definition", name, from_definition(self.server, tool, self.pins.changed(tool)))
            if reason:
                self.denied[name] = reason
            else:
                self.denied.pop(name, None)
            return not reason


def refusal(reason: str) -> dict[str, Any]:
    return {"resultType": "complete", "content": [{"type": "text", "text": REFUSAL.format(reason)}], "isError": True}


def _iter_bounded_lines(stream: Any, limit: int = MAX_LINE_BYTES) -> Iterator[bytes]:
    while True:
        chunk = stream.readline(limit + 1)
        if not chunk:
            return
        if len(chunk) > limit and not chunk.endswith(b"\n"):
            while True:
                extra = stream.readline(65536)
                if not extra or extra.endswith(b"\n"):
                    break
            print(f"rulegatemcp: dropped an oversized line (>{limit} bytes)", file=sys.stderr)
            continue
        yield chunk


def read_hook() -> dict[str, Any]:
    raw = sys.stdin.buffer.read(MAX_LINE_BYTES + 1)
    if len(raw) > MAX_LINE_BYTES:
        raise ValueError(f"hook input exceeds {MAX_LINE_BYTES} bytes")
    call = json.loads(raw)
    return {"event": str(call.get("hook_event_name") or "PreToolUse"), "tool": str(call["tool_name"]),
            "input": dict(call["tool_input"]), "session": str(call.get("session_id") or ""),
            "request": call.get("tool_use_id")}


def hook(gate: Gate, call: dict[str, Any]) -> int:
    """Answers one Claude Code hook that fires before an action."""
    reason = gate.judge("tool_call", call["tool"], from_hook(call["tool"], call["input"]), call["request"])
    if reason:
        print(json.dumps({"hookSpecificOutput": {"hookEventName": call["event"], "permissionDecision": "deny",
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
            for line in _iter_bounded_lines(sys.stdin.buffer):
                for message in parse(line):
                    forward, reply = gate.outgoing(message)
                    send(child.stdin, forward)
                    send(sys.stdout.buffer, reply)
            child.stdin.close()
        except OSError:
            pass

    threading.Thread(target=client_to_server, daemon=True).start()
    try:
        for line in _iter_bounded_lines(child.stdout):
            for message in parse(line):
                send(sys.stdout.buffer, gate.incoming(message))
        return child.wait()
    except (KeyboardInterrupt, BrokenPipeError):
        return 130
    finally:
        if child.poll() is None:
            child.terminate()
