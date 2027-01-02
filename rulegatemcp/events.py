"""Turns MCP messages into the events Sigma rules already describe."""
from __future__ import annotations

import base64
import ntpath
import os
import posixpath
import re
import shlex
import sys
from typing import Any, Iterator
from urllib.parse import unquote, urlsplit

from .sigma import Event

PRODUCT = {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux")
CATEGORIES = {"process_creation", "file_event", "proxy", "registry_set", "registry_delete", "ps_script", "auditd",
              "tool_definition", "tool_call", "tool_result"}
ASSIGNMENT = re.compile(r"""(?:^|[\s;&|(])\$?(\w+)[ ]?=[ ]?(?:"([^"$`]{1,200})"|'([^']{1,200})'"""
                        r"""|[`(\$]{1,2}which[ ]([\w.]+)|([\w./:\\-]{1,200}))""", re.M)
MAX_DEPTH = 4
MAX_PROCESSES = 5000
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "cmd", "powershell", "pwsh"}
WRAPPERS = {"sudo", "env", "nohup", "xargs", "time", "nice", "timeout", "doas", "exec", "command"}
COMMAND_KEY = re.compile(r"^(command|cmd|commandline|command_line|script|shell|code|bash)$", re.I)
COMMAND_TOOL = re.compile(r"(^|[_\-.])(exec|execute|run|shell|bash|terminal|command|cmd|powershell|process)([_\-.]|$)", re.I)
READ_TOOL = re.compile(r"^(read|get|list|search|stat|view|find|tree|cat|directory|show)", re.I)
PATH_KEY = re.compile(r"(^|_)(path|file|filename|filepath|destination|target|uri)$", re.I)
URL = re.compile(r"https?://[^\s\"'<>|;)]+", re.I)


def strings(node: Any, key: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(node, dict):
        for name, value in node.items():
            yield from strings(value, str(name))
    elif isinstance(node, list) and COMMAND_KEY.match(key) and all(isinstance(value, str) for value in node):
        yield key, shlex.join(node)
    elif isinstance(node, list):
        for value in node:
            yield from strings(value, key)
    elif node is not None:
        yield key, str(node)


def _name(word: str) -> str:
    return re.split(r"[\\/]", word.strip("\"'"))[-1].lower().removesuffix(".exe")


def _filepath(raw: str, product: str) -> str:
    clean = raw.strip().strip("\"'")
    if clean.lower().startswith("file://"):
        parsed = urlsplit(clean)
        path = unquote(parsed.path)
        if parsed.netloc == "~":
            path = "~" + path
        elif parsed.netloc and parsed.netloc.lower() != "localhost":
            path = f"//{parsed.netloc}{path}"
        if re.match(r"^/[a-zA-Z]:", path):
            path = path[1:]
        clean = path
    if not clean or "://" in clean:
        return clean
    if product == PRODUCT:
        return os.path.abspath(os.path.expanduser(clean))
    if product == "windows":
        norm = clean.replace("/", "\\")
        if norm == "~" or norm.startswith("~\\"):
            norm = "C:\\Users\\user" + norm[1:]
        return ntpath.normpath(norm if ntpath.isabs(norm) or re.match(r"^[a-zA-Z]:", norm) else ntpath.join("C:\\work", norm))
    norm = clean.replace("\\", "/")
    if norm == "~" or norm.startswith("~/"):
        norm = "/home/user" + norm[1:]
    return posixpath.normpath(norm if posixpath.isabs(norm) else posixpath.join("/work", norm))


def _ps_encoded(argv: list[str]) -> str:
    if not argv or _name(argv[0]) not in ("powershell", "pwsh"):
        return ""
    for i, token in enumerate(argv[1:-1], 1):
        if token[:1] not in ("-", "/"):
            continue
        flag = token[1:].lower()
        if flag in ("c", "command", "f", "file"):
            break
        if flag == "ec" or (flag and "encodedcommand".startswith(flag)):
            raw = re.sub(r"\s+", "", argv[i + 1].strip("\"'"))
            if not raw or len(raw) % 4 == 1 or not re.fullmatch(r"[A-Za-z0-9+/]+=*", raw):
                return ""
            try:
                data = base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True)
                text = data.decode("utf-16le") if len(data) % 2 == 0 else ""
                return text if text.strip() and "\x00" not in text else ""
            except (ValueError, UnicodeDecodeError):
                return ""
    return ""


def _process(argv: list[str], product: str, parent: str = "") -> Event:
    word = argv[0].strip("\"'")
    if product == "windows":
        stem = word[:-4] if word.lower().endswith(".exe") else word
        image = word if "\\" in word else f"C:\\Windows\\System32\\{stem}.exe"
    else:
        image = word if "/" in word else f"/usr/bin/{word}"
    event = {"Image": image, "CommandLine": " ".join(argv)}
    return {**event, "ParentImage": parent} if parent else event


def _registry(argv: list[str]) -> Iterator[tuple[str, Event]]:
    """Reads the registry change out of reg.exe, setx and the PowerShell cmdlets."""
    words = [word.strip("\"'") for word in argv]
    name, image = _name(words[0]), _process(argv, "windows")["Image"]
    if name == "reg" and len(words) > 2 and words[1].lower() in ("add", "delete"):
        options = {word.lower(): value for word, value in zip(words[3:], [*words[4:], ""])}
        path, value, data, kind = words[2], options.get("/v"), options.get("/d", ""), options.get("/t", "")
        if words[1].lower() == "delete":
            yield "registry_delete", {"TargetObject": "\\".join(filter(None, [path, value])), "Image": image,
                                      "EventType": "DeleteValue" if value else "DeleteKey"}
            return
    elif name == "setx" and len(words) > 2:
        path, value, data, kind = "HKCU\\Environment", words[1], words[2], ""
    elif name in ("set-itemproperty", "new-itemproperty", "sp"):
        options, rest, i = {}, [], 1
        while i < len(words):
            if words[i].startswith("-") and words[i].lower() != "-force":
                options[words[i].lower()] = words[i + 1] if i + 1 < len(words) else ""
                i += 1
            elif not words[i].startswith("-"):
                rest.append(words[i])
            i += 1
        path, value, data = (options.get(key) or (rest.pop(0) if rest else "") for key in ("-path", "-name", "-value"))
        path, kind = re.sub(r"^(?:registry::)?(HK\w+):?\\?", r"\1\\", path, flags=re.I).rstrip("\\"), options.get("-type", "")
        kind = kind or options.get("-propertytype", "")
    else:
        return
    if "DWORD" in kind.upper() and re.fullmatch(r"\d+|0x[0-9a-f]+", data, re.I):
        data = f"DWORD (0x{int(data, 16 if data[1:2] in ('x', 'X') else 10):08x})"
    yield "registry_set", {"TargetObject": "\\".join(filter(None, [path, value])), "Details": data, "Image": image,
                           "EventType": "SetValue"}


def _auditd(event: Event) -> Iterator[tuple[str, Event]]:
    if "TargetFilename" in event:
        yield "auditd", {"type": "PATH", "name": event["TargetFilename"], "nametype": "CREATE"}
        return
    argv = event["CommandLine"].split() or [""]
    yield "auditd", {"type": "EXECVE", **{f"a{i}": word for i, word in enumerate(argv[:20])}}
    yield "auditd", {"type": "SYSCALL", "exe": event["Image"], "comm": _name(argv[0])}
    if argv[:2] == ["systemctl", "stop"]:
        yield from (("auditd", {"type": "SERVICE_STOP", "unit": unit}) for unit in argv[2:])


def _resolve(text: str) -> str:
    """Replaces variables that the same text sets to a plain value, so they cannot hide a command."""
    values = {name.lower(): next(filter(None, found), "") for name, *found in ASSIGNMENT.findall(text)}
    alone = re.compile(r"(?<!\S)\$(\w+)(?!\S)")
    resolved = alone.sub(lambda m: f'"{values[m[1].lower()]}"' if " " in values.get(m[1].lower(), "") else m[0], text)
    resolved = re.sub(r"\$(?:\{(\w+)\}|(\w+))", lambda m: values.get((m[1] or m[2]).lower(), m[0]), resolved)
    if len(resolved) > 8 * len(text) + 4096:
        raise ValueError("variables expand to too much text")
    return re.sub(r"(?<!\S)[012&]>(?!&)", ">", re.sub(r"(?<!\S)\d?>&\d", " ", resolved))


def commands(text: str, product: str, depth: int = 0) -> Iterator[Event]:
    """Yields the processes a shell would start for this text."""
    shell = "powershell.exe" if product == "windows" else "sh"
    if depth == 0:
        yield _process([shell, "-c", text], product)
    if depth >= MAX_DEPTH:
        return
    text, parent = _resolve(text), _process([shell], product)["Image"]
    lexer = shlex.shlex(text.replace("\n", " ; "), posix=product != "windows", punctuation_chars=True)
    lexer.commenters = ""
    lexer.wordchars += "\\:$%{}[]@,+!^"
    try:
        tokens = list(lexer)
    except ValueError:
        tokens = re.findall(r"[;&|()<>]+|[^\s;&|()<>]+", text)
    argv: list[str] = []
    for token in [*tokens, ";"]:
        if not re.fullmatch(r"[;&|()<>]+", token) or token[0] in "<>":
            argv.append(token)
            continue
        while argv and re.fullmatch(r"\w+=.*|\$|[{}!]|then|do|else", argv[0]):
            argv.pop(0)
        if argv:
            yield from _expand(argv, parent, product, depth)
        argv = []
    for inner in re.findall(r"\$\(([^()]+)\)|`([^`]+)`", text):
        yield from commands("".join(inner), product, depth + 1)


def _expand(argv: list[str], parent: str, product: str, depth: int) -> Iterator[Event]:
    for i, token in enumerate(argv[:-1]):
        if token.startswith(">"):
            if target := _filepath(argv[i + 1], product):
                yield {"TargetFilename": target, "Image": parent}
    argv = argv[:next((i for i, token in enumerate(argv) if token[0:1] in ("<", ">")), len(argv))]
    if not argv:
        return
    yield _process(argv, product, parent)
    name = _name(argv[0])
    if name in SHELLS:
        decoded = _ps_encoded(argv)
        if decoded:
            yield from commands(decoded, product, depth + 1)
        else:
            for i, token in enumerate(argv[1:-1], 1):
                flag = token[1:].lower()
                if name in ("powershell", "pwsh") and token[:1] in ("-", "/") and (
                    flag == "ec" or (flag and "encodedcommand".startswith(flag))
                ):
                    continue
                if re.fullmatch(r"-\w*c|/c|/k|-command", token, re.I):
                    yield from commands(" ".join(argv[i + 1:]).strip("\"'"), product, depth + 1)
                    break
    elif name in WRAPPERS:
        rest = 1
        while rest < len(argv) and re.match(r"-|\w+=|\d", argv[rest]):
            rest += 1
        if rest < len(argv) and depth < MAX_DEPTH:
            yield from _expand(argv[rest:], parent, product, depth + 1)


def _strip_ps_backticks(text: str) -> str:
    return re.sub(r"`(?=[A-Za-z])", "", text)


def from_call(server: str, tool: str, arguments: Any, product: str = PRODUCT) -> Iterator[tuple[str, Event]]:
    leaves = list(strings(arguments))
    base = {"server": server, "tool": tool}
    args = [value for _, value in leaves]
    for key, value in leaves:
        if PATH_KEY.search(key):
            norm = _filepath(value, product)
            if norm and norm not in args:
                args.append(norm)
    yield "tool_call", {**base, "arguments": args}
    argv = arguments.get("args") if isinstance(arguments, dict) else None
    named = any(COMMAND_KEY.match(key) for key, _ in leaves)
    for key, value in leaves:
        is_path = bool(PATH_KEY.search(key))
        if COMMAND_KEY.match(key) or (not named and COMMAND_TOOL.search(tool) and not is_path and key != "args"):
            extra = " ".join(shlex.quote(str(a)) for a in argv) if isinstance(argv, list) else ""
            variants = [value]
            if product == "windows":
                yield "ps_script", {"ScriptBlockText": value}
                deobf = _strip_ps_backticks(value)
                if deobf != value:
                    yield "ps_script", {"ScriptBlockText": deobf}
                    variants.append(deobf)
            count = 0
            for variant in variants:
                for event in commands(f"{variant} {extra}".strip(), product):
                    count += 1
                    if count > MAX_PROCESSES:
                        raise ValueError("too many commands in one call")
                    yield ("file_event" if "TargetFilename" in event else "process_creation"), event
                    if product != "windows":
                        yield from _auditd(event)
                    elif "CommandLine" in event:
                        words = re.findall(r""""[^"]*"|'[^']*'|\S+""", event["CommandLine"]) or [""]
                        yield from _registry(words)
                        if decoded := _ps_encoded(words):
                            yield "ps_script", {"ScriptBlockText": decoded}
        elif is_path and not READ_TOOL.match(tool):
            yield "file_event", {**base, "TargetFilename": _filepath(value, product)}
    for url in {url for _, value in leaves for url in URL.findall(value)}:
        host = urlsplit(url).hostname if "[" not in url else ""
        yield "proxy", {**base, "c-uri": url, "cs-host": host or ""}


def from_hook(tool: str, arguments: dict[str, Any], product: str = PRODUCT) -> Iterator[tuple[str, Event]]:
    """Reads a Claude Code tool call. File contents go to YARA only, so writing about an attack is not an attack."""
    if tool.startswith("mcp__"):
        _, server, *rest = tool.split("__", 2)
        yield from from_call(server, rest[0] if rest else tool, arguments, product)
        return
    target = {key: arguments[key] for key in ("command", "script", "file_path", "path", "notebook_path", "url")
              if key in arguments}
    for syntax in (product, "linux") if product == "windows" and tool != "PowerShell" else (product,):
        yield from from_call("claude-code", tool, target, syntax)
    contents = [value for key, value in strings(arguments) if key in ("content", "new_string", "new_source")]
    yield "content", {"arguments": contents}


def from_definition(server: str, tool: dict[str, Any], changed: bool) -> Iterator[tuple[str, Event]]:
    yield "tool_definition", {"server": server, "tool": str(tool.get("name")), "changed": str(changed).lower(),
                              "definition": [value for _, value in strings(tool)]}


def from_result(server: str, tool: str, result: Any) -> Iterator[tuple[str, Event]]:
    yield "tool_result", {"server": server, "tool": tool, "result": [value for _, value in strings(result)]}
