"""Compiles Sigma rules into Python predicates."""
from __future__ import annotations

import base64
import json
import re
import uuid
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Callable

import yaml

LEVELS = ("informational", "low", "medium", "high", "critical")
MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cased", "exists",
             "windash", "wide", "utf16le", "base64", "base64offset"}
MAX_REGEX_LEN = 2000
MAX_REGEX_INPUT = 65_536
Event = dict[str, Any]
Test = Callable[[Event], bool]


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    level: str
    tags: tuple[str, ...]
    category: str
    matches: Test
    author: str = ""


def _pattern(text: str, start: bool, end: bool) -> str:
    """Translates a Sigma value. Atomic groups keep wildcards linear on long input."""
    parts, i = [""], 0
    while i < len(text):
        if text[i] == "\\" and text[i + 1:i + 2] in ("*", "?", "\\"):
            i += 1
            parts[-1] += re.escape(text[i])
        elif text[i] == "*":
            parts.append("")
        else:
            parts[-1] += "." if text[i] == "?" else re.escape(text[i])
        i += 1
    if len(parts) == 1:
        return (r"\A" if start else "") + parts[0] + (r"\Z" if end else "")
    first, *middle, last = parts
    return (r"\A" + (first if start else f"(?>.*?{first})") + "".join(f"(?>.*?{part})" for part in middle)
            + (rf".*{last}\Z" if end else f"(?>.*?{last})"))


def _encode(text: str, mods: set[str]) -> list[str]:
    raw = text.encode("utf-16-le" if mods & {"wide", "utf16le"} else "utf-8")
    if "base64offset" in mods:
        return [base64.b64encode(b" " * n + raw)[(0, 2, 3)[n]:(None, -3, -2)[(len(raw) + n) % 3]].decode()
                for n in range(3)]
    return [base64.b64encode(raw).decode()] if "base64" in mods else [text]


def _compile_value(value: Any, mods: set[str]) -> Callable[[list[str]], bool]:
    if value is None:
        return lambda found: not found
    flags = 0 if "cased" in mods else re.I
    if "re" in mods:
        raw_re = str(value)
        if len(raw_re) > MAX_REGEX_LEN:
            raise ValueError(f"regex exceeds {MAX_REGEX_LEN} characters")
        flags = sum(flag for name, flag in (("i", re.I), ("m", re.M), ("s", re.S)) if name in mods)
        search = re.compile(raw_re, flags).search
        return lambda found: any(search(item[:MAX_REGEX_INPUT]) for item in found)
    texts = _encode(str(value), mods)
    if "windash" in mods:
        texts += [re.sub(r"(^|\s)[-/](?=\w)", lambda m, d=dash: m[1] + d, t) for t in texts for dash in "-/–—―"]
    start, end = not mods & {"contains", "endswith"}, not mods & {"contains", "startswith"}
    search = re.compile("|".join(_pattern(text, start, end) for text in texts), flags | re.S).search
    return lambda found: any(map(search, found))


def _values(event: Event, field: str | None) -> list[str]:
    raw = list(event.values()) if field is None else [event.get(field)]
    return [str(v) for item in raw for v in (item if isinstance(item, list) else [item]) if v is not None]


def _compile_item(key: str | None, value: Any) -> Test:
    field, *names = (key or "").split("|")
    mods = set(names) if field else {"contains", *names}
    if mods - MODIFIERS:
        raise ValueError(f"unsupported modifier: {', '.join(sorted(mods - MODIFIERS))}")
    if "exists" in mods:
        return lambda event: (event.get(field) is not None) is bool(value)
    tests = [_compile_value(v, mods) for v in (value if isinstance(value, list) else [value])]
    join = all if "all" in mods else any
    return lambda event: join(test(found) for found in [_values(event, field or None)] for test in tests)


def _compile_selection(node: Any) -> Test:
    if isinstance(node, dict):
        items = [_compile_item(key, value) for key, value in node.items()]
        return lambda event: all(item(event) for item in items)
    if isinstance(node, list) and any(isinstance(item, dict) for item in node):
        options = [_compile_selection(item) for item in node]
        return lambda event: any(option(event) for option in options)
    return _compile_item(None, node)


def _compile_condition(text: str, selections: dict[str, Test]) -> Test:
    tokens = re.findall(r"\(|\)|[^\s()]+", text)

    def term() -> Test:
        token = tokens.pop(0)
        if token == "not":
            inner = term()
            return lambda event: not inner(event)
        if token == "(":
            inner = either()
            if not tokens or tokens.pop(0) != ")":
                raise ValueError("unbalanced condition")
            return inner
        if token in ("1", "any", "all") and tokens[:1] == ["of"]:
            tokens.pop(0)
            glob = tokens.pop(0)
            chosen = [test for name, test in selections.items()
                      if (not name.startswith("_") if glob == "them" else fnmatchcase(name, glob))]
            if not chosen:
                raise ValueError(f"no selection matches {glob}")
            join = all if token == "all" else any
            return lambda event: join(test(event) for test in chosen)
        return selections[token]

    def chain(word: str, join: Callable, part: Callable[[], Test]) -> Test:
        parts = [part()]
        while tokens[:1] == [word]:
            tokens.pop(0)
            parts.append(part())
        return parts[0] if len(parts) == 1 else lambda event: join(p(event) for p in parts)

    def either() -> Test:
        return chain("or", any, lambda: chain("and", all, term))

    result = either()
    if tokens:
        raise ValueError(f"unexpected token: {tokens[0]}")
    return result


def _category(source: dict[str, str]) -> str:
    """Rules for a whole platform, such as the shell keyword ones, read command lines."""
    return source.get("category") or source.get("service") or ("process_creation" if source.get("product") else "")


def _identity(doc: dict[str, Any]) -> str:
    """The id of a rule. A rule without one gets an id that depends only on its content."""
    return str(doc.get("id") or uuid.uuid5(uuid.NAMESPACE_URL, json.dumps(doc, sort_keys=True, default=str)))


def compile_rule(doc: dict[str, Any]) -> Rule:
    detection = dict(doc["detection"])
    conditions = detection.pop("condition")
    selections = {name: _compile_selection(node) for name, node in detection.items() if name != "timeframe"}
    tests = [_compile_condition(c, selections) for c in (conditions if isinstance(conditions, list) else [conditions])]
    level = doc.get("level", "medium")
    if level not in LEVELS:
        raise ValueError(f"unknown level: {level}")
    return Rule(_identity(doc), doc["title"], level, tuple(doc.get("tags") or ()),
                _category(doc["logsource"]), lambda event: any(test(event) for test in tests), str(doc.get("author", "")))


def load_rules(paths: list[Path], products: set[str], categories: set[str],
               exclude: set[str]) -> tuple[list[Rule], list[str]]:
    rules, skipped, seen = [], [], set(exclude)
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    for path in sorted(f for p in paths for f in (p.rglob("*.yml") if p.is_dir() else [p])):
        try:
            docs = list(yaml.load_all(path.read_text(encoding="utf-8"), loader))
        except (yaml.YAMLError, UnicodeDecodeError) as error:
            skipped.append(f"{path.name}: {' '.join(str(error).split())}")
            continue
        for doc in docs:
            if not isinstance(doc, dict) or "detection" not in doc:
                continue
            try:
                source = doc["logsource"]
                if (_category(source) not in categories or source.get("product", "") not in products
                        or _identity(doc) in seen):
                    continue
                rules.append(compile_rule(doc))
                seen.add(rules[-1].id)
            except (ValueError, KeyError, IndexError, TypeError, AttributeError, re.error) as error:
                skipped.append(f"{path.name}: {doc.get('title')}: {error!r}")
    return rules, skipped
