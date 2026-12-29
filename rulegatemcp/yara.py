"""Scans file contents and results with YARA rules."""
from __future__ import annotations

import base64
import itertools
import re
from pathlib import Path
from typing import Iterator

import yara_x

from .sigma import Event, Rule

BLOB = re.compile(r"(?:[A-Za-z0-9+/]{40,}\r?\n)+[A-Za-z0-9+/]{2,}={0,2}|[A-Za-z0-9+/]{64,}={0,2}")
MAX_BLOBS = 8
GLOBALS = ("filename", "filepath", "extension", "filetype", "owner")
DEFAULT_SCORE, HIGH_SCORE = 75, 75


class Yara:
    def __init__(self, builtin: Path, paths: list[Path], exclude: set[str]) -> None:
        compiler, self.skipped, self.exclude = yara_x.Compiler(relaxed_re_syntax=True), [], exclude
        for name in GLOBALS:
            compiler.define_global(name, "")
        self.always = set(re.findall(r"^rule (\w+)", (builtin / "signature_base.yar").read_text("utf-8"), re.M))
        for space, roots in (("builtin", [builtin]), ("extra", paths)):
            compiler.new_namespace(space)
            for path in sorted(f for p in roots for f in (p.rglob("*.yar*") if p.is_dir() else [p])):
                try:
                    compiler.add_source(path.read_text(encoding="utf-8", errors="replace"))
                except yara_x.CompileError as error:
                    self.skipped.append(f"{path.name}: {str(error).splitlines()[0]}")
        self.rules = compiler.build()
        self.count = sum(1 for _ in self.rules)

    def scan(self, event: Event) -> Iterator[tuple[Rule, str]]:
        for text in event.get("arguments") or event.get("result") or ():
            for data in self._views(text):
                for match in self.rules.scan(data).matching_rules:
                    meta = dict(match.metadata)
                    score = meta.get("score", DEFAULT_SCORE)
                    serious = match.identifier in self.always or isinstance(score, int) and score >= HIGH_SCORE
                    level = "high" if serious else "medium"
                    if match.identifier not in self.exclude:
                        yield (Rule(match.identifier, str(meta.get("description") or match.identifier), level, (),
                                    "yara", lambda _: True, str(meta.get("author", ""))), f"{len(data)} bytes")

    @staticmethod
    def _views(text: str) -> Iterator[bytes]:
        yield text.encode("utf-8", "replace")
        for match in itertools.islice(BLOB.finditer(text), MAX_BLOBS):
            compact = re.sub(r"\s+", "", match.group(0))
            if len(compact) % 4 == 1:
                continue
            try:
                yield base64.b64decode(compact + "=" * (-len(compact) % 4), validate=True)
            except ValueError:
                pass
