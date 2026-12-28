from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from . import __version__
from .events import CATEGORIES, PRODUCT, from_call
from .gate import Gate, Log, Pins, Policy, hook, read_hook, run
from .sigma import LEVELS, load_rules
from .yara import Yara

HOME = Path.home() / ".rulegatemcp"
BUILTIN = Path(__file__).parent / "rules"
LOG = HOME / "events.jsonl"


def server_name(value: str) -> str:
    if not re.fullmatch(r"[\w\-]{1,64}", value):
        raise argparse.ArgumentTypeError("use letters, digits, - and _ only")
    return value


def parse(argv: list[str] | None = None) -> tuple[argparse.ArgumentParser, argparse.Namespace, list[str]]:
    raw = sys.argv[1:] if argv is None else list(argv)
    parser = argparse.ArgumentParser(prog="rulegatemcp", description="Sigma and YARA rules as a gate for AI agents.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="action", required=True)
    policy = argparse.ArgumentParser(add_help=False)
    policy.add_argument("--audit", action="store_true", help="log what would be blocked, and block nothing")
    policy.add_argument("--strict", action="store_true", help="refuse to start if any rule cannot be loaded")
    policy.add_argument("--rules", type=Path, action="append", default=[], help="extra Sigma rule file or folder")
    policy.add_argument("--yara", type=Path, action="append", default=[], help="YARA rule file or folder")
    policy.add_argument("--exclude", action="append", default=[], metavar="ID", help="Sigma ID or YARA name to ignore")
    policy.add_argument("--block-at", choices=LEVELS, default="high",
                        help="lowest level that blocks among your own rules (default: high)")
    gate = commands.add_parser("run", parents=[policy], help="wrap a stdio MCP server",
                               usage="rulegatemcp run [options] name -- command")
    gate.add_argument("name", type=server_name)
    commands.add_parser("hook", parents=[policy], help="answer a Claude Code hook")
    check = commands.add_parser("check", parents=[policy], help="show which rules a shell command would hit")
    check.add_argument("text")
    commands.add_parser("rules", parents=[policy], help="list the active rules and the ones that failed to load")
    approve = commands.add_parser("approve", help="review the changed tools of a server, or accept some by name")
    approve.add_argument("name", type=server_name)
    approve.add_argument("tool", nargs="*")
    cut = raw.index("--") if "run" in raw and "--" in raw and raw.index("run") < raw.index("--") else len(raw)
    return parser, parser.parse_args(raw[:cut]), raw[cut + 1:]


def approve(name: str, chosen: list[str]) -> int:
    pins = Pins(HOME / f"{name}.json")
    unknown = [tool for tool in chosen if tool not in pins.pending]
    if unknown:
        print(f"rulegatemcp: no pending change for {', '.join(unknown)}", file=sys.stderr)
        return 2
    for tool in chosen or sorted(pins.pending):
        print(pins.diff(tool))
        if chosen:
            pins.approve(tool)
            Log(LOG, name).write("approve", tool)
            print(f"approved {tool}; restart the server to use it")
    if not chosen:
        print(f"\nTo accept: rulegatemcp approve {name} TOOL" if pins.pending else "no pending changes")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser, args, command = parse(argv)
    if args.action == "approve":
        return approve(args.name, args.tool)
    missing = [str(path) for path in args.rules + args.yara if not path.exists()]
    if missing:
        parser.error(f"rules not found: {', '.join(missing)}")
    if args.action == "run" and not command:
        parser.error("give the server command after --")

    products, exclude = {"", "mcp", PRODUCT}, set(args.exclude)
    if PRODUCT == "macos" or args.action == "hook":
        products.add("linux")
    builtin, broken = load_rules([BUILTIN], products, CATEGORIES, exclude)
    extra, skipped = load_rules(args.rules, products, CATEGORIES, exclude | {rule.id for rule in builtin})
    yara = Yara(BUILTIN / "yara", args.yara, exclude)
    skipped += broken + yara.skipped
    print(f"rulegatemcp: {len(builtin) + len(extra)} Sigma rules, {yara.count} YARA rules, {len(skipped)} skipped"
          f"{', audit mode' if args.audit else ''}", file=sys.stderr)
    for reason in skipped:
        print(f"rulegatemcp: skipped {reason}", file=sys.stderr)
    if broken or (args.strict and skipped):
        return 2
    policy = Policy(builtin + extra, args.block_at, {rule.id for rule in builtin}, yara)

    if args.action == "rules":
        for rule in sorted(builtin + extra, key=lambda rule: (rule.category, rule.title)):
            effect = "block" if policy.blocks(rule) else "log"
            print(f"{effect:<6}{rule.level:<14}{rule.category:<17}{rule.id}  {rule.title}")
        return 0
    if args.action == "check":
        blocked, hits = policy.evaluate(from_call("check", "shell", {"command": args.text}))
        for rule, _ in hits:
            print(f"{rule.level:<13} {rule.title}  [{rule.id}]")
        print("block" if blocked else "allow")
        return int(blocked)

    HOME.mkdir(mode=0o700, parents=True, exist_ok=True)
    if args.action == "hook":
        try:
            call = read_hook()
        except (ValueError, KeyError, TypeError, RecursionError) as error:
            print(f"rulegatemcp: unreadable hook input: {error!r}", file=sys.stderr)
            return 2
        log = Log(LOG, "claude-code", call["session"])
        return hook(Gate("claude-code", policy, Pins(HOME / "claude-code.json"), log, args.audit), call)
    try:
        return run(Gate(args.name, policy, Pins(HOME / f"{args.name}.json"), Log(LOG, args.name), args.audit), command)
    except OSError as error:
        print(f"rulegatemcp: {error}", file=sys.stderr)
        return 2
