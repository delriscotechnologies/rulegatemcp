from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from .events import CATEGORIES, PRODUCT, from_call
from .gate import Gate, Pins, Policy, hook, run
from .sigma import LEVELS, load_rules
from .yara import Yara

HOME = Path.home() / ".rulegatemcp"
BUILTIN = Path(__file__).parent / "rules"


def server_name(value: str) -> str:
    if not re.fullmatch(r"[\w\-]{1,64}", value):
        raise argparse.ArgumentTypeError("use letters, digits, - and _ only")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(prog="rulegatemcp", description="Sigma and YARA rules as a gate for AI agents.")
    commands = parser.add_subparsers(dest="action", required=True)
    policy = argparse.ArgumentParser(add_help=False)
    policy.add_argument("--rules", type=Path, action="append", default=[], help="extra Sigma rule file or folder")
    policy.add_argument("--yara", type=Path, action="append", default=[], help="YARA rule file or folder")
    policy.add_argument("--exclude", action="append", default=[], metavar="ID", help="Sigma ID or YARA name to ignore")
    policy.add_argument("--block-at", choices=LEVELS, default="high",
                        help="lowest level that blocks among your own rules (default: high)")
    gate = commands.add_parser("run", parents=[policy], help="wrap a stdio MCP server",
                              usage="rulegatemcp run [options] name -- command")
    gate.add_argument("name", type=server_name)
    commands.add_parser("hook", parents=[policy], help="answer a Claude Code PreToolUse hook")
    check = commands.add_parser("check", parents=[policy], help="show which rules a shell command would hit")
    check.add_argument("text")
    approve = commands.add_parser("approve", help="accept the changed tools of a server")
    approve.add_argument("name", type=server_name)
    cut = sys.argv.index("--") if sys.argv[1:2] == ["run"] and "--" in sys.argv else len(sys.argv)
    args, command = parser.parse_args(sys.argv[1:cut]), sys.argv[cut + 1:]

    if args.action == "approve":
        names = Pins(HOME / f"{args.name}.json").approve()
        print("\n".join(names) or "nothing to approve")
        return 0
    missing = [str(path) for path in args.rules + args.yara if not path.exists()]
    if missing:
        parser.error(f"rules not found: {', '.join(missing)}")
    products, exclude = {"", "mcp", PRODUCT}, set(args.exclude)
    if PRODUCT == "macos" or args.action == "hook":
        products.add("linux")
    builtin, skipped = load_rules([BUILTIN], products, CATEGORIES, exclude)
    always = {rule.id for rule in builtin}
    extra, broken = load_rules(args.rules, products, CATEGORIES, exclude | always)
    yara = Yara(BUILTIN / "yara", args.yara, exclude)
    print(f"rulegatemcp: {len(builtin) + len(extra)} Sigma rules, {yara.count} YARA rules, "
          f"{len(skipped) + len(broken) + yara.skipped} skipped", file=sys.stderr)
    decide = Policy(builtin + extra, args.block_at, always, yara)
    if args.action == "check":
        blocked, hits = decide.evaluate(from_call("check", "shell", {"command": args.text}))
        for rule, _ in hits:
            print(f"{rule.level:<13} {rule.title}  [{rule.id}]")
        print("block" if blocked else "allow")
        return int(blocked)
    HOME.mkdir(mode=0o700, parents=True, exist_ok=True)
    if args.action == "hook":
        return hook(Gate("claude-code", decide, Pins(HOME / "claude-code.json"), HOME / "events.jsonl"))
    if not command:
        parser.error("give the server command after --")
    try:
        return run(Gate(args.name, decide, Pins(HOME / f"{args.name}.json"), HOME / "events.jsonl"), command)
    except OSError as error:
        print(f"rulegatemcp: {error}", file=sys.stderr)
        return 2
