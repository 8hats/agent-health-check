import argparse
import json
import sys
from pathlib import Path

from .scan import scan
from .model import ACTIONS
from .reports import (CHANNELS, checks_text, diagnostic_report, payload, private_report,
                      sarif_report, screen, share, write_new)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments. See --help for accepted options.\n")


def main(argv=None):
    parser = Parser(prog="agent-health-check", allow_abbrev=False)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--demo", action="store_true")
    target.add_argument("--path", type=Path)
    target.add_argument("--online-check", action="store_true")
    target.add_argument("--list-checks", action="store_true")
    target.add_argument("--explain", choices=ACTIONS, metavar="CODE")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    parser.add_argument("--fail-on", choices=("never", "fail", "warn"), default="never")
    parser.add_argument("--write-local", type=Path)
    parser.add_argument("--share-redacted", type=Path)
    parser.add_argument("--source-channel", choices=CHANNELS, default="unknown")
    args = parser.parse_args(argv)
    if args.list_checks or args.explain:
        print(checks_text(args.explain))
        return 0
    if args.online_check:
        print("Online checks disabled. No data sent and no charges.")
        return 0
    root = args.path
    if args.demo:
        root = Path(__file__).resolve().parent / "demo"
        if not root.exists():
            root = root.parents[2] / "fixtures/broken_openclaw"
    try:
        e, results = scan(root, now=1798718400 if args.demo else None)
        data = payload(e, results, args.source_channel)
        if args.format == "text":
            print(screen(e, data))
        else:
            report = diagnostic_report(e, data) if args.format == "json" else sarif_report(data)
            print(json.dumps(report, indent=2, allow_nan=False))
        if args.write_local:
            write_new(args.write_local, private_report(e, data), e.root)
        if args.share_redacted:
            share(args.share_redacted, data, e.root,
                  preview=None if args.format == "text" else sys.stderr)
    except (OSError, ValueError, RuntimeError):
        print("Report refused. Check input, permissions and unused output paths outside the scan.",
              file=None if args.format == "text" else sys.stderr)
        return 2
    counts = data["aggregate_counts"]
    if args.fail_on != "never" and counts["FAIL"]:
        return 1
    if args.fail_on == "warn" and counts["WARN"]:
        return 1
    return 0
