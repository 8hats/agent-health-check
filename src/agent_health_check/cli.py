import argparse
from pathlib import Path

from .scan import scan
from .reports import CHANNELS, payload, screen, private_report, share, write_new


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments. See --help for accepted options.\n")


def main(argv=None):
    parser = Parser(prog="agent-health-check", allow_abbrev=False)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--demo", action="store_true")
    target.add_argument("--path", type=Path)
    target.add_argument("--online-check", action="store_true")
    parser.add_argument("--write-local", type=Path)
    parser.add_argument("--share-redacted", type=Path)
    parser.add_argument("--source-channel", choices=CHANNELS, default="unknown")
    args = parser.parse_args(argv)
    if args.online_check:
        print("Online checks disabled in v0.1. No data sent and no charges.")
        return 0
    root = args.path
    if args.demo:
        root = Path(__file__).resolve().parent / "demo"
        if not root.exists():
            root = root.parents[2] / "fixtures/broken_openclaw"
    try:
        e, results = scan(root, now=1798718400 if args.demo else None)
        data = payload(e, results, args.source_channel)
        print(screen(e, data))
        if args.write_local:
            write_new(args.write_local, private_report(e, data), e.root)
        if args.share_redacted:
            share(args.share_redacted, data, e.root)
    except (OSError, ValueError, RuntimeError):
        print("Report refused. Check input, permissions and unused output paths outside the scan.")
        return 2
    return 0
