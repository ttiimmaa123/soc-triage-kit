"""Command line: `soc-triage note ALERT` and `soc-triage iocs ALERT`."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .alert import AlertError, load_alert
from .attack import map_attack
from .enrich import enrich, lookup_plan
from .iocs import extract
from .note import Triage, render_markdown, to_dict


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="soc-triage", description="Turn an exported SIEM alert into a triage note."
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("alert", type=Path, help="JSON, NDJSON, CSV or text file")
    common.add_argument(
        "--internal-domain",
        action="append",
        default=[],
        metavar="DOMAIN",
        help="your own domain: marked as internal and never looked up (repeatable)",
    )

    note = commands.add_parser("note", parents=[common], help="write a triage note")
    note.add_argument("-o", "--output", type=Path, help="write to a file instead of the screen")
    note.add_argument("--format", choices=("md", "json"), default="md")
    note.add_argument("--lang", choices=("en", "ru"), default="en", help="language of the note")
    note.add_argument(
        "--enrich",
        action="store_true",
        help="query VirusTotal and AbuseIPDB with the keys in VT_API_KEY and ABUSEIPDB_API_KEY",
    )
    note.add_argument(
        "--max-lookups",
        type=int,
        default=10,
        metavar="N",
        help="look up at most N indicators (default 10)",
    )
    note.add_argument(
        "--vt-delay",
        type=float,
        default=15.0,
        metavar="SECONDS",
        help="pause between VirusTotal requests (default 15, for the public API)",
    )

    commands.add_parser("iocs", parents=[common], help="print indicators as tab-separated lines")
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):  # Windows consoles are often not UTF-8
            stream.reconfigure(encoding="utf-8")
    args = build_parser().parse_args(argv)
    try:
        return _run(args)
    except (AlertError, OSError) as error:
        print(f"soc-triage: {error}", file=sys.stderr)
        return 2


def _run(args: argparse.Namespace) -> int:
    alert = load_alert(args.alert)
    iocs, scripts = extract(alert, tuple(args.internal_domain))

    if args.command == "iocs":
        for ioc in iocs:
            print(ioc.type, ioc.value, ioc.scope, sep="\t")
        return 0

    results, left_out = None, 0
    if args.enrich:
        vt_key = os.environ.get("VT_API_KEY", "").strip()
        abuse_key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
        if not (vt_key or abuse_key):
            print("soc-triage: --enrich needs VT_API_KEY or ABUSEIPDB_API_KEY", file=sys.stderr)
            return 2
        planned, left_out = lookup_plan(iocs, max(0, args.max_lookups))
        if planned:
            print(f"Looking up {len(planned)} indicators...", file=sys.stderr)
        results = enrich(planned, vt_key, abuse_key, vt_delay=max(0.0, args.vt_delay))

    triage = Triage(alert, iocs, scripts, map_attack(alert, scripts), results, left_out)
    if args.format == "json":
        text = json.dumps(to_dict(triage), ensure_ascii=False, indent=2) + "\n"
    else:
        text = render_markdown(triage, args.lang)
    if args.output:
        args.output.write_text(text, encoding="utf-8")
        print(f"Saved {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0
