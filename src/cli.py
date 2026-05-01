"""CLI entrypoint (`ioc-correlate`) for IOC extraction, defanging, and threat-feed correlation."""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

from src import __version__
from src.core.extractor import defang, extract_iocs
from src.engine.correlator import ThreatCorrelator


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ioc-correlate", description="Defensive IOC Extractor & Threat-Feed Log Correlator")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_ext = sub.add_parser("extract", help="Extract all IOCs from a text/log file")
    p_ext.add_argument("--input", "-i", required=True)
    p_ext.add_argument("--defang", action="store_true", help="Defang network indicators in output")

    p_def = sub.add_parser("defang", help="Safely defang an indicator string")
    p_def.add_argument("indicator")

    p_match = sub.add_parser("match", help="Correlate a log file against a JSON threat feed (exits 1 on hits)")
    p_match.add_argument("--feed", required=True)
    p_match.add_argument("--log", required=True)
    p_match.add_argument("--format", choices=["table", "json", "sarif"], default="table")
    p_match.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    if args.command == "defang":
        print(defang(args.indicator))
        return 0

    if args.command == "extract":
        text = pathlib.Path(args.input).read_text(encoding="utf-8", errors="replace")
        iocs = extract_iocs(text)
        if args.defang:
            for k in ("ipv4", "domains", "urls"):
                iocs[k] = [defang(v) for v in iocs[k]]
        print(json.dumps(iocs, indent=2))
        return 0

    correlator = ThreatCorrelator.from_feed_file(args.feed)
    log_text = pathlib.Path(args.log).read_text(encoding="utf-8", errors="replace")
    hits = correlator.correlate_log(log_text)
    fmt = "json" if args.json else args.format
    if fmt == "json":
        print(json.dumps({"hit_count": len(hits), "hits": [h.to_dict() for h in hits]}, indent=2))
    elif fmt == "sarif":
        print(json.dumps(ThreatCorrelator.to_sarif(hits, args.log), indent=2))
    else:
        print(f"IOC Threat Correlation ({args.log} vs {args.feed})")
        if not hits:
            print("  CLEAN: 0 threat-feed IOC matches.")
        else:
            for h in hits:
                print(f"  [{h.severity:8s}] {h.ioc_type:7s} {h.defanged:36s} line={h.line_number:<3d} campaign={h.campaign}")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
