"""Command-line interface: scan a repository and/or live TLS endpoints, write a CBOM, report findings."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .cbom import build_cbom, collect_findings, render_text
from .certs import probe_tls
from .core import Asset, Severity
from .source import scan_repository


def _parse_target(value: str) -> tuple[str, int]:
    if value.count(":") == 1:
        host, port = value.split(":")
        return host, int(port)
    return value, 443


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cbom-scanner",
        description="Inventory cryptographic algorithms, key sizes and certificates into a CycloneDX CBOM, "
                    "flagging deprecated and quantum-vulnerable cryptography.",
    )
    parser.add_argument("path", nargs="?", help="repository or directory to scan")
    parser.add_argument("--tls", action="append", default=[], metavar="HOST[:PORT]",
                        help="probe a live TLS endpoint (repeatable)")
    parser.add_argument("-o", "--output", default="cbom.json",
                        help="CBOM output file (default: cbom.json)")
    parser.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], default="high",
                        help="exit with status 1 if any finding is at or above this severity (default: high)")
    args = parser.parse_args(argv)

    if not args.path and not args.tls:
        parser.error("provide a path to scan, a --tls target, or both")
    if args.path and not Path(args.path).is_dir():
        parser.error(f"not a directory: {args.path}")

    assets: list[Asset] = []
    if args.path:
        assets.extend(scan_repository(Path(args.path), exclude=(Path(args.output),)))
    for target in args.tls:
        host, port = _parse_target(target)
        try:
            assets.extend(probe_tls(host, port))
        except OSError as exc:
            print(f"warning: could not probe {host}:{port}: {exc}", file=sys.stderr)

    target_name = args.path or ", ".join(args.tls)
    cbom = build_cbom(assets, target_name)
    Path(args.output).write_text(json.dumps(cbom, indent=2), encoding="utf-8")

    findings = collect_findings(assets)
    print(render_text(findings, len(cbom["components"])))
    print(f"\nCBOM written to {args.output}")

    threshold = Severity[args.fail_on.upper()]
    return 1 if any(f.severity >= threshold for f in findings) else 0
