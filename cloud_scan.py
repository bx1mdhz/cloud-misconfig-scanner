#!/usr/bin/env python3
"""Cloud Misconfiguration Scanner — command-line interface.

Defensive only: scan cloud storage YOU own. Inventory mode needs no
cloud account; live AWS mode only reads (never changes) your buckets
and only runs when AWS credentials are set as environment variables.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from cloud_scanner import (  # noqa: E402
    aws_credentials_present,
    load_inventory,
    scan_aws_s3,
    scan_inventory,
)


def _render_markdown(scan):
    lines = ["# Cloud Misconfiguration Scan Report", "",
             f"- **Target:** {scan.target}",
             f"- **Score:** {scan.score}/100",
             f"- **Date:** {scan.created_at}", "",
             "| Check | Status | Evidence | Fix |",
             "|---|---|---|---|"]
    for c in scan.checks:
        status = "n/a" if not c.applicable else ("PASS" if c.passed else "FAIL")
        lines.append(f"| {c.title} | {status} | {c.evidence} | {c.fix} |")
    if scan.findings:
        lines += ["", "## Findings", ""]
        for f in scan.findings:
            lines.append(f"- **{f['severity']}** — {f['resource']}: {f['issue']}")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Scan cloud storage you own for misconfigurations.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a JSON inventory file")
    p_scan.add_argument("inventory", nargs="?", default="demo_inventory.json",
                        help="Inventory JSON file (default: demo_inventory.json)")
    p_scan.add_argument("--output", default=None,
                        help="Write a Markdown report to this file")

    p_aws = sub.add_parser("aws", help="Live read-only scan of your AWS S3 "
                                       "(needs AWS env credentials)")
    p_aws.add_argument("--output", default=None,
                       help="Write a Markdown report to this file")

    args = parser.parse_args(argv)

    if args.command == "aws":
        if not aws_credentials_present():
            print("AWS credentials not set. Export AWS_ACCESS_KEY_ID and "
                  "AWS_SECRET_ACCESS_KEY first — never put them in a file.")
            return 1
        inventory = scan_aws_s3()
        scan = scan_inventory(inventory, target="AWS S3 (live)")
    else:
        inventory = load_inventory(args.inventory)
        scan = scan_inventory(inventory, target=str(args.inventory))

    print(f"Target: {scan.target}")
    print(f"Score:  {scan.score}/100")
    print()
    for c in scan.checks:
        status = "n/a" if not c.applicable else ("PASS" if c.passed else "FAIL")
        print(f"[{status}] {c.title} ({c.severity}, -{c.weight})")
        print(f"        {c.evidence}")
        if not c.passed and c.applicable:
            print(f"        Fix: {c.fix}")
    if scan.findings:
        print()
        print(f"Findings: {len(scan.findings)}")
        for f in scan.findings:
            print(f"  - {f['severity']}: {f['resource']} — {f['issue']}")
    if args.output:
        Path(args.output).write_text(_render_markdown(scan), encoding="utf-8")
        print(f"\nReport written to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
