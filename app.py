#!/usr/bin/env python3
"""Cloud Misconfiguration Scanner v1 — Flask web UI.

Defensive / legal only. Only scan cloud storage you own. Inventory
mode needs no cloud account; live AWS mode is read-only and only runs
when AWS credentials are set as environment variables.
"""
import json

from flask import Flask, render_template, request

import db as dbmod
from cloud_scanner import (
    aws_credentials_present,
    load_inventory,
    scan_aws_s3,
    scan_inventory,
)

app = Flask(__name__)
app.secret_key = "cloud-scanner-local-only-change-me"


def _render_report_markdown(scan):
    lines = ["# Cloud Misconfiguration Scan Report", "",
             f"- **Target:** {scan['target']}",
             f"- **Score:** {scan['score']}/100",
             f"- **Date:** {scan['created_at']}", "",
             "| Check | Status | Evidence | Fix |",
             "|---|---|---|---|"]
    for c in scan["checks"]:
        status = "n/a" if not c["applicable"] else ("PASS" if c["passed"] else "FAIL")
        lines.append(f"| {c['title']} | {status} | {c['evidence']} | {c['fix']} |")
    if scan.get("findings"):
        lines += ["", "## Findings", ""]
        for f in scan["findings"]:
            lines.append(f"- **{f['severity']}** — {f['resource']}: {f['issue']}")
    return "\n".join(lines)


@app.route("/", methods=["GET"])
def index():
    scans = dbmod.list_scans()
    return render_template(
        "index.html", scans=scans, result=None, message=None,
        aws_available=aws_credentials_present())


@app.route("/scan", methods=["POST"])
def do_scan():
    mode = request.form.get("mode", "demo")
    message = None
    result = None
    try:
        if mode == "aws":
            inventory = scan_aws_s3()
            scan = scan_inventory(inventory, target="AWS S3 (live)")
        elif mode == "demo":
            inventory = load_inventory("demo_inventory.json")
            scan = scan_inventory(inventory, target="demo_inventory.json")
        else:
            text = request.form.get("inventory_json", "").strip()
            if not text:
                raise ValueError("Paste an inventory JSON first.")
            inventory = load_inventory(text)
            scan = scan_inventory(inventory, target="pasted inventory")
        scan_id = dbmod.save_scan(scan)
        result = {"id": scan_id, **scan.to_dict()}
    except Exception as exc:  # noqa: BLE001 - show the error in the UI
        message = f"Scan failed: {exc}"
    scans = dbmod.list_scans()
    return render_template(
        "index.html", scans=scans, result=result, message=message,
        aws_available=aws_credentials_present())


@app.route("/report/<int:scan_id>", methods=["GET"])
def report(scan_id):
    scan = dbmod.get_scan(scan_id)
    if not scan:
        return "Report not found.", 404
    fmt = request.args.get("format", "html")
    if fmt == "md":
        return _render_report_markdown(scan), 200, {
            "Content-Type": "text/markdown; charset=utf-8",
            "Content-Disposition":
                f"attachment; filename=cloud-report-{scan_id}.md",
        }
    return render_template("report.html", scan=scan)


if __name__ == "__main__":
    print("Cloud Misconfiguration Scanner v1 — http://127.0.0.1:3131")
    print("Defensive use only: only scan cloud storage you own.")
    app.run(host="127.0.0.1", port=3131, debug=False)
