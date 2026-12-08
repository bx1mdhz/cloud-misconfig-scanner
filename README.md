# Cloud Misconfiguration Scanner v1

**Find the open doors in your own cloud storage — before someone else does.**

A defensive Python tool that scans cloud storage you own for common
misconfigurations (public buckets, unencrypted storage, old access
keys) and scores it 0–100, with fix instructions for every finding.

> ⚠️ **Legal warning — read this first.**
> Only scan cloud storage **you own** or have **written permission** to
> check. The scanner only reads settings — it never changes a bucket,
> a file, or a key, and it contains no exploit code. Never put cloud
> credentials in a file: live AWS mode only reads them from environment
> variables.

## What it checks (6 checks, 0–100 score)

| Check | Weight | What it does |
|---|---|---|
| Public storage bucket | 25 | Flags any bucket marked public |
| Public file in a bucket | 15 | Flags any file marked public |
| Storage without encryption | 20 | Flags buckets with no default encryption |
| Old access key (90+ days) | 15 | Flags active keys older than 90 days — rotate them |
| Unused access key (90+ days) | 10 | Flags active keys unused for 90+ days — delete them |
| No logging / versioning | 15 | Flags buckets with versioning or access logging off |

## Run it

```bash
cd cloud-misconfig-scanner
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# Open http://127.0.0.1:3131
```

1. Choose **Demo inventory** (fake data, works with no cloud account),
   paste your own inventory JSON, or run a **live AWS S3** scan.
2. Click **Scan** — read the score, the findings, and the fix for each.

## Inventory format

```json
{
  "buckets": [
    {"name": "my-bucket", "public": false, "encryption": true,
     "versioning": true, "logging": true,
     "objects": [{"key": "file.txt", "public": false}]}
  ],
  "access_keys": [
    {"user": "deploy", "key_id": "AKIA...", "age_days": 12,
     "last_used_days": 1, "active": true}
  ]
}
```

A demo inventory with intentional flaws is included
(`demo_inventory.json`) — expect a low score on it.

## CLI

```bash
python cloud_scan.py scan                      # demo inventory
python cloud_scan.py scan my-inventory.json --output report.md
python cloud_scan.py aws --output report.md    # live AWS S3 (read-only)
```

Live AWS mode needs credentials as environment variables only:

```bash
export AWS_ACCESS_KEY_ID=...
export AWS_SECRET_ACCESS_KEY=...
```

## Files

| File | What it does |
|---|---|
| `app.py` | Flask web UI (dashboard, reports) — port 3131 |
| `cloud_scan.py` | Command-line interface |
| `cloud_scanner.py` | 6 checks, 0–100 score, optional live AWS S3 (boto3) |
| `demo_inventory.json` | Demo inventory with intentional flaws |
| `db.py` | SQLite scan history (`cloud_scans.db`) |
| `templates/`, `static/` | Web UI |
| `tests/test_cloud_scanner.py` | Unit tests (pytest) |

## Test it

```bash
pip install pytest
pytest -q
```

## License

MIT — Mohamed Kadim, 2026. Defensive use only.

---

![Signature — KADIM Mohamed](static/signature.svg)

**BY: KADIM Mohamed**
