"""Tests for the Cloud Misconfiguration Scanner v1.

Uses the included demo inventory (fake data) — no cloud account
or internet is touched.
"""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from cloud_scanner import (  # noqa: E402
    aws_credentials_present,
    load_inventory,
    scan_aws_s3,
    scan_inventory,
)

DEMO = Path(__file__).parent.parent / "demo_inventory.json"


def _check(scan, check_id):
    return next(c for c in scan.checks if c.id == check_id)


def test_demo_inventory_scores_low():
    inventory = load_inventory(DEMO)
    scan = scan_inventory(inventory, target="demo")
    assert scan.score < 40, f"flawed demo should score low, got {scan.score}"
    assert len(scan.checks) == 6
    for cid in ["public_buckets", "public_objects", "unencrypted",
                "old_keys", "unused_keys", "logging_versioning"]:
        assert not _check(scan, cid).passed, f"{cid} should fail on demo"


def test_demo_inventory_findings():
    inventory = load_inventory(DEMO)
    scan = scan_inventory(inventory, target="demo")
    assert len(scan.findings) >= 5
    resources = " ".join(f["resource"] for f in scan.findings)
    assert "shop-backups-demo" in resources
    assert "deploy-bot" in resources


def test_clean_inventory_scores_100():
    inventory = {
        "buckets": [{
            "name": "good-bucket", "public": False, "encryption": True,
            "versioning": True, "logging": True,
            "objects": [{"key": "a.txt", "public": False}],
        }],
        "access_keys": [{
            "user": "admin", "key_id": "AKIAX", "age_days": 10,
            "last_used_days": 1, "active": True,
        }],
    }
    scan = scan_inventory(inventory, target="clean")
    assert scan.score == 100
    assert scan.findings == []


def test_empty_inventory_is_not_applicable():
    scan = scan_inventory({"buckets": [], "access_keys": []}, target="empty")
    assert scan.score == 100
    assert all(not c.applicable for c in scan.checks)


def test_inactive_old_key_is_ignored():
    inventory = {
        "buckets": [],
        "access_keys": [{
            "user": "old", "key_id": "AKIAX", "age_days": 500,
            "last_used_days": 400, "active": False,
        }],
    }
    scan = scan_inventory(inventory, target="inactive")
    assert _check(scan, "old_keys").passed
    assert _check(scan, "unused_keys").passed


def test_key_at_exactly_90_days_passes():
    inventory = {
        "buckets": [],
        "access_keys": [{
            "user": "edge", "key_id": "AKIAX", "age_days": 90,
            "last_used_days": 90, "active": True,
        }],
    }
    scan = scan_inventory(inventory, target="edge")
    assert _check(scan, "old_keys").passed
    assert _check(scan, "unused_keys").passed


def test_score_is_100_minus_weights():
    inventory = load_inventory(DEMO)
    scan = scan_inventory(inventory, target="demo")
    assert scan.score == 100 - sum(c.weight for c in scan.failed)


def test_load_inventory_from_string():
    inventory = load_inventory('{"buckets": [], "access_keys": []}')
    assert inventory == {"buckets": [], "access_keys": []}


def test_load_inventory_bad_json_raises():
    with pytest.raises(json.JSONDecodeError):
        load_inventory("{not json")


def test_aws_mode_refuses_without_credentials(monkeypatch):
    monkeypatch.delenv("AWS_ACCESS_KEY_ID", raising=False)
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY", raising=False)
    assert not aws_credentials_present()
    with pytest.raises(RuntimeError, match="credentials not set"):
        scan_aws_s3()
