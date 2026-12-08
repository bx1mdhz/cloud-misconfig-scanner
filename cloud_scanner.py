#!/usr/bin/env python3
"""Cloud Misconfiguration Scanner — defensive scanner for cloud storage
the user owns.

Two modes:
  * Inventory mode (default): scan a JSON inventory the user supplies
    (or the included demo inventory). No cloud account needed.
  * Live AWS mode: only when AWS credentials are present as environment
    variables (AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY) AND boto3 is
    installed. Credentials are never stored in files. Read-only calls
    only (list buckets, read ACLs / encryption settings).

Checks (6, weights sum to 100):
    public_buckets, public_objects, unencrypted,
    old_keys, unused_keys, logging_versioning
"""
import json
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

CHECK_DEFS = [
    {
        "id": "public_buckets", "title": "Public storage bucket",
        "severity": "HIGH", "weight": 25,
        "fix": "Turn off public access on the bucket (block public access / "
               "remove the public ACL or policy) and make access private.",
    },
    {
        "id": "public_objects", "title": "Public file in a bucket",
        "severity": "HIGH", "weight": 15,
        "fix": "Make the file private. If it must be shared, use a signed "
               "URL that expires instead of a public link.",
    },
    {
        "id": "unencrypted", "title": "Storage without encryption",
        "severity": "HIGH", "weight": 20,
        "fix": "Enable default encryption on the bucket (SSE-S3 or SSE-KMS) "
               "and encrypt existing files.",
    },
    {
        "id": "old_keys", "title": "Old access key (90+ days)",
        "severity": "MEDIUM", "weight": 15,
        "fix": "Rotate the key: create a new key, switch the app to it, "
               "then delete the old key. Rotate at least every 90 days.",
    },
    {
        "id": "unused_keys", "title": "Unused access key (90+ days)",
        "severity": "MEDIUM", "weight": 10,
        "fix": "Delete access keys that have not been used in 90 days. "
               "An unused key is a free door for an attacker.",
    },
    {
        "id": "logging_versioning", "title": "No logging / versioning",
        "severity": "MEDIUM", "weight": 15,
        "fix": "Turn on versioning (so a deleted or overwritten file can "
               "be recovered) and access logging (so you can see who "
               "touched the bucket).",
    },
]

KEY_MAX_AGE_DAYS = 90
KEY_UNUSED_DAYS = 90


@dataclass
class CheckResult:
    id: str
    title: str
    severity: str
    weight: int
    passed: bool
    evidence: str
    fix: str
    applicable: bool = True

    def to_dict(self):
        return asdict(self)


@dataclass
class ScanResult:
    target: str
    score: int
    checks: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    created_at: str = ""

    def to_dict(self):
        return {
            "target": self.target,
            "score": self.score,
            "created_at": self.created_at,
            "checks": [c.to_dict() for c in self.checks],
            "findings": self.findings,
        }

    @property
    def failed(self):
        return [c for c in self.checks if c.applicable and not c.passed]

    @property
    def passed_count(self):
        return sum(1 for c in self.checks if c.applicable and c.passed)


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _def(check_id):
    return next(d for d in CHECK_DEFS if d["id"] == check_id)


def _make(check_id, passed, evidence, applicable=True):
    d = _def(check_id)
    return CheckResult(
        id=d["id"], title=d["title"], severity=d["severity"],
        weight=d["weight"], passed=passed, evidence=evidence,
        fix=d["fix"], applicable=applicable,
    )


def _score(checks):
    applicable = [c for c in checks if c.applicable]
    total = sum(c.weight for c in applicable)
    if total == 0:
        return 100
    deducted = sum(c.weight for c in applicable if not c.passed)
    return max(0, round(100 * (1 - deducted / total)))


def load_inventory(path_or_text):
    """Load an inventory from a JSON file path or a JSON string."""
    text = path_or_text
    if isinstance(path_or_text, (str, os.PathLike)) \
            and os.path.exists(str(path_or_text)):
        text = open(path_or_text, encoding="utf-8").read()
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("Inventory must be a JSON object.")
    return data


def scan_inventory(inventory, target="inventory"):
    """Scan a parsed inventory dict. Pure logic — easy to test."""
    buckets = inventory.get("buckets", []) or []
    keys = inventory.get("access_keys", []) or []
    checks = []
    findings = []

    public_buckets = [b for b in buckets if b.get("public")]
    checks.append(_make(
        "public_buckets", not public_buckets,
        "No public buckets." if not public_buckets
        else f"Public buckets: {', '.join(b['name'] for b in public_buckets)}"))
    for b in public_buckets:
        findings.append({"severity": "HIGH", "resource": b["name"],
                         "issue": "Bucket is public — anyone on the internet "
                                  "can read its files."})

    public_objects = []
    for b in buckets:
        for obj in b.get("objects", []) or []:
            if obj.get("public"):
                public_objects.append(f"{b['name']}/{obj.get('key', '?')}")
    checks.append(_make(
        "public_objects", not public_objects,
        "No public files." if not public_objects
        else f"Public files: {', '.join(public_objects[:5])}"
             + (f" (+{len(public_objects) - 5} more)"
                if len(public_objects) > 5 else "")))
    for obj in public_objects:
        findings.append({"severity": "HIGH", "resource": obj,
                         "issue": "File is publicly readable."})

    unencrypted = [b["name"] for b in buckets if not b.get("encryption")]
    checks.append(_make(
        "unencrypted", not unencrypted,
        "All buckets encrypted." if not unencrypted
        else f"Unencrypted buckets: {', '.join(unencrypted)}"))
    for name in unencrypted:
        findings.append({"severity": "HIGH", "resource": name,
                         "issue": "Bucket has no default encryption."})

    old_keys = [k for k in keys
                if k.get("active", True)
                and k.get("age_days", 0) > KEY_MAX_AGE_DAYS]
    checks.append(_make(
        "old_keys", not old_keys,
        "No access key older than 90 days." if not old_keys
        else "Keys older than 90 days: "
             + ", ".join(f"{k.get('user', '?')} "
                         f"({k.get('age_days')} days)" for k in old_keys)))
    for k in old_keys:
        findings.append({"severity": "MEDIUM",
                         "resource": f"access key of {k.get('user', '?')}",
                         "issue": f"Key is {k.get('age_days')} days old — "
                                  "rotate it."})

    unused_keys = [k for k in keys
                   if k.get("active", True)
                   and k.get("last_used_days") is not None
                   and k.get("last_used_days") > KEY_UNUSED_DAYS]
    checks.append(_make(
        "unused_keys", not unused_keys,
        "No unused access keys." if not unused_keys
        else "Keys unused for 90+ days: "
             + ", ".join(k.get("user", '?') for k in unused_keys)))
    for k in unused_keys:
        findings.append({"severity": "MEDIUM",
                         "resource": f"access key of {k.get('user', '?')}",
                         "issue": f"Key unused for {k.get('last_used_days')} "
                                  "days — delete it."})

    no_log_ver = [b["name"] for b in buckets
                  if not b.get("versioning") or not b.get("logging")]
    checks.append(_make(
        "logging_versioning", not no_log_ver,
        "All buckets have versioning and logging." if not no_log_ver
        else "Buckets missing versioning/logging: "
             + ", ".join(no_log_ver)))
    for name in no_log_ver:
        findings.append({"severity": "MEDIUM", "resource": name,
                         "issue": "Versioning and/or access logging is off."})

    if not buckets and not keys:
        checks = [_make(c.id, True,
                        "Inventory is empty — nothing to check.",
                        applicable=False) for c in checks]

    order = [d["id"] for d in CHECK_DEFS]
    checks.sort(key=lambda c: order.index(c.id))
    return ScanResult(target=target, score=_score(checks),
                      checks=checks, findings=findings, created_at=_now())


def aws_credentials_present():
    return bool(os.environ.get("AWS_ACCESS_KEY_ID")
                and os.environ.get("AWS_SECRET_ACCESS_KEY"))


def scan_aws_s3():
    """Live read-only S3 scan. Only runs when AWS env credentials exist.

    Returns an inventory dict in the same shape as the JSON inventory,
    so the same checks apply. Raises RuntimeError if boto3 or the
    credentials are missing, or if the AWS call fails.
    """
    if not aws_credentials_present():
        raise RuntimeError(
            "AWS credentials not set. Export AWS_ACCESS_KEY_ID and "
            "AWS_SECRET_ACCESS_KEY first — never put them in a file.")
    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError as exc:
        raise RuntimeError(
            "boto3 is not installed (pip install boto3).") from exc

    s3 = boto3.client("s3")
    try:
        buckets_resp = s3.list_buckets()
        inventory = {"provider": "aws", "buckets": [], "access_keys": []}
        for b in buckets_resp.get("Buckets", []):
            name = b["Name"]
            try:
                pab = s3.get_public_access_block(Bucket=name)
                cfg = pab.get("PublicAccessBlockConfiguration", {})
                public = not all(cfg.get(k, False) for k in
                                 ("BlockPublicAcls", "IgnorePublicAcls",
                                  "BlockPublicPolicy",
                                  "RestrictPublicBuckets"))
            except ClientError:
                public = None  # unknown — treat as not proven public
            try:
                s3.get_bucket_encryption(Bucket=name)
                encrypted = True
            except ClientError:
                encrypted = False
            try:
                ver = s3.get_bucket_versioning(Bucket=name)
                versioning = ver.get("Status") == "Enabled"
            except ClientError:
                versioning = False
            try:
                s3.get_bucket_logging(Bucket=name)
                logging = bool(
                    s3.get_bucket_logging(Bucket=name).get("LoggingEnabled"))
            except ClientError:
                logging = False
            inventory["buckets"].append({
                "name": name,
                "public": bool(public),
                "encryption": encrypted,
                "versioning": versioning,
                "logging": logging,
                "objects": [],
            })
    except (BotoCoreError, ClientError) as exc:
        raise RuntimeError(f"AWS S3 call failed: {exc}") from exc
    return inventory
