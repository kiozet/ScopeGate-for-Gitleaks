import json
from pathlib import Path
import subprocess
import sys


def test_offline_walkthrough():
    root = Path(__file__).resolve().parents[2]
    completed = subprocess.run(
        [sys.executable, "-I", "tests/fixtures/offline_demo.py"],
        cwd=root, env={}, capture_output=True, timeout=40,
    )
    assert completed.returncode == 1
    assert not completed.stderr
    doc = json.loads(completed.stdout)
    assert doc["status"] == "findings"
    assert doc["repository"] == {"id": 42}
    assert doc["errors"] == []
    assert doc["active"] == [
        {"file": f"fixtures/{label}.txt", "rule_id": "synthetic-probe"}
        for label in ("expired", "other", "pending")
    ]
    approved, = doc["suppressed"]
    assert approved["exception_id"] == "demo-approved"
    assert approved["scope_level"] == "product"
    summary = doc["summary"]
    assert summary["total_findings"] == 4
    assert summary["suppressed_count"] == 1
    assert summary["active_count"] == 3
    assert summary["expired_policy_count"] == 1
    for marker in ("Secret", "Match", "private-context-", "secret_hmac", "demo-only"):
        assert marker.encode() not in completed.stdout
