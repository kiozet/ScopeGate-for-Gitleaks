import json
import os
from pathlib import Path
import subprocess
import sys

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / "examples/gitlab-ci"


def test_job_publishes_only_sanitized_artifact():
    job = yaml.safe_load((EXAMPLE / ".gitlab-ci.yml").read_text())["gitleaks_gate"]
    assert job["artifacts"] == {
        "when": "always", "expire_in": "1 day", "paths": ["gate.json"],
    }
    assert job["allow_failure"] is False
    assert job["dependencies"] == []


@pytest.mark.skipif(not os.access(ROOT / ".tools/gitleaks", os.X_OK), reason="scanner missing")
@pytest.mark.parametrize(("case", "status"), [("clean", 0), ("active", 1), ("error", 2)])
def test_actual_job_shell(case, status):
    completed = subprocess.run(
        [sys.executable, "-I", str(EXAMPLE / "demo.py"), case],
        capture_output=True, timeout=370, env={"PATH": os.defpath},
    )
    assert completed.returncode == status
    assert not completed.stderr
    doc = json.loads(completed.stdout)
    assert doc["errors"] == (["SCANNER_INVALID"] if case == "error" else [])
    assert doc["repository"] == (None if case == "error" else {"id": 42})
    assert not doc["suppressed"]
    assert doc["active"] == (
        [{"rule_id": "synthetic-probe", "file": "probe.txt"}] if case == "active" else []
    )
    for field in ("Secret", "Match", "Fingerprint", "Commit", "synthetic_", "HMAC"):
        assert field.encode() not in completed.stdout
