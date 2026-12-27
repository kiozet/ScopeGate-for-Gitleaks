"""Generate a private synthetic JSON fixture and run the installed offline gate."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def sample(label: str) -> bytes:
    """Public deterministic fixture input. Never use this for operational keys."""
    return hashlib.sha256(("offline-example/" + label).encode()).digest()


def generate_report(path: Path) -> list[str]:
    markers = [sample(label).hex() for label in ("approved", "pending", "expired", "other")]
    rows = [
        {
            "RuleID": "synthetic-probe",
            "File": f"fixtures/{label}.txt",
            "Secret": marker,
            "Match": "private-context-" + marker,
        }
        for label, marker in zip(("approved", "pending", "expired", "other"), markers)
    ]
    with path.open("x", encoding="utf-8") as handle:
        json.dump(rows, handle)
    return markers


def walkthrough(work: Path) -> int:
    report = work / "report.json"
    markers = generate_report(report)
    key = sample("key")
    encoded = base64.b64encode(key).decode()
    result = subprocess.run(
        [
            sys.executable, "-I", str(ROOT / "scripts/apply_exceptions.py"),
            "--registry", str(ROOT / "exceptions"), "--report", str(report),
            "--repository-id", "42", "--repository-name", "offline-example",
            "--environment", "staging", "--product-type", "service", "--product", "api",
        ],
        env={
            "GITLEAKS_EXCEPTION_HMAC_KEY": encoded,
            "GITLEAKS_EXCEPTION_HMAC_KEY_ID": "demo-only",
            "TMPDIR": str(work),
        },
        capture_output=True, timeout=30,
    )
    withheld = [key, encoded.encode(), key.hex().encode(), b"private-context-"]
    withheld.extend(marker.encode() for marker in markers)
    if result.stderr or any(value in result.stdout for value in withheld):
        print("Unexpected offline output", file=sys.stderr)
        return 2
    sys.stdout.buffer.write(result.stdout)
    return result.returncode


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--temp-root", type=Path, default=ROOT / ".tools")
    temp_root = parser.parse_args().temp_root
    temp_root.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=temp_root) as tmp:
        status = walkthrough(Path(tmp))
    sys.exit(status)
