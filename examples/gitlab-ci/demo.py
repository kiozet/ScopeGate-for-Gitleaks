"""Exercise the actual GitLab shell block with a disposable local target."""
import argparse
import base64
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def run_demo(case: str, work: Path) -> int:
    job = yaml.safe_load((HERE / ".gitlab-ci.yml").read_text())["gitleaks_gate"]
    script, = job["script"]
    if job["artifacts"]["paths"] != ["gate.json"] or job["allow_failure"]:
        raise ValueError("unexpected job configuration")

    checkout = work / "target"
    registry = work / "registry"
    job_dir = work / "job"
    for directory in (checkout, registry, job_dir):
        directory.mkdir(mode=0o700)
    (registry / "global.yaml").write_text(
        "schema_version: 1\nscope: {level: global}\nrepositories: []\n"
    )
    marker = "synthetic_" + secrets.token_hex(24)
    source = checkout / "probe.txt"
    source.write_text("probe_token=" + marker if case == "active" else "ordinary text")
    if case == "error":
        (checkout / ".gitleaksignore").touch()
    for path in checkout.iterdir():
        path.chmod(0o400)
    checkout.chmod(0o500)

    key = secrets.token_bytes(32)
    encoded = base64.b64encode(key).decode("ascii")
    env = {
        "PATH": os.defpath,
        "TMPDIR": str(work),
        "CI_PROJECT_DIR": str(ROOT),
        "APPSEC_PYTHON": sys.executable,
        "APPSEC_GITLEAKS": str(ROOT / ".tools/gitleaks"),
        "APPSEC_PROFILE": "custom",
        "APPSEC_REGISTRY": str(registry),
        "TARGET_SNAPSHOT": str(checkout),
        "TARGET_PROJECT_ID": "42",
        "TARGET_PROJECT_NAME": "synthetic-demo",
        "TARGET_ENVIRONMENT": "staging",
        "TARGET_PRODUCT_TYPE": "service",
        "TARGET_PRODUCT": "api",
        "GITLEAKS_EXCEPTION_HMAC_KEY_ID": "demo",
        "GITLEAKS_EXCEPTION_HMAC_KEY": encoded,
    }
    try:
        proc = subprocess.run(
            ["/bin/sh", "-c", script], env=env, cwd=job_dir, timeout=360,
            capture_output=True,
        )
    finally:
        checkout.chmod(0o700)
    report = (job_dir / "gate.json").read_bytes()
    if proc.stdout or proc.stderr or any(
        value in report for value in (key, encoded.encode(), key.hex().encode(), marker.encode())
    ):
        raise ValueError("unexpected output")
    document = json.loads(report)
    expected = {"clean": (0, "clean"), "active": (1, "findings"), "error": (2, "failed")}
    if (proc.returncode, document["status"]) != expected[case]:
        raise ValueError("unexpected result")
    print(json.dumps(document))
    return proc.returncode


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("case", choices=("clean", "active", "error"))
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory(dir=ROOT / ".tools") as directory:
            return run_demo(args.case, Path(directory))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, yaml.YAMLError):
        print("Demo verification failed. Check the local installation.", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
