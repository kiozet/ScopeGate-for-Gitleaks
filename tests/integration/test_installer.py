from pathlib import Path
import subprocess
import sys


def test_installer_rejects_bad_archive(tmp_path):
    root = Path(__file__).resolve().parents[2]
    archive = tmp_path / "bad.tar.gz"
    archive.write_bytes(b"corrupt")
    completed = subprocess.run(
        [sys.executable, "-I", str(root / "scripts/install_scanner.py"), "--archive", str(archive)],
        capture_output=True, timeout=15,
    )
    assert completed.returncode != 0
    assert b"checksum mismatch" in completed.stderr
