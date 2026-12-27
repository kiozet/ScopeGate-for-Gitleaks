import json
from pathlib import Path
import subprocess
import sys

import pytest


@pytest.mark.parametrize("name", ["scopegate-scan", "scopegate-apply", "scopegate-candidate"])
def test_installed_command(name):
    executable = Path(sys.executable).with_name(name)
    help_result = subprocess.run([executable, "--help"], capture_output=True, timeout=15)
    assert help_result.returncode == 0
    assert name.encode() in help_result.stdout
    bad = subprocess.run([executable], env={}, capture_output=True, timeout=15)
    assert bad.returncode == 2
    assert not bad.stderr
    assert json.loads(bad.stdout)["errors"] == ["ARGUMENT_INVALID"]
