import base64
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
import yaml

from gitleaks_exceptions import cli
from gitleaks_exceptions.keys import (
    HMAC_KEY_ENV,
    HMAC_KEY_ID_ENV,
    HMACKey,
    compute_digest,
)

TEST_KEY = bytes(range(32))
TEST_KEY_ID = "test-key-1"
SECRET = "synthetic-secret-value-0001"
RULE_ID = "generic-api-key"
FILE_PATH = "src/config.py"
APPROVED_AT = "2026-01-01T00:00:00Z"
EXPIRES_AT = "2099-01-01T00:00:00Z"
DIGEST = compute_digest(HMACKey(key_id=TEST_KEY_ID, key_bytes=TEST_KEY), SECRET)
GLOBAL_EMPTY = "schema_version: 1\nscope:\n  level: global\nrepositories: []\n"
ACTIVE_ROW = {"RuleID": RULE_ID, "File": FILE_PATH, "Secret": SECRET}


@pytest.fixture
def env_key(monkeypatch):
    monkeypatch.setenv(HMAC_KEY_ID_ENV, TEST_KEY_ID)
    monkeypatch.setenv(HMAC_KEY_ENV, base64.b64encode(TEST_KEY).decode("ascii"))


def test_offline_clean_returns_zero(env_key, tmp_path, capsys):
    registry = tmp_path / "registry"
    registry.mkdir()
    (registry / "global.yaml").write_text(
        "schema_version: 1\nscope:\n  level: global\nrepositories: []\n",
        encoding="utf-8",
    )
    report = tmp_path / "report.json"
    report.write_text("[]", encoding="utf-8")
    argv = [
        "--registry", str(registry),
        "--repository-id", "42",
        "--repository-name", "synthetic-repo",
        "--environment", "staging",
        "--product-type", "service",
        "--product", "api",
        "--report", str(report),
    ]
    assert cli.offline_main(argv) == cli.EXIT_CLEAN
    doc = json.loads(capsys.readouterr().out)
    assert doc["status"] == "clean"
    assert doc["summary"]["active_count"] == 0
    assert doc["errors"] == []


_SUPPRESSION_YAML = (
    "schema_version: 1\n"
    "scope:\n"
    "  level: environment\n"
    "  environment: staging\n"
    "repositories:\n"
    "  - repository_id: 42\n"
    "    repository_name: synthetic-repo\n"
    "    exceptions:\n"
    "      - id: exc-1\n"
    "        rule_id: generic-api-key\n"
    "        file: src/config.py\n"
    f"        key_id: {TEST_KEY_ID}\n"
    f'        secret_hmac: "{DIGEST}"\n'
    "        reason: synthetic test exception\n"
    "        approved: true\n"
    "        jira_id: SYNTH-1\n"
    "        approved_by: synthetic-approver\n"
    f'        approved_at: "{APPROVED_AT}"\n'
    f'        expires_at: "{EXPIRES_AT}"\n'
)


def _fake_source() -> str:
    row = json.dumps([ACTIVE_ROW])
    return (
        f"#!{sys.executable}\n"
        "import os\n"
        "import sys\n"
        "if len(sys.argv) > 1 and sys.argv[1] == 'version':\n"
        "    print('8.30.1')\n"
        "    sys.exit(0)\n"
        "if os.path.exists('.fake-clean'):\n"
        "    print('[]')\n"
        "    sys.exit(0)\n"
        f"print({row!r})\n"
        "sys.stderr.write('12:00AM WRN leaks found: 1\\n')\n"
        "sys.exit(23)\n"
    )


@pytest.fixture
def checkout(tmp_path):
    path = tmp_path / "checkout"
    path.mkdir()
    return path


@pytest.fixture
def config_root(tmp_path):
    root = tmp_path / "configs"
    root.mkdir()
    for profile in ("default", "custom"):
        (root / f"gitleaks-{profile}.toml").write_text(
            "[extend]\nuseDefault = true\n", encoding="utf-8",
        )
    return root


@pytest.fixture
def fake_binary(tmp_path):
    path = tmp_path / "fake-gitleaks"
    path.write_text(_fake_source(), encoding="utf-8")
    path.chmod(0o755)
    return path


def _write_global_registry(root):
    root.mkdir(parents=True, exist_ok=True)
    (root / "global.yaml").write_text(GLOBAL_EMPTY, encoding="utf-8")
    return root


def _write_suppressing_registry(root):
    _write_global_registry(root)
    env_dir = root / "staging"
    env_dir.mkdir()
    (env_dir / "global-environment.yaml").write_text(
        _SUPPRESSION_YAML, encoding="utf-8",
    )
    return root


def _common_args(registry):
    return ["--registry", str(registry), *_context_args()]


def _context_args():
    return [
        "--repository-id", "42",
        "--repository-name", "synthetic-repo",
        "--environment", "staging",
        "--product-type", "service",
        "--product", "api",
    ]


def _live_args(binary, checkout, config_root):
    return [
        "--binary", str(binary),
        "--checkout", str(checkout),
        "--config-root", str(config_root),
        "--profile", "default",
    ]


def test_live_clean_returns_zero(
    env_key, fake_binary, checkout, config_root, tmp_path, capsys,
):
    registry = _write_global_registry(tmp_path / "registry")
    (checkout / ".fake-clean").touch()
    argv = _common_args(registry) + _live_args(
        fake_binary, checkout, config_root,
    )
    assert cli.live_main(argv) == cli.EXIT_CLEAN
    doc = json.loads(capsys.readouterr().out)
    assert doc["status"] == "clean"
    assert doc["summary"]["active_count"] == 0
    assert doc["errors"] == []


def test_live_active_returns_one(
    env_key, fake_binary, checkout, config_root, tmp_path, capsys,
):
    registry = _write_global_registry(tmp_path / "registry")
    argv = _common_args(registry) + _live_args(
        fake_binary, checkout, config_root,
    )
    assert cli.live_main(argv) == cli.EXIT_FINDINGS
    doc = json.loads(capsys.readouterr().out)
    assert doc["status"] == "findings"
    assert doc["active"] == [{"rule_id": RULE_ID, "file": FILE_PATH}]
    assert doc["suppressed"] == []
    assert doc["summary"]["total_findings"] == 1
    assert doc["summary"]["active_count"] == 1
    assert doc["summary"]["suppressed_count"] == 0


def test_live_suppressed_returns_zero(
    env_key, fake_binary, checkout, config_root, tmp_path, capsys,
):
    registry = _write_suppressing_registry(tmp_path / "registry")
    argv = _common_args(registry) + _live_args(
        fake_binary, checkout, config_root,
    )
    assert cli.live_main(argv) == cli.EXIT_CLEAN
    doc = json.loads(capsys.readouterr().out)
    assert doc["status"] == "clean"
    assert doc["active"] == []
    assert doc["summary"]["active_count"] == 0
    assert doc["summary"]["suppressed_count"] == 1
    assert doc["suppressed"][0]["exception_id"] == "exc-1"


def test_live_active_leaks_no_secret_or_key(
    env_key, fake_binary, checkout, config_root, tmp_path, capsys,
):
    registry = _write_global_registry(tmp_path / "registry")
    argv = _common_args(registry) + _live_args(
        fake_binary, checkout, config_root,
    )
    assert cli.live_main(argv) == cli.EXIT_FINDINGS
    captured = capsys.readouterr()
    key_variants = (
        base64.b64encode(TEST_KEY).decode("ascii"),
        base64.urlsafe_b64encode(TEST_KEY).decode("ascii"),
        TEST_KEY.hex(),
    )
    for material in (SECRET, *key_variants):
        assert material not in captured.out
        assert material not in captured.err


def test_offline_active_returns_one(env_key, tmp_path, capsys):
    registry = _write_global_registry(tmp_path / "registry")
    report = tmp_path / "report.json"
    report.write_text(json.dumps([ACTIVE_ROW]), encoding="utf-8")
    argv = _common_args(registry) + ["--report", str(report)]
    assert cli.offline_main(argv) == cli.EXIT_FINDINGS
    doc = json.loads(capsys.readouterr().out)
    assert doc["status"] == "findings"
    assert doc["active"] == [{"rule_id": RULE_ID, "file": FILE_PATH}]
    assert doc["summary"]["total_findings"] == 1
    assert doc["summary"]["active_count"] == 1
    assert doc["errors"] == []


def test_offline_suppressed_returns_zero(env_key, tmp_path, capsys):
    registry = _write_suppressing_registry(tmp_path / "registry")
    report = tmp_path / "report.json"
    report.write_text(json.dumps([ACTIVE_ROW]), encoding="utf-8")
    argv = _common_args(registry) + ["--report", str(report)]
    assert cli.offline_main(argv) == cli.EXIT_CLEAN
    doc = json.loads(capsys.readouterr().out)
    assert doc["status"] == "clean"
    assert doc["active"] == []
    assert doc["summary"]["active_count"] == 0
    assert doc["summary"]["suppressed_count"] == 1
    assert doc["suppressed"][0]["exception_id"] == "exc-1"


def test_offline_active_echoes_repository(env_key, tmp_path, capsys):
    registry = _write_global_registry(tmp_path / "registry")
    report = tmp_path / "report.json"
    report.write_text(json.dumps([ACTIVE_ROW]), encoding="utf-8")
    argv = _common_args(registry) + ["--report", str(report)]
    assert cli.offline_main(argv) == cli.EXIT_FINDINGS
    doc = json.loads(capsys.readouterr().out)
    assert doc["repository"]["id"] == 42


def test_success_repository_shape_is_id_only(env_key, tmp_path, capsys):
    registry = _write_global_registry(tmp_path / "registry")
    report = tmp_path / "report.json"
    report.write_text(json.dumps([ACTIVE_ROW]), encoding="utf-8")
    argv = _common_args(registry) + ["--report", str(report)]
    assert cli.offline_main(argv) == cli.EXIT_FINDINGS
    doc = json.loads(capsys.readouterr().out)
    assert doc["repository"] == {"id": 42}


def test_offline_active_leaks_no_secret_or_key(env_key, tmp_path, capsys):
    registry = _write_global_registry(tmp_path / "registry")
    report = tmp_path / "report.json"
    report.write_text(json.dumps([ACTIVE_ROW]), encoding="utf-8")
    argv = _common_args(registry) + ["--report", str(report)]
    assert cli.offline_main(argv) == cli.EXIT_FINDINGS
    captured = capsys.readouterr()
    key_variants = (
        base64.b64encode(TEST_KEY).decode("ascii"),
        base64.urlsafe_b64encode(TEST_KEY).decode("ascii"),
        TEST_KEY.hex(),
    )
    for material in (SECRET, *key_variants):
        assert material not in captured.out
        assert material not in captured.err


def test_missing_key_env_returns_two(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv(HMAC_KEY_ID_ENV, raising=False)
    monkeypatch.delenv(HMAC_KEY_ENV, raising=False)
    registry = _write_global_registry(tmp_path / "registry")
    report = tmp_path / "report.json"
    report.write_text("[]", encoding="utf-8")
    argv = _common_args(registry) + ["--report", str(report)]
    assert cli.offline_main(argv) == cli.EXIT_FAILURE
    doc = json.loads(capsys.readouterr().out)
    assert doc["status"] == "failed"
    assert doc["repository"] is None
    assert doc["errors"] == ["HMAC_KEY_INVALID"]
    assert doc["summary"]["total_findings"] is None


def test_failure_document_has_duration_seconds(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv(HMAC_KEY_ID_ENV, raising=False)
    monkeypatch.delenv(HMAC_KEY_ENV, raising=False)
    registry = _write_global_registry(tmp_path / "registry")
    report = tmp_path / "report.json"
    report.write_text("[]", encoding="utf-8")
    argv = _common_args(registry) + ["--report", str(report)]
    assert cli.offline_main(argv) == cli.EXIT_FAILURE
    doc = json.loads(capsys.readouterr().out)
    duration = doc["summary"]["duration_seconds"]
    assert isinstance(duration, (int, float))
    assert duration >= 0


def test_malformed_report_returns_two(env_key, tmp_path, capsys):
    registry = _write_global_registry(tmp_path / "registry")
    report = tmp_path / "report.json"
    report.write_text("{oops", encoding="utf-8")
    argv = _common_args(registry) + ["--report", str(report)]
    assert cli.offline_main(argv) == cli.EXIT_FAILURE
    doc = json.loads(capsys.readouterr().out)
    assert doc["status"] == "failed"
    assert doc["repository"] is None
    assert doc["errors"] == ["REPORT_INVALID"]


def test_summary_invalid_policy_count_is_zero(env_key, tmp_path, capsys):
    registry = _write_global_registry(tmp_path / "registry")
    report = tmp_path / "report.json"
    report.write_text("[]", encoding="utf-8")
    argv = _common_args(registry) + ["--report", str(report)]
    assert cli.offline_main(argv) == cli.EXIT_CLEAN
    doc = json.loads(capsys.readouterr().out)
    assert doc["summary"]["invalid_policy_count"] == 0


def test_offline_report_directory_returns_two(env_key, tmp_path, capsys):
    registry = _write_global_registry(tmp_path / "registry")
    report_dir = tmp_path / "report-dir"
    report_dir.mkdir()
    argv = _common_args(registry) + ["--report", str(report_dir)]
    assert cli.offline_main(argv) == cli.EXIT_FAILURE
    doc = json.loads(capsys.readouterr().out)
    assert doc["status"] == "failed"
    assert doc["errors"] == ["REPORT_INVALID"]


def test_offline_report_symlink_returns_two(env_key, tmp_path, capsys):
    registry = _write_global_registry(tmp_path / "registry")
    report = tmp_path / "report.json"
    report.write_text("[]", encoding="utf-8")
    link = tmp_path / "report-link.json"
    os.symlink(report, link)
    argv = _common_args(registry) + ["--report", str(link)]
    assert cli.offline_main(argv) == cli.EXIT_FAILURE
    doc = json.loads(capsys.readouterr().out)
    assert doc["status"] == "failed"
    assert doc["errors"] == ["REPORT_INVALID"]


def test_offline_invalid_environment_returns_two(env_key, tmp_path, capsys):
    registry = _write_global_registry(tmp_path / "registry")
    report = tmp_path / "report.json"
    report.write_text("[]", encoding="utf-8")
    argv = _common_args(registry) + ["--report", str(report)]
    argv[argv.index("--environment") + 1] = "Bad Slug!"
    assert cli.offline_main(argv) == cli.EXIT_FAILURE
    doc = json.loads(capsys.readouterr().out)
    assert doc["status"] == "failed"
    assert doc["errors"] == ["CONTEXT_INVALID"]


def test_live_invalid_profile_returns_two(tmp_path, capsys):
    registry = tmp_path / "registry"
    argv = (
        _common_args(registry)
        + [
            "--binary", str(tmp_path / "fake-gitleaks"),
            "--checkout", str(tmp_path / "checkout"),
            "--config-root", str(tmp_path / "configs"),
            "--profile", "bogus",
        ]
    )
    assert cli.live_main(argv) == cli.EXIT_FAILURE
    doc = json.loads(capsys.readouterr().out)
    assert doc["status"] == "failed"
    assert doc["errors"] == ["ARGUMENT_INVALID"]


def test_non_integer_repository_id_returns_two(tmp_path, capsys):
    registry = _write_global_registry(tmp_path / "registry")
    report = tmp_path / "report.json"
    report.write_text("[]", encoding="utf-8")
    argv = _common_args(registry) + ["--report", str(report)]
    argv[argv.index("--repository-id") + 1] = "not-an-int"
    assert cli.offline_main(argv) == cli.EXIT_FAILURE
    doc = json.loads(capsys.readouterr().out)
    assert doc["status"] == "failed"
    assert doc["errors"] == ["ARGUMENT_INVALID"]


@pytest.mark.parametrize(
    "value", ["٤٢", "+42", " 42", "042", "-1", "0", "9223372036854775808"]
)
def test_noncanonical_repository_id_returns_two(value, tmp_path, capsys):
    registry = _write_global_registry(tmp_path / "registry")
    report = tmp_path / "report.json"
    report.write_text("[]", encoding="utf-8")
    argv = _common_args(registry) + ["--report", str(report)]
    argv[argv.index("--repository-id") + 1] = value
    assert cli.offline_main(argv) == cli.EXIT_FAILURE
    doc = json.loads(capsys.readouterr().out)
    assert doc["status"] == "failed"
    assert doc["errors"] == ["ARGUMENT_INVALID"]


def test_missing_registry_returns_two(tmp_path, capsys):
    report = tmp_path / "report.json"
    report.write_text("[]", encoding="utf-8")
    argv = _common_args(tmp_path / "registry")[2:] + ["--report", str(report)]
    assert cli.offline_main(argv) == cli.EXIT_FAILURE
    doc = json.loads(capsys.readouterr().out)
    assert doc["status"] == "failed"
    assert doc["errors"] == ["ARGUMENT_INVALID"]


def _leak_temp_names():
    return {
        name for name in os.listdir(tempfile.gettempdir())
        if name.startswith(("gitleaks-scan-", "gitleaks-ignore-"))
    }


def test_live_run_leaves_no_temp_dirs(
    env_key, tmp_path, checkout, config_root, fake_binary, capsys
):
    registry = _write_global_registry(tmp_path / "registry")
    before = _leak_temp_names()
    argv = _common_args(registry) + _live_args(fake_binary, checkout, config_root)
    assert cli.live_main(argv) == cli.EXIT_FINDINGS
    capsys.readouterr()
    assert _leak_temp_names() == before


def _repo_root():
    return Path(__file__).resolve().parents[2]


def test_scan_help_subprocess_exits_zero(tmp_path):
    script = _repo_root() / "scripts" / "scan.py"
    completed = subprocess.run(
        [sys.executable, str(script), "--help"],
        capture_output=True, text=True, timeout=60,
    )
    assert completed.returncode == 0
    assert "--registry" in completed.stdout


def test_apply_exceptions_subprocess_offline_active(tmp_path):
    registry = _write_global_registry(tmp_path / "registry")
    report = tmp_path / "report.json"
    report.write_text(json.dumps([ACTIVE_ROW]), encoding="utf-8")
    env = {
        "PATH": os.defpath,
        HMAC_KEY_ENV: base64.b64encode(TEST_KEY).decode("ascii"),
        HMAC_KEY_ID_ENV: TEST_KEY_ID,
    }
    script = _repo_root() / "scripts" / "apply_exceptions.py"
    argv = [
        sys.executable, str(script),
        *_common_args(registry),
        "--report", str(report),
    ]
    completed = subprocess.run(
        argv, capture_output=True, text=True, timeout=60, env=env,
    )
    assert completed.returncode == 1
    doc = json.loads(completed.stdout)
    assert doc["status"] == "findings"
    assert doc["summary"]["active_count"] == 1
    assert SECRET not in completed.stdout
    assert SECRET not in completed.stderr


@pytest.fixture
def candidate_args(tmp_path, env_key):
    report = tmp_path / "report.json"
    report.write_text(json.dumps([
        dict(ACTIVE_ROW, Secret="other-synthetic-value", Match="private-context"),
        dict(ACTIVE_ROW, File="src/α  x: yes.py", Match="private-context"),
    ]), encoding="utf-8")
    return _context_args() + [
        "--report", str(report), "--index", "1",
        "--reason", "  synthetic: yes  ", "--jira-id", "TEST-1",
    ]


def test_candidate_round_trip_stays_active(candidate_args, tmp_path, capsys):
    script = _repo_root() / "scripts" / "create_candidate.py"
    result = subprocess.run(
        [sys.executable, str(script), *candidate_args],
        capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0
    assert not result.stderr
    for value in (SECRET, "other-synthetic-value", "private-context", os.environ[HMAC_KEY_ENV]):
        assert value not in result.stdout
    doc = yaml.safe_load(result.stdout)
    repo, = doc["repositories"]
    assert repo["repository_id"] == 42
    item, = repo["exceptions"]
    assert item["id"]
    assert item == {
        "id": item["id"], "rule_id": RULE_ID, "file": "src/α  x: yes.py",
        "secret_hmac": DIGEST, "key_id": TEST_KEY_ID, "approved": False,
        "reason": "  synthetic: yes  ", "jira_id": "TEST-1",
    }
    registry = _write_global_registry(tmp_path / "registry")
    product = registry / "staging" / "service" / "api"
    product.mkdir(parents=True)
    (product / "product.yaml").write_text(result.stdout, encoding="utf-8")
    argv = _common_args(registry) + ["--report", str(tmp_path / "report.json")]
    assert cli.offline_main(argv) == 1
    assert json.loads(capsys.readouterr().out)["summary"]["active_count"] == 2


def test_candidate_pipeline_reference(candidate_args, capsys):
    argv = candidate_args[:-2] + [
        "--pipeline-url", "https://example.invalid/42", "--exception-id", "example",
    ]
    assert cli.candidate_main(argv) == 0
    item = yaml.safe_load(capsys.readouterr().out)["repositories"][0]["exceptions"][0]
    assert item["pipeline_url"] == "https://example.invalid/42"
    assert item["id"] == "example"
    assert "jira_id" not in item


@pytest.mark.parametrize(("flag", "value"), [
    ("--index", "-1"), ("--index", "2"), ("--index", "01"),
    ("--repository-id", "042"), ("--reason", "   "), ("--jira-id", "bad"),
    ("--repository-name", "prefix-other-synthetic-value"),
    ("--product", "other-synthetic-value"), ("--reason", "prefix-" + SECRET),
    ("--reason", base64.b64encode(TEST_KEY).decode("ascii")),
])
def test_candidate_rejects_invalid_or_sensitive_fields(candidate_args, capsys, flag, value):
    candidate_args[candidate_args.index(flag) + 1] = value
    assert cli.candidate_main(candidate_args) == 2
    out, err = capsys.readouterr()
    assert not err
    for sensitive in (SECRET, "other-synthetic-value", os.environ[HMAC_KEY_ENV]):
        assert sensitive not in out
    assert json.loads(out)["status"] == "failed"


def test_candidate_requires_reference(candidate_args, capsys):
    assert cli.candidate_main(candidate_args[:-2]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "failed"


def test_offline_protects_repository_id(env_key, tmp_path, capsys):
    registry = _write_global_registry(tmp_path / "registry")
    report = tmp_path / "report.json"
    report.write_text(json.dumps([dict(ACTIVE_ROW, Secret="42")]), encoding="utf-8")
    assert cli.offline_main(_common_args(registry) + ["--report", str(report)]) == 2
    doc = json.loads(capsys.readouterr().out)
    assert doc["repository"] is None
    assert doc["summary"]["invalid_policy_count"] is None


@pytest.mark.parametrize("url", [
    "relative/path", "file:///path", "https://", "https://host:invalid/path",
    "https://host:99999", "https://user@example.invalid/path", "https://a b/",
    "https://host/%xx", "https://[invalid", "https://host\\path",
])
def test_candidate_refuses_invalid_pipeline_url(candidate_args, url, capsys):
    assert cli.candidate_main(candidate_args[:-2] + ["--pipeline-url", url]) == 2
    assert json.loads(capsys.readouterr().out)["errors"] == ["REGISTRY_INVALID"]


@pytest.mark.parametrize("field", ["File", "RuleID", "Secret"])
def test_rejects_surrogates_in_unselected_finding(candidate_args, field, capsys):
    path = Path(candidate_args[candidate_args.index("--report") + 1])
    data = json.loads(path.read_text())
    data[0][field] = "\ud800"
    path.write_text(json.dumps(data))
    assert cli.candidate_main(candidate_args) == 2
    assert json.loads(capsys.readouterr().out)["errors"] == ["REPORT_INVALID"]


@pytest.mark.parametrize("original,replacement", [
    ("synthetic-approver", '"  "'),
    (APPROVED_AT, APPROVED_AT[:-1] + ".0000009Z"),
    (EXPIRES_AT, EXPIRES_AT[:-1] + ".1234567Z"),
])
def test_invalid_approvals_fail_closed(tmp_path, env_key, capsys, original, replacement):
    root = _write_suppressing_registry(tmp_path / "registry")
    (root / "staging/global-environment.yaml").write_text(
        _SUPPRESSION_YAML.replace(original, replacement)
    )
    path = tmp_path / "report.json"
    path.write_text(json.dumps([ACTIVE_ROW]))
    assert cli.offline_main(_common_args(root) + ["--report", str(path)]) == 2
    assert json.loads(capsys.readouterr().out)["errors"] == ["REGISTRY_INVALID"]


@pytest.mark.parametrize("prefix", ["", "/"])
def test_live_rejects_checkout_registry(prefix, env_key, checkout, config_root, fake_binary, capsys):
    registry = _write_suppressing_registry(checkout / "registry")
    args = _common_args(prefix + str(registry)) + _live_args(fake_binary, checkout, config_root)
    assert cli.live_main(args) == 2
    assert json.loads(capsys.readouterr().out)["errors"] == ["SCANNER_INVALID"]


def test_live_ignores_checkout_approval_and_context(
    tmp_path, env_key, checkout, config_root, fake_binary, capsys,
):
    _write_suppressing_registry(checkout)
    (checkout / ".env").write_text("CI_PROJECT_ID=99\n")
    registry = _write_global_registry(tmp_path / "registry")
    args = _common_args(registry) + _live_args(fake_binary, checkout, config_root)
    assert cli.live_main(args) == 1
    doc = json.loads(capsys.readouterr().out)
    assert doc["repository"] == {"id": 42}
    assert not doc["suppressed"]


@pytest.mark.parametrize("mode", ["active", "suppressed", "malformed", "metadata", "key"])
def test_offline_disclosure_matrix(mode, env_key, tmp_path, capsys, caplog):
    writer = _write_suppressing_registry if mode == "suppressed" else _write_global_registry
    root = writer(tmp_path / "registry")
    report = tmp_path / "report.json"
    row = dict(ACTIVE_ROW, Match="private-match", Commit="private-commit",
               Fingerprint="private-fingerprint", Context="private-context")
    if mode == "metadata":
        row["File"] += SECRET
    if mode == "key":
        row["RuleID"] += os.environ[HMAC_KEY_ENV]
    report.write_text(json.dumps([row]) + ("!" if mode == "malformed" else ""))
    args = _common_args(root) + ["--report", str(report)]
    assert cli.offline_main(args) == {"active": 1, "suppressed": 0}.get(mode, 2)
    out, err = capsys.readouterr()
    assert not err
    for marker in (SECRET, "private-", os.environ[HMAC_KEY_ENV], TEST_KEY.hex()):
        assert marker not in out + err + caplog.text


@pytest.mark.parametrize("rotation", ["id", "material"])
def test_rotated_key_cannot_reuse_approval(rotation, env_key, tmp_path, capsys, monkeypatch):
    root = _write_suppressing_registry(tmp_path / "registry")
    if rotation == "id":
        monkeypatch.setenv(HMAC_KEY_ID_ENV, "replacement")
    else:
        monkeypatch.setenv(HMAC_KEY_ENV, base64.b64encode(TEST_KEY[::-1]).decode())
    report = tmp_path / "report.json"
    report.write_text(json.dumps([ACTIVE_ROW]))
    assert cli.offline_main(_common_args(root) + ["--report", str(report)]) == 1
    assert not json.loads(capsys.readouterr().out)["suppressed"]


def test_deterministic_decisions_ignore_unrelated_scope(tmp_path, capsys, env_key):
    root = _write_suppressing_registry(tmp_path / "registry")
    (root / "other").mkdir()
    (root / "other/global-environment.yaml").write_text("invalid: [")
    rows = [ACTIVE_ROW, dict(ACTIVE_ROW, File="z"), ACTIVE_ROW, dict(ACTIVE_ROW, File="a")]
    report = tmp_path / "report.json"
    decisions = []
    for data in [rows, rows[::-1]]:
        report.write_text(json.dumps(data))
        assert cli.offline_main(_common_args(root) + ["--report", str(report)]) == 1
        doc = json.loads(capsys.readouterr().out)
        del doc["summary"]["duration_seconds"]
        decisions.append(doc)
    assert decisions[0] == decisions[1]
    assert len(decisions[0]["suppressed"]) == 2
    assert [row["file"] for row in decisions[0]["active"]] == ["a", "z"]


def test_live_private_diagnostics_never_forwarded(
    tmp_path, env_key, checkout, config_root, fake_binary, capsys, caplog,
):
    fake_binary.write_text(_fake_source().replace("leaks found: 1", SECRET))
    registry = _write_global_registry(tmp_path / "registry")
    args = _common_args(registry) + _live_args(fake_binary, checkout, config_root)
    assert cli.live_main(args) == 2
    out, err = capsys.readouterr()
    assert not err
    assert SECRET not in out + err + caplog.text
    assert json.loads(out)["errors"] == ["SCANNER_INVALID"]
