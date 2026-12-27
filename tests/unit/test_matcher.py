from datetime import datetime, timedelta, timezone

import pytest

from gitleaks_exceptions import (
    HMACKey,
    MatchError,
    PathError,
    compute_digest,
)
from gitleaks_exceptions import matcher as matcher_module
from gitleaks_exceptions.matcher import Finding, MatchResult, match_finding
from gitleaks_exceptions.policy import ExceptionRecord, PolicyScope
from gitleaks_exceptions.scope import ScopeLevel, ScanContext

KEY = HMACKey(key_id="synthetic-key-1", key_bytes=bytes(range(32)))
SECRET = "-".join(("synthetic", "exception", "secret", "v1"))
DIGEST = compute_digest(KEY, SECRET)
FINDING = Finding(rule_id="generic-api-key", file="src/config.py", secret=SECRET)
CONTEXT = ScanContext(
    repository_id=42,
    repository_name="synthetic-repo",
    environment="dev",
    product_type="saas",
    product="checkout",
)
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
EXPIRED_DIGEST = "hmac-sha256:" + "ab" * 32


def make_record(
    id="exc-1",
    scope=None,
    repository_id=42,
    rule_id="generic-api-key",
    file="src/config.py",
    key_id="synthetic-key-1",
    secret_hmac=None,
    approved=True,
    approved_at=None,
    expires_at=None,
):
    if scope is None:
        scope = PolicyScope(level=ScopeLevel.GLOBAL)
    if secret_hmac is None:
        secret_hmac = DIGEST
    if approved_at is None:
        approved_at = NOW - timedelta(hours=1)
    if expires_at is None:
        expires_at = NOW + timedelta(hours=1)
    return ExceptionRecord(
        scope=scope,
        repository_id=repository_id,
        id=id,
        rule_id=rule_id,
        file=file,
        key_id=key_id,
        secret_hmac=secret_hmac,
        reason="synthetic test exception",
        approved=approved,
        jira_id="SYNTH-1",
        approved_by="synthetic-reviewer",
        approved_at=approved_at,
        expires_at=expires_at,
    )


def test_compute_digest_matches_synthetic_kat():
    assert DIGEST == (
        "hmac-sha256:193b6d5819e7e3f871dbb2984c5de26e09fbfed2916eafeed9876a7288e11a7f"
    )


def test_match_finding_matches_valid_record():
    record = make_record()
    result = match_finding(FINDING, CONTEXT, KEY, [record], now=NOW)
    assert isinstance(result, MatchResult)
    assert result.matched is record
    assert result.expired_matches == 0


def test_file_mismatch_does_not_match():
    record = make_record(file="src/other.py")
    result = match_finding(FINDING, CONTEXT, KEY, [record], now=NOW)
    assert result.matched is None


def test_rule_mismatch_does_not_match():
    record = make_record(rule_id="other-rule")
    result = match_finding(FINDING, CONTEXT, KEY, [record], now=NOW)
    assert result.matched is None


def test_other_repository_records_are_ignored():
    record = make_record(repository_id=99)
    result = match_finding(FINDING, CONTEXT, KEY, [record], now=NOW)
    assert result.matched is None


def test_records_with_other_key_id_are_ignored():
    record = make_record(key_id="synthetic-key-2")
    result = match_finding(FINDING, CONTEXT, KEY, [record], now=NOW)
    assert result.matched is None


def test_wrong_digest_does_not_match():
    record = make_record(secret_hmac=EXPIRED_DIGEST)
    result = match_finding(FINDING, CONTEXT, KEY, [record], now=NOW)
    assert result.matched is None


def test_unapproved_records_never_match():
    record = make_record(approved=False)
    result = match_finding(FINDING, CONTEXT, KEY, [record], now=NOW)
    assert result.matched is None
    assert result.expired_matches == 0


def test_approved_at_boundary_is_inclusive():
    record = make_record(approved_at=NOW, expires_at=NOW + timedelta(hours=1))
    result = match_finding(FINDING, CONTEXT, KEY, [record], now=NOW)
    assert result.matched is record


def test_expires_at_boundary_is_counted_as_expired():
    record = make_record(expires_at=NOW)
    result = match_finding(FINDING, CONTEXT, KEY, [record], now=NOW)
    assert result.matched is None
    assert result.expired_matches == 1


def test_future_records_do_not_match():
    record = make_record(
        approved_at=NOW + timedelta(minutes=1),
        expires_at=NOW + timedelta(hours=2),
    )
    result = match_finding(FINDING, CONTEXT, KEY, [record], now=NOW)
    assert result.matched is None
    assert result.expired_matches == 0


def test_scope_mismatch_is_ignored():
    record = make_record(
        scope=PolicyScope(level=ScopeLevel.ENVIRONMENT, environment="prod")
    )
    result = match_finding(FINDING, CONTEXT, KEY, [record], now=NOW)
    assert result.matched is None


def test_ambiguous_scope_matches_fail_closed():
    global_record = make_record(id="exc-global")
    product_record = make_record(
        id="exc-product",
        scope=PolicyScope(
            level=ScopeLevel.PRODUCT,
            environment="dev",
            product_type="saas",
            product="checkout",
        ),
    )
    for records in ([global_record, product_record], [product_record, global_record]):
        with pytest.raises(MatchError) as excinfo:
            match_finding(FINDING, CONTEXT, KEY, records, now=NOW)
        assert excinfo.value.code == "MATCH_INVALID"
        assert "ambiguous approved exceptions" in str(excinfo.value)


def test_duplicate_identity_records_fail_closed():
    first = make_record(id="exc-first")
    second = make_record(id="exc-second")
    with pytest.raises(MatchError) as excinfo:
        match_finding(FINDING, CONTEXT, KEY, [first, second], now=NOW)
    assert excinfo.value.code == "MATCH_INVALID"
    assert "ambiguous approved exceptions" in str(excinfo.value)


def test_expired_matches_are_counted_separately():
    valid = make_record(id="exc-valid")
    expired = make_record(id="exc-expired", expires_at=NOW - timedelta(seconds=1))
    result = match_finding(FINDING, CONTEXT, KEY, [valid, expired], now=NOW)
    assert result.matched is valid
    assert result.expired_matches == 1


def test_digest_is_computed_once(monkeypatch):
    calls = []
    original = matcher_module.compute_digest

    def counting_digest(key, secret):
        calls.append(secret)
        return original(key, secret)

    monkeypatch.setattr(matcher_module, "compute_digest", counting_digest)
    records = [
        make_record(id="exc-1"),
        make_record(id="exc-2", rule_id="other-rule"),
        make_record(id="exc-3", file="docs/notes.md"),
    ]
    result = match_finding(FINDING, CONTEXT, KEY, records, now=NOW)
    assert result.matched is records[0]
    assert calls == [SECRET]


def test_naive_now_is_rejected():
    with pytest.raises(MatchError) as excinfo:
        match_finding(FINDING, CONTEXT, KEY, [], now=NOW.replace(tzinfo=None))
    assert excinfo.value.code == "MATCH_INVALID"
    assert "now: expected a timezone-aware datetime instance" in str(excinfo.value)


def test_non_datetime_now_is_rejected():
    with pytest.raises(MatchError):
        match_finding(FINDING, CONTEXT, KEY, [], now="2026-01-01T00:00:00Z")


def test_default_now_is_used_when_omitted():
    record = make_record(
        approved_at=datetime(2020, 1, 1, tzinfo=timezone.utc),
        expires_at=datetime(2030, 1, 1, tzinfo=timezone.utc),
    )
    result = match_finding(FINDING, CONTEXT, KEY, [record])
    assert result.matched is record


def test_approved_record_requires_window():
    record = ExceptionRecord(
        scope=PolicyScope(level=ScopeLevel.GLOBAL),
        repository_id=42,
        id="exc-1",
        rule_id="generic-api-key",
        file="src/config.py",
        key_id="synthetic-key-1",
        secret_hmac=DIGEST,
        reason="synthetic test exception",
        approved=True,
        jira_id="SYNTH-1",
        approved_by="synthetic-reviewer",
        approved_at=None,
        expires_at=None,
    )
    with pytest.raises(MatchError) as excinfo:
        match_finding(FINDING, CONTEXT, KEY, [record], now=NOW)
    assert "requires an approval window" in str(excinfo.value)


def test_naive_window_is_rejected():
    record = make_record(approved_at=NOW.replace(tzinfo=None))
    with pytest.raises(MatchError) as excinfo:
        match_finding(FINDING, CONTEXT, KEY, [record], now=NOW)
    assert "must be timezone-aware" in str(excinfo.value)


def test_finding_repr_hides_secret():
    text = repr(FINDING)
    assert SECRET not in text
    assert "generic-api-key" in text
    assert "src/config.py" in text


@pytest.mark.parametrize(
    "rule_id, secret",
    [
        ("", SECRET),
        (None, SECRET),
        (7, SECRET),
        ("generic-api-key", ""),
        ("generic-api-key", None),
    ],
)
def test_finding_rejects_invalid_rule_and_secret(rule_id, secret):
    with pytest.raises(MatchError) as excinfo:
        Finding(rule_id=rule_id, file="src/config.py", secret=secret)
    assert excinfo.value.code == "MATCH_INVALID"


@pytest.mark.parametrize(
    "file",
    ["/etc/passwd", "src//config.py", "..", "a/../b", "", 7],
)
def test_finding_rejects_invalid_paths(file):
    with pytest.raises(PathError) as excinfo:
        Finding(rule_id="generic-api-key", file=file, secret=SECRET)
    assert excinfo.value.code == "PATH_INVALID"
