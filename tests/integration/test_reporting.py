import base64
import json
from datetime import datetime, timedelta, timezone

import pytest

from gitleaks_exceptions import HMACKey, MatchError, compute_digest
from gitleaks_exceptions.matcher import Finding
from gitleaks_exceptions.policy import ExceptionRecord, PolicyScope
from gitleaks_exceptions.reporting import (
    ActiveFinding,
    Disposition,
    ReportDecision,
    ReportError,
    ScanSummary,
    build_decision,
    failed_decision,
    parse_report,
)
from gitleaks_exceptions.scope import ScopeLevel, ScanContext

KEY = HMACKey(key_id="synthetic-key-1", key_bytes=bytes(range(32)))
SECRET = "-".join(("synthetic", "exception", "secret", "v1"))
DIGEST = compute_digest(KEY, SECRET)
SECOND_SECRET = "second-synthetic-exception-value"
DIGEST_SECOND = compute_digest(KEY, SECOND_SECRET)
CONTEXT = ScanContext(
    repository_id=42,
    repository_name="synthetic-repo",
    environment="dev",
    product_type="saas",
    product="checkout",
)
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
REASON = "synthetic test exception"
APPROVER = "synthetic-reviewer"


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
    reason=REASON,
    approved_by=APPROVER,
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
        reason=reason,
        approved=approved,
        approved_by=approved_by,
        approved_at=approved_at,
        expires_at=expires_at,
    )


def row(rule_id="generic-api-key", file="src/config.py", secret=SECRET):
    return {
        "RuleID": rule_id,
        "File": file,
        "Secret": secret,
    }


def dump_row(rule_id="generic-api-key", file="src/config.py", secret=SECRET):
    return json.dumps([row(rule_id=rule_id, file=file, secret=secret)]).encode("utf-8")


def test_report_error_code():
    assert ReportError.code == "REPORT_INVALID"


def test_parse_report_returns_findings_in_order():
    assert parse_report(dump_row()) == [
        Finding(rule_id="generic-api-key", file="src/config.py", secret=SECRET)
    ]


def test_parse_report_ignores_extra_upstream_fields():
    item = dict(row(), Description="synthetic", Commit="0" * 40, Fingerprint="synthetic-fingerprint")
    assert parse_report(json.dumps([item]).encode()) == [
        Finding(rule_id="generic-api-key", file="src/config.py", secret=SECRET)
    ]


def test_parse_report_preserves_duplicate_rows():
    one = dump_row()
    raw = b"[" + one[1:-1] + b"," + one[1:-1] + b"]"
    findings = parse_report(raw, expected_count=2)
    assert len(findings) == 2
    assert findings[0] == findings[1]


def test_parse_report_accepts_expected_count():
    assert len(parse_report(b"[]", expected_count=0)) == 0
    assert len(parse_report(dump_row(), expected_count=1)) == 1


def test_parse_report_rejects_count_mismatch():
    with pytest.raises(ReportError, match="report: finding count mismatch"):
        parse_report(dump_row(), expected_count=2)
    with pytest.raises(ReportError, match="report: finding count mismatch"):
        parse_report(dump_row(), expected_count=0)


def test_parse_report_rejects_non_bytes():
    with pytest.raises(ReportError, match="report: expected bytes"):
        parse_report("[]")
    with pytest.raises(ReportError, match="report: expected bytes"):
        parse_report(None)


def test_parse_report_rejects_invalid_utf8():
    with pytest.raises(ReportError, match="report: invalid UTF-8"):
        parse_report(b'["\xff"]')


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"[",
        b"{",
        b"[1,]",
        b"[" * 50000 + b"]" * 50000,
    ],
)
def test_parse_report_rejects_malformed_json(raw):
    with pytest.raises(ReportError, match="report: malformed JSON"):
        parse_report(raw)


def test_parse_report_rejects_duplicate_object_keys():
    raw = (
        b'[{"RuleID": "a", "RuleID": "b", "File": "f.py",'
        b' "Secret": "s"}]'
    )
    with pytest.raises(ReportError, match="report: duplicate object key"):
        parse_report(raw)


@pytest.mark.parametrize("raw", [b"[NaN]", b"[Infinity]", b"[-Infinity]"])
def test_parse_report_rejects_json_constants(raw):
    with pytest.raises(ReportError, match="report: invalid JSON constant"):
        parse_report(raw)


@pytest.mark.parametrize("raw", [b"{}", b'"x"', b"123", b"null", b"true"])
def test_parse_report_rejects_non_array_root(raw):
    with pytest.raises(ReportError, match="report: expected a JSON array"):
        parse_report(raw)


@pytest.mark.parametrize("raw", [b"[1]", b'["x"]', b"[null]", b"[true]"])
def test_parse_report_rejects_non_object_row(raw):
    with pytest.raises(ReportError, match="report: row is not an object"):
        parse_report(raw)


@pytest.mark.parametrize(
    "raw",
    [
        b'[{"File": "f.py", "Secret": "s"}]',
        b'[{"RuleID": "", "File": "f.py", "Secret": "s"}]',
        b'[{"RuleID": 7, "File": "f.py", "Secret": "s"}]',
        b'[{"RuleID": null, "File": "f.py", "Secret": "s"}]',
    ],
)
def test_parse_report_rejects_invalid_rule(raw):
    with pytest.raises(ReportError, match="report: row rule is invalid"):
        parse_report(raw)


@pytest.mark.parametrize(
    "raw",
    [
        b'[{"RuleID": "r", "Secret": "s"}]',
        b'[{"RuleID": "r", "File": "", "Secret": "s"}]',
        b'[{"RuleID": "r", "File": 7, "Secret": "s"}]',
        b'[{"RuleID": "r", "File": "/abs.py", "Secret": "s"}]',
        b'[{"RuleID": "r", "File": "../a.py", "Secret": "s"}]',
        b'[{"RuleID": "r", "File": "a//b.py", "Secret": "s"}]',
        b'[{"RuleID": "r", "File": "a\\b.py", "Secret": "s"}]',
    ],
)
def test_parse_report_rejects_invalid_file(raw):
    with pytest.raises(ReportError, match="report: row file is invalid"):
        parse_report(raw)


@pytest.mark.parametrize(
    "raw",
    [
        b'[{"RuleID": "r", "File": "f.py"}]',
        b'[{"RuleID": "r", "File": "f.py", "Secret": ""}]',
        b'[{"RuleID": "r", "File": "f.py", "Secret": 7}]',
        b'[{"RuleID": "r", "File": "f.py", "Secret": null}]',
    ],
)
def test_parse_report_rejects_invalid_secret(raw):
    with pytest.raises(ReportError, match="report: row secret is invalid"):
        parse_report(raw)


def test_build_decision_splits_active_and_suppressed():
    matched = Finding(
        rule_id="generic-api-key",
        file="src/config.py",
        secret=SECRET,
    )
    unmatched = Finding(
        rule_id="other-rule",
        file="other.py",
        secret="unrelated-secret-value",
    )
    decision = build_decision(
        [matched, unmatched], CONTEXT, KEY, [make_record()], now=NOW
    )
    assert decision.suppressed == (
        Disposition(
            exception_id="exc-1",
            repository_id=42,
            rule_id="generic-api-key",
            file="src/config.py",
            scope_level="global",
            reason=REASON,
            approved_by=APPROVER,
            approved_at=(NOW - timedelta(hours=1)).isoformat(),
            expires_at=(NOW + timedelta(hours=1)).isoformat(),
            environment=None,
            product_type=None,
            product=None,
        ),
    )
    assert decision.active == (ActiveFinding(rule_id="other-rule", file="other.py"),)
    assert decision.summary == ScanSummary(2, 1, 1, 0)
    assert decision.errors == ()


def test_build_decision_orders_deterministically():
    first = [
        Finding(rule_id="z-rule", file="c.py", secret="secret-c"),
        Finding(rule_id="a-rule", file="a.py", secret="secret-a"),
        Finding(rule_id="m-rule", file="b.py", secret="secret-b"),
    ]
    second = [
        Finding(rule_id="m-rule", file="b.py", secret="secret-b"),
        Finding(rule_id="z-rule", file="c.py", secret="secret-c"),
        Finding(rule_id="a-rule", file="a.py", secret="secret-a"),
    ]
    left = build_decision(first, CONTEXT, KEY, [], now=NOW)
    right = build_decision(second, CONTEXT, KEY, [], now=NOW)
    assert left == right
    assert left.active == (
        ActiveFinding(rule_id="a-rule", file="a.py"),
        ActiveFinding(rule_id="m-rule", file="b.py"),
        ActiveFinding(rule_id="z-rule", file="c.py"),
    )


def test_build_decision_suppresses_two_distinct_records():
    first = Finding(rule_id="rule-one", file="a.py", secret=SECRET)
    second = Finding(rule_id="rule-two", file="b.py", secret=SECOND_SECRET)
    records = [
        make_record(id="exc-one", rule_id="rule-one", file="a.py"),
        make_record(
            id="exc-two",
            rule_id="rule-two",
            file="b.py",
            secret_hmac=DIGEST_SECOND,
        ),
    ]
    decision = build_decision([first, second], CONTEXT, KEY, records, now=NOW)
    assert decision.active == ()
    assert tuple(item.exception_id for item in decision.suppressed) == (
        "exc-one",
        "exc-two",
    )
    assert decision.summary == ScanSummary(2, 0, 2, 0)


def test_build_decision_counts_expired_policy_once_per_record():
    record = make_record(
        approved_at=NOW - timedelta(days=2),
        expires_at=NOW - timedelta(days=1),
    )
    finding = Finding(
        rule_id="generic-api-key",
        file="src/config.py",
        secret=SECRET,
    )
    decision = build_decision(
        [finding, Finding(rule_id=finding.rule_id, file=finding.file, secret=finding.secret)],
        CONTEXT,
        KEY,
        [record],
        now=NOW,
    )
    assert decision.active == (
        ActiveFinding(rule_id="generic-api-key", file="src/config.py"),
    ) * 2
    assert decision.suppressed == ()
    assert decision.summary == ScanSummary(2, 2, 0, 1)


def test_build_decision_ignores_not_yet_effective_record():
    record = make_record(
        approved_at=NOW + timedelta(hours=1),
        expires_at=NOW + timedelta(hours=2),
    )
    finding = Finding(
        rule_id="generic-api-key",
        file="src/config.py",
        secret=SECRET,
    )
    decision = build_decision([finding], CONTEXT, KEY, [record], now=NOW)
    assert decision.active == (ActiveFinding(rule_id="generic-api-key", file="src/config.py"),)
    assert decision.suppressed == ()
    assert decision.summary == ScanSummary(1, 1, 0, 0)


def test_build_decision_ignores_unapproved_record():
    record = make_record(approved=False)
    finding = Finding(
        rule_id="generic-api-key",
        file="src/config.py",
        secret=SECRET,
    )
    decision = build_decision([finding], CONTEXT, KEY, [record], now=NOW)
    assert decision.active == (ActiveFinding(rule_id="generic-api-key", file="src/config.py"),)
    assert decision.suppressed == ()
    assert decision.summary == ScanSummary(1, 1, 0, 0)


def test_build_decision_ignores_other_repository_record():
    record = make_record(repository_id=99)
    finding = Finding(
        rule_id="generic-api-key",
        file="src/config.py",
        secret=SECRET,
    )
    decision = build_decision([finding], CONTEXT, KEY, [record], now=NOW)
    assert decision.summary == ScanSummary(1, 1, 0, 0)


def test_build_decision_ignores_other_key_record():
    record = make_record(key_id="other-key")
    finding = Finding(
        rule_id="generic-api-key",
        file="src/config.py",
        secret=SECRET,
    )
    decision = build_decision([finding], CONTEXT, KEY, [record], now=NOW)
    assert decision.summary == ScanSummary(1, 1, 0, 0)


def test_build_decision_scope_components_for_product_level():
    record = make_record(
        scope=PolicyScope(
            level=ScopeLevel.PRODUCT,
            environment="dev",
            product_type="saas",
            product="checkout",
        )
    )
    finding = Finding(
        rule_id="generic-api-key",
        file="src/config.py",
        secret=SECRET,
    )
    decision = build_decision([finding], CONTEXT, KEY, [record], now=NOW)
    assert decision.suppressed == (
        Disposition(
            exception_id="exc-1",
            repository_id=42,
            rule_id="generic-api-key",
            file="src/config.py",
            scope_level="product",
            reason=REASON,
            approved_by=APPROVER,
            approved_at=(NOW - timedelta(hours=1)).isoformat(),
            expires_at=(NOW + timedelta(hours=1)).isoformat(),
            environment="dev",
            product_type="saas",
            product="checkout",
        ),
    )


def test_build_decision_scope_components_for_environment_and_product_type():
    record = make_record(
        scope=PolicyScope(
            level=ScopeLevel.PRODUCT_TYPE,
            environment="dev",
            product_type="saas",
        )
    )
    finding = Finding(
        rule_id="generic-api-key",
        file="src/config.py",
        secret=SECRET,
    )
    decision = build_decision([finding], CONTEXT, KEY, [record], now=NOW)
    item = decision.suppressed[0]
    assert item.scope_level == "product_type"
    assert item.environment == "dev"
    assert item.product_type == "saas"
    assert item.product is None


def test_build_decision_scope_mismatch_does_not_suppress():
    record = make_record(
        scope=PolicyScope(level=ScopeLevel.ENVIRONMENT, environment="prod")
    )
    finding = Finding(
        rule_id="generic-api-key",
        file="src/config.py",
        secret=SECRET,
    )
    decision = build_decision([finding], CONTEXT, KEY, [record], now=NOW)
    assert decision.active == (ActiveFinding(rule_id="generic-api-key", file="src/config.py"),)
    assert decision.suppressed == ()
    assert decision.summary == ScanSummary(1, 1, 0, 0)


@pytest.mark.parametrize("now", [datetime(2026, 1, 1), "2026-01-01"])
def test_build_decision_rejects_naive_now(now):
    with pytest.raises(
        MatchError, match="now: expected a timezone-aware datetime instance"
    ):
        build_decision([], CONTEXT, KEY, [], now=now)


def test_build_decision_rejects_naive_record_window():
    record = make_record(
        approved_at=datetime(2025, 12, 31, 23, 0, 0),
        expires_at=NOW + timedelta(hours=1),
    )
    with pytest.raises(
        MatchError, match="exception exc-1: approval window must be timezone-aware"
    ):
        build_decision([], CONTEXT, KEY, [record], now=NOW)


def test_build_decision_rejects_naive_window_without_findings():
    record = make_record(
        approved_at=NOW - timedelta(hours=2),
        expires_at=datetime(2026, 1, 1, 2, 0, 0),
    )
    with pytest.raises(
        MatchError, match="exception exc-1: approval window must be timezone-aware"
    ):
        build_decision([], CONTEXT, KEY, [record], now=NOW)


def test_build_decision_requires_approval_window_for_expired_count():
    record = ExceptionRecord(
        scope=PolicyScope(level=ScopeLevel.GLOBAL),
        repository_id=42,
        id="exc-1",
        rule_id="generic-api-key",
        file="src/config.py",
        key_id="synthetic-key-1",
        secret_hmac=DIGEST,
        reason=REASON,
        approved=True,
        approved_by=APPROVER,
        approved_at=None,
        expires_at=None,
    )
    with pytest.raises(
        MatchError, match="exception exc-1: approved record requires an approval window"
    ):
        build_decision([], CONTEXT, KEY, [record], now=NOW)


def test_build_decision_rejects_missing_approval_metadata():
    record = make_record(approved_by=None)
    finding = Finding(
        rule_id="generic-api-key",
        file="src/config.py",
        secret=SECRET,
    )
    with pytest.raises(ReportError, match="report: missing approval metadata"):
        build_decision([finding], CONTEXT, KEY, [record], now=NOW)


def test_build_decision_fails_safe_on_secret_in_metadata():
    record = make_record(reason=f"see {SECRET} for details")
    finding = Finding(
        rule_id="generic-api-key",
        file="src/config.py",
        secret=SECRET,
    )
    with pytest.raises(ReportError, match="report: metadata embeds an observed secret"):
        build_decision([finding], CONTEXT, KEY, [record], now=NOW)


def test_build_decision_fails_safe_on_key_material_in_metadata():
    record = make_record(reason=f"key {KEY.key_bytes.hex()}")
    finding = Finding(
        rule_id="generic-api-key",
        file="src/config.py",
        secret=SECRET,
    )
    with pytest.raises(ReportError, match="report: metadata embeds key material"):
        build_decision([finding], CONTEXT, KEY, [record], now=NOW)


def test_build_decision_fails_safe_on_secret_in_active_file():
    finding = Finding(
        rule_id="generic-api-key",
        file=f"leaks/{SECRET}.txt",
        secret=SECRET,
    )
    with pytest.raises(ReportError, match="report: metadata embeds an observed secret"):
        build_decision([finding], CONTEXT, KEY, [], now=NOW)


def test_build_decision_never_repr_secrets_or_key_material():
    finding = Finding(
        rule_id="generic-api-key",
        file="src/config.py",
        secret=SECRET,
    )
    decision = build_decision([finding], CONTEXT, KEY, [], now=NOW)
    materials = (
        SECRET,
        KEY.key_bytes.hex(),
        base64.b64encode(KEY.key_bytes).decode(),
    )
    for value in (repr(finding), repr(decision)):
        for material in materials:
            assert material not in value


def test_build_decision_empty_inputs():
    decision = build_decision([], CONTEXT, KEY, [], now=NOW)
    assert decision == ReportDecision(
        active=(),
        suppressed=(),
        summary=ScanSummary(0, 0, 0, 0),
        errors=(),
    )


def test_build_decision_is_independent_of_clock_position_within_window():
    finding = Finding(
        rule_id="generic-api-key",
        file="src/config.py",
        secret=SECRET,
    )
    left = build_decision([finding], CONTEXT, KEY, [make_record()], now=NOW)
    right = build_decision(
        [finding], CONTEXT, KEY, [make_record()], now=NOW + timedelta(minutes=30)
    )
    assert left == right


def test_failed_decision_reports_unavailable_counts():
    assert failed_decision("SCANNER_INVALID") == ReportDecision(
        active=(),
        suppressed=(),
        summary=ScanSummary(None, None, None, None),
        errors=("SCANNER_INVALID",),
    )


@pytest.mark.parametrize("code", ["", None, 23, b"SCANNER_INVALID"])
def test_failed_decision_rejects_invalid_code(code):
    with pytest.raises(
        ReportError, match="report: error code must be a non-empty string"
    ):
        failed_decision(code)
