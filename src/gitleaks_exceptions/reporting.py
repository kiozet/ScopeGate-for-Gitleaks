import base64
import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone

import yaml

from gitleaks_exceptions.errors import EngineError, MatchError
from gitleaks_exceptions.keys import HMACKey, compute_digest
from gitleaks_exceptions.matcher import Finding, match_finding
from gitleaks_exceptions.paths import validate_repo_path
from gitleaks_exceptions.policy import ExceptionRecord, validate_candidate
from gitleaks_exceptions.scope import ScanContext


class ReportError(EngineError):
    code = "REPORT_INVALID"


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ReportError("report: duplicate object key")
        result[key] = value
    return result


def _reject_constant(name: str):
    raise ReportError("report: invalid JSON constant")


def parse_report(raw: bytes, expected_count: int | None = None) -> list[Finding]:
    if not isinstance(raw, bytes):
        raise ReportError("report: expected bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ReportError("report: invalid UTF-8") from None
    try:
        payload = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError):
        raise ReportError("report: malformed JSON") from None
    if not isinstance(payload, list):
        raise ReportError("report: expected a JSON array")
    if expected_count is not None and len(payload) != expected_count:
        raise ReportError("report: finding count mismatch")
    findings: list[Finding] = []
    for row in payload:
        if not isinstance(row, dict):
            raise ReportError("report: row is not an object")
        rule_id = row.get("RuleID")
        file = row.get("File")
        secret = row.get("Secret")
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ReportError("report: row rule is invalid")
        if not isinstance(file, str) or not file:
            raise ReportError("report: row file is invalid")
        if not isinstance(secret, str) or not secret:
            raise ReportError("report: row secret is invalid")
        try:
            for value in (rule_id, file, secret):
                value.encode("utf-8")
            validate_repo_path(file)
        except UnicodeEncodeError:
            raise ReportError("report: invalid Unicode scalar") from None
        except EngineError:
            raise ReportError("report: row file is invalid") from None
        findings.append(Finding(rule_id=rule_id, file=file, secret=secret))
    return findings


@dataclass(frozen=True, slots=True)
class ActiveFinding:
    rule_id: str
    file: str


@dataclass(frozen=True, slots=True)
class Disposition:
    exception_id: str
    repository_id: int
    rule_id: str
    file: str
    scope_level: str
    reason: str
    approved_by: str
    approved_at: str
    expires_at: str
    environment: str | None = None
    product_type: str | None = None
    product: str | None = None


@dataclass(frozen=True, slots=True)
class ScanSummary:
    total_findings: int | None
    active_count: int | None
    suppressed_count: int | None
    expired_policy_count: int | None


@dataclass(frozen=True, slots=True)
class ReportDecision:
    active: tuple[ActiveFinding, ...]
    suppressed: tuple[Disposition, ...]
    summary: ScanSummary
    errors: tuple[str, ...]


def _resolve_clock(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if not isinstance(now, datetime):
        raise MatchError("now: expected a timezone-aware datetime instance")
    if now.tzinfo is None or now.utcoffset() is None:
        raise MatchError("now: expected a timezone-aware datetime instance")
    return now


def _is_naive(value: datetime) -> bool:
    return value.tzinfo is None or value.utcoffset() is None


def _key_materials(key: HMACKey) -> tuple[str, ...]:
    materials = [
        base64.b64encode(key.key_bytes).decode("ascii"),
        base64.urlsafe_b64encode(key.key_bytes).decode("ascii"),
        key.key_bytes.hex(),
    ]
    try:
        materials.append(key.key_bytes.decode("utf-8"))
    except UnicodeDecodeError:
        pass
    return tuple(materials)


def _guard(value: object, secrets: frozenset[str], materials: tuple[str, ...]) -> None:
    if not isinstance(value, str) or not value:
        raise ReportError("report: metadata field is invalid")
    for secret in secrets:
        if secret in value:
            raise ReportError("report: metadata embeds an observed secret")
    for material in materials:
        if material and material in value:
            raise ReportError("report: metadata embeds key material")


def _count_expired_policies(
    context: ScanContext,
    key: HMACKey,
    records: Sequence[ExceptionRecord],
    current: datetime,
) -> int:
    count = 0
    for record in records:
        if record.repository_id != context.repository_id:
            continue
        if record.key_id != key.key_id:
            continue
        if not record.scope.applies_to(context):
            continue
        if not record.approved:
            continue
        if record.approved_at is None or record.expires_at is None:
            raise MatchError(
                f"exception {record.id}: approved record requires an approval window"
            )
        if _is_naive(record.approved_at) or _is_naive(record.expires_at):
            raise MatchError(
                f"exception {record.id}: approval window must be timezone-aware"
            )
        if current < record.approved_at:
            continue
        if current >= record.expires_at:
            count += 1
    return count


def build_decision(
    findings: Sequence[Finding],
    context: ScanContext,
    key: HMACKey,
    records: Sequence[ExceptionRecord],
    *,
    now: datetime | None = None,
) -> ReportDecision:
    current = _resolve_clock(now)
    secrets = frozenset(finding.secret for finding in findings)
    materials = _key_materials(key)
    _guard(str(context.repository_id), secrets, materials)
    active: list[ActiveFinding] = []
    suppressed: list[Disposition] = []
    ordered = sorted(findings, key=lambda item: (item.rule_id, item.file, item.secret))
    for finding in ordered:
        matched = match_finding(finding, context, key, records, now=current).matched
        if matched is None:
            _guard(finding.rule_id, secrets, materials)
            _guard(finding.file, secrets, materials)
            active.append(ActiveFinding(rule_id=finding.rule_id, file=finding.file))
            continue
        _guard(matched.id, secrets, materials)
        _guard(matched.rule_id, secrets, materials)
        _guard(matched.file, secrets, materials)
        _guard(matched.reason, secrets, materials)
        _guard(matched.scope.level.value, secrets, materials)
        if (
            matched.approved_by is None
            or matched.approved_at is None
            or matched.expires_at is None
        ):
            raise ReportError("report: missing approval metadata")
        _guard(matched.approved_by, secrets, materials)
        _guard(matched.approved_at.isoformat(), secrets, materials)
        _guard(matched.expires_at.isoformat(), secrets, materials)
        if matched.scope.environment is not None:
            _guard(matched.scope.environment, secrets, materials)
        if matched.scope.product_type is not None:
            _guard(matched.scope.product_type, secrets, materials)
        if matched.scope.product is not None:
            _guard(matched.scope.product, secrets, materials)
        suppressed.append(
            Disposition(
                exception_id=matched.id,
                repository_id=matched.repository_id,
                rule_id=matched.rule_id,
                file=matched.file,
                scope_level=matched.scope.level.value,
                reason=matched.reason,
                approved_by=matched.approved_by,
                approved_at=matched.approved_at.isoformat(),
                expires_at=matched.expires_at.isoformat(),
                environment=matched.scope.environment,
                product_type=matched.scope.product_type,
                product=matched.scope.product,
            )
        )
    summary = ScanSummary(
        total_findings=len(findings),
        active_count=len(active),
        suppressed_count=len(suppressed),
        expired_policy_count=_count_expired_policies(context, key, records, current),
    )
    return ReportDecision(
        active=tuple(active),
        suppressed=tuple(suppressed),
        summary=summary,
        errors=(),
    )


def failed_decision(error_code: str) -> ReportDecision:
    if not isinstance(error_code, str) or not error_code:
        raise ReportError("report: error code must be a non-empty string")
    return ReportDecision(
        active=(),
        suppressed=(),
        summary=ScanSummary(None, None, None, None),
        errors=(error_code,),
    )


def render_candidate(
    findings: Sequence[Finding],
    context: ScanContext,
    key: HMACKey,
    *,
    index: int,
    exception_id: str,
    reason: str,
    jira_id: str | None,
    pipeline_url: str | None,
) -> str:
    if not 0 <= index < len(findings):
        raise ReportError("report: index out of range")
    finding = findings[index]
    fields = {
        "id": exception_id,
        "rule_id": finding.rule_id,
        "file": finding.file,
        "key_id": key.key_id,
        "secret_hmac": compute_digest(key, finding.secret),
        "reason": reason,
    }
    if jira_id is not None:
        fields["jira_id"] = jira_id
    if pipeline_url is not None:
        fields["pipeline_url"] = pipeline_url
    scope = {
        "level": "product",
        "environment": context.environment,
        "product_type": context.product_type,
        "product": context.product,
    }
    secrets = frozenset(row.secret for row in findings)
    materials = _key_materials(key)
    for value in (str(context.repository_id), context.repository_name, *scope.values(), *fields.values()):
        _guard(value, secrets, materials)
    repository = {
        "repository_id": context.repository_id,
        "repository_name": context.repository_name,
        "exceptions": [{**fields, "approved": False}],
    }
    document = {"schema_version": 1, "scope": scope, "repositories": [repository]}
    output = yaml.safe_dump(document, sort_keys=False)
    validate_candidate(output.encode("utf-8"), context, document)
    return output
