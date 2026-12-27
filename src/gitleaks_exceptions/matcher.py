"""Match scanner findings against approved exception records."""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone

from gitleaks_exceptions.errors import MatchError
from gitleaks_exceptions.keys import HMACKey, compute_digest, digest_equals
from gitleaks_exceptions.paths import validate_repo_path
from gitleaks_exceptions.policy import ExceptionRecord
from gitleaks_exceptions.scope import ScanContext


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    file: str
    secret: str

    def __post_init__(self) -> None:
        validate_repo_path(self.file)
        if not isinstance(self.rule_id, str) or not self.rule_id:
            raise MatchError("finding.rule_id: expected a non-empty string")
        if not isinstance(self.secret, str) or not self.secret:
            raise MatchError("finding.secret: expected a non-empty string")

    def __repr__(self) -> str:
        return f"Finding(rule_id={self.rule_id!r}, file={self.file!r})"


@dataclass(frozen=True, slots=True)
class MatchResult:
    matched: ExceptionRecord | None
    expired_matches: int


def _is_naive(value: datetime) -> bool:
    return value.tzinfo is None or value.utcoffset() is None


def match_finding(
    finding: Finding,
    context: ScanContext,
    key: HMACKey,
    records: Iterable[ExceptionRecord],
    *,
    now: datetime | None = None,
) -> MatchResult:
    if now is None:
        current = datetime.now(timezone.utc)
    elif not isinstance(now, datetime) or _is_naive(now):
        raise MatchError("now: expected a timezone-aware datetime instance")
    else:
        current = now
    digest = compute_digest(key, finding.secret)
    matched: ExceptionRecord | None = None
    expired_matches = 0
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
            expired_matches += 1
            continue
        if record.rule_id != finding.rule_id or record.file != finding.file:
            continue
        if not digest_equals(digest, record.secret_hmac):
            continue
        if matched is not None:
            raise MatchError("ambiguous approved exceptions")
        matched = record
    return MatchResult(matched=matched, expired_matches=expired_matches)
