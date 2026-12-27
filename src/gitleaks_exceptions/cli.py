import argparse
import dataclasses
import json
import os
import re
import stat
import sys
import time
import uuid
from datetime import datetime, timezone

from gitleaks_exceptions.errors import EngineError
from gitleaks_exceptions.keys import HMACKey
from gitleaks_exceptions.policy import load_registry
from gitleaks_exceptions.reporting import (
    ReportDecision,
    ReportError,
    build_decision,
    parse_report,
    render_candidate,
)
from gitleaks_exceptions.scanner import ALLOWED_PROFILES, MAX_REPORT_BYTES, run_scan, validate_registry_location
from gitleaks_exceptions.scope import (
    REPOSITORY_ID_MAX,
    REPOSITORY_ID_MIN,
    ScanContext,
)

SCHEMA_VERSION = 1
ARGUMENT_ERROR_CODE = "ARGUMENT_INVALID"
ENGINE_ERROR_CODE = "ENGINE_ERROR"
EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_FAILURE = 2
_READ_CHUNK = 65536
_REPOSITORY_ID_PATTERN = re.compile(r"0|[1-9][0-9]*")


class _ArgumentError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise _ArgumentError()


def _decimal(value: str) -> int:
    if not isinstance(value, str) or not _REPOSITORY_ID_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError("invalid repository id")
    return int(value)


def _repository_id(value: str) -> int:
    repository_id = _decimal(value)
    if not REPOSITORY_ID_MIN <= repository_id <= REPOSITORY_ID_MAX:
        raise argparse.ArgumentTypeError("invalid repository id")
    return repository_id


def _add_context(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--repository-id", required=True, type=_repository_id)
    parser.add_argument("--repository-name", required=True)
    parser.add_argument("--environment", required=True)
    parser.add_argument("--product-type", required=True)
    parser.add_argument("--product", required=True)


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--registry", required=True)
    _add_context(parser)


def _build_parser(mode: str) -> argparse.ArgumentParser:
    name = {"live": "scan", "offline": "apply", "candidate": "candidate"}[mode]
    parser = _Parser(prog=f"scopegate-{name}", allow_abbrev=False)
    if mode == "candidate":
        _add_context(parser)
        parser.add_argument("--index", required=True, type=_decimal, help="zero-based report index")
        parser.add_argument("--reason", required=True)
        parser.add_argument("--jira-id")
        parser.add_argument("--pipeline-url")
        parser.add_argument("--exception-id", default=str(uuid.uuid4()))
    else:
        _add_common(parser)
    if mode == "live":
        parser.add_argument("--binary", required=True)
        parser.add_argument("--checkout", required=True)
        parser.add_argument("--config-root", required=True)
        parser.add_argument("--profile", required=True, choices=ALLOWED_PROFILES)
    else:
        parser.add_argument("--report", required=True)
    return parser


def _context(args: argparse.Namespace) -> ScanContext:
    return ScanContext(
        repository_id=args.repository_id,
        repository_name=args.repository_name,
        environment=args.environment,
        product_type=args.product_type,
        product=args.product,
    )


def _read_report(path: object) -> bytes:
    if not isinstance(path, str) or not path:
        raise ReportError("report: expected a non-empty path")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise ReportError("report: not readable") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ReportError("report: not a regular file")
        if info.st_size > MAX_REPORT_BYTES:
            raise ReportError("report: output exceeds size limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _READ_CHUNK)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_REPORT_BYTES:
                raise ReportError("report: output exceeds size limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _execute(mode: str, args: argparse.Namespace) -> tuple[ReportDecision, ScanContext]:
    key = HMACKey.from_env()
    context = _context(args)
    if mode == "live":
        validate_registry_location(args.registry, args.checkout)
    records = load_registry(args.registry, context)
    if mode == "live":
        result = run_scan(args.binary, args.checkout, args.config_root, args.profile)
        findings = parse_report(result.raw_report, result.expected_count)
    else:
        findings = parse_report(_read_report(args.report))
    now = datetime.now(timezone.utc)
    decision = build_decision(findings, context, key, records, now=now)
    return decision, context


def _summary_document(decision: ReportDecision, elapsed: float) -> dict[str, object]:
    return {
        "total_findings": decision.summary.total_findings,
        "active_count": decision.summary.active_count,
        "suppressed_count": decision.summary.suppressed_count,
        "expired_policy_count": decision.summary.expired_policy_count,
        "invalid_policy_count": 0,
        "duration_seconds": round(elapsed, 6),
    }


def _success_document(
    decision: ReportDecision, context: ScanContext, elapsed: float
) -> dict[str, object]:
    status = "findings" if decision.summary.active_count else "clean"
    return {
        "schema_version": SCHEMA_VERSION,
        "status": status,
        "repository": {"id": context.repository_id},
        "active": [
            {"rule_id": item.rule_id, "file": item.file} for item in decision.active
        ],
        "suppressed": [dataclasses.asdict(item) for item in decision.suppressed],
        "summary": _summary_document(decision, elapsed),
        "errors": list(decision.errors),
    }


def _failure_document(code: str, elapsed: float) -> dict[str, object]:
    return {
        "schema_version": SCHEMA_VERSION,
        "status": "failed",
        "repository": None,
        "active": [],
        "suppressed": [],
        "summary": {
            "total_findings": None,
            "active_count": None,
            "suppressed_count": None,
            "expired_policy_count": None,
            "invalid_policy_count": None,
            "duration_seconds": round(elapsed, 6),
        },
        "errors": [code],
    }


def _emit(document: dict[str, object], exit_status: int) -> int:
    sys.stdout.write(json.dumps(document) + "\n")
    return exit_status


def _main(mode: str, argv: list[str]) -> int:
    started = time.monotonic()
    parser = _build_parser(mode)
    try:
        args = parser.parse_args(argv)
    except _ArgumentError:
        elapsed = time.monotonic() - started
        return _emit(_failure_document(ARGUMENT_ERROR_CODE, elapsed), EXIT_FAILURE)
    try:
        if mode == "candidate":
            output = render_candidate(
                parse_report(_read_report(args.report)),
                _context(args),
                HMACKey.from_env(),
                index=args.index,
                exception_id=args.exception_id,
                reason=args.reason,
                jira_id=args.jira_id,
                pipeline_url=args.pipeline_url,
            )
            sys.stdout.write(output)
            return EXIT_CLEAN
        decision, context = _execute(mode, args)
    except EngineError as exc:
        elapsed = time.monotonic() - started
        return _emit(_failure_document(exc.code, elapsed), EXIT_FAILURE)
    except Exception:
        elapsed = time.monotonic() - started
        return _emit(_failure_document(ENGINE_ERROR_CODE, elapsed), EXIT_FAILURE)
    elapsed = time.monotonic() - started
    document = _success_document(decision, context, elapsed)
    if decision.summary.active_count:
        return _emit(document, EXIT_FINDINGS)
    return _emit(document, EXIT_CLEAN)


def live_main(argv: list[str] | None = None) -> int:
    return _main("live", sys.argv[1:] if argv is None else argv)


def offline_main(argv: list[str] | None = None) -> int:
    return _main("offline", sys.argv[1:] if argv is None else argv)


def candidate_main(argv: list[str] | None = None) -> int:
    return _main("candidate", sys.argv[1:] if argv is None else argv)
