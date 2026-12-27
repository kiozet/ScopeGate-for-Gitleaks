"""Version 1 policy schema."""

import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit

import yaml

from gitleaks_exceptions.errors import EngineError, PathError, PolicyError, RegistryError
from gitleaks_exceptions.keys import parse_digest
from gitleaks_exceptions.paths import validate_repo_path
from gitleaks_exceptions.scope import ScopeLevel, ScanContext, validate_slug

MAX_FILE_BYTES = 1_048_576
MAX_NODE_DEPTH = 32
REPOSITORY_ID_MIN = 1
REPOSITORY_ID_MAX = 2**63 - 1
REPOSITORY_NAME_MAX_LENGTH = 256
KEY_ID_MAX_LENGTH = 128
_CONTROL_PATTERN = re.compile(r"[\x00-\x1f\x7f]")
_KEY_ID_CONTROL_PATTERN = re.compile(r"[\x00-\x1f\x80-\x9f]")
_TIMESTAMP_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.[0-9]{1,6})?Z")
_JIRA_ID_PATTERN = re.compile(r"[A-Z][A-Z0-9]*-[1-9][0-9]*")
_CANONICAL_INT_PATTERN = re.compile(r"0|[1-9][0-9]*")
_TAG_STR = "tag:yaml.org,2002:str"
_TAG_INT = "tag:yaml.org,2002:int"
_TAG_BOOL = "tag:yaml.org,2002:bool"
_TAG_NULL = "tag:yaml.org,2002:null"
_ALLOWED_TAGS = (_TAG_STR, _TAG_INT, _TAG_BOOL, _TAG_NULL)
_CANONICAL_BOOLS = {"true", "True", "TRUE", "false", "False", "FALSE"}
_CANONICAL_NULLS = {"", "~", "null", "Null", "NULL"}
_LEVEL_BY_VALUE = {member.value: member for member in ScopeLevel}
_LEVEL_KEYS = {
    ScopeLevel.GLOBAL: {"level"},
    ScopeLevel.ENVIRONMENT: {"level", "environment"},
    ScopeLevel.PRODUCT_TYPE: {"level", "environment", "product_type"},
    ScopeLevel.PRODUCT: {"level", "environment", "product_type", "product"},
}
_TOP_LEVEL_KEYS = {"schema_version", "scope", "repositories"}
_REPOSITORY_KEYS = {"repository_id", "repository_name", "exceptions"}
_EXCEPTION_REQUIRED_KEYS = {"id", "rule_id", "file", "key_id", "secret_hmac", "reason", "approved"}
_EXCEPTION_OPTIONAL_KEYS = {"jira_id", "pipeline_url"}
_APPROVAL_KEYS = {"approved_by", "approved_at", "expires_at"}


@dataclass(frozen=True, slots=True)
class PolicyScope:
    level: ScopeLevel
    environment: str | None = None
    product_type: str | None = None
    product: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.level, ScopeLevel):
            raise RegistryError("scope level is invalid")
        fields = {"environment", "product_type", "product"}
        present = {name for name in fields if getattr(self, name) is not None}
        if present != _LEVEL_KEYS[self.level] - {"level"}:
            raise RegistryError("scope components do not match its level")
        for name in present:
            validate_slug(getattr(self, name), name)

    def applies_to(self, context: ScanContext) -> bool:
        if self.environment is not None and self.environment != context.environment:
            return False
        if self.product_type is not None and self.product_type != context.product_type:
            return False
        if self.product is not None and self.product != context.product:
            return False
        return True


@dataclass(frozen=True, slots=True)
class ExceptionRecord:
    scope: PolicyScope
    repository_id: int
    id: str
    rule_id: str
    file: str
    key_id: str
    secret_hmac: str
    reason: str
    approved: bool
    jira_id: str | None = None
    pipeline_url: str | None = None
    approved_by: str | None = None
    approved_at: datetime | None = None
    expires_at: datetime | None = None


def load_registry(root: object, context: ScanContext) -> list[ExceptionRecord]:
    if not isinstance(root, str) or not root:
        raise RegistryError("root: expected a non-empty string")
    if not isinstance(context, ScanContext):
        raise RegistryError("context: expected a ScanContext")
    try:
        return _load_registry(root, context)
    except EngineError as exc:
        raise RegistryError(str(exc)) from exc


def _load_registry(root: str, context: ScanContext) -> list[ExceptionRecord]:
    targets = (
        ("global.yaml", ScopeLevel.GLOBAL, True),
        (f"{context.environment}/global-environment.yaml", ScopeLevel.ENVIRONMENT, False),
        (f"{context.environment}/{context.product_type}/product-type.yaml", ScopeLevel.PRODUCT_TYPE, False),
        (f"{context.environment}/{context.product_type}/{context.product}/product.yaml", ScopeLevel.PRODUCT, False),
    )
    records: list[ExceptionRecord] = []
    seen_ids: set[str] = set()
    seen_identities: set[tuple[int, str, str, str]] = set()
    for relative, level, required in targets:
        validate_repo_path(relative)
        raw = _read_registry_file(root, relative)
        if raw is None:
            if required:
                raise RegistryError(f"{relative}: required registry file is missing")
            continue
        document = _parse_single_document(raw, relative)
        records.extend(_validate_document(document, relative, level, context, seen_ids, seen_identities))
    return records


def _open_directory_chain(path: str, flags: int) -> int:
    directory = os.open("/", flags | os.O_DIRECTORY)
    try:
        for part in os.path.abspath(path).split("/"):
            if not part:
                continue
            next_fd = os.open(part, flags | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = next_fd
    except BaseException:
        os.close(directory)
        raise
    return directory


def _read_registry_file(root: str, relative: str) -> bytes | None:
    flags = os.O_RDONLY | os.O_CLOEXEC
    try:
        directory = _open_directory_chain(root, flags)
    except OSError as exc:
        raise RegistryError(f"registry root: {exc.strerror}") from exc
    except ValueError:
        raise RegistryError("registry root: invalid path") from None
    try:
        try:
            parts = relative.split("/")[:-1]
            for part in parts:
                next_fd = os.open(part, flags | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
                os.close(directory)
                directory = next_fd
            name = relative.split("/")[-1]
            fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise RegistryError(f"{relative}: {exc.strerror}") from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise RegistryError(f"{relative}: not a regular file")
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_FILE_BYTES:
                    raise RegistryError(f"{relative}: exceeds {MAX_FILE_BYTES} bytes")
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def _parse_single_document(raw: bytes, location: str) -> object:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RegistryError(f"{location}: must be strict UTF-8 text") from exc
    try:
        document_count = 0
        for event in yaml.parse(text):
            if isinstance(event, yaml.AliasEvent):
                raise RegistryError(f"{location}: aliases are not allowed")
            if isinstance(event, yaml.DocumentStartEvent):
                document_count += 1
    except yaml.YAMLError as exc:
        raise RegistryError(f"{location}: invalid YAML") from exc
    if document_count != 1:
        raise RegistryError(f"{location}: expected exactly one YAML document")
    documents: list[object] = []
    try:
        for node in yaml.compose_all(text):
            documents.append(node)
    except yaml.YAMLError as exc:
        raise RegistryError(f"{location}: invalid YAML") from exc
    except RecursionError as exc:
        raise RegistryError(f"{location}: YAML nesting is too deep") from exc
    return documents[0]


def _node_value(node: object, location: str, depth: int = 0) -> object:
    if depth > MAX_NODE_DEPTH:
        raise RegistryError(f"{location}: YAML nesting is too deep")
    if isinstance(node, yaml.ScalarNode):
        return _scalar_value(node, location)
    if isinstance(node, yaml.SequenceNode):
        if node.tag != "tag:yaml.org,2002:seq":
            raise RegistryError(f"{location}: unsupported collection tag")
        return [_node_value(item, location, depth + 1) for item in node.value]
    if isinstance(node, yaml.MappingNode):
        if node.tag != "tag:yaml.org,2002:map":
            raise RegistryError(f"{location}: unsupported collection tag")
        result: dict[str, object] = {}
        for key_node, value_node in node.value:
            if not isinstance(key_node, yaml.ScalarNode) or key_node.tag != _TAG_STR:
                raise RegistryError(f"{location}: mapping keys must be strings")
            key = str(key_node.value)
            if key in result:
                raise RegistryError(f"{location}: duplicate mapping key")
            result[key] = _node_value(value_node, location, depth + 1)
        return result
    raise RegistryError(f"{location}: unsupported YAML node")


def _scalar_value(node: yaml.ScalarNode, location: str) -> object:
    if node.tag not in _ALLOWED_TAGS:
        raise RegistryError(f"{location}: unsupported YAML value")
    if node.tag == _TAG_STR:
        return node.value
    if node.tag == _TAG_INT:
        if _CANONICAL_INT_PATTERN.fullmatch(node.value):
            return int(node.value)
        raise RegistryError(f"{location}: integer must be a canonical decimal literal")
    if node.tag == _TAG_BOOL:
        if node.value not in _CANONICAL_BOOLS:
            raise RegistryError(f"{location}: boolean must be true or false")
        return node.value in ("true", "True", "TRUE")
    if node.value not in _CANONICAL_NULLS:
        raise RegistryError(f"{location}: unsupported null literal")
    return None


def _require_mapping(value: object, location: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise RegistryError(f"{location}: expected a mapping")
    return value


def _check_unknown_keys(mapping: dict[str, object], allowed: set[str], location: str) -> None:
    if set(mapping) - allowed:
        raise RegistryError(f"{location}: unknown fields")


def _check_missing_keys(mapping: dict[str, object], required: set[str], location: str) -> None:
    missing = sorted(required - set(mapping))
    if missing:
        raise RegistryError(f"{location}: missing fields {missing}")


def _validate_plain_text(value: object, location: str, max_length: int | None = None) -> str:
    if not isinstance(value, str):
        raise RegistryError(f"{location}: expected a string")
    if not value.strip():
        raise RegistryError(f"{location}: must not be blank")
    if _CONTROL_PATTERN.search(value):
        raise RegistryError(f"{location}: control characters are not allowed")
    if max_length is not None and len(value) > max_length:
        raise RegistryError(f"{location}: exceeds {max_length} characters")
    return value


def _validate_key_id(value: object, location: str) -> str:
    if not isinstance(value, str):
        raise RegistryError(f"{location}: expected a string")
    if not value.strip():
        raise RegistryError(f"{location}: must not be blank")
    if _KEY_ID_CONTROL_PATTERN.search(value):
        raise RegistryError(f"{location}: control characters are not allowed")
    if len(value) > KEY_ID_MAX_LENGTH:
        raise RegistryError(f"{location}: exceeds {KEY_ID_MAX_LENGTH} characters")
    return value


def _validate_pipeline_url(value: str, location: str) -> None:
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        raise RegistryError(f"{location}: invalid pipeline URL") from None
    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.username is not None
        or parsed.netloc.endswith(":")
        or port == 0
        or any(char.isspace() for char in value)
        or "\\" in value
        or re.search(r"%(?![0-9a-fA-F]{2})", value)
    ):
        raise RegistryError(f"{location}: invalid pipeline URL")


def _validate_timestamp(value: object, location: str) -> datetime:
    if not isinstance(value, str):
        raise RegistryError(f"{location}: expected a string")
    if _TIMESTAMP_PATTERN.fullmatch(value) is None:
        raise RegistryError(f"{location}: must be a UTC RFC 3339 timestamp ending in Z")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise RegistryError(f"{location}: invalid timestamp") from exc
    if parsed.tzinfo is not timezone.utc:
        raise RegistryError(f"{location}: must be UTC")
    return parsed


def _validate_digest(value: object, location: str, field: str) -> str:
    try:
        return parse_digest(value)
    except PolicyError as exc:
        raise RegistryError(f"{location}: {field}: {exc}") from exc


def _scope_slug(mapping: dict[str, object], scope_location: str, field: str, expected: str) -> str | None:
    if field not in mapping:
        return None
    value = mapping[field]
    if not isinstance(value, str) or value != expected:
        raise RegistryError(f"{scope_location}.{field}: must match the registry path")
    return value


def _validate_scope(value: object, location: str, level: ScopeLevel, context: ScanContext) -> PolicyScope:
    scope_location = f"{location}.scope"
    mapping = _require_mapping(value, scope_location)
    _check_unknown_keys(mapping, _LEVEL_KEYS[level], scope_location)
    _check_missing_keys(mapping, _LEVEL_KEYS[level], scope_location)
    level_value = mapping.get("level")
    if not isinstance(level_value, str) or level_value not in _LEVEL_BY_VALUE:
        raise RegistryError(f"{scope_location}.level: unknown scope level")
    if _LEVEL_BY_VALUE[level_value] is not level:
        raise RegistryError(f"{scope_location}.level: must be '{level.value}' for this registry path")
    environment = _scope_slug(mapping, scope_location, "environment", context.environment)
    product_type = _scope_slug(mapping, scope_location, "product_type", context.product_type)
    product = _scope_slug(mapping, scope_location, "product", context.product)
    return PolicyScope(level=level, environment=environment, product_type=product_type, product=product)


def _validate_document(
    document: object,
    location: str,
    level: ScopeLevel,
    context: ScanContext,
    seen_ids: set[str],
    seen_identities: set[tuple[int, str, str, str]],
) -> list[ExceptionRecord]:
    root = _require_mapping(_node_value(document, location), location)
    _check_unknown_keys(root, _TOP_LEVEL_KEYS, location)
    _check_missing_keys(root, _TOP_LEVEL_KEYS, location)
    schema_version = root["schema_version"]
    if type(schema_version) is not int or schema_version != 1:
        raise RegistryError(f"{location}: schema_version: expected 1")
    scope = _validate_scope(root["scope"], location, level, context)
    repositories = root["repositories"]
    if not isinstance(repositories, list):
        raise RegistryError(f"{location}: repositories: expected a list")
    seen_repo_ids: set[int] = set()
    records: list[ExceptionRecord] = []
    for index, repository in enumerate(repositories):
        block_location = f"{location} repositories[{index}]"
        records.extend(
            _load_repository_block(repository, block_location, scope, seen_repo_ids, seen_ids, seen_identities)
        )
    return records


def _load_repository_block(
    value: object,
    location: str,
    scope: PolicyScope,
    seen_repo_ids: set[int],
    seen_ids: set[str],
    seen_identities: set[tuple[int, str, str, str]],
) -> list[ExceptionRecord]:
    mapping = _require_mapping(value, location)
    _check_unknown_keys(mapping, _REPOSITORY_KEYS, location)
    _check_missing_keys(mapping, _REPOSITORY_KEYS, location)
    repository_id = mapping["repository_id"]
    if type(repository_id) is not int:
        raise RegistryError(f"{location}.repository_id: expected an integer")
    if not REPOSITORY_ID_MIN <= repository_id <= REPOSITORY_ID_MAX:
        raise RegistryError(f"{location}.repository_id: must be within signed 64-bit range")
    if repository_id in seen_repo_ids:
        raise RegistryError(f"{location}: duplicate repository block")
    seen_repo_ids.add(repository_id)
    repository_name = _validate_plain_text(
        mapping["repository_name"], f"{location}.repository_name", REPOSITORY_NAME_MAX_LENGTH
    )
    exceptions = mapping["exceptions"]
    if not isinstance(exceptions, list):
        raise RegistryError(f"{location}.exceptions: expected a list")
    records: list[ExceptionRecord] = []
    for index, exception in enumerate(exceptions):
        exception_location = f"{location}.exceptions[{index}]"
        records.append(
            _validate_exception(exception, exception_location, scope, repository_id, seen_ids, seen_identities)
        )
    return records


def _validate_exception(
    value: object,
    location: str,
    scope: PolicyScope,
    repository_id: int,
    seen_ids: set[str],
    seen_identities: set[tuple[int, str, str, str]],
) -> ExceptionRecord:
    mapping = _require_mapping(value, location)
    allowed = _EXCEPTION_REQUIRED_KEYS | _EXCEPTION_OPTIONAL_KEYS | _APPROVAL_KEYS
    _check_unknown_keys(mapping, allowed, location)
    _check_missing_keys(mapping, _EXCEPTION_REQUIRED_KEYS, location)
    approved = mapping["approved"]
    if type(approved) is not bool:
        raise RegistryError(f"{location}: approved: expected a boolean")
    if approved:
        _check_missing_keys(mapping, _APPROVAL_KEYS, location)
    elif _APPROVAL_KEYS & set(mapping):
        raise RegistryError(f"{location}: unapproved exceptions must not include approval fields")
    if "jira_id" not in mapping and "pipeline_url" not in mapping:
        raise RegistryError(f"{location}: requires at least one of jira_id or pipeline_url")
    exception_id = _validate_plain_text(mapping["id"], f"{location}.id")
    if exception_id in seen_ids:
        raise RegistryError(f"{location}: duplicate exception id")
    seen_ids.add(exception_id)
    rule_id = _validate_plain_text(mapping["rule_id"], f"{location}.rule_id")
    try:
        file_path = validate_repo_path(mapping["file"])
    except PathError as exc:
        raise RegistryError(f"{location}.file: {exc}") from exc
    key_id = _validate_key_id(mapping["key_id"], f"{location}.key_id")
    secret_hmac = _validate_digest(mapping["secret_hmac"], location, "secret_hmac")
    reason = _validate_plain_text(mapping["reason"], f"{location}.reason")
    jira_id = _validate_plain_text(mapping["jira_id"], f"{location}.jira_id") if "jira_id" in mapping else None
    if jira_id is not None and _JIRA_ID_PATTERN.fullmatch(jira_id) is None:
        raise RegistryError(f"{location}.jira_id: expected an uppercase project key and positive issue number")
    pipeline_url = (
        _validate_plain_text(mapping["pipeline_url"], f"{location}.pipeline_url")
        if "pipeline_url" in mapping
        else None
    )
    if pipeline_url is not None:
        _validate_pipeline_url(pipeline_url, location)
    approved_by: str | None = None
    approved_at: datetime | None = None
    expires_at: datetime | None = None
    if approved:
        approved_by = _validate_plain_text(mapping["approved_by"], f"{location}.approved_by")
        approved_at = _validate_timestamp(mapping["approved_at"], f"{location}.approved_at")
        expires_at = _validate_timestamp(mapping["expires_at"], f"{location}.expires_at")
        if expires_at <= approved_at:
            raise RegistryError(f"{location}.expires_at: must be after approved_at")
    identity = (repository_id, rule_id, file_path, secret_hmac)
    if identity in seen_identities:
        raise RegistryError(f"{location}: duplicate match identity (repository_id, rule_id, file, secret_hmac)")
    seen_identities.add(identity)
    return ExceptionRecord(
        scope=scope,
        repository_id=repository_id,
        id=exception_id,
        rule_id=rule_id,
        file=file_path,
        key_id=key_id,
        secret_hmac=secret_hmac,
        reason=reason,
        approved=approved,
        jira_id=jira_id,
        pipeline_url=pipeline_url,
        approved_by=approved_by,
        approved_at=approved_at,
        expires_at=expires_at,
    )


def validate_candidate(raw: bytes, context: ScanContext, expected: dict[str, object]) -> None:
    """Check generated YAML against the same schema used for product policies."""
    if len(raw) > MAX_FILE_BYTES:
        raise RegistryError("candidate exceeds the policy size limit")
    document = _parse_single_document(raw, "candidate")
    if _node_value(document, "candidate") != expected:
        raise RegistryError("candidate metadata changed during serialization")
    records = _validate_document(document, "candidate", ScopeLevel.PRODUCT, context, set(), set())
    if len(records) != 1 or records[0].approved:
        raise RegistryError("candidate must contain one inactive exception")
