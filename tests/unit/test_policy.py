import pytest

from gitleaks_exceptions.errors import RegistryError
from gitleaks_exceptions.policy import PolicyScope, load_registry
from gitleaks_exceptions.scope import ScopeLevel, ScanContext

CONTEXT = ScanContext(
    repository_id=42,
    repository_name="synthetic-repo",
    environment="dev",
    product_type="saas",
    product="checkout",
)

GLOBAL_EMPTY = """\
schema_version: 1
scope:
  level: global
repositories: []
"""

ENVIRONMENT_VALID = """\
schema_version: 1
scope:
  level: environment
  environment: dev
repositories:
  - repository_id: 42
    repository_name: synthetic-repo
    exceptions:
      - id: exc-1
        rule_id: generic-api-key
        file: src/config.py
        key_id: synthetic-key-1
        secret_hmac: "hmac-sha256:193b6d5819e7e3f871dbb2984c5de26e09fbfed2916eafeed9876a7288e11a7f"
        reason: synthetic test exception
        approved: false
        jira_id: SYNTH-1
"""


DUPLICATE_KEY = """\
schema_version: 1
schema_version: 1
scope:
  level: global
repositories: []
"""
ALIAS = """\
defaults: &defaults
  level: global
scope: *defaults
schema_version: 1
repositories: []
"""
WRONG_LEVEL = """\
schema_version: 1
scope:
  level: product
repositories: []
"""
UNKNOWN_SCOPE_KEY = """\
schema_version: 1
scope:
  level: global
  product: checkout
repositories: []
"""
MISSING_LEVEL = """\
schema_version: 1
scope: {}
repositories: []
"""
MALFORMED = """\
schema_version: 1
scope: [
"""
INVALID_DOCUMENTS = (
    (DUPLICATE_KEY, "duplicate mapping key"),
    (ALIAS, "aliases are not allowed"),
    (WRONG_LEVEL, "must be 'global' for this registry path"),
    (UNKNOWN_SCOPE_KEY, "unknown fields"),
    (MISSING_LEVEL, "missing fields"),
    (MALFORMED, "invalid YAML"),
)


def test_empty_valid_global_registry(tmp_path):
    (tmp_path / "global.yaml").write_text(GLOBAL_EMPTY, encoding="utf-8")
    assert load_registry(str(tmp_path), CONTEXT) == []


def test_environment_registry_loads_records(tmp_path):
    (tmp_path / "global.yaml").write_text(GLOBAL_EMPTY, encoding="utf-8")
    environment = tmp_path / "dev"
    environment.mkdir()
    (environment / "global-environment.yaml").write_text(
        ENVIRONMENT_VALID, encoding="utf-8"
    )
    records = load_registry(str(tmp_path), CONTEXT)
    assert len(records) == 1
    record = records[0]
    assert record.id == "exc-1"
    assert record.scope == PolicyScope(level=ScopeLevel.ENVIRONMENT, environment="dev")
    assert record.approved is False
    assert record.jira_id == "SYNTH-1"


@pytest.mark.parametrize(("content", "pattern"), INVALID_DOCUMENTS)
def test_invalid_registry_documents(tmp_path, content, pattern):
    (tmp_path / "global.yaml").write_text(content, encoding="utf-8")
    with pytest.raises(RegistryError, match=pattern):
        load_registry(str(tmp_path), CONTEXT)


def test_symlinked_ancestor_directory_fails(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "global.yaml").write_text(GLOBAL_EMPTY, encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "global-environment.yaml").write_text(
        ENVIRONMENT_VALID, encoding="utf-8"
    )
    (root / "dev").symlink_to(outside, target_is_directory=True)
    with pytest.raises(RegistryError, match="dev/global-environment.yaml"):
        load_registry(str(root), CONTEXT)


def test_policy_scope_rejects_mismatched_components():
    with pytest.raises(RegistryError, match="scope components do not match its level"):
        PolicyScope(level=ScopeLevel.ENVIRONMENT, product_type="saas")
    with pytest.raises(RegistryError, match="scope level is invalid"):
        PolicyScope(level="global")


BASE_GLOBAL_RECORD = """\
schema_version: 1
scope:
  level: global
repositories:
  - repository_id: 42
    repository_name: synthetic-repo
    exceptions:
      - id: exc-1
        rule_id: generic-api-key
        file: src/config.py
        key_id: synthetic-key-1
        secret_hmac: "hmac-sha256:193b6d5819e7e3f871dbb2984c5de26e09fbfed2916eafeed9876a7288e11a7f"
        reason: synthetic test exception
        approved: false
        jira_id: SYNTH-1
"""


def test_blank_reason_is_rejected(tmp_path):
    content = BASE_GLOBAL_RECORD.replace(
        "reason: synthetic test exception", 'reason: "   "'
    )
    (tmp_path / "global.yaml").write_text(content, encoding="utf-8")
    with pytest.raises(RegistryError, match="must not be blank"):
        load_registry(str(tmp_path), CONTEXT)


def test_lowercase_jira_id_is_rejected(tmp_path):
    content = BASE_GLOBAL_RECORD.replace("jira_id: SYNTH-1", "jira_id: synth-1")
    (tmp_path / "global.yaml").write_text(content, encoding="utf-8")
    with pytest.raises(RegistryError, match="jira_id"):
        load_registry(str(tmp_path), CONTEXT)


@pytest.mark.parametrize("document", [
    "!custom " + GLOBAL_EMPTY.replace("schema_version", "\nschema_version"),
    GLOBAL_EMPTY.replace("[]", "!custom []"),
    GLOBAL_EMPTY.replace("[]", "!!set []"),
    GLOBAL_EMPTY.replace("scope:", "scope: !custom"),
])
def test_rejects_unrecognized_collection_tags(tmp_path, document):
    (tmp_path / "global.yaml").write_text(document)
    with pytest.raises(RegistryError, match="collection tag"):
        load_registry(str(tmp_path), CONTEXT)


@pytest.mark.parametrize("field", ["exc-1", "generic-api-key", "synthetic-key-1"])
def test_rejects_blank_identifiers(tmp_path, field):
    (tmp_path / "global.yaml").write_text(GLOBAL_EMPTY)
    (tmp_path / "dev").mkdir()
    (tmp_path / "dev/global-environment.yaml").write_text(
        ENVIRONMENT_VALID.replace(field, '"   "')
    )
    with pytest.raises(RegistryError):
        load_registry(str(tmp_path), CONTEXT)
