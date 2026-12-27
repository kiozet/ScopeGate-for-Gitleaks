import dataclasses

import pytest

from gitleaks_exceptions import (
    ContextError,
    ScopeLevel,
    ScanContext,
    validate_slug,
)
from gitleaks_exceptions.scope import (
    validate_repository_id,
    validate_repository_name,
)

VALID_SLUGS = [
    "a",
    "0",
    "app",
    "prod-eu-1",
    "checkout-service",
    "abc123-def456-789",
    "a" * 128,
]

INVALID_SLUGS = [
    "App",
    "APP",
    "-leading",
    "trailing-",
    "double--hyphen",
    "under_score",
    "dot.sep",
    "with space",
    "tab\tslug",
    "sla/sh",
    "",
    "a" * 129,
]

NON_STRING_SLUGS = [
    True,
    False,
    None,
    123,
    1.5,
    ["a"],
    {"slug": "a"},
    b"a",
]


@pytest.mark.parametrize("slug", VALID_SLUGS)
def test_validate_slug_accepts_valid(slug):
    assert validate_slug(slug) == slug


@pytest.mark.parametrize("slug", INVALID_SLUGS)
def test_validate_slug_rejects_invalid(slug):
    with pytest.raises(ContextError) as excinfo:
        validate_slug(slug)
    assert excinfo.value.code == "CONTEXT_INVALID"


@pytest.mark.parametrize("slug", NON_STRING_SLUGS)
def test_validate_slug_rejects_non_string(slug):
    with pytest.raises(ContextError) as excinfo:
        validate_slug(slug)
    assert excinfo.value.code == "CONTEXT_INVALID"
    assert "expected a string" in str(excinfo.value)


def test_validate_slug_reports_default_field_name():
    with pytest.raises(ContextError, match="slug"):
        validate_slug("Bad")


@pytest.mark.parametrize("field", ["environment", "product_type", "product", "custom"])
def test_validate_slug_reports_given_field_name(field):
    with pytest.raises(ContextError, match=field):
        validate_slug("Bad", field)


def test_scope_level_values():
    assert ScopeLevel.GLOBAL == "global"
    assert ScopeLevel.ENVIRONMENT == "environment"
    assert ScopeLevel.PRODUCT_TYPE == "product_type"
    assert ScopeLevel.PRODUCT == "product"


def test_scope_level_membership():
    assert [level.value for level in ScopeLevel] == [
        "global",
        "environment",
        "product_type",
        "product",
    ]


VALID_REPOSITORY_IDS = [1, 42, 2**63 - 1]

INVALID_REPOSITORY_IDS = [0, -1, -(2**63), 2**63, True, False, None, "42", 4.2, [], {}]

INVALID_REPOSITORY_NAMES = [
    "",
    "a" * 257,
    "repo\x00",
    "repo\n",
    "repo\tname",
    42,
    None,
    True,
    ["repo"],
]


def test_validate_repository_id_accepts_valid_values():
    for value in VALID_REPOSITORY_IDS:
        assert validate_repository_id(value) == value


@pytest.mark.parametrize("value", INVALID_REPOSITORY_IDS)
def test_validate_repository_id_rejects_invalid_values(value):
    with pytest.raises(ContextError) as excinfo:
        validate_repository_id(value)
    assert excinfo.value.code == "CONTEXT_INVALID"
    assert "repository_id" in str(excinfo.value)


def test_validate_repository_id_reports_default_field_name():
    with pytest.raises(ContextError) as excinfo:
        validate_repository_id("not-an-int")
    assert "repository_id: expected an integer" in str(excinfo.value)


def test_validate_repository_id_reports_given_field_name():
    with pytest.raises(ContextError) as excinfo:
        validate_repository_id(0, "custom")
    assert "custom:" in str(excinfo.value)


def test_validate_repository_name_accepts_valid_values():
    assert validate_repository_name("synthetic-repo") == "synthetic-repo"
    assert validate_repository_name("a" * 256) == "a" * 256


@pytest.mark.parametrize("value", INVALID_REPOSITORY_NAMES)
def test_validate_repository_name_rejects_invalid_values(value):
    with pytest.raises(ContextError) as excinfo:
        validate_repository_name(value)
    assert excinfo.value.code == "CONTEXT_INVALID"
    assert "repository_name" in str(excinfo.value)


def test_validate_repository_name_reports_default_field_name():
    with pytest.raises(ContextError) as excinfo:
        validate_repository_name("")
    assert "repository_name: must not be empty" in str(excinfo.value)


def test_validate_repository_name_reports_given_field_name():
    with pytest.raises(ContextError) as excinfo:
        validate_repository_name(7, "custom")
    assert "custom: expected a string" in str(excinfo.value)


def test_scan_context_accepts_valid_values():
    context = ScanContext(
        repository_id=42,
        repository_name="synthetic-repo",
        environment="prod",
        product_type="saas",
        product="checkout",
    )
    assert context.repository_id == 42
    assert context.repository_name == "synthetic-repo"
    assert context.environment == "prod"
    assert context.product_type == "saas"
    assert context.product == "checkout"


@pytest.mark.parametrize(
    "kwargs, field",
    [
        ({"repository_id": 0, "repository_name": "synthetic-repo", "environment": "prod", "product_type": "saas", "product": "checkout"}, "repository_id"),
        ({"repository_id": 42, "repository_name": "", "environment": "prod", "product_type": "saas", "product": "checkout"}, "repository_name"),
        ({"repository_id": 42, "repository_name": "synthetic-repo", "environment": "Prod", "product_type": "saas", "product": "checkout"}, "environment"),
        ({"repository_id": 42, "repository_name": "synthetic-repo", "environment": "prod", "product_type": "SaaS", "product": "checkout"}, "product_type"),
        ({"repository_id": 42, "repository_name": "synthetic-repo", "environment": "prod", "product_type": "saas", "product": "Checkout"}, "product"),
        ({"repository_id": 42, "repository_name": "synthetic-repo", "environment": "", "product_type": "saas", "product": "checkout"}, "environment"),
        ({"repository_id": 42, "repository_name": "synthetic-repo", "environment": "prod", "product_type": "saas", "product": 7}, "product"),
    ],
)
def test_scan_context_rejects_invalid_values(kwargs, field):
    with pytest.raises(ContextError) as excinfo:
        ScanContext(**kwargs)
    assert excinfo.value.code == "CONTEXT_INVALID"
    assert field in str(excinfo.value)


def test_scan_context_requires_all_fields():
    with pytest.raises(TypeError):
        ScanContext(repository_id=42, repository_name="synthetic-repo", environment="prod", product_type="saas")


def test_scan_context_is_frozen():
    context = ScanContext(
        repository_id=42,
        repository_name="synthetic-repo",
        environment="prod",
        product_type="saas",
        product="checkout",
    )
    with pytest.raises(dataclasses.FrozenInstanceError):
        context.environment = "staging"


def test_scan_context_equality():
    first = ScanContext(
        repository_id=42,
        repository_name="synthetic-repo",
        environment="prod",
        product_type="saas",
        product="checkout",
    )
    second = ScanContext(
        repository_id=42,
        repository_name="synthetic-repo",
        environment="prod",
        product_type="saas",
        product="checkout",
    )
    assert first == second