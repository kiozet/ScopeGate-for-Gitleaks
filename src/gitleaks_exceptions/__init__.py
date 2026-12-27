"""Core exception engine primitives for Gitleaks exception management.

Error messages are sanitized and never embed secret values or key material.
"""

from gitleaks_exceptions.errors import (
    ContextError,
    EngineError,
    HMACKeyError,
    MatchError,
    PathError,
    PolicyError,
    RegistryError,
)
from gitleaks_exceptions.keys import (
    HMACKey,
    compute_digest,
    digest_equals,
    parse_digest,
)
from gitleaks_exceptions.paths import validate_repo_path
from gitleaks_exceptions.scope import ScopeLevel, ScanContext, validate_slug

__all__ = [
    "ContextError",
    "EngineError",
    "HMACKey",
    "HMACKeyError",
    "MatchError",
    "PathError",
    "PolicyError",
    "RegistryError",
    "ScopeLevel",
    "ScanContext",
    "compute_digest",
    "digest_equals",
    "parse_digest",
    "validate_repo_path",
    "validate_slug",
]
