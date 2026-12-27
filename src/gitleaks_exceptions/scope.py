import re
from dataclasses import dataclass
from enum import Enum

from gitleaks_exceptions.errors import ContextError

SLUG_MAX_LENGTH = 128
REPOSITORY_ID_MIN = 1
REPOSITORY_ID_MAX = 2**63 - 1
REPOSITORY_NAME_MAX_LENGTH = 256
_SLUG_PATTERN = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_CONTROL_PATTERN = re.compile(r"[\x00-\x1f\x7f]")


def validate_slug(value: object, field: str = "slug") -> str:
    if not isinstance(value, str):
        raise ContextError(f"{field}: expected a string")
    if not value:
        raise ContextError(f"{field}: slug must not be empty")
    if len(value) > SLUG_MAX_LENGTH:
        raise ContextError(f"{field}: slug exceeds {SLUG_MAX_LENGTH} characters")
    if _SLUG_PATTERN.fullmatch(value) is None:
        raise ContextError(
            f"{field}: must use lowercase letters, digits and internal hyphens only"
        )
    return value


def validate_repository_id(value: object, field: str = "repository_id") -> int:
    if type(value) is not int:
        raise ContextError(f"{field}: expected an integer")
    if not REPOSITORY_ID_MIN <= value <= REPOSITORY_ID_MAX:
        raise ContextError(f"{field}: must be within signed 64-bit range")
    return value


def validate_repository_name(value: object, field: str = "repository_name") -> str:
    if not isinstance(value, str):
        raise ContextError(f"{field}: expected a string")
    if not value:
        raise ContextError(f"{field}: must not be empty")
    if _CONTROL_PATTERN.search(value):
        raise ContextError(f"{field}: control characters are not allowed")
    if len(value) > REPOSITORY_NAME_MAX_LENGTH:
        raise ContextError(f"{field}: exceeds {REPOSITORY_NAME_MAX_LENGTH} characters")
    return value


class ScopeLevel(str, Enum):
    GLOBAL = "global"
    ENVIRONMENT = "environment"
    PRODUCT_TYPE = "product_type"
    PRODUCT = "product"


@dataclass(frozen=True, slots=True)
class ScanContext:
    repository_id: int
    repository_name: str
    environment: str
    product_type: str
    product: str

    def __post_init__(self) -> None:
        validate_repository_id(self.repository_id, "repository_id")
        validate_repository_name(self.repository_name, "repository_name")
        validate_slug(self.environment, "environment")
        validate_slug(self.product_type, "product_type")
        validate_slug(self.product, "product")