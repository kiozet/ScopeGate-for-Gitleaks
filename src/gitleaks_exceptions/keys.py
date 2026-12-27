import base64
import binascii
import hashlib
import hmac
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field

from gitleaks_exceptions.errors import HMACKeyError, PolicyError

HMAC_KEY_ENV = "GITLEAKS_EXCEPTION_HMAC_KEY"
HMAC_KEY_ID_ENV = "GITLEAKS_EXCEPTION_HMAC_KEY_ID"
KEY_BYTES_LENGTH = 32
DIGEST_PREFIX = "hmac-sha256:"
_DIGEST_PATTERN = re.compile(r"hmac-sha256:[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class HMACKey:
    key_id: str
    key_bytes: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.key_id, str) or not self.key_id.strip():
            raise HMACKeyError("hmac key id: must be a non-empty string")
        if not isinstance(self.key_bytes, bytes):
            raise HMACKeyError("hmac key: key material must be bytes")
        if len(self.key_bytes) != KEY_BYTES_LENGTH:
            raise HMACKeyError(
                f"hmac key: key material must be exactly {KEY_BYTES_LENGTH} bytes"
            )

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "HMACKey":
        source = os.environ if env is None else env
        key_id = source.get(HMAC_KEY_ID_ENV, "")
        if not isinstance(key_id, str) or not key_id.strip():
            raise HMACKeyError(f"hmac key id: {HMAC_KEY_ID_ENV} is missing or empty")
        encoded = source.get(HMAC_KEY_ENV, "")
        if not encoded:
            raise HMACKeyError(f"hmac key: {HMAC_KEY_ENV} is missing or empty")
        try:
            key_bytes = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HMACKeyError("hmac key: must be canonical standard base64") from exc
        if len(key_bytes) != KEY_BYTES_LENGTH:
            raise HMACKeyError(
                f"hmac key: base64 must decode to exactly {KEY_BYTES_LENGTH} bytes"
            )
        if base64.b64encode(key_bytes) != encoded.encode("ascii"):
            raise HMACKeyError("hmac key: base64 is not canonical")
        return cls(key_id=key_id, key_bytes=key_bytes)


def compute_digest(key: HMACKey, secret: str) -> str:
    if not isinstance(key, HMACKey):
        raise HMACKeyError("hmac key: expected an HMACKey instance")
    try:
        secret_bytes = secret.encode("utf-8")
    except (AttributeError, UnicodeEncodeError) as exc:
        raise HMACKeyError("secret: must be strict UTF-8 text") from exc
    return DIGEST_PREFIX + hmac.new(key.key_bytes, secret_bytes, hashlib.sha256).hexdigest()


def parse_digest(value: object) -> str:
    if not isinstance(value, str) or _DIGEST_PATTERN.fullmatch(value) is None:
        raise PolicyError(
            "digest: expected 'hmac-sha256:' followed by 64 lowercase hex characters"
        )
    return value


def digest_equals(left: str, right: str) -> bool:
    parse_digest(left)
    parse_digest(right)
    return hmac.compare_digest(left, right)