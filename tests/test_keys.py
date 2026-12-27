import base64
import dataclasses
import hashlib
import hmac

import pytest

from gitleaks_exceptions import (
    HMACKey,
    HMACKeyError,
    PolicyError,
    compute_digest,
    digest_equals,
    parse_digest,
)
from gitleaks_exceptions.keys import (
    HMAC_KEY_ENV,
    HMAC_KEY_ID_ENV,
    HMACKeyError as DirectHMACKeyError,
)

SYNTHETIC_KEY_BYTES = bytes(range(32))
SYNTHETIC_CANONICAL_B64 = base64.b64encode(SYNTHETIC_KEY_BYTES).decode("ascii")
SYNTHETIC_KEY_ID = "synthetic-key-1"

KAT_SECRET = "-".join(("synthetic", "exception", "secret", "v1"))
KAT_DIGEST = (
    "hmac-sha256:193b6d5819e7e3f871dbb2984c5de26e09fbfed2916eafeed9876a7288e11a7f"
)

VALID_DIGEST = KAT_DIGEST


def _set_env(monkeypatch, key_id=SYNTHETIC_KEY_ID, key=SYNTHETIC_CANONICAL_B64):
    monkeypatch.setenv(HMAC_KEY_ID_ENV, key_id)
    monkeypatch.setenv(HMAC_KEY_ENV, key)


def test_hmac_key_constructor_accepts_valid():
    key = HMACKey(key_id=SYNTHETIC_KEY_ID, key_bytes=SYNTHETIC_KEY_BYTES)
    assert key.key_id == SYNTHETIC_KEY_ID
    assert key.key_bytes == SYNTHETIC_KEY_BYTES


@pytest.mark.parametrize("key_bytes", [bytes(range(31)), bytes(range(33)), b"", bytes(64)])
def test_hmac_key_constructor_rejects_wrong_length(key_bytes):
    with pytest.raises(HMACKeyError) as excinfo:
        HMACKey(key_id=SYNTHETIC_KEY_ID, key_bytes=key_bytes)
    assert excinfo.value.code == "HMAC_KEY_INVALID"


@pytest.mark.parametrize("key_bytes", ["AAECAw", bytearray(SYNTHETIC_KEY_BYTES), memoryview(SYNTHETIC_KEY_BYTES), None])
def test_hmac_key_constructor_rejects_non_bytes(key_bytes):
    with pytest.raises(HMACKeyError) as excinfo:
        HMACKey(key_id=SYNTHETIC_KEY_ID, key_bytes=key_bytes)
    assert excinfo.value.code == "HMAC_KEY_INVALID"


@pytest.mark.parametrize("key_id", ["", "   ", None, 5, b"id"])
def test_hmac_key_constructor_rejects_invalid_key_id(key_id):
    with pytest.raises(HMACKeyError) as excinfo:
        HMACKey(key_id=key_id, key_bytes=SYNTHETIC_KEY_BYTES)
    assert excinfo.value.code == "HMAC_KEY_INVALID"


def test_hmac_key_is_frozen():
    key = HMACKey(key_id=SYNTHETIC_KEY_ID, key_bytes=SYNTHETIC_KEY_BYTES)
    with pytest.raises(dataclasses.FrozenInstanceError):
        key.key_id = "other"


def test_from_env_accepts_valid_environment(monkeypatch):
    _set_env(monkeypatch)
    key = HMACKey.from_env()
    assert key.key_id == SYNTHETIC_KEY_ID
    assert key.key_bytes == SYNTHETIC_KEY_BYTES


def test_from_env_accepts_explicit_mapping():
    key = HMACKey.from_env(
        {HMAC_KEY_ID_ENV: SYNTHETIC_KEY_ID, HMAC_KEY_ENV: SYNTHETIC_CANONICAL_B64}
    )
    assert key.key_bytes == SYNTHETIC_KEY_BYTES


def test_from_env_requires_key_id(monkeypatch):
    _set_env(monkeypatch)
    monkeypatch.delenv(HMAC_KEY_ID_ENV)
    with pytest.raises(HMACKeyError) as excinfo:
        HMACKey.from_env()
    assert excinfo.value.code == "HMAC_KEY_INVALID"
    assert HMAC_KEY_ID_ENV in str(excinfo.value)


@pytest.mark.parametrize("key_id", ["", "   "])
def test_from_env_rejects_empty_key_id(monkeypatch, key_id):
    _set_env(monkeypatch, key_id=key_id)
    with pytest.raises(HMACKeyError, match=HMAC_KEY_ID_ENV):
        HMACKey.from_env()


def test_from_env_rejects_missing_key(monkeypatch):
    _set_env(monkeypatch)
    monkeypatch.delenv(HMAC_KEY_ENV)
    with pytest.raises(HMACKeyError) as excinfo:
        HMACKey.from_env()
    assert HMAC_KEY_ENV in str(excinfo.value)


def test_from_env_rejects_empty_key(monkeypatch):
    _set_env(monkeypatch, key="")
    with pytest.raises(HMACKeyError, match=HMAC_KEY_ENV):
        HMACKey.from_env()


@pytest.mark.parametrize(
    "encoded",
    [
        "",
        SYNTHETIC_CANONICAL_B64.rstrip("="),
        base64.b64encode(bytes(range(31))).decode("ascii"),
        base64.b64encode(bytes(range(33))).decode("ascii"),
        "not base64!!",
        "!!!!",
        "A" * 43,
    ],
)
def test_from_env_rejects_invalid_base64(monkeypatch, encoded):
    _set_env(monkeypatch, key=encoded)
    with pytest.raises(HMACKeyError) as excinfo:
        HMACKey.from_env()
    assert excinfo.value.code == "HMAC_KEY_INVALID"


def test_from_env_rejects_noncanonical_padding_bits(monkeypatch):
    variant = SYNTHETIC_CANONICAL_B64[:-2] + "9="
    assert base64.b64decode(variant, validate=True) == SYNTHETIC_KEY_BYTES
    _set_env(monkeypatch, key=variant)
    with pytest.raises(HMACKeyError, match="not canonical"):
        HMACKey.from_env()


def test_from_env_error_does_not_leak_secret_material(monkeypatch):
    encoded = "SUPERSECRETSYNTHETICVALUE-not-base64"
    _set_env(monkeypatch, key=encoded)
    with pytest.raises(HMACKeyError) as excinfo:
        HMACKey.from_env()
    assert "SUPERSECRETSYNTHETICVALUE" not in str(excinfo.value)


def test_compute_digest_known_answer():
    key = HMACKey(key_id=SYNTHETIC_KEY_ID, key_bytes=SYNTHETIC_KEY_BYTES)
    assert compute_digest(key, KAT_SECRET) == KAT_DIGEST


def test_compute_digest_matches_stdlib():
    key = HMACKey(key_id=SYNTHETIC_KEY_ID, key_bytes=SYNTHETIC_KEY_BYTES)
    expected = "hmac-sha256:" + hmac.new(
        SYNTHETIC_KEY_BYTES, "other-synthetic-secret".encode("utf-8"), hashlib.sha256
    ).hexdigest()
    assert compute_digest(key, "other-synthetic-secret") == expected


def test_compute_digest_is_deterministic():
    key = HMACKey(key_id=SYNTHETIC_KEY_ID, key_bytes=SYNTHETIC_KEY_BYTES)
    assert compute_digest(key, KAT_SECRET) == compute_digest(key, KAT_SECRET)


def test_compute_digest_does_not_strip_or_normalize():
    key = HMACKey(key_id=SYNTHETIC_KEY_ID, key_bytes=SYNTHETIC_KEY_BYTES)
    base = compute_digest(key, "secret")
    assert compute_digest(key, "secret ") != base
    assert compute_digest(key, "secret\n") != base
    assert compute_digest(key, "secret\r\n") != base


def test_compute_digest_accepts_non_ascii():
    key = HMACKey(key_id=SYNTHETIC_KEY_ID, key_bytes=SYNTHETIC_KEY_BYTES)
    expected = "hmac-sha256:" + hmac.new(
        SYNTHETIC_KEY_BYTES, "sécret-éü".encode("utf-8"), hashlib.sha256
    ).hexdigest()
    assert compute_digest(key, "sécret-éü") == expected


def test_compute_digest_rejects_lone_surrogate():
    key = HMACKey(key_id=SYNTHETIC_KEY_ID, key_bytes=SYNTHETIC_KEY_BYTES)
    with pytest.raises(HMACKeyError) as excinfo:
        compute_digest(key, "\ud800")
    assert excinfo.value.code == "HMAC_KEY_INVALID"


@pytest.mark.parametrize("secret", [b"bytes", 123, None, ["x"]])
def test_compute_digest_rejects_non_string_secret(secret):
    key = HMACKey(key_id=SYNTHETIC_KEY_ID, key_bytes=SYNTHETIC_KEY_BYTES)
    with pytest.raises(HMACKeyError) as excinfo:
        compute_digest(key, secret)
    assert excinfo.value.code == "HMAC_KEY_INVALID"


def test_compute_digest_rejects_non_key():
    with pytest.raises(HMACKeyError) as excinfo:
        compute_digest("not-a-key", KAT_SECRET)
    assert excinfo.value.code == "HMAC_KEY_INVALID"


def test_parse_digest_accepts_valid():
    assert parse_digest(VALID_DIGEST) == VALID_DIGEST


@pytest.mark.parametrize(
    "value",
    [
        "",
        "hmac-sha256:",
        "hmac-sha256:" + "A" * 64,
        "hmac-sha256:" + "0" * 63,
        "hmac-sha256:" + "0" * 65,
        "sha256:" + "0" * 64,
        "hmac-sha256: " + "0" * 64,
        " hmac-sha256:" + "0" * 64,
        VALID_DIGEST + "\n",
        None,
        123,
        b"hmac-sha256:" + b"0" * 64,
    ],
)
def test_parse_digest_rejects_invalid(value):
    with pytest.raises(PolicyError) as excinfo:
        parse_digest(value)
    assert excinfo.value.code == "POLICY_INVALID"


def test_parse_digest_rejects_uppercase_hex():
    upper = "hmac-sha256:" + "ABCDEF" * 10 + "0" * 58
    with pytest.raises(PolicyError):
        parse_digest(upper)


def test_digest_equals_matches_equal_digests():
    assert digest_equals(VALID_DIGEST, KAT_DIGEST) is True


def test_digest_equals_rejects_different_digests():
    other = compute_digest(
        HMACKey(key_id=SYNTHETIC_KEY_ID, key_bytes=bytes(range(1, 33))), KAT_SECRET
    )
    assert digest_equals(VALID_DIGEST, other) is False


@pytest.mark.parametrize("value", ["", "not-a-digest", None])
def test_digest_equals_rejects_malformed(value):
    with pytest.raises(PolicyError) as excinfo:
        digest_equals(value, VALID_DIGEST)
    assert excinfo.value.code == "POLICY_INVALID"


def test_import_surface_matches_package():
    from gitleaks_exceptions import HMACKeyError as PackageHMACKeyError

    assert DirectHMACKeyError is PackageHMACKeyError