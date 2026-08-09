import base64
import hashlib
import json
import sys
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

# Add the hermes-agent root to sys.path so we can import the plugin.
sys.path.insert(0, str(Path(__file__).resolve().parents[4]))

from plugins.platforms.mixin.mixin_client import _b64url_decode, sign_jwt


JWT_LIFETIME_SECONDS = 30 * 24 * 3600
APP_ID = "test-app-id"
SESSION_ID = "test-session-id"


def make_private_key() -> tuple[str, bytes]:
    key = Ed25519PrivateKey.generate()
    public_bytes = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    seed = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    go_format = seed + public_bytes
    private_key_b64 = base64.urlsafe_b64encode(go_format).rstrip(b"=").decode()
    return private_key_b64, public_bytes


def decode_payload(token: str) -> dict:
    return json.loads(_b64url_decode(token.split(".")[1]))


def verify_jwt(token: str, public_bytes: bytes) -> None:
    parts = token.split(".")
    signing_input = (parts[0] + "." + parts[1]).encode()
    signature = _b64url_decode(parts[2])
    public_key = Ed25519PublicKey.from_public_bytes(public_bytes)
    public_key.verify(signature, signing_input)


def test_sign_jwt_produces_valid_signed_token_with_expected_claims():
    private_key_b64, public_bytes = make_private_key()
    method = "POST"
    uri = "/messages"
    body = '{"message":"hello"}'

    token = sign_jwt(APP_ID, SESSION_ID, private_key_b64, method, uri, body)
    parts = token.split(".")

    assert len(parts) == 3
    assert json.loads(_b64url_decode(parts[0])) == {"alg": "EdDSA", "typ": "JWT"}

    payload = decode_payload(token)
    assert set(payload) == {"uid", "sid", "iat", "exp", "jti", "sig", "scp"}
    assert payload["uid"] == APP_ID
    assert payload["sid"] == SESSION_ID
    assert payload["scp"] == "FULL"
    assert payload["sig"] == hashlib.sha256((method + uri + body).encode()).hexdigest()
    assert abs((payload["exp"] - payload["iat"]) - JWT_LIFETIME_SECONDS) <= 1
    verify_jwt(token, public_bytes)


def test_sign_jwt_accepts_hex_seed_private_key():
    # New dashboard keystores hex-encode the 32-byte Ed25519 seed.
    key = Ed25519PrivateKey.generate()
    seed = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    public_bytes = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    hex_seed = seed.hex()

    token = sign_jwt(APP_ID, SESSION_ID, hex_seed, "GET", "/me", "")

    assert len(token.split(".")) == 3
    verify_jwt(token, public_bytes)


def test_sign_jwt_accepts_hex_seed_plus_public_64b():
    # Some new keystores hex-encode seed || public (64 bytes).
    key = Ed25519PrivateKey.generate()
    seed = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    public_bytes = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    hex_full = (seed + public_bytes).hex()

    token = sign_jwt(APP_ID, SESSION_ID, hex_full, "GET", "/me", "")

    assert len(token.split(".")) == 3
    verify_jwt(token, public_bytes)


def test_sign_jwt_request_details_change_digest_and_token():
    private_key_b64, _ = make_private_key()

    first = sign_jwt(APP_ID, SESSION_ID, private_key_b64, "GET", "/me", "")
    second = sign_jwt(
        APP_ID,
        SESSION_ID,
        private_key_b64,
        "POST",
        "/messages",
        '{"message":"different"}',
    )

    assert decode_payload(first)["sig"] != decode_payload(second)["sig"]
    assert first != second


def test_sign_jwt_jti_is_a_unique_uuid_for_each_call():
    private_key_b64, _ = make_private_key()

    first = decode_payload(sign_jwt(APP_ID, SESSION_ID, private_key_b64, "GET", "/me", ""))
    second = decode_payload(sign_jwt(APP_ID, SESSION_ID, private_key_b64, "GET", "/me", ""))

    assert uuid.UUID(first["jti"]).version == 4
    assert uuid.UUID(second["jti"]).version == 4
    assert first["jti"] != second["jti"]
