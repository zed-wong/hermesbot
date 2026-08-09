import base64
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[4]))
from plugins.platforms.mixin.keystore import (  # noqa: E402
    REDACTED_KEYS,
    KeystoreError,
    load_keystore,
    redact_keystore,
    safe_log_dict,
)


def _make_valid_keystore():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )

    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    seed = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    go_format = seed + pub
    return {
        "app_id": str(__import__("uuid").uuid4()),
        "session_id": str(__import__("uuid").uuid4()),
        "server_public_key": base64.urlsafe_b64encode(pub).rstrip(b"=").decode(),
        "session_private_key": base64.urlsafe_b64encode(go_format)
        .rstrip(b"=")
        .decode(),
    }


def _make_valid_keystore_hex():
    """New dashboard format: hex-encoded 32-byte seed / public key."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )

    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    seed = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    return {
        "app_id": str(__import__("uuid").uuid4()),
        "session_id": str(__import__("uuid").uuid4()),
        "server_public_key": pub.hex(),
        "session_private_key": seed.hex(),
    }


def test_load_valid_keystore(tmp_path):
    expected = _make_valid_keystore()
    path = tmp_path / "keystore.json"
    path.write_text(json.dumps(expected), encoding="utf-8")

    loaded = load_keystore(str(path))

    assert loaded == expected
    assert set(expected).issubset(loaded)


def test_load_hex_format_keystore(tmp_path):
    expected = _make_valid_keystore_hex()
    path = tmp_path / "keystore.json"
    path.write_text(json.dumps(expected), encoding="utf-8")

    loaded = load_keystore(str(path))

    assert loaded == expected


def test_load_missing_file(tmp_path):
    with pytest.raises(KeystoreError, match="does not exist"):
        load_keystore(str(tmp_path / "missing.json"))


def test_load_invalid_json(tmp_path):
    path = tmp_path / "keystore.json"
    path.write_text("not valid JSON {{{", encoding="utf-8")

    with pytest.raises(KeystoreError, match="(?:Invalid JSON|JSON)"):
        load_keystore(str(path))


def test_load_missing_required_keys(tmp_path):
    keystore = _make_valid_keystore()
    del keystore["session_private_key"]
    path = tmp_path / "keystore.json"
    path.write_text(json.dumps(keystore), encoding="utf-8")

    with pytest.raises(KeystoreError, match="missing required keys"):
        load_keystore(str(path))


def test_load_empty_app_id(tmp_path):
    keystore = _make_valid_keystore()
    keystore["app_id"] = ""
    path = tmp_path / "keystore.json"
    path.write_text(json.dumps(keystore), encoding="utf-8")

    with pytest.raises(KeystoreError):
        load_keystore(str(path))


def test_load_wrong_key_length(tmp_path):
    keystore = _make_valid_keystore()
    # 40 bytes is invalid in both the hex (must be 32/64) and legacy
    # base64url (must be 32/64) encodings.
    keystore["session_private_key"] = base64.urlsafe_b64encode(b"x" * 40).rstrip(
        b"="
    ).decode()
    path = tmp_path / "keystore.json"
    path.write_text(json.dumps(keystore), encoding="utf-8")

    with pytest.raises(KeystoreError, match="64 or 32 bytes"):
        load_keystore(str(path))


def test_load_wrong_public_key_length(tmp_path):
    keystore = _make_valid_keystore()
    keystore["server_public_key"] = base64.urlsafe_b64encode(b"x" * 16).rstrip(
        b"="
    ).decode()
    path = tmp_path / "keystore.json"
    path.write_text(json.dumps(keystore), encoding="utf-8")

    with pytest.raises(KeystoreError, match="32 or 32 bytes"):
        load_keystore(str(path))


def test_redact_keystore():
    original = {
        "app_id": "application-id",
        "session_private_key": "session-secret",
        "spend_private_key": "spend-secret",
    }

    redacted = redact_keystore(original)

    assert redacted["session_private_key"] == "***REDACTED***"
    assert redacted["spend_private_key"] == "***REDACTED***"
    assert redacted["app_id"] == original["app_id"]
    assert original["session_private_key"] == "session-secret"
    assert original["spend_private_key"] == "spend-secret"
    assert redacted is not original


def test_safe_log_dict_alias():
    keystore = {
        "app_id": "application-id",
        "session_private_key": "session-secret",
        "spend_private_key": "spend-secret",
    }

    assert safe_log_dict(keystore) == redact_keystore(keystore)


def test_redacted_keys_constant():
    assert "session_private_key" in REDACTED_KEYS
    assert "spend_private_key" in REDACTED_KEYS


def test_keystore_from_env_valid():
    from plugins.platforms.mixin.keystore import keystore_from_env

    ks = _make_valid_keystore()
    env = {
        "MIXIN_APP_ID": ks["app_id"],
        "MIXIN_SESSION_ID": ks["session_id"],
        "MIXIN_SERVER_PUBLIC_KEY": ks["server_public_key"],
        "MIXIN_SESSION_PRIVATE_KEY": ks["session_private_key"],
    }

    loaded = keystore_from_env(lambda name, default=None: env.get(name, default))

    assert loaded == {
        "app_id": ks["app_id"],
        "session_id": ks["session_id"],
        "server_public_key": ks["server_public_key"],
        "session_private_key": ks["session_private_key"],
    }


def test_keystore_from_env_none_when_unset():
    from plugins.platforms.mixin.keystore import keystore_from_env

    assert keystore_from_env(lambda name, default=None: default) is None


def test_keystore_from_env_rejects_partial():
    from plugins.platforms.mixin.keystore import KeystoreError, keystore_from_env

    ks = _make_valid_keystore()
    env = {
        "MIXIN_APP_ID": ks["app_id"],
        "MIXIN_SESSION_ID": ks["session_id"],
        # server_public_key / session_private_key missing
    }

    with pytest.raises(KeystoreError, match="incomplete"):
        keystore_from_env(lambda name, default=None: env.get(name, default))


def test_keystore_from_env_validates_key_lengths():
    from plugins.platforms.mixin.keystore import KeystoreError, keystore_from_env

    ks = _make_valid_keystore()
    ks["session_private_key"] = base64.urlsafe_b64encode(b"x" * 16).rstrip(b"=").decode()
    env = {
        "MIXIN_APP_ID": ks["app_id"],
        "MIXIN_SESSION_ID": ks["session_id"],
        "MIXIN_SERVER_PUBLIC_KEY": ks["server_public_key"],
        "MIXIN_SESSION_PRIVATE_KEY": ks["session_private_key"],
    }

    with pytest.raises(KeystoreError, match="64 or 32 bytes"):
        keystore_from_env(lambda name, default=None: env.get(name, default))


def test_keystore_from_env_hex_format():
    from plugins.platforms.mixin.keystore import keystore_from_env

    ks = _make_valid_keystore_hex()
    env = {
        "MIXIN_APP_ID": ks["app_id"],
        "MIXIN_SESSION_ID": ks["session_id"],
        "MIXIN_SERVER_PUBLIC_KEY": ks["server_public_key"],
        "MIXIN_SESSION_PRIVATE_KEY": ks["session_private_key"],
    }

    loaded = keystore_from_env(lambda name, default=None: env.get(name, default))

    assert loaded == ks
