"""Loading, validation, and safe logging helpers for Mixin keystores."""

import base64
import json
from pathlib import Path


REDACTED_KEYS = frozenset({"session_private_key", "spend_private_key"})
"""Keystore fields that must not appear in logs."""


class KeystoreError(ValueError):
    """Raised when a Mixin keystore cannot be loaded or is invalid."""


# Env-var names the plugin accepts for identity (alternative to the JSON file).
KEYSTORE_ENV_VARS = (
    "MIXIN_APP_ID",
    "MIXIN_SESSION_ID",
    "MIXIN_SERVER_PUBLIC_KEY",
    "MIXIN_SESSION_PRIVATE_KEY",
)

def _decode_key(data: dict, key: str, expected_length: int) -> None:
    """Validate a keystore field in either dashboard encoding.

    New-format keystores hex-encode the 32-byte Ed25519 seed (private key) and
    32-byte public key. Legacy Go-format keystores base64url-encode 64 bytes
    (seed || public) for the private key and 32 bytes for the public key.
    """
    encoded = data.get(key)
    if not isinstance(encoded, str):
        raise KeystoreError(f"Keystore field '{key}' must be a string")

    # New dashboard format: hex-encoded.
    try:
        decoded = bytes.fromhex(encoded)
        if len(decoded) in (expected_length, 32):
            return
    except ValueError:
        pass

    # Legacy format: unpadded base64url.
    padded = encoded + "=" * (-len(encoded) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded)
    except (ValueError, base64.binascii.Error) as exc:
        raise KeystoreError(
            f"Keystore field '{key}' is not valid hex or base64url data"
        ) from exc

    if len(decoded) not in (expected_length, 32):
        raise KeystoreError(
            f"Keystore field '{key}' must decode to {expected_length} or 32 bytes "
            f"(got {len(decoded)})"
        )


def _validate_keystore(data: dict) -> dict:
    """Validate keystore fields in a loaded mapping, returning it unchanged."""
    required_keys = {
        "app_id",
        "session_id",
        "server_public_key",
        "session_private_key",
    }
    missing = sorted(required_keys - data.keys())
    if missing:
        raise KeystoreError(f"Keystore is missing required keys: {', '.join(missing)}")

    for key in ("app_id", "session_id"):
        if not isinstance(data[key], str) or not data[key]:
            raise KeystoreError(f"Keystore field '{key}' must be a non-empty string")

    _decode_key(data, "session_private_key", 64)
    _decode_key(data, "server_public_key", 32)
    return data


def load_keystore(path: str) -> dict:
    """Load and validate a Mixin Messenger ``keystore.json`` file.

    Args:
        path: Path to the JSON keystore file.

    Returns:
        The parsed keystore dictionary.

    Raises:
        KeystoreError: If the file cannot be loaded or its contents are invalid.
    """
    keystore_path = Path(path)
    try:
        raw_data = keystore_path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise KeystoreError(f"Keystore file does not exist: {path}") from exc
    except OSError as exc:
        raise KeystoreError(f"Unable to read keystore file '{path}': {exc}") from exc

    try:
        data = json.loads(raw_data)
    except json.JSONDecodeError as exc:
        raise KeystoreError(f"Invalid JSON in keystore file '{path}': {exc}") from exc

    if not isinstance(data, dict):
        raise KeystoreError("Keystore JSON must contain an object")

    return _validate_keystore(data)


def keystore_from_env(getter) -> dict | None:
    """Build a validated keystore from ``MIXIN_*`` environment variables.

    Args:
        getter: Callable ``(name, default) -> str | None`` used to read env
            values (e.g. ``_get_scoped_secret``).

    Returns:
        A validated keystore dict, or ``None`` when no identity env vars are set.

    Raises:
        KeystoreError: If the env vars are partially set or invalid.
    """
    values = {name: getter(name, "") or "" for name in KEYSTORE_ENV_VARS}
    if not any(values.values()):
        return None
    missing = [name for name in KEYSTORE_ENV_VARS if not values[name]]
    if missing:
        raise KeystoreError(
            f"Mixin env config is incomplete — missing: {', '.join(missing)}"
        )
    data = {
        "app_id": values["MIXIN_APP_ID"],
        "session_id": values["MIXIN_SESSION_ID"],
        "server_public_key": values["MIXIN_SERVER_PUBLIC_KEY"],
        "session_private_key": values["MIXIN_SESSION_PRIVATE_KEY"],
    }
    return _validate_keystore(data)


def redact_keystore(data: dict) -> dict:
    """Return a shallow copy with private key values replaced for safe logging."""
    redacted = data.copy()
    for key in REDACTED_KEYS:
        if key in redacted:
            redacted[key] = "***REDACTED***"
    return redacted


def safe_log_dict(data: dict) -> dict:
    """Return a logging-safe copy of a Mixin keystore dictionary."""
    return redact_keystore(data)
