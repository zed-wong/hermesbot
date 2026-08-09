"""Thin asynchronous client for the Mixin Messenger REST and Blaze APIs."""

from __future__ import annotations

import asyncio
import base64
import gzip
import hashlib
import json
import logging
import random
import time
import uuid
from typing import Any, Awaitable, Callable

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


API_BASE = "https://api.mixin.one"
BLAZE_URL = "wss://blaze.mixin.one"
BLAZE_SUBPROTOCOL = "Mixin-Blaze-1"
JWT_EXPIRE_SECONDS = 30 * 24 * 3600

logger = logging.getLogger(__name__)


class MixinAPIError(Exception):
    """An error response returned by the Mixin REST API."""

    def __init__(self, status: int, code: Any, description: str) -> None:
        self.status = status
        self.code = code
        self.description = description
        super().__init__(f"Mixin API error {code} ({status}): {description}")


class MixinAuthError(Exception):
    """Raised when Mixin rejects Blaze authentication."""


def _b64url_decode(s: str) -> bytes:
    """Decode unpadded base64url text."""
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _b64url_encode(b: bytes) -> str:
    """Encode bytes as unpadded base64url text."""
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _session_seed(raw: str) -> bytes:
    """Extract the 32-byte Ed25519 seed from either keystore encoding.

    New dashboard keystores hex-encode the 32-byte seed (or 64-byte
    ``seed || public``). Legacy Go-format keystores base64url-encode the
    64-byte ``seed || public`` value. Both are accepted; the seed is always
    the first 32 bytes.
    """
    try:
        decoded = bytes.fromhex(raw)
        if len(decoded) in (32, 64):
            return decoded[:32]
    except ValueError:
        pass
    decoded = _b64url_decode(raw)
    if len(decoded) in (32, 64):
        return decoded[:32]
    raise ValueError("Unrecognized session_private_key encoding")


def sign_jwt(
    app_id: str,
    session_id: str,
    private_key: str,
    method: str,
    uri: str,
    body: str,
) -> str:
    """Create an EdDSA JWT authorized for one Mixin API request."""
    now = int(time.time())
    header = {"alg": "EdDSA", "typ": "JWT"}
    payload = {
        "uid": app_id,
        "sid": session_id,
        "iat": now,
        "exp": now + JWT_EXPIRE_SECONDS,
        "jti": str(uuid.uuid4()),
        "sig": hashlib.sha256((method + uri + body).encode()).hexdigest(),
        "scp": "FULL",
    }
    header_part = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    payload_part = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{header_part}.{payload_part}".encode()

    key = Ed25519PrivateKey.from_private_bytes(_session_seed(private_key))
    signature = key.sign(signing_input)
    return f"{signing_input.decode()}.{_b64url_encode(signature)}"


def _unique_conversation_id(user_id: str, recipient_id: str) -> str:
    """Generate the deterministic UUID for a Mixin CONTACT conversation."""
    min_id, max_id = sorted([user_id, recipient_id])
    digest = hashlib.md5((min_id + max_id).encode()).digest()
    value = bytearray(digest)
    value[6] = (value[6] & 0x0F) | 0x30
    value[8] = (value[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(value)))


def encode_text_data(text: str) -> str:
    """Encode UTF-8 text for a Mixin message's ``data_base64`` field."""
    return base64.b64encode(text.encode()).decode()


class MixinClient:
    """Async Mixin REST and Blaze client using bot session credentials."""

    def __init__(
        self,
        app_id: str,
        session_id: str,
        session_private_key: str,
        server_public_key: str | None = None,
    ) -> None:
        self.app_id = app_id
        self.session_id = session_id
        self._priv_b64 = session_private_key
        self.server_public_key = server_public_key

        seed = _session_seed(session_private_key)
        self._ed25519_key = Ed25519PrivateKey.from_private_bytes(seed)
        # Materialize the public key once to validate the complete key setup.
        self._public_key = self._ed25519_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        self._http: httpx.AsyncClient | None = None
        self._blaze_running = False

    @property
    def http(self) -> httpx.AsyncClient:
        """Return the lazily-created shared HTTP client."""
        if self._http is None:
            self._http = httpx.AsyncClient()
        return self._http

    async def _request(
        self, method: str, uri: str, body_obj: Any = None
    ) -> Any:
        body_str = json.dumps(body_obj) if body_obj else ""
        token = sign_jwt(
            self.app_id, self.session_id, self._priv_b64, method, uri, body_str
        )
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "X-Request-Id": str(uuid.uuid4()),
        }
        response = await self.http.request(
            method,
            API_BASE + uri,
            content=body_str,
            headers=headers,
            timeout=30.0,
        )
        if not 200 <= response.status_code < 300:
            try:
                parsed = response.json()
            except (json.JSONDecodeError, ValueError):
                parsed = {}
            error = parsed.get("error", {}) if isinstance(parsed, dict) else {}
            code = error.get("code", "unknown_error")
            description = error.get("description") or response.text or "Unknown error"
            raise MixinAPIError(response.status_code, code, description)

        parsed = response.json()
        if isinstance(parsed, dict) and "data" in parsed:
            return parsed["data"]
        return parsed

    async def get_me(self) -> dict[str, Any]:
        return await self._request("GET", "/me")

    async def send_messages(self, messages: list[dict[str, Any]]) -> None:
        await self._request("POST", "/messages", messages)

    async def acknowledge(self, acks: list[dict[str, Any]]) -> None:
        await self._request("POST", "/acknowledgements", acks)

    async def create_contact_conversation(self, user_id: str) -> str:
        conversation_id = _unique_conversation_id(self.app_id, user_id)
        data = await self._request(
            "POST",
            "/conversations",
            {
                "category": "CONTACT",
                "conversation_id": conversation_id,
                "participants": [{"user_id": user_id}],
            },
        )
        return data.get("conversation_id", conversation_id)

    async def get_conversation(self, conversation_id: str) -> dict[str, Any]:
        return await self._request("GET", f"/conversations/{conversation_id}")

    async def get_user(self, user_id: str) -> dict[str, Any]:
        return await self._request("GET", f"/users/{user_id}")

    async def create_attachment(self) -> dict[str, Any]:
        return await self._request(
            "POST",
            "/attachments",
            {"attachment_id": "", "upload_url": "", "view_url": ""},
        )

    async def upload_attachment(
        self, upload_url: str, data: bytes, mime_type: str
    ) -> None:
        response = await self.http.put(
            upload_url,
            content=data,
            headers={"Content-Type": mime_type},
            timeout=120.0,
        )
        response.raise_for_status()

    async def get_attachment(self, attachment_id: str) -> dict[str, Any]:
        return await self._request("GET", f"/attachments/{attachment_id}")

    async def download_attachment(self, view_url: str) -> bytes:
        response = await self.http.get(view_url, timeout=120.0)
        response.raise_for_status()
        return response.content

    async def close(self) -> None:
        """Close the shared HTTP client, if one was created."""
        if self._http is not None:
            await self._http.aclose()
            self._http = None

    @staticmethod
    async def _send_ws(ws: Any, obj: dict[str, Any]) -> None:
        compressed = gzip.compress(json.dumps(obj).encode())
        await ws.send(compressed)

    async def connect_blaze(
        self,
        on_message: Callable[[dict[str, Any], Any], Awaitable[None]],
        on_connected: Callable[[], Any] | None = None,
    ) -> None:
        """Run the Blaze receive loop, reconnecting until explicitly stopped."""
        self._blaze_running = True
        delay = 1.0
        while self._blaze_running:
            try:
                token = sign_jwt(
                    self.app_id, self.session_id, self._priv_b64, "GET", "/", ""
                )
                from websockets.asyncio.client import connect as ws_connect

                async with ws_connect(
                    BLAZE_URL,
                    subprotocols=[BLAZE_SUBPROTOCOL],
                    additional_headers={"Authorization": f"Bearer {token}"},
                    ping_interval=20,
                    ping_timeout=10,
                    open_timeout=30,
                ) as ws:
                    await self._send_ws(
                        ws,
                        {"id": str(uuid.uuid4()), "action": "LIST_PENDING_MESSAGES"},
                    )
                    if on_connected:
                        on_connected()
                    delay = 1.0
                    while self._blaze_running:
                        raw = await ws.recv()
                        msg = json.loads(gzip.decompress(raw))
                        await on_message(msg, ws)
            except Exception as exc:
                response = getattr(exc, "response", None)
                if getattr(response, "status_code", None) == 401:
                    raise MixinAuthError("Mixin Blaze authentication failed") from exc
                if not self._blaze_running:
                    break
                logger.warning(
                    "Mixin Blaze disconnected: %s, reconnecting in %.1fs",
                    exc,
                    delay,
                )
                await asyncio.sleep(delay)
                delay = min(delay * 2, 60.0)
                delay += random.uniform(0, 1.0)

    def stop_blaze(self) -> None:
        """Request that the Blaze reconnect and receive loops stop."""
        self._blaze_running = False
