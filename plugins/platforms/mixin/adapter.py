"""Mixin Messenger platform adapter for the Hermes Agent gateway."""

import asyncio
import base64
import json
import logging
import mimetypes
import os
import re
import uuid
from typing import Any, Dict, List, Optional

from agent.secret_scope import UnscopedSecretError as _UnscopedSecretError
from agent.secret_scope import get_secret as _scoped_get_secret

from gateway.platforms.base import (
    BasePlatformAdapter,
    SendResult,
    MessageEvent,
    MessageType,
    cache_image_from_bytes,
    cache_audio_from_bytes,
    cache_video_from_bytes,
    cache_document_from_bytes,
)
from gateway.config import Platform

from .keystore import (
    load_keystore,
    keystore_from_env,
    KeystoreError,
    safe_log_dict,
)
from .identity import MixinIdentityResolver
from .mixin_client import (
    MixinClient,
    MixinAPIError,
    MixinAuthError,
    encode_text_data,
    _unique_conversation_id,
    _b64url_decode,
    _b64url_encode,
)


logger = logging.getLogger(__name__)


def _get_scoped_secret(name, default=None):
    """Read a profile-scoped value, falling back for the default profile."""
    try:
        val = _scoped_get_secret(name, default)
    except _UnscopedSecretError:
        val = os.getenv(name)
    return val if val is not None else default


_MIXIN_CATEGORY_MAP = {
    "PLAIN_TEXT": MessageType.TEXT,
    "PLAIN_POST": MessageType.TEXT,
    "PLAIN_LINK": MessageType.TEXT,
    "PLAIN_IMAGE": MessageType.PHOTO,
    "PLAIN_AUDIO": MessageType.VOICE,
    "PLAIN_CONTACT": MessageType.TEXT,
    "PLAIN_TRANSCRIPT": MessageType.TEXT,
    "PLAIN_LOCATION": MessageType.LOCATION,
    "PLAIN_LIVE": MessageType.VIDEO,
    "PLAIN_VIDEO": MessageType.VIDEO,
    "PLAIN_STICKER": MessageType.STICKER,
    "PLAIN_DATA": MessageType.DOCUMENT,
    "APP_CARD": MessageType.TEXT,
    "APP_BUTTON_GROUP": MessageType.TEXT,
}

MIXIN_MAX_MESSAGE_LENGTH = 8000
ACK_BATCH_SIZE = 100
ACK_FLUSH_INTERVAL = 0.5


def _strip_markdown_static(text: str) -> str:
    """Remove common Markdown syntax for Mixin's plain-text renderer."""
    text = re.sub(
        r"```(?:\w+)?\n?(.*?)```",
        lambda m: m.group(1).strip("\n"),
        text,
        flags=re.DOTALL,
    )
    text = re.sub(r"!\[[^\]]*\]\([^)]+\)", "", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    text = re.sub(r"^\s{0,3}#{1,6}\s+", "", text, flags=re.MULTILINE)
    text = re.sub(r"\*\*(.+?)\*\*|__(.+?)__", lambda m: m.group(1) or m.group(2), text)
    text = re.sub(r"(?<!\*)\*([^*\n]+)\*(?!\*)", r"\1", text)
    text = re.sub(r"(?<!\w)_([^_\n]+)_(?!\w)", r"\1", text)
    return re.sub(r"`([^`]+)`", r"\1", text)


def _structured_message_text(category: str, raw_data: bytes) -> str:
    """Render Mixin's JSON-only categories as useful agent-readable text."""
    try:
        payload = json.loads(raw_data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return f"[{category}]"

    if category == "PLAIN_CONTACT":
        name = payload.get("full_name") or payload.get("name")
        user_id = payload.get("user_id")
        return f"[contact: {' — '.join(part for part in (name, user_id) if part) or 'unknown'}]"

    if category == "PLAIN_LOCATION":
        name = payload.get("name") or payload.get("address") or "location"
        latitude = payload.get("latitude")
        longitude = payload.get("longitude")
        coordinates = (
            f"{latitude}, {longitude}"
            if latitude is not None and longitude is not None
            else ""
        )
        return f"[location: {' — '.join(part for part in (name, coordinates) if part)}]"

    if category == "PLAIN_LIVE":
        title = payload.get("title") or "live stream"
        url = payload.get("url")
        return f"[live: {' — '.join(part for part in (title, url) if part)}]"

    if category == "APP_CARD":
        parts = [payload.get("title"), payload.get("description"), payload.get("action")]
        for action in payload.get("actions") or []:
            if isinstance(action, dict):
                parts.append(action.get("action"))
        return f"[card: {' — '.join(str(part) for part in parts if part)}]"

    if category == "APP_BUTTON_GROUP":
        buttons = payload if isinstance(payload, list) else []
        labels = []
        for button in buttons:
            if isinstance(button, dict):
                label = button.get("label")
                action = button.get("action")
                if label and action:
                    labels.append(f"{label}: {action}")
                elif label:
                    labels.append(str(label))
        return f"[buttons: {' | '.join(labels)}]" if labels else "[buttons]"

    return f"[{category}]"


class MixinAdapter(BasePlatformAdapter):
    """Relay messages between Mixin Messenger and Hermes Agent."""

    def __init__(self, config, **kwargs):
        super().__init__(config=config, platform=Platform("mixin"))
        extra = getattr(config, "extra", {}) or {}

        self._client: Optional[MixinClient] = None
        self._keystore: dict = {}
        self._blaze_task: Optional[asyncio.Task] = None
        self._lock_key: Optional[str] = None
        self._pending_acks: list[dict] = []
        self._ack_lock = asyncio.Lock()
        self._ack_flush_task: Optional[asyncio.Task] = None
        # Mixin's REST send API requires the recipient alongside a
        # conversation.  Blaze events carry it as ``user_id``, while the
        # BasePlatformAdapter send contract only carries ``chat_id``.
        self._conversation_recipients: dict[str, str] = {}
        self._identity_resolver: Optional[MixinIdentityResolver] = None

        keystore = None
        try:
            keystore = keystore_from_env(_get_scoped_secret)
        except KeystoreError as exc:
            logger.error("Mixin: incomplete env config: %s", exc)
        if keystore is None:
            keystore_path = (
                _get_scoped_secret("MIXIN_KEYSTORE_PATH")
                or extra.get("keystore_path", "")
            )
            if keystore_path:
                try:
                    keystore = load_keystore(keystore_path)
                except KeystoreError as exc:
                    logger.error("Mixin: unable to load keystore: %s", exc)

        if keystore:
            self._keystore = keystore
            logger.debug("Mixin: loaded keystore %s", safe_log_dict(self._keystore))
            self._client = MixinClient(
                self._keystore["app_id"],
                self._keystore["session_id"],
                self._keystore["session_private_key"],
                self._keystore.get("server_public_key"),
            )
            self._identity_resolver = MixinIdentityResolver(self._client)

        self.allowed_users = extra.get("allowed_users", [])
        max_msg = extra.get("max_message_length")
        if max_msg is None:
            try:
                from gateway.platform_registry import platform_registry
                entry = platform_registry.get("mixin")
                if entry and entry.max_message_length:
                    max_msg = entry.max_message_length
            except Exception:
                pass
        try:
            self.max_message_length = int(max_msg or MIXIN_MAX_MESSAGE_LENGTH)
        except (TypeError, ValueError):
            self.max_message_length = MIXIN_MAX_MESSAGE_LENGTH

    @property
    def name(self) -> str:
        return "Mixin"

    async def connect(self, *, is_reconnect=False) -> bool:
        """Start the Blaze receive loop and acknowledgement worker."""
        if self._client is None:
            logger.error("Mixin: keystore is not configured")
            self._set_fatal_error("config_missing", "Mixin keystore is not configured", retryable=False)
            return False
        try:
            from gateway.status import acquire_scoped_lock, release_scoped_lock
            lock_key = self._keystore["app_id"]
            if not acquire_scoped_lock("mixin", lock_key):
                self._set_fatal_error("lock_conflict", "Mixin app is in use by another profile", retryable=False)
                return False
            self._lock_key = lock_key
        except ImportError:
            self._lock_key = None

        self._blaze_task = asyncio.create_task(self._run_blaze())
        self._ack_flush_task = asyncio.create_task(self._ack_flush_loop())
        return True

    async def _run_blaze(self):
        """Run Blaze until stopped, translating terminal errors to gateway state."""
        def on_connected():
            self._mark_connected()

        async def on_message(msg, ws):
            await self._handle_blaze_message(msg, ws)

        try:
            await self._client.connect_blaze(on_message=on_message, on_connected=on_connected)
        except asyncio.CancelledError:
            raise
        except MixinAuthError as exc:
            self._set_fatal_error("auth_failed", str(exc), retryable=False)
        except Exception as exc:
            logger.error("Mixin: Blaze loop failed: %s", exc)
            self._set_fatal_error("connection_lost", str(exc), retryable=True)

    async def disconnect(self):
        """Stop background work, flush reads, close HTTP, and release the lock."""
        if self._client:
            self._client.stop_blaze()
        for task in (self._blaze_task, self._ack_flush_task):
            if task and not task.done():
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
        await self._flush_acks()
        if self._client:
            await self._client.close()
        if self._lock_key:
            try:
                from gateway.status import release_scoped_lock
                release_scoped_lock("mixin", self._lock_key)
            except Exception:
                pass
            self._lock_key = None
        self._mark_disconnected()

    async def send(self, chat_id, content, reply_to=None, metadata=None) -> SendResult:
        """Send plain text, batching all split chunks in one API request."""
        if self._client is None:
            return SendResult(success=False, error="Mixin client not initialized")
        recipient_id = self._conversation_recipients.get(chat_id)
        chunks = self._split_text(self._strip_markdown(content), self.max_message_length)
        messages = [
            {
                "conversation_id": chat_id,
                **({"recipient_id": recipient_id} if recipient_id else {}),
                "message_id": str(uuid.uuid4()),
                "category": "PLAIN_TEXT",
                "data_base64": encode_text_data(chunk),
                "status": "SENT",
            }
            for chunk in chunks
        ]
        try:
            await self._client.send_messages(messages)
            return SendResult(success=True, message_id=messages[-1]["message_id"])
        except MixinAPIError as exc:
            return SendResult(success=False, error=str(exc), retryable=True)

    async def send_image(self, chat_id, image_url, caption=None, reply_to=None, metadata=None) -> SendResult:
        """Download, upload, and send an image attachment."""
        if self._client is None:
            return SendResult(success=False, error="Mixin client not initialized")
        recipient_id = self._conversation_recipients.get(chat_id)
        try:
            response = await self._client.http.get(image_url, timeout=120.0)
            response.raise_for_status()
            image_bytes = response.content
            mime_type = mimetypes.guess_type(image_url.split("?", 1)[0])[0] or "image/jpeg"
            att = await self._client.create_attachment()
            await self._client.upload_attachment(att["upload_url"], image_bytes, mime_type)
            payload = {
                "attachment_id": att["attachment_id"], "mime_type": mime_type,
                "width": 0, "height": 0, "size": len(image_bytes), "thumbnail": "",
            }
            messages = [{
                "conversation_id": chat_id, "message_id": str(uuid.uuid4()),
                **({"recipient_id": recipient_id} if recipient_id else {}),
                "category": "PLAIN_IMAGE",
                "data_base64": _b64url_encode(json.dumps(payload).encode()), "status": "SENT",
            }]
            if caption:
                messages.append({
                    "conversation_id": chat_id, "message_id": str(uuid.uuid4()),
                    **({"recipient_id": recipient_id} if recipient_id else {}),
                    "category": "PLAIN_TEXT", "data_base64": encode_text_data(self._strip_markdown(caption)),
                    "status": "SENT",
                })
            await self._client.send_messages(messages)
            return SendResult(success=True, message_id=messages[-1]["message_id"])
        except Exception as exc:
            return SendResult(success=False, error=str(exc))

    async def send_typing(self, chat_id, metadata=None) -> None:
        """Mixin's bot API has no typing indicator."""
        return None

    async def get_chat_info(self, chat_id) -> Dict[str, Any]:
        """Return a defensive summary of a Mixin conversation."""
        try:
            data = await self._client.get_conversation(chat_id)
            if data.get("category") == "GROUP":
                return {"name": data.get("name", chat_id), "type": "group", "chat_id": chat_id}
            participant_id = next(
                (p.get("user_id") for p in data.get("participants", [])
                 if p.get("user_id") != self._keystore.get("app_id")), None
            )
            name = chat_id
            if participant_id:
                user = await self._client.get_user(participant_id)
                name = user.get("full_name") or user.get("identity_number") or participant_id
            return {"name": name, "type": "dm", "chat_id": chat_id}
        except Exception:
            return {"name": chat_id, "type": "dm", "chat_id": chat_id}

    async def _handle_blaze_message(self, msg, ws):
        """Normalize one Blaze message; errors are contained and reads are acknowledged."""
        message_id = None
        should_ack = False
        flush_now = False
        try:
            if msg.get("action") != "CREATE_MESSAGE":
                return
            if msg.get("error"):
                logger.warning("Mixin: Blaze message error: %s", msg["error"])
                return
            data = msg.get("data", {})
            conversation_id = data.get("conversation_id")
            user_id = data.get("user_id")
            message_id = data.get("message_id")
            category = data.get("category", "")
            data_b64 = data.get("data", "")
            representative_id = data.get("representative_id")
            app_id = self._keystore.get("app_id")
            if user_id == app_id or representative_id == app_id:
                return
            should_ack = bool(message_id)
            if conversation_id and user_id:
                self._conversation_recipients[conversation_id] = user_id
            if self.allowed_users and user_id not in self.allowed_users:
                logger.debug("Mixin: ignoring unauthorized user %s", user_id)
                return
            if category not in _MIXIN_CATEGORY_MAP or category.startswith(("ENCRYPTED_", "SYSTEM_")):
                logger.debug("Mixin: ignoring unsupported category %s", category)
                return

            raw_data = _b64url_decode(data_b64) if data_b64 else b""
            media_urls: List[str] = []
            media_types: List[str] = []
            if category in {"PLAIN_TEXT", "PLAIN_POST", "PLAIN_LINK", "PLAIN_TRANSCRIPT"}:
                text = raw_data.decode("utf-8", errors="replace")
            elif category == "PLAIN_STICKER":
                text = "[sticker]"
                try:
                    sticker_id = json.loads(raw_data).get("sticker_id")
                    if sticker_id:
                        text = f"[sticker: {sticker_id}]"
                except Exception:
                    pass
            elif category in {
                "PLAIN_CONTACT",
                "PLAIN_LOCATION",
                "PLAIN_LIVE",
                "APP_CARD",
                "APP_BUTTON_GROUP",
            }:
                text = _structured_message_text(category, raw_data)
            else:
                details = json.loads(raw_data.decode("utf-8"))
                attachment_id = details["attachment_id"]
                att_info = await self._client.get_attachment(attachment_id)
                file_bytes = await self._client.download_attachment(att_info["view_url"])
                mime_type = details.get("mime_type") or "application/octet-stream"
                ext = mimetypes.guess_extension(mime_type) or ""
                if category == "PLAIN_IMAGE":
                    local_path = cache_image_from_bytes(file_bytes, ext or ".jpg")
                elif category == "PLAIN_AUDIO":
                    local_path = cache_audio_from_bytes(file_bytes, ext or ".ogg")
                elif category == "PLAIN_VIDEO":
                    local_path = cache_video_from_bytes(file_bytes, ext or ".mp4")
                else:
                    filename = details.get("name") or details.get("filename") or f"document{ext}"
                    local_path = cache_document_from_bytes(file_bytes, filename)
                media_urls = [local_path]
                media_types = [mime_type]
                text = f"[{category}]"

            chat_type = "dm" if conversation_id == _unique_conversation_id(app_id, user_id) else "group"
            # Mixin's user_id is the durable account key. Resolve profile data
            # only for display, without allowing a failed lookup to merge users.
            identity = await self._identity_resolver.resolve(user_id) if self._identity_resolver else None
            display_name = identity.display_name if identity else user_id
            source = self.build_source(
                chat_id=conversation_id,
                # DMs should be listed under the sender instead of the shared
                # platform/bot identity. Groups retain their conversation key.
                chat_name=display_name if chat_type == "dm" else conversation_id,
                chat_type=chat_type,
                user_id=user_id,
                user_name=display_name,
            )
            event = MessageEvent(
                text=text, message_type=_MIXIN_CATEGORY_MAP[category], source=source,
                message_id=message_id, raw_message=data,
                media_urls=media_urls, media_types=media_types,
                reply_to_message_id=data.get("quote_message_id"),
            )
            await self.handle_message(event)
        except Exception:
            logger.exception("Mixin: error handling Blaze message")
        finally:
            if should_ack:
                async with self._ack_lock:
                    self._pending_acks.append({"message_id": message_id, "status": "READ"})
                    flush_now = len(self._pending_acks) >= ACK_BATCH_SIZE
                if flush_now:
                    await self._flush_acks()

    async def _ack_flush_loop(self):
        """Periodically flush accumulated read acknowledgements."""
        while True:
            await asyncio.sleep(ACK_FLUSH_INTERVAL)
            await self._flush_acks()

    async def _flush_acks(self):
        """Send pending acknowledgements without risking message delivery."""
        async with self._ack_lock:
            acks = self._pending_acks[:]
            self._pending_acks.clear()
        if acks and self._client:
            try:
                await self._client.acknowledge(acks)
            except Exception as exc:
                logger.warning("Mixin: failed to acknowledge messages: %s", exc)

    def _strip_markdown(self, text: str) -> str:
        """Remove common Markdown syntax."""
        return _strip_markdown_static(text)

    def _split_text(self, content: str, max_length: int) -> List[str]:
        """Split text at paragraph and line boundaries before hard limits."""
        if not content:
            return [""]
        chunks: List[str] = []
        current = ""
        for paragraph in content.split("\n\n"):
            units = paragraph.split("\n") if len(paragraph) > max_length else [paragraph]
            for unit in units:
                pieces = [unit[i:i + max_length] for i in range(0, len(unit), max_length)] or [""]
                for piece in pieces:
                    separator = "\n\n" if current and unit == paragraph else "\n"
                    candidate = current + (separator if current else "") + piece
                    if len(candidate) <= max_length:
                        current = candidate
                    else:
                        if current:
                            chunks.append(current)
                        current = piece
        if current or not chunks:
            chunks.append(current)
        return chunks


def _resolve_keystore() -> Optional[dict]:
    """Resolve a validated keystore from env identity vars or keystore path."""
    try:
        ks = keystore_from_env(_get_scoped_secret)
        if ks is not None:
            return ks
    except KeystoreError:
        return None
    path = _get_scoped_secret("MIXIN_KEYSTORE_PATH", "")
    if not path:
        return None
    try:
        return load_keystore(path)
    except KeystoreError:
        return None


def check_requirements() -> bool:
    """Return whether the environment provides a valid Mixin identity."""
    return _resolve_keystore() is not None


def validate_config(config) -> bool:
    """Return whether config or the environment contains a valid identity."""
    extra = getattr(config, "extra", {}) or {}
    if _resolve_keystore() is not None:
        return True
    path = extra.get("keystore_path", "")
    if not path:
        return False
    try:
        load_keystore(path)
        return True
    except KeystoreError:
        return False


def is_connected(config) -> bool:
    """Treat a loadable keystore as configured for status reporting."""
    return validate_config(config)


def _env_enablement() -> dict | None:
    """Seed platform configuration from Mixin environment values."""
    try:
        ks = keystore_from_env(_get_scoped_secret)
    except KeystoreError:
        ks = None
    if ks is None:
        path = _get_scoped_secret("MIXIN_KEYSTORE_PATH", "")
        if not path:
            return None
        seed = {"keystore_path": path}
    else:
        seed = {
            "app_id": ks["app_id"],
            "session_id": ks["session_id"],
            "server_public_key": ks["server_public_key"],
            "session_private_key": ks["session_private_key"],
        }
    allowed = _get_scoped_secret("MIXIN_ALLOWED_USERS", "")
    if allowed:
        seed["allowed_users"] = [u.strip() for u in allowed.split(",") if u.strip()]
    home = _get_scoped_secret("MIXIN_HOME_CHANNEL", "")
    if home:
        seed["home_channel"] = {"chat_id": home, "name": "Mixin"}
    return seed


async def _standalone_send(pconfig, chat_id, message, *, thread_id=None, media_files=None, force_document=False) -> Dict[str, Any]:
    """Send a cron message with an ephemeral Mixin client."""
    extra = getattr(pconfig, "extra", {}) or {}
    ks = _resolve_keystore()
    if ks is None:
        path = extra.get("keystore_path", "")
        if not path:
            return {"error": "Mixin standalone send: MIXIN identity not configured"}
        try:
            ks = load_keystore(path)
        except KeystoreError as exc:
            return {"error": f"Mixin standalone send: {exc}"}
    client = MixinClient(
        app_id=ks["app_id"], session_id=ks["session_id"],
        session_private_key=ks["session_private_key"],
        server_public_key=ks.get("server_public_key"),
    )
    try:
        msg_id = str(uuid.uuid4())
        messages = [{
            "conversation_id": chat_id, "message_id": msg_id, "category": "PLAIN_TEXT",
            "data_base64": encode_text_data(_strip_markdown_static(message)), "status": "SENT",
        }]
        try:
            await client.send_messages(messages)
        except MixinAPIError:
            messages[0]["conversation_id"] = await client.create_contact_conversation(chat_id)
            await client.send_messages(messages)
        return {"success": True, "message_id": msg_id}
    except Exception as exc:
        return {"error": f"Mixin standalone send failed: {exc}"}
    finally:
        await client.close()


def register(ctx):
    """Register Mixin Messenger with the platform plugin registry."""
    ctx.register_platform(
        name="mixin",
        label="Mixin Messenger",
        adapter_factory=lambda cfg: MixinAdapter(cfg),
        check_fn=check_requirements,
        validate_config=validate_config,
        is_connected=is_connected,
        required_env=[],
        install_hint="No extra packages needed (uses venv cryptography/httpx/websockets)",
        env_enablement_fn=_env_enablement,
        cron_deliver_env_var="MIXIN_HOME_CHANNEL",
        standalone_sender_fn=_standalone_send,
        allowed_users_env="MIXIN_ALLOWED_USERS",
        allow_all_env="MIXIN_ALLOW_ALL_USERS",
        max_message_length=MIXIN_MAX_MESSAGE_LENGTH,
        emoji="🔷",
        pii_safe=False,
        allow_update_command=True,
        platform_hint=(
            "You are chatting via Mixin Messenger. Plain text only — the client does "
            "not render markdown. Keep replies concise."
        ),
    )
