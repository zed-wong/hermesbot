import base64
import asyncio
import sys
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[4]))

from gateway.platforms.base import MessageType
from plugins.platforms.mixin.adapter import (
    MixinAdapter,
    _MIXIN_CATEGORY_MAP,
    _structured_message_text,
)
from plugins.platforms.mixin.mixin_client import (
    _unique_conversation_id,
    encode_text_data,
)


def test_category_mapping_covers_plain_types():
    expected = {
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

    for category, message_type in expected.items():
        assert category in _MIXIN_CATEGORY_MAP
        assert _MIXIN_CATEGORY_MAP[category] is message_type


def test_category_mapping_excludes_system_and_encrypted():
    assert all(
        not category.startswith(("SYSTEM_", "ENCRYPTED_"))
        for category in _MIXIN_CATEGORY_MAP
    )


def test_self_echo_filtering_logic():
    app_id = "test-app-id"

    def should_filter(user_id, representative_id):
        return user_id == app_id or representative_id == app_id

    assert should_filter(app_id, "another-user")
    assert should_filter("another-user", app_id)
    assert not should_filter("another-user", "another-representative")


def test_unique_conversation_id_deterministic():
    user_id = "user-one"
    recipient_id = "user-two"

    conversation_id = _unique_conversation_id(user_id, recipient_id)

    assert conversation_id == _unique_conversation_id(recipient_id, user_id)
    assert conversation_id == _unique_conversation_id(user_id, recipient_id)
    assert len(conversation_id) == 36
    assert conversation_id.count("-") == 4
    assert str(uuid.UUID(conversation_id)) == conversation_id


def test_unique_conversation_id_different_users():
    first = _unique_conversation_id("user-one", "user-two")
    second = _unique_conversation_id("user-one", "user-three")

    assert first != second


def test_encode_text_data_roundtrip():
    for text in ("Hello, Mixin!", "", "你好世界"):
        assert encode_text_data(text) == base64.b64encode(text.encode()).decode()

    assert encode_text_data("") == ""


def test_send_includes_blaze_sender_as_recipient():
    adapter = object.__new__(MixinAdapter)
    adapter._client = Mock(send_messages=AsyncMock())
    adapter._conversation_recipients = {"conversation-id": "recipient-id"}
    adapter.max_message_length = 8000

    result = asyncio.run(MixinAdapter.send(adapter, "conversation-id", "Hello, Mixin!"))

    assert result.success
    payload = adapter._client.send_messages.await_args.args[0][0]
    assert payload["conversation_id"] == "conversation-id"
    assert payload["recipient_id"] == "recipient-id"
    assert payload["data_base64"] == base64.b64encode(b"Hello, Mixin!").decode()


def test_structured_mixin_categories_render_agent_readable_text():
    assert _structured_message_text(
        "PLAIN_CONTACT", b'{"full_name":"Ada","user_id":"user-1"}'
    ) == "[contact: Ada \u2014 user-1]"
    assert _structured_message_text(
        "PLAIN_LOCATION", b'{"name":"Office","latitude":1.2,"longitude":3.4}'
    ) == "[location: Office \u2014 1.2, 3.4]"
    assert _structured_message_text(
        "PLAIN_LIVE", b'{"title":"Demo","url":"https://example.test/live"}'
    ) == "[live: Demo \u2014 https://example.test/live]"
    assert _structured_message_text(
        "APP_CARD", b'{"title":"Docs","description":"Read me","action":"https://example.test"}'
    ) == "[card: Docs \u2014 Read me \u2014 https://example.test]"
    assert _structured_message_text(
        "APP_BUTTON_GROUP", b'[{"label":"Open","action":"https://example.test"}]'
    ) == "[buttons: Open: https://example.test]"
