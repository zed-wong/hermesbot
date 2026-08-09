import asyncio
import sys
from pathlib import Path
from unittest.mock import AsyncMock, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[4]))

from plugins.platforms.mixin.identity import MixinIdentityResolver


def test_identity_uses_stable_id_and_caches_display_profile():
    client = Mock(get_user=AsyncMock(return_value={
        "full_name": "Ada Lovelace",
        "identity_number": "70001001",
        "avatar_url": "https://example.test/ada.png",
    }))
    resolver = MixinIdentityResolver(client)

    first = asyncio.run(resolver.resolve("mixin-user-uuid"))
    second = asyncio.run(resolver.resolve("mixin-user-uuid"))

    assert first.user_id == "mixin-user-uuid"
    assert first.display_name == "Ada Lovelace"
    assert first.identity_number == "70001001"
    assert first.avatar_url == "https://example.test/ada.png"
    assert second == first
    client.get_user.assert_awaited_once_with("mixin-user-uuid")


def test_identity_lookup_failure_keeps_sender_separate():
    client = Mock(get_user=AsyncMock(side_effect=RuntimeError("API unavailable")))
    resolver = MixinIdentityResolver(client)

    identity = asyncio.run(resolver.resolve("mixin-user-uuid"))

    assert identity.user_id == "mixin-user-uuid"
    assert identity.display_name == "mixin-user-uuid"
