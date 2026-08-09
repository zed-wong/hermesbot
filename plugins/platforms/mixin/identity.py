"""Mixin sender identity resolution for the platform adapter.

Mixin's ``user_id`` is the durable identity.  Profile fields are display-only
and cached in-process so one burst of messages does not issue one API request
per message.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import time
from typing import Any


DEFAULT_CACHE_TTL_SECONDS = 6 * 60 * 60
DEFAULT_CACHE_SIZE = 512


@dataclass(frozen=True)
class MixinIdentity:
    """A sender identity suitable for Hermes' standard SessionSource fields."""

    user_id: str
    display_name: str
    avatar_url: str | None = None
    identity_number: str | None = None


def _identity_from_user(user_id: str, user: dict[str, Any] | None) -> MixinIdentity:
    """Use API profile data for display only; never replace the stable UUID."""
    user = user or {}
    display_name = (
        user.get("full_name")
        or user.get("nickname")
        or user.get("identity_number")
        or user_id
    )
    return MixinIdentity(
        user_id=user_id,
        display_name=str(display_name),
        avatar_url=str(user["avatar_url"]) if user.get("avatar_url") else None,
        identity_number=(
            str(user["identity_number"]) if user.get("identity_number") else None
        ),
    )


class MixinIdentityResolver:
    """Bounded TTL cache around Mixin's ``GET /users/:id`` endpoint."""

    def __init__(
        self,
        client: Any,
        *,
        ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
        max_size: int = DEFAULT_CACHE_SIZE,
    ) -> None:
        self._client = client
        self._ttl_seconds = ttl_seconds
        self._max_size = max(1, max_size)
        self._cache: OrderedDict[str, tuple[float, MixinIdentity]] = OrderedDict()

    async def resolve(self, user_id: str) -> MixinIdentity:
        """Resolve an ID, falling back safely when profile lookup fails."""
        user_id = str(user_id)
        now = time.monotonic()
        cached = self._cache.get(user_id)
        if cached and now - cached[0] < self._ttl_seconds:
            self._cache.move_to_end(user_id)
            return cached[1]

        try:
            identity = _identity_from_user(user_id, await self._client.get_user(user_id))
        except Exception:
            # Identity lookup enriches UI/session metadata; it must never drop
            # an otherwise valid inbound message or turn an API outage into a
            # shared anonymous identity.
            identity = _identity_from_user(user_id, None)

        self._cache[user_id] = (now, identity)
        self._cache.move_to_end(user_id)
        while len(self._cache) > self._max_size:
            self._cache.popitem(last=False)
        return identity
