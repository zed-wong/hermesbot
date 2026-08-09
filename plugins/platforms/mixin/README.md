# Mixin Messenger platform plugin for Hermes Agent

Relays messages between [Mixin Messenger](https://mixin.one) and a Hermes
gateway bot. Users chat with your Mixin app; the plugin receives messages via
Mixin's Blaze WebSocket, relays them to the agent, and sends replies back
through the Mixin REST API.

No external dependencies — uses the `cryptography`, `httpx`, and `websockets`
packages already present in the Hermes environment.

## 1. Create a Mixin app (once)

1. Sign in at <https://developers.mixin.one> with Mixin Messenger.
2. **New App** → fill in a name → save.
3. **Secret → Session Secret** → **Generate new session**.
4. **Download the keystore JSON immediately** — it is shown only once.

The keystore looks like:

```json
{
  "app_id": "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
  "session_id": "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
  "server_public_key": "hex...",
  "session_private_key": "base64url ed25519 key..."
}
```

> **Security:** `session_private_key` signs every API request, and
> `spend_private_key` (added later, only needed for transfers) can move the
> bot's assets. Keep the file out of git (this plugin's `.gitignore` blocks
> `keystore*.json`), never print it, and never paste it into chat or logs.

## 2. Configure the plugin

Set the bot identity in `~/.hermes/.env` (the standard Hermes secret store).

**Option A — identity env vars (recommended).** Load the values from your
keystore.json into individual variables:

```bash
MIXIN_APP_ID=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
MIXIN_SESSION_ID=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
MIXIN_SERVER_PUBLIC_KEY=<hex or base64url>
MIXIN_SESSION_PRIVATE_KEY=<hex or base64url — signs every API request>

# Optional
MIXIN_ALLOWED_USERS=user-uuid-1,user-uuid-2   # comma-separated Mixin user UUIDs
MIXIN_ALLOW_ALL_USERS=false                   # true = anyone can talk to the bot
MIXIN_HOME_CHANNEL=conversation-or-user-uuid  # target for cron / notifications
```

Both keystore encodings are accepted for the keys: the current dashboard hex
format (`session_private_key` = 32-byte Ed25519 seed in hex) and the legacy
base64url format (64 bytes).

**Option B — keystore path.** Alternatively point at the JSON file:

```bash
MIXIN_KEYSTORE_PATH=/absolute/path/to/keystore.json
```

Or `config.yaml`:

```yaml
gateway:
  platforms:
    mixin:
      enabled: true
      extra:
        keystore_path: /absolute/path/to/keystore.json
        allowed_users: [user-uuid-1, user-uuid-2]
```

All of these variables appear in the `hermes config` UI automatically (via
`plugin.yaml` `requires_env` / `optional_env`).

## 3. Run

```bash
hermes gateway restart     # or: hermes gateway run
hermes gateway status      # should show the gateway and Mixin connected
```

Then open Mixin Messenger, find your bot by its Mixin ID, and send a message.
The agent replies in the same conversation.

## 4. What works

| Feature | Status |
|---|---|
| DM + group text relay | ✅ |
| Auth allowlist (`MIXIN_ALLOWED_USERS`) | ✅ |
| Per-Mixin-user identity | ✅ (`user_id` is the durable account key; display profile is cached from Mixin) |
| Images in → vision pipeline | ✅ (attachment download + local cache) |
| Images out (`send_image`) | ✅ (attachment upload) |
| Audio / video / documents | ✅ (cached via Hermes media cache) |
| Read acknowledgements (no message replay) | ✅ (batched `POST /acknowledgements`) |
| Reconnect with backoff + pending-message drain | ✅ |
| Cron delivery (`deliver=mixin`) | ✅ (`MIXIN_HOME_CHANNEL` + standalone sender) |
| Typing indicator | ❌ (Mixin bot API has none) |
| Markdown rendering | ❌ (Mixin renders plain text; plugin strips markdown) |
| Encrypted (`ENCRYPTED_*`) categories | ⏳ (WIP upstream in Mixin docs) |

## 5. Development

```bash
cd hermes-agent
./venv/bin/python -m pytest plugins/platforms/mixin/tests -q
```

Tests cover JWT signing/claims, keystore validation + redaction, message
category mapping, and text chunking. Protocol behavior is validated against
Mixin's official Go/Node SDKs (EdDSA JWT, `base64RawURLEncode` message data,
deterministic CONTACT conversation IDs, `LIST_PENDING_MESSAGES` drain).
