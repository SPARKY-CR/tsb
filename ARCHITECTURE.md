# Architecture

Design notes for contributors. User-facing documentation is in
[README.md](README.md) / [README-fa.md](README-fa.md); the security
model is in [SECURITY.md](SECURITY.md).

## Goal scenario

Only Telegram is reachable; no website opens — no vendor panel, no
Cloudflare dashboard, no direct SSH from the phone. Everything the
owner does happens inside one private bot chat, and the bot/Worker
are prepared before the outage.

## Hard principle

**Direct SSH only; nothing installed or changed on the server.**
No agent, no password rotation, no settings changes. The only
server-side writes are ones the owner explicitly requests (upload,
edit with backup copy, append-only generated-key install). Server
hardening is the owner's responsibility.

## Components

| Component | Role |
|---|---|
| Telegram bot | Owner-only, private chat only; separate from any other bot |
| Cloudflare Worker | Receives webhook updates, connects to servers over SSH (TCP sockets), returns output |
| Durable Object | Holds live PTY sessions, log-follow streams and per-owner state across messages (needed for 2FA prompts and long commands) |
| D1 database | Servers, AES-GCM-encrypted credentials, snippets, history, tags, schedules, alerts, settings |
| Cron trigger (`*/10`) | Alert checks and scheduled commands |

## Flows

- **Add server:** 7-step wizard → secret message deleted on receipt
  → test SSH connection → credentials stored encrypted, host-key
  fingerprint pinned. Deleting a server deletes its credentials.
- **Typed command:** runs in the server's live PTY session
  (auto-opened, reused; `cd`/variables/`su` persist), exit code
  recovered from a per-session prompt marker when visible. Fixed
  commands, pins and repeat run one-shot with an exact exit code.
- **Jump host:** `direct-tcpip` channel through the bastion; the
  bot's own SSH client (`src/jump-ssh.js`) speaks to the target so
  target credentials never reach the bastion. One level only; both
  host keys pinned.
- **Files:** SFTP on direct connections; raw-byte exec channel for
  sudo/jump paths. Caps: download 32 MiB, upload 20 MB, edit 256 KB.
- **Setup:** one-time `/setup` page takes the BotFather token plus
  the setup code, validates the token with Telegram, stores it
  encrypted, sets the webhook, then locks permanently (404). The
  same code claims ownership in chat and is burned.

## Login types

Password; Ed25519/RSA/ECDSA keys as text or file (`.pub` rejected);
passphrase-protected keys; keyboard-interactive/2FA relayed in
chat; custom port; hostname/IPv4/IPv6; optional separate sudo
password; generated Ed25519 keys; one jump host. OpenSSH
certificates and legacy algorithms are not supported yet.

## Locks (the bot's own, not server settings)

- Owner's Telegram ID only, private chat only; everyone else gets
  silence. Ownership claimed with a one-time code.
- Credentials stored only encrypted; never logged; secret-shaped
  output masked.
- Changed host-key fingerprint → stop and ask, never silent accept.
- Dangerous commands → one confirmation (also for typed session
  lines and multi-server runs).
- Private/loopback/link-local and `inet_aton`-trick targets
  rejected with a clear message.

## Known limits

See "Honest limits" in [README.md](README.md): no Mosh (UDP +
server install), no port forwarding to the phone (no tunnel
endpoint in a chat), no agent forwarding, no Wake-on-LAN (LAN
broadcast), free-plan session eviction, file/session/concurrency
caps, Telegram not being end-to-end encrypted.

## Research

`docs/research-ssh-clients.md` (Persian) compares mainstream SSH
clients against this bot's scenario and records why the quick and
medium feature batches were chosen.
