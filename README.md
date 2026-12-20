# Telegram SSH bot (tsb)

<p align="center"><img src="assets/telegram/logo.svg" alt="tsb logo" width="128" height="128"></p>

> This project was built entirely with AI.

<p align="center"><a href="docs/install/index.html">Easy-install page</a></p>

Reach your servers from a private Telegram bot hosted on a
Cloudflare Worker — for the days when Telegram works but direct SSH
from your phone does not and no website opens.

**فارسی:** [README-fa.md](README-fa.md)

## The outage scenario

You prepared this before the outage. Now only Telegram is reachable:
no vendor panel, no Cloudflare dashboard, no SSH app connection.
Everything you need — add a server, run commands, read logs, move
files, get alerts — happens inside one private bot chat. The Worker
makes a direct SSH connection to your server; nothing is installed
or changed on the server (no agent, no password rotation, no
settings changes). Your server, your responsibility.

## Principles

- **Direct SSH only.** The Worker connects to your server exactly
  like an SSH client would. The only writes the bot ever makes on a
  server are ones you explicitly ask for (upload, edit, installing
  a generated key into `authorized_keys` — append-only, two-step
  confirmed).
- **Owner-only private chat.** The owner claims the bot once with a
  one-time setup code; everyone else gets silence.
- **Credentials are short-lived in chat, encrypted at rest.**
  Secret-bearing messages (passwords, private keys, passphrases,
  sudo password, 2FA answers, the claim code, backup passwords and
  files) are deleted from the chat immediately after receipt,
  test-connected, and stored AES-GCM-encrypted in D1. Your ordinary
  command messages stay. Deleting a server deletes its credentials.
- **Host-key pinning.** The SSH host-key fingerprint is pinned on
  first connect; a changed fingerprint is refused until you confirm.
- **Fixed commands, not button clutter.** Output cards and the
  server dashboard have no buttons; Telegram's `/` menu carries the
  fixed commands. Buttons remain only for real choices (server
  pick, file browser, confirmations, wizard, language, settings).

## Features

### Servers and commands

- Home (`/start`) is the host list, like a normal SSH client: a
  profile per server (reachability dot, last check, address, port,
  user, tags, open sessions). Tapping a host connects its session
  and shows the summary card (`/info`); `/exit` disconnects that
  session and returns home, other servers' sessions stay open.
  A typed command at home runs nowhere — tap a host first;
  `/menu` shows where you are (home, or inside a named server).
- One permanent message per command: a single waiting/progress
  card (with an ASCII progress bar for transfers) edits itself
  into the final output card; long output arrives as a file only.
  The card is personalisable with `/settings` (prompt or path-only
  header, git branch, Tehran clock, background-jobs count, long-path
  shortening, separator, quiet/always exit line with slow
  threshold).
- Quick views: `/status`, `/memory`, `/disk`, `/uptime`, `/logs`.
- Dangerous commands (`rm`, `reboot`, `systemctl stop`, …) ask one
  confirmation first; harmless mentions (`echo reboot`) do not.
- Adding a server is a 7-step wizard with a summary card before
  anything is tested or saved.
- Bilingual UI: Persian by default, English with `/language`
  (persisted per owner; command descriptions registered in both
  languages; the setup page has a language toggle). Scheduled
  times and the optional header clock use Tehran time.

### Live sessions

- Hybrid by default: typed commands run in a real PTY shell session
  (auto-opened and reused), so `cd`, variables and `su` persist.
  Fixed commands, pins and `/repeat` stay one-shot with an exact
  exit code; `/oneshot <command>` forces one-shot.
- Control keys as fixed commands: `/ctrlc`, `/ctrlz`, `/ctrld`,
  `/tab`, `/up`, `/down`, `/enter` — they bypass the queue and
  reach the terminal immediately.
- Many sessions at once, like terminal tabs: `/newsession`,
  `/sessions`, `/endsession <n>`; safety ceiling 20 simultaneous
  sessions. Idle sessions auto-close after ten minutes unless
  `/keepalive` is on for that session.
- `/transcript` exports the session as a text file; `/startup`
  manages per-server commands run when a session opens; `/env`
  manages per-server environment variables; `/tmux` lists, creates,
  attaches to and closes persistent tmux/screen sessions on the
  server (if neither is installed it says so and installs nothing).

### Productivity (quick batch)

- **Snippets** — multi-line saved commands with variables:
  `/snippets`, `/snippet`, `/snip <name>`.
- **History** — searchable command history with rerun: `/history`.
- **Security view** — `/security`: recent failed logins,
  fail2ban bans, authorized_keys count and fingerprints, and
  recent successful logins, read-only.
- **Log follow** — `/follow <file>` streams new lines into the
  chat; `/stopfollow` ends it.
- **Tags** — `/tag` labels servers for grouping (see multi-server).
- Pins and repeat: `/pins`, `/pin`, `/repeat` (stored encrypted).

### Files, keys, backup (medium batch)

- **File browser** `/files`: tap folders to enter, view small text
  files, download files up to **32 MiB** (Worker memory cap).
- **Download** `/download <path>` (32 MiB cap), **upload**
  `/upload` up to **20 MB** (Telegram bot `getFile` limit) with
  overwrite confirmation and fingerprint comparison, **edit**
  `/edit` for text files up to **256 KB** with a backup copy kept
  beside the file before writing. Direct connections use SFTP;
  sudo/jump-host paths use the SSH exec channel with raw bytes.
- **Generated keys** `/genkey`: creates an Ed25519 keypair inside
  the Worker, stores the private key encrypted, and installs the
  public key into `authorized_keys` only after two-step
  confirmation (append-only; existing keys are never removed).
- **Encrypted backup** `/backup` / `/restore`: everything (servers,
  credentials, snippets, settings, schedules) exported as one
  password-encrypted file; restore can replace or merge. No secret
  is ever plaintext in the backup file.
- **Import from sv** `/importsv`: bring your servers in from the
  sv Termux SSH manager backup or export file. The file after
  `/importsv` always enters the import flow, never a server
  upload; repeating `/importsv` resets the flow to the file step.
- **Jump host**: one bastion per server. The bot opens a
  `direct-tcpip` channel through the jump host and speaks SSH to
  the target itself, so target credentials never reach the bastion.
  Both host keys are pinned; one jump level only.
- **Multi-server**: `/all <command>` runs on every server,
  `/group <tag> <command>` on a tag group — one danger
  confirmation, one card per server, at most 4 connections at once.
- **Alerts** `/alerts`: disk/memory thresholds, service-down and
  unreachable checks every 10 minutes via the Worker cron trigger;
  alert once until resolved, then a recovery message; quiet hours
  (Tehran time).
- **Scheduled commands** `/schedule`: interval, daily time, or
  5-field cron (Tehran time); minimum interval 10 minutes; missed
  runs are not caught up.

### Login types

Password; Ed25519/RSA/ECDSA private keys pasted as text or sent as
a key file (`.pem`/OpenSSH; a public `.pub` file is rejected);
passphrase-protected keys; keyboard-interactive / 2FA prompts
relayed into the chat; custom port; hostname, IPv4 or IPv6;
optional separate sudo password; generated Ed25519 keys; one jump
host per server. OpenSSH certificates and legacy algorithms are not
supported yet.

## Architecture

```
Telegram ──webhook──▶ Cloudflare Worker ──SSH (TCP socket)──▶ your server
                          │  │
                          │  └─ Durable Object: live PTY sessions,
                          │     log follow, per-owner state
                          ├─ D1: servers + AES-GCM-encrypted credentials,
                          │     snippets, history, schedules, settings
                          └─ Cron (*/10): alert checks, scheduled commands
```

- `src/worker.js` — HTTP entry: `/webhook`, one-time `/setup`,
  `/health`, admin endpoints; forwards updates to the Durable
  Object so sessions and 2FA prompts can wait for your reply.
- `src/bot.js` — command handling and cards. `src/commands.js` —
  the fixed `/` menu. `src/i18n.js` — Persian/English strings.
- `src/ssh.js` — SSH client glue over
  [edgeport](https://github.com/gmitch215/edgeport) (pinned 1.1.1,
  MIT). `src/jump-ssh.js` — the bot's own SSH client for the
  jump-host path. `src/session.js` — PTY sessions.
- `src/quick.js`, `src/medium.js`, `src/features.js` — quick views,
  medium batch, snippets/history/etc. `src/security.js` — crypto
  and validation helpers. `src/store.js` — D1 storage.
  `src/setup.js` — the one-time setup page. `src/danger.js` —
  dangerous-command detection. `src/settings.js` — output-card
  settings. `src/telegram.js` — Bot API client.
- `migrations/` — additive D1 migrations `0001`…`0005`.
- `scripts/deploy.py` — optional API deploy helper (see Setup).
- `test/` — mocked Telegram + SSH suite, plus real-SSH scripts
  against a throwaway local server.

## Setup

You need: a Cloudflare account (free plan is enough), a Telegram
account, and a server with a public IP whose credentials you have.

1. **Create the bot** in [@BotFather](https://t.me/BotFather)
   (`/newbot`) and keep the token for step 4. Do not paste it
   anywhere else.
2. **Deploy the Worker.** Easiest: the Deploy-to-Cloudflare button
   (replace the placeholder with your fork's URL):

   [![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/SPARKY-CR/tsb)

   Or manually: copy `wrangler.toml.example` to `wrangler.toml`,
   create a D1 database (`wrangler d1 create ssh-bot-db`), put its
   id in `wrangler.toml`, apply the migrations in order
   (`wrangler d1 migrations apply ssh-bot-db --remote`, files
   `0001_init.sql` … `0005_medium.sql`, all additive), then
   `npm ci && npm run build` and deploy with wrangler — or use
   `scripts/deploy.py`, which deploys through the Cloudflare API
   using a local config outside the repo
   (`~/.config/ssh-bot/config.json`, see the script's docstring).
   The cron trigger `*/10 * * * *` (alerts + scheduled commands)
   is declared in `wrangler.toml`; `deploy.py` sets it through the
   API schedules endpoint after a successful deploy.
3. **Set the Worker secrets** (dashboard or `wrangler secret put`):
   - `WEBHOOK_SECRET` — long random string; Telegram presents it on
     every webhook call.
   - `SETUP_CODE` — long random one-time code (≥ 32 chars). It
     unlocks `/setup` once and then claims ownership in the bot.
   - `CRED_KEY` — long random secret; stored credentials are
     AES-GCM-encrypted with a key derived from it. **Losing or
     changing it makes stored credentials unreadable.**
   - `BOT_TOKEN` — optional. If unset, you paste the token once on
     the `/setup` page (next step) and it is stored encrypted in
     D1. If set as a secret, it takes priority and `/setup` locks.
4. **Open the Worker's `/setup` page once**
   (`https://<your-worker>.<your-subdomain>.workers.dev/setup`),
   paste the BotFather token plus the setup code. The Worker
   validates the token with Telegram, stores it AES-GCM-encrypted,
   sets its own webhook, and locks the setup page permanently
   (later visits get a locked page, HTTP 409). Manual fallback: set `BOT_TOKEN` as a
   Worker secret and call `POST /admin/webhook` with header
   `x-admin-secret: <WEBHOOK_SECRET>`.
5. **Claim ownership**: send the same setup code to the bot in a
   private chat. The code is burned after that; the secret-bearing
   message is deleted.
6. Add your first server with `/addserver` and test it **before**
   you need it in an outage.

Generate the random secrets with e.g. `openssl rand -hex 32` each.
Never commit them; `.gitignore` covers local config and your
`wrangler.toml` (only `wrangler.toml.example`, with placeholders,
is tracked).

## Screenshots

<!-- Placeholder: add real screenshots here before publishing.
     Suggested shots, all with fake server names/data only:
     1. Server list with reachability dots.
     2. Server summary card (/info).
     3. Output card after a typed command in a live session.
     4. The "/" fixed-command menu.
     5. File browser (/files).
     6. The one-time /setup page.
     Never publish screenshots containing real hostnames, IPs,
     usernames, chat IDs or tokens. -->

_Screenshots to be added (server list, summary card, output card,
`/` menu, file browser, setup page) — with fake data only._

## Honest limits

- **Not a full terminal.** The live session is a real PTY shell,
  but output is plain text in chat: full-screen programs like vim
  are awkward, `top` is readable at best. There is no mouse, no
  colors, no scrollback beyond the transcript file.
- **No Mosh.** Mosh needs UDP and a `mosh-server` installed on your
  server; Workers speak TCP only, and this bot installs nothing on
  your server by design.
- **No port forwarding to your phone.** Local/remote/dynamic
  forwarding would need a tunnel endpoint on the phone; a Telegram
  chat cannot be one. (The jump-host feature is SSH-over-SSH
  inside the Worker, not a forwarded port.)
- **No SSH agent forwarding.** There is no agent on the phone side
  of a chat, and forwarding one would let the server use your keys
  — the opposite of this bot's credential model. Use `/genkey` or
  a dedicated key instead.
- **No Wake-on-LAN.** A magic packet must be broadcast on the
  server's local network; a cloud Worker cannot reach that LAN.
- **Free-plan notes.** The bot is designed for the Workers free
  plan, but a held-open session depends on the Durable Object
  staying alive: eviction can drop the connection (the next typed
  command reopens the slot; directory restored, `su`/variables
  lost). `/keepalive` stops the bot's own idle timer, not platform
  eviction. CPU and memory caps bound output size and file caps.
- **Caps.** Download 32 MiB, upload 20 MB, edit 256 KB, 20
  simultaneous sessions, 4 concurrent multi-server connections,
  alerts/schedules checked every 10 minutes (minimum schedule
  interval 10 minutes). Alerts and scheduled runs cannot answer
  2FA prompts. On the jump-host path, passphrase-protected target
  keys and mid-session key changes are refused with a clear error.
- **Network reachability.** Workers cannot connect to private IPs,
  localhost, or Cloudflare IP ranges: the server needs a public
  IP, and its hostname must not be behind the Cloudflare proxy
  (orange cloud).
- **Telegram sees the moment of sending.** Bot chats are not
  end-to-end encrypted; Telegram sees a credentials message when
  it is sent. The bot deletes it immediately so it does not stay
  in chat history — see [SECURITY.md](SECURITY.md).
- A server whose credentials you do not have cannot be added. If
  Telegram itself is unreachable, this bot cannot help.

## Development

```bash
npm ci
npm test                                   # mocked Telegram + SSH
npm run build                              # bundle to dist/worker.js
bash ci/build.sh                           # syntax check + tests + build
node --loader ./test/loader.mjs test/real-ssh.mjs    # real SSH vs local throwaway server
node --loader ./test/loader.mjs test/medium-real.mjs # jump host + SFTP + genkey, real SSH
node --loader ./test/loader.mjs test/rounds-16-20-real.mjs # bot-level real SSH e2e
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and
[SECURITY.md](SECURITY.md). SSH is provided by
[edgeport](https://github.com/gmitch215/edgeport) (pinned 1.1.1,
MIT).

## License

[MIT](LICENSE)
