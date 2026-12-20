# Security policy

This bot holds SSH credentials for its owner's servers. Treat any
bug that could leak, misuse or weaken those credentials as a
security issue.

## Threat model

What this design defends against:

- **Strangers reaching the bot.** Only the claimed owner's Telegram
  account, in a private chat, gets answers. Ownership is claimed
  once with a long random one-time setup code; the code is burned
  after claiming and the claim message is deleted. Group chats and
  other users get silence.
- **Forged webhook calls.** Telegram must present the
  `WEBHOOK_SECRET` on every webhook request; comparison is
  timing-safe. Admin endpoints require the same secret.
- **Setup-page takeover.** `/setup` works exactly once, requires
  the setup code, validates the bot token with Telegram before
  storing it, and then locks permanently (locked page, HTTP 409,
  for GET and POST).
  If `BOT_TOKEN` is set as a Worker secret, `/setup` never opens.
- **Database disclosure.** Credentials, pinned/repeat/history/
  snippet/scheduled commands, environment values and the bot token
  (when pasted via `/setup`) are stored only as AES-GCM ciphertext
  in D1 (see below). A leaked D1 dump alone does not reveal them.
- **Man-in-the-middle on SSH.** The host-key fingerprint is pinned
  on first connect (trust on first use). A changed fingerprint
  stops the connection and asks the owner; it is never accepted
  silently. On the jump-host path both the bastion's and the
  target's keys are pinned, and the target's credentials are used
  by the bot's own SSH client inside the `direct-tcpip` channel —
  they are never sent to the bastion.
- **Accidental destruction.** Dangerous commands ask for one
  confirmation before running (including typed lines headed for a
  live session, and one confirmation for a multi-server run).
  Uploads confirm overwrites; file edits keep a backup copy beside
  the file; generated-key installation is append-only and
  two-step confirmed.
- **SSRF-style targets.** Private, loopback, link-local and
  `inet_aton`-trick addresses are rejected with a clear message;
  Workers cannot reach them anyway.

What it does **not** defend against — know these before use:

- **Telegram itself.** Bot chats are not end-to-end encrypted.
  Telegram sees a credentials message at the moment it is sent and
  sees command output. The bot deletes secret-bearing messages
  immediately so they do not stay in chat history, but deletion
  cannot un-send them. If that is unacceptable, do not use this
  bot for that server.
- **A compromised owner account.** Whoever controls the owner's
  Telegram account controls the bot, and therefore every stored
  server. Protect that account (strong password, 2FA, active
  sessions review).
- **A compromised Cloudflare account or Worker.** The Worker holds
  `CRED_KEY` as a secret and decrypts credentials in memory to
  connect. Anyone who can deploy code to the Worker or read its
  secrets owns the stored credentials. Use least-privilege API
  tokens for deploys.
- **First-connect trust.** Host-key pinning is trust-on-first-use:
  if the very first connection is intercepted, the wrong key is
  pinned. Add servers from a network you trust, and compare the
  fingerprint out-of-band when it matters.
- **The server itself.** Nothing is installed on your server and
  its configuration is never changed by the bot (except writes you
  explicitly request). Hardening the server — key-only login,
  fail2ban, updates — is your responsibility. Prefer a dedicated
  key (`/genkey`) or a least-privilege user over root passwords.
- **Typed secrets in a live session.** Do not type passwords into
  a session: ordinary command messages stay in the chat by design.
  Use the wizard's secret prompts (deleted on receipt) instead.

## Credential handling

- Encryption: AES-256-GCM, key derived with HKDF-SHA256 from the
  `CRED_KEY` Worker secret, random 96-bit IV per record,
  additional authenticated data binding each ciphertext to its
  purpose/record. Stored format `v1:<iv>:<ciphertext>`.
- Plaintext credentials never touch D1 and are never logged.
  Output shown in chat is sanitised and secret-shaped strings are
  masked.
- Secret-bearing chat messages (passwords, private keys,
  passphrases, sudo password, 2FA answers, claim code, backup
  password and backup/upload files) are deleted immediately after
  receipt. Ordinary command messages are kept, deliberately, so
  the chat remains a readable record.
- Deleting a server deletes its stored credentials. The encrypted
  backup (`/backup`) contains no plaintext secret; it is encrypted
  with a password you choose (PBKDF2-HMAC-SHA256, 600k iterations,
  then AES-256-GCM; minimum 12 characters) — losing that password
  loses the backup, and a weak password makes it brute-forceable
  offline.
- Losing or changing `CRED_KEY` makes all stored credentials
  unreadable. Back it up somewhere safe and offline; never commit
  it. The same applies to `WEBHOOK_SECRET` and `SETUP_CODE`.
- Local deploy config (account id, database id, secrets) lives
  outside the repo (`~/.config/ssh-bot/config.json` by default,
  keep it `chmod 600`). `.gitignore` covers local config, `.env`
  files, key material and your `wrangler.toml`; only
  `wrangler.toml.example` with placeholders is tracked.

## Reporting a vulnerability

Please report privately first — do not open a public issue with
exploit details or real credentials/hostnames.

- Use GitHub's private vulnerability reporting on the repository
  (Security tab → "Report a vulnerability") if it is enabled.
- Include: affected version/commit, a minimal reproduction with
  **fake** servers and credentials, and the impact you believe it
  has.
- Never include real tokens, chat IDs, hostnames, IPs or keys in a
  report; redact them and say that you did.

You can expect an acknowledgement, a fix or a clear explanation of
why the behaviour is intended, and credit in the changelog if you
want it. There is no bug bounty; this is a small open-source
project.

## Supported versions

Only the latest release on the default branch is supported. Fixes
land there; there are no backports.
