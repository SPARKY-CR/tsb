# Changelog

All notable changes to this project are documented here. The format
is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- Attack rounds 16–20 (see `docs/rounds-20.md`): danger/confirm
  cards no longer delete their own result, confirm cards edit
  into results, backup/edit/restore are one message, flood
  masking and session rendering are linear-time, the Worker
  wires the file-transfer SSH functions it was missing, and
  `wrangler.toml` is gitignored.

### Added

- One waiting/progress card per action that edits itself into the
  final output card (ASCII progress bar for transfers); long
  output arrives as a file only. (Rich-draft animations were
  tried and removed: the draft preview rendered as a second
  bubble and blocked sending until it expired.)
- GitHub-ready project files: English and Persian READMEs, MIT
  license, security policy, contributing guide, CI workflow
  (thin wrapper around `ci/build.sh`), `wrangler.toml.example`
  with placeholders only, and a `.gitignore` covering secrets and
  local config.
- `scripts/deploy.py` no longer depends on any private credential
  helper: it authenticates with `CLOUDFLARE_API_TOKEN`, an
  `api_token` in the local config (`~/.config/ssh-bot/config.json`
  by default), or an optional credential-helper module configured
  by environment variable.

## [0.1.0] - 2026-12-20

First packaged release. The bot was built and hardened in stages;
this entry summarises the state at packaging time.

### Added

- Owner-only private Telegram bot on a Cloudflare Worker with
  direct SSH to the owner's servers; nothing installed or changed
  on the server. One-time `/setup` page (BotFather token + setup
  code, then permanently locked) and one-time ownership claim.
- Credentials deleted from chat on receipt, AES-GCM-encrypted in
  D1, host-key fingerprint pinning. Login types: password,
  Ed25519/RSA/ECDSA keys (text or file), passphrase-protected keys,
  keyboard-interactive/2FA, custom port, IPv4/IPv6/hostname,
  separate sudo password.
- Fixed `/` command menu (Persian default, English switchable),
  button-free output cards and server dashboard, personalisable
  output card (`/settings`), quick views (`/status`, `/memory`,
  `/disk`, `/uptime`, `/logs`, `/info`), dangerous-command
  confirmation, 7-step add-server wizard.
- Live PTY sessions: hybrid typed-command sessions, control-key
  commands, up to 20 simultaneous sessions, idle timeout with
  per-session keep-alive, transcript export, startup commands,
  per-server environment variables, tmux/screen session management.
- Quick batch: multi-line snippets with variables, searchable
  command history with rerun, read-only security view, live log
  follow, server tags, pinned commands and repeat.
- Medium batch: file browser, download (32 MiB), upload (20 MB)
  with overwrite confirmation, text edit (256 KB) with backup
  copy, generated Ed25519 keys with two-step append-only install,
  password-encrypted backup/restore, one jump host per server
  (target credentials never reach the bastion), multi-server and
  tag-group runs, threshold/service/down alerts with quiet hours,
  and scheduled commands — alerts and schedules checked every
  10 minutes via the Worker cron trigger.
