# Contributing

Thanks for helping. This bot holds people's SSH credentials, so
changes are reviewed with that in mind: small, tested, and honest
about limits.

## Ground rules

- **Nothing personal in the repo.** No real names, chat IDs,
  hostnames, IPs, usernames, tokens, screenshots with real data, or
  server names from anyone's actual use — in code, tests, docs or
  commit messages. Tests use fake values only (e.g. `web-1`,
  `203.0.113.10`, clearly-fake tokens).
- **Never weaken the security model** (see [SECURITY.md](SECURITY.md))
  without saying so explicitly in the PR: owner-only private chat,
  secret-message deletion, AES-GCM credential storage, host-key
  pinning, dangerous-command confirmation, no installs/changes on
  the user's server beyond explicitly requested writes.
- **Bilingual UI.** Every user-facing string exists in Persian and
  English (`src/i18n.js`); Persian lines never start with an English
  word (it flips text direction in Telegram). Command descriptions
  are registered in both languages (`src/commands.js`).
- **Fixed commands, minimal buttons.** Output cards and the server
  dashboard carry no buttons; new actions are fixed `/` commands.
  Buttons only for real choices.
- **Free-plan friendly.** The bot must keep working on the Workers
  free plan; state any cap you add or rely on, in the README's
  honest-limits section too.

## Development

```bash
npm ci
npm test            # mocked Telegram + SSH suite
npm run build       # bundle to dist/worker.js
bash ci/build.sh    # syntax check + tests + build (what CI runs)
```

Real-SSH checks against a throwaway local server (optional, needs
a local sshd you control — never a production server):

```bash
node --loader ./test/loader.mjs test/real-ssh.mjs
node --loader ./test/loader.mjs test/medium-real.mjs
```

## Making a change

1. Open an issue first for anything larger than a small fix, so the
   approach can be agreed before code is written.
2. Add or update tests with the change. A bug fix needs a test
   that fails on the old behaviour. Check sibling paths for the
   same bug class, not just the reported one.
3. Keep migrations additive (`migrations/000N_*.sql`): existing
   deployments must upgrade without losing stored credentials.
4. Update both READMEs when features, caps or setup steps change,
   and add a `CHANGELOG.md` entry under "Unreleased".
5. Run `bash ci/build.sh` and make sure the whole suite is green
   before opening the PR. Say in the PR what you tested and what
   you did not (e.g. "not tested on a real phone / real server").

## Style

- Plain ES modules, Node ≥ 20, no build step beyond esbuild
  bundling for the Worker. Match the surrounding code.
- Comments explain *why* and state limits honestly; user-facing
  errors say what happened and what to do, never raw stack traces.
- No new runtime dependencies without discussion — the SSH library
  is pinned and was scanned before use; the same bar applies to
  anything new.

## Reporting bugs

Use fake data in reports (see [SECURITY.md](SECURITY.md) for
vulnerabilities — those go through private reporting, not public
issues).
