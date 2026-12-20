# Attack/test rounds 1–20

Adversarial rounds against the Telegram SSH bot. Each round: one
lens, crafted inputs/tests, findings fixed at the root cause with
regression tests, or explicitly accepted with a reason. Baseline
before round 1: 143/143 tests. Rounds 1–5 added
`test/attack-rounds-1-5.test.js` (26 tests, suite 169/169);
rounds 6–10 added `test/attack-rounds-6-10.test.js` (20 tests,
suite 189/189); rounds 11–15 added
`test/attack-rounds-11-15.test.js` (20 tests, suite 209/209);
rounds 16–20 added `test/attack-rounds-16-20.test.js` (15 tests)
plus the bot-level real-SSH script
`test/rounds-16-20-real.mjs` (10 checks). Final suite:
224/224, clean esbuild bundle via `ci/build.sh`, verified again
from a fresh copy with `npm ci`. Nothing was deployed. All
identifiers/credentials in tests are fake.

## Round 1 — auth / stranger

Attacked: non-owner updates (text, callbacks, documents), group /
supergroup / channel chats, edited messages, owner-id spoof shapes
(string id, negative id, group callback from the owner id), claim
code guessing rate, claim via document caption, webhook secret
gate, setup page after owner claim, stranger file/key messages.

Findings:

1. Stranger secret-bearing messages were left in the bot chat.
   Silence was correct, but a private key (text or file) sent by a
   stranger — or by anyone before claim — stayed in chat history.
   Fix: such messages are now deleted silently, capped at
   10/hour/sender in memory so spam cannot become a deleteMessage
   flood; still no reply and no kv writes for strangers.
2. No other finding. Claim guessing is capped per sender
   (5/hour; the 6th attempt is refused even when correct) and
   globally (30/hour); a document/caption cannot claim; webhook
   and admin secrets are timing-safe compared; setup GET/POST are
   locked after claim (409, no form). Accepted: the global claim
   cap lets a stranger delay the owner's claim by up to an hour —
   the price of distributed-guessing resistance with a 32+ char
   code.

Tests: stranger shapes silence + capped secret deletion, claim
rate/caption, webhook secret + setup lock.

## Round 2 — secret leakage

Attacked: outputs, logs, transcripts, backup file, error paths
echoing input, history recording, `/security` masking, genkey
private key exposure, env/snippet values, danger cards, parallel
keyboard-interactive (2FA) prompts.

Findings:

1. `maskSecrets` was narrow (only `password=`-style, `-pX`,
   Bearer). Private-key blocks, bot-token shape, URL userinfo,
   `Authorization: Basic`, `API_KEY=`/`MY_SECRET:`, `--token value`,
   `curl -u user:pass`, AKIA/GitHub token shapes all echoed in
   history/favorite labels, security view and transcripts. Fix:
   rewrote and exported `maskSecrets` with those patterns
   (deliberately over-eager; it only masks labels/cards).
2. Inline `/env NAME=value` left the secret in the owner's command
   message (the flow form already deleted its answer). Fix: the
   inline command message is deleted as secret-bearing; ordinary
   commands still stay.
3. Snippet variable values were echoed unmasked on the output and
   danger cards and the substituted command was recorded in
   history and as last-command. Fix: values are exact-masked on
   cards (including through the danger confirmation) and
   variable-substituted runs are not recorded; the snippet
   template stays re-runnable.
4. Danger-confirmation cards (and the long-command file) showed
   the command unmasked — a second persistent copy of any
   credential in it. Fix: masked like other command cards.
5. Parallel keyboard-interactive prompts (e.g. `/all` against two
   2FA servers) overwrote the single pending-answer slot, so an
   answer could be delivered to the wrong server. Fix: prompts
   are serialized bot-wide. Also fixed the KI timeout leaving a
   stale slot that would eat and delete the owner's next message.
6. Backup send failure was ignored and still reported as done.
   Fix: failure is reported (`backup_send_failed`, fa/en).
7. Telegram `lastError` kept the API description unscrubbed.
   Fix: token scrubbed there too.
8. No finding: logs are fixed strings; SSH errors are generic
   i18n (no input echo); genkey private key is never shown (only
   the public line); backup file contains no plaintext credential;
   `/security` fingerprints were already masked.

Tests: maskSecrets table, env inline deletion, snippet masking /
no-record (incl. dangerous snippet), danger card masking, genkey
+ backup plaintext absence, history/`/security` masking, parallel
KI prompt isolation.

## Round 3 — injection / quoting

Attacked: snippet variables, env values/names, tags, follow
target, download/upload/edit paths, multi-server command,
scheduled command, startup commands — shell metachars, newline,
`$()`, backticks, quotes, unicode, leading dash.

Findings:

1. Restore bypassed the dangerous-command confirmation for
   auto-running commands: a crafted backup could import dangerous
   startup/scheduled commands that then run unattended. Fix:
   dangerous startup/scheduled commands are dropped on restore
   and the count is reported (`restore_dropped_auto`, fa/en);
   safe ones import as before. Also deduped genkey names inside
   one payload.
2. No other finding. Snippet values and env values are
   single-quote escaped (metachars/newlines stay one word); env
   names are re-validated at injection time; follow targets are
   unit-regex or quoted absolute path with `--`; mux names,
   alert service and install-key line are validated + quoted;
   tags are data only (displayed escaped, matched as strings);
   leading-dash relative paths resolve to absolute paths, never
   options. Accepted: a snippet value like `-rf` is one quoted
   word but still an option to the snippet's own command —
   snippet authors use `--` (documented behavior, owner's own
   template).

Tests: quoting helper table, env metachars on one-shot + multi,
tag HTML escaping, restore drop + report, startup danger confirm.

## Round 4 — path traversal / file abuse

Attacked: `../`, absolute vs relative, symlink targets, overwrite
of system files via upload/edit, edit binary/huge, download of
directory/device, filename header injection to Telegram, edit
backup path.

Findings:

1. Edit backup name was predictable and minute-resolution
   (`file.bak-YYYYMMDD-HHMM`): a second edit in the same minute
   overwrote the first backup, and a planted symlink at that name
   would redirect the backup copy onto another file. Fix: unique
   suffix per edit, and the copy refuses a pre-existing backup
   path (file or symlink) outright.
2. Edit write did not re-check the file: a regular file swapped
   for a symlink (e.g. to a system file) between send and confirm
   would be written through. Fix: stat now reports symlink-ness;
   edit records it at send time and aborts (`edit_changed`,
   fa/en) if it changed or the file is gone/no longer regular.
   Legitimate symlinked files still edit normally.
3. `statPath` sized files with `wc -c`, reading the whole file —
   statting a multi-GB file read it entirely. Fix: size via
   `stat -c %s` (BSD fallback), path quoted, symlink flag added.
4. `safeFilename` let `..`, `"` and CR/LF through and capped by
   characters (a multibyte name could exceed Telegram's byte
   limit): multipart header injection / directory resolution /
   rejected sends. Fix: quote neutralised, `.`/`..` fall back,
   100-byte UTF-8 cap.
5. Browse download rejected newline/bidi filenames (typed-path
   validation applied to server-listed names). Fix: browse
   entries use a trusted-path route; typed paths keep strict
   validation.
6. Telegram `getFile` path was interpolated into the token-bearing
   URL unchecked. Fix: only plain relative paths accepted.
7. No other finding: upload to an existing system path asks
   overwrite confirmation; edit refuses binary/oversized;
   download refuses directories/devices (stat gate + streaming
   cap). Accepted: owner explicitly naming a symlink path
   follows it (dotfiles), and a file swapped for a FIFO between
   stat and download blocks until the transfer timeout.

Tests: filename/path helper table + stat script, system-path
overwrite confirm, backup uniqueness/guard + symlink-swap abort,
newline-filename browse download, file_path traversal refusal.

## Round 5 — upload/download integrity

Attacked: binary round-trip hash, size-cap boundaries (20 MB
upload / 32 MiB download / 256 KiB edit), empty files, overwrite
confirm bypass (stale callback), concurrent uploads, caption
parsing tricks, streaming cap in the Telegram client.

Findings:

1. An invalid caption destination (newline/control/bidi) silently
   fell back to the default folder — the file landed somewhere
   the owner did not ask for. Fix: explicit `upload_bad_path`
   error (fa/en), nothing uploaded; same for an invalid typed
   target while waiting for a file.
2. Empty downloads/edits sent zero-byte documents (Telegram
   rejects them) and edit ignored send failure, waiting for an
   edited version of a file never received. Fix: empty files are
   reported plainly with no document; a failed edit send aborts
   before the wait state.
3. Confirmation action/step mismatch: a generic `confirmok`
   could trigger a restore (as merge) and restore buttons could
   in principle confirm other steps if a nonce ever matched. Fix:
   action must match the step (cancel exempt).
4. No other finding. Binary round-trip is hash-identical and the
   caption carries the SHA-256; caps accept exactly-at-limit and
   refuse one byte over at every layer (declared size, stat,
   streaming); stale/wrong-nonce/replayed confirmations cannot
   write; a second upload during a pending overwrite confirm is
   deleted as stray and cannot hijack the confirmation; caption
   whitespace is trimmed, `..`/quote filenames are neutralised.

Tests: binary round-trip + empty handling, boundary caps,
stale/mismatched/replayed confirm, concurrent upload, caption
tricks, Telegram streaming cap boundary.

## Round 6 — jump-host MITM

Attacked: host-key change on either hop, jump server deleted or
edited after the target was added, jump loop (A via B via A),
chain and self-jump in a restore payload and in the store,
target credentials leaking to the jump hop, target 2FA through a
jump (prompt impersonation), jump unreachable / silent target,
peer flooding the jump channel, restored server with no pinned
fingerprint (TOFU-forever).

Findings:

1. Deleting a jump server silently rerouted its targets to a
   direct connection (the store cleared jump references). Fix:
   references stay dangling and the target fails closed with
   `jump_missing`; deleting a jump also closes live sessions to
   its dependent targets. The old medium test that asserted the
   clearing now asserts the fail-closed behaviour.
2. Restore silently imported chained/loop/self/dangling jump
   references as direct servers, and a merge whose jump server
   was a skipped duplicate also went direct. Fix:
   `validateBackupPayload` refuses self/chain/loop/dangling/
   non-integer jump references outright; merge maps a duplicate
   jump index to the existing server; a jump route that cannot
   be honoured at import skips that server instead of importing
   it direct.
3. The direct-tcpip open (`forwardOut`) had no timeout and its
   failure was reported as a target-hop failure. Fix: same
   timeout as each hop, `err.hop = "jump"`. A late
   keyboard-interactive prompt from a timed-out jump handshake
   could still reach the owner; it is now guarded off after
   timeout/close. Jump-hop KI prompts are labelled as the jump
   server (fa/en `ki_jump_label`) so a jump hop cannot
   impersonate the target asking for its 2FA answer.
4. A server restored without a fingerprint was TOFU on every
   connection, forever. Fix: pin-on-first-success for both hops
   (`maybePin` in run/multi/cron/summary/session/internal paths,
   jump fingerprint propagated from `connectAny`), and restore
   refuses a fingerprint that is not a real `SHA256:` pin.
5. The jump transport buffered peer bytes and queued unsolicited
   packets without bound. Fix: 8 MiB buffer cap and 128 queued
   packet cap, both fail the connection.
6. No finding: target password/key are only used inside the
   tunnel (jump credential object contains no target secret);
   both hops verify pinned keys before auth; kexinit stripping
   is caught by the exchange hash signature.

Tests: loop/chain/self/dangling payloads + merge duplicate jump
mapping, credential separation + jump KI label + store self-jump
fail-closed, TOFU pinning both hops, transport flood + silent
target timeout.

## Round 7 — multi-server partial failure

Attacked: some servers down/slow/2FA/flooding output, duplicate
targets and duplicate names, group tag injection, dangerous
confirm binding when targets change between confirm and run,
ordering/report correctness, host-key change and missing jump
inside a batch, env values in batch output.

Findings:

1. One-shot output collection was unbounded on the direct and
   sudo paths (edgeport `session.exec`/`sudo` collect without a
   cap; only the jump hop capped, at 16 MiB). A flooding server
   could exhaust Worker memory before the command timeout. Fix:
   every exec path collects through `collectCapped`
   (2 MiB default stdout, stderr capped too, reader cancelled
   and channel closed on overflow; downloads keep their explicit
   larger cap). Jump exec default cap lowered to match.
2. Masking that output (finding 4) exposed a quadratic regex
   DoS: `maskSecrets` patterns with unbounded quantifiers hung
   on a 600k single-token flood. Fix: every quantifier bounded
   (key names, token shapes, URL userinfo); masking a flood is
   linear and still catches a secret at the end.
3. A dangerous multi confirm silently ran on the remaining
   targets if one was deleted between confirm and run. Fix: the
   confirmed set is binding — any missing target aborts the
   whole run (`multi_target_gone`, fa/en). Confirm list and
   cards now carry `name · host` so duplicate names are
   distinguishable; duplicate targets are deduped by id.
4. Batch failures collapsed host-key change / missing jump /
   unreadable credentials into a generic error, and env values
   echoed unmasked in multi (and scheduled) output. Fix:
   `batchErrorText` names the precise failure; env values are
   exact-masked in multi and cron output like one-shot output.
5. No finding: per-server 60 s timeout, concurrency cap 4, 2FA
   prompts serialised, summary counts partial failure, tag
   matching is exact data (escaped, duplicate-case tags match
   once). Accepted: cards arrive in completion order, each
   labelled with name and host; summary is always last.

Tests: down/slow/2FA/flood partial run + summary + timeout
opts, confirm binding + tag injection + duplicate tags, collect
cap + masking flood + precise batch errors, env masking +
duplicate names.

## Round 8 — monitoring spam

Attacked: threshold flapping, alert dedupe/recovery, quiet-hour
boundaries in Tehran time, cron overlap/double-run, many
servers (CPU/concurrency), service-name injection, down-check
false positives (auth/host-key/jump failures, hand-started
service, unmeasured metrics).

Findings:

1. Disk/mem flapping around the threshold alerted and recovered
   every check. Fix: 2-point hysteresis in `evaluateAlerts`,
   plus a 30-minute re-alert cooldown per kind (suppressed
   re-alerts and their recoveries are silent; the first alert
   is never delayed). State now carries `lastAlertAt` and
   `suppressed` alongside `firing`.
2. An unmeasured kind (probe line missing, server down/auth)
   counted as recovered, then re-alerted when measured again.
   Fix: unmeasured kinds keep their previous firing state.
   Credential/jump/host-key failures alert as auth, not down,
   and do not mark the server offline.
3. A Telegram send failure still saved the firing state, losing
   the alert until recovery. Fix: state saves only after every
   alert/recovery message is delivered; otherwise the next cron
   retries. Quiet hours now defer the state change as well as
   the message (saving a suppressed transition during quiet
   swallowed the deferred alert).
4. Toggling alerts off/on kept stale firing state, suppressing
   the first alert after re-enable or sending a months-old
   recovery. Fix: toggle resets alert state.
5. The service probe declared down whenever systemd did not say
   active, never reaching the process fallback — a hand-started
   service was a false down. Fix: exact process-name fallback
   whenever systemd does not say active. Service names remain
   validated + quoted; injection shapes are not probed.
6. No finding: quiet boundaries are start-inclusive/end-exclusive
   in Tehran time (23:00/06:59 quiet, 22:59/07:00 not); cron
   overlap is dropped by the in-DO guard and schedule rows are
   claimed before execution; 12 alert configs check at
   concurrency ≤ 4, once each under a double fire. Accepted:
   a DO restart mid-cron can re-send one alert (state is saved
   after delivery), and schedules run before alerts in a cron
   pass, so a full schedule batch can delay alerts by minutes.

Tests: hysteresis/unknown-preserve/cooldown unit table, quiet
boundaries + service injection/probe shape, cron flap cooldown
+ send-failure retry + toggle reset, cron overlap + many-server
concurrency cap.

## Round 9 — backup crypto

Attacked: wrong password, tampered ciphertext/metadata (KDF
iterations, salt, format, version), weak password policy,
PBKDF2 parameters, restore payload attacks (huge, duplicate
snippets/env/genkeys, dangerous auto commands, dangling jump
refs, settings injection, bad fingerprint/cwd/name, schedule
and genkey totals), plaintext scan of the backup file.

Findings:

1. PBKDF2 was 210k iterations and the password floor was 8
   characters. Fix: 600k iterations for new backups (OWASP
   PBKDF2-HMAC-SHA256; older files still decrypt, 100k floor /
   2M ceiling on the envelope), 12-character minimum enforced
   in the bot flow (fa/en text updated) and in `encryptBackup`
   itself. Oversized backup text is refused before JSON parse.
2. Restore caps were per-server only: 50 servers × 20 schedules
   imported 1000 scheduled commands, generated keys could exceed
   the total cap, and the server total could exceed 50 on merge.
   Fix: restore enforces the schedule total (50), genkey total
   (20) and server total (50); excess is skipped/reported.
3. Restore accepted malformed generated keys (arbitrary private/
   public strings that only fail later), duplicate snippet/env
   names, a non-pin fingerprint, relative/bidi cwd and
   control-only names (the name fallback reintroduced the raw
   control name). Fix: genkeys must be a real private key plus
   an installable public line; snippets/env dedupe by name;
   fingerprint/cwd/name strictly validated in
   `validateBackupPayload`.
4. No finding: wrong password and every envelope tamper fail
   with one clean error; dangerous startup/scheduled commands
   are still dropped and counted (round 3, re-verified with
   schedule-cap excess in the same count); settings injection
   normalises to defaults; the backup file contains no
   plaintext host, name, env value, snippet body, credential or
   private key.

Tests: crypto params/tamper/weak-password table, payload attack
table + settings injection, restore caps + dangerous-auto count,
backup plaintext scan.

## Round 10 — snippet/history privacy

Attacked: variable values in history/transcript/logs/output,
history rerun dangerous confirmation, history across servers,
snippet name collisions/unicode, snippet recursion/
self-reference, history cap prune correctness, env values in
labels.

Findings:

1. Snippet variable and injected env values were masked on
   command/danger cards but not in the output itself: `echo
   {{x}}` or `env` echoed the value into chat history. Fix:
   exact values are masked in one-shot, multi and scheduled
   output bodies and files (`maskExactValues`).
2. A snippet-variable run that hit a host-key change lost its
   no-record/masking contract on the confirmed rerun: the
   substituted command (with the value) landed in history and
   last-command. Fix: `recordLast`/`maskValues` ride through
   the host-key confirmation like the danger confirmation.
3. History, favorite and schedule labels masked only
   secret-shaped patterns, so a command containing an exact env
   value showed it. Fix: labels exact-mask the server's env
   values.
4. History timestamps could tie in the same millisecond, making
   cap pruning drop an arbitrary (possibly the newest) entry.
   Fix: monotonic history timestamps in the bot.
5. No finding: variable-substituted runs are not recorded;
   recursion-looking values (`{{y}} $(reboot)`) stay one quoted
   word; unicode snippet names are refused and case variants
   are distinct; dangerous history reruns confirm first;
   history buttons run on their own server even when another is
   selected; logs are fixed strings; session transcript already
   masked env/sudo values.

Tests: snippet output masking + no-record + recursion quoting +
name rules, history danger/cross-server/monotonic/cap, host-key
rerun contract, env label masking.

## Round 11 — tmux/session hijack

Attacked: tmux/screen name injection (metachars, dot/colon/slash,
leading dash, pattern, unicode, overlong), attaching to or
killing another session by name similarity, kill confirmation
binding across time, screen fallback behaviour, tmux inside a
live session versus startup/env interplay, session slot
confusion with several tabs open.

Findings:

1. tmux target matching is not exact: `-t work` falls back to a
   unique prefix and then to an fnmatch pattern, so `kill work`
   could kill `workprod` if `work` vanished between the probe
   and the confirmation tap. Screen matches a bare name by
   prefix too. Fix: tmux attach/kill use the exact `=name`
   target form; screen attach/kill use the probed `pid.name`
   identity (kept in the probe result and in the kill hold), so
   a recreated same-name session has a different pid and the
   command fails instead of hitting it. The kill confirmation
   also re-probes and kills nothing when the exact approved
   session instance is gone.
2. Attach was typed into whatever the live session was doing:
   inside an interactive program (or an already-attached mux)
   it landed as that program's input, and behind a running
   command it queued invisibly and overwrote the pending state.
   Fix: attach refuses with `mux_busy` (fa/en) while the shell
   is busy; the owner leaves the program or opens a new tab.
3. A screen session attached elsewhere was typed `screen -r`,
   which just fails in the terminal (detaching its owner with
   `-d -r` would hijack it). Fix: refused up front with
   `mux_screen_attached` (fa/en), no session opened. The detach
   hint was also wrong for screen (Ctrl+B is tmux); screen now
   has its own `mux_attach_started_screen` (Ctrl+A then D).
4. Startup/env interplay: a typed command (including attach)
   sent the moment the shell handshake finished could be
   written between the env line and the startup commands, so
   startup commands landed inside whatever it opened (e.g.
   inside tmux). Fix: typed input waits for the env/startup
   writes to be queued (`startupPromise`; waits for the writes,
   not their execution).
5. No finding: name regex already refused injection shapes and
   dot/colon (which tmux rewrites); attach goes to the active
   slot for that server only, inactive tabs untouched; kill
   confirm is bound to server id + nonce and dies on any other
   flow. Accepted: screen `new` racing another creator can
   still make two same-name sessions (screen allows it); the
   pid identity keeps later attach/kill exact.

Tests: name-injection table + exact targets, kill binding
(prefix sibling and recreated screen session survive), busy /
attached-screen refusal + Ctrl+A hint, startup/env ordering +
active-slot attach + nested attach refusal.

## Round 12 — rate limits / flood

Attacked: owner command flood, output flood on every path
(one-shot, multi, session, follow, scheduled), follow flood,
callback spam, wizard spam, stranger spam (kv writes),
long-output file rate, cron + manual overlap.

Findings:

1. The persisted owner rate limit only ran once an update was
   dequeued, and the queue was unbounded: a 10k-update flood
   pinned 10k promise-chain entries and did 10k kv reads/writes
   (owner check, duplicate id, rate counter) before being
   refused, burying the owner's real command. Fix: an in-memory
   flood gate (120/min/sender, twice the processed limit)
   before any store access, a bounded queue (100; excess
   dropped silently), and the claimed owner id cached in the DO
   so fast-path/KI messages do not hit D1 per message.
   Strangers still write no kv and get silence.
2. Telegram 429 replies were ignored: the client kept hammering
   (session edits every 250 ms, multi files, callback answers),
   extending the flood wait. Fix: the client records
   `retry_after` (capped at 60 s) and refuses calls locally
   during the cooldown; callers already treat null/false as a
   send failure.
3. An unsolicited cron schedule report went through
   `editOrSend`, whose card cleanup deleted the owner's
   in-progress wizard/confirmation card. Fix: cron reports send
   directly (`sendRich`) and never clear the tracked card.
4. No finding: output caps hold on every path (one-shot and
   multi bodies capped at 512k in one file per server, session
   buffer becomes a file and the 1M total closes the shell,
   follow stops at its 64k byte cap with coalesced edits);
   callback and wizard spam hit the same owner rate cap and
   create nothing; double cron fire single-runs. Accepted:
   long-output files are not globally paced beyond the
   per-command caps and the 429 cooldown — a 50-server `/all`
   can still ask for 50 files, which Telegram may flood-wait;
   the cooldown then suppresses rather than spams.

Tests: stranger flood (no kv, silence) + owner flood cap +
queue bound, output flood on four paths, callback/wizard spam
+ 429 cooldown, cron report card safety + overlap.

## Round 13 — race / ordering

Attacked: duplicate updates, out-of-order callbacks, confirm
versus delete-server, session switch mid-command, settings
toggle during output, scheduled versus manual on the same
server, alert state races.

Findings:

1. Cron alert checks acted on a stale snapshot: toggling alerts
   off (or editing them, or deleting the server) while the
   probe ran still sent the alert, then overwrote the owner's
   new config/state — or resurrected a deleted server's
   alert row. Fix: config, state and server are re-read after
   the probe; any change skips send and save, and the next
   cron re-evaluates from the fresh row.
2. A schedule deleted (or its server deleted) while its command
   ran still reported and wrote orphan history. Fix: server and
   schedule existence are re-checked before history/report;
   the failure report likewise only sends for a live server.
3. Duplicate tracking evicted seen update ids after 1000
   entries, resurrecting an old duplicate. Fix: an evicted-id
   floor — anything at/below it is a replay.
4. No finding: duplicate update ids process once while unseen
   out-of-order ids still process; confirm replays (ok then
   cancel then ok) run exactly once; a kill confirmation dies
   when delete-server takes over and vice versa; typed input
   after a session pick lands in the picked tab (switch updates
   block the fast path); settings callbacks carry absolute
   values, so stale duplicate taps cannot flip a setting back.
   Accepted: cron and a manual command on the same server can
   still execute concurrently (both are the owner's own
   commands; serialising would stall manual work behind a
   60 s scheduled run), and a settings/language switch can
   re-render a session card mid-burst.

Tests: duplicate/out-of-order + confirm replay, confirm vs
delete ordering, session-switch ordering + settings
idempotence, alert-toggle and schedule-delete mid-cron races.

## Round 14 — migration / upgrade preservation

Attacked: migrations 0001–0005 applied stepwise on a populated
old database, settings/servers/pins/language preservation,
downgrade-ish unknown columns, `COMMANDS_VERSION` bump
re-registration, cron configuration.

Findings:

1. `deploy.py migrate` applied a file verbatim with no
   tracking: re-running a migration (or resuming one that died
   halfway) hit `duplicate column name` on the first
   `ALTER TABLE ... ADD COLUMN` and aborted the whole file, so
   later tables were never created. SQLite has no
   `ADD COLUMN IF NOT EXISTS`. Fix: the migrate helper reads
   `PRAGMA table_info` first and filters out already-applied
   column additions (`filter_applied_alters`); everything else
   passes through, and a fully applied file is a no-op success.
2. No other finding: stepwise 0001→0005 on a populated fixture
   (owner, language, settings JSON, server, pin, snippet)
   preserves every row, new columns default (`tags=''`,
   `jump_server_id=NULL`), an unknown future column and its
   data survive and real `D1Store` queries/writes work beside
   it; a version bump re-registers fa/en/fallback exactly once
   and a failed registration writes no marker and retries on
   the next update; cron is `*/10 * * * *` in both
   `wrangler.toml` and the deploy script, pointing at the same
   internal handler. Accepted: code must not run against a
   schema older than its migrations (migrate before deploy);
   the store selects explicit columns, so unknown columns are
   ignored, never dropped.

Tests: populated-fixture migration with a real SQLite database
and the real store, migrate-filter unit check via the deploy
script, commands re-register/retry, cron config match.

## Round 15 — i18n leakage

Attacked: fa/en key parity and placeholders, Persian lines
starting with English, English-mode Persian leakage, RTL bidi
in cards/tables, long translations and long lists overflowing
one card, command descriptions in both languages, bidi
spoofing in names/tags.

Findings:

1. The screen session state was rendered raw (`attached` /
   `detached`) inside Persian cards. Fix: translated state
   strings (`mux_state_attached` / `mux_detached`, fa/en).
2. Table cells could start with a bare English identifier
   (tags, jump server name, env var names, disk mount points),
   flipping the cell direction in Persian. Fix: identifiers
   sit in code frames; placeholder-first Persian strings
   (relative time, duration, size, uptime, disk value) now
   carry a leading RLM so the paragraph stays RTL.
3. Data-driven lists overflowed one card: 50 servers with a
   table each, 100 mux sessions per tool, 20 schedules with
   300-char command previews, 20 sessions with a table each.
   Fix: compact menu lines above 8 servers (every server still
   pickable), mux list capped at 20 per tool with the hidden
   count shown (`mux_more`, fa/en), schedule previews shrink
   with list length, compact session lines above 6 tabs.
4. No finding: 503 keys in both languages with identical
   placeholders; no Persian string line starts with English
   (except the intentional `English` language label); English
   strings and rendered English screens carry no Persian
   (except the intentional `فارسی` label); all 54 command
   descriptions exist in both languages within Telegram's
   length limit; bidi/control characters in server names and
   tags are stripped before storage and rendering. Accepted:
   the help card (54-row table plus the long note, ~4.2k fa /
   ~4.6k en of HTML) exceeds the classic 4096-char message
   limit and relies on the rich-message limit being higher;
   splitting it would break the one-card slimming rule.

Tests: parity/placeholder/direction audit over all strings and
command descriptions, rendered fa screens with English
identifiers plus en leakage check, long-list card caps, bidi
spoofing strip.

## Round 16 — message slimming counts

Attacked: bot message counts per action across snippets,
history, security, follow, upload/download/edit, alerts,
multi, backup/restore, schedule, tmux, genkey and settings —
sent/edited/deleted/documents per action, with production
callback shape (the callback's message_id is the card's id,
which the older fakes did not model).

Findings:

1. The danger-confirm card edited into its output and was then
   deleted: `editOrSend(..., {card:false})` cleared the tracked
   card unconditionally, and in production the output message
   IS the tracked card. The owner confirmed, the command ran,
   and the result vanished. Fix: clearing excepts the message
   just written (untrack only). Same class: session flush never
   untracked its output card, so a later confirm could edit
   over session output; flush now untracks.
2. Confirm cards for upload-overwrite, edit-write, genkey
   install/use, restore choice, schedule danger and multi
   danger were deleted and replaced with a new message instead
   of editing into the result. Fix: the confirm message id is
   threaded through; multi edits its confirm into the first
   result card (summary still last). Ask-confirm/danger cards
   now edit the tracked card instead of delete + resend.
3. Backup sent a done card plus the file; edit-start sent an
   instruction card plus the file; restore sent a result card
   plus the menu. Fix: backup is file-only (caption carries
   the done text, prompt deleted; failure edits the prompt),
   edit instruction rides the document caption, restore result
   is the menu card's note. A merge that created nothing also
   cleared the server selection; it is now kept.
4. No finding: snippets/history/security/follow/alerts/
   settings/tmux/schedule actions are one card each; follow
   edits one message; download is file-only after its progress
   card; cron alert is one message and dedupe is zero. Multi
   remains one card per server plus summary, by design.

Tests: production-shape danger output/cancel survival, confirm
edit-into-result for files/genkey/tmux/multi/schedule, backup
file-only + restore one-card + selection kept, per-action
count table, session output never edited over.

## Round 17 — free-plan CPU / limits

Attacked: worst-case CPU paths — `maskSecrets` on flood
shapes, backup PBKDF2, multi-server 4× flood, monitoring 12
servers, 32 MiB download memory, session/follow flood
rendering, and a grep for quadratic patterns.

Findings:

1. `maskSecrets` took ~412 ms on a 600k single-token flood
   (1.5 s at the 2 MiB collect cap): the key=value and URL
   patterns retried a long prefix at every position inside a
   token. Fix: lookbehind anchors; same masking results
   (case table in tests), ~8 ms at 600k. Output is also capped
   before masking (`maskedOutput`, with headroom so a secret
   straddling the cap still masks) instead of regex-scanning
   2 MiB to keep 512k, on one-shot, multi and scheduled paths.
2. Session flood rendering cleaned and rendered the whole
   512k buffer every flush (and `lines.shift()` in a loop);
   backspace reconstruction spread the whole buffer per chunk;
   the mask-tail hold loop was quadratic for a value like
   "aaa…ab" against an "a" flood. Fix: tail-only display
   cleaning with a capped card body (full buffer still goes
   to the file), suffix-only backspace reconstruction,
   prefix-function mask-tail scan.
3. Every encrypt/decrypt re-derived the HKDF key; a 50-server
   backup build decrypts hundreds of rows. Fix: derived-key
   cache keyed by the secret.
4. No finding / accepted: PBKDF2 600k is ~150 ms of native
   WebCrypto on an owner-initiated backup/restore — kept at
   the OWASP work factor, not weakened for CPU. Multi 4×2 MiB
   flood completes in ~66 ms locally with capped files;
   monitoring 12 servers runs at concurrency 4 (wall time is
   SSH, not CPU). A 32 MiB download peaks at roughly two
   copies in the Worker (chunks + joined bytes, then the
   Telegram Blob) against the 128 MB limit — accepted, the
   cap is the guard. Remaining greps (`split/join` exact
   masking, chunk concat, ANSI stripper) are linear at their
   caps.

Tests: masking semantics + flood timing, cap-before-mask
boundary secret, backspace exactness vs naive + timing,
session flood card size, crypto round-trip cost + envelope
work factor.

## Round 18 — real local SSH end-to-end

Attacked: the bot itself (not just `src/ssh.js`) against
local throwaway ssh2 servers with a real `/bin/sh` exec/shell
in a temp HOME and filesystem-backed SFTP: password add,
binary upload/download hash, edit + backup, security view,
follow, tmux (3.4 present locally; screen absent and not
required), RSA .pem key file, passphrase key,
keyboard-interactive 2FA, and jump host across two servers.
Existing `real-ssh.mjs` (10/10) and `medium-real.mjs` (11/11)
re-run green.

Findings:

1. Production wiring bug: `src/worker.js` passed only
   testConnect/execCommand/openSession to the bot, so
   download/upload/edit called undefined `ssh.statPath` etc.
   and failed generically in the deployed Worker. Fix: wire
   all seven functions; a regression test asserts every
   `ssh.*` the bot calls is wired in the worker.
2. No other finding: 300k binary round-trips hash-identical
   through the bot, edit writes with a real `.bak-*` file,
   security script runs with honest NA sections, follow
   tails a real file, tmux new/list/kill really creates and
   removes the session, .pem/passphrase/2FA wizards complete,
   jump target execs with its fingerprint pinned. The wizard
   SSRF guard refuses loopback, so the test adapter maps the
   accepted public test IP to 127.0.0.1; protocol, auth and
   channels are fully real.

Tests: `test/rounds-16-20-real.mjs` (10 checks, exit-clean).

## Round 19 — public-release scrub audit

Attacked: full-tree grep for personal identifiers, hostnames,
subdomains, chat ids and token shapes; `.gitignore`
effectiveness (`git init` in a /tmp copy, secret-shaped files
planted); README claims vs code (caps, command count,
security-view contents, setup lock); LICENSE/SECURITY
accuracy; fresh-copy `npm ci` + `ci/build.sh`.

Findings:

1. `wrangler.toml` was tracked with placeholders — a user who
   put their real database id in it could commit it. Fix:
   gitignored; only `wrangler.toml.example` is tracked (the
   R14 cron test now reads the example). Planted `.env`,
   `.dev.vars`, `*.pem`, backup JSON, `dist/`, `node_modules/`
   are all ignored in the /tmp git test.
2. README/SECURITY described the security view as listening
   ports + pending updates (the script does failed logins,
   fail2ban, authorized_keys, last logins) and the setup lock
   as 404 (it is a 409 locked page). Fixed in README,
   README-fa and SECURITY; SECURITY now states the backup
   KDF parameters.
3. No finding: no personal identifiers, real hostnames,
   subdomains or chat ids anywhere in the tree; token shapes
   appear only as labelled fakes; IPs are documentation
   ranges or loopback/private test values; caps in the README
   match the constants (32 MiB / 20 MB / 256 KB / 20 sessions
   / 4 concurrent), 54 fixed commands, MIT license. Fresh
   copy: `npm ci` + `ci/build.sh` green (224/224 + bundle)
   with no `wrangler.toml` present.

Tests: tree scrub audit, gitignore/placeholder/caps checks,
worker wiring (round 18 regression).

## Round 20 — full regression + mutation spot-checks

Attacked: suite stability (full suite ×3, plus fresh-copy
runs), ANSI chunk-boundary determinism, and mutation
spot-checks in a /tmp copy — break each critical guard,
prove tests fail, restore.

Findings:

1. One timing flake: the R12 session/follow flood test used
   fixed 60–80 ms sleeps and failed once under fresh-copy
   load. Fix: poll with a deadline; assertions unchanged.
   Suite then ran 224/224 three times in the main tree and
   green from the fresh copy.
2. Mutations all killed: removing the owner check fails the
   R1 stranger tests; removing the direct host-key pin fails
   `real-ssh.mjs` (missing rejection), and removing the
   jump-hop pin fails `medium-real.mjs`; making
   `isDangerousCommand` always false fails 8+ tests across
   rounds 2/3, slimming and UX. Restored tree green.
3. ANSI stripper output is identical for every two-chunk
   split and byte-at-a-time feeding of a mixed escape/CR
   sample (new deterministic test, no timing).

Final state: 224/224 unit tests, real-SSH scripts 10/10 +
11/11 + 10 bot-level checks, clean `ci/build.sh` bundle.
Accepted limits are recorded per round above (multi card
count, PBKDF2 cost, 32 MiB download memory, help-card size
from round 15, cron/manual concurrency from round 13).
Nothing was deployed in rounds 16–20.
