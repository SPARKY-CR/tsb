# Attack/test rounds 40 — batch 1 (rounds 1–10)

Adversarial rounds against the Telegram SSH bot (tsb), continuing
from `docs/rounds-20.md`. Each round: one lens, crafted
inputs/tests, findings fixed at the root cause with regression
tests, or explicitly accepted with a reason. Baseline before this
batch: 255/255 tests (home/exit + importsv just finished). This
batch adds `test/attack-rounds-40-1-10.test.js` (12 tests); final
suite 267/267, clean esbuild bundle via `ci/build.sh`. Nothing was
pushed or deployed. All identifiers/credentials in tests are fake.

Mutation checks (break the guard, the named test must fail,
restore): (1) removing the private-chat id binding
(`chat.id !== fromId`) failed R40-1 (11 pass / 1 fail), restored;
(2) adding `-i` back to sudo's value-taking options in
`src/danger.js` failed R40-7 (11 pass / 1 fail), restored.

## Round 1 — auth / owner / stranger

Angle: who may act, and where replies/deletions/session output
land. Attacked: stranger text/callback/document/caption, group
chats, owner-id spoof shapes, and a crafted private update whose
`from.id` is the owner but whose `chat.id` is a different chat
(real Telegram private chats always have `chat.id === user.id`).

Finding: the mismatched-chat update was accepted — typed input,
control keys and callbacks acted as the owner while replies,
deletions and session output went to the other chat. Fix: private
updates must satisfy `chat.id === from.id` on every path (queued,
live-session fast path, keyboard-interactive answer, edited
message); anything else is silent and inert.

Tests: R40-1 (crafted ctrlc/callback/typed line: no shell write,
nothing sent to the other chat). No other finding: strangers
still get silence with capped secret deletion and no kv writes.

## Round 2 — claim / setup code

Angle: ownership claim and the one-time `/setup` page. Attacked:
claim guessing rate, claim via caption/edit/document, setup code
re-sent after claim, setup rate-limit bucketing across IPv6
spellings.

Findings:

1. The setup code sent again after claim was treated as ordinary
   input: typed inside a server it went into the live shell
   (echoed, shell history), at home it stayed in chat history.
   Fix: exact setup-code text (or non-document caption) outside a
   secret-entry step is deleted, runs nothing, and says so
   (`setup_code_deleted`, fa/en). Secret-entry steps are exempt —
   there the value is the credential that was asked for and that
   step already deletes it.
2. Setup per-IP rate bucketing keyed IPv6 by the literal first
   groups, so the expanded and compressed spellings of one
   address were different buckets. Fix: canonicalise to the /64
   (expand `::`, strip leading zeros; IPv4-mapped forms bucket by
   the embedded IPv4).

Tests: R40-2 (code in session + photo caption deleted, no shell
write; 5 wrong codes from the expanded IPv6 spelling still block
the compressed spelling of the same /64). Accepted, as before:
the global claim cap can delay the owner's claim; the code is
32+ chars.

## Round 3 — secret message deletion

Angle: every way secret material can sit in chat history.
Attacked: private key / bot token as text, document, photo/video
caption, edited message, stranger and pre-claim variants, typed
command carrying a bot token.

Findings:

1. Edited messages were ignored entirely, so editing a harmless
   message into a private key left it in history. Fix: edits
   never execute, claim, or answer a flow; a secret-shaped edit
   (key, bot token, setup code, document) is deleted — owner
   directly, stranger/pre-claim under the existing deletion cap.
   `setWebhook` now requests `edited_message` updates for this;
   the webhook must be re-registered on deploy for Telegram to
   start delivering them.
2. Captions were not secret-checked: a stranger/owner photo with
   a key in its caption stayed. Fix: caption text is checked like
   message text (documents keep their existing delete paths).
3. A Telegram bot token typed as a command was shelled. Fix:
   bot-token shape joins `looksLikeSecret`, so it is deleted as a
   stray secret outside secret-entry/KI paths.

Tests: R40-3 (edited key, stranger caption key, token command:
all deleted, no shell write, stranger silence kept). Accepted:
secret messages in group chats are still ignored — the bot is
private-only and deleting in groups needs admin rights there.

## Round 4 — credential storage encryption

Angle: AES-GCM at rest (HKDF from `CRED_KEY`), AAD binding,
tamper/swap between rows and purposes, IV reuse, wrong key.

Findings:

1. The add-server wizard's `secret_enc` was the one credential
   blob encrypted with empty AAD, so it was not purpose-bound
   like every other secret. Fix: AAD `wizard-secret`, with a
   read-only empty-AAD fallback for a wizard started before the
   deploy (the next secret step re-encrypts it bound).
2. Danger-confirmation ciphertext used a generic `danger` AAD,
   so a ciphertext from one confirmation could be swapped into
   another. Fix: AAD `danger:<nonce>`; a swapped blob fails to
   decrypt and nothing runs. (An in-flight confirmation across
   the deploy simply expires; the owner resends.)

Tests: R40-4 (IV uniqueness, wrong AAD/key, tampered ciphertext,
no plaintext; wizard blob bound; swapped danger blob inert).
Accepted trust boundary: a D1-write attacker can still rewrite
the plaintext `host`/`host_fingerprint` columns and redirect a
connection — AAD binds ciphertexts to rows, not rows to hosts.
D1 write remains compromise.

## Round 5 — host-key pinning / MITM

Angle: TOFU pinning coverage and the changed-key confirmation.
Attacked: every connection path from a restored server with no
pin, stale confirmation cards, malformed fingerprint in state,
jump-hop key change.

Findings:

1. Pin-on-first-success missed several paths: `/follow`, the
   stat calls behind download/upload/edit, and genkey-use's test
   connect were TOFU on every use until some other path pinned.
   Fix: `maybePin` after follow open, every `statPath`, and the
   genkey-use test connect.
2. The host-key confirmation button named only the server, so an
   old card's button would accept a newer fingerprint the owner
   never saw on that card; the stored fingerprint was not
   format-checked either. Fix: the button carries a per-card
   nonce (ciphertext AAD `hostkey:<nonce>`), and a fingerprint
   that is not a real `SHA256:` pin is refused. Existing tests
   updated to tap the real button; one fake fingerprint in
   `test/bot.test.js` was corrected to a valid 43-char pin.

Tests: R40-5 (stale server-id hkok inert, real button re-pins
and reruns; download from an unpinned server pins). No finding:
jump-hop key change still fails closed with no confirm path.
Note: download/upload bytes themselves return no fingerprint;
the preceding stat in those flows is what pins.

## Round 6 — command injection / quoting

Angle: every value the bot interpolates into a remote command
(paths, filenames, env values, snippet variables, mux names,
follow/alert targets, cwd), plus the file-browser listing script
against a hostile directory.

Finding: the listing script sized files with `wc -c < file`,
reading every file in the directory whole (a folder of multi-GB
files is read end to end), and walked the whole directory behind
a `head` that had already closed. Fix: size via `stat` (GNU/BSD
fallback, like `statPath`) and a counter that stops the loop at
the 501-entry cap.

Tests: R40-6 (`shellQuote` round-trips quotes, newline, `$()`,
backticks, semicolons, leading dash and Persian through a real
`sh`; captured listing command uses `stat`, no `wc -c`, capped
loop). No other finding: interpolated values remain
single-quoted or validated-then-quoted.

## Round 7 — dangerous-command confirm bypass

Angle: evasions of the «مطمئنی؟» heuristic — wrappers, quoting,
expansion, command-string forms, and destructive verbs the list
did not know.

Findings (all reproduced as "safe" before the fix):

1. One shared wrapper value-option set ate the real command:
   `sudo -i rm`, `env -i rm`, `sudo -n rm`, `sudo -s rm` were
   read as flag-plus-value. Fix: value-taking options are
   per-wrapper (exact, attached `-uroot`, `--user=root`, and
   combined `-iu root` forms), and more wrappers are unwrapped
   (`chroot`, `nsenter`, `unshare`, `fakeroot`, `strace`,
   `valgrind`, `parallel`, with `flock`/`chroot`/`taskset`
   positional handling).
2. Command-string forms were plain arguments: `env -S 'rm x'`
   (also wrapped, `sudo env -S …`), `flock /tmp/l -c 'rm x'`,
   `runuser -l root -c 'rm x'`. Fix: read and recurse into the
   string before unwrapping.
3. `rm${IFS}-rf${IFS}/` was one odd word. Fix: unquoted
   `$IFS`/`${IFS}` splits tokens like the shell.
4. `systemctl -H host poweroff` read `host` as the verb. Fix:
   skip systemctl's value options when finding the verb.
5. Unknown destructive verbs: `blkdiscard`, `sgdisk --zap-all`,
   `cryptsetup luksFormat`, `pvremove`/`vgremove`/`lvremove`,
   `zpool destroy`, `btrfs … delete`, `umount -a`, remount-ro.
   Fix: added, with print/list exemptions for partition tools.
6. System-file overwrite was only checked for block devices:
   `echo x > /etc/shadow`, `tee /etc/passwd`, `cp x /etc/passwd`,
   `ln -sf … /etc/passwd`, `rsync --delete … /etc/` passed. Fix:
   redirection and cp/mv/tee/install/ln/rsync destinations under
   system paths (or a disk) confirm; reading a system file into
   a safe destination (`cp /etc/passwd /tmp/bak`) stays free.

Tests: R40-7 (35 evasions now dangerous, 26 harmless mentions
still free; existing ux danger tests unchanged and green).
Accepted: arbitrary code (`python3 -c …`, `./script.sh`, shell
variables/aliases/globs like `$x`, `/bin/r?`) cannot be
classified by a heuristic — the confirmation is a UX guard for
the owner's own commands, not a sandbox.

## Round 8 — session PTY flood / caps

Angle: hostile or runaway server output against the live-session
pipeline (ANSI stripping, masking, buffer, flush edits, total
cap).

Findings:

1. `AnsiStripper` sliced the remaining chunk for every ESC byte
   — quadratic copying on an escape-dense chunk. Fix:
   `escapeLength` scans in place by index.
2. The session buffer sliced back to the 512k cap on every small
   chunk once full (~512k copied per chunk until the 1M total
   cap closed the session). Fix: trim with 64k hysteresis.

Tests: R40-8 (CSI/OSC stripping, split sequences held not
leaked, escape-dense chunk clean; 1.2M chars of output closes
the session at the total cap with file/notice delivery). No
other finding: held/mask tails, transcript and flush intervals
were already bounded; Telegram 429 cooldown already applies.

## Round 9 — multi-session isolation

Angle: input landing in the wrong shell — session switching,
danger confirmations, control keys, place-state vs active tab.

Findings:

1. A line already queued in a session's input chain when a
   dangerous confirmation was raised still wrote to the shell
   afterwards, changing the context (`su`, `vim`, `cd`) before
   the owner tapped run/cancel; the cwd check alone did not
   catch context changes that keep the directory. Fix:
   `sendTypedInner` re-checks for a pending danger confirmation
   at write time and mirrors typed-during-danger (cancel the
   confirmation, discard the line, owner resends).
2. A control key wrote to the active session even when the
   place state named a different server as selected. Fix: both
   the fast path and the queued command path refuse that
   mismatch instead of writing to the other server's shell.

Tests: R40-9 (back-to-back dangerous line + `su`: neither
written, confirmation cancelled not armed; `/ctrlc` under a
mismatched place state writes nowhere). No other finding:
close-promotion stays same-server, sesspick/endsession by number
remain explicit, transcripts/masks are per session.

## Round 10 — home/exit state confusion

Angle: place state (`home` vs `ready` vs in-progress flow)
against sessions, confirm cards and held payloads when leaving
by command or stale button.

Finding: `/home`, `/exit`, `/menu`, `/servers`, `/cancel` and
starting a new flow discarded the flow state but left its
confirmation card in the chat with live-looking buttons (dead,
but indistinguishable from a real pending confirm) and left any
in-memory hold (restore/import/upload payload) lingering until
expiry. Fix: a `discardFlow` helper deletes the confirm card
and drops the hold on those transitions, in both the command
and callback paths; menu/refresh also clear the stale selected
server.

Tests: R40-10 (session danger card deleted on `/home`, session
kept open, stale danger button inert, `/exit` then disconnects
back home; existing home tests unchanged and green).

## Open / accepted after batch 1

- Danger heuristic vs arbitrary code execution (round 7) and
  D1-write host redirection (round 4): accepted trust
  boundaries, documented above.
- Group-chat secret messages are not deleted (round 3).
- A sudo-prompt-shaped MOTD after `sudo -s` is indistinguishable
  from the real prompt; the stored sudo password feed keeps its
  existing prompt-shape gate.
- Deploy notes for whoever ships this: re-register the webhook
  so `edited_message` updates arrive (round 3); in-flight danger
  and host-key confirmations from before the deploy expire
  instead of completing (rounds 4–5).

# Attack/test rounds 40 — batch 2 (rounds 11–20)

Distinct angles from batch 1, same method: trace, crafted
attack, root-cause fix, regression test. Baseline 267/267; this
batch adds `test/attack-rounds-40-11-20.test.js` (10 tests);
final suite 277/277, clean esbuild bundle via `ci/build.sh`.
Nothing was pushed or deployed. All identifiers/credentials in
tests are fake.

Mutation checks (break the guard, the named test must fail,
restore): (1) `nextScheduleRun` returning `from + 86400000`
instead of `null` for an impossible cron failed R40-18
(9 pass / 1 fail), restored; (2) inverting the genkey
trailing-newline guard (`-n` → `-z` on the `tail -c 1` check)
failed R40-20 (9 pass / 1 fail), restored.

## Round 11 — importsv parser fuzz

Angle: hostile sv files — vault entries, key files, export
shape, plus deterministic fuzzing of every parser entry point.

Findings:

1. A vault listing the same server twice with different
   passwords silently kept the last one. Fix: a duplicate name
   with a different password refuses the vault whole (an exact
   duplicate still opens).
2. `usablePrivateKey` accepted a spliced key whose BEGIN/END
   labels differ (`BEGIN RSA` … `END EC`). Fix: labels must
   match (regex backreference).
3. A CSV export row with extra/missing columns was read by
   position anyway. Fix: row length must equal the header's
   five columns, else the file is refused.

Tests: R40-11 (duplicate-vault refusal + exact-duplicate open,
spliced vs matched key, extra-column CSV, 300-case deterministic
fuzz over `parseSvHosts`/`parseSvExport`/`classifySvBytes`/
`buildSvPayload` — no throws, caps hold). Accepted: a
`ProxyJump user@host:port` that does not name an included
server is skipped, never approximated to a different route.

## Round 12 — backup/restore crypto

Angle: PBKDF2/AES-GCM envelope tampering, payload validation,
and whether a backup can silently lose or reroute data.

Findings:

1. A server whose jump server was deleted (dangling
   `jump_server_id`, deliberately kept fail-closed) exported
   with `jumpIndex: null` — restoring that backup would send
   its credential direct to a host only ever reached through
   the jump. Fix: backup fails with `jump_missing`, no file.
2. Undecryptable snippets/favorites/schedules/env/startup/
   genkeys were silently omitted from the backup. Fix: any
   undecryptable piece fails the whole export.
3. An empty password/private-key credential passed payload
   validation and imported a server that can never log in.
   Fix: empty credential refuses the file.

Tests: R40-12 (lowered KDF iterations and flipped ciphertext
do not decrypt; empty credential refused; dangling-jump backup
sends no document). No finding: salt/IV/iteration tampering
already breaks GCM decryption, so header fields need no extra
AAD binding.

## Round 13 — file download caps / path traversal

Angle: type confusion between stat and transfer, `..`
normalisation, Telegram filename safety.

Finding: the SFTP download path checked only `isDirectory`
from SFTP attrs, so a regular file swapped for a fifo/device
between `statPath` and transfer would block or stream until
the cap/timeout (the exec path's `test -f` already refused
this). Fix: `sftpAttrsAreRegular` refuses a known non-regular
file-type from the permission bits (mode-only attrs from
servers that omit type bits stay allowed, since `statPath`
already checked); the SFTP upload path pre-stats the same way.

Tests: R40-13 (regular/dir/fifo/device/mode-only matrix,
traversal normalisation, `..`/quote/newline/bidi filename
neutralisation, `/srv/../etc/hosts` downloads as `hosts`).
Accepted: a swap in the remaining race window is bounded by
the streaming byte cap and transfer timeout.

## Round 14 — upload/edit overwrite + hash

Angle: every overwrite path and what the confirmation actually
binds to.

Findings:

1. Uploading to a destination that is a directory joined the
   document name inside it and overwrote an existing file
   there with no confirmation at all. Fix: the joined path is
   re-stated and goes through the same overwrite confirm; a
   non-regular target (fifo/device/dir collision) is refused.
2. The overwrite confirm bound only to a path: a file changed
   between card and tap was replaced unseen. Fix: expected
   size and SHA-256 ride in the hold and are re-checked at
   confirm time; changed means write nothing.
3. Edit had the same hole: content changed after the file was
   sent for editing was overwritten (backup preserved it, but
   silently). Fix: the hash of the exact bytes sent is stored
   and verified before backup/write (remote hash, falling back
   to a capped byte compare); mismatch refuses.

Tests: R40-14 (directory-join asks first; same-size different
bytes after the card survive the tap; edited file changed
meanwhile is preserved with no backup/write attempted).

## Round 15 — jump host MITM / loop

Angle: pinning coverage on the jump hop and stored-state loops.

Finding: the add-server wizard's test-connect through a jump
pinned the target fingerprint but discarded
`result.jumpFingerprint`, so a restored unpinned jump server
stayed TOFU on every later connect through that target. Fix:
pin the jump hop in `finishAdd` like every other path.

Tests: R40-15 (wizard pins the jump key; a stored self-jump
loop fails closed with nothing executed). No other finding:
target credentials are only used inside the tunnel, both hops
verify pinned keys, chained jumps are refused at pick,
restore and resolve time, and jump KI prompts are labelled as
the jump hop.

## Round 16 — alerts / monitoring spam

Angle: flap suppression, partial delivery, misclassification.

Findings:

1. A kind suppressed by the re-alert cooldown stayed
   suppressed forever while it kept firing — the owner was
   never told it was still broken. Fix: suppression expires
   with the cooldown; a still-firing kind then alerts (and
   can later recover) normally.
2. Multi-kind alerts sent one message per kind and saved
   state only if all arrived, so a partial Telegram failure
   resent the delivered kinds next cron. Fix: one combined
   message, all-or-nothing state save.
3. A jump-hop connection failure classified as target "down".
   Fix: `err.hop === "jump"` alerts as auth/unknown, like
   `jump_missing`.
4. Changing disk/mem/service/down config kept stale firing
   state (a renamed service's first down alert was swallowed).
   Fix: config changes reset firing state, like on/off already
   did; quiet-hours changes keep it.

Tests: R40-16 (flap suppressed inside cooldown, alert after
expiry; disk+mem arrive as one message; jump failure does not
claim the target is down).

## Round 17 — snippets / history privacy

Angle: where snippet bodies and command text get recorded.

Findings:

1. A snippet without variables ran with default
   `recordLast: true`, so its body — possibly carrying an
   inline secret — landed in history and last-command, unlike
   the variable path which explicitly never records. Fix:
   `recordLast: false` with `envInject: true` kept explicit.
2. Restored snippets bypassed the 10-variable cap the add
   path enforces, so a crafted backup could prompt for
   unbounded variables. Fix: `validateBackupPayload` drops
   over-cap snippets.

Tests: R40-17 (no-vars snippet leaves history empty and
last-command unset; 11-variable restored snippet dropped).
No finding: history labels already mask secret-shaped and env
values; history remains encrypted at rest and per-server.

## Round 18 — scheduled commands

Angle: cron specs that can never fire, and legacy stored rows.

Finding: `cron 0 0 31 2 *` parsed fine, `nextScheduleRun`
walked 40 days of minutes (slowly, via Intl per minute) and
returned `null`; the row was stored with `next_run: null`,
cron read null as due immediately, ran it, and the fallback
then ran it daily. A Feb-29 cron had the same null (next leap
day is beyond 40 days). Fix: `nextScheduleRun` walks Tehran
days with offset arithmetic up to ~5 years — Feb-29 resolves
to its real date, impossible dates return `null` fast;
creation and restore refuse a null next run (restore counts
it dropped); cron drops a never-firing stored spec without
running it and reschedules a legacy null-`next_run` row
without executing it.

Tests: R40-18 (Feb-31/Apr-31 null, Feb-29 → 2028-02-29
Tehran, impossible cron not stored via the bot, legacy
null/impossible rows execute nothing).

## Round 19 — tmux/screen targeting

Angle: session-name parsing ambiguity and probe flooding.

Findings:

1. The tmux probe line `name windows attached` was split from
   the left, so a session named `work prod` was read as
   session `work` — attach/kill would target a different
   session than the one listed. Fix: parse windows/attached
   from the right; a space-bearing name then fails
   `MUX_NAME_RE` and is excluded, never truncated.
2. The probe script emitted every session on the server
   before the parser's 100-session cap. Fix: `head` caps in
   the probe script itself.

Tests: R40-19 (`work prod` excluded while `work` stays,
screen `pid.name` id kept, exact `=name`/id kill targets,
probe cap present). Accepted: names outside `MUX_NAME_RE`
(dots, unicode) are not manageable from the bot; screen
same-name recreation is already bound by pid id at confirm.

## Round 20 — genkey install safety

Angle: the `authorized_keys` append script against hostile or
merely untidy server state, exercised in a real `sh`.

Findings:

1. If `authorized_keys` lacked a trailing newline, the new
   key merged into the last line — corrupting that key,
   losing the new one, and still reporting `__KEY_ADDED__`.
   Fix: append a newline first when the last byte is not one.
2. Dedupe was exact-line only, so the same key already
   present with restrictions (`from=`, `command=`) gained a
   second unrestricted line. Fix: dedupe by key blob too.
3. A symlinked `~/.ssh` or `authorized_keys` redirected the
   append (and chmod) onto another file, and a missing/
   relative `$HOME` aimed it at `/.ssh` or a cwd path. Fix:
   refuse all three before touching anything.

Tests: R40-20 (real `sh` in a temp HOME: no-trailing-newline
append lands on its own line, repeat is `__KEY_EXISTS__`,
restricted duplicate gains no line, symlinked
`authorized_keys` refused with target untouched).

## Open / accepted after batch 2

- Remaining transfer race windows (round 13) and screen
  same-name recreation between probe and confirm (round 19,
  bound by pid id) are accepted as documented above.
- Scheduled commands still record into history each run by
  design; a 10-minute schedule can rotate manual history out
  of the 200-entry cap. Not changed in this batch.
- Deploy note: stored schedules with a null `next_run` or a
  never-firing spec self-heal on the first cron after deploy
  (rescheduled or dropped, never executed, round 18).

# Attack/test rounds 40 — batch 3 (rounds 21–30)

Same method: trace, crafted attack, root-cause fix, regression
test. Baseline 277/277; this batch adds
`test/attack-rounds-40-21-30.test.js` (10 tests); final suite
287/287, clean esbuild bundle via `ci/build.sh`. Nothing was
pushed or deployed. All identifiers/credentials in tests are
fake.

Mutation checks (break the guard, the named test must fail,
restore): (1) reverting `t()` to sequential `replaceAll`
substitution failed R40-21 (9 pass / 1 fail), restored;
(2) making `fitEscaped` ignore its budget failed R40-28
(9 pass / 1 fail), restored.

## Round 21 — i18n parity / leak

Angle: key/placeholder parity (already tested), argument
splicing through templates, hardcoded strings outside i18n.

Findings:

1. `t()` substituted placeholders sequentially with
   `replaceAll`, so an argument containing `{1}` spliced the
   next argument into its place, and `$&` resurrected the
   placeholder — a crafted server name could pull another
   field (host, error text) into the wrong slot. Fix:
   single-pass replacement with a replacer function.
2. The multi-run progress card hardcoded `N servers` in both
   languages, and list joins used the Persian comma `،` even
   in English mode. Fix: `multi_progress` string (fa/en) and
   a language-aware list separator.

Tests: R40-21 (splice/`$&` stay literal, progress string
Persian-free in English, English tag list uses `, `).

## Round 22 — races / serialized updates / dedupe

Angle: the bounded update queue, fast-path overtaking,
concurrent duplicate delivery.

Finding: a stranger flood filling the 100-deep queue dropped
the owner's own queued switch command silently — the typed
line after it would land in the previous shell. Fix: a
bounded owner overflow lane (+60) when the queue is full;
the owner rate limit and flood gate still bound it.

Tests: R40-22 (105 stranger updates behind a blocking
command, owner `/menu` still lands; the same `update_id`
delivered twice in parallel executes once). No other
finding: queued updates stay serialized, fast-path input
still cannot overtake a queued switch, KI answers stay
single-slot.

## Round 23 — caps (CPU / memory / free plan)

Angle: unbounded buffers and quadratic paths reachable by a
hostile server or a crafted Telegram file.

Finding: `TelegramClient.downloadFile` buffered the whole
file with `arrayBuffer()` and only then checked the cap, so
an absent/lying `file_size` could exhaust Worker memory.
Fix: it now goes through the streaming capped
`downloadFileBytes` and decodes the capped bytes.

Tests: R40-23 (no declared size, endless chunk stream:
refused at the cap with the reader cancelled after a few
chunks). No other finding: exec/session/follow/backup/
transfer caps and the 50-server cap already hold; D1 writes
per update (rate counter + dedupe baseline) are the
accepted free-plan cost of replay safety.

## Round 24 — Telegram API errors / rate limits

Angle: 429 handling, transient failures, error classification.

Findings:

1. The 429 cooldown capped `retry_after` at 60s, so a long
   flood-wait was hammered again after a minute, extending
   it. Fix: respect it up to a 900s sanity cap. A 429 from
   the file-download endpoint also set no cooldown at all;
   it does now.
2. A transient network/5xx failure on an idempotent call
   (edit, delete, answerCallback, getFile, setMyCommands,
   setWebhook) was final — a stale card or an undeleted
   secret message from one blip. Fix: one retry for
   idempotent methods only; sends are never retried (a lost
   response would duplicate), 429/4xx never.
3. `validFilePath` allowed `?`, `#` and percent-encoded
   traversal in a getFile path. Fix: plain safe segments
   only.

Tests: R40-24 (edit retries once and succeeds, send does
not retry, long `retry_after` honoured past 60s, path
smuggling shapes refused).

## Round 25 — setup page security

Angle: the one-time `/setup` form, its headers, rate budget
and transport.

Finding: the POST handler refused plain HTTP, but the GET
served the form over HTTP anyway — the relative form action
would then post the setup code and bot token in clear
before the POST check rejected them. Fix: GET refuses
non-HTTPS (localhost exempt) with a formless error page;
the POST HTTPS rejection is formless too.

Tests: R40-25 (HTTP GET: 400 and no form; HTTPS GET: form).
Accepted, as before: the page reveals setup-available vs
locked, and a cross-site form is rejected only when Origin
and Sec-Fetch-Site agree (phone webviews false-positived
otherwise; the setup code is the real defence).

## Round 26 — webhook secret / replay

Angle: secret comparison, update replay, crafted update
shapes, body size.

Findings:

1. A crafted huge/fractional `update_id` (anyone who ever
   held the webhook secret, or a Telegram-side glitch) was
   persisted as the dedupe baseline; after a restart every
   real update would sit at/below it and be dropped as a
   replay forever. Fix: ids must be safe integers in
   1..1e15, anything else is dropped unexecuted, and a
   baseline poisoned before this check self-heals to 0.
2. Edited-message secret deletion bypassed dedupe, so a
   replayed edit re-deleted (and re-counted). Fix: owner
   edits dedupe like every other path; stranger edits keep
   the capped, kv-free path.
3. The Durable Object parsed the webhook JSON body
   unbounded. Fix: 1 MiB streaming cap, 413 beyond it.

Tests: R40-26 (`1e20`/`1.5` ids inert and baseline clean,
replay runs once, edited replay deletes once, oversized
body 413). Accepted: the webhook secret also gates the
`/admin/*` endpoints — one secret to rotate, documented
trust boundary; `/health` still reports setup state.

## Round 27 — callback stale / forged buttons

Angle: every callback action against in-progress flows,
expiry, and message binding.

Finding: the language button was allowed during any
in-progress flow and rendered the menu over the flow card
while its state stayed armed — a danger/wizard card the
owner could no longer see in context, with its buttons
still live on the old message. Fix: mid-flow language
changes (button or `/language fa|en`) persist and note
only; the flow card and state stay untouched.

Tests: R40-27 (language tap mid-wizard: state kept, no
menu render, wizard continues in English). No other
finding: destructive confirms stay nonce/state/expiry
bound, forged callback data stays whitelist-refused, and
instant-delete buttons (fav/snip) remain owner-tap-only
with unguessable ids.

## Round 28 — output chunking / HTML injection

Angle: server output into rich-message HTML — escaping,
message-length limits, direction spoofing.

Findings:

1. Cards were sliced by raw length, so escape-dense output
   (`&`×3500 → 17500 escaped chars) blew past Telegram's
   message limit and the send simply failed, leaving a
   stuck placeholder. Fix: `fitEscaped` budgets by escaped
   length; session/follow/file-view/danger cards fit by it,
   and escape-dense one-shot/multi/schedule output goes as
   a file like long output already did.
2. Bidi overrides/isolates and BOM in server output passed
   through `tidyOutput` and the ANSI stripper, visually
   reordering card lines (fake status lines). Fix: stripped
   in both.

Tests: R40-28 (escaped budget exact head and tail, bidi
gone, `&`×2000 one-shot delivered as a file).

## Round 29 — settings persistence

Angle: `/settings` storage, restore interplay, junk values.

Findings:

1. A transient store read failure reset in-memory settings
   (and language) to defaults, so the next settings tap
   persisted defaults over the owner's real choices. Fix:
   keep last-known on read failure.
2. A backup whose settings object held no valid choice
   (all junk/injected) reset the owner's settings to
   defaults on replace-restore, and a huge junk object rode
   through validation untouched. Fix: validation normalises
   settings and maps no-valid-choice to `null` (keep
   owner's); the R9 restore test now asserts preservation.
3. `tookThresholdSec: true` normalised to 1 via
   `Number(true)`. Fix: strict value checks in both
   `normalizeSettings` and `applySetting`.

Tests: R40-29 (tap after a read blip preserves `git:false`,
junk settings → null, valid settings normalised with junk
keys dropped, boolean threshold refused).

## Round 30 — multi-server group runs

Angle: `/all` and `/group` target set, per-server masking,
summary honesty, progress rendering.

Finding: a server whose output file Telegram refused was
still counted as a success in the summary (exit code 0),
so an all-undelivered run reported all-success. Fix:
delivery failure counts as failed, for both the file path
and the card path.

Tests: R40-30 (two servers, long output, document sends
refused: summary 0 succeeded / 2 failed). No other
finding: targets dedupe by id, dangerous multi still
binds to the exact confirmed target set, per-server env
masking and host-labelled cards already hold.

## Open / accepted after batch 3

- Setup-page state disclosure, cross-site header guard
  shape, webhook/admin shared secret, and `/health`
  reporting (rounds 25–26) are accepted as documented.
- Instant-delete favorite/snippet buttons have no
  confirmation by design (round 27); ids are unguessable
  and only the owner can tap.
- Deploy note: none of these rounds change stored formats;
  a poisoned `last_update_id` baseline self-heals on the
  first update after deploy (round 26).

# Attack/test rounds 40 — batch 4 (rounds 31–40)

Same method: trace, crafted attack, root-cause fix, regression
test. Baseline 287/287; this batch adds
`test/attack-rounds-40-31-40.test.js` (10 tests); final suite
297/297. All identifiers/credentials in tests are fake.

Mutation checks (break the guard, the named test must fail,
restore): (1) dropping the `sudo -S` prefix from
`sudoExecCommand` failed R40-32 (9 pass / 1 fail), restored;
(2) disabling the KI queue-expiry check failed R40-31
(9 pass / 1 fail; the stale prompt waited out the 120s KI
timeout), restored, batch file green again 10/10.

## Round 31 — keyboard-interactive / 2FA binding

Angle: which prompt an answer binds to when prompts queue
behind each other (multi-server runs, jump + target).

Finding: the serialized KI queue had no expiry and no bound. A
prompt queued behind other servers' prompts was still shown
minutes later, after its handshake had timed out — the owner
would type (and the bot would delete) an answer for a dead
prompt, and a late answer could bind to the wrong server.
Fix: a prompt that waited more than 45s in the queue expires
unasked, at most 20 prompts may queue, and `/cancel@botname`
cancels instead of being sent to the server as the answer.

Tests: R40-31 (second prompt expires unshown while the first
is answered; `cancel@bot` cancels). Accepted: an answer typed
in the same instant a prompt times out can still bind to the
next prompt — the prompt card names its server, and there is
no way to distinguish intent at that boundary.

## Round 32 — sudo password handling

Angle: every path that feeds the stored sudo password.

Findings:

1. The jump-hop exec path built the sudo wrapper without the
   `sudo -S` prefix: the password line was discarded by the
   wrapper's read and the script ran as the login user, not
   root — silently, on every one-shot/stat/download/upload-copy
   through a jump host. Fix: one `sudoExecCommand` used by
   both paths.
2. A sudo password containing a newline was stored verbatim
   (wizard and restore): fed as one PTY/stdin line, the
   remainder would type into the shell, possibly as root.
   Fix: refused at the wizard (re-asked), refused in backup
   validation, and never fed from a legacy stored value
   (sudo is cancelled, session continues as the normal user);
   `runScript` throws instead of running unprivileged.

Tests: R40-32 (command carries `sudo -S`, multiline refused
in wizard + backup, clean password still works). Accepted:
`runScript` stdin + sudo still discards the first stdin line
when sudo needed no password — no caller combines binary
stdin with sudo (uploads stage via temp file), documented in
code.

## Round 33 — key formats / passphrase parsing

Angle: what the wizard accepts and whether it asks for the
passphrase.

Findings:

1. `normalizeKey` re-wrapped spliced keys (`BEGIN RSA` …
   `END EC`, or two BEGIN blocks) as if they were one key.
   Fix: exactly one BEGIN/END pair with matching labels.
2. Encrypted-key detection knew only PKCS#8-encrypted and
   OpenSSH aes128/256-ctr/gcm + chacha: an aes192-ctr or
   aes128-cbc OpenSSH key, or a legacy PEM key with
   `Proc-Type: 4,ENCRYPTED` / `DEK-Info:` headers, never
   prompted for its passphrase and failed the test connect
   generically. Fix: `keyNeedsPassphrase` covers all OpenSSH
   cipher names and the legacy headers.

Tests: R40-33 (spliced/doubled refused, clean RSA still
wraps, aes192/cbc/legacy/PKCS#8-encrypted detected, `none`
not). Accepted: a passphrase that is exactly `-` cannot be
entered (dash means "no passphrase", as the prompt says);
legacy PEM-encrypted keys are detected and asked about, but
the SSH library may still reject the format at connect.

## Round 34 — env / startup command injection

Angle: values that auto-run on every session and one-shot.

Finding: env vars were name-validated and value-quoted, but
code-executing names were allowed: `PROMPT_COMMAND`,
`BASH_ENV`, `ENV`, `LD_PRELOAD`/`DYLD_*`, `IFS`, `ZDOTDIR`
and friends run code or hijack the bot's own shell on every
connect — and a crafted backup could restore them without
the confirmation dangerous startup commands require. Fix:
`isSafeEnvName` blocklist enforced at save, at load, in
`envPrefix` itself, and in backup validation (restored
blocked names are dropped, like dangerous startup commands).

Tests: R40-34 (blocklist matrix, prefix drops blocked names
and keeps `API_KEY`, restore drops them, bot refuses to save
one). No other finding: startup commands still confirm when
dangerous at add time and are dropped on restore; env values
stay single-quoted.

## Round 35 — log follow caps

Angle: hostile log output against the follow pipeline.

Finding: the follow cap counted clean characters after ANSI
stripping, so an escape-dense flood stripped to almost
nothing and streamed for the whole 3-minute window; the
buffer also sliced back to the 64k cap on every small chunk.
Fix: a 1 MiB raw-byte cap stops the follow regardless of
stripped size, and the buffer trims with 16k hysteresis like
the session buffer.

Tests: R40-35 (1.1 MiB of escape sequences stops the follow).
No other finding: flush rate, time cap, target validation
and single-follow replacement already hold.

## Round 36 — transcript export privacy

Angle: what the exported session transcript can contain.

Findings:

1. `markSessionReady` clears the sudo password feed copy, and
   the transcript mask list read that same field — so a sudo
   password echoed after the handshake was no longer masked
   exactly in output or transcript. Fix: the password stays
   in `sess.maskValues` for the whole session; env values
   merge into the same list instead of replacing it.
2. `buildTranscript` masked, then cut to the 200k tail: a
   secret straddling the cut survived as a fragment exact
   masking could no longer match. Fix: the partial first
   line after the cut is dropped (bounded head when there is
   no early newline).

Tests: R40-36 (straddling secret leaves no fragment; live
session transcript masks the sudo password echoed after
ready). Accepted: the transcript is the owner's own session
in the owner's chat; startup commands stay visible by
design, env values are masked.

## Round 37 — server delete cascade

Angle: everything that must die with a server, including
dependents reached through it as a jump host.

Findings:

1. Deleting a jump server closed dependent sessions but left
   their dead-session slots (reopen would chase a deleted
   jump) and left a log follow running through the deleted
   jump to a dependent target. Fix: both are cleaned;
   the selected-server marker clears too.
2. `D1Store.deleteServer` ran eight deletes sequentially: a
   failure midway left a half-wiped server. Fix: one D1
   `batch` (one transaction), server row last.
3. Replace-restore wiped servers but kept their transcripts
   and dead slots in memory. Fix: cleared before the wipe.

Tests: R40-37 (single batch of 8 with server last; follow
through a deleted jump stops, dependent target kept and
fails closed). Jump references still deliberately dangle.

## Round 38 — migration idempotency / upgrade

Angle: re-running every migration, including one that died
halfway, through `scripts/deploy.py`'s filter.

Finding: `filter_applied_alters` split the SQL on `;`
blindly, and migration 0003's comment contains a semicolon —
re-running it produced the comment's tail as bare SQL
(`this file only guarantees …`) and failed the whole file.
Fix: the filter strips `--` comments respecting
single-quoted strings before splitting.

Tests: R40-38 (all five migrations applied twice through
the real filter into a real SQLite database; tables and
added columns present, second pass a no-op). Accepted:
there is still no migration ledger — idempotency rests on
`IF NOT EXISTS` plus this filter, which the test now guards.

## Round 39 — identifier / secret scan of repo + docs

Angle: personal identifiers and real secrets anywhere in the
tree, not just the directories the earlier scan covered.

Finding: the round-19 scan covered src/test/docs/scripts/
migrations/ci but not `assets/`, and four ascii-demo pages
carried the owner's first name in a CSS comment. Fix:
scrubbed to "owner request", and R40-39 scans assets + docs
+ src + READMEs for personal identifiers, unlabelled token
shapes and real `workers.dev` subdomains.

Tests: R40-39 (scan covers >30 files, clean). The public
GitHub repo link in README/install pages is intentional
(the project is published) and is not a personal identifier;
test tokens remain labelled fake.

## Round 40 — real-SSH integration + full regression

Angle: the whole stack against real SSH, plus the anchors
that must not move.

No new finding. Real-SSH scripts, all green:
`test/real-ssh.mjs` 10/10 (password, Ed25519, RSA .pem,
passphrase, keyboard-interactive, host-key refusal, live
PTY, session isolation), `test/medium-real.mjs` 11/11 (jump
host both hops, SFTP, generated keys, authorized_keys
install), `test/rounds-16-20-real.mjs` 10/10 (bot end-to-end
against real `/bin/sh`: upload/download hash, edit backup,
security view, follow, tmux, .pem/passphrase/2FA/jump adds).
Full suite 297/297. Tests: R40-40 (57 unique commands,
danger anchors, typed input still lands after batch-4
changes).

## Open / accepted after batch 4

- KI answer racing a prompt timeout (round 31), `-` as a
  passphrase and legacy PEM-encrypted support (round 33),
  stdin+sudo first-line discard with no combining caller
  (round 32), no migration ledger (round 38): accepted as
  documented above.
- Deploy note: no stored format changes; a legacy multiline
  sudo password (none should exist) is refused at feed time
  instead of typed. Webhook must be re-registered so
  `edited_message` updates arrive (round 3, batch 1).

# Final summary — 40 rounds

Forty adversarial rounds in four batches (1–10, 11–20,
21–30, 31–40), each one lens: trace the path, craft the
attack, fix the root cause, add a regression test, or accept
explicitly with a reason. Suite grew 255 → 297 tests
(+42: 12 + 10 + 10 + 10), every batch mutation-checked with
two broken guards that had to fail their named test.
Real-SSH integration stayed green throughout (10/10 + 11/11
+ 10/10 at the end).

Headline fixes by theme: owner/chat binding and secret
deletion (1–3); credential AAD binding, host-key pinning on
every path, stale-confirm nonces (4–5, 15); quoting and the
danger-confirm heuristic (6–7); session/follow flood caps
(8, 35); cross-session input binding (9–10, 22, 27, 31);
import/backup integrity (11–12, 17–18, 29, 34); transfer
overwrite binding (13–14, 20); alerts, schedules, mux
targeting (16, 18–19); i18n splicing, Telegram API retries,
setup/webhook hardening (21, 23–26); output escaping and
multi-run honesty (28, 30); sudo through jump hosts and
multiline-password refusal (32); key-format honesty (33);
transcript masking (36); atomic delete cascade (37);
migration re-run safety (38); identifier scan including
assets (39).

Accepted trust boundaries, unchanged: the danger heuristic
cannot classify arbitrary code; D1 write is compromise;
group-chat secrets are not deleted; the webhook secret also
gates `/admin/*`; setup page reveals setup-available vs
locked. Nothing in these rounds changed stored formats in
a way that breaks existing data.
