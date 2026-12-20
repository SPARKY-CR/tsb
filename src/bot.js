// Bot logic: owner-only private chat, add-server flow entirely in
// chat, run commands over direct SSH. Nothing is installed or
// changed on the user's server. Dangerous commands ask one
// «مطمئنی؟» confirmation; the owner always decides.
//
// UX rules (owner-approved): output cards and the server summary
// carry NO buttons — fixed Telegram commands (see commands.js)
// replace them, including the live-terminal control keys
// (/ctrlc, /ctrlz, /ctrld, /tab, /up, /down, /enter). Buttons
// remain only for real choices (server pick, file browser,
// confirmations, wizard, language); taps edit the same message,
// one permanent message per command (the waiting/progress card
// edits itself into the final output card), long output arrives
// as a file. The owner's command
// messages stay in the chat; only secret-bearing messages
// (passwords, private keys, passphrases, sudo password, 2FA
// answers, the claim code) are deleted, plus the bot's own
// superseded menu/dashboard/help/language/wizard cards — only the
// latest card stays; outputs and files stay. The bot is
// bilingual (fa default, en switchable, see i18n.js); no Persian
// line ever starts with an English word (it flips the direction and
// scrambles the text) — addresses, fingerprints and paths live in
// code blocks or after a Persian lead-in.

import {
  callbackData, decryptJson, encryptJson, escapeHtml, isValidHost,
  isValidPort, isValidUser, newId, parseCallback, sanitizeText,
  shellQuote, timingSafeEqual,
} from "./security.js";
import { classifyKey, normalizeKey, HostKeyChanged } from "./ssh.js";
import { isDangerousCommand } from "./danger.js";
import { BOT_COMMAND_NAMES, botCommands, COMMANDS_VERSION } from "./commands.js";
import { normalizeLang, t as translate } from "./i18n.js";
import {
  AnsiStripper, CONTROL_BYTES, appendTerminalText, parsePromptPath,
  parsePromptUser, resolveCdCommand,
} from "./session.js";
import {
  applySetting, cleanGitInfo, composeHeader, exitLine,
  normalizeSettings, shortenPath,
} from "./settings.js";
import {
  QUICK_SCRIPTS, parseQuickDisk, parseQuickMemory, parseQuickStatus,
  parseQuickUptime, tidyOutput, usageBar,
} from "./quick.js";
import {
  ENV_NAME_RE, FOLLOW_FLUSH_MS, FOLLOW_MAX_CHARS, FOLLOW_MAX_MS,
  MAX_ENV_VARS, MAX_HISTORY, MAX_HISTORY_CHARS, MAX_SNIPPETS,
  MAX_SNIPPET_CHARS, MAX_SNIPPET_VARS, MAX_STARTUP, MAX_STARTUP_CHARS,
  SECURITY_SCRIPT, SNIPPET_NAME_RE, buildTranscript, envPrefix,
  filterHistory, followCommand, groupServers, maskFingerprint,
  parseEnvSet, parseSecurity, parseTags, securitySection,
  serializeTags, serverMatches, snippetVariables, splitNameTags,
  substituteSnippet, validEnvValue,
} from "./features.js";
import {
  MAX_BACKUP_BYTES, MAX_DOWNLOAD_BYTES, MAX_EDIT_BYTES,
  MAX_GEN_KEYS, MAX_SCHEDULES_PER_SERVER, MAX_SCHEDULES_TOTAL,
  MIN_BACKUP_PASSWORD_CHARS,
  MAX_UPLOAD_BYTES, MULTI_CONCURRENCY, MULTI_TIMEOUT_MS,
  MUX_PROBE_SCRIPT, alertProbeScript, baseName, cleanRemotePath,
  decryptBackup, encryptBackup, evaluateAlerts, generateEd25519,
  inQuietHours, installKeyScript, isBinaryBytes, muxCommand,
  nextScheduleRun, normalizeAlertConfig, parseAlertProbe,
  parseMuxCommand, parseMuxProbe, parseQuietHours, parseScheduleSpec,
  resolveRemotePath, runCapped, safeFilename, sha256Hex,
  tehranStamp, validateBackupPayload,
} from "./medium.js";
import {
  buildSvPayload, bundleParts, classifySvBytes, openSvSealed,
  openSvSealedTolerant, parseTar, sniffSvBytes, unwrapBase64Bytes,
  parseSvExport, parseSvHosts, parseTarGz, parseZip,
} from "./svimport.js";

const CHUNK = 3200;
const KI_TIMEOUT_MS = 120000;
const LONG_OUTPUT_CHARS = 3000;
const MAX_OUTPUT_CHARS = 512000;
const STATUS_CACHE_MS = 60000;
const DANGER_CONFIRM_MS = 120000;
const FILES_PER_PAGE = 20;
const MAX_FAVORITES = 20;
const SUMMARY_CACHE_MS = 60000;
const SUMMARY_TIMEOUT_MS = 12000;
const SESSION_IDLE_MS = 10 * 60000;
const SESSION_FLUSH_MS = 250;
const SESSION_MAX = 20;
const SESSION_BURST_GAP_MS = 1800;
const SESSION_MAX_BUFFER_CHARS = 512000;
const SESSION_MAX_TOTAL_CHARS = 1000000;
const SESSION_READY_MS = 2500;
const SESSION_FILE_MIN_INTERVAL_MS = 10000;
const SESSION_HELD_MAX_CHARS = 4096;
const DEAD_SLOT_TTL_MS = 7 * 24 * 3600000;
const DEAD_SLOT_MAX = 20;

// Quick actions run structured scripts (see quick.js) and render
// as labelled tables; unparseable output falls back to the raw
// code block. Logs stay raw on purpose.
const QUICK = {
  status: { labelKey: "quick_status", command: QUICK_SCRIPTS.status },
  mem: { labelKey: "quick_memory", command: QUICK_SCRIPTS.mem },
  disk: { labelKey: "quick_disk", command: QUICK_SCRIPTS.disk },
  uptime: { labelKey: "quick_uptime", command: QUICK_SCRIPTS.uptime },
  logs: {
    labelKey: "quick_logs",
    command: (lang) =>
      "journalctl -n 50 --no-pager 2>/dev/null || " +
      "tail -n 50 /var/log/syslog 2>/dev/null || " +
      "tail -n 50 /var/log/messages 2>/dev/null || " +
      `echo ${shellQuote(translate(lang, "no_logs"))}`,
  },
};

const ESCAPED_LEN = { "&": 5, "<": 4, ">": 4, '"': 6 };
export function chunkText(text, size = CHUNK) {
  const chunks = [];
  let cur = "";
  let curLen = 0;
  for (const ch of String(text ?? "")) {
    const len = ESCAPED_LEN[ch] ?? ch.length;
    if (curLen + len > size && cur) {
      chunks.push(cur);
      cur = "";
      curLen = 0;
    }
    cur += ch;
    curLen += len;
  }
  if (cur || chunks.length === 0) chunks.push(cur);
  return chunks;
}

// One SSH call gathers the whole server summary; every field is
// best-effort (missing tools/files just omit the row).
export const SUMMARY_SCRIPT = [
  "printf 'hostname=%s\\n' \"$(hostname 2>/dev/null)\"",
  "if [ -r /etc/os-release ]; then . /etc/os-release; printf 'os=%s\\n' \"$PRETTY_NAME\"; fi",
  "printf 'kernel=%s\\n' \"$(uname -r 2>/dev/null)\"",
  "printf 'uptime_sec=%s\\n' \"$(cut -d. -f1 /proc/uptime 2>/dev/null)\"",
  "printf 'load=%s\\n' \"$(cut -d' ' -f1-3 /proc/loadavg 2>/dev/null)\"",
  "printf 'cpu=%s\\n' \"$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null)\"",
  "awk '/^MemTotal:/{t=$2}/^MemAvailable:/{a=$2}END{if(t)printf \"mem_total_kb=%s\\nmem_avail_kb=%s\\n\",t,a}' /proc/meminfo 2>/dev/null",
  "df -Pk / 2>/dev/null | awk 'NR==2{printf \"disk_total_kb=%s\\ndisk_used_kb=%s\\ndisk_pct=%s\\n\",$2,$3,$5}'",
].join("\n");

const SUMMARY_KEYS = [
  "hostname", "os", "kernel", "uptime_sec", "load", "cpu",
  "mem_total_kb", "mem_avail_kb", "disk_total_kb", "disk_used_kb",
  "disk_pct",
];

/** Parses key=value summary lines; unknown/oversized values drop. */
export function parseServerSummary(stdout) {
  const fields = {};
  for (const line of String(stdout ?? "").split("\n")) {
    const idx = line.indexOf("=");
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim();
    const value = line.slice(idx + 1).trim();
    if (!SUMMARY_KEYS.includes(key) || !value || value.length > 200) continue;
    fields[key] = value;
  }
  return fields;
}

/** Masks secret-shaped values in text we echo back (command
 * cards, history/favorite labels, security view, transcripts).
 * Pattern-based and deliberately over-eager: a false mask in a
 * label costs nothing, a leaked value in chat history does.
 * Known exact values (env, sudo, snippet variables) are masked
 * separately by the callers that know them. */
export function maskSecrets(text) {
  // Every quantifier is bounded: this now also runs on command
  // output, and an unbounded pattern over a flooding server's
  // 600k single-token output backtracks quadratically and hangs
  // the Worker (round 7). Real keys/tokens/schemes are short.
  // The key=value and URL patterns additionally anchor with a
  // lookbehind so the engine does not retry a long prefix at
  // every position inside a long token (round 17: 600k token
  // 412ms -> ~10ms, masking results unchanged).
  return String(text ?? "")
    // Whole private-key blocks, however they were printed.
    .replace(/-----BEGIN [A-Z ]{0,32}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]{0,32}PRIVATE KEY-----|$)/g,
      "-----BEGIN PRIVATE KEY----- •••")
    // Telegram bot-token shape.
    .replace(/\b\d{5,15}:[A-Za-z0-9_-]{30,80}\b/g, "•••")
    // Well-known token shapes.
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, "•••")
    .replace(/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b/g, "•••")
    .replace(/\bgithub_pat_[A-Za-z0-9_]{20,255}\b/g, "•••")
    .replace(/\bxox[baprs]-[A-Za-z0-9-]{10,255}\b/g, "•••")
    // URL userinfo: scheme://user:pass@host
    .replace(/(?<![A-Za-z0-9+.-])([a-zA-Z][a-zA-Z0-9+.-]{0,31}:\/\/[^\s/:@]{1,128}:)[^\s/@]{1,256}(@)/g, "$1•••$2")
    // Authorization headers, any scheme.
    .replace(/(authorization\s{0,8}[:=]\s{0,8})(?:bearer|basic|token)?\s{0,8}\S+/gi, "$1•••")
    .replace(/\bBearer\s+\S+/gi, "Bearer •••")
    // KEY=value / KEY: value where the key smells secret, plus the
    // plain password/token/secret words in any position.
    .replace(/(?<![A-Za-z0-9_-])([A-Za-z0-9_-]{0,64}(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key)[A-Za-z0-9_-]{0,64})(\s{0,8}[:=]\s{0,8}|\s+)\S+/gi,
      "$1=•••")
    // --password value / --token=value
    .replace(/(--(?:password|passwd|token|secret|api[-_]?key)(?:=|\s+))\S+/gi, "$1•••")
    // curl -u user:pass
    .replace(/(\s-u\s+)[^\s:]{1,128}:\S+/g, "$1•••")
    // Attached short password flag (mysql -pSECRET).
    .replace(/(^|\s)-p\S+/g, "$1-p•••");
}

/** Masks exact known secret values (env values, snippet
 * variables) plus secret-shaped patterns. Used for every card,
 * label and output body that could echo a known value back. */
export function maskExactValues(text, values = []) {
  let out = String(text ?? "");
  for (const value of values) {
    if (value && value.length >= 2) out = out.split(value).join("•••");
  }
  return maskSecrets(out);
}

/** Tidy + mask command output, capping before masking so a
 * flooding server's 2 MiB collect is not fully regex-scanned
 * only to keep 512k (round 17). Headroom past the cap keeps a
 * secret straddling the boundary maskable; the caller slices
 * the joined body to the cap. */
export function maskedOutput(text, values, cap) {
  return maskExactValues(
    tidyOutput(text).slice(0, cap + 8192), values);
}

const FINGERPRINT_RE = /^SHA256:[A-Za-z0-9+/]{43}$/;

export function createBot({
  store, tg, ssh, setupCode, credKey, claimGate, probe,
  sessionIdleMs = SESSION_IDLE_MS,
  sessionFlushMs = SESSION_FLUSH_MS,
  sessionBurstGapMs = SESSION_BURST_GAP_MS,
  sessionMax = SESSION_MAX,
  sessionReadyMs = SESSION_READY_MS,
  followMs = FOLLOW_MAX_MS,
  followFlushMs = FOLLOW_FLUSH_MS,
}) {
  let pendingKi = null; // { resolve, timer }
  let commandsEnsured = false;
  let lang = "fa"; // owner language, reloaded on every update
  let settings = normalizeSettings(null); // /settings, reloaded per update
  let selectedServerId = null; // for slim card-header disambiguation
  const rawGetState = store.getState.bind(store);
  store.getState = async () => {
    const state = await rawGetState();
    if (state?.serverId) selectedServerId = state.serverId;
    return state;
  };
  const rawSetState = store.setState.bind(store);
  store.setState = async (state) => {
    if (state?.serverId) selectedServerId = state.serverId;
    return rawSetState(state);
  };
  const esc = escapeHtml;
  const T = (key, ...args) => translate(lang, key, ...args);
  const rtlOpts = () => ({ rtl: lang === "fa" });

  async function loadLanguage() {
    try {
      lang = normalizeLang(await store.getLanguage());
    } catch { lang = "fa"; }
    return lang;
  }

  async function loadSettings() {
    try {
      settings = normalizeSettings(await store.getSettings());
    } catch { settings = normalizeSettings(null); }
    return settings;
  }

  // Git branch for the card header, cached per server+cwd for a
  // minute: one-shot commands piggyback the probe on their own
  // connection (ssh.js wantGit), sessions refresh in the
  // background. Any failure is silent — the header just omits it.
  const GIT_CACHE_MS = 60000;
  const gitCache = new Map();
  const gitKey = (serverId, cwd) => `${serverId}\n${cwd || ""}`;
  function cachedGit(serverId, cwd) {
    const rec = gitCache.get(gitKey(serverId, cwd));
    return rec && Date.now() - rec.at < GIT_CACHE_MS ? rec : null;
  }
  function rememberGit(serverId, cwd, git) {
    if (gitCache.size > 200) gitCache.clear();
    gitCache.set(gitKey(serverId, cwd), { at: Date.now(), git });
  }

  // ------------------------------------------------------------ helpers

  function relTime(ts) {
    if (!ts) return T("rel_never");
    const diff = Date.now() - ts;
    if (diff < 45000) return T("rel_now");
    const min = Math.round(diff / 60000);
    if (min < 60) return T("rel_min", min);
    const hr = Math.round(min / 60);
    if (hr < 24) return T("rel_hour", hr);
    return T("rel_day", Math.round(hr / 24));
  }

  function statusDot(server) {
    if (server.last_status === 1 || server.last_status === true) return "🟢";
    if (server.last_status === 0 || server.last_status === false) return "🔴";
    return "⚪";
  }

  function tableHtml(rows) {
    const mark = lang === "fa" ? "\u200f" : "";
    // A row may carry a third element marking the key as ready
    // HTML (an identifier in a code frame): a Persian table cell
    // must never start with a bare English word, which flips the
    // cell direction and scrambles it (round 15).
    const trs = rows
      .map(([k, v, keyHtml]) =>
        `<tr><td>${keyHtml ? k : esc(k)}</td><td>${mark}${v}</td></tr>`)
      .join("");
    return `<table>${trs}</table>`;
  }

  function durationText(ms) {
    if (ms < 1000) return T("dur_ms", Math.max(1, Math.round(ms)));
    return T("dur_s", (ms / 1000).toFixed(1));
  }


  // Only secret-bearing owner messages are deleted (passwords,
  // private key text/file, key passphrase, sudo password, 2FA
  // answers, the claim code). Typed and fixed commands and
  // non-secret wizard answers stay in the chat, by owner request.
  // Deduped: credential paths ask again and get the cached result,
  // never a second delete. Failure never breaks the flow.
  const deletedUserMsgs = new Map();
  async function deleteUserMessage(chatId, messageId) {
    if (typeof messageId !== "number") return false;
    const key = `${chatId}:${messageId}`;
    if (deletedUserMsgs.has(key)) return deletedUserMsgs.get(key);
    let ok = false;
    try { ok = await tg.deleteMessage(chatId, messageId); } catch { ok = false; }
    if (deletedUserMsgs.size > 200) deletedUserMsgs.clear();
    deletedUserMsgs.set(key, Boolean(ok));
    return Boolean(ok);
  }

  // One ephemeral card per chat (menu / summary / help / language /
  // wizard step / confirmation / favorites / files): a new card
  // deletes the superseded one. The tracked id is only ever one we
  // sent ourselves and stored server-side — never from callback
  // data — so no arbitrary message can be deleted this way.
  const cardKey = (chatId) => `card:${chatId}`;
  async function trackedCard(chatId) {
    const v = Number(await store.kvGet(cardKey(chatId)) ?? 0);
    return Number.isFinite(v) && v > 0 ? v : null;
  }
  async function clearCard(chatId, exceptId = null) {
    const prev = await trackedCard(chatId);
    if (!prev) return;
    await store.kvDelete(cardKey(chatId)).catch(() => {});
    if (prev !== exceptId) {
      try { await tg.deleteMessage(chatId, prev); } catch { /* gone */ }
    }
  }

  async function editOrSend(chatId, messageId, html, kb, { card = true } = {}) {
    let id = null;
    if (messageId) {
      const ok = await tg.editRich(chatId, messageId, html, kb, rtlOpts());
      if (ok) id = messageId;
    }
    if (!id) {
      const sent = await tg.sendRich(chatId, html, kb, rtlOpts());
      id = sent?.message_id ?? null;
    }
    if (card) {
      if (id) {
        await clearCard(chatId, id);
        await store.kvSet(cardKey(chatId), String(id)).catch(() => {});
      }
    } else {
      // Output/progress messages stay; the card they supersede
      // does not. When the output IS the tracked card edited in
      // place (danger/confirm card becoming the result), only
      // untrack it - deleting it would delete the result itself
      // (round 16: production callback id == tracked card id).
      await clearCard(chatId, id);
    }
    return id;
  }

  // ------------------------------------------------------------ progress

  /**
   * Waiting/progress reporter for one action (the pre-animation
   * model): one permanent progress card that the final result
   * edits in place, so an action leaves exactly one message.
   * `editMessageId` is a pre-existing card (danger confirm, file
   * browser) claimed as that progress card. Long output sent as
   * a file deletes the progress card instead (file only).
   */
  function progressReporter(chatId, waitingHtml,
      editMessageId = null) {
    const reporter = {
      progressId: editMessageId,
      done: false,
      startPromise: null,
      lastEditAt: 0,
      lastHtml: null,
      claimReleased: false,
      releaseClaim() {
        // A result already claimed the progress/confirm card;
        // progress updates must not edit over that result.
        this.claimReleased = true;
        this.progressId = null;
      },
      async start() {
        if (!this.startPromise) {
          this.lastHtml = waitingHtml;
          this.lastEditAt = Date.now();
          this.startPromise = editOrSend(
            chatId, editMessageId, waitingHtml, null,
            { card: false },
          ).then((id) => {
            if (!this.claimReleased) this.progressId = id;
            return id;
          }).catch(() => null);
        }
        await this.startPromise;
        return this.progressId;
      },
      async update(nextHtml) {
        if (this.done || this.claimReleased || !nextHtml) return;
        if (!this.startPromise) await this.start();
        if (!this.progressId || nextHtml === this.lastHtml) return;
        // Refresh at most ~1/sec so a transfer bar still moves
        // without flooding edits.
        if (Date.now() - this.lastEditAt < 1000) return;
        this.lastHtml = nextHtml;
        this.lastEditAt = Date.now();
        await editOrSend(chatId, this.progressId,
          nextHtml, null, { card: false });
      },
      /** Return the permanent card id for the final result. */
      async settle() {
        this.done = true;
        if (this.startPromise) await this.startPromise;
        return this.progressId;
      },
      async final(html, kb = null, opts = { card: false }) {
        const id = await this.settle();
        return editOrSend(chatId, id, html, kb, opts);
      },
    };
    return reporter;
  }

  async function probeServers(servers, force = false) {
    if (!probe) return;
    const now = Date.now();
    const stale = servers.filter((s) => !s.jump_server_id &&
      (force || !s.last_checked_at || now - s.last_checked_at > STATUS_CACHE_MS));
    let i = 0;
    const workers = Array.from({ length: Math.min(8, stale.length) }, async () => {
      while (i < stale.length) {
        const server = stale[i++];
        let online = false;
        try {
          online = await Promise.race([
            probe(server.host, server.port),
            new Promise((r) => setTimeout(() => r(false), 3000)),
          ]);
        } catch { online = false; }
        server.last_status = online ? 1 : 0;
        server.last_checked_at = Date.now();
        await store.setServerStatus(server.id, online, server.last_checked_at)
          .catch(() => {});
      }
    });
    await Promise.all(workers);
  }

  // ------------------------------------------------------------ menu

  function mainKeyboard(servers) {
    // Server selection is the only real choice here; everything else
    // is a fixed command (/addserver, /help, ...).
    if (servers.length === 0) return null;
    return servers.map((s) => [{
      text: T("server_button", statusDot(s), s.name),
      callback_data: callbackData("srv", s.id),
    }]);
  }

  async function showMenu(chatId, messageId = null, note = "",
      forceProbe = false, filter = "") {
    const all = await store.listServers();
    const servers = filter
      ? all.filter((sv) => serverMatches(sv, filter)) : all;
    await probeServers(servers, forceProbe);
    const lines = [`<b>${T("menu_title")}</b>`];
    if (note) lines.push(esc(note));
    if (all.length === 0) {
      lines.push(T("menu_empty"));
      lines.push(T("menu_empty_hint"));
    } else if (servers.length === 0) {
      lines.push(T("servers_no_match"));
    } else {
      // Grouped by first tag only when tags exist, so the plain
      // list keeps its exact old shape for untagged setups.
      const grouped = servers.some((sv) => parseTags(sv.tags).length);
      const groups = grouped
        ? groupServers(servers) : [{ tag: null, servers }];
      for (const group of groups) {
        if (group.tag !== null) {
          lines.push("");
          lines.push(`<b>${esc(group.tag
            ? T("menu_group", group.tag) : T("menu_untagged"))}</b>`);
        }
        for (const s of group.servers) {
          lines.push("");
          lines.push(`<b>${statusDot(s)} ${esc(s.name)}</b>`);
          // With many servers the per-server table would overflow
          // one message (50 servers is allowed); the pick buttons
          // below still carry every server (round 15).
          if (servers.length > 8) continue;
          const tags = parseTags(s.tags);
          lines.push(tableHtml([
            [T("dash_status"),
              s.last_status == null ? T("dash_unknown")
                : s.last_status ? T("dash_online") : T("dash_offline")],
            [T("dash_address"), `<code>${esc(s.host)}</code>`],
            [T("dash_port"), String(s.port)],
            ...(tags.length
              ? [[T("dash_tags"), `<code>${esc(tags.join("، "))}</code>`]] : []),
            [T("dash_last_check"), esc(relTime(s.last_checked_at))],
          ]));
        }
      }
    }
    await editOrSend(chatId, messageId, lines.join("\n"), mainKeyboard(servers));
  }

  // Current path at the top of dashboard/summary cards — just the
  // path, no folder icon (owner request); shortening follows
  // /settings. Output/session cards use headerLine below.
  function pathLine(path) {
    const shown = settings.shorten ? shortenPath(path || "~") : (path || "~");
    return `<code>${esc(shown)}</code>`;
  }

  // Command/session output frame: rich pre with bash syntax
  // highlighting (owner chose this frame from a preview). Content
  // is escaped, so output cannot break out or autolink.
  function bashPre(text) {
    return `<pre><code class="language-bash">${esc(text)}</code></pre>`;
  }

  // Personalised card header (/settings): prompt style
  // (user@server:path (branch)# [jobs N]) or path only, with the
  // optional clock/git/jobs/shortening segments. No folder icon.
  function headerText(args) {
    return composeHeader(settings, args);
  }

  function headerLine(args) {
    return `<code>${esc(headerText(args))}</code>`;
  }

  // Header placement (/settings): the header is one line and
  // scrolls sideways instead of wrapping. "separate" (default)
  // puts it in its own one-line bash frame above the output,
  // "inside" makes it the first line of the output frame, and
  // "above" is the plain code line over the frame. Table cards
  // keep the plain header; only pre-output cards use this.
  function framedOutput(header, body) {
    if (settings.headerPlacement === "inside") {
      return [bashPre(body ? `${header}\n${body}` : header)];
    }
    if (settings.headerPlacement === "above") {
      return [`<code>${esc(header)}</code>`,
        ...(body ? [bashPre(body)] : [])];
    }
    return [bashPre(header), ...(body ? [bashPre(body)] : [])];
  }

  // Static ASCII progress bar for transfer/multi progress cards.
  function progressBar(percent, width = 10) {
    const pct = Math.max(0, Math.min(100,
      Number.isFinite(Number(percent)) ? Number(percent) : 0));
    const filled = Math.round((pct / 100) * width);
    return `[${"#".repeat(filled)}${"-".repeat(width - filled)}] ` +
      `${Math.round(pct)}%`;
  }

  // Transfer progress card: header + ASCII progress bar.
  function transferHtml(header, percent, detail = "") {
    const body = detail
      ? `${progressBar(percent)}\n${detail}` : progressBar(percent);
    return framedOutput(header, body).join("\n");
  }

  // ASCII status line under the output ([ok] 0 / [!] exit 2 /
  // [!] INT / [took 12s]), or null when silent-success hides it.
  function exitHtml(code, ms) {
    const line = exitLine(settings, code, ms);
    return line ? `<code>${esc(line)}</code>` : null;
  }

  // Plain-text twin for file captions.
  function exitText(code, ms) {
    return exitLine(settings, code, ms);
  }

  function separatorHtml() {
    return settings.separator ? "<code>----------</code>" : null;
  }

  // One-shot output header. The server name is already inside a
  // prompt-style header; in path style it is appended only when
  // the command ran on a server other than the selected one.
  function outputHeaderText(server, git = null, path = null) {
    const label = settings.headerStyle === "path" &&
        selectedServerId && server.id !== selectedServerId
      ? `· ${server.name}` : "";
    return headerText({
      user: server.username, serverName: server.name,
      path: path ?? server.cwd, git, jobs: 0, label,
    });
  }

  function outputHeader(server, git = null, path = null) {
    return `<code>${esc(outputHeaderText(server, git, path))}</code>`;
  }

  // ------------------------------------------------------------ dashboard

  function dashboardHtml(server, note = "", jumpName = "") {
    const lines = [`<b>${T("server_title", esc(server.name))}</b>`, pathLine(server.cwd)];
    if (note) lines.push(esc(note));
    const rows = [
      [T("dash_status"), `${statusDot(server)} ${server.last_status == null ? T("dash_unknown") : server.last_status ? T("dash_online") : T("dash_offline")}`],
      [T("dash_last_check"), esc(relTime(server.last_checked_at))],
      [T("dash_address"), `<code>${esc(server.host)}</code>`],
      [T("dash_port"), String(server.port)],
      [T("dash_user"), `<code>${esc(server.username)}</code>`],
    ];
    const dashTags = parseTags(server.tags);
    if (dashTags.length) {
      rows.push([T("dash_tags"), `<code>${esc(dashTags.join("، "))}</code>`]);
    }
    if (server.jump_server_id) {
      rows.push([T("dash_jump"), jumpName ? `<code>${esc(jumpName)}</code>` : esc(T("dash_unknown"))]);
    }
    const serverSessions = sessionsForServer(server.id);
    if (serverSessions.length) {
      rows.push([T("dash_sessions"), esc(serverSessions
        .map((x) => `${T("session_number", x.number)}${x.keepAlive ? " ♾" : ""}`)
        .join("، "))]);
    }
    lines.push(tableHtml(rows));
    return lines.join("\n");
  }

  function fmtKb(kb) {
    const n = Number(kb);
    if (!Number.isFinite(n) || n < 0) return null;
    if (n >= 1048576) return `${(n / 1048576).toFixed(1)} GiB`;
    if (n >= 1024) return `${(n / 1024).toFixed(0)} MiB`;
    return `${n.toFixed(0)} KiB`;
  }

  function uptimeText(sec) {
    const n = Number(sec);
    if (!Number.isFinite(n) || n < 0) return null;
    const d = Math.floor(n / 86400);
    const h = Math.floor((n % 86400) / 3600);
    const m = Math.floor((n % 3600) / 60);
    if (n < 60) return T("uptime_lt_min");
    if (d > 0) return T("uptime_dh", d, h);
    if (h > 0) return T("uptime_hm", h, m);
    return T("uptime_m", m);
  }

  function summaryHtml(server, fields, note = "", errorText = "", checkedAt = null, jumpName = "") {
    const lines = [`<b>${T("server_title", esc(server.name))}</b>`, pathLine(server.cwd)];
    if (note) lines.push(esc(note));
    if (errorText) lines.push(esc(T("info_error", errorText)));
    const rows = [
      [T("dash_status"), `${statusDot(server)} ${server.last_status == null ? T("dash_unknown") : server.last_status ? T("dash_online") : T("dash_offline")}`],
      [T("dash_last_check"), esc(relTime(checkedAt ?? server.last_checked_at))],
    ];
    const clean = (v) => esc(sanitizeText(v, 80));
    if (fields.os) rows.push([T("dash_os"), `<code>${clean(fields.os)}</code>`]);
    if (fields.hostname) rows.push([T("dash_hostname"), `<code>${clean(fields.hostname)}</code>`]);
    if (fields.kernel) rows.push([T("dash_kernel"), `<code>${clean(fields.kernel)}</code>`]);
    const up = uptimeText(fields.uptime_sec);
    if (up) rows.push([T("dash_uptime"), esc(up)]);
    if (fields.load && /^[0-9. ]+$/.test(fields.load)) {
      rows.push([T("dash_load"), `<code>${esc(fields.load)}</code>`]);
    }
    if (/^\d+$/.test(fields.cpu ?? "")) {
      rows.push([T("dash_cpu"), esc(T("dash_cpu_cores", fields.cpu))]);
    }
    const memTotal = fmtKb(fields.mem_total_kb);
    const memAvail = fmtKb(fields.mem_avail_kb);
    if (memTotal && memAvail) {
      const used = fmtKb(Number(fields.mem_total_kb) - Number(fields.mem_avail_kb));
      if (used) rows.push([T("dash_ram"), esc(T("dash_used_of", used, memTotal))]);
    }
    const diskTotal = fmtKb(fields.disk_total_kb);
    const diskUsed = fmtKb(fields.disk_used_kb);
    if (diskTotal && diskUsed) {
      const pct = /^\d+%$/.test(fields.disk_pct ?? "") ? fields.disk_pct : "";
      rows.push([T("dash_disk"), esc(pct
        ? T("dash_used_of_pct", diskUsed, diskTotal, pct)
        : T("dash_used_of", diskUsed, diskTotal))]);
    }
    rows.push(
      [T("dash_address"), `<code>${esc(server.host)}</code>`],
      [T("dash_port"), String(server.port)],
      [T("dash_user"), `<code>${esc(server.username)}</code>`],
    );
    const summaryTags = parseTags(server.tags);
    if (summaryTags.length) {
      rows.push([T("dash_tags"), `<code>${esc(summaryTags.join("، "))}</code>`]);
    }
    if (server.jump_server_id) {
      rows.push([T("dash_jump"), jumpName ? `<code>${esc(jumpName)}</code>` : esc(T("dash_unknown"))]);
    }
    const serverSessions = sessionsForServer(server.id);
    if (serverSessions.length) {
      rows.push([T("dash_sessions"), esc(serverSessions
        .map((x) => `${T("session_number", x.number)}${x.keepAlive ? " ♾" : ""}`)
        .join("، "))]);
    }
    lines.push(tableHtml(rows));
    return lines.join("\n");
  }

  // Labelled table for a quick action, or null when the server's
  // output was not structured (caller falls back to raw output).
  function quickTableHtml(kind, stdout) {
    const clean = (v) => esc(sanitizeText(v, 80));
    const loadRow = (load) => load
      ? [[T("dash_load"), `<code>${esc(load.join(" · "))}</code>`]] : [];
    if (kind === "status") {
      const f = parseQuickStatus(stdout);
      if (!f) return null;
      const rows = [
        [T("dash_status"), `🟢 ${T("dash_online")}`],
      ];
      const up = uptimeText(f.uptimeSec);
      if (up) rows.push([T("dash_uptime"), esc(up)]);
      rows.push(...loadRow(f.load));
      if (f.hostname) rows.push([T("dash_hostname"), `<code>${clean(f.hostname)}</code>`]);
      if (f.user) rows.push([T("dash_user"), `<code>${clean(f.user)}</code>`]);
      return tableHtml(rows);
    }
    if (kind === "uptime") {
      const f = parseQuickUptime(stdout);
      if (!f) return null;
      const rows = [];
      const up = uptimeText(f.uptimeSec);
      if (up) rows.push([T("dash_uptime"), esc(up)]);
      rows.push(...loadRow(f.load));
      return rows.length ? tableHtml(rows) : null;
    }
    if (kind === "mem") {
      const f = parseQuickMemory(stdout);
      if (!f) return null;
      const rows = [[T("mem_total"), esc(fmtKb(f.totalKb))]];
      if (f.usedKb !== null) {
        const bar = f.usedPct === null
          ? "" : ` ${usageBar(f.usedPct)} ${f.usedPct}%`;
        rows.push([T("mem_used"), esc(fmtKb(f.usedKb) + bar)]);
      }
      if (f.freeKb !== null) rows.push([T("mem_free"), esc(fmtKb(f.freeKb))]);
      if (f.availKb !== null) {
        rows.push([T("mem_available"), esc(fmtKb(f.availKb))]);
      }
      if (f.swapTotalKb > 0 && f.swapUsedKb !== null) {
        rows.push([T("mem_swap"), esc(T("dash_used_of",
          fmtKb(f.swapUsedKb) ?? "0 KiB", fmtKb(f.swapTotalKb)))]);
      }
      return tableHtml(rows);
    }
    if (kind === "disk") {
      const mounts = parseQuickDisk(stdout);
      if (!mounts) return null;
      const rows = mounts.map((m) => [
        `<code>${esc(m.mount)}</code>`,
        esc(T("disk_value", fmtKb(m.usedKb) ?? "0 KiB",
          fmtKb(m.totalKb), fmtKb(m.availKb) ?? "0 KiB",
          m.pct, usageBar(m.pct))),
        true,
      ]);
      return tableHtml(rows);
    }
    return null;
  }

  async function readSummaryCache(serverId) {
    try {
      const raw = await store.kvGet(`summary:${serverId}`);
      if (!raw) return null;
      const rec = JSON.parse(raw);
      if (!rec || typeof rec.at !== "number" || !rec.fields) return null;
      return rec;
    } catch { return null; }
  }

  async function gatherSummary(chatId, server) {
    const resolved = await resolveCred(server);
    if (!resolved.cred) {
      return { fields: {}, errorText: T(resolved.error ?? "cred_unreadable") };
    }
    const cred = resolved.cred;
    let result;
    try {
      result = await Promise.race([
        ssh.execCommand(cred, SUMMARY_SCRIPT, {
          ...kiOpts(chatId, server, cred),
          expectedFingerprint: server.host_fingerprint,
          cwd: "",
          timeoutMs: SUMMARY_TIMEOUT_MS,
        }),
        new Promise((_, reject) => {
          const timer = setTimeout(() => {
            const err = new Error("command timeout");
            err.name = "TimeoutError";
            reject(err);
          }, SUMMARY_TIMEOUT_MS + 3000);
          timer.unref?.();
        }),
      ]);
    } catch (err) {
      if (err instanceof HostKeyChanged || err?.name === "HostKeyChanged") {
        return { fields: {}, errorText: err.hop === "jump"
          ? T("jump_hostkey_changed", esc(cred.jump?.name ?? ""))
          : T("info_hostkey_changed") };
      }
      if (err.hop === "jump") {
        return { fields: {},
          errorText: T("jump_failed", esc(cred.jump?.name ?? "")) };
      }
      if (err?.name === "ConnectionError" || err?.name === "TimeoutError") {
        server.last_status = 0;
        server.last_checked_at = Date.now();
        await store.setServerStatus(server.id, false, server.last_checked_at)
          .catch(() => {});
      }
      return { fields: {}, errorText: sshErrorText(err) };
    }
    await maybePin(server, cred, result);
    const fields = parseServerSummary(result?.stdout);
    server.last_status = 1;
    server.last_checked_at = Date.now();
    await store.setServerStatus(server.id, true, server.last_checked_at)
      .catch(() => {});
    await store.kvSet(`summary:${server.id}`,
      JSON.stringify({ at: server.last_checked_at, fields })).catch(() => {});
    return { fields, errorText: "", at: server.last_checked_at };
  }

  // Tapping a server (or /info, or /menu with one selected) shows a
  // rich summary gathered in one SSH call, cached for a minute.
  // Button-free like every card now; fixed commands do the actions.
  async function jumpNameOf(server) {
    if (!server.jump_server_id) return "";
    const jump = await store.getServer(server.jump_server_id)
      .catch(() => null);
    return jump?.name ?? "";
  }

  async function showServer(chatId, messageId, server, note = "") {
    const jumpName = await jumpNameOf(server);
    const cached = await readSummaryCache(server.id);
    if (cached && Date.now() - cached.at < SUMMARY_CACHE_MS) {
      await editOrSend(chatId, messageId,
        summaryHtml(server, cached.fields, note, "", cached.at, jumpName),
        null);
      return;
    }
    const reporter = progressReporter(chatId,
      T("info_loading", esc(server.name)), messageId);
    await reporter.start();
    const { fields, errorText, at } = await gatherSummary(chatId, server);
    await reporter.final(
      summaryHtml(server, fields, note, errorText, at ?? null, jumpName),
      null, { card: true });
  }

  // Register the fixed commands once per version (idempotent), so
  // Telegram's "/" menu always matches this build.
  async function ensureCommands() {
    if (commandsEnsured || typeof tg.setMyCommands !== "function") return;
    const key = `bot_commands:${COMMANDS_VERSION}`;
    try {
      if (await store.kvGet(key)) { commandsEnsured = true; return; }
      const fa = await tg.setMyCommands(botCommands("fa"), "fa");
      const en = await tg.setMyCommands(botCommands("en"), "en");
      const fallback = await tg.setMyCommands(botCommands("fa"));
      if (fa && en && fallback) {
        await store.kvSet(key, "1");
        commandsEnsured = true;
      }
    } catch { /* retried on the next update */ }
  }

  async function showHelp(chatId, messageId = null) {
    const rows = botCommands(lang)
      .map((c) => [c.description, `<code>/${c.command}</code>`]);
    const html = [
      `<b>${T("help_title")}</b>`,
      T("help_intro"),
      tableHtml(rows),
      T("help_note"),
    ].join("\n");
    await editOrSend(chatId, messageId, html, null);
  }

  async function showLanguage(chatId, messageId = null) {
    const html = [
      `<b>${T("language_title")}</b>`,
      T("language_pick"),
    ].join("\n");
    await editOrSend(chatId, messageId, html, [[
      { text: T("language_fa"), callback_data: callbackData("lang", "fa") },
      { text: T("language_en"), callback_data: callbackData("lang", "en") },
    ]]);
  }

  async function setLanguage(chatId, messageId, next) {
    lang = normalizeLang(next);
    await store.setLanguage(lang);
    await showMenu(chatId, messageId, T("language_set"));
  }

  // One personalisation card (/settings): current state on every
  // button, a live preview on top, taps edit this same message
  // and persist per owner. Buttons are real choices here.
  async function showSettings(chatId, messageId = null) {
    const onOff = (v) => T(v ? "set_on" : "set_off");
    const previewHeader = composeHeader(settings, {
      user: "root", serverName: "server",
      path: "~/projects/app/src/deep", git: "main*", jobs: 2,
    });
    const previewExit = exitLine(settings, 2, 12000);
    const rows = [
      ["set_header",
        T(settings.headerStyle === "prompt"
          ? "set_header_prompt" : "set_header_path")],
      ["set_placement", T(`set_placement_${settings.headerPlacement}`)],
      ["set_git", onOff(settings.git)],
      ["set_clock", onOff(settings.clock)],
      ["set_jobs", onOff(settings.jobs)],
      ["set_shorten", onOff(settings.shorten)],
      ["set_separator", onOff(settings.separator)],
      ["set_exit",
        T(settings.exitMode === "silent"
          ? "set_exit_silent" : "set_exit_always")],
    ];
    const boolBtn = (key, labelKey) => [{
      text: `${T(labelKey)}: ${onOff(settings[key])}`,
      callback_data: callbackData("set", key, settings[key] ? "off" : "on"),
    }];
    const nextTook = { 1: 3, 3: 10, 10: 1 }[settings.tookThresholdSec];
    const nextPlacement = {
      separate: "inside", inside: "above", above: "separate",
    }[settings.headerPlacement];
    const keyboard = [
      [{
        text: `${T("set_header")}: ${T(settings.headerStyle === "prompt"
          ? "set_header_prompt" : "set_header_path")}`,
        callback_data: callbackData("set", "headerStyle",
          settings.headerStyle === "prompt" ? "path" : "prompt"),
      }],
      [{
        text: `${T("set_placement")}: ` +
          T(`set_placement_${settings.headerPlacement}`),
        callback_data: callbackData(
          "set", "headerPlacement", nextPlacement),
      }],
      boolBtn("git", "set_git"),
      boolBtn("clock", "set_clock"),
      boolBtn("jobs", "set_jobs"),
      boolBtn("shorten", "set_shorten"),
      boolBtn("separator", "set_separator"),
      [{
        text: `${T("set_exit")}: ${T(settings.exitMode === "silent"
          ? "set_exit_silent" : "set_exit_always")}`,
        callback_data: callbackData("set", "exitMode",
          settings.exitMode === "silent" ? "always" : "silent"),
      }],
      [{
        text: T("set_took", settings.tookThresholdSec),
        callback_data: callbackData(
          "set", "tookThresholdSec", String(nextTook)),
      }],
    ];
    const html = [
      `<b>${T("settings_title")}</b>`,
      T("settings_preview"),
      ...framedOutput(previewHeader, "file1  file2"),
      ...(previewExit ? [`<code>${esc(previewExit)}</code>`] : []),
      tableHtml(rows.map(([k, v]) => [T(k), esc(v)])),
      T("settings_hint"),
    ].join("\n");
    await editOrSend(chatId, messageId, html, keyboard);
  }

  async function startAddWizard(chatId, messageId = null) {
    const existing = await store.listServers();
    wizardTotal = existing.some((sv) => !sv.jump_server_id) ? 8 : 7;
    if (existing.length >= 50) {
      await editOrSend(chatId, messageId,
        T("servers_full"), null);
      return;
    }
    await store.setState({ step: "name", draft: {}, secret_enc: null, ts: Date.now() });
    await ask(chatId, messageId, T("ask_name"),
      null, wizardStep(1));
  }

  async function ask(chatId, messageId, text, keyboard = null, stepLabel = "") {
    const kb = keyboard ?? [[
      { text: T("btn_cancel"), callback_data: callbackData("cancel") },
    ]];
    const html = (stepLabel ? `<b>${esc(stepLabel)}</b>\n` : "") + esc(text);
    // Typed wizard steps edit the tracked card in place instead of
    // send-new + delete-old churn; net one card, no flicker.
    await editOrSend(chatId, messageId ?? await trackedCard(chatId), html, kb);
  }

  // ------------------------------------------------------------ SSH run

  // Keyboard-interactive prompts are serialized bot-wide: there
  // is exactly one pending-answer slot, so parallel runs (multi,
  // jump + target) must queue their prompts instead of
  // overwriting each other — an answer typed for one server must
  // never be delivered to another server's prompt.
  let kiChain = Promise.resolve();
  function onKeyboardInteractive(chatId, label) {
    let rounds = 0;
    const run = async (prompts) => {
      rounds += 1;
      if (rounds > 5 || prompts.length > 3) {
        throw new Error("too many keyboard-interactive prompts");
      }
      const answers = [];
      for (const p of prompts) {
        const promptMsg = await tg.sendRich(
          chatId,
          T("ki_prompt", esc(sanitizeText(label, 60)),
            esc(sanitizeText(p.prompt || T("ki_default_prompt"), 300))),
          null, rtlOpts(),
        );
        const answer = await new Promise((resolve) => {
          const entry = {
            resolve: (value) => { clearTimeout(timer); resolve(value); },
          };
          const timer = setTimeout(() => {
            // Clear only our own slot: a timed-out prompt must
            // not leave a stale slot that eats (and deletes) the
            // owner's next message.
            if (pendingKi === entry) pendingKi = null;
            resolve(null);
          }, KI_TIMEOUT_MS);
          pendingKi = entry;
        });
        // The prompt is useless once answered; remove it.
        if (promptMsg?.message_id) {
          try { await tg.deleteMessage(chatId, promptMsg.message_id); } catch { /* gone */ }
        }
        if (answer === null) throw new Error("keyboard-interactive cancelled");
        answers.push(answer);
      }
      return answers;
    };
    return (prompts) => {
      const queued = kiChain.then(() => run(prompts));
      kiChain = queued.catch(() => {});
      return queued;
    };
  }

  function sshErrorText(err) {
    if (err?.name === "AuthError") return T("err_auth");
    if (err?.name === "TimeoutError" || err?.message === "command timeout") {
      return T("err_timeout");
    }
    if (err?.name === "ConnectionError") return T("err_connection");
    return T("err_generic");
  }

  /** Decrypts a server credential and attaches its jump host
   * credential (one level; a jump server reached through another
   * jump is refused at pick time). Returns { cred } or { error }
   * with an i18n key. Stored credentials never contain the jump
   * credential itself, so deleting/rotating the jump server takes
   * effect everywhere at once. */
  async function resolveCred(server) {
    const cred = await decryptJson(server.cred_enc, credKey, server.id);
    if (!cred) return { error: "cred_unreadable" };
    delete cred.jump;
    if (server.jump_server_id) {
      const jumpServer = await store.getServer(server.jump_server_id);
      if (!jumpServer || jumpServer.jump_server_id) {
        return { error: "jump_missing" };
      }
      const jumpCred = await decryptJson(
        jumpServer.cred_enc, credKey, jumpServer.id);
      if (!jumpCred) return { error: "cred_unreadable" };
      delete jumpCred.jump;
      cred.jump = {
        ...jumpCred,
        id: jumpServer.id,
        name: jumpServer.name,
        host_fingerprint: jumpServer.host_fingerprint,
      };
    }
    return { cred };
  }

  async function getCred(chatId, server) {
    const resolved = await resolveCred(server);
    if (!resolved.cred) {
      await showMenu(chatId, null, T(resolved.error ?? "cred_unreadable"));
      return null;
    }
    return resolved.cred;
  }

  function kiOpts(chatId, server, cred) {
    return {
      onKeyboardInteractive: onKeyboardInteractive(chatId, server.name),
      // The jump hop is labelled as the jump server, never just
      // by name: a jump server (or a MITM on that hop) crafting a
      // keyboard-interactive prompt must not look like the target
      // asking, or the owner could type the target's 2FA answer
      // into the jump hop (round 6).
      onKeyboardInteractiveJump: cred?.jump
        ? onKeyboardInteractive(chatId,
            T("ki_jump_label", cred.jump.name ?? server.name))
        : undefined,
    };
  }

  // ------------------------------------------------------------ QUICK batch helpers

  // History: typed and one-shot owner commands, encrypted at rest
  // like pins/last-command, capped per server. Secret-entry
  // messages never reach here (they are handled/deleted earlier),
  // and anything that itself looks like a key is refused too.
  /** Trust-on-first-use pinning for a server restored without a
   * fingerprint (or a jump server in the same state): the first
   * successful connection pins the key it actually saw, so every
   * later connection is verified instead of TOFU-forever. The
   * wizard already pins at add time; this closes the restore
   * path. Only well-formed SHA256 pins are stored. */
  async function maybePin(server, cred, result) {
    try {
      if (server && !server.host_fingerprint &&
          FINGERPRINT_RE.test(result?.fingerprint ?? "")) {
        await store.updateHostFingerprint(server.id, result.fingerprint);
        server.host_fingerprint = result.fingerprint;
      }
      if (cred?.jump?.id &&
          FINGERPRINT_RE.test(result?.jumpFingerprint ?? "")) {
        const jump = await store.getServer(cred.jump.id);
        if (jump && !jump.host_fingerprint) {
          await store.updateHostFingerprint(
            jump.id, result.jumpFingerprint);
        }
      }
    } catch { /* pinning must never break the command itself */ }
  }

  // Monotonic history timestamps: rapid commands in the same
  // millisecond must prune oldest-first deterministically, never
  // drop the just-recorded entry on a created_at tie.
  let lastHistoryTs = 0;
  async function recordHistory(serverId, command) {
    const text = String(command ?? "");
    if (!text.trim() || text.length > MAX_HISTORY_CHARS) return;
    if (looksLikeSecret(text)) return;
    try {
      const id = newId();
      await store.addHistory({
        id, server_id: serverId,
        command_enc: await encryptJson({ command: text }, credKey, `hist:${id}`),
        created_at: (lastHistoryTs = Math.max(Date.now(), lastHistoryTs + 1)),
      }, MAX_HISTORY);
    } catch { /* history must never break the command itself */ }
  }

  async function loadEnvVars(server) {
    try {
      const rows = await store.listEnv(server.id);
      const vars = [];
      for (const row of rows) {
        if (!ENV_NAME_RE.test(row.name ?? "")) continue;
        const saved = await decryptJson(row.value_enc, credKey, `env:${row.id}`);
        if (saved && validEnvValue(saved.value)) {
          vars.push({ name: row.name, value: saved.value });
        }
      }
      return vars;
    } catch { return []; }
  }

  async function loadStartup(server) {
    try {
      const enc = await store.getStartup(server.id);
      if (!enc) return [];
      const saved = await decryptJson(enc, credKey, `startup:${server.id}`);
      return Array.isArray(saved?.commands)
        ? saved.commands.filter((c) =>
            typeof c === "string" && c.trim() &&
            c.length <= MAX_STARTUP_CHARS).slice(0, MAX_STARTUP)
        : [];
    } catch { return []; }
  }

  async function saveStartup(server, commands) {
    if (!commands.length) {
      await store.setStartup(server.id, null);
      return;
    }
    await store.setStartup(server.id, await encryptJson(
      { commands }, credKey, `startup:${server.id}`));
  }

  // ------------------------------------------------------------ live sessions

  // Live PTY shells held in this Durable Object, Termux-tab style:
  // as many as the owner wants up to a high safety ceiling. Typed
  // commands default to the active session (hybrid routing); fixed
  // commands, pins and /repeat stay one-shot. A per-session random
  // prompt marker (PROMPT_COMMAND, session-local only — nothing on
  // the server is changed) recovers the exit code and command
  // boundary; when the marker is lost (su, another shell) the exit
  // line is simply omitted. Control keys are fixed commands writing
  // their exact bytes to the active session.
  const sessions = new Map(); // uid -> sess
  const lastTranscripts = new Map(); // serverId -> closed transcript
  const deadSessions = new Map(); // number -> persisted meta
  let activeSessionId = null;
  let sessionMetaPromise = null;
  let sessionMetaChain = Promise.resolve();

  function activeSession() {
    const sess = sessions.get(activeSessionId);
    return sess && !sess.closing ? sess : null;
  }

  function openSessions() {
    return [...sessions.values()]
      .filter((s) => !s.closing)
      .sort((a, b) => a.number - b.number);
  }

  function sessionsForServer(serverId) {
    return openSessions().filter((s) => s.serverId === serverId);
  }

  function allocSessionNumber(preferred = null) {
    const used = new Set([
      ...openSessions().map((s) => s.number),
      ...deadSessions.keys(),
    ]);
    if (preferred && !openSessions().some((x) => x.number === preferred)) {
      return preferred; // reopening a dead slot keeps its number
    }
    let n = 1;
    while (used.has(n)) n += 1;
    return n;
  }

  // Session metadata (slot, server, cwd, keep-alive, active) is
  // persisted so a Worker eviction does not lose the layout: the
  // next typed command reopens the same slot with its flag. The
  // shell state itself (su, variables) cannot survive eviction.
  function persistSessionMeta() {
    // Serialized, snapshot taken at write time: concurrent writes
    // cannot complete out of order and resurrect a closed slot.
    sessionMetaChain = sessionMetaChain.then(async () => {
      const meta = [
        ...openSessions().map((s) => ({
          number: s.number, uid: s.uid, serverId: s.serverId,
          serverName: s.serverName, cwd: s.cwd, keepAlive: s.keepAlive,
          chatId: s.chatId, active: s.uid === activeSessionId, dead: false,
        })),
        ...[...deadSessions.values()].map((m) => ({ ...m, dead: true })),
      ];
      await store.kvSet("live_sessions_meta", JSON.stringify(meta))
        .catch(() => {});
    }).catch(() => {});
    return sessionMetaChain;
  }

  function validMetaCwd(cwd) {
    return typeof cwd === "string" && cwd.length <= 512 &&
      !/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/.test(cwd);
  }

  function loadSessionMeta() {
    // Single-flight: concurrent callers share one load; a failed
    // load is retried by the next caller instead of wedging empty.
    sessionMetaPromise ??= (async () => {
      const raw = await store.kvGet("live_sessions_meta");
      const meta = raw ? JSON.parse(raw) : [];
      if (!Array.isArray(meta)) return;
      for (const m of meta.slice(0, 40)) {
        if (!m || !Number.isInteger(m.number) ||
            m.number < 1 || m.number > 999) continue;
        if (typeof m.serverId !== "string" || !m.serverId ||
            m.serverId.length > 128) continue;
        if (sessions.has(m.uid) || deadSessions.has(m.number)) continue;
        if (m.diedAt && Date.now() - m.diedAt > DEAD_SLOT_TTL_MS) continue;
        // Anything persisted but not held in memory is dead (the
        // Worker was evicted or the shell dropped).
        deadSessions.set(m.number, {
          number: m.number, uid: m.uid, serverId: m.serverId,
          serverName: typeof m.serverName === "string"
            ? m.serverName.slice(0, 100) : "",
          cwd: validMetaCwd(m.cwd) ? m.cwd : "~",
          keepAlive: Boolean(m.keepAlive), chatId: m.chatId,
          active: Boolean(m.active), dead: true,
          diedAt: m.diedAt || Date.now(),
        });
      }
      pruneDeadSlots();
    })().catch(() => { sessionMetaPromise = null; });
    return sessionMetaPromise;
  }

  function pruneDeadSlots() {
    const now = Date.now();
    for (const [num, m] of [...deadSessions]) {
      if (m.diedAt && now - m.diedAt > DEAD_SLOT_TTL_MS) {
        deadSessions.delete(num);
      }
    }
    const excess = [...deadSessions.values()]
      .sort((a, b) => (a.diedAt || 0) - (b.diedAt || 0));
    while (deadSessions.size > DEAD_SLOT_MAX && excess.length) {
      deadSessions.delete(excess.shift().number);
    }
  }

  function sessionLabel(sess) {
    return `${T("session_number", sess.number)} · ${sess.serverName}`;
  }

  // Session card header per /settings. Session/server appears
  // only to disambiguate (several open sessions, or this session
  // is on a server other than the selected one); a prompt-style
  // header already carries the server name, so it only ever adds
  // the session number.
  function sessionHeaderText(sess) {
    const many = openSessions().length > 1;
    const otherServer = selectedServerId &&
      sess.serverId !== selectedServerId;
    let label = "";
    if (settings.headerStyle === "prompt") {
      if (many) label = `· ${T("session_number", sess.number)}`;
    } else if (many || otherServer) {
      label = `· ${sessionLabel(sess)}`;
    }
    return headerText({
      user: sess.username, serverName: sess.serverName,
      path: sess.cwd,
      git: settings.git ? cachedGit(sess.serverId, sess.cwd)?.git : null,
      jobs: sess.jobs ?? 0, label,
    });
  }

  function sessionHeader(sess) {
    return `<code>${esc(sessionHeaderText(sess))}</code>`;
  }

  // Background git refresh for a session header: separate short
  // connection, cached per cwd, silent on any failure (including
  // 2FA servers — a header segment never prompts). When the
  // branch lands/changes, the current output card re-renders.
  async function refreshSessionGit(sess) {
    if (!settings.git || sess.closing || sess.gitFetching) return;
    if (!sess.cwd?.startsWith("/")) return;
    if (cachedGit(sess.serverId, sess.cwd)) return;
    sess.gitFetching = true;
    const cwd = sess.cwd;
    try {
      const server = await store.getServer(sess.serverId);
      if (!server) return;
      const resolved = await resolveCred(server);
      if (!resolved.cred) return;
      const cred = resolved.cred;
      const result = await ssh.execCommand(cred, "true", {
        expectedFingerprint: server.host_fingerprint,
        cwd, timeoutMs: 4000, wantGit: true,
      });
      const git = cleanGitInfo(result?.git);
      rememberGit(sess.serverId, cwd, git);
      if (!sess.closing && sess.cwd === cwd &&
          sess.gitShown !== git && sess.outputMessageId &&
          !sess.placeholder) {
        sess.gitShown = git;
        sess.dirty = true;
        scheduleSessionFlush(sess);
      }
    } catch { /* fail silent: header omits the branch */ }
    finally { sess.gitFetching = false; }
  }

  function cleanSessionDisplay(sess) {
    // A flooding buffer can hold 512k chars between long-output
    // files; the card only ever shows the tail, so clean only
    // the tail instead of splitting the whole buffer per flush
    // (round 17). The full buffer still goes to the file.
    const raw = sess.buffer.length > 12000
      ? sess.buffer.slice(-12000) : sess.buffer;
    let lines = raw.replace(/\n$/, "").split("\n");
    // Drop prompt-only lines; the path header already shows cwd.
    lines = lines.filter((line) =>
      !/^[^\s@]+@[^\s:]+:[^\n]*[#$]\s*$/.test(line) &&
      !/^\[[^\]]*\][#$]\s*$/.test(line) &&
      line.trim() !== "$" && line.trim() !== "#");
    // Drop the echoed command line (the owner's message stays).
    if (sess.echoCommand) {
      const echo = sess.echoCommand.trim();
      // PTY echo is "user@host:path# ls", not the bare command;
      // strip that line too or an empty-output command shows the
      // prompt echo as if it were output (03:09 screenshot).
      const idx = lines.findIndex((l) => {
        const t = l.trim();
        return t === echo ||
          (t.endsWith(echo) && /^[^\s@]+@[^\s:]+:[^\n]*[#$]\s+/.test(t));
      });
      if (idx !== -1) lines.splice(idx, 1);
    }
    let first = 0;
    while (first < lines.length && !lines[first].trim()) first += 1;
    let last = lines.length;
    while (last > first && !lines[last - 1].trim()) last -= 1;
    return lines.slice(first, last).join("\n");
  }

  function sessionHtml(sess) {
    const clean = cleanSessionDisplay(sess)
      .split(sess.markerToken).join("•••")
      .slice(-(LONG_OUTPUT_CHARS + 500));
    const body = clean ||
      (sess.lastExit ? T("no_output")
        : sess.notice && sess.closing ? "" : T("session_waiting"));
    const sep = body ? separatorHtml() : null;
    const lines = [
      ...framedOutput(sessionHeaderText(sess), body || null),
      ...(sep ? [sep] : []),
      // Reopened/ended state is one short line under the output,
      // never a separate notice message.
      ...(sess.notice ? [esc(sess.notice)] : []),
    ];
    if (sess.lastExit) {
      const line = exitHtml(sess.lastExit.code, sess.lastExit.ms);
      if (line) lines.push(line);
    }
    return lines.join("\n");
  }

  function noteSessionPath(sess, path, { trusted = false } = {}) {
    if (!path || path === sess.cwd || !validMetaCwd(path)) return;
    sess.cwd = path;
    // Only the random-token marker path is trusted for storage; a
    // prompt printed by command output is display-only, so a fake
    // prompt cannot poison the stored cwd or the reopen target.
    if (!trusted) return;
    if (path.startsWith("/") && sess.uid === activeSessionId) {
      store.updateServerCwd(sess.serverId, path).catch(() => {});
    }
    persistSessionMeta().catch(() => {});
  }

  function noteSessionInput(sess, text, trusted = false) {
    // An owner-typed cd at the shell prompt is trusted for storage;
    // cd-looking input inside a program is display-only.
    noteSessionPath(sess, resolveCdCommand(sess.cwd, text), { trusted });
  }

  function touchSession(sess, { input = false } = {}) {
    sess.lastActivity = Date.now();
    if (input) sess.lastInputAt = Date.now();
    if (sess.idleTimer) clearTimeout(sess.idleTimer);
    sess.idleTimer = null;
    if (sess.keepAlive) return; // never idle-closes
    sess.idleTimer = setTimeout(() => {
      const idleFor = Date.now() - (sess.lastInputAt || sess.createdAt);
      // A running command defers the idle close, but unsolicited
      // output alone cannot keep a session alive forever.
      const pendingDefer = sess.pending && idleFor < 3600000;
      if (idleFor >= sessionIdleMs && !pendingDefer) {
        closeSession(sess, "idle").catch(() => {});
      } else {
        touchSession(sess);
      }
    }, sessionIdleMs);
    sess.idleTimer.unref?.();
  }

  function scheduleSessionFlush(sess) {
    if (sess.flushTimer) return;
    sess.flushTimer = setTimeout(() => {
      sess.flushTimer = null;
      flushSession(sess).catch(() => {});
    }, sessionFlushMs);
    sess.flushTimer.unref?.();
  }

  function scheduleBurstEnd(sess) {
    if (sess.burstTimer) clearTimeout(sess.burstTimer);
    sess.burstTimer = setTimeout(() => {
      sess.burstTimer = null;
      flushSession(sess, { forceFinal: !sess.pending }).then(async () => {
        if (!sess.closing && sess.burstActive && !sess.pending) {
          sess.burstActive = false;
          sess.buffer = "";
          sess.outputMessageId = null;
          sess.placeholder = false;
          sess.notice = null;
          sess.lastExit = null;
          sess.echoCommand = null;
        }
      }).catch(() => {});
    }, sessionBurstGapMs);
    sess.burstTimer.unref?.();
  }

  function flushSession(sess, { forceFinal = false } = {}) {
    sess.flushChain = sess.flushChain.then(async () => {
      if (!sess.dirty && sess.buffer.length <= LONG_OUTPUT_CHARS &&
          !forceFinal) return;
      if (sess.buffer.length > LONG_OUTPUT_CHARS &&
          (sess.closing || Date.now() - (sess.lastFileAt || 0) >=
            SESSION_FILE_MIN_INTERVAL_MS)) {
        sess.lastFileAt = Date.now();
        const slug = sess.serverName
          .replace(/[^a-zA-Z0-9_-]+/g, "-").replace(/^-+|-+$/g, "") || "server";
        const stamp = new Date().toISOString().slice(0, 19)
          .replaceAll(":", "").replace("T", "-");
        const caption = [
          T("session_output_file_caption", sess.number,
            esc(sess.serverName), esc(sess.cwd)),
          ...(sess.notice ? [esc(sess.notice)] : []),
          ...(sess.lastExit &&
              exitText(sess.lastExit.code, sess.lastExit.ms)
            ? [exitText(sess.lastExit.code, sess.lastExit.ms)]
            : []),
        ].join("\n");
        const sent = await tg.sendDocument(
          sess.chatId, `session${sess.number}-${slug}-${stamp}.txt`,
          new TextEncoder().encode(
            sess.buffer.split(sess.markerToken).join("•••")),
          caption,
        );
        if (sent) {
          // Long output is the file only: the waiting/output card
          // it replaces is deleted, no explanation card remains.
          if (sess.outputMessageId) {
            try {
              await tg.deleteMessage(sess.chatId, sess.outputMessageId);
            } catch { /* already gone */ }
          }
        } else {
          const html = [
            sessionHeader(sess),
            T("output_file_failed"),
            ...(sess.notice ? [esc(sess.notice)] : []),
            ...(sess.lastExit &&
                exitHtml(sess.lastExit.code, sess.lastExit.ms)
              ? [exitHtml(sess.lastExit.code, sess.lastExit.ms)]
              : []),
          ].join("\n");
          if (sess.outputMessageId) {
            await tg.editRich(sess.chatId, sess.outputMessageId, html, null, rtlOpts());
          } else {
            const card = await tg.sendRich(sess.chatId, html, null, rtlOpts());
            sess.outputMessageId = card?.message_id ?? null;
          }
        }
        sess.buffer = "";
        if (sent) sess.outputMessageId = null;
        sess.placeholder = false;
        sess.notice = null;
        sess.burstActive = false;
        sess.dirty = false;
        return;
      }
      const html = sessionHtml(sess);
      if (sess.outputMessageId) {
        const ok = await tg.editRich(
          sess.chatId, sess.outputMessageId, html, null, rtlOpts());
        if (!ok) {
          const sent = await tg.sendRich(sess.chatId, html, null, rtlOpts());
          sess.outputMessageId = sent?.message_id ?? null;
        }
      } else {
        const sent = await tg.sendRich(sess.chatId, html, null, rtlOpts());
        sess.outputMessageId = sent?.message_id ?? null;
      }
      // A waiting card is a placeholder: the first typed command
      // edits this same message into its output card instead of
      // orphaning it and sending a second card.
      sess.placeholder = !sess.closing && !sess.lastExit &&
        !cleanSessionDisplay(sess);
      sess.dirty = false;
      // The output card is no longer an ephemeral tracked card:
      // a later confirm/menu must never edit over session output
      // (e.g. a danger card that became this output, round 16).
      if (sess.outputMessageId &&
          await trackedCard(sess.chatId) === sess.outputMessageId) {
        await store.kvDelete(cardKey(sess.chatId)).catch(() => {});
      }
      // The final card stands alone: no draft/cursor bubble
      // after it (03:09 and 03:17 screenshots).
    }).catch(() => {});
    return sess.flushChain;
  }

  // Marker carries exit code, background-jobs count, shell user
  // (updates after su/sudo for the prompt header) and cwd.
  function markerSetupCommand(sess) {
    return " PROMPT_COMMAND='__ssh_bot_c=$?; __ssh_bot_j=$(jobs -p" +
      " | grep -c .); printf \"\\n__SSH_BOT_" +
      sess.markerToken +
      "__:%s:%s:%s:%s\\n\" \"$__ssh_bot_c\" \"$__ssh_bot_j\"" +
      " \"$(id -un)\" \"$PWD\"'\n";
  }

  // Extracts prompt markers (exit code + cwd) and strips every line
  // carrying the random token (the setup echo). The token is random
  // per session and never shown, so command output cannot forge a
  // marker or an exit code.
  function filterSessionText(sess, cleanText) {
    let text = sess.heldText + cleanText;
    sess.heldText = "";
    // Jobs/user groups are optional so markers from an older
    // shell setup (code:pwd only) still parse.
    const markerRe = new RegExp(
      `__SSH_BOT_${sess.markerToken}__:(\\d{1,3}):` +
      `(?:(\\d{1,4}):)?(?:([A-Za-z0-9_.-]+):)?([/~][^\\n]*)\\n?`, "g");
    text = text.replace(markerRe, (_m, code, jobs, user, pwd) => {
      sess.markerKnown = true;
      sess.markerSeen = {
        code: Number(code), pwd: pwd.trim(),
        jobs: jobs === undefined ? null : Number(jobs),
        user: user ?? null,
      };
      return "";
    });
    if (text.includes(sess.markerToken)) {
      const lines = text.split("\n");
      const kept = [];
      for (let i = 0; i < lines.length; i++) {
        if (!lines[i].includes(sess.markerToken)) { kept.push(lines[i]); continue; }
        if (i === lines.length - 1 && !text.endsWith("\n")) {
          sess.heldText = lines[i]; // setup echo split across chunks
        }
      }
      text = kept.join("\n");
    }
    // Hold a trailing partial marker prefix split across chunks.
    const partial = text.match(/__SSH_BOT_[0-9a-f]*$/);
    if (partial && partial[0].length < sess.markerToken.length + 12) {
      sess.heldText = partial[0] + sess.heldText;
      text = text.slice(0, -partial[0].length);
    }
    // Held text is bounded: a newline-free flood carrying the token
    // cannot grow memory without limit (raw bytes already counted
    // toward the session total in appendSessionOutput).
    if (sess.heldText.length > SESSION_HELD_MAX_CHARS) {
      sess.heldText = sess.heldText.slice(-512);
    }
    return text;
  }

  function completePending(sess, code) {
    if (!sess.pending) return;
    if (code !== null && code !== undefined) {
      sess.lastExit = {
        code, ms: Date.now() - sess.pending.startedAt,
      };
    }
    sess.pending = null;
    sess.atPrompt = true;
  }

  const SUDO_PROMPT_RE =
    /(?:\[sudo\] password for [^:\n]*:|password for [^:\n]*:|Password:)\s*$/i;

  function markSessionReady(sess) {
    if (sess.ready) return;
    sess.ready = true;
    if (sess.readyTimer) clearTimeout(sess.readyTimer);
    sess.readyTimer = null;
    sess.sudoPassword = null; // no longer needed once the shell is up
    sess.resolveReady?.();
  }

  function appendSessionOutput(sess, cleanText) {
    if ((sess.closing && !sess.acceptOutput) || !cleanText) return;
    let text = sess.maskTail + cleanText;
    sess.maskTail = "";
    const maskValues = [...new Set(
      [sess.sudoPassword, ...(sess.maskValues ?? [])].filter(Boolean))];
    if (maskValues.length) {
      // Hold a trailing partial secret (sudo password, env value)
      // split across chunks so the reconstructed output can never
      // show it unmasked.
      let hold = 0;
      for (const value of maskValues) {
        // Longest prefix of value that is a suffix of text, via
        // the prefix function: linear, where the naive
        // endsWith-per-k loop is quadratic on a value like
        // "aaa...ab" against a flood of "a" (round 17).
        const limit = Math.min(value.length - 1, text.length);
        if (limit <= hold) continue;
        const pi = new Array(value.length).fill(0);
        for (let i = 1; i < value.length; i++) {
          let j = pi[i - 1];
          while (j > 0 && value[i] !== value[j]) j = pi[j - 1];
          if (value[i] === value[j]) j += 1;
          pi[i] = j;
        }
        let j = 0;
        const tail = text.slice(-limit);
        for (let i = 0; i < tail.length; i++) {
          while (j > 0 && tail[i] !== value[j]) j = pi[j - 1];
          if (tail[i] === value[j]) j += 1;
          if (j === value.length) j = pi[j - 1];
        }
        if (j > hold) hold = j;
      }
      if (hold) {
        sess.maskTail = text.slice(-hold);
        text = text.slice(0, -hold);
      }
      for (const value of maskValues) {
        text = text.split(value).join("•••");
      }
    }
    // Raw bytes count toward the cap, including held/filtered text.
    sess.totalChars += cleanText.length;
    sess.markerSeen = null;
    text = filterSessionText(sess, text);
    const marker = sess.markerSeen;
    sess.buffer = appendTerminalText(sess.buffer, text);
    if (text) {
      sess.transcript = (sess.transcript ?? "") + text;
      if (sess.transcript.length > 400000) {
        sess.transcript = sess.transcript.slice(-200000);
      }
    }
    if (sess.buffer.length > SESSION_MAX_BUFFER_CHARS) {
      sess.buffer = sess.buffer.slice(-SESSION_MAX_BUFFER_CHARS);
    }
    const promptPath = parsePromptPath(sess.buffer.slice(-2000));
    if (marker) {
      if (marker.pwd.startsWith("/")) {
        noteSessionPath(sess, marker.pwd, { trusted: true });
      }
      if (marker.user) sess.username = marker.user;
      else {
        const promptUser = parsePromptUser(sess.buffer.slice(-2000));
        if (promptUser) sess.username = promptUser;
      }
      if (marker.jobs !== null) sess.jobs = marker.jobs;
      if (!sess.ready) {
        // The setup assignment's own marker: handshake complete,
        // it must not complete the first typed command.
        markSessionReady(sess);
      } else {
        completePending(sess, marker.code);
      }
      sess.dirty = true;
      sess.burstActive = true;
      touchSession(sess);
      scheduleSessionFlush(sess);
      scheduleBurstEnd(sess);
      refreshSessionGit(sess).catch(() => {});
    } else {
      noteSessionPath(sess, promptPath); // display only, untrusted
      // After su the marker is lost; the visible prompt still
      // tells the header which user the shell runs as.
      const promptUser = parsePromptUser(sess.buffer.slice(-2000));
      if (promptUser) sess.username = promptUser;
      if (promptPath && sess.pending) {
        // A visible prompt re-enables the dangerous check only for
        // shell-changing commands (su/sudo/ssh, where the marker is
        // lost) or after Ctrl+C; a fake prompt printed inside an
        // interactive program must not flip the state.
        const shellChange = /^(su|sudo|ssh)\b/
          .test(sess.pending.command.trim());
        if (shellChange) sess.atPrompt = true;
        if (sess.ctrlCAt && Date.now() - sess.ctrlCAt < 10000) {
          sess.atPrompt = true;
          completePending(sess, null);
          sess.ctrlCAt = null;
        }
      }
      if (text) {
        sess.dirty = true;
        sess.burstActive = true;
        touchSession(sess);
        scheduleSessionFlush(sess);
        scheduleBurstEnd(sess);
      }
    }
    if (sess.sudoPending && /password/i.test(text) &&
        SUDO_PROMPT_RE.test(sess.buffer.slice(-200))) {
      sess.sudoPending = false;
      sess.sudoFed = true;
      const pw = sess.sudoPassword;
      writeSession(sess, pw + "\n")
        .then(() => writeSession(sess, markerSetupCommand(sess)))
        .catch(() => {});
    } else if (sess.sudoFed && !sess.ready && /password/i.test(text) &&
        SUDO_PROMPT_RE.test(sess.buffer.slice(-200))) {
      // Wrong password: sudo asks again. Cancel sudo instead of
      // feeding the marker setup (or typed commands) as attempts.
      sess.sudoFed = false;
      writeSession(sess, "\x03")
        .then(() => writeSession(sess, markerSetupCommand(sess)))
        .catch(() => {});
      tg.sendRich(sess.chatId,
        T("sudo_password_wrong", esc(sess.serverName)),
        null, rtlOpts()).catch(() => {});
    }
    if (sess.sudoPending && text &&
        /[#$]\s*$/.test(sess.buffer.slice(-100)) &&
        sess.buffer.includes("sudo -s")) {
      // sudo needed no password (NOPASSWD/root): a fresh shell
      // prompt after the sudo echo, with no password prompt.
      sess.sudoPending = false;
      writeSession(sess, markerSetupCommand(sess)).catch(() => {});
    }
    if (sess.totalChars > SESSION_MAX_TOTAL_CHARS) {
      closeSession(sess, "limit").catch(() => {});
    }
  }

  async function readSessionStream(sess, stream) {
    if (!stream) return;
    const reader = stream.getReader();
    const decoder = new TextDecoder();
    const stripper = new AnsiStripper();
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        appendSessionOutput(
          sess, stripper.push(decoder.decode(value, { stream: true })));
      }
      appendSessionOutput(sess, stripper.push(decoder.decode()) + stripper.flush());
    } catch { /* channel dropped; exit watcher reports it */ }
  }

  async function closeSession(sess, reason = "closed", { notify = true } = {}) {
    if (!sess || sess.closing) return;
    sess.closing = true;
    sess.closeReason = reason;
    sess.resolveReady?.();
    sessions.delete(sess.uid);
    if (sess.transcript) {
      lastTranscripts.set(sess.serverId, {
        text: sess.transcript, serverName: sess.serverName,
        number: sess.number, at: Date.now(),
        maskValues: [sess.sudoPassword, ...(sess.maskValues ?? [])]
          .filter(Boolean),
        markerToken: sess.markerToken,
      });
    }
    if (activeSessionId === sess.uid) {
      // Promote only a tab on the same server; control keys must
      // never silently land on another server's shell.
      const rest = sessionsForServer(sess.serverId)
        .sort((a, b) => b.lastActivity - a.lastActivity);
      activeSessionId = rest[0]?.uid ?? null;
    }
    // Death keeps the slot (and keep-alive flag) for auto-reopen;
    // deliberate/idle/limit closes forget it.
    if (["shell_exit", "write_failed"].includes(reason)) {
      deadSessions.set(sess.number, {
        number: sess.number, uid: sess.uid, serverId: sess.serverId,
        serverName: sess.serverName, cwd: sess.cwd,
        keepAlive: sess.keepAlive, chatId: sess.chatId,
        active: false, dead: true, diedAt: Date.now(),
      });
      pruneDeadSlots();
    } else {
      deadSessions.delete(sess.number);
    }
    await persistSessionMeta().catch(() => {});
    for (const key of ["idleTimer", "flushTimer", "burstTimer",
                       "sudoTimer", "readyTimer"]) {
      if (sess[key]) clearTimeout(sess[key]);
      sess[key] = null;
    }
    if (reason === "shell_exit" && sess.readerPromises) {
      sess.acceptOutput = true;
      await Promise.race([
        Promise.allSettled(sess.readerPromises),
        new Promise((r) => setTimeout(r, 1000)),
      ]).catch(() => {});
      sess.acceptOutput = false;
    }
    try { await sess.closeTransport(); } catch { /* already closed */ }
    if (notify) {
      // Ended/idle/death is a short line under the output card
      // (or the file caption), never a separate notice message.
      const key = {
        closed: "session_closed",
        idle: "session_idle_closed",
        shell_exit: "session_shell_exited",
        limit: "session_limit_closed",
        write_failed: "session_write_failed",
      }[reason] ?? "session_closed";
      sess.notice = T(key);
      sess.dirty = true;
    }
    await flushSession(sess).catch(() => {});
  }

  function writeSession(sess, data) {
    if (!sess || sess.closing) return Promise.resolve(false);
    touchSession(sess, { input: true });
    // Ordered per session: concurrent typed/control updates cannot
    // reach the PTY out of order.
    sess.writeChain = sess.writeChain.then(async () => {
      if (sess.closing) return false;
      try {
        await sess.channel.write(data);
        return true;
      } catch {
        await closeSession(sess, "write_failed");
        return false;
      }
    }).catch(() => false);
    return sess.writeChain;
  }

  async function openSession(chatId, server, {
    forceNew = false, slot = null, keepAlive = false,
    restoreCwd = null, reopened = false,
  } = {}) {
    await loadSessionMeta();
    if (!forceNew) {
      const active = activeSession();
      const existing = (active?.serverId === server.id ? active : null) ??
        sessionsForServer(server.id)
          .sort((a, b) => b.lastActivity - a.lastActivity)[0];
      if (existing) {
        activeSessionId = existing.uid;
        await store.setState({ step: "ready", serverId: server.id });
        await persistSessionMeta().catch(() => {});
        existing.dirty = true;
        await flushSession(existing);
        return existing;
      }
    }
    if (sessions.size >= sessionMax) {
      await editOrSend(chatId, null, T("session_cap", sessionMax), null);
      return null;
    }
    const cred = await getCred(chatId, server);
    if (!cred) return null;
    const number = allocSessionNumber(slot);
    // Permanent waiting card; the first command's output edits
    // this same message instead of orphaning it.
    const reporter = progressReporter(chatId,
      T("session_opening", esc(server.name)));
    await reporter.start();
    let handle;
    try {
      if (typeof ssh.openSession !== "function") {
        throw new Error("live session unsupported");
      }
      handle = await ssh.openSession(cred, {
        ...kiOpts(chatId, server, cred),
        expectedFingerprint: server.host_fingerprint,
        cwd: restoreCwd?.startsWith("/") ? restoreCwd : (server.cwd ?? ""),
      });
    } catch (err) {
      if ((err instanceof HostKeyChanged || err?.name === "HostKeyChanged") &&
          err.hop === "jump") {
        await reporter.final(
          T("jump_hostkey_changed", esc(cred.jump?.name ?? "")),
          null, { card: false });
        return null;
      }
      if (err instanceof HostKeyChanged || err?.name === "HostKeyChanged") {
        await store.setState({
          step: "hostkey_confirm",
          serverId: server.id,
          fingerprint: err.fingerprint,
          command_enc: await encryptJson(
            { kind: "session", slot: number, keepAlive, forceNew },
            credKey, "hostkey"),
          ts: Date.now(),
        });
        const html = [
          `<b>${T("hostkey_title")}</b>`,
          T("hostkey_changed", esc(server.name)),
          T("hostkey_old"),
          `<pre>${esc(server.host_fingerprint ?? "")}</pre>`,
          T("hostkey_new"),
          `<pre>${esc(err.fingerprint ?? "")}</pre>`,
          T("hostkey_hint"),
        ].join("\n");
        await reporter.final(html, [[
          { text: T("btn_confirm_continue"), callback_data: callbackData("hkok", server.id) },
          { text: T("btn_cancel"), callback_data: callbackData("srv", server.id) },
        ]], { card: true });
        return null;
      }
      if (err?.name === "ConnectionError" || err?.name === "TimeoutError") {
        await store.setServerStatus(server.id, false, Date.now()).catch(() => {});
      }
      const html = [
        T("session_failed", esc(server.name)),
        esc(sshErrorText(err)),
      ].join("\n");
      await reporter.final(html, null, { card: false });
      return null;
    }
    await maybePin(server, cred, handle);
    const progressId = await reporter.settle();
    const tokenBytes = crypto.getRandomValues(new Uint8Array(16));
    const sess = {
      uid: newId(),
      number,
      chatId,
      serverId: server.id,
      serverName: server.name,
      username: server.username,
      jobs: 0,
      gitShown: undefined,
      gitFetching: false,
      cwd: restoreCwd || server.cwd || "~",
      channel: handle.channel,
      closeTransport: handle.close,
      buffer: "",
      heldText: "",
      totalChars: 0,
      dirty: false,
      burstActive: false,
      outputMessageId: progressId,
      placeholder: Boolean(progressId),
      notice: reopened ? T("session_reopened") : null,
      flushChain: Promise.resolve(),
      flushTimer: null,
      burstTimer: null,
      idleTimer: null,
      sudoTimer: null,
      sudoPassword: cred.sudoPassword || null,
      sudoPending: false,
      sudoFed: false,
      maskTail: "",
      ready: false,
      readyTimer: null,
      resolveReady: null,
      readyPromise: null,
      writeChain: Promise.resolve(),
      inputChain: Promise.resolve(),
      lastFileAt: 0,
      lastInputAt: Date.now(),
      closing: false,
      closeReason: null,
      keepAlive: Boolean(keepAlive),
      pending: null,
      atPrompt: true,
      lastExit: null,
      echoCommand: null,
      markerToken: [...tokenBytes]
        .map((b) => b.toString(16).padStart(2, "0")).join(""),
      markerKnown: false,
      markerSeen: null,
      transcript: "",
      maskValues: [],
      ctrlCAt: null,
      createdAt: Date.now(),
      lastActivity: Date.now(),
    };
    sess.readyPromise = new Promise((r) => { sess.resolveReady = r; });
    sessions.set(sess.uid, sess);
    deadSessions.delete(number);
    activeSessionId = sess.uid;
    await store.setState({ step: "ready", serverId: server.id });
    await store.setServerStatus(server.id, true, Date.now()).catch(() => {});
    server.last_status = 1;
    server.last_checked_at = Date.now();
    await persistSessionMeta().catch(() => {});
    sess.readerPromises = [
      readSessionStream(sess, handle.channel.stdout).catch(() => {}),
      readSessionStream(sess, handle.channel.stderr).catch(() => {}),
    ];
    Promise.resolve(handle.channel.exit)
      .then(() => {
        if (!sess.closing) closeSession(sess, "shell_exit").catch(() => {});
      })
      .catch(() => {
        if (!sess.closing) closeSession(sess, "shell_exit").catch(() => {});
      });
    // Per-server env vars + startup commands run once the shell
    // handshake is ready (never typed as a sudo password attempt).
    // Env values are masked in output/transcript; startup commands
    // stay visible in the output, as the owner asked.
    const [envVars, startupCommands] = await Promise.all([
      loadEnvVars(server), loadStartup(server),
    ]);
    sess.maskValues = envVars.map((v) => v.value).filter(Boolean);
    // Typed input (including a mux attach) waits for these writes
    // to be queued: without this, a command sent the moment the
    // handshake finished could be written between the env line
    // and the startup commands, so startup commands would land
    // inside whatever it opened (e.g. inside tmux) (round 11).
    // This only waits for the writes, not their execution.
    sess.startupPromise = Promise.resolve();
    if (envVars.length || startupCommands.length) {
      sess.startupPromise = sess.readyPromise.then(async () => {
        if (sess.closing) return;
        const prefix = envPrefix(envVars);
        if (prefix) await writeSession(sess, ` ${prefix.replace(/; $/, "")}\n`);
        for (const command of startupCommands) {
          if (sess.closing) return;
          await writeSession(sess, command + "\n");
        }
      }).catch(() => {});
    }
    touchSession(sess);
    sess.dirty = true;
    await flushSession(sess);
    if (sess.sudoPassword) {
      sess.sudoPending = true;
      sess.sudoTimer = setTimeout(() => {
        if (!sess.sudoPending) return;
        sess.sudoPending = false;
        writeSession(sess, markerSetupCommand(sess)).catch(() => {});
      }, 15000);
      sess.sudoTimer.unref?.();
      // Typed input waits for the handshake; this only unblocks it
      // if sudo/marker never completes (non-bash shell).
      sess.readyTimer = setTimeout(() => markSessionReady(sess), 20000);
      sess.readyTimer.unref?.();
      await writeSession(sess, "sudo -s\n");
    } else {
      sess.readyTimer = setTimeout(
        () => markSessionReady(sess), sessionReadyMs);
      sess.readyTimer.unref?.();
      await writeSession(sess, markerSetupCommand(sess));
    }
    return sess;
  }

  // Reuse the newest session for this server, reopen a dead slot
  // (same number + keep-alive flag), or open a fresh one.
  async function ensureSession(chatId, server) {
    await loadSessionMeta();
    const active = activeSession();
    const existing = (active?.serverId === server.id ? active : null) ??
      sessionsForServer(server.id)
        .sort((a, b) => b.lastActivity - a.lastActivity)[0];
    if (existing) {
      activeSessionId = existing.uid;
      await persistSessionMeta().catch(() => {});
      return existing;
    }
    const dead = [...deadSessions.values()]
      .filter((m) => m.serverId === server.id)
      .sort((a, b) => (b.active - a.active) ||
        (b.diedAt || 0) - (a.diedAt || 0))[0];
    if (dead) {
      return openSession(chatId, server, {
        forceNew: true, slot: dead.number,
        keepAlive: dead.keepAlive, restoreCwd: dead.cwd, reopened: true,
      });
    }
    return openSession(chatId, server, { forceNew: true });
  }

  async function askDangerConfirm(chatId, server, command, extra = {}) {
    const nonce = newId();
    const dangerState = {
      step: "danger_confirm",
      serverId: server.id,
      nonce,
      command_enc: await encryptJson(
        { command, labelKey: "command", ...extra }, credKey, "danger"),
      ts: Date.now(),
    };
    await store.setState(dangerState);
    // Masked like the runOnServer danger card: no second
    // persistent copy of a credential in chat.
    let shown = maskSecrets(command);
    if (shown.length > 3000) {
      await tg.sendDocument(
        chatId, "dangerous-command.txt",
        new TextEncoder().encode(shown),
        T("danger_file_caption", esc(server.name)),
      );
      shown = shown.slice(0, 3000) + "\n" + T("danger_truncated");
    }
    const html = [
      `<b>${T("danger_title")}</b>`,
      extra.multiNames
        ? T("multi_danger_body", extra.multiNames.length)
        : T("danger_body", esc(server.name)),
      ...(extra.multiNames
        ? [extra.multiNames.map((n) => esc(n)).join("، ")] : []),
      ...(extra.note ? [esc(extra.note)] : []),
      ...(extra.sessionNumber
        ? [`${esc(T("session_number", extra.sessionNumber))} · ` +
           `<code>${esc(extra.cwd ?? "")}</code>`]
        : []),
      bashPre(shown),
      T("danger_hint"),
    ].join("\n");
    const kb = [[
      { text: T("btn_run_anyway"), callback_data: callbackData("dangerok", nonce) },
      { text: T("btn_no_cancel"), callback_data: callbackData("dangercancel", nonce) },
    ]];
    if (extra.reuseMessageId) {
      // The session waiting placeholder becomes the confirm card,
      // then the output card: one permanent message in all.
      return editOrSend(chatId, extra.reuseMessageId, html, kb);
    }
    if (extra.route === "session") {
      // The tracked menu/summary card must not be overwritten:
      // the confirm is its own card and the output edits it.
      const sent = await tg.sendRich(chatId, html, kb, rtlOpts());
      if (sent?.message_id) {
        // Remember the card so typing instead of tapping can
        // delete it rather than leaving dead buttons behind.
        dangerState.confirmMessageId = sent.message_id;
        await store.setState(dangerState).catch(() => {});
      }
      return sent?.message_id ?? null;
    }
    return editOrSend(chatId, await trackedCard(chatId), html, kb);
  }

  // Only a bare REPL/shell form counts as interactive: a script,
  // -c/-e argument or remote command means typed lines queue in
  // the PTY and run at the shell afterwards, so they keep the
  // dangerous check.
  function isInteractiveCommand(command) {
    const tokens = command.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) return false;
    const prog = tokens[0].split("/").pop();
    const args = tokens.slice(1);
    const hasFlag = (...flags) => args.some((a) =>
      flags.includes(a) || flags.some((f) =>
        f.length === 2 && a.startsWith(f) && a.length > 2));
    switch (prog) {
      case "python": case "python3": case "node": case "irb":
        return args.every((a) => a === "-i" || a === "--interactive");
      case "ruby": case "php":
        return args.length === 1 && (args[0] === "-a" || args[0] === "-i");
      case "mysql": case "psql": case "redis-cli": case "mongo":
        return !hasFlag("-e", "-c", "--execute", "--eval");
      case "sqlite3":
        return args.length <= 1;
      case "su":
        return !hasFlag("-c");
      case "sudo":
        return args.length === 1 && ["-s", "-i"].includes(args[0]) ||
          (args.length === 1 && ["bash", "sh", "zsh"].includes(args[0]));
      case "ssh": {
        const positional = args.filter((a) => !a.startsWith("-"));
        return positional.length === 1;
      }
      case "top": case "htop":
        return !hasFlag("-b");
      case "vim": case "vi": case "nano": case "emacs":
      case "less": case "more": case "man":
      case "ftp": case "sftp": case "telnet": case "nc":
        return true;
      default:
        return false;
    }
  }

  function dangerousTyped(text) {
    // Every line counts: in a multi-line message, lines after the
    // first can reach the shell even inside an interactive program
    // (exit() then rm ...), so they are always checked.
    return text.split("\n").some((line) => isDangerousCommand(line));
  }

  // Sends one typed line to a session. At a shell prompt a
  // dangerous line asks «مطمئنی؟» first and is recorded as the last
  // command (so /pin and /repeat work); inside an interactive
  // program a single line is plain input with no confirmation.
  function sendTypedToSession(chatId, sess, text, opts = {}) {
    if (!sess || sess.closing) return Promise.resolve(false);
    // Serialized per session so pending/buffer state and PTY order
    // match message order even under concurrent updates.
    sess.inputChain = sess.inputChain.then(() =>
      sendTypedInner(chatId, sess, text, opts)).catch(() => false);
    return sess.inputChain;
  }

  async function sendTypedInner(chatId, sess, text,
      { confirmed = false, reuseMessageId = null } = {}) {
    if (!sess || sess.closing) return false;
    const multiLine = text.includes("\n");
    const interactive = !multiLine && sess.pending && !sess.atPrompt &&
      isInteractiveCommand(sess.pending.command);
    const atShell = !sess.pending || sess.atPrompt || !interactive;
    if (!confirmed && (atShell || multiLine) && dangerousTyped(text)) {
      const server = await store.getServer(sess.serverId);
      if (!server) {
        // Fail closed: never write a dangerous line unchecked.
        await tg.sendRich(chatId, T("server_gone"), null, rtlOpts())
          .catch(() => {});
        return true;
      }
      const reuseMessageId = sess.placeholder
        ? sess.outputMessageId : null;
      await askDangerConfirm(chatId, server, text, {
        route: "session", sessionUid: sess.uid,
        sessionNumber: sess.number, cwd: sess.cwd, reuseMessageId,
      });
      if (reuseMessageId) {
        // The placeholder is the confirm card now; the confirmed
        // command's output edits that same card.
        sess.placeholder = false;
        sess.outputMessageId = null;
      }
      return true;
    }
    // Wait for the marker/sudo handshake so the first command is
    // not consumed as a sudo password or completed by the setup
    // marker. Bounded by the ready fallback timer.
    if (!sess.ready) await sess.readyPromise;
    if (sess.startupPromise) await sess.startupPromise;
    if (sess.closing) return false;
    if (atShell) {
      sess.pending = { command: text, startedAt: Date.now() };
      sess.atPrompt = false;
      sess.lastExit = null;
      sess.echoCommand = text;
      sess.buffer = "";
      // Reuse the waiting placeholder (or the danger-confirm card)
      // as this command's output card; a previous output card is
      // never overwritten.
      sess.outputMessageId = reuseMessageId ??
        (sess.placeholder ? sess.outputMessageId : null);
      sess.placeholder = false;
      sess.burstActive = false;
      store.setLastCommand(
        sess.serverId,
        await encryptJson({ command: text }, credKey, `last:${sess.serverId}`),
      ).catch(() => {});
      recordHistory(sess.serverId, text).catch(() => {});
    } else if (/^(exit|quit|logout)(\(\))?$/.test(text.trim())) {
      // Leaving the interactive program: the next line is a shell
      // command again even before the prompt chunk is processed.
      sess.atPrompt = true;
    }
    noteSessionInput(sess, text, atShell);
    return writeSession(sess, text + "\n");
  }

  async function showSessions(chatId, messageId = null) {
    await loadSessionMeta();
    const list = openSessions();
    const lines = [`<b>${T("sessions_title")}</b>`];
    if (list.length === 0) lines.push(T("sessions_empty"));
    const rows = [];
    for (const sess of list) {
      lines.push("");
      lines.push(`<b>${esc(sessionLabel(sess))}</b>` +
        (sess.uid === activeSessionId ? ` · ${esc(T("session_active"))}` : ""));
      // 20 open sessions with a table each overflow one message;
      // compact lines keep every pick/close button (round 15).
      if (list.length > 6) {
        rows.push([
          { text: T("btn_session_pick", sess.number),
            callback_data: callbackData("sesspick", sess.uid) },
          { text: T("btn_session_close", sess.number),
            callback_data: callbackData("sessclose", sess.uid) },
        ]);
        continue;
      }
      lines.push(tableHtml([
        [T("dash_address"), `<code>${esc(sess.cwd)}</code>`],
        [T("session_idle_for", relTime(sess.lastActivity)),
          esc(sess.keepAlive
            ? T("session_keepalive_on") : T("session_keepalive_off"))],
      ]));
      rows.push([
        { text: T("btn_session_pick", sess.number),
          callback_data: callbackData("sesspick", sess.uid) },
        { text: T("btn_session_close", sess.number),
          callback_data: callbackData("sessclose", sess.uid) },
      ]);
    }
    await editOrSend(chatId, messageId, lines.join("\n"),
      rows.length ? rows : null);
  }


  /**
   * Runs one command with the one-message UX: a progress message
   * (new, or the tapped message) edits itself into the output card.
   * Returns the raw result, or null when it already reported.
   */
  async function runOnServer(chatId, server, command, {
    labelKey = "command",
    editMessageId = null,
    recordLast = true,
    checkDanger = true,
    cwd = undefined,
    quiet = false,
    recordCwd = true,
    showCommand = false,
    quickKind = null,
    envInject = null,
    renderResult = null,
    maskValues = [],
  } = {}) {
    // Exact known values (snippet variables) never echo back on
    // the danger card or the command card, on top of the
    // pattern masking.
    const maskExact = (text) => maskExactValues(text, maskValues);
    if (checkDanger && isDangerousCommand(command)) {
      const nonce = newId();
      await store.setState({
        step: "danger_confirm",
        serverId: server.id,
        nonce,
        command_enc: await encryptJson(
          { command, labelKey, recordLast, maskValues }, credKey, "danger"),
        ts: Date.now(),
      });
      // The card (and the long-command file) shows the command
      // with secret-shaped values masked: the owner typed it, so
      // masking loses no decision information, and the card must
      // not become a second persistent copy of a credential.
      let shown = maskExact(command);
      if (shown.length > 3000) {
        // Never ask confirmation for a command the owner cannot
        // fully see: the whole command goes as a file first.
        await tg.sendDocument(
          chatId, "dangerous-command.txt",
          new TextEncoder().encode(shown),
          T("danger_file_caption", esc(server.name)),
        );
        shown = shown.slice(0, 3000) + "\n" + T("danger_truncated");
      }
      const html = [
        `<b>${T("danger_title")}</b>`,
        T("danger_body", esc(server.name)),
        bashPre(shown),
        T("danger_hint"),
      ].join("\n");
      await editOrSend(chatId, editMessageId, html, [[
        { text: T("btn_run_anyway"), callback_data: callbackData("dangerok", nonce) },
        { text: T("btn_no_cancel"), callback_data: callbackData("dangercancel", nonce) },
      ]]);
      return null;
    }

    const cred = await getCred(chatId, server);
    if (!cred) return null;

    const title = T(labelKey);
    // One waiting card; it edits itself into the output card.
    const reporter = quiet ? null : progressReporter(chatId,
      T("running", esc(title), esc(server.name)), editMessageId);
    if (reporter) await reporter.start();
    const started = Date.now();
    // Git probe rides this same connection, only on a cache miss
    // for the starting cwd and never for internal quiet calls.
    const wantGit = !quiet && settings.git &&
      !cachedGit(server.id, cwd ?? server.cwd ?? "");
    // Env vars ride one-shot owner commands (recordLast ones:
    // typed one-shot, pins, repeat, snippets, history rerun) as a
    // quoted export prefix. Internal scripts (quick/files/security)
    // never get them. The danger check above saw the bare command.
    let execText = command;
    let envValues = [];
    if (envInject ?? recordLast) {
      const vars = await loadEnvVars(server);
      envValues = vars.map((v) => v.value).filter(Boolean);
      const prefix = envPrefix(vars);
      if (prefix) execText = prefix + command;
    }
    let result;
    try {
      result = await ssh.execCommand(cred, execText, {
        ...kiOpts(chatId, server, cred),
        expectedFingerprint: server.host_fingerprint,
        cwd: cwd ?? server.cwd ?? "",
        wantGit,
      });
    } catch (err) {
      const ms = Date.now() - started;
      if ((err instanceof HostKeyChanged || err?.name === "HostKeyChanged") &&
          err.hop === "jump") {
        await store.setState({ step: "ready", serverId: server.id });
        if (!quiet) {
          await reporter.final(
            T("jump_hostkey_changed", esc(cred.jump?.name ?? "")),
            null, { card: false });
        }
        return null;
      }
      if (err instanceof HostKeyChanged || err?.name === "HostKeyChanged") {
        await store.setState({
          step: "hostkey_confirm",
          serverId: server.id,
          fingerprint: err.fingerprint,
          // recordLast/maskValues ride along: a snippet-variable
          // run confirmed after a host-key change must keep its
          // no-record/masking contract, not land the substituted
          // command (with the value) in history/last (round 10).
          command_enc: await encryptJson(
            { command, labelKey, recordLast, maskValues },
            credKey, "hostkey"),
          ts: Date.now(),
        });
        const html = [
          `<b>${T("hostkey_title")}</b>`,
          T("hostkey_changed", esc(server.name)),
          T("hostkey_old"),
          `<pre>${esc(server.host_fingerprint ?? "")}</pre>`,
          T("hostkey_new"),
          `<pre>${esc(err.fingerprint ?? "")}</pre>`,
          T("hostkey_hint"),
        ].join("\n");
        const hostkeyKb = [[
          { text: T("btn_confirm_continue"), callback_data: callbackData("hkok", server.id) },
          { text: T("btn_cancel"), callback_data: callbackData("srv", server.id) },
        ]];
        if (reporter) {
          await reporter.final(html, hostkeyKb, { card: true });
        } else {
          await editOrSend(chatId, editMessageId, html, hostkeyKb);
        }
        return null;
      }
      if (err?.name === "ConnectionError" || err?.name === "TimeoutError") {
        await store.setServerStatus(server.id, false, Date.now()).catch(() => {});
      }
      if (!quiet) {
        const html = [
          T("run_failed", esc(title), esc(server.name)),
          outputHeader(server),
          err.hop === "jump"
            ? T("jump_failed", esc(cred.jump?.name ?? ""))
            : esc(sshErrorText(err)),
          T("attempt_duration", durationText(ms)),
        ].join("\n");
        await reporter.final(html, null, { card: false });
      }
      return null;
    }
    const ms = Date.now() - started;
    await maybePin(server, cred, result);
    if (recordLast) {
      await store.setLastCommand(
        server.id,
        await encryptJson({ command }, credKey, `last:${server.id}`),
      ).catch(() => {});
      await recordHistory(server.id, command).catch(() => {});
    }
    await store.setServerStatus(server.id, true, Date.now()).catch(() => {});
    server.last_status = 1;
    server.last_checked_at = Date.now();
    if (recordCwd && result.cwd && result.cwd !== server.cwd) {
      server.cwd = result.cwd;
      await store.updateServerCwd(server.id, result.cwd).catch(() => {});
    }
    if (quiet) return result;

    // Known secret values (snippet variables, injected env) are
    // masked in the output itself too: `echo {{x}}` or `env`
    // must not echo the value back into chat history.
    const outMask = [...maskValues, ...envValues];
    const stdout = maskedOutput(result.stdout, outMask, MAX_OUTPUT_CHARS);
    const stderr = maskedOutput(result.stderr, outMask, MAX_OUTPUT_CHARS);
    const parts = [];
    if (stdout) parts.push(stdout);
    if (stderr) parts.push(`${T("stderr_label")}\n${stderr}`);
    let body = parts.join("\n");
    let truncated = false;
    if (body.length > MAX_OUTPUT_CHARS) {
      body = body.slice(0, MAX_OUTPUT_CHARS);
      truncated = true;
    }
    // Personalised card (/settings): header on top, output, the
    // optional separator, then the ASCII status line — which
    // silent-success hides entirely on a fast success. Output
    // cards stay button-free; fixed commands replace buttons.
    const resultCwd = result.cwd || server.cwd;
    let git = null;
    if (settings.git) {
      if (wantGit) {
        git = cleanGitInfo(result.git);
        rememberGit(server.id, resultCwd, git);
      } else {
        git = cachedGit(server.id, resultCwd)?.git ?? null;
      }
    }
    const header = outputHeader(server, git, resultCwd);
    const headerPlain = outputHeaderText(server, git, resultCwd);
    const meta = exitHtml(result.code, ms);
    const sep = separatorHtml();
    const tail = [...(sep ? [sep] : []), ...(meta ? [meta] : [])];

    if (renderResult) {
      const html = renderResult(result);
      if (html) {
        await reporter.final(html, null, { card: false });
        return result;
      }
    }
    // Quick actions render as a labelled table when the structured
    // output parses; anything else falls through to raw output.
    if (quickKind && result.code === 0) {
      const table = quickTableHtml(quickKind, result.stdout);
      if (table) {
        const html = [
          header, table,
          ...(stderr ? [`${T("stderr_label")}\n${bashPre(stderr)}`] : []),
          ...tail,
        ].join("\n");
        await reporter.final(html, null, { card: false });
        return result;
      }
    }

    if (body.length > LONG_OUTPUT_CHARS) {
      const slug = server.name.replace(/[^a-zA-Z0-9_-]+/g, "-").replace(/^-+|-+$/g, "") || "server";
      const stamp = new Date().toISOString().slice(0, 19).replaceAll(":", "").replace("T", "-");
      const filename = `output-${slug}-${stamp}.txt`;
      const fileText = body + (truncated ? `\n${T("output_truncated_note")}\n` : "");
      const captionLine = exitText(result.code, ms);
      const sent = await tg.sendDocument(
        chatId, filename, new TextEncoder().encode(fileText),
        T("output_file_caption_short", esc(title), esc(server.name)) +
          (captionLine ? `\n${captionLine}` : ""),
      );
      if (sent) {
        // Long output is the file only (its caption carries the
        // info); the waiting/confirm card is deleted.
        const claimId = await reporter.settle();
        if (claimId) {
          try { await tg.deleteMessage(chatId, claimId); } catch { /* gone */ }
        }
        return result;
      }
      const html = [
        header,
        T("output_file_failed"),
        ...tail,
      ].join("\n");
      await reporter.final(html, null, { card: false });
      return result;
    }

    const html = [
      ...(showCommand
        ? [bashPre(maskExactValues(command.slice(0, 500), outMask))] : []),
      ...framedOutput(headerPlain, body || T("no_output")),
      ...tail,
    ].join("\n");
    await reporter.final(html, null, { card: false });
    return result;
  }

  // ------------------------------------------------------------ favorites

  async function decryptCommand(enc, aad) {
    return (await decryptJson(enc, credKey, aad))?.command ?? null;
  }

  async function showFavorites(chatId, messageId, server, note = "") {
    const favs = await store.listFavorites(server.id);
    const envValues = (await loadEnvVars(server))
      .map((v) => v.value).filter(Boolean);
    const lines = [`<b>${T("favs_title", esc(server.name))}</b>`];
    if (note) lines.push(esc(note));
    const rows = [];
    if (favs.length === 0) {
      lines.push(T("favs_empty"));
      lines.push(T("favs_empty_hint"));
    } else {
      for (const fav of favs) {
        const command = await decryptCommand(fav.command_enc, `fav:${fav.id}`);
        const label = sanitizeText(
          maskExactValues(command ?? T("fav_unreadable"), envValues), 42);
        rows.push([
          { text: `▶ ${label}`, callback_data: callbackData("fav", fav.id) },
          { text: T("btn_delete"), callback_data: callbackData("favdel", fav.id) },
        ]);
      }
    }
    rows.push([
      { text: T("btn_fav_add"), callback_data: callbackData("favnew", server.id) },
      { text: T("btn_back_server"), callback_data: callbackData("srv", server.id) },
    ]);
    await editOrSend(chatId, messageId, lines.join("\n"), rows);
  }

  async function addFavorite(chatId, messageId, server, command) {
    const clean = String(command ?? "").trim();
    if (!clean || clean.length > 4000) {
      await showFavorites(chatId, messageId, server,
        T("fav_bad_length"));
      return;
    }
    const favs = await store.listFavorites(server.id);
    if (favs.length >= MAX_FAVORITES) {
      await showFavorites(chatId, messageId, server,
        T("favs_full"));
      return;
    }
    for (const fav of favs) {
      if (await decryptCommand(fav.command_enc, `fav:${fav.id}`) === clean) {
        await showFavorites(chatId, messageId, server, T("fav_duplicate"));
        return;
      }
    }
    const id = newId();
    await store.addFavorite({
      id,
      server_id: server.id,
      command_enc: await encryptJson({ command: clean }, credKey, `fav:${id}`),
      created_at: Date.now(),
    });
    await showFavorites(chatId, messageId, server, T("fav_added"));
  }

  // ------------------------------------------------------------ file browser

  function joinPath(dir, name) {
    return dir === "/" ? `/${name}` : `${dir.replace(/\/$/, "")}/${name}`;
  }

  function parentPath(dir) {
    if (!dir || dir === "/") return "/";
    const trimmed = dir.replace(/\/+$/, "");
    const idx = trimmed.lastIndexOf("/");
    return idx <= 0 ? "/" : trimmed.slice(0, idx);
  }

  function validEntryName(name) {
    return typeof name === "string" && name.length > 0 && name.length <= 255 &&
      !name.includes("/") && !name.includes("\0") && name !== "." && name !== "..";
  }

  function listScript(path) {
    // Names travel base64-encoded so spaces, quotes and newlines in
    // filenames cannot break parsing or inject anything. Every path
    // we interpolate is shell-quoted; names themselves are only ever
    // shell variables on the server, never interpolated by us.
    return [
      `cd -- ${shellQuote(path)} || exit 126`,
      "{",
      "for f in .[!.]* ..?* *; do",
      '  [ -e "$f" ] || [ -L "$f" ] || continue',
      '  if [ -d "$f" ]; then t=d; elif [ -f "$f" ]; then t=f; elif [ -L "$f" ]; then t=l; else t=o; fi',
      '  s=0; if [ -f "$f" ]; then s=$(wc -c < "$f" 2>/dev/null || echo 0); fi',
      "  b=$(printf %s \"$f\" | base64 2>/dev/null | tr -d '\\n')",
      "  printf '%s %s %s\\n' \"$t\" \"$s\" \"$b\"",
      "done",
      "} | head -n 501",
    ].join("\n");
  }

  function parseListing(stdout) {
    const entries = [];
    for (const line of String(stdout ?? "").split("\n")) {
      const m = line.match(/^([dflo]) (\d+) ([A-Za-z0-9+/=]+)$/);
      if (!m) continue;
      let name;
      try {
        const bin = atob(m[3]);
        name = new TextDecoder("utf-8", { fatal: true }).decode(
          Uint8Array.from(bin, (c) => c.charCodeAt(0)));
      } catch { continue; }
      if (!validEntryName(name)) continue;
      entries.push({ name, type: m[1], size: Number(m[2]) });
      if (entries.length >= 500) break;
    }
    entries.sort((a, b) =>
      (a.type === "d" ? 0 : 1) - (b.type === "d" ? 0 : 1) ||
      a.name.localeCompare(b.name));
    return entries;
  }

  function sizeText(bytes) {
    if (bytes < 1024) return T("size_b", bytes);
    if (bytes < 1024 * 1024) return T("size_kb", (bytes / 1024).toFixed(1));
    return T("size_mb", (bytes / 1024 / 1024).toFixed(1));
  }

  async function renderFiles(chatId, messageId, server, browse) {
    const { path, entries } = browse;
    const pages = Math.max(1, Math.ceil(entries.length / FILES_PER_PAGE));
    const page = Math.min(browse.page ?? 0, pages - 1);
    browse.page = page;
    browse.gen = newId();
    await store.setState({
      step: "ready", serverId: server.id,
      browse_enc: await encryptJson(browse, credKey, "browse"),
    });
    const lines = [
      `<b>${T("files_title", esc(server.name))}</b>`,
      `<code>${esc(path)}</code>`,
    ];
    if (entries.length === 0) lines.push(T("files_empty"));
    if (browse.truncated) lines.push(T("files_truncated"));
    if (pages > 1) lines.push(T("files_page", page + 1, pages));
    const rows = [];
    const start = page * FILES_PER_PAGE;
    entries.slice(start, start + FILES_PER_PAGE).forEach((entry, i) => {
      const icon = entry.type === "d" ? "📁" : "📄";
      rows.push([{
        text: `${icon} ${sanitizeText(entry.name, 42)}`,
        callback_data: callbackData("fgo", start + i, browse.gen),
      }]);
    });
    const nav = [];
    if (path !== "/") {
      nav.push({ text: T("btn_parent_dir"), callback_data: callbackData("fup") });
    }
    nav.push({ text: T("btn_refresh"), callback_data: callbackData("fback") });
    if (page > 0) nav.push({ text: T("btn_prev_page"), callback_data: callbackData("fpage", page - 1, browse.gen) });
    if (page < pages - 1) nav.push({ text: T("btn_next_page"), callback_data: callbackData("fpage", page + 1, browse.gen) });
    rows.push(nav);
    rows.push([{ text: T("btn_back_server"), callback_data: callbackData("srv", server.id) }]);
    await editOrSend(chatId, messageId, lines.join("\n"), rows);
  }

  async function showFiles(chatId, messageId, server, path) {
    const reporter = progressReporter(chatId,
      T("files_reading", esc(server.name)), messageId);
    await reporter.start();
    const result = await runOnServer(chatId, server, listScript(path), {
      labelKey: "files_label",
      recordLast: false,
      checkDanger: false,
      cwd: "",
      quiet: true,
      recordCwd: false,
    });
    if (!result || result.code !== 0) {
      const html = [
        T("files_failed", esc(server.name)),
        T("files_failed_hint"),
        T("files_wanted_dir"),
        `<pre>${esc(path)}</pre>`,
      ].join("\n");
      await reporter.final(html, [[
        { text: T("btn_back_server"), callback_data: callbackData("srv", server.id) },
      ]], { card: true });
      return;
    }
    const absPath = result.cwd && result.cwd.startsWith("/") ? result.cwd : path;
    const entries = parseListing(result.stdout);
    await renderFiles(chatId, await reporter.settle(), server, {
      path: absPath, entries, page: 0, truncated: entries.length >= 500,
    });
  }

  async function showFilePage(chatId, messageId, server, browse, index) {
    const entry = browse.entries[index];
    if (!entry) return;
    const full = joinPath(browse.path, entry.name);
    const html = [
      `<b>${T("file_title", esc(server.name))}</b>`,
      T("file_path"),
      `<pre>${esc(full)}</pre>`,
      T("file_size", sizeText(entry.size)),
      entry.type !== "f"
        ? T("file_not_regular")
        : entry.size > MAX_DOWNLOAD_BYTES
          ? T("file_too_big", sizeText(MAX_DOWNLOAD_BYTES))
          : T("file_download_or_view"),
    ].join("\n");
    const rows = [];
    if (entry.type === "f" && entry.size <= MAX_DOWNLOAD_BYTES) {
      rows.push([
        { text: T("btn_download"), callback_data: callbackData("fdl", index, browse.gen) },
        { text: T("btn_view_text"), callback_data: callbackData("fview", index, browse.gen) },
      ]);
    }
    rows.push([{ text: T("btn_back_files"), callback_data: callbackData("fback") }]);
    await editOrSend(chatId, messageId, html, rows);
  }

  async function downloadEntry(chatId, messageId, server, browse, index) {
    const entry = browse.entries[index];
    if (!entry || !validEntryName(entry.name) || entry.type !== "f") return;
    // Same first-class download path as /download (32 MiB cap,
    // SFTP/binary channel, size shown before transfer).
    await downloadFlow(
      chatId, server, joinPath(browse.path, entry.name), messageId,
      { trustedPath: true });
  }

  async function viewEntry(chatId, messageId, server, browse, index) {
    const entry = browse.entries[index];
    if (!entry || !validEntryName(entry.name) || entry.type !== "f") return;
    const full = joinPath(browse.path, entry.name);
    const reporter = progressReporter(chatId,
      T("file_reading", esc(server.name)), messageId);
    await reporter.start();
    const result = await runOnServer(
      chatId, server,
      `test -f ${shellQuote(full)} && head -c 20000 -- ${shellQuote(full)}`,
      { labelKey: "view_label",
        recordLast: false, checkDanger: false, cwd: "", quiet: true,
        recordCwd: false },
    );
    const text = result?.stdout ?? "";
    const binary = /[\u0000-\u0008\u000e-\u001f]/.test(text);
    if (!result || result.code !== 0 || binary) {
      await reporter.final([
        T("view_failed", esc(server.name)),
        binary ? T("view_binary") : T("file_changed_hint"),
      ].join("\n"), [[
        { text: T("btn_back_files"), callback_data: callbackData("fback") },
      ]], { card: true });
      return;
    }
    const shown = text.slice(0, LONG_OUTPUT_CHARS);
    const html = [
      `<b>${T("view_title", esc(server.name))}</b>`,
      T("file_path"),
      `<pre>${esc(full)}</pre>`,
      `<pre>${esc(shown || T("file_empty"))}</pre>`,
      text.length > shown.length || entry.size > 20000
        ? T("view_partial")
        : T("view_full"),
    ].join("\n");
    await reporter.final(html, [[
      { text: T("btn_download"), callback_data: callbackData("fdl", index, browse.gen) },
      { text: T("btn_back_files"), callback_data: callbackData("fback") },
    ]], { card: true });
  }

  // ------------------------------------------------------------ add wizard

  // 7 steps, plus the optional jump-host step (8) when a direct
  // server already exists to jump through.
  let wizardTotal = 7;
  const wizardStep = (n) => T("wizard_step", n, wizardTotal);

  async function setSecret(state, patch) {
    const secrets = await decryptJson(state.secret_enc, credKey) ?? {};
    Object.assign(secrets, patch);
    state.secret_enc = await encryptJson(secrets, credKey);
  }

  async function askSudo(chatId, messageId, state) {
    state.step = "sudo_choice";
    await store.setState(state);
    await ask(
      chatId, messageId,
      T("ask_sudo"),
      [[
        { text: T("btn_sudo_yes"), callback_data: callbackData("sudoyes") },
        { text: T("btn_sudo_no"), callback_data: callbackData("sudono") },
      ], [{ text: T("btn_cancel"), callback_data: callbackData("cancel") }]],
      wizardStep(7),
    );
  }

  /** Optional jump-host step: only when a direct server exists to
   * jump through; skippable with the direct-connection button. */
  async function maybeAskJump(chatId, messageId, state) {
    const candidates = (await store.listServers())
      .filter((sv) => !sv.jump_server_id);
    if (!candidates.length) {
      await showSummary(chatId, messageId, state);
      return;
    }
    state.step = "jump_choice";
    await store.setState(state);
    await ask(chatId, messageId, T("ask_jump"), [
      [{ text: T("btn_jump_direct"),
         callback_data: callbackData("jumpnone") }],
      ...candidates.slice(0, 20).map((sv) => [{
        text: T("btn_jump_via", sv.name),
        callback_data: callbackData("jumppick", sv.id),
      }]),
      [{ text: T("btn_cancel"), callback_data: callbackData("cancel") }],
    ], wizardStep(8));
  }

  async function showSummary(chatId, messageId, state) {
    state.step = "summary";
    await store.setState(state);
    const d = state.draft;
    const authText = d.authType === "password"
      ? T("summary_auth_password") : T("summary_auth_key");
    const html = [
      `<b>${T("summary_title")}</b>`,
      tableHtml([
        [T("summary_name"), esc(d.name)],
        [T("summary_address"), `<code>${esc(d.host)}</code>`],
        [T("summary_port"), String(d.port)],
        [T("summary_user"), `<code>${esc(d.username)}</code>`],
        [T("summary_auth"), authText],
        [T("summary_run"), d.sudo ? T("summary_sudo") : T("summary_no_sudo")],
        ...(parseTags(d.tags).length
          ? [[T("dash_tags"), `<code>${esc(parseTags(d.tags).join("، "))}</code>`]] : []),
        ...(wizardTotal === 8
          ? [[T("summary_jump"),
              d.jumpName ? esc(d.jumpName) : T("summary_direct")]]
          : []),
      ]),
      T("summary_hint"),
    ].join("\n");
    await editOrSend(chatId, messageId ?? await trackedCard(chatId), html, [[
      { text: T("btn_test_save"), callback_data: callbackData("addok") },
      { text: T("btn_cancel"), callback_data: callbackData("cancel") },
    ]]);
  }

  async function finishAdd(chatId, state, messageId = null) {
    const secrets = await decryptJson(state.secret_enc, credKey) ?? {};
    const cred = {
      host: state.draft.host,
      port: state.draft.port,
      username: state.draft.username,
      authType: state.draft.authType,
      password: secrets.password,
      privateKey: secrets.privateKey,
      passphrase: secrets.passphrase,
      sudoPassword: secrets.sudoPassword,
    };
    if (state.draft.jumpServerId) {
      const jumpServer = await store.getServer(state.draft.jumpServerId);
      const jumpCred = jumpServer
        ? await decryptJson(jumpServer.cred_enc, credKey, jumpServer.id)
        : null;
      if (!jumpServer || !jumpCred || jumpServer.jump_server_id) {
        await store.setState(null);
        await showMenu(chatId, messageId, T("jump_missing"));
        return;
      }
      delete jumpCred.jump;
      cred.jump = {
        ...jumpCred, id: jumpServer.id, name: jumpServer.name,
        host_fingerprint: jumpServer.host_fingerprint,
      };
    }
    const reporter = progressReporter(chatId,
      T("testing_connection"), messageId);
    await reporter.start();
    let result;
    try {
      result = await ssh.testConnect(cred, {
        onKeyboardInteractive:
          onKeyboardInteractive(chatId, state.draft.name),
        onKeyboardInteractiveJump: cred.jump
          ? onKeyboardInteractive(chatId,
              T("ki_jump_label", cred.jump.name)) : undefined,
      });
    } catch (err) {
      await store.setState(null);
      const note = err.hop === "jump"
        ? (err.name === "HostKeyChanged"
            ? T("jump_hostkey_changed", cred.jump?.name ?? "")
            : T("jump_failed", cred.jump?.name ?? ""))
        : sshErrorText(err);
      await showMenu(chatId, await reporter.settle(), note);
      return;
    }
    const { jump: _jump, ...storedCred } = cred;
    const serverId = newId();
    const server = {
      id: serverId,
      name: state.draft.name,
      host: cred.host,
      port: cred.port,
      username: cred.username,
      cred_enc: await encryptJson(storedCred, credKey, serverId),
      host_fingerprint: result.fingerprint ?? null,
      cwd: "",
      last_command_enc: null,
      last_status: 1,
      last_checked_at: Date.now(),
      created_at: Date.now(),
      tags: serializeTags(state.draft.tags ?? []),
      jump_server_id: state.draft.jumpServerId ?? null,
    };
    await store.addServer(server);
    await store.setServerStatus(server.id, true, server.last_checked_at)
      .catch(() => {});
    await store.setState({ step: "ready", serverId: server.id });
    const html = [
      T("added_ok", esc(server.name)),
      T("fingerprint_saved"),
      `<pre>${esc(result.fingerprint ?? "")}</pre>`,
      T("fingerprint_warn"),
      dashboardHtml(server, "", state.draft.jumpName ?? ""),
    ].join("\n");
    await reporter.final(html, null, { card: true });
  }

  async function handleAddText(chatId, message, state) {
    const text = (message.text ?? "").trim();
    const step = state.step;
    const secretSteps = ["password", "key", "passphrase", "sudo_password"];
    if (secretSteps.includes(step)) {
      const deleted = await deleteUserMessage(chatId, message.message_id);
      if (!deleted) {
        await tg.sendRich(chatId, T("secret_not_deleted"), null, rtlOpts());
      }
    }
    switch (step) {
      case "name": {
        const { name: rawName, tags } = splitNameTags(text);
        const cleanName = sanitizeText(rawName, 40);
        if (!cleanName) {
          await ask(chatId, null, T("ask_name_short"),
            null, wizardStep(1));
          return;
        }
        state.draft.name = cleanName;
        state.draft.tags = tags;
        state.step = "host";
        await store.setState(state);
        await ask(chatId, null, T("ask_host"),
          null, wizardStep(2));
        return;
      }
      case "host": {
        const host = text.replace(/^\[(.*)\]$/, "$1");
        if (!isValidHost(host)) {
          await ask(chatId, null, T("ask_host_bad"),
            null, wizardStep(2));
          return;
        }
        state.draft.host = host;
        state.step = "port";
        await store.setState(state);
        await ask(chatId, null, T("ask_port"), [[
          { text: T("btn_default_port"), callback_data: callbackData("portdef") },
        ], [{ text: T("btn_cancel"), callback_data: callbackData("cancel") }]], wizardStep(3));
        return;
      }
      case "port": {
        const port = Number(text);
        if (!isValidPort(port)) {
          await ask(chatId, null, T("ask_port_bad"),
            null, wizardStep(3));
          return;
        }
        state.draft.port = port;
        state.step = "user";
        await store.setState(state);
        await ask(chatId, null, T("ask_user"), null, wizardStep(4));
        return;
      }
      case "user": {
        if (!isValidUser(text)) {
          await ask(chatId, null, T("ask_user_bad"),
            null, wizardStep(4));
          return;
        }
        state.draft.username = text;
        state.step = "auth_choice";
        await store.setState(state);
        const genKeys = await store.listGenKeys().catch(() => []);
        await ask(chatId, null, T("ask_auth"), [[
          { text: T("btn_auth_password"), callback_data: callbackData("authpw") },
          { text: T("btn_auth_key_text"), callback_data: callbackData("authkey") },
          { text: T("btn_auth_key_file"), callback_data: callbackData("authfile") },
          ...(genKeys.length
            ? [{ text: T("btn_auth_genkey"),
                 callback_data: callbackData("authgenkey") }]
            : []),
        ], [{ text: T("btn_cancel"), callback_data: callbackData("cancel") }]], wizardStep(5));
        return;
      }
      case "password": {
        if (!text) {
          await ask(chatId, null, T("ask_password_again"), null, wizardStep(6));
          return;
        }
        state.draft.authType = "password";
        await setSecret(state, { password: message.text });
        await askSudo(chatId, null, state);
        return;
      }
      case "key": {
        await acceptKey(chatId, state, message.text ?? "");
        return;
      }
      case "passphrase": {
        await setSecret(state, { passphrase: message.text });
        await askSudo(chatId, null, state);
        return;
      }
      case "sudo_password": {
        state.draft.sudo = true;
        await setSecret(state, { sudoPassword: message.text });
        await maybeAskJump(chatId, null, state);
        return;
      }
      default:
        return;
    }
  }

  async function acceptKey(chatId, state, keyText) {
    const { kind } = classifyKey(keyText);
    if (kind === "public") {
      await ask(
        chatId, null,
        T("key_public"),
        null, wizardStep(6),
      );
      return;
    }
    if (kind === "putty") {
      await ask(
        chatId, null,
        T("key_putty"),
        null, wizardStep(6),
      );
      return;
    }
    const normalized = kind === "private" ? normalizeKey(keyText) : null;
    if (!normalized) {
      await ask(chatId, null, T("key_unreadable"),
        null, wizardStep(6));
      return;
    }
    state.draft.authType = "key";
    await setSecret(state, { privateKey: normalized });
    const encrypted =
      /BEGIN ENCRYPTED PRIVATE KEY/.test(keyText) ||
      (/BEGIN OPENSSH PRIVATE KEY/.test(keyText) &&
        /(aes(128|256)-(ctr|gcm)|chacha20-poly1305)/.test(
          (() => {
            try {
              return atob(keyText.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""));
            } catch { return ""; }
          })(),
        ));
    if (encrypted) {
      state.step = "passphrase";
      await store.setState(state);
      await ask(
        chatId, null,
        T("ask_passphrase"),
        null, wizardStep(6),
      );
      return;
    }
    await askSudo(chatId, null, state);
  }

  // ------------------------------------------------------------ QUICK batch

  async function showSnippets(chatId, messageId, server, note = "") {
    const rows = await store.listSnippets(server.id);
    const lines = [`<b>${T("snips_title", esc(server.name))}</b>`];
    if (note) lines.push(esc(note));
    const keyboard = [];
    if (rows.length === 0) lines.push(T("snips_empty"));
    for (const row of rows) {
      const body = (await decryptJson(row.body_enc, credKey, `snip:${row.id}`))
        ?.body ?? "";
      const vars = snippetVariables(body);
      lines.push(`<code>${esc(row.name)}</code>` +
        (vars.length ? ` · ${esc(vars.join("، "))}` : ""));
      keyboard.push([
        { text: `▶ ${sanitizeText(row.name, 42)}`,
          callback_data: callbackData("snip", row.id) },
        { text: T("btn_delete"),
          callback_data: callbackData("snipdel", row.id) },
      ]);
    }
    lines.push(T("snips_hint"));
    lines.push(bashPre("echo {{name}}\nls {{dir}}"));
    await editOrSend(chatId, messageId, lines.join("\n"),
      keyboard.length ? keyboard : null);
  }

  async function addSnippet(chatId, messageId, server, name, body) {
    const cleanBody = String(body ?? "").replace(/\s+$/, "");
    if (!SNIPPET_NAME_RE.test(name ?? "")) {
      await showSnippets(chatId, messageId, server, T("snip_bad_name"));
      return;
    }
    if (!cleanBody.trim() || cleanBody.length > MAX_SNIPPET_CHARS) {
      await showSnippets(chatId, messageId, server, T("snip_bad_body"));
      return;
    }
    if (snippetVariables(cleanBody).length > MAX_SNIPPET_VARS) {
      await showSnippets(chatId, messageId, server, T("snip_too_many_vars"));
      return;
    }
    const rows = await store.listSnippets(server.id);
    if (rows.some((r) => r.name === name)) {
      await showSnippets(chatId, messageId, server, T("snip_duplicate"));
      return;
    }
    if (rows.length >= MAX_SNIPPETS) {
      await showSnippets(chatId, messageId, server, T("snips_full"));
      return;
    }
    const id = newId();
    await store.addSnippet({
      id, server_id: server.id, name,
      body_enc: await encryptJson({ body: cleanBody }, credKey, `snip:${id}`),
      created_at: Date.now(),
    });
    await showSnippets(chatId, messageId, server, T("snip_added", name));
  }

  async function runSnippet(chatId, messageId, server, row) {
    const body = (await decryptJson(row.body_enc, credKey, `snip:${row.id}`))
      ?.body;
    if (!body) {
      await showSnippets(chatId, messageId, server, T("snip_not_found", row.name));
      return;
    }
    const vars = snippetVariables(body);
    if (!vars.length) {
      await store.setState({ step: "ready", serverId: server.id });
      await runOnServer(chatId, server, body, {
        editMessageId: messageId, showCommand: true,
      });
      return;
    }
    // Variables are prompted one by one; answers are normal chat
    // messages (kept, unless they look like a secret) and values
    // are stored encrypted in the flow state.
    await store.setState({
      step: "snip_vars", serverId: server.id, snippetId: row.id,
      name: row.name, vars, idx: 0,
      values_enc: await encryptJson({ values: {} }, credKey, "snipvars"),
      ts: Date.now(),
    });
    await ask(chatId, messageId, T("snip_ask_var", vars[0], row.name));
  }

  async function continueSnippetVars(chatId, message, state) {
    const server = await store.getServer(state.serverId);
    if (!server) { await store.setState(null); await showMenu(chatId); return; }
    const saved = await decryptJson(state.values_enc, credKey, "snipvars");
    const values = saved?.values ?? {};
    values[state.vars[state.idx]] = message.text ?? "";
    const idx = state.idx + 1;
    if (idx < state.vars.length) {
      state.idx = idx;
      state.values_enc = await encryptJson({ values }, credKey, "snipvars");
      state.ts = Date.now();
      await store.setState(state);
      await ask(chatId, null, T("snip_ask_var", state.vars[idx], state.name));
      return;
    }
    const row = await store.getSnippet(state.snippetId);
    await store.setState({ step: "ready", serverId: server.id });
    if (!row || row.server_id !== server.id) {
      await showSnippets(chatId, null, server, T("snip_not_found", state.name));
      return;
    }
    const body = (await decryptJson(row.body_enc, credKey, `snip:${row.id}`))
      ?.body;
    if (!body) {
      await showSnippets(chatId, null, server, T("snip_not_found", state.name));
      return;
    }
    // Values are shell-quoted on substitution (injection-proof);
    // the danger check then sees the exact final command. A
    // variable value may itself be a secret the owner only meant
    // for this run, so it is masked on every card and the
    // substituted command is never recorded as history/last
    // (the snippet template itself stays saved and re-runnable).
    await runOnServer(chatId, server, substituteSnippet(body, values), {
      showCommand: true,
      recordLast: false,
      envInject: true,
      maskValues: Object.values(values),
    });
  }

  async function showHistory(chatId, messageId, server, query = "", note = "") {
    const rows = await store.listHistory(server.id, MAX_HISTORY);
    const entries = [];
    for (const row of rows) {
      const command = await decryptCommand(row.command_enc, `hist:${row.id}`);
      entries.push({ id: row.id, command: command ?? "", created_at: row.created_at });
    }
    const hits = filterHistory(entries, query, 20);
    const envValues = (await loadEnvVars(server))
      .map((v) => v.value).filter(Boolean);
    const lines = [`<b>${T("history_title", esc(server.name))}</b>`];
    if (note) lines.push(esc(note));
    if (!hits.length) lines.push(T("history_empty"));
    const keyboard = hits.map((hit) => [{
      text: `▶ ${sanitizeText(maskExactValues(hit.command || T("history_unreadable"), envValues), 42)}`,
      callback_data: callbackData("hist", hit.id),
    }]);
    lines.push(T("history_hint"));
    await editOrSend(chatId, messageId, lines.join("\n"),
      keyboard.length ? keyboard : null);
  }

  function securityHtml(server, stdout) {
    const sections = parseSecurity(stdout);
    const lines = [`<b>${T("security_title", esc(server.name))}</b>`,
      pathLine(server.cwd)];
    const block = (labelKey, text, transform = (x) => x) => {
      lines.push(`<b>${T(labelKey)}</b>`);
      const shown = securitySection(transform(text));
      if (!shown) { lines.push(T("sec_na")); return; }
      const clean = shown.split("\n")
        .map((l) => sanitizeText(maskSecrets(l), 200)).join("\n");
      lines.push(bashPre(clean));
    };
    block("sec_failed", sections.failed);
    block("sec_fail2ban", sections.fail2ban);
    // Authorized keys: count + masked fingerprints only.
    lines.push(`<b>${T("sec_keys")}</b>`);
    const keyLines = String(sections.keys ?? "").split("\n")
      .map((l) => l.trim()).filter((l) => l && l !== "__NA__");
    const countLine = keyLines.find((l) => /^count=\d+$/.test(l));
    const fingerprints = keyLines
      .filter((l) => !/^count=/.test(l))
      .map((l) => sanitizeText(maskFingerprint(maskSecrets(l)), 160));
    if (!countLine && !fingerprints.length) {
      lines.push(T("sec_na"));
    } else {
      if (countLine) lines.push(T("sec_keys_count", countLine.slice(6)));
      if (fingerprints.length) lines.push(bashPre(fingerprints.join("\n")));
    }
    block("sec_last", sections.last, (text) => String(text ?? "")
      .split("\n")
      .filter((l) => l.trim() && !/^wtmp begins/i.test(l.trim()))
      .join("\n"));
    return lines.join("\n");
  }

  async function showSecurity(chatId, server) {
    await runOnServer(chatId, server, SECURITY_SCRIPT, {
      labelKey: "security_label", recordLast: false, checkDanger: false,
      cwd: "", recordCwd: false, envInject: false,
      renderResult: (result) => securityHtml(server, result.stdout),
    });
  }

  // Live log follow: one message edited at a capped rate, hard
  // time/byte caps, /stopfollow anytime. Read-only tail/journal.
  let followState = null;

  function followHtml(f, note = "") {
    const body = tidyOutput(f.buffer).slice(-3000);
    return [
      T("follow_started", esc(f.serverName)),
      ...(f.target
        ? [T("follow_target"), `<code>${esc(f.target)}</code>`] : []),
      bashPre(body || T("follow_waiting")),
      ...(note ? [esc(note)] : []),
    ].join("\n");
  }

  function scheduleFollowFlush(f) {
    if (f.flushTimer || f.stopped) return;
    const wait = Math.max(0, followFlushMs - (Date.now() - f.lastEditAt));
    f.flushTimer = setTimeout(() => {
      f.flushTimer = null;
      flushFollow(f).catch(() => {});
    }, wait);
    f.flushTimer.unref?.();
  }

  async function flushFollow(f, note = "") {
    f.lastEditAt = Date.now();
    if (note) {
      // Final permanent card, edited in place.
      if (f.reporter) {
        f.messageId = await f.reporter.final(
          followHtml(f, note), null, { card: false });
      } else if (f.messageId) {
        await tg.editRich(f.chatId, f.messageId, followHtml(f, note),
          null, rtlOpts()).catch(() => {});
      }
      return;
    }
    if (f.reporter && !f.messageId) {
      f.messageId = f.reporter.progressId;
    }
    if (!f.messageId) return;
    await tg.editRich(f.chatId, f.messageId, followHtml(f, note),
      null, rtlOpts()).catch(() => {});
  }

  async function stopFollow(reason = "stopped") {
    const f = followState;
    if (!f) return false;
    followState = null;
    f.stopped = true;
    if (f.flushTimer) clearTimeout(f.flushTimer);
    if (f.autoTimer) clearTimeout(f.autoTimer);
    try { await f.close(); } catch { /* already closed */ }
    const noteKey = {
      stopped: "follow_stopped",
      auto: "follow_auto_stopped",
      replaced: "follow_replaced",
      capped: "follow_stopped",
      ended: "follow_stopped",
    }[reason] ?? "follow_stopped";
    await flushFollow(f, T(noteKey)).catch(() => {});
    return true;
  }

  async function startFollow(chatId, server, arg) {
    const built = followCommand(arg);
    if (!built) {
      await editOrSend(chatId, null, T("follow_bad_target"), null);
      return;
    }
    if (followState) await stopFollow("replaced");
    const cred = await getCred(chatId, server);
    if (!cred) return;
    const reporter = progressReporter(chatId,
      T("follow_started", esc(server.name)));
    await reporter.start();
    let handle;
    try {
      if (typeof ssh.openSession !== "function") {
        throw new Error("live session unsupported");
      }
      handle = await ssh.openSession(cred, {
        ...kiOpts(chatId, server, cred),
        expectedFingerprint: server.host_fingerprint,
        cwd: server.cwd ?? "",
      });
    } catch (err) {
      const html = [
        T("follow_failed", esc(server.name)),
        esc(sshErrorText(err)),
      ].join("\n");
      await reporter.final(html, null, { card: false });
      return;
    }
    const f = {
      chatId, messageId: reporter.progressId, reporter,
      serverId: server.id,
      serverName: server.name, target: built.target,
      buffer: "", total: 0, stopped: false, echoPending: built.command,
      flushTimer: null, autoTimer: null, lastEditAt: 0,
      close: handle.close,
    };
    followState = f;
    f.autoTimer = setTimeout(() => {
      stopFollow("auto").catch(() => {});
    }, followMs);
    f.autoTimer.unref?.();
    const readStream = async (stream) => {
      if (!stream) return;
      const reader = stream.getReader();
      const decoder = new TextDecoder();
      const stripper = new AnsiStripper();
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          appendFollow(f,
            stripper.push(decoder.decode(value, { stream: true })));
        }
        appendFollow(f, stripper.push(decoder.decode()) + stripper.flush());
      } catch { /* channel dropped */ }
    };
    readStream(handle.channel.stdout).catch(() => {});
    readStream(handle.channel.stderr).catch(() => {});
    Promise.resolve(handle.channel.exit)
      .then(() => { if (followState === f) stopFollow("ended").catch(() => {}); })
      .catch(() => { if (followState === f) stopFollow("ended").catch(() => {}); });
    try {
      await handle.channel.write(built.command + "\n");
    } catch {
      await stopFollow("ended");
      return;
    }
    scheduleFollowFlush(f);
  }

  function appendFollow(f, text) {
    if (f.stopped || !text) return;
    let clean = text;
    if (f.echoPending && clean.includes(f.echoPending)) {
      clean = clean.replace(f.echoPending, "");
      f.echoPending = null;
    }
    f.total += clean.length;
    f.buffer = (f.buffer + clean).slice(-FOLLOW_MAX_CHARS);
    if (f.total > FOLLOW_MAX_CHARS) {
      stopFollow("capped").catch(() => {});
      return;
    }
    scheduleFollowFlush(f);
  }

  async function showTranscript(chatId, server) {
    const sess = (activeSession()?.serverId === server.id
      ? activeSession() : null) ??
      sessionsForServer(server.id)
        .sort((a, b) => b.lastActivity - a.lastActivity)[0] ?? null;
    const saved = sess
      ? {
          text: sess.transcript, serverName: sess.serverName,
          number: sess.number,
          maskValues: [sess.sudoPassword, ...(sess.maskValues ?? [])]
            .filter(Boolean),
          markerToken: sess.markerToken,
        }
      : lastTranscripts.get(server.id) ?? null;
    if (!saved?.text) {
      await editOrSend(chatId, null, T("transcript_none"), null);
      return;
    }
    const text = maskSecrets(buildTranscript(saved.text,
      [...saved.maskValues, saved.markerToken]));
    const slug = server.name
      .replace(/[^a-zA-Z0-9_-]+/g, "-").replace(/^-+|-+$/g, "") || "server";
    const stamp = new Date().toISOString().slice(0, 19)
      .replaceAll(":", "").replace("T", "-");
    await tg.sendDocument(
      chatId, `transcript-${slug}-${stamp}.txt`,
      new TextEncoder().encode(text),
      T("transcript_caption", esc(server.name)),
    );
  }

  async function handleTag(chatId, server, arg) {
    const text = arg.trim();
    if (!text) {
      const tags = parseTags(server.tags);
      const lines = [
        tags.length
          ? T("tags_current", esc(server.name), esc(tags.join("، ")))
          : T("tags_none"),
        T("tag_hint"),
      ];
      await editOrSend(chatId, null, lines.join("\n"), null);
      return;
    }
    if (text.toLowerCase() === "clear") {
      await store.updateServerTags(server.id, serializeTags([]));
      server.tags = serializeTags([]);
      await editOrSend(chatId, null,
        T("tags_cleared", esc(server.name)), null);
      return;
    }
    const tags = parseTags(text.split(/[,\s]+/));
    await store.updateServerTags(server.id, serializeTags(tags));
    server.tags = serializeTags(tags);
    await editOrSend(chatId, null,
      T("tags_set", esc(server.name), esc(tags.join("، "))), null);
  }

  async function showEnv(chatId, messageId, server, note = "") {
    const vars = await loadEnvVars(server);
    const lines = [`<b>${T("env_title", esc(server.name))}</b>`];
    if (note) lines.push(esc(note));
    if (!vars.length) lines.push(T("env_empty"));
    else {
      lines.push(tableHtml(vars.map((v) =>
        [`<code>${esc(v.name)}</code>`, "•••", true])));
    }
    lines.push(T("env_hint"));
    await editOrSend(chatId, messageId, lines.join("\n"), null);
  }

  async function saveEnvVar(chatId, messageId, server, name, value) {
    if (!validEnvValue(value)) {
      await showEnv(chatId, messageId, server, T("env_bad"));
      return;
    }
    const existing = await loadEnvVars(server);
    if (!existing.some((v) => v.name === name) &&
        existing.length >= MAX_ENV_VARS) {
      await showEnv(chatId, messageId, server, T("env_full"));
      return;
    }
    const id = newId();
    await store.setEnv({
      id, server_id: server.id, name,
      value_enc: await encryptJson({ value }, credKey, `env:${id}`),
      created_at: Date.now(),
    });
    await showEnv(chatId, messageId, server, T("env_set_ok", name));
  }

  async function handleEnv(chatId, server, arg, messageId = null) {
    const text = arg.trim();
    if (!text || text.toLowerCase() === "list") {
      await showEnv(chatId, null, server);
      return;
    }
    if (text.toLowerCase() === "clear") {
      await store.clearEnv(server.id);
      await showEnv(chatId, null, server, T("env_cleared"));
      return;
    }
    const del = text.match(/^(?:del|delete|remove)\s+(\S+)$/i);
    if (del) {
      if (!ENV_NAME_RE.test(del[1])) {
        await showEnv(chatId, null, server, T("env_bad"));
        return;
      }
      await store.deleteEnv(server.id, del[1]);
      await showEnv(chatId, null, server, T("env_removed", del[1]));
      return;
    }
    const rest = text.replace(/^(?:add|set)\s+/i, "");
    const parsed = parseEnvSet(rest);
    if (!parsed) {
      await showEnv(chatId, null, server, T("env_bad"));
      return;
    }
    if (parsed.value === null) {
      // Flow form: the value arrives as its own message and is
      // deleted like other secrets.
      await store.setState({
        step: "env_value", serverId: server.id, name: parsed.name,
        ts: Date.now(),
      });
      await ask(chatId, null, T("env_ask_value", parsed.name));
      return;
    }
    // Inline form: the command message itself carries the secret
    // value, so it is deleted like every other secret-bearing
    // message (ordinary commands still stay in the chat).
    if (messageId) await deleteUserMessage(chatId, messageId);
    await saveEnvVar(chatId, null, server, parsed.name, parsed.value);
  }

  async function showStartup(chatId, messageId, server, note = "") {
    const commands = await loadStartup(server);
    const lines = [`<b>${T("startup_title", esc(server.name))}</b>`];
    if (note) lines.push(esc(note));
    if (!commands.length) lines.push(T("startup_empty"));
    commands.forEach((command, i) => {
      lines.push(`<code>${i + 1}. ${esc(maskSecrets(command))}</code>`);
    });
    lines.push(T("startup_hint"));
    await editOrSend(chatId, messageId, lines.join("\n"), null);
  }

  async function appendStartup(chatId, messageId, server, command) {
    const commands = await loadStartup(server);
    if (commands.length >= MAX_STARTUP) {
      await showStartup(chatId, messageId, server, T("startup_full"));
      return;
    }
    commands.push(command);
    await saveStartup(server, commands);
    await showStartup(chatId, messageId, server, T("startup_added"));
  }

  async function handleStartup(chatId, server, arg) {
    const text = arg.trim();
    if (!text || text.toLowerCase() === "list") {
      await showStartup(chatId, null, server);
      return;
    }
    if (text.toLowerCase() === "clear") {
      await saveStartup(server, []);
      await showStartup(chatId, null, server, T("startup_cleared"));
      return;
    }
    const del = text.match(/^(?:del|delete|remove)\s+(\d+)$/i);
    if (del) {
      const commands = await loadStartup(server);
      const idx = Number(del[1]) - 1;
      if (idx < 0 || idx >= commands.length) {
        await showStartup(chatId, null, server, T("startup_bad"));
        return;
      }
      commands.splice(idx, 1);
      await saveStartup(server, commands);
      await showStartup(chatId, null, server, T("startup_removed"));
      return;
    }
    const command = text.replace(/^(?:add|set)\s+/i, "").trim();
    if (!command || command.length > MAX_STARTUP_CHARS) {
      await showStartup(chatId, null, server, T("startup_bad"));
      return;
    }
    if (isDangerousCommand(command)) {
      // Confirmed at set time, before it can ever auto-run.
      await askDangerConfirm(chatId, server, command, { kind: "startup_add" });
      return;
    }
    await appendStartup(chatId, null, server, command);
  }

  // ------------------------------------------------------------ MEDIUM batch

  // In-memory holds for confirm flows carrying bytes/payloads too
  // large for D1 state (upload/edit files, restore payload). A
  // Worker eviction loses them; the owner is asked to resend.
  const pendingHolds = new Map();
  function holdPut(data) {
    const nonce = newId();
    pendingHolds.set(nonce, { data, at: Date.now() });
    if (pendingHolds.size > 20) {
      pendingHolds.delete(pendingHolds.keys().next().value);
    }
    return nonce;
  }
  function holdGet(nonce) {
    const rec = pendingHolds.get(nonce);
    if (!rec || Date.now() - rec.at > 30 * 60000) {
      pendingHolds.delete(nonce);
      return null;
    }
    return rec.data;
  }
  function holdDrop(nonce) { pendingHolds.delete(nonce); }

  /** Generic two-button confirmation card; the callback dispatches
   * on state.step. Buttons are a real choice, so they stay. */
  async function askConfirm(chatId, messageId, {
    step, serverId = null, hold = null, html, yesText,
  }) {
    const nonce = hold !== null ? holdPut(hold) : newId();
    await store.setState({
      step, serverId, nonce, ts: Date.now(),
    });
    await editOrSend(chatId, messageId, html, [[
      { text: yesText, callback_data: callbackData("confirmok", nonce) },
      { text: T("btn_no_cancel"),
        callback_data: callbackData("confirmcancel", nonce) },
    ]]);
    return nonce;
  }

  /** Internal one-shot script with explicit error handling (no
   * card, no history, no env injection). */
  async function execInternal(chatId, server, cred, command, {
    timeoutMs = 30000, interactive = true,
  } = {}) {
    const result = await ssh.execCommand(cred, command, {
      ...(interactive ? kiOpts(chatId, server, cred) : {}),
      expectedFingerprint: server.host_fingerprint,
      cwd: "",
      timeoutMs,
    });
    await maybePin(server, cred, result);
    return result;
  }

  function fileOpts(chatId, server, cred) {
    return {
      ...kiOpts(chatId, server, cred),
      expectedFingerprint: server.host_fingerprint,
    };
  }

  /** Resolves a user path to an absolute remote path, fetching the
   * home directory once when ~ or a relative path needs it. */
  async function resolvePath(chatId, server, cred, arg) {
    const clean = cleanRemotePath(arg);
    if (!clean) return null;
    let resolved = resolveRemotePath(clean, { cwd: server.cwd ?? "" });
    if (resolved) return resolved;
    const stat = await ssh.statPath(
      cred, server.cwd || "/", fileOpts(chatId, server, cred));
    resolved = resolveRemotePath(clean, {
      cwd: server.cwd ?? "", home: stat.home,
    });
    return resolved;
  }

  // ---- tmux/screen

  async function handleMux(chatId, server, arg) {
    const parsed = parseMuxCommand(arg);
    if (!parsed) {
      await editOrSend(chatId, null, T("mux_usage"), null);
      return;
    }
    const cred = await getCred(chatId, server);
    if (!cred) return;
    let probe;
    try {
      const result = await execInternal(
        chatId, server, cred, MUX_PROBE_SCRIPT);
      probe = parseMuxProbe(result.stdout);
    } catch (err) {
      await editOrSend(chatId, null, [
        T("mux_failed", esc(server.name)),
        err.hop === "jump"
          ? T("jump_failed", esc(cred.jump?.name ?? ""))
          : esc(sshErrorText(err)),
      ].join("\n"), null, { card: false });
      return;
    }
    const toolInfo = probe[parsed.tool];
    const toolLabel = T(parsed.tool === "tmux" ? "mux_tmux" : "mux_screen");
    if (!toolInfo.installed) {
      await editOrSend(chatId, null, [
        `<b>${T("mux_title", esc(server.name))}</b>`,
        `${esc(toolLabel)}: ${T("mux_not_installed")}`,
      ].join("\n"), null);
      return;
    }
    if (parsed.action === "list") {
      const lines = [`<b>${T("mux_title", esc(server.name))}</b>`];
      for (const tool of ["tmux", "screen"]) {
        lines.push(`<b>${esc(T(tool === "tmux" ? "mux_tmux" : "mux_screen"))}</b>`);
        if (!probe[tool].installed) {
          lines.push(T("mux_not_installed"));
        } else if (!probe[tool].sessions.length) {
          lines.push(T("mux_no_sessions"));
        } else {
          // Cap the card: a server with 100 sessions per tool
          // would overflow one message (round 15). The rest are
          // counted, never silently dropped.
          const shown = probe[tool].sessions.slice(0, 20);
          for (const sess of shown) {
            lines.push(tool === "tmux"
              ? esc(T("mux_session_row", sess.name, sess.windows ?? "?",
                  sess.attached ? T("mux_attached") : ""))
              : esc(T("mux_screen_row", sess.name,
                  T(sess.state === "attached"
                    ? "mux_state_attached" : "mux_detached"))));
          }
          const hidden = probe[tool].sessions.length - shown.length;
          if (hidden > 0) lines.push(T("mux_more", hidden));
        }
      }
      lines.push(T("mux_hint"));
      await editOrSend(chatId, null, lines.join("\n"), null);
      return;
    }
    const existing = toolInfo.sessions.find((x) => x.name === parsed.name);
    const exists = Boolean(existing);
    if (parsed.action === "new") {
      if (exists) {
        await editOrSend(chatId, null,
          T("mux_exists", esc(parsed.name)), null);
        return;
      }
      try {
        const result = await execInternal(chatId, server, cred,
          muxCommand(parsed.tool, "new", parsed.name));
        await editOrSend(chatId, null, result.code === 0
          ? T("mux_created", esc(parsed.name), esc(server.name))
          : T("mux_failed", esc(server.name)), null, { card: false });
      } catch (err) {
        await editOrSend(chatId, null, [
          T("mux_failed", esc(server.name)), esc(sshErrorText(err)),
        ].join("\n"), null, { card: false });
      }
      return;
    }
    if (!exists) {
      await editOrSend(chatId, null,
        T("mux_not_found", esc(parsed.name)), null);
      return;
    }
    if (parsed.action === "kill") {
      await askConfirm(chatId, await trackedCard(chatId), {
        step: "mux_kill", serverId: server.id,
        // The screen pid.name id rides along: the confirmation
        // is bound to this exact session instance, not just a
        // name a new session could reuse meanwhile (round 11).
        hold: { tool: parsed.tool, name: parsed.name, id: existing.id ?? null },
        html: T("mux_kill_ask", esc(parsed.name), esc(server.name)),
        yesText: T("btn_mux_kill_yes"),
      });
      return;
    }
    // A screen session attached elsewhere cannot be resumed with
    // -r, and detaching its owner (-d -r) would hijack it; say
    // so instead of typing a command that fails in the terminal.
    if (parsed.tool === "screen" && existing.state === "attached") {
      await editOrSend(chatId, null,
        T("mux_screen_attached", esc(parsed.name)), null);
      return;
    }
    // attach: inside the live-session flow, so output, control
    // keys and detach all behave like any interactive program.
    const sess = await ensureSession(chatId, server);
    if (!sess) return;
    // Never type the attach into a busy shell/program: inside an
    // interactive program (or an already-attached mux) it would
    // land as that program's input, and behind a running command
    // it would queue invisibly and hijack the pending state.
    if (sess.pending && !sess.atPrompt) {
      await editOrSend(chatId, null, T("mux_busy"), null);
      return;
    }
    await editOrSend(chatId, null,
      T(parsed.tool === "screen"
        ? "mux_attach_started_screen" : "mux_attach_started",
        esc(parsed.name)), null, { card: false });
    await sendTypedToSession(
      chatId, sess,
      muxCommand(parsed.tool, "attach", parsed.name, existing.id ?? null));
  }

  // ---- file transfer

  async function downloadFlow(chatId, server, argPath, editMessageId = null,
      { trustedPath = false } = {}) {
    const cred = await getCred(chatId, server);
    if (!cred) return;
    const transfer = { pct: 0, detail: "" };
    const renderTransfer = () => transferHtml(
      outputHeaderText(server), transfer.pct, transfer.detail);
    const reporter = progressReporter(chatId,
      T("download_stat", esc(server.name)), editMessageId);
    await reporter.start();
    try {
      // Browse entries come from the server listing itself, so a
      // name containing a newline/bidi mark (which typed paths
      // reject) still downloads: it is absolute already and only
      // ever reaches SFTP/quoted shell as data.
      const path = trustedPath
        ? resolveRemotePath(argPath, { cwd: server.cwd ?? "" })
        : await resolvePath(chatId, server, cred, argPath);
      if (!path) throw Object.assign(new Error("bad path"), { kind: "bad" });
      const stat = await ssh.statPath(
        cred, path, fileOpts(chatId, server, cred));
      if (!stat.isFile) {
        await reporter.final([
          T("download_not_file"),
          T("file_path"), `<pre>${esc(path)}</pre>`,
        ].join("\n"), null, { card: false });
        return;
      }
      if (stat.size !== null && stat.size > MAX_DOWNLOAD_BYTES) {
        await reporter.final([
          T("download_too_big", sizeText(stat.size),
            sizeText(MAX_DOWNLOAD_BYTES)),
          T("file_path"), `<pre>${esc(path)}</pre>`,
        ].join("\n"), null, { card: false });
        return;
      }
      if (stat.size !== null) {
        transfer.pct = 5;
        transfer.detail = sizeText(stat.size);
        await reporter.update(
          T("download_fetching_size", sizeText(stat.size),
            esc(server.name)));
      }
      const bytes = await ssh.downloadBytes(cred, path, {
        ...fileOpts(chatId, server, cred),
        maxBytes: MAX_DOWNLOAD_BYTES,
        onProgress: (done, total) => {
          transfer.pct = total
            ? 5 + 85 * Math.min(1, done / total)
            : Math.min(90, 5 + 85 * done / MAX_DOWNLOAD_BYTES);
          transfer.detail = total
            ? `${sizeText(done)} / ${sizeText(total)}` : sizeText(done);
          reporter.update(
            `${T("download_fetching_size",
              sizeText(total ?? done), esc(server.name))}\n` +
            `<code>${progressBar(transfer.pct)}</code>`)
            .catch(() => {});
        },
      });
      if (bytes.length === 0) {
        // Telegram rejects zero-byte documents; say so plainly
        // instead of a misleading send failure.
        await reporter.final([
          T("download_empty"),
          T("file_path"), `<pre>${esc(path)}</pre>`,
        ].join("\n"), null, { card: false });
        return;
      }
      transfer.pct = 95;
      await reporter.update(renderTransfer());
      const sha = await sha256Hex(bytes);
      const sent = await tg.sendDocument(
        chatId, safeFilename(baseName(path)), bytes,
        [
          T("download_caption_size", esc(server.name),
            sizeText(bytes.length)),
          `${T("transfer_sha")}: <code>${sha}</code>`,
        ].join("\n"));
      if (sent) {
        // File only, caption carries the info (slimming rule);
        // the progress card is deleted.
        const claimId = await reporter.settle();
        if (claimId) {
          try { await tg.deleteMessage(chatId, claimId); }
          catch { /* gone */ }
        }
      } else {
        await reporter.final(
          T("download_send_failed", esc(server.name)),
          null, { card: false });
      }
    } catch (err) {
      const lines = [T("download_failed", esc(server.name))];
      if (err.kind === "too_big") {
        lines.push(T("download_too_big",
          sizeText(err.size ?? MAX_DOWNLOAD_BYTES + 1),
          sizeText(MAX_DOWNLOAD_BYTES)));
      } else if (err.hop === "jump") {
        lines.push(T("jump_failed", esc(cred.jump?.name ?? "")));
      } else {
        lines.push(esc(sshErrorText(err)));
      }
      await reporter.final(lines.join("\n"),
        null, { card: false });
    }
  }

  async function doUpload(chatId, server, cred, path, bytes,
      editMessageId = null) {
    const transfer = { pct: 0, detail: sizeText(bytes.length) };
    const renderTransfer = () => transferHtml(
      outputHeaderText(server), transfer.pct, transfer.detail);
    const reporter = progressReporter(chatId,
      T("upload_sending", sizeText(bytes.length), esc(server.name)),
      editMessageId);
    await reporter.start();
    try {
      await ssh.uploadBytes(cred, path, bytes, {
        ...fileOpts(chatId, server, cred),
        onProgress: (done, total) => {
          transfer.pct = total
            ? 5 + 85 * Math.min(1, done / total) : 5;
          transfer.detail =
            `${sizeText(done)} / ${sizeText(total ?? bytes.length)}`;
          reporter.update(
            `${T("upload_sending", sizeText(bytes.length),
              esc(server.name))}\n` +
            `<code>${progressBar(transfer.pct)}</code>`)
            .catch(() => {});
        },
      });
      transfer.pct = 95;
      await reporter.update(renderTransfer());
      const [localSha, remoteSha] = await Promise.all([
        sha256Hex(bytes),
        ssh.remoteSha256(cred, path, fileOpts(chatId, server, cred))
          .catch(() => null),
      ]);
      const lines = [
        remoteSha === null
          ? T("upload_sha_unknown", esc(server.name))
          : remoteSha === localSha
            ? T("upload_ok", esc(server.name))
            : T("upload_sha_mismatch"),
        T("file_path"), `<pre>${esc(path)}</pre>`,
        `${T("transfer_sha")}: <code>${localSha}</code>`,
      ];
      await reporter.final(lines.join("\n"),
        null, { card: false });
    } catch (err) {
      await reporter.final([
        T("upload_failed", esc(server.name)),
        err.hop === "jump"
          ? T("jump_failed", esc(cred.jump?.name ?? ""))
          : esc(sshErrorText(err)),
      ].join("\n"), null, { card: false });
    }
  }

  /** Owner sent a document: upload it. Caption (or the /upload
   * argument) is the destination path; without one it lands in
   * the server cwd under its own name. The file message is
   * deleted after receipt, like other secret-bearing files. */
  async function uploadFlow(chatId, server, message, targetArg = "") {
    const doc = message.document;
    await deleteUserMessage(chatId, message.message_id);
    if (typeof doc.file_size === "number" &&
        doc.file_size > MAX_UPLOAD_BYTES) {
      await editOrSend(chatId, null, T("upload_too_big"), null);
      return;
    }
    // Waiting card while the file comes from Telegram and the
    // destination is checked; it edits into the result.
    const reporter = progressReporter(chatId,
      T("upload_sending", sizeText(doc.file_size ?? 0),
        esc(server.name)));
    await reporter.start();
    const bytes = await tg.downloadFileBytes(doc.file_id, MAX_UPLOAD_BYTES);
    if (!bytes) {
      await reporter.final(T("upload_too_big"), null);
      return;
    }
    const cred = await getCred(chatId, server);
    if (!cred) {
      await reporter.settle();
      return;
    }
    const rawTarget = targetArg || message.caption || "";
    const wanted = cleanRemotePath(rawTarget);
    if (rawTarget.trim() && !wanted) {
      // A destination was written but is not a usable path
      // (newline/control/bidi, too long): never silently fall
      // back to the default folder — the file would land
      // somewhere the owner did not ask for.
      await reporter.final(T("upload_bad_path"), null);
      return;
    }
    let path;
    try {
      if (wanted) {
        path = await resolvePath(chatId, server, cred, wanted);
        if (path) {
          const stat = await ssh.statPath(
            cred, path, fileOpts(chatId, server, cred));
          if (stat.isDirectory) {
            path = `${path.replace(/\/$/, "")}/${
              safeFilename(doc.file_name || "file")}`;
          } else if (stat.exists) {
            await askConfirm(chatId,
              await reporter.settle() ?? await trackedCard(chatId), {
              step: "upload_overwrite", serverId: server.id,
              hold: { path, bytes },
              html: [
                T("upload_overwrite_ask", esc(server.name),
                  sizeText(stat.size ?? 0), sizeText(bytes.length)),
                T("file_path"), `<pre>${esc(path)}</pre>`,
              ].join("\n"),
              yesText: T("btn_overwrite_yes"),
            });
            return;
          }
        }
      } else {
        path = await resolvePath(
          chatId, server, cred, safeFilename(doc.file_name || "file"));
        if (path) {
          const stat = await ssh.statPath(
            cred, path, fileOpts(chatId, server, cred));
          if (stat.exists && !stat.isDirectory) {
            await askConfirm(chatId,
              await reporter.settle() ?? await trackedCard(chatId), {
              step: "upload_overwrite", serverId: server.id,
              hold: { path, bytes },
              html: [
                T("upload_overwrite_ask", esc(server.name),
                  sizeText(stat.size ?? 0), sizeText(bytes.length)),
                T("file_path"), `<pre>${esc(path)}</pre>`,
              ].join("\n"),
              yesText: T("btn_overwrite_yes"),
            });
            return;
          }
        }
      }
    } catch (err) {
      await reporter.final([
        T("upload_failed", esc(server.name)), esc(sshErrorText(err)),
      ].join("\n"), null, { card: false });
      return;
    }
    if (!path) {
      await reporter.final(T("upload_failed", esc(server.name)),
        null, { card: false });
      return;
    }
    await store.setState({ step: "ready", serverId: server.id });
    await doUpload(chatId, server, cred, path, bytes,
      await reporter.settle());
  }

  async function editStart(chatId, server, argPath) {
    const cred = await getCred(chatId, server);
    if (!cred) return;
    try {
      const path = await resolvePath(chatId, server, cred, argPath);
      if (!path) {
        await editOrSend(chatId, null, T("edit_usage"), null);
        return;
      }
      const stat = await ssh.statPath(
        cred, path, fileOpts(chatId, server, cred));
      if (!stat.isFile) {
        await editOrSend(chatId, null, T("download_not_file"), null);
        return;
      }
      if (stat.size !== null && stat.size > MAX_EDIT_BYTES) {
        await editOrSend(chatId, null,
          T("edit_too_big", sizeText(stat.size),
            sizeText(MAX_EDIT_BYTES)), null);
        return;
      }
      const bytes = await ssh.downloadBytes(cred, path, {
        ...fileOpts(chatId, server, cred), maxBytes: MAX_EDIT_BYTES,
      });
      if (isBinaryBytes(bytes)) {
        await editOrSend(chatId, null, T("edit_binary"), null);
        return;
      }
      if (bytes.length > 0) {
        // One message: the document caption carries the
        // instruction (round 16 slimming), no separate card.
        const sent = await tg.sendDocument(
          chatId, safeFilename(baseName(path)), bytes,
          [T("edit_caption", esc(server.name)), T("edit_sent")]
            .join("\n"));
        if (!sent) {
          // Never wait for an edited version of a file the owner
          // never received.
          await editOrSend(chatId, null,
            T("download_send_failed", esc(server.name)), null,
            { card: false });
          return;
        }
        await clearCard(chatId);
      }
      await store.setState({
        step: "edit_wait", serverId: server.id, path,
        wasSymlink: Boolean(stat.isSymlink), ts: Date.now(),
      });
      if (bytes.length === 0) {
        await editOrSend(chatId, null, [
          T("edit_sent"), T("file_empty"),
          T("file_path"), `<pre>${esc(path)}</pre>`,
        ].join("\n"), null);
      }
    } catch (err) {
      await editOrSend(chatId, null, [
        T("download_failed", esc(server.name)),
        err.kind === "too_big"
          ? T("edit_too_big", sizeText(err.size ?? MAX_EDIT_BYTES + 1),
              sizeText(MAX_EDIT_BYTES))
          : esc(sshErrorText(err)),
      ].join("\n"), null, { card: false });
    }
  }

  async function editReceive(chatId, server, state, bytes) {
    if (bytes.length > MAX_EDIT_BYTES) {
      await editOrSend(chatId, null,
        T("edit_too_big", sizeText(bytes.length),
          sizeText(MAX_EDIT_BYTES)), null);
      return;
    }
    if (isBinaryBytes(bytes)) {
      await editOrSend(chatId, null, T("edit_binary"), null);
      return;
    }
    const stamp = tehranStamp(Date.now()).replaceAll("-", "")
      .replaceAll(":", "").replace(" ", "-");
    // Unique per edit (minute stamp alone let a second edit in
    // the same minute overwrite the first backup, and a planted
    // symlink at the predictable name redirect the copy).
    const backupPath = `${state.path}.bak-${stamp}-${newId().slice(0, 6)}`;
    await askConfirm(chatId, await trackedCard(chatId), {
      step: "edit_write", serverId: server.id,
      hold: {
        path: state.path, backupPath, bytes,
        wasSymlink: Boolean(state.wasSymlink),
      },
      html: [
        T("edit_confirm_ask", sizeText(bytes.length), esc(server.name)),
        T("file_path"), `<pre>${esc(state.path)}</pre>`,
        `<pre>${esc(backupPath)}</pre>`,
      ].join("\n"),
      yesText: T("btn_edit_yes"),
    });
  }

  async function editWrite(chatId, server, hold, messageId = null) {
    const cred = await getCred(chatId, server);
    if (!cred) return;
    const transfer = { pct: 0, detail: sizeText(hold.bytes.length) };
    const renderTransfer = () => transferHtml(
      outputHeaderText(server), transfer.pct, transfer.detail);
    const reporter = progressReporter(chatId,
      T("upload_sending", sizeText(hold.bytes.length),
        esc(server.name)), messageId);
    await reporter.start();
    try {
      // Re-stat at write time: if the file was swapped (gone,
      // no longer regular, or symlink-ness changed — e.g. a
      // regular file replaced by a symlink to a system file)
      // since it was sent for editing, write nothing.
      const stat = await ssh.statPath(
        cred, hold.path, fileOpts(chatId, server, cred));
      if (!stat.isFile ||
          Boolean(stat.isSymlink) !== Boolean(hold.wasSymlink)) {
        await reporter.final([
          T("edit_changed"),
          T("file_path"), `<pre>${esc(hold.path)}</pre>`,
        ].join("\n"), null, { card: false });
        return;
      }
      // Backup first; if it cannot be made, nothing is written.
      // Refuse a pre-existing backup path outright so a planted
      // symlink there can never redirect the copy onto another
      // file.
      const backup = await execInternal(chatId, server, cred,
        `if [ -e ${shellQuote(hold.backupPath)} ] || ` +
        `[ -L ${shellQuote(hold.backupPath)} ]; then exit 1; fi; ` +
        `cp -p -- ${shellQuote(hold.path)} ${shellQuote(hold.backupPath)}`);
      if (backup.code !== 0) throw new Error("backup failed");
      transfer.pct = 5;
      await reporter.update(renderTransfer());
      await ssh.uploadBytes(cred, hold.path, hold.bytes, {
        ...fileOpts(chatId, server, cred),
        onProgress: (done, total) => {
          transfer.pct = total
            ? 5 + 85 * Math.min(1, done / total) : 5;
          transfer.detail =
            `${sizeText(done)} / ${sizeText(total ?? hold.bytes.length)}`;
          reporter.update(renderTransfer()).catch(() => {});
        },
      });
      transfer.pct = 95;
      await reporter.update(renderTransfer());
      const [localSha, remoteSha] = await Promise.all([
        sha256Hex(hold.bytes),
        ssh.remoteSha256(cred, hold.path, fileOpts(chatId, server, cred))
          .catch(() => null),
      ]);
      await reporter.final([
        remoteSha && remoteSha !== localSha
          ? T("upload_sha_mismatch") : T("edit_ok", esc(server.name)),
        T("file_path"), `<pre>${esc(hold.path)}</pre>`,
        `<pre>${esc(hold.backupPath)}</pre>`,
      ].join("\n"), null, { card: false });
    } catch (err) {
      await reporter.final([
        T("edit_failed", esc(server.name)), esc(sshErrorText(err)),
      ].join("\n"), null, { card: false });
    }
  }

  // ---- alerts

  async function showAlerts(chatId, server, note = "") {
    const saved = await store.getAlertConfig(server.id);
    const cfg = normalizeAlertConfig(saved?.config);
    const lines = [`<b>${T("alerts_title", esc(server.name))}</b>`];
    if (note) lines.push(esc(note));
    lines.push(tableHtml([
      [T("alerts_row_state"),
        cfg.enabled ? T("alerts_state_on") : T("alerts_state_off")],
      [T("alerts_row_disk"), `${cfg.diskPct}%`],
      [T("alerts_row_mem"), `${cfg.memPct}%`],
      [T("alerts_row_service"),
        cfg.service ? `<code>${esc(cfg.service)}</code>`
          : T("alerts_none_value")],
      [T("alerts_row_down"),
        cfg.down ? T("alerts_state_on") : T("alerts_state_off")],
      [T("alerts_row_quiet"),
        cfg.quiet ? esc(cfg.quiet) : T("alerts_none_value")],
    ]));
    lines.push(T("alerts_hint"));
    lines.push(bashPre(
      "/alerts on\n/alerts disk 90\n/alerts mem 85\n" +
      "/alerts service nginx\n/alerts quiet 23-7\n/alerts test"));
    await editOrSend(chatId, null, lines.join("\n"), null);
  }

  async function handleAlerts(chatId, server, arg) {
    const text = arg.trim();
    const saved = await store.getAlertConfig(server.id);
    const cfg = normalizeAlertConfig(saved?.config);
    const state = saved?.state ?? {};
    if (!text || text.toLowerCase() === "show") {
      await showAlerts(chatId, server);
      return;
    }
    if (text.toLowerCase() === "test") {
      const cred = await getCred(chatId, server);
      if (!cred) return;
      try {
        const result = await execInternal(chatId, server, cred,
          alertProbeScript(cfg.service));
        const reading = parseAlertProbe(result.stdout);
        await showAlerts(chatId, server, T("alerts_test_ok",
          server.name, reading.diskPct ?? "?", reading.memPct ?? "?"));
      } catch (err) {
        await showAlerts(chatId, server,
          `${T("mux_failed", server.name)} ${sshErrorText(err)}`);
      }
      return;
    }
    let m;
    let resetState = false;
    if (/^on$/i.test(text)) { cfg.enabled = true; resetState = true; }
    else if (/^off$/i.test(text)) { cfg.enabled = false; resetState = true; }
    else if ((m = text.match(/^disk\s+(\d{1,3})$/i)) &&
        Number(m[1]) >= 1 && Number(m[1]) <= 100) {
      cfg.diskPct = Number(m[1]);
      cfg.enabled = true;
    } else if ((m = text.match(/^mem(?:ory)?\s+(\d{1,3})$/i)) &&
        Number(m[1]) >= 1 && Number(m[1]) <= 100) {
      cfg.memPct = Number(m[1]);
      cfg.enabled = true;
    } else if ((m = text.match(/^service\s+(\S+)$/i))) {
      if (/^off$/i.test(m[1])) cfg.service = "";
      else if (/^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$/.test(m[1])) {
        cfg.service = m[1];
      } else {
        await showAlerts(chatId, server, T("alerts_bad"));
        return;
      }
      cfg.enabled = true;
    } else if ((m = text.match(/^down\s+(on|off)$/i))) {
      cfg.down = m[1].toLowerCase() === "on";
      cfg.enabled = true;
    } else if ((m = text.match(/^quiet\s+(\S+)$/i))) {
      if (/^off$/i.test(m[1])) cfg.quiet = "";
      else if (parseQuietHours(m[1])) cfg.quiet = m[1];
      else {
        await showAlerts(chatId, server, T("alerts_bad"));
        return;
      }
      cfg.enabled = true;
    } else {
      await showAlerts(chatId, server, T("alerts_bad"));
      return;
    }
    // Toggling alerts off/on starts from a clean firing state:
    // a stale firing kind must not suppress the first alert
    // after re-enable, nor send a recovery for a months-old one.
    await store.setAlertConfig(server.id, cfg, resetState ? {} : state);
    await showAlerts(chatId, server, T("alerts_saved", server.name));
  }

  // ---- multi-server

  // Precise failure text for batch paths: a host-key change or a
  // missing jump server must never collapse into a generic
  // error the owner might retry past (rounds 6-8).
  function batchErrorText(err, cred = null) {
    if (err?.message === "jump_missing" ||
        err?.message === "cred_unreadable") {
      return T(err.message);
    }
    if (err?.name === "HostKeyChanged") {
      return err.hop === "jump"
        ? T("jump_hostkey_changed", esc(cred?.jump?.name ?? ""))
        : T("target_hostkey_changed");
    }
    if (err?.hop === "jump") {
      return T("jump_failed", esc(cred?.jump?.name ?? ""));
    }
    if (err?.message === "command timeout") return T("multi_timeout");
    return esc(sshErrorText(err));
  }

  async function runMulti(chatId, targets, command,
      editMessageId = null) {
    // A confirmed dangerous multi edits its confirm card into
    // the first result card instead of delete + resend.
    let claimId = editMessageId;
    const claim = () => {
      const id = claimId; claimId = null;
      reporter?.releaseClaim();
      return id;
    };
    let okCount = 0;
    let failCount = 0;
    let doneCount = 0;
    const reporter = progressReporter(chatId,
      T("running", esc(T("command")), esc(targets[0].name)),
      editMessageId);
    await reporter.start();
    // The first result claims the progress/confirm card.
    claimId = reporter.progressId ?? editMessageId;
    await runCapped(targets, MULTI_CONCURRENCY, async (server) => {
      const started = Date.now();
      let cred = null;
      try {
        const resolved = await resolveCred(server);
        if (!resolved.cred) throw new Error(resolved.error);
        cred = resolved.cred;
        const vars = await loadEnvVars(server);
        const envValues = vars.map((v) => v.value).filter(Boolean);
        const prefix = envPrefix(vars);
        const result = await ssh.execCommand(
          cred, prefix + command, {
            ...kiOpts(chatId, server, cred),
            expectedFingerprint: server.host_fingerprint,
            cwd: server.cwd ?? "",
            timeoutMs: MULTI_TIMEOUT_MS,
          });
        const ms = Date.now() - started;
        await maybePin(server, cred, result);
        await store.setLastCommand(server.id, await encryptJson(
          { command }, credKey, `last:${server.id}`)).catch(() => {});
        await recordHistory(server.id, command).catch(() => {});
        await store.setServerStatus(server.id, true, Date.now())
          .catch(() => {});
        if (result.cwd && result.cwd !== server.cwd) {
          await store.updateServerCwd(server.id, result.cwd)
            .catch(() => {});
        }
        const body = [
          maskedOutput(result.stdout, envValues, MAX_OUTPUT_CHARS),
          tidyOutput(result.stderr)
            ? `${T("stderr_label")}\n` +
              maskedOutput(result.stderr, envValues, MAX_OUTPUT_CHARS)
            : ""]
          .filter(Boolean).join("\n");
        // Host in the header: duplicate server names must not
        // make two cards indistinguishable.
        const header = `<code>${esc(outputHeaderText(
          server, null, result.cwd || server.cwd))} · ` +
          `${esc(server.host)}</code>`;
        const meta = exitHtml(result.code, ms);
        if (body.length > LONG_OUTPUT_CHARS) {
          const slug = server.name
            .replace(/[^a-zA-Z0-9_-]+/g, "-").replace(/^-+|-+$/g, "") ||
            "server";
          const sent = await tg.sendDocument(
            chatId, `output-${slug}.txt`,
            new TextEncoder().encode(body.slice(0, MAX_OUTPUT_CHARS)),
            T("output_file_caption_short", T("command"),
              esc(server.name)) +
              (exitText(result.code, ms)
                ? `\n${exitText(result.code, ms)}` : ""));
          if (!sent) {
            await editOrSend(chatId, claim(), [
              header, T("output_file_failed"),
              ...(meta ? [meta] : []),
            ].join("\n"), null, { card: false });
          }
        } else {
          await editOrSend(chatId, claim(), [
            ...framedOutput(
              `${outputHeaderText(server, null, result.cwd || server.cwd)}` +
              ` · ${server.host}`,
              body || T("no_output")),
            ...(meta ? [meta] : []),
          ].join("\n"), null, { card: false });
        }
        if (result.code === 0) okCount += 1;
        else failCount += 1;
        doneCount += 1;
        reporter.update(framedOutput(
          `${targets.length} servers`,
          `${doneCount}/${targets.length}\n` +
          progressBar(targets.length
            ? doneCount / targets.length * 100 : 100)).join("\n"))
          .catch(() => {});
      } catch (err) {
        failCount += 1;
        if (err?.name === "ConnectionError" ||
            err?.name === "TimeoutError") {
          await store.setServerStatus(server.id, false, Date.now())
            .catch(() => {});
        }
        doneCount += 1;
        reporter.update(framedOutput(
          `${targets.length} servers`,
          `${doneCount}/${targets.length}\n` +
          progressBar(targets.length
            ? doneCount / targets.length * 100 : 100)).join("\n"))
          .catch(() => {});
        await editOrSend(chatId, claim(), [
          T("multi_failed_card",
            esc(`${server.name} · ${server.host}`),
            batchErrorText(err, cred)),
          outputHeader(server),
        ].join("\n"), null, { card: false });
      }
    });
    await reporter.settle();
    if (claimId) {
      // No result claimed the progress card (every result was a
      // long-output file): delete it, file(s) only remain.
      try { await tg.deleteMessage(chatId, claimId); } catch { /* gone */ }
      claimId = null;
    }
    await editOrSend(chatId, null,
      T("multi_summary", okCount, failCount), null, { card: false });
  }

  async function handleMulti(chatId, rawTargets, command) {
    // One run per server even if a caller ever passes duplicates.
    const targets = [...new Map(rawTargets.map((t) => [t.id, t])).values()];
    if (!targets.length) {
      await editOrSend(chatId, null, T("multi_no_servers"), null);
      return;
    }
    if (isDangerousCommand(command)) {
      await askDangerConfirm(chatId, targets[0], command, {
        kind: "multi",
        targetIds: targets.map((s) => s.id),
        multiNames: targets.map((s) => `${s.name} · ${s.host}`),
      });
      return;
    }
    await runMulti(chatId, targets, command);
  }

  // ---- key generation

  const GENKEY_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/;

  async function showGenKeys(chatId, note = "", messageId = null) {
    const keys = await store.listGenKeys();
    const lines = [`<b>${T("genkey_title")}</b>`];
    if (note) lines.push(esc(note));
    if (!keys.length) lines.push(T("genkey_empty"));
    for (const key of keys) {
      lines.push(`<code>${esc(key.name)}</code>`);
    }
    lines.push(T("genkey_hint"));
    lines.push(bashPre(
      "/genkey mykey\n/genkey show mykey\n/genkey install mykey\n" +
      "/genkey use mykey\n/genkey del mykey"));
    await editOrSend(chatId, messageId, lines.join("\n"), null);
  }

  async function handleGenkey(chatId, server, arg) {
    const text = arg.trim();
    const keys = await store.listGenKeys();
    const byName = (name) => keys.find((k) => k.name === name);
    if (!text || text.toLowerCase() === "list") {
      await showGenKeys(chatId);
      return;
    }
    let m;
    if ((m = text.match(/^(?:show|pub(?:lic)?)\s+(\S+)$/i))) {
      const key = byName(m[1]);
      if (!key) {
        await showGenKeys(chatId, T("genkey_not_found", m[1]));
        return;
      }
      await editOrSend(chatId, null, [
        T("genkey_created", esc(key.name)),
        bashPre(key.public_key),
      ].join("\n"), null, { card: false });
      return;
    }
    if ((m = text.match(/^(?:del|delete|remove)\s+(\S+)$/i))) {
      const key = byName(m[1]);
      if (!key) {
        await showGenKeys(chatId, T("genkey_not_found", m[1]));
        return;
      }
      await store.deleteGenKey(key.id);
      await showGenKeys(chatId, T("genkey_deleted", m[1]));
      return;
    }
    if ((m = text.match(/^(install|use)\s+(\S+)$/i))) {
      const key = byName(m[2]);
      if (!key) {
        await showGenKeys(chatId, T("genkey_not_found", m[2]));
        return;
      }
      if (!server) {
        await showMenu(chatId, null, T("pick_server_first"));
        return;
      }
      if (m[1].toLowerCase() === "install") {
        await askConfirm(chatId, await trackedCard(chatId), {
          step: "genkey_install", serverId: server.id,
          hold: { keyId: key.id },
          html: [
            T("genkey_install_ask", esc(key.name),
              esc(server.username), esc(server.name)),
            bashPre(key.public_key),
          ].join("\n"),
          yesText: T("btn_genkey_yes"),
        });
      } else {
        await askConfirm(chatId, await trackedCard(chatId), {
          step: "genkey_use", serverId: server.id,
          hold: { keyId: key.id },
          html: T("genkey_use_ask", esc(server.name), esc(key.name)),
          yesText: T("btn_genkey_yes"),
        });
      }
      return;
    }
    const name = text.replace(/^(?:add|new|create)\s+/i, "").trim();
    if (!GENKEY_NAME_RE.test(name)) {
      await showGenKeys(chatId, T("genkey_bad_name"));
      return;
    }
    if (byName(name)) {
      await showGenKeys(chatId, T("genkey_duplicate", name));
      return;
    }
    if (keys.length >= MAX_GEN_KEYS) {
      await showGenKeys(chatId, T("genkey_full"));
      return;
    }
    const generated = await generateEd25519(`ssh-bot-${name}`);
    const id = newId();
    await store.addGenKey({
      id, name,
      public_key: generated.publicKey,
      private_enc: await encryptJson(
        { privateKey: generated.privateKeyPem }, credKey, `genkey:${id}`),
      created_at: Date.now(),
    });
    await editOrSend(chatId, null, [
      T("genkey_created", esc(name)),
      bashPre(generated.publicKey),
      T("genkey_hint"),
    ].join("\n"), null, { card: false });
  }

  async function genkeyInstall(chatId, server, hold, messageId = null) {
    const key = await store.getGenKey(hold.keyId);
    if (!key) {
      await showGenKeys(chatId, T("genkey_not_found", ""), messageId);
      return;
    }
    const cred = await getCred(chatId, server);
    if (!cred) return;
    const script = installKeyScript(key.public_key);
    try {
      const result = await execInternal(chatId, server, cred, script);
      if (result.stdout.includes("__KEY_ADDED__")) {
        await editOrSend(chatId, messageId,
          T("genkey_installed", esc(key.name), esc(server.name)),
          null, { card: false });
      } else if (result.stdout.includes("__KEY_EXISTS__")) {
        await editOrSend(chatId, messageId,
          T("genkey_already", esc(key.name), esc(server.name)),
          null, { card: false });
      } else {
        await editOrSend(chatId, messageId,
          T("genkey_install_failed", esc(server.name)),
          null, { card: false });
      }
    } catch (err) {
      await editOrSend(chatId, messageId, [
        T("genkey_install_failed", esc(server.name)),
        esc(sshErrorText(err)),
      ].join("\n"), null, { card: false });
    }
  }

  async function genkeyUse(chatId, server, hold, messageId = null) {
    const key = await store.getGenKey(hold.keyId);
    if (!key) {
      await showGenKeys(chatId, T("genkey_not_found", ""), messageId);
      return;
    }
    const saved = await decryptJson(key.private_enc, credKey,
      `genkey:${key.id}`);
    const resolved = await resolveCred(server);
    if (!saved?.privateKey || !resolved.cred) {
      await editOrSend(chatId, messageId, T("cred_unreadable"), null);
      return;
    }
    const { jump, ...stored } = resolved.cred;
    const newStored = {
      ...stored,
      authType: "key",
      password: undefined,
      privateKey: saved.privateKey,
      passphrase: undefined,
    };
    try {
      await ssh.testConnect(
        { ...newStored, jump },
        {
          ...kiOpts(chatId, server, resolved.cred),
          expectedFingerprint: server.host_fingerprint,
        });
    } catch {
      await editOrSend(chatId, messageId,
        T("genkey_use_failed", esc(server.name)), null, { card: false });
      return;
    }
    await store.updateServerCred(server.id,
      await encryptJson(newStored, credKey, server.id));
    await editOrSend(chatId, messageId,
      T("genkey_use_ok", esc(server.name), esc(key.name)),
      null, { card: false });
  }

  // ---- backup / restore

  async function buildBackupPayload() {
    const servers = await store.listServers();
    const indexById = new Map(servers.map((s, i) => [s.id, i]));
    const outServers = [];
    for (const listed of servers) {
      const server = await store.getServer(listed.id);
      const cred = await decryptJson(server.cred_enc, credKey, server.id);
      if (!cred) return null;
      delete cred.jump;
      const snippets = [];
      for (const row of await store.listSnippets(server.id)) {
        const body = (await decryptJson(
          row.body_enc, credKey, `snip:${row.id}`))?.body;
        if (body) snippets.push({ name: row.name, body });
      }
      const favorites = [];
      for (const row of await store.listFavorites(server.id)) {
        const command = await decryptCommand(row.command_enc, `fav:${row.id}`);
        if (command) favorites.push(command);
      }
      const env = await loadEnvVars(server);
      const alerts = await store.getAlertConfig(server.id);
      const schedules = [];
      for (const row of await store.listSchedules(server.id)) {
        const command = await decryptCommand(
          row.command_enc, `sched:${row.id}`);
        if (command) schedules.push({ spec: row.spec, command });
      }
      outServers.push({
        name: server.name, host: server.host, port: server.port,
        username: server.username,
        cred: {
          authType: cred.authType,
          password: cred.password,
          privateKey: cred.privateKey,
          passphrase: cred.passphrase,
          sudoPassword: cred.sudoPassword,
        },
        host_fingerprint: server.host_fingerprint,
        cwd: server.cwd ?? "",
        tags: parseTags(server.tags),
        jumpIndex: server.jump_server_id
          ? (indexById.get(server.jump_server_id) ?? null) : null,
        snippets, favorites,
        startup: await loadStartup(server),
        env, alerts: alerts?.config ?? null, schedules,
      });
    }
    const genKeys = [];
    for (const key of await store.listGenKeys()) {
      const saved = await decryptJson(
        key.private_enc, credKey, `genkey:${key.id}`);
      if (saved?.privateKey) {
        genKeys.push({
          name: key.name, publicKey: key.public_key,
          privateKey: saved.privateKey,
        });
      }
    }
    return {
      v: 1,
      exported_at: new Date().toISOString(),
      servers: outServers,
      settings: await store.getSettings(),
      language: await store.getLanguage(),
      genKeys,
    };
  }

  async function doBackup(chatId, password, returnServerId) {
    const payload = await buildBackupPayload();
    if (!payload) {
      await editOrSend(chatId, await trackedCard(chatId),
        T("cred_unreadable"), null);
      return;
    }
    const text = await encryptBackup(payload, password);
    const stamp = tehranStamp(Date.now()).replaceAll("-", "")
      .replaceAll(":", "").replace(" ", "-");
    const sent = await tg.sendDocument(
      chatId, `ssh-bot-backup-${stamp}.json`,
      new TextEncoder().encode(text),
      [T("backup_caption", payload.servers.length),
        T("backup_done")].join("\n"));
    await store.setState(returnServerId
      ? { step: "ready", serverId: returnServerId } : null);
    if (sent) {
      // File only, caption carries the info (like download);
      // the password prompt card does not linger.
      await clearCard(chatId);
    } else {
      await editOrSend(chatId, await trackedCard(chatId),
        T("backup_send_failed"), null, { card: false });
    }
  }

  async function applyRestore(chatId, payload, mode,
      messageId = null, prevServerId = null) {
    // Validate every server with the wizard's own validators
    // before changing anything.
    for (const s of payload.servers) {
      if (!isValidHost(s.host) || !isValidUser(s.username) ||
          !isValidPort(s.port)) {
        await editOrSend(chatId, messageId,
          T("restore_invalid_server"), null);
        return;
      }
      if (s.cred.authType === "key" &&
          classifyKey(s.cred.privateKey).kind !== "private") {
        await editOrSend(chatId, messageId,
          T("restore_invalid_server"), null);
        return;
      }
    }
    if (mode === "replace") {
      for (const sess of openSessions()) {
        await closeSession(sess, "closed", { notify: false });
      }
      if (followState) await stopFollow("stopped");
      for (const listed of await store.listServers()) {
        await store.deleteServer(listed.id);
      }
      for (const key of await store.listGenKeys()) {
        await store.deleteGenKey(key.id);
      }
    }
    const existing = await store.listServers();
    const identity = (s) =>
      `${s.name}\n${s.host}\n${s.port}\n${s.username}`.toLowerCase();
    const seen = new Set(existing.map(identity));
    const idByIdentity = new Map(existing.map((sv) => [identity(sv), sv.id]));
    const idByIndex = new Map();
    let scheduleBudget = Math.max(0,
      MAX_SCHEDULES_TOTAL - (await store.listSchedules()).length);
    let added = 0;
    let skipped = 0;
    let droppedAuto = 0;
    // Two passes so jump references can point at any imported
    // server regardless of order.
    const created = [];
    for (let i = 0; i < payload.servers.length; i++) {
      const s = payload.servers[i];
      if (mode === "merge" && seen.has(identity(s))) {
        // Map the index to the server that already exists (or was
        // just created) so a restored target jumping through a
        // duplicate jump server points at the real one instead
        // of silently becoming direct (round 6).
        const knownId = idByIdentity.get(identity(s));
        if (knownId) idByIndex.set(i, knownId);
        skipped += 1;
        continue;
      }
      if (existing.length + added >= 50) {
        skipped += 1;
        continue;
      }
      seen.add(identity(s));
      const id = newId();
      const cred = {
        host: s.host, port: s.port, username: s.username,
        authType: s.cred.authType,
        password: s.cred.password,
        privateKey: s.cred.authType === "key"
          ? (normalizeKey(s.cred.privateKey) ?? s.cred.privateKey)
          : undefined,
        passphrase: s.cred.passphrase,
        sudoPassword: s.cred.sudoPassword,
      };
      const server = {
        id, name: sanitizeText(s.name, 40),
        host: s.host, port: s.port, username: s.username,
        cred_enc: await encryptJson(cred, credKey, id),
        host_fingerprint: s.host_fingerprint,
        cwd: s.cwd, last_command_enc: null, last_status: null,
        last_checked_at: null, created_at: Date.now() + i,
        tags: serializeTags(s.tags),
        jump_server_id: null,
      };
      await store.addServer(server);
      idByIndex.set(i, id);
      idByIdentity.set(identity(s), id);
      created.push({ index: i, server, source: s });
      added += 1;
    }
    const removed = new Set();
    for (const { server, source } of created) {
      if (source.jumpIndex !== null) {
        const candidateId = idByIndex.get(source.jumpIndex);
        const candidate = candidateId
          ? await store.getServer(candidateId) : null;
        if (!candidate || candidate.id === server.id ||
            candidate.jump_server_id) {
          // The jump route in the file cannot be honoured (the
          // jump server is itself behind a jump, or gone): skip
          // this server entirely rather than import it direct.
          await store.deleteServer(server.id);
          removed.add(server.id);
          added -= 1;
          skipped += 1;
          continue;
        }
        server.jump_server_id = candidate.id;
        await store.updateServerJump(
          server.id, server.jump_server_id);
      }
      for (const snip of source.snippets) {
        if (!SNIPPET_NAME_RE.test(snip.name)) continue;
        const id = newId();
        await store.addSnippet({
          id, server_id: server.id, name: snip.name,
          body_enc: await encryptJson(
            { body: snip.body }, credKey, `snip:${id}`),
          created_at: Date.now(),
        });
      }
      for (const command of source.favorites) {
        const id = newId();
        await store.addFavorite({
          id, server_id: server.id,
          command_enc: await encryptJson(
            { command }, credKey, `fav:${id}`),
          created_at: Date.now(),
        });
      }
      // Startup and scheduled commands run automatically, so a
      // restored backup must not smuggle in dangerous ones past
      // the confirmation their manual add paths require. They
      // are dropped and reported; the owner can re-add manually.
      const safeStartup = source.startup.filter((command) => {
        if (isDangerousCommand(command)) { droppedAuto += 1; return false; }
        return true;
      });
      if (safeStartup.length) {
        await saveStartup(server, safeStartup);
      }
      for (const v of source.env) {
        if (!ENV_NAME_RE.test(v.name) || !validEnvValue(v.value)) continue;
        const id = newId();
        await store.setEnv({
          id, server_id: server.id, name: v.name,
          value_enc: await encryptJson(
            { value: v.value }, credKey, `env:${id}`),
          created_at: Date.now(),
        });
      }
      if (source.alerts) {
        await store.setAlertConfig(
          server.id, normalizeAlertConfig(source.alerts), {});
      }
      for (const sched of source.schedules) {
        if (scheduleBudget <= 0) { droppedAuto += 1; continue; }
        const spec = parseScheduleSpec(sched.spec);
        if (!spec) continue;
        if (isDangerousCommand(sched.command)) {
          droppedAuto += 1;
          continue;
        }
        const id = newId();
        await store.addSchedule({
          id, server_id: server.id, spec: sched.spec,
          command_enc: await encryptJson(
            { command: sched.command }, credKey, `sched:${id}`),
          next_run: nextScheduleRun(spec) ?? Date.now() + 3600000,
          last_run: null, last_status: null, created_at: Date.now(),
        });
        scheduleBudget -= 1;
      }
    }
    const existingKeyRows = await store.listGenKeys();
    const existingKeys = new Set(existingKeyRows.map((k) => k.name));
    let keyBudget = Math.max(0, MAX_GEN_KEYS - existingKeyRows.length);
    for (const key of payload.genKeys) {
      if (keyBudget <= 0) break;
      if (existingKeys.has(key.name)) continue;
      if (!GENKEY_NAME_RE.test(key.name)) continue;
      // A restored generated key must be a real keypair shape,
      // not arbitrary strings that only fail later at install/use.
      if (classifyKey(key.privateKey).kind !== "private" ||
          !installKeyScript(key.publicKey)) continue;
      existingKeys.add(key.name);
      const id = newId();
      await store.addGenKey({
        id, name: key.name, public_key: key.publicKey,
        private_enc: await encryptJson(
          { privateKey: key.privateKey }, credKey, `genkey:${id}`),
        created_at: Date.now(),
      });
      keyBudget -= 1;
    }
    if (mode === "replace") {
      if (payload.settings) {
        settings = normalizeSettings(payload.settings);
        await store.setSettings(settings);
      }
      if (payload.language) {
        lang = normalizeLang(payload.language);
        await store.setLanguage(lang);
      }
    }
    const first = created.find((c) => !removed.has(c.server.id))?.server;
    // Merge that created nothing keeps the owner's selection;
    // only a replace (or a fresh import) moves it.
    const keep = !first && prevServerId &&
      await store.getServer(prevServerId) ? prevServerId : null;
    await store.setState(first
      ? { step: "ready", serverId: first.id }
      : keep ? { step: "ready", serverId: keep } : null);
    // One card: the confirm card becomes the menu, with the
    // result as its note (round 16 slimming).
    await showMenu(chatId, messageId, [
      T("restore_done", added, skipped),
      ...(droppedAuto
        ? [T("restore_dropped_auto", droppedAuto)] : []),
    ].join(" "));
  }


  // ---- sv import
  // Turns an sv file (.svbak / vault.enc / sv_hosts / export /
  // tar.gz / zip bundle) into a restore payload and merges it with
  // the same applyRestore path as the bot's own backup: duplicates
  // are skipped, nothing current is deleted, and a null host-key
  // pin is trusted on first connect. Secrets ride in-memory holds
  // only; file and password messages are deleted like restore's.

  async function importSvPlan(chatId, serverId, {
    hosts, keys = new Map(), vault = new Map(), vaultSkipped = false,
  }) {
    const { payload, skippedNoCred, skippedInvalid } =
      buildSvPayload({ hosts, keys, vault });
    const clean = validateBackupPayload(payload);
    const lines = [
      T("importsv_summary", clean?.servers.length ?? 0,
        skippedNoCred, skippedInvalid),
      ...(vaultSkipped ? [T("importsv_vault_skipped")] : []),
      ...(skippedNoCred ? [T("importsv_no_cred_note")] : []),
    ];
    if (!clean || !clean.servers.length) {
      const server = serverId ? await store.getServer(serverId) : null;
      await store.setState(server
        ? { step: "ready", serverId: server.id } : null);
      await editOrSend(chatId, await trackedCard(chatId),
        [...lines, T("importsv_none")].join("\n"), null);
      return;
    }
    lines.push(T("importsv_summary_note"));
    await askConfirm(chatId, await trackedCard(chatId), {
      step: "importsv_confirm", serverId: serverId ?? null,
      hold: { payload: clean },
      html: lines.join("\n"),
      yesText: T("btn_importsv_confirm"),
    });
  }

  /** Bundle parts {hostsText, vaultBytes, keys, vaultEntries,
   * vaultSkipped} -> next step: vault password, hosts file, or the
   * summary. A password already tried on the outer .svbak is tried
   * on the inner vault first. */
  async function importSvBundle(chatId, serverId, parts,
      passwordTried = null) {
    if (parts.vaultBytes && !parts.vaultEntries) {
      if (passwordTried) {
        const opened = (await openSvSealedTolerant(
          parts.vaultBytes, passwordTried)).result;
        if (opened?.kind === "vault") {
          parts = { ...parts, vaultBytes: null,
            vaultEntries: opened.entries };
        }
      }
      if (parts.vaultBytes) {
        const nonce = holdPut({ parts });
        await store.setState({
          step: "importsv_vault_pw", serverId: serverId ?? null,
          nonce, attempts: 0, ts: Date.now(),
        });
        await ask(chatId, null, T("importsv_ask_vault_password"));
        return;
      }
    }
    const hosts = parts.hostsText ? parseSvHosts(parts.hostsText) : [];
    if (!hosts.length) {
      const nonce = holdPut({
        keys: parts.keys ?? new Map(),
        vaultEntries: parts.vaultEntries ?? new Map(),
        vaultSkipped: Boolean(parts.vaultSkipped),
      });
      await store.setState({
        step: "importsv_hosts_file", serverId: serverId ?? null,
        nonce, ts: Date.now(),
      });
      await ask(chatId, null, parts.hostsText
        ? `${T("importsv_bad_file")}\n${T("importsv_ask_hosts_file")}`
        : T("importsv_ask_hosts_file"));
      return;
    }
    await importSvPlan(chatId, serverId, {
      hosts,
      keys: parts.keys ?? new Map(),
      vault: parts.vaultEntries ?? new Map(),
      vaultSkipped: Boolean(parts.vaultSkipped),
    });
  }

  // Safe one-line diagnostic for a rejected sv file: detected
  // type + size (+ header line/iteration counts), never content.
  function svDiagnostic(bytes) {
    const sniff = sniffSvBytes(bytes ?? new Uint8Array());
    let detail = `${sniff.type}, ${Math.max(1, Math.round(sniff.size / 1024))} KB`;
    if (sniff.type === "svvault2") {
      detail += `, ${sniff.lines} lines, ${sniff.iterations ?? "?"} iterations`;
    }
    return T("importsv_detected", detail);
  }

  async function importSvArchive(chatId, serverId, bytes, kind,
      passwordTried = null) {
    const files = kind === "zip" ? await parseZip(bytes)
      : kind === "tar" ? parseTar(bytes)
      : await parseTarGz(bytes);
    if (!files) return false;
    const parts = bundleParts(files);
    if (!parts.hostsText && !parts.vaultBytes && !parts.keys.size) {
      return false;
    }
    await importSvBundle(chatId, serverId, parts, passwordTried);
    return true;
  }

  // ---- schedules

  async function showSchedules(chatId, server, note = "",
      messageId = null) {
    const rows = await store.listSchedules(server.id);
    const envValues = (await loadEnvVars(server))
      .map((v) => v.value).filter(Boolean);
    const lines = [`<b>${T("schedule_title", esc(server.name))}</b>`];
    if (note) lines.push(esc(note));
    if (!rows.length) lines.push(T("schedule_empty"));
    for (let i = 0; i < rows.length; i++) {
      const command = await decryptCommand(
        rows[i].command_enc, `sched:${rows[i].id}`);
      lines.push(esc(T("schedule_row", i + 1, rows[i].spec,
        tehranStamp(rows[i].next_run))));
      if (command) {
        // Preview shrinks with the list length so 20 schedules
        // still fit one card (round 15).
        lines.push(bashPre(maskExactValues(
          command.slice(0, rows.length > 5 ? 40 : 300), envValues)));
      }
    }
    lines.push(T("schedule_hint"));
    lines.push(bashPre(
      "/schedule add every 30m df -h\n" +
      "/schedule add daily 03:30 uptime\n/schedule del 1"));
    await editOrSend(chatId, messageId, lines.join("\n"), null);
  }

  async function createSchedule(chatId, server, specText, command,
      messageId = null) {
    const spec = parseScheduleSpec(specText);
    if (!spec) {
      await showSchedules(chatId, server, T("schedule_bad"), messageId);
      return;
    }
    const mine = await store.listSchedules(server.id);
    const all = await store.listSchedules();
    if (mine.length >= MAX_SCHEDULES_PER_SERVER ||
        all.length >= MAX_SCHEDULES_TOTAL) {
      await showSchedules(chatId, server, T("schedule_full"), messageId);
      return;
    }
    const id = newId();
    const nextRun = nextScheduleRun(spec);
    await store.addSchedule({
      id, server_id: server.id, spec: specText,
      command_enc: await encryptJson(
        { command }, credKey, `sched:${id}`),
      next_run: nextRun, last_run: null, last_status: null,
      created_at: Date.now(),
    });
    await showSchedules(chatId, server,
      T("schedule_added", server.name, tehranStamp(nextRun)),
      messageId);
  }

  async function handleSchedule(chatId, server, arg) {
    const text = arg.trim();
    if (!text || text.toLowerCase() === "list") {
      await showSchedules(chatId, server);
      return;
    }
    let m = text.match(/^(?:del|delete|remove)\s+(\d+)$/i);
    if (m) {
      const rows = await store.listSchedules(server.id);
      const row = rows[Number(m[1]) - 1];
      if (!row) {
        await showSchedules(chatId, server, T("schedule_not_found"));
        return;
      }
      await store.deleteSchedule(row.id);
      await showSchedules(chatId, server, T("schedule_deleted"));
      return;
    }
    m = text.match(
      /^add\s+(every\s+\d{1,5}\s*[mhd]|daily\s+\d{1,2}:\d{2}|cron\s+\S+(?:\s+\S+){4})\s+([\s\S]+)$/i);
    if (!m) {
      await showSchedules(chatId, server, T("schedule_bad"));
      return;
    }
    const specText = m[1].replace(/\s+/g, " ").trim();
    const command = m[2].trim();
    if (!parseScheduleSpec(specText) || !command ||
        command.length > 4000) {
      await showSchedules(chatId, server, T("schedule_bad"));
      return;
    }
    if (isDangerousCommand(command)) {
      await askDangerConfirm(chatId, server, command, {
        kind: "schedule_add", spec: specText,
        note: T("schedule_danger_note"),
      });
      return;
    }
    await createSchedule(chatId, server, specText, command);
  }

  // ---- cron: alerts + schedules (Worker scheduled() handler)

  let cronRunning = false;
  async function runCron(now = Date.now()) {
    if (cronRunning) return;
    cronRunning = true;
    try {
      await loadLanguage();
      await loadSettings();
      const owner = await cachedOwner();
      if (owner === null) return;
      const chatId = owner;

      // Scheduled commands due now. Missed runs are skipped: the
      // next run is computed from now before executing, which
      // also claims the row against a double cron fire.
      const due = (await store.listSchedules())
        .filter((row) => row.next_run <= now);
      await runCapped(due, MULTI_CONCURRENCY, async (row) => {
        const spec = parseScheduleSpec(row.spec);
        const nextRun = spec
          ? nextScheduleRun(spec, now) : now + 86400000;
        await store.updateScheduleRun(row.id, nextRun, now, "running");
        const server = await store.getServer(row.server_id);
        if (!server) {
          await store.deleteSchedule(row.id).catch(() => {});
          return;
        }
        const command = await decryptCommand(
          row.command_enc, `sched:${row.id}`);
        if (!command) {
          await store.updateScheduleRun(
            row.id, nextRun, now, "unreadable");
          return;
        }
        const started = Date.now();
        let cred = null;
        try {
          const resolved = await resolveCred(server);
          if (!resolved.cred) throw new Error(resolved.error);
          cred = resolved.cred;
          const vars = await loadEnvVars(server);
          const envValues = vars.map((v) => v.value).filter(Boolean);
          const prefix = envPrefix(vars);
          const result = await ssh.execCommand(
            resolved.cred, prefix + command, {
              expectedFingerprint: server.host_fingerprint,
              cwd: server.cwd ?? "",
              timeoutMs: MULTI_TIMEOUT_MS,
            });
          const ms = Date.now() - started;
          // The owner may have deleted the server or this
          // schedule while it ran (cron is not in the update
          // queue): no orphan history, no report for a thing
          // that no longer exists (round 13).
          const stillServer = await store.getServer(server.id)
            .catch(() => null);
          const stillSchedule = (await store.listSchedules(server.id)
            .catch(() => [])).some((r) => r.id === row.id);
          if (!stillServer || !stillSchedule) return;
          await maybePin(server, cred, result);
          await recordHistory(server.id, command).catch(() => {});
          await store.updateScheduleRun(
            row.id, nextRun, now, `exit ${result.code}`);
          const body = [
            maskedOutput(result.stdout, envValues, MAX_OUTPUT_CHARS),
            tidyOutput(result.stderr)
              ? `${T("stderr_label")}\n` +
                maskedOutput(result.stderr, envValues, MAX_OUTPUT_CHARS)
              : ""]
            .filter(Boolean).join("\n");
          const meta = exitHtml(result.code, ms);
          if (body.length > LONG_OUTPUT_CHARS) {
            await tg.sendDocument(
              chatId, "scheduled-output.txt",
              new TextEncoder().encode(body.slice(0, MAX_OUTPUT_CHARS)),
              T("schedule_report", esc(server.name)) +
                (exitText(result.code, ms)
                  ? `\n${exitText(result.code, ms)}` : ""));
          } else {
            // sendRich, not editOrSend: an unsolicited cron report
            // must never clear the owner's in-progress wizard or
            // confirmation card (round 12).
            await tg.sendRich(chatId, [
              T("schedule_report", esc(server.name)),
              ...framedOutput(
                outputHeaderText(server, null, result.cwd || server.cwd),
                body || T("no_output")),
              ...(meta ? [meta] : []),
            ].join("\n"), null, rtlOpts());
          }
        } catch (err) {
          await store.updateScheduleRun(
            row.id, nextRun, now, "failed").catch(() => {});
          const stillThere = await store.getServer(server.id)
            .catch(() => null);
          if (stillThere) {
            await tg.sendRich(chatId,
              T("schedule_failed", esc(server.name),
                batchErrorText(err, cred)), null, rtlOpts());
          }
        }
      });

      // Alert checks, deduped by stored firing state; quiet
      // hours defer both the message and the state change.
      const configs = (await store.listAlertConfigs())
        .filter((row) => normalizeAlertConfig(row.config).enabled);
      await runCapped(configs, MULTI_CONCURRENCY, async (row) => {
        const cfg = normalizeAlertConfig(row.config);
        const server = await store.getServer(row.server_id);
        if (!server) return;
        let reading;
        let cred = null;
        try {
          const resolved = await resolveCred(server);
          if (!resolved.cred) throw new Error(resolved.error);
          cred = resolved.cred;
          const result = await ssh.execCommand(
            cred, alertProbeScript(cfg.service), {
              expectedFingerprint: server.host_fingerprint,
              cwd: "", timeoutMs: 30000,
            });
          await maybePin(server, cred, result);
          reading = parseAlertProbe(result.stdout);
          await store.setServerStatus(server.id, true, Date.now())
            .catch(() => {});
        } catch (err) {
          // Credential/jump/host-key failures are not "server
          // down": they alert as auth, once, instead of flapping
          // the down state (and marking the server offline).
          reading = err?.name === "AuthError" ||
              err?.name === "HostKeyChanged" ||
              err?.message === "jump_missing" ||
              err?.message === "cred_unreadable"
            ? { authError: true } : { down: true };
          if (reading.down) {
            await store.setServerStatus(server.id, false, Date.now())
              .catch(() => {});
          }
        }
        // Re-read before acting on the probe: if the owner
        // toggled/edited alerts or deleted the server while the
        // probe ran, this stale snapshot must neither send an
        // alert they just turned off nor overwrite their new
        // config/state (or resurrect a deleted server's row).
        // The next cron re-evaluates from the fresh row.
        const fresh = await store.getAlertConfig(server.id)
          .catch(() => null);
        const freshServer = await store.getServer(server.id)
          .catch(() => null);
        if (!fresh || !freshServer ||
            JSON.stringify(normalizeAlertConfig(fresh.config)) !==
              JSON.stringify(cfg) ||
            JSON.stringify(fresh.state ?? {}) !==
              JSON.stringify(row.state ?? {})) {
          return;
        }
        const evaluated = evaluateAlerts(
          cfg, row.state?.firing ?? {}, reading, {
            now,
            lastAlertAt: row.state?.lastAlertAt ?? {},
            suppressed: row.state?.suppressed ?? [],
          });
        const { firing, alerts, recoveries } = evaluated;
        const nextState = {
          firing,
          lastAlertAt: evaluated.lastAlertAt,
          suppressed: evaluated.suppressed,
        };
        // Quiet hours defer the state change too, not just the
        // message: saving a suppressed/firing transition during
        // quiet would swallow the deferred alert after quiet.
        if (inQuietHours(cfg.quiet, now)) return;
        if (!alerts.length && !recoveries.length) {
          await store.setAlertConfig(
            server.id, cfg, nextState).catch(() => {});
          return;
        }
        // State is saved only after every message actually sent:
        // a Telegram failure must retry next cron, not mark the
        // alert delivered and lose it until recovery.
        let delivered = true;
        for (const alert of alerts) {
          const key = `alert_fired_${alert.kind}`;
          const text = alert.kind === "disk"
            ? T(key, esc(server.name), alert.value, cfg.diskPct)
            : alert.kind === "mem"
              ? T(key, esc(server.name), alert.value, cfg.memPct)
              : T(key, esc(server.name));
          const sent = await tg.sendRich(chatId, text, null, rtlOpts())
            .catch(() => null);
          if (!sent) delivered = false;
        }
        for (const recovery of recoveries) {
          const sent = await tg.sendRich(chatId,
            T("alert_recovered", esc(server.name),
              T(`alert_kind_${recovery.kind}`)),
            null, rtlOpts()).catch(() => null);
          if (!sent) delivered = false;
        }
        if (delivered) {
          await store.setAlertConfig(server.id, cfg, nextState);
        }
      });
    } finally {
      cronRunning = false;
    }
  }

  // ------------------------------------------------------------ fixed commands

  const QUICK_BY_COMMAND = {
    status: "status", memory: "mem", disk: "disk",
    uptime: "uptime", logs: "logs",
  };

  async function handleBotCommand(chatId, name, state, arg = "",
      messageId = null) {
    if (name === "start" || name === "menu") {
      if (state?.step === "ready" && state.serverId) {
        const server = await store.getServer(state.serverId);
        if (server) { await showServer(chatId, null, server); return; }
      }
      if (state?.step !== "ready") await store.setState(null);
      await showMenu(chatId);
      return;
    }
    if (name === "servers") {
      if (state?.step !== "ready") await store.setState(null);
      await showMenu(chatId, null, "", false, arg.trim());
      return;
    }
    if (name === "stopfollow") {
      const stopped = await stopFollow("stopped");
      if (!stopped) {
        await editOrSend(chatId, null, T("follow_none"), null);
      }
      return;
    }
    if (name === "addserver") {
      await startAddWizard(chatId);
      return;
    }
    if (name === "sessions") {
      await showSessions(chatId);
      return;
    }
    if (name === "endsession" || CONTROL_BYTES[name] || name === "keepalive") {
      await loadSessionMeta();
      let sess = activeSession();
      if ((name === "endsession" || name === "keepalive") && arg.trim()) {
        const wanted = Number(arg.trim());
        sess = openSessions().find((x) => x.number === wanted) ?? null;
      }
      if (!sess) {
        await editOrSend(chatId, null, T("session_none"), null);
        return;
      }
      if (name === "endsession") {
        await closeSession(sess, "closed");
      } else if (name === "keepalive") {
        sess.keepAlive = !sess.keepAlive;
        touchSession(sess);
        await persistSessionMeta().catch(() => {});
        await editOrSend(chatId, null,
          T(sess.keepAlive ? "keepalive_on" : "keepalive_off", sess.number),
          null);
      } else {
        if (name === "ctrlc") sess.ctrlCAt = Date.now();
        await writeSession(sess, CONTROL_BYTES[name]);
      }
      return;
    }
    if (name === "help") {
      await showHelp(chatId);
      return;
    }
    if (name === "settings") {
      await showSettings(chatId);
      return;
    }
    if (name === "language" || name === "lang") {
      const wanted = arg.trim().toLowerCase();
      if (wanted === "fa" || wanted === "en") {
        await setLanguage(chatId, null, wanted);
      } else {
        await showLanguage(chatId);
      }
      return;
    }
    if (name === "cancel") {
      const server = state?.serverId ? await store.getServer(state.serverId) : null;
      if (server) {
        await store.setState({ step: "ready", serverId: server.id });
        await showServer(chatId, null, server, T("cancelled"));
      } else {
        await store.setState(null);
        await showMenu(chatId, null, T("cancelled"));
      }
      return;
    }
    if (name === "all" || name === "group") {
      const servers = await store.listServers();
      if (name === "all") {
        const command = arg.trim();
        if (!command) {
          await editOrSend(chatId, null, T("all_usage"), null);
          return;
        }
        const targets = [];
        for (const listed of servers) {
          const full = await store.getServer(listed.id);
          if (full) targets.push(full);
        }
        await handleMulti(chatId, targets, command);
        return;
      }
      const m = arg.trim().match(/^(\S+)\s+([\s\S]+)$/);
      if (!m) {
        await editOrSend(chatId, null, T("group_usage"), null);
        return;
      }
      const tag = m[1].replace(/^#/, "").toLowerCase();
      const targets = [];
      for (const listed of servers) {
        if (parseTags(listed.tags)
            .some((t) => t.toLowerCase() === tag)) {
          const full = await store.getServer(listed.id);
          if (full) targets.push(full);
        }
      }
      if (!targets.length) {
        await editOrSend(chatId, null,
          T("group_no_match", esc(m[1])), null);
        return;
      }
      await handleMulti(chatId, targets, m[2].trim());
      return;
    }
    if (name === "genkey") {
      const server = state?.serverId
        ? await store.getServer(state.serverId) : null;
      await handleGenkey(chatId, server, arg);
      return;
    }
    if (name === "backup") {
      await store.setState({
        step: "backup_pw",
        serverId: state?.step === "ready" ? state.serverId : null,
        ts: Date.now(),
      });
      await ask(chatId, null, T("backup_ask_password"));
      return;
    }
    if (name === "restore") {
      await store.setState({
        step: "restore_file",
        serverId: state?.step === "ready" ? state.serverId : null,
        ts: Date.now(),
      });
      await ask(chatId, null, T("restore_ask_file"));
      return;
    }
    if (name === "importsv") {
      await store.setState({
        step: "importsv_file",
        serverId: state?.step === "ready" ? state.serverId : null,
        ts: Date.now(),
      });
      await ask(chatId, null, T("importsv_ask_file"));
      return;
    }
    // Server-scoped commands act on the currently selected server.
    const server = state?.serverId ? await store.getServer(state.serverId) : null;
    if (!server) {
      await store.setState(null);
      await showMenu(chatId, null, T("pick_server_first"));
      return;
    }
    if (name === "deleteserver") {
      // Two-step: the confirm buttons are a real choice; deleting
      // wipes the stored credentials and pinned commands.
      await store.setState({
        step: "del_confirm", serverId: server.id, ts: Date.now(),
      });
      await ask(chatId, null, T("delete_ask", server.name), [[
        { text: T("btn_delete_yes"), callback_data: callbackData("delok", server.id) },
        { text: T("btn_no"), callback_data: callbackData("srv", server.id) },
      ]]);
      return;
    }
    await store.setState({ step: "ready", serverId: server.id });
    if (name === "session") {
      const active = activeSession();
      if (active && active.serverId !== server.id) {
        // /session shows the active tab; /newsession opens here.
        await store.setState({ step: "ready", serverId: active.serverId });
        active.dirty = true;
        await flushSession(active);
        return;
      }
      await ensureSession(chatId, server);
      return;
    }
    if (name === "newsession") {
      await openSession(chatId, server, { forceNew: true });
      return;
    }
    if (name === "oneshot") {
      const command = arg.trim();
      if (!command) {
        await editOrSend(chatId, null, T("oneshot_usage"), null);
        return;
      }
      await runOnServer(chatId, server, command);
      return;
    }
    if (name === "info") {
      await showServer(chatId, null, server);
      return;
    }
    if (QUICK_BY_COMMAND[name]) {
      const q = QUICK[QUICK_BY_COMMAND[name]];
      const command = typeof q.command === "function"
        ? q.command(lang) : q.command;
      await runOnServer(chatId, server, command, {
        labelKey: q.labelKey, recordLast: false, checkDanger: false,
        quickKind: QUICK_BY_COMMAND[name],
      });
      return;
    }
    if (name === "files") {
      await showFiles(chatId, null, server, server.cwd || ".");
      return;
    }
    if (name === "pins") {
      await showFavorites(chatId, null, server);
      return;
    }
    if (name === "snippets") {
      await showSnippets(chatId, null, server);
      return;
    }
    if (name === "snippet" || name === "snip") {
      const text = arg.trim();
      const add = text.match(/^add\s+(\S+)(?:\s+([\s\S]+))?$/i);
      const del = text.match(/^(?:del|delete|remove)\s+(\S+)$/i);
      if (name === "snippet" && add) {
        const [, snipName, inlineBody] = add;
        if (!SNIPPET_NAME_RE.test(snipName)) {
          await showSnippets(chatId, null, server, T("snip_bad_name"));
          return;
        }
        if (inlineBody) {
          await addSnippet(chatId, null, server, snipName, inlineBody);
        } else {
          await store.setState({
            step: "snip_add", serverId: server.id, name: snipName,
            ts: Date.now(),
          });
          await ask(chatId, null, T("snip_ask_body", snipName));
        }
        return;
      }
      if (name === "snippet" && del) {
        const rows = await store.listSnippets(server.id);
        const row = rows.find((r) => r.name === del[1]);
        if (!row) {
          await showSnippets(chatId, null, server,
            T("snip_not_found", del[1]));
          return;
        }
        await store.deleteSnippet(row.id);
        await showSnippets(chatId, null, server, T("snip_removed", del[1]));
        return;
      }
      if (!text || text.toLowerCase() === "list") {
        await showSnippets(chatId, null, server);
        return;
      }
      const rows = await store.listSnippets(server.id);
      const row = rows.find((r) => r.name === text.split(/\s+/)[0]);
      if (!row) {
        await showSnippets(chatId, null, server, T("snip_not_found", text));
        return;
      }
      await runSnippet(chatId, null, server, row);
      return;
    }
    if (name === "history") {
      if (arg.trim().toLowerCase() === "clear") {
        await store.clearHistory(server.id);
        await showHistory(chatId, null, server, "", T("history_cleared"));
        return;
      }
      await showHistory(chatId, null, server, arg.trim());
      return;
    }
    if (name === "security") {
      await showSecurity(chatId, server);
      return;
    }
    if (name === "follow") {
      await startFollow(chatId, server, arg);
      return;
    }
    if (name === "tag") {
      await handleTag(chatId, server, arg);
      return;
    }
    if (name === "transcript") {
      await showTranscript(chatId, server);
      return;
    }
    if (name === "startup") {
      await handleStartup(chatId, server, arg);
      return;
    }
    if (name === "env") {
      await handleEnv(chatId, server, arg, messageId);
      return;
    }
    if (name === "tmux") {
      await handleMux(chatId, server, arg);
      return;
    }
    if (name === "download") {
      if (!arg.trim()) {
        await editOrSend(chatId, null, T("download_usage"), null);
        return;
      }
      await downloadFlow(chatId, server, arg.trim());
      return;
    }
    if (name === "upload") {
      await store.setState({
        step: "upload_wait", serverId: server.id,
        target: arg.trim() || null, ts: Date.now(),
      });
      await ask(chatId, null, T("upload_guide"));
      return;
    }
    if (name === "edit") {
      if (!arg.trim()) {
        await editOrSend(chatId, null, T("edit_usage"), null);
        return;
      }
      await editStart(chatId, server, arg.trim());
      return;
    }
    if (name === "alerts") {
      await handleAlerts(chatId, server, arg);
      return;
    }
    if (name === "schedule") {
      await handleSchedule(chatId, server, arg);
      return;
    }
    const last = server.last_command_enc
      ? await decryptCommand(server.last_command_enc, `last:${server.id}`)
      : null;
    if (!last) {
      await showServer(chatId, null, server, T("no_command_yet"));
      return;
    }
    if (name === "pin") {
      await addFavorite(chatId, null, server, last);
      return;
    }
    if (name === "repeat") {
      await runOnServer(chatId, server, last, { showCommand: true });
    }
  }

  // ------------------------------------------------------------ callbacks

  async function handleCallback(chatId, messageId, data) {
    const cb = parseCallback(data);
    if (!cb) return;
    const state = await store.getState();
    const serverById = async (id) => store.getServer(id);

    // Expired flows die on callbacks too, not only on text: a stale
    // delete/hostkey/summary button must not act days later.
    if (state?.ts && state.step !== "ready" &&
        Date.now() - state.ts > 30 * 60000 &&
        !["menu", "cancel", "refresh", "lang"].includes(cb.action)) {
      await store.setState(null);
      await showMenu(chatId, messageId, T("flow_expired"));
      return;
    }
    // A stale button must not silently destroy an in-progress
    // wizard, favorite-add or danger confirmation.
    const inProgress = state && state.step !== "ready";
    if (inProgress) {
      const allowed = {
        danger_confirm: ["dangerok", "dangercancel", "srv", "cancel", "lang"],
        fav_add: ["cancel", "lang"],
        summary: ["addok", "cancel", "lang"],
        sudo_choice: ["sudoyes", "sudono", "cancel", "lang"],
        auth_choice: ["authpw", "authkey", "authfile", "authgenkey", "cancel", "lang"],
        port: ["portdef", "cancel", "lang"],
        del_confirm: ["delok", "srv", "cancel", "lang"],
        hostkey_confirm: ["hkok", "srv", "cancel", "lang"],
        jump_choice: ["jumpnone", "jumppick", "cancel", "lang"],
        genkey_pick: ["genkeypick", "cancel", "lang"],
        mux_kill: ["confirmok", "confirmcancel", "cancel", "lang"],
        upload_overwrite: ["confirmok", "confirmcancel", "cancel", "lang"],
        edit_write: ["confirmok", "confirmcancel", "cancel", "lang"],
        genkey_install: ["confirmok", "confirmcancel", "cancel", "lang"],
        genkey_use: ["confirmok", "confirmcancel", "cancel", "lang"],
        restore_confirm: ["restore_replace", "restore_merge",
          "confirmcancel", "cancel", "lang"],
        importsv_confirm: ["confirmok", "confirmcancel",
          "cancel", "lang"],
      }[state.step] ?? ["cancel", "lang"];
      if (!allowed.includes(cb.action)) return;
    }

    switch (cb.action) {
      case "menu":
        if (state?.step !== "ready") await store.setState(null);
        await showMenu(chatId, messageId);
        return;
      case "refresh": {
        await store.setState(null);
        const lastRefresh = Number(await store.kvGet("last_probe_refresh") ?? 0);
        if (Date.now() - lastRefresh < 20000) {
          await showMenu(chatId, messageId, T("status_just_checked"));
          return;
        }
        await store.kvSet("last_probe_refresh", String(Date.now()));
        await showMenu(chatId, messageId, "", true);
        return;
      }
      case "help":
        await showHelp(chatId, messageId);
        return;
      case "add":
        await startAddWizard(chatId, messageId);
        return;
      case "cancel": {
        const serverId = state?.serverId;
        await store.setState(null);
        const server = serverId ? await serverById(serverId) : null;
        if (server) {
          await store.setState({ step: "ready", serverId: server.id });
          await showServer(chatId, messageId, server, T("cancelled"));
        } else {
          await showMenu(chatId, messageId, T("cancelled"));
        }
        return;
      }
      case "srv": {
        const server = await serverById(cb.id);
        if (!server) { await showMenu(chatId, messageId); return; }
        // Switching server never kills sessions; the newest tab
        // for this server becomes active if one exists.
        const forServer = sessionsForServer(server.id)
          .sort((a, b) => b.lastActivity - a.lastActivity)[0];
        if (forServer) {
          activeSessionId = forServer.uid;
          await persistSessionMeta().catch(() => {});
        }
        await store.setState({ step: "ready", serverId: server.id });
        await showServer(chatId, messageId, server);
        return;
      }
      case "favnew": {
        const server = await serverById(cb.id);
        if (!server) { await showMenu(chatId, messageId); return; }
        await store.setState({ step: "fav_add", serverId: server.id, ts: Date.now() });
        await ask(chatId, messageId,
          T("fav_ask"));
        return;
      }
      case "fav": {
        const fav = await store.getFavorite(cb.id);
        if (!fav) { await showMenu(chatId, messageId); return; }
        const server = await serverById(fav.server_id);
        if (!server) { await showMenu(chatId, messageId); return; }
        const command = await decryptCommand(fav.command_enc, `fav:${fav.id}`);
        if (!command) {
          await showFavorites(chatId, messageId, server, T("fav_not_read"));
          return;
        }
        await store.setState({ step: "ready", serverId: server.id });
        await runOnServer(chatId, server, command, {
          editMessageId: messageId, showCommand: true,
        });
        return;
      }
      case "favdel": {
        const fav = await store.getFavorite(cb.id);
        if (!fav) { await showMenu(chatId, messageId); return; }
        const server = await serverById(fav.server_id);
        await store.deleteFavorite(cb.id);
        if (server) await showFavorites(chatId, messageId, server, T("fav_removed"));
        else await showMenu(chatId, messageId);
        return;
      }
      case "snip": {
        const row = await store.getSnippet(cb.id);
        if (!row) { await showMenu(chatId, messageId); return; }
        const server = await serverById(row.server_id);
        if (!server) { await showMenu(chatId, messageId); return; }
        await store.setState({ step: "ready", serverId: server.id });
        await runSnippet(chatId, messageId, server, row);
        return;
      }
      case "snipdel": {
        const row = await store.getSnippet(cb.id);
        if (!row) { await showMenu(chatId, messageId); return; }
        const server = await serverById(row.server_id);
        await store.deleteSnippet(cb.id);
        if (server) {
          await showSnippets(chatId, messageId, server,
            T("snip_removed", row.name));
        } else await showMenu(chatId, messageId);
        return;
      }
      case "hist": {
        const row = await store.getHistory(cb.id);
        if (!row) { await showMenu(chatId, messageId); return; }
        const server = await serverById(row.server_id);
        if (!server) { await showMenu(chatId, messageId); return; }
        const command = await decryptCommand(row.command_enc, `hist:${row.id}`);
        if (!command) {
          await showHistory(chatId, messageId, server, "",
            T("history_unreadable"));
          return;
        }
        await store.setState({ step: "ready", serverId: server.id });
        await runOnServer(chatId, server, command, {
          editMessageId: messageId, showCommand: true,
        });
        return;
      }
      case "fgo":
      case "fdl":
      case "fview":
      case "fpage":
      case "fup":
      case "fback": {
        if (state?.step !== "ready" || !state.browse_enc || !state.serverId) return;
        const server = await serverById(state.serverId);
        if (!server) { await showMenu(chatId, messageId); return; }
        const browse = await decryptJson(state.browse_enc, credKey, "browse");
        if (!browse || !Array.isArray(browse.entries)) return;
        if (["fgo", "fdl", "fview", "fpage"].includes(cb.action) &&
            cb.gen !== browse.gen) return;
        if (cb.action === "fpage") {
          browse.page = cb.index;
          await renderFiles(chatId, messageId, server, browse);
          return;
        }
        if (cb.action === "fup") {
          await showFiles(chatId, messageId, server, parentPath(browse.path));
          return;
        }
        if (cb.action === "fback") {
          await showFiles(chatId, messageId, server, browse.path);
          return;
        }
        const entry = browse.entries[cb.index];
        if (!entry || !validEntryName(entry.name)) return;
        if (cb.action === "fgo") {
          if (entry.type === "d") {
            await showFiles(chatId, messageId, server, joinPath(browse.path, entry.name));
          } else {
            await showFilePage(chatId, messageId, server, browse, cb.index);
          }
          return;
        }
        if (cb.action === "fdl") {
          await downloadEntry(chatId, messageId, server, browse, cb.index);
          return;
        }
        await viewEntry(chatId, messageId, server, browse, cb.index);
        return;
      }
      case "dangerok": {
        if (state?.step !== "danger_confirm" || !state.serverId ||
            state.nonce !== cb.id) return;
        if (!state.ts || Date.now() - state.ts > DANGER_CONFIRM_MS) {
          await store.setState(null);
          await showMenu(chatId, messageId, T("danger_expired"));
          return;
        }
        const server = await serverById(state.serverId);
        const saved = await decryptJson(state.command_enc, credKey, "danger");
        // One-time: burn the confirmation before running.
        await store.setState(server ? { step: "ready", serverId: server.id } : null);
        if (!server || !saved?.command) { await showMenu(chatId, messageId); return; }
        if (saved.kind === "startup_add") {
          await appendStartup(chatId, messageId, server, saved.command);
          return;
        }
        if (saved.kind === "schedule_add") {
          await createSchedule(
            chatId, server, saved.spec, saved.command, messageId);
          return;
        }
        if (saved.kind === "multi") {
          const targets = [];
          for (const id of saved.targetIds ?? []) {
            const target = await serverById(id);
            if (target) targets.push(target);
          }
          // The confirmation was for exactly this target set; if
          // one was deleted since, run on none and say so rather
          // than silently running a dangerous command on a
          // different set than the owner approved.
          if (targets.length !== (saved.targetIds ?? []).length) {
            await editOrSend(chatId, messageId,
              T("multi_target_gone"), null, { card: false });
            return;
          }
          await runMulti(chatId, targets, saved.command, messageId);
          return;
        }
        if (saved.route === "session") {
          const sess = sessions.get(saved.sessionUid);
          if (!sess || sess.closing ||
              (saved.cwd && sess.cwd !== saved.cwd)) {
            // The exact shell that was confirmed is gone or moved;
            // never run it in a reopened/different shell silently.
            await editOrSend(chatId, messageId,
              T("danger_session_gone"), null);
            return;
          }
          activeSessionId = sess.uid;
          await sendTypedToSession(chatId, sess, saved.command,
            { confirmed: true, reuseMessageId: messageId });
          return;
        }
        await runOnServer(chatId, server, saved.command, {
          labelKey: saved.labelKey || "command",
          editMessageId: messageId,
          checkDanger: false,
          // Snippet-variable runs keep their no-record/masking
          // contract through the confirmation too.
          recordLast: saved.recordLast !== false,
          envInject: saved.recordLast === false ? true : null,
          maskValues: Array.isArray(saved.maskValues)
            ? saved.maskValues : [],
        });
        return;
      }
      case "dangercancel": {
        if (state?.step !== "danger_confirm" || state.nonce !== cb.id) return;
        const server = state.serverId ? await serverById(state.serverId) : null;
        await store.setState(
          server ? { step: "ready", serverId: server.id } : null);
        // The confirm card itself becomes one short cancelled
        // line, dead buttons removed; nothing ran.
        await editOrSend(chatId, messageId,
          T("confirm_cancelled_short"), null);
        return;
      }
      case "delok": {
        if (state?.step !== "del_confirm" || state.serverId !== cb.id) return;
        // Sessions to targets reached through this jump server
        // close too: deleting the jump must not leave a live
        // shell running through a server the owner just removed.
        const dependents = (await store.listServers())
          .filter((sv) => sv.jump_server_id === cb.id)
          .map((sv) => sv.id);
        for (const sess of openSessions()) {
          if (sess.serverId === cb.id ||
              dependents.includes(sess.serverId)) {
            await closeSession(sess, "closed", { notify: false });
          }
        }
        for (const [num, meta] of [...deadSessions]) {
          if (meta.serverId === cb.id) deadSessions.delete(num);
        }
        await persistSessionMeta().catch(() => {});
        lastTranscripts.delete(cb.id);
        if (followState?.serverId === cb.id) await stopFollow("stopped");
        await store.deleteServer(cb.id);
        await store.setState(null);
        await showMenu(chatId, messageId, T("deleted_ok"));
        return;
      }
      case "hkok": {
        if (state?.step !== "hostkey_confirm" || state.serverId !== cb.id) return;
        const server = await serverById(cb.id);
        if (!server) { await showMenu(chatId, messageId); return; }
        await store.updateHostFingerprint(cb.id, state.fingerprint);
        server.host_fingerprint = state.fingerprint;
        const saved = await decryptJson(state.command_enc, credKey, "hostkey");
        await store.setState({ step: "ready", serverId: cb.id });
        if (saved?.kind === "session") {
          await openSession(chatId, server, {
            forceNew: true, slot: saved.slot ?? null,
            keepAlive: Boolean(saved.keepAlive),
          });
        } else if (saved?.command) {
          await runOnServer(chatId, server, saved.command, {
            labelKey: saved.labelKey || "command",
            editMessageId: messageId,
            checkDanger: false,
            recordLast: saved.recordLast !== false,
            envInject: saved.recordLast === false ? true : null,
            maskValues: Array.isArray(saved.maskValues)
              ? saved.maskValues : [],
          });
        } else {
          await showServer(chatId, messageId, server, T("hostkey_saved"));
        }
        return;
      }
      case "portdef": {
        if (state?.step !== "port") return;
        state.draft.port = 22;
        state.step = "user";
        await store.setState(state);
        await ask(chatId, messageId, T("ask_user"), null, wizardStep(4));
        return;
      }
      case "authpw":
      case "authkey":
      case "authfile": {
        if (state?.step !== "auth_choice") return;
        state.step = cb.action === "authpw" ? "password" : "key";
        state.draft.authVia = cb.action;
        await store.setState(state);
        const prompt = cb.action === "authpw"
          ? T("ask_password")
          : cb.action === "authkey"
            ? T("ask_key_text")
            : T("ask_key_file");
        await ask(chatId, messageId, prompt, null, wizardStep(6));
        return;
      }
      case "sudoyes": {
        if (state?.step !== "sudo_choice") return;
        state.step = "sudo_password";
        await store.setState(state);
        await ask(chatId, messageId, T("ask_sudo_password"),
          null, wizardStep(7));
        return;
      }
      case "sudono": {
        if (state?.step !== "sudo_choice") return;
        state.draft.sudo = false;
        await maybeAskJump(chatId, messageId, state);
        return;
      }
      case "addok": {
        if (state?.step !== "summary") return;
        await finishAdd(chatId, state, messageId);
        return;
      }
      case "sesspick": {
        const sess = sessions.get(cb.id);
        if (!sess || sess.closing) { await showSessions(chatId, messageId); return; }
        activeSessionId = sess.uid;
        touchSession(sess, { input: true });
        await store.setState({ step: "ready", serverId: sess.serverId });
        await persistSessionMeta().catch(() => {});
        await showSessions(chatId, messageId);
        return;
      }
      case "sessclose": {
        const sess = sessions.get(cb.id);
        if (sess && !sess.closing) {
          await closeSession(sess, "closed", { notify: false });
        }
        await showSessions(chatId, messageId);
        return;
      }
      case "lang": {
        await setLanguage(chatId, messageId, cb.lang);
        return;
      }
      case "set": {
        const next = applySetting(settings, cb.key, cb.value);
        if (!next) return;
        settings = next;
        await store.setSettings(settings);
        await showSettings(chatId, messageId);
        return;
      }
      case "jumpnone": {
        if (state?.step !== "jump_choice") return;
        state.draft.jumpServerId = null;
        state.draft.jumpName = null;
        await showSummary(chatId, messageId, state);
        return;
      }
      case "jumppick": {
        if (state?.step !== "jump_choice") return;
        const jump = await serverById(cb.id);
        if (!jump || jump.jump_server_id) return;
        state.draft.jumpServerId = jump.id;
        state.draft.jumpName = jump.name;
        await showSummary(chatId, messageId, state);
        return;
      }
      case "authgenkey": {
        if (state?.step !== "auth_choice") return;
        const keys = await store.listGenKeys();
        if (!keys.length) return;
        state.step = "genkey_pick";
        await store.setState(state);
        await ask(chatId, messageId, T("genkey_pick_wizard"),
          keys.slice(0, 20).map((key) => [{
            text: key.name,
            callback_data: callbackData("genkeypick", key.id),
          }]), wizardStep(6));
        return;
      }
      case "genkeypick": {
        if (state?.step !== "genkey_pick") return;
        const key = await store.getGenKey(cb.id);
        if (!key) return;
        const saved = await decryptJson(
          key.private_enc, credKey, `genkey:${key.id}`);
        if (!saved?.privateKey) return;
        state.draft.authType = "key";
        await setSecret(state, { privateKey: saved.privateKey });
        await askSudo(chatId, messageId, state);
        return;
      }
      case "confirmok":
      case "confirmcancel":
      case "restore_replace":
      case "restore_merge": {
        const confirmSteps = [
          "mux_kill", "upload_overwrite", "edit_write",
          "genkey_install", "genkey_use", "restore_confirm",
          "importsv_confirm",
        ];
        if (!confirmSteps.includes(state?.step) ||
            state.nonce !== cb.id) return;
        // The action must match the step: a restore button can
        // never confirm an upload, and a generic confirm can
        // never trigger a restore.
        const isRestoreAction = cb.action === "restore_replace" ||
          cb.action === "restore_merge";
        if (isRestoreAction !== (state.step === "restore_confirm") &&
            cb.action !== "confirmcancel") return;
        const hold = holdGet(cb.id);
        holdDrop(cb.id);
        const server = state.serverId
          ? await serverById(state.serverId) : null;
        await store.setState(server
          ? { step: "ready", serverId: server.id } : null);
        if (cb.action === "confirmcancel") {
          await editOrSend(chatId, messageId,
            T("confirm_cancelled_short"), null);
          return;
        }
        if (!hold) {
          await editOrSend(chatId, messageId,
            state.step === "restore_confirm"
              ? T("restore_expired")
              : state.step === "importsv_confirm"
                ? T("importsv_expired")
                : state.step === "edit_write"
                  ? T("edit_expired") : T("upload_expired"), null);
          return;
        }
        if (state.step === "restore_confirm") {
          await applyRestore(chatId, hold.payload,
            cb.action === "restore_replace" ? "replace" : "merge",
            messageId, state.serverId ?? null);
          return;
        }
        if (state.step === "importsv_confirm") {
          await applyRestore(chatId, hold.payload, "merge",
            messageId, state.serverId ?? null);
          return;
        }
        if (!server) { await showMenu(chatId, messageId); return; }
        if (state.step === "mux_kill") {
          const cred = await getCred(chatId, server);
          if (!cred) return;
          try {
            // Re-probe at confirm time: the exact session the
            // owner approved must still exist (same screen
            // pid.name id). If it vanished and a same-prefix or
            // same-name session took its place, kill nothing.
            const probeResult = await execInternal(
              chatId, server, cred, MUX_PROBE_SCRIPT);
            const probe = parseMuxProbe(probeResult.stdout);
            const still = probe[hold.tool]?.sessions
              .find((x) => x.name === hold.name &&
                (hold.tool !== "screen" || !hold.id || x.id === hold.id));
            if (!still) {
              await editOrSend(chatId, messageId,
                T("mux_not_found", esc(hold.name)), null);
              return;
            }
            const result = await execInternal(chatId, server, cred,
              muxCommand(hold.tool, "kill", hold.name, hold.id ?? null));
            await editOrSend(chatId, messageId, result.code === 0
              ? T("mux_killed", esc(hold.name))
              : T("mux_failed", esc(server.name)), null);
          } catch (err) {
            await editOrSend(chatId, messageId, [
              T("mux_failed", esc(server.name)),
              esc(sshErrorText(err)),
            ].join("\n"), null);
          }
          return;
        }
        if (state.step === "upload_overwrite") {
          const cred = await getCred(chatId, server);
          if (!cred) return;
          await doUpload(chatId, server, cred, hold.path, hold.bytes,
            messageId);
          return;
        }
        if (state.step === "edit_write") {
          await editWrite(chatId, server, hold, messageId);
          return;
        }
        if (state.step === "genkey_install") {
          await genkeyInstall(chatId, server, hold, messageId);
          return;
        }
        if (state.step === "genkey_use") {
          await genkeyUse(chatId, server, hold, messageId);
          return;
        }
        return;
      }
      default:
        return;
    }
  }

  // ------------------------------------------------------------ updates

  let queue = Promise.resolve();
  // Queued updates that switch session/server/state: fast-path
  // input must not overtake them and land in the wrong shell.
  let queuedSwitches = 0;
  const SWITCH_COMMANDS = new Set([
    "session", "newsession", "servers", "menu", "start",
    "addserver", "deleteserver", "language", "lang", "cancel",
    "keepalive", "settings", "snippets", "snippet", "snip",
    "history", "security", "follow", "stopfollow", "tag",
    "transcript", "startup", "env",
    "tmux", "download", "upload", "edit", "alerts", "all", "group",
    "genkey", "backup", "restore", "importsv", "schedule",
  ]);
  const SWITCH_CALLBACKS = new Set([
    "sesspick", "sessclose", "srv", "dangerok", "delok", "hkok",
    "menu", "cancel", "add", "lang",
  ]);
  function isSwitchUpdate(update) {
    const cbData = update?.callback_query?.data;
    if (typeof cbData === "string") {
      return SWITCH_CALLBACKS.has(cbData.split(":")[1]);
    }
    const match = (update?.message?.text ?? "").trim()
      .match(/^\/([a-z]+)(?:@[A-Za-z0-9_]+)?(?:\s|$)/);
    return Boolean(match && SWITCH_COMMANDS.has(match[1]));
  }
  // Bounded queue: a flood must not grow an unbounded promise
  // chain (each entry pins its update) or bury the owner's real
  // command behind thousands of stranger updates (round 12).
  // Excess updates are dropped silently; Telegram already got
  // its webhook ack, and the owner rate limit is 60/min anyway.
  let queuedCount = 0;
  const MAX_QUEUED_UPDATES = 100;
  function enqueue(update, opts) {
    if (queuedCount >= MAX_QUEUED_UPDATES) return Promise.resolve();
    queuedCount += 1;
    const switching = isSwitchUpdate(update);
    if (switching) queuedSwitches += 1;
    const run = queue.then(() => handleUpdateInner(update, opts));
    queue = run.catch(() => {}).then(() => {
      queuedCount -= 1;
      if (switching) queuedSwitches -= 1;
    });
    return run;
  }
  // In-memory flood gate before any store access: the persisted
  // owner rate limit only runs once an update is dequeued, so a
  // 10k-update flood would otherwise do 10k kv reads/writes
  // (owner check, duplicate id, rate counter) before being
  // refused. 120/min/sender is twice the owner's processed
  // limit, so legitimate use never sees it.
  const floodGate = new Map();
  function floodOk(fromId) {
    if (typeof fromId !== "number") return true;
    const now = Date.now();
    let rec = floodGate.get(fromId);
    if (!rec || now - rec.start >= 60000) {
      rec = { start: now, count: 0 };
      floodGate.set(fromId, rec);
      if (floodGate.size > 500) floodGate.clear();
    }
    rec.count += 1;
    return rec.count <= 120;
  }
  // Owner id never changes once claimed; cache it so the fast
  // path and KI answers do not hit D1 per message.
  let ownerCache = null;
  async function cachedOwner() {
    if (ownerCache !== null) return ownerCache;
    const owner = await store.getOwner();
    if (owner !== null) ownerCache = owner;
    return owner;
  }
  // Owner rate limit serialized in-DO: parallel fast-path updates
  // cannot all read the same counter and pass together.
  let rateChain = Promise.resolve();
  function ownerRateOk(owner) {
    rateChain = rateChain.then(() =>
      store.rateHit(`owner:${owner}`, 60, 60000)).catch(() => false);
    return rateChain;
  }

  function handleUpdate(update) {
    const message = update?.message;
    const fromId = message?.from?.id ?? update?.callback_query?.from?.id;
    if (!floodOk(fromId)) return Promise.resolve();
    if (pendingKi && typeof message?.text === "string") {
      return handleKiAnswer(update);
    }
    // Live-session input and control keys bypass the serialized
    // queue: /ctrlc must reach the shell even while another update
    // (a long one-shot command, a summary gather) is still running.
    if (activeSession() &&
        message?.chat?.type === "private" &&
        typeof message.text === "string") {
      const match = message.text.trim()
        .match(/^\/([a-z]+)(?:@[A-Za-z0-9_]+)?(?:\s+([\s\S]*))?$/);
      const isControl = match &&
        (match[1] === "endsession" || CONTROL_BYTES[match[1]]);
      const isKnown = match &&
        (BOT_COMMAND_NAMES.includes(match[1]) || match[1] === "lang");
      if ((isControl || (!isKnown && !looksLikeSecret(message.text))) &&
          queuedSwitches === 0) {
        return handleSessionFastUpdate(update, match?.[1] ?? null);
      }
    }
    return enqueue(update);
  }

  async function handleSessionFastUpdate(update, commandName) {
    const message = update.message;
    // Owner check before duplicate persistence: stranger spam
    // must not write kv.
    const owner = await cachedOwner();
    if (owner === null || message.from?.id !== owner) return;
    if (await isDuplicate(update)) return;
    await loadLanguage();
    await loadSettings();
    if (!(await ownerRateOk(owner))) return;
    const sess = activeSession();
    if (!sess) return;
    if (commandName) {
      // Control/close changes shell context: burn any pending
      // dangerous confirmation so it cannot run afterwards.
      const st = await store.getState();
      if (st?.step === "danger_confirm") {
        await store.setState(
          st.serverId ? { step: "ready", serverId: st.serverId } : null);
        if (st.confirmMessageId) {
          try {
            await tg.deleteMessage(message.chat.id, st.confirmMessageId);
          } catch { /* gone */ }
        }
      }
    }
    if (commandName === "endsession") {
      const arg = message.text.trim().split(/\s+/)[1];
      const target = arg
        ? openSessions().find((x) => x.number === Number(arg))
        : sess;
      if (target) await closeSession(target, "closed");
      return;
    }
    if (commandName && CONTROL_BYTES[commandName]) {
      if (commandName === "ctrlc") sess.ctrlCAt = Date.now();
      await writeSession(sess, CONTROL_BYTES[commandName]);
      return;
    }
    // Plain typed input only goes to the shell in the ready state;
    // wizard/confirmation answers keep their queued meaning.
    const state = await store.getState();
    if (state?.step !== "ready" || state.serverId !== sess.serverId) {
      return enqueue(update, { alreadyDeduped: true, alreadyRated: true });
    }
    await sendTypedToSession(message.chat.id, sess, message.text);
  }

  // Duplicate tracking that tolerates the fast path overtaking a
  // queued update: ids seen in this DO lifetime dedupe exactly,
  // and only ids at/below the persisted baseline from before this
  // lifetime count as replays.
  const seenUpdateIds = new Set();
  let updateBaseline = null;
  let updateBaselinePromise = null;
  let highestUpdateId = 0;
  // Highest id evicted from the seen set: anything at/below it is
  // a replay, so eviction cannot resurrect an old duplicate
  // after 1000 newer updates (round 13).
  let evictedUpdateFloor = 0;
  let updateIdChain = Promise.resolve();
  async function isDuplicate(update) {
    const id = update?.update_id;
    if (typeof id !== "number") return false;
    if (seenUpdateIds.has(id) || id <= evictedUpdateFloor) return true;
    seenUpdateIds.add(id);
    if (seenUpdateIds.size > 1000) {
      const evicted = seenUpdateIds.values().next().value;
      seenUpdateIds.delete(evicted);
      if (evicted > evictedUpdateFloor) evictedUpdateFloor = evicted;
    }
    if (updateBaseline === null) {
      updateBaselinePromise ??= store.kvGet("last_update_id")
        .then((v) => Number(v ?? 0) || 0)
        .catch(() => 0);
      updateBaseline = await updateBaselinePromise;
      highestUpdateId = Math.max(highestUpdateId, updateBaseline);
      if (id <= updateBaseline) return true;
    }
    if (id > highestUpdateId) {
      highestUpdateId = id;
      const value = String(id);
      updateIdChain = updateIdChain.then(() =>
        store.kvSet("last_update_id", value)).catch(() => {});
      await updateIdChain;
    }
    return false;
  }

  async function handleKiAnswer(update) {
    const message = update.message;
    const owner = await cachedOwner();
    if (message.from?.id !== owner || message.chat?.type !== "private") return;
    if (await isDuplicate(update)) return;
    const pending = pendingKi;
    pendingKi = null;
    const text = message.text.trim();
    if (text === "/cancel") {
      pending.resolve(null);
      return;
    }
    const deleted = await deleteUserMessage(message.chat.id, message.message_id);
    if (!deleted) {
      await tg.sendRich(message.chat.id, T("ki_not_deleted"), null, rtlOpts());
    }
    pending.resolve(message.text);
  }

  function looksLikeSecret(text) {
    return /BEGIN (OPENSSH |RSA |EC |ENCRYPTED )?PRIVATE KEY/.test(text ?? "") ||
      /^(ssh-ed25519|ssh-rsa|ecdsa-sha2-\S+)\s+[A-Za-z0-9+/=]{40,}/.test((text ?? "").trim());
  }

  // A stranger (or a not-yet-claimed sender) who sends a private
  // key or a file gets silence like every stranger — but the
  // secret-bearing message itself is deleted so key material
  // does not sit in the bot's chat history. Deletions are capped
  // per sender in memory so spam cannot turn this into a
  // deleteMessage flood; no kv is written for strangers.
  const strangerDeletes = new Map();
  async function deleteStrangerSecret(chatId, message) {
    if (!message) return;
    const isSecret = Boolean(message.document) ||
      (typeof message.text === "string" && looksLikeSecret(message.text));
    if (!isSecret) return;
    const fromId = message.from?.id;
    const now = Date.now();
    let rec = strangerDeletes.get(fromId);
    if (!rec || now - rec.start > 3600000) {
      rec = { start: now, count: 0 };
      strangerDeletes.set(fromId, rec);
      if (strangerDeletes.size > 200) strangerDeletes.clear();
    }
    if (rec.count >= 10) return;
    rec.count += 1;
    await deleteUserMessage(chatId, message.message_id);
  }

  async function handleUpdateInner(update,
      { alreadyDeduped = false, alreadyRated = false } = {}) {
    const message = update?.message;
    const callback = update?.callback_query;
    const fromId = message?.from?.id ?? callback?.from?.id;
    const chat = message?.chat ?? callback?.message?.chat;
    if (!fromId || !chat || chat.type !== "private") return;
    const chatId = chat.id;

    const owner = await cachedOwner();
    if (owner !== null && fromId === owner) {
      await loadLanguage();
      await loadSettings();
    }
    // Strangers are dropped before duplicate persistence so their
    // spam cannot write kv; the claim path still dedupes below.
    if (owner !== null && fromId !== owner) {
      await deleteStrangerSecret(chatId, message);
      return;
    }
    if (!alreadyDeduped && await isDuplicate(update)) return;
    if (owner === null) {
      // A key/file before claim can never be the claim code;
      // delete it like a stranger secret instead of leaving it.
      if (message?.document ||
          (message?.text && looksLikeSecret(message.text))) {
        await deleteStrangerSecret(chatId, message);
        return;
      }
      if (message?.text && setupCode && setupCode.length >= 32) {
        if (claimGate && !(await claimGate())) return;
        const allowed = await store.rateHit(`claim:${fromId}`, 5, 3600000);
        if (!allowed) return;
        const globalAllowed = await store.rateHit("claim:global", 30, 3600000);
        if (!globalAllowed) return;
        if (timingSafeEqual(message.text.trim(), setupCode)) {
          await deleteUserMessage(chatId, message.message_id);
          await store.setOwner(fromId);
          ownerCache = fromId;
          await ensureCommands();
          await showMenu(chatId, null, T("owner_claimed"));
        }
      }
      return;
    }
    if (!alreadyRated && !(await ownerRateOk(fromId))) return;
    await ensureCommands();
    // The owner's command messages stay in the chat. Only the
    // secret-bearing paths below (credentials, key file, 2FA
    // answers, claim code) delete their message.

    if (callback) {
      await tg.answerCallback(callback.id);
      await handleCallback(chatId, callback.message?.message_id ?? null, callback.data);
      return;
    }
    if (!message) return;

    let state = await store.getState();
    const commandMatch = (message.text ?? "").trim()
      .match(/^\/([a-z]+)(?:@[A-Za-z0-9_]+)?(?:\s+([\s\S]*))?$/);
    if (commandMatch &&
        (BOT_COMMAND_NAMES.includes(commandMatch[1]) ||
         commandMatch[1] === "lang")) {
      const fresh = state?.ts && Date.now() - state.ts > 30 * 60000 &&
        state.step !== "ready" ? null : state;
      await handleBotCommand(
        chatId, commandMatch[1], fresh, commandMatch[2] ?? "",
        message.message_id);
      return;
    }
    if (state?.ts && Date.now() - state.ts > 30 * 60000 &&
        state.step !== "ready") {
      const expiredStep = state.step;
      await store.setState(null);
      state = null;
      // A secret sent after its step expired must still be deleted,
      // never left in chat and never executed as a command.
      if (["password", "key", "passphrase", "sudo_password",
           "backup_pw", "backup_pw2", "restore_pw",
           "importsv_pw", "importsv_vault_pw"].includes(expiredStep) &&
          (message.text || message.document)) {
        await deleteUserMessage(chatId, message.message_id);
        await showMenu(chatId, null, T("wizard_secret_expired"));
        return;
      }
      if (expiredStep === "fav_add" && message.text) {
        await showMenu(chatId, null, T("fav_expired"));
        return;
      }
      if (expiredStep === "env_value" && message.text) {
        await deleteUserMessage(chatId, message.message_id);
        await showMenu(chatId, null, T("flow_expired"));
        return;
      }
      if (["snip_add", "snip_vars"].includes(expiredStep) && message.text) {
        await showMenu(chatId, null, T("flow_expired"));
        return;
      }
      if (["edit_wait", "upload_wait", "restore_file",
           "importsv_file", "importsv_hosts_file"].includes(expiredStep) &&
          (message.text || message.document)) {
        if (message.document) {
          await deleteUserMessage(chatId, message.message_id);
        }
        await showMenu(chatId, null, T("flow_expired"));
        return;
      }
    }
    const text = (message.text ?? "").trim();

    if (message.document && state?.step !== "key") {
      if (state?.step === "importsv_file" ||
          state?.step === "importsv_hosts_file") {
        await deleteUserMessage(chatId, message.message_id);
        let bytes = await tg.downloadFileBytes(
          message.document.file_id, MAX_BACKUP_BYTES);
        let kind = bytes ? classifySvBytes(bytes) : null;
        if (kind === "base64") {
          // A base64 text wrapper around the real file: peel one
          // level and classify the inner payload.
          const inner = unwrapBase64Bytes(bytes);
          if (inner) {
            bytes = inner;
            kind = classifySvBytes(bytes);
          }
        }
        if (state.step === "importsv_file") {
          if (kind === "sealed") {
            const nonce = holdPut({ bytes });
            await store.setState({
              step: "importsv_pw", serverId: state.serverId ?? null,
              nonce, attempts: 0, ts: Date.now(),
            });
            await ask(chatId, null, T("importsv_ask_password"));
            return;
          }
          if (kind === "targz" || kind === "zip" || kind === "tar") {
            if (await importSvArchive(
                chatId, state.serverId ?? null, bytes, kind)) return;
          } else if (kind === "hosts" || kind === "export") {
            const text = new TextDecoder().decode(bytes);
            const hosts = kind === "hosts"
              ? parseSvHosts(text) : parseSvExport(text);
            if (hosts?.length) {
              await importSvPlan(chatId, state.serverId ?? null,
                { hosts });
              return;
            }
          }
          await ask(chatId, null,
            `${T("importsv_bad_file")}\n${svDiagnostic(bytes)}`);
          return;
        }
        // importsv_hosts_file: vault entries / keys are held; this
        // file supplies the server list they belong to.
        const hold = holdGet(state.nonce);
        if (!hold) {
          await store.setState(null);
          await editOrSend(chatId, await trackedCard(chatId),
            T("importsv_expired"), null);
          return;
        }
        if (kind === "hosts" || kind === "export") {
          const text = new TextDecoder().decode(bytes);
          const hosts = kind === "hosts"
            ? parseSvHosts(text) : parseSvExport(text);
          if (hosts?.length) {
            holdDrop(state.nonce);
            await importSvPlan(chatId, state.serverId ?? null, {
              hosts, keys: hold.keys ?? new Map(),
              vault: hold.vaultEntries ?? new Map(),
              vaultSkipped: Boolean(hold.vaultSkipped),
            });
            return;
          }
        } else if (kind === "targz" || kind === "zip" || kind === "tar") {
          const files = kind === "zip" ? await parseZip(bytes)
            : kind === "tar" ? parseTar(bytes)
            : await parseTarGz(bytes);
          if (files) {
            const parts = bundleParts(files);
            holdDrop(state.nonce);
            await importSvBundle(chatId, state.serverId ?? null, {
              hostsText: parts.hostsText,
              vaultBytes: hold.vaultEntries?.size
                ? null : parts.vaultBytes,
              keys: new Map([...(hold.keys ?? []), ...parts.keys]),
              vaultEntries: hold.vaultEntries ?? new Map(),
              vaultSkipped: Boolean(hold.vaultSkipped),
            });
            return;
          }
        }
        await ask(chatId, null,
          `${T("importsv_bad_file")}\n${svDiagnostic(bytes)}\n${T("importsv_ask_hosts_file")}`);
        return;
      }
      if (state?.step === "restore_file") {
        await deleteUserMessage(chatId, message.message_id);
        const bytes = await tg.downloadFileBytes(
          message.document.file_id, MAX_BACKUP_BYTES);
        const fileText = bytes
          ? new TextDecoder().decode(bytes) : null;
        let parsed = null;
        try { parsed = fileText ? JSON.parse(fileText) : null; }
        catch { parsed = null; }
        if (!parsed || parsed.format !== "ssh-bot-backup") {
          await ask(chatId, null, T("restore_bad_file"));
          return;
        }
        const nonce = holdPut({ text: fileText });
        await store.setState({
          step: "restore_pw", serverId: state.serverId ?? null,
          nonce, attempts: 0, ts: Date.now(),
        });
        await ask(chatId, null, T("restore_ask_password"));
        return;
      }
      if (state?.step === "edit_wait") {
        const server = await store.getServer(state.serverId);
        await deleteUserMessage(chatId, message.message_id);
        if (!server) { await store.setState(null); await showMenu(chatId); return; }
        const bytes = await tg.downloadFileBytes(
          message.document.file_id, MAX_EDIT_BYTES);
        if (!bytes) {
          await editOrSend(chatId, null,
            T("edit_too_big", sizeText(MAX_EDIT_BYTES + 1),
              sizeText(MAX_EDIT_BYTES)), null);
          return;
        }
        await editReceive(chatId, server, state, bytes);
        return;
      }
      if (state?.step === "upload_wait" ||
          (state?.step === "ready" && state.serverId)) {
        const server = await store.getServer(state.serverId);
        if (!server) {
          await deleteUserMessage(chatId, message.message_id);
          await store.setState(null);
          await showMenu(chatId, null, T("server_gone"));
          return;
        }
        await uploadFlow(chatId, server, message,
          state.step === "upload_wait" ? (state.target ?? "") : "");
        return;
      }
      await deleteUserMessage(chatId, message.message_id);
      await editOrSend(chatId, null,
        state?.serverId ? T("stray_file") : T("upload_no_server"), null);
      return;
    }
    if (state?.step === "key" && message.document) {
      const deleted = await deleteUserMessage(chatId, message.message_id);
      if (!deleted) {
        await tg.sendRich(chatId, T("file_not_deleted"), null, rtlOpts());
      }
      const keyText = await tg.downloadFile(message.document.file_id);
      if (keyText === null) {
        await ask(chatId, null, T("key_file_unreadable"),
          null, wizardStep(6));
        return;
      }
      await acceptKey(chatId, state, keyText);
      return;
    }

    const secretSteps = ["password", "key", "passphrase", "sudo_password"];
    if (message.text && looksLikeSecret(message.text) &&
        !secretSteps.includes(state?.step) &&
        !["restore_pw", "importsv_pw", "importsv_vault_pw"]
          .includes(state?.step) &&
        state?.step !== "edit_wait") {
      await deleteUserMessage(chatId, message.message_id);
      await editOrSend(chatId, null, T("stray_secret"), null);
      return;
    }

    if (state && ["danger_confirm", "hostkey_confirm", "del_confirm",
        "mux_kill", "upload_overwrite", "edit_write", "genkey_install",
        "genkey_use", "restore_confirm", "importsv_confirm"]
        .includes(state.step) && message.text) {
      if (state.nonce) holdDrop(state.nonce);
      if (state.confirmMessageId) {
        try { await tg.deleteMessage(chatId, state.confirmMessageId); }
        catch { /* gone */ }
      }
      const server = state.serverId ? await store.getServer(state.serverId) : null;
      await store.setState(server ? { step: "ready", serverId: server.id } : null);
      if (server) {
        await showServer(chatId, null, server, T("confirm_cancelled"));
      } else {
        await showMenu(chatId, null, T("confirm_cancelled_short"));
      }
      return;
    }

    if (state?.step === "snip_add" && message.text) {
      const server = await store.getServer(state.serverId);
      await store.setState(server ? { step: "ready", serverId: server.id } : null);
      if (!server) { await showMenu(chatId); return; }
      await addSnippet(chatId, null, server, state.name, message.text);
      return;
    }

    if (state?.step === "snip_vars" && message.text) {
      await continueSnippetVars(chatId, message, state);
      return;
    }

    if (state?.step === "env_value" && message.text) {
      // Env values are secrets: the answer message is deleted.
      const deleted = await deleteUserMessage(chatId, message.message_id);
      if (!deleted) {
        await tg.sendRich(chatId, T("secret_not_deleted"), null, rtlOpts());
      }
      const server = await store.getServer(state.serverId);
      await store.setState(server ? { step: "ready", serverId: server.id } : null);
      if (!server) { await showMenu(chatId); return; }
      await saveEnvVar(chatId, null, server, state.name,
        message.text.replace(/\r?\n$/, ""));
      return;
    }

    if (state?.step === "fav_add" && message.text) {
      const server = await store.getServer(state.serverId);
      await store.setState(server ? { step: "ready", serverId: server.id } : null);
      if (!server) { await showMenu(chatId); return; }
      await addFavorite(chatId, null, server, message.text);
      return;
    }

    if ((state?.step === "backup_pw" || state?.step === "backup_pw2") &&
        message.text) {
      const deleted = await deleteUserMessage(chatId, message.message_id);
      if (!deleted) {
        await tg.sendRich(chatId, T("secret_not_deleted"), null, rtlOpts());
      }
      const password = message.text;
      if (state.step === "backup_pw") {
        if (password.length < MIN_BACKUP_PASSWORD_CHARS) {
          await ask(chatId, null, T("backup_password_short"));
          return;
        }
        state.step = "backup_pw2";
        state.pw_enc = await encryptJson(
          { password }, credKey, "backup-pw");
        state.ts = Date.now();
        await store.setState(state);
        await ask(chatId, null, T("backup_ask_password2"));
        return;
      }
      const saved = await decryptJson(state.pw_enc, credKey, "backup-pw");
      if (!saved || saved.password !== password) {
        await store.setState(state.serverId
          ? { step: "ready", serverId: state.serverId } : null);
        await editOrSend(chatId, await trackedCard(chatId),
          T("backup_password_mismatch"), null);
        return;
      }
      await doBackup(chatId, password, state.serverId ?? null);
      return;
    }

    if (state?.step === "restore_pw" && message.text) {
      const deleted = await deleteUserMessage(chatId, message.message_id);
      if (!deleted) {
        await tg.sendRich(chatId, T("secret_not_deleted"), null, rtlOpts());
      }
      const hold = holdGet(state.nonce);
      if (!hold) {
        await store.setState(null);
        await editOrSend(chatId, await trackedCard(chatId),
          T("restore_expired"), null);
        return;
      }
      const payload = validateBackupPayload(
        await decryptBackup(hold.text, message.text));
      if (!payload) {
        state.attempts = (state.attempts ?? 0) + 1;
        if (state.attempts >= 3) {
          holdDrop(state.nonce);
          await store.setState(state.serverId
            ? { step: "ready", serverId: state.serverId } : null);
          await editOrSend(chatId, await trackedCard(chatId),
            T("restore_too_many"), null);
          return;
        }
        state.ts = Date.now();
        await store.setState(state);
        await ask(chatId, null, T("restore_wrong_password"));
        return;
      }
      holdDrop(state.nonce);
      const nonce = holdPut({ payload });
      await store.setState({
        step: "restore_confirm", serverId: state.serverId ?? null,
        nonce, ts: Date.now(),
      });
      await editOrSend(chatId, await trackedCard(chatId), [
        T("restore_summary", payload.servers.length,
          payload.genKeys.length),
        T("restore_replace_note"),
        T("restore_merge_note"),
      ].join("\n"), [[
        { text: T("btn_restore_replace"),
          callback_data: callbackData("restore_replace", nonce) },
        { text: T("btn_restore_merge"),
          callback_data: callbackData("restore_merge", nonce) },
      ], [
        { text: T("btn_no_cancel"),
          callback_data: callbackData("confirmcancel", nonce) },
      ]]);
      return;
    }


    if ((state?.step === "importsv_pw" ||
         state?.step === "importsv_vault_pw") && message.text) {
      const deleted = await deleteUserMessage(chatId, message.message_id);
      if (!deleted) {
        await tg.sendRich(chatId, T("secret_not_deleted"), null, rtlOpts());
      }
      const hold = holdGet(state.nonce);
      if (!hold) {
        await store.setState(null);
        await editOrSend(chatId, await trackedCard(chatId),
          T("importsv_expired"), null);
        return;
      }
      if (state.step === "importsv_vault_pw") {
        const parts = hold.parts;
        if (message.text.trim() === "-") {
          holdDrop(state.nonce);
          await importSvBundle(chatId, state.serverId ?? null,
            { ...parts, vaultBytes: null, vaultSkipped: true });
          return;
        }
        const opened = (await openSvSealedTolerant(
          parts.vaultBytes, message.text)).result;
        if (opened?.kind === "vault") {
          holdDrop(state.nonce);
          await importSvBundle(chatId, state.serverId ?? null, {
            ...parts, vaultBytes: null, vaultEntries: opened.entries,
          });
          return;
        }
        state.attempts = (state.attempts ?? 0) + 1;
        if (state.attempts >= 3) {
          // Keys can still import; password servers are counted
          // in the summary and the owner can cancel there.
          holdDrop(state.nonce);
          await importSvBundle(chatId, state.serverId ?? null,
            { ...parts, vaultBytes: null, vaultSkipped: true });
          return;
        }
        state.ts = Date.now();
        await store.setState(state);
        await ask(chatId, null, T("importsv_wrong_vault_password"));
        return;
      }
      const attempt = await openSvSealedTolerant(hold.bytes, message.text);
      const opened = attempt.ok ? attempt.result : null;
      if (!opened && attempt.reason !== "wrong-password") {
        holdDrop(state.nonce);
        await store.setState(state.serverId
          ? { step: "ready", serverId: state.serverId } : null);
        await editOrSend(chatId, await trackedCard(chatId),
          `${T("importsv_bad_format")}\n${svDiagnostic(hold.bytes)}`,
          null);
        return;
      }
      if (!opened) {
        state.attempts = (state.attempts ?? 0) + 1;
        if (state.attempts >= 3) {
          holdDrop(state.nonce);
          await store.setState(state.serverId
            ? { step: "ready", serverId: state.serverId } : null);
          await editOrSend(chatId, await trackedCard(chatId),
            T("importsv_too_many"), null);
          return;
        }
        state.ts = Date.now();
        await store.setState(state);
        await ask(chatId, null, T("importsv_wrong_password"));
        return;
      }
      holdDrop(state.nonce);
      if (opened.kind === "vault") {
        const nonce = holdPut({
          keys: new Map(), vaultEntries: opened.entries,
          vaultSkipped: false,
        });
        await store.setState({
          step: "importsv_hosts_file", serverId: state.serverId ?? null,
          nonce, ts: Date.now(),
        });
        await ask(chatId, null, T("importsv_ask_hosts_file"));
        return;
      }
      if (!(await importSvArchive(chatId, state.serverId ?? null,
          opened.bytes, "targz", message.text))) {
        const server = state.serverId
          ? await store.getServer(state.serverId) : null;
        await store.setState(server
          ? { step: "ready", serverId: server.id } : null);
        await editOrSend(chatId, await trackedCard(chatId),
          T("importsv_bad_file"), null);
      }
      return;
    }

    if (state?.step === "importsv_file" && message.text) {
      await ask(chatId, null, T("importsv_ask_file"));
      return;
    }

    if (state?.step === "importsv_hosts_file" && message.text) {
      await ask(chatId, null, T("importsv_ask_hosts_file"));
      return;
    }

    if (state?.step === "edit_wait" && message.text) {
      const server = await store.getServer(state.serverId);
      await deleteUserMessage(chatId, message.message_id);
      if (!server) { await store.setState(null); await showMenu(chatId); return; }
      await editReceive(chatId, server, state,
        new TextEncoder().encode(message.text));
      return;
    }

    if (state?.step === "upload_wait" && message.text) {
      const target = cleanRemotePath(message.text);
      if (target) {
        state.target = target;
        state.ts = Date.now();
        await store.setState(state);
        await ask(chatId, null, T("upload_waiting"));
      } else {
        await ask(chatId, null, T("upload_bad_path"));
      }
      return;
    }

    if (state?.step === "restore_file" && message.text) {
      await ask(chatId, null, T("restore_ask_file"));
      return;
    }

    if (state && !["ready", "hostkey_confirm", "del_confirm", "danger_confirm",
        "mux_kill", "upload_overwrite", "edit_write", "genkey_install",
        "genkey_use", "restore_confirm", "importsv_confirm"]
        .includes(state.step)) {
      if (state.step === "passphrase" && text === "-") {
        await deleteUserMessage(chatId, message.message_id);
        await setSecret(state, { passphrase: "" });
        await askSudo(chatId, null, state);
        return;
      }
      await handleAddText(chatId, message, state);
      return;
    }

    if (state?.step === "ready" && message.text) {
      const server = await store.getServer(state.serverId);
      if (!server) {
        await store.setState(null);
        await showMenu(chatId, null, T("server_gone"));
        return;
      }
      // Hybrid routing: typed commands default to the live
      // session (auto-opened/reused, dead slot reopened). Exact
      // one-shot execution is /oneshot.
      let sess = await ensureSession(chatId, server);
      if (!sess) return;
      const sent = await sendTypedToSession(chatId, sess, message.text);
      if (!sent && sess.closing) {
        // Died on write: reopen the slot and send once more.
        sess = await ensureSession(chatId, server);
        if (sess) await sendTypedToSession(chatId, sess, message.text);
      }
      return;
    }

    await showMenu(chatId);
  }

  return { handleUpdate, runCron };
}
