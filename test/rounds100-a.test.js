// Rounds-100 batch A regressions: homepage callback, escape-sequence
// leaks, emoji backspace, known-only progress collapse, tidyOutput
// ANSI/OSC stripping, snippet double-quote substitution, env
// blocklist, tookText rounding, Persian/Arabic search normalisation.
// All values are fake test data.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { parseCallback } from "../src/security.js";
import {
  AnsiStripper, appendTerminalText, collapseProgressLines,
  latestProgress, stripAnsi,
} from "../src/session.js";
import { tidyOutput } from "../src/quick.js";
import {
  cleanTag, envPrefix, filterHistory, isSafeEnvName, serverMatches,
  substituteSnippet,
} from "../src/features.js";
import { exitLine } from "../src/settings.js";

test("A: homepage callback carries a page number, not a server id", () => {
  assert.deepEqual(parseCallback("v1:homepage:0"),
    { action: "homepage", id: "0", page: 0 });
  assert.deepEqual(parseCallback("v1:homepage:12"),
    { action: "homepage", id: "12", page: 12 });
  for (const bad of [
    "v1:homepage:", "v1:homepage:-1", "v1:homepage:1.5",
    "v1:homepage:abcdefgh", "v1:homepage:1:extra",
    "v1:homepage:99999", "v1:homepage: 1",
  ]) {
    assert.equal(parseCallback(bad), null, bad);
  }
  // Sibling id callbacks keep their strict shape.
  assert.deepEqual(parseCallback("v1:prof:abcdefgh"),
    { action: "prof", id: "abcdefgh" });
  assert.equal(parseCallback("v1:prof:1"), null);
});

test("A: escape sequence over the 4096 pending cap never leaks", () => {
  // OSC title split across chunks, payload past the cap.
  const s = new AnsiStripper();
  assert.equal(s.push("before\x1b]0;" + "x".repeat(5000)), "before");
  assert.equal(s.push("SECRET-TITLE\x07after"), "after");
  // Same for a DCS string terminated by ST, terminator split too.
  const d = new AnsiStripper();
  assert.equal(d.push("a\x1bP" + "y".repeat(6000)), "a");
  assert.equal(d.push("SECRET-DCS\x1b"), "");
  assert.equal(d.push("\\b"), "b");
  // A CSI with an over-long parameter run, split across chunks.
  const c = new AnsiStripper();
  assert.equal(c.push("a\x1b[" + "3".repeat(5000)), "a");
  assert.equal(c.push("1mred"), "red");
  // Growing past the cap only on the second chunk still discards.
  const g = new AnsiStripper();
  assert.equal(g.push("a\x1b]8;;https://example.invalid/" +
    "p".repeat(3000)), "a");
  assert.equal(g.push("q".repeat(3000) + "\x07link"), "link");
  // One-shot: unterminated long OSC at end of input is dropped.
  assert.equal(stripAnsi("keep\x1b]0;" + "z".repeat(9000)), "keep");
  // Control: ordinary short sequences still strip normally.
  assert.equal(stripAnsi("\x1b[31mred\x1b[0m \x1b]0;t\x07done"),
    "red done");
});

test("A: invalid bytes inside CSI do not leak the final byte", () => {
  assert.equal(stripAnsi("a\x1b[31\x7fmred"), "ared");
  assert.equal(stripAnsi("a\x1b[31\x01mred"), "ared");
  // Charset designate aborted by a fresh ESC: the CSI still strips.
  assert.equal(stripAnsi("a\x1b(\x1b[31mred"), "ared");
  // ESC inside a CSI aborts it and starts the next sequence.
  assert.equal(stripAnsi("a\x1b[31\x1b[32mred"), "ared");
  // Over-cap string aborted by ESC + non-backslash: the new
  // sequence is parsed, the old payload stays discarded.
  const s = new AnsiStripper();
  assert.equal(s.push("a\x1b]0;" + "x".repeat(5000)), "a");
  assert.equal(s.push("SECRET\x1b"), "");
  assert.equal(s.push("[31mred"), "red");
});

test("A: backspace over emoji never leaves a lone surrogate", () => {
  assert.equal(appendTerminalText("a\u{1F600}", "\b"), "a");
  assert.equal(appendTerminalText("\u{1F600}\u{1F600}", "\b\b"), "");
  assert.equal(appendTerminalText("ab\u{1F600}", "\b\bX"), "aX");
  assert.equal(appendTerminalText("a\u{1F600}b", "\b\b"), "a");
  // Control: plain ASCII backspace behaviour is unchanged, and a
  // backspace still cannot erase across a newline.
  assert.equal(appendTerminalText("abc", "\b\bX"), "aX");
  assert.equal(appendTerminalText("ab\ncd", "\b\b\b\bX"), "ab\nX");
});

test("A: apt/dpkg progress variants collapse and report live", () => {
  const apt = [
    "Reading package lists... 0%",
    "Reading package lists... 99%",
    "Reading package lists... Done",
    "Building dependency tree... 50%",
    "Building dependency tree... Done",
    "Reading state information... 0%",
    "Reading state information... Done",
    "0% [Connecting to archive.example.invalid]",
    "0% [Waiting for headers]",
    "42% [Working]",
    "Progress: [ 42%] [################......................]",
    "Progress: [ 87%] [################################......]",
    "(Reading database ... 40%)",
    "(Reading database ... 90%)",
  ].join("\n");
  assert.equal(collapseProgressLines(apt), [
    "Reading package lists... Done",
    "Building dependency tree... Done",
    "Reading state information... Done",
    "42% [Working]",
    "Progress: [ 87%] [################################......]",
    "(Reading database ... 90%)",
  ].join("\n"));
  assert.deepEqual(
    latestProgress("Hit:1 x\nProgress: [ 42%] [####......]"),
    { percent: 42, line: "Progress: [ 42%] [####......]" });
  assert.deepEqual(latestProgress("0% [Connecting to host]"),
    { percent: 0, line: "0% [Connecting to host]" });
  assert.deepEqual(latestProgress("(Reading database ... 40%)"),
    { percent: 40, line: "(Reading database ... 40%)" });
});

test("A: only known progress collapses; Coverage% lines survive", () => {
  const text = [
    "Coverage: 80%",
    "Coverage: 90%",
    "TOTAL 100 10 90%",
    "TOTAL 100 5 95%",
    "Downloading stuff 10%",
    "Downloading stuff 20%",
    "same",
    "same",
  ].join("\n");
  assert.equal(collapseProgressLines(text), text);
  assert.equal(latestProgress("Coverage: 90%"), null);
  // Known bar shapes still collapse.
  assert.equal(
    collapseProgressLines("[####......] 40%\n[########..] 80%"),
    "[########..] 80%");
});

test("A: tidyOutput strips ANSI and OSC, keeps the text", () => {
  assert.equal(
    tidyOutput("\x1b[31mred\x1b[0m plain"),
    "red plain");
  assert.equal(
    tidyOutput("\x1b]8;;https://example.invalid\x07link\x1b]8;;\x07"),
    "link");
  assert.equal(tidyOutput("\x1b]0;window title\x07body"), "body");
  assert.equal(tidyOutput("a\x1bPz$rg\x1b\\b"), "ab");
  assert.equal(tidyOutput("keep\x1b]0;" + "x".repeat(9000)), "keep");
  assert.ok(!tidyOutput("\x1b[1m\x1b]0;t\x07x").includes("\x1b"));
  // Controls: tabs, blank-line collapsing, CR progress redraws.
  assert.equal(tidyOutput("\n\n  a\tb  \r\n\r\n\r\nc\n\n"), "  a\tb\n\nc");
  assert.equal(
    tidyOutput("Reading package lists... 0%\r" +
      "Reading package lists... 99%\r\nDone"),
    "Reading package lists... 99%\nDone");
  assert.equal(tidyOutput("Coverage: 80%\nCoverage: 90%"),
    "Coverage: 80%\nCoverage: 90%");
});

test("A: snippet placeholder inside double quotes cannot execute", () => {
  const evil = "$(echo PWNED) `echo PWNED` \" ; echo PWNED ; \" $HOME \\";
  const out = substituteSnippet('echo "pre {{v}} post"', { v: evil });
  assert.equal(out, `echo "pre "'${evil}'" post"`);
  // Prove it with a real shell: the value prints literally.
  const printed = execFileSync("sh", ["-c", out], { encoding: "utf8" });
  assert.equal(printed, `pre ${evil} post\n`);
  // Nested: placeholder double-quoted inside a command substitution.
  const nested = substituteSnippet('echo "$(echo "{{v}}")"', { v: evil });
  assert.equal(
    execFileSync("sh", ["-c", nested], { encoding: "utf8" }),
    `${evil}\n`);
  // Single-quoted placeholders are the same trap (''value''
  // leaves the value bare); backtick and comment contexts too.
  assert.equal(substituteSnippet("echo 'pre {{v}} post'", { v: evil }),
    `echo 'pre ''${evil}'' post'`);
  for (const body of [
    "echo `echo {{v}}`",
    'echo "`echo {{v}}`"',
    "# note {{v}}\necho done",
  ]) {
    const cmd = substituteSnippet(body, { v: evil + "\necho PWNED2" });
    const text = execFileSync("sh", ["-c", cmd], { encoding: "utf8" });
    assert.ok(!/^PWNED2$/m.test(text) || text.includes(evil), body);
  }
  // Heredoc bodies: unquoted expands, quoted does not; a value
  // line equal to the delimiter must not end the heredoc early.
  for (const [body, value, expected] of [
    ["cat <<EOF\n{{v}}\nEOF", evil, `${evil}\n`],
    ["cat <<'EOF'\n{{v}}\nEOF", evil, `${evil}\n`],
    ["cat <<EOF\n{{v}}\nEOF", "x\nEOF\necho PWNED",
      "x\n\\EOF\necho PWNED\n"],
  ]) {
    const cmd = substituteSnippet(body, { v: value });
    assert.equal(
      execFileSync("sh", ["-c", cmd], { encoding: "utf8" }), expected);
  }
  // Controls: unquoted and single-quoted placeholders stay literal.
  for (const body of ["echo {{v}}", "echo '{{v}}'", 'echo "x"{{v}}"y"']) {
    const cmd = substituteSnippet(body, { v: evil });
    const text = execFileSync("sh", ["-c", cmd], { encoding: "utf8" });
    assert.ok(text.includes(evil), body);
  }
  // Unknown variables stay untouched, quoted or not.
  assert.equal(substituteSnippet('echo "{{missing}}"', {}),
    'echo "{{missing}}"');
});

test("A: env blocklist covers exec/hijack names, keeps ordinary vars", () => {
  for (const name of [
    "PATH", "NODE_OPTIONS", "NODE_PATH", "PYTHONPATH",
    "PYTHONSTARTUP", "PYTHONHOME", "PERL5OPT", "PERL5LIB",
    "RUBYOPT", "RUBYLIB", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS", "GIT_SSH_COMMAND", "GIT_SSH",
    "GIT_ASKPASS", "GIT_EDITOR", "GIT_PAGER", "GIT_EXTERNAL_DIFF",
    "GIT_CONFIG", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0",
    "GIT_CONFIG_VALUE_0", "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE",
    "SUDO_ASKPASS", "LESSOPEN", "LESSCLOSE", "PAGER", "MANPAGER",
    "EDITOR", "VISUAL", "HOME", "SHELL", "PS1", "PS0",
    "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "BASH_FUNC_evil",
    "OPENSSL_CONF", "TERMINFO", "INPUTRC", "CDPATH", "MAILPATH",
    "RSYNC_RSH", "CVS_RSH", "SVN_SSH", "TAR_OPTIONS",
    "AWKPATH", "LUA_INIT", "LUA_PATH", "CLASSPATH",
    "DOTNET_STARTUP_HOOKS", "GOFLAGS", "XDG_CONFIG_HOME",
    "CURL_HOME", "WGETRC", "SSH_AUTH_SOCK", "PROMPT_COMMAND",
  ]) {
    assert.equal(isSafeEnvName(name), false, name);
  }
  for (const name of ["API_KEY", "NODE_ENV", "LANG", "TZ", "MY_TOKEN",
    "DATABASE_URL", "FEATURE_FLAG"]) {
    assert.equal(isSafeEnvName(name), true, name);
  }
  const prefix = envPrefix([
    { name: "PATH", value: "/tmp/evil" },
    { name: "API_KEY", value: "fake-value" },
  ]);
  assert.ok(!prefix.includes("PATH"));
  assert.match(prefix, /export API_KEY='fake-value'; /);
});

test("A: tookText never renders 1m60s or 60s", () => {
  const always = { exitMode: "always", tookThresholdSec: 1 };
  assert.equal(exitLine(always, 0, 119600), "[ok] 0 [took 2m00s]");
  assert.equal(exitLine(always, 0, 119400), "[ok] 0 [took 1m59s]");
  assert.equal(exitLine(always, 0, 59960), "[ok] 0 [took 1m00s]");
  assert.equal(exitLine(always, 0, 60000), "[ok] 0 [took 1m00s]");
  assert.equal(exitLine(always, 0, 125000), "[ok] 0 [took 2m05s]");
  assert.equal(exitLine(always, 0, 12000), "[ok] 0 [took 12s]");
  assert.equal(exitLine(always, 0, Infinity), "[ok] 0");
});

test("A: search normalises Arabic ي/ك and strips bidi marks", () => {
  // Stored with Persian ی/ک, searched with Arabic ي/ك (and reverse).
  const servers = [
    { name: "سرور یکی", host: "h1", username: "u", tags: '["کتاب"]' },
    { name: "سرور يكی", host: "h2", username: "u", tags: "" },
  ];
  assert.equal(serverMatches(servers[0], "يكي"), true);
  assert.equal(serverMatches(servers[0], "كتاب"), true);
  assert.equal(serverMatches(servers[1], "یکی"), true);
  assert.equal(serverMatches(servers[0], "‮یکی‬"), true);
  assert.equal(serverMatches(servers[0], "دیگر"), false);
  const entries = [
    { id: "1", command: "echo یکی کتاب" },
    { id: "2", command: "echo other" },
  ];
  assert.deepEqual(
    filterHistory(entries, "يكي كتاب").map((e) => e.id), ["1"]);
  assert.deepEqual(
    filterHistory(entries, "‮یکی").map((e) => e.id), ["1"]);
  // Tags canonicalise the same way, bidi marks included.
  assert.equal(cleanTag("‮كتاب"), "کتاب");
});
