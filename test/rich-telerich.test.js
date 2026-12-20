// Rich-message method aligned with DarknessShade/TeleRich main
// (src/Renderer.tsx htmlLineBreaks/detectRtl, src/App.tsx is_rtl).
// All identifiers/values are fake test data.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  detectRtl, htmlLineBreaks, richMessage, TelegramClient,
} from "../src/telegram.js";

test("typed newlines become <br>, blank line stays blank", () => {
  assert.equal(htmlLineBreaks("یک\nدو"), "یک<br>دو");
  assert.equal(htmlLineBreaks("<p>یک</p>\n<p>دو</p>"),
    "<p>یک</p><p>دو</p>");
  assert.equal(htmlLineBreaks("یک\n\nدو"), "یک<br><br>دو");
});

test("pre and table structure keep raw newlines", () => {
  assert.equal(htmlLineBreaks("<pre>a\nb</pre>"), "<pre>a\nb</pre>");
  assert.equal(
    htmlLineBreaks("<table>\n<tr><td>۱</td></tr>\n</table>"),
    "<table>\n<tr><td>۱</td></tr>\n</table>");
});

test("rtl auto-detects from first strong character", () => {
  assert.equal(detectRtl("<b>سلام</b> hello"), true);
  assert.equal(detectRtl("<b>hello</b> سلام"), false);
  assert.equal(richMessage("سلام\nدنیا").is_rtl, true);
  assert.equal(richMessage("hello", { rtl: true }).is_rtl, true);
  assert.equal(richMessage("سلام", { rtl: false }).is_rtl, false);
});

test("empty and oversize rich content refused locally", () => {
  assert.equal(richMessage("  \n "), null);
  assert.equal(richMessage("x".repeat(32769)), null);
});

test("sendRich posts TeleRich-shaped payload", async () => {
  let seen = null;
  const tg = new TelegramClient({
    token: "123456:fake-test-token",
    fetchImpl: async (url, init) => {
      seen = { url, body: JSON.parse(init.body) };
      return { ok: true, status: 200,
        json: async () => ({ ok: true, result: { message_id: 7 } }) };
    },
  });
  const sent = await tg.sendRich(424242, "سلام\nدنیا", null);
  assert.equal(sent.message_id, 7);
  assert.ok(seen.url.endsWith("/sendRichMessage"));
  assert.deepEqual(seen.body.rich_message,
    { html: "سلام<br>دنیا", is_rtl: true });
});
