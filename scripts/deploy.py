#!/usr/bin/env python3
"""Deploy helper for the Telegram server-access bot.

Never prints secret values. Account id and secrets come from a
local JSON file OUTSIDE the repo (default
~/.config/ssh-bot/config.json; keep it chmod 600, never commit it):

  {"account_id": "...", "db_id": "...",
   "secrets": {"WEBHOOK_SECRET": "...", "SETUP_CODE": "...",
               "CRED_KEY": "..."}}

Cloudflare API authentication, first match wins:
  1. CLOUDFLARE_API_TOKEN environment variable (least-privilege
     token: Workers Scripts edit + D1 edit on your account only),
  2. "api_token" in the local config file,
  3. an optional credential-helper module: set
     SSH_BOT_CREDENTIAL_HELPER_DIR to a directory containing a
     dynamic_credentials.py with add_surrogate_to_request(req,
     connector, allowed_hosts=...) and read_json_response(resp),
     plus SSH_BOT_CONNECTOR naming the credential to use. This
     keeps the token out of this process entirely.

BOT_TOKEN is deliberately NOT set here: the owner pastes it once on
the Worker's /setup page (stored encrypted in D1), or optionally as
a dashboard secret. Deploys use keep_bindings for secret_text so a
dashboard-set BOT_TOKEN survives later deploys, and the existing
WEBHOOK_SECRET / SETUP_CODE / CRED_KEY values are re-sent unchanged
from the config file so the setup code never rotates on deploy.

Usage (config defaults to ~/.config/ssh-bot/config.json):
  deploy.py list-workers [config.json]
  deploy.py d1-create [config.json] <name>
  deploy.py migrate [config.json] <sql-file>
  deploy.py deploy [config.json] [--do-migrate]
  deploy.py enable-subdomain [config.json]
"""
import json
import os
import sys
import urllib.request
import uuid

BASE = "https://api.cloudflare.com/client/v4"
WORKER_NAME = "ssh-bot"
DEFAULT_CONFIG = os.path.expanduser("~/.config/ssh-bot/config.json")

_HELPER = None
if os.environ.get("SSH_BOT_CREDENTIAL_HELPER_DIR"):
    sys.path.insert(0, os.environ["SSH_BOT_CREDENTIAL_HELPER_DIR"])
    import dynamic_credentials as _HELPER  # noqa: E402


def _api_token(cfg):
    return os.environ.get("CLOUDFLARE_API_TOKEN") or cfg.get("api_token")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise RuntimeError("redirect refused, verify the endpoint")


def call(cfg, method, path, body=None, content_type="application/json"):
    data = None
    headers = {}
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        headers["Content-Type"] = content_type
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    token = _api_token(cfg)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    elif _HELPER is not None:
        _HELPER.add_surrogate_to_request(
            req, os.environ.get("SSH_BOT_CONNECTOR", ""),
            allowed_hosts=["api.cloudflare.com"])
    else:
        raise SystemExit(
            "no Cloudflare credential: set CLOUDFLARE_API_TOKEN, add "
            "\"api_token\" to the local config, or configure "
            "SSH_BOT_CREDENTIAL_HELPER_DIR (see module docstring)")

    def read(resp):
        if _HELPER is not None and not token:
            return _HELPER.read_json_response(resp)
        return json.loads(resp.read().decode() or "{}")

    try:
        with urllib.request.build_opener(NoRedirect()).open(req, timeout=120) as resp:
            return read(resp)
    except urllib.error.HTTPError as e:
        try:
            return read(e)
        except Exception:
            return {"success": False, "errors": [{"message": f"HTTP {e.code}"}]}


def show(result):
    print(json.dumps(result, indent=2)[:3000])
    return 0 if result.get("success") else 1


def filter_applied_alters(sql, columns_by_table):
    """Drop ALTER TABLE ... ADD COLUMN statements whose column
    already exists, so re-running a migration (or resuming one
    that died halfway) is safe: SQLite has no ADD COLUMN IF NOT
    EXISTS, and without this the first duplicate column aborts
    the whole file and later tables never get created.
    columns_by_table: {table: {column, ...}} from PRAGMA
    table_info. Everything else passes through unchanged."""
    import re
    # Strip -- comments first, respecting single-quoted strings:
    # a semicolon inside a comment (0003 has one) otherwise splits
    # the comment and leaves its tail as bare SQL that fails the
    # whole re-run migration (round 40-38).
    cleaned = []
    i = 0
    in_str = False
    while i < len(sql):
        ch = sql[i]
        if in_str:
            cleaned.append(ch)
            if ch == "'":
                if sql[i + 1:i + 2] == "'":
                    cleaned.append("'")
                    i += 1
                else:
                    in_str = False
            i += 1
            continue
        if ch == "'":
            in_str = True
            cleaned.append(ch)
            i += 1
            continue
        if ch == "-" and sql[i + 1:i + 2] == "-":
            while i < len(sql) and sql[i] != "\n":
                i += 1
            continue
        cleaned.append(ch)
        i += 1
    kept = []
    for stmt in "".join(cleaned).split(";"):
        m = re.search(
            r"ALTER\s+TABLE\s+(\w+)\s+ADD\s+COLUMN\s+(\w+)",
            stmt, re.IGNORECASE)
        if m and m.group(2) in columns_by_table.get(m.group(1), set()):
            continue
        if stmt.strip():
            kept.append(stmt.strip())
    return ";\n".join(kept) + (";\n" if kept else "")


def migrate(cfg, sql):
    """Apply one migration file idempotently: read the current
    schema first and skip already-added columns."""
    import re
    tables = sorted(set(re.findall(
        r"ALTER\s+TABLE\s+(\w+)\s+ADD\s+COLUMN", sql, re.IGNORECASE)))
    columns = {}
    for table in tables:
        result = call(
            cfg, "POST",
            f"/accounts/{cfg['account_id']}/d1/database/{cfg['db_id']}/query",
            {"sql": f"PRAGMA table_info({table})"})
        rows = []
        try:
            rows = result["result"][0]["results"]
        except (KeyError, IndexError, TypeError):
            rows = []
        columns[table] = {row.get("name") for row in rows}
    filtered = filter_applied_alters(sql, columns)
    if not filtered.strip():
        return {"success": True, "note": "already applied"}
    return call(
        cfg, "POST",
        f"/accounts/{cfg['account_id']}/d1/database/{cfg['db_id']}/query",
        {"sql": filtered})


def deploy(cfg, do_migrate):
    script = open("dist/worker.js", "rb").read()
    bindings = [
        {"type": "d1", "name": "DB", "id": cfg["db_id"]},
        {"type": "durable_object_namespace", "name": "BOT_DO",
         "class_name": "BotDO"},
    ]
    for name, value in cfg.get("secrets", {}).items():
        bindings.append({"type": "secret_text", "name": name, "text": value})
    metadata = {
        "main_module": "index.js",
        "compatibility_date": "2025-09-01",
        "compatibility_flags": ["nodejs_compat"],
        "bindings": bindings,
        # Keep dashboard-set secrets (BOT_TOKEN) across deploys.
        "keep_bindings": ["secret_text"],
    }
    if do_migrate:
        metadata["migrations"] = {
            "new_tag": "v1",
            "new_sqlite_classes": ["BotDO"],
        }
    boundary = uuid.uuid4().hex
    parts = [
        (f"--{boundary}\r\nContent-Disposition: form-data; name=\"metadata\"\r\n"
         f"Content-Type: application/json\r\n\r\n{json.dumps(metadata)}\r\n").encode(),
        (f"--{boundary}\r\nContent-Disposition: form-data; name=\"index.js\"; "
         "filename=\"index.js\"\r\n"
         "Content-Type: application/javascript+module\r\n\r\n").encode()
        + script + b"\r\n",
        f"--{boundary}--\r\n".encode(),
    ]
    result = call(
        cfg, "PUT",
        f"/accounts/{cfg['account_id']}/workers/scripts/{WORKER_NAME}",
        b"".join(parts),
        f"multipart/form-data; boundary={boundary}",
    )
    if not result.get("success"):
        return result
    # Cron trigger for alert checks + scheduled commands (every
    # 10 minutes). The API deploy path does not read wrangler.toml,
    # so the schedule is set explicitly here; it replaces any
    # previous schedules for this worker.
    cron = call(
        cfg, "PUT",
        f"/accounts/{cfg['account_id']}/workers/scripts/"
        f"{WORKER_NAME}/schedules",
        [{"cron": "*/10 * * * *"}],
    )
    if not cron.get("success"):
        return {"success": False, "errors": cron.get("errors"),
                "note": "worker deployed but cron schedule failed"}
    return result


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd = argv[0]
    rest = argv[1:]
    config_path = DEFAULT_CONFIG
    if rest and rest[0].endswith(".json"):
        config_path, rest = rest[0], rest[1:]
    cfg = json.load(open(config_path))
    acct = cfg["account_id"]
    if cmd == "list-workers":
        res = call(cfg, "GET", f"/accounts/{acct}/workers/scripts")
        names = [w.get("id") for w in res.get("result") or []]
        print(json.dumps({"success": res.get("success"), "workers": names}))
        return 0 if res.get("success") else 1
    if cmd == "d1-create":
        return show(call(cfg, "POST", f"/accounts/{acct}/d1/database",
                         {"name": rest[0]}))
    if cmd == "migrate":
        sql = open(rest[0]).read()
        return show(migrate(cfg, sql))
    if cmd == "deploy":
        return show(deploy(cfg, "--do-migrate" in rest))
    if cmd == "enable-subdomain":
        return show(call(
            cfg, "POST",
            f"/accounts/{acct}/workers/scripts/{WORKER_NAME}/subdomain",
            {"enabled": True},
        ))
    print(f"unknown command {cmd}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
