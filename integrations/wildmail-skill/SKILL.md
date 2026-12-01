---
name: wildmail
description: Use WildMail self-hosted wildcard-subdomain mail server to list managed domains, send emails from arbitrary prefixes and multi-level subdomains (with automatic parent-domain DKIM signing), search/read emails across ALL hosted domains (never limited to only the first mailbox), and extract OTP verification codes or confirmation links with optional live wait.
---

# WildMail AI Skill

Connect any AI agent (Antigravity, Claude Code, Codex, Cursor, OpenClaw/xgent) to your self-hosted **WildMail** instance.

## Configuration

Set two environment variables (generate a `wm_...` token in WildMail -> `设置与安全` -> `自动化 / AI 发信与读信`):

```bash
export WILDMAIL_URL="http://<your-wildmail-host>"
export WILDMAIL_TOKEN="wm_xxxxxxxxxxxxxxxxxxxxxxxx"
```

> Prefer MCP? WildMail has a **built-in Streamable HTTP MCP Server** at `POST ${WILDMAIL_URL}/mcp` using the same Bearer token — no extra process required.

## Quick CLI Usage

The bundled zero-dependency script `scripts/wildmail_cli.py` works anywhere Python 3 is installed:

```bash
# 1. List all managed domains & mailboxes
python scripts/wildmail_cli.py domains

# 2. Send from an arbitrary prefix / multi-level subdomain (or auto-random)
python scripts/wildmail_cli.py send \
  --from "notify@pay.vip.example.com" \
  --to "target@gmail.com" \
  --subject "Hello" \
  --text "Sent from WildMail"

# Auto-generate random prefix & subdomain on a managed domain (with optional file attachments):
python scripts/wildmail_cli.py send \
  --domain "example.com" --random-prefix --random-subdomain \
  --to "target@gmail.com" --subject "Report" --text "See attached" \
  --attach /path/to/report.pdf --attach /path/to/chart.png

# REST API Base64 attachment example (POST ${WILDMAIL_URL}/api/v1/mail/send):
# {
#   "from_addr": "bot@sub.example.com",
#   "to": "target@gmail.com",
#   "subject": "With Attachment",
#   "body_text": "See attached.",
#   "attachments": [
#     {"filename": "hello.txt", "content_type": "text/plain", "content_base64": "SGVsbG8gV2lsZE1haWw="}
#   ]
# }

# 3. Search messages across ALL hosted domains (includes inbox + junk by default)
python scripts/wildmail_cli.py list --limit 20
python scripts/wildmail_cli.py list --to "vip.example.com" --search "verify" --include-body

# 4. One-command OTP / verification code & link extraction (with optional wait)
python scripts/wildmail_cli.py code --to "signup@sub.example.com" --wait 30

# 5. Read full message by ID (auto-locates across ALL domains) & download attachment
python scripts/wildmail_cli.py read <msg_id>
python scripts/wildmail_cli.py download <msg_id> <blob_id> -o ./output.pdf

# 6. Message actions (mark read/unread, star, move, delete)
python scripts/wildmail_cli.py action <msg_id> --seen true --move inbox
```

## Notes for Agents
- Never assume mail lives only in the first domain: `list`, `read`, `code`, and `action` scan across **all** managed domains by default.
- Always keep `include_junk=true` (the default) when searching for signup/verification emails so nothing is missed.
- When replying to an incoming email, reuse the original `to` address as `--from` and pass `--reply-to <message-id>` to preserve the wildcard identity.
