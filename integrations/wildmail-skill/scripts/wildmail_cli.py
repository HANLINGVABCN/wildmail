#!/usr/bin/env python3
"""
Zero-dependency CLI client for WildMail AI API (/api/v1/*).
Env vars:
  WILDMAIL_URL   - e.g. http://1.2.3.4 or https://mail.example.com
  WILDMAIL_TOKEN - Bearer API token (wm_...)
"""

import argparse
import base64
import json
import mimetypes
import os
import sys
import urllib.error
import urllib.parse
import urllib.request


def _load_attachments(paths: list[str]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for raw_path in paths or []:
        p = os.path.expanduser(raw_path.strip())
        if not p:
            continue
        if not os.path.isfile(p):
            print(f"Error: attachment file not found: {p}", file=sys.stderr)
            sys.exit(2)
        with open(p, "rb") as f:
            data = f.read()
        ctype = mimetypes.guess_type(p)[0] or "application/octet-stream"
        out.append(
            {
                "filename": os.path.basename(p),
                "content_type": ctype,
                "content_base64": base64.b64encode(data).decode("ascii"),
            }
        )
    return out


def _cfg() -> tuple[str, str]:
    base = (os.environ.get("WILDMAIL_URL") or "").strip().rstrip("/")
    tok = (os.environ.get("WILDMAIL_TOKEN") or "").strip()
    if not base or not tok:
        print("Error: please set WILDMAIL_URL and WILDMAIL_TOKEN environment variables.", file=sys.stderr)
        sys.exit(2)
    parsed = urllib.parse.urlparse(base)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        print("Error: WILDMAIL_URL must start with http:// or https:// and include a valid host.", file=sys.stderr)
        sys.exit(2)
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "http" and host not in ("127.0.0.1", "localhost", "::1"):
        print("Warning: sending Bearer API token over unencrypted HTTP; use https:// in production.", file=sys.stderr)
    return base, tok


def _req(method: str, path: str, params: dict | None = None, body: dict | None = None) -> dict:
    base, tok = _cfg()
    url = base + path
    if params:
        q = {k: v for k, v in params.items() if v is not None and v != ""}
        if q:
            url += "?" + urllib.parse.urlencode(q)
    data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    headers = {
        "Authorization": f"Bearer {tok}",
        "Accept": "application/json",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=75) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        err_txt = e.read().decode("utf-8", errors="ignore")
        print(f"HTTP {e.code}: {err_txt}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Request error: {e}", file=sys.stderr)
        sys.exit(1)


def main() -> None:
    p = argparse.ArgumentParser(prog="wildmail", description="WildMail AI CLI (cross-domain read & wildcard send)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("domains", help="List all managed domains & mailboxes")

    ps = sub.add_parser("send", help="Send email from any prefix / multi-level subdomain")
    ps.add_argument("--from", dest="from_addr", default="", help="Full From address (optional if using --domain/--prefix)")
    ps.add_argument("--prefix", default="", help="Sender prefix (optional)")
    ps.add_argument("--subdomain", default="", help="Optional multi-level subdomain")
    ps.add_argument("--domain", default="", help="Managed base domain")
    ps.add_argument("--random-prefix", action="store_true", help="Auto-generate random prefix")
    ps.add_argument("--random-subdomain", action="store_true", help="Auto-generate random subdomain")
    ps.add_argument("--to", required=True, help="Recipient(s), comma-separated")
    ps.add_argument("--cc", default="", help="CC recipient(s)")
    ps.add_argument("--bcc", default="", help="BCC recipient(s)")
    ps.add_argument("--subject", required=True, help="Subject")
    ps.add_argument("--text", default="", help="Plain text body")
    ps.add_argument("--html", default="", help="HTML body")
    ps.add_argument("--reply-to", dest="in_reply_to", default="", help="In-Reply-To Message-ID")
    ps.add_argument(
        "--attach",
        dest="attachments",
        action="append",
        default=[],
        help="Local file path to attach (repeatable: --attach a.pdf --attach b.png)",
    )

    pl = sub.add_parser("list", help="Search/list messages across ALL hosted domains")
    pl.add_argument("--domain", default="all", help="Domain filter (default: all)")
    pl.add_argument("--folder", default="inbox", help="inbox/sent/drafts/junk/trash/archive/all")
    pl.add_argument("--no-junk", action="store_true", help="Exclude junk folder when listing inbox")
    pl.add_argument("--to", default="", help="Filter by recipient or wildcard subdomain")
    pl.add_argument("--sender", default="", help="Filter by sender")
    pl.add_argument("--search", default="", help="Full-text search query")
    pl.add_argument("--unread", action="store_true", help="Only unread messages")
    pl.add_argument("--since", type=int, default=0, help="Only messages from last N seconds")
    pl.add_argument("--limit", type=int, default=20, help="Max results (default 20)")
    pl.add_argument("--include-body", action="store_true", help="Include full body text/html")

    pc = sub.add_parser("code", help="Extract latest OTP verification code & links across ALL domains")
    pc.add_argument("--to", default="", help="Target recipient or subdomain filter")
    pc.add_argument("--domain", default="all", help="Domain filter (default: all)")
    pc.add_argument("--sender", default="", help="Sender keyword filter")
    pc.add_argument("--search", default="", help="Keyword filter")
    pc.add_argument("--since", type=int, default=600, help="Look back N seconds (default 600)")
    pc.add_argument("--wait", type=int, default=0, help="Wait up to N seconds (0-60) for new email")

    pr = sub.add_parser("read", help="Read full message by ID (auto-locates across ALL domains)")
    pr.add_argument("msg_id", help="Message ID")
    pr.add_argument("--mailbox", default="", help="Optional mailbox email")
    pr.add_argument("--no-mark-seen", action="store_true", help="Do not mark message as seen")

    pa = sub.add_parser("action", help="Update or delete a message (auto-locates across ALL domains)")
    pa.add_argument("msg_id", help="Message ID")
    pa.add_argument("--mailbox", default="", help="Optional mailbox email")
    pa.add_argument("--seen", choices=["true", "false"], default=None)
    pa.add_argument("--flagged", choices=["true", "false"], default=None)
    pa.add_argument("--move", dest="move_to_role", default=None, help="inbox/trash/junk/archive")
    pa.add_argument("--destroy", action="store_true", help="Permanently delete")

    pd = sub.add_parser("download", help="Download a message attachment by msg_id and blob_id")
    pd.add_argument("msg_id", help="Message ID")
    pd.add_argument("blob_id", help="Attachment blobId (from read output)")
    pd.add_argument("-o", "--output", required=True, help="Output file path")
    pd.add_argument("--mailbox", default="", help="Optional mailbox email")

    args = p.parse_args()

    if args.cmd == "domains":
        out = _req("GET", "/api/v1/domains")
    elif args.cmd == "send":
        send_body: dict = {
            "from_addr": args.from_addr,
            "prefix": args.prefix,
            "subdomain": args.subdomain,
            "domain": args.domain,
            "random_prefix": args.random_prefix,
            "random_subdomain": args.random_subdomain,
            "to": args.to,
            "cc": args.cc,
            "bcc": args.bcc,
            "subject": args.subject,
            "body_text": args.text,
            "body_html": args.html,
            "in_reply_to": args.in_reply_to,
        }
        if args.attachments:
            send_body["attachments"] = _load_attachments(args.attachments)
        out = _req("POST", "/api/v1/mail/send", body=send_body)
    elif args.cmd == "list":
        out = _req(
            "GET",
            "/api/v1/mail/messages",
            params={
                "domain": args.domain,
                "folder": args.folder,
                "include_junk": "false" if args.no_junk else "true",
                "to": args.to,
                "sender": args.sender,
                "search": args.search,
                "unread_only": "true" if args.unread else "false",
                "since_seconds": args.since,
                "limit": args.limit,
                "include_body": "true" if args.include_body else "false",
            },
        )
    elif args.cmd == "code":
        out = _req(
            "GET",
            "/api/v1/mail/latest-code",
            params={
                "to": args.to,
                "domain": args.domain,
                "sender": args.sender,
                "search": args.search,
                "since_seconds": args.since,
                "wait_seconds": args.wait,
            },
        )
    elif args.cmd == "read":
        out = _req(
            "GET",
            f"/api/v1/mail/messages/{urllib.parse.quote(args.msg_id, safe='')}",
            params={
                "mailbox_email": args.mailbox,
                "mark_seen": "false" if args.no_mark_seen else "true",
            },
        )
    elif args.cmd == "action":
        payload: dict = {"mailbox_email": args.mailbox, "destroy": args.destroy}
        if args.seen is not None:
            payload["seen"] = args.seen == "true"
        if args.flagged is not None:
            payload["flagged"] = args.flagged == "true"
        if args.move_to_role:
            payload["move_to_role"] = args.move_to_role
        out = _req("POST", f"/api/v1/mail/messages/{urllib.parse.quote(args.msg_id, safe='')}/action", body=payload)
    elif args.cmd == "download":
        base, tok = _cfg()
        url = f"{base}/api/v1/mail/messages/{urllib.parse.quote(args.msg_id, safe='')}/attachments/{urllib.parse.quote(args.blob_id, safe='')}"
        if args.mailbox:
            url += "?" + urllib.parse.urlencode({"mailbox_email": args.mailbox})
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {tok}"}, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=75) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as e:
            print(f"HTTP {e.code}: {e.read().decode('utf-8', errors='ignore')}", file=sys.stderr)
            sys.exit(1)
        except Exception as e:
            print(f"Request error: {e}", file=sys.stderr)
            sys.exit(1)
        out_path = os.path.expanduser(args.output)
        parent = os.path.dirname(os.path.abspath(out_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(out_path, "wb") as f:
            f.write(raw)
        out = {"ok": True, "saved_to": out_path, "bytes": len(raw)}
    else:
        sys.exit(2)

    print(json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
