"""
WildMail AI & Automation API (/api/v1/*) + Built-in Streamable HTTP MCP Server (/mcp).

Design goals:
- NEVER restricted to only the first mailbox: all list/search/read/action/code endpoints
  operate seamlessly across ALL managed domains and mailboxes by default.
- High compatibility with AI agents & automation tools (Antigravity, Claude Code, Codex,
  Cursor, OpenClaw/xgent, n8n, Dify, Coze, Python, curl):
    * Auth via `Authorization: Bearer wm_...` OR `X-API-Key: wm_...`
    * Flexible string-or-array fields for `to`, `cc`, `bcc`
    * Optional random wildcard prefix/subdomain sender generation
    * JSON base64 attachments support
    * 1-call verification code & magic-link extraction with optional long-polling wait
    * Native Streamable HTTP MCP server at `POST /mcp` (JSON-RPC 2.0, 2025-03-26)
"""

import asyncio
import base64
import email.utils
import hashlib
import html as html_lib
import json
import mimetypes
import re
import secrets
import string
import time
from datetime import datetime, timezone
from typing import Any, Optional, Union

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

import db
from security import (
    MAX_ATTACHMENT_BYTES,
    MAX_ATTACHMENTS_COUNT,
    MAX_TOTAL_ATTACHMENTS_BYTES,
    build_content_disposition,
    read_upload_limited,
    safe_attachment_media_type,
    sanitize_download_filename,
    validate_blob_id,
)
from stalwart import StalwartClient, StalwartError


def _verify_api_key_raw(authorization: Optional[str], x_api_key: Optional[str]) -> Optional[dict[str, Any]]:
    raw = ""
    if authorization and authorization.lower().startswith("bearer "):
        raw = authorization.split(" ", 1)[1].strip()
    elif x_api_key:
        raw = x_api_key.strip()
    if not raw:
        return None
    thash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    conn = db.get_conn()
    row = conn.execute("SELECT * FROM api_tokens WHERE token_hash = ?", (thash,)).fetchone()
    conn.close()
    return dict(row) if row else None


def require_api_token(
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
) -> dict[str, Any]:
    tok = _verify_api_key_raw(authorization, x_api_key)
    if not tok:
        raise HTTPException(
            status_code=401,
            detail="缺少或无效的 API Token（请传 Authorization: Bearer <TOKEN> 或 X-API-Key: <TOKEN>）",
        )
    return tok


def _get_all_domains() -> list[dict[str, Any]]:
    conn = db.get_conn()
    rows = conn.execute("SELECT * FROM domains ORDER BY created_at ASC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def _get_all_mailboxes() -> list[dict[str, Any]]:
    conn = db.get_conn()
    rows = conn.execute("SELECT * FROM mailboxes ORDER BY is_admin DESC, created_at ASC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def _get_mailbox(email_addr: str) -> Optional[dict[str, Any]]:
    conn = db.get_conn()
    row = conn.execute("SELECT * FROM mailboxes WHERE email = ?", (email_addr.lower(),)).fetchone()
    conn.close()
    return dict(row) if row else None


def _normalize_addr_list(val: Optional[Union[str, list[str]]]) -> list[str]:
    if not val:
        return []
    if isinstance(val, str):
        return [x.strip() for x in re.split(r"[,;\n]+", val) if x.strip()]
    out: list[str] = []
    for item in val:
        if isinstance(item, str):
            out.extend([x.strip() for x in re.split(r"[,;\n]+", item) if x.strip()])
    return out


def _rand_slug(length: int = 6) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def _parse_iso_ts(iso_str: str) -> float:
    if not iso_str:
        return 0.0
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return 0.0


def _extract_body_parts(msg: dict[str, Any]) -> tuple[str, str]:
    bv = msg.get("bodyValues") or {}
    text_parts: list[str] = []
    html_parts: list[str] = []
    for p in msg.get("textBody") or []:
        pid = p.get("partId")
        if pid and pid in bv:
            text_parts.append(bv[pid].get("value") or "")
    for p in msg.get("htmlBody") or []:
        pid = p.get("partId")
        if pid and pid in bv:
            html_parts.append(bv[pid].get("value") or "")
    body_text = "\n".join(text_parts).strip()
    body_html = "\n".join(html_parts).strip()
    if not body_text and body_html:
        plain = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", body_html)
        plain = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</tr>|</li>", "\n", plain)
        plain = re.sub(r"<[^>]+>", " ", plain)
        plain = html_lib.unescape(plain)
        body_text = re.sub(r"[ \t]+", " ", plain)
        body_text = re.sub(r"\n{3,}", "\n\n", body_text).strip()
    return body_text, body_html


def _extract_codes_and_links(subject: str, body_text: str, body_html: str) -> tuple[list[str], list[str]]:
    combined = f"{subject or ''}\n{body_text or ''}"
    codes: list[str] = []
    seen_codes: set[str] = set()

    def _add_code(c: str) -> None:
        c = c.strip()
        if not c or c in seen_codes:
            return
        if re.fullmatch(r"20[2-3]\d", c):  # skip years like 2025/2026
            return
        seen_codes.add(c)
        codes.append(c)

    # 1. Context-aware patterns near Chinese/English OTP keywords
    kw_patterns = [
        r"(?:验证码|校验码|动态码|确认码|安全码|口令|认证码)[^A-Za-z0-9]{0,12}([A-Za-z0-9]{4,8})\b",
        r"(?:verification\s*code|security\s*code|confirm(?:ation)?\s*code|one[- ]time\s*(?:password|code|pin)|passcode|otp|pin\s*code|your\s*code(?:\s*is)?)[^A-Za-z0-9]{0,16}([0-9]{4,8}|[A-Z0-9]{6,8})\b",
        r"\bcode\s*[:：#\-]?\s*([0-9]{4,8})\b",
    ]
    for pat in kw_patterns:
        for m in re.finditer(pat, combined, flags=re.IGNORECASE):
            cand = m.group(1)
            if any(ch.isdigit() for ch in cand):
                _add_code(cand)

    # 2. Fallback: standalone 6-digit (or 4-8 digit) tokens excluding URLs, emails, and numeric domains (e.g. 123456.xyz)
    cleaned_no_url = re.sub(r"https?://\S+|[\w.+-]+@[\w.-]+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\b", " ", combined, flags=re.I)
    for m in re.finditer(r"(?<![#A-Za-z0-9.])(\d{6})(?![A-Za-z0-9.])", cleaned_no_url):
        _add_code(m.group(1))
    if not codes:
        for m in re.finditer(r"(?<![#A-Za-z0-9.])(\d{4,8})(?![A-Za-z0-9.])", cleaned_no_url):
            _add_code(m.group(1))

    # 3. Extract URLs (prioritizing verification/login/confirm links)
    raw_urls = re.findall(r"https?://[^\s<>\"'()]+", f"{body_text or ''}\n{body_html or ''}")
    links: list[str] = []
    seen_links: set[str] = set()
    for u in raw_urls:
        u = html_lib.unescape(u).rstrip(".,;:!?")
        if u not in seen_links and not re.search(r"\.(png|jpg|jpeg|gif|svg|css|js|ico)(\?|$)", u, re.I):
            seen_links.add(u)
            links.append(u)
    links.sort(
        key=lambda u: 0
        if re.search(r"verify|confirm|activate|auth|login|signin|magic|token|reset|invite|code", u, re.I)
        else 1
    )
    return codes[:8], links[:10]


def _resolve_from_and_auth_mailbox(
    from_addr: str = "",
    prefix: str = "",
    subdomain: str = "",
    domain: str = "",
    random_prefix: bool = False,
    random_subdomain: bool = False,
) -> tuple[str, dict[str, Any]]:
    domains = _get_all_domains()
    if not domains:
        raise HTTPException(status_code=400, detail="邮局尚未添加任何域名")

    # Compose from_addr if structured fields or random flags were provided
    resolved_from = (from_addr or "").strip()
    if not resolved_from:
        target_dom = (domain or "").strip().lower().rstrip(".")
        if target_dom:
            dom_match = next((d for d in domains if d["domain"].lower() == target_dom), None)
            if not dom_match:
                raise HTTPException(status_code=400, detail=f"域名 {target_dom} 未在 WildMail 中托管")
            base_dom = dom_match["domain"]
        else:
            base_dom = domains[0]["domain"]

        p = re.sub(r"[^a-zA-Z0-9._+-]", "", (prefix or "").strip())
        if not p:
            p = _rand_slug(7) if (random_prefix or not prefix) else "mail"
        sub = (subdomain or "").strip().lower().strip(".")
        if not sub and random_subdomain:
            sub = _rand_slug(5)
        resolved_from = f"{p}@{sub}.{base_dom}" if sub else f"{p}@{base_dom}"

    _, pure = email.utils.parseaddr(resolved_from)
    if not pure or "@" not in pure:
        raise HTTPException(status_code=400, detail=f"发件人地址格式无效: {resolved_from}")
    pure_lower = pure.lower()
    sender_dom = pure_lower.split("@", 1)[1]

    # 1. Exact mailbox match
    exact = _get_mailbox(pure_lower)
    if exact:
        return resolved_from, exact

    # 2. Longest managed base domain match (supports root + multi-level subdomains)
    matched = [d for d in domains if sender_dom == d["domain"].lower() or sender_dom.endswith("." + d["domain"].lower())]
    matched.sort(key=lambda d: len(d["domain"]), reverse=True)
    if matched:
        dom = matched[0]
        target_mb = _get_mailbox(dom["catchall_target"])
        if target_mb:
            return resolved_from, target_mb
        conn = db.get_conn()
        row = conn.execute(
            "SELECT * FROM mailboxes WHERE domain = ? ORDER BY is_admin DESC, created_at ASC LIMIT 1",
            (dom["domain"],),
        ).fetchone()
        conn.close()
        if row:
            return resolved_from, dict(row)

    raise HTTPException(status_code=400, detail=f"发件域名 {sender_dom} 不属于当前已托管的任何域名或其子域")


def _summarize_msg(m: dict[str, Any]) -> dict[str, Any]:
    kw = m.get("keywords") or {}
    out: dict[str, Any] = {
        "id": m.get("id"),
        "domain": m.get("_domain", ""),
        "mailbox_email": m.get("_mailbox_email", ""),
        "folder": m.get("_folder_role", ""),
        "from": m.get("from") or [],
        "to": m.get("to") or [],
        "cc": m.get("cc") or [],
        "subject": m.get("subject") or "",
        "preview": m.get("preview") or "",
        "receivedAt": m.get("receivedAt") or "",
        "seen": bool(kw.get("$seen")),
        "flagged": bool(kw.get("$flagged")),
        "hasAttachment": bool(m.get("hasAttachment")),
        "messageId": m.get("messageId") or [],
    }
    if "body_text" in m:
        out["body_text"] = m["body_text"]
    if "body_html" in m:
        out["body_html"] = m["body_html"]
    return out


async def _unified_search_messages(
    stalwart: StalwartClient,
    domain: str = "all",
    mailbox_email: str = "",
    folder: str = "inbox",
    include_junk: bool = True,
    to_filter: str = "",
    sender_filter: str = "",
    search: str = "",
    unread_only: bool = False,
    since_seconds: int = 0,
    limit: int = 20,
    include_body: bool = False,
    mark_seen: bool = False,
) -> dict[str, Any]:
    all_mbs = _get_all_mailboxes()
    if not all_mbs:
        return {"total": 0, "domain_scope": domain or "all", "messages": [], "scanned_mailboxes": []}

    mb_f = (mailbox_email or "").strip().lower()
    dom_f = (domain or "all").strip().lower()

    if mb_f:
        targets = [m for m in all_mbs if m["email"].lower() == mb_f]
    elif dom_f and dom_f != "all":
        targets = [m for m in all_mbs if m["domain"].lower() == dom_f or dom_f.endswith("." + m["domain"].lower())]
    else:
        targets = list(all_mbs)

    if not targets:
        return {"total": 0, "domain_scope": dom_f, "messages": [], "scanned_mailboxes": []}

    folder_norm = (folder or "inbox").strip().lower()
    if folder_norm == "all":
        roles_to_scan = ["inbox", "junk", "sent", "archive"]
    elif folder_norm == "inbox" and include_junk:
        roles_to_scan = ["inbox", "junk"]
    else:
        roles_to_scan = [folder_norm]

    # Fetch extra per mailbox if client-side filters are active
    has_post_filter = bool(to_filter or sender_filter or unread_only or since_seconds)
    fetch_limit = min(max(limit * (3 if has_post_filter else 1), 20), 100)

    async def _scan_one(mb: dict[str, Any], role: str) -> list[dict[str, Any]]:
        pwd = db.decrypt_str(mb["password_enc"])
        try:
            data = await stalwart.list_messages(
                mb["email"], pwd, folder_role=role, search=search, limit=fetch_limit
            )
            msgs = data.get("messages") or []
            for m in msgs:
                m["_mailbox_email"] = mb["email"]
                m["_domain"] = mb["domain"]
                m["_folder_role"] = role
            return msgs
        except Exception:
            return []

    tasks = [_scan_one(mb, role) for mb in targets for role in roles_to_scan]
    batches = await asyncio.gather(*tasks)

    cutoff_ts = (time.time() - since_seconds) if since_seconds and since_seconds > 0 else 0.0
    to_needle = (to_filter or "").strip().lower()
    sender_needle = (sender_filter or "").strip().lower()

    seen_keys: set[tuple[str, str]] = set()
    merged: list[dict[str, Any]] = []

    for batch in batches:
        for m in batch:
            key = (m.get("_mailbox_email", ""), m.get("id", ""))
            if key in seen_keys:
                continue
            seen_keys.add(key)

            if unread_only and (m.get("keywords") or {}).get("$seen"):
                continue
            if cutoff_ts and _parse_iso_ts(m.get("receivedAt") or "") < cutoff_ts:
                continue
            if to_needle:
                rcpts = " ".join(
                    ((a.get("email") or "") + " " + (a.get("name") or "")).lower()
                    for a in (m.get("to") or []) + (m.get("cc") or [])
                )
                if to_needle not in rcpts:
                    continue
            if sender_needle:
                sndrs = " ".join(
                    ((a.get("email") or "") + " " + (a.get("name") or "")).lower()
                    for a in (m.get("from") or [])
                )
                if sender_needle not in sndrs:
                    continue
            merged.append(m)

    merged.sort(key=lambda m: m.get("receivedAt") or "", reverse=True)
    total_matched = len(merged)
    sliced = merged[: max(1, min(limit, 100))]

    if include_body and sliced:
        mb_map = {m["email"].lower(): m for m in all_mbs}

        async def _hydrate(m: dict[str, Any]) -> None:
            mb = mb_map.get((m.get("_mailbox_email") or "").lower())
            if not mb:
                return
            try:
                pwd = db.decrypt_str(mb["password_enc"])
                det = await stalwart.get_message_detail(mb["email"], pwd, m["id"], mark_seen=mark_seen)
                bt, bh = _extract_body_parts(det)
                m["body_text"] = bt
                m["body_html"] = bh
            except Exception:
                m["body_text"] = ""
                m["body_html"] = ""

        await asyncio.gather(*[_hydrate(m) for m in sliced])

    return {
        "total": total_matched,
        "domain_scope": dom_f,
        "folder": folder_norm,
        "include_junk": include_junk,
        "scanned_mailboxes": [m["email"] for m in targets],
        "messages": [_summarize_msg(m) for m in sliced],
    }


async def _find_message_across_mailboxes(
    stalwart: StalwartClient,
    msg_id: str,
    mailbox_email: str = "",
    mark_seen: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    all_mbs = _get_all_mailboxes()
    if not all_mbs:
        raise HTTPException(status_code=400, detail="尚未创建任何邮箱")

    if mailbox_email:
        mb = _get_mailbox(mailbox_email)
        if not mb:
            raise HTTPException(status_code=404, detail=f"邮箱不存在: {mailbox_email}")
        pwd = db.decrypt_str(mb["password_enc"])
        try:
            msg = await stalwart.get_message_detail(mb["email"], pwd, msg_id, mark_seen=mark_seen)
            return mb, msg
        except StalwartError as e:
            raise HTTPException(status_code=404, detail=str(e))

    async def _try_mb(mb: dict[str, Any]) -> Optional[tuple[dict[str, Any], dict[str, Any]]]:
        pwd = db.decrypt_str(mb["password_enc"])
        try:
            # Always peek with mark_seen=False across mailboxes to avoid mutating unrelated mailboxes
            msg = await stalwart.get_message_detail(mb["email"], pwd, msg_id, mark_seen=False)
            return mb, msg
        except Exception:
            return None

    results = await asyncio.gather(*[_try_mb(mb) for mb in all_mbs])
    matches = [r for r in results if r is not None]
    if not matches:
        raise HTTPException(status_code=404, detail=f"在所有托管域名邮箱中均未找到邮件 {msg_id}")
    if len(matches) > 1:
        matched_addrs = ", ".join(m["email"] for m, _ in matches[:5])
        raise HTTPException(
            status_code=409,
            detail=f"多个邮箱均存在邮件 ID {msg_id}（{matched_addrs}），请显式指定 mailbox_email",
        )
    mb, msg = matches[0]
    if mark_seen and not (msg.get("keywords") or {}).get("$seen"):
        try:
            pwd = db.decrypt_str(mb["password_enc"])
            await stalwart.update_message(mb["email"], pwd, msg_id, seen=True)
            msg.setdefault("keywords", {})["$seen"] = True
        except Exception:
            pass
    return mb, msg


class AttachmentB64(BaseModel):
    filename: str
    content_base64: str = ""
    content_text: str = ""
    content_type: str = ""


class ApiSendReq(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    from_addr: str = Field(default="", alias="from")
    prefix: str = ""
    subdomain: str = ""
    domain: str = ""
    random_prefix: bool = False
    random_subdomain: bool = False
    to: Union[str, list[str]]
    subject: str = ""
    body_text: str = Field(default="", alias="text")
    body_html: str = Field(default="", alias="html")
    cc: Optional[Union[str, list[str]]] = None
    bcc: Optional[Union[str, list[str]]] = None
    in_reply_to: str = ""
    references: str = ""
    attachments: list[AttachmentB64] = []


class ApiMsgActionReq(BaseModel):
    mailbox_email: str = ""
    seen: Optional[bool] = None
    flagged: Optional[bool] = None
    move_to_role: Optional[str] = None
    destroy: bool = False


async def _execute_send_mail(
    stalwart: StalwartClient,
    req: ApiSendReq,
    raw_attachments: Optional[list[tuple[str, bytes, str]]] = None,
) -> dict[str, Any]:
    to_list = _normalize_addr_list(req.to)
    if not to_list:
        raise HTTPException(status_code=400, detail="至少需要一个有效收件人 (to)")
    cc_list = _normalize_addr_list(req.cc)
    bcc_list = _normalize_addr_list(req.bcc)

    from_addr, mb = _resolve_from_and_auth_mailbox(
        from_addr=req.from_addr,
        prefix=req.prefix,
        subdomain=req.subdomain,
        domain=req.domain,
        random_prefix=req.random_prefix,
        random_subdomain=req.random_subdomain,
    )
    pwd = db.decrypt_str(mb["password_enc"])

    atts: list[tuple[str, bytes, str]] = list(raw_attachments or [])
    total_bytes = sum(len(item[1]) for item in atts)
    if len(atts) + len(req.attachments or []) > MAX_ATTACHMENTS_COUNT:
        raise HTTPException(status_code=413, detail=f"单封邮件最多允许携带 {MAX_ATTACHMENTS_COUNT} 个附件")
    for a in req.attachments or []:
        fname = sanitize_download_filename(a.filename)
        ctype = (a.content_type or "").strip() or (mimetypes.guess_type(fname)[0] or "application/octet-stream")
        if a.content_base64:
            if len(a.content_base64) > ((MAX_ATTACHMENT_BYTES * 4) // 3 + 16):
                raise HTTPException(
                    status_code=413,
                    detail=f"附件 {fname} 超过单文件大小限制（最大 {MAX_ATTACHMENT_BYTES // (1024 * 1024)} MB）",
                )
            try:
                raw = base64.b64decode(a.content_base64, validate=True)
            except Exception:
                raise HTTPException(status_code=400, detail=f"附件 {fname} 的 base64 编码无效")
        elif a.content_text != "":
            raw = a.content_text.encode("utf-8")
            if not a.content_type:
                ctype = mimetypes.guess_type(fname)[0] or "text/plain; charset=utf-8"
        else:
            raise HTTPException(status_code=400, detail=f"附件 {fname} 缺少 content_base64 或 content_text")
        if len(raw) > MAX_ATTACHMENT_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"附件 {fname} 超过单文件大小限制（最大 {MAX_ATTACHMENT_BYTES // (1024 * 1024)} MB）",
            )
        total_bytes += len(raw)
        if total_bytes > MAX_TOTAL_ATTACHMENTS_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"附件总大小超过限制（最大 {MAX_TOTAL_ATTACHMENTS_BYTES // (1024 * 1024)} MB）",
            )
        atts.append((fname, raw, ctype))

    try:
        res = await stalwart.send_mail_smtp_and_archive(
            auth_user=mb["email"],
            auth_password=pwd,
            from_addr=from_addr,
            to_addrs=to_list,
            subject=req.subject,
            body_text=req.body_text,
            body_html=req.body_html,
            cc_addrs=cc_list,
            bcc_addrs=bcc_list,
            in_reply_to=req.in_reply_to.strip(),
            references=req.references.strip(),
            attachments=atts,
        )
        _, pure_from = email.utils.parseaddr(from_addr)
        db.record_recent_sender(pure_from)
        res["domain"] = mb["domain"]
        res["auth_mailbox"] = mb["email"]
        return res
    except StalwartError as e:
        code = 400 if "邮件头" in str(e) else 500
        raise HTTPException(status_code=code, detail=str(e))


async def _execute_latest_code(
    stalwart: StalwartClient,
    to: str = "",
    domain: str = "all",
    sender: str = "",
    search: str = "",
    since_seconds: int = 600,
    include_junk: bool = True,
    wait_seconds: int = 0,
) -> dict[str, Any]:
    wait_sec = max(0, min(int(wait_seconds or 0), 60))
    deadline = time.time() + wait_sec
    last_checked = 0

    while True:
        res = await _unified_search_messages(
            stalwart=stalwart,
            domain=domain,
            folder="inbox",
            include_junk=include_junk,
            to_filter=to,
            sender_filter=sender,
            search=search,
            since_seconds=since_seconds,
            limit=10,
            include_body=True,
            mark_seen=False,
        )
        msgs = res.get("messages") or []
        last_checked = len(msgs)
        for m in msgs:
            codes, links = _extract_codes_and_links(
                m.get("subject", ""), m.get("body_text", ""), m.get("body_html", "")
            )
            if codes or links or (not wait_sec):
                return {
                    "found": bool(codes or links or msgs),
                    "code": codes[0] if codes else "",
                    "codes": codes,
                    "links": links,
                    "message": m,
                    "scanned_mailboxes": res.get("scanned_mailboxes", []),
                }
        if time.time() >= deadline:
            break
        await asyncio.sleep(2.0)

    return {
        "found": False,
        "code": "",
        "codes": [],
        "links": [],
        "message": None,
        "checked_count": last_checked,
    }


def _list_domains_summary() -> dict[str, Any]:
    domains = _get_all_domains()
    mbs = _get_all_mailboxes()
    out = []
    for d in domains:
        dom_mbs = [m["email"] for m in mbs if m["domain"].lower() == d["domain"].lower()]
        out.append(
            {
                "domain": d["domain"],
                "mail_hostname": d["mail_hostname"],
                "catchall_enabled": bool(d["catchall_enabled"]),
                "wildcard_subdomain_enabled": bool(d["wildcard_subdomain_enabled"]),
                "wildcard_send_enabled": bool(d["wildcard_send_enabled"]),
                "catchall_target": d["catchall_target"],
                "mailboxes": dom_mbs,
            }
        )
    return {"count": len(out), "domains": out}


# ---------------- Built-in MCP Tool Definitions ----------------

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "wildmail_list_domains",
        "description": "列出 WildMail 已托管的所有邮局域名、泛子域能力及对应邮箱账号。发信或查信前可先调用查看可用域名。",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "wildmail_send_mail",
        "description": "通过 WildMail 发送邮件，支持任意前缀与任意多级子域发信（自动主域 DKIM 签名并归档至已发送），并支持携带任意附件（Base64 或纯文本）。可直接传 from_addr，也可仅传 prefix/subdomain/domain 或设 random_prefix/random_subdomain 自动生成发件地址。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "from_addr": {"type": "string", "description": "完整发件人地址（如 bot@vip.example.com）；留空时可由 prefix/subdomain/domain 或随机参数自动拼接"},
                "prefix": {"type": "string", "description": "发件人前缀（未填 from_addr 时生效，留空自动随机）"},
                "subdomain": {"type": "string", "description": "可选多级子域（如 pay.vip，留空直接用主域）"},
                "domain": {"type": "string", "description": "已托管的根/基准域名（留空默认首个域名）"},
                "random_prefix": {"type": "boolean", "description": "是否随机生成发件前缀"},
                "random_subdomain": {"type": "boolean", "description": "是否随机生成子域"},
                "to": {"type": "string", "description": "收件人邮箱，多个用逗号分隔"},
                "cc": {"type": "string", "description": "抄送邮箱（可选，多个用逗号分隔）"},
                "bcc": {"type": "string", "description": "密送邮箱（可选，多个用逗号分隔）"},
                "subject": {"type": "string", "description": "邮件主题"},
                "body_text": {"type": "string", "description": "纯文本正文"},
                "body_html": {"type": "string", "description": "HTML 正文（可选）"},
                "in_reply_to": {"type": "string", "description": "回复原邮件的 Message-ID（可选）"},
                "references": {"type": "string", "description": "邮件线程 References 头（可选）"},
                "attachments": {
                    "type": "array",
                    "description": "可选附件列表，每项提供 filename 与 content_base64（二进制文件）或 content_text（纯文本文件），content_type 可留空自动推断",
                    "items": {
                        "type": "object",
                        "properties": {
                            "filename": {"type": "string", "description": "附件文件名（如 report.pdf / data.csv）"},
                            "content_base64": {"type": "string", "description": "附件内容的 Base64 编码"},
                            "content_text": {"type": "string", "description": "纯文本附件内容（未传 content_base64 时可用）"},
                            "content_type": {"type": "string", "description": "MIME 类型（可选，留空自动按扩展名推断）"},
                        },
                        "required": ["filename"],
                    },
                },
            },
            "required": ["to", "subject"],
        },
    },
    {
        "name": "wildmail_list_messages",
        "description": "跨所有已托管域名统一查询和搜索邮件（绝不仅限第一个主邮箱）。支持按域名、收件人（含泛子域地址）、发件人、关键词、未读状态及时间窗口过滤，默认同时包含收件箱与垃圾邮件以免漏看验证信。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "筛选域名，默认 all（查全部域名）", "default": "all"},
                "folder": {"type": "string", "description": "文件夹：inbox / sent / drafts / junk / trash / archive / all", "default": "inbox"},
                "include_junk": {"type": "boolean", "description": "查收件箱时是否同时扫描垃圾邮件（默认 true）", "default": True},
                "to": {"type": "string", "description": "按收件人地址或子域关键字过滤（如 order@vip.example.com）"},
                "sender": {"type": "string", "description": "按发件人邮箱或关键字过滤"},
                "search": {"type": "string", "description": "全文搜索关键词"},
                "unread_only": {"type": "boolean", "description": "是否仅返回未读邮件", "default": False},
                "since_seconds": {"type": "integer", "description": "仅查最近 N 秒内收到的邮件（0 不限）", "default": 0},
                "limit": {"type": "integer", "description": "最多返回条数（1-100，默认 20）", "default": 20},
                "include_body": {"type": "boolean", "description": "是否直接附带邮件正文（默认 false）", "default": False},
            },
        },
    },
    {
        "name": "wildmail_read_message",
        "description": "读取指定邮件的完整正文、收发件人与附件列表；不传 mailbox_email 时会自动跨全部域名邮箱定位该邮件。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "msg_id": {"type": "string", "description": "邮件 ID（由 list_messages 返回）"},
                "mailbox_email": {"type": "string", "description": "所属邮箱账号（可选，不传则自动跨域定位）"},
                "mark_seen": {"type": "boolean", "description": "读取后是否标记为已读（默认 true）", "default": True},
            },
            "required": ["msg_id"],
        },
    },
    {
        "name": "wildmail_get_verification_code",
        "description": "跨所有域名自动检索最新验证邮件，并一键提取验证码（OTP）与验证链接；支持设置 wait_seconds 等待新邮件到达。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "to": {"type": "string", "description": "接收验证码的目标地址或子域关键字（可选）"},
                "domain": {"type": "string", "description": "筛选域名，默认 all（查全部域名）", "default": "all"},
                "sender": {"type": "string", "description": "发件人过滤（如 github / openai / google）"},
                "search": {"type": "string", "description": "主题或正文关键词过滤"},
                "since_seconds": {"type": "integer", "description": "只看最近 N 秒内的邮件（默认 600 秒）", "default": 600},
                "include_junk": {"type": "boolean", "description": "是否同时检查垃圾邮件（默认 true）", "default": True},
                "wait_seconds": {"type": "integer", "description": "未收到时最多轮询等待多少秒（0-60，默认 0）", "default": 0},
            },
        },
    },
    {
        "name": "wildmail_message_action",
        "description": "对邮件执行操作：标记已读/未读、星标、移动到 inbox/trash/junk/archive 或彻底删除。自动跨全部域名定位邮件。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "msg_id": {"type": "string", "description": "邮件 ID"},
                "mailbox_email": {"type": "string", "description": "所属邮箱账号（可选）"},
                "seen": {"type": "boolean", "description": "true 标已读 / false 标未读"},
                "flagged": {"type": "boolean", "description": "true 加星标 / false 取消星标"},
                "move_to_role": {"type": "string", "description": "移动到指定文件夹：inbox / trash / junk / archive"},
                "destroy": {"type": "boolean", "description": "是否彻底删除（不可恢复）", "default": False},
            },
            "required": ["msg_id"],
        },
    },
    {
        "name": "wildmail_download_attachment",
        "description": "下载指定邮件中的某个附件（由 wildmail_read_message 返回的 attachments[].blobId），返回 Base64 内容与纯文本预览（文本类附件）。自动跨全部域名定位邮件。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "msg_id": {"type": "string", "description": "所属邮件 ID"},
                "blob_id": {"type": "string", "description": "附件的 blobId（由 wildmail_read_message 返回）"},
                "mailbox_email": {"type": "string", "description": "所属邮箱账号（可选，不传则自动跨域定位）"},
            },
            "required": ["msg_id", "blob_id"],
        },
    },
]


def build_ai_router(stalwart: StalwartClient) -> APIRouter:
    router = APIRouter()

    # ---------------- REST API v1 ----------------

    @router.get("/api/v1/domains", tags=["WildMail AI API"])
    async def api_v1_domains(tok: dict = Depends(require_api_token)) -> dict[str, Any]:
        return _list_domains_summary()

    @router.post("/api/v1/mail/send", tags=["WildMail AI API"])
    async def api_v1_send(request: Request, tok: dict = Depends(require_api_token)) -> dict[str, Any]:
        ctype = (request.headers.get("content-type") or "").lower()
        if "multipart/form-data" in ctype or "application/x-www-form-urlencoded" in ctype:
            form = await request.form()

            def _fstr(key: str, default: str = "") -> str:
                v = form.get(key)
                return str(v) if isinstance(v, str) else default

            def _fbool(key: str) -> bool:
                return _fstr(key).strip().lower() in ("1", "true", "yes", "on")

            raw_atts: list[tuple[str, bytes, str]] = []
            total_read = 0
            for field_name in ("files", "file", "attachments", "attachment"):
                for item in form.getlist(field_name):
                    if hasattr(item, "read") and hasattr(item, "filename"):
                        if len(raw_atts) >= MAX_ATTACHMENTS_COUNT:
                            raise HTTPException(status_code=413, detail=f"单封邮件最多允许携带 {MAX_ATTACHMENTS_COUNT} 个附件")
                        remaining = MAX_TOTAL_ATTACHMENTS_BYTES - total_read
                        raw = await read_upload_limited(item, MAX_ATTACHMENT_BYTES, remaining)
                        total_read += len(raw)
                        fname = sanitize_download_filename(getattr(item, "filename", None))
                        mime = (getattr(item, "content_type", None) or "").strip() or (
                            mimetypes.guess_type(fname)[0] or "application/octet-stream"
                        )
                        raw_atts.append((fname, raw, mime))
            req = ApiSendReq(
                from_addr=_fstr("from_addr") or _fstr("from"),
                prefix=_fstr("prefix"),
                subdomain=_fstr("subdomain"),
                domain=_fstr("domain"),
                random_prefix=_fbool("random_prefix"),
                random_subdomain=_fbool("random_subdomain"),
                to=_fstr("to"),
                cc=_fstr("cc") or None,
                bcc=_fstr("bcc") or None,
                subject=_fstr("subject"),
                body_text=_fstr("body_text") or _fstr("text"),
                body_html=_fstr("body_html") or _fstr("html"),
                in_reply_to=_fstr("in_reply_to"),
                references=_fstr("references"),
                attachments=[],
            )
            return await _execute_send_mail(stalwart, req, raw_attachments=raw_atts)
        else:
            try:
                body = await request.json()
            except Exception:
                raise HTTPException(status_code=400, detail="请求体必须是有效的 JSON 或 multipart/form-data")
            try:
                req = ApiSendReq.model_validate(body)
            except Exception as e:
                raise HTTPException(status_code=422, detail=f"请求参数校验失败: {e}")
        return await _execute_send_mail(stalwart, req)

    @router.get("/api/v1/mail/messages", tags=["WildMail AI API"])
    async def api_v1_messages(
        domain: str = "all",
        mailbox_email: str = "",
        folder: str = "inbox",
        include_junk: bool = True,
        to: str = "",
        sender: str = "",
        search: str = "",
        unread_only: bool = False,
        since_seconds: int = 0,
        limit: int = 20,
        include_body: bool = False,
        tok: dict = Depends(require_api_token),
    ) -> dict[str, Any]:
        return await _unified_search_messages(
            stalwart=stalwart,
            domain=domain,
            mailbox_email=mailbox_email,
            folder=folder,
            include_junk=include_junk,
            to_filter=to,
            sender_filter=sender,
            search=search,
            unread_only=unread_only,
            since_seconds=since_seconds,
            limit=limit,
            include_body=include_body,
            mark_seen=False,
        )

    @router.get("/api/v1/mail/latest-code", tags=["WildMail AI API"])
    async def api_v1_latest_code(
        to: str = "",
        domain: str = "all",
        sender: str = "",
        search: str = "",
        since_seconds: int = 600,
        include_junk: bool = True,
        wait_seconds: int = 0,
        tok: dict = Depends(require_api_token),
    ) -> dict[str, Any]:
        return await _execute_latest_code(
            stalwart=stalwart,
            to=to,
            domain=domain,
            sender=sender,
            search=search,
            since_seconds=since_seconds,
            include_junk=include_junk,
            wait_seconds=wait_seconds,
        )

    @router.get("/api/v1/mail/messages/{msg_id}", tags=["WildMail AI API"])
    async def api_v1_message_detail(
        msg_id: str,
        mailbox_email: str = "",
        mark_seen: bool = True,
        tok: dict = Depends(require_api_token),
    ) -> dict[str, Any]:
        mb, msg = await _find_message_across_mailboxes(stalwart, msg_id, mailbox_email=mailbox_email, mark_seen=mark_seen)
        body_text, body_html = _extract_body_parts(msg)
        codes, links = _extract_codes_and_links(msg.get("subject", ""), body_text, body_html)
        return {
            "id": msg.get("id"),
            "domain": mb["domain"],
            "mailbox_email": mb["email"],
            "from": msg.get("from") or [],
            "to": msg.get("to") or [],
            "cc": msg.get("cc") or [],
            "subject": msg.get("subject") or "",
            "receivedAt": msg.get("receivedAt") or "",
            "messageId": msg.get("messageId") or [],
            "body_text": body_text,
            "body_html": body_html,
            "extracted_codes": codes,
            "extracted_links": links,
            "attachments": msg.get("attachments") or [],
            "message": msg,
        }

    @router.get("/api/v1/mail/messages/{msg_id}/attachments/{blob_id}", tags=["WildMail AI API"])
    async def api_v1_download_attachment(
        msg_id: str,
        blob_id: str,
        mailbox_email: str = "",
        tok: dict = Depends(require_api_token),
    ) -> Response:
        safe_blob = validate_blob_id(blob_id)
        mb, msg = await _find_message_across_mailboxes(stalwart, msg_id, mailbox_email=mailbox_email, mark_seen=False)
        att = next((a for a in (msg.get("attachments") or []) if a.get("blobId") == safe_blob), None)
        if not att:
            raise HTTPException(status_code=404, detail=f"邮件 {msg_id} 中未找到附件 {safe_blob}")
        fname = sanitize_download_filename(att.get("name"))
        ctype = (att.get("type") or "").strip() or (mimetypes.guess_type(fname)[0] or "application/octet-stream")
        pwd = db.decrypt_str(mb["password_enc"])
        try:
            raw, real_ct = await stalwart.download_blob(mb["email"], pwd, safe_blob, name=fname, content_type=ctype)
        except StalwartError as e:
            if "超过下载上限" in str(e):
                raise HTTPException(status_code=413, detail=str(e))
            raise HTTPException(status_code=500, detail=str(e))
        safe_mime = safe_attachment_media_type(real_ct or ctype)
        return Response(
            content=raw,
            media_type=safe_mime,
            headers={"Content-Disposition": build_content_disposition(fname), "X-Content-Type-Options": "nosniff"},
        )

    @router.post("/api/v1/mail/messages/{msg_id}/action", tags=["WildMail AI API"])
    async def api_v1_message_action(
        msg_id: str,
        req: ApiMsgActionReq,
        tok: dict = Depends(require_api_token),
    ) -> dict[str, Any]:
        mb, _ = await _find_message_across_mailboxes(
            stalwart, msg_id, mailbox_email=req.mailbox_email, mark_seen=False
        )
        pwd = db.decrypt_str(mb["password_enc"])
        try:
            res = await stalwart.update_message(
                mb["email"],
                pwd,
                msg_id,
                seen=req.seen,
                flagged=req.flagged,
                move_to_role=req.move_to_role,
                destroy=req.destroy,
            )
            return {"ok": True, "domain": mb["domain"], "mailbox_email": mb["email"], "result": res}
        except StalwartError as e:
            raise HTTPException(status_code=500, detail=str(e))

    # ---------------- Built-in Streamable HTTP MCP Server (/mcp) ----------------

    async def _dispatch_mcp_tool(name: str, args: dict[str, Any]) -> Any:
        if name == "wildmail_list_domains":
            return _list_domains_summary()

        if name == "wildmail_send_mail":
            raw_atts = args.get("attachments") or []
            parsed_atts = [AttachmentB64.model_validate(x) for x in raw_atts] if isinstance(raw_atts, list) else []
            req = ApiSendReq(
                from_addr=args.get("from_addr") or args.get("from") or "",
                prefix=args.get("prefix") or "",
                subdomain=args.get("subdomain") or "",
                domain=args.get("domain") or "",
                random_prefix=bool(args.get("random_prefix", False)),
                random_subdomain=bool(args.get("random_subdomain", False)),
                to=args.get("to") or "",
                cc=args.get("cc") or "",
                bcc=args.get("bcc") or "",
                subject=args.get("subject") or "",
                body_text=args.get("body_text") or args.get("text") or "",
                body_html=args.get("body_html") or args.get("html") or "",
                in_reply_to=args.get("in_reply_to") or "",
                references=args.get("references") or "",
                attachments=parsed_atts,
            )
            return await _execute_send_mail(stalwart, req)

        if name == "wildmail_list_messages":
            return await _unified_search_messages(
                stalwart=stalwart,
                domain=args.get("domain") or "all",
                mailbox_email=args.get("mailbox_email") or "",
                folder=args.get("folder") or "inbox",
                include_junk=bool(args.get("include_junk", True)),
                to_filter=args.get("to") or "",
                sender_filter=args.get("sender") or "",
                search=args.get("search") or "",
                unread_only=bool(args.get("unread_only", False)),
                since_seconds=int(args.get("since_seconds") or 0),
                limit=int(args.get("limit") or 20),
                include_body=bool(args.get("include_body", False)),
                mark_seen=False,
            )

        if name == "wildmail_read_message":
            msg_id = str(args.get("msg_id") or "").strip()
            if not msg_id:
                raise HTTPException(status_code=400, detail="缺少 msg_id")
            mb, msg = await _find_message_across_mailboxes(
                stalwart,
                msg_id,
                mailbox_email=args.get("mailbox_email") or "",
                mark_seen=bool(args.get("mark_seen", True)),
            )
            bt, bh = _extract_body_parts(msg)
            codes, links = _extract_codes_and_links(msg.get("subject", ""), bt, bh)
            return {
                "id": msg.get("id"),
                "domain": mb["domain"],
                "mailbox_email": mb["email"],
                "from": msg.get("from") or [],
                "to": msg.get("to") or [],
                "subject": msg.get("subject") or "",
                "receivedAt": msg.get("receivedAt") or "",
                "body_text": bt,
                "extracted_codes": codes,
                "extracted_links": links,
                "attachments": [
                    {
                        "blobId": a.get("blobId"),
                        "name": a.get("name"),
                        "size": a.get("size"),
                        "type": a.get("type"),
                    }
                    for a in (msg.get("attachments") or [])
                ],
            }

        if name == "wildmail_get_verification_code":
            return await _execute_latest_code(
                stalwart=stalwart,
                to=args.get("to") or "",
                domain=args.get("domain") or "all",
                sender=args.get("sender") or "",
                search=args.get("search") or "",
                since_seconds=int(args.get("since_seconds") or 600),
                include_junk=bool(args.get("include_junk", True)),
                wait_seconds=int(args.get("wait_seconds") or 0),
            )

        if name == "wildmail_message_action":
            msg_id = str(args.get("msg_id") or "").strip()
            if not msg_id:
                raise HTTPException(status_code=400, detail="缺少 msg_id")
            mb, _ = await _find_message_across_mailboxes(
                stalwart, msg_id, mailbox_email=args.get("mailbox_email") or "", mark_seen=False
            )
            pwd = db.decrypt_str(mb["password_enc"])
            res = await stalwart.update_message(
                mb["email"],
                pwd,
                msg_id,
                seen=args.get("seen"),
                flagged=args.get("flagged"),
                move_to_role=args.get("move_to_role"),
                destroy=bool(args.get("destroy", False)),
            )
            return {"ok": True, "domain": mb["domain"], "mailbox_email": mb["email"], "result": res}

        if name == "wildmail_download_attachment":
            msg_id = str(args.get("msg_id") or "").strip()
            blob_id = validate_blob_id(str(args.get("blob_id") or ""))
            if not msg_id:
                raise HTTPException(status_code=400, detail="缺少 msg_id 或 blob_id")
            mb, msg = await _find_message_across_mailboxes(
                stalwart, msg_id, mailbox_email=args.get("mailbox_email") or "", mark_seen=False
            )
            att = next((a for a in (msg.get("attachments") or []) if a.get("blobId") == blob_id), None)
            if not att:
                raise HTTPException(status_code=404, detail=f"邮件 {msg_id} 中未找到附件 {blob_id}")
            fname = sanitize_download_filename(att.get("name"))
            ctype = (att.get("type") or "").strip() or (mimetypes.guess_type(fname)[0] or "application/octet-stream")
            pwd = db.decrypt_str(mb["password_enc"])
            try:
                raw, real_ct = await stalwart.download_blob(
                    mb["email"], pwd, blob_id, name=fname, content_type=ctype, max_bytes=8 * 1024 * 1024
                )
            except StalwartError as e:
                if "超过下载上限" in str(e):
                    raise HTTPException(status_code=413, detail="附件超过 MCP 8MB 返回限制，请改用 REST /api/v1/mail/messages/{msg_id}/attachments/{blob_id} 下载")
                raise HTTPException(status_code=500, detail=str(e))
            if len(raw) > 8 * 1024 * 1024:
                raise HTTPException(status_code=413, detail="附件超过 MCP 8MB 返回限制，请改用 REST /api/v1/mail/messages/{msg_id}/attachments/{blob_id} 下载")
            out_att: dict[str, Any] = {
                "msg_id": msg_id,
                "blob_id": blob_id,
                "filename": fname,
                "content_type": real_ct or ctype,
                "size": len(raw),
                "content_base64": base64.b64encode(raw).decode("ascii"),
            }
            if (real_ct or ctype).startswith("text/") or fname.lower().endswith((".txt", ".md", ".json", ".csv", ".log", ".xml", ".yaml", ".yml")):
                try:
                    out_att["content_text"] = raw.decode("utf-8")
                except UnicodeDecodeError:
                    pass
            return out_att

        raise HTTPException(status_code=404, detail=f"未知 MCP 工具: {name}")

    @router.post("/mcp", tags=["WildMail MCP"])
    async def mcp_endpoint(
        request: Request,
        authorization: Optional[str] = Header(default=None),
        x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    ) -> Response:
        tok = _verify_api_key_raw(authorization, x_api_key)
        if not tok:
            return JSONResponse(
                status_code=401,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "Unauthorized: invalid or missing API Token"}},
            )
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(
                status_code=400,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid JSON"}},
            )

        async def _handle_one(req_obj: dict[str, Any]) -> Optional[dict[str, Any]]:
            rpc_id = req_obj.get("id")
            method = req_obj.get("method", "")
            params = req_obj.get("params") or {}

            # Notifications have no id
            if rpc_id is None and method.startswith("notifications/"):
                return None

            if method == "initialize":
                return {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": "wildmail-mcp", "version": "1.2.0"},
                        "instructions": "WildMail 泛子域自建邮局 MCP：所有查信与验证码提取默认覆盖全部已托管域名，支持任意前缀与多级子域发信。",
                    },
                }
            if method == "ping":
                return {"jsonrpc": "2.0", "id": rpc_id, "result": {}}
            if method == "tools/list":
                return {"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": MCP_TOOLS}}
            if method == "tools/call":
                tool_name = params.get("name", "")
                tool_args = params.get("arguments") or {}
                try:
                    data = await _dispatch_mcp_tool(tool_name, tool_args)
                    return {
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False, indent=2)}],
                            "isError": False,
                        },
                    }
                except HTTPException as he:
                    return {
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "content": [{"type": "text", "text": json.dumps({"error": he.detail}, ensure_ascii=False)}],
                            "isError": True,
                        },
                    }
                except Exception as exc:
                    return {
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "content": [{"type": "text", "text": json.dumps({"error": str(exc)}, ensure_ascii=False)}],
                            "isError": True,
                        },
                    }
            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }

        if isinstance(body, list):
            if not body or len(body) > 20 or any(not isinstance(item, dict) for item in body):
                return JSONResponse(
                    status_code=400,
                    content={"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: batch must contain 1-20 JSON-RPC objects"}},
                )
            outs = [r for r in await asyncio.gather(*[_handle_one(item) for item in body]) if r is not None]
            if not outs:
                return Response(status_code=202)
            return JSONResponse(content=outs)

        if not isinstance(body, dict):
            return JSONResponse(
                status_code=400,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: body must be a JSON-RPC object"}},
            )
        out = await _handle_one(body)
        if out is None:
            return Response(status_code=202)
        return JSONResponse(content=out)

    @router.get("/mcp", tags=["WildMail MCP"])
    async def mcp_info(tok: dict = Depends(require_api_token)) -> dict[str, Any]:
        return {
            "name": "wildmail-mcp",
            "protocol": "Streamable HTTP (JSON-RPC 2.0, 2025-03-26)",
            "endpoint": "/mcp",
            "tools": [t["name"] for t in MCP_TOOLS],
        }

    return router
