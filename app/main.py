import asyncio
import base64
import email.utils
import hashlib
import io
import os
import re
import secrets
import time
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

import httpx
import pyotp
import qrcode
from fastapi import Cookie, Depends, FastAPI, File, Form, Header, HTTPException, Request, Response, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from pydantic import BaseModel

import cloudflare_dns as cfdns
import db
from ai_api import build_ai_router
from invites import build_invite_router, count_pending_applications
from ip_guard import default_rules, ip_guard, is_private_or_loopback, normalize_ip_or_cidr
from security import (
    MAX_ATTACHMENT_BYTES,
    MAX_ATTACHMENTS_COUNT,
    MAX_TOTAL_ATTACHMENTS_BYTES,
    build_content_disposition,
    get_client_ip,
    is_https_request,
    limiter,
    normalize_subdomain,
    read_upload_limited,
    safe_attachment_media_type,
    sanitize_download_filename,
    validate_blob_id,
)
from stalwart import STALWART_URL, StalwartClient, StalwartError


_ENABLE_DOCS = os.getenv("WILDMAIL_ENABLE_DOCS", "").strip().lower() in ("1", "true", "yes")
app = FastAPI(
    title="WildMail — 全中文开箱即用泛子域自建邮局",
    version="1.2.0",
    docs_url="/docs" if _ENABLE_DOCS else None,
    redoc_url="/redoc" if _ENABLE_DOCS else None,
    openapi_url="/openapi.json" if _ENABLE_DOCS else None,
)
stalwart = StalwartClient()
app.include_router(build_ai_router(stalwart))

STATIC_DIR = Path(__file__).parent / "static"


_WEB_ALLOWED_HOSTS_CACHE: Optional[set[str]] = None
_BG_TASKS: set[asyncio.Task] = set()
_ACME_HTTP: Optional[httpx.AsyncClient] = None
_ACME_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_DOMAIN_LABEL_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")


def _spawn_bg(coro: Any) -> Optional[asyncio.Task]:
    try:
        task = asyncio.get_running_loop().create_task(coro)
    except RuntimeError:
        try:
            coro.close()
        except Exception:
            pass
        return None
    _BG_TASKS.add(task)
    task.add_done_callback(_BG_TASKS.discard)
    return task


def _get_acme_http() -> httpx.AsyncClient:
    global _ACME_HTTP
    if _ACME_HTTP is None or _ACME_HTTP.is_closed:
        _ACME_HTTP = httpx.AsyncClient(timeout=10.0, limits=httpx.Limits(max_connections=16, max_keepalive_connections=8))
    return _ACME_HTTP


def _is_valid_hostname(host: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    return bool(h and len(h) <= 253 and _DOMAIN_LABEL_RE.fullmatch(h))


def _is_loopback_peer(peer: str) -> bool:
    return (peer or "").strip().lower() in ("127.0.0.1", "::1", "localhost")


def _parse_host_list(raw: Any) -> list[str]:
    if isinstance(raw, list):
        items = raw
    else:
        items = re.split(r"[\s,;]+", str(raw or "").strip())
    out: list[str] = []
    seen: set[str] = set()
    for it in items:
        h = str(it or "").strip().lower()
        if not h:
            continue
        h = re.sub(r"^https?://", "", h).split("/", 1)[0]
        if h.startswith("[") and "]" in h:
            h = h[1 : h.index("]")]
        else:
            h = h.split(":", 1)[0]
        h = h.strip(".")
        if h and h not in seen and re.match(r"^[a-z0-9._:-]{1,253}$", h):
            seen.add(h)
            out.append(h)
    return out


def _get_web_allowed_hosts() -> set[str]:
    global _WEB_ALLOWED_HOSTS_CACHE
    if _WEB_ALLOWED_HOSTS_CACHE is None:
        try:
            _WEB_ALLOWED_HOSTS_CACHE = set(_parse_host_list(db.get_setting("web_allowed_hosts", "")))
        except Exception:
            _WEB_ALLOWED_HOSTS_CACHE = set()
    return _WEB_ALLOWED_HOSTS_CACHE


def _set_web_allowed_hosts(hosts: list[str]) -> list[str]:
    global _WEB_ALLOWED_HOSTS_CACHE
    clean = _parse_host_list(hosts)
    db.set_setting("web_allowed_hosts", ",".join(clean))
    _WEB_ALLOWED_HOSTS_CACHE = set(clean)
    return clean


def _extract_request_host(request: Request) -> str:
    peer = (request.client.host if request.client else "") or ""
    raw_host = request.headers.get("host") or ""
    if ip_guard.is_trusted_proxy_peer(peer):
        raw_host = request.headers.get("x-forwarded-host") or raw_host
    raw = raw_host.split(",")[0].strip().lower()
    if raw.startswith("[") and "]" in raw:
        return raw[1 : raw.index("]")]
    return raw.split(":", 1)[0].strip(".")


def _apply_security_headers(response: Response) -> Response:
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; "
        "frame-src 'self' data: blob:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
    )
    return response


def _check_csrf_origin(request: Request) -> Optional[Response]:
    """Reject cross-site state-changing requests authenticated via session cookie."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return None
    # Bearer / X-API-Key automation endpoints are not cookie-authenticated
    if request.headers.get("authorization") or request.headers.get("x-api-key"):
        return None
    if not request.cookies.get("wildmail_session"):
        return None
    sec_fetch = (request.headers.get("sec-fetch-site") or "").strip().lower()
    if sec_fetch == "cross-site":
        return _apply_security_headers(JSONResponse(status_code=403, content={"detail": "已阻止跨站请求 (CSRF)"}))
    origin = (request.headers.get("origin") or "").strip()
    if origin:
        if origin.lower() == "null":
            return _apply_security_headers(JSONResponse(status_code=403, content={"detail": "请求来源无效 (CSRF)"}))
        req_host = _extract_request_host(request)
        origin_host = (urlparse(origin).hostname or "").strip().lower().rstrip(".")
        if req_host and origin_host and origin_host != req_host:
            return _apply_security_headers(JSONResponse(status_code=403, content={"detail": "请求来源不匹配 (CSRF)"}))
    return None


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    t0 = time.monotonic()
    client_ip = get_client_ip(request)
    path = request.url.path or "/"
    method = request.method or "GET"
    ua = request.headers.get("user-agent", "")

    # Always allow ACME HTTP-01 challenge on any Host so TLS issuance/renewal never breaks
    if not path.startswith("/.well-known/acme-challenge/"):
        ban = ip_guard.check_ban(client_ip)
        if ban:
            if ip_guard.should_log_blocked(client_ip):
                ip_guard.log_event(
                    ip=client_ip,
                    method=method,
                    path=path,
                    status_code=403,
                    event_type="banned_block",
                    user_agent=ua,
                    detail=ban.get("reason") or "IP 已被封禁",
                    latency_ms=int((time.monotonic() - t0) * 1000),
                )
            return _apply_security_headers(
                JSONResponse(status_code=403, content={"detail": "您的 IP 已被安全策略封禁，禁止访问"})
            )

        # Optional Web Panel Hostname Lock (hides panel on MX mail hostname / direct IP while keeping ACME open)
        allowed_hosts = _get_web_allowed_hosts()
        if allowed_hosts:
            req_host = _extract_request_host(request)
            peer = (request.client.host if request.client else "") or ""
            is_direct_local = (
                _is_loopback_peer(peer)
                and not request.headers.get("x-forwarded-for")
                and not request.headers.get("x-real-ip")
                and not request.headers.get("cf-connecting-ip")
                and req_host in ("127.0.0.1", "localhost", "::1")
            )
            if not is_direct_local and (not req_host or req_host not in allowed_hosts):
                return _apply_security_headers(Response(status_code=404))

        csrf_block = _check_csrf_origin(request)
        if csrf_block is not None:
            return csrf_block

    response = await call_next(request)
    _apply_security_headers(response)

    if not path.startswith("/.well-known/acme-challenge/"):
        status = response.status_code
        latency_ms = int((time.monotonic() - t0) * 1000)

        audit_user = str(getattr(request.state, "audit_user", "") or "")
        is_authenticated_sess = False
        sess_tok = request.cookies.get("wildmail_session", "")
        if sess_tok:
            sess = db.get_session(sess_tok)
            if sess and not sess.get("pending_2fa"):
                is_authenticated_sess = True
                if not audit_user:
                    audit_user = str(sess.get("mailbox_email") or sess.get("username") or "")

        ev = ip_guard.classify_event(
            path,
            status,
            user_agent=ua,
            authenticated=is_authenticated_sess,
            sec_fetch_dest=request.headers.get("sec-fetch-dest", ""),
        )

        # Skip noisy self-refreshing GET calls on the IP guard viewer itself when healthy
        is_guard_poll = method == "GET" and status < 400 and path in (
            "/api/security/ip-guard/logs",
            "/api/security/ip-guard/overview",
        )
        if not is_guard_poll:
            ip_guard.log_event(
                ip=client_ip,
                method=method,
                path=path,
                status_code=status,
                event_type=ev,
                username=audit_user,
                user_agent=ua,
                latency_ms=latency_ms,
            )
            ban_hit = ip_guard.evaluate_rules(
                client_ip=client_ip,
                event_type=ev,
                path=path,
                status_code=status,
                user_agent=ua,
            )
            if ban_hit:
                _schedule_stalwart_block(ban_hit["ip"])
                if isinstance(ban_hit.get("subnet_ban"), dict):
                    _schedule_stalwart_block(ban_hit["subnet_ban"]["ip"])

    return response


def _should_sync_ip_to_stalwart(addr: str) -> bool:
    if not addr or addr == "unknown":
        return False
    if is_private_or_loopback(addr):
        return False
    cfg = ip_guard.get_config()
    return bool(cfg.get("sync_stalwart_blocklist", True))


def _schedule_stalwart_block(addr: str) -> None:
    if not _should_sync_ip_to_stalwart(addr):
        return
    _spawn_bg(_stalwart_block_safe(addr))


def _schedule_stalwart_unblock(addr: str) -> None:
    if not addr or is_private_or_loopback(addr):
        return
    _spawn_bg(_stalwart_unblock_safe(addr))


def _schedule_stalwart_unblock_batch(addrs: list[str]) -> None:
    pub = [a for a in addrs if a and not is_private_or_loopback(a)]
    if not pub:
        return
    _spawn_bg(_stalwart_unblock_batch_safe(pub))


async def _stalwart_block_safe(addr: str) -> None:
    try:
        if await stalwart.is_bootstrapped():
            await stalwart.block_ip(addr, reason="manual")
    except Exception:
        pass


async def _stalwart_unblock_safe(addr: str) -> None:
    try:
        if await stalwart.is_bootstrapped():
            await stalwart.unblock_ip(addr)
    except Exception:
        pass


async def _stalwart_unblock_batch_safe(addrs: list[str]) -> None:
    try:
        if await stalwart.is_bootstrapped():
            await stalwart.unblock_ips_batch(addrs)
    except Exception:
        pass


async def _run_stalwart_blocklist_sync() -> dict[str, Any]:
    """Bidirectional sync between WildMail active public IP bans and Stalwart x:BlockedIp (ports 25/465/587/993)."""
    if not await stalwart.is_bootstrapped():
        return {"ok": False, "pushed": 0, "pulled": 0, "unblocked": 0, "stalwart_total": 0, "error": "Stalwart 尚未完成初始化"}

    # 0. Purge expired temporary bans from WildMail & Stalwart BEFORE pulling so expired bans never resurrect as permanent
    expired_ips = [ip for ip in ip_guard.sweep_expired_bans() if not is_private_or_loopback(ip)]
    unblocked = 0
    if expired_ips:
        try:
            unblocked = await stalwart.unblock_ips_batch(expired_ips)
        except Exception:
            unblocked = 0

    st_list = await stalwart.list_blocked_ips()
    st_by_addr = {(x.get("address") or "").strip(): x for x in st_list if x.get("address")}

    # 1. Pull mail-port attackers caught by Stalwart into WildMail firewall (skipping just-expired local IPs)
    expired_set = {x.lower() for x in expired_ips}
    pulled = 0
    for addr, item in st_by_addr.items():
        try:
            norm = normalize_ip_or_cidr(addr)
        except ValueError:
            continue
        if norm.lower() in expired_set or is_private_or_loopback(norm) or ip_guard.is_whitelisted(norm):
            continue
        if not ip_guard.is_ip_currently_banned(norm):
            st_reason = str(item.get("reason") or "mailPortBlock")
            ip_guard.ban_ip(
                norm,
                reason=f"邮件端口联动 (Stalwart): {st_reason}",
                source="stalwart",
                rule_name="邮件端口防护",
                ban_minutes=0,
                is_auto=False,
                check_subnet=True,
            )
            ip_guard.log_event(
                ip=norm,
                method="MAIL",
                path="/stalwart/blocked-ip",
                status_code=403,
                event_type="auto_ban",
                detail=f"从 Stalwart 邮件端口同步封禁 ({st_reason})",
            )
            pulled += 1

    # 2. Push WildMail active public bans into Stalwart mail ports
    active_public = [
        b["ip"]
        for b in ip_guard.list_bans()
        if b.get("is_active") and not is_private_or_loopback(b["ip"]) and not ip_guard.is_whitelisted(b["ip"])
    ]
    pushed = await stalwart.push_blocked_ips_batch(active_public)
    latest = await stalwart.list_blocked_ips()
    return {"ok": True, "pushed": pushed, "pulled": pulled, "unblocked": unblocked, "stalwart_total": len(latest)}


async def _stalwart_blocklist_bg_loop() -> None:
    await asyncio.sleep(15)
    while True:
        try:
            if await stalwart.is_bootstrapped():
                try:
                    await stalwart.ensure_local_dns_resolver()
                except Exception:
                    pass
                try:
                    await stalwart.ensure_auth_failure_reports_disabled()
                except Exception:
                    pass
            if ip_guard.get_config().get("sync_stalwart_blocklist", True):
                await _run_stalwart_blocklist_sync()
        except Exception:
            pass
        await asyncio.sleep(300)


@app.on_event("startup")
async def on_startup() -> None:
    db.init_db()
    ip_guard.reload()
    env_user = os.getenv("WILDMAIL_ADMIN_USER", "").strip()
    env_pass = os.getenv("WILDMAIL_ADMIN_PASS", "")
    force_reset = os.getenv("WILDMAIL_ADMIN_RESET", "").strip().lower() in ("1", "true", "yes")
    disable_2fa = os.getenv("WILDMAIL_DISABLE_2FA", "").strip().lower() in ("1", "true", "yes")

    if env_user and env_pass and (force_reset or not db.get_setting("admin_username")):
        if len(env_user) >= 2 and 6 <= len(env_pass) <= db.MAX_PASSWORD_LEN:
            db.set_setting("admin_username", env_user)
            db.set_setting("admin_password_hash", await db.hash_password_async(env_pass))
            if force_reset:
                db.delete_other_panel_admin_sessions()
            if not db.get_secret_setting("totp_secret", ""):
                db.set_secret_setting("totp_secret", pyotp.random_base32())
            if db.get_setting("totp_enabled") is None or disable_2fa:
                db.set_setting("totp_enabled", False)
    elif disable_2fa and db.get_setting("admin_username"):
        db.set_setting("totp_enabled", False)

    if not db.get_setting("admin_username"):
        print(
            "[WildMail] 警告：尚未初始化管理员账号。网页端初始化已关闭，请在 docker-compose.yml 中配置 "
            "WILDMAIL_ADMIN_USER（>=2位）与 WILDMAIL_ADMIN_PASS（>=6位）后重启容器，或运行 install.sh 交互式部署。",
            flush=True,
        )

    # Best-effort sync of role-scoped Stalwart SMTP rules, local DNS resolver & outbound failure report policy on startup
    try:
        doms = _get_all_domains()
        if await stalwart.is_bootstrapped():
            try:
                await stalwart.ensure_local_dns_resolver()
            except Exception:
                pass
            try:
                await stalwart.ensure_auth_failure_reports_disabled()
            except Exception:
                pass
            if doms:
                await stalwart.sync_wildcard_rules(doms, _get_all_mailboxes())
    except Exception:
        pass

    # Periodic bidirectional sync with Stalwart mail-port IP blocklist
    _spawn_bg(_stalwart_blocklist_bg_loop())


@app.on_event("shutdown")
async def on_shutdown() -> None:
    global _ACME_HTTP
    for t in list(_BG_TASKS):
        t.cancel()
    if _ACME_HTTP is not None and not _ACME_HTTP.is_closed:
        try:
            await _ACME_HTTP.aclose()
        except Exception:
            pass
    _ACME_HTTP = None
    await stalwart.aclose()
    ip_guard.flush()


# ---------------- Helpers ----------------

def _make_qr_data_url(uri: str) -> str:
    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/png;base64,{b64}"


def _require_session(wildmail_session: Optional[str] = Cookie(default=None)) -> dict:
    if not db.get_setting("admin_username"):
        raise HTTPException(status_code=403, detail="系统尚未初始化")
    sess = db.get_session(wildmail_session or "")
    if not sess:
        raise HTTPException(status_code=401, detail="请先登录")
    if sess["pending_2fa"]:
        raise HTTPException(status_code=401, detail="请完成二次验证 (2FA)")
    mb_email = (sess.get("mailbox_email") or "").strip().lower()
    sess_role = db.normalize_role(sess.get("role"), is_admin=1 if not mb_email else 0)
    if mb_email:
        mb = _get_mailbox(mb_email)
        if not mb:
            db.delete_session(sess["token"])
            raise HTTPException(status_code=401, detail="该邮箱账号已不存在，请重新登录")
        live_role = db.normalize_role(mb.get("role"), mb.get("is_admin"))
        if sess_role != live_role:
            db.delete_session(sess["token"])
            raise HTTPException(status_code=401, detail="该邮箱的权限级别已变更，请重新登录")
        sess["role"] = live_role
        sess["role_rank"] = db.role_rank(live_role)
    else:
        sess["role"] = "super_admin"
        sess["role_rank"] = db.role_rank("super_admin")
    return sess


def _require_admin(sess: dict = Depends(_require_session)) -> dict:
    if sess.get("role") not in ("super_admin", "admin"):
        raise HTTPException(status_code=403, detail="仅管理员可访问此功能")
    return sess


def _require_super_admin(sess: dict = Depends(_require_session)) -> dict:
    if sess.get("role") != "super_admin":
        raise HTTPException(status_code=403, detail="仅系统管理员可访问此功能")
    return sess


app.include_router(build_invite_router(stalwart, _require_admin))


def _get_cf_client() -> cfdns.CloudflareClient:
    mode = db.get_setting("cf_auth_mode", "token")
    token = db.get_secret_setting("cf_api_token", "")
    email_addr = db.get_setting("cf_email", "")
    gkey = db.get_secret_setting("cf_global_key", "")
    return cfdns.CloudflareClient(auth_mode=mode, api_token=token, email=email_addr, global_key=gkey)


def _get_all_domains() -> list[dict[str, Any]]:
    conn = db.get_conn()
    rows = conn.execute("SELECT * FROM domains ORDER BY created_at ASC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def _get_domain(domain: str) -> Optional[dict[str, Any]]:
    conn = db.get_conn()
    row = conn.execute("SELECT * FROM domains WHERE domain = ?", (domain.lower(),)).fetchone()
    conn.close()
    return dict(row) if row else None


def _get_mailbox(email_addr: str) -> Optional[dict[str, Any]]:
    conn = db.get_conn()
    row = conn.execute("SELECT * FROM mailboxes WHERE email = ?", (email_addr.lower(),)).fetchone()
    conn.close()
    return dict(row) if row else None


def _find_auth_mailbox_for_from(from_addr: str, preferred_mailbox: str = "") -> dict[str, Any]:
    _, pure = email.utils.parseaddr(from_addr)
    if not pure or "@" not in pure:
        raise HTTPException(status_code=400, detail="发件人地址格式无效")
    pure_lower = pure.lower()
    sender_dom = pure_lower.split("@", 1)[1]

    # 1. Exact mailbox match
    exact = _get_mailbox(pure_lower)
    if exact:
        return exact

    # 2. Match managed base domain (exact or subdomain) -> use its catch-all mailbox or first mailbox in that domain
    domains = _get_all_domains()
    matched = [d for d in domains if sender_dom == d["domain"].lower() or sender_dom.endswith("." + d["domain"].lower())]
    matched.sort(key=lambda d: len(d["domain"]), reverse=True)
    if matched:
        dom = matched[0]
        target_mb = _get_mailbox(dom["catchall_target"])
        if target_mb:
            return target_mb
        conn = db.get_conn()
        row = conn.execute("SELECT * FROM mailboxes WHERE domain = ? ORDER BY is_admin DESC, created_at ASC LIMIT 1", (dom["domain"],)).fetchone()
        conn.close()
        if row:
            return dict(row)

    # 3. Fallback to preferred mailbox if provided and valid
    if preferred_mailbox:
        pref = _get_mailbox(preferred_mailbox)
        if pref:
            return pref

    raise HTTPException(status_code=400, detail=f"发件域名 {sender_dom} 不属于当前已托管的任何域名或其子域")


async def _refresh_domain_dkim(domain_row: dict[str, Any]) -> dict[str, Any]:
    if not domain_row.get("stalwart_domain_id"):
        return domain_row
    try:
        dkim = await stalwart.get_domain_dkim(domain_row["stalwart_domain_id"], domain_row["domain"])
        if dkim.get("txt_value"):
            conn = db.get_conn()
            conn.execute(
                "UPDATE domains SET dkim_selector = ?, dkim_public_key = ? WHERE domain = ?",
                (dkim["selector"], dkim["txt_value"], domain_row["domain"]),
            )
            conn.commit()
            conn.close()
            domain_row["dkim_selector"] = dkim["selector"]
            domain_row["dkim_public_key"] = dkim["txt_value"]
    except Exception:
        pass
    return domain_row


# ---------------- Root & ACME Proxy ----------------

async def _get_domain_dkims_safe(domain_row: dict[str, Any]) -> list[dict[str, str]]:
    if not domain_row.get("stalwart_domain_id"):
        return []
    try:
        keys = await stalwart.get_domain_dkims(domain_row["stalwart_domain_id"], domain_row["domain"])
        if keys:
            conn = db.get_conn()
            conn.execute(
                "UPDATE domains SET dkim_selector = ?, dkim_public_key = ? WHERE domain = ?",
                (keys[0]["selector"], keys[0]["txt_value"], domain_row["domain"]),
            )
            conn.commit()
            conn.close()
        return keys
    except Exception:
        return []


_FAVICON_SVG = (
    "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'>"
    "<rect width='64' height='64' rx='16' fill='#4f46e5'/>"
    "<text x='50%' y='54%' dominant-baseline='middle' text-anchor='middle' font-size='34'>📮</text>"
    "</svg>"
)


@app.get("/", response_class=HTMLResponse)
async def serve_index() -> HTMLResponse:
    html_path = STATIC_DIR / "index.html"
    return HTMLResponse(
        content=html_path.read_text(encoding="utf-8"),
        headers={"Cache-Control": "no-cache"},
    )


@app.get("/webmail", include_in_schema=False)
@app.get("/webmail/{rest:path}", include_in_schema=False)
@app.get("/sso", include_in_schema=False)
@app.get("/sso/{rest:path}", include_in_schema=False)
@app.get("/admin", include_in_schema=False)
@app.get("/admin/{rest:path}", include_in_schema=False)
async def redirect_legacy_mail_paths(rest: str = "") -> RedirectResponse:
    """Catch stale browser-cached 301 redirects from migrated mail servers (e.g. Mailu /webmail/?homepage) and purge browser HTTP cache."""
    return RedirectResponse(
        url="/#/webmail",
        status_code=302,
        headers={
            "Clear-Site-Data": '"cache"',
            "Cache-Control": "no-store, no-cache, must-revalidate",
        },
    )


@app.get("/favicon.ico", include_in_schema=False)
async def serve_favicon() -> Response:
    return Response(
        content=_FAVICON_SVG,
        media_type="image/svg+xml",
        headers={"Cache-Control": "public, max-age=86400"},
    )


@app.get("/apple-touch-icon.png", include_in_schema=False)
@app.get("/apple-touch-icon-precomposed.png", include_in_schema=False)
async def serve_apple_touch_icon() -> Response:
    return Response(status_code=204, headers={"Cache-Control": "public, max-age=86400"})


@app.get("/robots.txt", include_in_schema=False)
async def serve_robots() -> Response:
    return Response(
        content="User-agent: *\nDisallow: /\n",
        media_type="text/plain; charset=utf-8",
        headers={"Cache-Control": "public, max-age=86400"},
    )


@app.get("/.well-known/acme-challenge/{token}")
async def acme_proxy(token: str, request: Request) -> Response:
    if not _ACME_TOKEN_RE.fullmatch(token or ""):
        raise HTTPException(status_code=400, detail="Invalid ACME challenge token")
    ip = get_client_ip(request)
    limiter.check_and_hit("acme_ip", ip, limit=120, window_sec=60, detail="ACME 请求过于频繁")
    try:
        r = await _get_acme_http().get(f"{STALWART_URL}/.well-known/acme-challenge/{token}")
        return Response(content=r.content, status_code=r.status_code, media_type="text/plain")
    except Exception:
        raise HTTPException(status_code=404, detail="ACME challenge not found")


# ---------------- Status & Setup Wizard & Auth ----------------

@app.get("/api/status")
async def get_status(wildmail_session: Optional[str] = Cookie(default=None)) -> dict[str, Any]:
    admin_user = db.get_setting("admin_username", "")
    totp_enabled = bool(db.get_setting("totp_enabled", False))
    sess = db.get_session(wildmail_session or "") if admin_user else None

    live_role = ""
    if sess:
        mb_email_chk = (sess.get("mailbox_email") or "").strip().lower()
        if mb_email_chk:
            mb_chk = _get_mailbox(mb_email_chk)
            sess_role_chk = db.normalize_role(sess.get("role"), 0)
            if not mb_chk:
                db.delete_session(sess["token"])
                sess = None
            else:
                mb_live_role = db.normalize_role(mb_chk.get("role"), mb_chk.get("is_admin"))
                if sess_role_chk != mb_live_role:
                    db.delete_session(sess["token"])
                    sess = None
                else:
                    live_role = mb_live_role
        else:
            live_role = "super_admin"

    authenticated = bool(sess and not sess["pending_2fa"])
    role = live_role if authenticated else ""
    mb_email = (sess.get("mailbox_email") or "").strip().lower() if authenticated else ""

    if not authenticated:
        return {
            "initialized": bool(admin_user),
            "authenticated": False,
            "pending_2fa": bool(sess and sess["pending_2fa"]),
            "role": "",
            "role_rank": 0,
            "mailbox_email": "",
            "login_type": "",
            "username": "",
        }

    # Lower tiers: user (1) and privileged (2)
    if role in ("user", "privileged"):
        mb = _get_mailbox(mb_email)
        dom_row = _get_domain(mb["domain"]) if mb else None
        return {
            "initialized": True,
            "stalwart_bootstrapped": True,
            "authenticated": True,
            "pending_2fa": False,
            "totp_enabled": False,
            "role": role,
            "role_rank": db.role_rank(role),
            "login_type": "mailbox",
            "mailbox_email": mb["email"] if mb else mb_email,
            "mailbox_domain": mb["domain"] if mb else "",
            "display_name": mb["display_name"] if mb else "",
            "username": mb["email"] if mb else mb_email,
            "mail_hostname": dom_row["mail_hostname"] if dom_row else "",
            "wildcard_send_enabled": bool(dom_row.get("wildcard_send_enabled")) if dom_row else False,
            "wildcard_subdomain_enabled": bool(dom_row.get("wildcard_subdomain_enabled")) if dom_row else False,
            "signature": (mb.get("signature") or "") if mb else "",
        }

    # Ordinary Admin (3): all domains visibility, all domains webmail, invites, privileged/user config; no domain/CF/security config
    domains = _get_all_domains()
    primary_host = domains[0]["mail_hostname"] if domains else db.get_setting("mail_hostname", "")
    if role == "admin":
        mb = _get_mailbox(mb_email) if mb_email else None
        return {
            "initialized": True,
            "stalwart_bootstrapped": True,
            "authenticated": True,
            "pending_2fa": False,
            "totp_enabled": False,
            "role": "admin",
            "role_rank": db.role_rank("admin"),
            "login_type": "mailbox",
            "mailbox_email": mb_email,
            "mailbox_domain": mb["domain"] if mb else "",
            "display_name": mb["display_name"] if mb else "",
            "username": mb_email,
            "domain_count": len(domains),
            "mail_hostname": primary_host,
            "pending_applications": count_pending_applications(),
            "signature": (mb.get("signature") or "") if mb else "",
        }

    # System Admin (4): full privileges identical to panel admin + 2FA
    bootstrapped = await stalwart.is_bootstrapped()
    mode = db.get_setting("cf_auth_mode", "token")
    cf_ok = bool(
        (mode == "token" and db.get_secret_setting("cf_api_token", ""))
        or (mode == "global_key" and db.get_setting("cf_email", "") and db.get_secret_setting("cf_global_key", ""))
    )
    tls_count = 0
    if bootstrapped:
        try:
            tls_count = len(await stalwart.list_certificates())
        except Exception:
            tls_count = 0
    return {
        "initialized": bool(admin_user),
        "stalwart_bootstrapped": bootstrapped,
        "authenticated": True,
        "pending_2fa": False,
        "totp_enabled": totp_enabled,
        "cf_configured": cf_ok,
        "tls_count": tls_count,
        "role": "super_admin",
        "role_rank": db.role_rank("super_admin"),
        "login_type": "super_admin_mailbox" if mb_email else "panel_admin",
        "mailbox_email": mb_email,
        "username": mb_email or admin_user,
        "panel_admin_username": admin_user,
        "domain_count": len(domains),
        "mail_hostname": primary_host,
        "pending_applications": count_pending_applications(),
        "signature": (_get_mailbox(mb_email).get("signature") or "") if (mb_email and _get_mailbox(mb_email)) else str(db.get_setting("panel_admin_signature", "") or ""),
    }


class SetupAdminReq(BaseModel):
    username: str
    password: str


@app.post("/api/setup/admin")
async def setup_admin(req: SetupAdminReq, request: Request, response: Response) -> dict[str, Any]:
    raise HTTPException(
        status_code=403,
        detail="已关闭网页端初始化管理员功能，请在部署时通过 install.sh 或环境变量 WILDMAIL_ADMIN_USER / WILDMAIL_ADMIN_PASS 设置管理员账号密码",
    )


class CodeReq(BaseModel):
    code: str


class Disable2FAReq(BaseModel):
    code: str
    password: str = ""


def _verify_totp_no_replay(secret: str, raw_code: str) -> bool:
    code = re.sub(r"\s+", "", raw_code or "")
    if not secret or not re.fullmatch(r"\d{6,8}", code):
        return False
    totp = pyotp.TOTP(secret)
    now_step = int(time.time()) // int(totp.interval)
    last_step = int(db.get_setting("totp_last_step", -1) or -1)
    for offset in (-1, 0, 1):
        step = now_step + offset
        if step <= last_step:
            continue
        if secrets.compare_digest(code, totp.at(step * int(totp.interval))):
            db.set_setting("totp_last_step", step)
            return True
    return False


@app.post("/api/setup/enable-2fa")
async def setup_enable_2fa(req: CodeReq, request: Request, sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    ip = get_client_ip(request)
    limiter.check_and_hit("2fa_setup_ip", ip, limit=15, window_sec=600, detail="2FA 绑定尝试次数过多")
    secret = db.get_secret_setting("totp_secret", "")
    if not secret:
        raise HTTPException(status_code=400, detail="未生成 2FA 密钥")
    if not _verify_totp_no_replay(secret, req.code):
        raise HTTPException(status_code=400, detail="验证码不正确或已使用，请等待下一周期重试")
    db.set_setting("totp_enabled", True)
    db.delete_other_super_admin_sessions(keep_token=sess.get("token", ""))
    return {"ok": True, "totp_enabled": True}


@app.get("/api/security/2fa")
async def get_2fa_info(sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    enabled = bool(db.get_setting("totp_enabled", False))
    secret = db.get_secret_setting("totp_secret", "")
    if not secret:
        secret = pyotp.random_base32()
        db.set_secret_setting("totp_secret", secret)
    uname = db.get_setting("admin_username", "admin")
    uri = pyotp.TOTP(secret).provisioning_uri(name=uname, issuer_name="WildMail")
    qr_url = await asyncio.to_thread(_make_qr_data_url, uri) if not enabled else ""
    return {
        "totp_enabled": enabled,
        "totp_secret": secret if not enabled else "",
        "totp_qr": qr_url,
    }


@app.post("/api/security/2fa/disable")
async def disable_2fa(req: Disable2FAReq, request: Request, sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    ip = get_client_ip(request)
    limiter.check_not_locked("2fa_disable_ip", ip, limit=10, window_sec=600, detail="关闭 2FA 尝试次数过多")
    if not req.password or len(req.password) > db.MAX_PASSWORD_LEN:
        limiter.record_failure("2fa_disable_ip", ip)
        raise HTTPException(status_code=400, detail="请提供当前管理员密码以确认关闭 2FA")
    mb_email = (sess.get("mailbox_email") or "").strip().lower()
    if mb_email:
        mb = _get_mailbox(mb_email)
        mb_pass = db.decrypt_str_safe(mb["password_enc"], "") if mb else ""
        pass_ok = bool(mb_pass and secrets.compare_digest(req.password, mb_pass))
    else:
        stored_hash = db.get_setting("admin_password_hash", "")
        pass_ok = await db.verify_password_async(req.password, stored_hash)
    if not pass_ok:
        limiter.record_failure("2fa_disable_ip", ip)
        raise HTTPException(status_code=400, detail="当前密码不正确")
    secret = db.get_secret_setting("totp_secret", "")
    if not _verify_totp_no_replay(secret, req.code):
        limiter.record_failure("2fa_disable_ip", ip)
        raise HTTPException(status_code=400, detail="验证码错误或已使用")
    limiter.clear("2fa_disable_ip", ip)
    db.set_setting("totp_enabled", False)
    db.set_setting("totp_last_step", -1)
    # Rotate secret for next time and revoke all other super_admin sessions
    db.set_secret_setting("totp_secret", pyotp.random_base32())
    db.delete_other_super_admin_sessions(keep_token=sess.get("token", ""))
    return {"ok": True, "totp_enabled": False}


class ChangePasswordReq(BaseModel):
    old_password: str
    new_password: str


@app.post("/api/security/password")
async def change_admin_password(req: ChangePasswordReq, request: Request, sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    ip = get_client_ip(request)
    limiter.check_not_locked("chg_pwd_ip", ip, limit=10, window_sec=600, detail="修改密码失败次数过多")
    stored_hash = db.get_setting("admin_password_hash", "")
    if not await db.verify_password_async(req.old_password, stored_hash):
        limiter.record_failure("chg_pwd_ip", ip)
        raise HTTPException(status_code=400, detail="当前密码不正确")
    if len(req.new_password) < 6 or len(req.new_password) > db.MAX_PASSWORD_LEN:
        raise HTTPException(status_code=400, detail=f"新密码长度需在 6–{db.MAX_PASSWORD_LEN} 位之间")
    limiter.clear("chg_pwd_ip", ip)
    db.set_setting("admin_password_hash", await db.hash_password_async(req.new_password))
    db.delete_other_panel_admin_sessions(keep_token=sess.get("token", ""))
    return {"ok": True}


# ---------------- IP Access Log & Auto-Ban Firewall ----------------

class IPGuardConfigReq(BaseModel):
    enabled: bool = True
    log_all_requests: bool = True
    log_retention_days: int = 30
    log_max_rows: int = 5000
    trust_loopback_exempt: bool = True
    protect_private_ips: bool = True
    client_ip_mode: str = "proxy"
    trusted_proxies: str = "127.0.0.1,::1,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16"
    escalate_repeat_offenders: bool = True
    subnet_auto_ban_enabled: bool = True
    subnet_auto_ban_threshold: int = 3
    subnet_auto_ban_minutes: int = 1440
    sync_stalwart_blocklist: bool = True
    rules: list[dict[str, Any]] = []


class IPBanReq(BaseModel):
    ip: str
    reason: str = ""
    ban_minutes: int = 60


class IPWhitelistReq(BaseModel):
    ip: str
    note: str = ""


class IPClearBansReq(BaseModel):
    mode: str = "expired"


class IPBatchUnbanReq(BaseModel):
    ips: list[str] = []


class IPImportBansReq(BaseModel):
    text: str = ""
    ban_minutes: int = 0
    reason: str = "批量导入封禁"


@app.get("/api/security/ip-guard/overview")
async def api_ip_guard_overview(request: Request, sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    your_ip = get_client_ip(request)
    bans = ip_guard.list_bans()
    whitelist = ip_guard.list_whitelist()
    active_bans = [b for b in bans if b.get("is_active")]
    stalwart_blocked_count = -1
    try:
        if await stalwart.is_bootstrapped():
            stalwart_blocked_count = len(await stalwart.list_blocked_ips())
    except Exception:
        stalwart_blocked_count = -1
    return {
        "ok": True,
        "your_ip": your_ip,
        "your_ip_whitelisted": ip_guard.is_whitelisted(your_ip),
        "env_disabled": ip_guard.is_env_disabled(),
        "config": ip_guard.get_config(),
        "bans": bans,
        "active_ban_count": len(active_bans),
        "active_ban_ips": [b["ip"] for b in active_bans],
        "stalwart_blocked_count": stalwart_blocked_count,
        "whitelist": whitelist,
        "stats": ip_guard.get_stats(),
    }


@app.put("/api/security/ip-guard/config")
async def api_ip_guard_save_config(req: IPGuardConfigReq, sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    try:
        cfg = ip_guard.save_config(req.model_dump())
        return {"ok": True, "config": cfg}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/security/ip-guard/config/reset-rules")
async def api_ip_guard_reset_rules(sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    cur = ip_guard.get_config()
    cur["rules"] = default_rules()
    cfg = ip_guard.save_config(cur)
    return {"ok": True, "config": cfg}


@app.post("/api/security/ip-guard/config/append-recommended")
async def api_ip_guard_append_recommended(sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    added, cfg = ip_guard.append_recommended_rules()
    return {"ok": True, "added": added, "config": cfg}


@app.post("/api/security/ip-guard/sync-stalwart")
async def api_ip_guard_sync_stalwart(sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    return await _run_stalwart_blocklist_sync()


@app.post("/api/security/ip-guard/bans")
async def api_ip_guard_ban_ip(
    req: IPBanReq,
    request: Request,
    sess: dict = Depends(_require_super_admin),
) -> dict[str, Any]:
    your_ip = get_client_ip(request)
    try:
        norm = normalize_ip_or_cidr(req.ip)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"IP 或网段格式无效：{e}")
    if norm == your_ip or ip_guard.is_whitelisted(norm):
        if ip_guard.is_protected_private(norm):
            raise HTTPException(
                status_code=400,
                detail=f"{norm} 属于受保护的回环/内网反代网段（为防止拦断本机反代已禁止封禁；如确需封禁请先在规则页关闭「豁免内网反代网段」）",
            )
        raise HTTPException(status_code=400, detail="不能封禁当前正在操作的管理 IP 或包含白名单 IP 的网段")
    if "/" in norm and your_ip:
        import ipaddress
        try:
            if ipaddress.ip_address(your_ip) in ipaddress.ip_network(norm, strict=False):
                raise HTTPException(status_code=400, detail=f"网段 {norm} 包含您当前管理 IP ({your_ip})，为防误封已拦截")
        except ValueError:
            pass

    rec = ip_guard.ban_ip(
        norm,
        reason=req.reason or "管理员手动封禁",
        source="manual",
        rule_name="手动封禁",
        ban_minutes=req.ban_minutes,
    )
    ip_guard.log_event(
        ip=norm,
        method="ADMIN",
        path="/api/security/ip-guard/bans",
        status_code=200,
        event_type="manual_ban",
        username=str(sess.get("mailbox_email") or sess.get("username") or ""),
        detail=rec.get("reason") or "管理员手动封禁",
    )
    _schedule_stalwart_block(norm)
    if isinstance(rec.get("subnet_ban"), dict):
        _schedule_stalwart_block(rec["subnet_ban"]["ip"])
    return {"ok": True, "ban": rec}


@app.post("/api/security/ip-guard/bans/batch-unban")
async def api_ip_guard_batch_unban(
    req: IPBatchUnbanReq,
    sess: dict = Depends(_require_super_admin),
) -> dict[str, Any]:
    removed = ip_guard.batch_unban(req.ips or [])
    uname = str(sess.get("mailbox_email") or sess.get("username") or "")
    for ip_item in removed:
        ip_guard.log_event(
            ip=ip_item[:64],
            method="ADMIN",
            path="/api/security/ip-guard/bans/batch-unban",
            status_code=200,
            event_type="unban",
            username=uname,
            detail="管理员批量解封",
        )
        _schedule_stalwart_unblock(ip_item)
    return {"ok": True, "removed_count": len(removed), "removed": removed}


@app.post("/api/security/ip-guard/bans/import")
async def api_ip_guard_import_bans(
    req: IPImportBansReq,
    request: Request,
    sess: dict = Depends(_require_super_admin),
) -> dict[str, Any]:
    your_ip = get_client_ip(request)
    res = ip_guard.import_bans(
        raw_text=req.text,
        ban_minutes=req.ban_minutes,
        reason=req.reason or "批量导入封禁",
        protect_ip=your_ip,
    )
    if res["imported"]:
        ip_guard.log_event(
            ip=f"batch({res['imported_count']})",
            method="ADMIN",
            path="/api/security/ip-guard/bans/import",
            status_code=200,
            event_type="manual_ban",
            username=str(sess.get("mailbox_email") or sess.get("username") or ""),
            detail=f"批量导入 {res['imported_count']} 条封禁记录",
        )
        if ip_guard.get_config().get("sync_stalwart_blocklist", True):
            pub_ips = [x for x in res["imported"] if not is_private_or_loopback(x)]
            if pub_ips:
                _spawn_bg(stalwart.push_blocked_ips_batch(pub_ips))
    return {"ok": True, **res}


@app.get("/api/security/ip-guard/bans/export")
async def api_ip_guard_export_bans(
    active_only: bool = True,
    sess: dict = Depends(_require_super_admin),
) -> PlainTextResponse:
    txt = ip_guard.export_bans(active_only=active_only)
    return PlainTextResponse(
        content=txt,
        headers={"Content-Disposition": 'attachment; filename="wildmail-ip-bans.txt"'},
    )


@app.delete("/api/security/ip-guard/bans/{target:path}")
async def api_ip_guard_unban_ip(
    target: str,
    sess: dict = Depends(_require_super_admin),
) -> dict[str, Any]:
    ok = ip_guard.unban_ip(target)
    if ok:
        ip_guard.log_event(
            ip=target[:64],
            method="ADMIN",
            path="/api/security/ip-guard/bans",
            status_code=200,
            event_type="unban",
            username=str(sess.get("mailbox_email") or sess.get("username") or ""),
            detail="管理员解除封禁",
        )
        _schedule_stalwart_unblock(target)
    return {"ok": True, "deleted": ok}


@app.post("/api/security/ip-guard/bans/clear")
async def api_ip_guard_clear_bans(
    req: IPClearBansReq,
    sess: dict = Depends(_require_super_admin),
) -> dict[str, Any]:
    mode = req.mode if req.mode in ("expired", "auto", "all") else "expired"
    removed_ips = ip_guard.clear_bans_returning_ips(mode=mode)
    if removed_ips:
        _schedule_stalwart_unblock_batch(removed_ips)
    return {"ok": True, "cleared": len(removed_ips)}


@app.post("/api/security/ip-guard/whitelist")
async def api_ip_guard_add_whitelist(
    req: IPWhitelistReq,
    sess: dict = Depends(_require_super_admin),
) -> dict[str, Any]:
    try:
        rec = ip_guard.add_whitelist(req.ip, note=req.note)
        _schedule_stalwart_unblock(rec["ip"])
        return {"ok": True, "item": rec}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"IP 或网段格式无效：{e}")


@app.delete("/api/security/ip-guard/whitelist/{target:path}")
async def api_ip_guard_del_whitelist(
    target: str,
    sess: dict = Depends(_require_super_admin),
) -> dict[str, Any]:
    ok = ip_guard.remove_whitelist(target)
    return {"ok": True, "deleted": ok}


@app.get("/api/security/ip-guard/logs")
async def api_ip_guard_logs(
    ip: str = "",
    event_type: str = "",
    search: str = "",
    page: int = 1,
    page_size: int = 50,
    sess: dict = Depends(_require_super_admin),
) -> dict[str, Any]:
    data = ip_guard.query_logs(ip=ip, event_type=event_type, search=search, page=page, page_size=page_size)
    return {"ok": True, **data}


@app.delete("/api/security/ip-guard/logs")
async def api_ip_guard_clear_logs(sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    cnt = ip_guard.clear_logs()
    return {"ok": True, "cleared": cnt}


class WebAccessReq(BaseModel):
    allowed_hosts: str = ""


@app.get("/api/security/web-access")
async def api_get_web_access(request: Request, sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    return {
        "ok": True,
        "allowed_hosts": sorted(_get_web_allowed_hosts()),
        "current_host": _extract_request_host(request),
    }


@app.put("/api/security/web-access")
async def api_save_web_access(
    req: WebAccessReq,
    request: Request,
    sess: dict = Depends(_require_super_admin),
) -> dict[str, Any]:
    hosts = _parse_host_list(req.allowed_hosts)
    cur_host = _extract_request_host(request)
    if hosts and cur_host and cur_host not in ("127.0.0.1", "localhost", "::1") and cur_host not in hosts:
        raise HTTPException(
            status_code=400,
            detail=f"为防止锁死自己，允许域名列表必须包含您当前正在访问的域名（{cur_host}），或清空以取消限制",
        )
    saved = _set_web_allowed_hosts(hosts)
    return {"ok": True, "allowed_hosts": saved, "current_host": cur_host}


@app.get("/api/tls/status")
async def get_tls_status(sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    try:
        certs = await stalwart.list_certificates()
        cf_mode = db.get_setting("cf_auth_mode", "token")
        cf_dns01_ready = bool(cf_mode == "token" and db.get_secret_setting("cf_api_token", ""))
        return {"ok": True, "certificates": certs, "cf_dns01_ready": cf_dns01_ready}
    except Exception as e:
        return {"ok": False, "certificates": [], "error": str(e)}


class EnableTlsReq(BaseModel):
    mode: str = "auto"  # auto | dns01 | http01


@app.post("/api/domains/{domain}/tls/enable")
async def api_enable_domain_tls(
    domain: str,
    req: Optional[EnableTlsReq] = None,
    sess: dict = Depends(_require_super_admin),
) -> dict[str, Any]:
    row = _get_domain(domain)
    if not row:
        raise HTTPException(status_code=404, detail="域名不存在")
    if not row.get("stalwart_domain_id"):
        raise HTTPException(status_code=400, detail="域名尚未关联 Stalwart ID")
    try:
        contact = row.get("catchall_target") or f"postmaster@{row['domain']}"
        cf_mode = db.get_setting("cf_auth_mode", "token")
        cf_token = db.get_secret_setting("cf_api_token", "") if cf_mode == "token" else ""
        mode = (req.mode if req else "auto") or "auto"
        if mode not in ("auto", "dns01", "http01"):
            mode = "auto"
        res = await stalwart.enable_acme_tls_for_domain(
            domain_id=row["stalwart_domain_id"],
            mail_hostname=row["mail_hostname"],
            contact_email=contact,
            cf_api_token=cf_token,
            challenge_mode=mode,
        )
        certs = await stalwart.list_certificates()
        return {"ok": True, "acme": res, "certificates": certs}
    except StalwartError as e:
        raise HTTPException(status_code=500, detail=str(e))


class LoginReq(BaseModel):
    username: str
    password: str


@app.post("/api/auth/login")
async def login(req: LoginReq, request: Request, response: Response) -> dict[str, Any]:
    ident = req.username.strip()
    request.state.audit_user = ident[:64]
    ip = get_client_ip(request)
    ident_key = f"{ip}:{ident.lower()}"
    limiter.check_not_locked("login_ip", ip, limit=20, window_sec=900, detail="登录失败次数过多")
    limiter.check_not_locked("login_pair", ident_key, limit=5, window_sec=900, detail="该账号连续登录失败次数过多")

    if len(req.password) > db.MAX_PASSWORD_LEN:
        limiter.record_failure("login_ip", ip)
        limiter.record_failure("login_pair", ident_key)
        raise HTTPException(status_code=401, detail="账号或密码错误")

    stored_user = db.get_setting("admin_username", "")
    stored_hash = db.get_setting("admin_password_hash", "")
    use_secure = is_https_request(request)

    # 1. Panel super-admin login (account + password + optional 2FA)
    if stored_user and ident == stored_user and await db.verify_password_async(req.password, stored_hash):
        limiter.clear("login_pair", ident_key)
        totp_enabled = bool(db.get_setting("totp_enabled", False))
        token = db.create_session(stored_user, pending_2fa=totp_enabled, role="super_admin", mailbox_email="")
        response.set_cookie(
            "wildmail_session", token, httponly=True, secure=use_secure, samesite="lax", max_age=86400 * 7
        )
        return {
            "ok": True,
            "pending_2fa": totp_enabled,
            "role": "super_admin",
            "role_rank": db.role_rank("super_admin"),
            "login_type": "panel_admin",
        }

    # 2. Domain mailbox login (4-tier role: super_admin > admin > privileged > user)
    mb = _get_mailbox(ident.lower()) if "@" in ident else None
    if mb:
        mb_pass = db.decrypt_str_safe(mb["password_enc"], "")
        if mb_pass and secrets.compare_digest(req.password, mb_pass):
            limiter.clear("login_pair", ident_key)
            role = db.normalize_role(mb.get("role"), mb.get("is_admin"))
            need_2fa = bool(db.get_setting("totp_enabled", False)) if role == "super_admin" else False
            token = db.create_session(mb["email"], pending_2fa=need_2fa, role=role, mailbox_email=mb["email"])
            response.set_cookie(
                "wildmail_session", token, httponly=True, secure=use_secure, samesite="lax", max_age=86400 * 7
            )
            return {
                "ok": True,
                "pending_2fa": need_2fa,
                "role": role,
                "role_rank": db.role_rank(role),
                "mailbox_email": mb["email"],
                "login_type": "super_admin_mailbox" if role == "super_admin" else "mailbox",
            }

    limiter.record_failure("login_ip", ip)
    limiter.record_failure("login_pair", ident_key)
    raise HTTPException(status_code=401, detail="账号或密码错误")


@app.post("/api/auth/verify-2fa")
async def verify_login_2fa(
    req: CodeReq, request: Request, wildmail_session: Optional[str] = Cookie(default=None)
) -> dict[str, Any]:
    ip = get_client_ip(request)
    limiter.check_not_locked("2fa_ip", ip, limit=15, window_sec=600, detail="2FA 验证失败次数过多")
    sess = db.get_session(wildmail_session or "")
    if not sess:
        raise HTTPException(status_code=401, detail="会话已过期，请重新登录")
    mb_email = (sess.get("mailbox_email") or "").strip().lower()
    if mb_email:
        mb = _get_mailbox(mb_email)
        if not mb or db.normalize_role(mb.get("role"), mb.get("is_admin")) != "super_admin":
            db.delete_session(sess["token"])
            raise HTTPException(status_code=401, detail="账号权限已变更，请重新登录")
    tok_key = sess["token"]
    limiter.check_not_locked("2fa_tok", tok_key, limit=5, window_sec=600, detail="2FA 验证连续失败，请重新登录")
    secret = db.get_secret_setting("totp_secret", "")
    if not _verify_totp_no_replay(secret, req.code):
        limiter.record_failure("2fa_ip", ip)
        limiter.record_failure("2fa_tok", tok_key)
        raise HTTPException(status_code=400, detail="二次验证码不正确或已使用")
    limiter.clear("2fa_tok", tok_key)
    db.promote_session(sess["token"])
    return {"ok": True}


@app.post("/api/auth/logout")
async def logout(
    request: Request, response: Response, wildmail_session: Optional[str] = Cookie(default=None)
) -> dict[str, Any]:
    if wildmail_session:
        db.delete_session(wildmail_session)
    response.delete_cookie(
        "wildmail_session",
        path="/",
        httponly=True,
        secure=is_https_request(request),
        samesite="lax",
    )
    return {"ok": True}


# ---------------- Server Health Check ----------------

@app.get("/api/health-check")
async def health_check(sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    domains = _get_all_domains()
    hostname = domains[0]["mail_hostname"] if domains else db.get_setting("mail_hostname", "")
    from stalwart import STALWART_DNS_HOST, STALWART_DNS_PORT

    bootstrapped = await stalwart.is_bootstrapped()
    stalwart_dns: dict[str, Any] = {"configured": False}
    stalwart_auth_reports: dict[str, Any] = {"disabled": False}
    if bootstrapped:
        try:
            stalwart_dns = await stalwart.ensure_local_dns_resolver()
        except Exception as e:
            stalwart_dns = {"configured": False, "error": str(e)}
        try:
            stalwart_auth_reports = await stalwart.ensure_auth_failure_reports_disabled()
        except Exception as e:
            stalwart_auth_reports = {"disabled": False, "error": str(e)}
    health = await cfdns.run_server_health_check(
        hostname, dns_host=STALWART_DNS_HOST, dns_port=STALWART_DNS_PORT
    )
    health["stalwart_bootstrapped"] = bootstrapped
    health["stalwart_dns_resolver"] = stalwart_dns
    health["stalwart_auth_failure_reports"] = stalwart_auth_reports
    return health


# ---------------- Cloudflare Settings ----------------

@app.get("/api/cloudflare/config")
async def get_cf_config(sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    mode = db.get_setting("cf_auth_mode", "token")
    has_token = bool(db.get_secret_setting("cf_api_token", ""))
    email_addr = db.get_setting("cf_email", "")
    has_gkey = bool(db.get_secret_setting("cf_global_key", ""))
    configured = (mode == "token" and has_token) or (mode == "global_key" and bool(email_addr) and has_gkey)
    return {
        "configured": configured,
        "auth_mode": mode,
        "email": email_addr,
        "has_secret": has_token if mode == "token" else has_gkey,
    }


class CFConfigReq(BaseModel):
    auth_mode: str = "token"  # token | global_key
    api_token: str = ""
    email: str = ""
    global_key: str = ""


@app.post("/api/cloudflare/config")
async def save_cf_config(req: CFConfigReq, sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    mode = req.auth_mode if req.auth_mode in ("token", "global_key") else "token"
    # Test connection before persisting
    token = req.api_token.strip() or (db.get_secret_setting("cf_api_token", "") if mode == "token" else "")
    email_addr = req.email.strip() or db.get_setting("cf_email", "")
    gkey = req.global_key.strip() or (db.get_secret_setting("cf_global_key", "") if mode == "global_key" else "")

    client = cfdns.CloudflareClient(auth_mode=mode, api_token=token, email=email_addr, global_key=gkey)
    try:
        zones = await client.list_zones()
    except cfdns.CloudflareError as e:
        raise HTTPException(status_code=400, detail=str(e))

    db.set_setting("cf_auth_mode", mode)
    if mode == "token":
        db.set_secret_setting("cf_api_token", token)
    else:
        db.set_setting("cf_email", email_addr)
        db.set_secret_setting("cf_global_key", gkey)

    return {"ok": True, "zones": zones}


@app.get("/api/cloudflare/zones")
async def list_cf_zones(sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    client = _get_cf_client()
    try:
        zones = await client.list_zones()
        return {"ok": True, "zones": zones}
    except cfdns.CloudflareError as e:
        raise HTTPException(status_code=400, detail=str(e))


# ---------------- Domains & Wildcard Rules & DNS ----------------

class AddDomainReq(BaseModel):
    domain: str
    mail_hostname: str = ""
    admin_localpart: str = "admin"
    admin_password: str = ""
    catchall_enabled: bool = True
    wildcard_subdomain_enabled: bool = True
    wildcard_send_enabled: bool = True
    forward_enabled: bool = False
    forward_to: str = ""
    forward_keep_copy: bool = True
    forward_skip_spam: bool = True


@app.get("/api/domains")
async def api_list_domains(sess: dict = Depends(_require_admin)) -> dict[str, Any]:
    rows = _get_all_domains()
    if sess.get("role") != "super_admin":
        # Ordinary admin can view all domains (for webmail, invites & mailbox/privileged config),
        # without exposing infra/DNS/CF/DKIM secrets or config details
        out = [
            {
                "domain": r["domain"],
                "mail_hostname": r["mail_hostname"],
                "catchall_enabled": r["catchall_enabled"],
                "wildcard_subdomain_enabled": r["wildcard_subdomain_enabled"],
                "wildcard_send_enabled": r["wildcard_send_enabled"],
                "catchall_target": r["catchall_target"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]
        return {"domains": out}
    out = []
    for r in rows:
        if not r.get("dkim_public_key"):
            r = await _refresh_domain_dkim(r)
        out.append(r)
    return {"domains": out}


@app.post("/api/domains")
async def api_add_domain(req: AddDomainReq, sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    dom = req.domain.strip().lower().rstrip(".")
    if not _is_valid_hostname(dom):
        raise HTTPException(status_code=400, detail="域名格式不正确，例如 example.com 或 lab.example.com")

    if _get_domain(dom):
        raise HTTPException(status_code=400, detail=f"域名 {dom} 已存在")

    localpart = re.sub(r"[^a-z0-9._-]", "", (req.admin_localpart or "admin").strip().lower()) or "admin"
    main_email = f"{localpart}@{dom}"
    raw_pwd = (req.admin_password or "").strip()
    if raw_pwd and (len(raw_pwd) < 6 or len(raw_pwd) > db.MAX_PASSWORD_LEN):
        raise HTTPException(status_code=400, detail=f"管理员邮箱密码长度需在 6–{db.MAX_PASSWORD_LEN} 位之间")
    mb_password = raw_pwd or secrets.token_urlsafe(14)

    existing_domains = _get_all_domains()
    default_host = existing_domains[0]["mail_hostname"] if existing_domains else f"mail.{dom}"
    mail_host = (req.mail_hostname or "").strip().lower().rstrip(".") or default_host
    if not _is_valid_hostname(mail_host):
        raise HTTPException(status_code=400, detail="邮局主机名 (mail_hostname) 格式不正确")

    try:
        bootstrapped = await stalwart.is_bootstrapped()
        if not bootstrapped:
            await stalwart.bootstrap(
                default_hostname=mail_host,
                default_domain=dom,
                admin_email=main_email,
                admin_password=mb_password,
            )
            db.set_setting("mail_hostname", mail_host)
            try:
                await stalwart.ensure_internal_smtp_listener()
            except Exception:
                pass
            try:
                await stalwart.ensure_local_dns_resolver()
            except Exception:
                pass
            try:
                await stalwart.ensure_auth_failure_reports_disabled()
            except Exception:
                pass

        # Ensure domain exists & set root catch-all
        dom_obj = await stalwart.ensure_domain(
            dom,
            catchall_address=main_email if req.catchall_enabled else "",
        )
        dom_id = dom_obj["id"]

        # Ensure primary mailbox exists (never grant Stalwart engine Admin role to user/catchall mailboxes)
        acct_obj = await stalwart.ensure_user_account(
            email_addr=main_email,
            password=mb_password,
            domain_id=dom_id,
            display_name=localpart,
            is_admin=False,
        )
        acct_id = acct_obj["id"]

        # Get DKIM info
        dkim = await stalwart.get_domain_dkim(dom_id, dom)

        now = int(time.time())
        conn = db.get_conn()
        conn.execute(
            """
            INSERT INTO domains (
                domain, stalwart_domain_id, mail_hostname, catchall_enabled,
                wildcard_subdomain_enabled, wildcard_send_enabled, catchall_target,
                forward_enabled, forward_to, forward_keep_copy, forward_skip_spam,
                dkim_selector, dkim_public_key, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                dom,
                dom_id,
                mail_host,
                1 if req.catchall_enabled else 0,
                1 if req.wildcard_subdomain_enabled else 0,
                1 if req.wildcard_send_enabled else 0,
                main_email,
                1 if req.forward_enabled else 0,
                req.forward_to.strip(),
                1 if req.forward_keep_copy else 0,
                1 if req.forward_skip_spam else 0,
                dkim.get("selector", ""),
                dkim.get("txt_value", ""),
                now,
            ),
        )
        conn.execute(
            """
            INSERT INTO mailboxes (
                email, domain, stalwart_account_id, display_name, password_enc,
                is_admin, role, forward_enabled, forward_to, forward_keep_copy, forward_skip_spam, created_at
            ) VALUES (?, ?, ?, ?, ?, 1, 'super_admin', ?, ?, ?, ?, ?)
            ON CONFLICT(email) DO UPDATE SET
                stalwart_account_id = excluded.stalwart_account_id,
                password_enc = excluded.password_enc,
                is_admin = 1,
                role = 'super_admin',
                forward_enabled = excluded.forward_enabled,
                forward_to = excluded.forward_to,
                forward_keep_copy = excluded.forward_keep_copy,
                forward_skip_spam = excluded.forward_skip_spam
            """,
            (
                main_email,
                dom,
                acct_id,
                localpart,
                db.encrypt_str(mb_password),
                1 if req.forward_enabled else 0,
                req.forward_to.strip(),
                1 if req.forward_keep_copy else 0,
                1 if req.forward_skip_spam else 0,
                now,
            ),
        )
        conn.commit()
        conn.close()

        # Sync Stalwart wildcard receive/send/DKIM rules across all domains & mailbox roles
        rule_sync = await stalwart.sync_wildcard_rules(_get_all_domains(), _get_all_mailboxes())

        # Apply forwarding if requested
        fwd_res = None
        if req.forward_enabled and req.forward_to.strip():
            try:
                fwd_res = await stalwart.set_user_forwarding(
                    main_email, mb_password, True, req.forward_to.strip(), req.forward_keep_copy, req.forward_skip_spam
                )
            except Exception as fe:
                fwd_res = {"error": str(fe)}

        return {
            "ok": True,
            "domain": _get_domain(dom),
            "primary_mailbox": main_email,
            "rule_sync": rule_sync,
            "forwarding": fwd_res,
        }
    except StalwartError as e:
        raise HTTPException(status_code=500, detail=str(e))


class UpdateDomainReq(BaseModel):
    mail_hostname: Optional[str] = None
    catchall_enabled: Optional[bool] = None
    wildcard_subdomain_enabled: Optional[bool] = None
    wildcard_send_enabled: Optional[bool] = None
    catchall_target: Optional[str] = None
    forward_enabled: Optional[bool] = None
    forward_to: Optional[str] = None
    forward_keep_copy: Optional[bool] = None
    forward_skip_spam: Optional[bool] = None


@app.patch("/api/domains/{domain}")
async def api_update_domain(domain: str, req: UpdateDomainReq, sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    row = _get_domain(domain)
    if not row:
        raise HTTPException(status_code=404, detail="域名不存在")

    new_host = req.mail_hostname.strip().lower().rstrip(".") if req.mail_hostname is not None else row["mail_hostname"]
    if not _is_valid_hostname(new_host):
        raise HTTPException(status_code=400, detail="邮局主机名 (mail_hostname) 格式不正确")
    new_ca = (1 if req.catchall_enabled else 0) if req.catchall_enabled is not None else row["catchall_enabled"]
    new_wsub = (1 if req.wildcard_subdomain_enabled else 0) if req.wildcard_subdomain_enabled is not None else row["wildcard_subdomain_enabled"]
    new_wsend = (1 if req.wildcard_send_enabled else 0) if req.wildcard_send_enabled is not None else row["wildcard_send_enabled"]
    new_target = req.catchall_target.strip().lower() if req.catchall_target is not None else row["catchall_target"]
    if req.catchall_target is not None and new_target:
        target_mb = _get_mailbox(new_target)
        if not target_mb:
            raise HTTPException(status_code=400, detail=f"兜底目标邮箱 {new_target} 不存在")
    new_fwd_en = (1 if req.forward_enabled else 0) if req.forward_enabled is not None else row["forward_enabled"]
    new_fwd_to = req.forward_to.strip() if req.forward_to is not None else row["forward_to"]
    new_fwd_keep = (1 if req.forward_keep_copy else 0) if req.forward_keep_copy is not None else row["forward_keep_copy"]
    new_fwd_skip = (1 if req.forward_skip_spam else 0) if req.forward_skip_spam is not None else row.get("forward_skip_spam", 1)

    try:
        ca_changed = (new_ca != row["catchall_enabled"]) or (new_target != row["catchall_target"])
        rules_changed = ca_changed or (new_wsub != row["wildcard_subdomain_enabled"]) or (new_wsend != row["wildcard_send_enabled"])
        if ca_changed:
            await stalwart.ensure_domain(row["domain"], catchall_address=new_target if new_ca else "")
        conn = db.get_conn()
        conn.execute(
            """
            UPDATE domains SET
                mail_hostname = ?, catchall_enabled = ?, wildcard_subdomain_enabled = ?,
                wildcard_send_enabled = ?, catchall_target = ?,
                forward_enabled = ?, forward_to = ?, forward_keep_copy = ?, forward_skip_spam = ?
            WHERE domain = ?
            """,
            (new_host, new_ca, new_wsub, new_wsend, new_target, new_fwd_en, new_fwd_to, new_fwd_keep, new_fwd_skip, row["domain"]),
        )
        conn.commit()
        conn.close()

        rule_sync = (
            await stalwart.sync_wildcard_rules(_get_all_domains(), _get_all_mailboxes())
            if rules_changed
            else {"ok": True, "skipped": True}
        )

        # Only sync forwarding on catch-all target mailbox when forwarding fields were explicitly updated
        fwd_res = None
        if req.forward_enabled is not None or req.forward_to is not None or req.forward_keep_copy is not None or req.forward_skip_spam is not None:
            mb = _get_mailbox(new_target)
            if mb:
                try:
                    mb_pass = db.decrypt_str(mb["password_enc"])
                    fwd_res = await stalwart.set_user_forwarding(
                        mb["email"], mb_pass, bool(new_fwd_en), new_fwd_to, bool(new_fwd_keep), bool(new_fwd_skip)
                    )
                    conn = db.get_conn()
                    conn.execute(
                        "UPDATE mailboxes SET forward_enabled = ?, forward_to = ?, forward_keep_copy = ?, forward_skip_spam = ? WHERE email = ?",
                        (new_fwd_en, new_fwd_to, new_fwd_keep, new_fwd_skip, mb["email"]),
                    )
                    conn.commit()
                    conn.close()
                except Exception as fe:
                    fwd_res = {"error": str(fe)}

        return {"ok": True, "domain": _get_domain(row["domain"]), "rule_sync": rule_sync, "forwarding": fwd_res}
    except StalwartError as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.delete("/api/domains/{domain}")
async def api_delete_domain(domain: str, sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    row = _get_domain(domain)
    if not row:
        raise HTTPException(status_code=404, detail="域名不存在")
    dom_name = row["domain"].lower()
    try:
        # Cascade delete all Stalwart accounts & child subdomains belonging to this domain
        with db.db_conn() as conn:
            dom_mbs = [
                dict(r)
                for r in conn.execute("SELECT * FROM mailboxes WHERE LOWER(domain) = ?", (dom_name,)).fetchall()
            ]
        other_managed = {d["domain"].lower() for d in _get_all_domains() if d["domain"].lower() != dom_name}
        subdomains_to_del: set[str] = set()
        for m in dom_mbs:
            if m.get("stalwart_account_id"):
                try:
                    await stalwart.delete_account(m["stalwart_account_id"])
                except Exception:
                    pass
            m_dom = (m.get("email") or "").strip().lower().split("@")[-1]
            if m_dom and m_dom != dom_name and m_dom.endswith("." + dom_name) and m_dom not in other_managed:
                subdomains_to_del.add(m_dom)
        for sub_dom in subdomains_to_del:
            try:
                await stalwart.delete_domain_by_name(sub_dom)
            except Exception:
                pass
        if row.get("stalwart_domain_id"):
            try:
                await stalwart.delete_domain(row["stalwart_domain_id"])
            except Exception:
                pass
        db.delete_sessions_for_domain(dom_name)
        with db.db_conn() as conn:
            conn.execute("DELETE FROM domains WHERE domain = ?", (row["domain"],))
            conn.execute("DELETE FROM mailboxes WHERE LOWER(domain) = ?", (dom_name,))
            conn.execute(
                "UPDATE registration_applications SET status = 'rejected', password_enc = '', review_note = '所属域名已删除' "
                "WHERE LOWER(domain) = ? AND status = 'pending'",
                (dom_name,),
            )
            conn.commit()
        await stalwart.sync_wildcard_rules(_get_all_domains(), _get_all_mailboxes())
        return {"ok": True}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


def _infer_zone_name(row: dict[str, Any]) -> str:
    if row.get("cf_zone_name"):
        return row["cf_zone_name"]
    return cfdns.infer_root_zone(row["domain"])


@app.get("/api/domains/{domain}/dns")
async def api_domain_dns(domain: str, sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    row = _get_domain(domain)
    if not row:
        raise HTTPException(status_code=404, detail="域名不存在")
    dkim_keys = await _get_domain_dkims_safe(row)
    pub_ip = await cfdns.detect_public_ip()
    zone_name = _infer_zone_name(row)
    records = cfdns.build_expected_dns_records(
        domain=row["domain"],
        mail_hostname=row["mail_hostname"],
        public_ip=pub_ip,
        dkim_selector=row.get("dkim_selector", ""),
        dkim_txt=row.get("dkim_public_key", ""),
        wildcard_subdomain_enabled=bool(row["wildcard_subdomain_enabled"]),
        zone_name=zone_name,
        dkim_keys=dkim_keys,
    )
    return {"domain": row["domain"], "zone_name": zone_name, "public_ip": pub_ip, "records": records}


@app.post("/api/domains/{domain}/dns/check")
async def api_domain_dns_check(domain: str, sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    row = _get_domain(domain)
    if not row:
        raise HTTPException(status_code=404, detail="域名不存在")
    dkim_keys = await _get_domain_dkims_safe(row)
    pub_ip = await cfdns.detect_public_ip()
    zone_name = _infer_zone_name(row)
    records = cfdns.build_expected_dns_records(
        domain=row["domain"],
        mail_hostname=row["mail_hostname"],
        public_ip=pub_ip,
        dkim_selector=row.get("dkim_selector", ""),
        dkim_txt=row.get("dkim_public_key", ""),
        wildcard_subdomain_enabled=bool(row["wildcard_subdomain_enabled"]),
        zone_name=zone_name,
        dkim_keys=dkim_keys,
    )
    checked = await cfdns.verify_dns_records(records, public_ip=pub_ip)
    all_ok = all(r["ok"] for r in checked)
    return {"domain": row["domain"], "zone_name": zone_name, "public_ip": pub_ip, "all_ok": all_ok, "records": checked}


@app.post("/api/domains/{domain}/dns/sync-cf")
async def api_domain_dns_sync_cf(domain: str, sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    row = _get_domain(domain)
    if not row:
        raise HTTPException(status_code=404, detail="域名不存在")
    dkim_keys = await _get_domain_dkims_safe(row)
    pub_ip = await cfdns.detect_public_ip()
    if not pub_ip:
        raise HTTPException(status_code=400, detail="未能探测到服务器公网 IPv4，请在 .env 设置 PUBLIC_IP")

    cf = _get_cf_client()
    try:
        async with cf:
            zones = await cf.list_zones()
            zone = cf.match_zone(zones, row["domain"])
            if not zone:
                raise HTTPException(status_code=400, detail=f"在你的 Cloudflare 账号中未找到匹配 {row['domain']} 的根域 Zone")

            conn = db.get_conn()
            conn.execute(
                "UPDATE domains SET cf_zone_id = ?, cf_zone_name = ? WHERE domain = ?",
                (zone["id"], zone["name"], row["domain"]),
            )
            conn.commit()
            conn.close()

            records = cfdns.build_expected_dns_records(
                domain=row["domain"],
                mail_hostname=row["mail_hostname"],
                public_ip=pub_ip,
                dkim_selector=row.get("dkim_selector", ""),
                dkim_txt=row.get("dkim_public_key", ""),
                wildcard_subdomain_enabled=bool(row["wildcard_subdomain_enabled"]),
                zone_name=zone["name"],
                dkim_keys=dkim_keys,
            )

            # Resolve target Cloudflare zone per record so cross-zone mail_hostname (e.g. mx.hanling.me on hanling.im)
            # syncs into its own real zone instead of creating bogus mx.hanling.me.<other_domain> records!
            rec_targets: list[tuple[dict[str, Any], Optional[dict[str, Any]]]] = []
            involved_zone_ids: dict[str, str] = {}
            for rec in records:
                rz = cf.match_zone(zones, rec["fqdn"])
                rec_targets.append((rec, rz))
                if rz:
                    involved_zone_ids[rz["id"]] = rz["name"]

            # Pre-fetch existing DNS records once per involved zone (concurrently)
            z_ids = list(involved_zone_ids.keys())
            z_recs_lists = await asyncio.gather(*(cf.list_dns_records(zid) for zid in z_ids))
            existing_by_zone = dict(zip(z_ids, z_recs_lists))

            async def _sync_one(rec: dict[str, Any], rz: Optional[dict[str, Any]]) -> dict[str, Any]:
                if not rz:
                    return {"key": rec["key"], "fqdn": rec["fqdn"], "type": rec["type"], "action": "skipped_other_zone"}
                res = await cf.upsert_dns_record(
                    zone_id=rz["id"],
                    rtype=rec["type"],
                    fqdn=rec["fqdn"],
                    content=rec["content"],
                    priority=rec["priority"],
                    proxied=rec["proxied"],
                    match_prefix=rec["match_prefix"],
                    existing_zone_records=existing_by_zone.get(rz["id"]),
                )
                return {"key": rec["key"], "fqdn": rec["fqdn"], "type": rec["type"], "zone": rz["name"], "action": res["action"]}

            sync_results = list(await asyncio.gather(*(_sync_one(rec, rz) for rec, rz in rec_targets)))

        checked = await cfdns.verify_dns_records(records, public_ip=pub_ip)
        return {
            "ok": True,
            "zone": zone,
            "synced": sync_results,
            "all_ok": all(r["ok"] for r in checked),
            "records": checked,
        }
    except cfdns.CloudflareError as e:
        raise HTTPException(status_code=400, detail=str(e))


# ---------------- Mailboxes ----------------

def _serialize_mailbox_row(r: dict[str, Any]) -> dict[str, Any]:
    d = dict(r)
    d["role"] = db.normalize_role(d.get("role"), d.get("is_admin"))
    d["is_admin"] = 1 if d["role"] in ("super_admin", "admin") else 0
    return d


@app.get("/api/mailboxes")
async def api_list_mailboxes(sess: dict = Depends(_require_admin)) -> dict[str, Any]:
    conn = db.get_conn()
    rows = conn.execute(
        "SELECT email, domain, display_name, is_admin, role, forward_enabled, forward_to, forward_keep_copy, forward_skip_spam, created_at FROM mailboxes ORDER BY created_at ASC"
    ).fetchall()
    conn.close()
    return {"mailboxes": [_serialize_mailbox_row(dict(r)) for r in rows]}


class CreateMailboxReq(BaseModel):
    localpart: str
    domain: str
    subdomain: str = ""
    password: str
    display_name: str = ""
    role: Optional[str] = None
    is_admin: Optional[bool] = None
    forward_enabled: bool = False
    forward_to: str = ""
    forward_keep_copy: bool = True
    forward_skip_spam: bool = True


@app.post("/api/mailboxes")
async def api_create_mailbox(req: CreateMailboxReq, sess: dict = Depends(_require_admin)) -> dict[str, Any]:
    dom_row = _get_domain(req.domain)
    if not dom_row:
        raise HTTPException(status_code=404, detail="域名尚未添加")
    lp = re.sub(r"[^a-z0-9._-]", "", req.localpart.strip().lower())
    if not lp or len(req.password) < 6 or len(req.password) > db.MAX_PASSWORD_LEN:
        raise HTTPException(status_code=400, detail=f"邮箱前缀无效或密码长度不在 6–{db.MAX_PASSWORD_LEN} 位之间")
    try:
        sub = normalize_subdomain(req.subdomain)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    mail_dom = f"{sub}.{dom_row['domain']}" if sub else dom_row["domain"]
    email_addr = f"{lp}@{mail_dom}"
    if _get_mailbox(email_addr):
        raise HTTPException(status_code=400, detail=f"邮箱 {email_addr} 已存在")

    if req.role is not None:
        raw_role = req.role.strip().lower()
        if raw_role not in db.VALID_ROLES:
            raise HTTPException(status_code=400, detail="无效的角色级别，仅支持 super_admin / admin / privileged / user")
        target_role = raw_role
    elif req.is_admin is not None:
        target_role = "super_admin" if req.is_admin else "user"
    else:
        target_role = "user"

    actor_role = sess.get("role", "user")
    if actor_role != "super_admin" and target_role not in ("user", "privileged"):
        raise HTTPException(status_code=403, detail="普通管理员仅可创建「普通用户」或「特权用户」")

    is_admin_flag = 1 if target_role in ("super_admin", "admin") else 0

    try:
        target_domain_id = dom_row["stalwart_domain_id"]
        if sub:
            sub_dom_obj = await stalwart.ensure_domain(
                mail_dom,
                catchall_address=dom_row.get("catchall_target") or None,
                is_subdomain=True,
            )
            target_domain_id = sub_dom_obj["id"]
        acct_obj = await stalwart.ensure_user_account(
            email_addr=email_addr,
            password=req.password,
            domain_id=target_domain_id,
            display_name=req.display_name or lp,
            is_admin=False,
        )
        conn = db.get_conn()
        conn.execute(
            """
            INSERT INTO mailboxes (email, domain, stalwart_account_id, display_name, password_enc, is_admin, role, forward_enabled, forward_to, forward_keep_copy, forward_skip_spam, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                email_addr,
                dom_row["domain"],
                acct_obj["id"],
                req.display_name or lp,
                db.encrypt_str(req.password),
                is_admin_flag,
                target_role,
                1 if req.forward_enabled else 0,
                req.forward_to.strip(),
                1 if req.forward_keep_copy else 0,
                1 if req.forward_skip_spam else 0,
                int(time.time()),
            ),
        )
        conn.commit()
        conn.close()
        if req.forward_enabled and req.forward_to.strip():
            await stalwart.set_user_forwarding(
                email_addr, req.password, True, req.forward_to.strip(), req.forward_keep_copy, req.forward_skip_spam
            )
        try:
            await stalwart.sync_wildcard_rules(_get_all_domains(), _get_all_mailboxes())
        except Exception:
            pass
        return {"ok": True, "email": email_addr, "role": target_role}
    except StalwartError as e:
        raise HTTPException(status_code=500, detail=str(e))


class UpdateMailboxReq(BaseModel):
    password: Optional[str] = None
    display_name: Optional[str] = None
    role: Optional[str] = None
    is_admin: Optional[bool] = None
    forward_enabled: Optional[bool] = None
    forward_to: Optional[str] = None
    forward_keep_copy: Optional[bool] = None
    forward_skip_spam: Optional[bool] = None


@app.patch("/api/mailboxes/{email_addr}")
async def api_update_mailbox(email_addr: str, req: UpdateMailboxReq, sess: dict = Depends(_require_admin)) -> dict[str, Any]:
    mb = _get_mailbox(email_addr)
    if not mb:
        raise HTTPException(status_code=404, detail="邮箱账号不存在")

    actor_role = sess.get("role", "user")
    old_role = db.normalize_role(mb.get("role"), mb.get("is_admin"))

    if req.role is not None:
        raw_role = req.role.strip().lower()
        if raw_role not in db.VALID_ROLES:
            raise HTTPException(status_code=400, detail="无效的角色级别，仅支持 super_admin / admin / privileged / user")
        new_role = raw_role
    elif req.is_admin is not None:
        new_role = "super_admin" if req.is_admin else "user"
    else:
        new_role = old_role

    if actor_role != "super_admin":
        if old_role in ("super_admin", "admin"):
            raise HTTPException(status_code=403, detail="普通管理员无权修改系统管理员或普通管理员账号")
        if new_role not in ("user", "privileged"):
            raise HTTPException(status_code=403, detail="普通管理员仅可配置「普通用户」或「特权用户」")

    new_is_admin = 1 if new_role in ("super_admin", "admin") else 0
    dom_row = _get_domain(mb["domain"])
    cur_pass = db.decrypt_str(mb["password_enc"])
    raw_new_pass = req.password.strip() if req.password is not None else ""
    if raw_new_pass and (len(raw_new_pass) < 6 or len(raw_new_pass) > db.MAX_PASSWORD_LEN):
        raise HTTPException(status_code=400, detail=f"新密码长度需在 6–{db.MAX_PASSWORD_LEN} 位之间")
    pass_changed = bool(raw_new_pass)
    new_pass = raw_new_pass if pass_changed else cur_pass
    new_name = req.display_name if req.display_name is not None else mb["display_name"]
    new_fwd_en = (1 if req.forward_enabled else 0) if req.forward_enabled is not None else mb["forward_enabled"]
    new_fwd_to = req.forward_to.strip() if req.forward_to is not None else mb["forward_to"]
    new_fwd_keep = (1 if req.forward_keep_copy else 0) if req.forward_keep_copy is not None else mb["forward_keep_copy"]
    new_fwd_skip = (1 if req.forward_skip_spam else 0) if req.forward_skip_spam is not None else mb.get("forward_skip_spam", 1)

    try:
        if pass_changed or req.display_name is not None or old_role != new_role:
            await stalwart.ensure_user_account(
                email_addr=mb["email"],
                password=new_pass if pass_changed else "",
                domain_id=dom_row["stalwart_domain_id"] if dom_row else "",
                display_name=new_name,
                is_admin=False,
            )
        if req.forward_enabled is not None or req.forward_to is not None or req.forward_keep_copy is not None or req.forward_skip_spam is not None:
            await stalwart.set_user_forwarding(mb["email"], new_pass, bool(new_fwd_en), new_fwd_to, bool(new_fwd_keep), bool(new_fwd_skip))
        conn = db.get_conn()
        conn.execute(
            "UPDATE mailboxes SET display_name = ?, password_enc = ?, is_admin = ?, role = ?, forward_enabled = ?, forward_to = ?, forward_keep_copy = ?, forward_skip_spam = ? WHERE email = ?",
            (new_name, db.encrypt_str(new_pass), new_is_admin, new_role, new_fwd_en, new_fwd_to, new_fwd_keep, new_fwd_skip, mb["email"]),
        )
        conn.commit()
        conn.close()
        if (old_role != new_role) or pass_changed:
            db.delete_sessions_for_mailbox(mb["email"])
        if old_role != new_role:
            try:
                await stalwart.sync_wildcard_rules(_get_all_domains(), _get_all_mailboxes())
            except Exception:
                pass
        return {"ok": True, "role": new_role, "is_admin": bool(new_is_admin)}
    except StalwartError as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.delete("/api/mailboxes/{email_addr}")
async def api_delete_mailbox(email_addr: str, sess: dict = Depends(_require_admin)) -> dict[str, Any]:
    mb = _get_mailbox(email_addr)
    if not mb:
        raise HTTPException(status_code=404, detail="邮箱不存在")
    actor_role = sess.get("role", "user")
    target_role = db.normalize_role(mb.get("role"), mb.get("is_admin"))
    dom_row = _get_domain(mb["domain"])
    is_catchall = bool(dom_row and (dom_row.get("catchall_target") or "").strip().lower() == mb["email"].lower())
    if is_catchall:
        raise HTTPException(status_code=400, detail="兜底主邮箱不可删除，请先更改该域的兜底收件箱")
    if actor_role != "super_admin" and target_role in ("super_admin", "admin"):
        raise HTTPException(status_code=403, detail="普通管理员无权删除管理员账号")
    try:
        if mb.get("stalwart_account_id"):
            await stalwart.delete_account(mb["stalwart_account_id"])
    except Exception:
        pass
    db.delete_sessions_for_mailbox(mb["email"])
    conn = db.get_conn()
    conn.execute("DELETE FROM mailboxes WHERE email = ?", (mb["email"],))
    conn.commit()
    conn.close()
    # Clean up empty child subdomain in Stalwart if no other mailbox uses it
    try:
        del_dom = mb["email"].strip().lower().split("@", 1)[1]
        base_dom = (mb.get("domain") or "").strip().lower()
        if del_dom != base_dom and not _get_domain(del_dom):
            remaining = _get_all_mailboxes()
            still_used = any((m.get("email") or "").strip().lower().endswith("@" + del_dom) for m in remaining)
            if not still_used:
                await stalwart.delete_domain_by_name(del_dom)
    except Exception:
        pass
    try:
        await stalwart.sync_wildcard_rules(_get_all_domains(), _get_all_mailboxes())
    except Exception:
        pass
    return {"ok": True}


# ---------------- Self-Service Mailbox Account ----------------

@app.get("/api/mailbox/self")
async def api_mailbox_self(sess: dict = Depends(_require_session)) -> dict[str, Any]:
    mb_email = (sess.get("mailbox_email") or "").strip().lower()
    if not mb_email:
        raise HTTPException(status_code=400, detail="当前登录为面板主管理员账号")
    mb = _get_mailbox(mb_email)
    if not mb:
        raise HTTPException(status_code=404, detail="邮箱账号不存在")
    dom_row = _get_domain(mb["domain"])
    mb_role = db.normalize_role(mb.get("role"), mb.get("is_admin"))
    return {
        "email": mb["email"],
        "domain": mb["domain"],
        "display_name": mb["display_name"],
        "role": mb_role,
        "role_rank": db.role_rank(mb_role),
        "is_admin": mb_role in ("super_admin", "admin"),
        "mail_hostname": dom_row["mail_hostname"] if dom_row else "",
        "wildcard_send_enabled": bool(dom_row.get("wildcard_send_enabled")) if dom_row else False,
        "wildcard_subdomain_enabled": bool(dom_row.get("wildcard_subdomain_enabled")) if dom_row else False,
        "forward_enabled": bool(mb.get("forward_enabled")),
        "forward_to": mb.get("forward_to") or "",
        "forward_keep_copy": bool(mb.get("forward_keep_copy")),
        "signature": mb.get("signature") or "",
    }


@app.post("/api/mailbox/self/password")
async def api_mailbox_self_password(
    req: ChangePasswordReq, request: Request, sess: dict = Depends(_require_session)
) -> dict[str, Any]:
    ip = get_client_ip(request)
    limiter.check_not_locked("self_pwd_ip", ip, limit=10, window_sec=600, detail="修改密码失败次数过多")
    mb_email = (sess.get("mailbox_email") or "").strip().lower()
    if not mb_email:
        raise HTTPException(status_code=400, detail="请使用设置与安全页面修改管理员密码")
    mb = _get_mailbox(mb_email)
    if not mb:
        raise HTTPException(status_code=404, detail="邮箱账号不存在")
    cur_pass = db.decrypt_str_safe(mb["password_enc"], "")
    if not cur_pass or not secrets.compare_digest(req.old_password, cur_pass):
        limiter.record_failure("self_pwd_ip", ip)
        raise HTTPException(status_code=400, detail="当前密码不正确")
    new_pass = req.new_password.strip()
    if len(new_pass) < 6 or len(new_pass) > db.MAX_PASSWORD_LEN:
        raise HTTPException(status_code=400, detail=f"新密码长度需在 6–{db.MAX_PASSWORD_LEN} 位之间")
    limiter.clear("self_pwd_ip", ip)
    dom_row = _get_domain(mb["domain"])
    try:
        await stalwart.ensure_user_account(
            email_addr=mb["email"],
            password=new_pass,
            domain_id=dom_row["stalwart_domain_id"] if dom_row else "",
            display_name=mb["display_name"],
            is_admin=False,
        )
        with db.db_conn() as conn:
            conn.execute("UPDATE mailboxes SET password_enc = ? WHERE email = ?", (db.encrypt_str(new_pass), mb["email"]))
            conn.commit()
        db.delete_other_sessions_for_mailbox(mb["email"], keep_token=sess.get("token", ""))
        return {"ok": True}
    except StalwartError as e:
        raise HTTPException(status_code=500, detail=str(e))


# ---------------- Webmail (JMAP + Arbitrary Subdomain Send) ----------------

def _resolve_active_mailbox(mailbox_email: str = "") -> dict[str, Any]:
    req_mb = (mailbox_email or "").strip().lower()
    if req_mb:
        mb = _get_mailbox(req_mb)
        if not mb:
            raise HTTPException(status_code=404, detail=f"指定的邮箱账号不存在: {req_mb}")
        return mb
    with db.db_conn() as conn:
        row = conn.execute("SELECT * FROM mailboxes ORDER BY is_admin DESC, created_at ASC LIMIT 1").fetchone()
    if not row:
        raise HTTPException(status_code=400, detail="尚未创建任何邮箱，请先添加域名")
    return dict(row)


def _get_all_mailboxes() -> list[dict[str, Any]]:
    conn = db.get_conn()
    rows = conn.execute("SELECT * FROM mailboxes ORDER BY is_admin DESC, created_at ASC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def _get_privileged_scope(sess: dict) -> tuple[dict[str, Any], Optional[dict[str, Any]]]:
    own = _get_mailbox((sess.get("mailbox_email") or "").strip().lower())
    if not own:
        raise HTTPException(status_code=401, detail="邮箱账号不存在，请重新登录")
    dom_row = _get_domain(own["domain"])
    catchall_mb = None
    if dom_row and dom_row.get("catchall_target"):
        ca_addr = dom_row["catchall_target"].strip().lower()
        if ca_addr and ca_addr != own["email"].lower():
            cand = _get_mailbox(ca_addr)
            if cand and cand["domain"].lower() == own["domain"].lower():
                catchall_mb = cand
    return own, catchall_mb


def _is_direct_catchall_private_msg(msg: dict[str, Any], catchall_email: str) -> bool:
    """True if message is private to catchall_email (direct To/Cc/Bcc/Delivered-To/X-Original-To,
    sent by catchall_email, or a draft) and must NEVER be exposed to privileged users."""
    ca = catchall_email.strip().lower()
    if not ca:
        return True
    kw = msg.get("keywords") or {}
    if kw.get("$draft"):
        return True
    for field in ("to", "cc", "bcc", "from"):
        for item in (msg.get(field) or []):
            if isinstance(item, dict) and (item.get("email") or "").strip().lower() == ca:
                return True
    # Check envelope delivery headers to catch Bcc / mailing-list mail delivered directly to catchall_email
    for hdr_key in ("header:Delivered-To:asText", "header:X-Original-To:asText"):
        raw_hdr = (msg.get(hdr_key) or "").strip()
        if raw_hdr:
            _, parsed_addr = email.utils.parseaddr(raw_hdr)
            if (parsed_addr or raw_hdr).strip().lower() == ca:
                return True
    return False


def _resolve_scoped_mailbox(sess: dict, mailbox_email: str = "") -> tuple[dict[str, Any], bool]:
    """Return (mailbox_row, is_shared_catchall_access)."""
    role = sess.get("role", "user")
    if role == "user":
        own = _get_mailbox((sess.get("mailbox_email") or "").strip().lower())
        if not own:
            raise HTTPException(status_code=401, detail="邮箱账号不存在，请重新登录")
        return own, False
    if role == "privileged":
        own, catchall_mb = _get_privileged_scope(sess)
        req_mb = (mailbox_email or "").strip().lower()
        if not req_mb or req_mb == own["email"].lower():
            return own, False
        if catchall_mb and req_mb == catchall_mb["email"].lower():
            return catchall_mb, True
        raise HTTPException(status_code=403, detail="无权访问其他用户的独立邮箱")
    return _resolve_active_mailbox(mailbox_email), False


@app.get("/api/webmail/messages")
async def webmail_list(
    domain: str = "",
    mailbox_email: str = "",
    folder_role: str = "",
    folder_id: str = "",
    search: str = "",
    mail_filter: str = "all",
    limit: int = 50,
    position: int = 0,
    sess: dict = Depends(_require_session),
) -> dict[str, Any]:
    role = sess.get("role", "user")
    is_admin_scope = role in ("super_admin", "admin")
    is_privileged = role == "privileged"
    is_user_only = role == "user"

    effective_role = (folder_role or "").strip().lower()
    if not effective_role and not folder_id:
        effective_role = "inbox"

    shared_catchall_email = ""
    if is_user_only:
        own_mb, _ = _resolve_scoped_mailbox(sess)
        all_mbs = [own_mb]
        dom_scope = own_mb["domain"].lower()
        target_mbs = [own_mb]
    elif is_privileged:
        own_mb, catchall_mb = _get_privileged_scope(sess)
        dom_scope = own_mb["domain"].lower()
        if catchall_mb:
            shared_catchall_email = catchall_mb["email"].lower()
        # Only inbox/junk wildcard traffic is shared from catchall; sent/drafts/trash/archive/custom belong strictly to own mailbox
        if effective_role not in ("inbox", "junk") or folder_id:
            all_mbs = [own_mb]
            target_mbs = [own_mb]
        else:
            all_mbs = [own_mb] + ([catchall_mb] if catchall_mb else [])
            target_mbs = list(all_mbs)
    else:
        all_mbs = _get_all_mailboxes()
        if not all_mbs:
            raise HTTPException(status_code=400, detail="尚未创建任何邮箱，请先添加域名")

        dom_scope = domain.strip().lower()
        mb_filter = mailbox_email.strip().lower()

        if mb_filter:
            target_mbs = [m for m in all_mbs if m["email"].lower() == mb_filter]
            if not target_mbs:
                raise HTTPException(status_code=404, detail=f"指定的邮箱账号不存在: {mb_filter}")
        elif dom_scope and dom_scope != "all":
            target_mbs = [m for m in all_mbs if m["domain"].lower() == dom_scope]
        else:
            dom_scope = "all"
            target_mbs = list(all_mbs)

    limit = max(1, min(int(limit or 50), 500))
    position = max(0, int(position or 0))
    target_emails = {m["email"].lower() for m in target_mbs}
    use_folder_id = folder_id if len(target_mbs) == 1 else ""
    multi_fetch_limit = min(position + limit, 1000)

    async def _fetch_mb(mb: dict[str, Any]) -> dict[str, Any]:
        pwd = db.decrypt_str(mb["password_enc"])
        if mb["email"].lower() in target_emails:
            try:
                data = await stalwart.list_messages(
                    mb["email"],
                    pwd,
                    mailbox_id=use_folder_id or None,
                    folder_role=effective_role if not use_folder_id else None,
                    search=search,
                    mail_filter=mail_filter,
                    limit=limit if len(target_mbs) == 1 else multi_fetch_limit,
                    position=position if len(target_mbs) == 1 else 0,
                )
                return {"mb": mb, "is_target": True, "data": data}
            except Exception as e:
                return {"mb": mb, "is_target": True, "error": str(e), "data": {"mailboxes": [], "messages": [], "total": 0}}
        else:
            try:
                _, mbs = await stalwart.get_mailboxes(mb["email"], pwd)
                return {"mb": mb, "is_target": False, "data": {"mailboxes": mbs}}
            except Exception:
                return {"mb": mb, "is_target": False, "data": {"mailboxes": []}}

    results = await asyncio.gather(*[_fetch_mb(mb) for mb in all_mbs])

    # Compute per-domain inbox stats (restricted to own domain for non-admin users)
    domain_stats: dict[str, dict[str, int]] = {}
    if is_admin_scope:
        for d in _get_all_domains():
            domain_stats[d["domain"].lower()] = {"unread": 0, "total": 0}
    else:
        domain_stats[dom_scope] = {"unread": 0, "total": 0}
    all_unread = 0
    all_total = 0

    canonical_order = ["inbox", "sent", "drafts", "junk", "trash", "archive"]
    agg_folders: dict[str, dict[str, Any]] = {}
    merged_messages: list[dict[str, Any]] = []
    total_count = 0
    single_active_folder_id = ""
    resolved_role = effective_role or ("custom" if use_folder_id else "inbox")
    primary_custom_owner = (
        own_mb["email"].lower()
        if (is_user_only or is_privileged)
        else (target_mbs[0]["email"].lower() if target_mbs else "")
    )

    for r in results:
        mb = r["mb"]
        dom_key = mb["domain"].lower()
        is_shared_ca = bool(is_privileged and shared_catchall_email and mb["email"].lower() == shared_catchall_email)
        domain_stats.setdefault(dom_key, {"unread": 0, "total": 0})
        mbs_list = r["data"].get("mailboxes") or []

        raw_msgs = r["data"].get("messages") or []
        if is_shared_ca:
            vis_msgs = [m for m in raw_msgs if not _is_direct_catchall_private_msg(m, shared_catchall_email)]
        else:
            vis_msgs = raw_msgs

        if is_shared_ca:
            if resolved_role == "inbox":
                u = sum(1 for m in vis_msgs if not (m.get("keywords") or {}).get("$seen"))
                t = len(vis_msgs)
                domain_stats[dom_key]["unread"] += u
                domain_stats[dom_key]["total"] += t
                all_unread += u
                all_total += t
        else:
            inbox_obj = next((f for f in mbs_list if (f.get("role") or "").lower() == "inbox"), None)
            if inbox_obj:
                u = int(inbox_obj.get("unreadEmails") or 0)
                t = int(inbox_obj.get("totalEmails") or 0)
                domain_stats[dom_key]["unread"] += u
                domain_stats[dom_key]["total"] += t
                all_unread += u
                all_total += t

        if not r["is_target"]:
            continue

        if len(target_mbs) == 1 and use_folder_id:
            single_active_folder_id = r["data"].get("activeMailboxId") or use_folder_id
            cur_f = next((f for f in mbs_list if f.get("id") == single_active_folder_id), None)
            if cur_f and cur_f.get("role"):
                resolved_role = cur_f["role"].lower()

        for f in mbs_list:
            frole = (f.get("role") or "").lower()
            if is_shared_ca and frole in ("sent", "drafts"):
                continue
            is_custom = not frole
            if is_custom:
                if is_shared_ca or mb["email"].lower() != primary_custom_owner:
                    continue
                key = f"custom:{mb['email'].lower()}:{f.get('id')}"
            elif frole in canonical_order:
                key = frole
            else:
                continue
            if key not in agg_folders:
                agg_folders[key] = {
                    "id": f.get("id") if (is_custom or len(target_mbs) == 1) else key,
                    "role": frole or None,
                    "name": f.get("name") or key,
                    "custom": is_custom,
                    "mailbox_email": mb["email"] if (is_custom or len(target_mbs) == 1) else "",
                    "unreadEmails": 0,
                    "totalEmails": 0,
                }
            if is_shared_ca:
                if frole == resolved_role:
                    agg_folders[key]["unreadEmails"] += sum(1 for m in vis_msgs if not (m.get("keywords") or {}).get("$seen"))
                    agg_folders[key]["totalEmails"] += len(vis_msgs)
            else:
                agg_folders[key]["unreadEmails"] += int(f.get("unreadEmails") or 0)
                agg_folders[key]["totalEmails"] += int(f.get("totalEmails") or 0)

        total_count += len(vis_msgs) if is_shared_ca else int(r["data"].get("total") or 0)
        for msg in vis_msgs:
            msg["_mailbox_email"] = mb["email"]
            msg["_domain"] = mb["domain"]
            merged_messages.append(msg)

    merged_messages.sort(key=lambda m: m.get("receivedAt") or "", reverse=True)
    if len(target_mbs) > 1:
        effective_total = len(merged_messages)
        merged_messages = merged_messages[position : position + limit]
        has_more = (position + len(merged_messages)) < effective_total
    else:
        has_more = (position + len(merged_messages)) < total_count

    folders_out = list(agg_folders.values())
    folders_out.sort(
        key=lambda f: (0, canonical_order.index(f["role"])) if f.get("role") in canonical_order else (1, (f.get("name") or "").lower())
    )

    return {
        "activeDomain": dom_scope or "all",
        "mailbox_email": target_mbs[0]["email"] if len(target_mbs) == 1 else "",
        "folder_owner_mailbox": primary_custom_owner,
        "mailbox_mode": not is_admin_scope,
        "role": role,
        "activeFolderRole": resolved_role,
        "activeMailboxId": single_active_folder_id or resolved_role,
        "mailboxes": folders_out,
        "total": total_count,
        "position": position,
        "limit": limit,
        "has_more": has_more,
        "messages": merged_messages,
        "domain_stats": domain_stats,
        "all_unread": all_unread,
        "all_total": all_total,
    }


async def _ensure_privileged_catchall_msg_allowed(
    mb: dict[str, Any], pwd: str, msg_id: str, msg: Optional[dict[str, Any]] = None
) -> dict[str, Any]:
    # ALWAYS peek with mark_seen=False before authorization so forbidden requests never mutate $seen
    detail = msg or await stalwart.get_message_detail(mb["email"], pwd, msg_id, mark_seen=False)
    if _is_direct_catchall_private_msg(detail, mb["email"]):
        raise HTTPException(status_code=403, detail="无权访问兜底主邮箱的私有直达邮件")
    _, mbs = await stalwart.get_mailboxes(mb["email"], pwd)
    allowed_ids = {f["id"] for f in mbs if (f.get("role") or "").lower() in ("inbox", "junk")}
    msg_mb_ids = set((detail.get("mailboxIds") or {}).keys())
    if not (msg_mb_ids & allowed_ids):
        raise HTTPException(status_code=403, detail="无权访问兜底主邮箱的非共享文件夹邮件（已发送/草稿/回收站/归档）")
    return detail


@app.get("/api/webmail/messages/{msg_id}")
async def webmail_detail(
    msg_id: str,
    mailbox_email: str = "",
    sess: dict = Depends(_require_session),
) -> dict[str, Any]:
    mb, is_shared_ca = _resolve_scoped_mailbox(sess, mailbox_email)
    pwd = db.decrypt_str(mb["password_enc"])
    try:
        # Always peek first; only mark $seen AFTER authorization passes
        msg = await stalwart.get_message_detail(mb["email"], pwd, msg_id, mark_seen=False)
        if is_shared_ca:
            await _ensure_privileged_catchall_msg_allowed(mb, pwd, msg_id, msg=msg)
        if not (msg.get("keywords") or {}).get("$seen"):
            try:
                await stalwart.update_message(mb["email"], pwd, msg_id, seen=True)
                msg.setdefault("keywords", {})["$seen"] = True
            except Exception:
                pass
        msg["_mailbox_email"] = mb["email"]
        msg["_domain"] = mb["domain"]
        return {"mailbox_email": mb["email"], "message": msg}
    except HTTPException:
        raise
    except StalwartError as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/webmail/messages/{msg_id}/raw")
async def webmail_raw_message(
    msg_id: str,
    mailbox_email: str = "",
    download: int = 0,
    sess: dict = Depends(_require_session),
) -> Any:
    mb, is_shared_ca = _resolve_scoped_mailbox(sess, mailbox_email)
    pwd = db.decrypt_str(mb["password_enc"])
    try:
        detail = await stalwart.get_message_detail(mb["email"], pwd, msg_id, mark_seen=False)
        if is_shared_ca:
            await _ensure_privileged_catchall_msg_allowed(mb, pwd, msg_id, msg=detail)
        blob_id = detail.get("blobId")
        if not blob_id:
            raise HTTPException(status_code=404, detail="未找到原始邮件报文")
        raw_bytes, _ = await stalwart.download_blob(
            mb["email"], pwd, str(blob_id), name="message.eml", content_type="message/rfc822"
        )
        if download:
            subj = (detail.get("subject") or msg_id).strip()[:80]
            fname = f"{subj}.eml"
            return Response(
                content=raw_bytes,
                media_type="message/rfc822",
                headers={
                    "Content-Disposition": build_content_disposition(fname),
                    "X-Content-Type-Options": "nosniff",
                },
            )
        max_preview = 512 * 1024
        truncated = len(raw_bytes) > max_preview
        text = raw_bytes[:max_preview].decode("utf-8", errors="replace")
        return {"ok": True, "size": len(raw_bytes), "truncated": truncated, "raw": text}
    except HTTPException:
        raise
    except StalwartError as e:
        raise HTTPException(status_code=500, detail=str(e))


class BatchItem(BaseModel):
    id: str
    mailbox_email: str = ""


class BatchActionReq(BaseModel):
    items: list[BatchItem] = []
    select_all: bool = False
    domain: str = ""
    mailbox_email: str = ""
    folder_role: str = ""
    folder_id: str = ""
    search: str = ""
    mail_filter: str = "all"
    seen: Optional[bool] = None
    flagged: Optional[bool] = None
    move_to_mailbox_id: Optional[str] = None
    move_to_role: Optional[str] = None
    destroy: bool = False


@app.post("/api/webmail/batch-action")
async def webmail_batch_action(req: BatchActionReq, sess: dict = Depends(_require_session)) -> dict[str, Any]:
    grouped: dict[str, tuple[dict[str, Any], bool, list[str]]] = {}

    if req.select_all:
        role = sess.get("role", "user")
        effective_role = (req.folder_role or "").strip().lower()
        if not effective_role and not req.folder_id:
            effective_role = "inbox"

        scope_targets: list[tuple[dict[str, Any], bool]] = []
        if role == "user":
            own_mb, _ = _resolve_scoped_mailbox(sess)
            scope_targets = [(own_mb, False)]
        elif role == "privileged":
            own_mb, catchall_mb = _get_privileged_scope(sess)
            scope_targets = [(own_mb, False)]
            if catchall_mb and effective_role in ("inbox", "junk") and not req.folder_id and not req.destroy:
                scope_targets.append((catchall_mb, True))
        else:
            all_mbs = _get_all_mailboxes()
            mb_filter = (req.mailbox_email or "").strip().lower()
            dom_scope = (req.domain or "").strip().lower()
            if mb_filter:
                matched = [m for m in all_mbs if m["email"].lower() == mb_filter]
                if not matched:
                    raise HTTPException(status_code=404, detail=f"指定的邮箱账号不存在: {mb_filter}")
                scope_targets = [(m, False) for m in matched]
            elif dom_scope and dom_scope != "all":
                scope_targets = [(m, False) for m in all_mbs if m["domain"].lower() == dom_scope]
            else:
                scope_targets = [(m, False) for m in all_mbs]

        use_folder_id = req.folder_id if len(scope_targets) == 1 else ""
        mf = (req.mail_filter or "all").strip().lower()
        for mb, is_shared_ca in scope_targets:
            pwd = db.decrypt_str(mb["password_enc"])
            if is_shared_ca:
                data = await stalwart.list_messages(
                    mb["email"],
                    pwd,
                    mailbox_id=None,
                    folder_role=effective_role,
                    search=req.search,
                    limit=500,
                    position=0,
                )
                vis = [m for m in (data.get("messages") or []) if not _is_direct_catchall_private_msg(m, mb["email"])]
                if mf == "unread":
                    vis = [m for m in vis if not (m.get("keywords") or {}).get("$seen")]
                elif mf == "starred":
                    vis = [m for m in vis if bool((m.get("keywords") or {}).get("$flagged"))]
                mids = [m["id"] for m in vis if m.get("id")]
            else:
                mids = await stalwart.query_all_message_ids(
                    mb["email"],
                    pwd,
                    mailbox_id=use_folder_id or None,
                    folder_role=effective_role if not use_folder_id else None,
                    search=req.search,
                    mail_filter=mf,
                )
            if mids:
                grouped[mb["email"].lower()] = (mb, is_shared_ca, mids)
    else:
        if not req.items:
            return {"ok": True, "count": 0}
        if len(req.items) > 2000:
            raise HTTPException(status_code=400, detail="单次批量勾选最多支持 2000 封邮件，更多请使用「全选全部」模式")
        for item in req.items:
            mid = (item.id or "").strip()
            if not mid:
                continue
            mb, is_shared_ca = _resolve_scoped_mailbox(sess, item.mailbox_email)
            key = mb["email"].lower()
            if key not in grouped:
                grouped[key] = (mb, is_shared_ca, [])
            grouped[key][2].append(mid)

    total_done = 0
    try:
        for _, (mb, is_shared_ca, mids) in grouped.items():
            pwd = db.decrypt_str(mb["password_enc"])
            if is_shared_ca:
                if req.destroy:
                    raise HTTPException(status_code=403, detail="特权用户无权永久销毁共享兜底箱中的邮件")
                for mid in mids:
                    await _ensure_privileged_catchall_msg_allowed(mb, pwd, mid)
            await stalwart.batch_update_messages(
                mb["email"],
                pwd,
                mids,
                seen=req.seen,
                flagged=req.flagged,
                move_to_mailbox_id=req.move_to_mailbox_id,
                move_to_role=req.move_to_role,
                destroy=req.destroy,
            )
            total_done += len(mids)
        return {"ok": True, "count": total_done}
    except HTTPException:
        raise
    except StalwartError as e:
        raise HTTPException(status_code=500, detail=str(e))


class FolderReq(BaseModel):
    name: str
    mailbox_email: str = ""


def _resolve_folder_owner_mailbox(sess: dict, mailbox_email: str = "") -> dict[str, Any]:
    role = sess.get("role", "user")
    if role in ("user", "privileged"):
        own = _get_mailbox((sess.get("mailbox_email") or "").strip().lower())
        if not own:
            raise HTTPException(status_code=401, detail="邮箱账号不存在，请重新登录")
        return own
    return _resolve_active_mailbox(mailbox_email)


@app.post("/api/webmail/folders")
async def webmail_create_folder(req: FolderReq, sess: dict = Depends(_require_session)) -> dict[str, Any]:
    name = (req.name or "").strip()
    if not name or len(name) > 64:
        raise HTTPException(status_code=400, detail="文件夹名称长度需在 1～64 个字符之间")
    mb = _resolve_folder_owner_mailbox(sess, req.mailbox_email)
    pwd = db.decrypt_str(mb["password_enc"])
    try:
        res = await stalwart.create_folder(mb["email"], pwd, name)
        return {"ok": True, "folder": {**res, "custom": True, "mailbox_email": mb["email"]}}
    except StalwartError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.put("/api/webmail/folders/{folder_id}")
async def webmail_rename_folder(folder_id: str, req: FolderReq, sess: dict = Depends(_require_session)) -> dict[str, Any]:
    name = (req.name or "").strip()
    if not name or len(name) > 64:
        raise HTTPException(status_code=400, detail="文件夹名称长度需在 1～64 个字符之间")
    mb = _resolve_folder_owner_mailbox(sess, req.mailbox_email)
    pwd = db.decrypt_str(mb["password_enc"])
    try:
        res = await stalwart.rename_folder(mb["email"], pwd, folder_id, name)
        return {"ok": True, "folder": res}
    except StalwartError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.delete("/api/webmail/folders/{folder_id}")
async def webmail_delete_folder(
    folder_id: str, mailbox_email: str = "", sess: dict = Depends(_require_session)
) -> dict[str, Any]:
    mb = _resolve_folder_owner_mailbox(sess, mailbox_email)
    pwd = db.decrypt_str(mb["password_enc"])
    try:
        res = await stalwart.delete_folder(mb["email"], pwd, folder_id)
        return {"ok": True, "result": res}
    except StalwartError as e:
        raise HTTPException(status_code=400, detail=str(e))


class SignatureReq(BaseModel):
    signature: str = ""


@app.get("/api/webmail/signature")
async def webmail_get_signature(sess: dict = Depends(_require_session)) -> dict[str, Any]:
    mb_email = (sess.get("mailbox_email") or "").strip().lower()
    if mb_email:
        mb = _get_mailbox(mb_email)
        return {"signature": (mb.get("signature") or "") if mb else ""}
    return {"signature": str(db.get_setting("panel_admin_signature", "") or "")}


@app.put("/api/webmail/signature")
async def webmail_set_signature(req: SignatureReq, sess: dict = Depends(_require_session)) -> dict[str, Any]:
    sig = (req.signature or "").replace("\r\n", "\n")[:4000]
    mb_email = (sess.get("mailbox_email") or "").strip().lower()
    if mb_email:
        conn = db.get_conn()
        conn.execute("UPDATE mailboxes SET signature = ? WHERE LOWER(email) = ?", (sig, mb_email))
        conn.commit()
        conn.close()
    else:
        db.set_setting("panel_admin_signature", sig)
    return {"ok": True, "signature": sig}


class MsgActionReq(BaseModel):
    mailbox_email: str = ""
    seen: Optional[bool] = None
    flagged: Optional[bool] = None
    move_to_mailbox_id: Optional[str] = None
    move_to_role: Optional[str] = None
    destroy: bool = False


@app.post("/api/webmail/messages/{msg_id}/action")
async def webmail_action(msg_id: str, req: MsgActionReq, sess: dict = Depends(_require_session)) -> dict[str, Any]:
    mb, is_shared_ca = _resolve_scoped_mailbox(sess, req.mailbox_email)
    pwd = db.decrypt_str(mb["password_enc"])
    try:
        if is_shared_ca:
            if req.destroy:
                raise HTTPException(status_code=403, detail="特权用户无权永久销毁共享兜底箱中的邮件")
            await _ensure_privileged_catchall_msg_allowed(mb, pwd, msg_id)
        res = await stalwart.update_message(
            mb["email"],
            pwd,
            msg_id,
            seen=req.seen,
            flagged=req.flagged,
            move_to_mailbox_id=req.move_to_mailbox_id,
            move_to_role=req.move_to_role,
            destroy=req.destroy,
        )
        return {"ok": True, "result": res}
    except HTTPException:
        raise
    except StalwartError as e:
        raise HTTPException(status_code=500, detail=str(e))


class EmptyFolderReq(BaseModel):
    mailbox_email: str = ""
    domain: str = ""
    folder_id: str = ""
    folder_role: str = ""


@app.post("/api/webmail/empty-folder")
async def webmail_empty_folder(req: EmptyFolderReq, sess: dict = Depends(_require_session)) -> dict[str, Any]:
    target_role = (req.folder_role or "").strip().lower()
    if target_role not in ("trash", "junk"):
        raise HTTPException(status_code=400, detail="一键清空仅支持回收站 (trash) 或垃圾邮件 (junk)")
    role = sess.get("role", "user")
    if role in ("user", "privileged"):
        own, _ = _resolve_scoped_mailbox(sess)
        targets = [own]
    else:
        all_mbs = _get_all_mailboxes()
        if req.mailbox_email:
            targets = [_resolve_active_mailbox(req.mailbox_email)]
        elif req.domain and req.domain.lower() != "all":
            targets = [m for m in all_mbs if m["domain"].lower() == req.domain.lower()]
        else:
            targets = all_mbs

    deleted_total = 0
    try:
        for mb in targets:
            pwd = db.decrypt_str(mb["password_enc"])
            ids = await stalwart.query_all_message_ids(
                mb["email"],
                pwd,
                mailbox_id=None,
                folder_role=target_role,
                max_ids=5000,
            )
            if ids:
                await stalwart.batch_update_messages(mb["email"], pwd, ids, destroy=True)
                deleted_total += len(ids)
        return {"ok": True, "deleted": deleted_total}
    except StalwartError as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/webmail/blob/{blob_id}")
async def webmail_blob(
    blob_id: str,
    mailbox_email: str = "",
    msg_id: str = "",
    name: str = "attachment",
    type: str = "application/octet-stream",
    sess: dict = Depends(_require_session),
) -> Response:
    safe_blob = validate_blob_id(blob_id)
    safe_name = sanitize_download_filename(name)
    mb, is_shared_ca = _resolve_scoped_mailbox(sess, mailbox_email)
    pwd = db.decrypt_str(mb["password_enc"])
    try:
        if is_shared_ca:
            if not msg_id.strip():
                raise HTTPException(status_code=403, detail="特权用户下载泛子域附件需提供所属邮件 ID")
            detail = await _ensure_privileged_catchall_msg_allowed(mb, pwd, msg_id.strip())
            allowed_blobs: set[str] = set()
            for part_list_key in ("attachments", "textBody", "htmlBody"):
                for p in (detail.get(part_list_key) or []):
                    if isinstance(p, dict) and p.get("blobId"):
                        allowed_blobs.add(str(p["blobId"]))
            if safe_blob not in allowed_blobs:
                raise HTTPException(status_code=403, detail="该附件不属于当前邮件，拒绝访问")

        content, ctype = await stalwart.download_blob(mb["email"], pwd, safe_blob, name=safe_name, content_type=type)
        safe_mime = safe_attachment_media_type(ctype or type)
        return Response(
            content=content,
            media_type=safe_mime,
            headers={
                "Content-Disposition": build_content_disposition(safe_name),
                "X-Content-Type-Options": "nosniff",
            },
        )
    except HTTPException:
        raise
    except StalwartError as e:
        if "超过下载上限" in str(e):
            raise HTTPException(status_code=413, detail=str(e))
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/webmail/recent-senders")
async def webmail_recent_senders(sess: dict = Depends(_require_session)) -> dict[str, Any]:
    role = sess.get("role", "user")
    if role == "user":
        return {"senders": [(sess.get("mailbox_email") or "").strip().lower()]}
    conn = db.get_conn()
    rows = conn.execute("SELECT address FROM recent_senders ORDER BY used_at DESC LIMIT 50").fetchall()
    conn.close()
    if role == "privileged":
        own = _get_mailbox((sess.get("mailbox_email") or "").strip().lower())
        if not own:
            return {"senders": []}
        own_dom = own["domain"].lower()
        scoped = [
            r["address"]
            for r in rows
            if "@" in r["address"]
            and (
                r["address"].lower().split("@", 1)[1] == own_dom
                or r["address"].lower().split("@", 1)[1].endswith("." + own_dom)
            )
        ]
        if own["email"] not in scoped:
            scoped.insert(0, own["email"])
        return {"senders": scoped[:30]}
    return {"senders": [r["address"] for r in rows[:30]]}


async def _collect_kept_draft_attachments(
    sess: dict, draft_id: str, draft_mailbox_email: str, keep_blob_ids_csv: str
) -> list[tuple[str, bytes, str]]:
    want = {b.strip() for b in (keep_blob_ids_csv or "").split(",") if b.strip()}
    if not draft_id.strip() or not want:
        return []
    mb, is_shared_ca = _resolve_scoped_mailbox(sess, draft_mailbox_email)
    if is_shared_ca:
        raise HTTPException(status_code=403, detail="无权访问兜底主邮箱的草稿附件")
    pwd = db.decrypt_str(mb["password_enc"])
    detail = await stalwart.get_message_detail(mb["email"], pwd, draft_id.strip(), mark_seen=False)
    out: list[tuple[str, bytes, str]] = []
    for att in (detail.get("attachments") or []):
        if not isinstance(att, dict):
            continue
        bid = str(att.get("blobId") or "")
        if bid and bid in want:
            fname = att.get("name") or "attachment"
            ftype = att.get("type") or "application/octet-stream"
            raw, ctype = await stalwart.download_blob(mb["email"], pwd, bid, name=fname, content_type=ftype)
            out.append((fname, raw, ctype or ftype))
    return out


def _resolve_compose_sender(
    sess: dict, from_addr: str, mailbox_email: str = "", allow_empty_from: bool = False
) -> tuple[dict[str, Any], str, str]:
    role = sess.get("role", "user")
    _, pure_from = email.utils.parseaddr(from_addr or "")
    pure_lower = (pure_from or "").strip().lower()
    if role == "user":
        mb, _ = _resolve_scoped_mailbox(sess)
        if pure_lower and pure_lower != mb["email"].lower():
            raise HTTPException(status_code=403, detail=f"普通用户仅允许使用自己的地址 {mb['email']} 发信")
        return mb, mb["email"], mb["email"].lower()
    if role == "privileged":
        mb, _ = _resolve_scoped_mailbox(sess)
        if not pure_lower:
            if allow_empty_from:
                return mb, mb["email"], mb["email"].lower()
            raise HTTPException(status_code=400, detail="发件人地址格式无效")
        if "@" not in pure_lower:
            raise HTTPException(status_code=400, detail="发件人地址格式无效")
        sender_dom = pure_lower.split("@", 1)[1]
        own_dom = mb["domain"].lower()
        if not (sender_dom == own_dom or sender_dom.endswith("." + own_dom)):
            raise HTTPException(status_code=403, detail=f"特权用户仅允许使用所在域名 {own_dom} 或其任意子域名的地址发信")
        exact = _get_mailbox(pure_lower)
        if exact and exact["email"].lower() != mb["email"].lower():
            raise HTTPException(status_code=403, detail="不能冒用其他已存在独立邮箱的地址发信")
        return mb, from_addr.strip(), pure_lower
    if not pure_lower and allow_empty_from:
        mb = _resolve_active_mailbox(mailbox_email)
        return mb, mb["email"], mb["email"].lower()
    mb = _find_auth_mailbox_for_from(from_addr, preferred_mailbox=mailbox_email)
    return mb, from_addr.strip(), pure_lower


@app.post("/api/webmail/drafts")
async def webmail_save_draft(
    from_addr: str = Form(""),
    to: str = Form(""),
    subject: str = Form(""),
    body_text: str = Form(""),
    body_html: str = Form(""),
    cc: str = Form(""),
    bcc: str = Form(""),
    in_reply_to: str = Form(""),
    references: str = Form(""),
    mailbox_email: str = Form(""),
    draft_id: str = Form(""),
    draft_mailbox_email: str = Form(""),
    keep_blob_ids: str = Form(""),
    files: list[UploadFile] = File(default=[]),
    sess: dict = Depends(_require_session),
) -> dict[str, Any]:
    mb, effective_from, _ = _resolve_compose_sender(sess, from_addr, mailbox_email=draft_mailbox_email or mailbox_email, allow_empty_from=True)
    pwd = db.decrypt_str(mb["password_enc"])
    to_list = [x.strip() for x in re.split(r"[,;\n]+", to or "") if x.strip()]
    cc_list = [x.strip() for x in re.split(r"[,;\n]+", cc or "") if x.strip()]
    bcc_list = [x.strip() for x in re.split(r"[,;\n]+", bcc or "") if x.strip()]

    atts = await _collect_kept_draft_attachments(sess, draft_id, draft_mailbox_email or mb["email"], keep_blob_ids)
    total_att_bytes = sum(len(x[1]) for x in atts)
    for f in files or []:
        if f.filename:
            if len(atts) >= MAX_ATTACHMENTS_COUNT:
                raise HTTPException(status_code=413, detail=f"单封邮件最多允许携带 {MAX_ATTACHMENTS_COUNT} 个附件")
            data = await read_upload_limited(f, MAX_ATTACHMENT_BYTES, MAX_TOTAL_ATTACHMENTS_BYTES - total_att_bytes)
            total_att_bytes += len(data)
            atts.append((sanitize_download_filename(f.filename), data, f.content_type or "application/octet-stream"))

    replace_id = ""
    if draft_id.strip():
        old_mb, old_shared = _resolve_scoped_mailbox(sess, draft_mailbox_email or mb["email"])
        if not old_shared and old_mb["email"].lower() == mb["email"].lower():
            replace_id = draft_id.strip()

    try:
        res = await stalwart.save_draft(
            auth_user=mb["email"],
            auth_password=pwd,
            from_addr=effective_from,
            to_addrs=to_list,
            subject=subject,
            body_text=body_text,
            body_html=body_html,
            cc_addrs=cc_list,
            bcc_addrs=bcc_list,
            in_reply_to=in_reply_to.strip(),
            references=references.strip(),
            attachments=atts,
            replace_draft_id=replace_id,
        )
        # If the draft moved across mailboxes (admin changed From domain), delete old draft in old mailbox
        if draft_id.strip() and not replace_id:
            try:
                old_mb, old_shared = _resolve_scoped_mailbox(sess, draft_mailbox_email)
                if not old_shared:
                    await stalwart.update_message(old_mb["email"], db.decrypt_str(old_mb["password_enc"]), draft_id.strip(), destroy=True)
            except Exception:
                pass
        return res
    except StalwartError as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/webmail/send")
async def webmail_send(
    from_addr: str = Form(...),
    to: str = Form(...),
    subject: str = Form(""),
    body_text: str = Form(""),
    body_html: str = Form(""),
    cc: str = Form(""),
    bcc: str = Form(""),
    in_reply_to: str = Form(""),
    references: str = Form(""),
    mailbox_email: str = Form(""),
    draft_id: str = Form(""),
    draft_mailbox_email: str = Form(""),
    keep_blob_ids: str = Form(""),
    files: list[UploadFile] = File(default=[]),
    sess: dict = Depends(_require_session),
) -> dict[str, Any]:
    role = sess.get("role", "user")
    mb, effective_from, pure_from = _resolve_compose_sender(sess, from_addr, mailbox_email=mailbox_email, allow_empty_from=False)

    pwd = db.decrypt_str(mb["password_enc"])
    to_list = [x.strip() for x in re.split(r"[,;\n]+", to) if x.strip()]
    cc_list = [x.strip() for x in re.split(r"[,;\n]+", cc) if x.strip()]
    bcc_list = [x.strip() for x in re.split(r"[,;\n]+", bcc) if x.strip()]

    atts = await _collect_kept_draft_attachments(sess, draft_id, draft_mailbox_email or mb["email"], keep_blob_ids)
    total_att_bytes = sum(len(x[1]) for x in atts)
    for f in files or []:
        if f.filename:
            if len(atts) >= MAX_ATTACHMENTS_COUNT:
                raise HTTPException(status_code=413, detail=f"单封邮件最多允许携带 {MAX_ATTACHMENTS_COUNT} 个附件")
            data = await read_upload_limited(f, MAX_ATTACHMENT_BYTES, MAX_TOTAL_ATTACHMENTS_BYTES - total_att_bytes)
            total_att_bytes += len(data)
            atts.append((sanitize_download_filename(f.filename), data, f.content_type or "application/octet-stream"))

    try:
        res = await stalwart.send_mail_smtp_and_archive(
            auth_user=mb["email"],
            auth_password=pwd,
            from_addr=effective_from,
            to_addrs=to_list,
            subject=subject,
            body_text=body_text,
            body_html=body_html,
            cc_addrs=cc_list,
            bcc_addrs=bcc_list,
            in_reply_to=in_reply_to.strip(),
            references=references.strip(),
            attachments=atts,
        )
        if role != "user":
            db.record_recent_sender(pure_from)
        # Auto-delete draft after successful send
        if draft_id.strip():
            try:
                d_mb, d_shared = _resolve_scoped_mailbox(sess, draft_mailbox_email or mb["email"])
                if not d_shared:
                    await stalwart.update_message(d_mb["email"], db.decrypt_str(d_mb["password_enc"]), draft_id.strip(), destroy=True)
                    res["deleted_draft_id"] = draft_id.strip()
            except Exception:
                pass
        return res
    except StalwartError as e:
        raise HTTPException(status_code=500, detail=str(e))


# ---------------- External API Tokens & Automation API (/api/v1) ----------------

class CreateTokenReq(BaseModel):
    name: str = "default"


@app.get("/api/tokens")
async def list_tokens(sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    conn = db.get_conn()
    rows = conn.execute("SELECT id, name, prefix, created_at FROM api_tokens ORDER BY created_at DESC").fetchall()
    conn.close()
    return {"tokens": [dict(r) for r in rows]}


@app.post("/api/tokens")
async def create_token(req: CreateTokenReq, sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    raw = "wm_" + secrets.token_urlsafe(32)
    tid = secrets.token_hex(8)
    thash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    conn = db.get_conn()
    conn.execute(
        "INSERT INTO api_tokens (id, name, token_hash, prefix, created_at) VALUES (?, ?, ?, ?, ?)",
        (tid, req.name.strip() or "default", thash, raw[:10] + "...", int(time.time())),
    )
    conn.commit()
    conn.close()
    return {"ok": True, "id": tid, "name": req.name, "token": raw}


@app.delete("/api/tokens/{tid}")
async def delete_token(tid: str, sess: dict = Depends(_require_super_admin)) -> dict[str, Any]:
    conn = db.get_conn()
    conn.execute("DELETE FROM api_tokens WHERE id = ?", (tid,))
    conn.commit()
    conn.close()
    return {"ok": True}

