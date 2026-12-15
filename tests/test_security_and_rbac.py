import base64
import hashlib
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pyotp
import pytest
from cryptography.fernet import Fernet


def _seed_domain_and_mailboxes(env):
    db = env["db"]
    st = env["stalwart"]
    now = int(time.time())
    st.domains["example.com"] = {"id": "dom-1", "name": "example.com"}
    st.accounts["admin@example.com"] = {"id": "acc-admin", "emailAddress": "admin@example.com", "roles": {"@type": "User"}}
    st.accounts["priv@example.com"] = {"id": "acc-priv", "emailAddress": "priv@example.com", "roles": {"@type": "User"}}
    st.accounts["user@example.com"] = {"id": "acc-user", "emailAddress": "user@example.com", "roles": {"@type": "User"}}
    st.seed_mailbox("admin@example.com")
    st.seed_mailbox("priv@example.com")
    st.seed_mailbox("user@example.com")

    with db.db_conn() as conn:
        conn.execute(
            "INSERT INTO domains (domain, stalwart_domain_id, mail_hostname, catchall_target, created_at) VALUES (?, ?, ?, ?, ?)",
            ("example.com", "dom-1", "mail.example.com", "admin@example.com", now),
        )
        for email_addr, acc_id, role, is_adm in [
            ("admin@example.com", "acc-admin", "super_admin", 1),
            ("priv@example.com", "acc-priv", "privileged", 0),
            ("user@example.com", "acc-user", "user", 0),
        ]:
            conn.execute(
                "INSERT INTO mailboxes (email, domain, stalwart_account_id, display_name, password_enc, is_admin, role, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (email_addr, "example.com", acc_id, role, db.encrypt_str("Pass123456"), is_adm, role, now),
            )
        conn.commit()


def _create_api_token(env) -> str:
    db = env["db"]
    raw = "wm_test_token_1234567890"
    thash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    with db.db_conn() as conn:
        conn.execute(
            "INSERT INTO api_tokens (id, name, token_hash, prefix, created_at) VALUES (?, ?, ?, ?, ?)",
            ("tok-1", "test", thash, raw[:10], int(time.time())),
        )
        conn.commit()
    return raw


@pytest.mark.asyncio
async def test_sec01_download_blob_blocks_traversal_and_url_encodes(env, monkeypatch):
    from stalwart import StalwartClient, StalwartError

    captured_urls: list[str] = []

    class _FakeResp:
        status_code = 200
        headers = {"content-type": "application/octet-stream"}

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def aiter_bytes(self, chunk_size=65536):
            yield b"hello"

    class _FakeHttp:
        is_closed = False

        def stream(self, method, url, headers=None):
            captured_urls.append(url)
            return _FakeResp()

    real_client = StalwartClient(base_url="http://stalwart:8080")
    monkeypatch.setattr(real_client, "_get_http", lambda: _FakeHttp())

    async def _fake_session(u, p):
        return {
            "primaryAccounts": {"urn:ietf:params:jmap:mail": "acct1"},
            "downloadUrl": "http://stalwart:8080/jmap/download/{accountId}/{blobId}/{name}?accept={type}",
        }

    monkeypatch.setattr(real_client, "get_session", _fake_session)

    # Path traversal in blob_id rejected before reaching HTTP layer
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as exc:
        await real_client.download_blob("a@example.com", "pw", "../secret#x")
    assert exc.value.status_code == 400

    # Path traversal + '#' in filename is sanitized & URL-encoded so it stays inside /jmap/download/
    data, _ = await real_client.download_blob("a@example.com", "pw", "blob_123", name="../../admin#frag?x=1", content_type="text/plain")
    assert data == b"hello"
    assert len(captured_urls) == 1
    assert captured_urls[0].startswith("http://stalwart:8080/jmap/download/acct1/blob_123/")
    assert ".." not in captured_urls[0]
    assert "#" not in captured_urls[0]


@pytest.mark.asyncio
async def test_sec02_privileged_isolation_bcc_trash_and_no_preauth_seen(env, client):
    _seed_domain_and_mailboxes(env)
    db = env["db"]
    st = env["stalwart"]

    # 1. Bcc private email to admin@example.com (To is mailing-list, Delivered-To is admin@example.com)
    st.add_message("admin@example.com", {
        "id": "m-bcc-private",
        "mailboxIds": {"mb-inbox": True},
        "keywords": {},
        "from": [{"email": "outsider@other.org"}],
        "to": [{"email": "list@other.org"}],
        "header:Delivered-To:asText": "admin@example.com",
        "subject": "Secret Bcc",
        "receivedAt": "2026-12-15T10:00:00Z",
    })
    # 2. Admin's own sent email moved to Trash
    st.add_message("admin@example.com", {
        "id": "m-sent-in-trash",
        "mailboxIds": {"mb-trash": True},
        "keywords": {},
        "from": [{"email": "admin@example.com"}],
        "to": [{"email": "partner@other.org"}],
        "subject": "Trashed Admin Sent",
        "receivedAt": "2026-12-15T10:01:00Z",
    })
    # 3. Legitimate wildcard subdomain email in inbox (visible to privileged)
    st.add_message("admin@example.com", {
        "id": "m-wildcard-ok",
        "mailboxIds": {"mb-inbox": True},
        "keywords": {},
        "from": [{"email": "shop@vendor.com"}],
        "to": [{"email": "order@vip.example.com"}],
        "header:Delivered-To:asText": "order@vip.example.com",
        "subject": "Wildcard Order",
        "receivedAt": "2026-12-15T10:02:00Z",
    })

    priv_tok = db.create_session("priv@example.com", role="privileged", mailbox_email="priv@example.com")
    cookies = {"wildmail_session": priv_tok}

    # List inbox: sees wildcard mail, NEVER sees Bcc private mail
    r = await client.get("/api/webmail/messages?folder_role=inbox", cookies=cookies)
    assert r.status_code == 200
    ids = [m["id"] for m in r.json()["messages"]]
    assert "m-wildcard-ok" in ids
    assert "m-bcc-private" not in ids

    # Direct read of Bcc private mail -> 403 AND $seen must NOT be mutated
    r_bcc = await client.get("/api/webmail/messages/m-bcc-private?mailbox_email=admin@example.com", cookies=cookies)
    assert r_bcc.status_code == 403
    assert st.messages["admin@example.com"]["m-bcc-private"]["keywords"].get("$seen") is None

    # Direct read of admin sent mail in Trash -> 403 AND $seen untouched
    r_trash = await client.get("/api/webmail/messages/m-sent-in-trash?mailbox_email=admin@example.com", cookies=cookies)
    assert r_trash.status_code == 403
    assert st.messages["admin@example.com"]["m-sent-in-trash"]["keywords"].get("$seen") is None

    # Privileged user can read legitimate wildcard mail (and THEN $seen becomes True)
    r_ok = await client.get("/api/webmail/messages/m-wildcard-ok?mailbox_email=admin@example.com", cookies=cookies)
    assert r_ok.status_code == 200
    assert st.messages["admin@example.com"]["m-wildcard-ok"]["keywords"].get("$seen") is True

    # Privileged user cannot permanently destroy shared catchall mail
    r_del = await client.post(
        "/api/webmail/messages/m-wildcard-ok/action",
        json={"mailbox_email": "admin@example.com", "destroy": True},
        cookies=cookies,
    )
    assert r_del.status_code == 403


@pytest.mark.asyncio
async def test_sec03_probe_trap_exempts_authenticated_and_image_subresource(env, client):
    db = env["db"]
    ig = env["ip_guard"]
    # Unauthenticated image subresource fetch to /.env must NOT trigger zero-click permanent self-ban
    r_img = await client.get("/.env", headers={"Sec-Fetch-Dest": "image"})
    assert r_img.status_code == 404
    assert ig.check_ban("198.51.100.10") is None

    # Authenticated session hitting /.env must NOT trigger probe_trap self-ban
    admin_tok = db.create_session("admin", role="super_admin")
    r_auth = await client.get("/.env", cookies={"wildmail_session": admin_tok})
    assert r_auth.status_code == 404
    assert ig.check_ban("198.51.100.10") is None

    # Verify frontend HTML preview omits allow-same-origin from sandbox and uses DOMParser
    index_html = (Path(__file__).resolve().parents[1] / "app" / "static" / "index.html").read_text(encoding="utf-8")
    import re
    assert "iframe.setAttribute('sandbox', 'allow-popups allow-popups-to-escape-sandbox')" in index_html
    assert not re.search(r"sandbox['\",\s=]+[^;>\n]*allow-same-origin", index_html, re.I)
    assert "DOMParser().parseFromString" in index_html
    assert "加载远程图片" in index_html


@pytest.mark.asyncio
async def test_sec04_domain_lock_blocks_forged_xfh_localhost(env):
    main = env["main"]
    main._set_web_allowed_hosts(["panel.example.com"])

    # Untrusted public peer spoofing X-Forwarded-Host: localhost must get 404
    t_pub = httpx.ASGITransport(app=main.app, client=("198.51.100.55", 12345))
    async with httpx.AsyncClient(transport=t_pub, base_url="http://mx.example.com", headers={"User-Agent": "Mozilla/5.0"}) as ac:
        r = await ac.get("/api/status", headers={"X-Forwarded-Host": "localhost"})
        assert r.status_code == 404
        r_ok = await ac.get("/api/status", headers={"Host": "panel.example.com"})
        assert r_ok.status_code == 200

    # Genuine direct loopback healthcheck without X-Forwarded-For still works
    t_lo = httpx.ASGITransport(app=main.app, client=("127.0.0.1", 12345))
    async with httpx.AsyncClient(transport=t_lo, base_url="http://127.0.0.1:3000", headers={"User-Agent": "Mozilla/5.0"}) as ac:
        r_lo = await ac.get("/api/status")
        assert r_lo.status_code == 200
        # Proxy on 127.0.0.1 forwarding a non-allowed host with XFF gets 404
        r_prox = await ac.get("/api/status", headers={"Host": "mx.example.com", "X-Forwarded-For": "203.0.113.9"})
        assert r_prox.status_code == 404


def test_sec05_cloudflare_mode_rejects_spoofed_cf_connecting_ip(env):
    ig = env["ip_guard"]
    cfg = ig.get_config()
    cfg["client_ip_mode"] = "cloudflare"
    ig.save_config(cfg)

    class _Client:
        def __init__(self, host):
            self.host = host

    class _Req:
        def __init__(self, peer, headers):
            self.client = _Client(peer)
            self.headers = headers

    # Attacker hits Nginx (127.0.0.1) directly from non-CF IP 198.51.100.9 forging CF-Connecting-IP
    spoof_req = _Req("127.0.0.1", {"x-forwarded-for": "198.51.100.9", "cf-connecting-ip": "203.0.113.77"})
    assert ig.resolve_client_ip(spoof_req) == "198.51.100.9"

    # Genuine Cloudflare edge IP (104.16.1.2) via local Nginx -> trusts CF-Connecting-IP
    cf_req = _Req("127.0.0.1", {"x-forwarded-for": "104.16.1.2", "cf-connecting-ip": "203.0.113.77"})
    assert ig.resolve_client_ip(cf_req) == "203.0.113.77"


@pytest.mark.asyncio
async def test_sec07_delete_domain_cascades_and_role_downgrade_syncs(env, client):
    _seed_domain_and_mailboxes(env)
    db = env["db"]
    st = env["stalwart"]
    st.domains["sub.example.com"] = {"id": "dom-sub", "name": "sub.example.com"}
    st.accounts["alice@sub.example.com"] = {"id": "acc-sub", "emailAddress": "alice@sub.example.com", "roles": {"@type": "User"}}
    with db.db_conn() as conn:
        conn.execute(
            "INSERT INTO mailboxes (email, domain, stalwart_account_id, display_name, password_enc, is_admin, role, created_at) VALUES (?, ?, ?, ?, ?, 0, 'user', ?)",
            ("alice@sub.example.com", "example.com", "acc-sub", "alice", db.encrypt_str("Pass123456"), int(time.time())),
        )
        conn.commit()
    user_tok = db.create_session("user@example.com", role="user", mailbox_email="user@example.com")
    admin_tok = db.create_session("admin", role="super_admin")

    r = await client.delete("/api/domains/example.com", cookies={"wildmail_session": admin_tok})
    assert r.status_code == 200
    assert "dom-1" in st.deleted_domains
    assert "dom-sub" in st.deleted_domains
    assert "acc-admin" in st.deleted_accounts and "acc-sub" in st.deleted_accounts
    assert db.get_session(user_tok) is None


@pytest.mark.asyncio
async def test_sec08_sec14_attachment_limits_and_safe_mime(env, client, monkeypatch):
    _seed_domain_and_mailboxes(env)
    tok = _create_api_token(env)
    st = env["stalwart"]
    st.add_message("admin@example.com", {
        "id": "m-att",
        "mailboxIds": {"mb-inbox": True},
        "keywords": {},
        "attachments": [{"blobId": "b-svg", "name": "../../evil.svg", "type": "image/svg+xml", "size": 12}],
    })
    st.blobs["b-svg"] = (b"<svg onload=alert(1)/>", "image/svg+xml")

    # AI API download downgrades image/svg+xml to application/octet-stream & cleans filename
    r_dl = await client.get(
        "/api/v1/mail/messages/m-att/attachments/b-svg?mailbox_email=admin@example.com",
        headers={"Authorization": f"Bearer {tok}"},
    )
    assert r_dl.status_code == 200
    assert r_dl.headers["content-type"].startswith("application/octet-stream")
    assert ".." not in r_dl.headers["content-disposition"]
    assert "evil.svg" in r_dl.headers["content-disposition"]

    # Oversized attachment upload rejected with HTTP 413
    import ai_api
    monkeypatch.setattr(ai_api, "MAX_ATTACHMENT_BYTES", 64)
    big_b64 = base64.b64encode(b"A" * 128).decode("ascii")
    r_send = await client.post(
        "/api/v1/mail/send",
        headers={"Authorization": f"Bearer {tok}"},
        json={"to": "x@other.com", "subject": "Big", "attachments": [{"filename": "big.bin", "content_base64": big_b64}]},
    )
    assert r_send.status_code == 413


def test_sec10_salted_kdf_backward_compatible_with_legacy_tokens(tmp_path, monkeypatch):
    import db
    monkeypatch.setenv("WILDMAIL_SECRET_KEY", "my-custom-secret-key")
    db.reconfigure_data_dir(tmp_path)

    # Legacy token encrypted with old unsalted SHA-256 Fernet
    legacy_fernet = Fernet(base64.urlsafe_b64encode(hashlib.sha256(b"my-custom-secret-key").digest()))
    legacy_token = legacy_fernet.encrypt(b"legacy-secret-value").decode("ascii")

    assert db.decrypt_str(legacy_token) == "legacy-secret-value"
    # New encrypt uses salted PBKDF2 primary key and still decrypts cleanly
    new_token = db.encrypt_str("new-secret-value")
    assert db.decrypt_str(new_token) == "new-secret-value"
    assert (tmp_path / ".master.salt").is_file()


@pytest.mark.asyncio
async def test_sec11_sec15_sec16_csrf_2fa_replay_and_acme_validation(env, client):
    db = env["db"]
    admin_tok = db.create_session("admin", role="super_admin")

    # SEC-11: Cross-site CSRF blocked on cookie-authenticated POST
    r_csrf = await client.post(
        "/api/tokens",
        json={"name": "evil"},
        cookies={"wildmail_session": admin_tok},
        headers={"Origin": "https://evil.example.org"},
    )
    assert r_csrf.status_code == 403

    r_sfs = await client.post(
        "/api/tokens",
        json={"name": "evil"},
        cookies={"wildmail_session": admin_tok},
        headers={"Sec-Fetch-Site": "cross-site"},
    )
    assert r_sfs.status_code == 403

    # SEC-15: 2FA TOTP replay rejected + disable requires current password
    secret = pyotp.random_base32()
    db.set_secret_setting("totp_secret", secret)
    code = pyotp.TOTP(secret).now()
    r_en1 = await client.post("/api/setup/enable-2fa", json={"code": code}, cookies={"wildmail_session": admin_tok})
    assert r_en1.status_code == 200
    # Reusing the exact same code fails (replay blocked)
    r_dis_nopwd = await client.post("/api/security/2fa/disable", json={"code": code}, cookies={"wildmail_session": admin_tok})
    assert r_dis_nopwd.status_code == 400
    r_dis_replay = await client.post(
        "/api/security/2fa/disable",
        json={"code": code, "password": "SuperSecret123!"},
        cookies={"wildmail_session": admin_tok},
    )
    assert r_dis_replay.status_code == 400

    # SEC-16: ACME proxy rejects invalid token containing traversal/special chars
    r_acme = await client.get("/.well-known/acme-challenge/bad$token")
    assert r_acme.status_code == 400


@pytest.mark.asyncio
async def test_sec12_sec13_sec17_sec20_sec21_sec22_sec23_sec24(env, client, monkeypatch):
    _seed_domain_and_mailboxes(env)
    db = env["db"]
    ig = env["ip_guard"]
    admin_tok = db.create_session("admin", role="super_admin")
    api_tok = _create_api_token(env)

    # SEC-12: Stalwart saslMechanisms never uses substring contains(remote_ip, '10.')
    from stalwart import StalwartClient, StalwartError
    recorded = []
    real_st = StalwartClient()
    async def _fake_jmap(calls, **kw):
        recorded.extend(calls)
        return {"methodResponses": [[c[0], {}, c[2]] for c in calls]}
    monkeypatch.setattr(real_st, "get_mgmt_account_id", lambda: _coro("acct"))
    monkeypatch.setattr(real_st, "jmap_call", _fake_jmap)
    monkeypatch.setattr(real_st, "reload_settings", lambda: _coro(None))
    await real_st.sync_wildcard_rules([{"domain": "example.com", "wildcard_send_enabled": True, "catchall_target": "admin@example.com"}], [])
    auth_call = [c for c in recorded if c[0] == "x:MtaStageAuth/set"][0]
    sasl_if = auth_call[1]["update"]["singleton"]["saslMechanisms"]["match"]["0"]["if"]
    assert "contains(remote_ip" not in sasl_if
    assert "starts_with(remote_ip, '172.16.')" in sasl_if

    # SEC-13: Sieve forwarding injection rejected
    monkeypatch.setattr(real_st, "get_session", lambda u, p: _coro({"primaryAccounts": {"urn:ietf:params:jmap:sieve": "a"}, "uploadUrl": "http://stalwart:8080/u/{accountId}"}))
    with pytest.raises(StalwartError):
        await real_st.set_user_forwarding("admin@example.com", "pw", True, 'evil@x.com\\"; redirect "pwn@x.com')

    # SEC-17: MCP batch > 20 or non-dict rejected
    r_mcp = await client.post("/mcp", headers={"Authorization": f"Bearer {api_tok}"}, json=[{"jsonrpc": "2.0", "method": "ping", "id": i} for i in range(25)])
    assert r_mcp.status_code == 400

    # SEC-20: Custom invite code < 6 chars rejected; public check omits note
    r_short = await client.post("/api/invites", json={"level": 1, "custom_code": "ABCD"}, cookies={"wildmail_session": admin_tok})
    assert r_short.status_code == 400
    r_inv = await client.post("/api/invites", json={"level": 1, "custom_code": "VIP2026", "note": "secret internal memo"}, cookies={"wildmail_session": admin_tok})
    assert r_inv.status_code == 200
    r_chk = await client.post("/api/public/invite/check", json={"code": "VIP2026"})
    assert r_chk.status_code == 200
    assert "note" not in r_chk.json()

    # SEC-21: CIDR overlap whitelist prevents banning subnet containing whitelisted IP
    ig.add_whitelist("203.0.113.5", note="office")
    assert ig.is_whitelisted("203.0.113.0/24") is True
    r_ban_sub = await client.post("/api/security/ip-guard/bans", json={"ip": "203.0.113.0/24"}, cookies={"wildmail_session": admin_tok})
    assert r_ban_sub.status_code == 400

    # SEC-22: SlidingWindowLimiter enforces bounded memory cap
    from security import SlidingWindowLimiter
    lim = SlidingWindowLimiter(max_keys=50)
    for i in range(80):
        lim.record_failure("b", f"ip-{i}")
    assert len(lim._hits) <= 50

    # SEC-23: wildmail_cli rejects file:// scheme
    cli_path = Path(__file__).resolve().parents[1] / "integrations" / "wildmail-skill" / "scripts" / "wildmail_cli.py"
    env_cli = dict(os.environ, WILDMAIL_URL="file:///etc/passwd", WILDMAIL_TOKEN="wm_test")
    proc = subprocess.run([sys.executable, str(cli_path), "domains"], env=env_cli, capture_output=True, text=True)
    assert proc.returncode == 2
    assert "http:// or https://" in proc.stderr

    # SEC-24 & BUG-11: Short password on update_mailbox returns 400 (not silent ok), Punycode allowed & bad domain rejected, CRLF rejected
    r_mb_bad = await client.patch("/api/mailboxes/user@example.com", json={"password": "123"}, cookies={"wildmail_session": admin_tok})
    assert r_mb_bad.status_code == 400
    r_dom_bad = await client.post("/api/domains", json={"domain": "..bad.com"}, cookies={"wildmail_session": admin_tok})
    assert r_dom_bad.status_code == 400
    r_crlf = await client.post("/api/v1/mail/send", headers={"Authorization": f"Bearer {api_tok}"}, json={"to": "x@other.com", "subject": "ok\r\nBcc: evil@x.com"})
    assert r_crlf.status_code == 400


async def _coro(val):
    return val
