import asyncio
import hashlib
import threading
import time
from pathlib import Path

import pytest


def _seed_base(env):
    db = env["db"]
    st = env["stalwart"]
    now = int(time.time())
    st.domains["example.com"] = {"id": "dom-1", "name": "example.com"}
    st.accounts["admin@example.com"] = {"id": "acc-admin", "emailAddress": "admin@example.com", "roles": {"@type": "User"}}
    st.accounts["second@example.com"] = {"id": "acc-2", "emailAddress": "second@example.com", "roles": {"@type": "User"}}
    st.seed_mailbox("admin@example.com")
    st.seed_mailbox("second@example.com")
    with db.db_conn() as conn:
        conn.execute(
            "INSERT INTO domains (domain, stalwart_domain_id, mail_hostname, catchall_target, created_at) VALUES (?, ?, ?, ?, ?)",
            ("example.com", "dom-1", "mail.example.com", "admin@example.com", now),
        )
        conn.execute(
            "INSERT INTO mailboxes (email, domain, stalwart_account_id, display_name, password_enc, is_admin, role, created_at) VALUES (?, ?, ?, ?, ?, 1, 'super_admin', ?)",
            ("admin@example.com", "example.com", "acc-admin", "Admin", db.encrypt_str("Pass123456"), now),
        )
        conn.execute(
            "INSERT INTO mailboxes (email, domain, stalwart_account_id, display_name, password_enc, is_admin, role, created_at) VALUES (?, ?, ?, ?, ?, 0, 'user', ?)",
            ("second@example.com", "example.com", "acc-2", "Second", db.encrypt_str("Pass123456"), now),
        )
        conn.commit()


@pytest.mark.asyncio
async def test_sec06_invite_max_uses_and_approval_race_strictly_atomic(env, client):
    _seed_base(env)
    db = env["db"]
    st = env["stalwart"]
    st.provision_delay = 0.08
    admin_tok = db.create_session("admin", role="super_admin")

    # Create Level 2 invite with max_uses=1
    r_inv = await client.post(
        "/api/invites",
        json={"level": 2, "domain": "example.com", "max_uses": 1, "custom_code": "ONCE2026"},
        cookies={"wildmail_session": admin_tok},
    )
    assert r_inv.status_code == 200
    inv_id = r_inv.json()["invite"]["id"]

    # Seed valid verify codes for 3 concurrent applicants
    now = int(time.time())
    with db.db_conn() as conn:
        for i in range(3):
            conn.execute(
                "INSERT INTO reg_verify_codes (id, invite_id, contact_email, desired_email, code, attempts, used, expires_at, created_at) VALUES (?, ?, ?, ?, ?, 0, 0, ?, ?)",
                (f"vc-{i}", inv_id, f"c{i}@ext.org", f"user{i}@example.com", "123456", now + 600, now),
            )
        conn.commit()

    async def _submit(i: int):
        return await client.post(
            "/api/public/register/submit",
            json={
                "code": "ONCE2026",
                "localpart": f"user{i}",
                "domain": "example.com",
                "password": "Password123!",
                "contact_email": f"c{i}@ext.org",
                "verify_code": "123456",
            },
        )

    resps = await asyncio.gather(*[_submit(i) for i in range(3)])
    statuses = sorted(r.status_code for r in resps)
    assert statuses == [200, 400, 400]

    with db.db_conn() as conn:
        used_count = conn.execute("SELECT used_count FROM invite_codes WHERE id = ?", (inv_id,)).fetchone()["used_count"]
    assert used_count == 1


@pytest.mark.asyncio
async def test_bug01_expired_and_cleared_bans_unblocked_in_stalwart_no_resurrection(env, client):
    db = env["db"]
    ig = env["ip_guard"]
    st = env["stalwart"]
    main = env["main"]

    # Insert an already-expired temporary ban in WildMail AND matching entry in Stalwart
    now = int(time.time())
    with db.db_conn() as conn:
        conn.execute(
            "INSERT INTO ip_bans (ip, reason, source, rule_name, hit_count, offense_count, created_at, expires_at) VALUES (?, ?, ?, ?, 0, 1, ?, ?)",
            ("203.0.113.44", "temp ban", "auto", "rule_auth_fail", now - 7200, now - 60),
        )
        conn.commit()
    ig.reload()
    await st.block_ip("203.0.113.44")

    # Run Stalwart sync -> expired ban must be unblocked from Stalwart and NOT resurrected
    sync_res = await main._run_stalwart_blocklist_sync()
    assert sync_res["ok"] is True
    assert sync_res["unblocked"] == 1
    assert sync_res["pulled"] == 0
    assert "203.0.113.44" not in st.blocked_ips
    assert ig.is_ip_currently_banned("203.0.113.44") is False

    # Manual clear_bans(mode='auto') must also unblock in Stalwart
    ig.ban_ip("203.0.113.88", source="auto", ban_minutes=60)
    await st.block_ip("203.0.113.88")
    admin_tok = db.create_session("admin", role="super_admin")
    r_clr = await client.post("/api/security/ip-guard/bans/clear", json={"mode": "auto"}, cookies={"wildmail_session": admin_tok})
    assert r_clr.status_code == 200
    await asyncio.sleep(0.05)
    assert "203.0.113.88" not in st.blocked_ips


@pytest.mark.asyncio
async def test_bug03_bug07_invalid_mailbox_returns_404_and_empty_folder_guards(env, client):
    _seed_base(env)
    db = env["db"]
    st = env["stalwart"]
    admin_tok = db.create_session("admin", role="super_admin")
    cookies = {"wildmail_session": admin_tok}

    # Invalid mailbox_email must return 404 (never fall back to admin@example.com)
    r_list = await client.get("/api/webmail/messages?mailbox_email=typo@example.com", cookies=cookies)
    assert r_list.status_code == 404

    r_batch = await client.post(
        "/api/webmail/batch-action",
        json={"select_all": True, "mailbox_email": "typo@example.com", "destroy": True},
        cookies=cookies,
    )
    assert r_batch.status_code == 404

    r_empty_bad = await client.post(
        "/api/webmail/empty-folder",
        json={"mailbox_email": "typo@example.com", "folder_role": "trash"},
        cookies=cookies,
    )
    assert r_empty_bad.status_code == 404

    # BUG-07: empty-folder rejects inbox; empties >200 messages in trash
    r_inbox = await client.post("/api/webmail/empty-folder", json={"mailbox_email": "admin@example.com", "folder_role": "inbox"}, cookies=cookies)
    assert r_inbox.status_code == 400

    for i in range(250):
        st.add_message("admin@example.com", {"id": f"tr-{i}", "mailboxIds": {"mb-trash": True}, "receivedAt": f"2026-12-15T00:00:{i%60:02d}Z"})
    r_empty_ok = await client.post("/api/webmail/empty-folder", json={"mailbox_email": "admin@example.com", "folder_role": "trash"}, cookies=cookies)
    assert r_empty_ok.status_code == 200
    assert r_empty_ok.json()["deleted"] == 250


def test_bug04_bug09_wal_concurrency_and_flush_failure_preserves_queue(env, monkeypatch):
    db = env["db"]
    ig = env["ip_guard"]

    # Verify WAL mode is active
    with db.db_conn() as conn:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    assert str(mode).lower() == "wal"

    # Concurrent multi-threaded writes succeed with zero database-locked errors
    errors: list[Exception] = []
    def _worker(idx: int):
        try:
            for j in range(10):
                db.set_setting(f"k_{idx}_{j}", j)
        except Exception as exc:
            errors.append(exc)
    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors

    # BUG-04: Flush failure must preserve queued logs instead of dropping them
    ig.log_event(ip="203.0.113.1", method="GET", path="/test", status_code=200)
    orig_conn = db.db_conn
    def _broken_conn():
        raise RuntimeError("simulated disk busy")
    monkeypatch.setattr(db, "db_conn", _broken_conn)
    ig.flush()
    assert len(ig._log_queue) == 1
    monkeypatch.setattr(db, "db_conn", orig_conn)
    ig.flush()
    assert len(ig._log_queue) == 0

    # BUG-09: list_bans does not clobber concurrent in-memory ban
    ig.ban_ip("203.0.113.99", reason="active", ban_minutes=60)
    bans = ig.list_bans()
    assert any(b["ip"] == "203.0.113.99" for b in bans)
    assert ig.is_ip_currently_banned("203.0.113.99") is True


@pytest.mark.asyncio
async def test_bug05_bug06_mcp_blobid_and_ambiguous_message_conflict(env, client):
    _seed_base(env)
    db = env["db"]
    st = env["stalwart"]
    raw_tok = "wm_mcp_test_tok"
    with db.db_conn() as conn:
        conn.execute(
            "INSERT INTO api_tokens (id, name, token_hash, prefix, created_at) VALUES (?, ?, ?, ?, ?)",
            ("tok-mcp", "mcp", hashlib.sha256(raw_tok.encode()).hexdigest(), "wm_mcp", int(time.time())),
        )
        conn.commit()
    hdrs = {"Authorization": f"Bearer {raw_tok}"}

    st.add_message("admin@example.com", {
        "id": "m-unique",
        "mailboxIds": {"mb-inbox": True},
        "keywords": {},
        "subject": "Invoice",
        "attachments": [{"blobId": "blob-inv-1", "name": "invoice.txt", "size": 5, "type": "text/plain"}],
    })
    st.blobs["blob-inv-1"] = (b"hello", "text/plain")

    # BUG-05: wildmail_read_message returns blobId so wildmail_download_attachment works seamlessly
    r_read = await client.post("/mcp", headers=hdrs, json={
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "wildmail_read_message", "arguments": {"msg_id": "m-unique"}},
    })
    assert r_read.status_code == 200
    import json
    read_data = json.loads(r_read.json()["result"]["content"][0]["text"])
    assert read_data["attachments"][0]["blobId"] == "blob-inv-1"

    r_dl = await client.post("/mcp", headers=hdrs, json={
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "wildmail_download_attachment", "arguments": {"msg_id": "m-unique", "blob_id": "blob-inv-1"}},
    })
    dl_data = json.loads(r_dl.json()["result"]["content"][0]["text"])
    assert dl_data["content_text"] == "hello"

    # BUG-06: Duplicate msg_id across 2 mailboxes returns 409 conflict unless mailbox_email is specified
    st.add_message("admin@example.com", {"id": "dup-1", "mailboxIds": {"mb-inbox": True}, "keywords": {}})
    st.add_message("second@example.com", {"id": "dup-1", "mailboxIds": {"mb-inbox": True}, "keywords": {}})
    r_dup = await client.get("/api/v1/mail/messages/dup-1", headers=hdrs)
    assert r_dup.status_code == 409


@pytest.mark.asyncio
async def test_bug08_cloudflare_pagination_nonjson_public_suffix_and_ipv6(monkeypatch):
    import cloudflare_dns as cfdns

    assert cfdns.infer_root_zone("mail.corp.co.uk") == "corp.co.uk"
    assert cfdns.infer_root_zone("a.b.example.com.cn") == "example.com.cn"
    assert cfdns.infer_root_zone("sub.example.com") == "example.com"

    # IPv6 public_ip emits AAAA + ip6: SPF instead of invalid A + ip4:
    recs = cfdns.build_expected_dns_records("example.com", "mail.example.com", "2001:db8::1")
    a_rec = next(r for r in recs if r["key"] == "a_mail")
    spf_rec = next(r for r in recs if r["key"] == "spf_root")
    assert a_rec["type"] == "AAAA"
    assert "ip6:2001:db8::1" in spf_rec["content"]

    # Pagination across 2 pages
    cf = cfdns.CloudflareClient(api_token="tok")
    async def _fake_req(method, path, params=None, **kw):
        page = (params or {}).get("page", 1)
        if path == "/zones":
            return {"success": True, "result": [{"id": f"z{page}", "name": f"d{page}.com"}], "result_info": {"total_pages": 2}}
        return {"success": True, "result": [{"id": f"r{page}"}], "result_info": {"total_pages": 2}}
    monkeypatch.setattr(cf, "_req", _fake_req)
    assert len(await cf.list_zones()) == 2
    assert len(await cf.list_dns_records("z1")) == 2


def test_bug02_install_sh_preserves_compose_and_uses_umask_077():
    script = (Path(__file__).resolve().parents[1] / "install.sh").read_text(encoding="utf-8")
    assert 'rm -f "$TMP_CLONE/docker-compose.yml"' in script
    assert "umask 077" in script
    assert '"127.0.0.1:4190:4190"' in script
