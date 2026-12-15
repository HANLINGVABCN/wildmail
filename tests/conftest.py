import os
import sys
from pathlib import Path
from typing import Any, Optional

import httpx
import pytest
import pytest_asyncio

APP_DIR = Path(__file__).resolve().parents[1] / "app"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))


class FakeStalwartClient:
    """In-memory Stalwart mock for fast, deterministic unit & integration testing."""

    def __init__(self) -> None:
        self.bootstrapped = True
        self.domains: dict[str, dict[str, Any]] = {}
        self.accounts: dict[str, dict[str, Any]] = {}
        self.mailboxes: dict[str, list[dict[str, Any]]] = {}
        self.messages: dict[str, dict[str, dict[str, Any]]] = {}
        self.blobs: dict[str, tuple[bytes, str]] = {}
        self.blocked_ips: dict[str, dict[str, Any]] = {}
        self.sent_mails: list[dict[str, Any]] = []
        self.deleted_domains: list[str] = []
        self.deleted_accounts: list[str] = []
        self.provision_delay: float = 0.0
        self._id_seq = 1

    def _next_id(self, prefix: str) -> str:
        val = f"{prefix}{self._id_seq}"
        self._id_seq += 1
        return val

    def seed_mailbox(self, email_addr: str) -> None:
        key = email_addr.lower()
        if key not in self.mailboxes:
            self.mailboxes[key] = [
                {"id": "mb-inbox", "name": "Inbox", "role": "inbox", "unreadEmails": 0, "totalEmails": 0},
                {"id": "mb-sent", "name": "Sent", "role": "sent", "unreadEmails": 0, "totalEmails": 0},
                {"id": "mb-drafts", "name": "Drafts", "role": "drafts", "unreadEmails": 0, "totalEmails": 0},
                {"id": "mb-junk", "name": "Junk Mail", "role": "junk", "unreadEmails": 0, "totalEmails": 0},
                {"id": "mb-trash", "name": "Trash", "role": "trash", "unreadEmails": 0, "totalEmails": 0},
                {"id": "mb-archive", "name": "Archive", "role": "archive", "unreadEmails": 0, "totalEmails": 0},
            ]
        self.messages.setdefault(key, {})

    def add_message(self, mailbox_email: str, msg: dict[str, Any]) -> None:
        key = mailbox_email.lower()
        self.seed_mailbox(key)
        self.messages[key][msg["id"]] = dict(msg)

    async def aclose(self) -> None:
        return None

    async def is_bootstrapped(self) -> bool:
        return self.bootstrapped

    async def bootstrap(self, **kwargs: Any) -> dict[str, Any]:
        self.bootstrapped = True
        return {"ok": True}

    async def ensure_internal_smtp_listener(self) -> dict[str, Any]:
        return {"ok": True}

    async def ensure_local_dns_resolver(self) -> dict[str, Any]:
        return {"configured": True}

    async def ensure_auth_failure_reports_disabled(self) -> dict[str, Any]:
        return {"disabled": True}

    async def ensure_domain(self, domain_name: str, catchall_address: Optional[str] = None, is_subdomain: bool = False) -> dict[str, Any]:
        key = domain_name.lower()
        if key not in self.domains:
            self.domains[key] = {"id": self._next_id("dom-"), "name": key, "catchall": catchall_address or ""}
        return self.domains[key]

    async def list_domains(self) -> list[dict[str, Any]]:
        return list(self.domains.values())

    async def delete_domain(self, domain_id: str) -> None:
        self.deleted_domains.append(domain_id)
        for k, v in list(self.domains.items()):
            if v["id"] == domain_id:
                self.domains.pop(k, None)

    async def delete_domain_by_name(self, domain_name: str) -> None:
        dom = self.domains.pop(domain_name.lower(), None)
        if dom:
            self.deleted_domains.append(dom["id"])

    async def ensure_user_account(
        self, email_addr: str, password: str, domain_id: str, display_name: str = "", is_admin: bool = False
    ) -> dict[str, Any]:
        import asyncio
        if self.provision_delay > 0:
            await asyncio.sleep(self.provision_delay)
        key = email_addr.lower()
        existing = self.accounts.get(key)
        role_obj = {"@type": "Admin"} if is_admin else {"@type": "User"}
        if existing:
            existing["roles"] = role_obj
            if display_name:
                existing["description"] = display_name
            return existing
        acct = {"id": self._next_id("acc-"), "emailAddress": key, "domainId": domain_id, "roles": role_obj}
        self.accounts[key] = acct
        self.seed_mailbox(key)
        return acct

    async def delete_account(self, account_id: str) -> None:
        self.deleted_accounts.append(account_id)
        for k, v in list(self.accounts.items()):
            if v["id"] == account_id:
                self.accounts.pop(k, None)

    async def get_domain_dkim(self, domain_id: str, domain_name: str) -> dict[str, str]:
        return {"selector": "wildmail", "algorithm": "rsa", "public_key": "KEY", "txt_value": "v=DKIM1; k=rsa; p=KEY"}

    async def get_domain_dkims(self, domain_id: str, domain_name: str) -> list[dict[str, str]]:
        return [await self.get_domain_dkim(domain_id, domain_name)]

    async def sync_wildcard_rules(self, domains: list[dict[str, Any]], mailboxes: Optional[list[dict[str, Any]]] = None) -> dict[str, Any]:
        return {"ok": True, "errors": {}, "reloaded": True}

    async def list_certificates(self) -> list[dict[str, Any]]:
        return []

    async def get_mailboxes(self, email_addr: str, password: str) -> tuple[str, list[dict[str, Any]]]:
        key = email_addr.lower()
        self.seed_mailbox(key)
        return "acct-1", list(self.mailboxes[key])

    async def list_messages(
        self,
        email_addr: str,
        password: str,
        mailbox_id: Optional[str] = None,
        folder_role: Optional[str] = None,
        search: str = "",
        mail_filter: str = "all",
        limit: int = 50,
        position: int = 0,
    ) -> dict[str, Any]:
        key = email_addr.lower()
        self.seed_mailbox(key)
        mbs = self.mailboxes[key]
        target_id = mailbox_id
        if not target_id and folder_role:
            mb = next((m for m in mbs if m["role"] == folder_role), None)
            target_id = mb["id"] if mb else None
        msgs = [
            dict(m)
            for m in self.messages[key].values()
            if not target_id or (m.get("mailboxIds") or {}).get(target_id)
        ]
        msgs.sort(key=lambda x: x.get("receivedAt", ""), reverse=True)
        sliced = msgs[position : position + limit]
        return {"accountId": "acct-1", "mailboxes": mbs, "activeMailboxId": target_id, "total": len(msgs), "messages": sliced}

    async def query_all_message_ids(
        self,
        email_addr: str,
        password: str,
        mailbox_id: Optional[str] = None,
        folder_role: Optional[str] = None,
        search: str = "",
        mail_filter: str = "all",
        max_ids: int = 5000,
    ) -> list[str]:
        res = await self.list_messages(email_addr, password, mailbox_id=mailbox_id, folder_role=folder_role, limit=max_ids)
        return [m["id"] for m in res["messages"]]

    async def get_message_detail(
        self, email_addr: str, password: str, message_id: str, mark_seen: bool = True
    ) -> dict[str, Any]:
        from stalwart import StalwartError
        key = email_addr.lower()
        msg = self.messages.get(key, {}).get(message_id)
        if not msg:
            raise StalwartError("邮件不存在")
        if mark_seen:
            msg.setdefault("keywords", {})["$seen"] = True
        return dict(msg)

    async def update_message(
        self,
        email_addr: str,
        password: str,
        message_id: str,
        seen: Optional[bool] = None,
        flagged: Optional[bool] = None,
        move_to_mailbox_id: Optional[str] = None,
        move_to_role: Optional[str] = None,
        destroy: bool = False,
    ) -> dict[str, Any]:
        key = email_addr.lower()
        if destroy:
            self.messages.get(key, {}).pop(message_id, None)
            return {"destroyed": [message_id]}
        msg = self.messages.get(key, {}).get(message_id)
        if msg:
            if seen is not None:
                if seen:
                    msg.setdefault("keywords", {})["$seen"] = True
                else:
                    msg.setdefault("keywords", {}).pop("$seen", None)
            if flagged is not None:
                if flagged:
                    msg.setdefault("keywords", {})["$flagged"] = True
                else:
                    msg.setdefault("keywords", {}).pop("$flagged", None)
        return {"updated": {message_id: None}}

    async def batch_update_messages(
        self,
        email_addr: str,
        password: str,
        message_ids: list[str],
        seen: Optional[bool] = None,
        flagged: Optional[bool] = None,
        move_to_mailbox_id: Optional[str] = None,
        move_to_role: Optional[str] = None,
        destroy: bool = False,
    ) -> dict[str, Any]:
        for mid in message_ids:
            await self.update_message(
                email_addr, password, mid, seen=seen, flagged=flagged,
                move_to_mailbox_id=move_to_mailbox_id, move_to_role=move_to_role, destroy=destroy,
            )
        return {"ok": True, "count": len(message_ids)}

    async def download_blob(
        self, email_addr: str, password: str, blob_id: str, name: str = "attachment", content_type: str = "application/octet-stream", max_bytes: int = 35 * 1024 * 1024
    ) -> tuple[bytes, str]:
        from security import validate_blob_id
        from stalwart import StalwartError
        safe_id = validate_blob_id(blob_id)
        if safe_id not in self.blobs:
            raise StalwartError("Download blob failed (404)")
        data, ct = self.blobs[safe_id]
        if max_bytes > 0 and len(data) > max_bytes:
            raise StalwartError(f"附件大小超过下载上限（最大 {max_bytes // (1024 * 1024)} MB）")
        return data, ct or content_type

    async def send_mail_smtp_and_archive(self, **kwargs: Any) -> dict[str, Any]:
        from stalwart import _check_header_no_crlf
        _check_header_no_crlf(kwargs.get("subject") or "", "Subject")
        _check_header_no_crlf(kwargs.get("from_addr") or "", "From")
        self.sent_mails.append(kwargs)
        return {"ok": True, "message_id": "<test@example.com>", "from": kwargs.get("from_addr"), "to": kwargs.get("to_addrs"), "sent_via": "mock", "archived_to_sent": True}

    async def save_draft(self, **kwargs: Any) -> dict[str, Any]:
        return {"ok": True, "draft_id": "draft-1", "mailbox_email": kwargs.get("auth_user")}

    async def list_blocked_ips(self) -> list[dict[str, Any]]:
        return list(self.blocked_ips.values())

    async def block_ip(self, address: str, reason: str = "manual") -> bool:
        key = address.strip().lower()
        if key in self.blocked_ips:
            return False
        self.blocked_ips[key] = {"id": self._next_id("bip-"), "address": address.strip(), "reason": reason}
        return True

    async def unblock_ip(self, address: str) -> int:
        return 1 if self.blocked_ips.pop(address.strip().lower(), None) else 0

    async def unblock_ips_batch(self, addresses: list[str]) -> int:
        cnt = 0
        for a in addresses:
            if self.blocked_ips.pop(a.strip().lower(), None):
                cnt += 1
        return cnt

    async def push_blocked_ips_batch(self, addresses: list[str]) -> int:
        added = 0
        for a in addresses:
            if await self.block_ip(a):
                added += 1
        return added


@pytest.fixture()
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("WILDMAIL_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("WILDMAIL_SECRET_KEY", raising=False)
    monkeypatch.delenv("WILDMAIL_DISABLE_IP_BAN", raising=False)

    import db
    import main
    import security
    from ip_guard import ip_guard

    db.reconfigure_data_dir(tmp_path)
    db.init_db()
    security.limiter.reset()
    ip_guard._loaded = False
    ip_guard._bans.clear()
    ip_guard._whitelist.clear()
    ip_guard._rule_hits.clear()
    ip_guard._log_queue.clear()
    ip_guard._pending_hits.clear()
    ip_guard.reload()

    main._WEB_ALLOWED_HOSTS_CACHE = None

    # Seed default panel admin
    db.set_setting("admin_username", "admin")
    db.set_setting("admin_password_hash", db.hash_password("SuperSecret123!"))

    fake_stalwart = FakeStalwartClient()
    monkeypatch.setattr(main, "stalwart", fake_stalwart)

    # Re-wire routers with fake_stalwart
    main.app.router.routes = [
        r for r in main.app.router.routes
        if not getattr(r, "path", "").startswith(("/api/v1/", "/mcp", "/api/public/", "/api/invites"))
    ]
    from ai_api import build_ai_router
    from invites import build_invite_router
    main.app.include_router(build_ai_router(fake_stalwart))
    main.app.include_router(build_invite_router(fake_stalwart, main._require_admin))

    yield {"db": db, "main": main, "stalwart": fake_stalwart, "ip_guard": ip_guard, "tmp_path": tmp_path}
    ip_guard.flush()


@pytest_asyncio.fixture()
async def client(env):
    transport = httpx.ASGITransport(app=env["main"].app, client=("198.51.100.10", 54321))
    async with httpx.AsyncClient(
        transport=transport,
        base_url="http://panel.example.com",
        headers={"User-Agent": "Mozilla/5.0 (WildMailTest/1.0)"},
    ) as ac:
        yield ac
