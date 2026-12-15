import re
import secrets
import time
from typing import Any, Callable, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel

import db
from security import get_client_ip, is_https_request, limiter, normalize_subdomain
from stalwart import StalwartClient, StalwartError


LOCALPART_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,48}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
INVITE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def _gen_invite_code(length: int = 8) -> str:
    raw = "".join(secrets.choice(INVITE_ALPHABET) for _ in range(length))
    if length == 8:
        return f"{raw[:4]}-{raw[4:]}"
    return raw


def _get_all_domains() -> list[dict[str, Any]]:
    conn = db.get_conn()
    rows = conn.execute("SELECT * FROM domains ORDER BY created_at ASC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def _get_domain(domain: str) -> Optional[dict[str, Any]]:
    conn = db.get_conn()
    row = conn.execute("SELECT * FROM domains WHERE domain = ?", (domain.strip().lower(),)).fetchone()
    conn.close()
    return dict(row) if row else None


def _get_mailbox(email_addr: str) -> Optional[dict[str, Any]]:
    conn = db.get_conn()
    row = conn.execute("SELECT * FROM mailboxes WHERE email = ?", (email_addr.strip().lower(),)).fetchone()
    conn.close()
    return dict(row) if row else None


def _get_invite_by_code(code: str) -> Optional[dict[str, Any]]:
    norm = re.sub(r"\s+", "", (code or "").strip().upper())
    if not norm:
        return None
    conn = db.get_conn()
    row = conn.execute(
        "SELECT * FROM invite_codes WHERE UPPER(REPLACE(code, '-', '')) = ?",
        (norm.replace("-", ""),),
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def _get_invite_by_id(invite_id: str) -> Optional[dict[str, Any]]:
    conn = db.get_conn()
    row = conn.execute("SELECT * FROM invite_codes WHERE id = ?", (invite_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def _get_allowed_domains(invite: dict[str, Any]) -> list[str]:
    all_doms = [d["domain"] for d in _get_all_domains()]
    scoped = (invite.get("domain") or "").strip().lower()
    if scoped:
        return [d for d in all_doms if d.lower() == scoped]
    return all_doms


def _release_invite_slot(invite_id: str) -> None:
    if not invite_id:
        return
    with db.db_conn() as conn:
        conn.execute(
            "UPDATE invite_codes SET used_count = CASE WHEN used_count > 0 THEN used_count - 1 ELSE 0 END WHERE id = ?",
            (invite_id,),
        )
        conn.commit()


def _validate_invite_usable(invite: Optional[dict[str, Any]]) -> dict[str, Any]:
    if not invite:
        raise HTTPException(status_code=404, detail="邀请码不存在，请核对后重试")
    if invite.get("archived"):
        raise HTTPException(status_code=400, detail="该邀请码已归档停用")
    max_uses = int(invite.get("max_uses") or 0)
    used = int(invite.get("used_count") or 0)
    if max_uses > 0 and used >= max_uses:
        raise HTTPException(status_code=400, detail="该邀请码已达到使用次数上限")
    allowed = _get_allowed_domains(invite)
    if not allowed:
        raise HTTPException(status_code=400, detail="该邀请码对应的邮局域名暂不可用")
    return invite


def _validate_desired_mailbox(
    localpart: str,
    domain: str,
    invite: dict[str, Any],
    subdomain: str = "",
) -> tuple[str, str, dict[str, Any]]:
    lp = (localpart or "").strip().lower()
    if not LOCALPART_RE.match(lp):
        raise HTTPException(status_code=400, detail="邮箱前缀需为 2–49 位小写字母、数字、点、下划线或连字符，且以字母或数字开头")
    dom = (domain or "").strip().lower()
    allowed = _get_allowed_domains(invite)
    if dom not in [d.lower() for d in allowed]:
        raise HTTPException(status_code=400, detail="该邀请码不支持在此域名下注册")
    dom_row = _get_domain(dom)
    if not dom_row:
        raise HTTPException(status_code=404, detail="目标域名不存在")
    fixed_sub = (invite.get("subdomain") or "").strip().lower()
    allow_user_sub = bool(invite.get("allow_subdomain", 0))
    try:
        user_sub = normalize_subdomain(subdomain)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    if user_sub and not allow_user_sub:
        if fixed_sub and user_sub == fixed_sub:
            user_sub = ""
        else:
            raise HTTPException(status_code=400, detail="该邀请码不允许用户自定义子域名")

    if user_sub and fixed_sub:
        full_sub = f"{user_sub}.{fixed_sub}"
    else:
        full_sub = user_sub or fixed_sub
    mail_dom = f"{full_sub}.{dom_row['domain']}" if full_sub else dom_row["domain"]
    desired = f"{lp}@{mail_dom}"
    if _get_mailbox(desired):
        raise HTTPException(status_code=400, detail=f"邮箱 {desired} 已被使用，请换一个前缀或子域名")
    conn = db.get_conn()
    dup_pending = conn.execute(
        "SELECT id FROM registration_applications WHERE LOWER(desired_email) = ? AND status = 'pending'",
        (desired.lower(),),
    ).fetchone()
    conn.close()
    if dup_pending:
        raise HTTPException(status_code=400, detail=f"邮箱 {desired} 已有待审核申请，请换一个前缀或等待审核")
    return lp, desired, dom_row


def _find_system_sender_mailbox(preferred_domain: str = "") -> Optional[dict[str, Any]]:
    domains = _get_all_domains()
    if preferred_domain:
        domains.sort(key=lambda d: 0 if d["domain"].lower() == preferred_domain.lower() else 1)
    for d in domains:
        mb = _get_mailbox(d.get("catchall_target") or "")
        if mb:
            return mb
        conn = db.get_conn()
        row = conn.execute(
            "SELECT * FROM mailboxes WHERE domain = ? ORDER BY is_admin DESC, created_at ASC LIMIT 1",
            (d["domain"],),
        ).fetchone()
        conn.close()
        if row:
            return dict(row)
    return None


def count_pending_applications() -> int:
    conn = db.get_conn()
    row = conn.execute("SELECT COUNT(1) AS c FROM registration_applications WHERE status = 'pending'").fetchone()
    conn.close()
    return int(row["c"]) if row else 0


async def _provision_ordinary_mailbox(
    stalwart: StalwartClient,
    dom_row: dict[str, Any],
    desired_email: str,
    password: str,
    display_name: str,
) -> None:
    if _get_mailbox(desired_email):
        raise HTTPException(status_code=400, detail=f"邮箱 {desired_email} 已存在")
    target_domain_id = dom_row["stalwart_domain_id"]
    mail_dom = desired_email.strip().lower().split("@", 1)[1]
    if mail_dom != dom_row["domain"].lower():
        sub_dom_obj = await stalwart.ensure_domain(
            mail_dom,
            catchall_address=dom_row.get("catchall_target") or None,
            is_subdomain=True,
        )
        target_domain_id = sub_dom_obj["id"]
    acct_obj = await stalwart.ensure_user_account(
        email_addr=desired_email,
        password=password,
        domain_id=target_domain_id,
        display_name=display_name or desired_email.split("@", 1)[0],
        is_admin=False,
    )
    conn = db.get_conn()
    conn.execute(
        """
        INSERT INTO mailboxes (
            email, domain, stalwart_account_id, display_name, password_enc,
            is_admin, role, forward_enabled, forward_to, forward_keep_copy, created_at
        ) VALUES (?, ?, ?, ?, ?, 0, 'user', 0, '', 1, ?)
        """,
        (
            desired_email,
            dom_row["domain"],
            acct_obj["id"],
            display_name or desired_email.split("@", 1)[0],
            db.encrypt_str(password),
            int(time.time()),
        ),
    )
    conn.commit()
    conn.close()
    # Best-effort sync Stalwart SMTP anti-spoof rules so privileged users cannot spoof this new mailbox
    try:
        c2 = db.get_conn()
        all_mbs = [dict(r) for r in c2.execute("SELECT * FROM mailboxes ORDER BY created_at ASC").fetchall()]
        c2.close()
        await stalwart.sync_wildcard_rules(_get_all_domains(), all_mbs)
    except Exception:
        pass


async def _try_send_system_mail(
    stalwart: StalwartClient,
    preferred_domain: str,
    to_addr: str,
    subject: str,
    body_text: str,
) -> tuple[bool, str]:
    sender_mb = _find_system_sender_mailbox(preferred_domain)
    if not sender_mb:
        return False, "系统尚未配置可用发件邮箱"
    dom = preferred_domain or sender_mb["domain"]
    from_addr = f"noreply@{dom}"
    pwd = db.decrypt_str(sender_mb["password_enc"])
    try:
        await stalwart.send_mail_smtp_and_archive(
            auth_user=sender_mb["email"],
            auth_password=pwd,
            from_addr=from_addr,
            to_addrs=[to_addr],
            subject=subject,
            body_text=body_text,
        )
        return True, from_addr
    except Exception as e:
        return False, str(e)


class CheckInviteReq(BaseModel):
    code: str


class SendRegCodeReq(BaseModel):
    code: str
    localpart: str
    domain: str
    subdomain: str = ""
    contact_email: str


class SubmitRegisterReq(BaseModel):
    code: str
    localpart: str
    domain: str
    subdomain: str = ""
    password: str
    display_name: str = ""
    contact_email: str = ""
    reason: str = ""
    verify_code: str = ""


class CreateInviteReq(BaseModel):
    level: int = 1
    domain: str = ""
    subdomain: str = ""
    allow_subdomain: bool = False
    max_uses: int = 0
    note: str = ""
    custom_code: str = ""


class ArchiveInviteReq(BaseModel):
    archived: bool = True


class ReviewAppReq(BaseModel):
    review_note: str = ""


def build_invite_router(stalwart: StalwartClient, require_admin: Callable) -> APIRouter:
    router = APIRouter(tags=["Invites & Registration"])

    # ---------------- Public Registration Endpoints ----------------

    @router.post("/api/public/invite/check")
    async def public_check_invite(req: CheckInviteReq, request: Request) -> dict[str, Any]:
        ip = get_client_ip(request)
        limiter.check_and_hit("invite_check_ip", ip, limit=15, window_sec=60, detail="邀请码验证过于频繁")
        inv = _validate_invite_usable(_get_invite_by_code(req.code))
        allowed = _get_allowed_domains(inv)
        max_uses = int(inv.get("max_uses") or 0)
        used = int(inv.get("used_count") or 0)
        remaining = (max_uses - used) if max_uses > 0 else -1
        return {
            "ok": True,
            "code": inv["code"],
            "level": int(inv["level"]),
            "domains": allowed,
            "subdomain": (inv.get("subdomain") or "").strip().lower(),
            "allow_subdomain": bool(inv.get("allow_subdomain", 0)),
            "remaining": remaining,
        }

    @router.post("/api/public/register/send-code")
    async def public_send_verify_code(req: SendRegCodeReq, request: Request) -> dict[str, Any]:
        ip = get_client_ip(request)
        limiter.check_and_hit("reg_code_ip", ip, limit=5, window_sec=3600, detail="当前 IP 发送验证码次数过多")
        inv = _validate_invite_usable(_get_invite_by_code(req.code))
        if int(inv["level"]) != 2:
            raise HTTPException(status_code=400, detail="一级邀请码无需发送验证码，直接提交申请等待管理员审核即可")
        limiter.check_and_hit("reg_code_inv", inv["id"], limit=20, window_sec=3600, detail="该邀请码短期内发码次数过多")
        _, desired, dom_row = _validate_desired_mailbox(req.localpart, req.domain, inv, req.subdomain)
        contact = (req.contact_email or "").strip().lower()
        if not EMAIL_RE.match(contact):
            raise HTTPException(status_code=400, detail="请填写有效的联系邮箱以接收验证码")
        if contact == desired.lower():
            raise HTTPException(status_code=400, detail="联系邮箱不能填写正在注册的新邮箱地址")

        now = int(time.time())
        conn = db.get_conn()
        recent = conn.execute(
            """
            SELECT created_at FROM reg_verify_codes
            WHERE invite_id = ? AND LOWER(contact_email) = ?
            ORDER BY created_at DESC LIMIT 1
            """,
            (inv["id"], contact),
        ).fetchone()
        if recent and (now - int(recent["created_at"])) < 60:
            wait_sec = 60 - (now - int(recent["created_at"]))
            conn.close()
            raise HTTPException(status_code=429, detail=f"发送过于频繁，请 {wait_sec} 秒后再试")

        vcode = str(secrets.randbelow(900000) + 100000)
        vid = secrets.token_hex(8)
        conn.execute(
            """
            INSERT INTO reg_verify_codes (id, invite_id, contact_email, desired_email, code, attempts, used, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?, 0, 0, ?, ?)
            """,
            (vid, inv["id"], contact, desired, vcode, now + 600, now),
        )
        conn.commit()
        conn.close()

        ok, detail = await _try_send_system_mail(
            stalwart=stalwart,
            preferred_domain=dom_row["domain"],
            to_addr=contact,
            subject=f"【WildMail】邮箱注册验证码：{vcode}",
            body_text=(
                f"您好！\n\n"
                f"您正在使用邀请码 {inv['code']} 注册邮箱：{desired}\n"
                f"您的 6 位注册验证码为：{vcode}\n\n"
                f"验证码 10 分钟内有效，请勿泄露给他人。如非本人操作请忽略本邮件。"
            ),
        )
        if not ok:
            # Remove unsent code so user can retry immediately
            conn = db.get_conn()
            conn.execute("DELETE FROM reg_verify_codes WHERE id = ?", (vid,))
            conn.commit()
            conn.close()
            raise HTTPException(status_code=500, detail=f"验证码邮件发送失败：{detail}")

        return {"ok": True, "expires_in": 600, "sent_to": contact}

    @router.post("/api/public/register/submit")
    async def public_register_submit(req: SubmitRegisterReq, request: Request, response: Response) -> dict[str, Any]:
        client_ip = get_client_ip(request)
        limiter.check_and_hit("reg_submit_ip", client_ip, limit=10, window_sec=3600, detail="当前 IP 提交注册次数过多")
        inv = _validate_invite_usable(_get_invite_by_code(req.code))
        level = int(inv["level"])
        lp, desired, dom_row = _validate_desired_mailbox(req.localpart, req.domain, inv, req.subdomain)
        password = req.password.strip()
        if len(password) < 6 or len(password) > db.MAX_PASSWORD_LEN:
            raise HTTPException(status_code=400, detail=f"登录密码长度需在 6–{db.MAX_PASSWORD_LEN} 位之间")
        display_name = (req.display_name or "").strip() or lp
        contact = (req.contact_email or "").strip().lower()
        if contact and not EMAIL_RE.match(contact):
            raise HTTPException(status_code=400, detail="联系邮箱格式无效")
        reason = (req.reason or "").strip()[:500]
        now = int(time.time())
        app_id = secrets.token_hex(8)

        # Level 1: Submit pending application under the invite code, await admin approval
        if level == 1:
            conn = db.get_conn()
            conn.execute(
                """
                INSERT INTO registration_applications (
                    id, invite_id, invite_code, invite_level, desired_email, domain,
                    display_name, password_enc, contact_email, reason, status,
                    review_note, reviewed_by, reviewed_at, client_ip, created_at
                ) VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?, 'pending', '', '', 0, ?, ?)
                """,
                (
                    app_id,
                    inv["id"],
                    inv["code"],
                    desired,
                    dom_row["domain"],
                    display_name,
                    db.encrypt_str(password),
                    contact,
                    reason,
                    client_ip,
                    now,
                ),
            )
            conn.commit()
            conn.close()

            # Best-effort notify domain primary mailbox about new pending registration
            if dom_row.get("catchall_target"):
                await _try_send_system_mail(
                    stalwart=stalwart,
                    preferred_domain=dom_row["domain"],
                    to_addr=dom_row["catchall_target"],
                    subject=f"【WildMail 审核提醒】新的邮箱注册申请：{desired}",
                    body_text=(
                        f"收到一条新的邮箱注册申请（一级邀请码，待您审核）：\n\n"
                        f"- 申请邮箱：{desired}\n"
                        f"- 显示名称：{display_name}\n"
                        f"- 联系邮箱：{contact or '未填写'}\n"
                        f"- 使用邀请码：{inv['code']}\n"
                        f"- 申请备注：{reason or '无'}\n"
                        f"- 来源 IP：{client_ip or '未知'}\n\n"
                        f"请登录 WildMail 后台「邀请码与注册」进行同意或拒绝。"
                    ),
                )

            return {
                "ok": True,
                "mode": "pending_approval",
                "application_id": app_id,
                "desired_email": desired,
                "message": "申请已提交，请等待管理员审核通过后登录",
            }

        # Level 2: Verify email code, auto-provision ordinary mailbox, record under invite, auto-login
        if not contact:
            raise HTTPException(status_code=400, detail="请填写接收验证码的联系邮箱")
        vcode_in = re.sub(r"\s+", "", req.verify_code or "")
        if not vcode_in:
            raise HTTPException(status_code=400, detail="请输入收到的 6 位邮箱验证码")

        # Atomically verify code, mark code used, and reserve invite quota slot BEFORE Stalwart I/O
        with db.db_conn() as conn:
            conn.isolation_level = None
            conn.execute("BEGIN IMMEDIATE")
            try:
                vrow = conn.execute(
                    """
                    SELECT * FROM reg_verify_codes
                    WHERE invite_id = ? AND LOWER(contact_email) = ? AND LOWER(desired_email) = ? AND used = 0
                    ORDER BY created_at DESC LIMIT 1
                    """,
                    (inv["id"], contact, desired.lower()),
                ).fetchone()
                if not vrow:
                    conn.execute("ROLLBACK")
                    raise HTTPException(status_code=400, detail="请先点击发送验证码到该联系邮箱")
                if now > int(vrow["expires_at"]):
                    conn.execute("ROLLBACK")
                    raise HTTPException(status_code=400, detail="验证码已过期，请重新发送")
                if int(vrow["attempts"]) >= 5:
                    conn.execute("ROLLBACK")
                    raise HTTPException(status_code=400, detail="验证码输错次数过多，请重新发送")
                if not secrets.compare_digest(vcode_in, str(vrow["code"])):
                    conn.execute("UPDATE reg_verify_codes SET attempts = attempts + 1 WHERE id = ?", (vrow["id"],))
                    conn.execute("COMMIT")
                    raise HTTPException(status_code=400, detail="验证码不正确，请核对后重试")

                cur_code = conn.execute("UPDATE reg_verify_codes SET used = 1 WHERE id = ? AND used = 0", (vrow["id"],))
                if cur_code.rowcount != 1:
                    conn.execute("ROLLBACK")
                    raise HTTPException(status_code=400, detail="验证码已使用，请勿重复提交")

                cur_inv = conn.execute(
                    """
                    UPDATE invite_codes
                    SET used_count = used_count + 1
                    WHERE id = ? AND archived = 0 AND (max_uses = 0 OR used_count < max_uses)
                    """,
                    (inv["id"],),
                )
                if cur_inv.rowcount != 1:
                    conn.execute("ROLLBACK")
                    raise HTTPException(status_code=400, detail="该邀请码已达到使用次数上限或已停用")

                conn.execute("COMMIT")
            except HTTPException:
                raise
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
                raise

        try:
            await _provision_ordinary_mailbox(stalwart, dom_row, desired, password, display_name)
        except HTTPException:
            _release_invite_slot(inv["id"])
            raise
        except StalwartError as e:
            _release_invite_slot(inv["id"])
            raise HTTPException(status_code=500, detail=f"创建邮箱失败：{e}")
        except Exception:
            _release_invite_slot(inv["id"])
            raise

        # Record under invite without retaining password_enc once provisioned
        with db.db_conn() as conn:
            conn.execute(
                """
                INSERT INTO registration_applications (
                    id, invite_id, invite_code, invite_level, desired_email, domain,
                    display_name, password_enc, contact_email, reason, status,
                    review_note, reviewed_by, reviewed_at, client_ip, created_at
                ) VALUES (?, ?, ?, 2, ?, ?, ?, '', ?, ?, 'auto_approved', '二级邀请码验证自动开通', 'system', ?, ?, ?)
                """,
                (
                    app_id,
                    inv["id"],
                    inv["code"],
                    desired,
                    dom_row["domain"],
                    display_name,
                    contact,
                    reason,
                    now,
                    client_ip,
                    now,
                ),
            )
            conn.commit()

        # Auto-login as isolated ordinary user mailbox
        token = db.create_session(desired, pending_2fa=False, role="user", mailbox_email=desired)
        response.set_cookie(
            "wildmail_session",
            token,
            httponly=True,
            secure=is_https_request(request),
            samesite="lax",
            max_age=86400 * 7,
        )

        return {
            "ok": True,
            "mode": "auto_approved",
            "application_id": app_id,
            "email": desired,
            "message": "验证通过，邮箱已自动开通并登录",
        }

    # ---------------- Admin Invite & Application Management (Archive Only, Never Delete) ----------------

    @router.get("/api/invites")
    async def admin_list_invites(sess: dict = Depends(require_admin)) -> dict[str, Any]:
        conn = db.get_conn()
        inv_rows = conn.execute(
            "SELECT * FROM invite_codes ORDER BY archived ASC, created_at DESC"
        ).fetchall()
        app_rows = conn.execute(
            """
            SELECT id, invite_id, invite_code, invite_level, desired_email, domain,
                   display_name, contact_email, reason, status, review_note,
                   reviewed_by, reviewed_at, client_ip, created_at
            FROM registration_applications
            ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, created_at DESC
            """
        ).fetchall()
        conn.close()

        apps_by_invite: dict[str, list[dict[str, Any]]] = {}
        pending_total = 0
        for r in app_rows:
            d = dict(r)
            if d["status"] == "pending":
                pending_total += 1
            apps_by_invite.setdefault(d["invite_id"], []).append(d)

        invites_out = []
        for r in inv_rows:
            inv = dict(r)
            inv_apps = apps_by_invite.get(inv["id"], [])
            inv["applications"] = inv_apps
            inv["pending_count"] = sum(1 for a in inv_apps if a["status"] == "pending")
            inv["total_applications"] = len(inv_apps)
            invites_out.append(inv)

        return {
            "invites": invites_out,
            "pending_count": pending_total,
        }

    @router.post("/api/invites")
    async def admin_create_invite(req: CreateInviteReq, sess: dict = Depends(require_admin)) -> dict[str, Any]:
        level = int(req.level)
        if level not in (1, 2):
            raise HTTPException(status_code=400, detail="邀请码级别只能为 1（需审核）或 2（验证码自动通过）")
        dom = (req.domain or "").strip().lower()
        if dom and not _get_domain(dom):
            raise HTTPException(status_code=404, detail=f"指定域名 {dom} 不存在")
        try:
            bound_sub = normalize_subdomain(req.subdomain)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        max_uses = max(0, int(req.max_uses or 0))
        note = (req.note or "").strip()[:200]

        custom = re.sub(r"[^A-Za-z0-9_-]", "", (req.custom_code or "").strip()).upper()
        if custom:
            if len(custom) < 6 or len(custom) > 32:
                raise HTTPException(status_code=400, detail="自定义邀请码长度需为 6–32 位字母数字")
            code = custom
            if _get_invite_by_code(code):
                raise HTTPException(status_code=400, detail=f"邀请码 {code} 已存在")
        else:
            code = _gen_invite_code(8)
            while _get_invite_by_code(code):
                code = _gen_invite_code(8)

        inv_id = secrets.token_hex(8)
        now = int(time.time())
        conn = db.get_conn()
        conn.execute(
            """
            INSERT INTO invite_codes (id, code, level, domain, subdomain, allow_subdomain, max_uses, used_count, note, archived, archived_at, created_by, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, 0, 0, ?, ?)
            """,
            (inv_id, code, level, dom, bound_sub, 1 if req.allow_subdomain else 0, max_uses, note, sess.get("username") or "admin", now),
        )
        conn.commit()
        conn.close()
        return {"ok": True, "invite": _get_invite_by_id(inv_id)}

    @router.patch("/api/invites/{invite_id}/archive")
    async def admin_archive_invite(
        invite_id: str,
        req: ArchiveInviteReq,
        sess: dict = Depends(require_admin),
    ) -> dict[str, Any]:
        inv = _get_invite_by_id(invite_id)
        if not inv:
            raise HTTPException(status_code=404, detail="邀请码不存在")
        archived_int = 1 if req.archived else 0
        archived_at = int(time.time()) if req.archived else 0
        conn = db.get_conn()
        conn.execute(
            "UPDATE invite_codes SET archived = ?, archived_at = ? WHERE id = ?",
            (archived_int, archived_at, invite_id),
        )
        conn.commit()
        conn.close()
        return {"ok": True, "archived": bool(req.archived)}

    @router.post("/api/invites/applications/{app_id}/approve")
    async def admin_approve_application(
        app_id: str,
        req: ReviewAppReq,
        sess: dict = Depends(require_admin),
    ) -> dict[str, Any]:
        reserved_invite_id = ""
        with db.db_conn() as conn:
            conn.isolation_level = None
            conn.execute("BEGIN IMMEDIATE")
            try:
                arow = conn.execute("SELECT * FROM registration_applications WHERE id = ?", (app_id,)).fetchone()
                if not arow:
                    conn.execute("ROLLBACK")
                    raise HTTPException(status_code=404, detail="申请记录不存在")
                app_obj = dict(arow)
                if app_obj["status"] != "pending":
                    conn.execute("ROLLBACK")
                    raise HTTPException(status_code=400, detail="该申请已处理，无法重复操作")

                inv_row = conn.execute("SELECT * FROM invite_codes WHERE id = ?", (app_obj["invite_id"],)).fetchone()
                if inv_row:
                    cur_inv = conn.execute(
                        """
                        UPDATE invite_codes
                        SET used_count = used_count + 1
                        WHERE id = ? AND (max_uses = 0 OR used_count < max_uses)
                        """,
                        (inv_row["id"],),
                    )
                    if cur_inv.rowcount != 1:
                        conn.execute("ROLLBACK")
                        raise HTTPException(status_code=400, detail="该邀请码已达使用上限，无法继续通过")
                    reserved_invite_id = str(inv_row["id"])

                cur_app = conn.execute(
                    "UPDATE registration_applications SET status = 'approving' WHERE id = ? AND status = 'pending'",
                    (app_id,),
                )
                if cur_app.rowcount != 1:
                    conn.execute("ROLLBACK")
                    raise HTTPException(status_code=400, detail="该申请已处理，无法重复操作")
                conn.execute("COMMIT")
            except HTTPException:
                raise
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
                raise

        def _revert_approval() -> None:
            with db.db_conn() as c_rev:
                c_rev.execute(
                    "UPDATE registration_applications SET status = 'pending' WHERE id = ? AND status = 'approving'",
                    (app_id,),
                )
                if reserved_invite_id:
                    c_rev.execute(
                        "UPDATE invite_codes SET used_count = CASE WHEN used_count > 0 THEN used_count - 1 ELSE 0 END WHERE id = ?",
                        (reserved_invite_id,),
                    )
                c_rev.commit()

        dom_row = _get_domain(app_obj["domain"])
        if not dom_row:
            _revert_approval()
            raise HTTPException(status_code=404, detail=f"域名 {app_obj['domain']} 已不存在")

        raw_pass = db.decrypt_str_safe(app_obj["password_enc"], "")
        if not raw_pass:
            _revert_approval()
            raise HTTPException(status_code=500, detail="无法解密申请密码")

        try:
            await _provision_ordinary_mailbox(
                stalwart=stalwart,
                dom_row=dom_row,
                desired_email=app_obj["desired_email"],
                password=raw_pass,
                display_name=app_obj["display_name"],
            )
        except HTTPException:
            _revert_approval()
            raise
        except StalwartError as e:
            _revert_approval()
            raise HTTPException(status_code=500, detail=f"创建邮箱失败：{e}")
        except Exception:
            _revert_approval()
            raise

        now = int(time.time())
        with db.db_conn() as conn:
            conn.execute(
                """
                UPDATE registration_applications
                SET status = 'approved', password_enc = '', review_note = ?, reviewed_by = ?, reviewed_at = ?
                WHERE id = ?
                """,
                ((req.review_note or "").strip()[:300], sess.get("username") or "admin", now, app_id),
            )
            conn.commit()

        # Notify applicant if contact_email provided
        if app_obj.get("contact_email"):
            await _try_send_system_mail(
                stalwart=stalwart,
                preferred_domain=dom_row["domain"],
                to_addr=app_obj["contact_email"],
                subject=f"【WildMail】您的邮箱注册申请已通过：{app_obj['desired_email']}",
                body_text=(
                    f"您好！\n\n"
                    f"您使用邀请码 {app_obj['invite_code']} 申请的邮箱 {app_obj['desired_email']} 已获管理员同意并正式开通。\n"
                    f"现在您可以直接前往登录页面，使用该邮箱地址与注册时设置的密码登录。"
                ),
            )

        return {"ok": True, "email": app_obj["desired_email"], "status": "approved"}

    @router.post("/api/invites/applications/{app_id}/reject")
    async def admin_reject_application(
        app_id: str,
        req: ReviewAppReq,
        sess: dict = Depends(require_admin),
    ) -> dict[str, Any]:
        conn = db.get_conn()
        arow = conn.execute("SELECT * FROM registration_applications WHERE id = ?", (app_id,)).fetchone()
        if not arow:
            conn.close()
            raise HTTPException(status_code=404, detail="申请记录不存在")
        app_obj = dict(arow)
        if app_obj["status"] != "pending":
            conn.close()
            raise HTTPException(status_code=400, detail="该申请已处理，无法重复操作")

        now = int(time.time())
        note = (req.review_note or "").strip()[:300]
        cur = conn.execute(
            """
            UPDATE registration_applications
            SET status = 'rejected', password_enc = '', review_note = ?, reviewed_by = ?, reviewed_at = ?
            WHERE id = ? AND status = 'pending'
            """,
            (note, sess.get("username") or "admin", now, app_id),
        )
        conn.commit()
        conn.close()
        if cur.rowcount != 1:
            raise HTTPException(status_code=400, detail="该申请已处理，无法重复操作")

        if app_obj.get("contact_email"):
            await _try_send_system_mail(
                stalwart=stalwart,
                preferred_domain=app_obj["domain"],
                to_addr=app_obj["contact_email"],
                subject=f"【WildMail】您的邮箱注册申请未通过：{app_obj['desired_email']}",
                body_text=(
                    f"您好！\n\n"
                    f"很抱歉，您申请的邮箱 {app_obj['desired_email']} 未通过管理员审核。\n"
                    + (f"说明：{note}\n" if note else "")
                ),
            )

        return {"ok": True, "status": "rejected"}

    return router
