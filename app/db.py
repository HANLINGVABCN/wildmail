import asyncio
import base64
from contextlib import contextmanager
import hashlib
import json
import os
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any, Iterator, Optional

from cryptography.fernet import Fernet, InvalidToken, MultiFernet


DATA_DIR = Path(os.environ.get("WILDMAIL_DATA_DIR", "/data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "wildmail.db"
KEY_PATH = DATA_DIR / ".master.key"
SALT_PATH = DATA_DIR / ".master.salt"
MAX_PASSWORD_LEN = 256

# 4-tier strictly decreasing role hierarchy:
#   super_admin (4) > admin (3) > privileged (2) > user (1)
VALID_ROLES = ("user", "privileged", "admin", "super_admin")
ROLE_RANK = {"user": 1, "privileged": 2, "admin": 3, "super_admin": 4}


def normalize_role(role: Optional[str], is_admin: Any = 0) -> str:
    r = (role or "").strip().lower()
    if r == "mailbox":
        return "user"
    if r in ROLE_RANK:
        return r
    return "super_admin" if is_admin else "user"


def role_rank(role: Optional[str]) -> int:
    return ROLE_RANK.get(normalize_role(role), 1)


def _load_or_create_salt() -> bytes:
    if SALT_PATH.exists():
        raw = SALT_PATH.read_bytes().strip()
        if len(raw) >= 16:
            return raw
    salt = secrets.token_bytes(16)
    SALT_PATH.write_bytes(salt)
    try:
        os.chmod(SALT_PATH, 0o600)
    except OSError:
        pass
    return salt


def _get_fernet() -> Any:
    env_key = os.environ.get("WILDMAIL_SECRET_KEY", "").strip()
    if env_key:
        # Primary: salted PBKDF2-HMAC-SHA256; fallback: legacy unsalted SHA-256 for seamless upgrade
        salt = _load_or_create_salt()
        salted_dk = hashlib.pbkdf2_hmac("sha256", env_key.encode("utf-8"), salt, 200000, dklen=32)
        legacy_dk = hashlib.sha256(env_key.encode("utf-8")).digest()
        return MultiFernet([
            Fernet(base64.urlsafe_b64encode(salted_dk)),
            Fernet(base64.urlsafe_b64encode(legacy_dk)),
        ])
    if KEY_PATH.exists():
        raw = KEY_PATH.read_bytes().strip()
        return Fernet(raw)
    raw = Fernet.generate_key()
    KEY_PATH.write_bytes(raw)
    try:
        os.chmod(KEY_PATH, 0o600)
    except OSError:
        pass
    return Fernet(raw)


_FERNET = _get_fernet()


def reconfigure_data_dir(new_dir: Path | str) -> None:
    """Re-bind DATA_DIR / DB_PATH / KEY_PATH / Fernet cleanly (used by tests and migrations)."""
    global DATA_DIR, DB_PATH, KEY_PATH, SALT_PATH, _FERNET
    DATA_DIR = Path(new_dir)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    DB_PATH = DATA_DIR / "wildmail.db"
    KEY_PATH = DATA_DIR / ".master.key"
    SALT_PATH = DATA_DIR / ".master.salt"
    _FERNET = _get_fernet()


def encrypt_str(value: str) -> str:
    if not value:
        return ""
    return _FERNET.encrypt(value.encode("utf-8")).decode("ascii")


def decrypt_str(token: str) -> str:
    if not token:
        return ""
    return _FERNET.decrypt(token.encode("ascii")).decode("utf-8")


def decrypt_str_safe(token: str, default: str = "") -> str:
    if not token:
        return default
    try:
        return decrypt_str(token)
    except (InvalidToken, ValueError, TypeError):
        return default


def hash_password(password: str) -> str:
    if len(password) > MAX_PASSWORD_LEN:
        raise ValueError(f"密码长度不能超过 {MAX_PASSWORD_LEN} 个字符")
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        if not isinstance(password, str) or len(password) > MAX_PASSWORD_LEN:
            return False
        scheme, salt_b64, dk_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
        return secrets.compare_digest(actual, expected)
    except Exception:
        return False


async def hash_password_async(password: str) -> str:
    return await asyncio.to_thread(hash_password, password)


async def verify_password_async(password: str, stored: str) -> bool:
    return await asyncio.to_thread(verify_password, password, stored)


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 30000")
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def db_conn() -> Iterator[sqlite3.Connection]:
    conn = get_conn()
    try:
        yield conn
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        raise
    finally:
        try:
            conn.close()
        except Exception:
            pass


def init_db() -> None:
    with db_conn() as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        cur = conn.cursor()
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                pending_2fa INTEGER NOT NULL DEFAULT 0,
                role TEXT NOT NULL DEFAULT 'super_admin',
                mailbox_email TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS domains (
                domain TEXT PRIMARY KEY,
                stalwart_domain_id TEXT DEFAULT '',
                mail_hostname TEXT NOT NULL,
                catchall_enabled INTEGER NOT NULL DEFAULT 1,
                wildcard_subdomain_enabled INTEGER NOT NULL DEFAULT 1,
                wildcard_send_enabled INTEGER NOT NULL DEFAULT 1,
                catchall_target TEXT NOT NULL,
                forward_enabled INTEGER NOT NULL DEFAULT 0,
                forward_to TEXT DEFAULT '',
                forward_keep_copy INTEGER NOT NULL DEFAULT 1,
                forward_skip_spam INTEGER NOT NULL DEFAULT 1,
                dkim_selector TEXT DEFAULT '',
                dkim_public_key TEXT DEFAULT '',
                cf_zone_id TEXT DEFAULT '',
                cf_zone_name TEXT DEFAULT '',
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS mailboxes (
                email TEXT PRIMARY KEY,
                domain TEXT NOT NULL,
                stalwart_account_id TEXT DEFAULT '',
                display_name TEXT DEFAULT '',
                password_enc TEXT NOT NULL,
                is_admin INTEGER NOT NULL DEFAULT 0,
                role TEXT NOT NULL DEFAULT 'user',
                forward_enabled INTEGER NOT NULL DEFAULT 0,
                forward_to TEXT DEFAULT '',
                forward_keep_copy INTEGER NOT NULL DEFAULT 1,
                forward_skip_spam INTEGER NOT NULL DEFAULT 1,
                signature TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS recent_senders (
                address TEXT PRIMARY KEY,
                used_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS api_tokens (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                prefix TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS invite_codes (
                id TEXT PRIMARY KEY,
                code TEXT UNIQUE NOT NULL,
                level INTEGER NOT NULL DEFAULT 1,
                domain TEXT NOT NULL DEFAULT '',
                subdomain TEXT NOT NULL DEFAULT '',
                allow_subdomain INTEGER NOT NULL DEFAULT 0,
                max_uses INTEGER NOT NULL DEFAULT 0,
                used_count INTEGER NOT NULL DEFAULT 0,
                note TEXT NOT NULL DEFAULT '',
                archived INTEGER NOT NULL DEFAULT 0,
                archived_at INTEGER NOT NULL DEFAULT 0,
                created_by TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS registration_applications (
                id TEXT PRIMARY KEY,
                invite_id TEXT NOT NULL,
                invite_code TEXT NOT NULL,
                invite_level INTEGER NOT NULL DEFAULT 1,
                desired_email TEXT NOT NULL,
                domain TEXT NOT NULL,
                display_name TEXT NOT NULL DEFAULT '',
                password_enc TEXT NOT NULL,
                contact_email TEXT NOT NULL DEFAULT '',
                reason TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'pending',
                review_note TEXT NOT NULL DEFAULT '',
                reviewed_by TEXT NOT NULL DEFAULT '',
                reviewed_at INTEGER NOT NULL DEFAULT 0,
                client_ip TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS reg_verify_codes (
                id TEXT PRIMARY KEY,
                invite_id TEXT NOT NULL,
                contact_email TEXT NOT NULL,
                desired_email TEXT NOT NULL,
                code TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                used INTEGER NOT NULL DEFAULT 0,
                expires_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ip_access_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                status_code INTEGER NOT NULL,
                event_type TEXT NOT NULL DEFAULT 'access',
                username TEXT NOT NULL DEFAULT '',
                user_agent TEXT NOT NULL DEFAULT '',
                detail TEXT NOT NULL DEFAULT '',
                latency_ms INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_ip_logs_created ON ip_access_logs(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_ip_logs_ip ON ip_access_logs(ip, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_ip_logs_event ON ip_access_logs(event_type, created_at DESC);

            CREATE TABLE IF NOT EXISTS ip_bans (
                ip TEXT PRIMARY KEY,
                reason TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT 'manual',
                rule_name TEXT NOT NULL DEFAULT '',
                hit_count INTEGER NOT NULL DEFAULT 0,
                offense_count INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS ip_whitelist (
                ip TEXT PRIMARY KEY,
                note TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL
            );
            """
        )
        # Safe schema migration for existing DBs
        sess_cols = {r["name"] for r in cur.execute("PRAGMA table_info(sessions)").fetchall()}
        if "role" not in sess_cols:
            cur.execute("ALTER TABLE sessions ADD COLUMN role TEXT NOT NULL DEFAULT 'super_admin'")
        if "mailbox_email" not in sess_cols:
            cur.execute("ALTER TABLE sessions ADD COLUMN mailbox_email TEXT NOT NULL DEFAULT ''")

        mb_cols = {r["name"] for r in cur.execute("PRAGMA table_info(mailboxes)").fetchall()}
        if "role" not in mb_cols:
            cur.execute("ALTER TABLE mailboxes ADD COLUMN role TEXT NOT NULL DEFAULT 'user'")
            cur.execute("UPDATE mailboxes SET role = 'super_admin' WHERE is_admin = 1")
            cur.execute("UPDATE mailboxes SET role = 'user' WHERE is_admin = 0 OR is_admin IS NULL")
        if "signature" not in mb_cols:
            cur.execute("ALTER TABLE mailboxes ADD COLUMN signature TEXT NOT NULL DEFAULT ''")
        if "forward_skip_spam" not in mb_cols:
            cur.execute("ALTER TABLE mailboxes ADD COLUMN forward_skip_spam INTEGER NOT NULL DEFAULT 1")

        dom_cols = {r["name"] for r in cur.execute("PRAGMA table_info(domains)").fetchall()}
        if "forward_skip_spam" not in dom_cols:
            cur.execute("ALTER TABLE domains ADD COLUMN forward_skip_spam INTEGER NOT NULL DEFAULT 1")

        inv_cols = {r["name"] for r in cur.execute("PRAGMA table_info(invite_codes)").fetchall()}
        if "allow_subdomain" not in inv_cols:
            cur.execute("ALTER TABLE invite_codes ADD COLUMN allow_subdomain INTEGER NOT NULL DEFAULT 0")
        if "subdomain" not in inv_cols:
            cur.execute("ALTER TABLE invite_codes ADD COLUMN subdomain TEXT NOT NULL DEFAULT ''")

        ban_cols = {r["name"] for r in cur.execute("PRAGMA table_info(ip_bans)").fetchall()}
        if "offense_count" not in ban_cols:
            cur.execute("ALTER TABLE ip_bans ADD COLUMN offense_count INTEGER NOT NULL DEFAULT 1")

        # Normalize legacy session roles safely
        cur.execute("UPDATE sessions SET role = 'super_admin' WHERE role = 'admin' AND (mailbox_email IS NULL OR mailbox_email = '')")
        cur.execute("UPDATE sessions SET role = 'user' WHERE role = 'mailbox'")
        cur.execute(
            """
            UPDATE sessions SET role = 'super_admin'
            WHERE role = 'admin' AND mailbox_email != ''
              AND LOWER(mailbox_email) IN (SELECT LOWER(email) FROM mailboxes WHERE role = 'super_admin')
            """
        )
        conn.commit()
    try:
        os.chmod(DB_PATH, 0o600)
    except OSError:
        pass


def get_setting(key: str, default: Any = None) -> Any:
    with db_conn() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    if not row:
        return default
    try:
        return json.loads(row["value"])
    except Exception:
        return row["value"]


def set_setting(key: str, value: Any) -> None:
    with db_conn() as conn:
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, json.dumps(value, ensure_ascii=False)),
        )
        conn.commit()


def get_secret_setting(key: str, default: str = "") -> str:
    enc = get_setting(key, "")
    if not enc:
        return default
    try:
        return decrypt_str(enc)
    except Exception:
        return default


def set_secret_setting(key: str, value: str) -> None:
    set_setting(key, encrypt_str(value) if value else "")


def create_session(
    username: str,
    pending_2fa: bool = False,
    ttl_seconds: int = 86400 * 7,
    role: str = "super_admin",
    mailbox_email: str = "",
) -> str:
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    with db_conn() as conn:
        conn.execute(
            "INSERT INTO sessions (token, username, pending_2fa, role, mailbox_email, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (token, username, 1 if pending_2fa else 0, role, mailbox_email.strip().lower(), now, now + ttl_seconds),
        )
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
        conn.commit()
    return token


def get_session(token: str) -> Optional[dict]:
    if not token:
        return None
    now = int(time.time())
    with db_conn() as conn:
        row = conn.execute("SELECT * FROM sessions WHERE token = ? AND expires_at > ?", (token, now)).fetchone()
    return dict(row) if row else None


def promote_session(token: str) -> None:
    with db_conn() as conn:
        conn.execute("UPDATE sessions SET pending_2fa = 0 WHERE token = ?", (token,))
        conn.commit()


def delete_session(token: str) -> None:
    with db_conn() as conn:
        conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
        conn.commit()


def delete_sessions_for_mailbox(email_addr: str) -> None:
    addr = email_addr.strip().lower()
    if not addr:
        return
    with db_conn() as conn:
        conn.execute("DELETE FROM sessions WHERE LOWER(mailbox_email) = ?", (addr,))
        conn.commit()


def delete_other_sessions_for_mailbox(email_addr: str, keep_token: str = "") -> None:
    addr = email_addr.strip().lower()
    if not addr:
        return
    with db_conn() as conn:
        if keep_token:
            conn.execute("DELETE FROM sessions WHERE LOWER(mailbox_email) = ? AND token != ?", (addr, keep_token))
        else:
            conn.execute("DELETE FROM sessions WHERE LOWER(mailbox_email) = ?", (addr,))
        conn.commit()


def delete_sessions_for_domain(domain: str) -> None:
    dom = domain.strip().lower()
    if not dom:
        return
    with db_conn() as conn:
        conn.execute(
            """
            DELETE FROM sessions
            WHERE LOWER(mailbox_email) IN (SELECT LOWER(email) FROM mailboxes WHERE LOWER(domain) = ?)
               OR LOWER(mailbox_email) LIKE ?
               OR LOWER(mailbox_email) LIKE ?
            """,
            (dom, f"%@{dom}", f"%@%.{dom}"),
        )
        conn.commit()


def delete_other_panel_admin_sessions(keep_token: str = "") -> None:
    with db_conn() as conn:
        if keep_token:
            conn.execute(
                "DELETE FROM sessions WHERE (mailbox_email IS NULL OR mailbox_email = '') AND token != ?",
                (keep_token,),
            )
        else:
            conn.execute("DELETE FROM sessions WHERE (mailbox_email IS NULL OR mailbox_email = '')")
        conn.commit()


def delete_other_super_admin_sessions(keep_token: str = "") -> None:
    with db_conn() as conn:
        if keep_token:
            conn.execute(
                "DELETE FROM sessions WHERE (role = 'super_admin' OR mailbox_email IS NULL OR mailbox_email = '') AND token != ?",
                (keep_token,),
            )
        else:
            conn.execute("DELETE FROM sessions WHERE (role = 'super_admin' OR mailbox_email IS NULL OR mailbox_email = '')")
        conn.commit()


def record_recent_sender(address: str) -> None:
    addr = address.strip().lower()
    if not addr or "@" not in addr:
        return
    with db_conn() as conn:
        conn.execute(
            "INSERT INTO recent_senders (address, used_at) VALUES (?, ?) ON CONFLICT(address) DO UPDATE SET used_at = excluded.used_at",
            (addr, int(time.time())),
        )
        conn.commit()
