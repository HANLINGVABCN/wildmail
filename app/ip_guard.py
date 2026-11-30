import ipaddress
import os
import threading
import time
from collections import defaultdict, deque
from typing import Any, Optional

import db


VALID_TRIGGERS = (
    "auth_fail",
    "2fa_fail",
    "api_unauth",
    "scan_404",
    "rate_limited",
    "http_4xx",
    "any_request",
    "path_match",
)

PROBE_PATH_FRAGMENTS = (
    "/.env",
    "/.git",
    "/wp-login",
    "/wp-admin",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/pma",
    "/admin.php",
    "/config.php",
    "/shell",
    "/actuator",
    "/cgi-bin",
    "/vendor/phpunit",
)


def default_rules() -> list[dict[str, Any]]:
    return [
        {
            "id": "rule_auth_fail",
            "name": "登录密码连续爆破",
            "enabled": True,
            "trigger": "auth_fail",
            "path_prefix": "",
            "window_sec": 600,
            "threshold": 5,
            "ban_minutes": 60,
        },
        {
            "id": "rule_2fa_fail",
            "name": "2FA 动态码连续错误",
            "enabled": True,
            "trigger": "2fa_fail",
            "path_prefix": "",
            "window_sec": 600,
            "threshold": 5,
            "ban_minutes": 120,
        },
        {
            "id": "rule_api_unauth",
            "name": "API / MCP 未授权 Token 爆破",
            "enabled": True,
            "trigger": "api_unauth",
            "path_prefix": "",
            "window_sec": 300,
            "threshold": 10,
            "ban_minutes": 60,
        },
        {
            "id": "rule_scan_404",
            "name": "高频 404 与敏感路径扫描",
            "enabled": True,
            "trigger": "scan_404",
            "path_prefix": "",
            "window_sec": 120,
            "threshold": 15,
            "ban_minutes": 1440,
        },
        {
            "id": "rule_rate_limited",
            "name": "高频触发接口限流 (429)",
            "enabled": True,
            "trigger": "rate_limited",
            "path_prefix": "",
            "window_sec": 300,
            "threshold": 8,
            "ban_minutes": 60,
        },
        {
            "id": "rule_req_flood",
            "name": "单 IP 高频请求洪水 (CC 防护)",
            "enabled": True,
            "trigger": "any_request",
            "path_prefix": "",
            "window_sec": 60,
            "threshold": 180,
            "ban_minutes": 30,
        },
    ]


def default_config() -> dict[str, Any]:
    return {
        "enabled": True,
        "log_all_requests": True,
        "log_retention_days": 30,
        "log_max_rows": 5000,
        "trust_loopback_exempt": True,
        "rules": default_rules(),
    }


def normalize_ip_or_cidr(raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        raise ValueError("IP 或网段不能为空")
    if "/" in s:
        net = ipaddress.ip_network(s, strict=False)
        return str(net)
    addr = ipaddress.ip_address(s)
    return str(addr)


def _ip_matches_entry(client_ip: str, entry: str) -> bool:
    if client_ip == entry:
        return True
    if "/" not in entry:
        return False
    try:
        addr = ipaddress.ip_address(client_ip)
        net = ipaddress.ip_network(entry, strict=False)
        return addr in net
    except ValueError:
        return False


def _is_loopback(ip_str: str) -> bool:
    if ip_str in ("127.0.0.1", "::1", "localhost"):
        return True
    try:
        return bool(ipaddress.ip_address(ip_str).is_loopback)
    except ValueError:
        return False


def sanitize_rule(r: dict[str, Any], idx: int) -> dict[str, Any]:
    rid = str(r.get("id") or f"rule_custom_{idx + 1}").strip()[:48]
    name = str(r.get("name") or f"自定义规则 {idx + 1}").strip()[:64]
    trigger = str(r.get("trigger") or "auth_fail").strip()
    if trigger not in VALID_TRIGGERS:
        raise ValueError(f"不支持的触发类型: {trigger}")
    path_prefix = str(r.get("path_prefix") or "").strip()[:120]
    if trigger == "path_match" and not path_prefix:
        raise ValueError(f"规则「{name}」选择了按路径匹配，必须填写路径前缀（例如 /api/public/）")
    window_sec = int(r.get("window_sec") or 60)
    threshold = int(r.get("threshold") or 5)
    ban_minutes = int(r.get("ban_minutes") if r.get("ban_minutes") is not None else 60)
    if window_sec < 5 or window_sec > 86400:
        raise ValueError(f"规则「{name}」时间窗口需在 5~86400 秒之间")
    if threshold < 1 or threshold > 100000:
        raise ValueError(f"规则「{name}」触发次数需在 1~100000 次之间")
    if ban_minutes < 0 or ban_minutes > 525600:
        raise ValueError(f"规则「{name}」封禁时长需在 0~525600 分钟之间（0 表示永久）")
    return {
        "id": rid,
        "name": name,
        "enabled": bool(r.get("enabled", True)),
        "trigger": trigger,
        "path_prefix": path_prefix,
        "window_sec": window_sec,
        "threshold": threshold,
        "ban_minutes": ban_minutes,
    }


def sanitize_config(raw: dict[str, Any]) -> dict[str, Any]:
    base = default_config()
    enabled = bool(raw.get("enabled", base["enabled"]))
    log_all = bool(raw.get("log_all_requests", base["log_all_requests"]))
    trust_lo = bool(raw.get("trust_loopback_exempt", base["trust_loopback_exempt"]))
    retention_days = int(raw.get("log_retention_days") or base["log_retention_days"])
    max_rows = int(raw.get("log_max_rows") or base["log_max_rows"])
    retention_days = max(1, min(365, retention_days))
    max_rows = max(500, min(50000, max_rows))
    raw_rules = raw.get("rules")
    if not isinstance(raw_rules, list):
        rules = default_rules()
    else:
        if len(raw_rules) > 50:
            raise ValueError("最多支持配置 50 条封禁规则")
        rules = [sanitize_rule(item, i) for i, item in enumerate(raw_rules) if isinstance(item, dict)]
    return {
        "enabled": enabled,
        "log_all_requests": log_all,
        "log_retention_days": retention_days,
        "log_max_rows": max_rows,
        "trust_loopback_exempt": trust_lo,
        "rules": rules,
    }


class IPGuard:
    """Thread-safe IP access logger, configurable rule-based auto-banner, and blacklist/whitelist firewall."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._loaded = False
        self._config: dict[str, Any] = default_config()
        self._bans: dict[str, dict[str, Any]] = {}
        self._whitelist: dict[str, dict[str, Any]] = {}
        self._rule_hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._last_block_log: dict[str, float] = {}
        self._write_count = 0
        self._last_gc = time.monotonic()

    def reload(self) -> None:
        with self._lock:
            saved = db.get_setting("ip_guard_config")
            if isinstance(saved, dict):
                try:
                    self._config = sanitize_config(saved)
                except Exception:
                    self._config = default_config()
            else:
                self._config = default_config()

            now = int(time.time())
            conn = db.get_conn()
            ban_rows = conn.execute("SELECT * FROM ip_bans").fetchall()
            wl_rows = conn.execute("SELECT * FROM ip_whitelist").fetchall()
            conn.close()

            self._bans = {}
            for r in ban_rows:
                d = dict(r)
                if d["expires_at"] == 0 or d["expires_at"] > now:
                    self._bans[d["ip"]] = d
            self._whitelist = {r["ip"]: dict(r) for r in wl_rows}
            self._loaded = True

    def _ensure_loaded(self) -> None:
        if not self._loaded:
            self.reload()

    def is_env_disabled(self) -> bool:
        return os.getenv("WILDMAIL_DISABLE_IP_BAN", "").strip().lower() in ("1", "true", "yes")

    def get_config(self) -> dict[str, Any]:
        self._ensure_loaded()
        with self._lock:
            return dict(self._config, rules=[dict(r) for r in self._config["rules"]])

    def save_config(self, raw: dict[str, Any]) -> dict[str, Any]:
        cfg = sanitize_config(raw)
        db.set_setting("ip_guard_config", cfg)
        with self._lock:
            self._config = cfg
            self._loaded = True
        return self.get_config()

    def is_whitelisted(self, client_ip: str) -> bool:
        self._ensure_loaded()
        with self._lock:
            if self._config.get("trust_loopback_exempt", True) and _is_loopback(client_ip):
                return True
            for entry in self._whitelist.keys():
                if _ip_matches_entry(client_ip, entry):
                    return True
        return False

    def check_ban(self, client_ip: str) -> Optional[dict[str, Any]]:
        if not client_ip or client_ip == "unknown" or self.is_env_disabled():
            return None
        self._ensure_loaded()
        if self.is_whitelisted(client_ip):
            return None

        now = int(time.time())
        matched_key = ""
        matched_ban: Optional[dict[str, Any]] = None
        expired_keys: list[str] = []

        with self._lock:
            for entry, rec in self._bans.items():
                if rec["expires_at"] > 0 and rec["expires_at"] <= now:
                    expired_keys.append(entry)
                    continue
                if _ip_matches_entry(client_ip, entry):
                    matched_key = entry
                    rec["hit_count"] = int(rec.get("hit_count") or 0) + 1
                    matched_ban = dict(rec)
                    break
            for k in expired_keys:
                self._bans.pop(k, None)

        if expired_keys:
            # Keep expired bans in SQLite as history (status shown as '已过期' in UI); only evict from active memory cache
            pass

        if matched_key:
            try:
                conn = db.get_conn()
                conn.execute("UPDATE ip_bans SET hit_count = hit_count + 1 WHERE ip = ?", (matched_key,))
                conn.commit()
                conn.close()
            except Exception:
                pass

        return matched_ban

    def should_log_blocked(self, client_ip: str) -> bool:
        now = time.monotonic()
        with self._lock:
            last = self._last_block_log.get(client_ip, 0.0)
            if now - last < 30.0:
                return False
            self._last_block_log[client_ip] = now
            if len(self._last_block_log) > 5000:
                self._last_block_log.clear()
            return True

    def ban_ip(
        self,
        ip_raw: str,
        reason: str = "",
        source: str = "manual",
        rule_name: str = "",
        ban_minutes: int = 60,
    ) -> dict[str, Any]:
        self._ensure_loaded()
        norm = normalize_ip_or_cidr(ip_raw)
        now = int(time.time())
        mins = max(0, min(525600, int(ban_minutes)))
        expires_at = 0 if mins == 0 else now + mins * 60
        reason_clean = (reason or "").strip()[:240]
        rule_clean = (rule_name or "").strip()[:80]

        conn = db.get_conn()
        conn.execute(
            """
            INSERT INTO ip_bans (ip, reason, source, rule_name, hit_count, created_at, expires_at)
            VALUES (?, ?, ?, ?, 0, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
              reason = excluded.reason,
              source = excluded.source,
              rule_name = excluded.rule_name,
              created_at = excluded.created_at,
              expires_at = excluded.expires_at
            """,
            (norm, reason_clean, source, rule_clean, now, expires_at),
        )
        row = conn.execute("SELECT * FROM ip_bans WHERE ip = ?", (norm,)).fetchone()
        conn.commit()
        conn.close()

        rec = dict(row)
        with self._lock:
            self._bans[norm] = rec
        return rec

    def unban_ip(self, ip_raw: str) -> bool:
        self._ensure_loaded()
        target = (ip_raw or "").strip()
        try:
            norm = normalize_ip_or_cidr(target)
        except ValueError:
            norm = target
        conn = db.get_conn()
        cur = conn.execute("DELETE FROM ip_bans WHERE ip = ? OR ip = ?", (norm, target))
        deleted = cur.rowcount > 0
        conn.commit()
        conn.close()
        with self._lock:
            self._bans.pop(norm, None)
            self._bans.pop(target, None)
            # Clear sliding-window hit counters for this IP so it starts fresh
            dead = [k for k in self._rule_hits.keys() if k[1] == norm or k[1] == target]
            for k in dead:
                self._rule_hits.pop(k, None)
        return deleted

    def clear_bans(self, mode: str = "expired") -> int:
        self._ensure_loaded()
        now = int(time.time())
        conn = db.get_conn()
        if mode == "auto":
            cur = conn.execute("DELETE FROM ip_bans WHERE source = 'auto'")
        elif mode == "all":
            cur = conn.execute("DELETE FROM ip_bans")
        else:
            cur = conn.execute("DELETE FROM ip_bans WHERE expires_at > 0 AND expires_at <= ?", (now,))
        cnt = cur.rowcount
        conn.commit()
        conn.close()
        self.reload()
        return cnt

    def list_bans(self) -> list[dict[str, Any]]:
        self._ensure_loaded()
        now = int(time.time())
        conn = db.get_conn()
        rows = conn.execute("SELECT * FROM ip_bans ORDER BY created_at DESC").fetchall()
        conn.close()
        res = []
        active_map: dict[str, dict[str, Any]] = {}
        for r in rows:
            d = dict(r)
            is_active = (d["expires_at"] == 0) or (d["expires_at"] > now)
            d["is_active"] = is_active
            if d["expires_at"] == 0:
                d["remaining_sec"] = -1
            elif is_active:
                d["remaining_sec"] = max(1, d["expires_at"] - now)
            else:
                d["remaining_sec"] = 0
            if is_active:
                active_map[d["ip"]] = d
            res.append(d)
        # Active bans first, then expired history by newest
        res.sort(key=lambda x: (0 if x["is_active"] else 1, -int(x.get("created_at") or 0)))
        with self._lock:
            self._bans = active_map
        return res

    def is_ip_currently_banned(self, client_ip: str) -> bool:
        if not client_ip or client_ip == "unknown":
            return False
        self._ensure_loaded()
        now = int(time.time())
        with self._lock:
            for entry, rec in self._bans.items():
                if rec["expires_at"] > 0 and rec["expires_at"] <= now:
                    continue
                if _ip_matches_entry(client_ip, entry):
                    return True
        return False

    def add_whitelist(self, ip_raw: str, note: str = "") -> dict[str, Any]:
        self._ensure_loaded()
        norm = normalize_ip_or_cidr(ip_raw)
        now = int(time.time())
        note_clean = (note or "").strip()[:120]
        conn = db.get_conn()
        conn.execute(
            """
            INSERT INTO ip_whitelist (ip, note, created_at) VALUES (?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET note = excluded.note
            """,
            (norm, note_clean, now),
        )
        # Auto-unban exact entry if currently banned
        conn.execute("DELETE FROM ip_bans WHERE ip = ?", (norm,))
        row = conn.execute("SELECT * FROM ip_whitelist WHERE ip = ?", (norm,)).fetchone()
        conn.commit()
        conn.close()
        rec = dict(row)
        with self._lock:
            self._whitelist[norm] = rec
            self._bans.pop(norm, None)
        return rec

    def remove_whitelist(self, ip_raw: str) -> bool:
        self._ensure_loaded()
        target = (ip_raw or "").strip()
        try:
            norm = normalize_ip_or_cidr(target)
        except ValueError:
            norm = target
        conn = db.get_conn()
        cur = conn.execute("DELETE FROM ip_whitelist WHERE ip = ? OR ip = ?", (norm, target))
        deleted = cur.rowcount > 0
        conn.commit()
        conn.close()
        with self._lock:
            self._whitelist.pop(norm, None)
            self._whitelist.pop(target, None)
        return deleted

    def list_whitelist(self) -> list[dict[str, Any]]:
        self._ensure_loaded()
        conn = db.get_conn()
        rows = conn.execute("SELECT * FROM ip_whitelist ORDER BY created_at DESC").fetchall()
        conn.close()
        res = [dict(r) for r in rows]
        with self._lock:
            self._whitelist = {d["ip"]: d for d in res}
        return res

    def classify_event(self, path: str, status_code: int) -> str:
        low_path = (path or "").lower()
        if status_code == 429:
            return "rate_limited"
        if low_path == "/api/auth/login" and status_code == 401:
            return "auth_fail"
        if low_path == "/api/auth/verify-2fa" and status_code == 401:
            return "2fa_fail"
        if (low_path.startswith("/api/v1/") or low_path.startswith("/mcp")) and status_code == 401:
            return "api_unauth"
        if status_code == 404:
            return "scan_404"
        if status_code == 403 and any(frag in low_path for frag in PROBE_PATH_FRAGMENTS):
            return "scan_404"
        if status_code == 403 and low_path == "/api/setup/admin":
            return "scan_404"
        return "access"

    def log_event(
        self,
        ip: str,
        method: str,
        path: str,
        status_code: int,
        event_type: str = "access",
        username: str = "",
        user_agent: str = "",
        detail: str = "",
        latency_ms: int = 0,
    ) -> None:
        self._ensure_loaded()
        with self._lock:
            log_all = bool(self._config.get("log_all_requests", True))
            retention_days = int(self._config.get("log_retention_days", 30))
            max_rows = int(self._config.get("log_max_rows", 5000))
            self._write_count += 1
            do_prune = (self._write_count % 100) == 0

        if not log_all and event_type == "access" and status_code < 400:
            return

        now = int(time.time())
        try:
            conn = db.get_conn()
            conn.execute(
                """
                INSERT INTO ip_access_logs
                  (ip, method, path, status_code, event_type, username, user_agent, detail, latency_ms, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    (ip or "unknown")[:64],
                    (method or "GET")[:12],
                    (path or "/")[:240],
                    int(status_code),
                    (event_type or "access")[:32],
                    (username or "")[:120],
                    (user_agent or "")[:200],
                    (detail or "")[:240],
                    max(0, int(latency_ms)),
                    now,
                ),
            )
            if do_prune:
                cutoff = now - retention_days * 86400
                conn.execute("DELETE FROM ip_access_logs WHERE created_at < ?", (cutoff,))
                conn.execute(
                    """
                    DELETE FROM ip_access_logs
                    WHERE id NOT IN (
                        SELECT id FROM ip_access_logs ORDER BY id DESC LIMIT ?
                    )
                    """,
                    (max_rows,),
                )
            conn.commit()
            conn.close()
        except Exception:
            pass

    def evaluate_rules(
        self,
        client_ip: str,
        event_type: str,
        path: str,
        status_code: int,
        user_agent: str = "",
    ) -> Optional[dict[str, Any]]:
        if not client_ip or client_ip == "unknown" or self.is_env_disabled():
            return None
        self._ensure_loaded()
        if self.is_whitelisted(client_ip):
            return None

        now_mono = time.monotonic()
        triggered_rule: Optional[dict[str, Any]] = None
        hit_count = 0

        with self._lock:
            if not self._config.get("enabled", True):
                return None

            # Periodic GC of old sliding-window buckets
            if (now_mono - self._last_gc) > 300.0 or len(self._rule_hits) > 10000:
                self._last_gc = now_mono
                dead = []
                for k, dq in self._rule_hits.items():
                    while dq and (now_mono - dq[0]) > 86400.0:
                        dq.popleft()
                    if not dq:
                        dead.append(k)
                for k in dead:
                    self._rule_hits.pop(k, None)

            for rule in self._config.get("rules", []):
                if not rule.get("enabled", True):
                    continue
                trig = rule.get("trigger", "")
                prefix = (rule.get("path_prefix") or "").strip()
                if prefix and not (path or "").startswith(prefix):
                    continue

                matched = False
                if trig == "any_request":
                    matched = True
                elif trig == "path_match":
                    matched = bool(prefix and (path or "").startswith(prefix))
                elif trig == "http_4xx":
                    matched = 400 <= int(status_code) < 500
                elif trig == event_type:
                    matched = True

                if not matched:
                    continue

                rid = str(rule.get("id") or rule.get("name"))
                win = float(rule.get("window_sec") or 60)
                thresh = int(rule.get("threshold") or 5)
                dq = self._rule_hits[(rid, client_ip)]
                cutoff = now_mono - win
                while dq and dq[0] < cutoff:
                    dq.popleft()
                dq.append(now_mono)
                if len(dq) >= thresh:
                    triggered_rule = dict(rule)
                    hit_count = len(dq)
                    dq.clear()
                    break

        if not triggered_rule:
            return None

        ban_mins = int(triggered_rule.get("ban_minutes") or 0)
        rname = triggered_rule.get("name") or triggered_rule.get("id") or "auto-rule"
        win_s = int(triggered_rule.get("window_sec") or 60)
        dur_txt = "永久封禁" if ban_mins == 0 else f"封禁 {ban_mins} 分钟"
        reason = f"触发规则「{rname}」：{win_s}秒内命中 {hit_count} 次（{dur_txt}）"
        ban_rec = self.ban_ip(
            client_ip,
            reason=reason,
            source="auto",
            rule_name=rname,
            ban_minutes=ban_mins,
        )
        self.log_event(
            ip=client_ip,
            method="AUTO",
            path=path,
            status_code=403,
            event_type="auto_ban",
            user_agent=user_agent,
            detail=reason,
            latency_ms=0,
        )
        return ban_rec

    def query_logs(
        self,
        ip: str = "",
        event_type: str = "",
        search: str = "",
        page: int = 1,
        page_size: int = 50,
    ) -> dict[str, Any]:
        self._ensure_loaded()
        p = max(1, int(page))
        ps = max(10, min(200, int(page_size)))
        where = []
        params: list[Any] = []
        ip_q = ip.strip()
        if ip_q:
            cidr_prefix = ""
            if "/" in ip_q:
                try:
                    net = ipaddress.ip_network(ip_q, strict=False)
                    if net.version == 4:
                        parts = str(net.network_address).split(".")
                        if net.prefixlen == 24:
                            cidr_prefix = ".".join(parts[:3]) + "."
                        elif net.prefixlen == 16:
                            cidr_prefix = ".".join(parts[:2]) + "."
                        elif net.prefixlen == 8:
                            cidr_prefix = parts[0] + "."
                except ValueError:
                    pass
            if cidr_prefix:
                where.append("(ip LIKE ? OR ip = ?)")
                params.extend([f"{cidr_prefix}%", ip_q])
            else:
                where.append("ip LIKE ?")
                params.append(f"%{ip_q}%")
        if event_type.strip():
            where.append("event_type = ?")
            params.append(event_type.strip())
        if search.strip():
            q = f"%{search.strip()}%"
            where.append("(path LIKE ? OR username LIKE ? OR user_agent LIKE ? OR detail LIKE ? OR ip LIKE ?)")
            params.extend([q, q, q, q, q])
        clause = f"WHERE {' AND '.join(where)}" if where else ""
        conn = db.get_conn()
        total = conn.execute(f"SELECT COUNT(*) AS c FROM ip_access_logs {clause}", params).fetchone()["c"]
        rows = conn.execute(
            f"SELECT * FROM ip_access_logs {clause} ORDER BY id DESC LIMIT ? OFFSET ?",
            params + [ps, (p - 1) * ps],
        ).fetchall()
        conn.close()
        return {
            "logs": [dict(r) for r in rows],
            "total": int(total),
            "page": p,
            "page_size": ps,
            "has_more": (p * ps) < int(total),
        }

    def clear_logs(self) -> int:
        conn = db.get_conn()
        cur = conn.execute("DELETE FROM ip_access_logs")
        cnt = cur.rowcount
        conn.commit()
        conn.close()
        return cnt

    def get_stats(self) -> dict[str, Any]:
        self._ensure_loaded()
        now = int(time.time())
        since_24h = now - 86400
        conn = db.get_conn()
        total_24h = int(
            conn.execute("SELECT COUNT(*) AS c FROM ip_access_logs WHERE created_at >= ?", (since_24h,)).fetchone()["c"]
        )
        suspicious_24h = int(
            conn.execute(
                "SELECT COUNT(*) AS c FROM ip_access_logs WHERE created_at >= ? AND event_type != 'access'",
                (since_24h,),
            ).fetchone()["c"]
        )
        blocked_24h = int(
            conn.execute(
                "SELECT COUNT(*) AS c FROM ip_access_logs WHERE created_at >= ? AND event_type IN ('banned_block', 'auto_ban')",
                (since_24h,),
            ).fetchone()["c"]
        )
        # Reconcile throttled banned_block hits from ip_bans so total/alert/blocked counts are always >= real hit_count
        logged_blocks_by_ip = {
            r["ip"]: int(r["c"])
            for r in conn.execute(
                "SELECT ip, COUNT(*) AS c FROM ip_access_logs WHERE created_at >= ? AND event_type = 'banned_block' GROUP BY ip",
                (since_24h,),
            ).fetchall()
        }
        ban_rows = conn.execute("SELECT ip, hit_count, created_at FROM ip_bans").fetchall()
        extra_by_ip: dict[str, int] = {}
        extra_total = 0
        for b in ban_rows:
            bhits = int(b["hit_count"] or 0)
            if bhits > 0:
                logged = logged_blocks_by_ip.get(b["ip"], 0)
                delta = max(0, bhits - logged)
                if delta > 0:
                    extra_by_ip[b["ip"]] = delta
                    extra_total += delta

        top_rows = conn.execute(
            """
            SELECT ip,
                   COUNT(*) AS req_count,
                   SUM(CASE WHEN event_type != 'access' THEN 1 ELSE 0 END) AS alert_count,
                   MAX(created_at) AS last_seen
            FROM ip_access_logs
            WHERE created_at >= ?
            GROUP BY ip
            ORDER BY alert_count DESC, req_count DESC
            LIMIT 30
            """,
            (since_24h,),
        ).fetchall()
        conn.close()

        top_ips = []
        for r in top_rows:
            d = dict(r)
            delta = extra_by_ip.get(d["ip"], 0)
            d["req_count"] = int(d["req_count"] or 0) + delta
            d["alert_count"] = int(d["alert_count"] or 0) + delta
            d["is_banned"] = self.is_ip_currently_banned(d["ip"])
            top_ips.append(d)
        top_ips.sort(key=lambda x: (-x["alert_count"], -x["req_count"]))

        return {
            "total_24h": total_24h + extra_total,
            "suspicious_24h": suspicious_24h + extra_total,
            "blocked_24h": blocked_24h + extra_total,
            "top_ips": top_ips,
        }


ip_guard = IPGuard()
