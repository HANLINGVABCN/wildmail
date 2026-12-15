import ipaddress
import os
import re
import threading
import time
from collections import defaultdict, deque
from typing import Any, Optional

import db
import security


VALID_TRIGGERS = (
    "probe_trap",
    "ua_match",
    "auth_fail",
    "2fa_fail",
    "api_unauth",
    "scan_404",
    "rate_limited",
    "http_4xx",
    "any_request",
    "path_match",
)

VALID_IP_MODES = ("direct", "proxy", "cloudflare")

DEFAULT_TRUSTED_PROXIES = "127.0.0.1,::1,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16"

# Official Cloudflare IPv4/IPv6 edge ranges (prevents CF-Connecting-IP spoofing on direct origin hits)
_CLOUDFLARE_NETS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
        "2400:cb00::/32",
        "2606:4700::/32",
        "2803:f800::/32",
        "2405:b500::/32",
        "2405:8100::/32",
        "2a06:98c0::/29",
        "2c0f:f248::/32",
    )
)

DEFAULT_UA_KEYWORDS = (
    "modatscanner|zgrab|censys|shodan|nuclei|masscan|sqlmap|nikto|"
    "gobuster|dirbuster|wpscan|acunetix|nessus|openvas|ffuf|httpx"
)

PROBE_PATH_FRAGMENTS = (
    "/.env",
    "/.git",
    "/.svn",
    "/.hg",
    "/.htaccess",
    "/.htpasswd",
    "/.aws",
    "/.ds_store",
    "/wp-login",
    "/wp-admin",
    "/wp-content",
    "/wp-includes",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/pma",
    "/admin.php",
    "/config.php",
    "/setup.php",
    "/info.php",
    "/phpinfo",
    "/shell",
    "/actuator",
    "/cgi-bin",
    "/vendor/phpunit",
    "/boaform",
    "/solr/",
    "/geoserver",
    "/jenkins",
    "/manager/html",
    "/autodiscover/autodiscover.xml",
    "/ecp/",
    "/telescope/",
    "/debug/default/view",
    "/server-status",
)


def default_rules() -> list[dict[str, Any]]:
    return [
        {
            "id": "rule_probe_trap",
            "name": "敏感路径蜜罐 (秒封)",
            "enabled": True,
            "trigger": "probe_trap",
            "path_prefix": "",
            "window_sec": 300,
            "threshold": 1,
            "ban_minutes": 0,
        },
        {
            "id": "rule_ua_scanner",
            "name": "已知扫描器 / 测绘爬虫 (UA)",
            "enabled": True,
            "trigger": "ua_match",
            "path_prefix": DEFAULT_UA_KEYWORDS,
            "window_sec": 300,
            "threshold": 1,
            "ban_minutes": 0,
        },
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
            "name": "高频 404 路径扫描",
            "enabled": True,
            "trigger": "scan_404",
            "path_prefix": "",
            "window_sec": 120,
            "threshold": 10,
            "ban_minutes": 1440,
        },
        {
            "id": "rule_rate_limited",
            "name": "高频触发接口限流 (429)",
            "enabled": True,
            "trigger": "rate_limited",
            "path_prefix": "",
            "window_sec": 300,
            "threshold": 3,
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
        "protect_private_ips": True,
        "client_ip_mode": "proxy",
        "trusted_proxies": DEFAULT_TRUSTED_PROXIES,
        "escalate_repeat_offenders": True,
        "subnet_auto_ban_enabled": True,
        "subnet_auto_ban_threshold": 3,
        "subnet_auto_ban_minutes": 1440,
        "sync_stalwart_blocklist": True,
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


_PRIVATE_EXEMPT_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def is_private_or_loopback(ip_str: str) -> bool:
    s = (ip_str or "").strip()
    if not s:
        return False
    if s.lower() == "localhost":
        return True
    try:
        if "/" in s:
            net = ipaddress.ip_network(s, strict=False)
            return any(net.version == p.version and net.subnet_of(p) for p in _PRIVATE_EXEMPT_NETS)
        addr = ipaddress.ip_address(s)
        return any(addr.version == p.version and addr in p for p in _PRIVATE_EXEMPT_NETS)
    except ValueError:
        return False


def _is_loopback(ip_str: str) -> bool:
    if ip_str in ("127.0.0.1", "::1", "localhost"):
        return True
    try:
        return bool(ipaddress.ip_address(ip_str).is_loopback)
    except ValueError:
        return False


def _ip_matches_entry(client_ip: str, entry: str) -> bool:
    if client_ip == entry:
        return True
    try:
        left = ipaddress.ip_network(client_ip, strict=False) if "/" in client_ip else ipaddress.ip_network(f"{ipaddress.ip_address(client_ip)}/{ipaddress.ip_address(client_ip).max_prefixlen}", strict=False)
        right = ipaddress.ip_network(entry, strict=False) if "/" in entry else ipaddress.ip_network(f"{ipaddress.ip_address(entry)}/{ipaddress.ip_address(entry).max_prefixlen}", strict=False)
        return left.version == right.version and left.overlaps(right)
    except ValueError:
        return False


def _parse_proxy_networks(raw: str) -> list[Any]:
    out = []
    for tok in re.split(r"[\s,;]+", (raw or "").strip()):
        tok = tok.strip()
        if not tok:
            continue
        try:
            if "/" in tok:
                out.append(ipaddress.ip_network(tok, strict=False))
            else:
                addr = ipaddress.ip_address(tok)
                out.append(ipaddress.ip_network(f"{addr}/{addr.max_prefixlen}", strict=False))
        except ValueError:
            continue
    return out


def _ip_in_networks(ip_str: str, nets: list[Any]) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return ip_str.strip().lower() == "localhost"
    for n in nets:
        try:
            if addr in n:
                return True
        except TypeError:
            continue
    return False


def _parse_valid_ip(raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return ""


def _match_ua_keywords(user_agent: str, pattern_raw: str) -> Optional[str]:
    tokens = [t.strip().lower() for t in re.split(r"[|,\n]+", pattern_raw or "") if t.strip()]
    if not tokens:
        return None
    ua_low = (user_agent or "").strip().lower()
    for kw in tokens:
        if kw in ("<empty>", "empty", "blank"):
            if not ua_low:
                return "<empty>"
        elif kw in ua_low:
            return kw
    return None


def sanitize_rule(r: dict[str, Any], idx: int) -> dict[str, Any]:
    rid = str(r.get("id") or f"rule_custom_{idx + 1}").strip()[:48]
    name = str(r.get("name") or f"自定义规则 {idx + 1}").strip()[:64]
    trigger = str(r.get("trigger") or "auth_fail").strip()
    if trigger not in VALID_TRIGGERS:
        raise ValueError(f"不支持的触发类型: {trigger}")
    path_prefix = str(r.get("path_prefix") or "").strip()[:400]
    if trigger == "path_match" and not path_prefix:
        raise ValueError(f"规则「{name}」选择了按路径匹配，必须填写路径前缀（例如 /api/public/）")
    if trigger == "ua_match" and not path_prefix:
        raise ValueError(f"规则「{name}」选择了 User-Agent 匹配，必须填写关键词（多个用 | 隔开，或填 <empty>）")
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
    protect_priv = bool(raw.get("protect_private_ips", base["protect_private_ips"]))
    ip_mode = str(raw.get("client_ip_mode") or base["client_ip_mode"]).strip().lower()
    if ip_mode not in VALID_IP_MODES:
        ip_mode = "direct"
    trusted_proxies = str(
        raw.get("trusted_proxies") if raw.get("trusted_proxies") is not None else base["trusted_proxies"]
    ).strip()[:600]
    escalate = bool(raw.get("escalate_repeat_offenders", base["escalate_repeat_offenders"]))
    sub_en = bool(raw.get("subnet_auto_ban_enabled", base["subnet_auto_ban_enabled"]))
    sub_thr = max(2, min(50, int(raw.get("subnet_auto_ban_threshold") or base["subnet_auto_ban_threshold"])))
    sub_min = max(0, min(525600, int(raw.get("subnet_auto_ban_minutes") if raw.get("subnet_auto_ban_minutes") is not None else base["subnet_auto_ban_minutes"])))
    sync_st = bool(raw.get("sync_stalwart_blocklist", base["sync_stalwart_blocklist"]))
    retention_days = max(1, min(365, int(raw.get("log_retention_days") or base["log_retention_days"])))
    max_rows = max(500, min(50000, int(raw.get("log_max_rows") or base["log_max_rows"])))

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
        "protect_private_ips": protect_priv,
        "client_ip_mode": ip_mode,
        "trusted_proxies": trusted_proxies or DEFAULT_TRUSTED_PROXIES,
        "escalate_repeat_offenders": escalate,
        "subnet_auto_ban_enabled": sub_en,
        "subnet_auto_ban_threshold": sub_thr,
        "subnet_auto_ban_minutes": sub_min,
        "sync_stalwart_blocklist": sync_st,
        "rules": rules,
    }


class IPGuard:
    """Thread-safe IP access logger (batched async flush), rule-based auto-banner, subnet defense & firewall."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._flush_lock = threading.Lock()
        self._flush_event = threading.Event()
        self._flusher_started = False
        self._loaded = False
        self._config: dict[str, Any] = default_config()
        self._proxy_nets: list[Any] = _parse_proxy_networks(DEFAULT_TRUSTED_PROXIES)
        self._bans: dict[str, dict[str, Any]] = {}
        self._whitelist: dict[str, dict[str, Any]] = {}
        self._rule_hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._last_block_log: dict[str, float] = {}
        self._log_queue: deque[tuple[Any, ...]] = deque(maxlen=20000)
        self._pending_hits: dict[str, int] = defaultdict(int)
        self._flushed_batches = 0
        self._last_gc = time.monotonic()

    def _ensure_flusher(self) -> None:
        if self._flusher_started:
            return
        with self._lock:
            if self._flusher_started:
                return
            self._flusher_started = True
            t = threading.Thread(target=self._flush_loop, name="ip-guard-flusher", daemon=True)
            t.start()

    def _flush_loop(self) -> None:
        while True:
            self._flush_event.wait(timeout=1.5)
            self._flush_event.clear()
            try:
                self.flush()
            except Exception:
                pass

    def flush(self) -> None:
        """Persist buffered access logs and batched hit_count increments in a single SQLite transaction."""
        with self._flush_lock:
            with self._lock:
                logs_batch = list(self._log_queue)
                self._log_queue.clear()
                hits_batch = dict(self._pending_hits)
                self._pending_hits.clear()
                retention_days = int(self._config.get("log_retention_days", 30))
                max_rows = int(self._config.get("log_max_rows", 5000))

            if not logs_batch and not hits_batch:
                return

            try:
                with db.db_conn() as conn:
                    if logs_batch:
                        conn.executemany(
                            """
                            INSERT INTO ip_access_logs
                              (ip, method, path, status_code, event_type, username, user_agent, detail, latency_ms, created_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            logs_batch,
                        )
                    if hits_batch:
                        conn.executemany(
                            "UPDATE ip_bans SET hit_count = hit_count + ? WHERE ip = ?",
                            [(cnt, ip_k) for ip_k, cnt in hits_batch.items()],
                        )
                    self._flushed_batches += 1
                    if logs_batch and (self._flushed_batches % 20 == 0 or len(logs_batch) >= 200):
                        cutoff = int(time.time()) - retention_days * 86400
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
            except Exception:
                # Restore unsaved batch safely so transient SQLite contention never drops logs or hit counts
                with self._lock:
                    for item in reversed(logs_batch):
                        if len(self._log_queue) < (self._log_queue.maxlen or 20000):
                            self._log_queue.appendleft(item)
                    for ip_k, cnt in hits_batch.items():
                        self._pending_hits[ip_k] += cnt

    def reload(self) -> None:
        self.flush()
        with self._lock:
            saved = db.get_setting("ip_guard_config")
            if isinstance(saved, dict):
                try:
                    self._config = sanitize_config(saved)
                except Exception:
                    self._config = default_config()
            else:
                self._config = default_config()
            self._proxy_nets = _parse_proxy_networks(self._config.get("trusted_proxies", DEFAULT_TRUSTED_PROXIES))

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
        self._ensure_flusher()

    def _ensure_loaded(self) -> None:
        if not self._loaded:
            self.reload()

    def is_env_disabled(self) -> bool:
        return os.getenv("WILDMAIL_DISABLE_IP_BAN", "").strip().lower() in ("1", "true", "yes")

    def is_trusted_proxy_peer(self, peer_ip: str) -> bool:
        """True if direct TCP peer is in trusted_proxies and client_ip_mode is not direct."""
        self._ensure_loaded()
        peer_clean = _parse_valid_ip(peer_ip) or (peer_ip or "").strip()
        with self._lock:
            mode = self._config.get("client_ip_mode", "proxy")
            proxy_nets = list(self._proxy_nets)
        if mode == "direct":
            return False
        return _ip_in_networks(peer_clean, proxy_nets)

    def resolve_client_ip(self, request: Any) -> str:
        """Resolve real client IP safely according to client_ip_mode (direct / proxy / cloudflare)."""
        peer = (request.client.host if getattr(request, "client", None) else "") or ""
        peer_clean = _parse_valid_ip(peer) or (peer.strip() or "unknown")[:64]

        try:
            self._ensure_loaded()
            with self._lock:
                mode = self._config.get("client_ip_mode", "proxy")
                proxy_nets = list(self._proxy_nets)
        except Exception:
            return peer_clean

        if mode == "direct":
            return peer_clean

        headers = getattr(request, "headers", None) or {}
        peer_is_cf = _ip_in_networks(peer_clean, list(_CLOUDFLARE_NETS))
        peer_is_proxy = _ip_in_networks(peer_clean, proxy_nets)

        if not peer_is_proxy and not (mode == "cloudflare" and peer_is_cf):
            return peer_clean

        # Rightmost untrusted IP in X-Forwarded-For prevents client-side XFF header spoofing
        xff = (headers.get("x-forwarded-for") or "").strip()
        xff_parts = [_parse_valid_ip(p) for p in xff.split(",")] if xff else []
        xff_parts = [p for p in xff_parts if p]
        rightmost_untrusted = ""
        for cand in reversed(xff_parts):
            if not _ip_in_networks(cand, proxy_nets):
                rightmost_untrusted = cand
                break
        if not rightmost_untrusted and xff_parts:
            rightmost_untrusted = xff_parts[-1]

        xri = _parse_valid_ip(headers.get("x-real-ip", ""))

        if mode == "cloudflare":
            # Only trust CF-Connecting-IP when request actually arrived from a Cloudflare edge IP
            # (either directly or via local reverse proxy whose upstream was a Cloudflare edge IP).
            upstream_ip = peer_clean if peer_is_cf else (rightmost_untrusted or xri)
            if upstream_ip and _ip_in_networks(upstream_ip, list(_CLOUDFLARE_NETS)):
                cf_ip = _parse_valid_ip(headers.get("cf-connecting-ip", ""))
                if cf_ip:
                    return cf_ip

        if rightmost_untrusted:
            return rightmost_untrusted
        if xri:
            return xri

        return peer_clean

    def get_config(self) -> dict[str, Any]:
        self._ensure_loaded()
        with self._lock:
            return dict(self._config, rules=[dict(r) for r in self._config["rules"]])

    def save_config(self, raw: dict[str, Any]) -> dict[str, Any]:
        cfg = sanitize_config(raw)
        db.set_setting("ip_guard_config", cfg)
        with self._lock:
            self._config = cfg
            self._proxy_nets = _parse_proxy_networks(cfg.get("trusted_proxies", DEFAULT_TRUSTED_PROXIES))
            self._loaded = True
        return self.get_config()

    def append_recommended_rules(self) -> tuple[int, dict[str, Any]]:
        """Append missing default recommended rules (e.g. probe_trap, ua_match) without overwriting user rules."""
        cur = self.get_config()
        existing_ids = {r.get("id") for r in cur.get("rules", [])}
        existing_trigs = {r.get("trigger") for r in cur.get("rules", [])}
        added = 0
        new_rules = list(cur.get("rules", []))
        for dr in default_rules():
            if dr["id"] not in existing_ids and dr["trigger"] not in existing_trigs:
                new_rules.insert(0 if dr["trigger"] in ("probe_trap", "ua_match") else len(new_rules), dr)
                added += 1
        cur["rules"] = new_rules
        saved = self.save_config(cur)
        return added, saved

    def is_protected_private(self, ip_or_cidr: str) -> bool:
        self._ensure_loaded()
        with self._lock:
            protect_priv = bool(self._config.get("protect_private_ips", True))
            trust_lo = bool(self._config.get("trust_loopback_exempt", True))
        if protect_priv and is_private_or_loopback(ip_or_cidr):
            return True
        if trust_lo and _is_loopback(ip_or_cidr):
            return True
        return False

    def is_whitelisted(self, client_ip: str) -> bool:
        self._ensure_loaded()
        with self._lock:
            if self._config.get("trust_loopback_exempt", True) and _is_loopback(client_ip):
                return True
            if self._config.get("protect_private_ips", True) and is_private_or_loopback(client_ip):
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
                    self._pending_hits[entry] += 1
                    matched_ban = dict(rec)
                    break
            for k in expired_keys:
                self._bans.pop(k, None)

        if matched_key:
            self._ensure_flusher()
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

    def _maybe_auto_ban_subnet(self, single_ip: str) -> Optional[dict[str, Any]]:
        """If >= threshold distinct active banned IPv4s share a /24 subnet, auto-ban the /24 subnet."""
        if "/" in single_ip or is_private_or_loopback(single_ip):
            return None
        try:
            addr = ipaddress.ip_address(single_ip)
            if addr.version != 4:
                return None
            net = ipaddress.ip_network(f"{addr}/24", strict=False)
            cidr = str(net)
        except ValueError:
            return None

        with self._lock:
            if not self._config.get("subnet_auto_ban_enabled", True):
                return None
            threshold = int(self._config.get("subnet_auto_ban_threshold", 3))
            sub_mins = int(self._config.get("subnet_auto_ban_minutes", 1440))
            if cidr in self._bans:
                return None
            # Never auto-ban a /24 that covers any whitelisted IP
            for wl_entry in self._whitelist.keys():
                try:
                    if "/" in wl_entry:
                        if net.overlaps(ipaddress.ip_network(wl_entry, strict=False)):
                            return None
                    elif ipaddress.ip_address(wl_entry) in net:
                        return None
                except ValueError:
                    continue
            now = int(time.time())
            matching_ips = set()
            for entry, rec in self._bans.items():
                if "/" in entry:
                    continue
                if rec["expires_at"] > 0 and rec["expires_at"] <= now:
                    continue
                try:
                    if ipaddress.ip_address(entry) in net:
                        matching_ips.add(entry)
                except ValueError:
                    continue

        if len(matching_ips) < threshold:
            return None

        dur_txt = "永久封禁" if sub_mins == 0 else f"封禁 {sub_mins} 分钟"
        reason = f"同网段联防：{cidr} 内已有 {len(matching_ips)} 个 IP 被封（{dur_txt}）"
        rec = self.ban_ip(
            cidr,
            reason=reason,
            source="auto",
            rule_name="同网段联防 (/24)",
            ban_minutes=sub_mins,
            is_auto=False,
            check_subnet=False,
        )
        self.log_event(
            ip=cidr,
            method="AUTO",
            path="/subnet-defense",
            status_code=403,
            event_type="auto_ban",
            detail=reason,
            latency_ms=0,
        )
        return rec

    def ban_ip(
        self,
        ip_raw: str,
        reason: str = "",
        source: str = "manual",
        rule_name: str = "",
        ban_minutes: int = 60,
        is_auto: bool = False,
        check_subnet: bool = True,
    ) -> dict[str, Any]:
        self._ensure_loaded()
        norm = normalize_ip_or_cidr(ip_raw)
        now = int(time.time())
        mins = max(0, min(525600, int(ban_minutes)))
        reason_clean = (reason or "").strip()[:240]
        rule_clean = (rule_name or "").strip()[:80]

        with self._lock:
            escalate = bool(self._config.get("escalate_repeat_offenders", True))

        conn = db.get_conn()
        prev = conn.execute("SELECT offense_count, expires_at FROM ip_bans WHERE ip = ?", (norm,)).fetchone()
        offense_count = 1
        if prev:
            prev_off = int(prev["offense_count"] or 1)
            offense_count = prev_off + 1 if is_auto else max(1, prev_off)
            if is_auto and escalate and mins > 0:
                if offense_count >= 3:
                    mins = 0
                    reason_clean = f"{reason_clean} [第 {offense_count} 次再犯→永久]"[:240]
                elif offense_count == 2:
                    mins = min(43200, mins * 4)
                    reason_clean = f"{reason_clean} [第 2 次再犯→{mins}分]"[:240]

        expires_at = 0 if mins == 0 else now + mins * 60
        conn.execute(
            """
            INSERT INTO ip_bans (ip, reason, source, rule_name, hit_count, offense_count, created_at, expires_at)
            VALUES (?, ?, ?, ?, 0, ?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
              reason = excluded.reason,
              source = excluded.source,
              rule_name = excluded.rule_name,
              offense_count = excluded.offense_count,
              created_at = excluded.created_at,
              expires_at = excluded.expires_at
            """,
            (norm, reason_clean, source, rule_clean, offense_count, now, expires_at),
        )
        row = conn.execute("SELECT * FROM ip_bans WHERE ip = ?", (norm,)).fetchone()
        conn.commit()
        conn.close()

        rec = dict(row)
        with self._lock:
            self._bans[norm] = rec

        if check_subnet:
            sub_rec = self._maybe_auto_ban_subnet(norm)
            if sub_rec:
                rec["subnet_ban"] = sub_rec
        return rec

    def unban_ip(self, ip_raw: str) -> bool:
        self._ensure_loaded()
        self.flush()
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
            dead = [k for k in self._rule_hits.keys() if k[1] == norm or k[1] == target]
            for k in dead:
                self._rule_hits.pop(k, None)
        return deleted

    def batch_unban(self, ips: list[str]) -> list[str]:
        self._ensure_loaded()
        self.flush()
        removed: list[str] = []
        for raw in ips:
            t = (raw or "").strip()
            if not t:
                continue
            if self.unban_ip(t):
                try:
                    removed.append(normalize_ip_or_cidr(t))
                except ValueError:
                    removed.append(t)
        return removed

    def import_bans(
        self,
        raw_text: str,
        ban_minutes: int = 0,
        reason: str = "批量导入封禁",
        protect_ip: str = "",
    ) -> dict[str, Any]:
        self._ensure_loaded()
        imported: list[str] = []
        skipped: list[dict[str, str]] = []
        seen: set[str] = set()
        for line in (raw_text or "").splitlines():
            clean = line.split("#", 1)[0].strip()
            if not clean:
                continue
            for tok in re.split(r"[\s,;]+", clean):
                tok = tok.strip()
                if not tok:
                    continue
                try:
                    norm = normalize_ip_or_cidr(tok)
                except ValueError:
                    skipped.append({"ip": tok, "reason": "格式无效"})
                    continue
                if norm in seen:
                    continue
                seen.add(norm)
                if protect_ip and (norm == protect_ip or _ip_matches_entry(protect_ip, norm)):
                    skipped.append({"ip": norm, "reason": "包含当前管理 IP"})
                    continue
                if self.is_protected_private(norm):
                    skipped.append({"ip": norm, "reason": "受保护的回环/内网网段"})
                    continue
                if self.is_whitelisted(norm):
                    skipped.append({"ip": norm, "reason": "已在白名单中"})
                    continue
                self.ban_ip(
                    norm,
                    reason=reason or "批量导入封禁",
                    source="manual",
                    rule_name="批量导入",
                    ban_minutes=ban_minutes,
                    is_auto=False,
                    check_subnet=False,
                )
                imported.append(norm)
        return {"imported": imported, "imported_count": len(imported), "skipped": skipped[:50]}

    def export_bans(self, active_only: bool = True) -> str:
        bans = self.list_bans()
        lines = [
            f"# WildMail IP Firewall Export ({time.strftime('%Y-%m-%d %H:%M:%S')})",
            f"# Mode: {'active_only' if active_only else 'all'}",
        ]
        for b in bans:
            if active_only and not b.get("is_active"):
                continue
            rsn = (b.get("reason") or b.get("rule_name") or "").replace("\n", " ")
            lines.append(f"{b['ip']}  # {b.get('source', 'manual')} | {rsn}")
        return "\n".join(lines) + "\n"

    def clear_bans(self, mode: str = "expired") -> int:
        return len(self.clear_bans_returning_ips(mode=mode))

    def clear_bans_returning_ips(self, mode: str = "expired") -> list[str]:
        self._ensure_loaded()
        self.flush()
        now = int(time.time())
        with db.db_conn() as conn:
            if mode == "auto":
                rows = conn.execute("SELECT ip FROM ip_bans WHERE source = 'auto'").fetchall()
                conn.execute("DELETE FROM ip_bans WHERE source = 'auto'")
            elif mode == "all":
                rows = conn.execute("SELECT ip FROM ip_bans").fetchall()
                conn.execute("DELETE FROM ip_bans")
            else:
                rows = conn.execute("SELECT ip FROM ip_bans WHERE expires_at > 0 AND expires_at <= ?", (now,)).fetchall()
                conn.execute("DELETE FROM ip_bans WHERE expires_at > 0 AND expires_at <= ?", (now,))
            conn.commit()
        removed = [str(r["ip"]) for r in rows if r["ip"]]
        with self._lock:
            for ip_k in removed:
                self._bans.pop(ip_k, None)
        return removed

    def sweep_expired_bans(self) -> list[str]:
        """Remove expired temporary bans from memory & DB and return their IPs for Stalwart unblocking."""
        return self.clear_bans_returning_ips(mode="expired")

    def list_bans(self) -> list[dict[str, Any]]:
        self._ensure_loaded()
        self.flush()
        now = int(time.time())
        with db.db_conn() as conn:
            rows = conn.execute("SELECT * FROM ip_bans ORDER BY created_at DESC").fetchall()
        res = []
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
            res.append(d)
        res.sort(key=lambda x: (0 if x["is_active"] else 1, -int(x.get("created_at") or 0)))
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
            INSERT INTO ip_whitelist (ip, note, created_at)
            VALUES (?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET note = excluded.note
            """,
            (norm, note_clean, now),
        )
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
        with db.db_conn() as conn:
            rows = conn.execute("SELECT * FROM ip_whitelist ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]

    def classify_event(
        self,
        path: str,
        status_code: int,
        user_agent: str = "",
        authenticated: bool = False,
        sec_fetch_dest: str = "",
    ) -> str:
        low_path = (path or "").lower()
        if status_code == 429:
            return "rate_limited"
        if low_path == "/api/auth/login" and status_code == 401:
            return "auth_fail"
        if low_path == "/api/auth/verify-2fa" and status_code in (400, 401):
            return "2fa_fail"
        if (low_path.startswith("/api/v1/") or low_path.startswith("/mcp")) and status_code == 401:
            return "api_unauth"
        is_subresource = (sec_fetch_dest or "").strip().lower() in ("image", "style", "font", "media", "audio", "video")
        if (
            not authenticated
            and not is_subresource
            and status_code in (400, 403, 404, 405)
            and (any(frag in low_path for frag in PROBE_PATH_FRAGMENTS) or low_path == "/api/setup/admin")
        ):
            return "probe_trap"
        if status_code == 404:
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
            if not log_all and event_type == "access" and status_code < 400:
                return
            now = int(time.time())
            self._log_queue.append(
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
                )
            )
            need_signal = len(self._log_queue) >= 50
        self._ensure_flusher()
        if need_signal:
            self._flush_event.set()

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
        matched_extra = ""
        hit_count = 0

        with self._lock:
            if not self._config.get("enabled", True):
                return None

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
                if len(self._rule_hits) > 10000:
                    overflow = len(self._rule_hits) - 8000
                    oldest = sorted(self._rule_hits.items(), key=lambda kv: kv[1][-1] if kv[1] else 0.0)[:overflow]
                    for k, _ in oldest:
                        self._rule_hits.pop(k, None)

            for rule in self._config.get("rules", []):
                if not rule.get("enabled", True):
                    continue
                trig = rule.get("trigger", "")
                prefix = (rule.get("path_prefix") or "").strip()

                matched = False
                extra = ""
                if trig == "ua_match":
                    kw = _match_ua_keywords(user_agent, prefix)
                    if kw:
                        matched = True
                        extra = f"UA={kw}"
                else:
                    if prefix and not (path or "").startswith(prefix):
                        continue
                    if trig == "any_request":
                        matched = True
                    elif trig == "path_match":
                        matched = bool(prefix and (path or "").startswith(prefix))
                    elif trig == "http_4xx":
                        matched = 400 <= int(status_code) < 500
                    elif trig == "scan_404":
                        matched = event_type in ("scan_404", "probe_trap")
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
                    matched_extra = extra
                    dq.clear()
                    break

        if not triggered_rule:
            return None

        ban_min = int(triggered_rule.get("ban_minutes") or 0)
        dur_txt = "永久封禁" if ban_min == 0 else f"封禁 {ban_min} 分钟"
        extra_txt = f" ({matched_extra})" if matched_extra else ""
        reason = (
            f"触发规则「{triggered_rule['name']}」{extra_txt}："
            f"{int(triggered_rule['window_sec'])}秒内命中 {hit_count} 次（{dur_txt}）"
        )
        ban_rec = self.ban_ip(
            client_ip,
            reason=reason,
            source="auto",
            rule_name=triggered_rule["name"],
            ban_minutes=ban_min,
            is_auto=True,
            check_subnet=True,
        )
        self.log_event(
            ip=client_ip,
            method="AUTO",
            path=path,
            status_code=403,
            event_type="auto_ban",
            user_agent=user_agent,
            detail=ban_rec.get("reason") or reason,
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
        self.flush()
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
        self._ensure_loaded()
        with self._lock:
            self._log_queue.clear()
        conn = db.get_conn()
        cur = conn.execute("DELETE FROM ip_access_logs")
        cnt = cur.rowcount
        conn.commit()
        conn.close()
        return cnt

    def get_stats(self) -> dict[str, Any]:
        self._ensure_loaded()
        self.flush()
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
security.set_client_ip_resolver(ip_guard.resolve_client_ip)
