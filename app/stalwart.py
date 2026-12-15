import asyncio
import base64
import email.utils
import mimetypes
import os
import re
import socket
import ssl
import uuid
from email.message import EmailMessage
from typing import Any, Optional
from urllib.parse import quote, urlparse

import aiosmtplib
import httpx

from security import MAX_BLOB_DOWNLOAD_BYTES, sanitize_download_filename, validate_blob_id


STALWART_URL = os.environ.get("STALWART_URL", "http://stalwart:8080").rstrip("/")
STALWART_SMTP_HOST = os.environ.get("STALWART_SMTP_HOST", "stalwart")
STALWART_DNS_HOST = os.environ.get("STALWART_DNS_HOST", "unbound").strip()
STALWART_DNS_PORT = int(os.environ.get("STALWART_DNS_PORT", "53") or 53)
STALWART_ADMIN_USER = os.environ.get("STALWART_ADMIN_USER", "admin")
STALWART_ADMIN_PASS = os.environ.get("STALWART_ADMIN_PASS", "wildmail-internal-admin-change-me")
WILDMAIL_ENABLE_AUTH_FAILURE_REPORTS = os.environ.get(
    "WILDMAIL_ENABLE_AUTH_FAILURE_REPORTS", ""
).strip().lower() in ("1", "true", "yes")

USING_MGMT = ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"]
USING_MAIL = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"]
USING_SIEVE = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:sieve"]


_STRICT_FWD_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")


def _check_header_no_crlf(value: str, field_name: str) -> str:
    if "\r" in value or "\n" in value or "\x00" in value:
        raise StalwartError(f"邮件头 {field_name} 包含非法换行或控制字符")
    return value


def _basic_header(username: str, password: str) -> dict[str, str]:
    raw = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return {"Authorization": f"Basic {raw}", "Content-Type": "application/json"}


def _is_stalwart_expr_disabled(val: Any) -> bool:
    """Return True when a Stalwart v1.x Expression unconditionally evaluates to false/disable."""
    if isinstance(val, bool):
        return val is False
    if isinstance(val, str):
        return val.strip().lower() in ("false", "disable")
    if isinstance(val, dict):
        match_rules = val.get("match")
        if isinstance(match_rules, (dict, list)) and len(match_rules) > 0:
            return False
        else_val = val.get("else")
        if isinstance(else_val, bool):
            return else_val is False
        if isinstance(else_val, str):
            return else_val.strip().lower() in ("false", "disable")
    return False


class StalwartError(Exception):
    pass


class StalwartClient:
    def __init__(
        self,
        base_url: str = STALWART_URL,
        admin_user: str = STALWART_ADMIN_USER,
        admin_pass: str = STALWART_ADMIN_PASS,
    ):
        self.base_url = base_url.rstrip("/")
        self.admin_user = admin_user
        self.admin_pass = admin_pass
        self._mgmt_account_id: Optional[str] = None
        self._http: Optional[httpx.AsyncClient] = None
        self._http_loop: Optional[asyncio.AbstractEventLoop] = None

    def _get_http(self) -> httpx.AsyncClient:
        loop = asyncio.get_running_loop()
        if self._http is None or self._http.is_closed or self._http_loop is not loop:
            self._http = httpx.AsyncClient(
                timeout=30.0,
                follow_redirects=True,
                limits=httpx.Limits(max_connections=32, max_keepalive_connections=16, keepalive_expiry=60.0),
            )
            self._http_loop = loop
        return self._http

    async def aclose(self) -> None:
        if self._http is not None and not self._http.is_closed:
            try:
                await self._http.aclose()
            except Exception:
                pass
        self._http = None
        self._http_loop = None

    def _to_internal_url(self, raw_url: str) -> str:
        p = urlparse(raw_url)
        q = f"?{p.query}" if p.query else ""
        return f"{self.base_url}{p.path}{q}"

    async def get_session(self, username: str, password: str) -> dict[str, Any]:
        headers = _basic_header(username, password)
        r = await self._get_http().get(f"{self.base_url}/jmap/session", headers=headers)
        if r.status_code >= 400:
            raise StalwartError(f"Stalwart session error ({r.status_code}): {r.text[:300]}")
        return r.json()

    async def get_mgmt_account_id(self) -> str:
        if self._mgmt_account_id:
            return self._mgmt_account_id
        sess = await self.get_session(self.admin_user, self.admin_pass)
        pa = sess.get("primaryAccounts", {})
        acct = pa.get("urn:stalwart:jmap") or next(iter(sess.get("accounts", {}).keys()), "d333333")
        self._mgmt_account_id = acct
        return acct

    async def jmap_call(
        self,
        method_calls: list[list[Any]],
        using: list[str] = USING_MGMT,
        username: Optional[str] = None,
        password: Optional[str] = None,
    ) -> dict[str, Any]:
        user = username or self.admin_user
        pwd = password or self.admin_pass
        headers = _basic_header(user, pwd)
        payload = {"using": using, "methodCalls": method_calls}
        r = await self._get_http().post(f"{self.base_url}/jmap/", headers=headers, json=payload)
        if r.status_code >= 400:
            raise StalwartError(f"Stalwart JMAP HTTP {r.status_code}: {r.text[:400]}")
        data = r.json()
        for resp in data.get("methodResponses", []):
            if resp[0] == "error":
                raise StalwartError(f"JMAP method error: {resp[1]}")
        return data

    async def run_action(self, action_type: str) -> dict[str, Any]:
        """Execute a Stalwart management action via x:Action/set (e.g. ReloadSettings, ReloadBlockedIps)."""
        acct = await self.get_mgmt_account_id()
        res = await self.jmap_call(
            [["x:Action/set", {"accountId": acct, "create": {"a0": {"@type": action_type}}}, "act0"]]
        )
        body = res["methodResponses"][0][1]
        if body.get("notCreated"):
            raise StalwartError(f"Stalwart action {action_type} failed: {body['notCreated']}")
        return body.get("created", {}).get("a0", {})

    async def reload_settings(self) -> dict[str, Any]:
        """Hot-reload Stalwart MTA/server settings into memory without restarting the container."""
        return await self.run_action("ReloadSettings")

    async def reload_blocked_ips(self) -> dict[str, Any]:
        """Hot-reload Stalwart x:BlockedIp mail-port blocklist into memory."""
        return await self.run_action("ReloadBlockedIps")

    async def reload_tls_certificates(self) -> dict[str, Any]:
        """Hot-reload Stalwart TLS certificates."""
        return await self.run_action("ReloadTlsCertificates")

    async def ensure_local_dns_resolver(
        self,
        dns_host: str = STALWART_DNS_HOST,
        dns_port: int = STALWART_DNS_PORT,
    ) -> dict[str, Any]:
        """Auto-detect internal Unbound container and point Stalwart x:DnsResolver to it so Spamhaus/DBL/URIBL work."""
        host = (dns_host or "").strip()
        if not host:
            return {"ok": False, "configured": False, "reason": "disabled"}
        try:
            infos = await asyncio.to_thread(socket.getaddrinfo, host, dns_port, socket.AF_INET, socket.SOCK_DGRAM)
            target_ip = infos[0][4][0] if infos else ""
        except Exception:
            return {"ok": False, "configured": False, "reason": "unbound_not_found", "host": host}
        if not target_ip:
            return {"ok": False, "configured": False, "reason": "unbound_not_found", "host": host}

        acct = await self.get_mgmt_account_id()
        try:
            cur_res = await self.jmap_call([["x:DnsResolver/get", {"accountId": acct, "ids": ["singleton"]}, "dr0"]])
            cur_list = cur_res["methodResponses"][0][1].get("list", [])
        except Exception as e:
            return {"ok": False, "configured": False, "reason": f"get_failed: {e}", "ip": target_ip}

        cur = cur_list[0] if cur_list else None
        if cur and cur.get("@type") == "Custom":
            srvs = cur.get("servers") or {}
            first_srv = srvs.get("0") if isinstance(srvs, dict) else (srvs[0] if isinstance(srvs, list) and srvs else None)
            if (
                isinstance(first_srv, dict)
                and first_srv.get("address") == target_ip
                and int(first_srv.get("port") or 53) == int(dns_port)
            ):
                return {"ok": True, "configured": True, "changed": False, "ip": target_ip, "port": dns_port}

        payload = {
            "@type": "Custom",
            "servers": {
                "0": {
                    "address": target_ip,
                    "port": int(dns_port),
                    "protocol": "udp",
                }
            },
            "tcpOnError": True,
            "enableEdns": True,
            "preserveIntermediates": True,
            "timeout": 5000,
            "attempts": 2,
            "maxConcurrentRequests": 2,
        }
        res = await self.jmap_call(
            [["x:DnsResolver/set", {"accountId": acct, "update": {"singleton": payload}}, "dr1"]]
        )
        body = res["methodResponses"][0][1]
        if body.get("notUpdated"):
            # Fallback if singleton needs explicit create on fresh store
            res2 = await self.jmap_call(
                [["x:DnsResolver/set", {"accountId": acct, "create": {"singleton": payload}}, "dr2"]]
            )
            body2 = res2["methodResponses"][0][1]
            if body2.get("notCreated"):
                return {
                    "ok": False,
                    "configured": False,
                    "reason": f"set_failed: {body.get('notUpdated')} / {body2.get('notCreated')}",
                    "ip": target_ip,
                }
        reloaded = False
        try:
            await self.reload_settings()
            reloaded = True
        except Exception:
            pass
        return {"ok": True, "configured": True, "changed": True, "reloaded": reloaded, "ip": target_ip, "port": dns_port}

    async def ensure_auth_failure_reports_disabled(
        self,
        enable_reports: Optional[bool] = None,
    ) -> dict[str, Any]:
        """Disable outbound per-message DMARC (ruf) / SPF / DKIM failure reports in Stalwart v1.x.

        Stalwart enables outbound forensic failure reports by default ([1, 1d]), which leaks
        message headers/subjects and triggers bounces into Catch-All mailboxes whenever remote
        domains leave defunct ruf/forensics addresses in DNS. DMARC aggregate (rua) reports are
        left untouched.
        """
        keep_enabled = (
            WILDMAIL_ENABLE_AUTH_FAILURE_REPORTS if enable_reports is None else bool(enable_reports)
        )
        if keep_enabled:
            return {"ok": True, "disabled": False, "changed": False, "reason": "kept_enabled_by_env"}

        acct = await self.get_mgmt_account_id()
        targets = (
            ("dmarc", "x:DmarcReportSettings", "failureSendFrequency"),
            ("spf", "x:SpfReportSettings", "sendFrequency"),
            ("dkim", "x:DkimReportSettings", "sendFrequency"),
        )
        details: dict[str, dict[str, Any]] = {}
        changed_any = False

        for key, obj_type, field in targets:
            try:
                cur_res = await self.jmap_call(
                    [[f"{obj_type}/get", {"accountId": acct, "ids": ["singleton"]}, f"rfg_{key}"]]
                )
                cur_list = cur_res["methodResponses"][0][1].get("list", [])
                cur_obj = cur_list[0] if cur_list else {}
                cur_val = cur_obj.get(field) if isinstance(cur_obj, dict) else None
                if _is_stalwart_expr_disabled(cur_val):
                    details[key] = {"ok": True, "disabled": True, "changed": False}
                    continue
            except Exception as e:
                details[key] = {"ok": False, "disabled": False, "changed": False, "reason": f"get_failed: {e}"}
                continue

            updated = False
            last_err: Any = None
            for expr_payload in ({"match": {}, "else": "false"}, {"else": "false"}):
                try:
                    set_res = await self.jmap_call(
                        [
                            [
                                f"{obj_type}/set",
                                {"accountId": acct, "update": {"singleton": {field: expr_payload}}},
                                f"rfs_{key}",
                            ]
                        ]
                    )
                    body = set_res["methodResponses"][0][1]
                    if not body.get("notUpdated"):
                        updated = True
                        break
                    last_err = body.get("notUpdated")
                except Exception as e:
                    last_err = str(e)

            if updated:
                changed_any = True
                details[key] = {"ok": True, "disabled": True, "changed": True}
            else:
                details[key] = {
                    "ok": False,
                    "disabled": False,
                    "changed": False,
                    "reason": f"set_failed: {last_err}",
                }

        reloaded = False
        if changed_any:
            try:
                await self.reload_settings()
                reloaded = True
            except Exception:
                pass

        all_ok = all(d.get("ok") for d in details.values())
        dmarc_disabled = bool(details.get("dmarc", {}).get("disabled"))
        return {
            "ok": all_ok,
            "disabled": all_ok,
            "dmarc_ruf_disabled": dmarc_disabled,
            "changed": changed_any,
            "reloaded": reloaded,
            "targets": details,
        }

    async def is_bootstrapped(self) -> bool:
        """Return True if Stalwart has completed bootstrap and is serving normal config."""
        try:
            acct = await self.get_mgmt_account_id()
            res = await self.jmap_call([["x:Domain/get", {"accountId": acct, "ids": None}, "d0"]])
            method, body, _ = res["methodResponses"][0]
            if method == "x:Domain/get":
                return True
            return False
        except Exception:
            return False

    async def bootstrap(
        self,
        default_hostname: str,
        default_domain: str,
        admin_email: str,
        admin_password: str,
    ) -> dict[str, Any]:
        """Run Stalwart v1.x initial bootstrap via x:Bootstrap/set."""
        acct = await self.get_mgmt_account_id()
        update_payload = {
            "defaultHostname": default_hostname,
            "defaultDomain": default_domain,
            "generateDkimKeys": True,
            "requestTlsCertificate": False,
            "dataStore": {"@type": "RocksDb", "path": "/var/lib/stalwart/"},
            "blobStore": {"@type": "Default"},
            "searchStore": {"@type": "Default"},
            "inMemoryStore": {"@type": "Default"},
            "directory": {"@type": "Internal"},
            "dnsServer": {"@type": "Manual"},
        }
        res = await self.jmap_call(
            [["x:Bootstrap/set", {"accountId": acct, "update": {"singleton": update_payload}}, "b0"]]
        )
        resp = res["methodResponses"][0][1]
        if resp.get("notUpdated"):
            nu_str = str(resp["notUpdated"])
            if "primaryKeyViolation" in nu_str and "defaultDomain" in nu_str:
                raise StalwartError(
                    "Stalwart 已写入初始化数据但尚未退出恢复监听模式，请在服务器执行 `docker restart wildmail-stalwart` 后重试添加域名"
                )
            raise StalwartError(f"Stalwart bootstrap failed: {resp['notUpdated']}")
        self._mgmt_account_id = None
        # Give Stalwart a moment to switch from bootstrap mode to full listeners
        for _ in range(20):
            await asyncio.sleep(1.0)
            try:
                if await self.is_bootstrapped():
                    break
            except Exception:
                pass
        if not await self.is_bootstrapped():
            raise StalwartError(
                "Stalwart 初始化配置已写入，但内核仍在引导监听模式（v1.2.1 特性），请执行 `docker restart wildmail-stalwart` 后再次点击创建即可接管"
            )
        return resp

    async def ensure_internal_smtp_listener(self) -> None:
        acct = await self.get_mgmt_account_id()
        res = await self.jmap_call([["x:NetworkListener/get", {"accountId": acct, "ids": None}, "l0"]])
        listeners = res["methodResponses"][0][1].get("list", [])

        def has_port(port_str: str) -> bool:
            for l in listeners:
                b = l.get("bind") or {}
                keys = b.keys() if isinstance(b, dict) else b
                if any(port_str in str(k) for k in keys):
                    return True
            return False

        to_create: dict[str, Any] = {}
        if not has_port(":587"):
            to_create["sub587"] = {
                "name": "submission",
                "protocol": "smtp",
                "bind": {"[::]:587": True},
                "useTls": True,
                "implicitTls": False,
            }
        if not has_port(":143"):
            to_create["imap143"] = {
                "name": "imap",
                "protocol": "imap",
                "bind": {"[::]:143": True},
                "useTls": True,
                "implicitTls": False,
            }
        if not has_port(":8080"):
            to_create["http8080"] = {
                "name": "http",
                "protocol": "http",
                "bind": {"[::]:8080": True},
                "useTls": False,
                "implicitTls": False,
            }
        if to_create:
            await self.jmap_call(
                [["x:NetworkListener/set", {"accountId": acct, "create": to_create}, "l1"]]
            )
            try:
                await self.reload_settings()
            except Exception:
                pass

    async def list_domains(self) -> list[dict[str, Any]]:
        acct = await self.get_mgmt_account_id()
        res = await self.jmap_call([["x:Domain/get", {"accountId": acct, "ids": None}, "d0"]])
        return res["methodResponses"][0][1].get("list", [])

    async def ensure_domain(
        self,
        domain: str,
        catchall_address: Optional[str] = None,
        is_subdomain: bool = False,
    ) -> dict[str, Any]:
        acct = await self.get_mgmt_account_id()
        existing = await self.list_domains()
        for item in existing:
            if (item.get("name") or "").lower() == domain.lower():
                dom_id = item["id"]
                patch: dict[str, Any] = {"enable": True}
                if catchall_address is not None:
                    patch["catchAllAddress"] = catchall_address or None
                await self.jmap_call(
                    [["x:Domain/set", {"accountId": acct, "update": {dom_id: patch}}, "d1"]]
                )
                refreshed = await self.jmap_call([["x:Domain/get", {"accountId": acct, "ids": [dom_id]}, "d2"]])
                return refreshed["methodResponses"][0][1]["list"][0]

        create_obj: dict[str, Any] = {
            "name": domain.lower(),
            "enable": True,
            "dkimManagement": {"@type": "Manual"} if is_subdomain else {"@type": "Automatic"},
            "dnsManagement": {"@type": "Manual"},
        }
        if catchall_address:
            create_obj["catchAllAddress"] = catchall_address
        res = await self.jmap_call(
            [["x:Domain/set", {"accountId": acct, "create": {"dom0": create_obj}}, "d1"]]
        )
        body = res["methodResponses"][0][1]
        if body.get("notCreated"):
            raise StalwartError(f"Create domain failed: {body['notCreated']}")
        created_id = body["created"]["dom0"]["id"]
        # Fetch full object
        refreshed = await self.jmap_call([["x:Domain/get", {"accountId": acct, "ids": [created_id]}, "d2"]])
        return refreshed["methodResponses"][0][1]["list"][0]

    async def delete_domain(self, domain_id: str) -> None:
        if not domain_id:
            return
        acct = await self.get_mgmt_account_id()
        await self.jmap_call([["x:Domain/set", {"accountId": acct, "destroy": [domain_id]}, "d0"]])

    async def get_domain_dkims(self, domain_id: str, domain_name: str) -> list[dict[str, str]]:
        """Retrieve ALL active DKIM signatures (RSA + Ed25519) for a domain."""
        acct = await self.get_mgmt_account_id()
        res = await self.jmap_call([["x:DkimSignature/get", {"accountId": acct, "ids": None}, "k0"]])
        sigs = res["methodResponses"][0][1].get("list", [])
        matching = [s for s in sigs if s.get("domainId") == domain_id and s.get("stage", "active") == "active"]
        if not matching:
            matching = [s for s in sigs if s.get("domainId") == domain_id]
        matching.sort(key=lambda s: 0 if "Rsa" in (s.get("@type") or "") else 1)

        out: list[dict[str, str]] = []
        for sig in matching:
            selector = sig.get("selector") or "default"
            pub_raw = (sig.get("publicKey") or "").strip()
            sig_type = sig.get("@type") or ""
            algo = "ed25519" if "Ed25519" in sig_type else "rsa"
            pub_b64 = re.sub(r"-----[^-]+-----|\s+", "", pub_raw)
            if pub_b64:
                out.append(
                    {
                        "selector": selector,
                        "algorithm": algo,
                        "public_key": pub_b64,
                        "txt_value": f"v=DKIM1; k={algo}; p={pub_b64}",
                    }
                )
        if out:
            return out

        single = await self.get_domain_dkim(domain_id, domain_name)
        return [single] if single.get("txt_value") else []

    async def list_certificates(self) -> list[dict[str, Any]]:
        acct = await self.get_mgmt_account_id()
        res = await self.jmap_call([["x:Certificate/get", {"accountId": acct, "ids": None}, "c0"]])
        certs = res["methodResponses"][0][1].get("list", [])
        out = []
        for c in certs:
            sans = c.get("subjectAlternativeNames") or {}
            san_list = list(sans.keys()) if isinstance(sans, dict) else list(sans)
            out.append(
                {
                    "id": c.get("id", ""),
                    "issuer": c.get("issuer", ""),
                    "not_before": c.get("notValidBefore", ""),
                    "not_after": c.get("notValidAfter", ""),
                    "sans": san_list,
                }
            )
        return out

    async def ensure_cloudflare_dns_server(self, cf_api_token: str) -> str:
        """Create or update Stalwart native Cloudflare x:DnsServer for ACME DNS-01 validation."""
        tok = (cf_api_token or "").strip()
        if not tok:
            raise StalwartError("缺少 Cloudflare API Token")
        acct = await self.get_mgmt_account_id()
        res = await self.jmap_call([["x:DnsServer/get", {"accountId": acct, "ids": None}, "ds0"]])
        servers = res["methodResponses"][0][1].get("list", [])
        existing = next(
            (s for s in servers if s.get("@type") == "Cloudflare" and (s.get("description") or "").startswith("WildMail")),
            None,
        )
        if not existing:
            existing = next((s for s in servers if s.get("@type") == "Cloudflare"), None)

        secret_obj = {"@type": "Value", "secret": tok}
        if existing and existing.get("id"):
            sid = existing["id"]
            ures = await self.jmap_call(
                [
                    [
                        "x:DnsServer/set",
                        {
                            "accountId": acct,
                            "update": {
                                sid: {
                                    "description": "WildMail Cloudflare DNS",
                                    "secret": secret_obj,
                                }
                            },
                        },
                        "ds1",
                    ]
                ]
            )
            ubody = ures["methodResponses"][0][1]
            if ubody.get("notUpdated"):
                raise StalwartError(f"更新 Cloudflare DNS 提供商失败: {ubody['notUpdated']}")
            return sid

        cres = await self.jmap_call(
            [
                [
                    "x:DnsServer/set",
                    {
                        "accountId": acct,
                        "create": {
                            "cf0": {
                                "@type": "Cloudflare",
                                "description": "WildMail Cloudflare DNS",
                                "secret": secret_obj,
                            }
                        },
                    },
                    "ds1",
                ]
            ]
        )
        cbody = cres["methodResponses"][0][1]
        if cbody.get("notCreated"):
            raise StalwartError(f"创建 Cloudflare DNS 提供商失败: {cbody['notCreated']}")
        return cbody["created"]["cf0"]["id"]

    async def enable_acme_tls_for_domain(
        self,
        domain_id: str,
        mail_hostname: str,
        contact_email: str,
        cf_api_token: str = "",
        challenge_mode: str = "auto",
    ) -> dict[str, Any]:
        """Configure Stalwart native Let's Encrypt ACME (prefer Cloudflare DNS-01 when CF API Token is available, else HTTP-01)."""
        acct = await self.get_mgmt_account_id()
        use_dns01 = (challenge_mode == "dns01") or (challenge_mode == "auto" and bool((cf_api_token or "").strip()))
        target_challenge = "Dns01" if use_dns01 else "Http01"

        dns_server_id = None
        if use_dns01:
            dns_server_id = await self.ensure_cloudflare_dns_server(cf_api_token)

        res = await self.jmap_call([["x:AcmeProvider/get", {"accountId": acct, "ids": None}, "ap0"]])
        providers = res["methodResponses"][0][1].get("list", [])
        acme_id = None
        for p in providers:
            if p.get("challengeType") == target_challenge:
                acme_id = p["id"]
                break

        if not acme_id:
            desc = "WildMail Let's Encrypt DNS-01 (Cloudflare)" if use_dns01 else "WildMail Let's Encrypt HTTP-01"
            cres = await self.jmap_call(
                [
                    [
                        "x:AcmeProvider/set",
                        {
                            "accountId": acct,
                            "create": {
                                "le0": {
                                    "description": desc,
                                    "directory": "https://acme-v02.api.letsencrypt.org/directory",
                                    "challengeType": target_challenge,
                                    "contact": {contact_email: True},
                                    "renewBefore": "R23",
                                }
                            },
                        },
                        "ap1",
                    ]
                ]
            )
            body = cres["methodResponses"][0][1]
            if body.get("notCreated"):
                raise StalwartError(f"创建 ACME 提供商失败: {body['notCreated']}")
            acme_id = body["created"]["le0"]["id"]

        dom_patch: dict[str, Any] = {
            "certificateManagement": {
                "@type": "Automatic",
                "acmeProviderId": acme_id,
                "subjectAlternativeNames": {mail_hostname: True},
            }
        }
        if use_dns01 and dns_server_id:
            dom_patch["dnsManagement"] = {
                "@type": "Automatic",
                "dnsServerId": dns_server_id,
            }

        # Bind ACME provider (and Cloudflare DNS server for DNS-01) to the domain
        dres = await self.jmap_call(
            [
                [
                    "x:Domain/set",
                    {
                        "accountId": acct,
                        "update": {domain_id: dom_patch},
                    },
                    "dom_tls",
                ]
            ]
        )
        dbody = dres["methodResponses"][0][1]
        if dbody.get("notUpdated"):
            raise StalwartError(f"绑定域名自动证书失败: {dbody['notUpdated']}")
        try:
            await self.reload_settings()
        except Exception:
            pass
        return {
            "ok": True,
            "acme_provider_id": acme_id,
            "challenge_type": target_challenge,
            "dns_server_id": dns_server_id or "",
            "san": mail_hostname,
        }

    async def get_domain_dkim(self, domain_id: str, domain_name: str, _depth: int = 0) -> dict[str, str]:
        """Retrieve active DKIM selector, algorithm, and DNS TXT value for a domain."""
        acct = await self.get_mgmt_account_id()
        # First inspect x:DkimSignature objects
        res = await self.jmap_call([["x:DkimSignature/get", {"accountId": acct, "ids": None}, "k0"]])
        sigs = res["methodResponses"][0][1].get("list", [])
        matching = [s for s in sigs if s.get("domainId") == domain_id]
        # Prefer active RSA first (widest compatibility), then Ed25519
        matching.sort(
            key=lambda s: (
                0 if s.get("stage") == "active" else 1,
                0 if "Rsa" in (s.get("@type") or "") else 1,
            )
        )
        if matching:
            sig = matching[0]
            selector = sig.get("selector") or "default"
            pub_raw = (sig.get("publicKey") or "").strip()
            sig_type = sig.get("@type") or ""
            algo = "ed25519" if "Ed25519" in sig_type else "rsa"
            # Normalize PEM or raw base64 public key into DNS p= value
            pub_b64 = re.sub(r"-----[^-]+-----|\s+", "", pub_raw)
            txt_value = f"v=DKIM1; k={algo}; p={pub_b64}" if pub_b64 else ""
            return {"selector": selector, "algorithm": algo, "public_key": pub_b64, "txt_value": txt_value}

        # Fallback: parse dnsZoneFile from x:Domain
        dres = await self.jmap_call([["x:Domain/get", {"accountId": acct, "ids": [domain_id]}, "d0"]])
        dlist = dres["methodResponses"][0][1].get("list", [])
        if dlist:
            zf = dlist[0].get("dnsZoneFile") or ""
            m = re.search(
                r"([^\s]+)\._domainkey\.[^\s]*\s+\d*\s*IN\s+TXT\s+\(?([^\n)]+)\)?",
                zf,
                re.I,
            )
            if m:
                sel = m.group(1).strip(".")
                txt = "".join(re.findall(r'"([^"]*)"', m.group(2)))
                pm = re.search(r"p=([A-Za-z0-9+/=]+)", txt)
                km = re.search(r"k=([A-Za-z0-9]+)", txt)
                return {
                    "selector": sel,
                    "algorithm": km.group(1) if km else "rsa",
                    "public_key": pm.group(1) if pm else "",
                    "txt_value": txt,
                }

        # If no DKIM key exists yet, create an RSA DKIM1 signature
        try:
            cres = await self.jmap_call(
                [
                    [
                        "x:DkimSignature/set",
                        {
                            "accountId": acct,
                            "create": {
                                "dk0": {
                                    "@type": "Dkim1RsaSha256",
                                    "domainId": domain_id,
                                    "selector": "wildmail",
                                    "stage": "active",
                                }
                            },
                        },
                        "k1",
                    ]
                ]
            )
            if _depth < 1 and cres["methodResponses"][0][1].get("created"):
                return await self.get_domain_dkim(domain_id, domain_name, _depth=_depth + 1)
        except Exception:
            pass

        return {"selector": "default", "algorithm": "rsa", "public_key": "", "txt_value": ""}

    async def list_accounts(self) -> list[dict[str, Any]]:
        acct = await self.get_mgmt_account_id()
        res = await self.jmap_call([["x:Account/get", {"accountId": acct, "ids": None}, "a0"]])
        return res["methodResponses"][0][1].get("list", [])

    async def ensure_user_account(
        self,
        email_addr: str,
        password: str,
        domain_id: str,
        display_name: str = "",
        is_admin: bool = False,
    ) -> dict[str, Any]:
        acct = await self.get_mgmt_account_id()
        accounts = await self.list_accounts()
        email_lower = email_addr.strip().lower()
        localpart = email_lower.split("@", 1)[0]
        for a in accounts:
            if (a.get("emailAddress") or "").lower() == email_lower:
                patch: dict[str, Any] = {}
                if display_name:
                    patch["description"] = display_name
                if password:
                    patch["credentials"] = {"0": {"@type": "Password", "secret": password}}
                desired_role = {"@type": "Admin"} if is_admin else {"@type": "User"}
                if a.get("roles") != desired_role:
                    patch["roles"] = desired_role
                if patch:
                    res = await self.jmap_call(
                        [["x:Account/set", {"accountId": acct, "update": {a["id"]: patch}}, "a1"]]
                    )
                    if res["methodResponses"][0][1].get("notUpdated"):
                        raise StalwartError(f"Update account failed: {res['methodResponses'][0][1]['notUpdated']}")
                return a

        create_obj: dict[str, Any] = {
            "@type": "User",
            "name": localpart,
            "description": display_name or localpart,
            "domainId": domain_id,
            "credentials": {"0": {"@type": "Password", "secret": password}},
            "roles": {"@type": "Admin"} if is_admin else {"@type": "User"},
        }
        res = await self.jmap_call(
            [["x:Account/set", {"accountId": acct, "create": {"u0": create_obj}}, "a1"]]
        )
        body = res["methodResponses"][0][1]
        if body.get("notCreated"):
            raise StalwartError(f"Create account failed: {body['notCreated']}")
        uid = body["created"]["u0"]["id"]
        refreshed = await self.jmap_call([["x:Account/get", {"accountId": acct, "ids": [uid]}, "a2"]])
        return refreshed["methodResponses"][0][1]["list"][0]

    async def delete_domain_by_name(self, domain_name: str) -> None:
        target = (domain_name or "").strip().lower()
        if not target:
            return
        for item in await self.list_domains():
            if (item.get("name") or "").lower() == target:
                await self.delete_domain(item["id"])
                return

    async def delete_account(self, account_id: str) -> None:
        if not account_id:
            return
        acct = await self.get_mgmt_account_id()
        await self.jmap_call([["x:Account/set", {"accountId": acct, "destroy": [account_id]}, "a0"]])

    async def sync_wildcard_rules(
        self,
        domains: list[dict[str, Any]],
        mailboxes: Optional[list[dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        """
        Compile and push Stalwart MTA stage expressions for:
          1. Wildcard subdomain catch-all receiving (x:MtaStageRcpt.rewrite)
          2. Role-scoped arbitrary prefix & wildcard subdomain sending (x:MtaStageAuth.mustMatchSender)
             - super_admin / admin: may send from any managed domain & subdomain
             - privileged: may send only from own domain & its subdomains, never spoofing other existing accounts
             - user (ordinary): mustMatchSender = true (strictly own address only, even via external SMTP clients)
          3. Automatic parent-domain DKIM signing for all subdomains (x:MtaStageData.dkimSignDomain)
        """
        acct = await self.get_mgmt_account_id()

        def _q(val: str) -> str:
            return val.strip().lower().replace("'", "").replace("\\", "")

        # 1. RCPT rewrite:
        #    - For independent subdomain mailboxes under a wildcard-enabled domain:
        #      dual-deliver to BOTH the subdomain mailbox AND the base domain catch-all (['sub@...', 'catchall@...'])
        #      so the base catch-all keeps receiving a copy while the subdomain user gets their own independent copy.
        #    - For all other *@*.<domain>: route to catchall_target.
        dom_map = {_q(d["domain"]): d for d in domains if d.get("domain")}
        rcpt_matches = []
        if mailboxes:
            seen_sub: set[str] = set()
            for m in mailboxes:
                email_q = _q(m.get("email") or "")
                base_dom = _q(m.get("domain") or "")
                if not email_q or "@" not in email_q or email_q in seen_sub:
                    continue
                email_dom = email_q.split("@", 1)[1]
                if email_dom == base_dom:
                    continue
                seen_sub.add(email_q)
                d_row = dom_map.get(base_dom)
                ca_target = _q((d_row or {}).get("catchall_target") or "")
                if d_row and d_row.get("wildcard_subdomain_enabled") and ca_target and ca_target != email_q:
                    rcpt_matches.append(
                        {
                            "if": f"rcpt == '{email_q}'",
                            "then": f"['{email_q}', '{ca_target}']",
                        }
                    )
                else:
                    rcpt_matches.append({"if": f"rcpt == '{email_q}'", "then": "false"})

        for d in domains:
            dom = _q(d["domain"])
            target = _q(d.get("catchall_target") or "")
            if d.get("wildcard_subdomain_enabled") and target:
                rcpt_matches.append(
                    {
                        "if": f"ends_with(rcpt_domain, '.{dom}')",
                        "then": f"'{target}'",
                    }
                )
        rcpt_expr = {"match": {str(i): m for i, m in enumerate(rcpt_matches)}, "else": "false"}

        # 2. AUTH mustMatchSender: strictly enforce 4-tier role boundaries even on external SMTP clients
        wildcard_domains = [_q(d["domain"]) for d in domains if d.get("wildcard_send_enabled")]
        auth_matches = []
        if wildcard_domains and mailboxes:
            def _mb_role(mb: dict[str, Any]) -> str:
                r = (mb.get("role") or "").strip().lower()
                if r in ("super_admin", "admin", "privileged", "user"):
                    return r
                return "super_admin" if mb.get("is_admin") else "user"

            admin_emails = sorted({_q(m["email"]) for m in mailboxes if _mb_role(m) in ("super_admin", "admin") and m.get("email")})
            if admin_emails:
                admin_cond = " || ".join(f"authenticated_as == '{e}'" for e in admin_emails)
                dom_cond = " || ".join(
                    f"sender_domain == '{dom}' || ends_with(sender_domain, '.{dom}')" for dom in wildcard_domains
                )
                auth_matches.append(
                    {
                        "if": f"({admin_cond}) && ({dom_cond})",
                        "then": "false",
                    }
                )

            # Privileged users: allowed ONLY for their own domain & its subdomains, and blocked from spoofing other accounts
            by_domain: dict[str, list[str]] = {}
            for m in mailboxes:
                dkey = _q(m.get("domain") or "")
                ekey = _q(m.get("email") or "")
                if dkey and ekey:
                    by_domain.setdefault(dkey, []).append(ekey)

            for m in mailboxes:
                if _mb_role(m) != "privileged":
                    continue
                own_dom = _q(m.get("domain") or "")
                own_email = _q(m.get("email") or "")
                if not own_email or own_dom not in wildcard_domains:
                    continue
                other_emails = sorted(e for e in set(by_domain.get(own_dom, [])) if e != own_email)
                cond = f"authenticated_as == '{own_email}' && (sender_domain == '{own_dom}' || ends_with(sender_domain, '.{own_dom}'))"
                if other_emails:
                    anti_spoof = " && ".join(f"sender != '{o}'" for o in other_emails)
                    cond = f"{cond} && ({anti_spoof})"
                auth_matches.append({"if": cond, "then": "false"})
        elif wildcard_domains and mailboxes is None:
            # Safe fallback if caller didn't pass mailboxes: allow only domain catchall_target accounts
            ca_emails = sorted({_q(d.get("catchall_target") or "") for d in domains if d.get("catchall_target")})
            if ca_emails:
                ca_cond = " || ".join(f"authenticated_as == '{e}'" for e in ca_emails)
                dom_cond = " || ".join(
                    f"sender_domain == '{dom}' || ends_with(sender_domain, '.{dom}')" for dom in wildcard_domains
                )
                auth_matches.append({"if": f"({ca_cond}) && ({dom_cond})", "then": "false"})

        # Allow plain/login SASL on submission ports with TLS, or strictly from loopback/RFC1918 Docker bridge
        rfc1918_172 = " || ".join(f"starts_with(remote_ip, '172.{o}.')" for o in range(16, 32))
        internal_ip_cond = (
            f"remote_ip == '127.0.0.1' || remote_ip == '::1' || starts_with(remote_ip, '10.') "
            f"|| starts_with(remote_ip, '192.168.') || {rfc1918_172}"
        )
        auth_update = {
            "mustMatchSender": {"match": {str(i): m for i, m in enumerate(auth_matches)}, "else": "true"},
            "saslMechanisms": {
                "match": {
                    "0": {
                        "if": f"local_port != 25 && (is_tls || {internal_ip_cond})",
                        "then": "[plain, login, oauthbearer, xoauth2]",
                    }
                },
                "else": "false",
            },
        }

        # 3. DATA dkimSignDomain: sign any subdomain using its managed base domain DKIM key
        dkim_matches = []
        for d in domains:
            dom = _q(d["domain"])
            dkim_matches.append(
                {
                    "if": f"!is_empty(authenticated_as) && (sender_domain == '{dom}' || ends_with(sender_domain, '.{dom}'))",
                    "then": f"'{dom}'",
                }
            )
        dkim_matches.append(
            {
                "if": "is_local_domain(sender_domain) && !is_empty(authenticated_as)",
                "then": "sender_domain",
            }
        )
        data_update = {
            "dkimSignDomain": {"match": {str(i): m for i, m in enumerate(dkim_matches)}, "else": "false"},
        }

        res = await self.jmap_call(
            [
                ["x:MtaStageRcpt/set", {"accountId": acct, "update": {"singleton": {"rewrite": rcpt_expr}}}, "m0"],
                ["x:MtaStageAuth/set", {"accountId": acct, "update": {"singleton": auth_update}}, "m1"],
                ["x:MtaStageData/set", {"accountId": acct, "update": {"singleton": data_update}}, "m2"],
            ]
        )
        errors = {}
        for name, body, call_id in res["methodResponses"]:
            if body.get("notUpdated"):
                errors[name] = body["notUpdated"]
        reloaded = False
        if not errors:
            try:
                await self.reload_settings()
                reloaded = True
            except Exception as e:
                errors["ReloadSettings"] = str(e)
        return {"ok": len(errors) == 0, "errors": errors, "reloaded": reloaded}

    async def set_user_forwarding(
        self,
        email_addr: str,
        password: str,
        enabled: bool,
        forward_to: str,
        keep_copy: bool = True,
        skip_spam: bool = True,
    ) -> dict[str, Any]:
        """Configure per-account forwarding using Stalwart's native JMAP SieveScript (skips spam by default)."""
        sess = await self.get_session(email_addr, password)
        user_acct = sess.get("primaryAccounts", {}).get("urn:ietf:params:jmap:sieve") or next(
            iter(sess.get("accounts", {}).keys())
        )
        # List existing Sieve scripts
        res = await self.jmap_call(
            [["SieveScript/get", {"accountId": user_acct, "ids": None}, "s0"]],
            using=USING_SIEVE,
            username=email_addr,
            password=password,
        )
        scripts = res["methodResponses"][0][1].get("list", [])
        existing = next((s for s in scripts if s.get("name") == "wildmail-forward"), None)

        raw_targets = [t.strip() for t in re.split(r"[,;\s]+", forward_to or "") if t.strip()]
        targets: list[str] = []
        for t in raw_targets:
            if not _STRICT_FWD_EMAIL_RE.fullmatch(t) or len(t) > 254:
                raise StalwartError(f"转发目标邮箱格式无效: {t[:64]}")
            targets.append(t)

        if not enabled or not targets:
            if existing:
                await self.jmap_call(
                    [
                        [
                            "SieveScript/set",
                            {
                                "accountId": user_acct,
                                "onSuccessDeactivateScript": True,
                                "destroy": [existing["id"]],
                            },
                            "s1",
                        ]
                    ],
                    using=USING_SIEVE,
                    username=email_addr,
                    password=password,
                )
            return {"enabled": False, "targets": [], "skip_spam": bool(skip_spam)}

        # Build clean Sieve forwarding script (optionally keep spam in local Junk without forwarding out)
        junk_folder = "Junk Mail"
        if skip_spam:
            try:
                mail_acct = sess.get("primaryAccounts", {}).get("urn:ietf:params:jmap:mail") or user_acct
                mb_res = await self.jmap_call(
                    [["Mailbox/get", {"accountId": mail_acct, "ids": None}, "mbj0"]],
                    using=USING_MAIL,
                    username=email_addr,
                    password=password,
                )
                for mb in mb_res["methodResponses"][0][1].get("list", []):
                    if (mb.get("role") or "").lower() == "junk" and mb.get("name"):
                        junk_folder = str(mb["name"])
                        break
            except Exception:
                pass
            safe_junk = junk_folder.replace("\\", "\\\\").replace('"', '\\"')
            lines = [
                'require ["copy", "fileinto"];',
                'if anyof (',
                '  header :matches "X-Spam-Score" "spam*",',
                '  header :contains "X-Spam-Status" "Yes",',
                '  header :is "X-Spam" "yes"',
                ') {',
                f'  fileinto "{safe_junk}";',
                '  stop;',
                '}',
            ]
        else:
            lines = ['require ["copy"];']
        for idx, t in enumerate(targets):
            safe_t = t.replace("\\", "\\\\").replace('"', '\\"')
            if keep_copy or idx < len(targets) - 1:
                lines.append(f'redirect :copy "{safe_t}";')
            else:
                lines.append(f'redirect "{safe_t}";')
        if keep_copy:
            lines.append("keep;")
        script_text = "\n".join(lines) + "\n"

        # Upload script blob
        upload_url = self._to_internal_url(sess["uploadUrl"].replace("{accountId}", user_acct))
        headers = _basic_header(email_addr, password)
        headers["Content-Type"] = "application/sieve"
        ur = await self._get_http().post(upload_url, headers=headers, content=script_text.encode("utf-8"))
        if ur.status_code >= 400:
            raise StalwartError(f"Sieve upload failed ({ur.status_code}): {ur.text[:300]}")
        blob_id = ur.json()["blobId"]

        if existing:
            call = [
                "SieveScript/set",
                {
                    "accountId": user_acct,
                    "update": {existing["id"]: {"blobId": blob_id}},
                    "onSuccessActivateScript": existing["id"],
                },
                "s1",
            ]
        else:
            call = [
                "SieveScript/set",
                {
                    "accountId": user_acct,
                    "create": {"wf0": {"name": "wildmail-forward", "blobId": blob_id}},
                    "onSuccessActivateScript": "#wf0",
                },
                "s1",
            ]
        sres = await self.jmap_call([call], using=USING_SIEVE, username=email_addr, password=password)
        body = sres["methodResponses"][0][1]
        if body.get("notCreated") or body.get("notUpdated"):
            raise StalwartError(f"Sieve forward error: {body}")
        return {"enabled": True, "targets": targets, "keep_copy": keep_copy, "skip_spam": bool(skip_spam), "junk_folder": junk_folder if skip_spam else ""}

    # ---------------- Webmail JMAP operations ----------------

    async def get_mailboxes(self, email_addr: str, password: str) -> tuple[str, list[dict[str, Any]]]:
        sess = await self.get_session(email_addr, password)
        acct = sess["primaryAccounts"]["urn:ietf:params:jmap:mail"]
        res = await self.jmap_call(
            [["Mailbox/get", {"accountId": acct, "ids": None}, "mb0"]],
            using=USING_MAIL,
            username=email_addr,
            password=password,
        )
        mbs = res["methodResponses"][0][1].get("list", [])
        return acct, mbs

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
        acct, mbs = await self.get_mailboxes(email_addr, password)
        if not mailbox_id:
            if folder_role:
                role_mb = next((m for m in mbs if (m.get("role") or "").lower() == folder_role.lower()), None)
                if not role_mb:
                    return {
                        "accountId": acct,
                        "mailboxes": mbs,
                        "activeMailboxId": None,
                        "total": 0,
                        "messages": [],
                    }
                mailbox_id = role_mb["id"]
            else:
                inbox = next((m for m in mbs if m.get("role") == "inbox"), None)
                mailbox_id = inbox["id"] if inbox else (mbs[0]["id"] if mbs else None)

        flt: dict[str, Any] = {}
        if mailbox_id:
            flt["inMailbox"] = mailbox_id
        if search.strip():
            flt["text"] = search.strip()
        mf = (mail_filter or "all").strip().lower()
        if mf == "unread":
            flt["notKeyword"] = "$seen"
        elif mf == "starred":
            flt["hasKeyword"] = "$flagged"

        res = await self.jmap_call(
            [
                [
                    "Email/query",
                    {
                        "accountId": acct,
                        "filter": flt or None,
                        "sort": [{"property": "receivedAt", "isAscending": False}],
                        "position": position,
                        "limit": limit,
                        "calculateTotal": True,
                    },
                    "q0",
                ],
                [
                    "Email/get",
                    {
                        "accountId": acct,
                        "#ids": {"resultOf": "q0", "name": "Email/query", "path": "/ids"},
                        "properties": [
                            "id",
                            "threadId",
                            "mailboxIds",
                            "keywords",
                            "size",
                            "receivedAt",
                            "sentAt",
                            "from",
                            "to",
                            "cc",
                            "replyTo",
                            "subject",
                            "preview",
                            "hasAttachment",
                            "messageId",
                            "header:Delivered-To:asText",
                        ],
                    },
                    "g0",
                ],
            ],
            using=USING_MAIL,
            username=email_addr,
            password=password,
        )
        q_res = res["methodResponses"][0][1]
        g_res = res["methodResponses"][1][1]
        return {
            "accountId": acct,
            "mailboxes": mbs,
            "activeMailboxId": mailbox_id,
            "total": q_res.get("total", len(g_res.get("list", []))),
            "messages": g_res.get("list", []),
        }

    async def get_message_detail(
        self, email_addr: str, password: str, message_id: str, mark_seen: bool = True
    ) -> dict[str, Any]:
        sess = await self.get_session(email_addr, password)
        acct = sess["primaryAccounts"]["urn:ietf:params:jmap:mail"]
        res = await self.jmap_call(
            [
                [
                    "Email/get",
                    {
                        "accountId": acct,
                        "ids": [message_id],
                        "fetchTextBodyValues": True,
                        "fetchHTMLBodyValues": True,
                        "maxBodyValueBytes": 512000,
                        "properties": [
                            "id",
                            "blobId",
                            "threadId",
                            "mailboxIds",
                            "keywords",
                            "size",
                            "receivedAt",
                            "sentAt",
                            "from",
                            "to",
                            "cc",
                            "bcc",
                            "replyTo",
                            "subject",
                            "messageId",
                            "inReplyTo",
                            "references",
                            "textBody",
                            "htmlBody",
                            "bodyValues",
                            "attachments",
                            "headers",
                            "header:Delivered-To:asText",
                            "header:Authentication-Results:asText",
                        ],
                    },
                    "g0",
                ]
            ],
            using=USING_MAIL,
            username=email_addr,
            password=password,
        )
        items = res["methodResponses"][0][1].get("list", [])
        if not items:
            raise StalwartError("邮件不存在")
        msg = items[0]
        # Extract extra standard headers safely from RFC 8621 `headers` list
        # (avoids invalidArguments on restricted header:Return-Path:asText forms)
        hdr_map: dict[str, str] = {}
        for h in msg.pop("headers", None) or []:
            hname = (h.get("name") or "").strip().lower()
            hval = (h.get("value") or "").strip()
            if hname and hval and hname not in hdr_map:
                hdr_map[hname] = hval
        for hdr_key, out_key in [
            ("x-original-to", "header:X-Original-To:asText"),
            ("return-path", "header:Return-Path:asText"),
            ("received-spf", "header:Received-SPF:asText"),
            ("dkim-signature", "header:DKIM-Signature:asText"),
            ("user-agent", "header:User-Agent:asText"),
            ("x-mailer", "header:X-Mailer:asText"),
        ]:
            if hdr_key in hdr_map and not msg.get(out_key):
                msg[out_key] = hdr_map[hdr_key]
        if not msg.get("header:Delivered-To:asText") and "delivered-to" in hdr_map:
            msg["header:Delivered-To:asText"] = hdr_map["delivered-to"]
        if not msg.get("header:Authentication-Results:asText") and "authentication-results" in hdr_map:
            msg["header:Authentication-Results:asText"] = hdr_map["authentication-results"]
        # Auto mark as seen (unless caller requested peek mode)
        if mark_seen and not msg.get("keywords", {}).get("$seen"):
            try:
                await self.update_message(email_addr, password, message_id, seen=True)
                msg.setdefault("keywords", {})["$seen"] = True
            except Exception:
                pass
        return msg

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
        sess = await self.get_session(email_addr, password)
        acct = sess["primaryAccounts"]["urn:ietf:params:jmap:mail"]
        if destroy:
            call = ["Email/set", {"accountId": acct, "destroy": [message_id]}, "u0"]
        else:
            patch: dict[str, Any] = {}
            if seen is not None:
                patch["keywords/$seen"] = True if seen else None
            if flagged is not None:
                patch["keywords/$flagged"] = True if flagged else None
            if move_to_role and not move_to_mailbox_id:
                _, mbs = await self.get_mailboxes(email_addr, password)
                target_mb = next((m for m in mbs if (m.get("role") or "").lower() == move_to_role.lower()), None)
                if not target_mb and move_to_role.lower() == "archive":
                    created = await self.create_folder(email_addr, password, "Archive", role="archive")
                    move_to_mailbox_id = created.get("id")
                elif target_mb:
                    move_to_mailbox_id = target_mb["id"]
            if move_to_mailbox_id:
                patch["mailboxIds"] = {move_to_mailbox_id: True}
            call = ["Email/set", {"accountId": acct, "update": {message_id: patch}}, "u0"]
        res = await self.jmap_call([call], using=USING_MAIL, username=email_addr, password=password)
        return res["methodResponses"][0][1]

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
        ids = [m for m in message_ids if m]
        if not ids:
            return {"ok": True, "count": 0}
        sess = await self.get_session(email_addr, password)
        acct = sess["primaryAccounts"]["urn:ietf:params:jmap:mail"]
        patch: dict[str, Any] = {}
        if not destroy:
            if seen is not None:
                patch["keywords/$seen"] = True if seen else None
            if flagged is not None:
                patch["keywords/$flagged"] = True if flagged else None
            if move_to_role and not move_to_mailbox_id:
                _, mbs = await self.get_mailboxes(email_addr, password)
                target_mb = next((m for m in mbs if (m.get("role") or "").lower() == move_to_role.lower()), None)
                if not target_mb and move_to_role.lower() == "archive":
                    # Create Archive folder automatically if not present
                    created = await self.create_folder(email_addr, password, "Archive", role="archive")
                    move_to_mailbox_id = created.get("id")
                elif target_mb:
                    move_to_mailbox_id = target_mb["id"]
            if move_to_mailbox_id:
                patch["mailboxIds"] = {move_to_mailbox_id: True}
            if not patch:
                return {"ok": True, "count": 0}

        # Process in safe JMAP chunks of 200 so thousands of messages succeed reliably
        last_resp: dict[str, Any] = {"ok": True, "count": 0}
        chunk_size = 200
        for i in range(0, len(ids), chunk_size):
            chunk = ids[i : i + chunk_size]
            if destroy:
                call = ["Email/set", {"accountId": acct, "destroy": chunk}, "bu0"]
            else:
                call = ["Email/set", {"accountId": acct, "update": {mid: dict(patch) for mid in chunk}}, "bu0"]
            res = await self.jmap_call([call], using=USING_MAIL, username=email_addr, password=password)
            last_resp = res["methodResponses"][0][1]
        return last_resp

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
        """Fast ID-only JMAP Email/query pagination across an entire folder/scope."""
        acct, mbs = await self.get_mailboxes(email_addr, password)
        if not mailbox_id:
            if folder_role:
                role_mb = next((m for m in mbs if (m.get("role") or "").lower() == folder_role.lower()), None)
                if not role_mb:
                    return []
                mailbox_id = role_mb["id"]
            else:
                inbox = next((m for m in mbs if m.get("role") == "inbox"), None)
                mailbox_id = inbox["id"] if inbox else (mbs[0]["id"] if mbs else None)

        flt: dict[str, Any] = {}
        if mailbox_id:
            flt["inMailbox"] = mailbox_id
        if search.strip():
            flt["text"] = search.strip()
        mf = (mail_filter or "all").strip().lower()
        if mf == "unread":
            flt["notKeyword"] = "$seen"
        elif mf == "starred":
            flt["hasKeyword"] = "$flagged"

        collected: list[str] = []
        pos = 0
        page_sz = 500
        while len(collected) < max_ids:
            batch_lim = min(page_sz, max_ids - len(collected))
            res = await self.jmap_call(
                [
                    [
                        "Email/query",
                        {
                            "accountId": acct,
                            "filter": flt or None,
                            "sort": [{"property": "receivedAt", "isAscending": False}],
                            "position": pos,
                            "limit": batch_lim,
                        },
                        "qa0",
                    ]
                ],
                using=USING_MAIL,
                username=email_addr,
                password=password,
            )
            page_ids = res["methodResponses"][0][1].get("ids") or []
            if not page_ids:
                break
            collected.extend(page_ids)
            if len(page_ids) < batch_lim:
                break
            pos += len(page_ids)
        return collected

    async def create_folder(
        self,
        email_addr: str,
        password: str,
        name: str,
        parent_id: Optional[str] = None,
        role: Optional[str] = None,
    ) -> dict[str, Any]:
        clean = (name or "").strip()
        if not clean:
            raise StalwartError("文件夹名称不能为空")
        sess = await self.get_session(email_addr, password)
        acct = sess["primaryAccounts"]["urn:ietf:params:jmap:mail"]
        payload: dict[str, Any] = {"name": clean, "parentId": parent_id or None}
        if role:
            payload["role"] = role
        res = await self.jmap_call(
            [["Mailbox/set", {"accountId": acct, "create": {"f0": payload}}, "cf0"]],
            using=USING_MAIL,
            username=email_addr,
            password=password,
        )
        body = res["methodResponses"][0][1]
        if body.get("notCreated"):
            raise StalwartError(f"创建文件夹失败: {body['notCreated']}")
        created = (body.get("created") or {}).get("f0") or {}
        return {"id": created.get("id", ""), "name": clean, "role": role}

    async def rename_folder(self, email_addr: str, password: str, folder_id: str, new_name: str) -> dict[str, Any]:
        clean = (new_name or "").strip()
        if not clean:
            raise StalwartError("文件夹名称不能为空")
        acct, mbs = await self.get_mailboxes(email_addr, password)
        target = next((m for m in mbs if m.get("id") == folder_id), None)
        if not target:
            raise StalwartError("文件夹不存在")
        if target.get("role"):
            raise StalwartError("系统默认文件夹不支持重命名")
        res = await self.jmap_call(
            [["Mailbox/set", {"accountId": acct, "update": {folder_id: {"name": clean}}}, "rf0"]],
            using=USING_MAIL,
            username=email_addr,
            password=password,
        )
        body = res["methodResponses"][0][1]
        if body.get("notUpdated"):
            raise StalwartError(f"重命名文件夹失败: {body['notUpdated']}")
        return {"id": folder_id, "name": clean}

    async def delete_folder(self, email_addr: str, password: str, folder_id: str) -> dict[str, Any]:
        acct, mbs = await self.get_mailboxes(email_addr, password)
        target = next((m for m in mbs if m.get("id") == folder_id), None)
        if not target:
            raise StalwartError("文件夹不存在")
        if target.get("role"):
            raise StalwartError("系统默认文件夹不能删除")
        res = await self.jmap_call(
            [
                [
                    "Mailbox/set",
                    {"accountId": acct, "destroy": [folder_id], "onDestroyRemoveEmails": False},
                    "df0",
                ]
            ],
            using=USING_MAIL,
            username=email_addr,
            password=password,
        )
        body = res["methodResponses"][0][1]
        if body.get("notDestroyed"):
            err = body["notDestroyed"].get(folder_id, {})
            if isinstance(err, dict) and err.get("type") == "mailboxHasEmail":
                raise StalwartError("该文件夹下仍有邮件，请先移走或清空后再删除")
            raise StalwartError(f"删除文件夹失败: {body['notDestroyed']}")
        return {"ok": True, "id": folder_id}

    async def save_draft(
        self,
        auth_user: str,
        auth_password: str,
        from_addr: str,
        to_addrs: list[str],
        subject: str = "",
        body_text: str = "",
        body_html: str = "",
        cc_addrs: Optional[list[str]] = None,
        bcc_addrs: Optional[list[str]] = None,
        in_reply_to: str = "",
        references: str = "",
        attachments: Optional[list[tuple[str, bytes, str]]] = None,
        replace_draft_id: str = "",
    ) -> dict[str, Any]:
        """Save or update a draft email in the mailbox's native JMAP Drafts folder."""
        cc_addrs = cc_addrs or []
        bcc_addrs = bcc_addrs or []
        _, pure_from = email.utils.parseaddr(from_addr or auth_user)
        from_domain = pure_from.split("@", 1)[1] if "@" in pure_from else (auth_user.split("@", 1)[1] if "@" in auth_user else "localhost")

        msg = EmailMessage()
        msg["From"] = _check_header_no_crlf((from_addr or auth_user).strip(), "From")
        if to_addrs:
            msg["To"] = _check_header_no_crlf(", ".join(to_addrs), "To")
        if cc_addrs:
            msg["Cc"] = _check_header_no_crlf(", ".join(cc_addrs), "Cc")
        if bcc_addrs:
            msg["Bcc"] = _check_header_no_crlf(", ".join(bcc_addrs), "Bcc")
        msg["Subject"] = _check_header_no_crlf(subject or "", "Subject")
        msg["Date"] = email.utils.formatdate(localtime=True)
        msg["Message-ID"] = f"<{uuid.uuid4().hex}@{from_domain}>"
        if in_reply_to:
            msg["In-Reply-To"] = _check_header_no_crlf(in_reply_to, "In-Reply-To")
        if references:
            msg["References"] = _check_header_no_crlf(references, "References")

        if body_html and body_text:
            msg.set_content(body_text)
            msg.add_alternative(body_html, subtype="html")
        elif body_html:
            plain_fallback = re.sub(r"<[^>]+>", "", body_html)
            msg.set_content(plain_fallback)
            msg.add_alternative(body_html, subtype="html")
        else:
            msg.set_content(body_text or "")

        for fname, fbytes, fmime in (attachments or []):
            ctype = fmime or mimetypes.guess_type(fname)[0] or "application/octet-stream"
            maintype, subtype = ctype.split("/", 1) if "/" in ctype else ("application", "octet-stream")
            msg.add_attachment(fbytes, maintype=maintype, subtype=subtype, filename=fname)

        raw_bytes = msg.as_bytes()
        sess = await self.get_session(auth_user, auth_password)
        acct = sess["primaryAccounts"]["urn:ietf:params:jmap:mail"]
        _, mbs = await self.get_mailboxes(auth_user, auth_password)
        drafts_mb = next((m for m in mbs if (m.get("role") or "").lower() == "drafts"), None)
        if not drafts_mb:
            created_mb = await self.create_folder(auth_user, auth_password, "Drafts", role="drafts")
            drafts_mb = {"id": created_mb["id"]}

        upload_url = self._to_internal_url(sess["uploadUrl"].replace("{accountId}", acct))
        headers = _basic_header(auth_user, auth_password)
        headers["Content-Type"] = "message/rfc822"
        async with httpx.AsyncClient(timeout=20.0) as client:
            ur = await client.post(upload_url, headers=headers, content=raw_bytes)
            if ur.status_code >= 400:
                raise StalwartError(f"上传草稿失败 ({ur.status_code}): {ur.text[:200]}")
            blob_id = ur.json()["blobId"]

        calls: list[Any] = [
            [
                "Email/import",
                {
                    "accountId": acct,
                    "emails": {
                        "draft0": {
                            "blobId": blob_id,
                            "mailboxIds": {drafts_mb["id"]: True},
                            "keywords": {"$draft": True, "$seen": True},
                        }
                    },
                },
                "imp_d0",
            ]
        ]
        if replace_draft_id:
            calls.append(["Email/set", {"accountId": acct, "destroy": [replace_draft_id]}, "del_d0"])

        res = await self.jmap_call(calls, using=USING_MAIL, username=auth_user, password=auth_password)
        imp_res = res["methodResponses"][0][1]
        if imp_res.get("notCreated"):
            raise StalwartError(f"保存草稿失败: {imp_res['notCreated']}")
        new_id = ((imp_res.get("created") or {}).get("draft0") or {}).get("id", "")
        return {"ok": True, "draft_id": new_id, "mailbox_email": auth_user}

    async def download_blob(
        self,
        email_addr: str,
        password: str,
        blob_id: str,
        name: str = "attachment",
        content_type: str = "application/octet-stream",
        max_bytes: int = MAX_BLOB_DOWNLOAD_BYTES,
    ) -> tuple[bytes, str]:
        safe_blob_id = validate_blob_id(blob_id)
        safe_name = sanitize_download_filename(name)
        safe_ct = (content_type or "application/octet-stream").split(";", 1)[0].strip() or "application/octet-stream"
        sess = await self.get_session(email_addr, password)
        acct = str(sess["primaryAccounts"]["urn:ietf:params:jmap:mail"])
        raw_dl_url = (
            sess["downloadUrl"]
            .replace("{accountId}", quote(acct, safe=""))
            .replace("{blobId}", quote(safe_blob_id, safe=""))
            .replace("{name}", quote(safe_name, safe=""))
            .replace("{type}", quote(safe_ct, safe=""))
        )
        parsed = urlparse(raw_dl_url)
        if ".." in parsed.path.split("/") or not parsed.path.startswith("/jmap/download/"):
            raise StalwartError("非法的 JMAP 附件下载路径")
        dl_url = self._to_internal_url(raw_dl_url)
        headers = _basic_header(email_addr, password)
        headers.pop("Content-Type", None)
        chunks: list[bytes] = []
        total = 0
        async with self._get_http().stream("GET", dl_url, headers=headers) as r:
            if r.status_code >= 400:
                raise StalwartError(f"Download blob failed ({r.status_code})")
            async for chunk in r.aiter_bytes(65536):
                total += len(chunk)
                if max_bytes > 0 and total > max_bytes:
                    raise StalwartError(f"附件大小超过下载上限（最大 {max_bytes // (1024 * 1024)} MB）")
                chunks.append(chunk)
            resp_ct = r.headers.get("content-type", safe_ct)
        return b"".join(chunks), resp_ct

    async def send_mail_smtp_and_archive(
        self,
        auth_user: str,
        auth_password: str,
        from_addr: str,
        to_addrs: list[str],
        subject: str,
        body_text: str = "",
        body_html: str = "",
        cc_addrs: Optional[list[str]] = None,
        bcc_addrs: Optional[list[str]] = None,
        in_reply_to: str = "",
        references: str = "",
        attachments: Optional[list[tuple[str, bytes, str]]] = None,
    ) -> dict[str, Any]:
        """
        Send arbitrary prefix/subdomain From via Stalwart internal SMTP (full DKIM signing!),
        then archive the exact RFC822 message into the user's Sent mailbox via JMAP Email/import.
        """
        cc_addrs = cc_addrs or []
        bcc_addrs = bcc_addrs or []
        _, pure_from = email.utils.parseaddr(from_addr)
        if not pure_from or "@" not in pure_from:
            raise StalwartError("发件人邮箱格式不正确")
        from_domain = pure_from.split("@", 1)[1]

        msg = EmailMessage()
        msg["From"] = _check_header_no_crlf(from_addr, "From")
        msg["To"] = _check_header_no_crlf(", ".join(to_addrs), "To")
        if cc_addrs:
            msg["Cc"] = _check_header_no_crlf(", ".join(cc_addrs), "Cc")
        msg["Subject"] = _check_header_no_crlf(subject, "Subject")
        msg["Date"] = email.utils.formatdate(localtime=True)
        msg["Message-ID"] = f"<{uuid.uuid4().hex}@{from_domain}>"
        if in_reply_to:
            msg["In-Reply-To"] = _check_header_no_crlf(in_reply_to, "In-Reply-To")
        if references:
            msg["References"] = _check_header_no_crlf(references, "References")

        if body_html and body_text:
            msg.set_content(body_text)
            msg.add_alternative(body_html, subtype="html")
        elif body_html:
            plain_fallback = re.sub(r"<[^>]+>", "", body_html)
            msg.set_content(plain_fallback)
            msg.add_alternative(body_html, subtype="html")
        else:
            msg.set_content(body_text or "")

        for fname, fbytes, fmime in (attachments or []):
            ctype = fmime or mimetypes.guess_type(fname)[0] or "application/octet-stream"
            maintype, subtype = ctype.split("/", 1) if "/" in ctype else ("application", "octet-stream")
            msg.add_attachment(fbytes, maintype=maintype, subtype=subtype, filename=fname)

        raw_bytes = msg.as_bytes()
        all_rcpts = []
        for addr in to_addrs + cc_addrs + bcc_addrs:
            _, p = email.utils.parseaddr(addr)
            if p and "@" in p:
                all_rcpts.append(p)
        if not all_rcpts:
            raise StalwartError("至少需要一个有效收件人地址")

        # Send via internal Stalwart submission ports (prefer 465 implicit TLS, which is bound by default,
        # then 587 STARTTLS / plain; NEVER fall back to unauthenticated port 25 or mask real SMTP rejections).
        tls_ctx = ssl.create_default_context()
        tls_ctx.check_hostname = False
        tls_ctx.verify_mode = ssl.CERT_NONE

        last_err: Optional[Exception] = None
        sent_via = ""
        for port, use_tls, start_tls in [
            (465, True, False),
            (587, False, True),
            (587, False, False),
        ]:
            smtp = aiosmtplib.SMTP(
                hostname=STALWART_SMTP_HOST,
                port=port,
                local_hostname=from_domain,
                use_tls=use_tls,
                start_tls=start_tls,
                tls_context=tls_ctx,
                timeout=20,
            )
            try:
                await smtp.connect()
                await smtp.login(auth_user, auth_password)
                await smtp.sendmail(pure_from, all_rcpts, raw_bytes)
                await smtp.quit()
                sent_via = f"{STALWART_SMTP_HOST}:{port}"
                last_err = None
                break
            except aiosmtplib.SMTPResponseException as e:
                # Server explicitly responded with an SMTP rejection (e.g. 535 auth failed,
                # 501 5.5.4 sender not allowed, 550 rcpt rejected). Surface it directly without
                # masking it via another port fallback.
                last_err = e
                try:
                    smtp.close()
                except Exception:
                    pass
                break
            except Exception as e:
                last_err = e
                try:
                    smtp.close()
                except Exception:
                    pass

        if last_err is not None:
            raise StalwartError(f"SMTP 发信失败: {last_err}")

        # Archive into Sent mailbox via JMAP Email/import (best-effort)
        archived = False
        try:
            sess = await self.get_session(auth_user, auth_password)
            acct = sess["primaryAccounts"]["urn:ietf:params:jmap:mail"]
            _, mbs = await self.get_mailboxes(auth_user, auth_password)
            sent_mb = next((m for m in mbs if m.get("role") == "sent"), None)
            if sent_mb:
                upload_url = self._to_internal_url(sess["uploadUrl"].replace("{accountId}", acct))
                headers = _basic_header(auth_user, auth_password)
                headers["Content-Type"] = "message/rfc822"
                ur = await self._get_http().post(upload_url, headers=headers, content=raw_bytes)
                if ur.status_code < 400:
                    blob_id = ur.json()["blobId"]
                    await self.jmap_call(
                        [
                            [
                                "Email/import",
                                {
                                    "accountId": acct,
                                    "emails": {
                                        "sent0": {
                                            "blobId": blob_id,
                                            "mailboxIds": {sent_mb["id"]: True},
                                            "keywords": {"$seen": True},
                                        }
                                    },
                                },
                                "imp0",
                            ]
                        ],
                        using=USING_MAIL,
                        username=auth_user,
                        password=auth_password,
                    )
                    archived = True
        except Exception:
            archived = False

        return {
            "ok": True,
            "message_id": msg["Message-ID"],
            "from": from_addr,
            "to": all_rcpts,
            "sent_via": sent_via,
            "archived_to_sent": archived,
        }

    # ---------------- Stalwart Mail-Port IP Blocklist (x:BlockedIp) ----------------

    async def list_blocked_ips(self) -> list[dict[str, Any]]:
        """List all IP / CIDR entries currently blocked on Stalwart mail ports (25/465/587/993/143)."""
        acct = await self.get_mgmt_account_id()
        res = await self.jmap_call([["x:BlockedIp/get", {"accountId": acct, "ids": None}, "bip0"]])
        return res["methodResponses"][0][1].get("list", [])

    async def block_ip(self, address: str, reason: str = "manual") -> bool:
        """Add an IP or CIDR to Stalwart x:BlockedIp (idempotent; ignores already-blocked entries)."""
        addr = (address or "").strip()
        if not addr:
            return False
        existing = await self.list_blocked_ips()
        if any((x.get("address") or "").strip().lower() == addr.lower() for x in existing):
            return False
        acct = await self.get_mgmt_account_id()
        safe_reason = reason if reason in ("manual", "portScanning", "bruteForce", "spam", "rateLimit") else "manual"
        res = await self.jmap_call(
            [
                [
                    "x:BlockedIp/set",
                    {"accountId": acct, "create": {"b0": {"address": addr, "reason": safe_reason}}},
                    "bip1",
                ]
            ]
        )
        created = res["methodResponses"][0][1].get("created") or {}
        if "b0" in created:
            try:
                await self.reload_blocked_ips()
            except Exception:
                pass
            return True
        return False

    async def unblock_ip(self, address: str) -> int:
        """Remove matching IP/CIDR entry from Stalwart x:BlockedIp."""
        addr = (address or "").strip().lower()
        if not addr:
            return 0
        existing = await self.list_blocked_ips()
        ids = [x["id"] for x in existing if (x.get("address") or "").strip().lower() == addr and x.get("id")]
        if not ids:
            return 0
        acct = await self.get_mgmt_account_id()
        res = await self.jmap_call([["x:BlockedIp/set", {"accountId": acct, "destroy": ids}, "bip2"]])
        destroyed = res["methodResponses"][0][1].get("destroyed") or []
        if destroyed:
            try:
                await self.reload_blocked_ips()
            except Exception:
                pass
        return len(destroyed)

    async def unblock_ips_batch(self, addresses: list[str]) -> int:
        """Remove multiple IP/CIDR entries from Stalwart x:BlockedIp in safe chunks of 200."""
        targets = {a.strip().lower() for a in addresses if a and a.strip()}
        if not targets:
            return 0
        existing = await self.list_blocked_ips()
        ids = [x["id"] for x in existing if (x.get("address") or "").strip().lower() in targets and x.get("id")]
        if not ids:
            return 0
        acct = await self.get_mgmt_account_id()
        destroyed_total = 0
        for i in range(0, len(ids), 200):
            chunk = ids[i : i + 200]
            res = await self.jmap_call([["x:BlockedIp/set", {"accountId": acct, "destroy": chunk}, "bip2"]])
            destroyed_total += len(res["methodResponses"][0][1].get("destroyed") or [])
        if destroyed_total:
            try:
                await self.reload_blocked_ips()
            except Exception:
                pass
        return destroyed_total

    async def push_blocked_ips_batch(self, addresses: list[str]) -> int:
        """Push a list of public IP/CIDR entries into Stalwart x:BlockedIp in safe chunks of 200."""
        clean = [a.strip() for a in addresses if a and a.strip()]
        if not clean:
            return 0
        existing = await self.list_blocked_ips()
        existing_set = {(x.get("address") or "").strip().lower() for x in existing}
        to_add = [a for a in dict.fromkeys(clean) if a.lower() not in existing_set]
        if not to_add:
            return 0
        acct = await self.get_mgmt_account_id()
        created_total = 0
        for offset in range(0, len(to_add), 200):
            chunk = to_add[offset : offset + 200]
            create_map = {f"b{i}": {"address": a, "reason": "manual"} for i, a in enumerate(chunk)}
            res = await self.jmap_call([["x:BlockedIp/set", {"accountId": acct, "create": create_map}, "bip3"]])
            created_total += len(res["methodResponses"][0][1].get("created") or {})
        if created_total:
            try:
                await self.reload_blocked_ips()
            except Exception:
                pass
        return created_total
