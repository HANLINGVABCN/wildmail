import asyncio
import os
import re
import socket
from typing import Any, Optional

import dns.resolver
import dns.reversename
import httpx


CF_API_BASE = "https://api.cloudflare.com/client/v4"


class CloudflareError(Exception):
    pass


class CloudflareClient:
    def __init__(self, auth_mode: str = "token", api_token: str = "", email: str = "", global_key: str = ""):
        self.auth_mode = auth_mode
        self.api_token = api_token.strip()
        self.email = email.strip()
        self.global_key = global_key.strip()
        self._client: Optional[httpx.AsyncClient] = None

    async def __aenter__(self) -> "CloudflareClient":
        self._client = httpx.AsyncClient(timeout=20.0)
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception:
                pass
            self._client = None

    def _headers(self) -> dict[str, str]:
        h = {"Content-Type": "application/json"}
        if self.auth_mode == "global_key" and self.email and self.global_key:
            h["X-Auth-Email"] = self.email
            h["X-Auth-Key"] = self.global_key
        elif self.api_token:
            h["Authorization"] = f"Bearer {self.api_token}"
        else:
            raise CloudflareError("未配置 Cloudflare 凭证")
        return h

    async def _req(self, method: str, path: str, **kwargs) -> dict[str, Any]:
        if self._client is not None:
            r = await self._client.request(method, f"{CF_API_BASE}{path}", headers=self._headers(), **kwargs)
        else:
            async with httpx.AsyncClient(timeout=20.0) as client:
                r = await client.request(method, f"{CF_API_BASE}{path}", headers=self._headers(), **kwargs)
        data = r.json()
        if r.status_code >= 400 or not data.get("success", False):
            errs = data.get("errors") or [{"message": r.text[:200]}]
            msg = "; ".join(e.get("message", str(e)) for e in errs)
            raise CloudflareError(f"Cloudflare API 错误: {msg}")
        return data

    async def list_zones(self) -> list[dict[str, Any]]:
        data = await self._req("GET", "/zones", params={"per_page": 50})
        return [
            {"id": z["id"], "name": z["name"], "status": z.get("status", "")}
            for z in data.get("result", [])
        ]

    @staticmethod
    def match_zone(zones: list[dict[str, Any]], fqdn: str) -> Optional[dict[str, Any]]:
        dom = fqdn.strip().lower().rstrip(".")
        if dom.startswith("*."):
            dom = dom[2:]
        matches = [z for z in zones if dom == z["name"].lower() or dom.endswith("." + z["name"].lower())]
        if not matches:
            return None
        matches.sort(key=lambda z: len(z["name"]), reverse=True)
        return matches[0]

    async def find_zone_for_domain(self, domain: str) -> Optional[dict[str, Any]]:
        zones = await self.list_zones()
        return self.match_zone(zones, domain)

    async def list_dns_records(self, zone_id: str, rtype: Optional[str] = None, name: Optional[str] = None) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"per_page": 200}
        if rtype:
            params["type"] = rtype
        if name:
            params["name"] = name
        data = await self._req("GET", f"/zones/{zone_id}/dns_records", params=params)
        return data.get("result", [])

    async def upsert_dns_record(
        self,
        zone_id: str,
        rtype: str,
        fqdn: str,
        content: str,
        priority: Optional[int] = None,
        proxied: Optional[bool] = None,
        match_prefix: Optional[str] = None,
        existing_zone_records: Optional[list[dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        fqdn_norm = fqdn.strip().lower().rstrip(".")
        if existing_zone_records is not None:
            existing = [
                r for r in existing_zone_records
                if (r.get("type") or "").upper() == rtype.upper()
                and (r.get("name") or "").strip().lower().rstrip(".") == fqdn_norm
            ]
        else:
            existing = await self.list_dns_records(zone_id, rtype=rtype, name=fqdn)

        target_rec = None
        for rec in existing:
            if match_prefix:
                if (rec.get("content") or "").strip('"').startswith(match_prefix):
                    target_rec = rec
                    break
            else:
                target_rec = rec
                break

        payload: dict[str, Any] = {
            "type": rtype,
            "name": fqdn,
            "content": content,
            "ttl": 300,
        }
        if priority is not None:
            payload["priority"] = priority
        if proxied is not None and rtype in ("A", "AAAA", "CNAME"):
            payload["proxied"] = proxied

        if target_rec:
            same_content = (target_rec.get("content") or "").strip('"') == content.strip('"')
            same_prio = (priority is None) or (target_rec.get("priority") == priority)
            same_prox = (proxied is None or rtype not in ("A", "AAAA", "CNAME")) or (bool(target_rec.get("proxied")) == bool(proxied))
            if same_content and same_prio and same_prox:
                return {"action": "unchanged", "record": target_rec}
            res = await self._req("PUT", f"/zones/{zone_id}/dns_records/{target_rec['id']}", json=payload)
            return {"action": "updated", "record": res["result"]}
        else:
            res = await self._req("POST", f"/zones/{zone_id}/dns_records", json=payload)
            return {"action": "created", "record": res["result"]}


def build_expected_dns_records(
    domain: str,
    mail_hostname: str,
    public_ip: str,
    dkim_selector: str = "",
    dkim_txt: str = "",
    wildcard_subdomain_enabled: bool = True,
    zone_name: str = "",
    dkim_keys: Optional[list[dict[str, str]]] = None,
) -> list[dict[str, Any]]:
    """Build the complete list of required DNS records (supports apex/subdomain zones & dual RSA+Ed25519 DKIM)."""
    dom = domain.strip().lower().rstrip(".")
    host = mail_hostname.strip().lower().rstrip(".")
    zone = (zone_name or dom).strip().lower().rstrip(".")

    def rel_name(fqdn: str) -> str:
        if fqdn == zone:
            return "@"
        suffix = "." + zone
        if fqdn.endswith(suffix):
            return fqdn[: -len(suffix)]
        return fqdn

    spf_val = f"v=spf1 ip4:{public_ip} mx ~all" if public_ip else f"v=spf1 mx a:{host} ~all"
    dmarc_val = f"v=DMARC1; p=none; sp=none; adkim=r; aspf=r; rua=mailto:postmaster@{dom}"

    records: list[dict[str, Any]] = [
        {
            "key": "a_mail",
            "label": "邮局主机 A 记录（必须灰云直连）",
            "type": "A",
            "fqdn": host,
            "host_rel": rel_name(host),
            "content": public_ip or "<服务器公网IPv4>",
            "priority": None,
            "proxied": False,
            "match_prefix": None,
            "required": True,
        },
        {
            "key": "mx_root",
            "label": "主邮局域 MX 记录",
            "type": "MX",
            "fqdn": dom,
            "host_rel": rel_name(dom),
            "content": host,
            "priority": 10,
            "proxied": None,
            "match_prefix": None,
            "required": True,
        },
    ]

    if wildcard_subdomain_enabled:
        records.append(
            {
                "key": "mx_wildcard",
                "label": "任意子域通配 MX 记录（泛子域收信关键）",
                "type": "MX",
                "fqdn": f"*.{dom}",
                "host_rel": rel_name(f"*.{dom}"),
                "content": host,
                "priority": 10,
                "proxied": None,
                "match_prefix": None,
                "required": True,
            }
        )

    records.append(
        {
            "key": "spf_root",
            "label": "主邮局域 SPF 记录",
            "type": "TXT",
            "fqdn": dom,
            "host_rel": rel_name(dom),
            "content": spf_val,
            "priority": None,
            "proxied": None,
            "match_prefix": "v=spf1",
            "required": True,
        }
    )

    if wildcard_subdomain_enabled:
        records.append(
            {
                "key": "spf_wildcard",
                "label": "任意子域通配 SPF 记录（泛子域发信关键）",
                "type": "TXT",
                "fqdn": f"*.{dom}",
                "host_rel": rel_name(f"*.{dom}"),
                "content": spf_val,
                "priority": None,
                "proxied": None,
                "match_prefix": "v=spf1",
                "required": True,
            }
        )

    keys_to_publish = [k for k in (dkim_keys or []) if k.get("selector") and k.get("txt_value")]
    if not keys_to_publish and dkim_selector and dkim_txt:
        keys_to_publish = [{"selector": dkim_selector, "algorithm": "rsa", "txt_value": dkim_txt}]

    for idx, dk in enumerate(keys_to_publish):
        sel = dk["selector"]
        algo = (dk.get("algorithm") or "rsa").upper()
        dkim_fqdn = f"{sel}._domainkey.{dom}"
        records.append(
            {
                "key": f"dkim_{idx}" if idx > 0 else "dkim",
                "label": f"DKIM 签名公钥 ({algo}，主域与所有子域共用)",
                "type": "TXT",
                "fqdn": dkim_fqdn,
                "host_rel": rel_name(dkim_fqdn),
                "content": dk["txt_value"],
                "priority": None,
                "proxied": None,
                "match_prefix": "v=DKIM1",
                "required": True,
            }
        )

    dmarc_fqdn = f"_dmarc.{dom}"
    records.append(
        {
            "key": "dmarc",
            "label": "DMARC 宽松对齐策略（兼容泛子域主域签名）",
            "type": "TXT",
            "fqdn": dmarc_fqdn,
            "host_rel": rel_name(dmarc_fqdn),
            "content": dmarc_val,
            "priority": None,
            "proxied": None,
            "match_prefix": "v=DMARC1",
            "required": True,
        }
    )
    return records


def _make_resolver() -> dns.resolver.Resolver:
    r = dns.resolver.Resolver(configure=False)
    r.nameservers = ["1.1.1.1", "8.8.8.8"]
    r.timeout = 4.0
    r.lifetime = 5.0
    return r


def _query_dns_sync(qname: str, rtype: str) -> list[str]:
    resolver = _make_resolver()
    try:
        ans = resolver.resolve(qname, rtype)
        out = []
        for rdata in ans:
            if rtype == "MX":
                out.append(f"{rdata.preference} {str(rdata.exchange).rstrip('.')}")
            elif rtype == "TXT":
                chunks = [b.decode("utf-8", errors="ignore") for b in rdata.strings]
                out.append("".join(chunks))
            else:
                out.append(str(rdata).rstrip("."))
        return out
    except Exception:
        return []


async def _verify_single_record(rec: dict[str, Any], public_ip: str = "") -> dict[str, Any]:
    fqdn = rec["fqdn"]
    rtype = rec["type"]
    probe_fqdn = fqdn.replace("*.", "wm-probe.") if fqdn.startswith("*.") else fqdn
    actual_list = await asyncio.to_thread(_query_dns_sync, probe_fqdn, rtype)

    ok = False
    hint = ""
    expected = rec["content"]

    if rtype == "A":
        ok = expected in actual_list
        if not actual_list:
            hint = "未查到 A 记录，请添加并确保为仅 DNS（灰云）"
        elif not ok:
            joined_a = ", ".join(actual_list)
            hint = f"当前解析为 {joined_a}（若为 104.x/172.67.x 请关闭 Cloudflare 代理）"
    elif rtype == "MX":
        hosts = [a.split()[-1].lower() for a in actual_list]
        ok = expected.lower() in hosts
        if not actual_list:
            hint = "未查到 MX 记录（泛子域记录名称需填写 * 或 *.子域）"
        elif not ok:
            joined_mx = ", ".join(actual_list)
            hint = f"当前 MX 指向 {joined_mx}，期望指向 {expected}"
    elif rtype == "TXT":
        key = rec["key"]
        if key.startswith("spf"):
            spf_recs = [a for a in actual_list if a.lower().startswith("v=spf1")]
            if spf_recs:
                joined = " ".join(spf_recs)
                ok = (not public_ip) or (f"ip4:{public_ip}" in joined) or ("mx" in joined)
                if not ok:
                    hint = f"SPF 未包含服务器 IP（ip4:{public_ip}）"
            else:
                hint = "未查到 SPF TXT 记录"
        elif key.startswith("dkim"):
            m_exp = re.search(r"p=([A-Za-z0-9+/=]+)", expected)
            exp_p = m_exp.group(1) if m_exp else ""
            ok = any(exp_p and exp_p in a.replace(" ", "") for a in actual_list)
            if not actual_list:
                hint = "未查到 DKIM 公钥 TXT 记录"
            elif not ok:
                hint = "查到的 DKIM 公钥与当前引擎不一致，请同步或重新复制"
        elif key == "dmarc":
            dmarc_recs = [a for a in actual_list if a.lower().startswith("v=dmarc1")]
            ok = len(dmarc_recs) > 0
            if not ok:
                hint = "未查到 DMARC TXT 记录"
            elif "adkim=s" in dmarc_recs[0].lower():
                ok = False
                hint = "DMARC 中 adkim=s 为严格模式，会阻断泛子域主域签名，请改为 adkim=r"

    return {
        **rec,
        "probe_fqdn": probe_fqdn,
        "actual": actual_list,
        "ok": ok,
        "hint": hint or ("配置正确" if ok else "尚未生效或配置有误"),
    }


async def verify_dns_records(records: list[dict[str, Any]], public_ip: str = "") -> list[dict[str, Any]]:
    """Concurrently live-verify all required DNS records against public recursive DNS."""
    return list(await asyncio.gather(*(_verify_single_record(rec, public_ip) for rec in records)))


async def detect_public_ip() -> str:
    env_ip = os.environ.get("PUBLIC_IP", "").strip()
    if env_ip:
        return env_ip
    for url in ["https://api.ipify.org", "https://ipv4.icanhazip.com", "https://ifconfig.me/ip"]:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                r = await client.get(url)
                ip = r.text.strip()
                if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
                    return ip
        except Exception:
            pass
    return ""


def _test_port25_sync() -> dict[str, Any]:
    for target in ["gmail-smtp-in.l.google.com", "alt1.gmail-smtp-in.l.google.com"]:
        try:
            s = socket.create_connection((target, 25), timeout=4)
            banner = s.recv(128).decode(errors="ignore").strip()
            s.close()
            return {"ok": True, "target": target, "detail": f"直连 {target}:25 成功 ({banner[:70]})"}
        except Exception as e:
            last_err = str(e)
    return {"ok": False, "target": "gmail-smtp-in.l.google.com", "detail": f"出站 25 端口不可达 ({last_err})，请联系服务商解封"}


def _check_ptr_and_rbl_sync(public_ip: str, mail_hostname: str) -> dict[str, Any]:
    if not public_ip:
        return {
            "ptr": {"ok": False, "value": "", "detail": "未能自动探测公网 IPv4"},
            "rbl": {"ok": False, "details": []},
        }
    resolver = _make_resolver()
    ptr_val = ""
    try:
        rev = dns.reversename.from_address(public_ip)
        ans = resolver.resolve(rev, "PTR")
        ptr_val = str(ans[0]).rstrip(".")
    except Exception:
        ptr_val = ""

    ptr_ok = bool(ptr_val and mail_hostname and ptr_val.lower() == mail_hostname.lower().rstrip("."))
    if not ptr_val:
        ptr_detail = "当前 IP 未设置 PTR 反向解析（请在 VPS 商家后台设置）"
    elif not mail_hostname:
        ptr_detail = f"当前 PTR 为 {ptr_val}（完成域名设置后会自动核对匹配）"
        ptr_ok = True
    elif ptr_ok:
        ptr_detail = f"PTR 完美匹配邮局主机名 ({ptr_val})"
    else:
        ptr_detail = f"当前 PTR 为 {ptr_val}，与邮局主机名 {mail_hostname} 不一致（建议在 VPS 后台修改以提高进收件箱率）"

    rev_octets = ".".join(reversed(public_ip.split(".")))
    rbl_items = []
    all_clean = True
    for bl, label in [
        ("bl.spamcop.net", "SpamCop"),
        ("b.barracudacentral.org", "Barracuda"),
    ]:
        hits = _query_dns_sync(f"{rev_octets}.{bl}", "A")
        clean = len(hits) == 0
        if not clean:
            all_clean = False
        rbl_items.append({"name": label, "zone": bl, "clean": clean, "hits": hits})

    return {
        "ptr": {"ok": ptr_ok, "value": ptr_val, "detail": ptr_detail},
        "rbl": {"ok": all_clean, "details": rbl_items},
    }


async def run_server_health_check(mail_hostname: str = "") -> dict[str, Any]:
    ip = await detect_public_ip()
    p25_task = asyncio.to_thread(_test_port25_sync)
    ptr_task = asyncio.to_thread(_check_ptr_and_rbl_sync, ip, mail_hostname)
    p25, ptr_rbl = await asyncio.gather(p25_task, ptr_task)
    return {
        "public_ip": ip,
        "mail_hostname": mail_hostname,
        "port25": p25,
        "ptr": ptr_rbl["ptr"],
        "rbl": ptr_rbl["rbl"],
    }
