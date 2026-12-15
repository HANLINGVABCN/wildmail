import asyncio
import ipaddress
import os
import re
import socket
from typing import Any, Optional

import dns.resolver
import dns.reversename
import httpx


CF_API_BASE = "https://api.cloudflare.com/client/v4"

_MULTI_PART_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "com.hk", "org.hk", "edu.hk", "gov.hk", "net.hk",
    "com.tw", "org.tw", "edu.tw", "gov.tw", "net.tw",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "com.sg", "org.sg", "net.sg", "com.br", "net.br", "org.br",
    "co.kr", "or.kr", "co.nz", "net.nz", "org.nz",
    "co.in", "net.in", "org.in", "com.mx", "org.mx",
}


def infer_root_zone(domain: str) -> str:
    dom = (domain or "").strip().lower().rstrip(".")
    parts = [p for p in dom.split(".") if p]
    if len(parts) <= 2:
        return dom
    tail2 = ".".join(parts[-2:])
    if tail2 in _MULTI_PART_TLDS:
        return ".".join(parts[-3:]) if len(parts) >= 3 else dom
    return tail2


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
        try:
            data = r.json()
        except ValueError:
            raise CloudflareError(f"Cloudflare API 返回非 JSON 响应 (HTTP {r.status_code}): {r.text[:200]}")
        if r.status_code >= 400 or not isinstance(data, dict) or not data.get("success", False):
            errs = (data.get("errors") if isinstance(data, dict) else None) or [{"message": r.text[:200]}]
            msg = "; ".join(e.get("message", str(e)) if isinstance(e, dict) else str(e) for e in errs)
            raise CloudflareError(f"Cloudflare API 错误: {msg}")
        return data

    async def list_zones(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        page = 1
        while page <= 50:
            data = await self._req("GET", "/zones", params={"per_page": 50, "page": page})
            batch = data.get("result") or []
            for z in batch:
                out.append({"id": z["id"], "name": z["name"], "status": z.get("status", "")})
            info = data.get("result_info") or {}
            total_pages = int(info.get("total_pages") or 1)
            if page >= total_pages or not batch:
                break
            page += 1
        return out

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
        out: list[dict[str, Any]] = []
        page = 1
        while page <= 50:
            params: dict[str, Any] = {"per_page": 200, "page": page}
            if rtype:
                params["type"] = rtype
            if name:
                params["name"] = name
            data = await self._req("GET", f"/zones/{zone_id}/dns_records", params=params)
            batch = data.get("result") or []
            out.extend(batch)
            info = data.get("result_info") or {}
            total_pages = int(info.get("total_pages") or 1)
            if page >= total_pages or not batch:
                break
            page += 1
        return out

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

        final_content = content
        if target_rec and match_prefix == "v=DMARC1":
            final_content = merge_dmarc_record(target_rec.get("content") or "", content)

        payload: dict[str, Any] = {
            "type": rtype,
            "name": fqdn,
            "content": final_content,
            "ttl": 300,
        }
        if priority is not None:
            payload["priority"] = priority
        if proxied is not None and rtype in ("A", "AAAA", "CNAME"):
            payload["proxied"] = proxied

        if target_rec:
            same_content = (target_rec.get("content") or "").strip('"') == final_content.strip('"')
            same_prio = (priority is None) or (target_rec.get("priority") == priority)
            same_prox = (proxied is None or rtype not in ("A", "AAAA", "CNAME")) or (bool(target_rec.get("proxied")) == bool(proxied))
            if same_content and same_prio and same_prox:
                return {"action": "unchanged", "record": target_rec}
            res = await self._req("PUT", f"/zones/{zone_id}/dns_records/{target_rec['id']}", json=payload)
            return {"action": "updated", "record": res["result"]}
        else:
            res = await self._req("POST", f"/zones/{zone_id}/dns_records", json=payload)
            return {"action": "created", "record": res["result"]}


def merge_dmarc_record(existing_txt: str, desired_txt: str) -> str:
    """Merge an existing DMARC record with WildMail's desired DMARC template, preserving Cloudflare DMARC Management / custom rua URIs and custom policy tags without injecting postmaster@ spam."""
    ex = (existing_txt or "").strip().strip('"')
    ds = (desired_txt or "").strip().strip('"')
    if not ex or not ex.lower().startswith("v=dmarc1"):
        return ds

    def _parse_tags(txt: str) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        for part in txt.split(";"):
            p = part.strip()
            if not p or "=" not in p:
                continue
            k, v = p.split("=", 1)
            out.append((k.strip().lower(), v.strip()))
        return out

    ex_tags = _parse_tags(ex)
    ds_tags = _parse_tags(ds)
    ex_map = {k: v for k, v in ex_tags}
    ds_map = {k: v for k, v in ds_tags}

    # Preserve existing rua URIs cleanly; if Cloudflare DMARC Management or another external
    # collector is configured, do not append (and auto-clean) redundant mailto:postmaster@ addresses.
    ex_ruas = [u.strip() for u in ex_map.get("rua", "").split(",") if u.strip()]
    ds_ruas = [u.strip() for u in ds_map.get("rua", "").split(",") if u.strip()]
    has_external_rua = any("dmarc-reports.cloudflare.net" in u.lower() for u in ex_ruas)
    if ex_ruas:
        rua_source = (
            [u for u in ex_ruas if not u.lower().startswith("mailto:postmaster@")]
            if has_external_rua
            else ex_ruas
        )
        if not rua_source:
            rua_source = ex_ruas
    else:
        rua_source = ds_ruas

    rua_list: list[str] = []
    seen_rua: set[str] = set()
    for u in rua_source:
        if u and u.lower() not in seen_rua:
            seen_rua.add(u.lower())
            rua_list.append(u)

    # Start from existing tags (preserving custom p/sp/ruf/fo/pct/ri) while ensuring relaxed adkim/aspf for wildcard subdomains
    merged_keys: list[str] = []
    merged_map: dict[str, str] = {}
    for k, v in ex_tags:
        if k == "adkim" and v.lower() == "s":
            v = "r"
        if k not in merged_map:
            merged_keys.append(k)
        merged_map[k] = v

    for k, v in ds_tags:
        if k == "rua":
            continue
        if k not in merged_map:
            merged_keys.append(k)
            merged_map[k] = v

    if rua_list:
        if "rua" not in merged_map:
            merged_keys.append("rua")
        merged_map["rua"] = ",".join(rua_list)
    elif "rua" in merged_map:
        merged_keys = [k for k in merged_keys if k != "rua"]
        merged_map.pop("rua", None)

    # Ensure v=DMARC1 is always first
    ordered = ["v"] + [k for k in merged_keys if k != "v"]
    merged_map["v"] = "DMARC1"
    return "; ".join(f"{k}={merged_map[k]}" for k in ordered)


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

    ip_obj = None
    if public_ip:
        try:
            ip_obj = ipaddress.ip_address(public_ip.strip())
        except ValueError:
            ip_obj = None

    if ip_obj is not None and ip_obj.version == 6:
        addr_rtype = "AAAA"
        addr_label = "邮局主机 AAAA 记录（必须灰云直连）"
        spf_val = f"v=spf1 ip6:{ip_obj} mx ~all"
        addr_content = str(ip_obj)
    elif ip_obj is not None:
        addr_rtype = "A"
        addr_label = "邮局主机 A 记录（必须灰云直连）"
        spf_val = f"v=spf1 ip4:{ip_obj} mx ~all"
        addr_content = str(ip_obj)
    else:
        addr_rtype = "A"
        addr_label = "邮局主机 A 记录（必须灰云直连）"
        spf_val = f"v=spf1 mx a:{host} ~all"
        addr_content = "<服务器公网IPv4>"
    dmarc_val = "v=DMARC1; p=none; sp=none; adkim=r; aspf=r"

    records: list[dict[str, Any]] = [
        {
            "key": "a_mail",
            "label": addr_label,
            "type": addr_rtype,
            "fqdn": host,
            "host_rel": rel_name(host),
            "content": addr_content,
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
    diff_ok = False
    hint = ""
    expected = rec["content"]
    actual_display = ""

    def _norm_ws(s: str) -> str:
        return re.sub(r"\s+", " ", (s or "").strip().strip('"')).lower()

    if rtype in ("A", "AAAA"):
        ok = expected in actual_list
        actual_display = ", ".join(actual_list)
        if not actual_list:
            hint = f"未查到 {rtype} 记录，请添加并确保为仅 DNS（灰云）"
        elif not ok:
            hint = f"当前解析为 {actual_display}（若为 Cloudflare 代理 IP 请关闭代理）"
        elif len(actual_list) > 1:
            diff_ok = True
            hint = f"已包含本机 IP，但同时存在多条 {rtype} 记录（不冲突）"
    elif rtype == "MX":
        hosts = [a.split()[-1].lower() for a in actual_list]
        ok = expected.lower() in hosts
        actual_display = ", ".join(actual_list)
        if not actual_list:
            hint = "未查到 MX 记录（泛子域记录名称需填写 * 或 *.子域）"
        elif not ok:
            hint = f"当前 MX 指向 {actual_display}，期望指向 {expected}"
        else:
            exp_full = f"{rec.get('priority', 10)} {expected}".lower()
            if len(actual_list) > 1 or actual_list[0].lower() != exp_full:
                diff_ok = True
                hint = "MX 目标已匹配且可正常收信，但优先级或附加 MX 与默认模板略有不同（不冲突）"
    elif rtype == "TXT":
        key = rec["key"]
        if key.startswith("spf"):
            spf_recs = [a for a in actual_list if a.lower().startswith("v=spf1")]
            if spf_recs:
                actual_display = "\n".join(spf_recs)
                joined = " ".join(spf_recs)
                ip_token = f"ip6:{public_ip}" if (public_ip and ":" in public_ip) else (f"ip4:{public_ip}" if public_ip else "")
                ok = (not ip_token) or (ip_token in joined) or ("mx" in joined)
                if not ok:
                    hint = f"SPF 未包含服务器 IP（{ip_token}）"
                elif len(spf_recs) != 1 or _norm_ws(spf_recs[0]) != _norm_ws(expected):
                    diff_ok = True
                    hint = "SPF 已包含发信授权且可正常使用，但包含自定义参数或与默认模板略有差异（不冲突）"
            else:
                hint = "未查到 SPF TXT 记录"
        elif key.startswith("dkim"):
            m_exp = re.search(r"p=([A-Za-z0-9+/=]+)", expected)
            exp_p = m_exp.group(1) if m_exp else ""
            matched_dkims = [a for a in actual_list if exp_p and exp_p in a.replace(" ", "")]
            ok = len(matched_dkims) > 0
            actual_display = "\n".join(matched_dkims or actual_list)
            if not actual_list:
                hint = "未查到 DKIM 公钥 TXT 记录"
            elif not ok:
                hint = "查到的 DKIM 公钥与当前引擎不一致，请同步或重新复制"
            elif _norm_ws(matched_dkims[0]) != _norm_ws(expected):
                diff_ok = True
                hint = "DKIM 公钥完全匹配，但附加标签与默认模板略有差异（不冲突）"
        elif key == "dmarc":
            dmarc_recs = [a for a in actual_list if a.lower().startswith("v=dmarc1")]
            ok = len(dmarc_recs) > 0
            if not ok:
                hint = "未查到 DMARC TXT 记录"
            else:
                actual_display = dmarc_recs[0]
                if "adkim=s" in dmarc_recs[0].lower():
                    ok = False
                    hint = "DMARC 中 adkim=s 为严格模式，会阻断泛子域主域签名，请改为 adkim=r"
                elif _norm_ws(dmarc_recs[0]) != _norm_ws(expected):
                    diff_ok = True
                    if "dmarc-reports.cloudflare.net" in dmarc_recs[0].lower():
                        hint = "DMARC 策略有效且已接入 Cloudflare DMARC 管理报告（与默认模板不同但不冲突，一键同步时会自动保留）"
                    else:
                        hint = "DMARC 策略有效但包含自定义参数/报告地址（与默认模板不同但不冲突，一键同步时会自动合并保留）"

    return {
        **rec,
        "probe_fqdn": probe_fqdn,
        "actual": actual_list,
        "actual_display": actual_display,
        "ok": ok,
        "diff_ok": diff_ok,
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

    rbl_items = []
    all_clean = True
    is_v4 = False
    try:
        is_v4 = ipaddress.ip_address(public_ip.strip()).version == 4
    except ValueError:
        is_v4 = False
    if is_v4:
        rev_octets = ".".join(reversed(public_ip.strip().split(".")))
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


def _check_dnsbl_resolver_sync(dns_host: str = "unbound", dns_port: int = 53) -> dict[str, Any]:
    """Verify whether Spamhaus ZEN/DBL and URIBL queries succeed (not blocked by public open resolvers)."""
    mode = "system"
    target_ip = ""
    resolver = dns.resolver.Resolver(configure=True)
    if dns_host:
        try:
            infos = socket.getaddrinfo(dns_host, dns_port, socket.AF_INET, socket.SOCK_DGRAM)
            if infos:
                target_ip = infos[0][4][0]
                resolver = dns.resolver.Resolver(configure=False)
                resolver.nameservers = [target_ip]
                resolver.port = int(dns_port)
                mode = "unbound"
        except Exception:
            pass
    resolver.timeout = 4.0
    resolver.lifetime = 8.0

    def _probe(qname: str) -> list[str]:
        for _ in range(2):
            try:
                ans = [str(x).rstrip(".") for x in resolver.resolve(qname, "A")]
                if ans:
                    return ans
            except Exception:
                pass
        return []

    zen = _probe("2.0.0.127.zen.spamhaus.org")
    dbl = _probe("dbltest.com.dbl.spamhaus.org")
    uribl = _probe("test.uribl.com.multi.uribl.com")

    zen_blocked = any(ip.startswith("127.255.255.") for ip in zen)
    zen_ok = any(ip in ("127.0.0.2", "127.0.0.4", "127.0.0.10") for ip in zen) and not zen_blocked
    dbl_blocked = any(ip.startswith("127.255.255.") for ip in dbl)
    dbl_ok = ("127.0.1.2" in dbl) and not dbl_blocked
    uribl_blocked = ("127.0.0.1" in uribl) or (not uribl)
    uribl_ok = any(ip != "127.0.0.1" and ip.startswith("127.0.0.") for ip in uribl)

    all_ok = zen_ok and dbl_ok and uribl_ok
    if all_ok:
        detail = (
            f"内置 Unbound 本地递归正常 ({target_ip}:{dns_port})，Spamhaus ZEN / DBL / URIBL 全部畅通"
            if mode == "unbound"
            else "当前本地递归 DNS 正常，Spamhaus ZEN / DBL / URIBL 全部畅通"
        )
    elif zen_blocked or dbl_blocked or uribl_blocked:
        detail = (
            "当前走公共 DNS，Spamhaus / URIBL 查询已被限流拦截（反垃圾黑名单受限），建议启用 docker-compose 内置 unbound 容器"
            if mode != "unbound"
            else f"已发现 Unbound ({target_ip}:{dns_port}) 但部分黑名单探针受限，请检查出口 IP 或容器网络"
        )
    else:
        detail = "反垃圾黑名单探针超时或未返回预期结果，请检查服务器出站 UDP/53 连通性"

    return {
        "ok": all_ok,
        "mode": mode,
        "resolver": f"{target_ip}:{dns_port}" if target_ip else "system",
        "detail": detail,
        "checks": [
            {"name": "Spamhaus ZEN", "ok": zen_ok, "blocked": zen_blocked, "result": zen},
            {"name": "Spamhaus DBL", "ok": dbl_ok, "blocked": dbl_blocked, "result": dbl},
            {"name": "URIBL", "ok": uribl_ok, "blocked": uribl_blocked, "result": uribl},
        ],
    }


async def run_server_health_check(
    mail_hostname: str = "",
    dns_host: str = "unbound",
    dns_port: int = 53,
) -> dict[str, Any]:
    ip = await detect_public_ip()
    p25_task = asyncio.to_thread(_test_port25_sync)
    ptr_task = asyncio.to_thread(_check_ptr_and_rbl_sync, ip, mail_hostname)
    dnsbl_task = asyncio.to_thread(_check_dnsbl_resolver_sync, dns_host, dns_port)
    p25, ptr_rbl, dnsbl_res = await asyncio.gather(p25_task, ptr_task, dnsbl_task)
    return {
        "public_ip": ip,
        "mail_hostname": mail_hostname,
        "port25": p25,
        "ptr": ptr_rbl["ptr"],
        "rbl": ptr_rbl["rbl"],
        "dnsbl_resolver": dnsbl_res,
    }
