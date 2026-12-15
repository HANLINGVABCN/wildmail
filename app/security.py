import ipaddress
import re
import threading
import time
from collections import defaultdict, deque
from typing import Callable, Optional
from urllib.parse import quote

from fastapi import HTTPException, Request


_client_ip_resolver: Optional[Callable[[Request], str]] = None


def set_client_ip_resolver(fn: Callable[[Request], str]) -> None:
    global _client_ip_resolver
    _client_ip_resolver = fn


def _is_trusted_proxy_ip(host: str) -> bool:
    if not host:
        return False
    try:
        ip = ipaddress.ip_address(host.strip())
        return bool(ip.is_loopback or ip.is_private or ip.is_link_local)
    except ValueError:
        return host.strip().lower() in ("localhost",)


def get_client_ip(request: Request) -> str:
    """Return real client IP according to configured IP Guard trust mode (direct / proxy / cloudflare)."""
    if _client_ip_resolver is not None:
        try:
            return _client_ip_resolver(request)
        except Exception:
            pass
    peer = request.client.host if request.client else ""
    return (peer or "unknown")[:64]


def is_https_request(request: Request) -> bool:
    if request.url.scheme == "https":
        return True
    peer = request.client.host if request.client else ""
    if _is_trusted_proxy_ip(peer):
        proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
        if proto == "https":
            return True
    return False


class SlidingWindowLimiter:
    """Lightweight thread-safe in-memory sliding-window rate limiter & failure lockout tracker."""

    def __init__(self, max_keys: int = 10000) -> None:
        self._lock = threading.Lock()
        self._hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._max_keys = max_keys
        self._last_gc = time.monotonic()

    def _gc_locked(self, now: float, max_age: float = 7200.0) -> None:
        if len(self._hits) < self._max_keys and (now - self._last_gc) < 300.0:
            return
        self._last_gc = now
        dead = []
        for k, dq in self._hits.items():
            while dq and (now - dq[0]) > max_age:
                dq.popleft()
            if not dq:
                dead.append(k)
        for k in dead:
            self._hits.pop(k, None)
        # Hard cap eviction when active keys still exceed max_keys (prevents repeated O(N) scans)
        if len(self._hits) >= self._max_keys:
            target = max(1, int(self._max_keys * 0.8))
            overflow = len(self._hits) - target
            oldest = sorted(self._hits.items(), key=lambda kv: kv[1][-1] if kv[1] else 0.0)[:overflow]
            for k, _ in oldest:
                self._hits.pop(k, None)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
            self._last_gc = time.monotonic()

    def _prune_key_locked(self, bucket: str, key: str, now: float, window_sec: float) -> deque[float]:
        dq = self._hits[(bucket, key)]
        cutoff = now - window_sec
        while dq and dq[0] < cutoff:
            dq.popleft()
        return dq

    def check_and_hit(
        self,
        bucket: str,
        key: str,
        limit: int,
        window_sec: float,
        detail: str = "请求过于频繁，请稍后再试",
    ) -> None:
        now = time.monotonic()
        with self._lock:
            self._gc_locked(now)
            dq = self._prune_key_locked(bucket, key, now, window_sec)
            if len(dq) >= limit:
                retry = max(1, int(window_sec - (now - dq[0])))
                raise HTTPException(status_code=429, detail=f"{detail}（约 {retry} 秒后重试）")
            dq.append(now)

    def check_not_locked(
        self,
        bucket: str,
        key: str,
        limit: int,
        window_sec: float,
        detail: str = "尝试次数过多，请稍后再试",
    ) -> None:
        now = time.monotonic()
        with self._lock:
            self._gc_locked(now)
            dq = self._prune_key_locked(bucket, key, now, window_sec)
            if len(dq) >= limit:
                retry = max(1, int(window_sec - (now - dq[0])))
                mins = max(1, (retry + 59) // 60)
                raise HTTPException(status_code=429, detail=f"{detail}（请约 {mins} 分钟后再试）")

    def record_failure(self, bucket: str, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            self._gc_locked(now)
            self._hits[(bucket, key)].append(now)

    def clear(self, bucket: str, key: str) -> None:
        with self._lock:
            self._hits.pop((bucket, key), None)


limiter = SlidingWindowLimiter()


_DANGEROUS_DOWNLOAD_MIMES = {
    "text/html",
    "application/xhtml+xml",
    "image/svg+xml",
    "text/javascript",
    "application/javascript",
    "application/x-javascript",
    "text/xml",
    "application/xml",
}


def sanitize_download_filename(name: Optional[str]) -> str:
    raw = (name or "attachment").replace("\\", "/").split("/")[-1]
    cleaned = re.sub(r'[\x00-\x1f\x7f"<>:|?*]', "_", raw).strip(" .")
    if not cleaned:
        cleaned = "attachment"
    return cleaned[:180]


def build_content_disposition(filename: Optional[str]) -> str:
    safe = sanitize_download_filename(filename)
    ascii_fallback = re.sub(r"[^A-Za-z0-9._-]", "_", safe) or "attachment"
    encoded = quote(safe, safe="")
    return f'attachment; filename="{ascii_fallback}"; filename*=UTF-8\'\'{encoded}'


_SUBDOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")


def normalize_subdomain(raw: Optional[str]) -> str:
    """Validate and normalize an optional subdomain label (e.g. 'vip' or 'a.b.c'). Empty string means root domain."""
    s = (raw or "").strip().lower().strip(".")
    if not s:
        return ""
    if len(s) > 120 or not _SUBDOMAIN_RE.match(s):
        raise ValueError("子域名格式无效：仅支持小写字母、数字、连字符和点（例如 vip 或 a.b），且每段首尾需为字母或数字")
    return s


def safe_attachment_media_type(ctype: Optional[str]) -> str:
    base = (ctype or "application/octet-stream").split(";", 1)[0].strip().lower()
    if not base or "/" not in base or base in _DANGEROUS_DOWNLOAD_MIMES:
        return "application/octet-stream"
    if not re.match(r"^[a-z0-9.+-]+/[a-z0-9.+-]+$", base):
        return "application/octet-stream"
    return base


MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024
MAX_TOTAL_ATTACHMENTS_BYTES = 35 * 1024 * 1024
MAX_ATTACHMENTS_COUNT = 20
MAX_BLOB_DOWNLOAD_BYTES = 35 * 1024 * 1024

_VALID_BLOB_ID_RE = re.compile(r"^[A-Za-z0-9._~-]{1,256}$")


def validate_blob_id(blob_id: Optional[str]) -> str:
    raw = (blob_id or "").strip()
    if not raw or ".." in raw or not _VALID_BLOB_ID_RE.match(raw):
        raise HTTPException(status_code=400, detail="无效的附件标识 (blobId)")
    return raw


async def read_upload_limited(
    upload: object,
    max_single: int = MAX_ATTACHMENT_BYTES,
    remaining_total: int = MAX_TOTAL_ATTACHMENTS_BYTES,
) -> bytes:
    """Stream-read a FastAPI UploadFile in chunks with hard single-file and total size limits (HTTP 413)."""
    chunks: list[bytes] = []
    size = 0
    limit = min(max_single, remaining_total)
    while True:
        chunk = await upload.read(65536)  # type: ignore[attr-defined]
        if not chunk:
            break
        size += len(chunk)
        if size > limit:
            if size > max_single:
                raise HTTPException(
                    status_code=413,
                    detail=f"单个附件超过大小限制（最大 {max_single // (1024 * 1024)} MB）",
                )
            raise HTTPException(
                status_code=413,
                detail=f"附件总大小超过限制（最大 {MAX_TOTAL_ATTACHMENTS_BYTES // (1024 * 1024)} MB）",
            )
        chunks.append(chunk)
    return b"".join(chunks)
