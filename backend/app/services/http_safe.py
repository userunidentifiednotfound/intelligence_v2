from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtensionOID

import os

from ..config import get_settings

USER_AGENT = "DWI-Intelligence/1.0 (+authorized security research)"
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
BLOCKED_HOSTNAMES = {
    "localhost",
    "metadata.google.internal",
    "metadata",
    "instance-data",
    "169.254.169.254",
}


class UnsafeTargetError(ValueError):
    pass


class FetchError(RuntimeError):
    pass


@dataclass
class SafeResponse:
    status_code: int
    headers: dict[str, str]
    content: bytes
    final_url: str
    redirect_chain: list[dict[str, Any]] = field(default_factory=list)
    truncated: bool = False
    pinned_ip: str | None = None
    url: str = ""

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", "replace")


def is_public_ip(ip_text: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        return False
    # Carrier-grade NAT and benchmark ranges may report as global on older Python versions.
    for network in ("100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4"):
        if ip in ipaddress.ip_network(network):
            return False
    return True


async def resolve_host(host: str, port: int = 443) -> list[str]:
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(loop.getaddrinfo(host, port, type=socket.SOCK_STREAM), timeout=6)
    except (socket.gaierror, asyncio.TimeoutError) as exc:
        raise FetchError(f"Could not resolve {host}.") from exc
    seen: list[str] = []
    for info in infos:
        ip = info[4][0]
        if isinstance(ipaddress.ip_address(ip), ipaddress.IPv6Address) and ipaddress.ip_address(ip).ipv4_mapped:
            ip = str(ipaddress.ip_address(ip).ipv4_mapped)
        if ip not in seen:
            seen.append(ip)
    return seen


def _validate_url(url: str) -> tuple[str, str, int, str]:
    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise UnsafeTargetError("Malformed URL.") from exc
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise UnsafeTargetError("Only http and https URLs are allowed.")
    if parsed.username or parsed.password:
        raise UnsafeTargetError("URLs with credentials are not allowed.")
    host = (parsed.hostname or "").strip().rstrip(".").lower()
    if not host:
        raise UnsafeTargetError("URL has no host.")
    if host in BLOCKED_HOSTNAMES or host.endswith((".local", ".internal", ".localdomain", ".home.arpa")):
        raise UnsafeTargetError("Target host is not allowed.")
    # Reject literal IP targets for web probing; targets must be domain names.
    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        literal_ip = None
    if literal_ip is not None and (not get_settings().allow_private_targets_for_tests or not literal_ip.is_loopback):
        raise UnsafeTargetError("Direct IP targets are not allowed.")
    port = parsed.port or (443 if scheme == "https" else 80)
    if port not in (80, 443, 8080, 8443):
        raise UnsafeTargetError("URL port is not allowed for web probing.")
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    return scheme, host, port, path


def outbound_proxy() -> str | None:
    """Return the configured outbound proxy URL, if any."""
    settings = get_settings()
    if settings.outbound_proxy:
        return settings.outbound_proxy
    for env_name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        value = os.environ.get(env_name)
        if value:
            return value
    return None


async def safe_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    timeout: float | None = None,
    max_bytes: int | None = None,
    max_redirects: int = 5,
    allow_private: bool | None = None,
) -> SafeResponse:
    settings = get_settings()
    if allow_private is None:
        allow_private = settings.allow_private_targets_for_tests
    timeout = timeout or settings.http_timeout_seconds
    max_bytes = max_bytes or settings.max_http_bytes
    req_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        req_headers.update(headers)

    current_url = url
    current_method = method.upper()
    chain: list[dict[str, Any]] = []
    proxy = outbound_proxy()
    client = httpx.AsyncClient(timeout=httpx.Timeout(timeout), follow_redirects=False, proxy=proxy)
    try:
        for hop in range(max_redirects + 1):
            scheme, host, port, path = _validate_url(current_url)
            ips = await resolve_host(host, port)
            if not ips:
                raise FetchError(f"No addresses found for {host}.")
            if not allow_private:
                blocked = [ip for ip in ips if not is_public_ip(ip)]
                if blocked:
                    raise UnsafeTargetError(f"{host} resolves to a non-public address.")
            last_exc: Exception | None = None
            redirected = False
            ip_candidates = [None] if proxy else ips[:3]
            for ip in ip_candidates:
                if proxy:
                    connect_url = current_url
                    h = dict(req_headers)
                    extensions = {}
                else:
                    ip_display = f"[{ip}]" if ":" in ip else ip
                    connect_url = f"{scheme}://{ip_display}:{port}{path}"
                    host_header = host if port in (443, 80) else f"{host}:{port}"
                    h = dict(req_headers)
                    h["Host"] = host_header
                    extensions = {"sni_hostname": host} if scheme == "https" else {}
                try:
                    async with client.stream(current_method, connect_url, headers=h, extensions=extensions) as resp:
                        status = resp.status_code
                        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                        location = resp_headers.get("location")
                        if status in REDIRECT_STATUSES and location:
                            next_url = urljoin(current_url, location)
                            chain.append({"url": current_url, "status": status, "location": next_url, "ip": ip if ip else "proxy"})
                            if status == 303:
                                current_method = "GET"
                            current_url = next_url
                            redirected = True
                            break
                        chunks: list[bytes] = []
                        size = 0
                        truncated = False
                        async for chunk in resp.aiter_bytes():
                            chunks.append(chunk)
                            size += len(chunk)
                            if size > max_bytes:
                                truncated = True
                                break
                        body = b"".join(chunks)[:max_bytes]
                        return SafeResponse(
                            status_code=status,
                            headers=resp_headers,
                            content=body,
                            final_url=current_url,
                            redirect_chain=list(chain),
                            truncated=truncated,
                            pinned_ip=ip if ip else None,
                            url=url,
                        )
                except (httpx.HTTPError, ssl.SSLError, OSError) as exc:
                    last_exc = exc
                    continue
            if redirected:
                continue
            if last_exc is not None:
                raise FetchError(f"Request failed: {last_exc.__class__.__name__}")
            raise FetchError("No usable address returned a response.")
        raise FetchError("Too many redirects.")
    finally:
        await client.aclose()


def _cert_name(name: x509.Name) -> str:
    parts = []
    for attr in name:
        key = {
            "commonName": "CN",
            "organizationName": "O",
            "organizationalUnitName": "OU",
            "countryName": "C",
        }.get(attr.rfc4514_attribute_name, attr.rfc4514_attribute_name)
        parts.append(f"{key}={attr.value}")
    return ", ".join(parts)


def inspect_tls(host: str, ip: str | None = None, port: int = 443, verify: bool = True, timeout: float = 8.0) -> dict[str, Any]:
    """Open a pinned TLS connection and return certificate metadata. Runs in a worker thread."""
    result: dict[str, Any] = {"checked": True, "host": host, "port": port}
    sock = None
    try:
        target_ip = ip
        if target_ip is None:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            target_ip = infos[0][4][0]
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        sock = socket.create_connection((target_ip, port), timeout=timeout)
        tls = ctx.wrap_socket(sock, server_hostname=host)
        sock = tls
        result["tls_version"] = tls.version()
        cipher = tls.cipher()
        result["cipher"] = cipher[0] if cipher else None
        der = tls.getpeercert(binary_form=True)
        if der:
            cert = x509.load_der_x509_certificate(der)
            result["fingerprint_sha256"] = hashlib.sha256(der).hexdigest()
            result["serial_number"] = format(cert.serial_number, "x")
            result["subject"] = _cert_name(cert.subject)
            result["issuer"] = _cert_name(cert.issuer)
            try:
                san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
                result["san"] = list(san_ext.value.get_values_for_type(x509.DNSName))
            except x509.ExtensionNotFound:
                result["san"] = []
            nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
            na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
            result["not_before"] = nb.isoformat()
            result["not_after"] = na.isoformat()
            result["valid"] = verify
            result["expired"] = na < datetime.now(timezone.utc)
        return result
    except Exception as exc:
        result["error"] = f"{exc.__class__.__name__}: {exc}"[:300]
        result["valid"] = False
        return result
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


async def tls_metadata(host: str, ip: str | None = None, port: int = 443, verify: bool = True) -> dict[str, Any]:
    return await asyncio.to_thread(inspect_tls, host, ip, port, verify)


def cert_to_pem_fields(der: bytes) -> dict[str, Any]:
    cert = x509.load_der_x509_certificate(der)
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san = []
    nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    return {
        "subject": _cert_name(cert.subject),
        "issuer": _cert_name(cert.issuer),
        "serial_number": format(cert.serial_number, "x"),
        "san": san,
        "fingerprint_sha256": hashlib.sha256(der).hexdigest(),
        "not_before": nb,
        "not_after": na,
        "pem": ssl.DER_cert_to_PEM_cert(der),
    }
