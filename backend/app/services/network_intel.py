from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import time
from datetime import datetime, timezone
from typing import Any

import httpx

from .http_safe import USER_AGENT

RDAP_BOOTSTRAP_URLS = {
    "domain": "https://data.iana.org/rdap/dns.json",
    "ipv4": "https://data.iana.org/rdap/ipv4.json",
    "ipv6": "https://data.iana.org/rdap/ipv6.json",
}
_BOOTSTRAP_TTL = 6 * 3600
_bootstrap_cache: dict[str, tuple[float, list[tuple[list[str], list[str]]]]] = {}

# Known registry RDAP base URLs that are missing from, or stale in, the IANA bootstrap file.
# Each URL is tried before the bootstrap and rdap.org entries.
RDAP_REGISTRY_OVERRIDES: dict[str, tuple[str, ...]] = {
    # .io is not in the IANA RDAP bootstrap; Identity Digital operates its RDAP service.
    "io": ("https://rdap.identitydigital.services/rdap/",),
    # The bootstrap lists rdap.nic.net.ng, which returns HTTP 404; NiRA's RDAP answers on whois.nic.net.ng.
    "ng": ("https://whois.nic.net.ng/",),
}

_WHOIS_TTL = 6 * 3600
_whois_server_cache: dict[str, tuple[float, str | None]] = {}
_WHOIS_TIMEOUT = 8.0
_WHOIS_MAX_BYTES = 128 * 1024
_RDAP_DEADLINE_SECONDS = 50.0

DOH_RESOLVERS = [
    ("dns.google", "https://dns.google/resolve", {}),
    ("cloudflare-dns.com", "https://cloudflare-dns.com/dns-query", {"accept": "application/dns-json"}),
    ("dns.quad9.net", "https://dns.quad9.net/dns-query", {"accept": "application/dns-json"}),
]

TYPE_NAMES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 257: "CAA",
}
NAME_TYPES = {v: k for k, v in TYPE_NAMES.items()}


class LookupError_(RuntimeError):
    pass


async def doh_query(name: str, record_type: str) -> dict[str, Any]:
    type_num = NAME_TYPES.get(record_type.upper())
    if not type_num:
        raise LookupError_(f"Unsupported record type {record_type}.")
    errors: list[str] = []
    for resolver_name, url, extra_headers in DOH_RESOLVERS:
        try:
            async with httpx.AsyncClient(timeout=8, headers={"User-Agent": USER_AGENT, **extra_headers}) as client:
                r = await client.get(url, params={"name": name, "type": type_num})
                if r.status_code != 200:
                    errors.append(f"{resolver_name}: HTTP {r.status_code}")
                    continue
                data = r.json()
                answers = []
                for ans in data.get("Answer", []) or []:
                    if ans.get("type") in TYPE_NAMES:
                        answers.append(
                            {
                                "name": str(ans.get("name", "")).rstrip("."),
                                "type": TYPE_NAMES.get(ans.get("type"), str(ans.get("type"))),
                                "ttl": int(ans.get("TTL", 0) or 0),
                                "data": str(ans.get("data", "")),
                            }
                        )
                return {
                    "status": int(data.get("Status", 0)),
                    "answers": answers,
                    "authority": data.get("Authority", []) or [],
                    "resolver": resolver_name,
                    "source": f"DoH:{resolver_name}",
                }
        except (httpx.HTTPError, ValueError) as exc:
            errors.append(f"{resolver_name}: {exc.__class__.__name__}")
    raise LookupError_("DNS lookup failed: " + "; ".join(errors))


async def resolve_ips(host: str) -> list[str]:
    ips: list[str] = []
    results = await asyncio.gather(*(doh_query(host, rtype) for rtype in ("A", "AAAA")), return_exceptions=True)
    for res in results:
        if isinstance(res, Exception):
            continue
        for ans in res["answers"]:
            if ans["type"] in ("A", "AAAA"):
                try:
                    ip = ipaddress.ip_address(ans["data"])
                    if str(ip) not in ips:
                        ips.append(str(ip))
                except ValueError:
                    continue
    if not ips:
        # DNS-over-HTTPS can be blocked or rate limited. Fall back to the local
        # system resolver so a working host is not reported as unresolved.
        try:
            infos = await asyncio.wait_for(
                asyncio.to_thread(socket.getaddrinfo, host, None, 0, socket.SOCK_STREAM), timeout=4.0
            )
            for info in infos:
                try:
                    ip = ipaddress.ip_address(str(info[4][0]).split("%")[0])
                except (ValueError, IndexError):
                    continue
                if str(ip) not in ips:
                    ips.append(str(ip))
        except (OSError, asyncio.TimeoutError, UnicodeError):
            pass
    return ips


async def reverse_dns(ip: str) -> str | None:
    try:
        ptr = ipaddress.ip_address(ip).reverse_pointer
        res = await doh_query(ptr, "PTR")
        for ans in res["answers"]:
            if ans["type"] == "PTR":
                return ans["data"].rstrip(".")
    except (ValueError, LookupError_):
        return None
    return None


def _vcard_value(entity: dict[str, Any], key: str) -> str | None:
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2:
        return None
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] == key:
            val = item[3]
            if isinstance(val, list):
                return " ".join(str(x) for x in val if x)
            if val:
                return str(val)
    return None


def _event_date(events: list[dict[str, Any]], *actions: str) -> str | None:
    for ev in events or []:
        action = str(ev.get("eventAction", "")).lower()
        if action in actions and ev.get("eventDate"):
            return str(ev["eventDate"])
    return None


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


async def _bootstrap_services(kind: str, timeout: float = 8.0) -> list[tuple[list[str], list[str]]]:
    cached = _bootstrap_cache.get(kind)
    if cached and time.monotonic() - cached[0] < _BOOTSTRAP_TTL:
        return cached[1]
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, headers={"User-Agent": USER_AGENT}) as client:
            r = await client.get(RDAP_BOOTSTRAP_URLS[kind])
            if r.status_code != 200:
                return []
            data = r.json()
        services = [
            ([str(k) for k in entry[0]], [str(u) for u in entry[1]])
            for entry in (data.get("services") or [])
            if isinstance(entry, list) and len(entry) == 2 and entry[0] and entry[1]
        ]
    except (httpx.HTTPError, ValueError):
        return []
    if services:
        _bootstrap_cache[kind] = (time.monotonic(), services)
    return services


def _registry_urls(services: list[tuple[list[str], list[str]]], key: str, kind: str) -> list[str]:
    """Pick registry RDAP base URLs for a domain or IP from the IANA bootstrap data."""
    urls: list[str] = []
    if kind == "domain":
        domain = key.lower().rstrip(".")
        best_len = -1
        for keys, entry_urls in services:
            for tld in keys:
                t = tld.lower().lstrip(".")
                if not t:
                    continue
                if (domain == t or domain.endswith("." + t)) and len(t) > best_len:
                    best_len = len(t)
                    urls = list(entry_urls)
        tld = domain.rsplit(".", 1)[-1]
        overrides = list(RDAP_REGISTRY_OVERRIDES.get(tld, ()))
        urls = overrides + [u for u in urls if u not in overrides]
    else:
        try:
            addr = ipaddress.ip_address(key)
        except ValueError:
            return []
        for keys, entry_urls in services:
            for cidr in keys:
                try:
                    if addr in ipaddress.ip_network(cidr, strict=False):
                        urls = list(entry_urls)
                        break
                except ValueError:
                    continue
            if urls:
                break
    https_first = [u for u in urls if u.startswith("https://")]
    return https_first + [u for u in urls if not u.startswith("https://")]


def _host(url: str) -> str:
    try:
        return httpx.URL(url).host or url
    except Exception:
        return url


async def _rdap_get(kind: str, key: str, label: str, *, deadline: float | None = None) -> tuple[dict[str, Any], str]:
    """Fetch an RDAP object. Try registry endpoints, then rdap.org.

    One registry answering 404 does not stop the lookup: stale bootstrap entries
    and registries that return 404 for unknown paths are common, so every
    candidate is tried. Each request has a short timeout and the whole lookup
    shares a time budget so the collector never hangs past its own timeout.
    """
    deadline = deadline or (time.monotonic() + _RDAP_DEADLINE_SECONDS)
    remaining = deadline - time.monotonic()
    services = await _bootstrap_services(kind, timeout=max(2.0, min(8.0, remaining)))
    # Registry base URLs take "domain/<name>" or "ip/<address>"; rdap.org uses the same layout.
    path = f"domain/{key}" if kind == "domain" else f"ip/{key}"
    candidates = [u.rstrip("/") + "/" + path for u in _registry_urls(services, key, kind)]
    candidates.append(f"https://rdap.org/{path}")
    errors: list[str] = []
    not_found_hosts: list[str] = []
    seen: set[str] = set()
    headers = {"User-Agent": USER_AGENT, "Accept": "application/rdap+json, application/json"}
    async with httpx.AsyncClient(timeout=8, follow_redirects=True, headers=headers) as client:
        for url in candidates:
            if url in seen:
                continue
            seen.add(url)
            for attempt in range(2):
                remaining = deadline - time.monotonic()
                if remaining < 1.5:
                    errors.append("time budget exhausted")
                    break
                try:
                    r = await client.get(url, timeout=max(2.0, min(8.0, remaining)))
                except httpx.HTTPError as exc:
                    errors.append(f"{_host(url)}: {exc.__class__.__name__}")
                    if deadline - time.monotonic() < 3:
                        break
                    await asyncio.sleep(0.4)
                    continue
                if r.status_code == 200:
                    try:
                        payload = r.json()
                    except ValueError:
                        errors.append(f"{_host(url)}: invalid JSON")
                        break
                    error_code = payload.get("errorCode") if isinstance(payload, dict) else None
                    if isinstance(payload, dict) and not (isinstance(error_code, int) and error_code >= 400):
                        return payload, str(r.url)
                    errors.append(f"{_host(url)}: unexpected RDAP response")
                    break
                if r.status_code == 404:
                    not_found_hosts.append(_host(url))
                    break
                errors.append(f"{_host(url)}: HTTP {r.status_code}")
                if r.status_code < 500 and r.status_code != 429:
                    break
                if attempt == 0:
                    await asyncio.sleep(0.5)
    if not_found_hosts and not errors:
        raise LookupError_("No RDAP record was found for this domain." if kind == "domain" else "No RDAP network record was found.")
    detail = "; ".join(dict.fromkeys(errors)) or (f"HTTP 404 from {', '.join(dict.fromkeys(not_found_hosts))}" if not_found_hosts else "no RDAP endpoint was available")
    raise LookupError_(f"{label} failed ({detail}).")


def _parse_rdap_domain(raw: dict[str, Any], domain: str, source_url: str) -> dict[str, Any]:
    events = raw.get("events") or []
    entities = raw.get("entities") or []
    registrar = None
    registrar_iana = None
    registrant_org = None
    registrant_name = None
    identified_entities: list[dict[str, Any]] = []
    for ent in entities:
        roles = [str(x).lower() for x in (ent.get("roles") or [])]
        name = _vcard_value(ent, "fn")
        org = _vcard_value(ent, "org")
        if name or org:
            identified_entities.append({"roles": roles, "name": name, "org": org, "handle": ent.get("handle")})
        if "registrar" in roles:
            registrar = name or org or ent.get("handle")
            for pid in ent.get("publicIds") or []:
                if str(pid.get("type", "")).upper() in ("IANA REGISTRAR ID", "IANA"):
                    registrar_iana = str(pid.get("identifier"))
        if "registrant" in roles:
            registrant_org = org
            registrant_name = name
    nameservers = [str(ns.get("ldhName", "")).lower().rstrip(".") for ns in (raw.get("nameservers") or []) if ns.get("ldhName")]
    result = {
        "handle": raw.get("handle"),
        "domain": raw.get("ldhName") or domain,
        "registrar": registrar,
        "registrar_iana_id": registrar_iana,
        "registration_date": _event_date(events, "registration"),
        "expiration_date": _event_date(events, "expiration"),
        "last_changed": _event_date(events, "last changed", "last update of rdap database"),
        "nameservers": nameservers,
        "statuses": raw.get("status") or [],
        "registrant_org": registrant_org,
        "registrant_name": registrant_name,
        "registrant_redacted": bool(not registrant_org and not registrant_name),
        "secure_dns": raw.get("secureDNS") or {},
        "entities": identified_entities[:20],
        "source_url": source_url,
        "raw": raw,
        "protocol": "rdap",
    }
    return result


async def _whois_query(server: str, query: str, timeout: float) -> str:
    """Send one WHOIS query on port 43 and return the decoded reply."""
    reader, writer = await asyncio.wait_for(asyncio.open_connection(server, 43), timeout=timeout)
    try:
        writer.write((query + "\r\n").encode("ascii", "ignore"))
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        chunks: list[bytes] = []
        total = 0
        while total < _WHOIS_MAX_BYTES:
            try:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=timeout)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks).decode("utf-8", "replace")
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def _whois_server_for_tld(tld: str, timeout: float) -> str | None:
    cached = _whois_server_cache.get(tld)
    if cached and time.monotonic() - cached[0] < _WHOIS_TTL:
        return cached[1]
    text = await _whois_query("whois.iana.org", tld, timeout=timeout)
    match = re.search(r"^whois:\s*(\S+)", text, flags=re.IGNORECASE | re.MULTILINE)
    server = match.group(1).strip().rstrip(".") if match else None
    if server and not re.fullmatch(r"[A-Za-z0-9.-]+", server):
        server = None
    if server:
        _whois_server_cache[tld] = (time.monotonic(), server)
    return server


_WHOIS_DATE_FORMATS = (
    "%Y-%m-%dT%H:%M:%S.%fZ",
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d",
    "%d-%b-%Y",
    "%d-%B-%Y",
    "%d.%m.%Y",
    "%Y.%m.%d",
    "%d/%m/%Y",
    "%Y/%m/%d",
    "%Y%m%d",
)


def _normalize_whois_date(value: str | None) -> str | None:
    if not value:
        return None
    text = value.strip()
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if dt.tzinfo else dt.isoformat()
    except ValueError:
        pass
    for fmt in _WHOIS_DATE_FORMATS:
        try:
            dt = datetime.strptime(text, fmt)
            return dt.date().isoformat()
        except ValueError:
            continue
    return None


def _whois_pairs(text: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped[0] in "%#" or ":" not in stripped:
            continue
        key, value = stripped.split(":", 1)
        key = re.sub(r"\s+", " ", key.strip().lower())
        value = value.strip()
        if key and value:
            pairs.append((key, value))
    return pairs


def _whois_value(pairs: list[tuple[str, str]], *keys: str) -> str | None:
    wanted = set(keys)
    for key, value in pairs:
        if key in wanted:
            return value
    return None


def _whois_values(pairs: list[tuple[str, str]], *keys: str) -> list[str]:
    wanted = set(keys)
    return [value for key, value in pairs if key in wanted]


def _clean_whois_domain(value: str | None) -> str | None:
    if not value:
        return None
    cleaned = re.sub(r"\s*\(.*?\)\s*$", "", value).strip()
    return cleaned or None


def _parse_whois_domain(text: str, domain: str, server: str) -> dict[str, Any]:
    pairs = _whois_pairs(text)
    registrar = _clean_whois_domain(
        _whois_value(pairs, "registrar", "sponsoring registrar", "registrar name", "registrar organization", "registrar company name")
    )
    registrar_iana_id = _whois_value(pairs, "registrar iana id", "sponsoring registrar iana id")
    registration_date = _normalize_whois_date(
        _whois_value(
            pairs,
            "creation date",
            "created on",
            "created",
            "registered on",
            "registration date",
            "domain registration date",
            "domain create date",
            "registry creation date",
            "registered date",
            "registration time",
        )
    )
    expiration_date = _normalize_whois_date(
        _whois_value(
            pairs,
            "registry expiry date",
            "registrar registration expiration date",
            "expiration date",
            "expiry date",
            "expiry",
            "expiration time",
            "paid-till",
            "renewal date",
            "domain expiration date",
            "registrar expiration date",
        )
    )
    last_changed = _normalize_whois_date(
        _whois_value(pairs, "updated date", "last updated", "last modified", "changed", "domain last updated date", "last update")
    )
    nameservers: list[str] = []
    for value in _whois_values(pairs, "name server", "nameserver", "nserver", "domain nameserver", "name servers"):
        for token in re.split(r"[\s,]+", value.strip().lower()):
            ns = token.strip().rstrip(".")
            if ns and "." in ns and "@" not in ns and ns not in nameservers:
                nameservers.append(ns)
    statuses: list[str] = []
    for value in _whois_values(pairs, "domain status", "status"):
        status = value.split()[0].strip().rstrip(";",)
        if status and status.lower() not in {s.lower() for s in statuses}:
            statuses.append(status)
    registrant_org = _whois_value(pairs, "registrant organization", "registrant org", "registrant company", "organisation", "organization")
    registrant_name = _whois_value(pairs, "registrant name", "registrant")
    privacy_markers = ("redacted", "privacy", "protected", "not disclosed", "withheld", "gdpr", "non-public", "data protected")
    redacted = (
        not registrant_org and not registrant_name
    ) or any(
        any(marker in (value or "").lower() for marker in privacy_markers) for value in (registrant_org, registrant_name)
    )
    if redacted:
        registrant_org = None
        registrant_name = None
    return {
        "handle": None,
        "domain": domain,
        "registrar": registrar,
        "registrar_iana_id": registrar_iana_id,
        "registration_date": registration_date,
        "expiration_date": expiration_date,
        "last_changed": last_changed,
        "nameservers": nameservers,
        "statuses": statuses,
        "registrant_org": registrant_org,
        "registrant_name": registrant_name,
        "registrant_redacted": redacted,
        "secure_dns": {},
        "entities": [],
        "source_url": f"whois://{server}/{domain}",
        "raw": {"protocol": "whois", "server": server, "domain": domain, "text": text[:60000]},
        "protocol": "whois",
    }


def _whois_not_found(text: str) -> bool:
    low = text.lower()
    markers = (
        "no match",
        "not found",
        "no entries found",
        "no data found",
        "no domain found",
        "domain not found",
        "does not exist",
        "not registered",
        "no object found",
        "no such domain",
    )
    return any(marker in low for marker in markers)


async def whois_domain(domain: str, *, deadline: float | None = None) -> dict[str, Any]:
    """WHOIS fallback on port 43 with an IANA referral. Returns the same shape as rdap_domain."""
    deadline = deadline or (time.monotonic() + _RDAP_DEADLINE_SECONDS)

    async def remaining() -> float:
        return deadline - time.monotonic()

    tld = domain.lower().rstrip(".").rsplit(".", 1)[-1]
    try:
        budget = await remaining()
        if budget < 2:
            raise LookupError_("WHOIS time budget exhausted")
        server = await _whois_server_for_tld(tld, timeout=max(2.0, min(_WHOIS_TIMEOUT, budget)))
        if not server:
            raise LookupError_("no WHOIS server is listed for this TLD")
        budget = await remaining()
        if budget < 2:
            raise LookupError_("WHOIS time budget exhausted")
        text = await _whois_query(server, domain, timeout=max(2.0, min(_WHOIS_TIMEOUT, budget)))
        if not text.strip():
            raise LookupError_(f"{server} returned an empty reply")
        parsed = _parse_whois_domain(text, domain, server)
        if not parsed["registrar"] and not parsed["registration_date"] and _whois_not_found(text):
            raise LookupError_("no registration record was found for this domain")
        return parsed
    except LookupError_:
        raise
    except (OSError, asyncio.TimeoutError, ValueError) as exc:
        raise LookupError_(f"WHOIS lookup failed: {exc.__class__.__name__}") from exc


async def rdap_domain(domain: str) -> dict[str, Any]:
    deadline = time.monotonic() + _RDAP_DEADLINE_SECONDS
    try:
        raw, source_url = await _rdap_get("domain", domain, "RDAP lookup", deadline=deadline)
        return _parse_rdap_domain(raw, domain, source_url)
    except LookupError_ as rdap_exc:
        try:
            return await whois_domain(domain, deadline=deadline)
        except LookupError_ as whois_exc:
            raise LookupError_(f"{rdap_exc} WHOIS fallback also failed: {whois_exc}.") from whois_exc


async def rdap_ip(ip: str) -> dict[str, Any]:
    kind = "ipv4" if ":" not in ip else "ipv6"
    raw, _source_url = await _rdap_get(kind, ip, "IP RDAP lookup")
    asn = None
    org = None
    handles: list[str] = []
    for ent in raw.get("entities") or []:
        h = ent.get("handle")
        if h:
            handles.append(str(h))
            if str(h).upper().startswith("AS") and str(h)[2:].isdigit() and not asn:
                asn = str(h).upper()
        for pid in ent.get("publicIds") or []:
            if "ASN" in str(pid.get("type", "")).upper():
                asn = f"AS{pid.get('identifier')}"
        org = org or _vcard_value(ent, "org") or _vcard_value(ent, "fn")
    if not asn and raw.get("handle") and str(raw["handle"]).upper().startswith("AS"):
        asn = str(raw["handle"]).upper()
    prefix = None
    try:
        cidrs = raw.get("cidr0_cidrs") or []
        if cidrs:
            first = cidrs[0]
            if first.get("v4prefix") and first.get("length"):
                prefix = f"{first['v4prefix']}/{first['length']}"
            elif first.get("v6prefix") and first.get("length"):
                prefix = f"{first['v6prefix']}/{first['length']}"
        if not prefix and raw.get("startAddress") and raw.get("endAddress"):
            nets = list(
                ipaddress.summarize_address_range(
                    ipaddress.ip_address(raw["startAddress"]), ipaddress.ip_address(raw["endAddress"])
                )
            )
            prefix = str(nets[0]) if nets else None
    except (ValueError, KeyError):
        prefix = None
    return {
        "handle": raw.get("handle"),
        "name": raw.get("name"),
        "asn": asn,
        "org": org or raw.get("name"),
        "network_prefix": prefix,
        "start_address": raw.get("startAddress"),
        "end_address": raw.get("endAddress"),
        "country": raw.get("country"),
        "type": raw.get("type"),
        "handles": handles,
        "raw": raw,
    }


async def ip_geolocation(ip: str) -> dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=8, headers={"User-Agent": USER_AGENT}) as client:
            r = await client.get(f"https://ipwho.is/{ip}")
            if r.status_code == 200:
                data = r.json()
                if data.get("success"):
                    conn = data.get("connection") or {}
                    return {
                        "country": data.get("country"),
                        "city": data.get("city"),
                        "latitude": data.get("latitude"),
                        "longitude": data.get("longitude"),
                        "asn": f"AS{conn.get('asn')}" if conn.get("asn") else None,
                        "org": conn.get("org"),
                        "isp": conn.get("isp"),
                        "source": "ipwho.is",
                    }
    except (httpx.HTTPError, ValueError):
        pass
    try:
        async with httpx.AsyncClient(timeout=8, headers={"User-Agent": USER_AGENT}) as client:
            r = await client.get(f"https://ipapi.co/{ip}/json/")
            if r.status_code == 200:
                data = r.json()
                if not data.get("error"):
                    return {
                        "country": data.get("country_name"),
                        "city": data.get("city"),
                        "latitude": data.get("latitude"),
                        "longitude": data.get("longitude"),
                        "asn": data.get("asn"),
                        "org": data.get("org"),
                        "isp": data.get("org"),
                        "source": "ipapi.co",
                    }
    except (httpx.HTTPError, ValueError):
        pass
    return {}
