from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Any

import httpx

from .http_safe import USER_AGENT

DOH_RESOLVERS = [
    ("dns.google", "https://dns.google/resolve", {}),
    ("cloudflare-dns.com", "https://cloudflare-dns.com/dns-query", {"accept": "application/dns-json"}),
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
    for rtype in ("A", "AAAA"):
        try:
            res = await doh_query(host, rtype)
        except LookupError_:
            continue
        for ans in res["answers"]:
            if ans["type"] in ("A", "AAAA") and ans["name"].lower().rstrip(".") == host.lower().rstrip("."):
                try:
                    ip = ipaddress.ip_address(ans["data"])
                    if str(ip) not in ips:
                        ips.append(str(ip))
                except ValueError:
                    continue
            elif ans["type"] in ("A", "AAAA"):
                # CNAME chain responses can include answers under the canonical name.
                try:
                    ip = ipaddress.ip_address(ans["data"])
                    if str(ip) not in ips:
                        ips.append(str(ip))
                except ValueError:
                    continue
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


async def rdap_domain(domain: str) -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=15, follow_redirects=True, headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json, application/json"}) as client:
        r = await client.get(f"https://rdap.org/domain/{domain}")
        if r.status_code == 404:
            raise LookupError_("No RDAP record was found for this domain.")
        if r.status_code != 200:
            raise LookupError_(f"RDAP lookup returned HTTP {r.status_code}.")
        raw = r.json()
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
        "source_url": str(r.url),
        "raw": raw,
    }
    return result


async def rdap_ip(ip: str) -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=15, follow_redirects=True, headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json, application/json"}) as client:
        r = await client.get(f"https://rdap.org/ip/{ip}")
        if r.status_code == 404:
            raise LookupError_("No RDAP network record was found.")
        if r.status_code != 200:
            raise LookupError_(f"IP RDAP lookup returned HTTP {r.status_code}.")
        raw = r.json()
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
