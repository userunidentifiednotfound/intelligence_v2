from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

import tldextract

_extract = tldextract.TLDExtract(suffix_list_urls=(), fallback_to_snapshot=True)
_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class DomainValidationError(ValueError):
    pass


def normalize_domain(raw: str, strip_www: bool = True) -> str:
    if raw is None:
        raise DomainValidationError("Enter a domain.")
    value = str(raw).strip()
    if not value:
        raise DomainValidationError("Enter a domain.")
    if len(value) > 2048:
        raise DomainValidationError("The input is too long.")
    # Accept a URL, host:port, or bare domain.
    if "://" not in value:
        value_for_parse = "http://" + value
    else:
        value_for_parse = value
    try:
        parsed = urlsplit(value_for_parse)
    except ValueError as exc:
        raise DomainValidationError("The domain is not valid.") from exc
    scheme = (parsed.scheme or "").lower()
    if "://" in raw and scheme not in ("http", "https"):
        raise DomainValidationError("Only http and https URLs are accepted.")
    host = parsed.hostname
    if not host:
        raise DomainValidationError("Enter a valid domain such as company.com.")
    host = host.strip().rstrip(".")
    if host.startswith("*."):
        raise DomainValidationError("Wildcard domains are not accepted.")
    # Reject IP literals and single-label hosts.
    try:
        ipaddress.ip_address(host)
        is_ip_literal = True
    except ValueError:
        is_ip_literal = False
    if is_ip_literal:
        raise DomainValidationError("Enter a domain name, not an IP address.")
    if "@" in host or "/" in host or " " in host:
        raise DomainValidationError("The domain is not valid.")
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise DomainValidationError("The domain contains characters that are not valid in a domain name.") from exc
    if strip_www and ascii_host.startswith("www.") and ascii_host.count(".") >= 2:
        ascii_host = ascii_host[4:]
    if len(ascii_host) > 253:
        raise DomainValidationError("The domain is too long.")
    labels = ascii_host.split(".")
    if len(labels) < 2:
        raise DomainValidationError("Enter a full domain name, including the extension (for example company.com).")
    for label in labels:
        if not _LABEL_RE.match(label):
            raise DomainValidationError("The domain contains an invalid label.")
    if labels[-1].isdigit():
        raise DomainValidationError("The domain extension is not valid.")
    blocked = {"localhost", "local", "internal", "localdomain", "home.arpa", "invalid", "test", "example"}
    # .example / .test / .invalid / .localhost are reserved; allow example.com, block reserved TLDs.
    if labels[-1] in {"localhost", "local", "internal", "localdomain", "arpa", "invalid", "test"}:
        raise DomainValidationError("This domain is reserved or internal and cannot be investigated.")
    if ascii_host in blocked:
        raise DomainValidationError("This domain is not a public domain.")
    return ascii_host


def get_registrable_domain(domain: str) -> str:
    ext = _extract(domain.lower())
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return domain.lower()


def get_site_label(domain: str) -> str:
    ext = _extract(domain.lower())
    return ext.domain or domain.split(".")[0]


def company_name_from_domain(domain: str) -> str:
    label = get_site_label(domain)
    if not label:
        return domain
    return label[:1].upper() + label[1:]


def is_subdomain_of(candidate: str, root: str) -> bool:
    c = candidate.lower().rstrip(".")
    r = root.lower().rstrip(".")
    return c == r or c.endswith("." + r)


def same_registrable_domain(a: str, b: str) -> bool:
    return get_registrable_domain(a) == get_registrable_domain(b)


def is_public_domain(domain: str) -> bool:
    try:
        normalize_domain(domain)
        return True
    except DomainValidationError:
        return False
