from __future__ import annotations

import asyncio
import time
from typing import Any

from sqlalchemy import delete, select

from ...config import get_settings
from ...models import AuditLog, Investigation, OpenPort, Subdomain
from ..evidence import save_evidence
from ..http_safe import is_public_ip
from ..network_intel import resolve_ips
from .base import CollectorContext, CollectorError, CollectorResult, NotConfigured, add_finding, add_timeline, now, require_active, upsert

PORT_SERVICES = {
    # Nmap top 100 TCP ports by open-port frequency, plus common database and container services.
    7: "echo", 9: "discard", 13: "daytime", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 26: "rsftp",
    37: "time", 53: "dns", 79: "finger", 80: "http", 81: "hosts2-ns", 88: "kerberos-sec", 106: "pop3pw",
    110: "pop3", 111: "rpcbind", 113: "ident", 119: "nntp", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    144: "news", 179: "bgp", 199: "smux", 389: "ldap", 427: "svrloc", 443: "https", 444: "snpp", 445: "smb",
    465: "smtps", 513: "login", 514: "shell", 515: "printer", 543: "klogin", 544: "kshell", 548: "afp",
    554: "rtsp", 587: "submission", 631: "ipp", 646: "ldp", 873: "rsync", 990: "ftps", 993: "imaps",
    995: "pop3s", 1025: "NFS-or-IIS", 1026: "LSA-or-nterm", 1027: "IIS", 1029: "ms-lsa", 1110: "nfsd-status",
    1433: "mssql", 1521: "oracle", 1720: "h323q931", 1723: "pptp", 1755: "wms", 1900: "upnp", 2000: "cisco-sccp",
    2001: "dc", 2049: "nfs", 2121: "ccproxy-ftp", 2375: "docker", 2717: "pn-requester", 3000: "ppp",
    3128: "squid-http", 3306: "mysql", 3389: "rdp", 3986: "mapper-ws_ethd", 4899: "radmin", 5000: "upnp",
    5009: "airport-admin", 5051: "ida-agent", 5060: "sip", 5101: "admdog", 5190: "aol", 5357: "wsdapi",
    5432: "postgresql", 5631: "pcanywheredata", 5666: "nrpe", 5672: "amqp", 5800: "vnc-http", 5900: "vnc",
    6000: "X11", 6001: "X11:1", 6379: "redis", 7070: "realserver", 8000: "http-alt", 8008: "http",
    8009: "ajp13", 8080: "http-alt", 8081: "blackice-icecap", 8443: "https-alt", 8888: "sun-answerbook",
    9100: "jetdirect", 9200: "elasticsearch", 9999: "abyss", 10000: "snet-sensor-mgmt", 11211: "memcached",
    27017: "mongodb", 32768: "filenet-tms",
}
SENSITIVE_PORTS = {21, 22, 23, 25, 445, 1433, 1521, 2049, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017}


class RateLimiter:
    def __init__(self, rate_per_second: float):
        self.min_interval = 1.0 / max(rate_per_second, 0.5)
        self.lock = asyncio.Lock()
        self.next_time = time.monotonic()

    async def acquire(self) -> None:
        async with self.lock:
            now_t = time.monotonic()
            wait = self.next_time - now_t
            if wait > 0:
                await asyncio.sleep(wait)
                now_t = time.monotonic()
            self.next_time = now_t + self.min_interval


def clean_banner(data: bytes | str | None) -> str | None:
    """Normalize a service banner to printable text that PostgreSQL can store."""
    if not data:
        return None
    text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
    # Remove NUL and other control characters; keep tabs/newlines as spaces.
    text = "".join(ch for ch in text if ch in "\t\n\r" or ord(ch) >= 32)
    text = " ".join(text.split())
    return text[:240] or None


async def scan_port(ip: str, port: int, timeout: float, limiter: RateLimiter) -> tuple[int, bool, str | None]:
    await limiter.acquire()
    writer = None
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
        banner = None
        try:
            data = await asyncio.wait_for(reader.read(256), timeout=0.6)
            if data:
                banner = clean_banner(data)
        except (asyncio.TimeoutError, ConnectionError):
            pass
        return port, True, banner
    except (asyncio.TimeoutError, OSError, ConnectionError):
        return port, False, None
    finally:
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


async def run(ctx: CollectorContext) -> CollectorResult:
    settings = get_settings()
    require_active(ctx, "Active port scanning")
    if not settings.active_scan_enabled:
        raise NotConfigured("Active port scanning is disabled by platform policy.", meta={"reason": "policy_disabled"})

    ports = sorted({int(p.strip()) for p in settings.scan_ports.split(",") if p.strip().isdigit() and 1 <= int(p.strip()) <= 65535})
    if not ports:
        raise NotConfigured("No scan ports are configured.", meta={"reason": "no_ports"})

    hosts = [ctx.domain]
    subs = (await ctx.session.execute(select(Subdomain).where(Subdomain.company_id == ctx.company_id))).scalars().all()
    for sub in subs:
        if sub.resolution_status == "resolved":
            hosts.append(sub.subdomain)

    ip_hosts: dict[str, list[str]] = {}
    apex_ips = await resolve_ips(ctx.domain)
    for ip in apex_ips:
        ip_hosts.setdefault(ip, []).append(ctx.domain)
    for sub in subs:
        ips = sub.ip_addresses or []
        if not ips and sub.resolution_status == "resolved":
            try:
                ips = await resolve_ips(sub.subdomain)
            except Exception:
                ips = []
        for ip in ips:
            ip_hosts.setdefault(str(ip), []).append(sub.subdomain)

    allowed_private = settings.allow_private_targets_for_tests
    eligible = [ip for ip in ip_hosts if allowed_private or is_public_ip(ip)]
    # Prefer IPv4 addresses first, then IPv6, so the scan covers reachable hosts within the target bound.
    eligible.sort(key=lambda ip: (":" in ip, ip))
    # Bound the target count so a full scan fits inside the collector time budget at the configured rate limit.
    SCAN_BUDGET_SECONDS = 240
    max_targets = min(64, max(1, int((SCAN_BUDGET_SECONDS - 12) * max(settings.scan_rate_limit_per_second, 0.5) / max(1, len(ports)))))
    targets = eligible[:max_targets]
    skipped_targets = max(0, len(eligible) - len(targets))
    if not targets:
        raise CollectorError("No in-scope public IP addresses are available to scan. Run DNS and subdomain collection first.")

    investigation = await ctx.session.get(Investigation, ctx.investigation_id)
    ctx.session.add(
        AuditLog(
            tenant_id=ctx.tenant_id,
            user_id=investigation.authorized_by if investigation else None,
            action="scan.ports.authorized_run",
            resource_type="investigation",
            resource_id=str(ctx.investigation_id),
            details={
                "targets": targets,
                "ports": ports,
                "rate_limit_per_second": settings.scan_rate_limit_per_second,
                "scope_mode": ctx.scope_mode,
                "authorization_statement": (investigation.authorization_statement if investigation else None),
            },
        )
    )

    limiter = RateLimiter(settings.scan_rate_limit_per_second)
    sem = asyncio.Semaphore(64)
    timeout = 1.0

    async def bounded_scan(ip: str, port: int):
        async with sem:
            return ip, *await scan_port(ip, port, timeout, limiter)

    probes = len(targets) * len(ports)
    jobs = [bounded_scan(ip, port) for ip in targets for port in ports]
    task = asyncio.gather(*jobs)
    try:
        results = await asyncio.wait_for(task, timeout=min(240, max(30, probes / max(settings.scan_rate_limit_per_second, 1) + 20)))
    except asyncio.TimeoutError:
        # The gather continues in the background only until the session closes; cancel it explicitly.
        task.cancel()
        raise CollectorError("Port scan exceeded its time budget. Narrow the port list or retry.")

    observed = now()
    open_ports = [(ip, port, banner) for ip, port, is_open, banner in results if is_open]
    findings = 0
    rows = 0
    for ip, port, raw_banner in open_ports:
        banner = clean_banner(raw_banner)
        service = PORT_SERVICES.get(port)
        await upsert(
            ctx.session,
            OpenPort,
            {
                "tenant_id": ctx.tenant_id,
                "company_id": ctx.company_id,
                "investigation_id": ctx.investigation_id,
                "ip": ip,
                "port": port,
                "protocol": "tcp",
                "state": "open",
                "service": service,
                "banner": banner,
                "observed_at": observed,
            },
            ["company_id", "ip", "port", "protocol"],
            ["investigation_id", "state", "service", "banner", "observed_at"],
        )
        rows += 1
        hosts_label = ", ".join(ip_hosts.get(ip, [])[:3])
        sensitive = port in SENSITIVE_PORTS
        findings += 1
        await add_finding(
            ctx,
            collector="ports",
            category="exposed_service",
            title=f"{'Sensitive service' if sensitive else 'Open port'} {port}/{service or 'tcp'} on {hosts_label}",
            description=(
                f"TCP connect to {ip}:{port} succeeded from the DWI scanner. "
                + (f"Service identification: {service}. " if service else "The service could not be identified from the port number or banner. ")
                + ("This port commonly exposes remote access, mail or data services and needs review." if sensitive else "Review whether this service must be reachable from the internet.")
                + (f" Banner: {banner[:120]}" if banner else "")
            ),
            severity="medium" if sensitive else "info",
            confidence=0.95 if sensitive else 0.9,
            risk_score=45 if sensitive else 10,
            verification_state="Observed",
            asset=hosts_label,
            source="DWI controlled TCP connect scan",
            discovery_method="authorized bounded port scan (no service exploitation)",
            details={"ip": ip, "port": port, "service": service, "banner": banner, "hosts": ip_hosts.get(ip, [])},
        )

    # Remove earlier open-port observations that this completed scan did not confirm.
    stale_removed = (await ctx.session.execute(delete(OpenPort).where(OpenPort.company_id == ctx.company_id, OpenPort.observed_at < observed))).rowcount or 0

    evidence = await save_evidence(
        ctx.session,
        tenant_id=ctx.tenant_id,
        company_id=ctx.company_id,
        investigation_id=ctx.investigation_id,
        kind="port_scan",
        content={
            "targets": targets,
            "ports": ports,
            "open_ports": [{"ip": ip, "port": p, "banner": b, "service": PORT_SERVICES.get(p)} for ip, p, b in open_ports],
            "rate_limit_per_second": settings.scan_rate_limit_per_second,
            "skipped_targets": skipped_targets,
            "stale_removed": stale_removed,
            "authorized": True,
            "observed_at": observed.isoformat(),
        },
        source="DWI TCP connect scanner",
        discovery_method="authorized safe port scan; no exploitation or credential use",
        asset=ctx.domain,
    )
    await add_finding(
        ctx,
        collector="ports",
        category="exposed_service",
        title=f"Authorized port scan found {len(open_ports)} open TCP port(s)",
        description=f"{len(targets)} public IP address(es) were scanned across {len(ports)} port(s) at a rate limit of {settings.scan_rate_limit_per_second} connections/second. No exploitation or authentication was attempted." + (f" {skipped_targets} additional in-scope IP address(es) were not scanned because of the {len(targets)}-target bound for this rate limit and port list." if skipped_targets else ""),
        severity="info",
        confidence=0.95,
        asset=ctx.domain,
        source="DWI controlled TCP connect scan",
        discovery_method="authorized bounded port scan",
        evidence_id=evidence.id,
        details={"targets": targets, "ports": ports, "open_ports": len(open_ports), "rate_limit_per_second": settings.scan_rate_limit_per_second},
    )
    add_timeline(ctx, "collector_completed", f"Port scan finished: {len(open_ports)} open port(s) across {len(targets)} address(es).")
    return CollectorResult(
        records=rows,
        source_meta={"targets": len(targets), "ips_in_scope": len(eligible), "skipped_targets": skipped_targets, "ports_scanned": len(ports), "probes": probes, "open_ports": len(open_ports), "stale_removed": stale_removed, "rate_limit_per_second": settings.scan_rate_limit_per_second, "findings": findings + 1},
    )
