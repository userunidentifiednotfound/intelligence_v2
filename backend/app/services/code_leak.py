from __future__ import annotations

import base64
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

import httpx
from sqlalchemy import delete

from ..models import CodeLeakEvent, Company, RepositoryFinding, SecretIndicator
from .http_safe import USER_AGENT

SECRET_PATTERNS: list[tuple[str, re.Pattern[str], float, str]] = [
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 0.85, "Revoke the access key in AWS IAM, review CloudTrail for misuse, and move credentials to a secrets manager."),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"), 0.9, "Revoke the token in GitHub settings, rotate it, and remove it from repository history."),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), 0.85, "Revoke the token in the Slack app configuration and rotate it."),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), 0.8, "Restrict and rotate the API key in Google Cloud Console."),
    ("Stripe live secret key", re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b"), 0.9, "Roll the Stripe secret key immediately and review API logs for unexpected charges."),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), 0.9, "Treat the private key as compromised, replace it, and remove it from repository history."),
    ("Generic secret assignment", re.compile(r"(?i)\b(api[_-]?key|secret|token|password|passwd)\s*[:=]\s*[\"']([^\"'\n]{12,})[\"']"), 0.5, "Confirm whether the value is a real secret. If it is, rotate it and use a secrets manager."),
]
PLACEHOLDER_HINTS = ("your_", "your-", "example", "placeholder", "changeme", "change_me", "dummy", "xxxx", "****", "insert_", "replace_", "<", ">", "${", "process.env", "os.environ", "getenv")


def mask_secret(value: str) -> str:
    if len(value) <= 8:
        return value[:1] + "…" + value[-1:]
    return value[:4] + "…" + value[-4:]


def scan_text_for_secrets(text: str) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for line_no, line in enumerate(text.splitlines()[:20_000], 1):
        if len(line) > 4000:
            line = line[:4000]
        for secret_type, pattern, confidence, remediation in SECRET_PATTERNS:
            for m in pattern.finditer(line):
                value = m.group(0)
                if secret_type == "Generic secret assignment":
                    value = m.group(2)
                    low = value.lower()
                    if any(hint in low for hint in PLACEHOLDER_HINTS):
                        continue
                    if len(set(value)) <= 3:
                        continue
                key = (secret_type, value)
                if key in seen:
                    continue
                seen.add(key)
                masked = "-----BEGIN PRIVATE KEY-----" if secret_type == "Private key block" else mask_secret(value)
                found.append({
                    "secret_type": secret_type, "masked_value": masked, "line": line_no,
                    "confidence": confidence, "remediation": remediation,
                })
                if len(found) >= 8:
                    return found
    return found


async def run_code_leak_scan(session, company: Company, creds: dict[str, str]) -> dict[str, Any]:
    token = creds.get("token")
    if not token:
        raise ValueError("A GitHub token is required for code search. Add one in Settings > Integrations > GitHub and test the connection.")
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json", "User-Agent": USER_AGENT, "X-GitHub-Api-Version": "2022-11-28"}
    errors: list[str] = []
    files_inspected = 0
    domain_findings = 0
    secret_count = 0
    truncated = False
    items: list[dict[str, Any]] = []
    async with httpx.AsyncClient(timeout=20, headers=headers) as client:
        r = await client.get("https://api.github.com/search/code", params={"q": f'"{company.primary_domain}" in:file', "per_page": 30})
        if r.status_code == 401:
            raise ValueError("GitHub rejected the token (HTTP 401). Update the GitHub integration and test it again.")
        if r.status_code == 403:
            raise ValueError("GitHub refused the code search request (HTTP 403). The token may lack code search permission or the rate limit was reached. " + (r.json().get("message", "") if r.headers.get("content-type", "").startswith("application/json") else ""))
        if r.status_code == 422:
            raise ValueError("GitHub code search rejected the query (HTTP 422). Code search requires a token with access to public code search.")
        if r.status_code != 200:
            raise ValueError(f"GitHub code search returned HTTP {r.status_code}.")
        body = r.json()
        items = body.get("items", []) or []
        total = int(body.get("total_count", len(items)) or 0)
        truncated = total > len(items)

        await session.execute(delete(RepositoryFinding).where(RepositoryFinding.company_id == company.id, RepositoryFinding.provider == "github", RepositoryFinding.finding_type.in_(["domain_reference", "secret_indicator"])))
        now = datetime.now(timezone.utc)
        for item in items[:12]:
            repo_full = str((item.get("repository") or {}).get("full_name") or "")
            path = str(item.get("path") or "")
            html_url = str(item.get("html_url") or "")
            blob_sha = str(item.get("sha") or "")
            if not repo_full or not path:
                continue
            branch = (item.get("repository") or {}).get("default_branch") or "main"
            content_url = f"https://api.github.com/repos/{repo_full}/contents/{quote(path)}"
            text = ""
            try:
                cr = await client.get(content_url, params={"ref": branch})
                if cr.status_code == 200:
                    data = cr.json()
                    if isinstance(data, dict) and data.get("encoding") == "base64" and data.get("size", 0) <= 600_000:
                        text = base64.b64decode(data.get("content") or "").decode("utf-8", "replace")
                elif cr.status_code == 403:
                    errors.append(f"{repo_full}/{path}: HTTP 403 while reading file content.")
                elif cr.status_code != 404:
                    errors.append(f"{repo_full}/{path}: content returned HTTP {cr.status_code}.")
            except (httpx.HTTPError, ValueError) as exc:
                errors.append(f"{repo_full}/{path}: {exc.__class__.__name__}")
            files_inspected += 1
            domain_lines = []
            if text:
                for i, line in enumerate(text.splitlines()[:20_000], 1):
                    if company.primary_domain.lower() in line.lower():
                        domain_lines.append(i)
            if domain_lines or not text:
                finding = RepositoryFinding(
                    tenant_id=company.tenant_id, company_id=company.id, provider="github", repository_full_name=repo_full[:300],
                    file_path=path[:500], html_url=html_url[:700], finding_type="domain_reference",
                    title=f"Domain reference in {repo_full}:{path}"[:400],
                    summary=(
                        f"The public file references {company.primary_domain} on line(s) {', '.join(map(str, domain_lines[:10])) or 'unknown (file content was not readable)'}. Domain mentions in public code can reveal endpoints, configuration and integration details."
                    ),
                    confidence=0.75 if text else 0.5, verification_state="Observed",
                    evidence={"domain": company.primary_domain, "line_numbers": domain_lines[:20], "blob_sha": blob_sha, "content_read": bool(text), "file_sha256": __import__("hashlib").sha256(text.encode()).hexdigest() if text else None, "source_note": "File content is not stored in evidence; only match locations and a hash are kept."},
                    observed_at=now,
                )
                session.add(finding)
                domain_findings += 1
                await session.flush()

            secrets = scan_text_for_secrets(text) if text else []
            if secrets:
                secret_finding = RepositoryFinding(
                    tenant_id=company.tenant_id, company_id=company.id, provider="github", repository_full_name=repo_full[:300],
                    file_path=path[:500], html_url=html_url[:700], finding_type="secret_indicator",
                    title=f"Potential secret indicator(s) in {repo_full}:{path}"[:400],
                    summary="Pattern-based scan of the public file found potential secret material. Values are masked. Treat this as a candidate for review, not a confirmed active credential.",
                    confidence=max(s["confidence"] for s in secrets), verification_state="Candidate",
                    evidence={"blob_sha": blob_sha, "patterns": sorted({s["secret_type"] for s in secrets}), "values_masked": True},
                    observed_at=now,
                )
                session.add(secret_finding)
                await session.flush()
                for s in secrets:
                    session.add(SecretIndicator(
                        tenant_id=company.tenant_id, company_id=company.id, repository_finding_id=secret_finding.id,
                        secret_type=s["secret_type"], masked_value=s["masked_value"], file_path=path[:500], commit_sha=blob_sha,
                        detection_source="Regex pattern scan of public file via GitHub API", confidence=s["confidence"],
                        remediation=s["remediation"], observed_at=now,
                    ))
                    secret_count += 1
                session.add(CodeLeakEvent(tenant_id=company.tenant_id, company_id=company.id, repository_finding_id=secret_finding.id, event_type="secret_indicator_detected", meta={"repository": repo_full, "path": path, "patterns": len(secrets)}))
    remaining = None
    try:
        remaining = int(r.headers.get("x-ratelimit-remaining")) if r.headers.get("x-ratelimit-remaining") is not None else None
    except ValueError:
        pass
    return {
        "query": f'"{company.primary_domain}" in:file', "total_matches": total, "items_returned": len(items), "truncated": truncated,
        "files_inspected": files_inspected, "domain_findings": domain_findings, "secret_indicators": secret_count,
        "errors": errors[:10], "rate_limit_remaining": remaining,
        "note": "Only files returned by GitHub public code search are fetched, up to 12 per scan. Secret values are masked and never stored or returned. Gitleaks/TruffleHog binary scans are not enabled in this deployment.",
    }
