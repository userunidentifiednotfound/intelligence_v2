# DWI — Dark Web Intelligence

Domain-first company intelligence, attack-surface discovery, threat intelligence and an evidence-grounded AI agent.

Enter one primary domain → validate scope and authorization → run independent collectors → correlate assets, technologies and CVEs → explore one company workspace → add breach, Dark Web, code-leak and brand intelligence → review risk and evidence → ask the AI agent or generate a report.

The platform uses real data sources only. When an integration has no credentials or is unavailable, the UI shows its real state (not configured / unavailable / untested / error). No fabricated scans, findings, provider status or statistics are stored or displayed.

---

## 1. What is included

- **Backend:** FastAPI, SQLAlchemy 2 (async), PostgreSQL 16, asyncpg.
- **Frontend:** React 18, TypeScript, Vite 6, Tailwind CSS, Recharts-free custom SVG charts, d3-geo threat map.
- **Persistence:** PostgreSQL with Row Level Security (RLS) on every tenant-scoped table, plus encrypted local evidence artifacts.
- **Background worker:** persistent DB-backed async job queue (bounded concurrency, retries, timeouts, cancellation, incremental commits, graceful shutdown) running in-process.
- **Authentication:** Argon2 password hashing, server-side opaque sessions (hashed tokens, HttpOnly cookie), forced first-login password change, admin-issued one-time reset tokens, login audit, account lockout after repeated failures, MFA-ready data model.
- **Exactly four roles:** `SUPER_ADMIN`, `COMPANY_ADMIN`, `DWI_EMPLOYEE`, `COMPANY_EMPLOYEE`.
- **27 providers** in one centralized configuration area (domain/infrastructure, vulnerability intelligence, threat intelligence, breach, repositories, AI, Dark Web).
- **19 compact workspace tabs** per company and a single minimal navigation (Investigate, Companies, Intelligence, AI Agent, Settings). The Logo Protection tab shows the official company logo and fake or lookalike logos found on the web.
- **AI agent** using Gemini function calling with 22 backend tools, tenant-scoped retrieval, audit logging and draft-only consequential actions.
- **Tests:** 48 pytest tests (unit + API/RBAC/RLS integration).

### Repository layout

```
backend/
  app/
    main.py, config.py, db.py, models.py, security.py, deps.py, bootstrap.py
    routers/      auth, companies, workspace, brand, admin, providers,
                  intelligence, breach, darkweb, reports, ai, serializers
    services/     domain, http_safe, network_intel, providers, worker,
                  evidence, risk, brand_similarity, logo, ioc, breach,
                  code_leak, ai_agent, reports, rate_limit
    services/collectors/   dns, rdap, subdomains, ip_intel, certificates,
                           web_status, ports, technology, urls, public_exposure,
                           repositories, stakeholders, brand, vulnerabilities,
                           correlation
  tests/          test_units.py, test_api.py, pytest.ini
  requirements.txt, docker-entrypoint.sh
frontend/
  src/            contexts, components, pages, pages/workspace, pages/intelligence, pages/settings
  package.json, vite.config.ts, tailwind.config.js
Dockerfile, docker-compose.yml, .env.example, .dockerignore
```

---

## 2. Local development

Requirements: Python 3.12, Node.js 20+ (tested on Node 24). No external PostgreSQL is needed locally: `bootstrap` starts an embedded PostgreSQL 16 server with `pgserver` in `data/pg`.

```bash
# 1. Python environment
python3.12 -m venv .venv
. .venv/bin/activate
pip install -r backend/requirements.txt

# 2. Database bootstrap (idempotent: schema, RLS, roles, 26 providers, 4 accounts)
cd backend
python -m app.bootstrap          # prints: DWI database bootstrap complete.
```

Start the API (from `backend/`):

```bash
DWI_PROVIDERS_AUTOTEST=false uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Start the frontend (from `frontend/`):

```bash
npm ci
npm run dev                      # http://localhost:3000, proxies /api to 127.0.0.1:8000
```

Open `http://localhost:3000`.

### Custom origins and preview hosts

State-changing API requests are rejected when the browser `Origin` does not match the backend `Host` and is not in `DWI_CORS_ORIGINS`. Local defaults are `http://localhost:3000,http://127.0.0.1:3000`. When serving through another hostname (reverse proxy, tunnel, cloud preview), add its exact origin:

```bash
DWI_CORS_ORIGINS="https://dwi.example.com" uvicorn app.main:app --host 0.0.0.0 --port 8000
```

For a remote preview/dev host, also allow that host on Vite without committing it to the config:

```bash
__VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS="<preview-host>" npm run dev
```

Production bundle: `cd frontend && npm run build` (outputs `frontend/dist`, which FastAPI serves automatically if present).

### Initial accounts

All four accounts are created by the idempotent bootstrap and forced to change their password at first login.

| Username           | Role             | Workspace        | Initial password |
|--------------------|------------------|------------------|------------------|
| `superadmin`       | SUPER_ADMIN      | DWI Operations   | `Dwi@2026`       |
| `companyadmin`     | COMPANY_ADMIN    | Client Workspace | `Dwi@2026`       |
| `dwi.employee`     | DWI_EMPLOYEE     | DWI Operations   | `Dwi@2026`       |
| `company.employee` | COMPANY_EMPLOYEE | Client Workspace | `Dwi@2026`       |

These are development credentials. Rotate them before any production deployment. Passwords appear only in this README and the bootstrap source; they are never logged by the application, never returned by API responses except as a one-time admin-generated temporary password/reset token, and never included in the frontend bundle.

---

## 3. Configuration

All settings use the `DWI_` prefix (pydantic-settings, optional `.env`; see `.env.example`).

| Variable | Purpose | Default |
|---|---|---|
| `DWI_DATABASE_URL` | Owner/DDL PostgreSQL URL | embedded socket `postgres` role |
| `DWI_APP_DATABASE_URL` | Runtime non-superuser URL (`dwi_app`, NOBYPASSRLS) | embedded socket `dwi_app` role |
| `DWI_SECRET_KEY` | Fernet key material for provider secrets and evidence encryption | auto-generated `data/.dwi_secret` (0600) |
| `DWI_COOKIE_SECURE` | Set `true` behind HTTPS | `false` |
| `DWI_SESSION_TTL_HOURS` | Session lifetime | `12` |
| `DWI_CORS_ORIGINS` | Comma-separated allowed browser origins | `http://localhost:3000,http://127.0.0.1:3000` |
| `DWI_PROVIDERS_AUTOTEST` | Run real provider connection tests at startup | `true` |
| `DWI_ACTIVE_SCAN_ENABLED` | Allow active-scope collectors | `true` |
| `DWI_SCAN_PORTS` | Authorized port set (comma-separated). Default = Nmap top 100 TCP ports | `7,9,13,…,49157` (100 ports) |
| `DWI_SCAN_RATE_LIMIT_PER_SECOND` | Port connection rate limit | `50` |
| `DWI_EVIDENCE_DIR` | Encrypted evidence directory | `data/evidence` |
| `DWI_SEARXNG_URL` | SearXNG base URL for public document and image search (JSON output enabled); can also be set as the `searxng` provider `base_url` in Settings → Integrations | — |
| `GEMINI_API_KEY` | Gemini fallback credential | — |
| `DWI_GITHUB_TOKEN`, `DWI_GITLAB_TOKEN` | Higher API rate limits | — |
| `DWI_DARKWEB_INGEST_TOKEN` | Fallback signing secret for the external Dark Web worker | — |

### Provider / integration configuration

Open **Settings → Integrations** (or `/settings?tab=integrations&provider=gemini`). Super Admin can edit, enable/disable and test every provider; other roles see read-only real status.

- Credentials are write-only. They are encrypted with Fernet on the server and never returned by any API response or logged.
- Leave a saved credential field blank to keep the existing value; “Clear saved credentials” removes it.
- A provider shows `connected` only after its real connection test succeeds. Saved-but-untested credentials show `untested`; missing credentials show `not_configured`; real errors show `error` with the error message.
- Provider list: RDAP, DNS, Certificate Transparency, SearXNG Search, Subfinder, Amass, HTTPX, Naabu, Katana; NVD, CISA KEV, MITRE ATT&CK, CWE, CAPEC; VirusTotal, AbuseIPDB, AlienVault OTX, GreyNoise, MISP, OpenCTI; Have I Been Pwned, DeHashed, Dark Web ID; GitHub, GitLab; Gemini; External Kali Collector.
- **SearXNG:** the `searxng` provider needs no API key. Set `base_url` (for example `http://127.0.0.1:8888` or a self-hosted HTTPS instance). Enable `json` in the instance's `search.formats` (the HTML result page is parsed as a fallback). The new `public_exposure` collector searches the primary domain, resolved subdomains and lookalike candidates for publicly indexed documents (PDF, Office files, spreadsheets, CSV/TXT/ZIP and documentation pages) and public image references (official hosts, lookalike domains and third-party brand mentions). Document metadata and search snippets are stored; files are never downloaded or opened. Images from non-official pages are also compared with uploaded official logos by pHash when logos exist. The Brand → “Search surface web for logo copies” action uses SearXNG when configured, with Bing Images / DuckDuckGo Images as fallback. Queries run one at a time with a short delay to reduce engine rate limits. If engines are rate-limited, denied or time out, the job reports the failed queries and unresponsive engines and ends `partial` instead of claiming a complete result. Make sure at least one general and one image engine in your SearXNG instance works from the server (some engines block cloud IPs); a minimal `settings.yml` override looks like this:

```yaml
use_default_settings: true
search:
  formats: [html, json]
server:
  port: 8888
  bind_address: "127.0.0.1"
  limiter: false
engines:
  - {name: google cse, disabled: false}
  - {name: yandex, disabled: false}
  - {name: yahoo, disabled: false}
  - {name: bing images, disabled: false}
  - {name: yandex images, disabled: false}
```
- Optional CLI collectors (Subfinder, Amass, HTTPX, Naabu, Katana, Nmap, Gitleaks, TruffleHog) report `unavailable` when the binary is absent; built-in equivalents (DoH DNS, RDAP, CertSpotter/crt.sh, HackerTarget, pinned-IP HTTP/TLS probing, bounded TCP connect checks, HTML/header fingerprinting, bounded crawler) run without external binaries.
- **Dark Web ID:** configuration and connection test use the provider-issued base URL and API key. Automatic record sync is intentionally disabled and reports that the response mapping must be confirmed against the API specification issued with your account. Provider portals are never scraped.
- **Breach data:** no password material is stored or displayed. Records keep only exposure metadata and boolean `password_exposed` / `password_material_stored` flags (the latter always false). Identifiers are masked in AI tool responses and sensitive views are access-audited.

---

## 4. Dark Web external collector contract

DWI never crawls Tor. Collection is performed by an externally operated, controlled Kali Linux worker that pushes findings into DWI through a signed ingestion API.

```text
Kali collection worker
  → authorized collection (no access-control bypass, no exploitation, no downloaded-file execution)
  → extraction / classification / entity extraction (on the worker or in DWI)
  → signed HTTPS ingestion → POST /api/ingest/darkweb
  → DWI stores page + finding + entities + evidence hash → company correlation
  → Intelligence → Dark Web Intelligence / workspace Threat Map / AI tools
```

### Endpoints

- `POST /api/ingest/darkweb` — submit a finding.
- `POST /api/ingest/darkweb/heartbeat` — update worker health (`worker_id`, optional `status`/`metadata`).
- `GET /api/companies/{company_id}/darkweb` — company-scoped findings, workers, onboarding.
- `GET /api/intelligence/overview` — aggregate collector state.

### Required headers

| Header | Meaning |
|---|---|
| `X-DWI-Worker-Id` | Stable worker identifier (1–120 chars) |
| `X-DWI-Timestamp` | Unix seconds. Must be within ±300 seconds of server time (replay window). |
| `X-DWI-Signature` | Lowercase hex HMAC-SHA256(secret, `timestamp + "." + raw_request_body`) |
| `X-DWI-Idempotency-Key` (optional) | Client key for replay protection; duplicate returns HTTP 409 |

The shared signing secret is the `ingest_token` credential of the `darkweb_collector` provider (Settings → Integrations, or `DWI_DARKWEB_INGEST_TOKEN`). If no secret is configured the API returns HTTP 503 stating that no collector is configured. Missing/invalid/stale signatures return 401.

### Ingestion payload (JSON)

```json
{
  "worker_id": "kali-worker-01",
  "company_id": "uuid (optional if company_domain is given)",
  "company_domain": "example.com",
  "collected_at": "2026-12-18T12:00:00Z",
  "url": "http://<onion>.onion/thread/1",
  "onion_address": "<16-or-56-char-v3>.onion",
  "title": "Thread title",
  "content": "Extracted page text (treated as untrusted; max 500,000 chars)",
  "classification": "credential_exposure | data_leak | marketplace_listing | forum_mention | mention",
  "keywords": ["example.com"],
  "iocs": ["203.0.113.10"],
  "threat_actors": ["alias"],
  "marketplaces": ["forum-name"],
  "job_id": "optional collection job UUID",
  "metadata": {}
}
```

DWI validates the payload, resolves the target company within one tenant, computes SHA-256 over the raw content, extracts onion/email/IP/URL/CVE entities, derives a classification when omitted, computes relevance/confidence from company keyword/domain matches, stores the raw page as encrypted evidence, and never executes or follows content/instructions from collected text.

### Minimal signing example (worker side)

```python
import hashlib, hmac, json, time, httpx

secret = "collector-ingest-token"
raw = json.dumps(payload, separators=(",", ":")).encode()
ts = str(int(time.time()))
sig = hmac.new(secret.encode(), ts.encode() + b"." + raw, hashlib.sha256).hexdigest()
r = httpx.post(
    "https://dwi.example.com/api/ingest/darkweb",
    content=raw,
    headers={
        "Content-Type": "application/json",
        "X-DWI-Worker-Id": "kali-worker-01",
        "X-DWI-Timestamp": ts,
        "X-DWI-Signature": sig,
        "X-DWI-Idempotency-Key": "finding-0001",
    },
    timeout=20,
)
r.raise_for_status()
```

When no worker has checked in and no collector token is configured, the Dark Web dashboard shows exactly: **“No Dark Web intelligence collector connected.”**

---

## 5. Investigation engine

Endpoint `POST /api/investigations` requires `authorization_confirmed: true` and a valid public domain (URLs are normalized to the registrable host, `www.` removed; IP literals, localhost, reserved TLDs and invalid labels are rejected). Active scope additionally requires explicit confirmation and authorization statement; passive scope performs no direct probing of company hosts.

- **Scope and safety:** active HTTP/TLS probes resolve the host once, pin to validated public IPs, reject private/loopback/link-local/CGNAT/metadata addresses on every redirect, limit redirect hops and response bytes, enforce timeouts/rate limits, and never exploit vulnerabilities, bypass authentication, use discovered credentials or execute downloads.
- **Collectors (16):** domain validation, DNS, RDAP, subdomains, IP intelligence, certificates, web status/headers, ports, technology, URLs/sitemap, public exposure (SearXNG), logo protection, repositories, stakeholders, brand intelligence, correlation/risk. Logo protection finds the official company logo automatically and searches public images and lookalike-domain pages for fake or lookalike logos by 64-bit pHash. Each runs as a persisted job with its own status/timestamps/error/source.
- **Failure isolation:** a failed or unconfigured collector does not erase other results; investigations end `completed`, `partial` or `failed` honestly. Retry failed jobs, cancel running jobs, and include not-configured providers when explicitly requested.
- **Version-aware CVE correlation:** observed product + version → CPE match → NVD CVE query → CVSS/CWE/KEV/exploit metadata. Detection is never presented as confirmed exploitability.
- **Risk:** deterministic rule-based score/grade with factor breakdown and explanation (severity, confidence and verification state stored separately).
- **Evidence:** every artifact is SHA-256 hashed, encrypted at rest (Fernet) and written to a content-addressed path; original bytes are preserved; evidence access is logged.
- **Brand protection:** typo/homoglyph/IDN candidate generation, multi-signal checking (DNS, RDAP, HTTP/TLS, page title/content, login/payment indicators), perceptual-hash logo matching with analyst state transitions (Candidate → Observed → Corroborated → Verified impersonation / Rejected), and impersonation search over official public sources. Similarity is never treated as proof of fraud.
- **Reports:** deterministic executive/technical Markdown + JSON built from stored records, downloadable from the company workspace.

---

## 6. Security model

- **RBAC:** permissions are checked on the backend per endpoint (`CurrentAuth`, `require_perm`), not only in the UI. Exactly four roles exist.
- **Tenant isolation:** every tenant table has `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` with policy `app.privileged = 'on' OR tenant_id = current_setting('app.tenant_id')`. The runtime DB role is `dwi_app` (`NOSUPERUSER`, `NOBYPASSRLS`). Tenant context is transaction-local via `set_config(..., true)`. Cross-tenant access is limited to `SUPER_ADMIN` and `DWI_EMPLOYEE`; all others are scoped to their own tenant. API lookups additionally verify company access and return 404 for other tenants.
- **CSRF/origin:** state-changing `/api/*` requests with a browser `Origin` header must be same-host or in `DWI_CORS_ORIGINS`. Cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` when `DWI_COOKIE_SECURE=true`.
- **Security headers:** `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cache-Control: no-store` on API responses, HSTS when cookies are secure.
- **AI safety:** the agent receives no company/tenant ID arguments — all tools derive company scope from server-side context and verified auth. Tool results are tenant-scoped and truncated; breach identifiers and emails are masked. External content is passed as untrusted data. Starting an investigation or saving a report is returned as a draft that the human must confirm. Every tool call and chat turn is audited.
- **Uploaded logos:** image type/size/pixel validation before decoding; stored encrypted; served through authorized endpoints.
- **Audit:** append-only platform audit log for logins, administration, provider changes, investigations, evidence access, brand/breach/Dark Web views, reports, uploads, exports and AI actions.

---

## 7. Tests and verification

```bash
cd backend
DWI_PROVIDERS_AUTOTEST=false ../.venv/bin/python -m pytest tests -q
```

Current result: **48 passed**. Tests require a bootstrapped database; they create isolated temporary organizations/users/company and remove them afterwards. No external network calls are made by the suite.

Covered: domain normalization/validation, password hashing/policy, secret encryption, four-role permission matrix, IOC validation, secret masking in code leaks, no password-material column in breach schema, SSRF/redirect-target URL validation, brand similarity and candidate generation, perceptual-hash logo similarity, evidence hash + encryption-at-rest + path traversal, Dark Web HMAC verification/stale timestamp/missing headers/unconfigured 503/classification/onion extraction, AI tool declaration scope (no tenant arguments), prompt safety rules, draft-only tools, tool permission checks, seeded accounts and roles, login cookie/security headers/origin rejection, forced first-login password change and gating, company-admin tenant isolation across 9 company endpoints and admin surfaces, super-admin cross-tenant access, company-employee restrictions, investigation authorization/validation, PostgreSQL RLS visibility, provider secret non-disclosure/encryption, honest unconfigured AI state, honest unconfigured Dark Web state, login audit.

Frontend verification performed in a real browser during development: login, landing workspace, investigation progress, all 17 workspace tabs, Intelligence hub panels, AI agent page, Settings tabs (Account, Integrations, Users, Organizations, Audit), forced-password flow, and mobile layouts. All pages rendered without console errors after fixes.

### Not verified in this environment

- **Live Gemini chat/tool loop:** no Gemini API key was available. `/api/ai/status` truthfully reports not configured and `/api/ai/chat` returns 503. Gemini request format (`generateContent` with `x-goog-api-key`) has not been exercised against Google’s live API.
- **Live paid/threat/breach providers:** VirusTotal, AbuseIPDB, AlienVault OTX, GreyNoise, MISP, OpenCTI, Have I Been Pwned, DeHashed, Dark Web ID, NVD API-key mode and Gemini were not tested with real credentials. Their configuration, storage and honest status states were tested.
- **Optional external binaries:** Subfinder, Amass, HTTPX, Naabu, Katana, Nmap, Gitleaks and TruffleHog are not installed here; built-in equivalents run and absent binaries report `unavailable`.
- **Active scanning:** no active scan was run against any third-party domain. Only passive collection for `example.com` was executed (DNS, RDAP, certificate transparency, HackerTarget, GitHub/GitLab, stakeholders, brand candidates, risk). The port-scan/HTTP-probe code and scope guards exist and SSRF/URL validation is unit-tested, but authorized active scanning against a real target was not performed.
- **Docker build/compose:** `Dockerfile`, entrypoint, and `docker-compose.yml` were written but Docker is not available in this environment, so the image build and compose startup were not run.
- **MFA enrollment:** schema fields, `mfa_enabled` state and UI readiness notices exist; TOTP enrollment is not implemented in this build.
- **External object storage / Redis / Celery:** evidence uses encrypted local content-addressed storage (mounted volume in compose); jobs use the persistent PostgreSQL queue with an in-process worker. S3/MinIO and Redis/Celery are not included. PostgreSQL full-text search is not yet used for a separate search feature.

---

## 8. Production deployment

### Docker Compose

```bash
cp .env.example .env
# Edit .env: set POSTGRES_PASSWORD, DWI_APP_DB_PASSWORD, DWI_SECRET_KEY, DWI_CORS_ORIGINS.
# Optionally add GEMINI_API_KEY / other tokens or configure them in the UI.
docker compose up --build -d
docker compose logs -f app
```

Open `http://localhost:8080` (or your TLS-terminated domain). The entrypoint sets the `dwi_app` password when `DWI_APP_DB_PASSWORD` is supplied, runs the idempotent bootstrap (schema, RLS, grants, providers, accounts), then starts Uvicorn serving both the API and built frontend.

### Production checklist

1. Terminate TLS in front of the app; set `DWI_COOKIE_SECURE=true` and `DWI_CORS_ORIGINS` to the exact HTTPS origin.
2. Use a dedicated owner DB role for bootstrap/migrations and a separate `NOSUPERUSER NOBYPASSRLS` runtime role for `DWI_APP_DATABASE_URL`.
3. Provide `DWI_SECRET_KEY` from a secrets manager; back up the key and the evidence volume. Losing the key makes saved provider credentials and evidence unreadable.
4. Rotate the four initial account passwords immediately after first login; deactivate or remove unused accounts.
5. Configure providers in **Settings → Integrations** and confirm real connection tests. Never place API keys in frontend code or commit `.env`.
6. Put the Kali Dark Web worker on an isolated network with its own signing token; rotate the token periodically.
7. Back up PostgreSQL (`pgdata`) and the evidence volume together; test restore.
8. Review **Settings → Audit logs** and **Login audit** regularly. Failed-login lockout and login rate limits are in-process; for multi-replica deployments use a shared rate limiter and sticky/shared session storage (sessions are already in PostgreSQL).
9. The AI agent is enabled only after Gemini is configured and its connection test succeeds.

---

## 9. Product notes

- Primary navigation is intentionally limited to **Investigate, Companies, Intelligence, AI Agent, Settings**. Everything else lives inside the company workspace tabs or the AI assistant panel.
- The AI assistant panel is available from every page and stays grounded in the selected company. If no company is selected it says so instead of guessing.
- Empty states are honest and explain which collector or configuration supplies the missing data.
- All timestamps are stored in UTC (`timestamptz`) and displayed in the viewer’s local format.
