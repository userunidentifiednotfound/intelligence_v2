"""Unit tests for deterministic DWI logic. No network access and no production data is used."""
from __future__ import annotations

import hashlib
import io
import time
from datetime import datetime, timezone

import pytest
from PIL import Image
from starlette.requests import Request

from app.deps import ROLE_PERMISSIONS, permissions_for
from app.models import BreachRecord
from app.security import (
    constant_time_compare,
    decrypt_secret,
    encrypt_secret,
    hash_password,
    hash_token,
    validate_password_strength,
    verify_password,
)
from app.services import ai_agent, brand_similarity, code_leak
from app.services.domain import DomainValidationError, company_name_from_domain, normalize_domain
from app.services.evidence import read_artifact, write_artifact
from app.services.http_safe import UnsafeTargetError, _validate_url, is_public_ip
from app.services.ioc import IndicatorError, validate_indicator
from app.services.logo import compute_phash, hamming_distance, hash_similarity, is_image_bytes


# ------------------------------------------------------------------ domain validation
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("example.com", "example.com"),
        ("  Example.COM  ", "example.com"),
        ("https://www.example.com/path?q=1", "example.com"),
        ("http://sub.example.co.uk:8080/a", "sub.example.co.uk"),
        ("example.com.", "example.com"),
        ("bücher.example", "xn--bcher-kva.example"),
    ],
)
def test_domain_normalization(raw, expected):
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize(
    "raw",
    ["", "localhost", "127.0.0.1", "https://8.8.8.8/", "singlelabel", "*.example.com", "ftp://example.com", "a b.com", "foo.test", "foo.local", "foo.invalid", "-bad.example.com", "example..com"],
)
def test_domain_validation_rejects_invalid(raw):
    with pytest.raises(DomainValidationError):
        normalize_domain(raw)


def test_company_name_from_domain():
    assert company_name_from_domain("acme-corp.co.uk") == "Acme-corp"


# ------------------------------------------------------------------ passwords & secrets
def test_password_hashing_and_strength_policy():
    pw = "Correct#Horse9Battery"
    hashed = hash_password(pw)
    assert hashed.startswith("$argon2") and pw not in hashed
    assert verify_password(hashed, pw)
    assert not verify_password(hashed, "wrong")
    weak_errors = validate_password_strength("short", "alice")
    assert len(weak_errors) >= 4
    assert validate_password_strength("A1!aaaaaaaaaaaa", "alice") == []
    assert any("username" in e for e in validate_password_strength("Alice#Strong123", "alice"))
    assert any("initial password" in e for e in validate_password_strength("Dwi@2026", "bob"))


def test_tokens_and_secret_encryption():
    token = "session-token-value"
    assert hash_token(token) == hash_token(token) and token not in hash_token(token)
    assert constant_time_compare("abc", "abc") and not constant_time_compare("abc", "abd")
    enc = encrypt_secret("super-secret-api-key")
    assert enc != "super-secret-api-key" and "super-secret-api-key" not in enc
    assert decrypt_secret(enc) == "super-secret-api-key"
    assert decrypt_secret("not-a-valid-token") is None


def test_role_matrix_has_exactly_four_roles():
    assert set(ROLE_PERMISSIONS) == {"SUPER_ADMIN", "COMPANY_ADMIN", "DWI_EMPLOYEE", "COMPANY_EMPLOYEE"}
    assert permissions_for(["SUPER_ADMIN"]) == ["*"]
    emp = set(permissions_for(["COMPANY_EMPLOYEE"]))
    assert "investigation.create" not in emp and "breach.sync" not in emp and "ai.use" in emp and "*.manage" not in emp
    dwi = set(permissions_for(["DWI_EMPLOYEE"]))
    assert "investigation.create" in dwi and "report.generate" in dwi
    cadmin = set(permissions_for(["COMPANY_ADMIN"]))
    assert "breach.sync" in cadmin and "providers.manage" not in cadmin


# ------------------------------------------------------------------ IOC validation
def test_ioc_validation_valid_and_invalid():
    assert validate_indicator("ip", "8.8.8.8") == ("ip", "8.8.8.8")
    assert validate_indicator("domain", "https://www.Example.com/x") == ("domain", "example.com")
    assert validate_indicator("md5", "D41D8CD98F00B204E9800998ECF8427E")[0] == "md5"
    assert validate_indicator("sha256", "a" * 64)[0] == "sha256"
    assert validate_indicator("email", "Analyst@Example.COM") == ("email", "analyst@example.com")
    assert validate_indicator("cve", "cve-2024-12345") == ("cve", "CVE-2024-12345")
    assert validate_indicator("certificate_fingerprint", "AA:" * 19 + "AA")[0] == "certificate_fingerprint"
    for itype, val in [("ip", "999.1.1.1"), ("url", "https://user:pw@example.com"), ("url", "file:///etc/passwd"), ("md5", "zz"), ("email", "nope"), ("cve", "CVE-24-1"), ("nope", "x")]:
        with pytest.raises(IndicatorError):
            validate_indicator(itype, val)


# ------------------------------------------------------------------ code leak masking
def test_code_leak_detection_masks_secrets_and_skips_placeholders():
    aws_key = "AKIA" + "ABCDEFGHIJKLMNOP"
    text = "\n".join([
        f"aws_access_key_id = {aws_key}",
        'api_key = "your_secret_placeholder_value_here"',
        'password = "' + "Zx9!" * 6 + '"',
        "-----BEGIN RSA PRIVATE KEY-----",
    ])
    found = code_leak.scan_text_for_secrets(text)
    types = {f["secret_type"] for f in found}
    assert "AWS Access Key ID" in types and "Generic secret assignment" in types and "Private key block" in types
    for f in found:
        assert aws_key not in f["masked_value"]
        assert "Zx9!" * 6 not in f["masked_value"]
    aws = next(f for f in found if f["secret_type"] == "AWS Access Key ID")
    assert aws["masked_value"] == "AKIA…MNOP" and aws["line"] == 1
    assert all("placeholder" not in f["masked_value"] for f in found)
    assert code_leak.mask_secret("short") == "s…t"


def test_breach_schema_has_no_password_material_column():
    cols = {c.name for c in BreachRecord.__table__.columns}
    assert "password_exposed" in cols and "password_material_stored" in cols
    forbidden = {"password", "password_hash", "plaintext_password", "password_value", "credential"}
    assert not (cols & forbidden)
    assert BreachRecord.__table__.c.password_material_stored.default.arg is False


# ------------------------------------------------------------------ safety helpers
def test_ssrf_and_url_validation():
    for good in ("8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"):
        assert is_public_ip(good)
    for bad in ("127.0.0.1", "10.0.0.5", "172.16.4.2", "192.168.1.1", "169.254.169.254", "100.64.1.1", "100.100.100.200", "::1", "fc00::1", "not-an-ip"):
        assert not is_public_ip(bad)
    assert _validate_url("https://example.com/a?b=1") == ("https", "example.com", 443, "/a?b=1")
    for bad_url in ("http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/", "https://user:pw@example.com/", "http://metadata.google.internal/", "gopher://example.com/", "https://example.com:6379/", "http://localhost/"):
        with pytest.raises(UnsafeTargetError):
            _validate_url(bad_url)


# ------------------------------------------------------------------ brand & logo similarity
def test_brand_similarity_and_candidate_generation():
    assert brand_similarity.similarity_score("paypal", "paypal") >= 0.95
    assert brand_similarity.similarity_score("paypa1", "paypal") >= 0.78
    assert brand_similarity.similarity_score("paypal-login", "paypal") >= 0.72
    assert brand_similarity.similarity_score("completelydifferent", "paypal") < 0.5
    candidates = brand_similarity.generate_candidates("example.com")
    domains = [c["candidate_domain"] for c in candidates]
    assert len(domains) == len(set(domains)) and "example.com" not in domains
    assert len(candidates) >= 10
    techniques = {c["technique"] for c in candidates}
    assert "character_omission" in techniques or "character_substitution" in techniques or "character_insertion" in techniques


def _png(img: Image.Image) -> bytes:
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_logo_phash_similarity_and_validation():
    img = Image.new("RGB", (96, 96), "white")
    for x in range(12, 84):
        for y in range(12, 84):
            if (x // 12 + y // 12) % 2 == 0:
                img.putpixel((x, y), (20, 20, 20))
    a = _png(img)
    b = _png(img.resize((64, 64)))
    import random
    rnd = random.Random(1234)
    other = Image.new("RGB", (96, 96))
    other.putdata([(rnd.randrange(256), rnd.randrange(256), rnd.randrange(256)) for _ in range(96 * 96)])
    c = _png(other)
    ha = compute_phash(a)[0]
    hb = compute_phash(b)[0]
    hc = compute_phash(c)[0]
    assert len(ha) == 16 and hamming_distance(ha, ha) == 0
    assert hamming_distance(ha, hb) <= 16
    assert hamming_distance(ha, hc) > 10
    dist, ratio = hash_similarity(ha, hb)
    assert 0 <= dist <= 64 and 0.75 <= ratio <= 1.0
    assert is_image_bytes(a)[0] is True
    assert is_image_bytes(b"not an image at all")[0] is False


def test_logo_svg_and_spa_bundle_discovery():
    import base64

    from app.services.logo import normalize_logo_image, sniff_image_type
    from app.services.logo_web import extract_logo_urls, is_html_document

    raster = _png(Image.new("RGB", (24, 24), "#7B5CE6"))
    embedded_svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 12">'
        f'<image href="data:image/png;base64,{base64.b64encode(raster).decode()}" width="24" height="12"/></svg>'
    ).encode()
    assert is_image_bytes(embedded_svg) == (True, "svg")
    converted, ctype = normalize_logo_image(embedded_svg, "image/svg+xml")
    assert ctype == "image/png" and converted.startswith(b"\x89PNG")
    assert len(compute_phash(embedded_svg)[0]) == 16

    vector_svg = (
        b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 20">'
        b'<rect width="40" height="20" fill="#7B5CE6"/><circle cx="20" cy="10" r="6" fill="#fff"/></svg>'
    )
    assert is_image_bytes(vector_svg) == (True, "svg")
    assert sniff_image_type(vector_svg) == "image/svg+xml"
    converted2, ctype2 = normalize_logo_image(vector_svg, "image/svg+xml")
    assert ctype2 == "image/png" and converted2.startswith(b"\x89PNG")
    assert normalize_logo_image(raster, "image/png")[1] == "image/png"
    with pytest.raises(ValueError):
        normalize_logo_image(b"<html>not an image</html>", "text/html")

    js = (
        'const a="https://cdn.example.com/uploads/logo3_abc.png";'
        'const b="https://cdn.example.com/uploads/insignia_logo_123.png";'
        'const c="/assets/banner.png";'
        'const d="https:\\/\\/cdn.example.com\\/uploads\\/insignia_logo_svg.svg";'
    )
    urls = extract_logo_urls(js, "https://insignia.ng/assets/app.js", ["insignia"])
    assert urls and "insignia_logo_123.png" in urls[0]
    assert all("logo" in u.rsplit("/", 1)[-1] for u in urls)
    assert "https://cdn.example.com/uploads/insignia_logo_svg.svg" in urls

    # Vite/Rollup builds keep dev source paths next to the real hashed asset. The hashed file is
    # the one the site serves; the un-hashed path returns the app HTML shell.
    build_js = (
        '"/src/assets/header/mainlogo.png":`/assets/mainlogo-B9sGDbdX.png`,'
        '"/assets/header/mainlogo.png":`/assets/mainlogo-DZZv7O9Y.png`,'
        '"/assets/dano-logo.jpg":`/assets/dano-logo-AAA11bbb.jpg`,'
    )
    built = extract_logo_urls(build_js, "https://mcpl.com.ng/assets/index.js", ["multipro", "mcpl"])
    assert built[0].endswith("/assets/mainlogo-B9sGDbdX.png"), built
    assert not any("/src/" in u for u in built[:2]), built
    assert is_html_document(b'<!doctype html>\n<html><body><div id="root"></div></body></html>') is True
    assert is_html_document(b'\x89PNG\r\n') is False


# ------------------------------------------------------------------ evidence integrity
def test_evidence_artifact_is_hashed_and_encrypted_at_rest():
    content = b'{"unit_test_evidence": true, "value": 42}'
    digest, uri = write_artifact(content)
    assert digest == hashlib.sha256(content).hexdigest()
    assert uri.endswith(f"{digest}.enc")
    assert read_artifact(uri) == content
    from app.services.evidence import _path_for

    on_disk = _path_for(digest)
    assert on_disk.read_bytes() != content
    with pytest.raises(ValueError):
        read_artifact("local://evidence/../../etc/passwd")


# ------------------------------------------------------------------ dark web ingestion helpers
def _request(headers: dict[str, str]) -> Request:
    return Request({"type": "http", "method": "POST", "path": "/api/ingest/darkweb", "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()], "query_string": b""})


def test_darkweb_signature_verification_and_replay_window(monkeypatch):
    import app.routers.darkweb as dw

    async def fake_secret(_session):
        return "unit-test-signing-secret"

    monkeypatch.setattr(dw, "_collector_secret", fake_secret)
    raw = b'{"content":"synthetic fixture only"}'
    ts = str(int(time.time()))
    sig = dw._signature("unit-test-signing-secret", ts, raw)
    headers = {"X-DWI-Worker-Id": "test-worker", "X-DWI-Timestamp": ts, "X-DWI-Signature": sig}
    import asyncio

    worker_id, err = asyncio.run(dw._verify_worker_request(None, _request(headers), raw))
    assert worker_id == "test-worker" and err is None

    bad = dict(headers, **{"X-DWI-Signature": "0" * 64})
    with pytest.raises(Exception) as exc:
        asyncio.run(dw._verify_worker_request(None, _request(bad), raw))
    assert getattr(exc.value, "status_code", None) == 401

    stale = dict(headers, **{"X-DWI-Timestamp": str(int(time.time()) - 600), "X-DWI-Signature": dw._signature("unit-test-signing-secret", str(int(time.time()) - 600), raw)})
    with pytest.raises(Exception) as exc:
        asyncio.run(dw._verify_worker_request(None, _request(stale), raw))
    assert getattr(exc.value, "status_code", None) == 401

    missing = {"X-DWI-Worker-Id": "test-worker"}
    with pytest.raises(Exception) as exc:
        asyncio.run(dw._verify_worker_request(None, _request(missing), raw))
    assert getattr(exc.value, "status_code", None) == 401


def test_darkweb_unconfigured_returns_503_and_helpers():
    import asyncio
    import app.routers.darkweb as dw

    async def no_secret(_session):
        return None

    orig = dw._collector_secret
    dw._collector_secret = no_secret
    try:
        with pytest.raises(Exception) as exc:
            asyncio.run(dw._verify_worker_request(None, _request({}), b"{}"))
        assert getattr(exc.value, "status_code", None) == 503
        assert "No Dark Web intelligence collector is configured" in str(exc.value.detail)
    finally:
        dw._collector_secret = orig
    onion = "a" * 56 + ".onion"
    assert dw._extract_onion(f"http://{onion}/thread/1") == onion
    assert dw._extract_onion("http://example.com") is None
    payload = dw.DarkwebPayload(collected_at=datetime.now(timezone.utc), content="combo list email user@example.com password")
    text = payload.content.lower()
    cls, cred = dw._classify(payload, text, domain_present=True)
    assert cls == "credential_exposure" and cred is True
    cls2, cred2 = dw._classify(dw.DarkwebPayload(collected_at=datetime.now(timezone.utc), content="general discussion"), "general discussion", False)
    assert cred2 is False and cls2 in ("mention", "forum_mention")


# ------------------------------------------------------------------ AI safety
def test_ai_tool_declarations_omit_tenant_scope_arguments_and_include_required_tools():
    names = {d["name"] for d in ai_agent.TOOL_DECLARATIONS}
    required = {
        "investigate_domain", "search_company_assets", "search_domains", "get_dns_records", "get_whois", "get_subdomains",
        "get_ip_intelligence", "get_certificates", "get_web_status", "get_open_ports", "get_technology_stack", "search_repositories",
        "search_vulnerabilities", "search_cves", "search_threat_intelligence", "search_breach_records", "search_dark_web_findings",
        "search_code_leaks", "search_brand_indicators", "correlate_entities", "get_risk_assessment", "generate_report",
    }
    assert required <= names
    for decl in ai_agent.TOOL_DECLARATIONS:
        props = decl["parameters"]["properties"]
        assert "" not in props
        assert not ({"company_id", "tenant_id", "organization_id"} & set(props))


def test_ai_prompt_contains_untrusted_input_and_draft_only_rules():
    prompt = ai_agent.build_system_prompt({"company": {"id": "c1", "name": "Acme", "primary_domain": "acme.com", "industry": None}, "counts": {"subdomains": 3}, "risk": {"score": 10, "grade": "B"}, "investigation": {"id": "inv-1", "status": "completed"}})
    assert "untrusted" in prompt.lower()
    assert "Draft only" in prompt or "draft" in prompt.lower()
    assert "Never reveal API keys" in prompt
    assert "[Observed fact]" in prompt and "[AI hypothesis]" in prompt
    assert "acme.com" in prompt
    assert ai_agent._mask_email("analyst@acme.com") == "an***@acme.com"
    assert ai_agent._mask_email("ab@acme.com") == "***@acme.com"
    assert len(ai_agent._untrusted("x" * 1000, 50)) == 50


def test_ai_tool_authorization_draft_only_and_unknown_tool():
    import asyncio

    class _Auth:
        def __init__(self, perms): self.permissions = perms; self.tenant_id = None; self.id = None
        def can(self, p): return p in self.permissions

    allowed = _Auth({"investigation.create", "report.generate"})
    result, action = asyncio.run(ai_agent.execute_tool(None, allowed, company_id=None, investigation_id=None, name="investigate_domain", args={"domain": "https://www.Example.com/x", "scope_mode": "active"}, ai_session_id=None))
    assert result["executed"] is False and result["requires_user_confirmation"] is True
    assert result["draft"] == {"domain": "example.com", "scope_mode": "active"}
    assert action["type"] == "investigation_draft"

    denied = _Auth(set())
    res2, act2 = asyncio.run(ai_agent.execute_tool(None, denied, company_id=None, investigation_id=None, name="investigate_domain", args={"domain": "example.com"}, ai_session_id=None))
    assert "cannot start investigations" in res2["error"] and act2 is None

    res3, act3 = asyncio.run(ai_agent.execute_tool(None, denied, company_id=None, investigation_id=None, name="generate_report", args={"report_type": "executive"}, ai_session_id=None))
    assert "cannot generate reports" in res3["error"] and act3 is None

    res4, act4 = asyncio.run(ai_agent.execute_tool(None, allowed, company_id=None, investigation_id=None, name="generate_report", args={"report_type": "executive"}, ai_session_id=None))
    assert "No company is selected" in res4["error"] and act4 is None

    res5, act5 = asyncio.run(ai_agent.execute_tool(None, allowed, company_id=None, investigation_id=None, name="drop_all_tables", args={}, ai_session_id=None))
    assert "Unknown tool" in res5["error"] and act5 is None
    res6, _ = asyncio.run(ai_agent.execute_tool(None, allowed, company_id=None, investigation_id=None, name="investigate_domain", args={"domain": "localhost"}, ai_session_id=None))
    assert "error" in res6
