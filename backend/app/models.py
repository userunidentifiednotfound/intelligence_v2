from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass


def pk() -> Column:
    return Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)


def tenant_col(nullable: bool = False) -> Column:
    return Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=nullable, index=True)


def created_at_col() -> Column:
    return Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


# ---------------------------------------------------------------------------
# IDENTITY & ACCESS
# ---------------------------------------------------------------------------


class Role(Base):
    __tablename__ = "roles"
    id = pk()
    code = Column(String(40), unique=True, nullable=False)
    name = Column(String(100), nullable=False)
    description = Column(Text, default="")


class Organization(Base):
    __tablename__ = "organizations"
    id = pk()
    name = Column(String(200), nullable=False)
    slug = Column(String(80), unique=True, nullable=False)
    created_at = created_at_col()


class User(Base):
    __tablename__ = "users"
    id = pk()
    username = Column(String(80), unique=True, nullable=False, index=True)
    email = Column(String(200), nullable=True)
    display_name = Column(String(160), nullable=False)
    password_hash = Column(Text, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    must_change_password = Column(Boolean, default=True, nullable=False)
    mfa_enabled = Column(Boolean, default=False, nullable=False)
    mfa_secret_encrypted = Column(Text, nullable=True)
    failed_login_attempts = Column(Integer, default=0, nullable=False)
    locked_until = Column(DateTime(timezone=True), nullable=True)
    last_login_at = Column(DateTime(timezone=True), nullable=True)
    password_changed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = created_at_col()
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class UserRole(Base):
    __tablename__ = "user_roles"
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    role_id = Column(UUID(as_uuid=True), ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True)
    assigned_at = created_at_col()


class TenantMembership(Base):
    __tablename__ = "tenant_memberships"
    __table_args__ = (UniqueConstraint("user_id", "tenant_id", name="uq_membership_user_tenant"),)
    id = pk()
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    tenant_id = tenant_col()
    is_primary = Column(Boolean, default=True, nullable=False)
    title = Column(String(120), nullable=True)
    created_at = created_at_col()


class UserSession(Base):
    __tablename__ = "sessions"
    id = pk()
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash = Column(String(128), unique=True, nullable=False, index=True)
    created_at = created_at_col()
    expires_at = Column(DateTime(timezone=True), nullable=False)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    last_seen_at = Column(DateTime(timezone=True), nullable=True)
    ip_address = Column(String(64), nullable=True)
    user_agent = Column(String(400), nullable=True)


class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"
    id = pk()
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash = Column(String(128), unique=True, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used_at = Column(DateTime(timezone=True), nullable=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = created_at_col()


class LoginAuditLog(Base):
    __tablename__ = "login_audit_logs"
    id = pk()
    username = Column(String(80), nullable=False, index=True)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    success = Column(Boolean, nullable=False)
    reason = Column(String(160), nullable=True)
    ip_address = Column(String(64), nullable=True)
    user_agent = Column(String(400), nullable=True)
    created_at = created_at_col()


# ---------------------------------------------------------------------------
# COMPANY & INVESTIGATIONS
# ---------------------------------------------------------------------------


class Company(Base):
    __tablename__ = "companies"
    __table_args__ = (UniqueConstraint("tenant_id", "primary_domain", name="uq_company_tenant_domain"),)
    id = pk()
    tenant_id = tenant_col()
    name = Column(String(220), nullable=False)
    primary_domain = Column(String(255), nullable=False, index=True)
    industry = Column(String(160), nullable=True)
    description = Column(Text, nullable=True)
    website_url = Column(String(500), nullable=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = created_at_col()
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class CompanyDomain(Base):
    __tablename__ = "company_domains"
    __table_args__ = (UniqueConstraint("company_id", "domain", name="uq_company_domain"),)
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    domain = Column(String(255), nullable=False)
    is_primary = Column(Boolean, default=False, nullable=False)
    source = Column(String(80), nullable=True)
    first_seen = Column(DateTime(timezone=True), nullable=True)
    last_seen = Column(DateTime(timezone=True), nullable=True)
    rdap = Column(JSONB, default=dict, nullable=False)
    created_at = created_at_col()


class CompanyProfile(Base):
    __tablename__ = "company_profiles"
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, unique=True)
    data = Column(JSONB, default=dict, nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class Investigation(Base):
    __tablename__ = "investigations"
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    primary_domain = Column(String(255), nullable=False, index=True)
    status = Column(String(32), default="new", nullable=False)
    scope_mode = Column(String(24), default="passive", nullable=False)
    authorized_by = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    authorization_statement = Column(Text, nullable=True)
    authorized_at = Column(DateTime(timezone=True), nullable=True)
    started_by = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    cancel_requested = Column(Boolean, default=False, nullable=False)
    summary = Column(JSONB, default=dict, nullable=False)
    created_at = created_at_col()


class InvestigationJob(Base):
    __tablename__ = "investigation_jobs"
    __table_args__ = (UniqueConstraint("investigation_id", "collector", name="uq_investigation_collector"),)
    id = pk()
    tenant_id = tenant_col()
    investigation_id = Column(
        UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    collector = Column(String(60), nullable=False)
    status = Column(String(32), default="pending", nullable=False, index=True)
    attempt = Column(Integer, default=0, nullable=False)
    max_attempts = Column(Integer, default=2, nullable=False)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    records_processed = Column(Integer, default=0, nullable=False)
    error = Column(Text, nullable=True)
    source_meta = Column(JSONB, default=dict, nullable=False)
    timeout_seconds = Column(Integer, default=120, nullable=False)
    created_at = created_at_col()
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


# ---------------------------------------------------------------------------
# ASSETS
# ---------------------------------------------------------------------------


class DomainAsset(Base):
    __tablename__ = "domains"
    __table_args__ = (UniqueConstraint("company_id", "domain", name="uq_asset_domain"),)
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    domain = Column(String(255), nullable=False)
    kind = Column(String(32), default="primary", nullable=False)
    source = Column(String(80), nullable=True)
    first_seen = Column(DateTime(timezone=True), nullable=True)
    last_seen = Column(DateTime(timezone=True), nullable=True)
    meta = Column(JSONB, default=dict, nullable=False)


class Subdomain(Base):
    __tablename__ = "subdomains"
    __table_args__ = (UniqueConstraint("company_id", "subdomain", name="uq_company_subdomain"),)
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    subdomain = Column(String(255), nullable=False, index=True)
    source = Column(String(120), nullable=True)
    resolution_status = Column(String(32), default="candidate", nullable=False)
    ip_addresses = Column(JSONB, default=list, nullable=False)
    http_status = Column(Integer, nullable=True)
    first_seen = Column(DateTime(timezone=True), nullable=True)
    last_seen = Column(DateTime(timezone=True), nullable=True)
    confidence = Column(Float, default=0.5, nullable=False)
    verification_state = Column(String(24), default="Candidate", nullable=False)
    classification = Column(String(60), nullable=True)
    discovered_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class DnsRecord(Base):
    __tablename__ = "dns_records"
    __table_args__ = (
        UniqueConstraint("company_id", "domain", "record_type", "value", name="uq_dns_record"),
        Index("ix_dns_company_type", "company_id", "record_type"),
    )
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False)
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    domain = Column(String(255), nullable=False)
    record_type = Column(String(16), nullable=False)
    value = Column(Text, nullable=False)
    ttl = Column(Integer, nullable=True)
    resolver = Column(String(160), nullable=True)
    source = Column(String(80), nullable=True)
    observed_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class IpAddress(Base):
    __tablename__ = "ip_addresses"
    __table_args__ = (UniqueConstraint("company_id", "ip", name="uq_company_ip"),)
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    ip = Column(String(64), nullable=False)
    version = Column(Integer, default=4, nullable=False)
    asn = Column(String(40), nullable=True)
    network_prefix = Column(String(80), nullable=True)
    org_name = Column(String(255), nullable=True)
    isp = Column(String(255), nullable=True)
    reverse_dns = Column(String(255), nullable=True)
    country = Column(String(100), nullable=True)
    city = Column(String(120), nullable=True)
    latitude = Column(Float, nullable=True)
    longitude = Column(Float, nullable=True)
    shared_infrastructure = Column(Boolean, nullable=True)
    sources = Column(JSONB, default=list, nullable=False)
    observed_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class Certificate(Base):
    __tablename__ = "certificates"
    __table_args__ = (UniqueConstraint("company_id", "dedupe_key", name="uq_company_certificate"),)
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    dedupe_key = Column(String(300), nullable=False)
    subject = Column(String(500), nullable=True)
    issuer = Column(String(300), nullable=True)
    serial_number = Column(String(160), nullable=True)
    san = Column(JSONB, default=list, nullable=False)
    fingerprint_sha256 = Column(String(128), nullable=True)
    not_before = Column(DateTime(timezone=True), nullable=True)
    not_after = Column(DateTime(timezone=True), nullable=True)
    status = Column(String(32), default="unknown", nullable=False)
    source = Column(String(80), nullable=False)
    source_url = Column(String(500), nullable=True)
    first_seen = Column(DateTime(timezone=True), nullable=True)
    observed_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class WebService(Base):
    __tablename__ = "web_services"
    __table_args__ = (UniqueConstraint("company_id", "scheme", "hostname", name="uq_company_webservice"),)
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    hostname = Column(String(255), nullable=False)
    scheme = Column(String(12), nullable=False)
    url = Column(String(700), nullable=False)
    final_url = Column(String(700), nullable=True)
    status_code = Column(Integer, nullable=True)
    redirect_chain = Column(JSONB, default=list, nullable=False)
    title = Column(String(400), nullable=True)
    server = Column(String(255), nullable=True)
    tls = Column(JSONB, default=dict, nullable=False)
    security_headers = Column(JSONB, default=dict, nullable=False)
    headers = Column(JSONB, default=dict, nullable=False)
    ip_address = Column(String(64), nullable=True)
    evidence_id = Column(UUID(as_uuid=True), ForeignKey("evidence.id", ondelete="SET NULL"), nullable=True)
    observed_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class OpenPort(Base):
    __tablename__ = "open_ports"
    __table_args__ = (UniqueConstraint("company_id", "ip", "port", "protocol", name="uq_company_port"),)
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    ip = Column(String(64), nullable=False)
    port = Column(Integer, nullable=False)
    protocol = Column(String(8), default="tcp", nullable=False)
    state = Column(String(16), default="open", nullable=False)
    service = Column(String(80), nullable=True)
    banner = Column(Text, nullable=True)
    observed_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class Technology(Base):
    __tablename__ = "technologies"
    __table_args__ = (UniqueConstraint("company_id", "dedupe_key", name="uq_company_technology"),)
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    hostname = Column(String(255), nullable=False)
    dedupe_key = Column(String(300), nullable=False)
    name = Column(String(120), nullable=False)
    vendor = Column(String(120), nullable=True)
    version = Column(String(80), nullable=True)
    category = Column(String(80), nullable=True)
    cpe = Column(String(300), nullable=True)
    confidence = Column(Float, default=0.6, nullable=False)
    evidence = Column(JSONB, default=dict, nullable=False)
    first_seen = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_seen = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class UrlAsset(Base):
    __tablename__ = "urls"
    __table_args__ = (UniqueConstraint("company_id", "url", name="uq_company_url"),)
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    hostname = Column(String(255), nullable=False)
    url = Column(Text, nullable=False)
    kind = Column(String(32), default="page", nullable=False)
    status_code = Column(Integer, nullable=True)
    source = Column(String(120), nullable=True)
    first_seen = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    observed_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class Repository(Base):
    __tablename__ = "repositories"
    __table_args__ = (UniqueConstraint("company_id", "provider", "external_id", name="uq_company_repo"),)
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    provider = Column(String(24), nullable=False)
    external_id = Column(String(120), nullable=False)
    full_name = Column(String(300), nullable=False)
    html_url = Column(String(500), nullable=False)
    description = Column(Text, nullable=True)
    visibility = Column(String(24), default="public", nullable=False)
    language = Column(String(80), nullable=True)
    default_branch = Column(String(120), nullable=True)
    last_pushed_at = Column(DateTime(timezone=True), nullable=True)
    domain_references = Column(Integer, default=0, nullable=False)
    meta = Column(JSONB, default=dict, nullable=False)
    first_seen = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    observed_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class Stakeholder(Base):
    __tablename__ = "stakeholders"
    __table_args__ = (UniqueConstraint("company_id", "dedupe_key", name="uq_company_stakeholder"),)
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    dedupe_key = Column(String(300), nullable=False)
    name = Column(String(240), nullable=False)
    title = Column(String(240), nullable=True)
    role = Column(String(160), nullable=True)
    source = Column(String(80), nullable=False)
    source_url = Column(String(600), nullable=True)
    confidence = Column(Float, default=0.6, nullable=False)
    verification_state = Column(String(24), default="Observed", nullable=False)
    meta = Column(JSONB, default=dict, nullable=False)
    observed_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class AssetRelationship(Base):
    __tablename__ = "asset_relationships"
    __table_args__ = (UniqueConstraint("company_id", "source_label", "relationship", "target_label", name="uq_asset_relationship"),)
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    source_type = Column(String(40), nullable=False)
    source_id = Column(String(120), nullable=False)
    source_label = Column(String(300), nullable=False)
    target_type = Column(String(40), nullable=False)
    target_id = Column(String(120), nullable=False)
    target_label = Column(String(300), nullable=False)
    relationship = Column(String(60), nullable=False)
    evidence = Column(JSONB, default=dict, nullable=False)
    confidence = Column(Float, default=0.7, nullable=False)
    created_at = created_at_col()


# ---------------------------------------------------------------------------
# VULNERABILITIES & RISK
# ---------------------------------------------------------------------------


class CveRecord(Base):
    __tablename__ = "cve_records"
    cve_id = Column(String(32), primary_key=True)
    data = Column(JSONB, default=dict, nullable=False)
    published = Column(DateTime(timezone=True), nullable=True)
    last_modified = Column(DateTime(timezone=True), nullable=True)
    fetched_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class TechnologyCveMatch(Base):
    __tablename__ = "technology_cve_matches"
    __table_args__ = (UniqueConstraint("company_id", "hostname", "cve_id", "product", "version", name="uq_company_tech_cve"),)
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    technology_id = Column(UUID(as_uuid=True), ForeignKey("technologies.id", ondelete="SET NULL"), nullable=True)
    hostname = Column(String(255), nullable=False)
    cve_id = Column(String(32), nullable=False, index=True)
    product = Column(String(120), nullable=False)
    version = Column(String(80), nullable=False)
    cpe = Column(String(300), nullable=True)
    title = Column(String(500), nullable=True)
    description = Column(Text, nullable=True)
    cvss_score = Column(Float, nullable=True)
    cvss_vector = Column(String(200), nullable=True)
    severity = Column(String(24), default="unknown", nullable=False)
    cwe = Column(JSONB, default=list, nullable=False)
    kev = Column(Boolean, default=False, nullable=False)
    kev_due_date = Column(String(32), nullable=True)
    kev_ransomware = Column(Boolean, default=False, nullable=False)
    exploit_available = Column(Boolean, nullable=True)
    source = Column(String(200), nullable=False)
    evidence = Column(JSONB, default=dict, nullable=False)
    confidence = Column(Float, default=0.6, nullable=False)
    validation_state = Column(String(24), default="Observed", nullable=False)
    risk_score = Column(Float, default=0.0, nullable=False)
    created_at = created_at_col()


class RiskAssessment(Base):
    __tablename__ = "risk_assessments"
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    score = Column(Float, default=0.0, nullable=False)
    grade = Column(String(4), default="A", nullable=False)
    severity_counts = Column(JSONB, default=dict, nullable=False)
    breakdown = Column(JSONB, default=list, nullable=False)
    explanation = Column(Text, nullable=False)
    method_version = Column(String(24), default="1.0", nullable=False)
    created_at = created_at_col()


# ---------------------------------------------------------------------------
# BRAND
# ---------------------------------------------------------------------------


class BrandProfile(Base):
    __tablename__ = "brand_profiles"
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, unique=True)
    brand_names = Column(JSONB, default=list, nullable=False)
    authorized_urls = Column(JSONB, default=list, nullable=False)
    notes = Column(Text, nullable=True)
    created_at = created_at_col()
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class BrandAlias(Base):
    __tablename__ = "brand_aliases"
    __table_args__ = (UniqueConstraint("company_id", "alias", name="uq_company_brand_alias"),)
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    alias = Column(String(200), nullable=False)
    kind = Column(String(32), default="alias", nullable=False)
    created_at = created_at_col()


class BrandLogo(Base):
    __tablename__ = "brand_logos"
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    filename = Column(String(260), nullable=False)
    content_type = Column(String(80), nullable=False)
    sha256 = Column(String(64), nullable=False)
    phash = Column(String(32), nullable=False)
    width = Column(Integer, nullable=True)
    height = Column(Integer, nullable=True)
    storage_uri = Column(String(500), nullable=False)
    uploaded_by = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = created_at_col()


class ImpersonationCandidate(Base):
    __tablename__ = "impersonation_candidates"
    __table_args__ = (UniqueConstraint("company_id", "candidate_domain", name="uq_company_impersonation"),)
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    candidate_domain = Column(String(255), nullable=False)
    punycode = Column(String(255), nullable=True)
    similarity_score = Column(Float, default=0.0, nullable=False)
    matched_brand = Column(String(200), nullable=True)
    state = Column(String(32), default="Candidate", nullable=False)
    confidence = Column(Float, default=0.3, nullable=False)
    title = Column(String(400), nullable=True)
    page_url = Column(String(700), nullable=True)
    dns = Column(JSONB, default=dict, nullable=False)
    rdap = Column(JSONB, default=dict, nullable=False)
    certificate = Column(JSONB, default=dict, nullable=False)
    hosting = Column(JSONB, default=dict, nullable=False)
    screenshot_evidence = Column(JSONB, default=dict, nullable=False)
    indicators = Column(JSONB, default=list, nullable=False)
    source = Column(String(120), nullable=False)
    first_seen = Column(DateTime(timezone=True), nullable=True)
    last_seen = Column(DateTime(timezone=True), nullable=True)
    detected_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    verified_by = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    verified_at = Column(DateTime(timezone=True), nullable=True)
    notes = Column(Text, nullable=True)


class LogoMatch(Base):
    __tablename__ = "logo_matches"
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    logo_id = Column(UUID(as_uuid=True), ForeignKey("brand_logos.id", ondelete="CASCADE"), nullable=False)
    candidate_id = Column(UUID(as_uuid=True), ForeignKey("impersonation_candidates.id", ondelete="SET NULL"), nullable=True)
    image_url = Column(String(900), nullable=False)
    source_url = Column(String(900), nullable=True)
    phash = Column(String(32), nullable=True)
    hamming_distance = Column(Integer, nullable=True)
    similarity = Column(Float, nullable=False)
    state = Column(String(32), default="Candidate", nullable=False)
    evidence = Column(JSONB, default=dict, nullable=False)
    detection_source = Column(String(120), nullable=False)
    detected_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    verified_by = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    verified_at = Column(DateTime(timezone=True), nullable=True)


# ---------------------------------------------------------------------------
# THREAT INTELLIGENCE
# ---------------------------------------------------------------------------


class ImpersonationResult(Base):
    __tablename__ = "impersonation_results"
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    source = Column(String(60), nullable=False)
    result_type = Column(String(60), nullable=False)
    handle_or_name = Column(String(300), nullable=False)
    url = Column(String(800), nullable=True)
    snippet = Column(Text, nullable=True)
    indicators = Column(JSONB, default=list, nullable=False)
    confidence = Column(Float, default=0.4, nullable=False)
    verification_state = Column(String(24), default="Candidate", nullable=False)
    observed_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    verified_by = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    verified_at = Column(DateTime(timezone=True), nullable=True)
    meta = Column(JSONB, default=dict, nullable=False)


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"
    __table_args__ = (UniqueConstraint("tenant_id", "type", "value", name="uq_tenant_indicator"),)
    id = pk()
    tenant_id = tenant_col()
    type = Column(String(32), nullable=False)
    value = Column(String(700), nullable=False)
    risk_score = Column(Float, nullable=True)
    first_seen = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_seen = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class IndicatorEnrichment(Base):
    __tablename__ = "indicator_enrichment"
    id = pk()
    tenant_id = tenant_col()
    indicator_id = Column(UUID(as_uuid=True), ForeignKey("threat_indicators.id", ondelete="CASCADE"), nullable=False, index=True)
    provider = Column(String(60), nullable=False)
    status = Column(String(24), nullable=False)
    result = Column(JSONB, default=dict, nullable=False)
    summary = Column(Text, nullable=True)
    error = Column(Text, nullable=True)
    fetched_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class ThreatActor(Base):
    __tablename__ = "threat_actors"
    id = pk()
    tenant_id = tenant_col(nullable=True)
    name = Column(String(220), nullable=False)
    aliases = Column(JSONB, default=list, nullable=False)
    description = Column(Text, nullable=True)
    source = Column(String(120), nullable=False)
    meta = Column(JSONB, default=dict, nullable=False)
    created_at = created_at_col()


class ThreatEvent(Base):
    __tablename__ = "threat_events"
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=True, index=True)
    event_type = Column(String(60), nullable=False)
    title = Column(String(400), nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String(24), default="info", nullable=False)
    source = Column(String(120), nullable=False)
    occurred_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    latitude = Column(Float, nullable=True)
    longitude = Column(Float, nullable=True)
    country = Column(String(100), nullable=True)
    meta = Column(JSONB, default=dict, nullable=False)


# ---------------------------------------------------------------------------
# BREACH INTELLIGENCE
# ---------------------------------------------------------------------------


class BreachSource(Base):
    __tablename__ = "breach_sources"
    id = pk()
    provider = Column(String(60), unique=True, nullable=False)
    name = Column(String(200), nullable=False)
    description = Column(Text, nullable=True)
    is_enabled = Column(Boolean, default=True, nullable=False)
    organization_identifier = Column(String(255), nullable=True)
    status = Column(String(32), default="not_connected", nullable=False)
    last_sync_at = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(Text, nullable=True)
    meta = Column(JSONB, default=dict, nullable=False)


class BreachRecord(Base):
    __tablename__ = "breach_records"
    __table_args__ = (UniqueConstraint("company_id", "provider", "breach_name", "identifier", name="uq_company_breach"),)
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    provider = Column(String(60), nullable=False)
    breach_name = Column(String(300), nullable=False)
    identifier = Column(String(320), nullable=False, index=True)
    identifier_type = Column(String(32), default="email", nullable=False)
    exposure_date = Column(DateTime(timezone=True), nullable=True)
    discovery_date = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    data_categories = Column(JSONB, default=list, nullable=False)
    password_exposed = Column(Boolean, default=False, nullable=False)
    password_material_stored = Column(Boolean, default=False, nullable=False)
    provider_reference = Column(String(300), nullable=True)
    confidence = Column(Float, default=0.8, nullable=False)
    verification_state = Column(String(24), default="Observed", nullable=False)
    meta = Column(JSONB, default=dict, nullable=False)
    created_at = created_at_col()


class BreachIdentifier(Base):
    __tablename__ = "breach_identifiers"
    __table_args__ = (UniqueConstraint("company_id", "identifier", name="uq_company_breach_identifier"),)
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    identifier = Column(String(320), nullable=False)
    identifier_type = Column(String(32), default="email", nullable=False)
    source = Column(String(80), nullable=True)
    created_at = created_at_col()


class BreachEvent(Base):
    __tablename__ = "breach_events"
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    breach_record_id = Column(UUID(as_uuid=True), ForeignKey("breach_records.id", ondelete="CASCADE"), nullable=False)
    event_type = Column(String(60), default="exposure_discovered", nullable=False)
    occurred_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    meta = Column(JSONB, default=dict, nullable=False)


class BreachCompanyMatch(Base):
    __tablename__ = "breach_company_matches"
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    breach_record_id = Column(UUID(as_uuid=True), ForeignKey("breach_records.id", ondelete="CASCADE"), nullable=False)
    match_type = Column(String(40), default="domain", nullable=False)
    identifier = Column(String(320), nullable=False)
    confidence = Column(Float, default=0.8, nullable=False)
    created_at = created_at_col()


class BreachSyncJob(Base):
    __tablename__ = "breach_sync_jobs"
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    provider = Column(String(60), nullable=False)
    status = Column(String(24), default="pending", nullable=False)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    records_found = Column(Integer, default=0, nullable=False)
    error = Column(Text, nullable=True)
    requested_by = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = created_at_col()


class BreachProviderStatus(Base):
    __tablename__ = "breach_provider_status"
    provider = Column(String(60), primary_key=True)
    status = Column(String(32), default="not_connected", nullable=False)
    last_tested_at = Column(DateTime(timezone=True), nullable=True)
    last_success_at = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(Text, nullable=True)


class BreachAccessAudit(Base):
    __tablename__ = "breach_access_audit"
    id = pk()
    tenant_id = tenant_col()
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action = Column(String(60), nullable=False)
    breach_record_id = Column(UUID(as_uuid=True), nullable=True)
    ip_address = Column(String(64), nullable=True)
    created_at = created_at_col()


# ---------------------------------------------------------------------------
# DARK WEB
# ---------------------------------------------------------------------------


class CollectionWorker(Base):
    __tablename__ = "collection_workers"
    id = pk()
    worker_id = Column(String(120), unique=True, nullable=False)
    name = Column(String(200), nullable=True)
    status = Column(String(24), default="offline", nullable=False)
    version = Column(String(60), nullable=True)
    capabilities = Column(JSONB, default=list, nullable=False)
    last_heartbeat_at = Column(DateTime(timezone=True), nullable=True)
    meta = Column(JSONB, default=dict, nullable=False)
    created_at = created_at_col()


class CollectionJob(Base):
    __tablename__ = "collection_jobs"
    id = pk()
    tenant_id = tenant_col(nullable=True)
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=True)
    worker_id = Column(String(120), nullable=True)
    status = Column(String(24), default="pending", nullable=False)
    target_keywords = Column(JSONB, default=list, nullable=False)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    error = Column(Text, nullable=True)
    created_at = created_at_col()


class OnionService(Base):
    __tablename__ = "onion_services"
    onion_address = Column(String(120), primary_key=True)
    label = Column(String(200), nullable=True)
    first_seen = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_seen = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    status = Column(String(32), default="observed", nullable=False)
    meta = Column(JSONB, default=dict, nullable=False)


class CrawledPage(Base):
    __tablename__ = "crawled_pages"
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    worker_id = Column(String(120), nullable=True)
    onion_service_address = Column(String(120), ForeignKey("onion_services.onion_address", ondelete="SET NULL"), nullable=True)
    url = Column(Text, nullable=True)
    collected_at = Column(DateTime(timezone=True), nullable=False)
    extracted_text = Column(Text, nullable=False)
    content_hash = Column(String(64), unique=True, nullable=False)
    classification = Column(String(60), nullable=True)
    relevance_score = Column(Float, default=0.0, nullable=False)
    confidence = Column(Float, default=0.5, nullable=False)
    meta = Column(JSONB, default=dict, nullable=False)
    created_at = created_at_col()


class DarkwebFinding(Base):
    __tablename__ = "darkweb_findings"
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    crawled_page_id = Column(UUID(as_uuid=True), ForeignKey("crawled_pages.id", ondelete="CASCADE"), nullable=False)
    source_ref = Column(String(400), nullable=True)
    onion_ref = Column(String(160), nullable=True)
    title = Column(String(400), nullable=True)
    summary = Column(Text, nullable=True)
    classification = Column(String(60), nullable=True)
    relevance_score = Column(Float, default=0.0, nullable=False)
    confidence = Column(Float, default=0.5, nullable=False)
    keywords = Column(JSONB, default=list, nullable=False)
    iocs = Column(JSONB, default=list, nullable=False)
    credential_exposure = Column(Boolean, default=False, nullable=False)
    threat_actor_refs = Column(JSONB, default=list, nullable=False)
    marketplace_refs = Column(JSONB, default=list, nullable=False)
    evidence_id = Column(UUID(as_uuid=True), ForeignKey("evidence.id", ondelete="SET NULL"), nullable=True)
    collected_at = Column(DateTime(timezone=True), nullable=False)
    created_at = created_at_col()


class DarkwebEntity(Base):
    __tablename__ = "darkweb_entities"
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False)
    finding_id = Column(UUID(as_uuid=True), ForeignKey("darkweb_findings.id", ondelete="CASCADE"), nullable=False, index=True)
    entity_type = Column(String(40), nullable=False)
    value = Column(String(700), nullable=False)
    context = Column(Text, nullable=True)


class IngestionEvent(Base):
    __tablename__ = "ingestion_events"
    id = pk()
    tenant_id = tenant_col(nullable=True)
    worker_id = Column(String(120), nullable=True)
    content_hash = Column(String(64), nullable=True)
    replay_key = Column(String(160), unique=True, nullable=False)
    status = Column(String(24), nullable=False)
    error = Column(Text, nullable=True)
    payload_size = Column(Integer, default=0, nullable=False)
    received_at = created_at_col()


# ---------------------------------------------------------------------------
# CODE LEAK
# ---------------------------------------------------------------------------


class RepositoryFinding(Base):
    __tablename__ = "repository_findings"
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    provider = Column(String(24), nullable=False)
    repository_full_name = Column(String(300), nullable=False)
    file_path = Column(String(500), nullable=True)
    html_url = Column(String(700), nullable=True)
    finding_type = Column(String(60), nullable=False)
    title = Column(String(400), nullable=False)
    summary = Column(Text, nullable=True)
    confidence = Column(Float, default=0.5, nullable=False)
    verification_state = Column(String(24), default="Candidate", nullable=False)
    evidence = Column(JSONB, default=dict, nullable=False)
    observed_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class SecretIndicator(Base):
    __tablename__ = "secret_indicators"
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    repository_finding_id = Column(UUID(as_uuid=True), ForeignKey("repository_findings.id", ondelete="CASCADE"), nullable=False)
    secret_type = Column(String(80), nullable=False)
    masked_value = Column(String(120), nullable=False)
    file_path = Column(String(500), nullable=True)
    commit_sha = Column(String(80), nullable=True)
    detection_source = Column(String(80), nullable=False)
    confidence = Column(Float, default=0.5, nullable=False)
    remediation = Column(Text, nullable=True)
    observed_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class CodeLeakEvent(Base):
    __tablename__ = "code_leak_events"
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    repository_finding_id = Column(UUID(as_uuid=True), ForeignKey("repository_findings.id", ondelete="CASCADE"), nullable=False)
    event_type = Column(String(60), nullable=False)
    occurred_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    meta = Column(JSONB, default=dict, nullable=False)


# ---------------------------------------------------------------------------
# INVESTIGATION OUTPUTS & EVIDENCE
# ---------------------------------------------------------------------------


class Evidence(Base):
    __tablename__ = "evidence"
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    kind = Column(String(60), nullable=False)
    content_type = Column(String(120), default="application/json", nullable=False)
    sha256 = Column(String(64), nullable=False, index=True)
    storage_uri = Column(String(600), nullable=False)
    size_bytes = Column(Integer, default=0, nullable=False)
    source = Column(String(200), nullable=True)
    discovery_method = Column(String(200), nullable=True)
    asset = Column(String(500), nullable=True)
    meta = Column(JSONB, default=dict, nullable=False)
    created_at = created_at_col()


class InvestigationFinding(Base):
    __tablename__ = "investigation_findings"
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    collector = Column(String(60), nullable=False)
    category = Column(String(60), nullable=False)
    title = Column(String(400), nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String(24), default="info", nullable=False)
    confidence = Column(Float, default=0.7, nullable=False)
    risk_score = Column(Float, default=0.0, nullable=False)
    verification_state = Column(String(24), default="Observed", nullable=False)
    asset = Column(String(500), nullable=True)
    source = Column(String(200), nullable=True)
    discovery_method = Column(String(200), nullable=True)
    evidence_id = Column(UUID(as_uuid=True), ForeignKey("evidence.id", ondelete="SET NULL"), nullable=True)
    details = Column(JSONB, default=dict, nullable=False)
    created_at = created_at_col()


class InvestigationTimeline(Base):
    __tablename__ = "investigation_timeline"
    id = pk()
    tenant_id = tenant_col()
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    event_type = Column(String(60), nullable=False)
    message = Column(Text, nullable=False)
    meta = Column(JSONB, default=dict, nullable=False)
    created_at = created_at_col()


class InvestigationNote(Base):
    __tablename__ = "investigation_notes"
    id = pk()
    tenant_id = tenant_col()
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    author_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    note = Column(Text, nullable=False)
    created_at = created_at_col()


class EvidenceAccessLog(Base):
    __tablename__ = "evidence_access_logs"
    id = pk()
    tenant_id = tenant_col()
    evidence_id = Column(UUID(as_uuid=True), ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action = Column(String(40), nullable=False)
    ip_address = Column(String(64), nullable=True)
    created_at = created_at_col()


class Report(Base):
    __tablename__ = "reports"
    id = pk()
    tenant_id = tenant_col()
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    title = Column(String(300), nullable=False)
    report_type = Column(String(40), default="executive", nullable=False)
    content_markdown = Column(Text, nullable=False)
    content_json = Column(JSONB, default=dict, nullable=False)
    generated_by = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    ai_assisted = Column(Boolean, default=False, nullable=False)
    created_at = created_at_col()


# ---------------------------------------------------------------------------
# AI
# ---------------------------------------------------------------------------


class AiSession(Base):
    __tablename__ = "ai_sessions"
    id = pk()
    tenant_id = tenant_col()
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="SET NULL"), nullable=True)
    investigation_id = Column(UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    title = Column(String(300), nullable=True)
    created_at = created_at_col()
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class AiMessage(Base):
    __tablename__ = "ai_messages"
    id = pk()
    tenant_id = tenant_col()
    session_id = Column(UUID(as_uuid=True), ForeignKey("ai_sessions.id", ondelete="CASCADE"), nullable=False, index=True)
    role = Column(String(20), nullable=False)
    content = Column(Text, nullable=False)
    citations = Column(JSONB, default=list, nullable=False)
    created_at = created_at_col()


class AiToolCall(Base):
    __tablename__ = "ai_tool_calls"
    id = pk()
    tenant_id = tenant_col()
    session_id = Column(UUID(as_uuid=True), ForeignKey("ai_sessions.id", ondelete="CASCADE"), nullable=False, index=True)
    tool_name = Column(String(80), nullable=False)
    arguments = Column(JSONB, default=dict, nullable=False)
    result_summary = Column(Text, nullable=True)
    status = Column(String(24), nullable=False)
    duration_ms = Column(Integer, nullable=True)
    created_at = created_at_col()


class AiUsage(Base):
    __tablename__ = "ai_usage"
    id = pk()
    tenant_id = tenant_col()
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    session_id = Column(UUID(as_uuid=True), ForeignKey("ai_sessions.id", ondelete="SET NULL"), nullable=True)
    provider = Column(String(40), default="gemini", nullable=False)
    model = Column(String(80), nullable=False)
    input_tokens = Column(Integer, default=0, nullable=False)
    output_tokens = Column(Integer, default=0, nullable=False)
    latency_ms = Column(Integer, default=0, nullable=False)
    status = Column(String(24), nullable=False)
    error = Column(Text, nullable=True)
    created_at = created_at_col()


# ---------------------------------------------------------------------------
# ADMIN & INTEGRATIONS
# ---------------------------------------------------------------------------


class ApiIntegration(Base):
    __tablename__ = "api_integrations"
    provider = Column(String(60), primary_key=True)
    category = Column(String(60), nullable=False)
    display_name = Column(String(160), nullable=False)
    is_enabled = Column(Boolean, default=True, nullable=False)
    credentials_encrypted = Column(Text, nullable=True)
    config = Column(JSONB, default=dict, nullable=False)
    updated_by = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class ProviderStatus(Base):
    __tablename__ = "provider_status"
    provider = Column(String(60), primary_key=True)
    status = Column(String(32), default="not_configured", nullable=False)
    last_tested_at = Column(DateTime(timezone=True), nullable=True)
    last_success_at = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(Text, nullable=True)
    last_test_latency_ms = Column(Integer, nullable=True)
    rate_limit_remaining = Column(Integer, nullable=True)
    rate_limit_reset_at = Column(DateTime(timezone=True), nullable=True)
    details = Column(JSONB, default=dict, nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = pk()
    tenant_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    action = Column(String(100), nullable=False, index=True)
    resource_type = Column(String(80), nullable=True)
    resource_id = Column(String(120), nullable=True)
    details = Column(JSONB, default=dict, nullable=False)
    ip_address = Column(String(64), nullable=True)
    created_at = created_at_col()


class UsageRecord(Base):
    __tablename__ = "usage_records"
    id = pk()
    tenant_id = tenant_col()
    metric = Column(String(80), nullable=False, index=True)
    value = Column(Float, default=1.0, nullable=False)
    recorded_at = created_at_col()


class Subscription(Base):
    __tablename__ = "subscriptions"
    id = pk()
    tenant_id = tenant_col()
    plan = Column(String(60), default="enterprise", nullable=False)
    status = Column(String(32), default="active", nullable=False)
    started_at = created_at_col()
    meta = Column(JSONB, default=dict, nullable=False)
