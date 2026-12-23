from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT_DIR / "data"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="DWI_", env_file=str(ROOT_DIR / ".env"), extra="ignore")

    app_name: str = "DWI"
    environment: str = "development"
    api_host: str = "0.0.0.0"
    api_port: int = 8000

    # Local embedded PostgreSQL socket directory. Production should set DWI_DATABASE_URL.
    pg_data_dir: str = str(DATA_DIR / "pg")
    database_name: str = "dwi"
    database_url: str | None = None
    app_database_url: str | None = None

    secret_key: str | None = None
    secret_key_file: str = str(DATA_DIR / ".dwi_secret")
    session_ttl_hours: int = 12
    session_cookie_name: str = "dwi_session"
    cookie_secure: bool = False
    session_same_site: str = "lax"

    initial_password: str = "Dwi@2026"
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"
    evidence_dir: str = str(DATA_DIR / "evidence")

    worker_enabled: bool = True
    worker_concurrency: int = 4
    worker_poll_seconds: float = 0.7
    job_max_attempts: int = 2
    job_timeout_seconds: int = 120

    active_scan_enabled: bool = True
    # Nmap top 100 TCP ports by open-port frequency.
    scan_ports: str = "7,9,13,21,22,23,25,26,37,53,79,80,81,88,106,110,111,113,119,135,139,143,144,179,199,389,427,443,444,445,465,513,514,515,543,544,548,554,587,631,646,873,990,993,995,1025,1026,1027,1028,1029,1110,1433,1720,1723,1755,1900,2000,2001,2049,2121,2717,3000,3128,3306,3389,3986,4899,5000,5009,5051,5060,5101,5190,5357,5432,5631,5666,5800,5900,6000,6001,6646,7070,8000,8008,8009,8080,8081,8443,8888,9100,9999,10000,32768,49152,49153,49154,49155,49156,49157"
    scan_rate_limit_per_second: float = 50.0
    http_timeout_seconds: float = 10.0
    max_http_bytes: int = 1_500_000
    outbound_proxy: str | None = None
    outbound_no_proxy: str | None = None
    allow_private_targets_for_tests: bool = False

    gemini_model: str = "gemini-flash-lite-latest"
    searxng_url: str | None = None
    google_vision_api_key: str | None = None
    github_token: str | None = None
    gitlab_token: str | None = None
    darkweb_ingest_token: str | None = None

    providers_autotest: bool = True

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()


def _build_socket_url(user: str, database: str, pg_dir: str) -> str:
    return f"postgresql+asyncpg://{user}@/{database}?host={os.path.abspath(pg_dir)}"


def owner_database_url() -> str:
    s = get_settings()
    if s.database_url:
        return s.database_url
    return _build_socket_url("postgres", s.database_name, s.pg_data_dir)


def app_database_url() -> str:
    s = get_settings()
    if s.app_database_url:
        return s.app_database_url
    if s.database_url:
        return s.database_url
    return _build_socket_url("dwi_app", s.database_name, s.pg_data_dir)
