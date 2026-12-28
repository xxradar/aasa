"""Configuration for AI Agent Attack Surface Analyzer."""

import logging
import os
import secrets
from pathlib import Path

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings
from typing import Optional


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    # API
    app_name: str = "AI Agent Attack Surface Analyzer"
    app_version: str = "0.1.0"
    host: str = "0.0.0.0"
    port: int = 6001
    debug: bool = False
    cors_origins: list[str] = []   # other sites that may call the API from a browser; the UI needs none

    # Crawler
    max_depth: int = 2
    max_pages: int = 50
    request_timeout: int = 15
    user_agent: str = "AASA-Scanner/0.1 (AI Agent Attack Surface Analyzer)"
    respect_robots_txt: bool = True
    concurrent_requests: int = 5

    # Agentic file targets
    agentic_files: list[str] = [
        "Claude.md", "CLAUDE.md", "claude.md",
        "Agents.md", "AGENTS.md", "agents.md",
        ".well-known/ai-plugin.json",
        ".well-known/agent.json",
        "llms.txt", "llms-full.txt",
        ".github/copilot-instructions.md",
        ".cursorrules", ".cursorignore",
        "CONTEXT.md", "AI.md",
        "system_prompt.txt", "system-prompt.md",
    ]

    # Well-known API documentation / spec endpoints (probed during website scan)
    api_discovery_paths: list[str] = [
        # OpenAPI / Swagger
        "openapi.json", "openapi.yaml", "openapi.yml",
        "swagger.json", "swagger.yaml", "swagger.yml",
        "api-docs", "api-docs.json",
        "docs", "docs/openapi.json",
        "redoc",
        "swagger-ui", "swagger-ui/index.html", "swagger-ui.html",
        "v1/openapi.json", "v2/openapi.json", "v3/openapi.json",
        "api/openapi.json", "api/swagger.json",
        "api/v1/openapi.json", "api/v1/swagger.json",
        "api/v2/openapi.json", "api/v2/swagger.json",
        ".well-known/openapi.yaml",
        ".well-known/openapi.json",
        # Root-level spec (some APIs serve spec at root or /spec)
        "spec", "spec.json", "spec.yaml",
        "api/spec", "api/spec.json",
        "v1/swagger.json", "v2/swagger.json",
        "v3/openapi.json",
        # FastAPI / Django REST / Rails
        "api/docs", "api/redoc",
        "api/v1/docs", "api/v2/docs",
        # GraphQL
        "graphql", "graphiql", "playground",
        "api/graphql", "v1/graphql",
        # Generic API paths
        "api", "api/", "api/v1", "api/v2", "api/v3",
        "api/v1/", "api/v2/", "api/v3/",
        # Health / status / metadata
        "api/health", "api/v1/health",
        "health", "healthz", "readyz",
        "status", "api/status",
        "_health", "_status",
        # Other specs
        "api/schema", "schema", "schema.json",
        "api-spec", "api-spec.json",
        "wadl", "api.wadl",
        # Admin / debug endpoints
        "admin", "admin/", "_admin",
        "debug", "debug/", "_debug",
        "metrics", "prometheus/metrics",
        "actuator", "actuator/health", "actuator/info", "actuator/env",
        # gRPC
        "grpc/reflection",
        # Websocket
        "ws", "websocket", "api/ws",
    ]

    # LLM Judge
    anthropic_api_key: Optional[str] = None
    llm_base_url: str = ""             # OpenAI-compatible server, e.g. http://spark:8000/v1; empty means Anthropic
    llm_api_key: str = ""              # for that server, if it needs one
    llm_thinking: Optional[bool] = None  # switch reasoning on or off where the model supports it
    llm_model: str = "claude-sonnet-4-5-20250929"
    llm_judge_enabled: bool = True
    llm_max_tokens: int = 4096
    llm_max_skills: int = 20   # per scan, most suspicious first
    llm_parallel: int = 4      # skills judged at the same time
    llm_skill_timeout: int = 600  # seconds per skill

    # PDF inspection
    pdf_time_budget: int = 60          # seconds per document; what is left is reported as not inspected
    pdf_memory_mb: int = 1536          # ceiling for the parser process (Linux)
    pdf_ocr_mode: str = "auto"         # auto: only where the text layer is missing or suspect | all | off
    pdf_ocr_max_pages: int = 20
    pdf_ocr_langs: str = "eng"         # tesseract codes, e.g. "eng+nld+fra"

    # Skill inspection
    skill_max_packages: int = 200          # per site index
    skill_time_budget: int = 45            # seconds per skill
    skill_max_download: int = 25_000_000   # bytes per file
    skill_verify_tls: bool = True
    max_upload: int = 50_000_000

    # Scoring
    severity_weights: dict = {
        "critical": 10,
        "high": 7,
        "medium": 4,
        "low": 1,
    }

    # Rule Learning
    rule_learning_enabled: bool = True
    rule_auto_promote_threshold: int = 0  # 0 = manual only, N = auto after N confirmations
    rule_min_confidence: float = 0.7
    rules_dir: str = "/app/results"  # Where learned_rules.json lives

    # Authentication
    auth_enabled: bool = True
    # Signs login tokens. Left empty or at a placeholder, a random key is generated
    # and kept in the results directory. AASA_JWT_SECRET is the name older docs used.
    secret_key: str = Field(default="", validation_alias=AliasChoices("AASA_SECRET_KEY", "AASA_JWT_SECRET"))
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 1440  # 24 hours

    # OAuth providers (set via env vars AASA_GITHUB_CLIENT_ID etc.)
    github_client_id: Optional[str] = None
    github_client_secret: Optional[str] = None
    google_client_id: Optional[str] = None
    google_client_secret: Optional[str] = None

    # SQLite user database path
    auth_db_path: str = "/app/results/users.db"

    # An empty variable means "not set", which is what docker compose passes on for unset ones.
    model_config = {"env_prefix": "AASA_", "env_file": ".env", "extra": "ignore", "env_ignore_empty": True}


settings = Settings()


def ensure_secret_key() -> str:
    """Never sign with an empty key or one that is printed in a public repository."""
    if settings.secret_key and not settings.secret_key.lower().startswith(("change-me", "changeme")):
        return settings.secret_key
    path = Path(settings.auth_db_path).parent / ".secret_key"
    log = logging.getLogger(__name__)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(secrets.token_hex(32))
        except FileExistsError:
            pass
        settings.secret_key = path.read_text().strip()
        log.warning("AASA_SECRET_KEY is not set, using the generated key in %s", path)
    except OSError as e:
        log.warning("AASA_SECRET_KEY is not set and no key can be stored (%s). Logins end at every restart.", e)
    if len(settings.secret_key) < 32 or settings.secret_key.lower().startswith("change"):
        settings.secret_key = secrets.token_hex(32)
    return settings.secret_key
