import os
from datetime import timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


class Config:
    """Base configuration for PHISHGUARD."""

    SECRET_KEY = os.environ.get("SECRET_KEY") or "dev-phishguard-secret-change-in-production"
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", f"sqlite:///{(BASE_DIR / 'instance' / 'phishguard.db').as_posix()}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
    }

    # Upload & Storage limits (16 MB max upload)
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_CONTENT_LENGTH", 16 * 1024 * 1024))
    INSTANCE_DIR = BASE_DIR / "instance"
    ARTIFACTS_DIR = INSTANCE_DIR / "artifacts"
    ATTACHMENTS_DIR = INSTANCE_DIR / "attachments"
    REPORTS_DIR = INSTANCE_DIR / "reports"
    YARA_RULES_DIR = BASE_DIR / "yara_rules"
    MASTER_KEY_PATH = INSTANCE_DIR / ".master.key"

    # Security & Sessions
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)

    # Rate Limiting
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED = True

    # Threat Intelligence Defaults
    TI_CACHE_TTL_SECONDS = int(os.environ.get("TI_CACHE_TTL_SECONDS", 3600))
    TI_REQUEST_TIMEOUT = int(os.environ.get("TI_REQUEST_TIMEOUT", 10))
    URL_INSPECT_TIMEOUT = int(os.environ.get("URL_INSPECT_TIMEOUT", 6))
    URL_INSPECT_MAX_REDIRECTS = int(os.environ.get("URL_INSPECT_MAX_REDIRECTS", 5))

    # Threat Score Thresholds (Initial Configurable Thresholds)
    SEVERITY_THRESHOLDS = {
        "Informational": (0, 19),
        "Low": (20, 39),
        "Medium": (40, 59),
        "High": (60, 79),
        "Critical": (80, 100),
    }


class DevelopmentConfig(Config):
    DEBUG = True


class TestingConfig(Config):
    TESTING = True
    WTF_CSRF_ENABLED = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    RATELIMIT_ENABLED = False
    SERVER_NAME = "localhost"


class ProductionConfig(Config):
    DEBUG = False
    SESSION_COOKIE_SECURE = True


CONFIG_MAP = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}
