# PHISHGUARD Project Rules

1. **Documentation First**: Always read `PROJECT_STATUS.md`, `DEVELOPMENT_PLAN.md`, `CHANGELOG.md`, and `docs/ARCHITECTURE.md` before making changes, and update them after each phase.
2. **Architecture**: Use the Flask Application Factory pattern (`app/__init__.py`) with modular Blueprints under `app/blueprints/`, business logic in `app/services/`, ORM models in `app/models/`, and security utilities in `app/utils/`.
3. **Database Integrity**: Use SQLAlchemy ORM with explicit foreign keys, indexes, unique constraints, timestamps, and Flask-Migrate/Alembic migrations. Never delete existing investigations or records during upgrades.
4. **No Fabricated Data**: All dashboard metrics, threat scores, MITRE mappings, IOCs, and threat intelligence outputs must derive from real parsed artifacts, real database records, or real configured API responses. Never fabricate analytics or threat intelligence.
5. **Untrusted Input & Security**:
   - Treat all uploaded `.eml` files, raw email text, URLs, and attachments as untrusted.
   - Enforce CSRF protection, RBAC, password hashing, rate limiting, HTML sanitization (`bleach`), SSRF/DNS-rebinding protection, path traversal checks, and 16 MB max upload size.
   - Never execute uploaded attachments or automatically browse suspicious URLs in a normal browser.
   - Never store API keys in plaintext in the database or expose secrets to frontend JS or logs.
6. **Testing**: Maintain automated `pytest` coverage across all modules using clearly labeled fixtures and mocks for external APIs.
