# PHISHGUARD — System Architecture

## 1. Layered Application Structure
```
PHISHGUARD-2/
├── app/
│   ├── __init__.py              # Flask Application Factory, security headers, error handlers, setup gate
│   ├── extensions.py            # SQLAlchemy, Migrate, LoginManager, CSRFProtect, Limiter
│   ├── models/                  # 18 normalized ORM tables (users, investigations, emails, iocs, TI, MITRE, reports, audit)
│   ├── blueprints/              # 9 modular route Blueprints (auth, dashboard, investigations, iocs, analyzers, threat_intel, mitre, reports, admin)
│   ├── services/                # Pure business & forensic logic (email, url, attachment, ioc, scoring, mitre, threat_intel, report, dashboard, audit, seed)
│   ├── utils/                   # Security primitives (Fernet crypto, bleach HTML sanitizer, SSRF/DNS-rebinding guard, path traversal guard, RBAC)
│   ├── static/                  # Dark SOC CSS, JS, and self-hosted Chart.js 4.4.4
│   └── templates/               # Jinja2 templates for all 12 sidebar modules + auth/setup/errors
├── migrations/                  # Flask-Migrate / Alembic schema migrations
├── yara_rules/                  # Static YARA signatures for attachments
├── tests/                       # 24 automated pytest cases + 9 email fixtures
├── config.py                    # Environment-based configuration (dev, testing, production)
└── run.py                       # Application entrypoint & CLI seed command
```

## 2. Database Schema (18 Tables)
- `users`, `login_history`, `audit_logs`
- `investigations`, `case_notes`, `analysis_results`, `reports`
- `email_artifacts`, `email_headers`, `attachments`
- `iocs`, `investigation_iocs`, `url_analyses`
- `mitre_techniques`, `investigation_mitre`
- `threat_intelligence_results`, `api_configurations`, `scoring_rules`

## 3. Security Architecture & Controls
1. **Authentication & RBAC**: No default hardcoded admin credentials. First user must be created via `/auth/setup`. Passwords hashed with `pbkdf2:sha256:600000`. Roles: `Administrator`, `SOC Analyst`, `Read-only Analyst`.
2. **CSRF & Rate Limiting**: `Flask-WTF` enforces CSRF tokens on all state-changing requests; `Flask-Limiter` protects auth, uploads, and TI queries.
3. **Untrusted Input Isolation**: Raw `.eml` files and attachments are content-addressed via SHA-256 inside `instance/` (outside static webroot), never executed, and bounded to 16 MB. HTML bodies are stripped of active tags/scripts via `bleach`.
4. **SSRF & DNS Rebinding Protection**: `resolve_and_validate_url` blocks non-HTTP(S) schemes and private/loopback/link-local/reserved IPs; `_dns_rebinding_guard` re-validates resolved IPs at TCP connect time inside `urllib3`.
5. **Secret Management**: TI API keys are encrypted with Fernet using `PHISHGUARD_MASTER_KEY` or `instance/.master.key` outside the database and scrubbed from audit logs and frontend HTML/JS.
