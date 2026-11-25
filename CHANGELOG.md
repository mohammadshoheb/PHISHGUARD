# Changelog

## [1.0.0] - 2026-11-25
### Added
- **Phase 1–12 Full End-to-End Platform Implementation**:
  - Flask Application Factory (`app/__init__.py`) with 9 modular Blueprints (`auth`, `dashboard`, `investigations`, `iocs`, `analyzers`, `threat_intel`, `mitre`, `reports`, `admin`).
  - Normalized 18-table SQLAlchemy ORM schema with Alembic migrations (`migrations/versions/01db06131afa_initial_phishguard_schema.py`).
  - Email ingestion engine supporting RFC 5322 `.eml` uploads (16 MB max) and raw source input with `chardet` encoding detection, SHA-256 deduplication, and malformed MIME detection.
  - Advanced header, sender, routing, and SPF/DKIM/DMARC/alignment analysis separating `MISSING` from `FAIL`/`SOFTFAIL`.
  - URL & Domain intelligence with normalization, punycode decoding, lookalike detection, credential pattern detection, and TOCTOU-free SSRF/DNS-rebinding-protected redirect inspection.
  - Non-executing attachment static analysis with magic-byte detection, double-extension/mismatch flags, zip-bomb/path-traversal-safe ZIP inspection, and `yara-python` scanning (`yara_rules/phishing_attachments.yar`).
  - Validated IOC extraction & interactive IOC Explorer (`ipv4`, `ipv6`, `domain`, `url`, `email`, `sha256`, `md5`, `sha1`, `hostname`).
  - Explainable, configurable Threat Scoring Engine (`ScoringRule` DB weights) & evidence-gated MITRE ATT&CK mapping (`13` seeded techniques).
  - External Threat Intelligence connectors (VirusTotal v3, Abuse.ch URLhaus, AbuseIPDB v2, Google Safe Browsing v4) with Fernet-encrypted API key storage, TTL caching, retries, and error handling.
  - Branded ReportLab PDF reports, JSON evidence exports, and CSV IOC exports with report download history.
  - First-admin bootstrap setup (`/auth/setup`), PBKDF2-SHA256 password hashing, 3-role RBAC, CSRF protection, rate limiting, `bleach` HTML sanitization, security headers, and full audit/login logging.
  - 24 automated `pytest` tests across 4 test suites and 9 email fixtures.
