# PHISHGUARD
**Advanced SOC-Level Phishing Email Analysis & Threat Intelligence Platform**

PHISHGUARD is a full-stack cybersecurity web application built with Flask, SQLAlchemy, YARA, ReportLab, and Chart.js for SOC analysts to investigate suspicious emails, analyze RFC 5322 headers and SPF/DKIM/DMARC alignment, inspect URLs and attachments safely, extract and explore IOCs, calculate explainable threat scores, map evidence to MITRE ATT&CK, correlate external threat intelligence, and generate PDF/JSON/CSV investigation reports.

---

## Key Capabilities
1. **SOC Dashboard**: Live database-driven KPIs, Chart.js severity/trend/IOC distributions, top domains/IPs, recent cases, and security events with date-range & severity filters.
2. **Email Ingestion Engine**: `.eml` file upload (16 MB max) or raw RFC 5322 paste, `chardet` encoding detection, SHA-256 deduplication, malformed email detection, and content-addressed artifact preservation.
3. **Header, Routing & Auth Analysis**: Display-name spoofing, `Reply-To`/`Return-Path` mismatch, lookalike domain detection, chronological `Received` hop reconstruction, and accurate SPF/DKIM/DMARC evaluation (`MISSING` is never treated as `FAIL`).
4. **URL & Domain Intelligence**: Punycode/IDN decoding, URL shorteners, IP-based URLs, lookalike/homoglyph detection, credential patterns, and SSRF + DNS-rebinding-protected redirect inspection.
5. **Attachment Static Analysis**: Magic-byte signature inspection, extension mismatch & double-extension detection, safe ZIP inspection (traversal & zip-bomb guards), and `yara-python` scanning.
6. **IOC Explorer**: Automatic extraction, validation, and normalization of IPv4, IPv6, domains, URLs, emails, SHA-256, MD5, SHA-1, and hostnames across investigations.
7. **Explainable Threat Scoring & MITRE ATT&CK**: Configurable weighted scoring rules (`Settings`) and evidence-gated MITRE ATT&CK mapping.
8. **Threat Intelligence Integrations**: VirusTotal v3, Abuse.ch URLhaus, AbuseIPDB v2, and Google Safe Browsing v4 with Fernet-encrypted key storage, caching, retries, and connectivity testing.
9. **Reporting & Governance**: ReportLab PDF reports, JSON evidence exports, CSV IOC exports, 3-role RBAC, first-admin setup wizard, and full audit/login logging.

---

## Installation & Setup

```powershell
# 1. Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Configure environment variables (optional for development; recommended for production)
copy .env.example .env

# 4. Initialize database schema and seed MITRE/scoring/TI catalog
$env:FLASK_APP = "run.py"
flask db upgrade
flask seed
```

## Running the Application

```powershell
.\.venv\Scripts\python.exe run.py
```
Open `http://127.0.0.1:5000` in your browser. On first launch, you will be redirected to `/auth/setup` to create the initial **Administrator** account securely.

## Environment Variables
See `.env.example`:
- `SECRET_KEY` — Flask session signing secret
- `DATABASE_URL` — SQLAlchemy URI (defaults to `sqlite:///instance/phishguard.db`; PostgreSQL supported)
- `PHISHGUARD_MASTER_KEY` — Fernet key for encrypting TI API keys (auto-generated into `instance/.master.key` if unset)
- `MAX_CONTENT_LENGTH` — Max upload bytes (default `16777216` / 16 MB)
- `SESSION_COOKIE_SECURE` — Set `true` behind HTTPS in production
- `VIRUSTOTAL_API_KEY`, `URLHAUS_API_KEY`, `ABUSEIPDB_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY` — Optional TI credentials (can also be configured in **API Configuration** UI)

## Running Automated Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
