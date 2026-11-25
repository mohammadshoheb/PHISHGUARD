import os

from app.extensions import db
from app.models.intelligence import APIConfiguration, MITRETechnique, ScoringRule
from app.utils.crypto import encrypt_secret

MITRE_SEED_DATA = [
    {
        "technique_id": "T1566",
        "name": "Phishing",
        "tactic": "Initial Access",
        "description": "Adversaries may send phishing messages to gain access to victim systems or harvest credentials.",
        "url": "https://attack.mitre.org/techniques/T1566/",
        "is_subtechnique": False,
        "parent_id": None,
    },
    {
        "technique_id": "T1566.001",
        "name": "Spearphishing Attachment",
        "tactic": "Initial Access",
        "description": "Adversaries may send spearphishing emails with a malicious attachment to gain initial access.",
        "url": "https://attack.mitre.org/techniques/T1566/001/",
        "is_subtechnique": True,
        "parent_id": "T1566",
    },
    {
        "technique_id": "T1566.002",
        "name": "Spearphishing Link",
        "tactic": "Initial Access",
        "description": "Adversaries may send spearphishing emails with a malicious link to lure users to credential harvesting or exploit pages.",
        "url": "https://attack.mitre.org/techniques/T1566/002/",
        "is_subtechnique": True,
        "parent_id": "T1566",
    },
    {
        "technique_id": "T1566.003",
        "name": "Spearphishing via Service",
        "tactic": "Initial Access",
        "description": "Adversaries may send phishing messages via third-party services or compromised SaaS accounts.",
        "url": "https://attack.mitre.org/techniques/T1566/003/",
        "is_subtechnique": True,
        "parent_id": "T1566",
    },
    {
        "technique_id": "T1598",
        "name": "Phishing for Information",
        "tactic": "Reconnaissance",
        "description": "Adversaries may send phishing messages to elicit sensitive information or credentials.",
        "url": "https://attack.mitre.org/techniques/T1598/",
        "is_subtechnique": False,
        "parent_id": None,
    },
    {
        "technique_id": "T1598.003",
        "name": "Spearphishing Link (Information)",
        "tactic": "Reconnaissance",
        "description": "Adversaries may send spearphishing links to capture credentials or sensitive data.",
        "url": "https://attack.mitre.org/techniques/T1598/003/",
        "is_subtechnique": True,
        "parent_id": "T1598",
    },
    {
        "technique_id": "T1204.001",
        "name": "User Execution: Malicious Link",
        "tactic": "Execution",
        "description": "Adversaries may rely upon a user clicking a malicious link to gain execution or steal credentials.",
        "url": "https://attack.mitre.org/techniques/T1204/001/",
        "is_subtechnique": True,
        "parent_id": "T1204",
    },
    {
        "technique_id": "T1204.002",
        "name": "User Execution: Malicious File",
        "tactic": "Execution",
        "description": "Adversaries may rely upon a user opening a malicious file attachment to execute code.",
        "url": "https://attack.mitre.org/techniques/T1204/002/",
        "is_subtechnique": True,
        "parent_id": "T1204",
    },
    {
        "technique_id": "T1036.005",
        "name": "Masquerading: Match Legitimate Name or Location",
        "tactic": "Defense Evasion",
        "description": "Adversaries may impersonate trusted brands, display names, or domains to appear legitimate.",
        "url": "https://attack.mitre.org/techniques/T1036/005/",
        "is_subtechnique": True,
        "parent_id": "T1036",
    },
    {
        "technique_id": "T1036.007",
        "name": "Masquerading: Double File Extension",
        "tactic": "Defense Evasion",
        "description": "Adversaries may use double file extensions to disguise executable attachments as benign documents.",
        "url": "https://attack.mitre.org/techniques/T1036/007/",
        "is_subtechnique": True,
        "parent_id": "T1036",
    },
    {
        "technique_id": "T1059.001",
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "description": "Adversaries may abuse PowerShell commands or scripts delivered via attachments.",
        "url": "https://attack.mitre.org/techniques/T1059/001/",
        "is_subtechnique": True,
        "parent_id": "T1059",
    },
    {
        "technique_id": "T1059.005",
        "name": "Command and Scripting Interpreter: Visual Basic",
        "tactic": "Execution",
        "description": "Adversaries may abuse VBA macros or VBScript delivered in attachments.",
        "url": "https://attack.mitre.org/techniques/T1059/005/",
        "is_subtechnique": True,
        "parent_id": "T1059",
    },
    {
        "technique_id": "T1534",
        "name": "Internal Spearphishing",
        "tactic": "Lateral Movement",
        "description": "Adversaries may use compromised internal accounts or spoofed internal headers to phish internal users.",
        "url": "https://attack.mitre.org/techniques/T1534/",
        "is_subtechnique": False,
        "parent_id": None,
    },
]

DEFAULT_SCORING_RULES = [
    ("sender_display_spoofing", "Display Name Spoofing", "Sender & Headers", "Display name impersonates a brand or embeds a mismatched email address.", 18),
    ("reply_to_mismatch", "Reply-To / Return-Path Mismatch", "Sender & Headers", "Reply-To or Return-Path domain differs from the From sender domain.", 12),
    ("lookalike_sender_domain", "Lookalike Sender Domain", "Sender & Headers", "Sender domain closely resembles a known targeted brand domain.", 20),
    ("spf_fail", "SPF Verification Failure", "Authentication", "SPF authentication explicitly failed (FAIL or SOFTFAIL).", 15),
    ("dkim_fail", "DKIM Verification Failure", "Authentication", "DKIM signature verification explicitly failed.", 15),
    ("dmarc_fail", "DMARC Verification Failure", "Authentication", "DMARC policy evaluation explicitly failed.", 18),
    ("routing_anomaly", "Email Routing Anomaly", "Routing", "Suspicious relay, private-IP origin claim, or timestamp inversion in Received headers.", 10),
    ("suspicious_url", "Suspicious URL Characteristics", "URL Intelligence", "URL contains suspicious TLDs, obfuscation, shorteners, IP literal, or redirect parameters.", 15),
    ("credential_url_pattern", "Credential Harvesting URL Pattern", "URL Intelligence", "URL path/query exhibits credential collection indicators.", 18),
    ("lookalike_url_domain", "Lookalike / Punycode URL Domain", "URL Intelligence", "URL uses IDN/punycode or lookalike brand typosquatting.", 20),
    ("suspicious_attachment", "Suspicious Attachment File Type", "Attachments", "Attachment uses an executable, script, or macro-enabled file format.", 20),
    ("extension_mismatch", "Attachment Extension Mismatch / Double Extension", "Attachments", "Attachment magic bytes conflict with extension or uses double extension.", 25),
    ("yara_match", "YARA Rule Match", "Attachments", "Attachment matched one or more static YARA detection signatures.", 28),
    ("phishing_language", "Suspicious Phishing Lure Indicators", "Content", "Email subject/body exhibits urgent credential/financial social engineering lures.", 10),
    ("ti_malicious_indicator", "External Threat Intelligence Malicious Match", "Threat Intelligence", "Configured threat intelligence provider flagged an indicator as malicious.", 30),
    ("ti_suspicious_indicator", "External Threat Intelligence Suspicious Match", "Threat Intelligence", "Configured threat intelligence provider flagged an indicator as suspicious.", 15),
]

DEFAULT_API_PROVIDERS = [
    {
        "provider": "virustotal",
        "display_name": "VirusTotal v3",
        "base_url": "https://www.virustotal.com/api/v3",
        "rate_limit_per_minute": 4,
        "timeout_seconds": 10,
        "env_var": "VIRUSTOTAL_API_KEY",
    },
    {
        "provider": "urlhaus",
        "display_name": "Abuse.ch URLhaus",
        "base_url": "https://urlhaus-api.abuse.ch/v1",
        "rate_limit_per_minute": 30,
        "timeout_seconds": 10,
        "env_var": "URLHAUS_API_KEY",
    },
    {
        "provider": "abuseipdb",
        "display_name": "AbuseIPDB v2",
        "base_url": "https://api.abuseipdb.com/api/v2",
        "rate_limit_per_minute": 15,
        "timeout_seconds": 10,
        "env_var": "ABUSEIPDB_API_KEY",
    },
    {
        "provider": "google_safe_browsing",
        "display_name": "Google Safe Browsing v4",
        "base_url": "https://safebrowsing.googleapis.com/v4",
        "rate_limit_per_minute": 30,
        "timeout_seconds": 10,
        "env_var": "GOOGLE_SAFE_BROWSING_API_KEY",
    },
]


def seed_reference_data() -> None:
    """Idempotently populate MITRE ATT&CK catalog, default scoring rules, and TI provider slots."""
    for item in MITRE_SEED_DATA:
        existing = MITRETechnique.query.filter_by(technique_id=item["technique_id"]).first()
        if not existing:
            db.session.add(MITRETechnique(**item))

    for rule_key, name, category, desc, weight in DEFAULT_SCORING_RULES:
        existing = ScoringRule.query.filter_by(rule_key=rule_key).first()
        if not existing:
            db.session.add(
                ScoringRule(
                    rule_key=rule_key,
                    name=name,
                    category=category,
                    description=desc,
                    weight=weight,
                    is_enabled=True,
                )
            )

    for prov in DEFAULT_API_PROVIDERS:
        existing = APIConfiguration.query.filter_by(provider=prov["provider"]).first()
        if not existing:
            env_key = os.environ.get(prov["env_var"], "").strip()
            db.session.add(
                APIConfiguration(
                    provider=prov["provider"],
                    display_name=prov["display_name"],
                    base_url=prov["base_url"],
                    encrypted_api_key=encrypt_secret(env_key) if env_key else None,
                    is_enabled=bool(env_key),
                    rate_limit_per_minute=prov["rate_limit_per_minute"],
                    timeout_seconds=prov["timeout_seconds"],
                )
            )

    db.session.commit()
