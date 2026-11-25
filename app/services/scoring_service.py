import re
from typing import Any, Dict, List, Optional

from flask import current_app

from app.models.intelligence import ScoringRule

PHISHING_LURE_PATTERNS = [
    r"\burgent\b",
    r"\bimmediate action\b",
    r"\bsuspended\b",
    r"\bverify your account\b",
    r"\bpassword expir(?:e|ing)\b",
    r"\bunauthorized login\b",
    r"\bwire transfer\b",
    r"\boverdue invoice\b",
    r"\bconfirm your identity\b",
    r"\baccount will be locked\b",
]


def classify_severity(score: int) -> str:
    thresholds = (
        current_app.config.get("SEVERITY_THRESHOLDS")
        if current_app
        else {
            "Informational": (0, 19),
            "Low": (20, 39),
            "Medium": (40, 59),
            "High": (60, 79),
            "Critical": (80, 100),
        }
    )
    for label, (low, high) in thresholds.items():
        if low <= score <= high:
            return label
    return "Critical" if score >= 80 else "Informational"


def _get_rule_weights() -> Dict[str, Dict[str, Any]]:
    rules = ScoringRule.query.all()
    return {
        r.rule_key: {"weight": r.weight, "enabled": r.is_enabled, "name": r.name, "category": r.category}
        for r in rules
    }


def calculate_threat_score(
    parsed_email: Dict[str, Any],
    url_results: List[Dict[str, Any]],
    attachment_results: List[Dict[str, Any]],
    ti_results: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Calculate an explainable, weighted threat score (0-100) from verified evidence only.
    Missing authentication or missing TI data never inflates the threat score.
    """
    rules = _get_rule_weights()
    indicators: List[Dict[str, Any]] = []
    ti_results = ti_results or []

    def add_indicator(rule_key: str, evidence: str, reasoning: str, default_weight: int = 10):
        rule = rules.get(rule_key, {"weight": default_weight, "enabled": True, "name": rule_key, "category": "General"})
        if not rule["enabled"]:
            return
        indicators.append(
            {
                "rule_key": rule_key,
                "name": rule["name"],
                "category": rule["category"],
                "weight": rule["weight"],
                "evidence": evidence,
                "reasoning": reasoning,
            }
        )

    sender = parsed_email.get("sender_analysis", {})
    auth = parsed_email.get("auth_analysis", {})
    routing = parsed_email.get("routing_analysis", {})

    if sender.get("display_spoofing"):
        reasons = [f["detail"] for f in sender.get("findings", []) if "spoofing" in f["type"] or "impersonation" in f["type"]]
        add_indicator(
            "sender_display_spoofing",
            "; ".join(reasons) or str(sender.get("sender_raw")),
            "Display name attempts to impersonate a brand or embeds a conflicting email address.",
            18,
        )

    if sender.get("reply_to_mismatch") or sender.get("return_path_mismatch"):
        add_indicator(
            "reply_to_mismatch",
            f"From={sender.get('sender_domain')}, Reply-To={parsed_email.get('reply_to')}, Return-Path={parsed_email.get('return_path')}",
            "Reply-To or Return-Path domain diverges from the From sender domain.",
            12,
        )

    if sender.get("lookalike_domain"):
        la = sender["lookalike_domain"]
        add_indicator(
            "lookalike_sender_domain",
            f"{sender.get('sender_domain')} vs {la.get('official_domain')} (similarity {la.get('similarity')})",
            la.get("reason", "Sender domain closely resembles a protected domain."),
            20,
        )

    # Authentication — strictly check explicit FAIL / SOFTFAIL; never penalize MISSING
    if auth.get("spf") in ("FAIL", "SOFTFAIL"):
        add_indicator(
            "spf_fail",
            f"SPF={auth.get('spf')}",
            "SPF explicitly failed or soft-failed, indicating unauthorized sending infrastructure.",
            15,
        )
    if auth.get("dkim") == "FAIL":
        add_indicator(
            "dkim_fail",
            "DKIM=FAIL",
            "DKIM cryptographic signature verification failed.",
            15,
        )
    if auth.get("dmarc") == "FAIL":
        add_indicator(
            "dmarc_fail",
            "DMARC=FAIL",
            "DMARC alignment and policy evaluation failed.",
            18,
        )

    # Routing anomalies (only if Received headers exist and show real anomalies)
    anomalies = [a for a in routing.get("anomalies", []) if "No Received routing headers" not in a]
    if anomalies:
        add_indicator(
            "routing_anomaly",
            "; ".join(anomalies[:3]),
            "Routing chain exhibits timestamp inversions or suspicious private origin claims.",
            10,
        )

    # URL Intelligence
    suspicious_urls = [u for u in url_results if u.get("risk_score", 0) >= 20]
    if suspicious_urls:
        add_indicator(
            "suspicious_url",
            ", ".join(u["normalized_url"] for u in suspicious_urls[:3]),
            "Extracted URL(s) exhibit high-risk attributes (IP literal, shortener, suspicious TLD, or redirect parameters).",
            15,
        )

    cred_urls = [u for u in url_results if u.get("has_credential_pattern")]
    if cred_urls:
        add_indicator(
            "credential_url_pattern",
            ", ".join(u["normalized_url"] for u in cred_urls[:3]),
            "URL path/query contains credential-harvesting keywords.",
            18,
        )

    lookalike_urls = [u for u in url_results if u.get("lookalike_target") or u.get("is_punycode")]
    if lookalike_urls:
        add_indicator(
            "lookalike_url_domain",
            ", ".join(u["domain"] for u in lookalike_urls[:3]),
            "URL domain uses Punycode IDN or brand lookalike typosquatting.",
            20,
        )

    # Attachments
    susp_atts = [a for a in attachment_results if a.get("is_suspicious")]
    if susp_atts:
        add_indicator(
            "suspicious_attachment",
            ", ".join(a["filename"] for a in susp_atts[:3]),
            "Email includes high-risk or suspicious attachment type.",
            20,
        )

    mismatch_atts = [a for a in attachment_results if a.get("extension_mismatch") or a.get("double_extension")]
    if mismatch_atts:
        add_indicator(
            "extension_mismatch",
            ", ".join(f"{a['filename']} ({a['detected_signature']})" for a in mismatch_atts[:3]),
            "Attachment uses double extension or its magic-byte signature conflicts with its filename extension.",
            25,
        )

    yara_atts = [a for a in attachment_results if a.get("yara_matches")]
    if yara_atts:
        matched_rules = sorted({m["rule"] for a in yara_atts for m in a.get("yara_matches", [])})
        add_indicator(
            "yara_match",
            ", ".join(matched_rules),
            "Static YARA analysis matched malicious or phishing signatures inside attachment(s).",
            28,
        )

    # Content social engineering lure check
    combined_text = f"{parsed_email.get('subject', '')}\n{parsed_email.get('body_text', '')}".lower()
    lure_hits = [pat.strip(r"\b") for pat in PHISHING_LURE_PATTERNS if re.search(pat, combined_text)]
    if len(lure_hits) >= 2:
        add_indicator(
            "phishing_language",
            f"Matched {len(lure_hits)} urgency/credential lure patterns",
            "Subject/body language exhibits social-engineering urgency or account-suspension pressure.",
            10,
        )

    # External Threat Intelligence
    malicious_ti = [t for t in ti_results if t.get("verdict") == "malicious"]
    suspicious_ti = [t for t in ti_results if t.get("verdict") == "suspicious"]
    if malicious_ti:
        add_indicator(
            "ti_malicious_indicator",
            ", ".join(f"{t['provider']}:{t['indicator_value']}" for t in malicious_ti[:3]),
            "External threat intelligence provider classified extracted indicator(s) as malicious.",
            30,
        )
    elif suspicious_ti:
        add_indicator(
            "ti_suspicious_indicator",
            ", ".join(f"{t['provider']}:{t['indicator_value']}" for t in suspicious_ti[:3]),
            "External threat intelligence provider classified extracted indicator(s) as suspicious.",
            15,
        )

    raw_sum = sum(ind["weight"] for ind in indicators)
    final_score = min(100, raw_sum)
    severity = classify_severity(final_score)

    # Confidence calculation based on available telemetry (not missing data penalty)
    telemetry_signals = 0
    if parsed_email.get("headers"):
        telemetry_signals += 1
    if auth.get("spf") != "MISSING" or auth.get("dkim") != "MISSING" or auth.get("dmarc") != "MISSING":
        telemetry_signals += 1
    if routing.get("hop_count", 0) > 0:
        telemetry_signals += 1
    if parsed_email.get("body_text") or parsed_email.get("body_html_sanitized"):
        telemetry_signals += 1
    if ti_results:
        telemetry_signals += 1

    confidence = round(min(0.98, 0.40 + (telemetry_signals * 0.11) + (0.05 if indicators else 0.0)), 2)

    return {
        "threat_score": final_score,
        "raw_weight_sum": raw_sum,
        "severity": severity,
        "confidence": confidence,
        "indicators": indicators,
        "missing_auth_note": (
            "Some authentication headers (SPF/DKIM/DMARC) were MISSING and did not contribute to risk score."
            if "MISSING" in (auth.get("spf"), auth.get("dkim"), auth.get("dmarc"))
            else None
        ),
    }
