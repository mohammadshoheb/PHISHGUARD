from typing import Any, Dict, List

from app.extensions import db
from app.models.intelligence import InvestigationMITRE, MITRETechnique


def map_mitre_techniques(
    investigation_id: int,
    parsed_email: Dict[str, Any],
    url_results: List[Dict[str, Any]],
    attachment_results: List[Dict[str, Any]],
    score_result: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """
    Map investigation evidence to official MITRE ATT&CK techniques.
    Techniques are NEVER assigned without concrete supporting evidence.
    """
    InvestigationMITRE.query.filter_by(investigation_id=investigation_id).delete()
    candidates: Dict[str, Dict[str, Any]] = {}

    def record(tech_id: str, confidence: str, summary: str, evidence_items: List[str]):
        if tech_id not in candidates:
            candidates[tech_id] = {
                "confidence": confidence,
                "summary": summary,
                "evidence": list(evidence_items),
            }
        else:
            candidates[tech_id]["evidence"].extend(evidence_items)

    threat_score = score_result.get("threat_score", 0)
    sender = parsed_email.get("sender_analysis", {})
    suspicious_urls = [u for u in url_results if u.get("risk_score", 0) >= 20 or u.get("has_credential_pattern") or u.get("lookalike_target")]
    suspicious_atts = [a for a in attachment_results if a.get("is_suspicious")]

    if suspicious_atts:
        att_names = [a["filename"] for a in suspicious_atts]
        record(
            "T1566.001",
            "High",
            f"Suspicious attachment(s) detected: {', '.join(att_names)}",
            att_names,
        )
        record(
            "T1566",
            "High",
            "Phishing delivery evidenced by suspicious attachment indicators.",
            att_names,
        )

        exec_atts = [a for a in suspicious_atts if a.get("has_embedded_executable") or a.get("yara_matches")]
        if exec_atts:
            record(
                "T1204.002",
                "High",
                "Attachment contains executable/macro or YARA-matched payload requiring user execution.",
                [a["filename"] for a in exec_atts],
            )

        double_ext = [a for a in suspicious_atts if a.get("double_extension") or a.get("extension_mismatch")]
        if double_ext:
            record(
                "T1036.007",
                "High",
                "Attachment employs double extension or extension/magic-byte masquerading.",
                [f"{a['filename']} ({a['detected_signature']})" for a in double_ext],
            )

        for a in suspicious_atts:
            for ym in a.get("yara_matches", []):
                rule = ym.get("rule", "")
                if "Macro" in rule:
                    record("T1059.005", "High", f"YARA matched macro/VBScript indicators ({rule}).", [a["filename"]])
                elif "Script_Dropper" in rule:
                    record("T1059.001", "Medium", f"YARA matched script/PowerShell dropper indicators ({rule}).", [a["filename"]])

    if suspicious_urls:
        urls_ev = [u["normalized_url"] for u in suspicious_urls[:5]]
        record(
            "T1566.002",
            "High" if any(u.get("has_credential_pattern") or u.get("lookalike_target") for u in suspicious_urls) else "Medium",
            f"Suspicious phishing link(s) identified in email body ({len(suspicious_urls)} link(s)).",
            urls_ev,
        )
        record(
            "T1566",
            "Medium",
            "Phishing delivery evidenced by suspicious URL indicators.",
            urls_ev,
        )
        record(
            "T1204.001",
            "Medium",
            "Email relies on user clicking a suspicious external link.",
            urls_ev,
        )
        if any(u.get("has_credential_pattern") for u in suspicious_urls):
            record(
                "T1598.003",
                "Medium",
                "URL exhibits credential harvesting / information elicitation patterns.",
                urls_ev,
            )

    if sender.get("display_spoofing") or sender.get("lookalike_domain"):
        ev = [f["detail"] for f in sender.get("findings", [])]
        record(
            "T1036.005",
            "High",
            "Sender impersonates trusted display name or lookalike brand domain.",
            ev or [str(sender.get("sender_raw"))],
        )

    if threat_score >= 40 and "T1566" not in candidates:
        record(
            "T1566",
            "Medium",
            f"Aggregate technical threat score ({threat_score}/100) indicates phishing activity.",
            [ind["name"] for ind in score_result.get("indicators", [])],
        )

    mapped_output: List[Dict[str, Any]] = []
    for tech_id, data in candidates.items():
        tech = MITRETechnique.query.filter_by(technique_id=tech_id).first()
        if not tech:
            continue
        mapping = InvestigationMITRE(
            investigation_id=investigation_id,
            technique_id_fk=tech.id,
            confidence=data["confidence"],
            evidence_summary=data["summary"],
            evidence_json=data["evidence"][:10],
        )
        db.session.add(mapping)
        mapped_output.append(
            {
                "technique_id": tech.technique_id,
                "name": tech.name,
                "tactic": tech.tactic,
                "url": tech.url,
                "confidence": data["confidence"],
                "evidence_summary": data["summary"],
                "evidence": data["evidence"][:10],
            }
        )

    db.session.flush()
    return mapped_output
