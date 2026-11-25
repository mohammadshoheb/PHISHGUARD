from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.extensions import db
from app.models.email import Attachment, EmailArtifact, EmailHeader
from app.models.investigation import AnalysisResult, CaseNote, Investigation
from app.models.ioc import URLAnalysis
from app.services.attachment_service import analyze_attachment_bytes
from app.services.audit_service import log_audit_event
from app.services.email_service import parse_raw_email, store_raw_email_artifact
from app.services.ioc_service import extract_and_store_iocs
from app.services.mitre_service import map_mitre_techniques
from app.services.scoring_service import calculate_threat_score
from app.services.url_service import analyze_url, extract_urls_from_email


def generate_case_id() -> str:
    year = datetime.now(timezone.utc).year
    prefix = f"PG-{year}-"
    latest = (
        Investigation.query.filter(Investigation.case_id.like(f"{prefix}%"))
        .order_by(Investigation.id.desc())
        .first()
    )
    next_num = 1
    if latest:
        try:
            next_num = int(latest.case_id.rsplit("-", 1)[-1]) + 1
        except (ValueError, IndexError):
            next_num = Investigation.query.count() + 1
    return f"{prefix}{next_num:04d}"


def create_investigation_from_email(
    raw_bytes: bytes,
    source_type: str,
    created_by_id: int,
    title: Optional[str] = None,
    description: Optional[str] = None,
    original_filename: Optional[str] = None,
    assigned_to_id: Optional[int] = None,
) -> Investigation:
    """
    Execute the complete automated email forensic pipeline and persist all artifacts,
    headers, URL analyses, attachments, IOCs, explainable threat score, and MITRE mappings.
    """
    parsed = parse_raw_email(raw_bytes, original_filename=original_filename)
    sha256_hash = parsed["hashes"]["sha256"]

    # Duplicate detection
    existing_artifact = EmailArtifact.query.filter_by(sha256=sha256_hash).first()
    storage_path = store_raw_email_artifact(raw_bytes, sha256_hash)

    inv_title = (title or "").strip() or (parsed.get("subject") or "").strip() or "Untitled Email Investigation"
    inv = Investigation(
        case_id=generate_case_id(),
        title=inv_title[:200],
        description=(description or "").strip() or None,
        status=Investigation.STATUS_OPEN,
        verdict=None,
        assigned_to_id=assigned_to_id or created_by_id,
        created_by_id=created_by_id,
    )
    db.session.add(inv)
    db.session.flush()

    artifact = EmailArtifact(
        investigation_id=inv.id,
        source_type=source_type,
        original_filename=original_filename,
        storage_path=storage_path,
        sha256=sha256_hash,
        md5=parsed["hashes"]["md5"],
        sha1=parsed["hashes"]["sha1"],
        size_bytes=parsed["size_bytes"],
        subject=parsed.get("subject"),
        sender_raw=parsed.get("sender_raw"),
        sender_email=parsed.get("sender_email"),
        sender_display_name=parsed.get("sender_display_name"),
        sender_domain=parsed.get("sender_domain"),
        reply_to=parsed.get("reply_to"),
        return_path=parsed.get("return_path"),
        to_addresses_json=parsed.get("to_addresses", []),
        cc_addresses_json=parsed.get("cc_addresses", []),
        bcc_addresses_json=parsed.get("bcc_addresses", []),
        message_id=parsed.get("message_id"),
        email_date=parsed.get("email_date"),
        mime_version=parsed.get("mime_version"),
        content_type=parsed.get("content_type"),
        content_transfer_encoding=parsed.get("content_transfer_encoding"),
        charset=parsed.get("charset"),
        body_text=parsed.get("body_text"),
        body_html_sanitized=parsed.get("body_html_sanitized"),
        is_multipart=parsed.get("is_multipart", False),
        is_malformed=parsed.get("is_malformed", False),
        malformed_reasons_json=parsed.get("malformed_reasons", []),
        is_duplicate_of_id=existing_artifact.id if existing_artifact else None,
    )
    db.session.add(artifact)
    db.session.flush()

    for idx, (h_name, h_val) in enumerate(parsed.get("headers", [])):
        db.session.add(
            EmailHeader(
                email_artifact_id=artifact.id,
                header_name=h_name[:128],
                header_value=h_val,
                position=idx,
            )
        )

    # URL & Domain Intelligence (static analysis on ingest; no blind auto-browsing)
    extracted_urls = extract_urls_from_email(
        parsed.get("body_text", ""),
        parsed.get("body_html_raw", ""),
    )
    url_results: List[Dict[str, Any]] = []
    for u in extracted_urls:
        u_res = analyze_url(u, inspect_redirects=False)
        url_results.append(u_res)
        db.session.add(
            URLAnalysis(
                investigation_id=inv.id,
                original_url=u_res["original_url"],
                normalized_url=u_res["normalized_url"][:1024],
                scheme=u_res["scheme"],
                domain=u_res["domain"],
                subdomain=u_res["subdomain"],
                path=u_res["path"],
                is_ip_url=u_res["is_ip_url"],
                is_shortener=u_res["is_shortener"],
                is_punycode=u_res["is_punycode"],
                punycode_decoded=u_res["punycode_decoded"],
                lookalike_target=u_res["lookalike_target"],
                lookalike_similarity=u_res["lookalike_similarity"],
                has_suspicious_params=u_res["has_suspicious_params"],
                has_credential_pattern=u_res["has_credential_pattern"],
                redirect_chain_json=u_res["redirect_chain"],
                final_url=u_res["final_url"],
                redirect_error=u_res["redirect_error"],
                risk_flags_json=u_res["risk_flags"],
                risk_score=u_res["risk_score"],
            )
        )

    # Attachment Static Analysis
    attachment_results: List[Dict[str, Any]] = []
    for raw_att in parsed.get("attachments_raw", []):
        att_res = analyze_attachment_bytes(
            filename=raw_att["filename"],
            data=raw_att["data"],
            declared_mime_type=raw_att.get("declared_mime_type"),
            persist=True,
        )
        attachment_results.append(att_res)
        db.session.add(
            Attachment(
                investigation_id=inv.id,
                email_artifact_id=artifact.id,
                filename=att_res["filename"][:255],
                sanitized_filename=att_res["sanitized_filename"][:255],
                size_bytes=att_res["size_bytes"],
                declared_mime_type=att_res["declared_mime_type"],
                detected_mime_type=att_res["detected_mime_type"],
                extension=att_res["extension"],
                detected_signature=att_res["detected_signature"],
                extension_mismatch=att_res["extension_mismatch"],
                double_extension=att_res["double_extension"],
                is_archive=att_res["is_archive"],
                has_embedded_executable=att_res["has_embedded_executable"],
                is_suspicious=att_res["is_suspicious"],
                sha256=att_res["sha256"],
                md5=att_res["md5"],
                sha1=att_res["sha1"],
                storage_path=att_res["storage_path"],
                yara_matches_json=att_res["yara_matches"],
                archive_contents_json=att_res["archive_contents"],
                analysis_summary_json=att_res["analysis_summary"],
                analysis_status=att_res["analysis_status"],
            )
        )

    # IOC Extraction & Linking
    iocs = extract_and_store_iocs(inv.id, parsed, url_results, attachment_results)

    # Threat Scoring Engine
    score_result = calculate_threat_score(parsed, url_results, attachment_results, ti_results=[])
    inv.threat_score = score_result["threat_score"]
    inv.severity = score_result["severity"]
    inv.confidence = score_result["confidence"]

    # MITRE ATT&CK Evidence-Based Mapping
    mitre_mapped = map_mitre_techniques(inv.id, parsed, url_results, attachment_results, score_result)

    # Persist Structured AnalysisResult rows
    modules = {
        "sender_analysis": {
            "summary": f"{len(parsed['sender_analysis']['findings'])} sender finding(s) detected.",
            "score_contribution": sum(
                i["weight"] for i in score_result["indicators"] if i["category"] == "Sender & Headers"
            ),
            "details": parsed["sender_analysis"],
        },
        "authentication_analysis": {
            "summary": f"SPF={parsed['auth_analysis']['spf']}, DKIM={parsed['auth_analysis']['dkim']}, DMARC={parsed['auth_analysis']['dmarc']}",
            "score_contribution": sum(
                i["weight"] for i in score_result["indicators"] if i["category"] == "Authentication"
            ),
            "details": parsed["auth_analysis"],
        },
        "routing_analysis": {
            "summary": f"{parsed['routing_analysis']['hop_count']} routing hop(s) reconstructed.",
            "score_contribution": sum(
                i["weight"] for i in score_result["indicators"] if i["category"] == "Routing"
            ),
            "details": parsed["routing_analysis"],
        },
        "threat_scoring": {
            "summary": f"Threat Score: {score_result['threat_score']}/100 ({score_result['severity']})",
            "score_contribution": score_result["threat_score"],
            "details": score_result,
        },
    }
    for mod_name, mod_data in modules.items():
        db.session.add(
            AnalysisResult(
                investigation_id=inv.id,
                module_name=mod_name,
                status="completed",
                summary=mod_data["summary"],
                score_contribution=mod_data["score_contribution"],
                details_json=mod_data["details"],
            )
        )

    dup_msg = (
        f" (Duplicate of email artifact #{existing_artifact.id})" if existing_artifact else ""
    )
    db.session.add(
        CaseNote(
            investigation_id=inv.id,
            author_id=created_by_id,
            note_type="system_event",
            content=(
                f"Automated ingestion completed{dup_msg}. Score: {inv.threat_score}/100 ({inv.severity}). "
                f"Extracted {len(url_results)} URL(s), {len(attachment_results)} attachment(s), "
                f"{len(iocs)} IOC(s), {len(mitre_mapped)} MITRE technique(s)."
            ),
        )
    )

    log_audit_event(
        action="investigation_created",
        resource_type="investigation",
        resource_id=inv.case_id,
        details={
            "source_type": source_type,
            "threat_score": inv.threat_score,
            "severity": inv.severity,
            "iocs_count": len(iocs),
        },
        user_id=created_by_id,
        investigation_id=inv.id,
        commit=False,
    )

    db.session.commit()
    return inv


def recalculate_investigation_score(inv: Investigation) -> Dict[str, Any]:
    """Re-evaluate threat score incorporating any new ThreatIntelligenceResult rows."""
    artifact = inv.email_artifacts.first()
    if not artifact:
        return {"threat_score": inv.threat_score, "severity": inv.severity}

    sender_res = AnalysisResult.query.filter_by(investigation_id=inv.id, module_name="sender_analysis").first()
    auth_res = AnalysisResult.query.filter_by(investigation_id=inv.id, module_name="authentication_analysis").first()
    routing_res = AnalysisResult.query.filter_by(investigation_id=inv.id, module_name="routing_analysis").first()

    parsed_sim = {
        "subject": artifact.subject,
        "body_text": artifact.body_text,
        "body_html_sanitized": artifact.body_html_sanitized,
        "reply_to": artifact.reply_to,
        "return_path": artifact.return_path,
        "headers": [(h.header_name, h.header_value) for h in artifact.headers],
        "sender_analysis": sender_res.details_json if sender_res else {},
        "auth_analysis": auth_res.details_json if auth_res else {},
        "routing_analysis": routing_res.details_json if routing_res else {},
    }

    url_list = [
        {
            "normalized_url": u.normalized_url,
            "domain": u.domain,
            "risk_score": u.risk_score,
            "has_credential_pattern": u.has_credential_pattern,
            "lookalike_target": u.lookalike_target,
            "is_punycode": u.is_punycode,
        }
        for u in inv.url_analyses.all()
    ]
    att_list = [
        {
            "filename": a.filename,
            "is_suspicious": a.is_suspicious,
            "extension_mismatch": a.extension_mismatch,
            "double_extension": a.double_extension,
            "detected_signature": a.detected_signature,
            "yara_matches": a.yara_matches_json or [],
            "has_embedded_executable": a.has_embedded_executable,
        }
        for a in inv.attachments.all()
    ]
    ti_list = [
        {
            "provider": t.provider,
            "indicator_value": t.indicator_value,
            "verdict": t.verdict,
            "status": t.status,
        }
        for t in inv.ti_results.filter_by(status="success").all()
    ]

    score_result = calculate_threat_score(parsed_sim, url_list, att_list, ti_results=ti_list)
    inv.threat_score = score_result["threat_score"]
    inv.severity = score_result["severity"]
    inv.confidence = score_result["confidence"]

    scoring_row = AnalysisResult.query.filter_by(investigation_id=inv.id, module_name="threat_scoring").first()
    if scoring_row:
        scoring_row.summary = f"Threat Score: {score_result['threat_score']}/100 ({score_result['severity']})"
        scoring_row.score_contribution = score_result["threat_score"]
        scoring_row.details_json = score_result

    map_mitre_techniques(inv.id, parsed_sim, url_list, att_list, score_result)
    db.session.commit()
    return score_result
