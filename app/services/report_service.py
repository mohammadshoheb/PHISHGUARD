import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from flask import current_app
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.extensions import db
from app.models.investigation import AnalysisResult, Investigation, Report
from app.utils.security import compute_hashes, safe_join_within


def _build_recommended_actions(inv: Investigation, auth_details: Dict[str, Any], att_list: list, url_list: list) -> List[str]:
    actions = []
    if inv.threat_score >= 60 or inv.verdict == "Malicious":
        actions.append("Quarantine all copies of this message across mail gateways using Message-ID and artifact SHA-256.")
    if auth_details.get("spf") in ("FAIL", "SOFTFAIL") or auth_details.get("dmarc") == "FAIL":
        actions.append("Review gateway DMARC/SPF enforcement rules to reject or quarantine unauthenticated impersonation attempts.")
    if url_list:
        actions.append("Block malicious/suspicious extracted domains and URLs at the secure web gateway and DNS sinkhole.")
    if att_list:
        actions.append("Block extracted attachment SHA-256 hashes in EDR/AV policies and inspect endpoints where the file may have been opened.")
    actions.append("Reset credentials and revoke active sessions if any recipient interacted with links or attachments.")
    return actions


def build_investigation_export_payload(inv: Investigation) -> Dict[str, Any]:
    artifact = inv.email_artifacts.first()
    analyses = {ar.module_name: ar.details_json for ar in inv.analysis_results.all()}
    sender_details = analyses.get("sender_analysis", {})
    auth_details = analyses.get("authentication_analysis", {})
    routing_details = analyses.get("routing_analysis", {})
    scoring_details = analyses.get("threat_scoring", {})
    urls = inv.url_analyses.all()
    attachments = inv.attachments.all()
    iocs = [
        {
            "type": link.ioc.ioc_type,
            "value": link.ioc.normalized_value,
            "reputation": link.ioc.reputation,
            "source": link.source,
            "context": link.context,
        }
        for link in inv.ioc_links.all()
    ]
    mitre = [
        {
            "technique_id": m.technique.technique_id,
            "name": m.technique.name,
            "tactic": m.technique.tactic,
            "confidence": m.confidence,
            "evidence_summary": m.evidence_summary,
            "evidence": m.evidence_json,
        }
        for m in inv.mitre_mappings.all()
    ]
    ti_results = [
        {
            "provider": t.provider,
            "indicator_type": t.indicator_type,
            "indicator_value": t.indicator_value,
            "verdict": t.verdict,
            "malicious_count": t.malicious_count,
            "total_engines": t.total_engines,
            "status": t.status,
            "is_cached": t.is_cached,
            "queried_at": t.queried_at.isoformat() if t.queried_at else None,
        }
        for t in inv.ti_results.all()
    ]
    notes = [
        {
            "author": n.author.username if n.author else "system",
            "note_type": n.note_type,
            "content": n.content,
            "created_at": n.created_at.isoformat() if n.created_at else None,
        }
        for n in inv.case_notes
    ]

    return {
        "platform": "PHISHGUARD SOC Investigation Platform",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "investigation": {
            "case_id": inv.case_id,
            "title": inv.title,
            "status": inv.status,
            "verdict": inv.verdict or "Not Set",
            "threat_score": inv.threat_score,
            "severity": inv.severity,
            "confidence": inv.confidence,
            "assigned_to": inv.assigned_to.username if inv.assigned_to else None,
            "created_at": inv.created_at.isoformat() if inv.created_at else None,
        },
        "email_metadata": {
            "subject": artifact.subject if artifact else None,
            "from": artifact.sender_raw if artifact else None,
            "reply_to": artifact.reply_to if artifact else None,
            "return_path": artifact.return_path if artifact else None,
            "to": artifact.to_addresses_json if artifact else [],
            "cc": artifact.cc_addresses_json if artifact else [],
            "message_id": artifact.message_id if artifact else None,
            "date": artifact.email_date if artifact else None,
            "sha256": artifact.sha256 if artifact else None,
            "is_malformed": artifact.is_malformed if artifact else False,
        },
        "headers": [{"name": h.header_name, "value": h.header_value} for h in artifact.headers] if artifact else [],
        "sender_analysis": sender_details,
        "authentication_analysis": auth_details,
        "routing_analysis": routing_details,
        "url_analysis": [
            {
                "url": u.normalized_url,
                "domain": u.domain,
                "risk_score": u.risk_score,
                "risk_flags": u.risk_flags_json,
                "final_url": u.final_url,
            }
            for u in urls
        ],
        "attachment_analysis": [
            {
                "filename": a.filename,
                "size_bytes": a.size_bytes,
                "sha256": a.sha256,
                "detected_signature": a.detected_signature,
                "detected_mime_type": a.detected_mime_type,
                "is_suspicious": a.is_suspicious,
                "yara_matches": a.yara_matches_json,
            }
            for a in attachments
        ],
        "iocs": iocs,
        "threat_intelligence": ti_results,
        "threat_scoring": scoring_details,
        "mitre_attack": mitre,
        "case_notes": notes,
        "recommended_actions": _build_recommended_actions(inv, auth_details, attachments, urls),
    }


def _generate_pdf_bytes(payload: Dict[str, Any]) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, leftMargin=0.6 * inch, rightMargin=0.6 * inch, topMargin=0.6 * inch, bottomMargin=0.6 * inch)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("PGTitle", parent=styles["Heading1"], textColor=colors.HexColor("#0f172a"), fontSize=18, spaceAfter=6)
    h2_style = ParagraphStyle("PGH2", parent=styles["Heading2"], textColor=colors.HexColor("#1e3a8a"), fontSize=12, spaceBefore=12, spaceAfter=4)
    body_style = ParagraphStyle("PGBody", parent=styles["Normal"], fontSize=9, leading=12)

    inv = payload["investigation"]
    meta = payload["email_metadata"]
    auth = payload["authentication_analysis"]
    sender = payload["sender_analysis"]
    routing = payload["routing_analysis"]
    scoring = payload["threat_scoring"]

    story = [
        Paragraph("PHISHGUARD — SOC Phishing Investigation Report", title_style),
        Paragraph(
            f"<b>Investigation ID:</b> {inv['case_id']} &nbsp;|&nbsp; <b>Generated:</b> {payload['generated_at'][:19]}Z &nbsp;|&nbsp; "
            f"<b>Status:</b> {inv['status']} &nbsp;|&nbsp; <b>Analyst Verdict:</b> {inv['verdict']}",
            body_style,
        ),
        Spacer(1, 8),
    ]

    # Executive Summary Table
    summary_table = Table(
        [
            ["Title", inv["title"], "Threat Score", f"{inv['threat_score']}/100 ({inv['severity']})"],
            ["Confidence", f"{int((inv['confidence'] or 0) * 100)}%", "Assigned Analyst", inv["assigned_to"] or "Unassigned"],
        ],
        colWidths=[1.1 * inch, 2.9 * inch, 1.2 * inch, 2.0 * inch],
    )
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(summary_table)

    # Email Metadata & Sender Analysis
    story.append(Paragraph("1. Email Metadata &amp; Sender Analysis", h2_style))
    story.append(
        Paragraph(
            f"<b>Subject:</b> {meta.get('subject') or 'N/A'}<br/>"
            f"<b>From:</b> {meta.get('from') or 'N/A'}<br/>"
            f"<b>Reply-To:</b> {meta.get('reply_to') or 'N/A'} &nbsp;|&nbsp; <b>Return-Path:</b> {meta.get('return_path') or 'N/A'}<br/>"
            f"<b>Message-ID:</b> {meta.get('message_id') or 'N/A'}<br/>"
            f"<b>Date:</b> {meta.get('date') or 'N/A'}<br/>"
            f"<b>Artifact SHA-256:</b> {meta.get('sha256') or 'N/A'}",
            body_style,
        )
    )
    if sender.get("findings"):
        for f in sender["findings"]:
            story.append(Paragraph(f"• [{f.get('severity')}] {f.get('detail')}", body_style))

    # Header & Auth Analysis
    story.append(Paragraph("2. Authentication &amp; Routing Analysis", h2_style))
    story.append(
        Paragraph(
            f"<b>SPF:</b> {auth.get('spf', 'MISSING')} &nbsp;|&nbsp; "
            f"<b>DKIM:</b> {auth.get('dkim', 'MISSING')} &nbsp;|&nbsp; "
            f"<b>DMARC:</b> {auth.get('dmarc', 'MISSING')}<br/>"
            f"<b>Routing Hops:</b> {routing.get('hop_count', 0)} &nbsp;|&nbsp; "
            f"<b>Origin IP:</b> {routing.get('origin_ip') or 'N/A'}",
            body_style,
        )
    )
    for anom in routing.get("anomalies", []):
        story.append(Paragraph(f"• Routing note: {anom}", body_style))

    # Key Headers Summary
    story.append(Paragraph("3. Key Email Headers", h2_style))
    for h in payload["headers"][:12]:
        val_short = (h["value"] or "")[:140]
        story.append(Paragraph(f"<b>{h['name']}:</b> {val_short}", body_style))

    # Threat Scoring Breakdown
    story.append(Paragraph("4. Explainable Threat Scoring Breakdown", h2_style))
    if scoring.get("indicators"):
        rows = [["Indicator", "Weight", "Evidence"]]
        for ind in scoring["indicators"]:
            rows.append([ind["name"], f"+{ind['weight']}", (ind["evidence"] or "")[:90]])
        t = Table(rows, colWidths=[2.2 * inch, 0.7 * inch, 4.3 * inch])
        t.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(t)
    else:
        story.append(Paragraph("No risk indicators triggered.", body_style))

    # URLs
    story.append(Paragraph("5. URL Analysis", h2_style))
    if payload["url_analysis"]:
        for u in payload["url_analysis"]:
            flags = ", ".join(u["risk_flags"]) if u["risk_flags"] else "No risk flags"
            story.append(Paragraph(f"• <b>{u['url']}</b> (Risk: {u['risk_score']}/100) — {flags}", body_style))
    else:
        story.append(Paragraph("No URLs extracted.", body_style))

    # Attachments
    story.append(Paragraph("6. Attachment Static Analysis", h2_style))
    if payload["attachment_analysis"]:
        for a in payload["attachment_analysis"]:
            yara_str = ", ".join(y["rule"] for y in a["yara_matches"]) if a["yara_matches"] else "None"
            story.append(
                Paragraph(
                    f"• <b>{a['filename']}</b> ({a['size_bytes']} bytes) | Type: {a['detected_signature']} | "
                    f"SHA-256: {a['sha256']} | YARA: {yara_str}",
                    body_style,
                )
            )
    else:
        story.append(Paragraph("No attachments present.", body_style))

    # IOCs
    story.append(Paragraph("7. Extracted Indicators of Compromise (IOCs)", h2_style))
    if payload["iocs"]:
        for ioc in payload["iocs"][:30]:
            story.append(Paragraph(f"• [{ioc['type'].upper()}] {ioc['value']} (Rep: {ioc['reputation']}, Source: {ioc['source']})", body_style))
    else:
        story.append(Paragraph("No IOCs extracted.", body_style))

    # Threat Intelligence
    story.append(Paragraph("8. External Threat Intelligence Results", h2_style))
    if payload["threat_intelligence"]:
        for ti in payload["threat_intelligence"]:
            story.append(
                Paragraph(
                    f"• [{ti['provider']}] {ti['indicator_value']} → {ti['verdict'].upper()} ({ti['malicious_count']}/{ti['total_engines']})",
                    body_style,
                )
            )
    else:
        story.append(Paragraph("No external threat intelligence lookups recorded for this case.", body_style))

    # MITRE ATT&CK
    story.append(Paragraph("9. MITRE ATT&amp;CK Mapping", h2_style))
    if payload["mitre_attack"]:
        for m in payload["mitre_attack"]:
            story.append(Paragraph(f"• <b>{m['technique_id']} — {m['name']}</b> ({m['tactic']}, Confidence: {m['confidence']}): {m['evidence_summary']}", body_style))
    else:
        story.append(Paragraph("No MITRE ATT&CK techniques mapped (insufficient supporting evidence).", body_style))

    # Investigation Notes
    story.append(Paragraph("10. Investigation Notes", h2_style))
    for n in payload["case_notes"][:15]:
        story.append(Paragraph(f"• [{n['author']} | {n['note_type']}] {n['content']}", body_style))

    # Recommended Defensive Actions
    story.append(Paragraph("11. Recommended Defensive Actions", h2_style))
    for act in payload["recommended_actions"]:
        story.append(Paragraph(f"• {act}", body_style))

    doc.build(story)
    return buf.getvalue()


def generate_report(inv: Investigation, report_format: str, generated_by_id: int) -> Report:
    fmt = report_format.lower()
    if fmt not in ("pdf", "json", "csv"):
        raise ValueError("Unsupported report format. Choose pdf, json, or csv.")

    payload = build_investigation_export_payload(inv)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"{inv.case_id}_report_{ts}.{fmt}"

    if fmt == "json":
        content_bytes = json.dumps(payload, indent=2, default=str).encode("utf-8")
    elif fmt == "csv":
        sio = io.StringIO()
        writer = csv.writer(sio)
        writer.writerow(["case_id", "ioc_type", "value", "reputation", "source", "context"])
        for ioc in payload["iocs"]:
            writer.writerow([inv.case_id, ioc["type"], ioc["value"], ioc["reputation"], ioc["source"], ioc["context"]])
        content_bytes = sio.getvalue().encode("utf-8")
    else:
        content_bytes = _generate_pdf_bytes(payload)

    reports_dir = Path(current_app.config["REPORTS_DIR"])
    target = safe_join_within(reports_dir, filename)
    target.write_bytes(content_bytes)
    hashes = compute_hashes(content_bytes)

    report = Report(
        investigation_id=inv.id,
        generated_by_id=generated_by_id,
        report_format=fmt,
        filename=filename,
        storage_path=str(target),
        file_size_bytes=len(content_bytes),
        sha256=hashes["sha256"],
    )
    db.session.add(report)
    db.session.commit()
    return report
