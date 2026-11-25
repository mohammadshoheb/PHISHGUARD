from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from sqlalchemy import func

from app.extensions import db
from app.models.email import EmailArtifact
from app.models.investigation import Investigation
from app.models.ioc import IOC, InvestigationIOC
from app.models.user import AuditLog


def get_dashboard_metrics(date_range: str = "30d", severity_filter: Optional[str] = None) -> Dict[str, Any]:
    """
    Compute live SOC dashboard metrics strictly from database records.
    Zero fabricated numbers or hardcoded analytics.
    """
    now = datetime.now(timezone.utc)
    cutoff = None
    if date_range == "7d":
        cutoff = now - timedelta(days=7)
    elif date_range == "30d":
        cutoff = now - timedelta(days=30)
    elif date_range == "90d":
        cutoff = now - timedelta(days=90)

    inv_query = Investigation.query
    if cutoff:
        inv_query = inv_query.filter(Investigation.created_at >= cutoff)
    if severity_filter and severity_filter != "All":
        inv_query = inv_query.filter(Investigation.severity == severity_filter)

    total_investigations = inv_query.count()

    email_query = EmailArtifact.query
    if cutoff:
        email_query = email_query.filter(EmailArtifact.created_at >= cutoff)
    total_emails_analyzed = email_query.count()

    malicious_emails = inv_query.filter(
        db.or_(Investigation.verdict == Investigation.VERDICT_MALICIOUS, Investigation.severity == Investigation.SEVERITY_CRITICAL)
    ).count()
    suspicious_emails = inv_query.filter(
        db.or_(
            Investigation.verdict == Investigation.VERDICT_SUSPICIOUS,
            Investigation.severity.in_([Investigation.SEVERITY_MEDIUM, Investigation.SEVERITY_HIGH]),
        )
    ).count()
    benign_emails = inv_query.filter(Investigation.verdict == Investigation.VERDICT_BENIGN).count()
    pending_investigations = inv_query.filter(
        Investigation.status.in_([Investigation.STATUS_OPEN, Investigation.STATUS_IN_PROGRESS, Investigation.STATUS_PENDING_REVIEW])
    ).count()
    critical_threats = inv_query.filter(Investigation.severity == Investigation.SEVERITY_CRITICAL).count()

    recent_investigations = (
        inv_query.order_by(Investigation.created_at.desc()).limit(8).all()
    )

    # Threat Severity Distribution
    sev_order = ["Informational", "Low", "Medium", "High", "Critical"]
    sev_rows = (
        inv_query.with_entities(Investigation.severity, func.count(Investigation.id))
        .group_by(Investigation.severity)
        .all()
    )
    sev_map = {s: c for s, c in sev_rows}
    severity_distribution = {s: sev_map.get(s, 0) for s in sev_order}

    # Investigation Trends (grouped by date string)
    trend_rows = (
        inv_query.with_entities(func.date(Investigation.created_at), func.count(Investigation.id))
        .group_by(func.date(Investigation.created_at))
        .order_by(func.date(Investigation.created_at).asc())
        .all()
    )
    investigation_trends = [{"date": str(d), "count": c} for d, c in trend_rows if d]

    # Top Detected Domains
    domain_q = (
        db.session.query(IOC.normalized_value, func.count(InvestigationIOC.id).label("cnt"))
        .join(InvestigationIOC, InvestigationIOC.ioc_id == IOC.id)
        .filter(IOC.ioc_type == "domain")
    )
    if cutoff:
        domain_q = domain_q.filter(InvestigationIOC.created_at >= cutoff)
    top_domains = [
        {"domain": val, "count": cnt}
        for val, cnt in domain_q.group_by(IOC.normalized_value).order_by(func.count(InvestigationIOC.id).desc()).limit(7).all()
    ]

    # Top Detected IP Addresses
    ip_q = (
        db.session.query(IOC.normalized_value, func.count(InvestigationIOC.id).label("cnt"))
        .join(InvestigationIOC, InvestigationIOC.ioc_id == IOC.id)
        .filter(IOC.ioc_type.in_(["ipv4", "ipv6"]))
    )
    if cutoff:
        ip_q = ip_q.filter(InvestigationIOC.created_at >= cutoff)
    top_ips = [
        {"ip": val, "count": cnt}
        for val, cnt in ip_q.group_by(IOC.normalized_value).order_by(func.count(InvestigationIOC.id).desc()).limit(7).all()
    ]

    # Most Common IOC Types
    ioc_type_q = db.session.query(IOC.ioc_type, func.count(IOC.id))
    if cutoff:
        ioc_type_q = ioc_type_q.filter(IOC.created_at >= cutoff)
    common_ioc_types = [
        {"type": t, "count": c}
        for t, c in ioc_type_q.group_by(IOC.ioc_type).order_by(func.count(IOC.id).desc()).all()
    ]

    # Recent Security Events
    events_q = AuditLog.query
    if cutoff:
        events_q = events_q.filter(AuditLog.created_at >= cutoff)
    recent_events = events_q.order_by(AuditLog.created_at.desc()).limit(10).all()

    return {
        "cards": {
            "total_investigations": total_investigations,
            "total_emails_analyzed": total_emails_analyzed,
            "malicious_emails": malicious_emails,
            "suspicious_emails": suspicious_emails,
            "benign_emails": benign_emails,
            "pending_investigations": pending_investigations,
            "critical_threats": critical_threats,
        },
        "recent_investigations": [
            {
                "id": i.id,
                "case_id": i.case_id,
                "title": i.title,
                "status": i.status,
                "verdict": i.verdict or "Pending",
                "threat_score": i.threat_score,
                "severity": i.severity,
                "created_at": i.created_at.strftime("%Y-%m-%d %H:%M") if i.created_at else "",
            }
            for i in recent_investigations
        ],
        "severity_distribution": severity_distribution,
        "investigation_trends": investigation_trends,
        "top_domains": top_domains,
        "top_ips": top_ips,
        "common_ioc_types": common_ioc_types,
        "recent_events": [
            {
                "id": e.id,
                "action": e.action,
                "resource_type": e.resource_type,
                "resource_id": e.resource_id,
                "status": e.status,
                "username": e.user.username if e.user else "system",
                "created_at": e.created_at.strftime("%Y-%m-%d %H:%M:%S") if e.created_at else "",
            }
            for e in recent_events
        ],
    }
