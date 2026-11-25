from typing import Any, Dict, Optional

from flask import has_request_context, request
from flask_login import current_user

from app.extensions import db
from app.models.user import AuditLog

SENSITIVE_KEYS = {"password", "password_hash", "api_key", "encrypted_api_key", "secret", "token", "csrf_token"}


def _scrub_sensitive(data: Any) -> Any:
    if isinstance(data, dict):
        return {
            k: ("***REDACTED***" if str(k).lower() in SENSITIVE_KEYS else _scrub_sensitive(v))
            for k, v in data.items()
        }
    if isinstance(data, list):
        return [_scrub_sensitive(item) for item in data]
    return data


def log_audit_event(
    action: str,
    resource_type: Optional[str] = None,
    resource_id: Optional[Any] = None,
    details: Optional[Dict[str, Any]] = None,
    status: str = "success",
    user_id: Optional[int] = None,
    investigation_id: Optional[int] = None,
    commit: bool = True,
) -> AuditLog:
    """Record an auditable security or analyst action without leaking secrets."""
    resolved_user_id = user_id
    if resolved_user_id is None and has_request_context() and getattr(current_user, "is_authenticated", False):
        resolved_user_id = current_user.id

    ip_addr = None
    user_agent = None
    if has_request_context():
        ip_addr = request.headers.get("X-Forwarded-For", request.remote_addr or "").split(",")[0].strip()[:64]
        user_agent = (request.user_agent.string or "")[:256]

    entry = AuditLog(
        user_id=resolved_user_id,
        investigation_id=investigation_id,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        details_json=_scrub_sensitive(details) if details else {},
        ip_address=ip_addr,
        user_agent=user_agent,
        status=status,
    )
    db.session.add(entry)
    if commit:
        db.session.commit()
    return entry
