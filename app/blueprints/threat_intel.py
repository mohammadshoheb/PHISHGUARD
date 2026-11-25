from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from app.extensions import db, limiter
from app.models.intelligence import APIConfiguration, ThreatIntelligenceResult
from app.services.audit_service import log_audit_event
from app.services.threat_intel_service import lookup_indicator, test_provider_connectivity
from app.utils.crypto import decrypt_secret, encrypt_secret, mask_secret
from app.utils.rbac import admin_required, analyst_required

ti_bp = Blueprint("threat_intel", __name__)


@ti_bp.route("/threat-intel", methods=["GET", "POST"])
@login_required
@limiter.limit("30 per minute")
def hub():
    if request.method == "POST":
        if not current_user.can_write:
            flash("Read-only analysts cannot initiate threat intelligence lookups.", "danger")
            return redirect(url_for("threat_intel.hub")), 403

        provider = request.form.get("provider", "virustotal")
        ind_type = request.form.get("indicator_type", "domain")
        ind_val = (request.form.get("indicator_value") or "").strip()
        if not ind_val:
            flash("Indicator value is required.", "danger")
        else:
            res = lookup_indicator(provider=provider, indicator_type=ind_type, indicator_value=ind_val)
            log_audit_event(
                action="manual_ti_lookup",
                resource_type="threat_intel",
                resource_id=f"{provider}:{ind_val[:40]}",
                details={"status": res.status, "verdict": res.verdict},
            )
            flash(
                f"{provider} lookup result for {ind_val}: status={res.status}, verdict={res.verdict}"
                + (f" ({res.error_message})" if res.error_message else ""),
                "info" if res.status == "success" else "warning",
            )
        return redirect(url_for("threat_intel.hub"))

    configs = APIConfiguration.query.order_by(APIConfiguration.provider.asc()).all()
    history = ThreatIntelligenceResult.query.order_by(ThreatIntelligenceResult.queried_at.desc()).limit(50).all()
    return render_template("threat_intel/hub.html", configs=configs, history=history)


@ti_bp.route("/api-config", methods=["GET", "POST"])
@admin_required
def api_config():
    if request.method == "POST":
        provider = request.form.get("provider")
        action = request.form.get("action", "save")
        cfg = APIConfiguration.query.filter_by(provider=provider).first_or_404()

        if action == "test":
            res = test_provider_connectivity(provider)
            log_audit_event(
                action="api_connectivity_tested",
                resource_type="api_configuration",
                resource_id=provider,
                details={"ok": res["ok"], "message": res["message"]},
            )
            flash(f"{cfg.display_name}: {res['message']}", "success" if res["ok"] else "warning")
            return redirect(url_for("threat_intel.api_config"))

        if action == "clear_key":
            cfg.encrypted_api_key = None
            cfg.is_enabled = False
            cfg.updated_by_id = current_user.id
            db.session.commit()
            log_audit_event(action="api_key_cleared", resource_type="api_configuration", resource_id=provider)
            flash(f"API key cleared for {cfg.display_name}.", "info")
            return redirect(url_for("threat_intel.api_config"))

        new_key = (request.form.get("api_key") or "").strip()
        is_enabled = request.form.get("is_enabled") == "on"
        rate_limit = request.form.get("rate_limit_per_minute", type=int) or cfg.rate_limit_per_minute
        timeout_sec = request.form.get("timeout_seconds", type=int) or cfg.timeout_seconds

        if new_key:
            cfg.encrypted_api_key = encrypt_secret(new_key)
        cfg.is_enabled = is_enabled
        cfg.rate_limit_per_minute = max(1, min(rate_limit, 1000))
        cfg.timeout_seconds = max(2, min(timeout_sec, 60))
        cfg.updated_by_id = current_user.id
        db.session.commit()

        log_audit_event(
            action="api_configuration_updated",
            resource_type="api_configuration",
            resource_id=provider,
            details={"is_enabled": cfg.is_enabled, "key_updated": bool(new_key)},
        )
        flash(f"Updated configuration for {cfg.display_name}.", "success")
        return redirect(url_for("threat_intel.api_config"))

    configs = APIConfiguration.query.order_by(APIConfiguration.provider.asc()).all()
    masked = {}
    for c in configs:
        raw = decrypt_secret(c.encrypted_api_key) if c.encrypted_api_key else None
        masked[c.provider] = mask_secret(raw)
    return render_template("threat_intel/api_config.html", configs=configs, masked=masked)
