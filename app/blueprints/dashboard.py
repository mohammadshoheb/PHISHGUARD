from flask import Blueprint, jsonify, render_template, request
from flask_login import login_required

from app.services.dashboard_service import get_dashboard_metrics

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/")
@login_required
def index():
    date_range = request.args.get("range", "30d")
    severity = request.args.get("severity", "All")
    metrics = get_dashboard_metrics(date_range=date_range, severity_filter=severity)
    return render_template(
        "dashboard/index.html",
        metrics=metrics,
        date_range=date_range,
        severity_filter=severity,
    )


@dashboard_bp.route("/api/dashboard/metrics")
@login_required
def api_metrics():
    date_range = request.args.get("range", "30d")
    severity = request.args.get("severity", "All")
    try:
        metrics = get_dashboard_metrics(date_range=date_range, severity_filter=severity)
        return jsonify(metrics)
    except Exception as exc:
        return jsonify({"error": f"Failed to load dashboard metrics: {exc}"}), 500
