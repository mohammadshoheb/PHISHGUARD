from pathlib import Path

from flask import Blueprint, abort, flash, redirect, render_template, request, send_file, url_for
from flask_login import current_user, login_required

from app.extensions import db
from app.models.investigation import Investigation, Report
from app.services.audit_service import log_audit_event
from app.services.report_service import generate_report
from app.utils.rbac import analyst_required

reports_bp = Blueprint("reports", __name__, url_prefix="/reports")


@reports_bp.route("")
@login_required
def index():
    reports = Report.query.order_by(Report.created_at.desc()).limit(100).all()
    investigations = Investigation.query.order_by(Investigation.created_at.desc()).limit(50).all()
    return render_template("reports/index.html", reports=reports, investigations=investigations)


@reports_bp.route("/generate/<case_id>", methods=["POST"])
@analyst_required
def generate(case_id: str):
    inv = Investigation.query.filter_by(case_id=case_id).first_or_404()
    fmt = (request.form.get("format") or "pdf").lower()
    if fmt not in ("pdf", "json", "csv"):
        flash("Invalid report format.", "danger")
        return redirect(url_for("investigations.detail", case_id=inv.case_id))

    report = generate_report(inv, fmt, generated_by_id=current_user.id)
    log_audit_event(
        action="report_generated",
        resource_type="report",
        resource_id=report.filename,
        details={"format": fmt, "case_id": inv.case_id},
        investigation_id=inv.id,
    )
    flash(f"Generated {fmt.upper()} report: {report.filename}", "success")
    return redirect(request.referrer or url_for("reports.index"))


@reports_bp.route("/download/<int:report_id>")
@login_required
def download(report_id: int):
    report = db.get_or_404(Report, report_id)
    path = Path(report.storage_path).resolve()
    if not path.exists():
        abort(404)
    log_audit_event(
        action="report_downloaded",
        resource_type="report",
        resource_id=report.filename,
        investigation_id=report.investigation_id,
    )
    return send_file(path, as_attachment=True, download_name=report.filename)
