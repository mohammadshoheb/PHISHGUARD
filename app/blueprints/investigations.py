from datetime import datetime, timezone

from flask import Blueprint, abort, current_app, flash, jsonify, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from app.extensions import db, limiter
from app.models.investigation import AnalysisResult, CaseNote, Investigation
from app.models.ioc import URLAnalysis
from app.models.user import User
from app.services.audit_service import log_audit_event
from app.services.investigation_service import create_investigation_from_email, recalculate_investigation_score
from app.services.threat_intel_service import lookup_indicator
from app.services.url_service import inspect_url_redirects_safely
from app.utils.rbac import analyst_required
from app.utils.security import validate_eml_upload

investigations_bp = Blueprint("investigations", __name__, url_prefix="/investigations")


@investigations_bp.route("")
@login_required
def list_investigations():
    q = (request.args.get("q") or "").strip()
    status_filter = request.args.get("status", "All")
    severity_filter = request.args.get("severity", "All")
    verdict_filter = request.args.get("verdict", "All")

    query = Investigation.query
    if q:
        like = f"%{q}%"
        query = query.filter(db.or_(Investigation.case_id.ilike(like), Investigation.title.ilike(like)))
    if status_filter != "All":
        query = query.filter(Investigation.status == status_filter)
    if severity_filter != "All":
        query = query.filter(Investigation.severity == severity_filter)
    if verdict_filter != "All":
        if verdict_filter == "Unassigned":
            query = query.filter(Investigation.verdict.is_(None))
        else:
            query = query.filter(Investigation.verdict == verdict_filter)

    investigations = query.order_by(Investigation.created_at.desc()).all()
    return render_template(
        "investigations/list.html",
        investigations=investigations,
        q=q,
        status_filter=status_filter,
        severity_filter=severity_filter,
        verdict_filter=verdict_filter,
        valid_statuses=Investigation.VALID_STATUSES,
        valid_severities=Investigation.VALID_SEVERITIES,
        valid_verdicts=Investigation.VALID_VERDICTS,
    )


@investigations_bp.route("/new", methods=["GET", "POST"])
@analyst_required
@limiter.limit("30 per minute")
def new_investigation():
    analysts = User.query.filter_by(is_active=True).order_by(User.username.asc()).all()

    if request.method == "POST":
        title = (request.form.get("title") or "").strip()
        description = (request.form.get("description") or "").strip()
        assigned_to_id = request.form.get("assigned_to_id", type=int)
        input_mode = request.form.get("input_mode", "eml")
        raw_text = request.form.get("raw_email") or ""
        uploaded = request.files.get("eml_file")

        raw_bytes = b""
        original_filename = None
        source_type = "raw_text"

        if uploaded and uploaded.filename:
            source_type = "eml_upload"
            original_filename = uploaded.filename
            raw_bytes = uploaded.read()
            max_bytes = current_app.config.get("MAX_CONTENT_LENGTH", 16 * 1024 * 1024)
            ok, err = validate_eml_upload(original_filename, raw_bytes, max_bytes)
            if not ok:
                flash(err, "danger")
                return render_template("investigations/new.html", analysts=analysts), 400
        elif input_mode == "raw" or raw_text.strip():
            raw_bytes = raw_text.encode("utf-8", errors="replace")
            if not raw_bytes.strip():
                flash("Please upload an .eml file or paste raw RFC 5322 email source.", "danger")
                return render_template("investigations/new.html", analysts=analysts), 400
        else:
            flash("Please upload an .eml file or paste raw RFC 5322 email source.", "danger")
            return render_template("investigations/new.html", analysts=analysts), 400

        inv = create_investigation_from_email(
            raw_bytes=raw_bytes,
            source_type=source_type,
            created_by_id=current_user.id,
            title=title,
            description=description,
            original_filename=original_filename,
            assigned_to_id=assigned_to_id,
        )
        flash(f"Investigation {inv.case_id} created and analyzed successfully.", "success")
        return redirect(url_for("investigations.detail", case_id=inv.case_id))

    return render_template("investigations/new.html", analysts=analysts)


@investigations_bp.route("/<case_id>")
@login_required
def detail(case_id: str):
    inv = Investigation.query.filter_by(case_id=case_id).first_or_404()
    artifact = inv.email_artifacts.first()
    analyses = {ar.module_name: ar for ar in inv.analysis_results.all()}
    urls = inv.url_analyses.all()
    attachments = inv.attachments.all()
    ioc_links = inv.ioc_links.all()
    mitre_mappings = inv.mitre_mappings.all()
    ti_results = inv.ti_results.order_by(db.desc("queried_at")).all()
    analysts = User.query.filter_by(is_active=True).order_by(User.username.asc()).all()
    timeline = inv.audit_logs.order_by(db.desc("created_at")).limit(30).all()

    return render_template(
        "investigations/detail.html",
        inv=inv,
        artifact=artifact,
        analyses=analyses,
        urls=urls,
        attachments=attachments,
        ioc_links=ioc_links,
        mitre_mappings=mitre_mappings,
        ti_results=ti_results,
        analysts=analysts,
        timeline=timeline,
        valid_statuses=Investigation.VALID_STATUSES,
        valid_verdicts=Investigation.VALID_VERDICTS,
    )


@investigations_bp.route("/<case_id>/update", methods=["POST"])
@analyst_required
def update_case(case_id: str):
    inv = Investigation.query.filter_by(case_id=case_id).first_or_404()
    new_status = request.form.get("status")
    new_verdict = request.form.get("verdict")
    new_assignee = request.form.get("assigned_to_id", type=int)

    changes = []
    if new_status and new_status in Investigation.VALID_STATUSES and new_status != inv.status:
        old = inv.status
        inv.status = new_status
        if new_status == Investigation.STATUS_CLOSED:
            inv.closed_at = datetime.now(timezone.utc)
        else:
            inv.closed_at = None
        changes.append(f"Status changed: {old} -> {new_status}")

    if new_verdict == "":
        new_verdict = None
    if new_verdict != inv.verdict and (new_verdict is None or new_verdict in Investigation.VALID_VERDICTS):
        old_v = inv.verdict or "Not Set"
        inv.verdict = new_verdict
        changes.append(f"Analyst verdict updated: {old_v} -> {new_verdict or 'Not Set'}")

    if new_assignee and new_assignee != inv.assigned_to_id:
        user_obj = db.session.get(User, new_assignee)
        if user_obj:
            inv.assigned_to_id = user_obj.id
            changes.append(f"Assigned to: {user_obj.username}")

    if changes:
        db.session.add(
            CaseNote(
                investigation_id=inv.id,
                author_id=current_user.id,
                note_type="status_change",
                content="; ".join(changes),
            )
        )
        log_audit_event(
            action="investigation_updated",
            resource_type="investigation",
            resource_id=inv.case_id,
            details={"changes": changes},
            investigation_id=inv.id,
            commit=False,
        )
        db.session.commit()
        flash("Investigation case updated.", "success")
    return redirect(url_for("investigations.detail", case_id=inv.case_id))


@investigations_bp.route("/<case_id>/notes", methods=["POST"])
@analyst_required
def add_note(case_id: str):
    inv = Investigation.query.filter_by(case_id=case_id).first_or_404()
    content = (request.form.get("content") or "").strip()
    if not content:
        flash("Case note cannot be empty.", "danger")
        return redirect(url_for("investigations.detail", case_id=inv.case_id))

    db.session.add(
        CaseNote(
            investigation_id=inv.id,
            author_id=current_user.id,
            note_type="analyst_note",
            content=content,
        )
    )
    log_audit_event(
        action="case_note_added",
        resource_type="investigation",
        resource_id=inv.case_id,
        investigation_id=inv.id,
        commit=False,
    )
    db.session.commit()
    flash("Case note added.", "success")
    return redirect(url_for("investigations.detail", case_id=inv.case_id))


@investigations_bp.route("/<case_id>/urls/<int:url_id>/inspect", methods=["POST"])
@analyst_required
def inspect_case_url(case_id: str, url_id: int):
    inv = Investigation.query.filter_by(case_id=case_id).first_or_404()
    url_row = URLAnalysis.query.filter_by(id=url_id, investigation_id=inv.id).first_or_404()
    res = inspect_url_redirects_safely(url_row.normalized_url)
    url_row.redirect_chain_json = res["chain"]
    url_row.final_url = res["final_url"]
    url_row.redirect_error = res["error"]
    log_audit_event(
        action="url_redirect_inspected",
        resource_type="url",
        resource_id=url_row.id,
        details={"url": url_row.normalized_url, "final_url": res["final_url"], "error": res["error"]},
        investigation_id=inv.id,
        commit=False,
    )
    db.session.commit()
    flash("Safe redirect inspection completed.", "info")
    return redirect(url_for("investigations.detail", case_id=inv.case_id))


@investigations_bp.route("/<case_id>/enrich-ti", methods=["POST"])
@analyst_required
@limiter.limit("20 per minute")
def enrich_ti(case_id: str):
    inv = Investigation.query.filter_by(case_id=case_id).first_or_404()
    provider = request.form.get("provider", "virustotal")
    ioc_id = request.form.get("ioc_id", type=int)

    if ioc_id:
        link = inv.ioc_links.filter_by(ioc_id=ioc_id).first_or_404()
        res = lookup_indicator(
            provider=provider,
            indicator_type=link.ioc.ioc_type,
            indicator_value=link.ioc.normalized_value,
            investigation_id=inv.id,
            ioc_id=link.ioc.id,
        )
        recalculate_investigation_score(inv)
        log_audit_event(
            action="ti_lookup_executed",
            resource_type="ioc",
            resource_id=link.ioc.normalized_value,
            details={"provider": provider, "status": res.status, "verdict": res.verdict},
            investigation_id=inv.id,
        )
        flash(
            f"{provider} lookup ({link.ioc.normalized_value}): status={res.status}, verdict={res.verdict}"
            + (f" — {res.error_message}" if res.error_message else ""),
            "info" if res.status == "success" else "warning",
        )
    return redirect(url_for("investigations.detail", case_id=inv.case_id))
