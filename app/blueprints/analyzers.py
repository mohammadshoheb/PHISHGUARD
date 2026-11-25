from flask import Blueprint, current_app, flash, render_template, request
from flask_login import login_required

from app.extensions import db, limiter
from app.models.email import Attachment
from app.models.ioc import URLAnalysis
from app.services.attachment_service import analyze_attachment_bytes
from app.services.audit_service import log_audit_event
from app.services.url_service import analyze_url
from app.utils.rbac import analyst_required

analyzers_bp = Blueprint("analyzers", __name__, url_prefix="/tools")


@analyzers_bp.route("/url-analyzer", methods=["GET", "POST"])
@login_required
@limiter.limit("30 per minute")
def url_analyzer():
    result = None
    if request.method == "POST":
        if not current_user_can_write():
            flash("Read-only analysts cannot run new URL analyses.", "danger")
            return render_template("analyzers/url_analyzer.html", result=None, history=[]), 403
        raw_url = (request.form.get("url") or "").strip()
        inspect_redirects = request.form.get("inspect_redirects") == "on"
        if not raw_url or not raw_url.lower().startswith(("http://", "https://")):
            flash("Enter a valid http:// or https:// URL.", "danger")
        else:
            result = analyze_url(raw_url, inspect_redirects=inspect_redirects)
            row = URLAnalysis(
                investigation_id=None,
                original_url=result["original_url"],
                normalized_url=result["normalized_url"][:1024],
                scheme=result["scheme"],
                domain=result["domain"],
                subdomain=result["subdomain"],
                path=result["path"],
                is_ip_url=result["is_ip_url"],
                is_shortener=result["is_shortener"],
                is_punycode=result["is_punycode"],
                punycode_decoded=result["punycode_decoded"],
                lookalike_target=result["lookalike_target"],
                lookalike_similarity=result["lookalike_similarity"],
                has_suspicious_params=result["has_suspicious_params"],
                has_credential_pattern=result["has_credential_pattern"],
                redirect_chain_json=result["redirect_chain"],
                final_url=result["final_url"],
                redirect_error=result["redirect_error"],
                risk_flags_json=result["risk_flags"],
                risk_score=result["risk_score"],
            )
            db.session.add(row)
            log_audit_event(
                action="standalone_url_analyzed",
                resource_type="url",
                resource_id=result["domain"],
                details={"normalized_url": result["normalized_url"], "risk_score": result["risk_score"]},
                commit=False,
            )
            db.session.commit()

    history = URLAnalysis.query.order_by(URLAnalysis.created_at.desc()).limit(20).all()
    return render_template("analyzers/url_analyzer.html", result=result, history=history)


@analyzers_bp.route("/attachment-analyzer", methods=["GET", "POST"])
@login_required
@limiter.limit("20 per minute")
def attachment_analyzer():
    result = None
    if request.method == "POST":
        if not current_user_can_write():
            flash("Read-only analysts cannot upload attachments for analysis.", "danger")
            return render_template("analyzers/attachment_analyzer.html", result=None, history=[]), 403
        uploaded = request.files.get("attachment_file")
        if not uploaded or not uploaded.filename:
            flash("Please choose a file to analyze statically.", "danger")
        else:
            data = uploaded.read()
            max_bytes = current_app.config.get("MAX_CONTENT_LENGTH", 16 * 1024 * 1024)
            if len(data) == 0 or len(data) > max_bytes:
                flash("File must be non-empty and under 16 MB.", "danger")
            else:
                result = analyze_attachment_bytes(
                    filename=uploaded.filename,
                    data=data,
                    declared_mime_type=uploaded.mimetype,
                    persist=True,
                )
                row = Attachment(
                    investigation_id=None,
                    email_artifact_id=None,
                    filename=result["filename"][:255],
                    sanitized_filename=result["sanitized_filename"][:255],
                    size_bytes=result["size_bytes"],
                    declared_mime_type=result["declared_mime_type"],
                    detected_mime_type=result["detected_mime_type"],
                    extension=result["extension"],
                    detected_signature=result["detected_signature"],
                    extension_mismatch=result["extension_mismatch"],
                    double_extension=result["double_extension"],
                    is_archive=result["is_archive"],
                    has_embedded_executable=result["has_embedded_executable"],
                    is_suspicious=result["is_suspicious"],
                    sha256=result["sha256"],
                    md5=result["md5"],
                    sha1=result["sha1"],
                    storage_path=result["storage_path"],
                    yara_matches_json=result["yara_matches"],
                    archive_contents_json=result["archive_contents"],
                    analysis_summary_json=result["analysis_summary"],
                    analysis_status=result["analysis_status"],
                )
                db.session.add(row)
                log_audit_event(
                    action="standalone_attachment_analyzed",
                    resource_type="attachment",
                    resource_id=result["sha256"][:16],
                    details={"filename": result["filename"], "is_suspicious": result["is_suspicious"]},
                    commit=False,
                )
                db.session.commit()

    history = Attachment.query.order_by(Attachment.created_at.desc()).limit(25).all()
    return render_template("analyzers/attachment_analyzer.html", result=result, history=history)


def current_user_can_write() -> bool:
    from flask_login import current_user
    return getattr(current_user, "can_write", False)
