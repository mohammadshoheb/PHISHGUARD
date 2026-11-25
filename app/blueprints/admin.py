from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from app.extensions import db
from app.models.intelligence import ScoringRule
from app.models.user import AuditLog, LoginHistory, User
from app.services.audit_service import log_audit_event
from app.utils.rbac import admin_required

admin_bp = Blueprint("admin", __name__)


@admin_bp.route("/audit-logs")
@login_required
def audit_logs():
    action_filter = (request.args.get("action") or "").strip()
    query = AuditLog.query
    if action_filter:
        query = query.filter(AuditLog.action.ilike(f"%{action_filter}%"))
    logs = query.order_by(AuditLog.created_at.desc()).limit(200).all()
    logins = LoginHistory.query.order_by(LoginHistory.created_at.desc()).limit(50).all()
    return render_template("admin/audit_logs.html", logs=logs, logins=logins, action_filter=action_filter)


@admin_bp.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST":
        form_type = request.form.get("form_type")

        if form_type == "change_password":
            curr_pw = request.form.get("current_password") or ""
            new_pw = request.form.get("new_password") or ""
            confirm_pw = request.form.get("confirm_password") or ""
            if not current_user.check_password(curr_pw):
                flash("Current password is incorrect.", "danger")
            elif len(new_pw) < 10:
                flash("New password must be at least 10 characters.", "danger")
            elif new_pw != confirm_pw:
                flash("New passwords do not match.", "danger")
            else:
                current_user.set_password(new_pw)
                db.session.commit()
                log_audit_event(action="password_changed", resource_type="user", resource_id=current_user.username)
                flash("Password updated successfully.", "success")
            return redirect(url_for("admin.settings"))

        if not current_user.is_admin:
            flash("Administrator privileges required for system settings.", "danger")
            return redirect(url_for("admin.settings")), 403

        if form_type == "create_user":
            username = (request.form.get("username") or "").strip()
            email = (request.form.get("email") or "").strip().lower()
            full_name = (request.form.get("full_name") or "").strip()
            role = request.form.get("role", User.ROLE_ANALYST)
            password = request.form.get("password") or ""
            if not username or not email or not full_name or len(password) < 10 or role not in User.VALID_ROLES:
                flash("Provide valid user details and a password of at least 10 characters.", "danger")
            elif User.query.filter(db.or_(User.username == username, User.email == email)).first():
                flash("Username or email already exists.", "danger")
            else:
                user = User(username=username, email=email, full_name=full_name, role=role, is_active=True)
                user.set_password(password)
                db.session.add(user)
                db.session.commit()
                log_audit_event(
                    action="user_created",
                    resource_type="user",
                    resource_id=username,
                    details={"role": role},
                )
                flash(f"User {username} ({role}) created.", "success")

        elif form_type == "toggle_user":
            uid = request.form.get("user_id", type=int)
            target = db.session.get(User, uid)
            if target and target.id != current_user.id:
                target.is_active = not target.is_active
                db.session.commit()
                log_audit_event(
                    action="user_status_toggled",
                    resource_type="user",
                    resource_id=target.username,
                    details={"is_active": target.is_active},
                )
                flash(f"User {target.username} {'activated' if target.is_active else 'deactivated'}.", "info")
            else:
                flash("Cannot deactivate your own administrator session.", "warning")

        elif form_type == "update_role":
            uid = request.form.get("user_id", type=int)
            new_role = request.form.get("role")
            target = db.session.get(User, uid)
            if target and target.id != current_user.id and new_role in User.VALID_ROLES:
                target.role = new_role
                db.session.commit()
                log_audit_event(
                    action="user_role_updated",
                    resource_type="user",
                    resource_id=target.username,
                    details={"role": new_role},
                )
                flash(f"Updated {target.username} role to {new_role}.", "success")

        elif form_type == "update_scoring_rules":
            for rule in ScoringRule.query.all():
                w = request.form.get(f"weight_{rule.id}", type=int)
                enabled = request.form.get(f"enabled_{rule.id}") == "on"
                if w is not None:
                    rule.weight = max(0, min(w, 100))
                rule.is_enabled = enabled
            db.session.commit()
            log_audit_event(action="scoring_rules_updated", resource_type="scoring_rules")
            flash("Threat scoring rules updated.", "success")

        return redirect(url_for("admin.settings"))

    users = User.query.order_by(User.created_at.asc()).all() if current_user.is_admin else []
    rules = ScoringRule.query.order_by(ScoringRule.category.asc(), ScoringRule.name.asc()).all()
    return render_template(
        "admin/settings.html",
        users=users,
        rules=rules,
        valid_roles=User.VALID_ROLES,
    )
