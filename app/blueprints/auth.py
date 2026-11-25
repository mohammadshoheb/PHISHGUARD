from datetime import datetime, timezone

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required, login_user, logout_user

from app.extensions import db, limiter
from app.models.user import LoginHistory, User
from app.services.audit_service import log_audit_event

auth_bp = Blueprint("auth", __name__, url_prefix="/auth")


@auth_bp.route("/setup", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def setup():
    """Secure first-administrator bootstrap wizard. Disabled once any user exists."""
    if User.query.count() > 0:
        flash("Initial administrator setup has already been completed.", "info")
        return redirect(url_for("auth.login"))

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        full_name = (request.form.get("full_name") or "").strip()
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm_password") or ""

        if len(username) < 3 or not email or "@" not in email or not full_name:
            flash("Please provide valid username, email, and full name.", "danger")
            return render_template("auth/setup.html"), 400
        if len(password) < 10:
            flash("Administrator password must be at least 10 characters long.", "danger")
            return render_template("auth/setup.html"), 400
        if password != confirm:
            flash("Passwords do not match.", "danger")
            return render_template("auth/setup.html"), 400

        admin = User(
            username=username,
            email=email,
            full_name=full_name,
            role=User.ROLE_ADMIN,
            is_active=True,
        )
        admin.set_password(password)
        db.session.add(admin)
        db.session.commit()

        log_audit_event(
            action="first_admin_created",
            resource_type="user",
            resource_id=admin.username,
            details={"role": admin.role},
            user_id=admin.id,
        )
        flash("Administrator account created. Please sign in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/setup.html")


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("15 per minute")
def login():
    if User.query.count() == 0:
        return redirect(url_for("auth.setup"))

    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        ip_addr = request.headers.get("X-Forwarded-For", request.remote_addr or "").split(",")[0].strip()[:64]
        ua = (request.user_agent.string or "")[:256]

        user = User.query.filter_by(username=username).first()
        if not user or not user.check_password(password):
            db.session.add(
                LoginHistory(
                    user_id=user.id if user else None,
                    username_attempted=username[:64],
                    ip_address=ip_addr,
                    user_agent=ua,
                    success=False,
                    failure_reason="Invalid credentials",
                )
            )
            log_audit_event(
                action="login_failed",
                resource_type="auth",
                resource_id=username,
                status="failure",
                user_id=user.id if user else None,
                commit=False,
            )
            db.session.commit()
            flash("Invalid username or password.", "danger")
            return render_template("auth/login.html"), 401

        if not user.is_active:
            db.session.add(
                LoginHistory(
                    user_id=user.id,
                    username_attempted=username[:64],
                    ip_address=ip_addr,
                    user_agent=ua,
                    success=False,
                    failure_reason="Account deactivated",
                )
            )
            log_audit_event(
                action="login_denied_inactive",
                resource_type="auth",
                resource_id=username,
                status="denied",
                user_id=user.id,
                commit=False,
            )
            db.session.commit()
            flash("Your account has been deactivated by an administrator.", "danger")
            return render_template("auth/login.html"), 403

        login_user(user)
        user.last_login_at = datetime.now(timezone.utc)
        db.session.add(
            LoginHistory(
                user_id=user.id,
                username_attempted=username[:64],
                ip_address=ip_addr,
                user_agent=ua,
                success=True,
            )
        )
        log_audit_event(
            action="login_success",
            resource_type="auth",
            resource_id=user.username,
            user_id=user.id,
            commit=False,
        )
        db.session.commit()

        next_url = request.args.get("next")
        if next_url and next_url.startswith("/") and not next_url.startswith("//"):
            return redirect(next_url)
        return redirect(url_for("dashboard.index"))

    return render_template("auth/login.html")


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    username = current_user.username
    uid = current_user.id
    logout_user()
    log_audit_event(action="logout", resource_type="auth", resource_id=username, user_id=uid)
    flash("You have been signed out securely.", "info")
    return redirect(url_for("auth.login"))
