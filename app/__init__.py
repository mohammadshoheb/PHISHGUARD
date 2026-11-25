import os
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, jsonify, redirect, render_template, request, url_for
from flask_wtf.csrf import CSRFError

from app.extensions import csrf, db, limiter, login_manager, migrate
from config import CONFIG_MAP


def create_app(config_name: str | None = None) -> Flask:
    load_dotenv()

    env_name = config_name or os.environ.get("FLASK_ENV", "development")
    app_config = CONFIG_MAP.get(env_name, CONFIG_MAP["development"])

    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(app_config)

    # Ensure required runtime directories exist
    for dir_key in ("INSTANCE_DIR", "ARTIFACTS_DIR", "ATTACHMENTS_DIR", "REPORTS_DIR"):
        Path(app.config[dir_key]).mkdir(parents=True, exist_ok=True)

    # Initialize Flask extensions
    db.init_app(app)
    migrate.init_app(app, db)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    login_manager.login_view = "auth.login"
    login_manager.login_message_category = "info"

    from app import models  # noqa: F401
    from app.models.user import User

    @login_manager.user_loader
    def load_user(user_id: str):
        try:
            return db.session.get(User, int(user_id))
        except (TypeError, ValueError):
            return None

    # Register modular Blueprints
    from app.blueprints.admin import admin_bp
    from app.blueprints.analyzers import analyzers_bp
    from app.blueprints.auth import auth_bp
    from app.blueprints.dashboard import dashboard_bp
    from app.blueprints.investigations import investigations_bp
    from app.blueprints.iocs import iocs_bp
    from app.blueprints.mitre import mitre_bp
    from app.blueprints.reports import reports_bp
    from app.blueprints.threat_intel import ti_bp

    for bp in (
        auth_bp,
        dashboard_bp,
        investigations_bp,
        iocs_bp,
        analyzers_bp,
        ti_bp,
        mitre_bp,
        reports_bp,
        admin_bp,
    ):
        app.register_blueprint(bp)

    # First-run setup gate: if no users exist yet, force secure first-admin setup
    @app.before_request
    def require_initial_admin_setup():
        if request.endpoint and (
            request.endpoint.startswith("static")
            or request.endpoint in ("auth.setup",)
        ):
            return None
        try:
            if User.query.count() == 0:
                return redirect(url_for("auth.setup"))
        except Exception:
            # Database tables may not exist yet during CLI migration commands
            return None
        return None

    # Security response headers
    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; frame-ancestors 'none';",
        )
        return response

    # Secure error handlers
    @app.errorhandler(CSRFError)
    def handle_csrf_error(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "CSRF validation failed."}), 400
        return render_template("errors/error.html", code=400, title="CSRF Validation Failed", message=err.description), 400

    @app.errorhandler(403)
    def handle_403(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Forbidden"}), 403
        return render_template("errors/error.html", code=403, title="Access Denied", message="You do not have permission to perform this action."), 403

    @app.errorhandler(404)
    def handle_404(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Not found"}), 404
        return render_template("errors/error.html", code=404, title="Resource Not Found", message="The requested SOC resource does not exist."), 404

    @app.errorhandler(413)
    def handle_413(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Payload exceeds maximum 16 MB upload limit."}), 413
        return render_template("errors/error.html", code=413, title="File Too Large", message="Uploaded file exceeds the 16 MB maximum size limit."), 413

    @app.errorhandler(429)
    def handle_429(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Rate limit exceeded. Slow down requests."}), 429
        return render_template("errors/error.html", code=429, title="Rate Limit Exceeded", message="Too many requests. Please wait a moment and retry."), 429

    @app.errorhandler(500)
    def handle_500(err):
        db.session.rollback()
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error"}), 500
        return render_template("errors/error.html", code=500, title="Internal Server Error", message="An unexpected server error occurred. Check application logs."), 500

    # Initialize tables & seed reference catalogs if tables already exist or on create
    with app.app_context():
        if app.config.get("TESTING"):
            db.create_all()
            from app.services.seed_service import seed_reference_data
            seed_reference_data()

    return app
