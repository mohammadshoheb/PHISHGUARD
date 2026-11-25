from functools import wraps
from flask import abort, flash, jsonify, redirect, request, url_for
from flask_login import current_user


def _wants_json() -> bool:
    return request.path.startswith("/api/") or request.accept_mimetypes.best == "application/json"


def roles_required(*roles):
    """Enforce authentication and role membership for routes and APIs."""

    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if not current_user.is_authenticated:
                if _wants_json():
                    return jsonify({"error": "Authentication required."}), 401
                return redirect(url_for("auth.login", next=request.full_path))
            if not current_user.is_active:
                if _wants_json():
                    return jsonify({"error": "Account deactivated."}), 403
                abort(403)
            if roles and current_user.role not in roles:
                if _wants_json():
                    return jsonify({"error": "Insufficient permissions for this action."}), 403
                flash("You do not have permission to access this resource.", "danger")
                abort(403)
            return f(*args, **kwargs)

        return wrapper

    return decorator


def admin_required(f):
    return roles_required("Administrator")(f)


def analyst_required(f):
    return roles_required("Administrator", "SOC Analyst")(f)
