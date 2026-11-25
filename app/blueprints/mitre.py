from flask import Blueprint, render_template
from flask_login import login_required
from sqlalchemy import func

from app.extensions import db
from app.models.intelligence import InvestigationMITRE, MITRETechnique

mitre_bp = Blueprint("mitre", __name__, url_prefix="/mitre")


@mitre_bp.route("")
@login_required
def overview():
    techniques = MITRETechnique.query.order_by(MITRETechnique.technique_id.asc()).all()
    counts = dict(
        db.session.query(InvestigationMITRE.technique_id_fk, func.count(InvestigationMITRE.id))
        .group_by(InvestigationMITRE.technique_id_fk)
        .all()
    )
    recent_mappings = InvestigationMITRE.query.order_by(InvestigationMITRE.created_at.desc()).limit(30).all()
    return render_template(
        "mitre/overview.html",
        techniques=techniques,
        counts=counts,
        recent_mappings=recent_mappings,
    )
