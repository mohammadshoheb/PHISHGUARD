from flask import Blueprint, render_template, request
from flask_login import login_required

from app.extensions import db
from app.models.ioc import IOC, InvestigationIOC

iocs_bp = Blueprint("iocs", __name__, url_prefix="/iocs")


@iocs_bp.route("")
@login_required
def explorer():
    q = (request.args.get("q") or "").strip()
    ioc_type = request.args.get("type", "All")
    reputation = request.args.get("reputation", "All")

    query = IOC.query
    if q:
        query = query.filter(IOC.normalized_value.ilike(f"%{q}%"))
    if ioc_type != "All":
        query = query.filter(IOC.ioc_type == ioc_type)
    if reputation != "All":
        query = query.filter(IOC.reputation == reputation)

    iocs = query.order_by(IOC.last_seen_at.desc()).limit(250).all()
    return render_template(
        "iocs/explorer.html",
        iocs=iocs,
        q=q,
        ioc_type=ioc_type,
        reputation=reputation,
        valid_types=IOC.VALID_TYPES,
        valid_reputations=IOC.VALID_REPUTATIONS,
    )


@iocs_bp.route("/<int:ioc_id>")
@login_required
def detail(ioc_id: int):
    ioc = db.get_or_404(IOC, ioc_id)
    links = ioc.investigation_links.order_by(InvestigationIOC.created_at.desc()).all()
    ti_results = ioc.ti_results.order_by(db.desc("queried_at")).all()
    return render_template("iocs/detail.html", ioc=ioc, links=links, ti_results=ti_results)
