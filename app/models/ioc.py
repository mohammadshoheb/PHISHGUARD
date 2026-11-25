from app.extensions import db
from app.models.user import utcnow


class IOC(db.Model):
    __tablename__ = "iocs"

    VALID_TYPES = ("ipv4", "ipv6", "domain", "url", "email", "sha256", "md5", "sha1", "hostname")
    VALID_REPUTATIONS = ("unknown", "clean", "suspicious", "malicious")

    id = db.Column(db.Integer, primary_key=True)
    ioc_type = db.Column(db.String(24), nullable=False, index=True)
    value = db.Column(db.Text, nullable=False)
    normalized_value = db.Column(db.String(512), nullable=False, index=True)
    reputation = db.Column(db.String(24), nullable=False, default="unknown", index=True)
    confidence = db.Column(db.Float, nullable=False, default=0.5)
    metadata_json = db.Column(db.JSON, nullable=False, default=dict)
    first_seen_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    last_seen_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    __table_args__ = (
        db.UniqueConstraint("ioc_type", "normalized_value", name="uq_ioc_type_normalized"),
    )

    investigation_links = db.relationship(
        "InvestigationIOC", back_populates="ioc", cascade="all, delete-orphan", lazy="dynamic"
    )
    ti_results = db.relationship(
        "ThreatIntelligenceResult", back_populates="ioc", cascade="all, delete-orphan", lazy="dynamic"
    )


class InvestigationIOC(db.Model):
    __tablename__ = "investigation_iocs"

    id = db.Column(db.Integer, primary_key=True)
    investigation_id = db.Column(
        db.Integer, db.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    ioc_id = db.Column(db.Integer, db.ForeignKey("iocs.id", ondelete="CASCADE"), nullable=False, index=True)
    source = db.Column(db.String(32), nullable=False, default="body")
    context = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    __table_args__ = (
        db.UniqueConstraint("investigation_id", "ioc_id", "source", name="uq_investigation_ioc_source"),
    )

    investigation = db.relationship("Investigation", back_populates="ioc_links")
    ioc = db.relationship("IOC", back_populates="investigation_links")


class URLAnalysis(db.Model):
    __tablename__ = "url_analyses"

    id = db.Column(db.Integer, primary_key=True)
    investigation_id = db.Column(
        db.Integer, db.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=True, index=True
    )
    ioc_id = db.Column(db.Integer, db.ForeignKey("iocs.id", ondelete="SET NULL"), nullable=True, index=True)
    original_url = db.Column(db.Text, nullable=False)
    normalized_url = db.Column(db.String(1024), nullable=False, index=True)
    scheme = db.Column(db.String(16), nullable=True)
    domain = db.Column(db.String(255), nullable=True, index=True)
    subdomain = db.Column(db.String(255), nullable=True)
    path = db.Column(db.Text, nullable=True)
    is_ip_url = db.Column(db.Boolean, nullable=False, default=False)
    is_shortener = db.Column(db.Boolean, nullable=False, default=False)
    is_punycode = db.Column(db.Boolean, nullable=False, default=False)
    punycode_decoded = db.Column(db.String(255), nullable=True)
    lookalike_target = db.Column(db.String(255), nullable=True)
    lookalike_similarity = db.Column(db.Float, nullable=True)
    has_suspicious_params = db.Column(db.Boolean, nullable=False, default=False)
    has_credential_pattern = db.Column(db.Boolean, nullable=False, default=False)
    redirect_chain_json = db.Column(db.JSON, nullable=False, default=list)
    final_url = db.Column(db.Text, nullable=True)
    redirect_error = db.Column(db.String(255), nullable=True)
    risk_flags_json = db.Column(db.JSON, nullable=False, default=list)
    risk_score = db.Column(db.Integer, nullable=False, default=0)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    investigation = db.relationship("Investigation", back_populates="url_analyses")
    ioc = db.relationship("IOC")
