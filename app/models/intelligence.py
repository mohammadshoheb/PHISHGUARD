from app.extensions import db
from app.models.user import utcnow


class MITRETechnique(db.Model):
    __tablename__ = "mitre_techniques"

    id = db.Column(db.Integer, primary_key=True)
    technique_id = db.Column(db.String(24), unique=True, nullable=False, index=True)
    name = db.Column(db.String(160), nullable=False)
    tactic = db.Column(db.String(80), nullable=False, index=True)
    description = db.Column(db.Text, nullable=False)
    url = db.Column(db.String(255), nullable=False)
    is_subtechnique = db.Column(db.Boolean, nullable=False, default=False)
    parent_id = db.Column(db.String(24), nullable=True)

    investigation_links = db.relationship(
        "InvestigationMITRE", back_populates="technique", cascade="all, delete-orphan", lazy="dynamic"
    )


class InvestigationMITRE(db.Model):
    __tablename__ = "investigation_mitre"

    id = db.Column(db.Integer, primary_key=True)
    investigation_id = db.Column(
        db.Integer, db.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    technique_id_fk = db.Column(
        db.Integer, db.ForeignKey("mitre_techniques.id", ondelete="CASCADE"), nullable=False, index=True
    )
    confidence = db.Column(db.String(16), nullable=False, default="Medium")  # Low, Medium, High
    evidence_summary = db.Column(db.Text, nullable=False)
    evidence_json = db.Column(db.JSON, nullable=False, default=list)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    __table_args__ = (
        db.UniqueConstraint("investigation_id", "technique_id_fk", name="uq_investigation_mitre"),
    )

    investigation = db.relationship("Investigation", back_populates="mitre_mappings")
    technique = db.relationship("MITRETechnique", back_populates="investigation_links")


class ThreatIntelligenceResult(db.Model):
    __tablename__ = "threat_intelligence_results"

    id = db.Column(db.Integer, primary_key=True)
    investigation_id = db.Column(
        db.Integer, db.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=True, index=True
    )
    ioc_id = db.Column(db.Integer, db.ForeignKey("iocs.id", ondelete="CASCADE"), nullable=True, index=True)
    provider = db.Column(db.String(40), nullable=False, index=True)
    indicator_type = db.Column(db.String(24), nullable=False, index=True)
    indicator_value = db.Column(db.String(512), nullable=False, index=True)
    verdict = db.Column(db.String(24), nullable=False, default="unknown")
    malicious_count = db.Column(db.Integer, nullable=False, default=0)
    total_engines = db.Column(db.Integer, nullable=False, default=0)
    confidence_score = db.Column(db.Float, nullable=True)
    raw_summary_json = db.Column(db.JSON, nullable=False, default=dict)
    is_cached = db.Column(db.Boolean, nullable=False, default=False)
    status = db.Column(db.String(24), nullable=False, default="success")
    error_message = db.Column(db.String(512), nullable=True)
    queried_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=True)

    investigation = db.relationship("Investigation", back_populates="ti_results")
    ioc = db.relationship("IOC", back_populates="ti_results")


class APIConfiguration(db.Model):
    __tablename__ = "api_configurations"

    id = db.Column(db.Integer, primary_key=True)
    provider = db.Column(db.String(40), unique=True, nullable=False, index=True)
    display_name = db.Column(db.String(80), nullable=False)
    encrypted_api_key = db.Column(db.Text, nullable=True)
    base_url = db.Column(db.String(255), nullable=False)
    is_enabled = db.Column(db.Boolean, nullable=False, default=False)
    rate_limit_per_minute = db.Column(db.Integer, nullable=False, default=4)
    timeout_seconds = db.Column(db.Integer, nullable=False, default=10)
    last_tested_at = db.Column(db.DateTime(timezone=True), nullable=True)
    last_test_status = db.Column(db.String(32), nullable=True)
    last_test_message = db.Column(db.String(255), nullable=True)
    requests_today = db.Column(db.Integer, nullable=False, default=0)
    requests_total = db.Column(db.Integer, nullable=False, default=0)
    updated_by_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    updated_by = db.relationship("User")


class ScoringRule(db.Model):
    __tablename__ = "scoring_rules"

    id = db.Column(db.Integer, primary_key=True)
    rule_key = db.Column(db.String(64), unique=True, nullable=False, index=True)
    name = db.Column(db.String(128), nullable=False)
    category = db.Column(db.String(64), nullable=False, index=True)
    description = db.Column(db.Text, nullable=False)
    weight = db.Column(db.Integer, nullable=False, default=10)
    is_enabled = db.Column(db.Boolean, nullable=False, default=True)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)
