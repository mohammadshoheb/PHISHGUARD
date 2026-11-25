from app.extensions import db
from app.models.user import utcnow


class Investigation(db.Model):
    __tablename__ = "investigations"

    STATUS_OPEN = "Open"
    STATUS_IN_PROGRESS = "In Progress"
    STATUS_PENDING_REVIEW = "Pending Review"
    STATUS_CLOSED = "Closed"
    VALID_STATUSES = (STATUS_OPEN, STATUS_IN_PROGRESS, STATUS_PENDING_REVIEW, STATUS_CLOSED)

    VERDICT_BENIGN = "Benign"
    VERDICT_SUSPICIOUS = "Suspicious"
    VERDICT_MALICIOUS = "Malicious"
    VERDICT_INCONCLUSIVE = "Inconclusive"
    VALID_VERDICTS = (VERDICT_BENIGN, VERDICT_SUSPICIOUS, VERDICT_MALICIOUS, VERDICT_INCONCLUSIVE)

    SEVERITY_INFO = "Informational"
    SEVERITY_LOW = "Low"
    SEVERITY_MEDIUM = "Medium"
    SEVERITY_HIGH = "High"
    SEVERITY_CRITICAL = "Critical"
    VALID_SEVERITIES = (SEVERITY_INFO, SEVERITY_LOW, SEVERITY_MEDIUM, SEVERITY_HIGH, SEVERITY_CRITICAL)

    id = db.Column(db.Integer, primary_key=True)
    case_id = db.Column(db.String(32), unique=True, nullable=False, index=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(32), nullable=False, default=STATUS_OPEN, index=True)
    verdict = db.Column(db.String(32), nullable=True, index=True)
    threat_score = db.Column(db.Integer, nullable=False, default=0, index=True)
    severity = db.Column(db.String(32), nullable=False, default=SEVERITY_INFO, index=True)
    confidence = db.Column(db.Float, nullable=False, default=0.0)
    assigned_to_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    created_by_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    closed_at = db.Column(db.DateTime(timezone=True), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    assigned_to = db.relationship("User", foreign_keys=[assigned_to_id], back_populates="assigned_investigations")
    created_by = db.relationship("User", foreign_keys=[created_by_id], back_populates="created_investigations")
    email_artifacts = db.relationship(
        "EmailArtifact", back_populates="investigation", cascade="all, delete-orphan", lazy="dynamic"
    )
    attachments = db.relationship(
        "Attachment", back_populates="investigation", cascade="all, delete-orphan", lazy="dynamic"
    )
    case_notes = db.relationship(
        "CaseNote", back_populates="investigation", cascade="all, delete-orphan", order_by="CaseNote.created_at.desc()"
    )
    analysis_results = db.relationship(
        "AnalysisResult", back_populates="investigation", cascade="all, delete-orphan", lazy="dynamic"
    )
    ioc_links = db.relationship(
        "InvestigationIOC", back_populates="investigation", cascade="all, delete-orphan", lazy="dynamic"
    )
    url_analyses = db.relationship(
        "URLAnalysis", back_populates="investigation", cascade="all, delete-orphan", lazy="dynamic"
    )
    mitre_mappings = db.relationship(
        "InvestigationMITRE", back_populates="investigation", cascade="all, delete-orphan", lazy="dynamic"
    )
    ti_results = db.relationship(
        "ThreatIntelligenceResult", back_populates="investigation", cascade="all, delete-orphan", lazy="dynamic"
    )
    reports = db.relationship(
        "Report", back_populates="investigation", cascade="all, delete-orphan", order_by="Report.created_at.desc()"
    )
    audit_logs = db.relationship("AuditLog", back_populates="investigation", lazy="dynamic")


class CaseNote(db.Model):
    __tablename__ = "case_notes"

    id = db.Column(db.Integer, primary_key=True)
    investigation_id = db.Column(
        db.Integer, db.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    author_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    note_type = db.Column(db.String(32), nullable=False, default="analyst_note")
    content = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    investigation = db.relationship("Investigation", back_populates="case_notes")
    author = db.relationship("User", back_populates="case_notes")


class AnalysisResult(db.Model):
    __tablename__ = "analysis_results"

    id = db.Column(db.Integer, primary_key=True)
    investigation_id = db.Column(
        db.Integer, db.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    module_name = db.Column(db.String(64), nullable=False, index=True)
    status = db.Column(db.String(32), nullable=False, default="completed")
    summary = db.Column(db.Text, nullable=True)
    score_contribution = db.Column(db.Integer, nullable=False, default=0)
    details_json = db.Column(db.JSON, nullable=False, default=dict)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    __table_args__ = (
        db.UniqueConstraint("investigation_id", "module_name", name="uq_analysis_investigation_module"),
    )

    investigation = db.relationship("Investigation", back_populates="analysis_results")


class Report(db.Model):
    __tablename__ = "reports"

    id = db.Column(db.Integer, primary_key=True)
    investigation_id = db.Column(
        db.Integer, db.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    generated_by_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    report_format = db.Column(db.String(16), nullable=False, index=True)
    filename = db.Column(db.String(255), nullable=False)
    storage_path = db.Column(db.String(512), nullable=False)
    file_size_bytes = db.Column(db.Integer, nullable=False, default=0)
    sha256 = db.Column(db.String(64), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    investigation = db.relationship("Investigation", back_populates="reports")
    generated_by = db.relationship("User")
