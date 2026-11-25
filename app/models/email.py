from app.extensions import db
from app.models.user import utcnow


class EmailArtifact(db.Model):
    __tablename__ = "email_artifacts"

    id = db.Column(db.Integer, primary_key=True)
    investigation_id = db.Column(
        db.Integer, db.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_type = db.Column(db.String(32), nullable=False)  # eml_upload | raw_text
    original_filename = db.Column(db.String(255), nullable=True)
    storage_path = db.Column(db.String(512), nullable=False)
    sha256 = db.Column(db.String(64), nullable=False, index=True)
    md5 = db.Column(db.String(32), nullable=False)
    sha1 = db.Column(db.String(40), nullable=False)
    size_bytes = db.Column(db.Integer, nullable=False, default=0)

    subject = db.Column(db.Text, nullable=True)
    sender_raw = db.Column(db.Text, nullable=True)
    sender_email = db.Column(db.String(255), nullable=True, index=True)
    sender_display_name = db.Column(db.String(255), nullable=True)
    sender_domain = db.Column(db.String(255), nullable=True, index=True)
    reply_to = db.Column(db.Text, nullable=True)
    return_path = db.Column(db.Text, nullable=True)
    to_addresses_json = db.Column(db.JSON, nullable=False, default=list)
    cc_addresses_json = db.Column(db.JSON, nullable=False, default=list)
    bcc_addresses_json = db.Column(db.JSON, nullable=False, default=list)
    message_id = db.Column(db.String(512), nullable=True, index=True)
    email_date = db.Column(db.String(128), nullable=True)
    mime_version = db.Column(db.String(64), nullable=True)
    content_type = db.Column(db.String(128), nullable=True)
    content_transfer_encoding = db.Column(db.String(64), nullable=True)
    charset = db.Column(db.String(64), nullable=True)

    body_text = db.Column(db.Text, nullable=True)
    body_html_sanitized = db.Column(db.Text, nullable=True)
    is_multipart = db.Column(db.Boolean, nullable=False, default=False)
    is_malformed = db.Column(db.Boolean, nullable=False, default=False)
    malformed_reasons_json = db.Column(db.JSON, nullable=False, default=list)
    is_duplicate_of_id = db.Column(
        db.Integer, db.ForeignKey("email_artifacts.id", ondelete="SET NULL"), nullable=True
    )
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    investigation = db.relationship("Investigation", back_populates="email_artifacts")
    headers = db.relationship(
        "EmailHeader",
        back_populates="email_artifact",
        cascade="all, delete-orphan",
        order_by="EmailHeader.position.asc()",
    )
    attachments = db.relationship(
        "Attachment", back_populates="email_artifact", cascade="all, delete-orphan", lazy="dynamic"
    )
    duplicate_of = db.relationship("EmailArtifact", remote_side=[id])


class EmailHeader(db.Model):
    __tablename__ = "email_headers"

    id = db.Column(db.Integer, primary_key=True)
    email_artifact_id = db.Column(
        db.Integer, db.ForeignKey("email_artifacts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    header_name = db.Column(db.String(128), nullable=False, index=True)
    header_value = db.Column(db.Text, nullable=False)
    position = db.Column(db.Integer, nullable=False, default=0)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    email_artifact = db.relationship("EmailArtifact", back_populates="headers")


class Attachment(db.Model):
    __tablename__ = "attachments"

    id = db.Column(db.Integer, primary_key=True)
    investigation_id = db.Column(
        db.Integer, db.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=True, index=True
    )
    email_artifact_id = db.Column(
        db.Integer, db.ForeignKey("email_artifacts.id", ondelete="CASCADE"), nullable=True, index=True
    )
    filename = db.Column(db.String(255), nullable=False)
    sanitized_filename = db.Column(db.String(255), nullable=False)
    size_bytes = db.Column(db.Integer, nullable=False, default=0)
    declared_mime_type = db.Column(db.String(128), nullable=True)
    detected_mime_type = db.Column(db.String(128), nullable=True)
    extension = db.Column(db.String(32), nullable=True)
    detected_signature = db.Column(db.String(128), nullable=True)
    extension_mismatch = db.Column(db.Boolean, nullable=False, default=False)
    double_extension = db.Column(db.Boolean, nullable=False, default=False)
    is_archive = db.Column(db.Boolean, nullable=False, default=False)
    has_embedded_executable = db.Column(db.Boolean, nullable=False, default=False)
    is_suspicious = db.Column(db.Boolean, nullable=False, default=False)
    sha256 = db.Column(db.String(64), nullable=False, index=True)
    md5 = db.Column(db.String(32), nullable=False)
    sha1 = db.Column(db.String(40), nullable=False)
    storage_path = db.Column(db.String(512), nullable=False)
    yara_matches_json = db.Column(db.JSON, nullable=False, default=list)
    archive_contents_json = db.Column(db.JSON, nullable=False, default=list)
    analysis_summary_json = db.Column(db.JSON, nullable=False, default=dict)
    analysis_status = db.Column(db.String(32), nullable=False, default="completed")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    investigation = db.relationship("Investigation", back_populates="attachments")
    email_artifact = db.relationship("EmailArtifact", back_populates="attachments")
