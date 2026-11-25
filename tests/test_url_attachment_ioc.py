from app.models.ioc import IOC
from app.services.attachment_service import analyze_attachment_bytes
from app.services.email_service import parse_raw_email
from app.services.investigation_service import create_investigation_from_email
from app.services.ioc_service import validate_and_normalize_ioc
from app.services.url_service import analyze_url, extract_urls_from_email
from app.utils.security import is_safe_archive_member, resolve_and_validate_url
from tests.fixtures.emails import (
    build_email_with_attachments,
    build_multi_url_email,
    build_phishing_email,
)


def test_url_extraction_and_intelligence(app):
    parsed = parse_raw_email(build_multi_url_email())
    urls = extract_urls_from_email(parsed["body_text"], parsed["body_html_raw"])
    assert len(urls) == 4

    results = [analyze_url(u, inspect_redirects=False) for u in urls]
    assert any(r["is_punycode"] for r in results)
    assert any(r["is_shortener"] for r in results)
    assert any(r["is_ip_url"] for r in results)
    assert any(r["lookalike_target"] == "microsoft.com" for r in results)
    assert any(r["has_credential_pattern"] for r in results)


def test_ssrf_and_private_ip_protection(app):
    for bad_url in [
        "http://127.0.0.1/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5:8080/internal",
        "http://localhost/secret",
        "file:///etc/passwd",
    ]:
        ok, err, _, _ = resolve_and_validate_url(bad_url)
        assert ok is False
        assert err is not None


def test_attachment_static_analysis_yara_and_archive_safety(app):
    parsed = parse_raw_email(build_email_with_attachments())
    assert len(parsed["attachments_raw"]) == 3

    results = [
        analyze_attachment_bytes(a["filename"], a["data"], a["declared_mime_type"], persist=True)
        for a in parsed["attachments_raw"]
    ]
    pe_att = next(r for r in results if r["filename"] == "invoice.pdf.exe")
    assert pe_att["double_extension"] is True
    assert pe_att["extension_mismatch"] is False
    assert pe_att["has_embedded_executable"] is True
    assert len(pe_att["sha256"]) == 64
    assert any(m["rule"] == "Suspicious_PE_Executable_Header" for m in pe_att["yara_matches"])

    html_att = next(r for r in results if r["filename"] == "login_form.html")
    assert any(m["rule"] == "Phish_HTML_Credential_Harvesting" for m in html_att["yara_matches"])

    zip_att = next(r for r in results if r["filename"] == "docs.zip")
    assert zip_att["is_archive"] is True
    assert zip_att["has_embedded_executable"] is True
    assert len(zip_att["archive_contents"]) == 1

    assert is_safe_archive_member("../../etc/passwd") is False
    assert is_safe_archive_member("C:\\Windows\\system32\\cmd.exe") is False
    assert is_safe_archive_member("docs/report.pdf") is True


def test_ioc_validation_prevents_false_positives(app):
    assert validate_and_normalize_ioc("domain", "report.pdf") is None
    assert validate_and_normalize_ioc("domain", "EVIL-DROP.XYZ") == "evil-drop.xyz"
    assert validate_and_normalize_ioc("ipv4", "999.999.1.1") is None
    assert validate_and_normalize_ioc("ipv4", "203.0.113.55") == "203.0.113.55"
    assert validate_and_normalize_ioc("ipv6", "2001:0db8:0000:0000:0000:0000:0000:0001") == "2001:db8::1"
    assert validate_and_normalize_ioc("sha256", "not-a-hash") is None


def test_end_to_end_investigation_scoring_mitre_and_dedup(app, users):
    with app.app_context():
        raw = build_phishing_email()
        inv1 = create_investigation_from_email(raw, "eml_upload", users["analyst"], original_filename="phish.eml")
        assert inv1.case_id.startswith("PG-")
        assert inv1.threat_score >= 60
        assert inv1.severity in ("High", "Critical")
        assert inv1.mitre_mappings.count() >= 1
        assert IOC.query.count() >= 4

        # Duplicate detection check
        inv2 = create_investigation_from_email(raw, "raw_text", users["analyst"])
        art2 = inv2.email_artifacts.first()
        assert art2.is_duplicate_of_id == inv1.email_artifacts.first().id
