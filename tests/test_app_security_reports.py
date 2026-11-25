import io
from unittest.mock import patch

import requests

from app.extensions import db
from app.models.intelligence import APIConfiguration
from app.models.investigation import CaseNote, Investigation
from app.models.user import AuditLog, LoginHistory, User
from app.services.dashboard_service import get_dashboard_metrics
from app.services.investigation_service import create_investigation_from_email
from app.services.report_service import generate_report
from app.services.threat_intel_service import lookup_indicator
from app.utils.crypto import decrypt_secret, encrypt_secret
from tests.conftest import extract_csrf, login_as
from tests.fixtures.emails import build_benign_email, build_phishing_email


def test_first_admin_setup_and_login_flow(app, client):
    # Before any user exists, dashboard redirects to /auth/setup
    resp = client.get("/", follow_redirects=False)
    assert resp.status_code == 302
    assert "/auth/setup" in resp.location

    setup_page = client.get("/auth/setup")
    csrf = extract_csrf(setup_page.data)
    res = client.post(
        "/auth/setup",
        data={
            "csrf_token": csrf,
            "full_name": "First Admin",
            "username": "firstadmin",
            "email": "first@phishguard.local",
            "password": "StrongAdminPassword123",
            "confirm_password": "StrongAdminPassword123",
        },
        follow_redirects=True,
    )
    assert res.status_code == 200
    assert User.query.count() == 1
    assert User.query.first().role == User.ROLE_ADMIN

    # Subsequent access to /auth/setup redirects to login
    assert "/auth/login" in client.get("/auth/setup", follow_redirects=False).location

    login_resp = login_as(client, "firstadmin", "StrongAdminPassword123")
    assert login_resp.status_code == 200
    assert b"SOC Threat Intelligence Dashboard" in login_resp.data
    assert LoginHistory.query.filter_by(username_attempted="firstadmin", success=True).count() == 1


def test_csrf_and_rbac_enforcement(app, client, users):
    # Unauthenticated POST without CSRF fails
    resp = client.post("/investigations/new", data={"raw_email": "test"})
    assert resp.status_code == 400  # CSRF error

    # Read-only analyst cannot create investigation or access /api-config
    login_as(client, "viewer", "ViewerPass123!")
    assert client.get("/api-config").status_code == 403
    new_page = client.get("/investigations/new")
    assert new_page.status_code == 403

    # Logout and sign in as SOC Analyst: can create investigation, cannot access /api-config
    logout_csrf = extract_csrf(client.get("/").data)
    client.post("/auth/logout", data={"csrf_token": logout_csrf}, follow_redirects=True)

    login_as(client, "analyst", "AnalystPass123!")
    assert client.get("/api-config").status_code == 403

    new_get = client.get("/investigations/new")
    assert new_get.status_code == 200
    csrf = extract_csrf(new_get.data)
    upload_resp = client.post(
        "/investigations/new",
        data={
            "csrf_token": csrf,
            "title": "Uploaded Phish Test",
            "eml_file": (io.BytesIO(build_phishing_email()), "phish.eml"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert upload_resp.status_code == 200
    assert b"Uploaded Phish Test" in upload_resp.data


def test_file_upload_security_rejects_invalid_extension(app, client, users):
    login_as(client, "analyst", "AnalystPass123!")
    csrf = extract_csrf(client.get("/investigations/new").data)
    resp = client.post(
        "/investigations/new",
        data={
            "csrf_token": csrf,
            "eml_file": (io.BytesIO(b"MZevil"), "malware.exe"),
        },
        content_type="multipart/form-data",
    )
    assert resp.status_code == 400
    assert b"Invalid file extension" in resp.data


def test_case_management_reports_and_dashboard_stats(app, client, users):
    with app.app_context():
        inv_phish = create_investigation_from_email(build_phishing_email(), "eml_upload", users["analyst"])
        inv_benign = create_investigation_from_email(build_benign_email(), "eml_upload", users["analyst"])
        inv_benign.verdict = Investigation.VERDICT_BENIGN
        inv_phish.verdict = Investigation.VERDICT_MALICIOUS
        db.session.add(CaseNote(investigation_id=inv_phish.id, author_id=users["analyst"], content="Confirmed phishing lure."))
        db.session.commit()

        pdf_rep = generate_report(inv_phish, "pdf", users["analyst"])
        json_rep = generate_report(inv_phish, "json", users["analyst"])
        csv_rep = generate_report(inv_phish, "csv", users["analyst"])
        assert pdf_rep.file_size_bytes > 500
        assert json_rep.file_size_bytes > 200
        assert csv_rep.file_size_bytes > 50

        metrics = get_dashboard_metrics("30d")
        assert metrics["cards"]["total_investigations"] == 2
        assert metrics["cards"]["total_emails_analyzed"] == 2
        assert metrics["cards"]["malicious_emails"] == 1
        assert metrics["cards"]["benign_emails"] == 1


def test_threat_intel_mocked_and_error_handling_plus_encrypted_keys(app):
    with app.app_context():
        # Unconfigured provider returns unconfigured cleanly (never fabricated)
        unconf = lookup_indicator("virustotal", "domain", "evil-drop.xyz")
        assert unconf.status == "unconfigured"
        assert unconf.verdict == "unknown"

        # Encrypted key roundtrip
        cfg = APIConfiguration.query.filter_by(provider="virustotal").first()
        cfg.encrypted_api_key = encrypt_secret("MOCK_TEST_API_KEY_12345")
        cfg.is_enabled = True
        db.session.commit()
        assert cfg.encrypted_api_key != "MOCK_TEST_API_KEY_12345"
        assert decrypt_secret(cfg.encrypted_api_key) == "MOCK_TEST_API_KEY_12345"

        # Mocked VirusTotal response (clearly mocked for automated testing only)
        class MockResp:
            status_code = 200
            def json(self):
                return {"data": {"attributes": {"last_analysis_stats": {"malicious": 12, "suspicious": 1, "harmless": 50}}}}

        with patch("app.services.threat_intel_service.requests.request", return_value=MockResp()):
            res = lookup_indicator("virustotal", "domain", "evil-drop.xyz", use_cache=False)
            assert res.status == "success"
            assert res.verdict == "malicious"
            assert res.malicious_count == 12

        # Cached hit works without making network call
        cached_res = lookup_indicator("virustotal", "domain", "evil-drop.xyz", use_cache=True)
        assert cached_res.is_cached is True
        assert cached_res.verdict == "malicious"

        # Timeout error handling
        with patch("app.services.threat_intel_service.requests.request", side_effect=requests.Timeout("timed out")):
            err_res = lookup_indicator("virustotal", "domain", "timeout-test.xyz", use_cache=False)
            assert err_res.status == "error"
            assert "timed out" in err_res.error_message


def test_all_12_navigation_pages_load_for_admin(app, client, users):
    login_as(client, "admin", "AdminPass123!")
    routes = [
        "/",
        "/investigations/new",
        "/investigations",
        "/iocs",
        "/tools/url-analyzer",
        "/tools/attachment-analyzer",
        "/threat-intel",
        "/mitre",
        "/reports",
        "/audit-logs",
        "/api-config",
        "/settings",
    ]
    for route in routes:
        r = client.get(route)
        assert r.status_code == 200, f"Route {route} returned {r.status_code}"
    assert AuditLog.query.count() >= 1
