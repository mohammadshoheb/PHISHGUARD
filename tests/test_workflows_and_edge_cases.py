import io
import json
from unittest.mock import patch

import pytest

from app.extensions import db
from app.models.intelligence import ScoringRule
from app.models.investigation import Investigation
from app.models.user import User
from app.services.email_service import parse_raw_email
from app.services.investigation_service import create_investigation_from_email
from app.services.url_service import inspect_url_redirects_safely
from app.utils.security import safe_join_within
from tests.conftest import extract_csrf, login_as
from tests.fixtures.emails import build_phishing_email, build_suspicious_email


def test_suspicious_email_fixture_classification(app, users):
    parsed = parse_raw_email(build_suspicious_email())
    assert parsed["auth_analysis"]["spf"] == "SOFTFAIL"
    assert parsed["auth_analysis"]["dkim"] == "NEUTRAL"
    assert parsed["auth_analysis"]["dmarc"] == "NONE"
    assert parsed["sender_analysis"]["reply_to_mismatch"] is True

    with app.app_context():
        inv = create_investigation_from_email(build_suspicious_email(), "raw_text", users["analyst"])
        assert inv.threat_score >= 20
        assert inv.severity in ("Low", "Medium", "High", "Critical")


def test_case_management_workflow_notes_and_reopen(app, client, users):
    with app.app_context():
        inv = create_investigation_from_email(build_phishing_email(), "eml_upload", users["analyst"])
        case_id = inv.case_id

    login_as(client, "analyst", "AnalystPass123!")
    detail_page = client.get(f"/investigations/{case_id}")
    assert detail_page.status_code == 200
    csrf = extract_csrf(detail_page.data)

    # Update status to Closed & set verdict Malicious
    upd = client.post(
        f"/investigations/{case_id}/update",
        data={"csrf_token": csrf, "status": "Closed", "verdict": "Malicious", "assigned_to_id": users["analyst"]},
        follow_redirects=True,
    )
    assert upd.status_code == 200
    with app.app_context():
        refreshed = Investigation.query.filter_by(case_id=case_id).first()
        assert refreshed.status == "Closed"
        assert refreshed.verdict == "Malicious"
        assert refreshed.closed_at is not None

    # Reopen case
    reopen = client.post(
        f"/investigations/{case_id}/update",
        data={"csrf_token": csrf, "status": "In Progress", "verdict": "Malicious", "assigned_to_id": users["analyst"]},
        follow_redirects=True,
    )
    assert reopen.status_code == 200
    with app.app_context():
        refreshed = Investigation.query.filter_by(case_id=case_id).first()
        assert refreshed.status == "In Progress"
        assert refreshed.closed_at is None

    # Add case note
    note_resp = client.post(
        f"/investigations/{case_id}/notes",
        data={"csrf_token": csrf, "content": "Escalated domain to firewall blocklist."},
        follow_redirects=True,
    )
    assert b"Escalated domain to firewall blocklist." in note_resp.data


def test_standalone_analyzers_and_report_downloads(app, client, users):
    login_as(client, "analyst", "AnalystPass123!")

    # URL Analyzer
    u_get = client.get("/tools/url-analyzer")
    u_csrf = extract_csrf(u_get.data)
    u_post = client.post(
        "/tools/url-analyzer",
        data={"csrf_token": u_csrf, "url": "https://micr0soft.com/login?next=https://evil.tk"},
    )
    assert u_post.status_code == 200
    assert b"Lookalike Domain Match" in u_post.data

    # Attachment Analyzer
    a_get = client.get("/tools/attachment-analyzer")
    a_csrf = extract_csrf(a_get.data)
    a_post = client.post(
        "/tools/attachment-analyzer",
        data={
            "csrf_token": a_csrf,
            "attachment_file": (
                io.BytesIO(b'<form><input type="password">verify your account</form>'),
                "lure.html",
            ),
        },
        content_type="multipart/form-data",
    )
    assert a_post.status_code == 200
    assert b"Phish_HTML_Credential_Harvesting" in a_post.data

    # Create investigation & generate + download PDF/JSON/CSV
    with app.app_context():
        inv = create_investigation_from_email(build_phishing_email(), "eml_upload", users["analyst"])
        case_id = inv.case_id

    for fmt, expected_prefix in [("pdf", b"%PDF"), ("json", b'"platform"'), ("csv", b"case_id,ioc_type")]:
        rep_page = client.get("/reports")
        r_csrf = extract_csrf(rep_page.data)
        client.post(f"/reports/generate/{case_id}", data={"csrf_token": r_csrf, "format": fmt}, follow_redirects=True)

    with app.app_context():
        inv = Investigation.query.filter_by(case_id=case_id).first()
        assert len(inv.reports) == 3
        for r in inv.reports:
            dl = client.get(f"/reports/download/{r.id}")
            assert dl.status_code == 200
            if r.report_format == "pdf":
                assert dl.data.startswith(b"%PDF")
            elif r.report_format == "json":
                assert json.loads(dl.data.decode("utf-8"))["investigation"]["case_id"] == case_id
            elif r.report_format == "csv":
                assert b"case_id,ioc_type" in dl.data


def test_safe_redirect_inspection_blocks_ssrf_hop(app):
    class MockRedirectResp:
        def __init__(self, status_code, location=None):
            self.status_code = status_code
            self.headers = {"Location": location} if location else {}

    with patch("app.services.url_service.resolve_and_validate_url") as mock_val, patch(
        "app.services.url_service.requests.head"
    ) as mock_head:
        # First hop resolves to public IP, redirects to 127.0.0.1 which must be blocked on hop 2
        mock_val.side_effect = [
            (True, None, ["93.184.216.34"], "93.184.216.34"),
            (False, "Private/reserved IP literal blocked by SSRF policy: 127.0.0.1", ["127.0.0.1"], None),
        ]
        mock_head.return_value = MockRedirectResp(302, "http://127.0.0.1/internal")
        res = inspect_url_redirects_safely("https://example.org/redirect")
        assert len(res["chain"]) == 2
        assert res["chain"][1]["blocked"] is True
        assert "SSRF" in res["error"]


def test_admin_settings_api_config_and_dashboard_api(app, client, users):
    login_as(client, "admin", "AdminPass123!")

    # API config save & clear
    cfg_page = client.get("/api-config")
    csrf = extract_csrf(cfg_page.data)
    save_res = client.post(
        "/api-config",
        data={
            "csrf_token": csrf,
            "provider": "virustotal",
            "action": "save",
            "api_key": "SUPER_SECRET_VT_KEY",
            "rate_limit_per_minute": "4",
            "timeout_seconds": "10",
            "is_enabled": "on",
        },
        follow_redirects=True,
    )
    assert save_res.status_code == 200
    assert b"SUPER_SECRET_VT_KEY" not in save_res.data  # Never leak raw key to HTML/JS!

    # Settings: create user & update scoring rule
    set_page = client.get("/settings")
    s_csrf = extract_csrf(set_page.data)
    client.post(
        "/settings",
        data={
            "csrf_token": s_csrf,
            "form_type": "create_user",
            "username": "soc2",
            "full_name": "SOC Two",
            "email": "soc2@phishguard.local",
            "role": User.ROLE_ANALYST,
            "password": "StrongUserPass123",
        },
        follow_redirects=True,
    )
    with app.app_context():
        assert User.query.filter_by(username="soc2").first() is not None
        rule = ScoringRule.query.first()
        r_id = rule.id

    client.post(
        "/settings",
        data={"csrf_token": s_csrf, "form_type": "update_scoring_rules", f"weight_{r_id}": "22", f"enabled_{r_id}": "on"},
        follow_redirects=True,
    )
    with app.app_context():
        assert db.session.get(ScoringRule, r_id).weight == 22

    # Dashboard JSON API
    api_resp = client.get("/api/dashboard/metrics?range=7d&severity=All")
    assert api_resp.status_code == 200
    data = api_resp.get_json()
    assert "cards" in data and "severity_distribution" in data


def test_path_traversal_guard(tmp_path):
    target = safe_join_within(tmp_path, "../../etc/passwd")
    assert target.parent == tmp_path.resolve()
    assert target.name == "etc_passwd"
