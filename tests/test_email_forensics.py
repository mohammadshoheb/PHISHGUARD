from app.services.email_service import parse_authentication_headers, parse_raw_email
from app.services.scoring_service import calculate_threat_score
from tests.fixtures.emails import (
    build_benign_email,
    build_malformed_email,
    build_missing_auth_email,
    build_multipart_utf8_email,
    build_phishing_email,
    build_spoofed_sender_email,
)


def test_benign_rfc5322_parsing_and_auth_pass(app):
    parsed = parse_raw_email(build_benign_email(), "benign.eml")
    assert parsed["subject"] == "Quarterly Architecture Sync Notes"
    assert parsed["sender_email"] == "alice@trustedcorp.com"
    assert parsed["message_id"] == "<sync-20261124@trustedcorp.com>"
    assert parsed["is_malformed"] is False
    assert parsed["auth_analysis"]["spf"] == "PASS"
    assert parsed["auth_analysis"]["dkim"] == "PASS"
    assert parsed["auth_analysis"]["dmarc"] == "PASS"
    assert parsed["routing_analysis"]["hop_count"] == 1
    assert parsed["routing_analysis"]["origin_ip"] == "198.51.100.10"


def test_phishing_email_headers_routing_and_xss_sanitization(app):
    parsed = parse_raw_email(build_phishing_email(), "phish.eml")
    assert parsed["sender_analysis"]["display_spoofing"] is True
    assert parsed["sender_analysis"]["reply_to_mismatch"] is True
    assert parsed["sender_analysis"]["lookalike_domain"] is not None
    assert parsed["auth_analysis"]["spf"] == "FAIL"
    assert parsed["auth_analysis"]["dkim"] == "FAIL"
    assert parsed["auth_analysis"]["dmarc"] == "FAIL"
    assert parsed["routing_analysis"]["hop_count"] == 2
    assert len(parsed["routing_analysis"]["anomalies"]) >= 1
    assert "<script>" not in parsed["body_html_sanitized"]
    assert "alert(" not in parsed["body_html_sanitized"]


def test_missing_authentication_is_not_treated_as_failure(app):
    parsed = parse_raw_email(build_missing_auth_email())
    assert parsed["auth_analysis"]["spf"] == "MISSING"
    assert parsed["auth_analysis"]["dkim"] == "MISSING"
    assert parsed["auth_analysis"]["dmarc"] == "MISSING"

    with app.app_context():
        score = calculate_threat_score(parsed, [], [])
        assert score["threat_score"] == 0
        assert score["severity"] == "Informational"


def test_all_auth_result_states_distinguished(app):
    for raw_state, expected in [
        ("pass", "PASS"),
        ("fail", "FAIL"),
        ("softfail", "SOFTFAIL"),
        ("none", "NONE"),
        ("neutral", "NEUTRAL"),
        ("temperror", "TEMPERROR"),
        ("permerror", "PERMERROR"),
        ("weirdstate", "UNKNOWN"),
    ]:
        res = parse_authentication_headers(
            [("Authentication-Results", f"mx.test; spf={raw_state}; dkim={raw_state}; dmarc={raw_state}")],
            "test.com",
        )
        assert res["spf"] == expected
        assert res["dkim"] == expected
        assert res["dmarc"] == expected


def test_spoofed_sender_detection(app):
    parsed = parse_raw_email(build_spoofed_sender_email())
    assert parsed["sender_analysis"]["display_spoofing"] is True
    assert len(parsed["sender_analysis"]["findings"]) >= 1


def test_malformed_email_detected_safely(app):
    parsed = parse_raw_email(build_malformed_email(), "broken.eml")
    assert parsed["is_malformed"] is True
    assert len(parsed["malformed_reasons"]) >= 2


def test_multipart_utf8_decoding(app):
    parsed = parse_raw_email(build_multipart_utf8_email())
    assert parsed["is_multipart"] is True
    assert "Café update" in parsed["body_text"]
    assert "<strong>HTML part</strong>" in parsed["body_html_sanitized"]
