import base64
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

import requests
from flask import current_app

from app.extensions import db
from app.models.intelligence import APIConfiguration, ThreatIntelligenceResult
from app.models.ioc import IOC
from app.utils.crypto import decrypt_secret


def _get_provider_config(provider: str) -> Optional[APIConfiguration]:
    return APIConfiguration.query.filter_by(provider=provider).first()


def _get_api_key(config: APIConfiguration) -> Optional[str]:
    return decrypt_secret(config.encrypted_api_key) if config and config.encrypted_api_key else None


def _request_with_retry(method: str, url: str, timeout: int, max_retries: int = 2, **kwargs) -> requests.Response:
    last_exc: Optional[Exception] = None
    for attempt in range(max_retries + 1):
        try:
            resp = requests.request(method, url, timeout=timeout, **kwargs)
            if resp.status_code == 429 and attempt < max_retries:
                time.sleep(1.0 * (attempt + 1))
                continue
            return resp
        except requests.RequestException as exc:
            last_exc = exc
            if attempt < max_retries:
                time.sleep(0.5 * (attempt + 1))
                continue
            raise
    raise last_exc  # pragma: no cover


def _check_cache(provider: str, indicator_type: str, indicator_value: str) -> Optional[ThreatIntelligenceResult]:
    now = datetime.now(timezone.utc)
    cached = (
        ThreatIntelligenceResult.query.filter_by(
            provider=provider,
            indicator_type=indicator_type,
            indicator_value=indicator_value,
            status="success",
        )
        .filter(ThreatIntelligenceResult.expires_at > now)
        .order_by(ThreatIntelligenceResult.queried_at.desc())
        .first()
    )
    return cached


def _record_usage(config: APIConfiguration) -> None:
    config.requests_today = (config.requests_today or 0) + 1
    config.requests_total = (config.requests_total or 0) + 1


def query_virustotal(indicator_type: str, value: str, config: APIConfiguration, api_key: str) -> Dict[str, Any]:
    headers = {"x-apikey": api_key, "Accept": "application/json"}
    base = config.base_url.rstrip("/")
    timeout = config.timeout_seconds or 10

    if indicator_type in ("sha256", "md5", "sha1"):
        endpoint = f"{base}/files/{value}"
    elif indicator_type == "domain":
        endpoint = f"{base}/domains/{value}"
    elif indicator_type in ("ipv4", "ipv6"):
        endpoint = f"{base}/ip_addresses/{value}"
    elif indicator_type == "url":
        url_id = base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")
        endpoint = f"{base}/urls/{url_id}"
    else:
        return {"status": "error", "verdict": "unknown", "error_message": f"Unsupported indicator type for VirusTotal: {indicator_type}"}

    resp = _request_with_retry("GET", endpoint, timeout=timeout, headers=headers)
    if resp.status_code == 404:
        return {"status": "success", "verdict": "unknown", "malicious_count": 0, "total_engines": 0, "summary": {"note": "Indicator not found in VirusTotal dataset"}}
    if resp.status_code == 429:
        return {"status": "rate_limited", "verdict": "unknown", "error_message": "VirusTotal API rate limit exceeded (HTTP 429)."}
    if resp.status_code in (401, 403):
        return {"status": "error", "verdict": "error", "error_message": "VirusTotal authentication failed (check API key)."}
    if resp.status_code >= 400:
        return {"status": "error", "verdict": "error", "error_message": f"VirusTotal returned HTTP {resp.status_code}"}

    payload = resp.json()
    stats = payload.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    total = sum(int(v) for v in stats.values() if isinstance(v, (int, float)))
    verdict = "malicious" if malicious >= 2 else ("suspicious" if (malicious == 1 or suspicious >= 2) else "clean")
    return {
        "status": "success",
        "verdict": verdict,
        "malicious_count": malicious,
        "total_engines": total,
        "confidence_score": round((malicious / total), 2) if total else 0.0,
        "summary": {"stats": stats},
    }


def query_urlhaus(indicator_type: str, value: str, config: APIConfiguration, api_key: Optional[str]) -> Dict[str, Any]:
    base = config.base_url.rstrip("/")
    timeout = config.timeout_seconds or 10
    headers = {"Accept": "application/json"}
    if api_key:
        headers["Auth-Key"] = api_key

    if indicator_type == "url":
        endpoint = f"{base}/url/"
        data = {"url": value}
    elif indicator_type in ("domain", "hostname"):
        endpoint = f"{base}/host/"
        data = {"host": value}
    elif indicator_type in ("sha256", "md5"):
        endpoint = f"{base}/payload/"
        data = {f"{indicator_type}_hash": value}
    else:
        return {"status": "error", "verdict": "unknown", "error_message": f"Unsupported indicator type for URLhaus: {indicator_type}"}

    resp = _request_with_retry("POST", endpoint, timeout=timeout, data=data, headers=headers)
    if resp.status_code == 429:
        return {"status": "rate_limited", "verdict": "unknown", "error_message": "URLhaus rate limit exceeded."}
    if resp.status_code >= 400:
        return {"status": "error", "verdict": "error", "error_message": f"URLhaus returned HTTP {resp.status_code}"}

    payload = resp.json()
    q_status = payload.get("query_status", "")
    if q_status in ("no_results", "invalid_url", "invalid_host"):
        return {"status": "success", "verdict": "clean", "malicious_count": 0, "total_engines": 1, "summary": {"query_status": q_status}}
    if q_status == "ok":
        threat = payload.get("threat") or payload.get("url_status") or "malware"
        return {
            "status": "success",
            "verdict": "malicious",
            "malicious_count": 1,
            "total_engines": 1,
            "confidence_score": 0.9,
            "summary": {"query_status": q_status, "threat": threat, "tags": payload.get("tags")},
        }
    return {"status": "success", "verdict": "unknown", "malicious_count": 0, "total_engines": 1, "summary": payload}


def query_abuseipdb(indicator_type: str, value: str, config: APIConfiguration, api_key: str) -> Dict[str, Any]:
    if indicator_type not in ("ipv4", "ipv6"):
        return {"status": "error", "verdict": "unknown", "error_message": "AbuseIPDB only supports IPv4/IPv6 indicators."}
    base = config.base_url.rstrip("/")
    timeout = config.timeout_seconds or 10
    headers = {"Key": api_key, "Accept": "application/json"}
    resp = _request_with_retry(
        "GET", f"{base}/check", timeout=timeout, headers=headers, params={"ipAddress": value, "maxAgeInDays": "90"}
    )
    if resp.status_code == 429:
        return {"status": "rate_limited", "verdict": "unknown", "error_message": "AbuseIPDB rate limit exceeded."}
    if resp.status_code in (401, 403):
        return {"status": "error", "verdict": "error", "error_message": "AbuseIPDB authentication failed."}
    if resp.status_code >= 400:
        return {"status": "error", "verdict": "error", "error_message": f"AbuseIPDB returned HTTP {resp.status_code}"}

    data = resp.json().get("data", {})
    score = int(data.get("abuseConfidenceScore", 0))
    verdict = "malicious" if score >= 75 else ("suspicious" if score >= 25 else "clean")
    return {
        "status": "success",
        "verdict": verdict,
        "malicious_count": 1 if score >= 25 else 0,
        "total_engines": 1,
        "confidence_score": round(score / 100.0, 2),
        "summary": {
            "abuseConfidenceScore": score,
            "totalReports": data.get("totalReports", 0),
            "countryCode": data.get("countryCode"),
            "isp": data.get("isp"),
        },
    }


def query_google_safe_browsing(indicator_type: str, value: str, config: APIConfiguration, api_key: str) -> Dict[str, Any]:
    if indicator_type != "url":
        return {"status": "error", "verdict": "unknown", "error_message": "Google Safe Browsing only checks URLs."}
    base = config.base_url.rstrip("/")
    timeout = config.timeout_seconds or 10
    endpoint = f"{base}/threatMatches:find?key={api_key}"
    body = {
        "client": {"clientId": "phishguard-soc", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": value}],
        },
    }
    resp = _request_with_retry("POST", endpoint, timeout=timeout, json=body)
    if resp.status_code == 429:
        return {"status": "rate_limited", "verdict": "unknown", "error_message": "Google Safe Browsing rate limit exceeded."}
    if resp.status_code in (400, 401, 403):
        return {"status": "error", "verdict": "error", "error_message": f"Google Safe Browsing error HTTP {resp.status_code}"}
    if resp.status_code >= 400:
        return {"status": "error", "verdict": "error", "error_message": f"Google Safe Browsing returned HTTP {resp.status_code}"}

    matches = resp.json().get("matches", [])
    verdict = "malicious" if matches else "clean"
    return {
        "status": "success",
        "verdict": verdict,
        "malicious_count": len(matches),
        "total_engines": 1,
        "confidence_score": 0.95 if matches else 0.0,
        "summary": {"matches": matches},
    }


def lookup_indicator(
    provider: str,
    indicator_type: str,
    indicator_value: str,
    investigation_id: Optional[int] = None,
    ioc_id: Optional[int] = None,
    use_cache: bool = True,
) -> ThreatIntelligenceResult:
    """
    Query a configured Threat Intelligence provider cleanly with caching, error handling, and DB persistence.
    Never fabricates successful TI results when unconfigured or offline.
    """
    config = _get_provider_config(provider)
    if not config or not config.is_enabled:
        res = ThreatIntelligenceResult(
            investigation_id=investigation_id,
            ioc_id=ioc_id,
            provider=provider,
            indicator_type=indicator_type,
            indicator_value=indicator_value,
            verdict="unknown",
            status="unconfigured",
            error_message=f"{provider} integration is disabled or not configured.",
            raw_summary_json={},
        )
        db.session.add(res)
        db.session.commit()
        return res

    api_key = _get_api_key(config)
    if provider != "urlhaus" and not api_key:
        res = ThreatIntelligenceResult(
            investigation_id=investigation_id,
            ioc_id=ioc_id,
            provider=provider,
            indicator_type=indicator_type,
            indicator_value=indicator_value,
            verdict="unknown",
            status="unconfigured",
            error_message=f"No API key configured for {config.display_name}.",
            raw_summary_json={},
        )
        db.session.add(res)
        db.session.commit()
        return res

    if use_cache:
        cached = _check_cache(provider, indicator_type, indicator_value)
        if cached:
            clone = ThreatIntelligenceResult(
                investigation_id=investigation_id,
                ioc_id=ioc_id,
                provider=provider,
                indicator_type=indicator_type,
                indicator_value=indicator_value,
                verdict=cached.verdict,
                malicious_count=cached.malicious_count,
                total_engines=cached.total_engines,
                confidence_score=cached.confidence_score,
                raw_summary_json=cached.raw_summary_json,
                is_cached=True,
                status="success",
                expires_at=cached.expires_at,
            )
            db.session.add(clone)
            db.session.commit()
            return clone

    ttl = current_app.config.get("TI_CACHE_TTL_SECONDS", 3600) if current_app else 3600
    try:
        if provider == "virustotal":
            out = query_virustotal(indicator_type, indicator_value, config, api_key)
        elif provider == "urlhaus":
            out = query_urlhaus(indicator_type, indicator_value, config, api_key)
        elif provider == "abuseipdb":
            out = query_abuseipdb(indicator_type, indicator_value, config, api_key)
        elif provider == "google_safe_browsing":
            out = query_google_safe_browsing(indicator_type, indicator_value, config, api_key)
        else:
            out = {"status": "error", "verdict": "error", "error_message": f"Unknown provider: {provider}"}
        _record_usage(config)
    except requests.Timeout:
        out = {"status": "error", "verdict": "error", "error_message": f"{config.display_name} request timed out."}
    except requests.RequestException as exc:
        out = {"status": "error", "verdict": "error", "error_message": f"Network error: {exc.__class__.__name__}"}

    res = ThreatIntelligenceResult(
        investigation_id=investigation_id,
        ioc_id=ioc_id,
        provider=provider,
        indicator_type=indicator_type,
        indicator_value=indicator_value,
        verdict=out.get("verdict", "unknown"),
        malicious_count=out.get("malicious_count", 0),
        total_engines=out.get("total_engines", 0),
        confidence_score=out.get("confidence_score"),
        raw_summary_json=out.get("summary", {}),
        is_cached=False,
        status=out.get("status", "error"),
        error_message=out.get("error_message"),
        expires_at=datetime.now(timezone.utc) + timedelta(seconds=ttl) if out.get("status") == "success" else None,
    )
    db.session.add(res)

    # Update IOC reputation if external TI confirms malicious/suspicious
    if ioc_id and res.status == "success" and res.verdict in ("malicious", "suspicious"):
        ioc = db.session.get(IOC, ioc_id)
        if ioc:
            if res.verdict == "malicious" or ioc.reputation == "unknown":
                ioc.reputation = res.verdict

    db.session.commit()
    return res


def test_provider_connectivity(provider: str) -> Dict[str, Any]:
    """Perform a safe connectivity check against the configured TI provider."""
    config = _get_provider_config(provider)
    if not config:
        return {"ok": False, "message": "Provider not found."}
    api_key = _get_api_key(config)
    if provider != "urlhaus" and not api_key:
        config.last_tested_at = datetime.now(timezone.utc)
        config.last_test_status = "unconfigured"
        config.last_test_message = "API key is not configured."
        db.session.commit()
        return {"ok": False, "message": config.last_test_message}

    try:
        if provider == "virustotal":
            out = query_virustotal("domain", "example.com", config, api_key)
        elif provider == "urlhaus":
            out = query_urlhaus("domain", "example.com", config, api_key)
        elif provider == "abuseipdb":
            out = query_abuseipdb("ipv4", "8.8.8.8", config, api_key)
        elif provider == "google_safe_browsing":
            out = query_google_safe_browsing("url", "https://example.com/", config, api_key)
        else:
            out = {"status": "error", "error_message": "Unknown provider"}
    except requests.RequestException as exc:
        out = {"status": "error", "error_message": f"Network error: {exc.__class__.__name__}"}

    ok = out.get("status") == "success"
    config.last_tested_at = datetime.now(timezone.utc)
    config.last_test_status = "connected" if ok else out.get("status", "error")
    config.last_test_message = "Connectivity verified." if ok else (out.get("error_message") or "Check failed.")
    db.session.commit()
    return {"ok": ok, "message": config.last_test_message}
