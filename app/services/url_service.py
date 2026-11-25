import html
import ipaddress
import re
import socket
from contextlib import contextmanager
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, unquote, urljoin, urlparse, urlunparse

import requests
import urllib3.util.connection as urllib3_cn
from flask import current_app

from app.services.email_service import check_lookalike_domain
from app.utils.security import is_public_ip, resolve_and_validate_url

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "adf.ly",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "tiny.cc",
    "rebrand.ly",
    "cli.re",
    "v.gd",
    "lnkd.in",
}

SUSPICIOUS_TLDS = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "xyz",
    "top",
    "work",
    "click",
    "link",
    "zip",
    "mov",
    "buzz",
    "rest",
    "icu",
    "cfd",
    "sbs",
    "ru",
    "su",
}

SUSPICIOUS_QUERY_PARAMS = {
    "redirect",
    "redirect_uri",
    "redirect_url",
    "next",
    "url",
    "target",
    "dest",
    "destination",
    "continue",
    "return",
    "return_to",
    "token",
    "session",
    "auth",
    "login",
    "email",
    "user",
}

CREDENTIAL_PATH_KEYWORDS = (
    "login",
    "signin",
    "sign-in",
    "logon",
    "verify",
    "verification",
    "password",
    "reset",
    "credential",
    "oauth",
    "webmail",
    "banking",
    "update-billing",
    "confirm-account",
    "secure-login",
)

XML_NAMESPACE_ALLOWLIST = {
    "www.w3.org",
    "schemas.microsoft.com",
    "schemas.openxmlformats.org",
    "purl.org",
}

URL_REGEX = re.compile(r"https?://[^\s<>\"'\)\]\},;]+", re.IGNORECASE)
HREF_REGEX = re.compile(r"""(?:href|src)\s*=\s*["'](https?://[^"']+)["']""", re.IGNORECASE)


def normalize_url(raw_url: str) -> str:
    cleaned = html.unescape(raw_url.strip()).rstrip(".,;)>]}")
    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "http").lower()
    netloc = (parsed.netloc or "").lower()
    # Strip default ports
    if netloc.endswith(":80") and scheme == "http":
        netloc = netloc[:-3]
    elif netloc.endswith(":443") and scheme == "https":
        netloc = netloc[:-4]
    path = parsed.path or "/"
    return urlunparse((scheme, netloc, path, parsed.params, parsed.query, ""))


def extract_urls_from_email(body_text: str, body_html_raw: str) -> List[str]:
    candidates: List[str] = []
    seen = set()

    for source in (body_html_raw or "", body_text or ""):
        for match in HREF_REGEX.findall(source) + URL_REGEX.findall(source):
            norm = normalize_url(match)
            parsed = urlparse(norm)
            host = (parsed.hostname or "").lower()
            if not host or host in XML_NAMESPACE_ALLOWLIST:
                continue
            if norm not in seen:
                seen.add(norm)
                candidates.append(norm)
    return candidates


def analyze_url(raw_url: str, inspect_redirects: bool = False) -> Dict[str, Any]:
    """Perform comprehensive static URL & domain analysis, plus optional SSRF-safe redirect inspection."""
    norm = normalize_url(raw_url)
    parsed = urlparse(norm)
    scheme = (parsed.scheme or "").lower()
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    query = parsed.query or ""

    risk_flags: List[str] = []
    risk_score = 0

    # IP-based URL detection
    is_ip_url = False
    try:
        ipaddress.ip_address(hostname)
        is_ip_url = True
        risk_flags.append("URL uses raw IP address instead of domain name")
        risk_score += 25
    except ValueError:
        pass

    # Userinfo @ obfuscation (e.g., https://microsoft.com@evil.com/login)
    if parsed.username or "@" in parsed.netloc:
        risk_flags.append("URL contains '@' userinfo obfuscation")
        risk_score += 25

    # Subdomain parsing
    subdomain = None
    tld = None
    if not is_ip_url and "." in hostname:
        parts = hostname.split(".")
        tld = parts[-1]
        if len(parts) > 2:
            subdomain = ".".join(parts[:-2])
            if len(parts) >= 4:
                risk_flags.append(f"Deeply nested subdomain structure ({len(parts)} labels)")
                risk_score += 10

    # URL shortener
    is_shortener = hostname in URL_SHORTENERS
    if is_shortener:
        risk_flags.append(f"URL uses known shortener service ({hostname})")
        risk_score += 15

    # Punycode / IDN
    is_punycode = "xn--" in hostname
    punycode_decoded = None
    if is_punycode:
        try:
            punycode_decoded = hostname.encode("ascii").decode("idna")
        except Exception:
            punycode_decoded = hostname
        risk_flags.append(f"Punycode / IDN homograph domain detected ({punycode_decoded})")
        risk_score += 22

    # Lookalike domain check
    lookalike = check_lookalike_domain(hostname)
    lookalike_target = None
    lookalike_similarity = None
    if lookalike:
        lookalike_target = lookalike["official_domain"]
        lookalike_similarity = lookalike["similarity"]
        risk_flags.append(lookalike["reason"])
        risk_score += 25

    # Suspicious TLD
    if tld and tld in SUSPICIOUS_TLDS:
        risk_flags.append(f"High-risk or abused TLD (.{tld})")
        risk_score += 12

    # URL encoding / double encoding
    if "%25" in raw_url or raw_url.count("%") >= 5:
        risk_flags.append("Heavy or double URL percent-encoding detected")
        risk_score += 10

    # Suspicious parameters
    qs = parse_qs(query, keep_blank_values=True)
    matched_params = [k for k in qs.keys() if k.lower() in SUSPICIOUS_QUERY_PARAMS]
    has_suspicious_params = len(matched_params) > 0
    if has_suspicious_params:
        risk_flags.append(f"Suspicious redirect/tracking query parameters: {', '.join(matched_params)}")
        risk_score += 12

    # Credential collection patterns
    decoded_path_query = unquote(f"{path}?{query}").lower()
    matched_cred = [kw for kw in CREDENTIAL_PATH_KEYWORDS if kw in decoded_path_query]
    has_credential_pattern = len(matched_cred) > 0
    if has_credential_pattern:
        risk_flags.append(f"Credential-collection URL pattern detected ({', '.join(matched_cred[:3])})")
        risk_score += 15

    # Unencrypted HTTP with credential pattern
    if scheme == "http" and has_credential_pattern:
        risk_flags.append("Unencrypted HTTP transport combined with credential pattern")
        risk_score += 10

    redirect_chain: List[Dict[str, Any]] = []
    final_url = None
    redirect_error = None
    if inspect_redirects:
        redir_res = inspect_url_redirects_safely(norm)
        redirect_chain = redir_res["chain"]
        final_url = redir_res["final_url"]
        redirect_error = redir_res["error"]
        if len(redirect_chain) > 1:
            risk_flags.append(f"URL redirects through {len(redirect_chain) - 1} hop(s) to {final_url}")
            risk_score += 10

    return {
        "original_url": raw_url,
        "normalized_url": norm,
        "scheme": scheme,
        "domain": hostname,
        "subdomain": subdomain,
        "path": path,
        "is_ip_url": is_ip_url,
        "is_shortener": is_shortener,
        "is_punycode": is_punycode,
        "punycode_decoded": punycode_decoded,
        "lookalike_target": lookalike_target,
        "lookalike_similarity": lookalike_similarity,
        "has_suspicious_params": has_suspicious_params,
        "has_credential_pattern": has_credential_pattern,
        "redirect_chain": redirect_chain,
        "final_url": final_url,
        "redirect_error": redirect_error,
        "risk_flags": risk_flags,
        "risk_score": min(100, risk_score),
    }


@contextmanager
def _dns_rebinding_guard():
    """Verify every outbound TCP connection target IP is public at connect time (eliminates TOCTOU DNS rebinding)."""
    orig_create_conn = urllib3_cn.create_connection

    def guarded_create_connection(address, *args, **kwargs):
        host, port = address
        for res in socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM):
            ip = res[4][0]
            if not is_public_ip(ip):
                raise ValueError(f"DNS rebinding / SSRF blocked private IP at connect time: {ip}")
        return orig_create_conn(address, *args, **kwargs)

    urllib3_cn.create_connection = guarded_create_connection
    try:
        yield
    finally:
        urllib3_cn.create_connection = orig_create_conn


def inspect_url_redirects_safely(url: str) -> Dict[str, Any]:
    """
    Follow HTTP redirects hop-by-hop with strict SSRF and DNS-rebinding validation.
    Every hop resolves DNS first, rejects private/reserved IPs, disables implicit redirects,
    enforces connect-time IP checks, and connects with a strict timeout.
    """
    timeout = current_app.config.get("URL_INSPECT_TIMEOUT", 6) if current_app else 6
    max_hops = current_app.config.get("URL_INSPECT_MAX_REDIRECTS", 5) if current_app else 5

    chain: List[Dict[str, Any]] = []
    current_url = url
    error_msg: Optional[str] = None

    for hop in range(1, max_hops + 1):
        is_safe, err, resolved_ips, _ = resolve_and_validate_url(current_url)
        if not is_safe:
            error_msg = err
            chain.append({"hop": hop, "url": current_url, "blocked": True, "reason": err, "resolved_ips": resolved_ips})
            break

        try:
            with _dns_rebinding_guard():
                resp = requests.head(
                    current_url,
                    allow_redirects=False,
                    timeout=timeout,
                    headers={"User-Agent": "PHISHGUARD-SOC-Inspector/1.0"},
                )
            status_code = resp.status_code
            location = resp.headers.get("Location")
            chain.append(
                {
                    "hop": hop,
                    "url": current_url,
                    "status_code": status_code,
                    "location": location,
                    "resolved_ips": resolved_ips,
                    "blocked": False,
                }
            )
            if status_code in (301, 302, 303, 307, 308) and location:
                current_url = normalize_url(urljoin(current_url, location))
            else:
                break
        except ValueError as exc:
            error_msg = str(exc)
            chain.append({"hop": hop, "url": current_url, "blocked": True, "reason": error_msg, "resolved_ips": resolved_ips})
            break
        except requests.RequestException as exc:
            error_msg = f"Network inspection failed: {exc.__class__.__name__}"
            chain.append({"hop": hop, "url": current_url, "error": error_msg, "resolved_ips": resolved_ips})
            break

    return {
        "chain": chain,
        "final_url": current_url,
        "error": error_msg,
    }
