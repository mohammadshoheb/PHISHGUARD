import hashlib
import ipaddress
import os
import re
import socket
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

import bleach
from werkzeug.utils import secure_filename

ALLOWED_HTML_TAGS = [
    "a",
    "abbr",
    "acronym",
    "b",
    "blockquote",
    "br",
    "code",
    "div",
    "em",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "hr",
    "i",
    "li",
    "ol",
    "p",
    "pre",
    "span",
    "strong",
    "table",
    "tbody",
    "td",
    "th",
    "thead",
    "tr",
    "u",
    "ul",
]

ALLOWED_HTML_ATTRIBUTES = {
    "a": ["href", "title"],
    "td": ["colspan", "rowspan"],
    "th": ["colspan", "rowspan"],
}


def sanitize_html(raw_html: Optional[str]) -> str:
    """Sanitize untrusted email HTML strictly to prevent XSS and active content execution."""
    if not raw_html:
        return ""
    # Strip style and script block contents completely before bleach.clean
    cleaned = re.sub(r"(?is)<(script|style|iframe|object|embed|svg|math)[^>]*>.*?</\1>", "", raw_html)
    cleaned = bleach.clean(
        cleaned,
        tags=ALLOWED_HTML_TAGS,
        attributes=ALLOWED_HTML_ATTRIBUTES,
        protocols=["http", "https", "mailto"],
        strip=True,
    )
    # Force external links to be harmless/non-executable in preview
    cleaned = re.sub(
        r'<a\s+href="([^"]*)"',
        r'<a href="\1" rel="noopener noreferrer nofollow" target="_blank"',
        cleaned,
        flags=re.IGNORECASE,
    )
    return cleaned


def compute_hashes(data: bytes) -> Dict[str, str]:
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
    }


def safe_join_within(base_dir: Path, filename: str) -> Path:
    """Prevent path traversal by ensuring the resolved target stays strictly inside base_dir."""
    base_resolved = Path(base_dir).resolve()
    base_resolved.mkdir(parents=True, exist_ok=True)
    clean_name = secure_filename(filename) or "artifact"
    target = (base_resolved / clean_name).resolve()
    if not str(target).startswith(str(base_resolved) + os.sep) and target != base_resolved:
        raise ValueError("Path traversal attempt detected.")
    return target


def is_safe_archive_member(member_name: str) -> bool:
    """Reject absolute paths, drive letters, and '..' traversal segments inside archives."""
    if not member_name:
        return False
    normalized = member_name.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        return False
    parts = [p for p in normalized.split("/") if p]
    if any(p == ".." for p in parts):
        return False
    return True


def is_public_ip(ip_str: str) -> bool:
    """Return True only if ip_str is a globally routable public IP address."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False
    # IPv4-mapped IPv6 check
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
        return is_public_ip(str(ip_obj.ipv4_mapped))
    return ip_obj.is_global


def resolve_and_validate_url(url: str) -> Tuple[bool, Optional[str], List[str], Optional[str]]:
    """
    Validate URL scheme, hostname, and DNS resolution against SSRF & private IP ranges.
    Returns (is_safe, error_message, resolved_ips, pinned_ip).
    """
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        return False, f"Unsupported URL scheme: {parsed.scheme}", [], None
    hostname = parsed.hostname
    if not hostname:
        return False, "URL missing hostname.", [], None

    if hostname.lower() in ("localhost", "localhost.localdomain") or hostname.lower().endswith(".local"):
        return False, "Localhost and .local hostnames are blocked by SSRF policy.", [], None

    # Direct IP literal check
    try:
        ipaddress.ip_address(hostname)
        if not is_public_ip(hostname):
            return False, f"Private/reserved IP literal blocked by SSRF policy: {hostname}", [hostname], None
        return True, None, [hostname], hostname
    except ValueError:
        pass

    try:
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        addrinfo = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return False, f"DNS resolution failed: {exc}", [], None

    ips = []
    for entry in addrinfo:
        ip = entry[4][0]
        if ip not in ips:
            ips.append(ip)

    if not ips:
        return False, "No DNS records resolved for hostname.", [], None

    for ip in ips:
        if not is_public_ip(ip):
            return False, f"Resolved IP {ip} is private/reserved and blocked by SSRF policy.", ips, None

    return True, None, ips, ips[0]


def validate_eml_upload(filename: str, content: bytes, max_bytes: int) -> Tuple[bool, Optional[str]]:
    if not filename:
        return False, "No filename provided."
    ext = Path(filename).suffix.lower()
    if ext not in (".eml", ".txt", ".msg"):
        return False, "Invalid file extension. Upload an RFC 5322 .eml (or .txt) email file."
    if not content or len(content.strip()) == 0:
        return False, "Uploaded file is empty."
    if len(content) > max_bytes:
        return False, f"File exceeds maximum allowed size ({max_bytes // (1024 * 1024)} MB)."
    return True, None
