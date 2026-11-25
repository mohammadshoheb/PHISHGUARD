import ipaddress
import re
from typing import Any, Dict, List, Optional, Tuple

from app.extensions import db
from app.models.ioc import IOC, InvestigationIOC

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,24}\b")

COMMON_FILE_EXTENSIONS_NOT_DOMAINS = {
    "txt",
    "pdf",
    "doc",
    "docx",
    "xls",
    "xlsx",
    "ppt",
    "pptx",
    "png",
    "jpg",
    "jpeg",
    "gif",
    "svg",
    "css",
    "js",
    "json",
    "xml",
    "html",
    "htm",
    "eml",
    "msg",
    "exe",
    "dll",
    "zip",
    "rar",
    "7z",
    "bin",
    "log",
    "csv",
    "yar",
    "py",
}

NOISE_DOMAINS = {"w3.org", "www.w3.org", "schemas.microsoft.com", "schemas.openxmlformats.org"}


def validate_and_normalize_ioc(ioc_type: str, value: str) -> Optional[str]:
    val = (value or "").strip()
    if not val:
        return None
    t = ioc_type.lower()

    if t == "ipv4":
        try:
            obj = ipaddress.IPv4Address(val)
            # Exclude 0.0.0.0 and common version-like 1.0.0.0? Keep valid IPv4s, exclude 0.0.0.0
            if str(obj) == "0.0.0.0":
                return None
            return str(obj)
        except ipaddress.AddressValueError:
            return None

    if t == "ipv6":
        try:
            obj = ipaddress.IPv6Address(val)
            return str(obj.compressed)
        except ipaddress.AddressValueError:
            return None

    if t == "email":
        if EMAIL_RE.fullmatch(val):
            return val.lower()
        return None

    if t == "domain":
        dom = val.lower().strip(".")
        if dom in NOISE_DOMAINS:
            return None
        parts = dom.split(".")
        if len(parts) < 2:
            return None
        tld = parts[-1]
        if tld in COMMON_FILE_EXTENSIONS_NOT_DOMAINS or tld.isdigit():
            return None
        if not DOMAIN_RE.fullmatch(dom):
            return None
        return dom

    if t == "hostname":
        host = val.lower().strip(".")
        if len(host) < 3 or " " in host:
            return None
        return host

    if t == "url":
        if val.lower().startswith(("http://", "https://")):
            return val
        return None

    if t == "sha256":
        if SHA256_RE.fullmatch(val):
            return val.lower()
        return None

    if t == "sha1":
        if SHA1_RE.fullmatch(val):
            return val.lower()
        return None

    if t == "md5":
        if MD5_RE.fullmatch(val):
            return val.lower()
        return None

    return None


def upsert_ioc(
    ioc_type: str,
    value: str,
    reputation: Optional[str] = None,
    confidence: float = 0.5,
    metadata: Optional[Dict[str, Any]] = None,
) -> Optional[IOC]:
    normalized = validate_and_normalize_ioc(ioc_type, value)
    if not normalized:
        return None

    ioc = IOC.query.filter_by(ioc_type=ioc_type, normalized_value=normalized).first()
    if ioc:
        if reputation and ioc.reputation == "unknown":
            ioc.reputation = reputation
        if metadata:
            merged = dict(ioc.metadata_json or {})
            merged.update(metadata)
            ioc.metadata_json = merged
    else:
        ioc = IOC(
            ioc_type=ioc_type,
            value=value.strip(),
            normalized_value=normalized,
            reputation=reputation or "unknown",
            confidence=confidence,
            metadata_json=metadata or {},
        )
        db.session.add(ioc)
        db.session.flush()
    return ioc


def link_ioc_to_investigation(
    investigation_id: int,
    ioc: IOC,
    source: str,
    context: Optional[str] = None,
) -> InvestigationIOC:
    existing = InvestigationIOC.query.filter_by(
        investigation_id=investigation_id, ioc_id=ioc.id, source=source
    ).first()
    if existing:
        return existing
    link = InvestigationIOC(
        investigation_id=investigation_id,
        ioc_id=ioc.id,
        source=source,
        context=context[:255] if context else None,
    )
    db.session.add(link)
    return link


def extract_and_store_iocs(
    investigation_id: int,
    parsed_email: Dict[str, Any],
    url_results: List[Dict[str, Any]],
    attachment_results: List[Dict[str, Any]],
) -> List[IOC]:
    """Extract, validate, normalize, deduplicate, and link all IOCs from an investigation."""
    candidates: List[Tuple[str, str, str, str, str]] = []  # (type, value, source, context, reputation)

    # Sender & recipient emails / domains
    if parsed_email.get("sender_email"):
        candidates.append(("email", parsed_email["sender_email"], "header", "From address", "unknown"))
    if parsed_email.get("sender_domain"):
        rep = "suspicious" if parsed_email.get("sender_analysis", {}).get("lookalike_domain") else "unknown"
        candidates.append(("domain", parsed_email["sender_domain"], "header", "From domain", rep))

    # Routing IPs & Hostnames
    routing = parsed_email.get("routing_analysis", {})
    for ip in routing.get("source_ips", []):
        if ":" in ip:
            candidates.append(("ipv6", ip, "routing", "Received header IPv6", "unknown"))
        else:
            candidates.append(("ipv4", ip, "routing", "Received header IPv4", "unknown"))
    for hop in routing.get("hops", []):
        if hop.get("from_host") and "." in hop["from_host"]:
            candidates.append(("hostname", hop["from_host"], "routing", f"Hop {hop['hop_number']} from_host", "unknown"))

    # URLs & URL domains
    for u in url_results:
        rep = "suspicious" if u.get("risk_score", 0) >= 35 else "unknown"
        candidates.append(("url", u["normalized_url"], "url", "Extracted email URL", rep))
        if u.get("domain"):
            if u.get("is_ip_url"):
                ioc_t = "ipv6" if ":" in u["domain"] else "ipv4"
                candidates.append((ioc_t, u["domain"], "url", "IP-based URL host", rep))
            else:
                candidates.append(("domain", u["domain"], "url", "URL domain", rep))

    # Attachments hashes
    for att in attachment_results:
        rep = "suspicious" if att.get("is_suspicious") else "unknown"
        candidates.append(("sha256", att["sha256"], "attachment", f"Attachment: {att['filename']}", rep))
        candidates.append(("md5", att["md5"], "attachment", f"Attachment: {att['filename']}", rep))
        candidates.append(("sha1", att["sha1"], "attachment", f"Attachment: {att['filename']}", rep))

    # Body text indicators (emails, IPs, hashes)
    body_text = parsed_email.get("body_text") or ""
    for em in EMAIL_RE.findall(body_text):
        candidates.append(("email", em, "body", "Email address in body", "unknown"))
    for ip in IPV4_RE.findall(body_text):
        candidates.append(("ipv4", ip, "body", "IPv4 in body", "unknown"))
    for ip6 in IPV6_RE.findall(body_text):
        candidates.append(("ipv6", ip6, "body", "IPv6 in body", "unknown"))
    for h256 in SHA256_RE.findall(body_text):
        candidates.append(("sha256", h256, "body", "SHA-256 hash in body", "unknown"))
    for h1 in SHA1_RE.findall(body_text):
        candidates.append(("sha1", h1, "body", "SHA-1 hash in body", "unknown"))
    for h5 in MD5_RE.findall(body_text):
        candidates.append(("md5", h5, "body", "MD5 hash in body", "unknown"))

    # Email artifact hash
    if parsed_email.get("hashes", {}).get("sha256"):
        candidates.append(("sha256", parsed_email["hashes"]["sha256"], "header", "Email artifact SHA-256", "unknown"))

    stored_iocs: Dict[int, IOC] = {}
    for ioc_type, value, source, context, rep in candidates:
        ioc = upsert_ioc(ioc_type, value, reputation=rep)
        if ioc:
            link_ioc_to_investigation(investigation_id, ioc, source=source, context=context)
            stored_iocs[ioc.id] = ioc

    db.session.flush()
    return list(stored_iocs.values())
