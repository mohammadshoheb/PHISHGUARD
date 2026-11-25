import email
import ipaddress
import re
from datetime import datetime, timezone
from email import policy
from email.utils import getaddresses, parsedate_to_datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import chardet
from flask import current_app

from app.utils.security import compute_hashes, safe_join_within, sanitize_html

VALID_AUTH_STATES = {
    "PASS",
    "FAIL",
    "SOFTFAIL",
    "NONE",
    "NEUTRAL",
    "TEMPERROR",
    "PERMERROR",
    "MISSING",
    "UNKNOWN",
}

PROTECTED_BRAND_DOMAINS = {
    "paypal": "paypal.com",
    "microsoft": "microsoft.com",
    "office365": "office.com",
    "google": "google.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "netflix": "netflix.com",
    "chase": "chase.com",
    "bankofamerica": "bankofamerica.com",
    "wellsfargo": "wellsfargo.com",
    "dhl": "dhl.com",
    "fedex": "fedex.com",
    "dropbox": "dropbox.com",
    "github": "github.com",
    "linkedin": "linkedin.com",
    "stripe": "stripe.com",
}

FREE_WEBMAIL_DOMAINS = {
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "aol.com",
    "proton.me",
    "protonmail.com",
    "yandex.com",
    "mail.ru",
    "icloud.com",
}


def levenshtein_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if len(b) == 0:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j] + 1, prev[j + 1] + 1, prev[j] + cost))
        prev = curr
    return prev[-1]


def normalize_homoglyphs(domain: str) -> str:
    replacements = {
        "0": "o",
        "1": "l",
        "3": "e",
        "5": "s",
        "rn": "m",
        "vv": "w",
        "cl": "d",
    }
    norm = domain.lower()
    for k, v in replacements.items():
        norm = norm.replace(k, v)
    return norm


def check_lookalike_domain(domain: Optional[str]) -> Optional[Dict[str, Any]]:
    if not domain:
        return None
    dom = domain.lower().strip(".")
    parts = dom.split(".")
    if len(parts) < 2:
        return None
    base_label = parts[-2] if len(parts) >= 2 else dom
    norm_dom = normalize_homoglyphs(dom)
    norm_label = normalize_homoglyphs(base_label)

    best_match = None
    for brand, official in PROTECTED_BRAND_DOMAINS.items():
        if dom == official or dom.endswith("." + official):
            return None  # Legitimate domain
        label_tokens = re.split(r"[-_.]", norm_label)
        dist = min(
            levenshtein_distance(dom, official),
            levenshtein_distance(norm_dom, official),
            levenshtein_distance(base_label, brand),
            levenshtein_distance(norm_label, brand),
            *(levenshtein_distance(tok, brand) for tok in label_tokens if tok),
        )
        max_len = max(len(brand), len(base_label), 1)
        similarity = round(max(0.0, 1.0 - (dist / max_len)), 2)
        brand_hit = brand in dom or brand in norm_dom or any(levenshtein_distance(tok, brand) <= 1 for tok in label_tokens if len(tok) >= 4)
        if brand_hit or (dist <= 2 and similarity >= 0.65):
            candidate = {
                "target_brand": brand,
                "official_domain": official,
                "distance": dist,
                "similarity": max(similarity, 0.8) if brand_hit else similarity,
                "reason": (
                    f"Domain '{dom}' mimics brand '{brand}' without matching official '{official}'"
                    if brand_hit
                    else f"Domain '{dom}' is visually/lexically similar to '{official}' (edit distance {dist})"
                ),
            }
            if best_match is None or candidate["similarity"] > best_match["similarity"]:
                best_match = candidate
    return best_match


def _decode_bytes(raw_bytes: bytes, declared_charset: Optional[str] = None) -> Tuple[str, str]:
    if not raw_bytes:
        return "", "utf-8"
    if declared_charset:
        try:
            return raw_bytes.decode(declared_charset, errors="strict"), declared_charset
        except (LookupError, UnicodeDecodeError):
            pass
    detected = chardet.detect(raw_bytes)
    enc = detected.get("encoding") or "utf-8"
    try:
        return raw_bytes.decode(enc, errors="replace"), enc
    except LookupError:
        return raw_bytes.decode("utf-8", errors="replace"), "utf-8"


def _extract_address_list(header_values: List[str]) -> List[Dict[str, str]]:
    parsed = getaddresses(header_values)
    results = []
    for display_name, addr in parsed:
        addr_clean = (addr or "").strip()
        if addr_clean or display_name:
            results.append({"display_name": (display_name or "").strip(), "address": addr_clean.lower()})
    return results


def _normalize_auth_status(raw_val: Optional[str]) -> str:
    if not raw_val:
        return "MISSING"
    token = raw_val.strip().upper()
    mapping = {
        "PASS": "PASS",
        "FAIL": "FAIL",
        "HARDFAIL": "FAIL",
        "SOFTFAIL": "SOFTFAIL",
        "NONE": "NONE",
        "NEUTRAL": "NEUTRAL",
        "TEMPERROR": "TEMPERROR",
        "TEMP_ERROR": "TEMPERROR",
        "PERMERROR": "PERMERROR",
        "PERM_ERROR": "PERMERROR",
        "POLICY": "NEUTRAL",
    }
    return mapping.get(token, "UNKNOWN")


def parse_authentication_headers(headers_list: List[Tuple[str, str]], sender_domain: Optional[str]) -> Dict[str, Any]:
    """
    Parse Authentication-Results, ARC-Authentication-Results, Received-SPF, and DKIM-Signature.
    Strictly separates PASS, FAIL, SOFTFAIL, NONE, NEUTRAL, TEMPERROR, PERMERROR, MISSING, UNKNOWN.
    """
    auth_results_headers = [v for k, v in headers_list if k.lower() in ("authentication-results", "arc-authentication-results")]
    received_spf_headers = [v for k, v in headers_list if k.lower() == "received-spf"]
    dkim_sig_headers = [v for k, v in headers_list if k.lower() == "dkim-signature"]

    spf_status = "MISSING"
    dkim_status = "MISSING"
    dmarc_status = "MISSING"
    spf_details = []
    dkim_details = []
    dmarc_details = []

    for hdr in auth_results_headers:
        spf_m = re.search(r"\bspf=([a-zA-Z0-9_-]+)(?:\s*\(([^)]*)\))?", hdr, re.IGNORECASE)
        if spf_m:
            spf_status = _normalize_auth_status(spf_m.group(1))
            spf_domain_m = re.search(r"smtp\.(?:mailfrom|helo)=([^\s;]+)", hdr, re.IGNORECASE)
            spf_details.append(
                {
                    "result": spf_status,
                    "source": "Authentication-Results",
                    "domain": spf_domain_m.group(1).split("@")[-1].lower() if spf_domain_m else None,
                    "raw": hdr.strip(),
                }
            )

        dkim_m = re.search(r"\bdkim=([a-zA-Z0-9_-]+)(?:\s*\(([^)]*)\))?", hdr, re.IGNORECASE)
        if dkim_m:
            dkim_status = _normalize_auth_status(dkim_m.group(1))
            dkim_dom_m = re.search(r"header\.d=([^\s;]+)", hdr, re.IGNORECASE)
            dkim_details.append(
                {
                    "result": dkim_status,
                    "source": "Authentication-Results",
                    "domain": dkim_dom_m.group(1).lower() if dkim_dom_m else None,
                    "raw": hdr.strip(),
                }
            )

        dmarc_m = re.search(r"\bdmarc=([a-zA-Z0-9_-]+)(?:\s*\(([^)]*)\))?", hdr, re.IGNORECASE)
        if dmarc_m:
            dmarc_status = _normalize_auth_status(dmarc_m.group(1))
            dmarc_dom_m = re.search(r"header\.from=([^\s;]+)", hdr, re.IGNORECASE)
            dmarc_details.append(
                {
                    "result": dmarc_status,
                    "source": "Authentication-Results",
                    "domain": dmarc_dom_m.group(1).lower() if dmarc_dom_m else None,
                    "raw": hdr.strip(),
                }
            )

    if spf_status == "MISSING" and received_spf_headers:
        first_spf = received_spf_headers[0].strip()
        m = re.match(r"^([a-zA-Z_-]+)", first_spf)
        if m:
            spf_status = _normalize_auth_status(m.group(1))
            spf_details.append({"result": spf_status, "source": "Received-SPF", "domain": None, "raw": first_spf})

    dkim_signing_domains = []
    for sig in dkim_sig_headers:
        d_match = re.search(r"\bd=([^;\s]+)", sig, re.IGNORECASE)
        if d_match:
            dkim_signing_domains.append(d_match.group(1).lower().strip())
    if dkim_status == "MISSING" and dkim_signing_domains:
        dkim_status = "UNKNOWN"
        dkim_details.append(
            {
                "result": "UNKNOWN",
                "source": "DKIM-Signature",
                "domain": dkim_signing_domains[0],
                "note": "DKIM-Signature header present, but no Authentication-Results verification record found.",
            }
        )

    # Alignment checks
    spf_aligned = None
    if sender_domain and spf_details:
        spf_dom = spf_details[0].get("domain")
        if spf_dom:
            spf_aligned = spf_dom == sender_domain or spf_dom.endswith("." + sender_domain) or sender_domain.endswith("." + spf_dom)

    dkim_aligned = None
    if sender_domain and (dkim_signing_domains or dkim_details):
        check_dom = dkim_details[0].get("domain") if dkim_details and dkim_details[0].get("domain") else (dkim_signing_domains[0] if dkim_signing_domains else None)
        if check_dom:
            dkim_aligned = check_dom == sender_domain or check_dom.endswith("." + sender_domain) or sender_domain.endswith("." + check_dom)

    notes = []
    if spf_status == "MISSING":
        notes.append("No SPF evaluation header found (MISSING — not automatically treated as FAIL).")
    elif spf_status in ("FAIL", "SOFTFAIL"):
        notes.append(f"SPF evaluation returned {spf_status}.")
    if dkim_status == "MISSING":
        notes.append("No DKIM verification header found (MISSING — not automatically treated as FAIL).")
    elif dkim_status == "FAIL":
        notes.append("DKIM signature verification failed.")
    if dmarc_status == "MISSING":
        notes.append("No DMARC evaluation header found (MISSING — not automatically treated as FAIL).")
    elif dmarc_status == "FAIL":
        notes.append("DMARC policy check failed.")

    if spf_aligned is False:
        notes.append("SPF domain is not aligned with From header domain.")
    if dkim_aligned is False:
        notes.append("DKIM signing domain is not aligned with From header domain.")

    return {
        "spf": spf_status,
        "dkim": dkim_status,
        "dmarc": dmarc_status,
        "spf_aligned": spf_aligned,
        "dkim_aligned": dkim_aligned,
        "dkim_signing_domains": dkim_signing_domains,
        "spf_details": spf_details,
        "dkim_details": dkim_details,
        "dmarc_details": dmarc_details,
        "notes": notes,
    }


INTERNAL_IP_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
)


def _is_internal_routing_ip(ip_obj) -> bool:
    return any(ip_obj in net for net in INTERNAL_IP_NETWORKS)


def parse_routing_headers(headers_list: List[Tuple[str, str]]) -> Dict[str, Any]:
    """Extract Received headers, reconstruct chronological hops, identify source IP & anomalies."""
    received_raw = [v for k, v in headers_list if k.lower() == "received"]
    # Received headers are added top-down; reverse to reconstruct origin -> destination
    chronological = list(reversed(received_raw))
    hops: List[Dict[str, Any]] = []
    anomalies: List[str] = []
    prev_dt: Optional[datetime] = None
    origin_ip: Optional[str] = None
    source_ips: List[str] = []

    ipv4_re = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
    ipv6_re = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b")

    for idx, raw_hop in enumerate(chronological, start=1):
        from_m = re.search(r"\bfrom\s+([^\s(]+)", raw_hop, re.IGNORECASE)
        by_m = re.search(r"\bby\s+([^\s(]+)", raw_hop, re.IGNORECASE)
        with_m = re.search(r"\bwith\s+([A-Za-z0-9_-]+)", raw_hop, re.IGNORECASE)

        ips_found = []
        for ip in ipv4_re.findall(raw_hop) + ipv6_re.findall(raw_hop):
            try:
                ipaddress.ip_address(ip)
                if ip not in ips_found:
                    ips_found.append(ip)
                if ip not in source_ips:
                    source_ips.append(ip)
            except ValueError:
                continue

        ts_str = raw_hop.rsplit(";", 1)[-1].strip() if ";" in raw_hop else None
        parsed_dt = None
        if ts_str:
            try:
                parsed_dt = parsedate_to_datetime(ts_str)
                if parsed_dt.tzinfo is None:
                    parsed_dt = parsed_dt.replace(tzinfo=timezone.utc)
            except (TypeError, ValueError, IndexError):
                parsed_dt = None

        if prev_dt and parsed_dt and parsed_dt < prev_dt:
            diff_sec = (prev_dt - parsed_dt).total_seconds()
            if diff_sec > 300:
                anomalies.append(
                    f"Hop {idx} timestamp ({parsed_dt.isoformat()}) precedes previous hop ({prev_dt.isoformat()}) by {int(diff_sec)}s."
                )
        if parsed_dt:
            prev_dt = parsed_dt

        is_private_hop = False
        for ip in ips_found:
            try:
                ip_obj = ipaddress.ip_address(ip)
                if _is_internal_routing_ip(ip_obj):
                    is_private_hop = True
                elif origin_ip is None:
                    origin_ip = ip
            except ValueError:
                pass

        if idx == 1 and ips_found and all(_is_internal_routing_ip(ipaddress.ip_address(ip)) for ip in ips_found):
            anomalies.append(f"Earliest Recorded Hop contains only private/internal IP(s): {', '.join(ips_found)}.")

        hops.append(
            {
                "hop_number": idx,
                "from_host": from_m.group(1) if from_m else None,
                "by_host": by_m.group(1) if by_m else None,
                "protocol": with_m.group(1) if with_m else None,
                "ips": ips_found,
                "has_private_ip": is_private_hop,
                "timestamp_raw": ts_str,
                "timestamp_iso": parsed_dt.isoformat() if parsed_dt else None,
                "raw": raw_hop.strip(),
            }
        )

    if not hops:
        anomalies.append("No Received routing headers present in email.")

    return {
        "hop_count": len(hops),
        "origin_ip": origin_ip,
        "source_ips": source_ips,
        "hops": hops,
        "anomalies": anomalies,
    }


def analyze_sender(
    sender_raw: Optional[str],
    sender_display: Optional[str],
    sender_email: Optional[str],
    sender_domain: Optional[str],
    reply_to: Optional[str],
    return_path: Optional[str],
) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    email_regex = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
    sender_valid = bool(sender_email and email_regex.match(sender_email))
    if sender_email and not sender_valid:
        findings.append({"type": "invalid_sender_format", "severity": "Medium", "detail": f"Sender address '{sender_email}' has invalid syntax."})

    # Display name spoofing: e.g., display name contains another email address
    display_spoofing = False
    if sender_display:
        embedded_emails = re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", sender_display)
        for emb in embedded_emails:
            if sender_email and emb.lower() != sender_email.lower():
                display_spoofing = True
                findings.append(
                    {
                        "type": "display_name_email_spoofing",
                        "severity": "High",
                        "detail": f"Display name embeds '{emb}' while actual From address is '{sender_email}'.",
                    }
                )
        # Brand impersonation via free webmail or unrelated domain
        disp_lower = sender_display.lower()
        for brand, official in PROTECTED_BRAND_DOMAINS.items():
            if brand in disp_lower and sender_domain and not (sender_domain == official or sender_domain.endswith("." + official)):
                display_spoofing = True
                findings.append(
                    {
                        "type": "brand_display_impersonation",
                        "severity": "High",
                        "detail": f"Display name '{sender_display}' references '{brand}' but sender domain is '{sender_domain}' (expected '{official}').",
                    }
                )

    # Reply-To & Return-Path mismatch
    reply_to_addrs = _extract_address_list([reply_to]) if reply_to else []
    reply_to_mismatch = False
    for r in reply_to_addrs:
        r_addr = r.get("address", "")
        if "@" in r_addr and sender_domain:
            r_dom = r_addr.split("@", 1)[1].lower()
            if r_dom != sender_domain:
                reply_to_mismatch = True
                findings.append(
                    {
                        "type": "reply_to_mismatch",
                        "severity": "Medium",
                        "detail": f"Reply-To '{r_addr}' domain '{r_dom}' differs from From domain '{sender_domain}'.",
                    }
                )

    return_path_addrs = _extract_address_list([return_path]) if return_path else []
    return_path_mismatch = False
    for rp in return_path_addrs:
        rp_addr = rp.get("address", "")
        if "@" in rp_addr and sender_domain:
            rp_dom = rp_addr.split("@", 1)[1].lower()
            if rp_dom != sender_domain and not rp_dom.endswith("." + sender_domain):
                return_path_mismatch = True
                findings.append(
                    {
                        "type": "return_path_mismatch",
                        "severity": "Low",
                        "detail": f"Return-Path '{rp_addr}' domain '{rp_dom}' differs from From domain '{sender_domain}'.",
                    }
                )

    lookalike = check_lookalike_domain(sender_domain)
    if lookalike:
        findings.append(
            {
                "type": "lookalike_sender_domain",
                "severity": "High",
                "detail": lookalike["reason"],
            }
        )

    is_free_webmail = bool(sender_domain and sender_domain in FREE_WEBMAIL_DOMAINS)
    is_punycode_sender = bool(sender_domain and "xn--" in sender_domain)
    if is_punycode_sender:
        findings.append(
            {
                "type": "punycode_sender_domain",
                "severity": "High",
                "detail": f"Sender domain '{sender_domain}' uses Punycode (IDN homograph risk).",
            }
        )

    return {
        "sender_raw": sender_raw,
        "sender_display_name": sender_display,
        "sender_email": sender_email,
        "sender_domain": sender_domain,
        "sender_valid": sender_valid,
        "display_spoofing": display_spoofing,
        "reply_to_mismatch": reply_to_mismatch,
        "return_path_mismatch": return_path_mismatch,
        "lookalike_domain": lookalike,
        "is_free_webmail": is_free_webmail,
        "is_punycode_sender": is_punycode_sender,
        "findings": findings,
    }


def parse_raw_email(raw_bytes: bytes, original_filename: Optional[str] = None) -> Dict[str, Any]:
    """
    Parse untrusted RFC 5322 / MIME email bytes safely in memory.
    Extracts metadata, headers, bodies (with sanitized HTML), attachments, routing, auth, and sender analysis.
    """
    hashes = compute_hashes(raw_bytes)
    malformed_reasons: List[str] = []

    if b"\x00" in raw_bytes:
        malformed_reasons.append("Null bytes detected inside raw email stream.")

    try:
        msg = email.message_from_bytes(raw_bytes, policy=policy.default)
    except Exception as exc:
        malformed_reasons.append(f"Primary RFC 5322 parser defect: {exc}")
        msg = email.message_from_bytes(raw_bytes, policy=policy.compat32)

    if getattr(msg, "defects", None):
        for defect in msg.defects:
            malformed_reasons.append(f"MIME defect: {defect}")

    headers_list: List[Tuple[str, str]] = []
    for k, v in msg.items():
        headers_list.append((str(k), str(v)))

    if not headers_list:
        malformed_reasons.append("No RFC 5322 headers detected.")

    from_vals = msg.get_all("From", [])
    from_parsed = _extract_address_list(from_vals)
    sender_display = from_parsed[0]["display_name"] if from_parsed else None
    sender_email = from_parsed[0]["address"] if from_parsed else None
    sender_domain = sender_email.split("@", 1)[1].lower() if sender_email and "@" in sender_email else None

    if len(from_parsed) > 1:
        malformed_reasons.append("Multiple addresses detected in From header (potential spoofing).")

    if not from_vals:
        malformed_reasons.append("Missing required 'From' header.")

    to_list = _extract_address_list(msg.get_all("To", []))
    cc_list = _extract_address_list(msg.get_all("Cc", []))
    bcc_list = _extract_address_list(msg.get_all("Bcc", []))

    subject = str(msg.get("Subject", "")) if msg.get("Subject") is not None else ""
    reply_to = str(msg.get("Reply-To", "")) if msg.get("Reply-To") else None
    return_path = str(msg.get("Return-Path", "")) if msg.get("Return-Path") else None
    message_id = str(msg.get("Message-ID", "")).strip() if msg.get("Message-ID") else None
    email_date = str(msg.get("Date", "")).strip() if msg.get("Date") else None
    mime_version = str(msg.get("MIME-Version", "")).strip() if msg.get("MIME-Version") else None
    content_type = msg.get_content_type()
    cte = str(msg.get("Content-Transfer-Encoding", "")).strip() if msg.get("Content-Transfer-Encoding") else None
    charset = msg.get_content_charset()

    plain_parts: List[str] = []
    html_parts_raw: List[str] = []
    attachments_raw: List[Dict[str, Any]] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            if getattr(part, "defects", None):
                for defect in part.defects:
                    malformed_reasons.append(f"Part MIME defect: {defect}")

            disp = str(part.get("Content-Disposition") or "").lower()
            filename = part.get_filename()
            part_ctype = part.get_content_type()

            if filename or "attachment" in disp:
                payload = part.get_payload(decode=True) or b""
                attachments_raw.append(
                    {
                        "filename": filename or "unnamed_attachment",
                        "declared_mime_type": part_ctype,
                        "data": payload,
                    }
                )
            elif part_ctype == "text/plain":
                payload = part.get_payload(decode=True)
                if isinstance(payload, bytes):
                    text, det_cs = _decode_bytes(payload, part.get_content_charset())
                    charset = charset or det_cs
                    plain_parts.append(text)
                elif isinstance(payload, str):
                    plain_parts.append(payload)
            elif part_ctype == "text/html":
                payload = part.get_payload(decode=True)
                if isinstance(payload, bytes):
                    html_txt, det_cs = _decode_bytes(payload, part.get_content_charset())
                    charset = charset or det_cs
                    html_parts_raw.append(html_txt)
                elif isinstance(payload, str):
                    html_parts_raw.append(payload)
            elif "inline" in disp and part_ctype and not part_ctype.startswith("text/"):
                payload = part.get_payload(decode=True) or b""
                attachments_raw.append(
                    {
                        "filename": filename or f"inline_{len(attachments_raw)+1}",
                        "declared_mime_type": part_ctype,
                        "data": payload,
                    }
                )
    else:
        payload = msg.get_payload(decode=True)
        if isinstance(payload, bytes):
            decoded, det_cs = _decode_bytes(payload, charset)
            charset = charset or det_cs
            if content_type == "text/html":
                html_parts_raw.append(decoded)
            else:
                plain_parts.append(decoded)
        elif isinstance(payload, str):
            if content_type == "text/html":
                html_parts_raw.append(payload)
            else:
                plain_parts.append(payload)

    body_text = "\n\n".join(p for p in plain_parts if p).strip()
    raw_html_joined = "\n".join(h for h in html_parts_raw if h).strip()
    body_html_sanitized = sanitize_html(raw_html_joined) if raw_html_joined else ""

    sender_analysis = analyze_sender(
        sender_raw=str(msg.get("From", "")) if msg.get("From") else None,
        sender_display=sender_display,
        sender_email=sender_email,
        sender_domain=sender_domain,
        reply_to=reply_to,
        return_path=return_path,
    )
    routing_analysis = parse_routing_headers(headers_list)
    auth_analysis = parse_authentication_headers(headers_list, sender_domain)

    return {
        "hashes": hashes,
        "size_bytes": len(raw_bytes),
        "original_filename": original_filename,
        "headers": headers_list,
        "subject": subject,
        "sender_raw": str(msg.get("From", "")) if msg.get("From") else None,
        "sender_email": sender_email,
        "sender_display_name": sender_display,
        "sender_domain": sender_domain,
        "reply_to": reply_to,
        "return_path": return_path,
        "to_addresses": to_list,
        "cc_addresses": cc_list,
        "bcc_addresses": bcc_list,
        "message_id": message_id,
        "email_date": email_date,
        "mime_version": mime_version,
        "content_type": content_type,
        "content_transfer_encoding": cte,
        "charset": charset or "utf-8",
        "body_text": body_text,
        "body_html_raw": raw_html_joined,
        "body_html_sanitized": body_html_sanitized,
        "is_multipart": msg.is_multipart(),
        "is_malformed": len(malformed_reasons) > 0,
        "malformed_reasons": malformed_reasons,
        "attachments_raw": attachments_raw,
        "sender_analysis": sender_analysis,
        "routing_analysis": routing_analysis,
        "auth_analysis": auth_analysis,
    }


def store_raw_email_artifact(raw_bytes: bytes, sha256_hash: str) -> str:
    """Persist raw email bytes safely outside webroot using content-addressed SHA-256 name."""
    artifacts_dir = Path(current_app.config["ARTIFACTS_DIR"])
    target = safe_join_within(artifacts_dir, f"{sha256_hash}.eml")
    if not target.exists():
        target.write_bytes(raw_bytes)
    return str(target)
