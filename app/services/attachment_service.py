import io
import mimetypes
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from flask import current_app
from werkzeug.utils import secure_filename

from app.utils.security import compute_hashes, is_safe_archive_member, safe_join_within

try:
    import yara  # type: ignore
except ImportError:
    yara = None

MAGIC_SIGNATURES: List[Tuple[bytes, int, str, str]] = [
    (b"MZ", 0, "Windows PE Executable (MZ)", "application/x-dosexec"),
    (b"\x7fELF", 0, "Linux ELF Executable", "application/x-elf"),
    (b"%PDF-", 0, "PDF Document", "application/pdf"),
    (b"PK\x03\x04", 0, "ZIP / OOXML Archive", "application/zip"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "Microsoft OLE2 / Compound Binary", "application/x-ole-storage"),
    (b"Rar!\x1a\x07", 0, "RAR Archive", "application/vnd.rar"),
    (b"7z\xbc\xaf\x27\x1c", 0, "7-Zip Archive", "application/x-7z-compressed"),
    (b"\x1f\x8b\x08", 0, "GZIP Archive", "application/gzip"),
    (b"{\\rtf", 0, "Rich Text Format (RTF)", "application/rtf"),
    (b"\x89PNG\r\n\x1a\n", 0, "PNG Image", "image/png"),
    (b"\xff\xd8\xff", 0, "JPEG Image", "image/jpeg"),
    (b"GIF87a", 0, "GIF Image", "image/gif"),
    (b"GIF89a", 0, "GIF Image", "image/gif"),
]

HIGH_RISK_EXTENSIONS = {
    ".exe",
    ".dll",
    ".scr",
    ".pif",
    ".com",
    ".bat",
    ".cmd",
    ".ps1",
    ".psm1",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".wsh",
    ".hta",
    ".iso",
    ".img",
    ".lnk",
    ".chm",
    ".msi",
    ".jar",
    ".docm",
    ".xlsm",
    ".pptm",
    ".dotm",
    ".xltm",
}

ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".gz", ".tar", ".tgz"}

SIGNATURE_EXPECTED_EXTENSIONS = {
    "Windows PE Executable (MZ)": {".exe", ".dll", ".scr", ".sys", ".cpl", ".ocx"},
    "Linux ELF Executable": {".elf", ".so", ".bin", ""},
    "PDF Document": {".pdf"},
    "ZIP / OOXML Archive": {".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".jar", ".apk"},
    "Microsoft OLE2 / Compound Binary": {".doc", ".xls", ".ppt", ".msi", ".msg"},
    "PNG Image": {".png"},
    "JPEG Image": {".jpg", ".jpeg"},
    "GIF Image": {".gif"},
    "Rich Text Format (RTF)": {".rtf"},
}

MAX_ARCHIVE_FILES = 100
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 50 * 1024 * 1024  # 50 MB zip-bomb safety ceiling


def detect_magic_signature(data: bytes) -> Tuple[str, Optional[str]]:
    for sig, offset, label, mime in MAGIC_SIGNATURES:
        if len(data) >= offset + len(sig) and data[offset : offset + len(sig)] == sig:
            return label, mime
    stripped = data.lstrip()[:256].lower()
    if stripped.startswith(b"<!doctype html") or stripped.startswith(b"<html") or b"<form" in stripped:
        return "HTML Document", "text/html"
    if b"powershell" in stripped or stripped.startswith(b"@echo") or b"wscript.shell" in stripped:
        return "Script Text", "text/plain"
    return "Unknown / Plain Data", None


def run_yara_scan(data: bytes) -> List[Dict[str, Any]]:
    """Run compiled YARA rules against attachment bytes in memory (never executes file)."""
    rules_dir = Path(current_app.config["YARA_RULES_DIR"]) if current_app else Path("yara_rules")
    if not rules_dir.exists():
        return []

    rule_files = {f.stem: str(f) for f in rules_dir.glob("*.yar")}
    if not rule_files:
        return []

    matches_out: List[Dict[str, Any]] = []
    if yara is not None:
        try:
            compiled = yara.compile(filepaths=rule_files)
            matches = compiled.match(data=data, timeout=5)
            for m in matches:
                matches_out.append(
                    {
                        "rule": m.rule,
                        "namespace": m.namespace,
                        "meta": dict(m.meta) if m.meta else {},
                        "tags": list(m.tags) if m.tags else [],
                        "engine": "yara-python",
                    }
                )
        except Exception as exc:
            matches_out.append({"rule": "YARA_ERROR", "meta": {"error": str(exc)}, "engine": "yara-python"})
    return matches_out


def inspect_zip_safely(data: bytes) -> Tuple[List[Dict[str, Any]], List[str], bool]:
    """Safely inspect ZIP / OOXML metadata without extracting untrusted files to disk."""
    contents: List[Dict[str, Any]] = []
    warnings: List[str] = []
    has_embedded_exec = False

    if not zipfile.is_zipfile(io.BytesIO(data)):
        return contents, warnings, has_embedded_exec

    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ARCHIVE_FILES:
                warnings.append(f"Archive contains {len(infos)} entries (exceeds safe inspection cap {MAX_ARCHIVE_FILES}).")

            total_uncompressed = 0
            for info in infos[:MAX_ARCHIVE_FILES]:
                total_uncompressed += info.file_size
                safe_name = is_safe_archive_member(info.filename)
                if not safe_name:
                    warnings.append(f"Unsafe archive member path (traversal risk): {info.filename}")

                ext = Path(info.filename).suffix.lower()
                is_exec = ext in HIGH_RISK_EXTENSIONS or "vbaproject.bin" in info.filename.lower()
                if is_exec:
                    has_embedded_exec = True
                    warnings.append(f"Suspicious member inside archive/OOXML: {info.filename}")

                contents.append(
                    {
                        "filename": info.filename,
                        "compressed_size": info.compress_size,
                        "uncompressed_size": info.file_size,
                        "is_encrypted": bool(info.flag_bits & 0x1),
                        "is_safe_path": safe_name,
                        "is_suspicious": is_exec,
                    }
                )

            if total_uncompressed > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                warnings.append(
                    f"Archive uncompressed size ({total_uncompressed} bytes) exceeds safety limit (potential zip bomb)."
                )
    except zipfile.BadZipFile:
        warnings.append("Corrupted or malformed ZIP container.")

    return contents, warnings, has_embedded_exec


def analyze_attachment_bytes(
    filename: str,
    data: bytes,
    declared_mime_type: Optional[str] = None,
    persist: bool = True,
) -> Dict[str, Any]:
    """Perform complete non-executing static analysis on an attachment."""
    hashes = compute_hashes(data)
    sanitized_name = secure_filename(filename) or "attachment.bin"
    ext = Path(filename).suffix.lower()

    # Double extension check (e.g., invoice.pdf.exe)
    name_parts = [p for p in Path(filename).name.split(".") if p]
    double_extension = False
    if len(name_parts) >= 3:
        inner_ext = f".{name_parts[-2].lower()}"
        outer_ext = f".{name_parts[-1].lower()}"
        if inner_ext in {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".jpg", ".png"} and outer_ext in HIGH_RISK_EXTENSIONS:
            double_extension = True

    sig_label, sig_mime = detect_magic_signature(data)
    guessed_mime, _ = mimetypes.guess_type(filename)
    detected_mime = sig_mime or declared_mime_type or guessed_mime or "application/octet-stream"

    extension_mismatch = False
    expected_exts = SIGNATURE_EXPECTED_EXTENSIONS.get(sig_label)
    if expected_exts and ext not in expected_exts:
        extension_mismatch = True

    is_archive = ext in ARCHIVE_EXTENSIONS or sig_label in ("ZIP / OOXML Archive", "RAR Archive", "7-Zip Archive", "GZIP Archive")
    archive_contents: List[Dict[str, Any]] = []
    archive_warnings: List[str] = []
    has_embedded_executable = sig_label in ("Windows PE Executable (MZ)", "Linux ELF Executable")

    if sig_label == "ZIP / OOXML Archive":
        archive_contents, archive_warnings, zip_exec = inspect_zip_safely(data)
        if zip_exec:
            has_embedded_executable = True

    # Embedded PDF JS / Launch check
    if sig_label == "PDF Document":
        if any(marker in data for marker in (b"/JavaScript", b"/JS", b"/Launch", b"/OpenAction")):
            archive_warnings.append("PDF contains active content markers (/JavaScript, /OpenAction, or /Launch).")

    yara_matches = run_yara_scan(data)

    reasons: List[str] = []
    if ext in HIGH_RISK_EXTENSIONS:
        reasons.append(f"High-risk file extension ({ext})")
    if double_extension:
        reasons.append(f"Double file extension detected ({filename})")
    if extension_mismatch:
        reasons.append(f"Extension '{ext or 'none'}' mismatches detected file signature '{sig_label}'")
    if has_embedded_executable:
        reasons.append("Executable code or macro payload indicator detected")
    if yara_matches:
        reasons.append(f"Matched {len(yara_matches)} YARA rule(s): {', '.join(m['rule'] for m in yara_matches)}")
    reasons.extend(archive_warnings)

    is_suspicious = len(reasons) > 0

    storage_path = ""
    if persist:
        att_dir = Path(current_app.config["ATTACHMENTS_DIR"]) if current_app else Path("instance/attachments")
        target = safe_join_within(att_dir, f"{hashes['sha256']}.bin")
        if not target.exists():
            target.write_bytes(data)
        storage_path = str(target)

    return {
        "filename": filename,
        "sanitized_filename": sanitized_name,
        "size_bytes": len(data),
        "declared_mime_type": declared_mime_type,
        "detected_mime_type": detected_mime,
        "extension": ext,
        "detected_signature": sig_label,
        "extension_mismatch": extension_mismatch,
        "double_extension": double_extension,
        "is_archive": is_archive,
        "has_embedded_executable": has_embedded_executable,
        "is_suspicious": is_suspicious,
        "sha256": hashes["sha256"],
        "md5": hashes["md5"],
        "sha1": hashes["sha1"],
        "storage_path": storage_path,
        "yara_matches": yara_matches,
        "archive_contents": archive_contents,
        "analysis_summary": {
            "reasons": reasons,
            "archive_warnings": archive_warnings,
            "yara_engine": "yara-python" if yara is not None else "unavailable",
        },
        "analysis_status": "completed",
    }
