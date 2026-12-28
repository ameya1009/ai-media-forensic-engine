"""Deterministic classical media forensic analyzer (zero fabricated ML scores)."""

from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import asdict, dataclass, field
from pathlib import Path

SIGNATURES: dict[str, list[tuple[bytes, str]]] = {
    ".jpg": [(b"\xff\xd8\xff", "jpeg")],
    ".jpeg": [(b"\xff\xd8\xff", "jpeg")],
    ".png": [(b"\x89PNG\r\n\x1a\n", "png")],
    ".gif": [(b"GIF87a", "gif"), (b"GIF89a", "gif")],
    ".webp": [(b"RIFF", "webp")],
    ".pdf": [(b"%PDF-", "pdf")],
}


@dataclass
class Finding:
    code: str
    severity: str  # "info" | "warn" | "high"
    detail: str


@dataclass
class ForensicReport:
    filename: str
    size_bytes: int
    sha256: str
    declared_ext: str
    detected_format: str
    findings: list[Finding] = field(default_factory=list)
    risk_level: str = "low"  # "low" | "moderate" | "elevated"

    def to_dict(self) -> dict:
        return asdict(self)


def detect_format(data: bytes) -> str:
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if data.startswith(b"%PDF-"):
        return "pdf"
    return "unknown"


def _analyze_jpeg(data: bytes) -> list[Finding]:
    findings: list[Finding] = []
    eoi = data.rfind(b"\xff\xd9")
    if eoi == -1:
        findings.append(Finding("JPEG_MISSING_EOI", "high", "Missing JPEG EOI (0xFFD9) marker; file may be truncated or malformed."))
    elif eoi + 2 < len(data):
        trailing = len(data) - (eoi + 2)
        findings.append(Finding("JPEG_TRAILING_BYTES", "warn", f"{trailing} trailing byte(s) detected after JPEG EOI marker (possible appended payload)."))
    has_exif = b"Exif\x00\x00" in data[:65536]
    if not has_exif:
        findings.append(Finding("METADATA_NO_EXIF", "info", "No EXIF APP1 block found in header (common for social-media re-encodes or synthetic images)."))
    return findings


def _analyze_png(data: bytes) -> list[Finding]:
    findings: list[Finding] = []
    offset = 8
    chunks: list[str] = []
    saw_iend = False
    while offset + 8 <= len(data):
        length = struct.unpack(">I", data[offset : offset + 4])[0]
        ctype = data[offset + 4 : offset + 8].decode("ascii", errors="replace")
        chunks.append(ctype)
        offset += 12 + length
        if ctype == "IEND":
            saw_iend = True
            break
    if not saw_iend:
        findings.append(Finding("PNG_MISSING_IEND", "high", "Missing PNG IEND chunk; file may be truncated or corrupted."))
    elif offset < len(data):
        findings.append(Finding("PNG_TRAILING_BYTES", "warn", f"{len(data) - offset} trailing byte(s) detected after PNG IEND chunk."))
    if any(c in ("tEXt", "iTXt", "zTXt") for c in chunks):
        findings.append(Finding("PNG_TEXT_METADATA", "info", "Embedded PNG text chunk(s) present; inspect for software/generator provenance tags."))
    return findings


def analyze_bytes(data: bytes, filename: str, max_bytes: int = 50 * 1024 * 1024) -> ForensicReport:
    if len(data) > max_bytes:
        raise ValueError(f"File exceeds max allowed size ({max_bytes} bytes).")

    ext = os.path.splitext(filename)[1].lower()
    detected = detect_format(data)
    sha256 = hashlib.sha256(data).hexdigest()
    findings: list[Finding] = []

    expected = [fmt for _, fmt in SIGNATURES.get(ext, [])]
    if expected and detected not in expected:
        findings.append(Finding("EXTENSION_MISMATCH", "high", f"Declared extension '{ext}' does not match magic bytes ('{detected}')."))
    elif detected == "unknown":
        findings.append(Finding("UNKNOWN_FORMAT", "warn", "File signature does not match supported forensic formats (JPEG, PNG, GIF, WebP, PDF)."))

    if detected == "jpeg":
        findings.extend(_analyze_jpeg(data))
    elif detected == "png":
        findings.extend(_analyze_png(data))

    if any(f.severity == "high" for f in findings):
        risk = "elevated"
    elif any(f.severity == "warn" for f in findings):
        risk = "moderate"
    else:
        risk = "low"

    return ForensicReport(
        filename=os.path.basename(filename),
        size_bytes=len(data),
        sha256=sha256,
        declared_ext=ext,
        detected_format=detected,
        findings=findings,
        risk_level=risk,
    )


def analyze_file(path: str | Path, max_bytes: int = 50 * 1024 * 1024) -> ForensicReport:
    p = Path(path)
    if p.stat().st_size > max_bytes:
        raise ValueError(f"File exceeds max allowed size ({max_bytes} bytes).")
    return analyze_bytes(p.read_bytes(), p.name, max_bytes=max_bytes)
