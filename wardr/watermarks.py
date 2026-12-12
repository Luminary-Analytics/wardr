"""Hidden watermark, invisible Unicode, Trojan Source, tracking beacon, and covert metadata scanner."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import os
from pathlib import Path
import platform
import re
import stat
import struct
import unicodedata


_MAX_TEXT_BYTES = 2 * 1024 * 1024
_MAX_BINARY_BYTES = 8 * 1024 * 1024
_MAX_DIR_FILES = 400
_MAX_FINDINGS = 120

_SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", "dist", "build", "target",
    ".next", ".nuxt", ".cache", "Library",
})

_TEXT_EXTENSIONS = frozenset({
    ".txt", ".md", ".markdown", ".rst", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf",
    ".sh", ".bash", ".zsh", ".fish", ".ps1", ".bat", ".cmd",
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rs", ".go", ".java", ".rb", ".php", ".pl", ".c", ".h", ".cpp",
    ".html", ".htm", ".xml", ".svg", ".css", ".sql", ".env", ".cursorrules", ".gitignore",
})

_BINARY_INSPECT_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg", ".pdf"})

# Codepoint classes constructed via integer ranges (never literal invisible chars).
_BIDI_CODEPOINTS: frozenset[int] = frozenset(
    set(range(0x202A, 0x202F))  # LRE, RLE, PDF, LRO, RLO
    | set(range(0x2066, 0x206A))  # LRI, RLI, FSI, PDI
    | {0x200E, 0x200F, 0x061C}  # LRM, RLM, ALM
)

_TAG_CODEPOINTS: frozenset[int] = frozenset(range(0xE0000, 0xE0080))

_ZERO_WIDTH_CODEPOINTS: frozenset[int] = frozenset({
    0x200B,  # ZERO WIDTH SPACE
    0x200C,  # ZERO WIDTH NON-JOINER
    0x200D,  # ZERO WIDTH JOINER
    0x2060,  # WORD JOINER
    0x2061,  # FUNCTION APPLICATION
    0x2062,  # INVISIBLE TIMES
    0x2063,  # INVISIBLE SEPARATOR
    0x2064,  # INVISIBLE PLUS
    0xFEFF,  # ZERO WIDTH NO-BREAK SPACE / MID-FILE BOM
    0x034F,  # COMBINING GRAPHEME JOINER
    0x180E,  # MONGOLIAN VOWEL SEPARATOR
})

_SOFT_HYPHEN = 0x00AD

_VARIATION_SELECTORS: frozenset[int] = frozenset(
    set(range(0xFE00, 0xFE10)) | set(range(0xE0100, 0xE01F0))
)

# Common Cyrillic / Greek confusable letters that look identical to Latin ASCII letters.
_CONFUSABLE_MAP: dict[int, str] = {
    0x0430: "a", 0x0435: "e", 0x043E: "o", 0x0440: "p", 0x0441: "c", 0x0443: "y", 0x0445: "x",
    0x0410: "A", 0x0412: "B", 0x0415: "E", 0x041A: "K", 0x041C: "M", 0x041D: "H", 0x041E: "O",
    0x0420: "P", 0x0421: "C", 0x0422: "T", 0x0425: "X",
    0x0391: "A", 0x0392: "B", 0x0395: "E", 0x0397: "H", 0x0399: "I", 0x039A: "K", 0x039C: "M",
    0x039D: "N", 0x039F: "O", 0x03A1: "P", 0x03A4: "T", 0x03A7: "X",
    0x03BF: "o", 0x03B1: "a", 0x03C1: "p",
}

# Benign OS extended attributes we should not alarm users about.
_BENIGN_XATTR_PREFIXES = (
    "com.apple.quarantine",
    "com.apple.macl",
    "com.apple.provenance",
    "com.apple.lastuseddate",
    "com.apple.metadata:",
    "com.apple.FinderInfo",
    "com.apple.TextEncoding",
    "com.apple.ResourceFork",
    "com.apple.decmpfs",
    "com.apple.icloud",
    "com.dropbox.",
    "security.selinux",
    "system.posix_acl_",
)

_TRACKING_PIXEL_RE = re.compile(
    r"""<img\b[^>]*(?:(?:width|height)\s*=\s*['"]?\s*[01](?:px)?\s*['"]?|opacity\s*:\s*0(?:\.0+)?\b|display\s*:\s*none\b)[^>]*src\s*=\s*['"](https?://[^'"]{4,300})['"]"""
    r"""|<img\b[^>]*src\s*=\s*['"](https?://[^'"]{4,300})['"][^>]*(?:(?:width|height)\s*=\s*['"]?\s*[01](?:px)?\s*['"]?|opacity\s*:\s*0(?:\.0+)?\b|display\s*:\s*none\b)""",
    re.I | re.S,
)
_BEACON_JS_RE = re.compile(r"\bnavigator\.sendBeacon\s*\(", re.I)
_SVG_SCRIPT_RE = re.compile(r"<script\b[^>]*>", re.I)
_URL_TRACKER_RE = re.compile(r"(?:/pixel\.|/open\.gif|/track(?:ing)?/|beacon|utm_source=)", re.I)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _is_emoji_base(ch: str) -> bool:
    cp = ord(ch)
    return (
        0x1F000 <= cp <= 0x1FAFF
        or 0x2600 <= cp <= 0x27BF
        or 0x2300 <= cp <= 0x23FF
        or 0x2B00 <= cp <= 0x2BFF
        or 0x2190 <= cp <= 0x21FF
        or cp in (0x00A9, 0x00AE, 0x203C, 0x2049, 0x2122, 0x2139, 0x3030, 0x303D, 0x3297, 0x3299)
    )


def _is_emoji_joiner_neighbor(ch: str) -> bool:
    cp = ord(ch)
    return _is_emoji_base(ch) or cp == 0xFE0F or 0x1F3FB <= cp <= 0x1F3FF


def _is_subdivision_flag_tag_span(line: str, idx: int) -> bool:
    """Return True when a U+E0000 tag char belongs to a valid emoji subdivision flag (e.g. England/Scotland/Wales)."""
    # Walk backwards over contiguous tag chars to see if directly preceded by U+1F3F4 (Black Flag)
    pos = idx
    while pos > 0 and ord(line[pos - 1]) in _TAG_CODEPOINTS:
        pos -= 1
    return pos > 0 and ord(line[pos - 1]) == 0x1F3F4


def _count_mixed_script_homoglyphs(line: str) -> int:
    """Count Cyrillic/Greek lookalike characters mixed directly inside a Latin/ASCII word token."""
    total = 0
    for token in re.findall(r"[^\s.,;:!?()\[\]{}<>\"'`/\\|=+-]+", line):
        has_ascii_alpha = any("A" <= ch <= "Z" or "a" <= ch <= "z" for ch in token)
        if not has_ascii_alpha:
            continue
        total += sum(1 for ch in token if ord(ch) in _CONFUSABLE_MAP)
    return total


def _decode_unicode_tags(chars: list[str]) -> str:
    decoded = []
    for ch in chars:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            decoded.append(chr(cp - 0xE0000))
    return "".join(decoded)[:300]


def inspect_text(text: str, *, source_label: str = "input", check_markup: bool = True) -> dict:
    """Scan text for hidden Unicode watermarks, BiDi overrides, tag steganography, homoglyphs, and beacons."""
    if not isinstance(text, str):
        raise ValueError("Provide text to inspect.")
    findings: list[dict] = []
    counts: Counter[str] = Counter()
    tag_chars: list[str] = []
    cleaned_chars: list[str] = []
    removed_count = 0

    lines = text.splitlines(keepends=True)
    if not lines and text:
        lines = [text]

    vs_run = 0
    soft_hyphen_count = 0
    homoglyph_lines: list[int] = []

    for line_no, line in enumerate(lines, start=1):
        line_confusables = _count_mixed_script_homoglyphs(line)
        line_zw_count = 0
        line_bidi: list[str] = []
        line_tags = 0
        line_vs_smuggle = 0

        for idx, ch in enumerate(line):
            cp = ord(ch)
            prev_ch = line[idx - 1] if idx > 0 else ""
            next_ch = line[idx + 1] if idx + 1 < len(line) else ""

            # Leading BOM on line 1 char 0 is standard UTF-8 BOM, not a watermark
            if line_no == 1 and idx == 0 and cp == 0xFEFF:
                cleaned_chars.append(ch)
                continue

            if cp in _BIDI_CODEPOINTS:
                counts["bidi_override"] += 1
                line_bidi.append(f"U+{cp:04X}")
                removed_count += 1
                continue

            if cp in _TAG_CODEPOINTS:
                # Valid Unicode subdivision flag emojis (England/Scotland/Wales) start with U+1F3F4
                if _is_subdivision_flag_tag_span(line, idx):
                    cleaned_chars.append(ch)
                    continue
                counts["unicode_tag"] += 1
                tag_chars.append(ch)
                line_tags += 1
                removed_count += 1
                continue

            if cp in _VARIATION_SELECTORS:
                # Single U+FE0F directly following an emoji or keycap base (0-9, #, *) is normal emoji presentation
                is_keycap = prev_ch in "0123456789#*" and next_ch == "\u20e3"
                if cp == 0xFE0F and prev_ch and (_is_emoji_base(prev_ch) or is_keycap) and vs_run == 0:
                    cleaned_chars.append(ch)
                    continue
                vs_run += 1
                counts["variation_selector_smuggling"] += 1
                line_vs_smuggle += 1
                removed_count += 1
                continue
            else:
                vs_run = 0

            if cp in _ZERO_WIDTH_CODEPOINTS:
                # Allow ZWJ between emoji/presentation/skin-tone characters (e.g. heart on fire, rainbow flag, families)
                if cp == 0x200D and prev_ch and next_ch and _is_emoji_joiner_neighbor(prev_ch) and _is_emoji_joiner_neighbor(next_ch):
                    cleaned_chars.append(ch)
                    continue
                counts["zero_width_watermark"] += 1
                line_zw_count += 1
                removed_count += 1
                continue

            if cp == _SOFT_HYPHEN:
                soft_hyphen_count += 1
                counts["soft_hyphen"] += 1
                removed_count += 1
                continue

            cleaned_chars.append(ch)

        if line_bidi:
            findings.append({
                "kind": "bidi_override",
                "severity": "high",
                "source": source_label,
                "line": line_no,
                "title": f"Trojan Source / BiDi text override ({', '.join(line_bidi[:4])})",
                "detail": (
                    f"Line {line_no} contains {len(line_bidi)} bidirectional control character(s) that can disguise "
                    "what code or commands actually execute."
                ),
            })
        if line_tags:
            findings.append({
                "kind": "unicode_tag",
                "severity": "high",
                "source": source_label,
                "line": line_no,
                "title": f"Invisible Unicode Tag steganography ({line_tags} hidden tag char(s))",
                "detail": f"Line {line_no} embeds {line_tags} invisible U+E0000-block tag character(s) often used for covert watermarks or hidden AI prompt injection.",
            })
        if line_vs_smuggle:
            findings.append({
                "kind": "variation_selector_smuggling",
                "severity": "high" if line_vs_smuggle >= 4 else "medium",
                "source": source_label,
                "line": line_no,
                "title": f"Variation Selector invisible data smuggling ({line_vs_smuggle} selector(s))",
                "detail": f"Line {line_no} contains {line_vs_smuggle} non-emoji Unicode variation selector(s) capable of hiding binary watermarks or payloads.",
            })
        if line_zw_count:
            findings.append({
                "kind": "zero_width_watermark",
                "severity": "medium",
                "source": source_label,
                "line": line_no,
                "title": f"Zero-width invisible watermark characters ({line_zw_count} found)",
                "detail": f"Line {line_no} contains {line_zw_count} invisible zero-width character(s) (ZWSP/ZWNJ/ZWJ/Word Joiner/mid-file BOM).",
            })
        if line_confusables >= 1:
            counts["homoglyph_spoof"] += line_confusables
            if len(homoglyph_lines) < 5:
                homoglyph_lines.append(line_no)

    if homoglyph_lines:
        findings.append({
            "kind": "homoglyph_spoof",
            "severity": "medium",
            "source": source_label,
            "line": homoglyph_lines[0],
            "title": f"Mixed-script homoglyph lookalike characters ({counts['homoglyph_spoof']} found)",
            "detail": (
                f"Found Cyrillic/Greek lookalike letters mixed into Latin ASCII text on line(s) "
                f"{', '.join(str(n) for n in homoglyph_lines)}."
            ),
        })

    if soft_hyphen_count >= 3:
        findings.append({
            "kind": "soft_hyphen_watermark",
            "severity": "low",
            "source": source_label,
            "line": None,
            "title": f"Cluster of {soft_hyphen_count} invisible soft-hyphen characters (U+00AD)",
            "detail": "Repeated invisible soft hyphens are commonly used to fingerprint copied text.",
        })
    elif soft_hyphen_count > 0:
        # Benign 1-2 typographic soft hyphens are not flagged as watermarks; keep removed_count consistent with clean state.
        removed_count = max(0, removed_count - soft_hyphen_count)

    if check_markup:
        for match in _TRACKING_PIXEL_RE.finditer(text):
            url = (match.group(1) or match.group(2) or "")[:200]
            counts["tracking_pixel"] += 1
            findings.append({
                "kind": "tracking_pixel",
                "severity": "medium",
                "source": source_label,
                "line": text.count("\n", 0, match.start()) + 1,
                "title": "Hidden 1x1 or invisible remote tracking pixel",
                "detail": f"Invisible <img> tag beacons out to {url}.",
            })
            if counts["tracking_pixel"] >= 8:
                break
        if _BEACON_JS_RE.search(text):
            counts["beacon_script"] += 1
            findings.append({
                "kind": "beacon_script",
                "severity": "medium",
                "source": source_label,
                "line": None,
                "title": "Background navigator.sendBeacon() callout detected",
                "detail": "Document or script uses sendBeacon() to silently transmit background tracking packets.",
            })
        if "<svg" in text.lower() and _SVG_SCRIPT_RE.search(text):
            counts["svg_embedded_script"] += 1
            findings.append({
                "kind": "svg_embedded_script",
                "severity": "high",
                "source": source_label,
                "line": None,
                "title": "Active <script> embedded inside SVG image",
                "detail": "SVG contains executable JavaScript that runs if opened directly in a browser.",
            })

    decoded_tags = _decode_unicode_tags(tag_chars) if tag_chars else ""
    if decoded_tags:
        for item in findings:
            if item["kind"] == "unicode_tag":
                item["decoded_hidden_text"] = decoded_tags
                item["detail"] += f" Decoded hidden message: {decoded_tags!r}."
                break

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (sev_rank.get(f["severity"], 4), f.get("line") or 0))
    return {
        "source": source_label,
        "clean": len(findings) == 0,
        "finding_count": len(findings),
        "counts": dict(counts),
        "decoded_hidden_tags": decoded_tags,
        "findings": findings[:_MAX_FINDINGS],
        "removed_invisible_chars": removed_count,
        "cleaned_text": "".join(cleaned_chars),
    }


def _inspect_png(raw: bytes, source_label: str) -> list[dict]:
    findings: list[dict] = []
    if len(raw) < 24 or raw[:8] != b"\x89PNG\r\n\x1a\n":
        return findings
    offset = 8
    text_tags: list[str] = []
    iend_end: int | None = None
    while offset + 12 <= len(raw):
        length = struct.unpack(">I", raw[offset:offset + 4])[0]
        chunk_type = raw[offset + 4:offset + 8]
        data_start = offset + 8
        data_end = data_start + length
        if data_end + 4 > len(raw):
            break
        if chunk_type in (b"tEXt", b"iTXt", b"zTXt"):
            key = raw[data_start:min(data_end, data_start + 80)].split(b"\x00", 1)[0].decode("latin1", errors="ignore")
            if key:
                text_tags.append(key)
        if chunk_type == b"IEND":
            iend_end = data_end + 4
            break
        offset = data_end + 4
    if iend_end is not None and len(raw) - iend_end > 16:
        extra = len(raw) - iend_end
        findings.append({
            "kind": "polyglot_trailing_data",
            "severity": "high",
            "source": source_label,
            "line": None,
            "title": f"Hidden trailing payload after PNG IEND ({extra} extra bytes)",
            "detail": f"File contains {extra} hidden byte(s) appended after the official PNG image end marker — a common steganography or polyglot hiding technique.",
        })
    watermark_keys = [
        k for k in text_tags
        if any(tok in k.lower() for tok in ("watermark", "xmp", "author", "comment", "c2pa", "digital", "track", "prompt", "parameters"))
        or re.search(r"(?:^|[_\-\s])id(?:$|[_\-\s])", k.lower())
    ]
    if watermark_keys:
        findings.append({
            "kind": "image_metadata_tags",
            "severity": "low",
            "source": source_label,
            "line": None,
            "title": f"Embedded PNG metadata tags ({', '.join(watermark_keys[:6])})",
            "detail": "Image contains embedded text/XMP metadata chunks that may carry provenance, prompt, or tracking watermarks.",
        })
    return findings


def _inspect_jpeg(raw: bytes, source_label: str) -> list[dict]:
    findings: list[dict] = []
    if len(raw) < 4 or raw[:2] != b"\xff\xd8":
        return findings
    eoi = raw.rfind(b"\xff\xd9")
    if eoi != -1:
        trailing = raw[eoi + 2:]
        if len(trailing) > 16 and any(b != 0 for b in trailing):
            findings.append({
                "kind": "polyglot_trailing_data",
                "severity": "high",
                "source": source_label,
                "line": None,
                "title": f"Hidden trailing payload after JPEG EOI ({len(trailing)} extra bytes)",
                "detail": f"File contains {len(trailing)} hidden non-zero byte(s) after the JPEG end-of-image marker.",
            })
    if b"http://ns.adobe.com/xap/1.0/" in raw[:65536] or b"c2pa" in raw[:65536].lower():
        findings.append({
            "kind": "image_metadata_tags",
            "severity": "low",
            "source": source_label,
            "line": None,
            "title": "Embedded XMP / C2PA provenance metadata in JPEG",
            "detail": "JPEG contains XMP or Content Credentials (C2PA) metadata blocks.",
        })
    return findings


def _inspect_pdf(raw: bytes, source_label: str) -> list[dict]:
    findings: list[dict] = []
    if not raw.startswith(b"%PDF-"):
        return findings
    eof_idx = raw.rfind(b"%%EOF")
    if eof_idx != -1:
        trailing = raw[eof_idx + 5:].strip()
        if len(trailing) > 32:
            findings.append({
                "kind": "polyglot_trailing_data",
                "severity": "high",
                "source": source_label,
                "line": None,
                "title": f"Hidden trailing data after PDF %%EOF ({len(trailing)} bytes)",
                "detail": "PDF contains unexpected hidden data appended after its final %%EOF marker.",
            })
    sample = raw[:512 * 1024]
    has_direct_script = bool(re.search(rb"/(?:JavaScript|JS|Launch)\b", sample))
    has_active_open = bool(re.search(rb"/(?:OpenAction|AA)\s*(?:<<[^>]{0,240}/(?:JavaScript|JS|Launch|URI|SubmitForm|GoToR)\b)", sample, re.DOTALL))
    if has_direct_script or has_active_open:
        findings.append({
            "kind": "pdf_active_script",
            "severity": "high",
            "source": source_label,
            "line": None,
            "title": "Embedded active script or auto-action inside PDF",
            "detail": "PDF contains /JavaScript, /JS, /Launch, or active /OpenAction tags that can execute or phone home when opened.",
        })
    return findings


def _inspect_xattrs(path: Path, source_label: str) -> list[dict]:
    findings: list[dict] = []
    if not hasattr(os, "listxattr"):
        return findings
    try:
        attrs = os.listxattr(path, follow_symlinks=False)
    except OSError:
        return findings
    for name in attrs:
        if any(name.startswith(prefix) for prefix in _BENIGN_XATTR_PREFIXES):
            continue
        try:
            val = os.getxattr(path, name, follow_symlinks=False)
            size = len(val)
        except OSError:
            size = 0
        # Flag unusual non-OS extended attributes, especially if large or carrying script-like data
        if size > 256 or name.lower().startswith(("user.", "custom.", "hidden.", "payload")):
            findings.append({
                "kind": "hidden_xattr",
                "severity": "high" if size > 1024 else "medium",
                "source": source_label,
                "line": None,
                "title": f"Hidden extended attribute '{name}' ({size} bytes)",
                "detail": f"File carries a non-standard extended attribute '{name}' ({size} bytes) that is invisible in normal file listings.",
            })
    return findings


def _read_bounded_file(path: Path, limit: int) -> bytes | None:
    try:
        flags = os.O_RDONLY
        if os.name == "posix":
            flags |= os.O_NOFOLLOW | os.O_NONBLOCK
        else:
            flags |= os.O_BINARY
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
                return None
            return handle.read(limit)
    except OSError:
        return None


def inspect_file(path: Path, *, display_label: str | None = None) -> dict:
    """Inspect a single local file for invisible Unicode watermarks, beacons, polyglot payloads, and xattrs."""
    label = display_label or str(path)
    ext = path.suffix.lower()
    findings: list[dict] = []
    decoded_tags = ""
    cleaned_text: str | None = None
    removed_chars = 0

    findings.extend(_inspect_xattrs(path, label))

    if ext in _BINARY_INSPECT_EXTENSIONS:
        raw = _read_bounded_file(path, _MAX_BINARY_BYTES)
        if raw is not None:
            if ext == ".png":
                findings.extend(_inspect_png(raw, label))
            elif ext in (".jpg", ".jpeg"):
                findings.extend(_inspect_jpeg(raw, label))
            elif ext == ".pdf":
                findings.extend(_inspect_pdf(raw, label))
    else:
        raw = _read_bounded_file(path, _MAX_TEXT_BYTES)
        if raw is not None and b"\x00" not in raw[:4096]:
            text = raw.decode("utf-8", errors="replace")
            res = inspect_text(text, source_label=label, check_markup=(ext in (".html", ".htm", ".md", ".svg", ".xml", "")))
            findings.extend(res["findings"])
            decoded_tags = res["decoded_hidden_tags"]
            cleaned_text = res["cleaned_text"]
            removed_chars = res["removed_invisible_chars"]

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: sev_rank.get(f["severity"], 4))
    return {
        "path": label,
        "clean": len(findings) == 0,
        "finding_count": len(findings),
        "decoded_hidden_tags": decoded_tags,
        "removed_invisible_chars": removed_chars,
        "findings": findings[:_MAX_FINDINGS],
        "has_cleaned_text": cleaned_text is not None and removed_chars > 0,
    }


def inspect_path(target: Path) -> dict:
    """Inspect a local file or bounded directory tree for hidden watermarks, invisible text, and covert metadata."""
    resolved = target.expanduser().resolve(strict=True)
    files_scanned = 0
    all_findings: list[dict] = []
    flagged_files: list[str] = []
    decoded_tags_parts: list[str] = []
    total_removed_chars = 0

    if resolved.is_file():
        res = inspect_file(resolved)
        files_scanned = 1
        all_findings.extend(res["findings"])
        total_removed_chars += int(res.get("removed_invisible_chars") or 0)
        if res.get("decoded_hidden_tags"):
            decoded_tags_parts.append(str(res["decoded_hidden_tags"]))
        if not res["clean"]:
            flagged_files.append(str(resolved))
    elif resolved.is_dir():
        for root, dirs, filenames in os.walk(resolved, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
            for name in sorted(filenames):
                if files_scanned >= _MAX_DIR_FILES:
                    break
                file_path = Path(root) / name
                ext = file_path.suffix.lower()
                if ext not in _TEXT_EXTENSIONS and ext not in _BINARY_INSPECT_EXTENSIONS and name not in (
                    ".zshrc", ".bashrc", ".profile", ".zprofile", ".bash_profile", ".zshenv",
                    "authorized_keys", "CLAUDE.md", "AGENTS.md", "SKILL.md", ".cursorrules",
                ):
                    continue
                files_scanned += 1
                try:
                    rel = file_path.relative_to(resolved).as_posix()
                except ValueError:
                    rel = str(file_path)
                res = inspect_file(file_path, display_label=rel)
                total_removed_chars += int(res.get("removed_invisible_chars") or 0)
                if res.get("decoded_hidden_tags"):
                    decoded_tags_parts.append(f"{rel}: {res['decoded_hidden_tags']}")
                if not res["clean"]:
                    flagged_files.append(rel)
                    all_findings.extend(res["findings"])
                    if len(all_findings) >= _MAX_FINDINGS:
                        break
            if files_scanned >= _MAX_DIR_FILES or len(all_findings) >= _MAX_FINDINGS:
                break
    else:
        raise ValueError("Selected path is neither a regular file nor a directory.")

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    all_findings.sort(key=lambda f: sev_rank.get(f["severity"], 4))
    high_count = sum(1 for f in all_findings if f["severity"] in ("critical", "high"))
    return {
        "scanned_at": _utc_now(),
        "target": str(resolved),
        "files_scanned": files_scanned,
        "flagged_files": flagged_files[:60],
        "finding_count": len(all_findings),
        "high_risk_count": high_count,
        "decoded_hidden_tags": " | ".join(decoded_tags_parts)[:300],
        "removed_invisible_chars": total_removed_chars,
        "clean": len(all_findings) == 0,
        "verdict": "red" if high_count > 0 else ("amber" if all_findings else "green"),
        "findings": all_findings[:_MAX_FINDINGS],
    }


def clean_file_copy(source: Path, dest: Path) -> dict:
    """Write a watermark-stripped copy of a text file to dest without modifying source."""
    src = source.expanduser().resolve(strict=True)
    dst = dest.expanduser().resolve()
    if src == dst:
        raise ValueError("Choose a different output path so the original file is preserved.")
    raw = _read_bounded_file(src, _MAX_TEXT_BYTES)
    if raw is None:
        raise ValueError("Source file could not be read or exceeds the 2 MiB text limit.")
    if b"\x00" in raw[:4096]:
        raise ValueError("Only text files can be watermark-cleaned.")
    text = raw.decode("utf-8", errors="replace")
    result = inspect_text(text, source_label=str(src), check_markup=False)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(result["cleaned_text"], encoding="utf-8")
    return {
        "source": str(src),
        "output": str(dst),
        "removed_invisible_chars": result["removed_invisible_chars"],
        "decoded_hidden_tags": result["decoded_hidden_tags"],
    }


def _safe_is_file(path: Path) -> bool:
    try:
        return path.is_file() and not path.is_symlink()
    except OSError:
        return False


def _safe_is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


def scan_default_configs(home: Path | None = None) -> dict:
    """Fast automatic sweep of critical shell, SSH, AI agent, and startup configs for hidden watermarks & BiDi tricks."""
    resolved_home = Path(home) if home is not None else Path.home()
    candidates: list[tuple[str, Path]] = [
        ("~/.zshrc", resolved_home / ".zshrc"),
        ("~/.zshenv", resolved_home / ".zshenv"),
        ("~/.zprofile", resolved_home / ".zprofile"),
        ("~/.bashrc", resolved_home / ".bashrc"),
        ("~/.bash_profile", resolved_home / ".bash_profile"),
        ("~/.profile", resolved_home / ".profile"),
        ("~/.config/fish/config.fish", resolved_home / ".config" / "fish" / "config.fish"),
        ("~/.ssh/config", resolved_home / ".ssh" / "config"),
        ("~/.ssh/authorized_keys", resolved_home / ".ssh" / "authorized_keys"),
        ("~/.cursor/mcp.json", resolved_home / ".cursor" / "mcp.json"),
        ("~/.claude/settings.json", resolved_home / ".claude" / "settings.json"),
        ("~/.claude.json", resolved_home / ".claude.json"),
        ("~/.openclaw/openclaw.json", resolved_home / ".openclaw" / "openclaw.json"),
        ("~/.cursorrules", resolved_home / ".cursorrules"),
        ("~/CLAUDE.md", resolved_home / "CLAUDE.md"),
        ("~/AGENTS.md", resolved_home / "AGENTS.md"),
    ]
    if platform.system() == "Darwin":
        la_dir = resolved_home / "Library" / "LaunchAgents"
        try:
            for entry in sorted(la_dir.glob("*.plist"))[:40]:
                candidates.append((f"~/Library/LaunchAgents/{entry.name}", entry))
        except OSError:
            pass

    files_scanned = 0
    findings: list[dict] = []
    flagged_files: list[str] = []
    for label, path in candidates:
        if not _safe_is_file(path):
            continue
        files_scanned += 1
        res = inspect_file(path, display_label=label)
        if not res["clean"]:
            flagged_files.append(label)
            findings.extend(res["findings"])

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: sev_rank.get(f["severity"], 4))
    high_count = sum(1 for f in findings if f["severity"] in ("critical", "high"))
    return {
        "scanned_at": _utc_now(),
        "files_scanned": files_scanned,
        "flagged_files": flagged_files,
        "finding_count": len(findings),
        "high_risk_count": high_count,
        "clean": len(findings) == 0,
        "verdict": "red" if high_count > 0 else ("amber" if findings else "green"),
        "findings": findings[:_MAX_FINDINGS],
    }


def watermark_check(snapshot: dict | None = None, *, home: Path | None = None) -> dict:
    """Return a standard Wardr posture check for hidden watermarks and invisible Unicode in critical configs."""
    data = snapshot if isinstance(snapshot, dict) else scan_default_configs(home=home)
    files_scanned = int(data.get("files_scanned") or 0)
    findings = data.get("findings") or []
    high_count = int(data.get("high_risk_count") or 0)

    if findings:
        status = "fail"
        severity = "high" if high_count > 0 else "medium"
        summary = "; ".join(f"{f['source']}: {f['title']}" for f in findings[:3])
        evidence = f"Detected {len(findings)} hidden watermark, invisible Unicode, or covert attribute issue(s) across {files_scanned} config file(s): {summary}."
    else:
        status = "pass"
        severity = "medium"
        evidence = (
            f"Scanned {files_scanned} shell, SSH, AI-agent, and startup config file(s). "
            "No invisible Unicode watermarks, Trojan Source BiDi overrides, or hidden payload attributes found."
        )

    return {
        "id": "hidden-watermarks-configs",
        "title": "Hidden watermarks & invisible Unicode guard",
        "category": "Stealth & Integrity",
        "severity": severity,
        "status": status,
        "evidence": evidence,
        "risk": "Invisible Unicode tags, zero-width watermarks, and BiDi overrides can hide malicious commands, spoof code reviews, or smuggle covert AI prompt injections.",
        "remediation": "Open Machine Guard → Watermark Inspector to reveal and strip invisible characters from flagged files or pasted text.",
        "can_fix": False,
        "references": [],
    }


def format_watermarks_text(result: dict) -> str:
    """Render a clean, human-readable terminal summary of a watermark inspection."""
    clean = bool(result.get("clean"))
    target = result.get("target") or result.get("source") or "pasted text"
    badge = "CLEAN" if clean else ("ALERT" if result.get("verdict") == "red" else "REVIEW")
    lines = [
        f"Wardr Watermark Inspector — [{badge}]",
        f"Target: {target}",
    ]
    if "files_scanned" in result:
        lines.append(
            f"Scanned {result['files_scanned']} file(s) · {result.get('finding_count', 0)} signal(s) found"
        )
    else:
        lines.append(
            f"Removed invisible chars: {result.get('removed_invisible_chars', 0)} · "
            f"{result.get('finding_count', 0)} signal(s) found"
        )
    if result.get("decoded_hidden_tags"):
        lines.append(f"Decoded hidden Tag message: {result['decoded_hidden_tags']}")
    findings = result.get("findings") or []
    if findings:
        lines.append("")
        lines.append("Findings:")
        for item in findings[:25]:
            loc = f"{item.get('source', '')}" + (f" (line {item['line']})" if item.get("line") else "")
            lines.append(f"  - [{str(item.get('severity', 'medium')).upper()}] {item.get('title', '')} — {loc}")
            if item.get("detail"):
                lines.append(f"    {item['detail']}")
    else:
        lines.append("No invisible Unicode watermarks, Trojan Source BiDi overrides, tracking beacons, or covert payloads detected.")
    return "\n".join(lines) + "\n"
