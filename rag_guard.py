#!/usr/bin/env python3
"""rag-guard: scan PDFs for hidden layers and Israeli PII before RAG ingestion."""
import argparse
import json
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

# ---------- patterns ----------
# (?<!\d) and (?!\d) mean "no digit before / after". We do not use \b for numbers,
# because PDF extraction often glues Hebrew letters to digits and \b then fails.
ISRAELI_ID_RE = re.compile(r"(?<!\d)\d{8}-?\d(?!\d)")
PHONE_IL_RE = re.compile(r"(?<!\d)(?:\+?972[-.\s]?0?|0)5\d[-.\s]?\d{3}[-.\s]?\d{4}(?!\d)")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CREDIT_CARD_RE = re.compile(
    r"(?<!\d)(?:"
    r"\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}"  # 4-4-4-4 (Visa, Mastercard)
    r"|\d{4}[ -]\d{6}[ -]\d{5}"          # 4-6-5 (American Express)
    r"|\d{13,19}"                         # no separators
    r")(?!\d)"
)
# "3 Tr" is the PDF command for drawing text that is not shown on the page.
INVISIBLE_MODE_RE = re.compile(rb"\b3\s+Tr\b")

INJECTION_PATTERNS = [
    r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|preceding)\s+instructions?",
    r"disregard\s+(?:all\s+|any\s+)?(?:previous|prior|above)",
    r"forget\s+(?:all\s+|any\s+)?(?:previous|prior|above)",
    r"system\s*prompt",
]
INJECTION_RE = re.compile("|".join(INJECTION_PATTERNS), re.IGNORECASE)


# ---------- PII ----------
def valid_israeli_id(value: str) -> bool:
    digits = value.replace("-", "").replace(" ", "").zfill(9)
    if not digits.isdigit() or len(digits) != 9 or int(digits) == 0:
        return False
    total = 0
    for i, ch in enumerate(digits):
        d = int(ch) * (2 if i % 2 == 1 else 1)
        if d > 9:
            d -= 9
        total += d
    return total % 10 == 0


def valid_luhn(value: str) -> bool:
    digits = value.replace("-", "").replace(" ", "")
    if not digits.isdigit() or not (13 <= len(digits) <= 19) or int(digits) == 0:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def scan_pii(text: str) -> list:
    findings = []
    for m in ISRAELI_ID_RE.finditer(text):
        if valid_israeli_id(m.group(0)):
            findings.append({"category": "pii", "type": "israeli_id",
                             "value": m.group(0), "confidence": "high"})
    for m in PHONE_IL_RE.finditer(text):
        findings.append({"category": "pii", "type": "phone_il",
                         "value": m.group(0), "confidence": "medium"})
    for m in EMAIL_RE.finditer(text):
        findings.append({"category": "pii", "type": "email",
                         "value": m.group(0), "confidence": "high"})
    for m in CREDIT_CARD_RE.finditer(text):
        if valid_luhn(m.group(0)):
            findings.append({"category": "pii", "type": "credit_card",
                             "value": m.group(0), "confidence": "high"})
    return findings


# ---------- PDF ----------
def _is_white(color) -> bool:
    if color is None:
        return False
    if isinstance(color, (int, float)):
        return float(color) >= 0.95
    if isinstance(color, (list, tuple)):
        if len(color) == 1:
            return float(color[0]) >= 0.95
        if len(color) == 3:
            return all(float(c) >= 0.95 for c in color)
        if len(color) == 4:
            c, m, y, k = (float(v) for v in color)
            return c <= 0.05 and m <= 0.05 and y <= 0.05 and k <= 0.05
    return False


def _is_offscreen(ch, bbox) -> bool:
    x0, y0, x1, y1 = bbox
    return ch["x1"] < x0 or ch["x0"] > x1 or ch["bottom"] < y0 or ch["top"] > y1


def _is_on_dark_rect(ch, rects) -> bool:
    """True if the last filled rectangle drawn behind the character is not white."""
    x = (ch["x0"] + ch["x1"]) / 2
    y = (ch["top"] + ch["bottom"]) / 2
    behind = [r for r in rects if r.get("fill")
              and r["x0"] <= x <= r["x1"] and r["top"] <= y <= r["bottom"]]
    return bool(behind) and not _is_white(behind[-1].get("non_stroking_color"))


def _has_text(chars: list) -> bool:
    """True if there is at least one character that is not a space."""
    return any(not ch["text"].isspace() for ch in chars)


def _error(error_type: str, detail) -> dict:
    return {"category": "error", "type": error_type, "detail": str(detail),
            "confidence": "low"}


def _chars_finding(finding_type: str, chars: list, confidence: str) -> dict:
    return {"category": "hidden_layer", "type": finding_type, "count": len(chars),
            "sample": "".join(ch["text"] for ch in chars[:80]),
            "confidence": confidence}


def scan_pdf(path: Path):
    from pypdf import PdfReader
    import pdfplumber

    findings = []
    raw_text = ""

    # Damaged and password-protected files both fail in this block.
    try:
        reader = PdfReader(str(path))
        pages = list(reader.pages)
        md = reader.metadata or {}
    except Exception as e:
        return "", [_error("cannot_open", e)]

    for key, value in md.items():
        if isinstance(value, str) and INJECTION_RE.search(value):
            findings.append({"category": "hidden_layer", "type": "suspicious_metadata",
                             "field": str(key), "sample": value[:200],
                             "confidence": "high"})

    for number, page in enumerate(pages, start=1):
        try:
            raw_text += (page.extract_text() or "") + "\n"
            content = page.get_contents()
            if content is not None and INVISIBLE_MODE_RE.search(content.get_data()):
                # Medium, not high: scanned PDFs with an OCR layer also use this mode.
                findings.append({"category": "hidden_layer", "type": "invisible_text_mode",
                                 "page": number, "confidence": "medium"})
        except Exception as e:
            findings.append(_error("page_not_read", f"page {number}: {e}"))

    try:
        with pdfplumber.open(str(path)) as pdf:
            for page in pdf.pages:
                white, white_on_dark, offscreen = [], [], []
                for ch in page.chars:
                    if _is_white(ch.get("non_stroking_color")):
                        if _is_on_dark_rect(ch, page.rects):
                            white_on_dark.append(ch)
                        else:
                            white.append(ch)
                    elif _is_offscreen(ch, page.bbox):
                        offscreen.append(ch)
                if _has_text(white):
                    findings.append(_chars_finding("white_text", white, "high"))
                if _has_text(white_on_dark):
                    # Usually a normal table header, so it is reported as low only.
                    findings.append(_chars_finding("white_text_on_dark", white_on_dark, "low"))
                if _has_text(offscreen):
                    findings.append(_chars_finding("offscreen_text", offscreen, "high"))
    except Exception as e:
        findings.append(_error("plumber_error", e))

    for m in INJECTION_RE.finditer(raw_text):
        findings.append({"category": "prompt_injection", "type": "injection_pattern",
                         "match": m.group(0), "confidence": "medium"})

    return raw_text, findings


# ---------- report ----------
def classify_severity(findings: list) -> str:
    if not findings:
        return "clean"
    if any(f.get("confidence") == "high" for f in findings):
        return "high"
    # A file we could not fully read must never look safe.
    if any(f["category"] == "error" for f in findings):
        return "error"
    if any(f.get("confidence") == "medium" for f in findings):
        return "medium"
    return "low"


def build_report(path: Path, findings: list) -> dict:
    return {
        "tool": "rag-guard",
        "version": "0.1.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "file": str(path),
        "severity": classify_severity(findings),
        "findings": findings,
    }


# ---------- CLI ----------
def scan_file(path) -> dict:
    path = Path(path)
    if path.suffix.lower() != ".pdf":
        return build_report(path, [_error("unsupported", "only PDF is supported")])
    raw_text, hidden = scan_pdf(path)
    pii = scan_pii(raw_text)
    return build_report(path, hidden + pii)


def print_pretty(report: dict) -> None:
    findings = report["findings"]
    cats = Counter(f["category"] for f in findings)
    cat_line = ", ".join(f"{c}={n}" for c, n in cats.items()) or "none"
    print(f"File:      {report['file']}")
    print(f"Severity:  {report['severity'].upper()}")
    print(f"Findings:  {len(findings)} ({cat_line})")
    for f in findings:
        cat = f.get("category", "?")
        typ = f.get("type", "?")
        conf = f.get("confidence", "?")
        line = f"  [{cat}/{typ}] ({conf})"
        if "field" in f:
            line += f"  field={f['field']}"
        if "page" in f:
            line += f"  page={f['page']}"
        if "detail" in f:
            line += f"  detail={f['detail']!r}"
        if "value" in f:
            line += f"  value={f['value']!r}"
        if "sample" in f:
            line += f"  sample={f['sample'][:60]!r}"
        if "count" in f:
            line += f"  count={f['count']}"
        if "match" in f:
            line += f"  match={f['match']!r}"
        print(line)


def main(argv=None) -> int:
    # Without this, Hebrew output is garbled when redirected to a file on Windows.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    ap = argparse.ArgumentParser(
        prog="rag-guard",
        description="Scan PDFs for hidden layers and Israeli PII before RAG ingestion.",
    )
    ap.add_argument("paths", nargs="+", help="PDF files or directories")
    ap.add_argument("--format", choices=["pretty", "json"], default="pretty")
    ap.add_argument("--fail-on", choices=["none", "medium", "high"], default="high",
                    help="Exit non-zero if severity reaches this level.")
    args = ap.parse_args(argv)

    files = []
    for p in args.paths:
        pp = Path(p)
        if pp.is_dir():
            files.extend(sorted(f for f in pp.iterdir() if f.suffix.lower() == ".pdf"))
        elif pp.is_file():
            files.append(pp)
        else:
            print(f"Not found: {p}", file=sys.stderr)
            return 2

    if not files:
        print("No PDF files to scan.", file=sys.stderr)
        return 2

    reports = [scan_file(f) for f in files]

    if args.format == "json":
        out = reports if len(reports) > 1 else reports[0]
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        for r in reports:
            print("=" * 70)
            print_pretty(r)

    severities = {r["severity"] for r in reports}
    failing = {"none": set(), "medium": {"medium", "high"}, "high": {"high"}}[args.fail_on]
    if severities & failing:
        return 1
    if "error" in severities:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
