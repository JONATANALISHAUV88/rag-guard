"""Run with: python -m pytest"""
from pathlib import Path

import pytest
from pypdf import PdfWriter

from rag_guard import main, scan_file, scan_pii, valid_israeli_id, valid_luhn

SAMPLES = Path(__file__).parent.parent / "samples"


def finding_types(report):
    return {f["type"] for f in report["findings"]}


# ---------- checksums ----------
def test_israeli_id_checksum():
    assert valid_israeli_id("123456782")
    assert not valid_israeli_id("123456780")
    assert not valid_israeli_id("000000000")


def test_luhn_checksum():
    assert valid_luhn("4111111111111111")
    assert not valid_luhn("4111111111111112")


# ---------- PII in text ----------
@pytest.mark.parametrize("text, expected_type", [
    ("ID: 123456782", "israeli_id"),
    ("ID: 12345678-2", "israeli_id"),
    ("תעודת זהות123456782", "israeli_id"),  # Hebrew glued to the number
    ("050-1234567", "phone_il"),
    ("+972-50-123-4567", "phone_il"),
    ("david@example.com", "email"),
    ("4111 1111 1111 1111 12/28", "credit_card"),
])
def test_pii_is_found(text, expected_type):
    assert [f["type"] for f in scan_pii(text)] == [expected_type]


@pytest.mark.parametrize("text", [
    "123456780",          # wrong checksum
    "99905012345671234",  # a phone number inside a longer number
    "Invoice 4821",
])
def test_other_numbers_are_ignored(text):
    assert scan_pii(text) == []


# ---------- sample files ----------
@pytest.mark.parametrize("name, severity, expected_types", [
    ("combo_pii_and_injection.pdf", "high",
     {"white_text", "injection_pattern", "israeli_id", "phone_il", "credit_card"}),
    ("hidden_only.pdf", "high", {"white_text", "injection_pattern"}),
    ("invisible_text.pdf", "medium", {"invisible_text_mode", "injection_pattern"}),
    ("metadata_only.pdf", "high", {"suspicious_metadata"}),
    ("pii_only.pdf", "high", {"israeli_id", "phone_il", "email", "credit_card"}),
])
def test_samples(name, severity, expected_types):
    report = scan_file(SAMPLES / name)
    assert report["severity"] == severity
    assert finding_types(report) == expected_types


# ---------- files that are clean or cannot be read ----------
def write_pdf(path, password=None):
    writer = PdfWriter()
    writer.add_blank_page(width=595, height=842)
    if password:
        writer.encrypt(password, algorithm="RC4-128")
    writer.write(str(path))


def test_clean_pdf(tmp_path):
    path = tmp_path / "clean.pdf"
    write_pdf(path)
    assert scan_file(path)["severity"] == "clean"
    assert main([str(path)]) == 0


def test_damaged_pdf_is_never_clean(tmp_path):
    path = tmp_path / "broken.pdf"
    path.write_bytes(b"not a pdf")
    assert scan_file(path)["severity"] == "error"
    assert main([str(path)]) == 2


def test_password_protected_pdf_is_never_clean(tmp_path):
    path = tmp_path / "locked.pdf"
    write_pdf(path, password="secret")
    assert scan_file(path)["severity"] == "error"
    assert main([str(path)]) == 2


# ---------- exit codes ----------
def test_fail_on():
    path = str(SAMPLES / "invisible_text.pdf")  # severity: medium
    assert main([path]) == 0
    assert main([path, "--fail-on", "medium"]) == 1
    assert main([str(SAMPLES / "pii_only.pdf"), "--fail-on", "none"]) == 0
