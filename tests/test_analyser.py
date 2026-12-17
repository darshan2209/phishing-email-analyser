"""Tests for the phishing email analyser.

Covers header parsing edge cases, URL extraction (including bodies
encoded as base64 / quoted-printable and HTML text/target mismatches),
attachment hashing, and the expected verdict for every sample file.
"""

import hashlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishing_email_analyser import analyse_bytes, analyse_file
from phishing_email_analyser.analyser import parse_auth_results
from phishing_email_analyser.report import render_markdown

SAMPLES = Path(__file__).resolve().parent.parent / "samples"

EXPECTED_VERDICTS = {
    "01_legit_company_update.eml": "likely legitimate",
    "02_legit_newsletter.eml": "likely legitimate",
    "03_phishing_paypal_spoof.eml": "likely phishing",
    "04_phishing_bank_macro.eml": "likely phishing",
    "05_phishing_ceo_fraud.eml": "likely phishing",
    "06_suspicious_invoice.eml": "suspicious",
    "07_suspicious_password_reset.eml": "suspicious",
    "08_legit_personal.eml": "likely legitimate",
}

MINIMAL = (
    b"From: Sender <sender@example.com>\r\n"
    b"To: recipient@example.org\r\n"
    b"Subject: Hello\r\n"
    b"Received: from mail.example.com by mx.example.org; Tue, 05 May 2026 09:00:00 +0200\r\n"
    b"\r\n"
    b"Plain body with no links.\r\n"
)


# --- Header parsing edge cases -------------------------------------------

def test_missing_authentication_results():
    a = analyse_bytes(MINIMAL)
    assert a.auth_present is False
    assert a.auth == {"spf": "not present", "dkim": "not present", "dmarc": "not present"}


def test_parse_auth_results_pass_and_fail():
    assert parse_auth_results("mx; spf=pass; dkim=fail; dmarc=pass") == {
        "spf": "pass", "dkim": "fail", "dmarc": "pass"}
    assert parse_auth_results("") == {
        "spf": "not present", "dkim": "not present", "dmarc": "not present"}


def test_folded_authentication_results_header():
    raw = (
        b"From: Sender <sender@example.com>\r\n"
        b"To: recipient@example.org\r\n"
        b"Subject: Folded\r\n"
        b"Received: from mail.example.com by mx.example.org; Tue, 05 May 2026 09:00:00 +0200\r\n"
        b"Authentication-Results: mx.example.org;\r\n"
        b"\tspf=pass smtp.mailfrom=example.com;\r\n"
        b"\tdkim=pass header.d=example.com; dmarc=fail header.from=example.com\r\n"
        b"\r\nBody\r\n"
    )
    a = analyse_bytes(raw)
    assert a.auth["spf"] == "pass"
    assert a.auth["dkim"] == "pass"
    assert a.auth["dmarc"] == "fail"


def test_encoded_word_display_name():
    # =?utf-8?q?...?= is the encoded-word form of "Jurgen Muller" with
    # umlauts; the parser must decode it instead of showing the raw form.
    raw = (
        b"From: =?utf-8?q?J=C3=BCrgen_M=C3=BCller?= <juergen@example.com>\r\n"
        b"To: recipient@example.org\r\n"
        b"Subject: Encoded name\r\n"
        b"Received: from mail.example.com by mx.example.org; Tue, 05 May 2026 09:00:00 +0200\r\n"
        b"\r\nBody\r\n"
    )
    a = analyse_bytes(raw)
    assert a.from_display == "Jürgen Müller"
    assert a.from_address == "juergen@example.com"
    assert a.from_domain == "example.com"


def test_reply_to_and_return_path_domains():
    a = analyse_file(SAMPLES / "03_phishing_paypal_spoof.eml")
    assert a.reply_to_domain == "reply-collect.example"
    assert a.return_path_domain == "secure-verify.example"
    assert a.from_domain == "secure-verify.example"


# --- URL extraction --------------------------------------------------------

def test_url_extraction_from_plain_text():
    a = analyse_file(SAMPLES / "01_legit_company_update.eml")
    assert [link.url for link in a.links] == ["https://example-corp.com/updates/maintenance"]


def test_url_extraction_from_base64_body():
    import base64
    body = base64.b64encode(b"Reset here: https://reset.example.net/token\n").decode()
    raw = (
        "From: Sender <sender@example.com>\r\n"
        "To: recipient@example.org\r\n"
        "Subject: Base64 body\r\n"
        "Received: from mail.example.com by mx.example.org; Tue, 05 May 2026 09:00:00 +0200\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "Content-Transfer-Encoding: base64\r\n"
        f"\r\n{body}\r\n"
    ).encode()
    a = analyse_bytes(raw)
    assert [link.url for link in a.links] == ["https://reset.example.net/token"]


def test_url_extraction_from_quoted_printable_body():
    raw = (
        b"From: Sender <sender@example.com>\r\n"
        b"To: recipient@example.org\r\n"
        b"Subject: QP body\r\n"
        b"Received: from mail.example.com by mx.example.org; Tue, 05 May 2026 09:00:00 +0200\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"Content-Transfer-Encoding: quoted-printable\r\n"
        b"\r\nOpen https://exampl=\r\ne.com/qp-link now\r\n"
    )
    a = analyse_bytes(raw)
    assert "https://example.com/qp-link" in [link.url for link in a.links]


def test_href_visible_text_mismatch_detected():
    a = analyse_file(SAMPLES / "03_phishing_paypal_spoof.eml")
    mismatches = [link for link in a.links if link.mismatch]
    assert mismatches, "expected at least one text/target mismatch"
    assert "paypal.com" in mismatches[0].mismatch_detail


def test_matching_link_text_is_not_a_mismatch():
    a = analyse_file(SAMPLES / "02_legit_newsletter.eml")
    assert all(not link.mismatch for link in a.links)


# --- Attachments -----------------------------------------------------------

def test_attachment_hashing_matches_sha256_of_content():
    payload = b"known attachment content for hashing"
    import email.message
    msg = email.message.EmailMessage()
    msg["From"] = "Sender <sender@example.com>"
    msg["To"] = "recipient@example.org"
    msg["Subject"] = "Attachment"
    msg["Received"] = "from mail.example.com by mx.example.org; Tue, 05 May 2026 09:00:00 +0200"
    msg.set_content("See attached.")
    msg.add_attachment(payload, maintype="application", subtype="octet-stream",
                       filename="notes.txt")
    a = analyse_bytes(bytes(msg))
    assert len(a.attachments) == 1
    att = a.attachments[0]
    assert att.filename == "notes.txt"
    assert att.size == len(payload)
    assert att.sha256 == hashlib.sha256(payload).hexdigest()


def test_macro_attachment_flagged_in_sample():
    a = analyse_file(SAMPLES / "04_phishing_bank_macro.eml")
    assert [att.filename for att in a.attachments] == ["statement.docm"]
    assert any("macro-enabled" in reason for _, reason in a.flags)


# --- Scoring / verdicts per sample ----------------------------------------

@pytest.mark.parametrize("filename,expected", sorted(EXPECTED_VERDICTS.items()))
def test_sample_verdicts(filename, expected):
    a = analyse_file(SAMPLES / filename)
    assert a.verdict == expected, (
        f"{filename}: score {a.score}, flags {a.flags}")


def test_all_samples_present():
    assert sorted(p.name for p in SAMPLES.glob("*.eml")) == sorted(EXPECTED_VERDICTS)


def test_worksheet_contains_verdict_and_evidence():
    a = analyse_file(SAMPLES / "03_phishing_paypal_spoof.eml")
    md = render_markdown(a, source_name="03_phishing_paypal_spoof.eml")
    assert "Likely phishing" in md
    assert "DMARC" in md
    assert "SHA-256" in md or "Attachments" in md
    assert "offline" in md.lower()
