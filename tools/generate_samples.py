#!/usr/bin/env python3
"""Generate the 8 synthetic sample .eml files in samples/.

Every address, domain, name and IP address in these samples is invented.
Domains use .example / example-corp style names and the IP address uses
the 203.0.113.0/24 documentation range (RFC 5737), so nothing here points
at a real person, company or server. No sample is a copy of a real email.

Run from the project root:  python3 tools/generate_samples.py
"""

from __future__ import annotations

from email.message import EmailMessage
from email.policy import SMTP
from pathlib import Path

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"

RECEIVED = (
    "from mail.sender.example (mail.sender.example [203.0.113.10]) "
    "by mx.recipient.example with ESMTPS; Tue, 05 May 2026 09:14:00 +0200"
)


def base(subject, sender, *, reply_to=None, return_path=None, auth=None,
         received=RECEIVED):
    msg = EmailMessage(policy=SMTP)
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = "recipient@example.org"
    msg["Date"] = "Tue, 05 May 2026 09:15:00 +0200"
    msg["Message-ID"] = f"<{abs(hash((subject, sender))) % 10**8}@synthetic.example>"
    if reply_to:
        msg["Reply-To"] = reply_to
    if return_path:
        msg["Return-Path"] = f"<{return_path}>"
    if auth:
        msg["Authentication-Results"] = auth
    if received:
        msg["Received"] = received
    return msg


PASS = "mx.recipient.example; spf=pass; dkim=pass; dmarc=pass"
FAIL = "mx.recipient.example; spf=fail; dkim=fail; dmarc=fail"


def build_samples() -> dict[str, EmailMessage]:
    samples: dict[str, EmailMessage] = {}

    # 1 - Legitimate: aligned domains, all authentication passes.
    m = base("Planned maintenance window on Saturday",
             "Example Corp IT <it@example-corp.com>",
             reply_to="it@example-corp.com", return_path="it@example-corp.com",
             auth=PASS)
    m.set_content(
        "Hello,\n\nThere is a planned maintenance window on Saturday from "
        "02:00 to 04:00.\nDetails: https://example-corp.com/updates/maintenance\n"
        "\nExample Corp IT\n")
    samples["01_legit_company_update.eml"] = m

    # 2 - Legitimate newsletter: aligned, passes, links on the sender domain.
    m = base("Your monthly statement is ready",
             "Example Retail <newsletter@example-retail.com>",
             return_path="newsletter@example-retail.com", auth=PASS)
    m.set_content(
        "Hello,\n\nYour monthly statement is ready to view.\n"
        "Open it here: https://example-retail.com/account/statements\n"
        "\nExample Retail\n")
    samples["02_legit_newsletter.eml"] = m

    # 3 - Phishing: display name names paypal.com, real domain is different,
    # authentication fails, Reply-To differs, link text/target mismatch.
    m = base("Urgent: verify your account or it will be suspended",
             "paypal.com Support <alerts@secure-verify.example>",
             reply_to="help@reply-collect.example",
             return_path="alerts@secure-verify.example", auth=FAIL)
    m.set_content(
        "Your account needs verification.\n"
        "Go to https://secure-verify.example/collect to continue.\n")
    m.add_alternative(
        "<html><body><p>Your account needs verification.</p>"
        '<p><a href="https://secure-verify.example/collect">'
        "https://www.paypal.com/verify</a></p></body></html>",
        subtype="html")
    samples["03_phishing_paypal_spoof.eml"] = m

    # 4 - Phishing: fake bank alert, authentication fails, macro attachment.
    m = base("Security alert: new document for your account",
             "Example Bank <security@bank-alerts.example>",
             reply_to="documents@bank-alerts.example",
             return_path="bounce@other-sender.example", auth=FAIL)
    m.set_content(
        "Hello,\n\nA new secure document is attached. Open it and enable "
        "content to read it.\n\nExample Bank\n")
    m.add_attachment(b"Synthetic macro document placeholder. Not a real file.",
                     maintype="application", subtype="octet-stream",
                     filename="statement.docm")
    samples["04_phishing_bank_macro.eml"] = m

    # 5 - Phishing: CEO fraud style, external Reply-To, DMARC fails.
    m = base("Urgent wire transfer request, keep this between us",
             "Chief Executive <ceo@example-corp-finance.example>",
             reply_to="ceo@personal-mail.example",
             return_path="ceo@example-corp-finance.example",
             auth="mx.recipient.example; spf=pass; dkim=none; dmarc=fail")
    m.set_content(
        "Hello,\n\nI need a wire transfer handled today. Please reply to "
        "this message and I will send the details. Do not discuss this with "
        "anyone else yet.\n")
    samples["05_phishing_ceo_fraud.eml"] = m

    # 6 - Suspicious: soft-failing SPF, different Reply-To, zipped invoice.
    m = base("Invoice 1042 for last month",
             "Supplier Billing <billing@supplier-docs.example>",
             reply_to="payments@supplier-collect.example",
             return_path="billing@supplier-docs.example",
             auth="mx.recipient.example; spf=softfail; dkim=pass; dmarc=pass")
    m.set_content(
        "Hello,\n\nYour invoice is in the attached archive.\n\nSupplier Billing\n")
    m.add_attachment(b"Synthetic archive placeholder. Not a real archive.",
                     maintype="application", subtype="octet-stream",
                     filename="invoice-1042.zip")
    samples["06_suspicious_invoice.eml"] = m

    # 7 - Suspicious: password reset link hosted on a raw IP address.
    m = base("Your password expires today",
             "Cloud Service Support <support@cloud-service.example>",
             reply_to="support@cloud-service.example",
             return_path="support@cloud-service.example",
             auth="mx.recipient.example; spf=pass; dkim=none; dmarc=none")
    m.set_content(
        "Hello,\n\nYour password expires today. Reset it here: "
        "http://203.0.113.44/reset\n\nCloud Service Support\n")
    samples["07_suspicious_password_reset.eml"] = m

    # 8 - Legitimate personal mail: aligned, passes, no links or attachments.
    m = base("Photos from Saturday",
             "Alex Example <alex@personal-mail.example>",
             reply_to="alex@personal-mail.example",
             return_path="alex@personal-mail.example", auth=PASS)
    m.set_content(
        "Hi,\n\nHere are the photos from Saturday, I will bring the prints "
        "next time I visit.\n\nAlex\n")
    samples["08_legit_personal.eml"] = m

    return samples


# Expected verdict for each sample, used by the test suite as documentation
# of intent (the tests carry their own copy so a generator change that
# alters a verdict fails loudly instead of silently agreeing with itself).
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


def main() -> int:
    SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
    for name, msg in build_samples().items():
        (SAMPLES_DIR / name).write_bytes(bytes(msg))
        print(f"wrote samples/{name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
