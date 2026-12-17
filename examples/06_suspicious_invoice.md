# Phishing email analysis worksheet

- **File analysed:** `06_suspicious_invoice.eml`
- **Subject:** Invoice 1042 for last month
- **Verdict:** Suspicious
- **Red-flag score:** 4 (0-1 likely legitimate, 2-4 suspicious, 5+ likely phishing)
- **Analysis mode:** offline only. No URL was fetched and no attachment was opened or executed.

## Sender identity

- From display name: Supplier Billing
- From address: billing@supplier-docs.example (domain: supplier-docs.example)
- Reply-To: payments@supplier-collect.example (domain: supplier-collect.example)
- Return-Path: billing@supplier-docs.example (domain: supplier-docs.example)

## Authentication (as recorded in the message headers)

- SPF: softfail
- DKIM: pass
- DMARC: pass

> Authentication-Results is only trustworthy when it was added by your own mail gateway. A header added before that point can be forged.

## Received chain

1 Received header(s), most recent first:

1. from mail.sender.example (mail.sender.example [203.0.113.10]) by mx.recipient.example with ESMTPS; Tue, 05 May 2026 09:14:00 +0200

## Links in the body

No http/https links were found in the body.

## Attachments

| File | Type | Size (bytes) | SHA-256 |
|------|------|--------------|---------|
| invoice-1042.zip | application/octet-stream | 50 | `cece37d143ebe73d4f2cbca28708ac253464e0de4244aa8d95c264b259f41a4e` |

## Evidence and scoring

- (+1) SPF was softfail in Authentication-Results
- (+2) Reply-To domain (supplier-collect.example) differs from From domain (supplier-docs.example)
- (+1) Attachment invoice-1042.zip is an archive (.zip); its contents are not visible in headers

## Analyst notes

- [ ] Sender confirmed through a separate, known channel
- [ ] Links compared with the organisation's real domain
- [ ] Attachment hash checked against internal records (offline copy)
- [ ] Escalated / closed with the verdict above
