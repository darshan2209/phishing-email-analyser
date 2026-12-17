# Phishing email analysis worksheet

- **File analysed:** `04_phishing_bank_macro.eml`
- **Subject:** Security alert: new document for your account
- **Verdict:** Likely phishing
- **Red-flag score:** 14 (0-1 likely legitimate, 2-4 suspicious, 5+ likely phishing)
- **Analysis mode:** offline only. No URL was fetched and no attachment was opened or executed.

## Sender identity

- From display name: Example Bank
- From address: security@bank-alerts.example (domain: bank-alerts.example)
- Reply-To: documents@bank-alerts.example (domain: bank-alerts.example)
- Return-Path: bounce@other-sender.example (domain: other-sender.example)

## Authentication (as recorded in the message headers)

- SPF: fail
- DKIM: fail
- DMARC: fail

> Authentication-Results is only trustworthy when it was added by your own mail gateway. A header added before that point can be forged.

## Received chain

1 Received header(s), most recent first:

1. from mail.sender.example (mail.sender.example [203.0.113.10]) by mx.recipient.example with ESMTPS; Tue, 05 May 2026 09:14:00 +0200

## Links in the body

No http/https links were found in the body.

## Attachments

| File | Type | Size (bytes) | SHA-256 |
|------|------|--------------|---------|
| statement.docm | application/octet-stream | 54 | `f73fdd047f7df0e887d8e283ef8003b981800fc89917d5f8488a37a2c6ee08d8` |

## Evidence and scoring

- (+3) SPF failed in Authentication-Results
- (+2) DKIM failed in Authentication-Results
- (+4) DMARC failed in Authentication-Results
- (+2) Return-Path domain (other-sender.example) differs from From domain (bank-alerts.example)
- (+3) Attachment statement.docm is a macro-enabled Office file (.docm)

## Analyst notes

- [ ] Sender confirmed through a separate, known channel
- [ ] Links compared with the organisation's real domain
- [ ] Attachment hash checked against internal records (offline copy)
- [ ] Escalated / closed with the verdict above
