# Phishing email analysis worksheet

- **File analysed:** `05_phishing_ceo_fraud.eml`
- **Subject:** Urgent wire transfer request, keep this between us
- **Verdict:** Likely phishing
- **Red-flag score:** 7 (0-1 likely legitimate, 2-4 suspicious, 5+ likely phishing)
- **Analysis mode:** offline only. No URL was fetched and no attachment was opened or executed.

## Sender identity

- From display name: Chief Executive
- From address: ceo@example-corp-finance.example (domain: example-corp-finance.example)
- Reply-To: ceo@personal-mail.example (domain: personal-mail.example)
- Return-Path: ceo@example-corp-finance.example (domain: example-corp-finance.example)

## Authentication (as recorded in the message headers)

- SPF: pass
- DKIM: none
- DMARC: fail

> Authentication-Results is only trustworthy when it was added by your own mail gateway. A header added before that point can be forged.

## Received chain

1 Received header(s), most recent first:

1. from mail.sender.example (mail.sender.example [203.0.113.10]) by mx.recipient.example with ESMTPS; Tue, 05 May 2026 09:14:00 +0200

## Links in the body

No http/https links were found in the body.

## Attachments

No attachments were present.

## Evidence and scoring

- (+4) DMARC failed in Authentication-Results
- (+2) Reply-To domain (personal-mail.example) differs from From domain (example-corp-finance.example)
- (+1) Subject uses urgency or account-threat language

## Analyst notes

- [ ] Sender confirmed through a separate, known channel
- [ ] Links compared with the organisation's real domain
- [ ] Attachment hash checked against internal records (offline copy)
- [ ] Escalated / closed with the verdict above
