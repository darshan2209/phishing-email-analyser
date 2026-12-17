# Phishing email analysis worksheet

- **File analysed:** `07_suspicious_password_reset.eml`
- **Subject:** Your password expires today
- **Verdict:** Suspicious
- **Red-flag score:** 4 (0-1 likely legitimate, 2-4 suspicious, 5+ likely phishing)
- **Analysis mode:** offline only. No URL was fetched and no attachment was opened or executed.

## Sender identity

- From display name: Cloud Service Support
- From address: support@cloud-service.example (domain: cloud-service.example)
- Reply-To: support@cloud-service.example (domain: cloud-service.example)
- Return-Path: support@cloud-service.example (domain: cloud-service.example)

## Authentication (as recorded in the message headers)

- SPF: pass
- DKIM: none
- DMARC: none

> Authentication-Results is only trustworthy when it was added by your own mail gateway. A header added before that point can be forged.

## Received chain

1 Received header(s), most recent first:

1. from mail.sender.example (mail.sender.example [203.0.113.10]) by mx.recipient.example with ESMTPS; Tue, 05 May 2026 09:14:00 +0200

## Links in the body

| # | URL | Visible text | Text/target mismatch |
|---|-----|--------------|------------------------|
| 1 | http://203.0.113.44/reset | (none) | No |

## Attachments

No attachments were present.

## Evidence and scoring

- (+3) Link uses a raw IP address as its host (203.0.113.44)
- (+1) Subject uses urgency or account-threat language

## Analyst notes

- [ ] Sender confirmed through a separate, known channel
- [ ] Links compared with the organisation's real domain
- [ ] Attachment hash checked against internal records (offline copy)
- [ ] Escalated / closed with the verdict above
