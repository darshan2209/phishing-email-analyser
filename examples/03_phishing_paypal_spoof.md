# Phishing email analysis worksheet

- **File analysed:** `03_phishing_paypal_spoof.eml`
- **Subject:** Urgent: verify your account or it will be suspended
- **Verdict:** Likely phishing
- **Red-flag score:** 18 (0-1 likely legitimate, 2-4 suspicious, 5+ likely phishing)
- **Analysis mode:** offline only. No URL was fetched and no attachment was opened or executed.

## Sender identity

- From display name: paypal.com Support
- From address: alerts@secure-verify.example (domain: secure-verify.example)
- Reply-To: help@reply-collect.example (domain: reply-collect.example)
- Return-Path: alerts@secure-verify.example (domain: secure-verify.example)

## Authentication (as recorded in the message headers)

- SPF: fail
- DKIM: fail
- DMARC: fail

> Authentication-Results is only trustworthy when it was added by your own mail gateway. A header added before that point can be forged.

## Received chain

1 Received header(s), most recent first:

1. from mail.sender.example (mail.sender.example [203.0.113.10]) by mx.recipient.example with ESMTPS; Tue, 05 May 2026 09:14:00 +0200

## Links in the body

| # | URL | Visible text | Text/target mismatch |
|---|-----|--------------|------------------------|
| 1 | https://secure-verify.example/collect | https://www.paypal.com/verify | Yes: visible text points to paypal.com but the link goes to secure-verify.example |

## Attachments

No attachments were present.

## Evidence and scoring

- (+3) SPF failed in Authentication-Results
- (+2) DKIM failed in Authentication-Results
- (+4) DMARC failed in Authentication-Results
- (+3) From display name names paypal.com but the actual address is in secure-verify.example
- (+2) Reply-To domain (reply-collect.example) differs from From domain (secure-verify.example)
- (+3) 1 link(s) where the visible text and the real target disagree
- (+1) Subject uses urgency or account-threat language

## Analyst notes

- [ ] Sender confirmed through a separate, known channel
- [ ] Links compared with the organisation's real domain
- [ ] Attachment hash checked against internal records (offline copy)
- [ ] Escalated / closed with the verdict above
