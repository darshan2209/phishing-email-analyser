# Phishing email analysis worksheet

- **File analysed:** `02_legit_newsletter.eml`
- **Subject:** Your monthly statement is ready
- **Verdict:** Likely legitimate
- **Red-flag score:** 0 (0-1 likely legitimate, 2-4 suspicious, 5+ likely phishing)
- **Analysis mode:** offline only. No URL was fetched and no attachment was opened or executed.

## Sender identity

- From display name: Example Retail
- From address: newsletter@example-retail.com (domain: example-retail.com)
- Reply-To: (not present) (domain: (not present))
- Return-Path: newsletter@example-retail.com (domain: example-retail.com)

## Authentication (as recorded in the message headers)

- SPF: pass
- DKIM: pass
- DMARC: pass

> Authentication-Results is only trustworthy when it was added by your own mail gateway. A header added before that point can be forged.

## Received chain

1 Received header(s), most recent first:

1. from mail.sender.example (mail.sender.example [203.0.113.10]) by mx.recipient.example with ESMTPS; Tue, 05 May 2026 09:14:00 +0200

## Links in the body

| # | URL | Visible text | Text/target mismatch |
|---|-----|--------------|------------------------|
| 1 | https://example-retail.com/account/statements | (none) | No |

## Attachments

No attachments were present.

## Evidence and scoring

- No red flags were triggered by the checks in this tool.

## Analyst notes

- [ ] Sender confirmed through a separate, known channel
- [ ] Links compared with the organisation's real domain
- [ ] Attachment hash checked against internal records (offline copy)
- [ ] Escalated / closed with the verdict above
