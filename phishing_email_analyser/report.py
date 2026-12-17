"""Render an Analysis as a Markdown verdict worksheet for a ticket."""

from __future__ import annotations

from .analyser import Analysis

_VERDICT_LABEL = {
    "likely legitimate": "Likely legitimate",
    "suspicious": "Suspicious",
    "likely phishing": "Likely phishing",
}


def _yes_no_domain(domain: str) -> str:
    return domain or "(not present)"


def render_markdown(a: Analysis, source_name: str = "") -> str:
    lines: list[str] = []
    lines.append("# Phishing email analysis worksheet")
    lines.append("")
    if source_name:
        lines.append(f"- **File analysed:** `{source_name}`")
    lines.append(f"- **Subject:** {a.subject}")
    lines.append(f"- **Verdict:** {_VERDICT_LABEL[a.verdict]}")
    lines.append(f"- **Red-flag score:** {a.score} (0-1 likely legitimate, 2-4 suspicious, 5+ likely phishing)")
    lines.append("- **Analysis mode:** offline only. No URL was fetched and no attachment was opened or executed.")
    lines.append("")

    lines.append("## Sender identity")
    lines.append("")
    lines.append(f"- From display name: {a.from_display or '(none)'}")
    lines.append(f"- From address: {a.from_address or '(not present)'} (domain: {_yes_no_domain(a.from_domain)})")
    lines.append(f"- Reply-To: {a.reply_to_address or '(not present)'} (domain: {_yes_no_domain(a.reply_to_domain)})")
    lines.append(f"- Return-Path: {a.return_path_address or '(not present)'} (domain: {_yes_no_domain(a.return_path_domain)})")
    lines.append("")

    lines.append("## Authentication (as recorded in the message headers)")
    lines.append("")
    if not a.auth_present:
        lines.append("- No Authentication-Results header was present in this message.")
    else:
        for mech in ("spf", "dkim", "dmarc"):
            lines.append(f"- {mech.upper()}: {a.auth.get(mech, 'not present')}")
    lines.append("")
    lines.append("> Authentication-Results is only trustworthy when it was added by your own "
                 "mail gateway. A header added before that point can be forged.")
    lines.append("")

    lines.append("## Received chain")
    lines.append("")
    if a.received:
        lines.append(f"{len(a.received)} Received header(s), most recent first:")
        lines.append("")
        for idx, hop in enumerate(a.received, 1):
            lines.append(f"{idx}. {hop}")
    else:
        lines.append("No Received headers were present.")
    lines.append("")

    lines.append("## Links in the body")
    lines.append("")
    if a.links:
        lines.append("| # | URL | Visible text | Text/target mismatch |")
        lines.append("|---|-----|--------------|------------------------|")
        for idx, link in enumerate(a.links, 1):
            text = (link.visible_text or "").replace("|", "\\|") or "(none)"
            mismatch = f"Yes: {link.mismatch_detail}" if link.mismatch else "No"
            lines.append(f"| {idx} | {link.url} | {text} | {mismatch} |")
    else:
        lines.append("No http/https links were found in the body.")
    lines.append("")

    lines.append("## Attachments")
    lines.append("")
    if a.attachments:
        lines.append("| File | Type | Size (bytes) | SHA-256 |")
        lines.append("|------|------|--------------|---------|")
        for att in a.attachments:
            lines.append(f"| {att.filename} | {att.content_type} | {att.size} | `{att.sha256}` |")
    else:
        lines.append("No attachments were present.")
    lines.append("")

    lines.append("## Evidence and scoring")
    lines.append("")
    if a.flags:
        for points, reason in a.flags:
            lines.append(f"- (+{points}) {reason}")
    else:
        lines.append("- No red flags were triggered by the checks in this tool.")
    lines.append("")
    lines.append("## Analyst notes")
    lines.append("")
    lines.append("- [ ] Sender confirmed through a separate, known channel")
    lines.append("- [ ] Links compared with the organisation's real domain")
    lines.append("- [ ] Attachment hash checked against internal records (offline copy)")
    lines.append("- [ ] Escalated / closed with the verdict above")
    lines.append("")
    return "\n".join(lines)
