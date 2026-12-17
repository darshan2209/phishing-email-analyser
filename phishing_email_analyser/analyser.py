"""Offline analysis of a single .eml message.

Only the Python standard library is used. Nothing in this module opens a
network connection, fetches a URL, or executes an attachment. Attachments
are read as bytes solely to report their type, size and SHA-256 hash.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# Data containers
# ---------------------------------------------------------------------------


@dataclass
class Link:
    url: str
    visible_text: str = ""
    mismatch: bool = False
    mismatch_detail: str = ""


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str


@dataclass
class Analysis:
    subject: str = "(no subject)"
    from_display: str = ""
    from_address: str = ""
    from_domain: str = ""
    reply_to_address: str = ""
    reply_to_domain: str = ""
    return_path_address: str = ""
    return_path_domain: str = ""
    auth: dict = field(default_factory=dict)  # spf/dkim/dmarc -> result or "not present"
    auth_present: bool = False
    received: list = field(default_factory=list)  # list of one-line hop summaries
    links: list = field(default_factory=list)
    attachments: list = field(default_factory=list)
    flags: list = field(default_factory=list)  # (points, reason)
    score: int = 0

    @property
    def verdict(self) -> str:
        if self.score >= 5:
            return "likely phishing"
        if self.score >= 2:
            return "suspicious"
        return "likely legitimate"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+")
_DOMAIN_RE = re.compile(r"([a-z0-9-]+\.)+[a-z]{2,}", re.IGNORECASE)
_URGENCY_RE = re.compile(
    r"\b(urgent|immediately|verify your|account (?:will be )?(?:suspended|closed|locked)"
    r"|password (?:expires|expired)|act now|confirm your|unusual (?:sign|activity)"
    r"|wire transfer|gift card)\b",
    re.IGNORECASE,
)
_DANGEROUS_EXT = {
    ".exe", ".scr", ".com", ".bat", ".cmd", ".js", ".jse", ".vbs", ".vbe",
    ".ps1", ".msi", ".hta", ".lnk", ".jar",
}
_MACRO_EXT = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm"}
_ARCHIVE_EXT = {".zip", ".rar", ".7z", ".iso", ".img"}


def _domain(address: str) -> str:
    return address.rsplit("@", 1)[-1].strip().lower().strip("<>") if "@" in address else ""


def _registrable(host: str) -> str:
    """Very small registrable-domain approximation (last two labels).

    This is a heuristic only; it does not use a public-suffix list, so
    domains such as example.co.uk are treated as co.uk-based. It is good
    enough to compare a link host with the sender domain in a worksheet.
    """
    host = (host or "").lower().strip(".")
    parts = [p for p in host.split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _header(msg, name: str) -> str:
    value = msg.get(name)
    return str(value).strip() if value is not None else ""


def parse_auth_results(raw: str) -> dict:
    """Parse SPF/DKIM/DMARC results out of an Authentication-Results value."""
    results = {"spf": "not present", "dkim": "not present", "dmarc": "not present"}
    if not raw:
        return results
    lowered = raw.lower()
    for mechanism in results:
        match = re.search(rf"\b{mechanism}\s*=\s*([a-z]+)", lowered)
        if match:
            results[mechanism] = match.group(1)
    return results


class _AnchorParser(HTMLParser):
    """Collect (href, visible text) pairs from <a> tags."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.anchors: list[tuple[str, str]] = []
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            self._href = dict(attrs).get("href", "") or ""
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._href is not None:
            self.anchors.append((self._href, "".join(self._text).strip()))
            self._href = None


def _decode_part_text(part) -> str:
    """Return decoded text for a body part (handles base64 / quoted-printable)."""
    try:
        content = part.get_content()
    except Exception:
        payload = part.get_payload(decode=True) or b""
        charset = part.get_content_charset() or "utf-8"
        return payload.decode(charset, errors="replace")
    return content if isinstance(content, str) else ""


def extract_links(msg) -> list[Link]:
    links: list[Link] = []
    by_url: dict[str, Link] = {}

    def add(url: str, text: str = "") -> None:
        url = url.strip().rstrip(".,;")
        if not url:
            return
        if url in by_url:
            # Multipart/alternative messages repeat the same link in the
            # plain and HTML parts. Keep one entry, preferring the version
            # that carries visible text (it enables the mismatch check).
            if text and not by_url[url].visible_text:
                by_url[url].visible_text = text
                _check_mismatch(by_url[url])
            return
        link = Link(url=url, visible_text=text)
        by_url[url] = link
        links.append(link)
        _check_mismatch(link)

    def _check_mismatch(link: Link) -> None:
        text = link.visible_text
        url = link.url
        if text:
            if _DOMAIN_RE.search(text):
                visible_host = text.strip()
                visible_host = re.sub(r"^https?://", "", visible_host, flags=re.IGNORECASE)
                visible_host = visible_host.split("/")[0]
                href_host = urlparse(url).hostname or ""
                if href_host and _registrable(visible_host) != _registrable(href_host):
                    link.mismatch = True
                    link.mismatch_detail = (
                        f"visible text points to {_registrable(visible_host)} "
                        f"but the link goes to {_registrable(href_host)}"
                    )

    for part in msg.walk():
        ctype = part.get_content_type()
        if ctype == "text/plain":
            for url in _URL_RE.findall(_decode_part_text(part)):
                add(url)
        elif ctype == "text/html":
            html = _decode_part_text(part)
            parser = _AnchorParser()
            parser.feed(html)
            anchored = {href for href, _ in parser.anchors}
            visible = {text for _, text in parser.anchors}
            for href, text in parser.anchors:
                if href.lower().startswith(("http://", "https://")):
                    add(href, text)
            for url in _URL_RE.findall(html):
                # Skip hrefs already handled and URLs that only appear as
                # an anchor's visible text (they are not separate targets).
                if url not in anchored and url not in visible:
                    add(url)
    return links


def extract_attachments(msg) -> list[Attachment]:
    attachments: list[Attachment] = []
    for part in msg.walk():
        filename = part.get_filename()
        disposition = (part.get_content_disposition() or "").lower()
        if not filename and disposition != "attachment":
            continue
        payload = part.get_payload(decode=True)
        if payload is None:
            raw = part.get_payload()
            payload = raw.encode("utf-8", errors="replace") if isinstance(raw, str) else b""
        attachments.append(
            Attachment(
                filename=filename or "(unnamed attachment)",
                content_type=part.get_content_type(),
                size=len(payload),
                sha256=hashlib.sha256(payload).hexdigest(),
            )
        )
    return attachments


def _received_summary(msg) -> list[str]:
    hops = []
    for value in msg.get_all("Received", []):
        one_line = " ".join(str(value).split())
        hops.append(one_line[:200])
    return hops


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------


def _score(a: Analysis) -> None:
    flags: list[tuple[int, str]] = []

    def add(points: int, reason: str) -> None:
        if points:
            flags.append((points, reason))

    # Authentication results
    for mech, points_fail, points_soft in (
        ("spf", 3, 1), ("dkim", 2, 0), ("dmarc", 4, 0),
    ):
        result = a.auth.get(mech, "not present")
        if result == "fail":
            add(points_fail, f"{mech.upper()} failed in Authentication-Results")
        elif result in ("softfail", "neutral") and points_soft:
            add(points_soft, f"{mech.upper()} was {result} in Authentication-Results")

    # Display-name tricks
    if a.from_display:
        embedded = _DOMAIN_RE.search(a.from_display)
        if "@" in a.from_display:
            add(2, "From display name contains an '@' / embedded address")
        elif embedded and _registrable(embedded.group(0)) != _registrable(a.from_domain):
            add(
                3,
                f"From display name names {embedded.group(0)} but the actual "
                f"address is in {a.from_domain}",
            )

    # Envelope / header alignment
    if a.reply_to_domain and a.from_domain and a.reply_to_domain != a.from_domain:
        add(2, f"Reply-To domain ({a.reply_to_domain}) differs from From domain ({a.from_domain})")
    if a.return_path_domain and a.from_domain and a.return_path_domain != a.from_domain:
        add(2, f"Return-Path domain ({a.return_path_domain}) differs from From domain ({a.from_domain})")

    # Links
    mismatches = [link for link in a.links if link.mismatch]
    if mismatches:
        add(3, f"{len(mismatches)} link(s) where the visible text and the real target disagree")
    for link in a.links:
        host = urlparse(link.url).hostname or ""
        if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", host):
            add(3, f"Link uses a raw IP address as its host ({host})")
            break
        if host.startswith("xn--") or ".xn--" in host:
            add(2, f"Link host uses punycode ({host}), which can imitate a familiar name")
            break

    # Attachments
    for att in a.attachments:
        name = att.filename.lower()
        suffixes = ["." + p for p in name.split(".")[1:]]
        final = suffixes[-1] if suffixes else ""
        if final in _DANGEROUS_EXT:
            add(3, f"Attachment {att.filename} is an executable or script type ({final})")
        elif final in _MACRO_EXT:
            add(3, f"Attachment {att.filename} is a macro-enabled Office file ({final})")
        elif final in _ARCHIVE_EXT:
            add(1, f"Attachment {att.filename} is an archive ({final}); its contents are not visible in headers")
        if len(suffixes) >= 2 and suffixes[-1] in _DANGEROUS_EXT | _MACRO_EXT | _ARCHIVE_EXT:
            add(2, f"Attachment {att.filename} has a double extension, which can hide its real type")

    # Subject pressure language
    if _URGENCY_RE.search(a.subject):
        add(1, "Subject uses urgency or account-threat language")

    # Missing Received chain is unusual for mail that crossed the internet.
    if not a.received:
        add(1, "Message has no Received headers")

    a.flags = flags
    a.score = sum(p for p, _ in flags)


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------


def analyse_bytes(data: bytes) -> Analysis:
    msg = BytesParser(policy=policy.default).parsebytes(data)
    a = Analysis()
    a.subject = _header(msg, "Subject") or "(no subject)"

    display, address = parseaddr(_header(msg, "From"))
    a.from_display, a.from_address = display, address
    a.from_domain = _domain(address)

    _, reply_addr = parseaddr(_header(msg, "Reply-To"))
    a.reply_to_address = reply_addr
    a.reply_to_domain = _domain(reply_addr)

    _, return_addr = parseaddr(_header(msg, "Return-Path"))
    a.return_path_address = return_addr
    a.return_path_domain = _domain(return_addr)

    raw_auth = _header(msg, "Authentication-Results")
    a.auth_present = bool(raw_auth)
    a.auth = parse_auth_results(raw_auth)

    a.received = _received_summary(msg)
    a.links = extract_links(msg)
    a.attachments = extract_attachments(msg)
    _score(a)
    return a


def analyse_file(path) -> Analysis:
    with open(path, "rb") as handle:
        return analyse_bytes(handle.read())
