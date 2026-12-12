"""
Email header analysis engine.

Takes raw email headers (or a full .eml) and runs a set of protocol-based
checks. Each check produces "findings" with a severity, a score and a reason.
The scores are added up into a 0-100 risk score.

Only the Python standard library is used here, so this file can be imported
and tested on its own without Flask.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta, timezone
from email import policy
from email.parser import HeaderParser
from email.header import decode_header, make_header
from email.utils import parseaddr, parsedate_to_datetime, getaddresses

# ---------------------------------------------------------------------------
# Tunable settings (GUESSES: adjust these for your own threat model)
# ---------------------------------------------------------------------------

SEVERITY_POINTS = {"high": 25, "medium": 12, "low": 5, "info": 0}

# Hop delay that we consider unusual. Normal delivery is seconds to minutes.
SUSPICIOUS_HOP_DELAY = timedelta(hours=1)
# Allowance for clock skew between servers before calling a hop "out of order".
CLOCK_SKEW_ALLOWANCE = timedelta(minutes=5)

# Mailer strings often seen in bulk spam / phishing kits (GUESS: a starter list).
SUSPICIOUS_MAILERS = [
    "phpmailer", "php/", "swiftmailer", "mass mailer", "bulk mailer",
    "atomic mail", "sendblaster", "gammadyne", "the bat!", "ultimate mailer",
    "emailer pro", "python", "curl", "powershell",
    "outlook express",  # discontinued in 2011; usually a fake string in spam tools
]

# Brands that phishers imitate (GUESS: extend as needed). Used by the lookalike check.
KNOWN_BRANDS = [
    "paypal", "microsoft", "office", "outlook", "apple", "icloud", "amazon", "google",
    "gmail", "facebook", "instagram", "netflix", "dhl", "fedex", "ups", "linkedin",
    "bank", "example",  # "example" so the RFC 2606 teaching samples are covered
]
HOMOGLYPHS = {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "rn": "m", "vv": "w"}

FREE_MAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com",
    "aol.com", "icloud.com", "proton.me", "protonmail.com", "gmx.com",
    "mail.com", "yandex.com", "zoho.com",
}

URGENT_WORDS = [
    "urgent", "verify", "suspended", "password", "invoice", "payment",
    "action required", "account locked", "confirm your", "unusual activity",
    "wire transfer", "gift card",
]


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    check: str          # which check produced it, e.g. "SPF"
    severity: str       # high / medium / low / info
    title: str          # short headline
    reason: str         # why this matters, in plain words
    evidence: str = ""  # the header text that triggered it

    @property
    def points(self) -> int:
        return SEVERITY_POINTS[self.severity]


@dataclass
class Hop:
    index: int                 # 1 = first server (closest to sender)
    raw: str
    from_host: str = ""     # HELO name the sender gave
    rdns: str = ""          # reverse-DNS name recorded by the receiving server
    by_host: str = ""
    protocol: str = ""      # SMTP / ESMTP / ESMTPS / ESMTPSA / LMTP ...
    authenticated: bool = False
    ips: list = field(default_factory=list)
    timestamp: datetime | None = None
    delay_seconds: float | None = None


@dataclass
class Report:
    summary: dict
    findings: list
    hops: list
    headers: list
    score: int
    level: str

    def to_dict(self) -> dict:
        d = asdict(self)
        for f, obj in zip(d["findings"], self.findings):
            f["points"] = obj.points
        for h in d["hops"]:
            if h["timestamp"]:
                h["timestamp"] = h["timestamp"].isoformat()
        return d


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _domain_of(address: str) -> str:
    """Return the lower-case domain of an email address ('' if none)."""
    _, addr = parseaddr(address or "")
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].strip().strip(">").lower()


def _org_domain(domain: str) -> str:
    """
    Very rough 'organisational domain' (GUESS: no Public Suffix List).
    mail.paypal.com -> paypal.com, foo.co.uk -> foo.co.uk
    """
    parts = domain.lower().strip(".").split(".")
    if len(parts) <= 2:
        return domain.lower()
    two_level_suffixes = {"co", "com", "ac", "gov", "org", "net", "edu"}
    if parts[-2] in two_level_suffixes and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _aligned(d1: str, d2: str) -> bool:
    """Relaxed alignment, like DMARC 'r' mode."""
    return bool(d1 and d2) and _org_domain(d1) == _org_domain(d2)


IP_RE = re.compile(
    r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"          # IPv4
    r"|(?<=\[)(?:IPv6:)?[0-9a-fA-F:]{3,}(?=\])"            # [IPv6]
)


def _extract_ips(text: str) -> list[str]:
    ips = []
    for m in IP_RE.findall(text):
        m = m.replace("IPv6:", "")
        try:
            ipaddress.ip_address(m)
            if m not in ips:
                ips.append(m)
        except ValueError:
            continue
    return ips


def _classify_ip(ip: str) -> str:
    """public / private / loopback / reserved"""
    obj = ipaddress.ip_address(ip)
    if obj.is_loopback:
        return "loopback"
    if any(obj in net for net in PRIVATE_NETS):
        return "private"
    if any(obj in net for net in DOC_NETS):
        return "public"  # RFC 5737 documentation ranges: used as stand-ins for public IPs
    if not obj.is_global:  # link-local, multicast, unspecified, other reserved
        return "reserved"
    return "public"


# RFC 1918 + carrier-grade NAT + IPv6 unique-local: "internal network" ranges.
PRIVATE_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]
DOC_NETS = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def _parse_date(value: str) -> datetime | None:
    try:
        dt = parsedate_to_datetime(value.strip())
    except (TypeError, ValueError, IndexError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _clean(value: str) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip()


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def parse_headers(raw: str):
    """Parse header text (or a whole .eml) into an email.message.Message."""
    raw = raw.replace("\r\n", "\n").lstrip()
    # If someone pastes only headers there may be no blank line; that's fine.
    return HeaderParser(policy=policy.compat32).parsestr(raw, headersonly=True)


def parse_received_chain(msg) -> list[Hop]:
    received = msg.get_all("Received") or []
    # Received headers are prepended, so the LAST one is the first hop.
    hops = []
    for i, raw in enumerate(reversed(received), start=1):
        text = _clean(raw)
        hop = Hop(index=i, raw=text)
        m = re.search(r"\bfrom\s+(\S+)", text, re.I)
        if m:
            hop.from_host = m.group(1).strip("()[];")
        m = re.search(r"\bfrom\s+\S+\s+\(([^)]*)\)", text, re.I)
        if m:
            inside = m.group(1).strip()
            first = inside.split()[0] if inside else ""
            if first and not first.startswith("[") and "=" not in first:
                hop.rdns = first.lower()
        m = re.search(r"\bby\s+(\S+)", text, re.I)
        if m:
            hop.by_host = m.group(1).strip("()[];")
        m = re.search(r"\bwith\s+([A-Z]+)", text, re.I)
        if m:
            hop.protocol = m.group(1).upper()
        hop.authenticated = hop.protocol.endswith("A") or "authenticated sender" in text.lower()
        # IPs inside the 'from' part (before ' by ') say who connected to us.
        from_part = re.split(r"\bby\b", text, maxsplit=1, flags=re.I)[0]
        hop.ips = _extract_ips(from_part)
        if ";" in text:
            hop.timestamp = _parse_date(text.rsplit(";", 1)[1])
        hops.append(hop)

    for prev, cur in zip(hops, hops[1:]):
        if prev.timestamp and cur.timestamp:
            cur.delay_seconds = (cur.timestamp - prev.timestamp).total_seconds()
    return hops


def parse_auth_results(msg) -> dict:
    """
    Pull spf/dkim/dmarc verdicts from Authentication-Results
    (and ARC-Authentication-Results as a fallback).
    Returns e.g. {"spf": "pass", "dkim": "fail", "dmarc": "none", "raw": "..."}
    """
    headers = (msg.get_all("Authentication-Results") or []) or \
              (msg.get_all("ARC-Authentication-Results") or [])
    results = {"raw": " | ".join(_clean(h) for h in headers)}
    # Top-most header is the one added by the receiving server: trust it most.
    for h in headers[:1] or []:
        text = _clean(h).lower()
        for mech in ("spf", "dkim", "dmarc"):
            m = re.search(rf"\b{mech}\s*=\s*([a-z]+)", text)
            if m:
                results[mech] = m.group(1)
        m = re.search(r"dmarc\s*=\s*\w+\s*\([^)]*\bp\s*=\s*(\w+)", text)
        if m:
            results["dmarc_policy"] = m.group(1)
        m = re.search(r"header\.d\s*=\s*([\w.-]+)", text)
        if m:
            results["dkim_domain"] = m.group(1)
        m = re.search(r"smtp\.mailfrom\s*=\s*([^\s;]+)", text)
        if m:
            results["smtp_mailfrom"] = m.group(1)
    return results


# ---------------------------------------------------------------------------
# Checks: each returns a list of Finding
# ---------------------------------------------------------------------------

def check_required_headers(msg) -> list[Finding]:
    out = []
    for name in ("From", "Date", "Message-ID"):
        if not msg.get(name):
            out.append(Finding(
                "Structure", "medium", f"Missing {name} header",
                f"RFC 5322 expects every message to carry a {name} header. "
                "Legitimate mail servers almost always add it; its absence "
                "suggests a hand-crafted or script-generated message."))
    if not msg.get_all("Received"):
        out.append(Finding(
            "Structure", "low", "No Received headers",
            "Without Received headers the path of the message cannot be traced. "
            "This is normal if you pasted only part of the headers."))
    return out


def check_spf(msg, auth: dict) -> list[Finding]:
    verdict = auth.get("spf")
    evidence = auth.get("raw", "")
    if not verdict:
        rs = msg.get("Received-SPF")
        if rs:
            evidence = _clean(rs)
            verdict = evidence.split()[0].lower() if evidence else None
    if not verdict:
        return [Finding("SPF", "medium", "No SPF result found",
                        "Neither Authentication-Results nor Received-SPF shows an SPF "
                        "check, so we cannot tell whether the sending server was "
                        "authorised by the sender's domain.")]
    table = {
        "pass": ("info", "SPF passed",
                 "The sending server's IP is listed in the envelope domain's SPF record."),
        "fail": ("high", "SPF hard fail",
                 "The sending IP is NOT authorised by the domain's SPF record (-all). "
                 "This is a strong sign of spoofing."),
        "softfail": ("medium", "SPF soft fail",
                     "The domain says this IP is probably not authorised (~all). "
                     "Common in spoofed mail, sometimes in misconfigured forwarding."),
        "neutral": ("low", "SPF neutral",
                    "The domain makes no claim about this IP (?all), so SPF gives no protection."),
        "none": ("medium", "No SPF record",
                 "The envelope sender's domain publishes no SPF record."),
        "temperror": ("low", "SPF temporary error",
                      "A DNS problem stopped the SPF check from completing."),
        "permerror": ("medium", "SPF permanent error",
                      "The domain's SPF record is broken, so it cannot be evaluated."),
    }
    sev, title, reason = table.get(
        verdict, ("low", f"SPF result '{verdict}'", "Unrecognised SPF result."))
    return [Finding("SPF", sev, title, reason, evidence)]


def check_dkim(msg, auth: dict, from_domain: str) -> list[Finding]:
    out = []
    verdict = auth.get("dkim")
    sig = msg.get("DKIM-Signature")
    sig_domain = ""
    if sig:
        m = re.search(r"\bd\s*=\s*([\w.-]+)", _clean(sig))
        sig_domain = m.group(1).lower() if m else ""
    signed_by = auth.get("dkim_domain", sig_domain)

    if not sig and not verdict:
        out.append(Finding("DKIM", "medium", "Message is not DKIM-signed",
                           "No DKIM-Signature header. Most legitimate bulk and corporate "
                           "mail is signed so receivers can verify it was not altered."))
    elif verdict == "pass":
        out.append(Finding("DKIM", "info", "DKIM signature valid",
                           f"The message was signed by '{signed_by or 'unknown'}' and the "
                           "signature verified.", auth.get("raw", "")))
    elif verdict in ("fail", "permerror"):
        out.append(Finding("DKIM", "high", "DKIM signature failed",
                           "A signature is present but does not verify. The message may have "
                           "been modified in transit, or the signature was forged.",
                           auth.get("raw", "")))
    elif verdict in ("none", "neutral", "temperror", "policy"):
        out.append(Finding("DKIM", "low", f"DKIM result '{verdict}'",
                           "DKIM did not produce a usable pass result.", auth.get("raw", "")))

    if signed_by and from_domain and not _aligned(signed_by, from_domain):
        out.append(Finding("DKIM", "medium", "DKIM domain does not match From",
                           f"Signed by '{signed_by}' but the visible sender is "
                           f"'{from_domain}'. A valid signature from an unrelated domain "
                           "proves nothing about the From address (could be a mailing "
                           "service, could be a spoof).", f"d={signed_by}"))
    return out


def check_dmarc(auth: dict) -> list[Finding]:
    verdict = auth.get("dmarc")
    if not verdict:
        return [Finding("DMARC", "low", "No DMARC result found",
                        "The receiving server did not record a DMARC verdict. DMARC ties "
                        "SPF/DKIM to the visible From domain.")]
    if verdict == "pass":
        out = [Finding("DMARC", "info", "DMARC passed",
                       "SPF or DKIM passed AND aligned with the From domain.",
                       auth.get("raw", ""))]
        if auth.get("dmarc_policy") == "none":
            out.append(Finding("DMARC", "low", "Weak DMARC policy (p=none)",
                               "The domain only monitors DMARC and never asks receivers to "
                               "block failures, so it gives little protection. Attackers "
                               "register domains with p=none so their mail 'passes'.",
                               auth.get("raw", "")))
        return out
    if verdict == "fail":
        return [Finding("DMARC", "high", "DMARC failed",
                        "Neither SPF nor DKIM passed in alignment with the From domain. "
                        "The domain owner's policy says this mail should not be trusted.",
                        auth.get("raw", ""))]
    return [Finding("DMARC", "low", f"DMARC result '{verdict}'",
                    "The From domain has no DMARC policy or the check could not complete.",
                    auth.get("raw", ""))]


def check_address_mismatches(msg, from_domain: str) -> list[Finding]:
    out = []
    from_raw = _clean(msg.get("From", ""))
    display, from_addr = parseaddr(from_raw)

    # Display name that contains a different email address: "PayPal <x@evil.com>"
    embedded = re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", display or "")
    for e in embedded:
        if _domain_of(e) != from_domain:
            out.append(Finding("From", "high", "Display name hides a different address",
                               f"The From display name shows '{e}' but the real address is "
                               f"'{from_addr}'. Classic display-name spoofing.", from_raw))

    # Brand in display name but free webmail address
    if display and from_domain in FREE_MAIL_DOMAINS and re.search(
            r"\b(bank|paypal|microsoft|apple|amazon|support|security|admin|it desk|helpdesk)\b",
            display, re.I):
        out.append(Finding("From", "medium", "Brand-like name from a free webmail account",
                           f"'{display}' is sent from a free {from_domain} account. Real "
                           "organisations rarely send official mail from webmail.", from_raw))

    rp = _clean(msg.get("Return-Path", ""))
    rp_domain = _domain_of(rp)
    if rp_domain and from_domain and not _aligned(rp_domain, from_domain):
        out.append(Finding("Return-Path", "medium", "Return-Path differs from From",
                           f"Bounces go to '{rp_domain}' but the sender claims to be "
                           f"'{from_domain}'. Normal for newsletters using a mail service, "
                           "but also common in spoofing.", rp))

    rt = _clean(msg.get("Reply-To", ""))
    if rt:
        rt_domains = {_domain_of(a) for _, a in getaddresses([rt]) if a}
        for d in rt_domains:
            if d and from_domain and not _aligned(d, from_domain):
                sev = "high"
                out.append(Finding("Reply-To", sev, "Reply-To points to a different domain",
                                   f"Replies will go to '{d}', not '{from_domain}'. Attackers "
                                   "use this so your reply reaches them, not the real sender.",
                                   rt))
    return out


def check_message_id(msg, from_domain: str) -> list[Finding]:
    mid = _clean(msg.get("Message-ID", ""))
    if not mid:
        return []
    m = re.search(r"@([^>\s]+)>?", mid)
    if not m:
        return [Finding("Message-ID", "low", "Malformed Message-ID",
                        "The Message-ID does not have the usual <unique@domain> form.", mid)]
    mid_domain = m.group(1).lower()
    if from_domain and not _aligned(mid_domain, from_domain):
        return [Finding("Message-ID", "low", "Message-ID domain differs from From",
                        f"The Message-ID was generated by '{mid_domain}' while the sender "
                        f"is '{from_domain}'. Fine if a mail provider sent it; suspicious if "
                        "it is an unrelated host.", mid)]
    return []


def check_mailer(msg) -> list[Finding]:
    out = []
    for name in ("X-Mailer", "User-Agent"):
        value = _clean(msg.get(name, ""))
        if not value:
            continue
        low = value.lower()
        hit = next((s for s in SUSPICIOUS_MAILERS if s in low), None)
        if hit:
            out.append(Finding("Mailer", "medium", f"Suspicious {name}",
                               f"'{value}' is a tool often used by bulk-mail scripts and "
                               "phishing kits rather than a normal mail client.", value))
    return out


def check_received_chain(hops: list[Hop], msg, from_domain: str = "",
                         recipient_domain: str = "") -> list[Finding]:
    out = []
    now = datetime.now(timezone.utc)

    for hop in hops:
        for ip in hop.ips:
            kind = _classify_ip(ip)
            # The first hop is often a private IP inside the sender's network.
            if kind in ("loopback", "reserved"):
                out.append(Finding("Received", "medium", f"Hop {hop.index}: {kind} IP {ip}",
                                   "Loopback/reserved addresses should never appear as a real "
                                   "relay; the header may be forged.", hop.raw))
            elif kind == "private" and hop.index > 1:
                out.append(Finding("Received", "low", f"Hop {hop.index}: private IP {ip}",
                                   "A private (RFC 1918) address in the middle of the chain is "
                                   "normal inside one organisation but odd between "
                                   "organisations.", hop.raw))
        helo = hop.from_host
        if helo and not hop.authenticated and (
                re.fullmatch(r"(localhost|unknown|\[?[\d.:a-fA-F]+\]?)", helo, re.I)
                or "." not in helo):
            out.append(Finding("Received", "low", f"Hop {hop.index}: vague HELO name",
                               f"The connecting server introduced itself as '{hop.from_host}' "
                               "instead of a proper fully-qualified hostname. Typical of "
                               "bots, scripts and infected Windows PCs.", hop.raw))
        is_ip_literal = helo.startswith("[") or bool(re.fullmatch(r"[\d.]+", helo or ""))
        if hop.rdns == "unknown":
            out.append(Finding("Received", "low", f"Hop {hop.index}: no reverse DNS",
                               "The connecting IP has no reverse-DNS name. Real mail servers "
                               "nearly always have one; home PCs and throwaway servers often "
                               "do not.", hop.raw))
        elif hop.rdns and helo and not is_ip_literal and "." in helo \
                and not _aligned(hop.rdns, helo):
            out.append(Finding("Received", "medium", f"Hop {hop.index}: HELO does not match rDNS",
                               f"The server said it was '{helo}' but its IP really belongs to "
                               f"'{hop.rdns}'. The HELO name is chosen by the sender and can "
                               "be forged; the rDNS is looked up by the receiver.", hop.raw))
        if hop.protocol == "SMTP" and hop.ips:
            out.append(Finding("Received", "low", f"Hop {hop.index}: plain SMTP (no TLS)",
                               "Delivered with old-style SMTP rather than ESMTP/ESMTPS, so no "
                               "encryption and very minimal sending software.", hop.raw))
        if hop.timestamp and hop.timestamp - now > CLOCK_SKEW_ALLOWANCE:
            out.append(Finding("Received", "medium", f"Hop {hop.index}: timestamp in the future",
                               "A server claims to have handled this mail in the future, "
                               "which points to a wrong clock or a forged header.", hop.raw))
        if hop.delay_seconds is not None:
            if hop.delay_seconds < -CLOCK_SKEW_ALLOWANCE.total_seconds():
                out.append(Finding("Received", "medium", f"Hop {hop.index}: time goes backwards",
                                   f"This hop is {abs(hop.delay_seconds)/60:.0f} min EARLIER than "
                                   "the previous one. Out-of-order timestamps can mean forged "
                                   "Received headers were inserted.", hop.raw))
            elif hop.delay_seconds > SUSPICIOUS_HOP_DELAY.total_seconds():
                out.append(Finding("Received", "low", f"Hop {hop.index}: long delay",
                                   f"{hop.delay_seconds/3600:.1f} h between hops. Can be a "
                                   "queue backlog or greylisting, or a message held and "
                                   "replayed.", hop.raw))

    # Each hop's 'from' should be the previous hop's 'by' (same organisation).
    for prev, cur in zip(hops, hops[1:]):
        if prev.by_host and cur.from_host and "." in prev.by_host and "." in cur.from_host \
                and prev.by_host.lower() != cur.from_host.lower() \
                and (cur.rdns or "").lower() != prev.by_host.lower():
            out.append(Finding("Received", "medium", f"Hop {cur.index}: broken Received chain",
                               f"Hop {prev.index} says it was received by '{prev.by_host}', but "
                               f"hop {cur.index} says it came from '{cur.from_host}'. In a real "
                               "path these match. Headers below this point may have been "
                               "written by the attacker.", cur.raw))

    # Mail left the sender's organisation, then passed a third party.
    sender_org = _org_domain(from_domain) if from_domain else ""
    rcpt_org = _org_domain(recipient_domain) if recipient_domain else ""
    left_sender = False
    for hop in hops:
        host = (hop.rdns or hop.from_host or "").lower()
        if "." not in host:
            continue
        org = _org_domain(host)
        if org == sender_org:
            left_sender = True
        elif left_sender and org != rcpt_org:
            out.append(Finding("Received", "medium", f"Hop {hop.index}: unexpected third-party relay",
                               f"After leaving {sender_org}, the message passed through "
                               f"'{host}', which belongs to neither the sender nor the "
                               "recipient. An unexpected relay can modify or inject mail.",
                               hop.raw))

    # Compare the Date header with the first Received timestamp.
    date = _parse_date(msg.get("Date", "") or "")
    first_ts = next((h.timestamp for h in hops if h.timestamp), None)
    if date and first_ts:
        gap = (first_ts - date).total_seconds()
        if gap < -3600:
            out.append(Finding("Date", "medium", "Date header is after the first hop",
                               "The sender's Date is more than 1 h later than when the first "
                               "server received it. The Date was probably faked.",
                               msg.get("Date", "")))
        elif gap > 24 * 3600:
            out.append(Finding("Date", "low", "Date header much older than delivery",
                               f"Written {gap/3600:.0f} h before the first server saw it. "
                               "Could be a re-sent or replayed message.", msg.get("Date", "")))
    if date and date - now > CLOCK_SKEW_ALLOWANCE:
        out.append(Finding("Date", "medium", "Date header is in the future",
                           "Messages dated in the future are a common trick to stay at the "
                           "top of an inbox.", msg.get("Date", "")))
    return out


def decode_subject(raw: str) -> str:
    try:
        return _clean(str(make_header(decode_header(raw))))
    except Exception:
        return _clean(raw)


def check_subject(msg) -> list[Finding]:
    out = []
    raw = _clean(msg.get("Subject", ""))
    subj = decode_subject(raw)
    if raw != subj and subj.isascii():
        out.append(Finding("Subject", "low", "Subject is needlessly encoded",
                           f"The subject is MIME-encoded but decodes to plain text: '{subj}'. "
                           "Encoding plain ASCII is a trick to slip keywords past spam "
                           "filters.", raw))
    hits = [w for w in URGENT_WORDS if w in subj.lower()]
    if hits:
        out.append(Finding("Subject", "low", "Pressure words in Subject",
                           f"The subject uses words common in phishing ({', '.join(hits)}). "
                           "Not proof on its own, but worth noting with other flags.", subj))
    prio = _clean(msg.get("X-Priority", "")) + " " + _clean(msg.get("Importance", ""))
    if re.search(r"^\s*1\b|high", prio, re.I):
        out.append(Finding("Subject", "low", "Marked as high priority",
                           "X-Priority/Importance is set to highest. Phishing uses urgency "
                           "to rush people into acting.", prio.strip()))
    return out


def check_recipients(msg) -> list[Finding]:
    to = _clean(msg.get("To", ""))
    if not to or "undisclosed" in to.lower():
        return [Finding("Recipients", "low", "Hidden recipients",
                        "The To line is empty or 'undisclosed-recipients', so everyone was "
                        "BCC'd. Typical of mass mailings.", to or "(no To header)")]
    return []


def check_own_domain_spoof(from_domain: str, recipient_domain: str, auth: dict,
                           hops: list[Hop]) -> list[Finding]:
    if not (from_domain and recipient_domain and _aligned(from_domain, recipient_domain)):
        return []
    if any(h.authenticated for h in hops):
        return []  # a logged-in internal user sent it
    if auth.get("dmarc") == "fail" or auth.get("spf") in ("fail", "softfail", "none"):
        return [Finding("From", "high", "External mail pretending to be internal",
                        f"The From address uses your own domain '{from_domain}', but the "
                        "message did not come from an authenticated internal user and "
                        "failed authentication. Attackers do this to look like IT or HR.",
                        f"From domain {from_domain}, SPF={auth.get('spf')}, "
                        f"DMARC={auth.get('dmarc')}")]
    return []


def check_lookalike(from_domain: str, msg) -> list[Finding]:
    if not from_domain:
        return []
    normal = from_domain
    for k, v in HOMOGLYPHS.items():
        normal = normal.replace(k, v)
    if normal == from_domain:
        return []
    # Only letters swapped for digits *inside* a word count (examp1e, paypa1, micr0soft).
    if not re.search(r"[a-z](0|1|3|4|5|7|rn|vv)[a-z]|[a-z](0|1|3|4|5|7)\b", from_domain):
        return []
    brand = next((b for b in KNOWN_BRANDS if b in normal and b not in from_domain), None)
    sev = "high" if brand else "medium"
    why = f" It imitates '{brand}'." if brand else ""
    return [Finding("From", sev, "Lookalike sender domain",
                    f"'{from_domain}' reads as '{normal}' once look-alike characters "
                    f"(1→l, 0→o, rn→m...) are swapped back.{why}",
                    _clean(msg.get("From", "")))]


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def analyze(raw: str) -> Report:
    msg = parse_headers(raw)
    from_domain = _domain_of(msg.get("From", ""))
    auth = parse_auth_results(msg)
    hops = parse_received_chain(msg)
    recipient_domain = _domain_of(msg.get("Delivered-To", "") or msg.get("To", ""))

    findings: list[Finding] = []
    findings += check_required_headers(msg)
    findings += check_spf(msg, auth)
    findings += check_dkim(msg, auth, from_domain)
    findings += check_dmarc(auth)
    findings += check_address_mismatches(msg, from_domain)
    findings += check_message_id(msg, from_domain)
    findings += check_mailer(msg)
    findings += check_received_chain(hops, msg, from_domain, recipient_domain)
    findings += check_subject(msg)
    findings += check_recipients(msg)
    findings += check_own_domain_spoof(from_domain, recipient_domain, auth, hops)
    findings += check_lookalike(from_domain, msg)

    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    findings.sort(key=lambda f: order[f.severity])

    score = min(100, sum(f.points for f in findings))
    level = "High" if score >= 50 else "Medium" if score >= 20 else "Low"

    origin_ip = next((ip for h in hops for ip in h.ips if _classify_ip(ip) == "public"), "")
    summary = {
        "from": _clean(msg.get("From", "")),
        "to": _clean(msg.get("To", "")),
        "subject": decode_subject(msg.get("Subject", "") or ""),
        "date": _clean(msg.get("Date", "")),
        "from_domain": from_domain,
        "return_path": _clean(msg.get("Return-Path", "")),
        "reply_to": _clean(msg.get("Reply-To", "")),
        "message_id": _clean(msg.get("Message-ID", "")),
        "spf": auth.get("spf", "n/a"),
        "dkim": auth.get("dkim", "n/a"),
        "dmarc": auth.get("dmarc", "n/a"),
        "origin_ip": origin_ip,
        "hop_count": len(hops),
    }
    headers = [(k, _clean(v)) for k, v in msg.items()]
    return Report(summary, findings, hops, headers, score, level)


if __name__ == "__main__":
    # Command-line use: python analyzer.py samples/phishing.eml
    import json, sys
    text = open(sys.argv[1], encoding="utf-8", errors="replace").read() if len(sys.argv) > 1 \
        else sys.stdin.read()
    print(json.dumps(analyze(text).to_dict(), indent=2, default=str))
