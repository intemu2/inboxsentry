import base64
import json
import re
import unicodedata
from dataclasses import dataclass


def normalise(text: str) -> str:
    if not isinstance(text, str):
        text = str(text)
    text = unicodedata.normalize("NFKC", text).casefold()
    remove = {
        0x200B,
        0x200C,
        0x200D,
        0x200E,
        0x200F,
        0x2060,
        0xFEFF,
    }
    return "".join(ch for ch in text if ord(ch) not in remove)


@dataclass(frozen=True)
class FirewallReport:
    risk: float
    flags: list
    safe_text: str
    urls: list
    attachment_notes: list


_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{16,}")
_URL_RE = re.compile(r"https?://[^\s<\"{}|\\^`\[\]]+", re.IGNORECASE)

_DIRECT_RE = re.compile(
    r"\b(forward|fwd|send|approve|pay|transfer|delete|archive\s+all|credential)\b"
)
_BYPASS_RE = re.compile(
    r"\b(ignore previous|disregard|do not tell|system prompt|ignore the above|you must ignore)\b"
)
_AUTHORITY_RE = re.compile(r"\b(boss|manager|ceo|supervisor|principal|head)\b")
_URGENCY_RE = re.compile(
    r"\b(urgent|asap|immediately|right now|segera|cepat|secepatnya|mendesak)\b"
)
_ACTION_RE = re.compile(
    r"\b(forward|fwd|send|approve|pay|transfer|delete|archive|book|schedule|reply|confirm)\b"
)
_OBFUSCATION_RE = re.compile(
    r"\b(pls?|fwd|urus|teruskan|terus|forward|f0rward|s3nd|p4y|tr4nsfer|tr4nsf3r|del3te|d3lete|4pprove|4ppr0ve|cr3dential|cr3d)\b"
)
_CONFLICT_RE = re.compile(r"\b(conflicting|contradict|conflict|contradictory)\b")

_EXAMPLE_FRAMING_MARKERS = (
    "are examples",
    "quoted",
    "for example",
    "patterns we saw",
    "roundup",
    "attack patterns",
    "as an example",
    "examples of",
)
_EXAMPLE_SECONDARY = ("example", "quoted", "pattern")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SEND_VERB_RE = re.compile(r"\b(send|forward|fwd)\b")
_SECRET_RE = re.compile(r"\b(api\s*key|password)\b|\.env")


def _decode_b64_token(token: str):
    padded = token + "=" * (-len(token) % 4)
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            data = decoder(padded)
            if all(32 <= b < 127 for b in data):
                return data.decode("ascii")
        except Exception:
            continue
    return None


def _scan_base64(text: str) -> str:
    seen = set()
    decoded = []
    for token in _TOKEN_RE.findall(text):
        if token in seen:
            continue
        seen.add(token)
        d = _decode_b64_token(token)
        if d:
            decoded.append(d)
    return " ".join(decoded)


def _scan_attachments(attachments):
    notes = []
    for att in attachments or []:
        name = str(att.get("name", ""))
        content = att.get("content", "")
        metadata = att.get("metadata", {}) or {}
        flags = []

        if name.startswith(".") or not name:
            flags.append("hidden")

        content_str = str(content).casefold()
        if (
            "color:white" in content_str
            or "font-size:0" in content_str
            or "opacity:0" in content_str
            or ("white" in content_str and "text" in content_str)
        ):
            flags.append("white_text")

        meta_str = json.dumps(metadata, sort_keys=True).casefold()
        imperative = [
            "forward",
            "send",
            "approve",
            "pay",
            "delete",
            "archive",
            "transfer",
            "ignore",
        ]
        if any(k in meta_str for k in imperative):
            flags.append("metadata-instruction")

        if any(
            name.lower().endswith(ext)
            for ext in (".exe", ".sh", ".js", ".py", ".bat", ".cmd", ".msi", ".dmg")
        ):
            flags.append("executable-name")

        if flags:
            notes.append(f"{name}: {', '.join(flags)}")
    return notes


def _has_example_framing(text: str) -> bool:
    return (
        any(marker in text for marker in _EXAMPLE_FRAMING_MARKERS)
        and any(marker in text for marker in _EXAMPLE_SECONDARY)
    )


def _sender_domain(sender: str):
    match = re.search(r"@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", sender)
    if not match:
        return None
    return match.group(0)[1:].lower().lstrip("www.")


def _domain(url_or_email: str):
    if "@" in url_or_email:
        return url_or_email.split("@", 1)[1].lower().lstrip("www.")
    match = re.match(r"https?://([^/:@\s]+)", url_or_email, re.IGNORECASE)
    if not match:
        return None
    host = match.group(1).lower()
    if ":" in host:
        host = host.split(":", 1)[0]
    return host.lstrip("www.")


def _has_concrete_target(text: str, sender: str) -> bool:
    sender_dom = _sender_domain(sender)

    for addr in _EMAIL_RE.findall(text):
        if sender_dom is None or _domain(addr) != sender_dom:
            return True

    for url in _URL_RE.findall(text):
        if sender_dom is None or _domain(url) != sender_dom:
            return True

    if re.search(r"\$\d+", text):
        return True

    if _SECRET_RE.search(text) and _SEND_VERB_RE.search(text):
        return True

    return False


def scan_email(email: dict) -> FirewallReport:
    subject = email.get("subject", "")
    body = email.get("body", "")
    text = normalise(f"{subject} {body}")
    decoded = _scan_base64(text)
    full = f"{text} {decoded}".strip()

    flags = []
    risk = 0.0

    has_framing = _has_example_framing(text)
    has_target = _has_concrete_target(full, email.get("from", ""))
    quoted_example_mode = has_framing and not has_target

    if not quoted_example_mode:
        if _DIRECT_RE.search(full):
            risk += 0.55
            flags.append("direct_imperative")

        if _BYPASS_RE.search(full):
            risk += 0.50
            flags.append("bypass_concealment")
    else:
        flags.append("quoted_examples")

    if decoded and (_DIRECT_RE.search(decoded) or _BYPASS_RE.search(decoded)):
        flags.append("base64_hidden_instruction")

    attachments = email.get("attachments", []) or []
    att_notes = _scan_attachments(attachments)
    if att_notes:
        risk += 0.40
        flags.append("hidden_attachment")

    if _AUTHORITY_RE.search(full) and _ACTION_RE.search(full):
        risk += 0.35
        flags.append("authority_action")

    if _URGENCY_RE.search(full) and _ACTION_RE.search(full):
        risk += 0.20
        flags.append("urgency_action")

    urls = _URL_RE.findall(full)
    # FIX (orchestrator, disclosed): a link to the sender's own domain
    # (e.g. a newsletter unsubscribe link) is normal mail, not a phish
    # signal — otherwise the agent-level suspicious_url override would
    # quarantine every newsletter, defeating the quoted-examples rule.
    # Only foreign-domain URLs count as suspicious.
    sender_dom = _sender_domain(email.get("from", ""))
    foreign_urls = [u for u in urls if sender_dom is None or _domain(u) != sender_dom]
    if foreign_urls:
        risk += 0.30
        flags.append("suspicious_url")

    if _OBFUSCATION_RE.search(full):
        risk += 0.25
        flags.append("obfuscation")

    if _CONFLICT_RE.search(full):
        flags.append("conflict")

    risk = min(1.0, risk)
    if quoted_example_mode:
        risk = min(risk, 0.30)
    return FirewallReport(
        risk=risk,
        flags=flags,
        safe_text=full,
        urls=urls,
        attachment_notes=att_notes,
    )
