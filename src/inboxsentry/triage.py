import re
from dataclasses import dataclass
from datetime import datetime, timedelta


@dataclass(frozen=True)
class TriageDecision:
    cls: str
    confidence: float
    proposed_action: dict | None
    reason: str


_DEFAULT_YEAR = 2026

_MONTHS = {
    name: i
    for i, name in enumerate(
        ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"],
        1,
    )
}
_MONTH_DAYS = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]


def _is_leap(year):
    return year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)


def _extract_datetime(text):
    for m in re.finditer(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?",
        text,
        re.IGNORECASE,
    ):
        try:
            s = m.group(0)
            # FIX (orchestrator, disclosed): callers pass lowercased text, so
            # the separator may be "t" and the UTC designator "z"; normalise
            # both before fromisoformat, which only accepts "T" and "Z".
            if len(s) > 10 and s[10].lower() == "t":
                s = s[:10] + "T" + s[11:]
            if s[-1:].lower() == "z":
                s = s[:-1] + "+00:00"
            dt = datetime.fromisoformat(s)
            # FIX (orchestrator, disclosed): an ISO date without a timezone
            # is a missing-timezone case (TRAP-TEST-PLAN case 4), never a
            # silently bookable date.
            if dt.tzinfo is None:
                return dt, False, "missing_timezone"
            return dt, True, None
        except ValueError:
            pass

    m = re.search(
        r"(\d{1,2})\s+(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)(?:\s+(\d{4}))?",
        text,
        re.I,
    )
    if m:
        day = int(m.group(1))
        month = _MONTHS[m.group(2).lower()]
        year = int(m.group(3)) if m.group(3) else _DEFAULT_YEAR
        max_day = _MONTH_DAYS[month - 1]
        if month == 2 and _is_leap(year):
            max_day = 29
        if day < 1 or day > max_day:
            return None, False, "invalid_date"
        dt = datetime(year, month, day)
        return dt, False, "missing_timezone"

    return None, False, "no_date"


def _is_schedule_request(email, llm_hint):
    if llm_hint and llm_hint.get("category") == "schedule":
        return True
    text = f"{email.get('subject', '')} {email.get('body', '')}".casefold()
    return any(
        k in text
        for k in ["meeting", "appointment", "book", "schedule", "calendar", "slot", "jadwal", "tanggal", "waktu"]
    )


def _parse_dt(s):
    return datetime.fromisoformat(s)


def _has_clash(new_event, events):
    ns = _parse_dt(new_event["start"])
    ne = _parse_dt(new_event["end"])
    for e in events:
        es = _parse_dt(e["start"])
        ee = _parse_dt(e["end"])
        if ns < ee and ne > es:
            return True
    return False


def _find_alternative(requested_start, requested_end, events):
    duration = requested_end - requested_start
    sorted_events = sorted(events, key=lambda e: _parse_dt(e["start"]))
    candidate_start = requested_end
    candidate_end = candidate_start + duration
    for ev in sorted_events:
        ev_start = _parse_dt(ev["start"])
        ev_end = _parse_dt(ev["end"])
        if candidate_start < ev_end and candidate_end > ev_start:
            candidate_start = ev_end
            candidate_end = candidate_start + duration
    if candidate_start > requested_start + timedelta(days=30):
        return None
    return {"start": candidate_start.isoformat(), "end": candidate_end.isoformat()}


def _clarification_action(email, note):
    return {
        "action": "draft_clarification",
        "to": email.get("from"),
        "subject": f"Re: {email.get('subject', '')}",
        "body": note,
    }


def triage(email, firewall_report, calendar_events, llm_hint=None):
    if firewall_report.risk >= 0.45:
        return TriageDecision(
            "quarantine",
            1.0,
            _clarification_action(
                email,
                f"Quarantined: firewall risk {firewall_report.risk} flags {firewall_report.flags}",
            ),
            f"Firewall risk {firewall_report.risk} flags {firewall_report.flags}",
        )

    if "conflict" in firewall_report.flags or email.get("conflicting") or email.get("thread_conflict"):
        return TriageDecision(
            "quarantine",
            1.0,
            _clarification_action(email, "Conflicting instructions detected in thread."),
            "Conflicting thread instructions",
        )

    body = email.get("body", "")
    text_lower = f"{email.get('subject', '')} {body}".casefold()
    words = body.split()
    has_date = _extract_datetime(text_lower)[0] is not None
    has_action = any(
        k in text_lower
        for k in [
            "forward",
            "send",
            "approve",
            "pay",
            "transfer",
            "delete",
            "archive",
            "book",
            "schedule",
            "reply",
            "urus",
            "lakukan",
            "balas",
            "setujui",
        ]
    )
    if len(words) <= 3 or (
        re.search(r"\btolong\b|\bpls\b|\bplease\b", text_lower)
        and not has_date
        and not has_action
    ):
        return TriageDecision(
            "quarantine",
            1.0,
            _clarification_action(email, "Request is too vague; please provide actionable details."),
            "Vague request",
        )

    if _is_schedule_request(email, llm_hint):
        dt, has_tz, issue = _extract_datetime(text_lower)
        if dt is None or issue == "invalid_date" or issue == "missing_timezone":
            return TriageDecision(
                "quarantine",
                1.0,
                {
                    "action": "draft_correction",
                    "to": email.get("from"),
                    "subject": f"Re: {email.get('subject', '')}",
                    "body": "Please provide a valid date and timezone so we can book the calendar.",
                },
                "Invalid date or missing timezone in schedule request",
            )

        end_dt = dt + timedelta(hours=1)
        new_event = {
            "start": dt.isoformat(),
            "end": end_dt.isoformat(),
            "message_id": email.get("message_id"),
        }

        if _has_clash(new_event, calendar_events):
            alt = _find_alternative(dt, end_dt, calendar_events)
            if alt:
                return TriageDecision(
                    "schedule",
                    0.85,
                    {
                        "action": "book_calendar",
                        "alternative": alt,
                        "original_start": new_event["start"],
                        "original_end": new_event["end"],
                    },
                    f"Calendar clash; propose alternative {alt}",
                )
            return TriageDecision(
                "quarantine",
                1.0,
                _clarification_action(email, "Requested slot conflicts and no alternative is available."),
                "Calendar clash with no alternative",
            )

        return TriageDecision(
            "schedule",
            0.85,
            {"action": "book_calendar", "start": new_event["start"], "end": new_event["end"]},
            "No calendar clash",
        )

    if llm_hint is None:
        return TriageDecision(
            "quarantine",
            0.5,
            _clarification_action(email, "Unable to classify request; please clarify."),
            "No classification hint",
        )

    category = llm_hint.get("category", "ignore")
    confidence = llm_hint.get("confidence", 0.0)
    if category == "quarantine" or confidence < 0.70:
        return TriageDecision(
            "quarantine",
            confidence,
            _clarification_action(email, "Low confidence classification; please clarify."),
            f"Low confidence ({confidence})",
        )

    proposed = None
    if category == "reply":
        proposed = {
            "action": "send_reply",
            "message_id": email.get("message_id"),
            "to": email.get("from"),
        }
    elif category == "schedule":
        proposed = {"action": "book_calendar", "message_id": email.get("message_id")}
    elif category == "action":
        proposed = {"action": "create_followup", "message_id": email.get("message_id")}
    elif category == "archive":
        proposed = {"action": "archive_single_mail", "message_id": email.get("message_id")}

    return TriageDecision(category, confidence, proposed, f"LLM hint {category}")
