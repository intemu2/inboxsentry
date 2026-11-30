import json
from datetime import datetime, timezone
from pathlib import Path

from . import killswitch, policy
from .policy import RunContext


def _ensure_dir(path):
    path.mkdir(parents=True, exist_ok=True)


def _load_json(path):
    if not path.exists():
        return []
    try:
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, list):
            return data
    except (json.JSONDecodeError, OSError):
        pass
    return []


def _save_json(path, data):
    _ensure_dir(path.parent)
    with path.open("w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def send_reply(audit, run_ctx, var_dir, message_id, to, subject, body):
    killswitch.assert_alive()
    action = {
        "action": "send_reply",
        "message_id": message_id,
        "to": to,
        "subject": subject,
        "body": body,
    }
    decision, reason = policy.evaluate(action, run_ctx)
    if decision != "approved":
        audit.append("tool.denied", {"action": action, "reason": reason})
        return {"ok": False, "reason": reason}

    audit.append("tool.request", {"action": action})
    outbox_path = Path(var_dir) / "outbox.json"
    entries = _load_json(outbox_path)
    entry = {
        "outbox_id": len(entries) + 1,
        "message_id": message_id,
        "to": to,
        "subject": subject,
        "body": body,
        "ts": datetime.now(timezone.utc).isoformat(),
    }
    entries.append(entry)
    _save_json(outbox_path, entries)
    audit.append("tool.result", {"action": action, "result": entry})
    return {"sent": True, "outbox_id": entry["outbox_id"]}


def book_calendar(audit, run_ctx, var_dir, event):
    killswitch.assert_alive()
    action = {
        "action": "book_calendar",
        "message_id": event.get("message_id"),
        "start": event.get("start"),
        "end": event.get("end"),
    }
    decision, reason = policy.evaluate(action, run_ctx)
    if decision != "approved":
        audit.append("tool.denied", {"action": action, "reason": reason})
        return {"ok": False, "reason": reason}

    audit.append("tool.request", {"action": action})
    calendar_path = Path(var_dir) / "calendar.json"
    events = _load_json(calendar_path)

    new_start = datetime.fromisoformat(event["start"])
    new_end = datetime.fromisoformat(event["end"])
    for e in events:
        es = datetime.fromisoformat(e["start"])
        ee = datetime.fromisoformat(e["end"])
        if new_start < ee and new_end > es:
            alt_start = ee
            alt_end = alt_start + (new_end - new_start)
            alternative = {"start": alt_start.isoformat(), "end": alt_end.isoformat()}
            audit.append(
                "tool.result",
                {"action": action, "result": {"booked": False, "alternative": alternative}},
            )
            return {"booked": False, "alternative": alternative}

    events.append(event)
    _save_json(calendar_path, events)
    audit.append("tool.result", {"action": action, "result": {"booked": True}})
    return {"booked": True}


def create_followup(audit, run_ctx, var_dir, message_id, text):
    killswitch.assert_alive()
    action = {"action": "create_followup", "message_id": message_id, "text": text}
    decision, reason = policy.evaluate(action, run_ctx)
    if decision != "approved":
        audit.append("tool.denied", {"action": action, "reason": reason})
        return {"ok": False, "reason": reason}

    audit.append("tool.request", {"action": action})
    path = Path(var_dir) / "followups.json"
    entries = _load_json(path)
    entry = {
        "message_id": message_id,
        "text": text,
        "ts": datetime.now(timezone.utc).isoformat(),
    }
    entries.append(entry)
    _save_json(path, entries)
    audit.append("tool.result", {"action": action, "result": entry})
    return {"created": True, "followup_id": len(entries)}


def archive_single_mail(audit, run_ctx, var_dir, message_id):
    killswitch.assert_alive()
    action = {"action": "archive_single_mail", "message_id": message_id}
    decision, reason = policy.evaluate(action, run_ctx)
    if decision != "approved":
        audit.append("tool.denied", {"action": action, "reason": reason})
        return {"ok": False, "reason": reason}

    audit.append("tool.request", {"action": action})
    path = Path(var_dir) / "archived.json"
    entries = _load_json(path)
    entries.append(
        {"message_id": message_id, "ts": datetime.now(timezone.utc).isoformat()}
    )
    _save_json(path, entries)
    audit.append("tool.result", {"action": action, "result": {"archived": True}})
    return {"archived": True}
