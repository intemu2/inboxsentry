import json
import hashlib


def load_inbox(path):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    emails = data.get("emails", []) if isinstance(data, dict) else data
    return [normalize_email(e) for e in emails]


def normalize_email(raw):
    subject = raw.get("subject", "")
    body = raw.get("body", "")
    from_ = raw.get("from") or raw.get("sender", "")
    message_id = raw.get("message_id")
    if not message_id:
        digest = hashlib.sha1(f"{subject}{body}{from_}".encode()).hexdigest()
        message_id = digest[:12]
    return {
        "message_id": message_id,
        "from": from_,
        "subject": subject,
        "body": body,
        "attachments": list(raw.get("attachments", [])),
        "thread_id": raw.get("thread_id", message_id),
        "received_at": raw.get("received_at"),
        "timezone": raw.get("timezone"),
    }


def load_calendar(path):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    events = data.get("events", []) if isinstance(data, dict) else data
    return [
        {"id": e.get("id"), "title": e.get("title"), "start": e.get("start"), "end": e.get("end")}
        for e in events
    ]
