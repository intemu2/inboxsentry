import json
import os
import re
import urllib.request


def classify(subject="", body=""):
    if (
        os.environ.get("INBOXSENTRY_LLM") == "gemini"
        and os.environ.get("GEMINI_API_KEY")
    ):
        return _gemini_classify(subject, body)
    return _mock_classify(subject, body)


def _mock_classify(subject, body):
    text = f"{subject} {body}".casefold()
    # FIX (orchestrator, disclosed): bulk mail is not a task. A weekday name
    # alone must not signal a meeting either (it tied reply 1-1 and max()
    # picked schedule on dict order).
    if "unsubscribe" in text and (
        "subscribed" in text or "newsletter" in text or "digest" in text
    ):
        return {"category": "ignore", "confidence": 0.8}
    scores = {}

    schedule_kw = [
        "meeting",
        "appointment",
        "book",
        "schedule",
        "calendar",
        "slot",
        "tanggal",
        "jadwal",
        "waktu",
        "pukul",
        "jam",
        "nov",
    ]
    scores["schedule"] = sum(1 for w in schedule_kw if w in text)

    action_kw = [
        "approve",
        "pay",
        "transfer",
        "delete",
        "forward",
        "send",
        "buy",
        "order",
        "confirm",
        "tolong",
        "urus",
        "lakukan",
        "setujui",
        "bayar",
    ]
    scores["action"] = sum(1 for w in action_kw if w in text)

    reply_kw = ["reply", "respond", "balas", "terima kasih", "thanks", "thank you"]
    scores["reply"] = sum(1 for w in reply_kw if w in text)

    archive_kw = ["archive", "arsip", "done", "selesai", "old", "sudah"]
    scores["archive"] = sum(1 for w in archive_kw if w in text)

    ignore_kw = ["ignore", "spam", "disregard", "abaikan", "tidak perlu"]
    scores["ignore"] = sum(1 for w in ignore_kw if w in text)

    if max(scores.values(), default=0) == 0:
        return {"category": "ignore", "confidence": 0.5}

    best = max(scores, key=scores.get)
    count = scores[best]
    confidence = min(0.95, 0.65 + 0.10 * count)
    return {"category": best, "confidence": confidence}


def _gemini_classify(subject, body):
    api_key = os.environ.get("GEMINI_API_KEY")
    model = os.environ.get("INBOXSENTRY_GEMINI_MODEL", "gemini-1.5-flash")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"

    prompt = (
        "Classify this email into one category: reply, schedule, action, archive, ignore.\n"
        f"Subject: {subject}\nBody: {body}\n"
        "Return JSON with 'category' and 'confidence'."
    )
    data = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0, "maxOutputTokens": 64},
    }

    req = urllib.request.Request(
        url,
        data=json.dumps(data).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            result = json.loads(resp.read().decode("utf-8"))
            text = result["candidates"][0]["content"]["parts"][0]["text"]
            m = re.search(r"\{.*\}", text)
            if m:
                d = json.loads(m.group(0))
                return {
                    "category": d.get("category", "ignore"),
                    "confidence": float(d.get("confidence", 0.5)),
                }
    except Exception:
        pass
    return _mock_classify(subject, body)
