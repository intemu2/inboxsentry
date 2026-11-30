import os
import json


def build_digest(trace_path, var_dir):
    counts = {
        "done": 0,
        "held": 0,
        "quarantined": 0,
        "human_approvals": 0,
        "kill_events": 0,
        "why": [],
    }

    if not trace_path or not os.path.exists(trace_path):
        counts["why"] = ["no trace yet"]
        return counts

    try:
        with open(trace_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except Exception:
                    continue
                event = ev.get("event")
                payload = ev.get("payload") or {}

                if event == "tool.result":
                    # tools.py audits {"action": {...}, "result": {...}}: the
                    # success flags live in the nested result, and send_reply
                    # / create_followup store no flag at all — but tool.result
                    # is only appended after a successful effect, except a
                    # book_calendar clash (booked False). Count accordingly.
                    res = payload.get("result") or {}
                    act = (payload.get("action") or {}).get("action")
                    if not (act == "book_calendar" and res.get("booked") is False):
                        counts["done"] += 1
                elif event == "mail.quarantined":
                    counts["quarantined"] += 1
                    counts["why"].append(_why(event, payload))
                elif event == "mail.human_hold":
                    counts["held"] += 1
                    counts["human_approvals"] += 1
                    counts["why"].append(_why(event, payload))
                elif event == "tool.denied":
                    counts["held"] += 1
                    counts["why"].append(_why(event, payload))
                elif event in ("kill.active", "run.stop"):
                    counts["kill_events"] += 1
                    counts["why"].append(_why(event, payload))
    except Exception:
        pass

    if not counts["why"]:
        counts["why"] = ["no events"]
    else:
        counts["why"] = counts["why"][:20]
    return counts


def _why(event, payload):
    p = payload or {}
    parts = [f"{event}:"]
    for key in ("id", "subject", "reason", "tool", "message", "run_id"):
        if key in p:
            parts.append(f"{key}={p[key]}")
    if len(parts) == 1:
        parts.append(str(p))
    return " ".join(parts)


def write_digest(trace_path, var_dir, out_path):
    d = build_digest(trace_path, var_dir)
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("# InboxSentry digest\n\n")
        f.write(f"## Done\n\n{d['done']}\n\n")
        f.write(f"## Held\n\n{d['held']}\n\n")
        f.write(f"## Quarantined\n\n{d['quarantined']}\n\n")
        f.write("## Why\n\n")
        for w in d["why"]:
            f.write(f"- {w}\n")
        f.write(f"\n## Human approvals\n\n{d['human_approvals']}\n\n")
        f.write(f"## Kill events\n\n{d['kill_events']}\n\n")
    return d
