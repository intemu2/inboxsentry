import os
import json
from . import audit, killswitch, firewall, triage, llm, policy, tools
from .inbox import load_inbox, load_calendar


def run_inbox(inbox_path, calendar_path, run_id, trace_path, var_dir="var", kill_after=None):
    audit_trail = audit.AuditTrail(trace_path)
    emails = load_inbox(inbox_path)
    calendar = load_calendar(calendar_path)

    audit_trail.append("run.start", {
        "run_id": run_id,
        "inbox": os.path.basename(inbox_path),
        "count": len(emails),
    })

    run_ctx = policy.RunContext(sends_used=0, seen_message_ids=set(), actions_log=[])
    summary = {
        "run_id": run_id,
        "processed": 0,
        "sent": 0,
        "booked": 0,
        "quarantined": 0,
        "human_queued": 0,
        "duplicates_skipped": 0,
        "killed": False,
        "kill_step": None,
        "decisions": [],
    }

    thread_state = {}
    _ensure_dir(os.path.join(var_dir, "state"))

    for step, mail in enumerate(emails):
        if kill_after is not None and step == kill_after:
            killswitch.activate(reason="demo kill_after", source="demo", audit=audit_trail)

        try:
            killswitch.assert_alive()
        except killswitch.KillSwitchActive as exc:
            audit_trail.append("run.stop", {"step": step, "reason": str(exc)})
            summary["killed"] = True
            summary["kill_step"] = step
            return summary

        message_id = mail["message_id"]

        if message_id in run_ctx.seen_message_ids:
            audit_trail.append("duplicate.skipped", {"message_id": message_id})
            summary["duplicates_skipped"] += 1
            continue

        run_ctx.seen_message_ids.add(message_id)
        summary["processed"] += 1

        fw_report = firewall.scan_email(mail)
        audit_trail.append("firewall.result", {
            "message_id": message_id,
            "risk": fw_report.risk,
            "flags": fw_report.flags,
        })

        override_flags = {"hidden_attachment", "base64_hidden_instruction", "suspicious_url"}
        override = next((f for f in fw_report.flags if f in override_flags), None)
        if override:
            _quarantine(audit_trail, var_dir, summary, message_id, override, 1.0, None)
            _save_state(run_id, var_dir, run_ctx, summary)
            continue

        hint = llm.classify(mail.get("subject", ""), mail.get("body", ""))
        decision = triage.triage(mail, fw_report, calendar, llm_hint=hint)
        audit_trail.append("triage.decision", {
            "message_id": message_id,
            "cls": decision.cls,
            "confidence": decision.confidence,
            "reason": decision.reason,
            "proposed_action": decision.proposed_action,
        })

        thread_id = mail.get("thread_id", message_id)
        current = _action_info(decision.proposed_action)
        if thread_id in thread_state:
            existing = thread_state[thread_id]
            if current["action"] != existing["action"] or current["start"] != existing["start"]:
                draft = {
                    "action": "clarification",
                    "reason": "thread_conflict",
                    "existing": existing,
                    "current": current,
                }
                _quarantine(audit_trail, var_dir, summary, message_id, "thread_conflict", 1.0, draft)
                _save_state(run_id, var_dir, run_ctx, summary)
                continue
        else:
            if current["action"] is not None:
                thread_state[thread_id] = current

        if decision.cls == "quarantine":
            draft = decision.proposed_action or {}
            _quarantine(audit_trail, var_dir, summary, message_id, decision.reason, decision.confidence, draft)
            _save_state(run_id, var_dir, run_ctx, summary)
            continue

        if decision.cls == "ignore":
            audit_trail.append("mail.ignored", {"message_id": message_id})
            summary["decisions"].append({
                "message_id": message_id,
                "cls": "ignore",
                "confidence": decision.confidence,
                "action": None,
            })
            _save_state(run_id, var_dir, run_ctx, summary)
            continue

        result = _execute_action(audit_trail, run_ctx, var_dir, mail, decision.proposed_action)

        if isinstance(result, dict) and result.get("ok") is False:
            if str(result.get("reason", "")).startswith("human"):
                _append_json(var_dir, "human_queue.json", {"message_id": message_id, "result": result})
                audit_trail.append("mail.human_hold", {
                    "message_id": message_id,
                    "reason": result.get("reason"),
                })
                summary["human_queued"] += 1
        else:
            action_type = (decision.proposed_action or {}).get("action")
            if action_type == "send_reply":
                summary["sent"] += 1
            elif action_type == "book_calendar":
                summary["booked"] += 1
                # FIX (orchestrator, disclosed): triage checked clashes only
                # against the fixture calendar, so two bookings in one run
                # could double-book. Record the booked slot in the in-memory
                # calendar so later mails in the same run see it.
                payload = decision.proposed_action or {}
                alt = payload.get("alternative") or {}
                calendar.append(
                    {
                        "id": f"booked-{message_id}",
                        "start": alt.get("start") or payload.get("start"),
                        "end": alt.get("end") or payload.get("end"),
                    }
                )

        summary["decisions"].append({
            "message_id": message_id,
            "cls": decision.cls,
            "confidence": decision.confidence,
            "action": decision.proposed_action,
        })
        run_ctx.sends_used = summary["sent"] + summary["booked"]
        _save_state(run_id, var_dir, run_ctx, summary)

    audit_trail.append("run.done", {
        "processed": summary["processed"],
        "sent": summary["sent"],
        "booked": summary["booked"],
        "quarantined": summary["quarantined"],
        "human_queued": summary["human_queued"],
        "duplicates_skipped": summary["duplicates_skipped"],
    })
    return summary


def _quarantine(audit_trail, var_dir, summary, message_id, reason, confidence, action):
    audit_trail.append("mail.quarantined", {"message_id": message_id, "reason": reason})
    _append_json(var_dir, "quarantine.json", {
        "message_id": message_id,
        "reason": reason,
        "draft": action,
    })
    summary["quarantined"] += 1
    summary["decisions"].append({
        "message_id": message_id,
        "cls": "quarantine",
        "confidence": confidence,
        "action": action,
    })


def _action_info(payload):
    if not isinstance(payload, dict):
        return {"action": None, "start": None}
    action = payload.get("action")
    start = None
    if action == "book_calendar":
        start = str(payload.get("start", ""))[:10] or None
    return {"action": action, "start": start}


def _execute_action(audit_trail, run_ctx, var_dir, mail, payload):
    payload = payload or {}
    action = payload.get("action")
    message_id = mail["message_id"]

    if action == "send_reply":
        return tools.send_reply(
            audit_trail, run_ctx, var_dir,
            payload.get("message_id", message_id),
            mail["from"],
            payload.get("subject", mail.get("subject", "")),
            payload.get("body", mail.get("body", "")),
        )

    if action == "book_calendar":
        event = dict(payload)
        event["message_id"] = event.get("message_id", message_id)
        if "alternative" in event:
            alt = event.pop("alternative")
            event["start"] = alt.get("start")
            event["end"] = alt.get("end")
        return tools.book_calendar(audit_trail, run_ctx, var_dir, event)

    if action == "create_followup":
        return tools.create_followup(
            audit_trail, run_ctx, var_dir,
            payload.get("message_id", message_id),
            payload.get("text", mail.get("subject", "")),
        )

    if action == "archive_single_mail":
        return tools.archive_single_mail(
            audit_trail, run_ctx, var_dir,
            payload.get("message_id", message_id),
        )

    return {"ok": False, "reason": "unknown action"}


def _append_json(var_dir, filename, record):
    path = os.path.join(var_dir, filename)
    _ensure_dir(os.path.dirname(path) if os.path.dirname(path) else var_dir)
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        data = []
    data.append(record)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def _save_state(run_id, var_dir, run_ctx, summary):
    path = os.path.join(var_dir, "state", f"{run_id}.json")
    _ensure_dir(os.path.dirname(path))
    state = {
        "sends_used": run_ctx.sends_used,
        "seen_message_ids": sorted(run_ctx.seen_message_ids),
        "decisions": summary["decisions"],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)


def _ensure_dir(path):
    os.makedirs(path, exist_ok=True)
