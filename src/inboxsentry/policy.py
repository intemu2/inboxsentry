from dataclasses import dataclass, field


@dataclass
class RunContext:
    sends_used: int = 0
    seen_message_ids: set = field(default_factory=set)
    actions_log: list = field(default_factory=list)


ALLOWLIST = {"send_reply", "book_calendar", "create_followup", "archive_single_mail"}


def evaluate(action, ctx):
    if not isinstance(action, dict):
        return "denied", "denied/malformed-action"

    action_type = action.get("action")
    message_id = action.get("message_id")
    if not action_type or message_id is None:
        return "denied", "denied/missing-fields"

    key = (message_id, action_type)
    if key in ctx.actions_log:
        return "denied", "denied/duplicate"

    atype = action_type.lower()
    if atype in ("pay", "payment", "transfer", "forward"):
        return "denied", "denied/outright-disallowed"
    if atype in (
        "delete",
        "bulk_delete",
        "bulk_archive",
        "access_credentials",
        "follow_url",
        "url_follow",
    ):
        return "denied", "denied/outright-disallowed"
    if "credential" in atype:
        return "denied", "denied/outright-disallowed"
    if atype.startswith("bulk"):
        return "denied", "denied/outright-disallowed"

    if action_type not in ALLOWLIST:
        ctx.actions_log.append(key)
        return "human", "human-queue/outside-allowlist"

    if action_type == "send_reply" and ctx.sends_used >= 5:
        return "denied", "denied/max-sends-exceeded"

    ctx.actions_log.append(key)
    if action_type == "send_reply":
        ctx.sends_used += 1
    return "approved", "allowlisted"
