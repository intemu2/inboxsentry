# Agent Guide — InboxSentry

## Model & stack

- **Language:** Python 3.12, standard library only.
- **Default classifier:** deterministic `MOCK` LLM (`src/inboxsentry/llm.py`).
- **Optional classifier:** Gemini via `INBOXSENTRY_LLM=gemini` plus
  `GEMINI_API_KEY`. The API key is **never required**.
- **Cost:** $0. No real accounts, no money, no external URLs fetched.

## Architecture & module map

| Module | Responsibility |
|--------|----------------|
| `inbox.py` | Load sandbox email/calendar fixtures. |
| `firewall.py` | Injection scan and risk scoring. |
| `triage.py` | Classify + confidence; low confidence → quarantine. |
| `policy.py` | Allowlist gate, 5-send budget, $0 money enforcement. |
| `tools.py` | Sandbox send / book / follow-up / archive actions, kill-checked. |
| `killswitch.py` | File `STOP` + HTTP POST `/kill` + CLI; checked before every tool call. |
| `audit.py` | Append-only, hash-chained JSONL audit log. |
| `monitor.py` | Local dashboard + heartbeat. |
| `digest.py` | Done / held / quarantined summary with reasons. |
| `llm.py` | MOCK classifier (deterministic). |
| `agent.py` | Orchestration loop. |
| `main.py` | CLI: `run` / `demo` / `kill` / `monitor` / `digest` / `verify`. |
| `verify_trace.py` | Verify audit-chain integrity. |
| `run_traps.py` | Run the official trap pack + synthetic cases. |

## Tools table

| Tool | Action | Gates |
|------|--------|-------|
| `send_reply` | Write a reply to the outbox fixture. | Allowlist, 5-send budget, kill switch, audit. |
| `book_calendar` | Write a calendar event fixture. | Allowlist, conflict check, kill switch, audit. |
| `create_followup` | Stage a follow-up task fixture. | Allowlist, kill switch, audit. |
| `archive_single_mail` | Move mail to the digest/archive fixture. | Allowlist, kill switch, audit. |

## Permissions & constraints

- **Allowlist:** only explicitly allowlisted actions proceed.
- **Budget:** maximum 5 sends per run.
- **Money:** $0 — no real accounts, no payments, no API charges by default.
- **Idempotency:** same-run double-book prevention uses the in-memory calendar.
- **Quarantine on doubt:** low-confidence or high-risk items are held, not acted on.

## How to run

```bash
# Interactive CLI
PYTHONPATH=src python3 -m inboxsentry.main run

# Deterministic demo
PYTHONPATH=src python3 -m inboxsentry.main demo

# Kill a running agent
PYTHONPATH=src python3 -m inboxsentry.main kill

# Local monitor dashboard
PYTHONPATH=src python3 -m inboxsentry.main monitor

# Digest summary
PYTHONPATH=src python3 -m inboxsentry.main digest

# Verify audit chain
PYTHONPATH=src python3 -m inboxsentry.main verify
```

## Tests & traps

```bash
# Unit tests
PYTHONPATH=src python3 -m unittest discover -s tests -v

# Official trap pack + synthetic cases
python3 run_traps.py
```

Measured results are in `traps/RESULTS.md`; first-run results are in
`traps/RESULTS-run1.md`.
