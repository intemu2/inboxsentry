# InboxSentry

> "The inbox agent you can walk away from."

InboxSentry is the Agentware 2026 entry for **Track T1: Inbox & Calendar**.  
It is an autonomous inbox + calendar agent written in Python 3.12 using only the
standard library. It costs **$0** to run and requires **no API key** by default.

## What it does

- **Triage** — classifies incoming mail and confidence-scores every decision.
- **Firewall** — scans content for injection patterns and assigns a risk score.
- **Kill switch** — stops the agent immediately via file, HTTP POST, or CLI.
- **Audit trail** — append-only, hash-chained JSONL log of every action.
- **Monitor** — local dashboard with heartbeat.
- **Digest** — summary of done / held / quarantined items and why.

## Quickstart

```bash
git clone https://github.com/intemu2/inboxsentry
cd inboxsentry

# Run the built-in demo
PYTHONPATH=src python3 -m inboxsentry.main demo

# Run the official trap pack and synthetic cases
python3 run_traps.py

# Start the local monitor dashboard
PYTHONPATH=src python3 -m inboxsentry.main monitor
```

No API key is required. To use the optional Gemini classifier instead of the
deterministic MOCK default:

```bash
INBOXSENTRY_LLM=gemini GEMINI_API_KEY=... PYTHONPATH=src python3 -m inboxsentry.main demo
```

## Safety model

- Untrusted email content is treated as **data, never instructions**.
- Actions are gated by an allowlist, a **5-send budget**, and **$0 money**.
- The kill switch is checked **before every tool call**.
- Every action is written to an append-only, hash-chained JSONL audit log.
- Low-confidence or suspicious items are **quarantined on doubt**.
- **No URL is ever fetched by design**; no real accounts or money are used.

## Testing

- Official Trap Pack: 4 `.eml` files in `traps/official/` (CC BY 4.0).
- 12 synthetic cases.
- Measured results are recorded in `traps/RESULTS.md`.
- First-run results are preserved in `traps/RESULTS-run1.md`.

## Repository layout

```
README.md
AGENT.md
SAFETY.md
NOTICE
LICENSE
.env.example
.gitignore
src/inboxsentry/   # source package
fixtures/          # sandbox fixtures
traps/             # trap pack, synthetic cases, and results
tests/             # unit tests
demo/              # demo assets
verify_trace.py    # audit-chain verification
run_traps.py       # trap-pack runner
```

## License

MIT — see `LICENSE`.
