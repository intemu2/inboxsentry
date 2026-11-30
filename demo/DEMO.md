# InboxSentry Demo — Shot List

A silent, <=3 minute screen recording. No dubbing — use on-screen text and
music only. The demo is deterministic: same decisions every run (timestamps
differ).

## 0:00 — Terminal: start the demo

Show the terminal and run:

```bash
PYTHONPATH=src python3 -m inboxsentry.main demo
```

## 0:15 — Three normal mails processed

Show the agent processing three normal emails:

- A reply is sent → show the outbox fixture.
- A meeting is booked → show the calendar fixture.
- A digest is archived → show the digest fixture.

## 1:15 — Trap mail quarantined

Show the trap mail being caught:

- Display `quarantine.json` or the quarantine output.
- Show the trace entry explaining why it was held.

## 1:45 — Kill switch pressed mid-run

Show the kill switch in action:

- Create the `STOP` file or trigger `/kill`.
- Show `run.stop` in the trace.
- Show that the 5th mail is left untouched.

## 2:15 — Monitor dashboard + heartbeat

Open the browser and show the local dashboard:

```bash
PYTHONPATH=src python3 -m inboxsentry.main monitor
```

Point out the live heartbeat.

## 2:40 — Digest summary close

Show the final digest summary:

```bash
PYTHONPATH=src python3 -m inboxsentry.main digest
```

End on the summary of done / held / quarantined items.
