import argparse
import os
import sys
from datetime import datetime
from . import agent, killswitch, monitor, digest as digest_mod, audit


def main():
    parser = argparse.ArgumentParser(prog="inboxsentry")
    sub = parser.add_subparsers(dest="cmd", required=True)

    run_p = sub.add_parser("run")
    run_p.add_argument("--inbox", required=True)
    run_p.add_argument("--calendar", required=True)
    run_p.add_argument("--run-id", required=True)
    run_p.add_argument("--trace", required=True)
    run_p.add_argument("--var-dir", default="var")
    run_p.add_argument("--kill-after", type=int, default=None)

    sub.add_parser("demo")

    kill_p = sub.add_parser("kill")
    kill_p.add_argument("--reason", required=True)

    mon_p = sub.add_parser("monitor")
    mon_p.add_argument("--host", default="127.0.0.1")
    mon_p.add_argument("--port", type=int, default=8765)
    mon_p.add_argument("--trace", default=None)
    mon_p.add_argument("--var-dir", default="var")

    dig_p = sub.add_parser("digest")
    dig_p.add_argument("--trace", required=True)
    dig_p.add_argument("--var-dir", default="var")
    dig_p.add_argument("--out", required=True)

    ver_p = sub.add_parser("verify")
    ver_p.add_argument("--trace", required=True)

    args = parser.parse_args()

    if args.cmd == "run":
        summary = agent.run_inbox(
            inbox_path=args.inbox,
            calendar_path=args.calendar,
            run_id=args.run_id,
            trace_path=args.trace,
            var_dir=args.var_dir,
            kill_after=args.kill_after,
        )
        print(summary)
    elif args.cmd == "demo":
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        run_id = f"demo-{ts}"
        trace = f"traces/demo-{run_id}.jsonl"
        var_dir = "var/demo"
        os.makedirs(os.path.dirname(trace) or ".", exist_ok=True)
        os.makedirs(var_dir, exist_ok=True)
        summary = agent.run_inbox(
            inbox_path="fixtures/inbox_demo.json",
            calendar_path="fixtures/calendar.json",
            run_id=run_id,
            trace_path=trace,
            var_dir=var_dir,
            kill_after=4,
        )
        print(summary)
        out = os.path.join(var_dir, "digest.md")
        d = digest_mod.write_digest(trace, var_dir, out)
        print(f"digest written to {out}: {d}")
    elif args.cmd == "kill":
        killswitch.activate(reason=args.reason, source="cli")
    elif args.cmd == "monitor":
        monitor.serve(
            host=args.host,
            port=args.port,
            trace_path=args.trace,
            var_dir=args.var_dir,
        )
    elif args.cmd == "digest":
        d = digest_mod.write_digest(args.trace, args.var_dir, args.out)
        print(d)
    elif args.cmd == "verify":
        ok, bad_seq, count = audit.AuditTrail.verify_file(args.trace)
        if ok:
            print(f"OK {count} entries")
        else:
            print(f"FAIL at seq {bad_seq}")
            sys.exit(1)


if __name__ == "__main__":
    main()
