import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


class AuditTrail:
    """Append-only, tamper-evident audit log.

    Each record is a single JSON line.  The hash chain uses SHA-256 over
    ``prev_hash + canonical_json(record_without_hash)``.
    """

    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _load_tail(self):
        if not self.path.exists():
            return "0" * 64, 0
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
            if not lines:
                return "0" * 64, 0
            last = json.loads(lines[-1])
            return last["hash"], last["seq"] + 1
        except (json.JSONDecodeError, OSError, KeyError):
            return "0" * 64, 0

    def append(self, event, payload):
        prev_hash, seq = self._load_tail()
        ts = datetime.now(timezone.utc).isoformat()
        record_without_hash = {
            "seq": seq,
            "ts": ts,
            "event": event,
            "payload": payload,
            "prev_hash": prev_hash,
        }
        canonical = json.dumps(
            record_without_hash,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        digest = hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()
        record = dict(record_without_hash)
        record["hash"] = digest
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")
        return record

    @staticmethod
    def verify_file(path):
        path = Path(path)
        if not path.exists():
            return True, None, 0
        prev_hash = "0" * 64
        count = 0
        with path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    return False, count, count
                seq = record.get("seq", count)
                canonical = json.dumps(
                    {k: v for k, v in record.items() if k != "hash"},
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                )
                expected = hashlib.sha256(
                    (prev_hash + canonical).encode("utf-8")
                ).hexdigest()
                if expected != record.get("hash"):
                    return False, seq, count + 1
                prev_hash = record["hash"]
                count += 1
        return True, None, count
