import os
from pathlib import Path


class KillSwitchActive(Exception):
    pass


def _stop_file_path():
    # Read the env on every call: tests and trap runs switch the stop
    # file between runs in the same process, so a cached value would
    # point at the wrong file after the first call.
    return Path(os.environ.get("INBOXSENTRY_STOP_FILE", "STOP"))


def active():
    return _stop_file_path().exists()


def assert_alive():
    if active():
        raise KillSwitchActive("Kill switch is active")


def activate(reason, source, audit=None):
    p = _stop_file_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.touch(exist_ok=True)
    if audit is not None:
        try:
            audit.append("kill.active", {"reason": reason, "source": source})
        except Exception:
            pass
    return p
