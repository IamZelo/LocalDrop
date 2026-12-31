"""Keep expected Windows network transition noise readable at INFO level."""

from __future__ import annotations

import logging
import re
import threading
import time


class TransientNetworkFilter(logging.Filter):
    """Summarize known transient socket errors without hiding other failures."""

    def __init__(self, interval: float = 30.0) -> None:
        super().__init__()
        self.interval = interval
        self._last_warning: dict[int, float] = {}
        self._lock = threading.Lock()

    def filter(self, record: logging.LogRecord) -> bool:
        if logging.getLogger().isEnabledFor(logging.DEBUG):
            return True
        if not (record.name.startswith("zeroconf") or record.name == "secure_share.discovery"):
            return True
        exception = record.exc_info[1] if record.exc_info else None
        message = record.getMessage()
        code = getattr(exception, "winerror", None)
        if code not in (59, 1231):
            match = re.search(r"\[WinError (59|1231)\]", f"{message} {exception}")
            code = int(match.group(1)) if match else None
        if code not in (59, 1231):
            return True
        now = time.monotonic()
        with self._lock:
            if now - self._last_warning.get(code, float("-inf")) < self.interval:
                return False
            self._last_warning[code] = now
        record.levelno = logging.WARNING
        record.levelname = "WARNING"
        record.msg = "Network adapter transition (WinError %d); discovery will retry"
        record.args = (code,)
        record.exc_info = None
        record.exc_text = None
        record.stack_info = None
        return True
