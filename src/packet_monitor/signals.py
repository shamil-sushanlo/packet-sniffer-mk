from __future__ import annotations

import logging
import signal
from threading import Event

logger = logging.getLogger(__name__)



def install_signal_handlers(stop_event: Event) -> None:
    def handler(signum: int, _frame) -> None:
        try:
            signame = signal.Signals(signum).name
        except Exception:
            signame = str(signum)
        logger.warning("Received signal %s, requesting shutdown", signame)
        stop_event.set()

    for sig_name in ("SIGINT", "SIGTERM", "SIGHUP"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            signal.signal(sig, handler)
