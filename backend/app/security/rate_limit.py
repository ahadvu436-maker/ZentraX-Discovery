"""In-process fixed-window limiter for local/demo protection.

Not suitable as the only limiter in multi-worker or multi-instance production;
use a shared Redis-backed limiter at the edge in production.
"""
from __future__ import annotations
import threading
import time

class FixedWindowRateLimiter:
    def __init__(self, *, limit: int, window_seconds: int, clock=time.monotonic):
        if limit < 1 or window_seconds < 1:
            raise ValueError("limit and window_seconds must be positive")
        self.limit = limit
        self.window_seconds = window_seconds
        self.clock = clock
        self._lock = threading.Lock()
        self._windows: dict[str, tuple[int, int]] = {}

    def allow(self, key: str) -> bool:
        now = self.clock()
        window = int(now // self.window_seconds)
        with self._lock:
            current_window, count = self._windows.get(key, (window, 0))
            if current_window != window:
                current_window, count = window, 0
            if count >= self.limit:
                self._windows[key] = (current_window, count)
                return False
            self._windows[key] = (current_window, count + 1)
            return True
