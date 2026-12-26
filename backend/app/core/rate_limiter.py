"""Simple in-memory rate limiter.

Tracks request timestamps per client key and enforces a
requests-per-minute limit. Not distributed; suitable for a
single backend instance.
"""

import time
from collections import defaultdict
from threading import Lock


class RateLimiter:
    """Token-bucket style rate limiter using a sliding window."""

    def __init__(self, max_requests: int = 60, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._timestamps: dict[str, list[float]] = defaultdict(list)
        self._lock = Lock()

    def is_allowed(self, key: str) -> bool:
        """Return True if the request is allowed for the given key."""
        now = time.time()
        with self._lock:
            # Remove timestamps outside the window
            self._timestamps[key] = [
                ts for ts in self._timestamps[key]
                if now - ts < self.window_seconds
            ]
            if len(self._timestamps[key]) >= self.max_requests:
                return False
            self._timestamps[key].append(now)
            return True

    def remaining(self, key: str) -> int:
        """Return the number of remaining requests for the key."""
        now = time.time()
        with self._lock:
            self._timestamps[key] = [
                ts for ts in self._timestamps[key]
                if now - ts < self.window_seconds
            ]
            return max(0, self.max_requests - len(self._timestamps[key]))


rate_limiter = RateLimiter()
