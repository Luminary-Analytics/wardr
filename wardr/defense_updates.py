"""Schedule signed defense updates for long-running Wardr processes."""

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import threading

from . import feeds


CHECK_INTERVAL = 3600
FIRST_RETRY = 300


class RefreshBusy(Exception):
    """A manual or scheduled refresh is already in progress."""


def _now():
    return datetime.now(timezone.utc)


def _due_at(verified_at, now):
    try:
        checked = datetime.fromisoformat(verified_at.replace("Z", "+00:00"))
        if checked.tzinfo and checked <= now:
            return checked + timedelta(seconds=CHECK_INTERVAL)
    except (AttributeError, TypeError, ValueError, OverflowError):
        pass
    return now


class DefenseUpdates:
    """Share a single refresh path between the dashboard and background timer."""

    def __init__(self, directory: Path, *, offline=False):
        self.directory = directory
        self.offline = offline
        self.enabled = not offline and os.environ.get("WARDR_AUTO_DEFENSES", "1") != "0"
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._worker = None
        self._running = False
        self._cached = self._revision = None
        self._retry_at = self._error = None
        self._retry_delay = FIRST_RETRY

    def __enter__(self):
        if self.enabled:
            self._worker = threading.Thread(target=self._run, name="wardr-defense-updates", daemon=True)
            self._worker.start()
        return self

    def __exit__(self, *_):
        self._stop.set()
        self._wake.set()
        if self._worker:
            # Closing the dashboard must not wait on a slow network.
            self._worker.join(timeout=0.5)

    def _cached_status(self):
        revision = feeds.cache_revision(self.directory)
        if self._cached is None or self._revision != revision:
            self._cached = feeds.feed_status(self.directory)
            self._revision = revision
            self._retry_at = self._error = None
            self._retry_delay = FIRST_RETRY
        return self._cached

    def _next(self, status, now):
        if self._worker is None or self._stop.is_set() or status.get("custom_key"):
            return None
        if self._retry_at is not None:
            # Recover promptly if the clock moved backwards while asleep.
            return self._retry_at if self._retry_at <= now + timedelta(seconds=CHECK_INTERVAL) else now
        return _due_at(status.get("verified_at"), now)

    def status(self):
        with self._lock:
            cached = self._cached_status()
            due = self._next(cached, _now())
            return {
                **cached, "running": self._running, "automatic": due is not None,
                "next_check_at": due.isoformat(timespec="seconds") if due and not self._running else None,
                "error": self._error,
            }

    def refresh(self, *, automatic=False):
        if self.offline:
            raise ValueError("Defense feed downloads are disabled in offline mode.")
        with self._lock:
            if self._running:
                raise RefreshBusy("A defense feed refresh is already running.")
            cached = self._cached_status()
            if automatic:
                now = _now()
                due = self._next(cached, now)
                if due is None or due > now:
                    return
            self._running = True
        try:
            # Never hold a dashboard or scheduler lock across network calls.
            if automatic:
                result = feeds.refresh_feed(self.directory, automatic=True)
            else:
                result = feeds.refresh_feed(self.directory)
        except Exception as exc:
            error = str(exc) if isinstance(exc, feeds.FeedError) else "Could not update the Rapid-Defense Feed."
            with self._lock:
                self._error = error
                self._retry_at = _now() + timedelta(seconds=self._retry_delay)
                self._retry_delay = min(CHECK_INTERVAL, self._retry_delay * 2)
            if isinstance(exc, feeds.FeedError):
                raise
            raise feeds.FeedError(error) from exc
        else:
            with self._lock:
                self._cached = None
                self._error = self._retry_at = None
                self._retry_delay = FIRST_RETRY
            return result
        finally:
            with self._lock:
                self._running = False
            self._wake.set()

    def _run(self):
        while not self._stop.is_set():
            self._wake.clear()
            with self._lock:
                now = _now()
                due = self._next(self._cached_status(), now)
                delay = (due - now).total_seconds() if due and not self._running else 60
            if delay > 0:
                # Recheck wall time after sleep and notice externally imported feeds.
                self._wake.wait(min(60, delay))
                continue
            try:
                self.refresh(automatic=True)
            except (RefreshBusy, feeds.FeedError):
                # Manual completion wakes us. Download failures set a retry deadline.
                pass
