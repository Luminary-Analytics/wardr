"""Read-only, bounded metadata sampling for possible ransomware activity."""

from collections import Counter, deque
import os
from pathlib import Path
import re
import stat
import time


_MAX_ROOTS = 8
_MAX_ENTRIES = 2048  # per root, including subdirectories
_MAX_DEPTH = 2
_WINDOW = 120
_NOTE = re.compile(r"(?i)(?:how[_ -]to[_ -](?:decrypt|recover|restore).*|decrypt[_ -]instructions|recover[_ -]files)\.(?:txt|html?|hta)$")


def _roots():
    settings = os.environ.get("WARDR_WATCH_DIRS")
    if settings is not None:
        return [Path(value) for value in settings.split(os.pathsep) if value], True
    home = Path.home()
    return [home / "Documents", home / "Desktop"], False


def _linked(info):
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _snapshot(root):
    """Do not follow links or infer deletions from incomplete directory listings."""
    pending = deque([(root, 0)])
    files = {}
    remaining = _MAX_ENTRIES
    complete = True
    while pending:
        directory, depth = pending.popleft()
        try:
            info = directory.lstat()
            if _linked(info) or not stat.S_ISDIR(info.st_mode):
                complete = False
                continue
            with os.scandir(directory) as entries:
                for entry in entries:
                    if remaining == 0:
                        return files, False
                    remaining -= 1
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError:
                        complete = False
                        continue
                    if _linked(info):
                        continue
                    if stat.S_ISDIR(info.st_mode) and depth < _MAX_DEPTH:
                        pending.append((Path(entry.path), depth + 1))
                    elif stat.S_ISREG(info.st_mode):
                        files[entry.path] = (info.st_size, info.st_mtime_ns, info.st_ino)
        except OSError:
            complete = False
    return files, complete


class FileActivity:
    """Only aggregate counts leave this in-memory watch. A first sample cannot trigger."""

    def __init__(self):
        self.roots, self.explicit = _roots()
        self.previous = {}
        self.recent = {}
        self.last = None
        self.seen = set()

    def sample(self):
        now = time.monotonic()
        gap = self.last is not None and now - self.last > _WINDOW
        if self.last is None or gap:
            self.previous.clear()
            self.recent.clear()
        self.last = now
        complete = 0 < len(self.roots) <= _MAX_ROOTS
        observed = 0
        initializing = False
        signals = []
        for index, root in enumerate(self.roots[:_MAX_ROOTS], 1):
            prior = self.previous.pop(index, None)
            recent = self.recent.pop(index, {})
            if not root.is_absolute():
                complete = False
                continue
            try:
                root.lstat()
            except FileNotFoundError:
                if self.explicit or index in self.seen:
                    complete = False
                continue
            except OSError:
                complete = False
                continue
            self.seen.add(index)
            current, ok = _snapshot(root)
            observed += 1
            complete &= ok
            self.previous[index] = (current, ok)
            if prior is None:
                initializing = True
                continue
            old, prior_ok = prior
            initializing |= not prior_ok
            # Direct rewrites and positive rename pairs are distinct from simple
            # imports, sync downloads, deletions, and untouched files.
            recent = {k: v for k, v in recent.items() if now - v[0] <= _WINDOW}
            for name, signature in current.items():
                if name in old:
                    if old[name] != signature:
                        recent[name] = (now, "write", "")
                    continue
                original, suffix = os.path.splitext(name)
                if original in old and original not in current and suffix and ok and prior_ok:
                    recent[original] = (now, "rename", suffix.casefold())
                elif ok and prior_ok and _NOTE.fullmatch(os.path.basename(name)):
                    recent[name] = (now, "note", "")
            renames = Counter(s for _, kind, s in recent.values() if kind == "rename")
            paired = max(renames.values(), default=0)
            writes = sum(kind == "write" for _, kind, _ in recent.values())
            note = any(kind == "note" for _, kind, _ in recent.values())
            if paired >= 5 or (note and writes + paired >= 3):
                signals.append(("high", f"Folder {index} had {paired} files renamed with a shared extra extension "
                                f"and {writes} files rewritten within two minutes."
                                + (" A new recovery-instructions filename also appeared." if note else "")))
            elif writes >= 20:
                signals.append(("medium", f"Folder {index} had {writes} distinct files rewritten within two minutes."))
            else:
                if len(recent) > _MAX_ENTRIES:
                    complete = False
                    recent.clear()
                self.recent[index] = recent
        if not observed:
            return False, "No watch folders available. Set WARDR_WATCH_DIRS to local data folders.", signals
        if not complete:
            return False, "Some folders were unavailable or exceeded the sample limit. Choose smaller readable folders.", signals
        if gap:
            return False, "Sample gap exceeded two minutes. Shorten the monitoring interval.", signals
        if initializing:
            return None, "Collecting the first comparison sample for file activity.", signals
        return True, f"Watching {observed} local folder(s) for bursts of file changes, up to two levels deep.", signals
