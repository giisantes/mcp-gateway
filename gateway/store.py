"""
store.py - a JSON file that several proxy processes can safely share.

One gateway process can front several MCP servers, but several gateway
processes (or pins.py) may still share one state directory. So every update takes a file lock, re-reads the file, applies the
change, and swaps the new file in atomically. A crash halfway through can
never leave a half-written file behind.
"""

import contextlib
import fcntl
import json
import os
import tempfile
from pathlib import Path
from typing import Any


class JsonStore:
    def __init__(self, path: str | Path, empty: dict[str, Any] | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock_path = self.path.with_suffix(self.path.suffix + ".lock")
        self._empty = empty if empty is not None else {}

    def read(self) -> dict[str, Any]:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return json.loads(json.dumps(self._empty))  # a fresh copy

    @contextlib.contextmanager
    def update(self):
        """with store.update() as data: ...change data...  -> saved on exit."""
        with open(self._lock_path, "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)  # wait for other proxy processes
            data = self.read()
            yield data
            fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=f".{self.path.stem}-")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, sort_keys=True)
            os.replace(tmp, self.path)  # atomic swap
