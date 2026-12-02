"""Remembers when eulaw first saw each EU-exploited finding.

The 24-hour clock must not restart on every run, so first-seen times are kept
in a small JSON file.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path


class State:
    def __init__(self, path: Path):
        self.path = path
        self.first_seen: dict[str, str] = {}
        if path.exists():
            self.first_seen = json.loads(path.read_text()).get("first_seen", {})

    def first_seen_at(self, key: str, now: datetime) -> datetime:
        if key not in self.first_seen:
            self.first_seen[key] = now.isoformat()
        return datetime.fromisoformat(self.first_seen[key])

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps({"first_seen": self.first_seen}, indent=1, sort_keys=True))
