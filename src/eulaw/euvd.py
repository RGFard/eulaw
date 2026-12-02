"""Read ENISA's EU Vulnerability Database (EUVD).

The EUVD has a public, unauthenticated JSON API:
https://euvd.enisa.europa.eu/apidoc . We only need the records ENISA marks as
actively exploited, which is what starts the CRA 24-hour clock.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Iterable

from .http import request_json

BASE_URL = "https://euvdservices.enisa.europa.eu/api"
PAGE_SIZE = 100  # the API's maximum


@dataclass(frozen=True)
class EuvdRecord:
    euvd_id: str
    aliases: tuple[str, ...]  # e.g. ("CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q")
    exploited_since: str  # as ENISA writes it, e.g. "Dec 10, 2021, 12:00:00 AM"
    base_score: float | None = None
    description: str = field(default="", compare=False)

    @property
    def cve_ids(self) -> tuple[str, ...]:
        return tuple(a for a in self.aliases if a.startswith("CVE-"))


def parse_record(item: dict) -> EuvdRecord:
    """Turn one raw API item into an EuvdRecord.

    ENISA sends aliases as a single newline-separated string.
    """
    aliases = tuple(a.strip() for a in (item.get("aliases") or "").split("\n") if a.strip())
    return EuvdRecord(
        euvd_id=item["id"],
        aliases=aliases,
        exploited_since=item.get("exploitedSince") or "",
        base_score=item.get("baseScore"),
        description=(item.get("description") or "")[:500],
    )


Fetch = Callable[[str], dict]


def _default_fetch(url: str) -> dict:
    return request_json("GET", url)


def fetch_exploited(fetch: Fetch = _default_fetch, base_url: str = BASE_URL) -> list[EuvdRecord]:
    """Download every record ENISA flags as actively exploited (all pages)."""
    records: list[EuvdRecord] = []
    page = 0
    while True:
        data = fetch(f"{base_url}/search?exploited=true&size={PAGE_SIZE}&page={page}")
        items = data.get("items") or []
        records.extend(parse_record(i) for i in items)
        total = data.get("total") or 0
        page += 1
        if not items or len(records) >= total:
            break
    return records


def build_index(records: Iterable[EuvdRecord]) -> dict[str, EuvdRecord]:
    """Map every alias (CVE, GHSA, ...) to its EUVD record."""
    index: dict[str, EuvdRecord] = {}
    for r in records:
        for alias in r.aliases:
            index.setdefault(alias.upper(), r)
    return index


def save_cache(records: list[EuvdRecord], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps([asdict(r) for r in records], indent=1))


def load_cache(path: Path) -> list[EuvdRecord]:
    raw = json.loads(path.read_text())
    return [EuvdRecord(**{**r, "aliases": tuple(r["aliases"])}) for r in raw]
