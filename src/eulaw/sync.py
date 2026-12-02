"""Match Dependency-Track findings to EU-exploited records and flag them."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone, tzinfo
from typing import Iterable

from .euvd import EuvdRecord

MARKER = "[eulaw]"
CLOCK = timedelta(hours=24)


@dataclass
class Flag:
    project: str
    project_version: str
    component: str
    component_version: str
    finding_id: str
    euvd_id: str
    cve_ids: tuple[str, ...]
    exploited_since: str
    first_seen: datetime
    deadline: datetime
    newly_flagged: bool

    def hours_left(self, now: datetime) -> float:
        return (self.deadline - now).total_seconds() / 3600


def finding_ids(finding: dict) -> list[str]:
    """All IDs a finding is known by: its own ID plus any aliases DT knows."""
    vuln = finding.get("vulnerability", {})
    ids = [vuln.get("vulnId", "")]
    for alias in vuln.get("aliases") or []:
        ids.extend(v for k, v in alias.items() if k.endswith("Id") and isinstance(v, str))
    return [i.upper() for i in ids if i]


def match(finding: dict, index: dict[str, EuvdRecord]) -> EuvdRecord | None:
    for i in finding_ids(finding):
        if i in index:
            return index[i]
    return None


def when(t: datetime, tz: tzinfo | None = None) -> str:
    """Format a time in UTC, plus the given time zone when it differs from UTC."""
    utc = t.astimezone(timezone.utc)
    text = f"{utc:%Y-%m-%d %H:%M} UTC"
    if tz is not None:
        local = t.astimezone(tz)
        if local.utcoffset() != timedelta(0):
            text += f" ({local:%Y-%m-%d %H:%M} {local.tzname()})"
    return text


def comment_text(rec: EuvdRecord, component: str, version: str, deadline: datetime,
                 tz: tzinfo | None = None) -> str:
    cves = ", ".join(rec.cve_ids) or "no CVE"
    return (
        f"{MARKER} {rec.euvd_id} ({cves}) is flagged ACTIVELY EXPLOITED by ENISA "
        f"(exploited since {rec.exploited_since or 'unknown'}). "
        f"{component} {version} is affected. If this product is on the EU market, the EU Cyber "
        f"Resilience Act early warning (Article 14) is due within 24 hours of becoming aware: "
        f"by {when(deadline, tz)} counting from when eulaw found it. "
        f"Source: https://euvdservices.enisa.europa.eu/api/enisaid?id={rec.euvd_id}"
    )


def already_flagged(analysis: dict | None, euvd_id: str) -> bool:
    for c in (analysis or {}).get("analysisComments") or []:
        text = c.get("comment") or ""
        if text.startswith(MARKER) and euvd_id in text:
            return True
    return False


def run(dt, index: dict[str, EuvdRecord], state, now: datetime | None = None,
        dry_run: bool = False, tz: tzinfo | None = None) -> list[Flag]:
    """Flag every EU-exploited finding across all active projects.

    Only adds a comment (and moves the analysis to IN_TRIAGE when the team has
    not set one yet); it never overwrites a team's own analysis decision.
    """
    now = now or datetime.now(timezone.utc)
    flags: list[Flag] = []
    for project in dt.projects():
        p_uuid = project["uuid"]
        for f in dt.findings(p_uuid):
            rec = match(f, index)
            if rec is None:
                continue
            comp, vuln = f["component"], f["vulnerability"]
            key = f"{p_uuid}/{comp['uuid']}/{vuln['uuid']}"
            first = state.first_seen_at(key, now)
            deadline = first + CLOCK
            analysis = dt.analysis(p_uuid, comp["uuid"], vuln["uuid"])
            new = not already_flagged(analysis, rec.euvd_id)
            if new and not dry_run:
                current = (analysis or {}).get("analysisState") or "NOT_SET"
                dt.add_analysis_comment(
                    p_uuid, comp["uuid"], vuln["uuid"],
                    comment_text(rec, comp.get("name", "?"), comp.get("version", "?"), deadline, tz),
                    state="IN_TRIAGE" if current == "NOT_SET" else None,
                )
            flags.append(Flag(
                project=project.get("name", "?"), project_version=project.get("version") or "",
                component=comp.get("name", "?"), component_version=comp.get("version") or "",
                finding_id=vuln.get("vulnId", "?"), euvd_id=rec.euvd_id, cve_ids=rec.cve_ids,
                exploited_since=rec.exploited_since, first_seen=first, deadline=deadline,
                newly_flagged=new,
            ))
    return flags


def summary(flags: Iterable[Flag], now: datetime, tz: tzinfo | None = None) -> str:
    flags = sorted(flags, key=lambda f: f.deadline)
    if not flags:
        return "No EU-exploited vulnerabilities found in Dependency-Track."
    lines = [f"{len(flags)} EU-exploited finding(s), soonest deadline first:"]
    for f in flags:
        left = f.hours_left(now)
        status = f"{left:.1f}h left" if left > 0 else f"OVERDUE by {-left:.1f}h"
        tag = " (new)" if f.newly_flagged else ""
        lines.append(f"- {f.project} {f.project_version}: {f.component} {f.component_version} "
                     f"{f.euvd_id} [{', '.join(f.cve_ids)}] {status}, due {when(f.deadline, tz)}{tag}")
    return "\n".join(lines)
