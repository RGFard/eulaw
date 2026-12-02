from datetime import datetime, timedelta, timezone

from eulaw import euvd, sync
from eulaw.state import State

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
LOG4SHELL = euvd.parse_record({
    "id": "EUVD-2021-34768", "aliases": "CVE-2021-44228\nGHSA-jfh8-c2jp-5v3q",
    "exploitedSince": "Dec 10, 2021, 12:00:00 AM",
})
INDEX = euvd.build_index([LOG4SHELL])


def finding(vuln_id, aliases=None, cuuid="c1", vuuid="v1"):
    return {
        "component": {"uuid": cuuid, "name": "log4j-core", "version": "2.14.1"},
        "vulnerability": {"uuid": vuuid, "vulnId": vuln_id, "aliases": aliases or []},
    }


class FakeDT:
    def __init__(self, findings, analysis=None):
        self._findings = findings
        self._analysis = analysis or {}
        self.writes = []

    def projects(self):
        yield {"uuid": "p1", "name": "shop", "version": "1.0"}

    def findings(self, p):
        return self._findings

    def analysis(self, p, c, v):
        return self._analysis.get((c, v))

    def add_analysis_comment(self, p, c, v, comment, state=None):
        self.writes.append((c, v, comment, state))
        a = self._analysis.setdefault((c, v), {"analysisState": state or "NOT_SET", "analysisComments": []})
        a["analysisComments"].append({"comment": comment})


def test_matches_by_github_id_and_by_alias():
    assert sync.match(finding("GHSA-jfh8-c2jp-5v3q"), INDEX) is LOG4SHELL
    assert sync.match(finding("SNYK-X", aliases=[{"cveId": "CVE-2021-44228"}]), INDEX) is LOG4SHELL
    assert sync.match(finding("CVE-2000-0001"), INDEX) is None


def test_flags_once_and_keeps_clock(tmp_path):
    dt = FakeDT([finding("CVE-2021-44228"), finding("CVE-2000-0001", vuuid="v2")])
    state = State(tmp_path / "s.json")
    flags = sync.run(dt, INDEX, state, now=NOW)
    assert len(flags) == 1 and flags[0].newly_flagged
    assert flags[0].deadline == NOW + timedelta(hours=24)
    assert len(dt.writes) == 1 and dt.writes[0][3] == "IN_TRIAGE"
    assert sync.MARKER in dt.writes[0][2] and "EUVD-2021-34768" in dt.writes[0][2]
    state.save()

    # second run, 5 hours later: no duplicate comment, same deadline
    later = NOW + timedelta(hours=5)
    flags2 = sync.run(dt, INDEX, State(tmp_path / "s.json"), now=later)
    assert len(dt.writes) == 1
    assert not flags2[0].newly_flagged
    assert flags2[0].deadline == NOW + timedelta(hours=24)
    assert round(flags2[0].hours_left(later)) == 19


def test_does_not_override_team_decision(tmp_path):
    dt = FakeDT([finding("CVE-2021-44228")],
                analysis={("c1", "v1"): {"analysisState": "NOT_AFFECTED", "analysisComments": []}})
    sync.run(dt, INDEX, State(tmp_path / "s.json"), now=NOW)
    assert dt.writes[0][3] is None


def test_dry_run_writes_nothing(tmp_path):
    dt = FakeDT([finding("CVE-2021-44228")])
    flags = sync.run(dt, INDEX, State(tmp_path / "s.json"), now=NOW, dry_run=True)
    assert len(flags) == 1 and dt.writes == []


def test_summary_sorts_and_marks_overdue(tmp_path):
    dt = FakeDT([finding("CVE-2021-44228")])
    flags = sync.run(dt, INDEX, State(tmp_path / "s.json"), now=NOW, dry_run=True)
    text = sync.summary(flags, NOW + timedelta(hours=30))
    assert "OVERDUE by 6.0h" in text


def test_cli_reads_api_key_file(tmp_path, monkeypatch):
    from eulaw import cli
    key = tmp_path / "key"
    key.write_text("odt_secret\n")
    seen = {}
    monkeypatch.setattr(cli, "_sync_once", lambda args: seen.setdefault("key", args.dt_api_key) and 0)
    cli.main(["sync", "--dt-api-key-file", str(key)])
    assert seen["key"] == "odt_secret"
