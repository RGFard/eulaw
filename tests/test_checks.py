from datetime import datetime, timezone
from urllib.error import URLError
from zoneinfo import ZoneInfo

import pytest

from eulaw import sync
from eulaw.dtrack import DependencyTrack, SetupError
from eulaw.http import HttpError

VERSION = {"application": "Dependency-Track", "version": "4.14.7"}
GOOD_TEAM = {"name": "Automation", "permissions": [
    {"name": "VIEW_PORTFOLIO"}, {"name": "VIEW_VULNERABILITY"}, {"name": "VULNERABILITY_ANALYSIS"}]}


def dt_with(replies):
    """A client whose API calls return (or raise) the given reply per path."""
    dt = DependencyTrack("http://dt:8081", "odt_x")

    def call(method, path, body=None):
        r = replies[path]
        if isinstance(r, Exception):
            raise r
        return r
    dt._call = call
    return dt


def test_check_passes_with_permissions():
    assert dt_with({"/api/version": VERSION, "/api/v1/team/self": GOOD_TEAM}).check() == []


def test_check_accepts_finer_grained_permission_names():
    team = {"name": "T", "permissions": [{"name": "VIEW_PORTFOLIO"}, {"name": "VIEW_VULNERABILITY"},
                                         {"name": "VULNERABILITY_ANALYSIS_UPDATE"}]}
    assert dt_with({"/api/version": VERSION, "/api/v1/team/self": team}).check() == []


def test_check_names_missing_permission():
    team = {"name": "Automation", "permissions": [{"name": "VIEW_PORTFOLIO"}]}
    with pytest.raises(SetupError, match="missing: VIEW_VULNERABILITY, VULNERABILITY_ANALYSIS"):
        dt_with({"/api/version": VERSION, "/api/v1/team/self": team}).check()


def test_check_rejected_key():
    with pytest.raises(SetupError, match="rejected the API key"):
        dt_with({"/api/version": VERSION, "/api/v1/team/self": HttpError(401, "u")}).check()


def test_check_web_page_instead_of_api():
    with pytest.raises(SetupError, match="API server address"):
        dt_with({"/api/version": ValueError("not json")}).check()


def test_check_unreachable():
    with pytest.raises(SetupError, match="Cannot reach Dependency-Track at http://dt:8081"):
        dt_with({"/api/version": URLError("Connection refused")}).check()


def test_check_older_version_warns_only():
    warnings = dt_with({"/api/version": VERSION, "/api/v1/team/self": HttpError(404, "u")}).check()
    assert "VULNERABILITY_ANALYSIS" in warnings[0]


def test_deadline_shown_in_utc_and_local_zone():
    t = datetime(2026, 12, 3, 4, 5, tzinfo=timezone.utc)
    assert sync.when(t) == "2026-12-03 04:05 UTC"
    assert sync.when(t, timezone.utc) == "2026-12-03 04:05 UTC"
    assert sync.when(t, ZoneInfo("America/Los_Angeles")) == "2026-12-03 04:05 UTC (2026-12-02 20:05 PST)"


def test_cli_unreadable_key_file(tmp_path, capsys):
    from eulaw import cli
    with pytest.raises(SystemExit):
        cli.main(["sync", "--dt-api-key-file", str(tmp_path / "missing")])
    assert "cannot read the API key file" in capsys.readouterr().err


def test_cli_unknown_timezone(capsys, monkeypatch):
    from eulaw import cli
    monkeypatch.setattr(DependencyTrack, "check", lambda self: [])
    assert cli.main(["sync", "--dt-api-key", "k", "--timezone", "Mars/Base"]) == 2
    assert "Unknown time zone" in capsys.readouterr().err
