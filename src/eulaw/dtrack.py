"""Minimal client for the OWASP Dependency-Track REST API (v4).

Uses an API key (Administration > Access Management > Teams). The key's team
needs VIEW_PORTFOLIO, VIEW_VULNERABILITY and VULNERABILITY_ANALYSIS.
"""

from __future__ import annotations

from typing import Any, Iterator
from urllib.error import URLError
from urllib.parse import urlencode

from .http import HttpError, request_json

REQUIRED_PERMISSIONS = ("VIEW_PORTFOLIO", "VIEW_VULNERABILITY", "VULNERABILITY_ANALYSIS")
TEAMS_PAGE = "Administration > Access Management > Teams"


class SetupError(RuntimeError):
    """A problem the user can fix (wrong URL, bad key, missing permission)."""


class DependencyTrack:
    def __init__(self, base_url: str, api_key: str, page_size: int = 100):
        self.base_url = base_url.rstrip("/")
        self.headers = {"X-Api-Key": api_key}
        self.page_size = page_size

    def _call(self, method: str, path: str, body: Any = None) -> Any:
        return request_json(method, f"{self.base_url}{path}", headers=self.headers, body=body)

    def version(self) -> dict:
        return self._call("GET", "/api/version")

    def check(self) -> list[str]:
        """Confirm the API is reachable, the key works and its team has the needed permissions.

        Raises SetupError with a plain-language fix. Returns warnings (may be empty).
        """
        url = self.base_url
        try:
            v = self.version()
        except HttpError as e:
            raise SetupError(f"Dependency-Track at {url} answered HTTP {e.status}. "
                             "Check --dt-url (or EULAW_DT_URL).") from None
        except ValueError:  # not JSON: most likely the web UI address
            v = None
        except (URLError, OSError) as e:
            reason = getattr(e, "reason", e)
            raise SetupError(f"Cannot reach Dependency-Track at {url} ({reason}). Is it running? "
                             "Check --dt-url (or EULAW_DT_URL).") from None
        if not isinstance(v, dict) or v.get("application") != "Dependency-Track":
            raise SetupError(f"{url} does not look like the Dependency-Track API server. If this is the "
                             "web page address, use the API server address instead "
                             "(port 8081 in the default Docker setup).")
        try:
            team = self._call("GET", "/api/v1/team/self") or {}
        except HttpError as e:
            if e.status in (401, 403):
                raise SetupError("Dependency-Track rejected the API key. Copy it again from "
                                 f"{TEAMS_PAGE} and set --dt-api-key (or EULAW_DT_API_KEY).") from None
            if e.status in (404, 405):  # older versions cannot report the key's own team
                return [f"Could not check the API key's permissions on Dependency-Track "
                        f"{v.get('version', '?')}; it needs {', '.join(REQUIRED_PERMISSIONS)}."]
            raise
        held = {p.get("name", "") for p in team.get("permissions") or []}
        # Newer versions may split a permission into finer ones (e.g. NAME_CREATE); accept those too.
        missing = [r for r in REQUIRED_PERMISSIONS if not any(h == r or h.startswith(r + "_") for h in held)]
        if missing:
            name = team.get("name", "?")
            raise SetupError(f"The API key's team \"{name}\" is missing: {', '.join(missing)}. "
                             f"Add the missing permission(s) in Dependency-Track under {TEAMS_PAGE} > {name} > Permissions.")
        return []

    def projects(self) -> Iterator[dict]:
        page = 1
        while True:
            q = urlencode({"pageNumber": page, "pageSize": self.page_size, "excludeInactive": "true"})
            batch = self._call("GET", f"/api/v1/project?{q}") or []
            yield from batch
            if len(batch) < self.page_size:
                return
            page += 1

    def findings(self, project_uuid: str) -> list[dict]:
        return self._call("GET", f"/api/v1/finding/project/{project_uuid}") or []

    def analysis(self, project_uuid: str, component_uuid: str, vuln_uuid: str) -> dict | None:
        q = urlencode({"project": project_uuid, "component": component_uuid, "vulnerability": vuln_uuid})
        try:
            return self._call("GET", f"/api/v1/analysis?{q}")
        except Exception as e:  # 404 = no analysis yet
            if getattr(e, "status", None) == 404:
                return None
            raise

    def add_analysis_comment(
        self, project_uuid: str, component_uuid: str, vuln_uuid: str, comment: str, state: str | None = None
    ) -> None:
        body = {
            "project": project_uuid,
            "component": component_uuid,
            "vulnerability": vuln_uuid,
            "comment": comment,
        }
        if state:
            body["analysisState"] = state
        self._call("PUT", "/api/v1/analysis", body)
