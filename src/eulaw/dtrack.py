"""Minimal client for the OWASP Dependency-Track REST API (v4).

Uses an API key (Administration > Access Management > Teams). The key's team
needs VIEW_PORTFOLIO, VIEW_VULNERABILITY and VULNERABILITY_ANALYSIS.
"""

from __future__ import annotations

from typing import Any, Iterator
from urllib.parse import urlencode

from .http import request_json


class DependencyTrack:
    def __init__(self, base_url: str, api_key: str, page_size: int = 100):
        self.base_url = base_url.rstrip("/")
        self.headers = {"X-Api-Key": api_key}
        self.page_size = page_size

    def _call(self, method: str, path: str, body: Any = None) -> Any:
        return request_json(method, f"{self.base_url}{path}", headers=self.headers, body=body)

    def version(self) -> dict:
        return self._call("GET", "/api/version")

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
