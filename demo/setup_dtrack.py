"""Prepare a fresh Dependency-Track for the eulaw demo.

Runs once inside the demo Docker setup. It:
1. waits for Dependency-Track to start,
2. sets the admin password (demo only),
3. turns on Google OSV data for Maven, npm and PyPI,
4. creates an API key for eulaw and saves it to a shared file,
5. uploads the sample app and waits until its vulnerabilities are found.
Standard library only. Safe to run again.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

DT = os.environ.get("DT_URL", "http://dtrack-apiserver:8080").rstrip("/")
ADMIN_PASSWORD = os.environ.get("DT_ADMIN_PASSWORD", "eulaw-demo-2026!")
KEY_FILE = os.environ.get("KEY_FILE", "/shared/dt-api-key")
BOM_FILE = os.environ.get("BOM_FILE", "/demo/sample-bom.json")
PROJECT, VERSION = "demo-shop-app", "1.0.0"


def log(msg: str) -> None:
    print(f"[demo-setup] {msg}", flush=True)


def call(method, path, token=None, json_body=None, form=None, raw=None, ctype=None):
    headers = {"Accept": "application/json, text/plain, */*"}
    data = None
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if json_body is not None:
        data, headers["Content-Type"] = json.dumps(json_body).encode(), "application/json"
    elif form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif raw is not None:
        data, headers["Content-Type"] = raw, ctype
    req = urllib.request.Request(DT + path, data=data, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=120) as r:
        body = r.read().decode()
        try:
            return json.loads(body) if body.strip() else None
        except json.JSONDecodeError:
            return body  # login returns a bare token


def wait_for_api(timeout=900):
    log(f"waiting for Dependency-Track at {DT} (first start takes a few minutes)...")
    end = time.time() + timeout
    while time.time() < end:
        try:
            v = call("GET", "/api/version")
            log(f"Dependency-Track {v.get('version')} is up")
            return
        except Exception:
            time.sleep(5)
    sys.exit("Dependency-Track did not start in time")


def login() -> str:
    try:
        return call("POST", "/api/v1/user/login", form={"username": "admin", "password": ADMIN_PASSWORD})
    except urllib.error.HTTPError:
        log("first start: setting the demo admin password")
        call("POST", "/api/v1/user/forceChangePassword", form={
            "username": "admin", "password": "admin",
            "newPassword": ADMIN_PASSWORD, "confirmPassword": ADMIN_PASSWORD})
        return call("POST", "/api/v1/user/login", form={"username": "admin", "password": ADMIN_PASSWORD})


def enable_osv(token):
    call("POST", "/api/v1/configProperty", token, json_body={
        "groupName": "vuln-source", "propertyName": "google.osv.enabled", "propertyValue": "Maven;npm;PyPI"})
    log("turned on Google OSV data for Maven, npm and PyPI")


def make_api_key(token) -> str:
    if os.path.exists(KEY_FILE) and open(KEY_FILE).read().strip():
        log("API key already saved")
        return open(KEY_FILE).read().strip()
    team = next(t for t in call("GET", "/api/v1/team", token) if t["name"] == "Automation")
    for perm in ("VIEW_PORTFOLIO", "VIEW_VULNERABILITY", "VULNERABILITY_ANALYSIS"):
        try:
            call("POST", f"/api/v1/permission/{perm}/team/{team['uuid']}", token)
        except urllib.error.HTTPError as e:
            if e.code != 304:  # 304 = already granted
                raise
    key = call("PUT", f"/api/v1/team/{team['uuid']}/key", token)["key"]
    os.makedirs(os.path.dirname(KEY_FILE), exist_ok=True)
    with open(KEY_FILE, "w") as f:
        f.write(key)
    log("created an API key for eulaw")
    return key


def upload_bom(token):
    boundary = uuid.uuid4().hex
    parts = []
    for name, value in (("autoCreate", "true"), ("projectName", PROJECT), ("projectVersion", VERSION)):
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode())
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="bom"; filename="bom.json"\r\n'
                 f'Content-Type: application/json\r\n\r\n'.encode() + open(BOM_FILE, "rb").read() + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    call("POST", "/api/v1/bom", token, raw=b"".join(parts), ctype=f"multipart/form-data; boundary={boundary}")
    log(f"uploaded the sample app '{PROJECT}'")


def wait_for_findings(token, timeout=900):
    log("waiting for vulnerability data to download and the sample app to be scanned...")
    end = time.time() + timeout
    q = urllib.parse.urlencode({"name": PROJECT, "version": VERSION})
    last_reanalyze = 0.0
    while time.time() < end:
        try:
            p = call("GET", f"/api/v1/project/lookup?{q}", token)
            n = len(call("GET", f"/api/v1/finding/project/{p['uuid']}", token) or [])
            if n:
                log(f"sample app scanned: {n} vulnerabilities found")
                return
            if time.time() - last_reanalyze > 60:  # re-scan once the OSV data has arrived
                call("POST", f"/api/v1/finding/project/{p['uuid']}/analyze", token)
                last_reanalyze = time.time()
        except urllib.error.HTTPError:
            pass
        time.sleep(10)
    sys.exit("the sample app was not scanned in time")


if __name__ == "__main__":
    wait_for_api()
    tok = login()
    enable_osv(tok)
    make_api_key(tok)
    upload_bom(tok)
    wait_for_findings(tok)
    log(f"done. Open http://localhost:8080 and log in as admin / {ADMIN_PASSWORD}")
