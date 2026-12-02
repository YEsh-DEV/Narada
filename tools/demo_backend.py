#!/usr/bin/env python3
"""Reproducible multi-process backend E2E demo against real PostgreSQL, core-api, intelligence, and A2A specialist."""

from __future__ import annotations

import http.cookiejar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
PG_BIN = Path(os.environ.get("PG_BIN", "/home/yesh/.local/share/mise/installs/postgres/16.6/bin"))
VENV_PY = ROOT / "apps/intelligence/.venv/bin/python"
CORE_JAR = ROOT / "apps/core-api/target/core-api-0.1.0-SNAPSHOT.jar"
BCRYPT_JAR = ROOT / ".m2/repository/org/springframework/security/spring-security-crypto/7.2.0/spring-security-crypto-7.2.0.jar"
CAPSULE_VALIDATOR = ROOT / "tools/capsule_validate.py"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def hash_bcrypt_12(password: str) -> str:
    snippet = (
        'import org.springframework.security.crypto.bcrypt.BCrypt;\n'
        f'System.out.println(BCrypt.hashpw("{password}", BCrypt.gensalt(12)));\n'
        '/exit\n'
    )
    proc = subprocess.run(
        ["jshell", "--class-path", str(BCRYPT_JAR), "-"],
        input=snippet,
        text=True,
        capture_output=True,
        check=True,
    )
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line.startswith("$2a$12$") or line.startswith("$2b$12$") or line.startswith("$2y$12$"):
            return line
    raise RuntimeError(f"Failed to generate BCrypt hash: {proc.stdout}\n{proc.stderr}")


def wait_http(url: str, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    last_err = ""
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                if 200 <= resp.status < 300:
                    return
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.3)
    raise TimeoutError(f"Timed out waiting for {url}: {last_err}")


class ApiSession:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.csrf_token = ""
        self.csrf_header = "X-CSRF-TOKEN"

    def request(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        bearer: str | None = None,
        expected: tuple[int, ...] = (200,),
    ) -> tuple[int, bytes]:
        headers: dict[str, str] = {}
        data: bytes | None = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if bearer is not None:
            headers["Authorization"] = f"Bearer {bearer}"
        elif method in {"POST", "PUT", "PATCH", "DELETE"} and self.csrf_token:
            headers[self.csrf_header] = self.csrf_token

        req = urllib.request.Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=10.0) as resp:
                raw = resp.read()
                status = resp.status
        except urllib.error.HTTPError as err:
            raw = err.read()
            status = err.code
        if status not in expected:
            raise AssertionError(f"{method} {path} -> HTTP {status}, expected {expected}: {raw.decode('utf-8', 'replace')}")
        return status, raw

    def json(self, method: str, path: str, body: dict | None = None, bearer: str | None = None, expected: tuple[int, ...] = (200,)) -> dict:
        _, raw = self.request(method, path, body=body, bearer=bearer, expected=expected)
        return json.loads(raw.decode("utf-8")) if raw else {}

    def fetch_csrf(self) -> None:
        data = self.json("GET", "/api/v1/csrf")
        self.csrf_token = data["token"]
        self.csrf_header = data.get("headerName", "X-CSRF-TOKEN")

    def login(self, username: str, password: str) -> None:
        self.fetch_csrf()
        self.json("POST", "/api/v1/login", {"username": username, "password": password})
        self.fetch_csrf()


def run_demo() -> None:
    if not PG_BIN.joinpath("initdb").exists():
        raise FileNotFoundError(f"PostgreSQL binaries missing at {PG_BIN}")
    if not VENV_PY.exists():
        raise FileNotFoundError(f"Python venv missing at {VENV_PY}")
    if not CORE_JAR.exists():
        print("[demo] Building core-api jar...")
        subprocess.run(
            ["mvn", "-f", str(ROOT / "apps/core-api/pom.xml"), f"-Dmaven.repo.local={ROOT / '.m2/repository'}", "-o", "package", "-DskipTests", "-q"],
            check=True,
        )

    tmpdir = Path(tempfile.mkdtemp(prefix="agentlens-demo-"))
    pgdata = tmpdir / "pgdata"
    pgrun = tmpdir / "pgrun"
    git_roots = tmpdir / "git-repos"
    repo_dir = git_roots / "paycore"
    pgdata.mkdir()
    pgrun.mkdir()
    repo_dir.mkdir(parents=True)

    pg_port = free_port()
    stub_port = free_port()
    spec_port = free_port()
    intel_port = free_port()
    core_port = free_port()

    internal_secret = secrets.token_hex(24)
    admin_user = "demo_admin"
    admin_pass = secrets.token_hex(16)
    admin_hash = hash_bcrypt_12(admin_pass)

    # Seed pinned Git repository
    (repo_dir / "config.yaml").write_text("service: paycore\ndb_host: wrong-db-host\npool_max: 8\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.email", "demo@agentlens.local"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.name", "AgentLens Demo"], cwd=repo_dir, check=True)
    subprocess.run(["git", "add", "config.yaml"], cwd=repo_dir, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "PayCore DB config"], cwd=repo_dir, check=True)
    commit_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo_dir, text=True).strip()

    # Synthetic PayCore health stub
    paycore_state = {"healthy": False}

    class PayCoreHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            ok = paycore_state["healthy"]
            payload = (b'{"status":"ok"}' if ok else b'{"error":"Connection refused to wrong-db-host"}')
            self.send_response(200 if ok else 500)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: object) -> None:
            pass

    stub_server = ThreadingHTTPServer(("127.0.0.1", stub_port), PayCoreHandler)
    stub_thread = threading.Thread(target=stub_server.serve_forever, daemon=True)
    stub_thread.start()

    procs: list[subprocess.Popen[bytes]] = []
    pg_started = False
    try:
        print(f"[demo] Starting isolated PostgreSQL 16.6 on 127.0.0.1:{pg_port}...")
        subprocess.run([str(PG_BIN / "initdb"), "-D", str(pgdata), "-U", "agentlens", "-A", "trust", "--encoding=UTF8", "--locale=C"], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(
            [str(PG_BIN / "pg_ctl"), "-D", str(pgdata), "-l", str(tmpdir / "pg.log"), "-o", f"-k {pgrun} -h 127.0.0.1 -p {pg_port}", "start"],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        pg_started = True
        subprocess.run([str(PG_BIN / "createdb"), "-h", "127.0.0.1", "-p", str(pg_port), "-U", "agentlens", "agentlens"], check=True)
        subprocess.run(
            [str(PG_BIN / "psql"), "-h", "127.0.0.1", "-p", str(pg_port), "-U", "agentlens", "-d", "agentlens", "-c", "ALTER USER agentlens WITH PASSWORD 'agentlens';"],
            check=True,
            stdout=subprocess.DEVNULL,
        )

        gateway_url = f"http://127.0.0.1:{core_port}/internal/v1/evidence/query"
        specialist_gateway_url = f"http://127.0.0.1:{core_port}/internal/v1/specialist-evidence/query"

        print(f"[demo] Starting A2A specialist on 127.0.0.1:{spec_port}...")
        spec_env = os.environ.copy()
        spec_env.pop("AGENTLENS_INTERNAL_BEARER_SECRET", None)
        spec_env.update({
            "PYTHONPATH": str(ROOT / "apps/specialist/src"),
            "AGENTLENS_SPECIALIST_GATEWAY_URL": specialist_gateway_url,
            "AGENTLENS_SPECIALIST_PUBLIC_URL": f"http://127.0.0.1:{spec_port}",
        })
        procs.append(subprocess.Popen(
            [str(VENV_PY), "-m", "uvicorn", "agentlens_specialist.app:app", "--host", "127.0.0.1", "--port", str(spec_port), "--log-level", "warning"],
            env=spec_env,
        ))
        wait_http(f"http://127.0.0.1:{spec_port}/healthz")

        print(f"[demo] Starting Python coordinator on 127.0.0.1:{intel_port}...")
        intel_env = os.environ.copy()
        intel_env.update({
            "PYTHONPATH": str(ROOT / "apps/intelligence/src"),
            "AGENTLENS_INTERNAL_BEARER_SECRET": internal_secret,
            "AGENTLENS_EVIDENCE_GATEWAY_URL": gateway_url,
            "AGENTLENS_SPECIALIST_URL": f"http://127.0.0.1:{spec_port}",
        })
        procs.append(subprocess.Popen(
            [str(VENV_PY), "-m", "uvicorn", "agentlens_intelligence.app:app", "--host", "127.0.0.1", "--port", str(intel_port), "--log-level", "warning"],
            env=intel_env,
        ))
        wait_http(f"http://127.0.0.1:{intel_port}/healthz")

        print(f"[demo] Starting Java core-api on 127.0.0.1:{core_port}...")
        core_env = os.environ.copy()
        core_env.update({
            "DATABASE_URL": f"jdbc:postgresql://127.0.0.1:{pg_port}/agentlens",
            "DATABASE_USER": "agentlens",
            "DATABASE_PASSWORD": "agentlens",
            "BIND_ADDRESS": "127.0.0.1",
            "PORT": str(core_port),
            "COOKIE_SECURE": "false",
            "AGENTLENS_RABBIT_ENABLED": "false",
            "AGENTLENS_INTERNAL_BEARER_SECRET": internal_secret,
            "AGENTLENS_INTERNAL_INTELLIGENCE_URL": f"http://127.0.0.1:{intel_port}/internal/v1/coordinator/investigations",
            "AGENTLENS_GIT_ALLOWED_ROOTS": str(git_roots),
            "AGENTLENS_CONNECTORS_ALLOWED_PRIVATE_TARGETS": f"http://127.0.0.1:{stub_port}",
            "AGENTLENS_BOOTSTRAP_USERNAME": admin_user,
            "AGENTLENS_BOOTSTRAP_PASSWORD_HASH": admin_hash,
        })
        core_log = open(tmpdir / "core-api.log", "wb")
        procs.append(subprocess.Popen(["java", "-jar", str(CORE_JAR)], env=core_env, stdout=core_log, stderr=subprocess.STDOUT))
        wait_http(f"http://127.0.0.1:{core_port}/healthz", timeout=45.0)

        api = ApiSession(f"http://127.0.0.1:{core_port}")
        api.login(admin_user, admin_pass)
        proj = api.json("POST", "/api/v1/projects", {"name": "PayCore Demo"}, expected=(201,))
        project_id = proj["id"]
        api.json("PUT", f"/api/v1/projects/{project_id}/model-policy", {
            "provider": "none",
            "model": "",
            "endpoint": "",
            "hostedEgressApproved": False,
            "permittedClasses": ["metadata", "logs", "source"],
        })

        # --- Scenario A: Conventional PayCore DB Misconfiguration + A2A Revision Read ---
        print("[demo] Scenario A: PayCore health outage -> MCP + A2A -> Assertion -> Capsule...")
        svc_pay = api.json("POST", f"/api/v1/projects/{project_id}/services", {"name": "paycore-api", "environment": "staging"}, expected=(201,))
        svc_pay_id = svc_pay["id"]

        health_conn = api.json("POST", f"/api/v1/projects/{project_id}/connections", {
            "serviceId": svc_pay_id,
            "environment": "staging",
            "kind": "HEALTH_HTTP",
            "name": "paycore-health",
            "targetUrl": f"http://127.0.0.1:{stub_port}/health",
            "allowPrivateNetwork": True,
        }, expected=(201,))
        api.json("POST", f"/api/v1/projects/{project_id}/connections", {
            "serviceId": svc_pay_id,
            "environment": "staging",
            "kind": "GIT",
            "name": "paycore-git",
            "targetUrl": str(repo_dir),
            "allowPrivateNetwork": True,
        }, expected=(201,))
        api.json("POST", f"/api/v1/projects/{project_id}/deployments", {
            "serviceId": svc_pay_id,
            "environment": "staging",
            "deliveryId": "gh-run-101",
            "repoId": "paycore",
            "commitSha": commit_sha,
            "provenance": "github-actions",
        }, expected=(201,))
        api.json("POST", f"/api/v1/projects/{project_id}/rules", {
            "serviceId": svc_pay_id,
            "environment": "staging",
            "kind": "HEALTH_CONSECUTIVE",
            "config": {"consecutiveFailures": 2},
            "cooldownSeconds": 60,
        }, expected=(201,))

        api.json("POST", f"/api/v1/projects/{project_id}/connections/{health_conn['id']}/check")
        api.json("POST", f"/api/v1/projects/{project_id}/connections/{health_conn['id']}/check")
        incidents = api.json("GET", f"/api/v1/projects/{project_id}/incidents")["items"]
        assert len(incidents) == 1, f"Expected 1 incident, got {len(incidents)}"
        inc_a = incidents[0]["id"]

        job_a = api.json("POST", f"/api/v1/projects/{project_id}/incidents/{inc_a}/investigations", {}, expected=(202,))["jobId"]
        job_a_view = _poll_job_terminal(api, project_id, job_a)
        assert job_a_view["state"] == "SUCCEEDED", f"Unexpected PayCore job state: {job_a_view}"
        assert job_a_view["referenceVerified"] is True
        assert job_a_view["result"]["specialist_task_id"], "Expected real A2A specialist task ID"

        _, sse_raw = api.request("GET", f"/api/v1/projects/{project_id}/jobs/{job_a}/events?waitMs=0")
        sse_text = sse_raw.decode("utf-8")
        assert "event:RUN_QUEUED" in sse_text and "event:SNAPSHOT" in sse_text
        for line in sse_text.splitlines():
            if line.startswith("data:"):
                parsed_ev = json.loads(line[5:].strip())
                assert "type" in parsed_ev, f"Expected SDK-valid AG-UI payload with type: {parsed_ev}"

        ev_list = api.json("GET", f"/api/v1/projects/{project_id}/jobs/{job_a}/evidence")
        assert any("git:paycore@" in str(ev) for ev in ev_list), "Missing pinned Git evidence snapshot"

        spec_a = api.json("POST", f"/api/v1/projects/{project_id}/tests", {
            "incidentId": inc_a,
            "title": "PayCore health status check",
            "assertions": [{"type": "HTTP_STATUS", "params": {"expected": 200}}],
        }, expected=(201,))["id"]
        api.json("POST", f"/api/v1/projects/{project_id}/tests/{spec_a}/approve", {})
        run_fail = api.json("POST", f"/api/v1/projects/{project_id}/tests/{spec_a}/runs", {"fixtureName": "paycore-broken", "fixture": {"httpStatus": 500}}, expected=(201,))
        assert run_fail["report"]["overall"] == "FAIL"
        paycore_state["healthy"] = True
        run_pass = api.json("POST", f"/api/v1/projects/{project_id}/tests/{spec_a}/runs", {"fixtureName": "paycore-fixed", "fixture": {"httpStatus": 200}}, expected=(201,))
        assert run_pass["report"]["overall"] == "PASS"

        capsule = api.json("POST", f"/api/v1/projects/{project_id}/incidents/{inc_a}/capsules", {}, expected=(201,))
        cap_file = tmpdir / "paycore-capsule.json"
        cap_file.write_text(json.dumps(capsule["document"]), encoding="utf-8")
        cap_check = subprocess.run([sys.executable, str(CAPSULE_VALIDATOR), str(cap_file)], text=True, capture_output=True, check=True)
        print(f"[demo] Scenario A PASS | job={job_a} specialist={job_a_view['result']['specialist_task_id']} capsule={cap_check.stdout.strip()}")

        # --- Scenario B: Synthetic Support-Agent Retry Loop ---
        print("[demo] Scenario B: Synthetic support-agent retry loop -> Coordinator -> Assertion...")
        svc_agent = api.json("POST", f"/api/v1/projects/{project_id}/services", {"name": "support-agent", "environment": "staging"}, expected=(201,))["id"]
        api.json("POST", f"/api/v1/projects/{project_id}/rules", {
            "serviceId": svc_agent,
            "environment": "staging",
            "kind": "AGENT_RETRY_LOOP",
            "config": {"maxToolCalls": 3, "maxFailedCalls": 2},
            "cooldownSeconds": 60,
        }, expected=(201,))
        ingest_key = api.json("POST", f"/api/v1/projects/{project_id}/api-keys", {"name": "agent-ingest", "scope": "INGEST"}, expected=(201,))["plaintextKey"]

        api.json("POST", "/api/v1/agent-runs", {
            "serviceId": svc_agent,
            "environment": "staging",
            "runId": "agent-run-retry-01",
            "status": "FAILED",
            "complete": True,
            "totalToolCalls": 5,
            "failedToolCalls": 4,
            "durationMs": 2300,
            "events": [{"tool": "refund", "status": "TIMEOUT"} for _ in range(4)],
        }, bearer=ingest_key, expected=(202,))

        incidents_after = api.json("GET", f"/api/v1/projects/{project_id}/incidents")["items"]
        inc_b = next(i["id"] for i in incidents_after if i["serviceId"] == svc_agent)
        job_b = api.json("POST", f"/api/v1/projects/{project_id}/incidents/{inc_b}/investigations", {}, expected=(202,))["jobId"]
        job_b_view = _poll_job_terminal(api, project_id, job_b)
        assert job_b_view["state"] == "SUCCEEDED" and job_b_view["referenceVerified"] is True

        spec_b = api.json("POST", f"/api/v1/projects/{project_id}/tests", {
            "incidentId": inc_b,
            "title": "Support agent bounded refund retries",
            "assertions": [{"type": "MAX_TOOL_CALLS", "params": {"tool": "refund", "limit": 2}}],
        }, expected=(201,))["id"]
        api.json("POST", f"/api/v1/projects/{project_id}/tests/{spec_b}/approve", {})
        b_fail = api.json("POST", f"/api/v1/projects/{project_id}/tests/{spec_b}/runs", {
            "fixtureName": "retry-loop-broken",
            "fixture": {"complete": True, "toolEvents": [{"tool": "refund"} for _ in range(4)]},
        }, expected=(201,))
        assert b_fail["report"]["overall"] == "FAIL"
        b_pass = api.json("POST", f"/api/v1/projects/{project_id}/tests/{spec_b}/runs", {
            "fixtureName": "retry-loop-fixed",
            "fixture": {"complete": True, "toolEvents": [{"tool": "refund"}]},
        }, expected=(201,))
        assert b_pass["report"]["overall"] == "PASS"

        doctor = api.json("GET", "/api/v1/doctor")
        checks = doctor["checks"]
        assert doctor["healthy"] is True and checks["postgres"]["ok"] is True and checks["intelligence"]["ok"] is True, f"Doctor failed: {doctor}"
        print(f"[demo] Scenario B PASS | job={job_b} outcome={job_b_view['result']['report']['outcome']} doctor_pg_migrations={checks['postgres']['appliedMigrations']} doctor_intel={checks['intelligence']['ok']}")
        print("[demo] ALL BACKEND E2E SCENARIOS PASSED")
    finally:
        stub_server.shutdown()
        stub_server.server_close()
        for proc in reversed(procs):
            proc.terminate()
        for proc in procs:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if pg_started:
            subprocess.run([str(PG_BIN / "pg_ctl"), "-D", str(pgdata), "stop", "-m", "immediate"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(tmpdir, ignore_errors=True)


def _poll_job_terminal(api: ApiSession, project_id: str, job_id: str, timeout: float = 25.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        view = api.json("GET", f"/api/v1/projects/{project_id}/jobs/{job_id}")
        if view["state"] in {"SUCCEEDED", "INCONCLUSIVE", "FAILED", "CANCELLED"}:
            return view
        time.sleep(0.3)
    raise TimeoutError(f"Job {job_id} did not reach terminal state within {timeout}s")


if __name__ == "__main__":
    run_demo()
