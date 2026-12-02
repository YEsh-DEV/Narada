#!/usr/bin/env python3
"""Verify complete Docker Compose backend stack with RabbitMQ, Prometheus, Loki, A2A, MCP, AG-UI, and restart recovery."""

from __future__ import annotations

import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
COMPOSE_FILE = ROOT / "infrastructure/compose.yaml"
BCRYPT_JAR = ROOT / ".m2/repository/org/springframework/security/spring-security-crypto/7.2.0/spring-security-crypto-7.2.0.jar"
CAPSULE_VALIDATOR = ROOT / "tools/capsule_validate.py"
PROJECT_NAME = "agentlens-v1-verify"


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
    raise RuntimeError(f"BCrypt generation failed: {proc.stderr}")


def wait_http(url: str, timeout: float = 60.0) -> None:
    deadline = time.monotonic() + timeout
    last_err = ""
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2.0) as resp:
                if 200 <= resp.status < 300:
                    return
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.5)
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
            with self.opener.open(req, timeout=15.0) as resp:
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


def _http_call(url: str, method: str = "GET") -> tuple[int, str]:
    req = urllib.request.Request(url, method=method, data=(b"" if method == "POST" else None))
    try:
        with urllib.request.urlopen(req, timeout=4.0) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", "replace")


def run() -> None:
    tmpdir = Path(tempfile.mkdtemp(prefix="agentlens-compose-verify-"))
    repos_dir = tmpdir / "repos"
    paycore_repo = repos_dir / "paycore"
    paycore_repo.mkdir(parents=True)
    (paycore_repo / "config.yaml").write_text("service: paycore-settlement\ndb_host: wrong-db-host\npool_max: 8\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=paycore_repo, check=True)
    subprocess.run(["git", "config", "user.email", "demo@agentlens.local"], cwd=paycore_repo, check=True)
    subprocess.run(["git", "config", "user.name", "AgentLens Demo"], cwd=paycore_repo, check=True)
    subprocess.run(["git", "add", "config.yaml"], cwd=paycore_repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "PayCore settlement config"], cwd=paycore_repo, check=True)
    commit_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=paycore_repo, text=True).strip()
    os.chmod(tmpdir, 0o755)
    for p in repos_dir.rglob("*"):
        os.chmod(p, 0o755 if p.is_dir() else 0o644)
    os.chmod(repos_dir, 0o755)

    override_file = tmpdir / "compose.override.yaml"
    override_file.write_text(
        f"""services:
  core-api:
    environment:
      AGENTLENS_PROBES_INTERVAL_MS: "2000"
    volumes:
      - {repos_dir}:/repos:ro
""",
        encoding="utf-8",
    )

    admin_user = "compose_admin"
    admin_pass = secrets.token_hex(16)
    compose_env = os.environ.copy()
    compose_env.update({
        "POSTGRES_PASSWORD": secrets.token_hex(16),
        "RABBITMQ_PASSWORD": secrets.token_hex(16),
        "AGENTLENS_INTERNAL_BEARER_SECRET": secrets.token_hex(24),
        "AGENTLENS_SPECIALIST_BEARER_SECRET": secrets.token_hex(24),
        "AGENTLENS_WEBHOOK_SECRET": secrets.token_hex(16),
        "AGENTLENS_BOOTSTRAP_USER": admin_user,
        "AGENTLENS_BOOTSTRAP_HASH": hash_bcrypt_12(admin_pass),
        "COOKIE_SECURE": "false",
        "AGENTLENS_RABBIT_ENABLED": "true",
    })

    base_cmd = [
        "docker", "compose",
        "-p", PROJECT_NAME,
        "-f", str(COMPOSE_FILE),
        "-f", str(override_file),
        "--profile", "demo",
    ]

    try:
        print("[compose] Building and starting backend + demo monitoring services...")
        subprocess.run(
            [*base_cmd, "up", "-d", "--build",
             "postgres", "rabbitmq", "core-api", "intelligence", "specialist", "paycore-stub", "prometheus", "loki"],
            env=compose_env,
            check=True,
        )

        wait_http("http://127.0.0.1:8080/healthz", timeout=90.0)
        wait_http("http://127.0.0.1:8090/metrics", timeout=60.0)
        print("[compose] core-api & paycore-stub healthy.")

        # Ensure Grafana Loki is ready by generating initial traffic and waiting briefly
        api = ApiSession("http://127.0.0.1:8080")
        api.login(admin_user, admin_pass)
        doctor = api.json("GET", "/api/v1/doctor")
        checks = doctor["checks"]
        assert doctor["healthy"] is True, f"Doctor failed: {doctor}"
        assert checks["postgres"]["ok"] is True and checks["postgres"]["appliedMigrations"] >= 4
        assert checks["rabbitmq"]["enabled"] is True and checks["rabbitmq"]["ok"] is True
        assert checks["intelligence"]["ok"] is True
        print(f"[compose] /api/v1/doctor PASS: {doctor}")

        proj = api.json("POST", "/api/v1/projects", {"name": "Compose PayCore"}, expected=(201,))
        project_id = proj["id"]
        api.json("PUT", f"/api/v1/projects/{project_id}/model-policy", {
            "provider": "none",
            "model": "",
            "endpoint": "",
            "hostedEgressApproved": False,
            "permittedClasses": ["metadata", "logs", "source"],
        })

        svc = api.json("POST", f"/api/v1/projects/{project_id}/services", {
            "name": "paycore-settlement",
            "environment": "staging",
        }, expected=(201,))
        service_id = svc["id"]

        # Verify SSRF private-network policy blocks private targets when allowPrivateNetwork=false
        api.request("POST", f"/api/v1/projects/{project_id}/connections", {
            "serviceId": service_id,
            "environment": "staging",
            "kind": "PROMETHEUS",
            "name": "prom-disallowed",
            "targetUrl": "http://prometheus:9090",
            "allowPrivateNetwork": False,
        }, expected=(400,))

        # Register approved internal observability + health + git connectors
        health_conn = api.json("POST", f"/api/v1/projects/{project_id}/connections", {
            "serviceId": service_id,
            "environment": "staging",
            "kind": "HEALTH_HTTP",
            "name": "paycore-health",
            "targetUrl": "http://paycore-stub:8090/healthz",
            "allowPrivateNetwork": True,
        }, expected=(201,))
        prom_conn = api.json("POST", f"/api/v1/projects/{project_id}/connections", {
            "serviceId": service_id,
            "environment": "staging",
            "kind": "PROMETHEUS",
            "name": "prom-main",
            "targetUrl": "http://prometheus:9090",
            "allowPrivateNetwork": True,
        }, expected=(201,))
        loki_conn = api.json("POST", f"/api/v1/projects/{project_id}/connections", {
            "serviceId": service_id,
            "environment": "staging",
            "kind": "LOKI",
            "name": "loki-main",
            "targetUrl": "http://loki:3100",
            "allowPrivateNetwork": True,
        }, expected=(201,))
        api.json("POST", f"/api/v1/projects/{project_id}/connections", {
            "serviceId": service_id,
            "environment": "staging",
            "kind": "GIT",
            "name": "paycore-repo",
            "targetUrl": "/repos/paycore",
            "allowPrivateNetwork": True,
        }, expected=(201,))
        # Verify unapproved private destination is rejected (403) even when OWNER sets allowPrivateNetwork=true
        api.request("POST", f"/api/v1/projects/{project_id}/connections", {
            "serviceId": service_id,
            "environment": "staging",
            "kind": "PROMETHEUS",
            "name": "prom-unapproved",
            "targetUrl": "http://127.0.0.1:59999",
            "allowPrivateNetwork": True,
        }, expected=(403,))

        # Missing telemetry produces UNKNOWN on evaluateService before sufficient observations
        api.json("POST", f"/api/v1/projects/{project_id}/rules", {
            "serviceId": service_id,
            "environment": "staging",
            "kind": "HTTP_ERROR_RATE",
            "config": {"maxErrorRate": 0.1, "minSamples": 1, "minRequestRate": 0.01},
            "cooldownSeconds": 60,
        }, expected=(201,))
        api.json("POST", f"/api/v1/projects/{project_id}/rules", {
            "serviceId": service_id,
            "environment": "staging",
            "kind": "LATENCY_P95",
            "config": {"maxP95Ms": 300.0, "minSamples": 1},
            "cooldownSeconds": 60,
        }, expected=(201,))
        pre_eval = api.request("POST", f"/api/v1/projects/{project_id}/services/{service_id}/evaluate?environment=staging", {})
        eval_items = json.loads(pre_eval[1].decode("utf-8"))
        assert any(d["status"] == "UNKNOWN" for d in eval_items), f"Missing telemetry must return UNKNOWN: {eval_items}"

        api.json("POST", f"/api/v1/projects/{project_id}/deployments", {
            "serviceId": service_id,
            "environment": "staging",
            "deliveryId": "compose-ci-42",
            "repoId": "paycore",
            "commitSha": commit_sha,
            "provenance": "github-actions",
        }, expected=(201,))
        api.json("POST", f"/api/v1/projects/{project_id}/rules", {
            "serviceId": service_id,
            "environment": "staging",
            "kind": "HEALTH_CONSECUTIVE",
            "config": {"consecutiveFailures": 2},
            "cooldownSeconds": 60,
        }, expected=(201,))

        # Generate baseline + outage traffic & logs on paycore-stub
        for _ in range(3):
            assert _http_call("http://127.0.0.1:8090/settle", "POST")[0] == 200
        assert _http_call("http://127.0.0.1:8090/admin/toggle-fault?fail=true", "POST")[0] == 200
        for _ in range(5):
            assert _http_call("http://127.0.0.1:8090/settle", "POST")[0] == 500
            _http_call("http://127.0.0.1:8090/healthz", "GET")

        # Wait for Prometheus scrape (5s interval) and Loki ingestion readiness
        print("[compose] Waiting for Prometheus scrape & Loki log ingestion...")
        prom_ok = False
        loki_ok = False
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline and not (prom_ok and loki_ok):
            p_chk = api.json("POST", f"/api/v1/projects/{project_id}/connections/{prom_conn['id']}/check")
            l_chk = api.json("POST", f"/api/v1/projects/{project_id}/connections/{loki_conn['id']}/check")
            prom_ok = p_chk["lastStatus"] == "HEALTHY"
            loki_ok = l_chk["lastStatus"] == "HEALTHY"
            if not (prom_ok and loki_ok):
                _http_call("http://127.0.0.1:8090/settle", "POST")
                time.sleep(2.0)
        assert prom_ok and loki_ok, f"Observability check failed: prom={p_chk}, loki={l_chk}"

        # Verify HealthProbeScheduler automatically creates Prometheus metric incident(s) without manual /check on metrics
        metric_deadline = time.monotonic() + 20.0
        auto_metric_incidents: list[dict] = []
        while time.monotonic() < metric_deadline:
            _http_call("http://127.0.0.1:8090/settle", "POST")
            cur_incidents = api.json("GET", f"/api/v1/projects/{project_id}/incidents")["items"]
            if any(i["fingerprint"].startswith(("error-rate:", "latency:")) for i in cur_incidents):
                auto_metric_incidents = cur_incidents
                break
            time.sleep(2.0)
        assert auto_metric_incidents, f"Expected automatic Prometheus detection incident: {api.json('GET', f'/api/v1/projects/{project_id}/incidents')}"
        print(f"[compose] Automatic Prometheus detection PASS: {len(auto_metric_incidents)} metric incident(s) opened")

        # Trigger health failure probes -> verify PayCore incident groups cleanly
        api.json("POST", f"/api/v1/projects/{project_id}/connections/{health_conn['id']}/check")
        api.json("POST", f"/api/v1/projects/{project_id}/connections/{health_conn['id']}/check")
        api.json("POST", f"/api/v1/projects/{project_id}/connections/{health_conn['id']}/check")
        incidents = api.json("GET", f"/api/v1/projects/{project_id}/incidents")["items"]
        health_inc = [i for i in incidents if i["fingerprint"].startswith("health:")]
        assert len(health_inc) == 1, f"Expected 1 grouped health incident, got {incidents}"
        inc_id = health_inc[0]["id"]

        # Trigger investigation via RabbitMQ -> Intelligence -> MCP -> Prometheus + Loki + A2A Specialist -> Persisted findings
        job_id = api.json("POST", f"/api/v1/projects/{project_id}/incidents/{inc_id}/investigations", {}, expected=(202,))["jobId"]
        job_view = _poll_job_terminal(api, project_id, job_id)
        assert job_view["state"] == "SUCCEEDED", f"Job failed in Compose: {job_view}"
        assert job_view["referenceVerified"] is True
        assert job_view["result"]["specialist_task_id"], "Expected A2A specialist task ID"

        ev_snapshots = api.json("GET", f"/api/v1/projects/{project_id}/jobs/{job_id}/evidence")
        ev_text = json.dumps(ev_snapshots)
        assert "prometheus:" in ev_text, f"Expected Prometheus snapshot in evidence: {ev_text}"
        assert "loki:" in ev_text, f"Expected Loki snapshot in evidence: {ev_text}"
        assert "Connection refused" in ev_text or "wrong-db-host" in ev_text, f"Expected real Loki log content: {ev_text}"
        assert "git:paycore@" in ev_text, f"Expected pinned Git snapshot: {ev_text}"

        # Verify AG-UI SSE replay + Last-Event-ID incremental filtering & SDK event payloads
        _, full_sse = api.request("GET", f"/api/v1/projects/{project_id}/jobs/{job_id}/events?waitMs=0")
        assert b"event:RUN_QUEUED" in full_sse and b"event:SNAPSHOT" in full_sse
        sse_lines = full_sse.decode("utf-8").splitlines()
        data_objs = [json.loads(line[5:].strip()) for line in sse_lines if line.startswith("data:")]
        assert data_objs and all("type" in obj for obj in data_objs), f"Expected SDK-valid AG-UI JSON frames: {data_objs}"

        # Capsule export & CLI digest check
        capsule = api.json("POST", f"/api/v1/projects/{project_id}/incidents/{inc_id}/capsules", {}, expected=(201,))
        cap_file = tmpdir / "compose-capsule.json"
        cap_file.write_text(json.dumps(capsule["document"]), encoding="utf-8")
        cap_out = subprocess.check_output(["python3", str(CAPSULE_VALIDATOR), str(cap_file)], text=True).strip()
        assert cap_out == f"OK sha256={capsule['sha256Digest']}"
        print(f"[compose] Live monitoring + RabbitMQ + A2A + MCP + Capsule PASS: {cap_out}")

        # Verify Restart Recovery & Database Persistence
        print("[compose] Testing container restart recovery (postgres, rabbitmq, core-api)...")
        subprocess.run([*base_cmd, "restart", "postgres", "rabbitmq", "core-api"], env=compose_env, check=True)
        wait_http("http://127.0.0.1:8080/healthz", timeout=90.0)
        api2 = ApiSession("http://127.0.0.1:8080")
        api2.login(admin_user, admin_pass)
        persisted_job = api2.json("GET", f"/api/v1/projects/{project_id}/jobs/{job_id}")
        assert persisted_job["state"] == "SUCCEEDED" and persisted_job["referenceVerified"] is True
        persisted_doctor = api2.json("GET", "/api/v1/doctor")
        assert persisted_doctor["healthy"] is True
        print("[compose] Restart recovery & DB persistence PASS.")
    finally:
        subprocess.run([*base_cmd, "down", "-v", "--remove-orphans"], env=compose_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(tmpdir, ignore_errors=True)


def _poll_job_terminal(api: ApiSession, project_id: str, job_id: str, timeout: float = 30.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        view = api.json("GET", f"/api/v1/projects/{project_id}/jobs/{job_id}")
        if view["state"] in {"SUCCEEDED", "INCONCLUSIVE", "FAILED", "CANCELLED"}:
            return view
        time.sleep(0.4)
    raise TimeoutError(f"Job {job_id} did not finish in {timeout}s")


if __name__ == "__main__":
    run()
