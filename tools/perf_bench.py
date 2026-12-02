#!/usr/bin/env python3
"""Deterministic backend load, concurrency, and worker-crash recovery benchmark (§11)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import http.cookiejar
import json
import math
import os
from pathlib import Path
import platform
import secrets
import shutil
import socket
import statistics
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parent.parent
PG_BIN = Path(os.environ.get("PG_BIN", "/home/yesh/.local/share/mise/installs/postgres/16.6/bin"))
VENV_PY = ROOT / "apps/intelligence/.venv/bin/python"
CORE_JAR = ROOT / "apps/core-api/target/core-api-0.1.0-SNAPSHOT.jar"
BCRYPT_JAR = ROOT / ".m2/repository/org/springframework/security/spring-security-crypto/7.2.0/spring-security-crypto-7.2.0.jar"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 2)


def hash_bcrypt_12(password: str) -> str:
    proc = subprocess.run(
        ["jshell", "--class-path", str(BCRYPT_JAR), "-"],
        input=f'import org.springframework.security.crypto.bcrypt.BCrypt;\nSystem.out.println(BCrypt.hashpw("{password}", BCrypt.gensalt(12)));\n/exit\n',
        text=True,
        capture_output=True,
        check=True,
    )
    for line in proc.stdout.splitlines():
        if line.strip().startswith(("$2a$12$", "$2b$12$", "$2y$12$")):
            return line.strip()
    raise RuntimeError("BCrypt failure")


def wait_http(url: str, timeout: float = 45.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as r:
                if 200 <= r.status < 300:
                    return
        except Exception:
            pass
        time.sleep(0.25)
    raise TimeoutError(f"Timed out waiting for {url}")


def rss_mb(pid: int) -> float:
    try:
        out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
        return round(int(out) / 1024.0, 2)
    except Exception:
        return 0.0


class Client:
    def __init__(self, base: str) -> None:
        self.base = base
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.csrf = ""
        self.hdr = "X-CSRF-TOKEN"

    def call(self, method: str, path: str, body: dict | None = None, headers: dict[str, str] | None = None) -> tuple[int, bytes, float]:
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        if method in {"POST", "PUT", "PATCH", "DELETE"} and self.csrf:
            hdrs[self.hdr] = self.csrf
        req = urllib.request.Request(self.base + path, data=data, headers=hdrs, method=method)
        t0 = time.perf_counter()
        try:
            with self.opener.open(req, timeout=10.0) as resp:
                raw = resp.read()
                code = resp.status
        except urllib.error.HTTPError as err:
            raw = err.read()
            code = err.code
        return code, raw, (time.perf_counter() - t0) * 1000.0

    def login(self, u: str, p: str) -> None:
        _, raw, _ = self.call("GET", "/api/v1/csrf")
        d = json.loads(raw)
        self.csrf, self.hdr = d["token"], d.get("headerName", "X-CSRF-TOKEN")
        code, _, _ = self.call("POST", "/api/v1/login", {"username": u, "password": p})
        assert code == 200
        _, raw2, _ = self.call("GET", "/api/v1/csrf")
        d2 = json.loads(raw2)
        self.csrf, self.hdr = d2["token"], d2.get("headerName", "X-CSRF-TOKEN")


def main() -> None:
    tmpdir = Path(tempfile.mkdtemp(prefix="agentlens-perf-"))
    pgdata = tmpdir / "pgdata"
    pgrun = tmpdir / "pgrun"
    pgdata.mkdir()
    pgrun.mkdir()
    pg_port = free_port()
    intel_port = free_port()
    core_port = free_port()
    secret = secrets.token_hex(24)
    pw = secrets.token_hex(16)
    pw_hash = hash_bcrypt_12(pw)

    procs: list[subprocess.Popen] = []
    pg_started = False
    try:
        subprocess.run([str(PG_BIN / "initdb"), "-D", str(pgdata), "-U", "agentlens", "-A", "trust", "--encoding=UTF8", "--locale=C"], check=True, stdout=subprocess.DEVNULL)
        subprocess.run([str(PG_BIN / "pg_ctl"), "-D", str(pgdata), "-l", str(tmpdir / "pg.log"), "-o", f"-k {pgrun} -h 127.0.0.1 -p {pg_port}", "start"], check=True, stdout=subprocess.DEVNULL)
        pg_started = True
        subprocess.run([str(PG_BIN / "createdb"), "-h", "127.0.0.1", "-p", str(pg_port), "-U", "agentlens", "agentlens"], check=True)
        subprocess.run([str(PG_BIN / "psql"), "-h", "127.0.0.1", "-p", str(pg_port), "-U", "agentlens", "-d", "agentlens", "-c", "ALTER USER agentlens WITH PASSWORD 'agentlens';"], check=True, stdout=subprocess.DEVNULL)

        intel_env = os.environ.copy()
        intel_env.update({
            "PYTHONPATH": str(ROOT / "apps/intelligence/src"),
            "AGENTLENS_INTERNAL_BEARER_SECRET": secret,
            "AGENTLENS_EVIDENCE_GATEWAY_URL": f"http://127.0.0.1:{core_port}/internal/v1/evidence/query",
        })
        intel_proc = subprocess.Popen(
            [str(VENV_PY), "-m", "uvicorn", "agentlens_intelligence.app:app", "--host", "127.0.0.1", "--port", str(intel_port), "--log-level", "warning"],
            env=intel_env,
        )
        procs.append(intel_proc)
        wait_http(f"http://127.0.0.1:{intel_port}/healthz")

        core_env = os.environ.copy()
        core_env.update({
            "DATABASE_URL": f"jdbc:postgresql://127.0.0.1:{pg_port}/agentlens",
            "DATABASE_USER": "agentlens",
            "DATABASE_PASSWORD": "agentlens",
            "BIND_ADDRESS": "127.0.0.1",
            "PORT": str(core_port),
            "COOKIE_SECURE": "false",
            "AGENTLENS_RABBIT_ENABLED": "false",
            "AGENTLENS_INTERNAL_BEARER_SECRET": secret,
            "AGENTLENS_INTERNAL_INTELLIGENCE_URL": f"http://127.0.0.1:{intel_port}/internal/v1/investigations",
            "AGENTLENS_BOOTSTRAP_USERNAME": "perf_admin",
            "AGENTLENS_BOOTSTRAP_PASSWORD_HASH": pw_hash,
        })
        core_proc = subprocess.Popen(["java", "-jar", str(CORE_JAR)], env=core_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(core_proc)
        wait_http(f"http://127.0.0.1:{core_port}/healthz")

        c = Client(f"http://127.0.0.1:{core_port}")
        c.login("perf_admin", pw)
        _, p_raw, _ = c.call("POST", "/api/v1/projects", {"name": "PerfProj"})
        pid = json.loads(p_raw)["id"]
        _, s_raw, _ = c.call("POST", f"/api/v1/projects/{pid}/services", {"name": "perf-svc", "environment": "staging"})
        sid = json.loads(s_raw)["id"]
        _, i_raw, _ = c.call("POST", f"/api/v1/projects/{pid}/incidents", {
            "serviceId": sid, "environment": "staging", "title": "Perf incident",
            "severity": "WARNING", "fingerprint": "perf-fp", "eventId": str(uuid.uuid4()),
        })
        inc_id = json.loads(i_raw)["id"]

        # 1. Measure API read latency across 100 concurrent requests
        api_latencies: list[float] = []
        api_errors = 0

        def hit_read(_idx: int) -> float:
            code, _, ms = c.call("GET", f"/api/v1/projects/{pid}/incidents")
            if code != 200:
                nonlocal api_errors
                api_errors += 1
            return ms

        with ThreadPoolExecutor(max_workers=8) as pool:
            api_latencies = list(pool.map(hit_read, range(100)))

        # 2. Enqueue 24 concurrent fixture jobs + test duplicate Idempotency-Key deduplication
        idem_key = str(uuid.uuid4())
        c1, r1, _ = c.call("POST", f"/api/v1/projects/{pid}/incidents/{inc_id}/investigations", {}, {"Idempotency-Key": idem_key})
        c2, r2, _ = c.call("POST", f"/api/v1/projects/{pid}/incidents/{inc_id}/investigations", {}, {"Idempotency-Key": idem_key})
        assert c1 == 202 and c2 == 202
        assert json.loads(r1)["jobId"] == json.loads(r2)["jobId"], "Duplicate idempotency key must reuse job"

        job_ids: list[str] = [json.loads(r1)["jobId"]]
        t_dispatch_start = time.perf_counter()
        for _ in range(19):
            code, rj, _ = c.call("POST", f"/api/v1/projects/{pid}/incidents/{inc_id}/investigations", {})
            assert code == 202
            job_ids.append(json.loads(rj)["jobId"])

        # Simulate mid-run worker lease interruption by expiring any running lease once in DB and confirming reconciliation
        time.sleep(0.5)
        subprocess.run(
            [str(PG_BIN / "psql"), "-h", "127.0.0.1", "-p", str(pg_port), "-U", "agentlens", "-d", "agentlens",
             "-c", "UPDATE jobs SET lease_until = clock_timestamp() - interval '1 second' WHERE state='RUNNING';"],
            check=True, stdout=subprocess.DEVNULL,
        )

        # Wait until all 20 jobs reach terminal state (reconciled!)
        deadline = time.monotonic() + 45.0
        terminal_states: dict[str, str] = {}
        while time.monotonic() < deadline and len(terminal_states) < len(job_ids):
            for jid in job_ids:
                if jid in terminal_states:
                    continue
                _, jr, _ = c.call("GET", f"/api/v1/projects/{pid}/jobs/{jid}")
                st = json.loads(jr)["state"]
                if st in {"SUCCEEDED", "INCONCLUSIVE", "FAILED", "CANCELLED"}:
                    terminal_states[jid] = st
            if len(terminal_states) < len(job_ids):
                time.sleep(0.25)
        drain_s = time.perf_counter() - t_dispatch_start
        assert len(terminal_states) == len(job_ids), f"Only {len(terminal_states)}/{len(job_ids)} reconciled!"

        # 3. Evidence snapshot retrieval latency (25 reads)
        ev_latencies = [c.call("GET", f"/api/v1/projects/{pid}/jobs/{job_ids[0]}/evidence")[2] for _ in range(25)]

        report = {
            "hardware": {"cpu_count": os.cpu_count(), "machine": platform.machine(), "kernel": platform.release()},
            "workload": {"api_read_requests": 100, "api_concurrency": 8, "jobs_dispatched": len(job_ids), "mode": "deterministic_fixture_no_llm"},
            "api_read_latency_ms": {"p50": percentile(api_latencies, 50), "p95": percentile(api_latencies, 95), "p99": percentile(api_latencies, 99), "errors": api_errors},
            "evidence_read_latency_ms": {"p50": percentile(ev_latencies, 50), "p95": percentile(ev_latencies, 95)},
            "jobs": {"total": len(job_ids), "reconciled": len(terminal_states), "drain_seconds": round(drain_s, 2), "throughput_jobs_per_sec": round(len(job_ids) / max(0.01, drain_s), 2), "duplicate_idempotency_ok": True},
            "memory_rss_mb": {"core_api": rss_mb(core_proc.pid), "intelligence": rss_mb(intel_proc.pid)},
        }
        print(json.dumps(report, indent=2))
    finally:
        for p in reversed(procs):
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
        if pg_started:
            subprocess.run([str(PG_BIN / "pg_ctl"), "-D", str(pgdata), "stop", "-m", "immediate"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()
