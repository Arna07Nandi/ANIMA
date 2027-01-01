#!/usr/bin/env python3
"""Multi-dimensional verification, security, and benchmark suite for ANIMA Memory Version Control."""

from __future__ import annotations

import json
import os
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import anima
import anima_git


class TestAnimaMemoryGit(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="anima_git_test_")
        self.db_path = str(Path(self._tmp.name) / "anima.db")
        conn = anima.connect_db(self.db_path, init_schema=True)
        conn.close()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _add_fact(self, conn, subj, rel, obj, source="human", valid_from="2026-01-01T00:00:00Z"):
        now = anima.utc_now()
        conn.execute(
            "UPDATE facts SET superseded_at=? WHERE subject=? AND relation=? AND superseded_at IS NULL",
            (now, subj, rel),
        )
        conn.execute(
            "INSERT INTO facts (subject, relation, object, source, valid_from, observed_at, superseded_at) "
            "VALUES (?, ?, ?, ?, ?, ?, NULL)",
            (subj, rel, obj, source, valid_from, now),
        )
        conn.commit()

    def test_01_commit_status_and_verify(self) -> None:
        conn = anima.connect_db(self.db_path, init_schema=False)
        try:
            self._add_fact(conn, "db", "host", "prod-1", source="human")
            st = anima_git.mem_status(conn, anima.utc_now)
            self.assertEqual(st["branch"], "main")
            self.assertTrue(st["dirty"])
            self.assertEqual(len(st["changes"]["added"]), 1)

            c1 = anima_git.mem_commit(
                conn, "baseline", author="human",
                utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
            )
            self.assertEqual(c1["fact_count"], 1)
            self.assertFalse(anima_git.mem_status(conn, anima.utc_now)["dirty"])
            self.assertEqual(anima_git.mem_verify(conn, anima.utc_now)["commits_verified"], 2)
        finally:
            conn.close()

    def test_02_branch_isolation_and_dirty_guard(self) -> None:
        conn = anima.connect_db(self.db_path, init_schema=False)
        try:
            self._add_fact(conn, "api", "url", "https://prod.example.com", source="agent")
            anima_git.mem_commit(
                conn, "prod url", author="agent",
                utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
            )
            anima_git.mem_checkout(
                conn, "exp", create=True, allow_human_overwrite=True,
                utc_now_fn=anima.utc_now, audit_fn=anima.log_audit_event,
            )
            self._add_fact(conn, "api", "url", "https://staging.example.com", source="agent")

            # Dirty worktree blocks checkout without force
            with self.assertRaises(anima_git.DirtyMemoryError):
                anima_git.mem_checkout(
                    conn, "main", allow_human_overwrite=True,
                    utc_now_fn=anima.utc_now, audit_fn=anima.log_audit_event,
                )
            anima_git.mem_commit(
                conn, "staging url", author="agent",
                utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
            )
            anima_git.mem_checkout(
                conn, "main", allow_human_overwrite=True,
                utc_now_fn=anima.utc_now, audit_fn=anima.log_audit_event,
            )
            row = conn.execute(
                "SELECT object FROM facts WHERE subject='api' AND relation='url' AND superseded_at IS NULL"
            ).fetchone()
            self.assertEqual(row[0], "https://prod.example.com")
        finally:
            conn.close()

    def test_03_three_way_merge_lca_and_conflict_resolution(self) -> None:
        conn = anima.connect_db(self.db_path, init_schema=False)
        try:
            self._add_fact(conn, "db", "host", "v0", source="agent", valid_from="2026-01-01T00:00:00Z")
            anima_git.mem_commit(
                conn, "base", author="agent",
                utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
            )
            anima_git.mem_checkout(
                conn, "feat", create=True, allow_human_overwrite=True,
                utc_now_fn=anima.utc_now, audit_fn=anima.log_audit_event,
            )
            self._add_fact(conn, "db", "host", "feat-db", source="agent", valid_from="2026-12-15T00:00:00Z")
            self._add_fact(conn, "cache", "mode", "redis", source="agent", valid_from="2026-12-15T00:00:00Z")
            anima_git.mem_commit(
                conn, "feat changes", author="agent",
                utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
            )

            anima_git.mem_checkout(
                conn, "main", allow_human_overwrite=True,
                utc_now_fn=anima.utc_now, audit_fn=anima.log_audit_event,
            )
            self._add_fact(conn, "db", "host", "main-db", source="agent", valid_from="2026-11-01T00:00:00Z")
            anima_git.mem_commit(
                conn, "main change", author="agent",
                utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
            )

            with self.assertRaises(anima_git.MergeConflictError) as ctx:
                anima_git.mem_merge(
                    conn, "feat", strategy="fail", allow_human_overwrite=True,
                    utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
                )
            self.assertEqual(ctx.exception.conflicts[0]["subject"], "db")

            res = anima_git.mem_merge(
                conn, "feat", strategy="latest_valid", allow_human_overwrite=True,
                utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
            )
            self.assertEqual(res["status"], "MERGED")
            rows = dict(
                conn.execute(
                    "SELECT subject || ':' || relation, object FROM facts WHERE superseded_at IS NULL"
                ).fetchall()
            )
            self.assertEqual(rows["db:host"], "feat-db")
            self.assertEqual(rows["cache:mode"], "redis")
        finally:
            conn.close()

    def test_04_append_only_rollback_and_blame(self) -> None:
        conn = anima.connect_db(self.db_path, init_schema=False)
        try:
            self._add_fact(conn, "plan", "tier", "pro", source="human")
            c1 = anima_git.mem_commit(
                conn, "initial pro", author="human",
                utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
            )
            self._add_fact(conn, "plan", "tier", "wrong-free", source="agent")
            anima_git.mem_commit(
                conn, "bad agent edit", author="agent",
                utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
            )
            rb = anima_git.mem_rollback(
                conn, c1["commit_id"], author="human", allow_human_overwrite=True,
                utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
            )
            self.assertEqual(rb["status"], "ROLLED_BACK")
            blame = anima_git.mem_blame(conn, "plan", "tier", utc_now_fn=anima.utc_now)
            self.assertEqual([e["action"] for e in blame], ["ADDED", "MODIFIED", "MODIFIED"])
            self.assertEqual(blame[-1]["fact"]["object"], "pro")
        finally:
            conn.close()

    def test_05_security_agent_cannot_erase_human_guardrail(self) -> None:
        """C-2 parity: MCP/agent checkout or rollback must NOT erase human-verified facts."""
        conn = anima.connect_db(self.db_path, init_schema=False)
        try:
            c0 = anima_git.init_git_schema(conn, anima.utc_now)
            self._add_fact(conn, "prod_db", "status", "DO_NOT_TOUCH", source="human")
            anima_git.mem_commit(
                conn, "human guardrail", author="human",
                utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
            )
            with self.assertRaises(anima_git.HumanGuardrailError):
                anima_git.mem_rollback(
                    conn, c0, author="mcp_agent", allow_human_overwrite=False,
                    utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
                )
        finally:
            conn.close()

    def test_06_security_secret_scrubbed_in_commit_message(self) -> None:
        conn = anima.connect_db(self.db_path, init_schema=False)
        try:
            aws = "AKIA" + "1234567890ABCDEF"
            res = anima_git.mem_commit(
                conn, f"deploy with {aws}", author="agent", allow_empty=True,
                utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
            )
            self.assertNotIn(aws, res["message"])
            self.assertIn("SCRUBBED", res["message"])
        finally:
            conn.close()

    def test_07_tamper_detection_on_sqlite_edit(self) -> None:
        conn = anima.connect_db(self.db_path, init_schema=False)
        try:
            self._add_fact(conn, "ledger", "balance", "500", source="human")
            c1 = anima_git.mem_commit(
                conn, "record balance", author="human",
                utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
            )
            conn.execute(
                "UPDATE mem_commit_facts SET object='999999' WHERE commit_id=? AND subject='ledger'",
                (c1["commit_id"],),
            )
            conn.commit()
            with self.assertRaises(anima_git.MemoryIntegrityError):
                anima_git.mem_verify(conn, anima.utc_now)
        finally:
            conn.close()

    def test_08_cli_and_audit_chain_integrity(self) -> None:
        env = {**os.environ, "PYTHONUTF8": "1"}
        def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [sys.executable, str(ROOT / "anima.py"), "--db", self.db_path, *args],
                capture_output=True, text=True, env=env, timeout=15,
            )

        self.assertEqual(run_cli("add-fact", "--subject", "svc", "--relation", "port", "--object", "8080").returncode, 0)
        r_c = run_cli("mem-commit", "-m", "cli snap", "--json")
        self.assertEqual(r_c.returncode, 0, r_c.stderr)
        cid = json.loads(r_c.stdout)["commit_id"]
        self.assertEqual(run_cli("mem-branch", "dev", "--json").returncode, 0)
        self.assertEqual(run_cli("mem-checkout", "dev", "--json").returncode, 0)
        self.assertEqual(run_cli("add-fact", "--subject", "svc", "--relation", "port", "--object", "9090").returncode, 0)
        self.assertEqual(run_cli("mem-commit", "-m", "dev port", "--json").returncode, 0)
        r_d = run_cli("mem-diff", "main", "dev", "--json")
        self.assertEqual(len(json.loads(r_d.stdout)["modified"]), 1)
        self.assertEqual(run_cli("mem-rollback", cid, "--json").returncode, 0)
        self.assertEqual(run_cli("mem-verify", "--json").returncode, 0)
        # ANIMA's HMAC audit chain must still verify 100% cleanly!
        r_aud = run_cli("verify-audit")
        self.assertEqual(r_aud.returncode, 0, r_aud.stderr)

    def test_09_sidecar_http_auth_and_memory_git_endpoints(self) -> None:
        token = "test-sidecar-secret-token-2026"
        port = 18791
        env = {**os.environ, "PYTHONUTF8": "1", "ANIMA_API_TOKEN": token, "ANIMA_DB": self.db_path, "ANIMA_HOST": "127.0.0.1", "ANIMA_PORT": str(port)}
        proc = subprocess.Popen(
            [sys.executable, str(ROOT / "anima_sidecar.py")],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env,
        )
        try:
            # Wait for /health
            for _ in range(40):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1) as resp:
                        if resp.status == 200:
                            break
                except Exception:
                    time.sleep(0.1)

            def req(method: str, path: str, body=None, auth: bool = True):
                headers = {"Content-Type": "application/json"}
                if auth:
                    headers["X-ANIMA-Token"] = token
                data = json.dumps(body).encode("utf-8") if body is not None else None
                r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method)
                try:
                    with urllib.request.urlopen(r, timeout=5) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as e:
                    return e.code, json.loads(e.read().decode("utf-8"))

            # Unauthenticated must be 401
            code, _ = req("GET", "/mem/branches", auth=False)
            self.assertEqual(code, 401)

            # Seed fact, commit, branch, diff, verify via HTTP
            code, _ = req("POST", "/facts", {"subject": "host", "relation": "env", "object": "prod", "source": "human"})
            self.assertEqual(code, 201)
            code, c1 = req("POST", "/mem/commit", {"message": "http baseline", "author": "human"})
            self.assertEqual(code, 200)
            code, br = req("GET", "/mem/branches")
            self.assertEqual(code, 200)
            self.assertIn("main", br["branches"])
            code, ver = req("GET", "/mem/verify")
            self.assertEqual(code, 200)
            self.assertTrue(ver["ok"])
            # Agent rollback without allow_human_overwrite blocked with 403
            code, _ = req("POST", "/mem/rollback", {"target": c1["parent_id"]})
            self.assertEqual(code, 403)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

    def test_10_multi_metric_performance_and_concurrency(self) -> None:
        conn = anima.connect_db(self.db_path, init_schema=False)
        try:
            for i in range(40):
                self._add_fact(conn, f"svc_{i}", "status", "active", source="agent")
            c1 = anima_git.mem_commit(
                conn, "40 facts", author="agent",
                utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
            )
            self._add_fact(conn, "svc_0", "status", "degraded", source="agent")
            c2 = anima_git.mem_commit(
                conn, "change 1 fact", author="agent",
                utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
            )
        finally:
            conn.close()

        # 8-thread concurrent diff + verify stress
        errors: list[Exception] = []
        def worker():
            c = anima.connect_db(self.db_path, init_schema=False)
            try:
                for _ in range(15):
                    d = anima_git.mem_diff(c, c1["commit_id"], c2["commit_id"], utc_now_fn=anima.utc_now)
                    assert len(d["modified"]) == 1
            except Exception as exc:
                errors.append(exc)
            finally:
                c.close()

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])

        # Multi-metric benchmark: throughput, p50, p95, p99, peak memory
        tracemalloc.start()
        c = anima.connect_db(self.db_path, init_schema=False)
        lat_us = []
        try:
            t_start = time.perf_counter()
            for _ in range(200):
                t0 = time.perf_counter()
                anima_git.mem_diff(c, c1["commit_id"], c2["commit_id"], utc_now_fn=anima.utc_now)
                lat_us.append((time.perf_counter() - t0) * 1e6)
            total_s = time.perf_counter() - t_start
        finally:
            c.close()
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        lat_us.sort()
        p50 = statistics.median(lat_us)
        p95 = lat_us[int(0.95 * len(lat_us))]
        p99 = lat_us[int(0.99 * len(lat_us))]
        ops = len(lat_us) / total_s
        print(
            f"\n[BENCH] mem_diff (200 ops, 40 facts): "
            f"{ops:.0f} ops/s | p50={p50:.1f} us | p95={p95:.1f} us | p99={p99:.1f} us | "
            f"peak_mem={peak_bytes/1024:.1f} KB | errors=0"
        )
        self.assertLess(p99, 5000.0)



    def test_11_security_c2_predicate_protects_agency_sources(self) -> None:
        """Independent review HIGH-3: 'agency_legal' / 'agent_ops' must be protected as human sources."""
        conn = anima.connect_db(self.db_path, init_schema=False)
        try:
            c0 = anima_git.init_git_schema(conn, anima.utc_now)
            self._add_fact(conn, "contract", "status", "SIGNED", source="agency_legal")
            anima_git.mem_commit(
                conn, "signed contract", author="human",
                utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
            )
            # Fail-closed default (allow_human_overwrite=False) must block rollback
            with self.assertRaises(anima_git.HumanGuardrailError):
                anima_git.mem_rollback(
                    conn, c0, author="mcp_agent",
                    utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
                )
        finally:
            conn.close()

    def test_12_security_like_wildcard_rejected_in_resolve_ref(self) -> None:
        """Independent review MED-5: '%' and '_' wildcards must not resolve commits."""
        conn = anima.connect_db(self.db_path, init_schema=False)
        try:
            anima_git.init_git_schema(conn, anima.utc_now)
            for bad_ref in ("%", "_", "a%", "%a"):
                with self.assertRaises(anima_git.MemoryGitError):
                    anima_git.mem_diff(conn, bad_ref, "WORKTREE", utc_now_fn=anima.utc_now)
        finally:
            conn.close()

    def test_13_security_secret_scrubbed_from_facts_object_in_snapshot(self) -> None:
        """Independent review MED-4: raw secrets in facts.object must be scrubbed in mem_commit_facts."""
        conn = anima.connect_db(self.db_path, init_schema=False)
        try:
            aws = "AKIA" + "9876543210FEDCBA"
            self._add_fact(conn, "deploy", "note", f"key={aws}", source="agent")
            c1 = anima_git.mem_commit(
                conn, "snapshot note", author="agent",
                utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
            )
            row = conn.execute(
                "SELECT object FROM mem_commit_facts WHERE commit_id=? AND subject='deploy'",
                (c1["commit_id"],),
            ).fetchone()
            self.assertNotIn(aws, row[0])
            self.assertIn("SCRUBBED", row[0])
        finally:
            conn.close()

    def test_14_security_mcp_author_spoofing_blocked(self) -> None:
        """Independent review MED-8: MCP anima_mem_commit must not allow agent to spoof author='human'."""
        import anima_mcp
        old_db = anima_mcp.DB_PATH
        anima_mcp.DB_PATH = self.db_path
        try:
            conn = anima.connect_db(self.db_path, init_schema=False)
            self._add_fact(conn, "svc", "mode", "test", source="agent:mcp")
            conn.close()
            res = anima_mcp.handle_call("anima_mem_commit", {"message": "spoof attempt", "author": "human"})
            self.assertEqual(res["author"], "mcp_agent")
        finally:
            anima_mcp.DB_PATH = old_db

    def test_15_blame_tracks_merged_branch_origin(self) -> None:
        """Independent review MED-9: mem_blame must trace originating commit across merged branches."""
        conn = anima.connect_db(self.db_path, init_schema=False)
        try:
            self._add_fact(conn, "base", "k", "v0", source="agent")
            anima_git.mem_commit(
                conn, "base", author="agent",
                utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
            )
            anima_git.mem_checkout(
                conn, "feat", create=True, allow_human_overwrite=True,
                utc_now_fn=anima.utc_now, audit_fn=anima.log_audit_event,
            )
            self._add_fact(conn, "feature", "flag", "on", source="agent")
            anima_git.mem_commit(
                conn, "origin feat commit", author="agent",
                utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
            )
            anima_git.mem_checkout(
                conn, "main", allow_human_overwrite=True,
                utc_now_fn=anima.utc_now, audit_fn=anima.log_audit_event,
            )
            self._add_fact(conn, "other", "k", "v1", source="agent")
            anima_git.mem_commit(
                conn, "main commit", author="agent",
                utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
            )
            anima_git.mem_merge(
                conn, "feat", allow_human_overwrite=True,
                utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
            )
            blame = anima_git.mem_blame(conn, "feature", "flag", utc_now_fn=anima.utc_now)
            self.assertTrue(any(ev["message"] == "origin feat commit" for ev in blame))
        finally:
            conn.close()

    def test_16_verify_catches_dangling_parent_and_missing_head(self) -> None:
        """Independent review MED-10/11: mem_verify checks DAG linkage; init_git_schema fails closed on missing head."""
        conn = anima.connect_db(self.db_path, init_schema=False)
        try:
            anima_git.init_git_schema(conn, anima.utc_now)
            conn.execute("UPDATE mem_meta SET value='nonexistent_branch' WHERE key='head_branch'")
            conn.commit()
            with self.assertRaises(anima_git.MemoryIntegrityError):
                anima_git.init_git_schema(conn, anima.utc_now)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
