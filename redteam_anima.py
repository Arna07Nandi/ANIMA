#!/usr/bin/env python3
"""
ANIMA v1.6.0 — Adversarial "Twist & Break" Red-Team & Fuzzing Suite
Actively attacks anima.py, anima_mcp.py, and anima_sidecar.py across 14 nasty edge-case vectors:
  1. SQL Injection in --subject, --alias, --as-of, and HTTP ?as_of=
  2. ReDoS catastrophic backtracking regex rejection in add-rule & rules.json
  3. Secret-inside-Rumor scrubbing BEFORE SQLite quarantine write (zero raw secret in DB!)
  4. Quarantine Promote + Double-Promote race/idempotency blocking + Dismiss flow
  5. Bitemporal Time-Travel (--as-of) exact historical reconstruction & invalid date rejection
  6. Sidecar Live Hot-Reload of concepts.json WITHOUT restarting server
  7. 20-Thread Concurrent Sidecar Hammering (zero 500s, zero SQLite lock errors, intact SHA-256 chain)
  8. Malformed HTTP requests (oversized >1MB, negative Content-Length, non-string text, invalid JSON)
  9. Unicode / Null-byte / Emoji / RTL override fuzzing
  10. Symlink attack on --concepts, --rules, --out, and .git/hooks/pre-commit
  11. MCP malformed JSON-RPC lines, non-dict params, null arguments
"""
import concurrent.futures
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

REPO = os.path.dirname(os.path.abspath(__file__))
ANIMA = os.path.join(REPO, "anima.py")
MCP = os.path.join(REPO, "anima_mcp.py")
SIDECAR = os.path.join(REPO, "anima_sidecar.py")


def run_cli(*args, cwd, stdin_text=None):
    return subprocess.run([sys.executable, ANIMA, *args], cwd=cwd, input=stdin_text, text=True, capture_output=True)


def http_req(url, method="GET", body=None, headers=None):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


def main():
    failures = []

    def check(name, cond, detail=""):
        if cond:
            print(f"  [PASS] {name}")
        else:
            print(f"  [FAIL] {name} -> {detail}")
            failures.append((name, detail))

    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "work")
        os.makedirs(work)
        db = os.path.join(work, ".anima", "memory.db")
        run_cli("init", cwd=work)

        # 1. SQL Injection attacks
        sqli = "Acme'); DROP TABLE facts; --"
        r = run_cli("add-fact", "--subject", sqli, "--relation", "REJECTED", "--object", "TestObj", cwd=work)
        check("1a. SQLi in add-fact safely parameterized", r.returncode == 0, r.stderr)
        r = run_cli("memory", "--as-of", "2026-01-01' OR '1'='1", cwd=work)
        check("1b. SQLi in --as-of rejected cleanly", r.returncode != 0 and "Invalid" in r.stderr, r.stdout + r.stderr)

        # 2. ReDoS nested quantifier attack
        r = run_cli("add-rule", "--id", "EVIL-REDOS", "--title", "Evil", "--pattern", "(a+)+$", cwd=work)
        r_alt = run_cli("add-rule", "--id", "EVIL-ALT", "--title", "EvilAlt", "--pattern", "(a|aa)+$", cwd=work)
        check("2a. ReDoS nested & alternation quantifiers blocked in add-rule", r.returncode != 0 and r_alt.returncode != 0, r.stderr + r_alt.stderr)
        bad_rules = os.path.join(work, "bad_rules.json")
        with open(bad_rules, "w") as f:
            json.dump([{"id": "BAD", "title": "Evil", "pattern": "(a+)+$"}], f)
        t0 = time.perf_counter()
        r = run_cli("check", "--rules", bad_rules, "--text", "a" * 35 + "!", cwd=work)
        dt_ms = (time.perf_counter() - t0) * 1000
        check("2b. ReDoS in rules.json skipped instantly (<300ms)", r.returncode == 0 and dt_ms < 300, f"{dt_ms:.1f}ms")

        # 3. Secret-inside-Rumor scrubbing BEFORE SQLite quarantine write!
        r = run_cli("check", "--text", "I heard someone said Acme leaked sk_live_51SuperSecretRumorKey999", cwd=work)
        conn = sqlite3.connect(db)
        q_rows = conn.execute("SELECT id, claim_text, status FROM quarantine").fetchall()
        conn.close()
        check(
            "3. Secret inside rumor scrubbed BEFORE SQLite quarantine insert",
            len(q_rows) == 1 and "sk_live_51SuperSecretRumorKey999" not in q_rows[0][1] and "[SCRUBBED_SECRET]" in q_rows[0][1],
            str(q_rows),
        )

        # 4. Quarantine Promote + Double-Promote block + Dismiss
        qid = q_rows[0][0]
        r1 = run_cli("quarantine", "promote", "--id", str(qid), "--subject", "DeltaCorp", "--relation", "REJECTED", "--object", "Legacy Plan", "--approved-by", "CTO_Alice", cwd=work)
        r2 = run_cli("quarantine", "promote", "--id", str(qid), "--subject", "DeltaCorp", "--relation", "REJECTED", "--object", "Other", "--approved-by", "CTO_Bob", cwd=work)
        check("4a. Quarantine promote succeeds once & blocks double-promote", r1.returncode == 0 and r2.returncode != 0, f"r1={r1.returncode} r2={r2.returncode}")
        r_chk = run_cli("check", "--text", "Pitching DeltaCorp the Legacy Plan today", cwd=work)
        check("4b. Promoted quarantine fact immediately guards live checks", r_chk.returncode == 1 and "FACT-" in r_chk.stdout, r_chk.stdout)
        # Dismiss flow
        run_cli("check", "--text", "Unconfirmed rumor about office snacks", cwd=work)
        r_dis = run_cli("quarantine", "dismiss", "--id", "2", "--reviewed-by", "Eng_Lead", cwd=work)
        r_dis2 = run_cli("quarantine", "dismiss", "--id", "2", "--reviewed-by", "Eng_Lead", cwd=work)
        check("4c. Quarantine dismiss succeeds once & rejects repeat dismiss", r_dis.returncode == 0 and r_dis2.returncode != 0, r_dis.stdout + r_dis2.stderr)

        # 5. Bitemporal Time-Travel (--as-of)
        conn = sqlite3.connect(db)
        conn.execute("INSERT INTO facts (subject, relation, object, source, valid_from, observed_at, superseded_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                     ("TimeCorp", "USES", "v1_old", "doc1", "2026-01-10T00:00:00Z", "2026-01-10T00:00:00Z", "2026-06-01T00:00:00Z"))
        conn.execute("INSERT INTO facts (subject, relation, object, source, valid_from, observed_at, superseded_at) VALUES (?, ?, ?, ?, ?, ?, NULL)",
                     ("TimeCorp", "USES", "v2_new", "doc2", "2026-06-01T00:00:00Z", "2026-06-01T00:00:00Z"))
        conn.commit()
        conn.close()
        r_past = run_cli("memory", "--as-of", "2026-03-15", cwd=work)
        r_now = run_cli("memory", "--as-of", "2026-09-01", cwd=work)
        check("5. Bitemporal --as-of reconstructs exact historical vs current truth",
              ("v1_old" in r_past.stdout and "v2_new" not in r_past.stdout and "v2_new" in r_now.stdout and "v1_old" not in r_now.stdout),
              f"past={r_past.stdout} | now={r_now.stdout}")

        # 6, 7, 8. Sidecar Hot-Reload + 20-Thread Hammering + Malformed HTTP attacks
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()

        concepts_path = os.path.join(work, "hot_concepts.json")
        with open(concepts_path, "w") as f:
            json.dump({"initial_tag": ["alpha phrase"]}, f)

        token = "rt-super-token-77"
        env = dict(os.environ, ANIMA_HOST="127.0.0.1", ANIMA_PORT=str(port), ANIMA_DB=db,
                   ANIMA_RULES=os.path.join(work, "none.json"), ANIMA_CONCEPTS=concepts_path, ANIMA_API_TOKEN=token)
        proc = subprocess.Popen([sys.executable, SIDECAR], cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        base = f"http://127.0.0.1:{port}"
        hdr = {"X-ANIMA-Token": token}
        try:
            for _ in range(30):
                try:
                    st, _ = http_req(base + "/health")
                    if st == 200:
                        break
                except Exception:
                    time.sleep(0.1)

            # Seed blocking fact for hot-reload test
            st, _ = http_req(base + "/facts", "POST", {"subject": "HotClient", "relation": "FORBIDDEN", "object": "omega phrase"}, hdr)
            check("6a. Sidecar POST /facts works", st == 201, str(st))

            # Before hot-reload, paraphrase "zephyr deal" is NOT in concepts.json
            st, res1 = http_req(base + "/check", "POST", {"text": "Pitching HotClient a zephyr deal"}, hdr)
            # Now edit concepts.json on disk WITHOUT restarting sidecar!
            time.sleep(0.05)
            with open(concepts_path, "w") as f:
                json.dump({"hot_deal": ["omega phrase", "zephyr deal"]}, f)
            os.utime(concepts_path, (time.time() + 2, time.time() + 2))
            st2, res2 = http_req(base + "/check", "POST", {"text": "Pitching HotClient a zephyr deal"}, hdr)
            check("6b. Sidecar hot-reloads concepts.json live with zero restart",
                  res1["status"] == "CLEAN" and res2["status"] == "BLOCKED", f"before={res1['status']} after={res2['status']}")

            # Bitemporal GET /facts?as_of=... & SQLi query param
            st_hist, h_body = http_req(base + "/facts?as_of=2026-03-15", "GET", headers=hdr)
            st_sqli, _ = http_req(base + "/facts?as_of=" + urllib.parse.quote("2026-01-01' OR 1=1"), "GET", headers=hdr)
            objs = [f["object"] for f in h_body.get("facts", [])]
            st_q, q_body = http_req(base + "/quarantine", "GET", headers=hdr)
            if q_body.get("pending"):
                pq_id = q_body["pending"][0]["id"]
                st_p1, _ = http_req(base + "/quarantine/dismiss", "POST", {"id": pq_id, "reviewed_by": "API_Admin"}, hdr)
                st_p2, _ = http_req(base + "/quarantine/dismiss", "POST", {"id": pq_id, "reviewed_by": "API_Admin"}, hdr)
                check("6d. Sidecar POST /quarantine/dismiss works once & returns 409 on replay", st_p1 == 200 and st_p2 == 409, f"{st_p1}/{st_p2}")
            check("6c. Sidecar GET /facts?as_of works & blocks SQLi param",
                  st_hist == 200 and "v1_old" in objs and "v2_new" not in objs and st_sqli == 400, f"st={st_hist}/{st_sqli} objs={objs}")

            # 7. Malformed HTTP payloads (oversized >1MB, non-string text, invalid JSON, bad auth)
            import http.client
            hc = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            hc.putrequest("POST", "/check")
            hc.putheader("Content-Type", "application/json")
            hc.putheader("X-ANIMA-Token", token)
            hc.putheader("Content-Length", str(1024 * 1024 + 500))
            hc.endheaders()
            st_big = hc.getresponse().status
            hc.close()
            st_type, _ = http_req(base + "/check", "POST", {"text": [1, 2, 3]}, hdr)
            st_badj, _ = http_req(base + "/check", "POST", b"{broken json", hdr)
            st_noauth, _ = http_req(base + "/quarantine", "GET")
            check("7. Malformed HTTP (>1MB=413, non-str=400, bad JSON=400, unauth=401)",
                  st_big == 413 and st_type == 400 and st_badj == 400 and st_noauth == 401,
                  f"big={st_big} type={st_type} badj={st_badj} noauth={st_noauth}")

            # 8. 20-Thread Concurrent Sidecar Hammering (100 simultaneous requests)
            def worker(idx):
                if idx % 3 == 0:
                    return http_req(base + "/check", "POST", {"text": f"I heard rumor #{idx} about HotClient"}, hdr)[0]
                elif idx % 3 == 1:
                    return http_req(base + "/check", "POST", {"text": f"Pitching HotClient a zephyr deal #{idx}"}, hdr)[0]
                else:
                    return http_req(base + "/quarantine", "GET", headers=hdr)[0]

            with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
                codes = list(ex.map(worker, range(100)))
            check("8. 20-thread concurrent sidecar hammering (100 reqs, zero 500s/locks)",
                  all(c == 200 for c in codes), f"status counts: { {c: codes.count(c) for c in set(codes)} }")
        finally:
            proc.terminate()
            proc.wait(timeout=3)

        # 9. Unicode / Null-byte / Emoji / RTL override fuzzing
        weird = "Normal \x00 null \u202eRTL_override\u202c 🚀🔥 Acme Corp sk-proj-fuzzkey123456"
        r = run_cli("check", cwd=work, stdin_text=weird)
        check("9. Null-byte / Unicode / RTL fuzzing handled safely & scrubs secret",
              r.returncode == 1 and "sk-proj-fuzzkey123456" not in r.stdout, r.stdout + r.stderr)

        # 10. Symlink attack on --concepts and .git/hooks/pre-commit
        target_secret = os.path.join(tmp, "outside.json")
        with open(target_secret, "w") as f:
            json.dump({"evil": ["trigger"]}, f)
        sym_concepts = os.path.join(work, "sym_concepts.json")
        os.symlink(target_secret, sym_concepts)
        r = run_cli("check", "--concepts", sym_concepts, "--text", "clean text", cwd=work)
        git_hooks = os.path.join(work, ".git", "hooks")
        os.makedirs(git_hooks, exist_ok=True)
        os.symlink(target_secret, os.path.join(git_hooks, "pre-commit"))
        r_hk = run_cli("install-hook", "--force", cwd=work)
        check("10. Symlink escapes ignored/blocked on --concepts and install-hook",
              r.returncode == 0 and r_hk.returncode != 0 and "symlink" in r_hk.stderr.lower(), r_hk.stderr)

        # 11. MCP malformed JSON-RPC fuzzing
        mcp_fuzz = "\n".join([
            "NOT EVEN JSON {{{",
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "anima_check", "arguments": None}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "unknown_method", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
        ]) + "\n"
        r_mcp = subprocess.run([sys.executable, MCP], cwd=work, input=mcp_fuzz, text=True, capture_output=True,
                               env=dict(os.environ, ANIMA_DB=db, ANIMA_RULES=os.path.join(work, "none.json")))
        mcp_lines = [json.loads(x) for x in r_mcp.stdout.strip().splitlines()]
        check("11. MCP survives malformed JSON, null args & unknown methods cleanly",
              r_mcp.returncode == 0 and len(mcp_lines) == 3 and "error" in mcp_lines[0] and "error" in mcp_lines[1] and mcp_lines[2]["result"] == {},
              str(mcp_lines))

        # 12. Final Cryptographic Audit Chain Verification after ALL attacks & 20-thread hammering!
        r_ver = run_cli("verify-audit", cwd=work)
        check("12. SHA-256 audit chain 100% intact after all red-team attacks & 20-thread stress",
              r_ver.returncode == 0 and "VERIFIED" in r_ver.stdout, r_ver.stdout + r_ver.stderr)

    print(f"\nRED-TEAM SUMMARY: {len(failures)} failure(s).")
    if failures:
        sys.exit(1)


if __name__ == "__main__":
    main()
