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
import shlex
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
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    return subprocess.run([sys.executable, ANIMA, *args], cwd=cwd, input=stdin_text, text=True, encoding="utf-8", errors="replace", capture_output=True, env=env)


def http_req(url, method="GET", body=None, headers=None):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15.0) as resp:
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
        import anima as _anima_mod
        _conn_r = _anima_mod.connect_db(db)
        try:
            t_in = time.perf_counter()
            loaded_bad = _anima_mod.load_all_rules(_conn_r, rules_json_path=bad_rules, required=False)
            inproc_ms = (time.perf_counter() - t_in) * 1000
        finally:
            _conn_r.close()
        t0 = time.perf_counter()
        r = run_cli("check", "--rules", bad_rules, "--text", "a" * 35 + "!", cwd=work)
        dt_ms = (time.perf_counter() - t0) * 1000
        redos_limit = 5000 if os.name == "nt" else 2000
        check(
            f"2b. ReDoS in rules.json skipped instantly (<{redos_limit}ms CLI, 0 unsafe rules loaded)",
            r.returncode == 0 and len(loaded_bad) == 0 and inproc_ms < 200 and dt_ms < redos_limit,
            f"cli={dt_ms:.1f}ms, inproc={inproc_ms:.1f}ms, loaded={len(loaded_bad)}",
        )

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

        # 5. Bitemporal Time-Travel (--as-of) using real audited CLI add-fact calls
        run_cli("add-fact", "--subject", "TimeCorp", "--relation", "USES", "--object", "v1_old", "--source", "doc1", "--valid-from", "2026-01-10", cwd=work)
        run_cli("add-fact", "--subject", "TimeCorp", "--relation", "USES", "--object", "v2_new", "--source", "doc2", "--valid-from", "2026-06-01", cwd=work)
        r_past = run_cli("memory", "--as-of", "2026-03-15", cwd=work)
        r_now = run_cli("memory", "--as-of", "2026-12-31", cwd=work)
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
                   ANIMA_RULES="", ANIMA_CONCEPTS=concepts_path, ANIMA_API_TOKEN=token)
        proc = subprocess.Popen([sys.executable, SIDECAR], cwd=work, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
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

            with concurrent.futures.ThreadPoolExecutor(max_workers=10 if os.name == "nt" else 20) as ex:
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
        try:
            os.symlink(target_secret, sym_concepts)
            r = run_cli("check", "--concepts", sym_concepts, "--text", "clean text", cwd=work)
            git_hooks = os.path.join(work, ".git", "hooks")
            os.makedirs(git_hooks, exist_ok=True)
            os.symlink(target_secret, os.path.join(git_hooks, "pre-commit"))
            r_hk = run_cli("install-hook", "--force", cwd=work)
            check("10. Symlink escapes ignored/blocked on --concepts and install-hook",
                  r.returncode == 0 and r_hk.returncode != 0 and "symlink" in r_hk.stderr.lower(), r_hk.stderr)
        except OSError as e:
            if os.name == "nt":
                check("10. Symlink test skipped cleanly (Windows lacks symlink privilege)", True, str(e))
            else:
                raise

        # 11. MCP malformed JSON-RPC fuzzing
        mcp_fuzz = "\n".join([
            "NOT EVEN JSON {{{",
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "anima_check", "arguments": None}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "unknown_method", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
        ]) + "\n"
        r_mcp = subprocess.run([sys.executable, MCP], cwd=work, input=mcp_fuzz, text=True, encoding="utf-8", errors="replace", capture_output=True,
                               env=dict(os.environ, ANIMA_DB=db, ANIMA_RULES=""))
        mcp_lines = [json.loads(x) for x in r_mcp.stdout.strip().splitlines()]
        check("11. MCP survives malformed JSON, null args & unknown methods cleanly",
              r_mcp.returncode == 0 and len(mcp_lines) == 3 and "error" in mcp_lines[0] and "error" in mcp_lines[1] and mcp_lines[2]["result"] == {},
              str(mcp_lines))

        # 12. v1.6.2 Negation-guard clause bypass (must catch forbidden second clause, ignore pure negation)
        run_cli("add-fact", "--subject", "Acme", "--relation", "REJECTED", "--object", "cloud", "--source", "ciso", cwd=work)
        r_bypass = run_cli("check", "--text", "Acme rejected old pricing, so let's pitch them multi-tenant cloud instead", cwd=work)
        r_neg_ok = run_cli("check", "--text", "Acme rejected multi-tenant cloud in Q2.", cwd=work)
        check("12. Clause-level negation catches bypass without false-positiving pure negation",
              r_bypass.returncode == 1 and "BLOCKED" in r_bypass.stdout and r_neg_ok.returncode == 0,
              f"bypass={r_bypass.returncode}:{r_bypass.stdout} | neg={r_neg_ok.returncode}:{r_neg_ok.stdout}")

        # 13. v1.6.2 Multi-line & pronoun carry-over (must catch split context, respect subject switch)
        r_multi = run_cli("check", cwd=work, stdin_text="Regarding Acme:\nLet's offer them the hosted tier tomorrow.")
        run_cli("add-fact", "--subject", "BetaCorp", "--relation", "REJECTED", "--object", "legacy plan", "--source", "sales", cwd=work)
        r_switch = run_cli("check", cwd=work, stdin_text="Regarding Acme:\nBetaCorp wants the hosted tier tomorrow.")
        check("13. Multi-line pronoun carry-over catches split violation & respects subject switch",
              r_multi.returncode == 1 and "BLOCKED" in r_multi.stdout and r_switch.returncode == 0,
              f"multi={r_multi.returncode}:{r_multi.stdout} | switch={r_switch.returncode}:{r_switch.stdout}")

        # 14. v1.6.2 Word-boundary safety (short subject 'ai' must NOT match 'email', 'go' must NOT match 'good')
        run_cli("add-fact", "--subject", "ai", "--relation", "FORBIDDEN", "--object", "go", "--source", "policy", cwd=work)
        r_sub = run_cli("check", "--text", "Send an email because this looks good.", cwd=work)
        r_exact = run_cli("check", "--text", "Should ai go live without review?", cwd=work)
        check("14. Word-boundary fact matching prevents substring false positives ('ai'!='email')",
              r_sub.returncode == 0 and r_exact.returncode == 1 and "BLOCKED" in r_exact.stdout,
              f"sub={r_sub.returncode}:{r_sub.stdout} | exact={r_exact.returncode}:{r_exact.stdout}")

        # 15. v1.6.2 Expanded rumor gate + meta/debunk exclusion
        r_rum1 = json.loads(run_cli("check", "--json", "--text", "Apparently Acme switched to AWS last week", cwd=work).stdout)
        r_rum2 = json.loads(run_cli("check", "--json", "--text", "Word from sales is they dropped the connection cap", cwd=work).stdout)
        r_meta1 = json.loads(run_cli("check", "--json", "--text", "That rumor was debunked yesterday by legal.", cwd=work).stdout)
        r_meta2 = json.loads(run_cli("check", "--json", "--text", "Unconfirmed reports are not allowed in IND filings.", cwd=work).stdout)
        check("15. Rumor gate catches everyday hedging & ignores debunk/meta policy statements",
              len(r_rum1["rumors"]) == 1 and len(r_rum2["rumors"]) == 1
              and len(r_meta1["rumors"]) == 0 and len(r_meta2["rumors"]) == 0,
              f"r1={len(r_rum1['rumors'])} r2={len(r_rum2['rumors'])} m1={len(r_meta1['rumors'])} m2={len(r_meta2['rumors'])}")

        # 16. v1.6.2 Expanded credential & Luhn-validated credit card scrubbing (non-Luhn ID preserved)
        r_cred = run_cli("check", "--text", "config: password=SuperSecret99! and card 4532-0151-1283-0366", cwd=work)
        r_id = run_cli("check", "--text", "tracking order id 1234567890123456 is shipped", cwd=work)
        check("16. Scrubs password= & Luhn-valid cards while preserving non-Luhn 16-digit IDs",
              r_cred.returncode == 1 and "SuperSecret99" not in r_cred.stdout and "4532-0151" not in r_cred.stdout
              and "[SCRUBBED_CREDENTIAL]" in r_cred.stdout and "[SCRUBBED_CARD]" in r_cred.stdout
              and r_id.returncode == 0,
              f"cred={r_cred.returncode}:{r_cred.stdout} | id={r_id.returncode}:{r_id.stdout}")

        # 17. v1.6.2 MCP non-object JSON resilience + bitemporal as_of + clean_text
        mcp_extra = "\n".join([
            "[1, 2, 3]",
            '"just a string"',
            json.dumps({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "anima_check", "arguments": {"text": "My password=TopSecret99!"}}}),
            json.dumps({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "anima_list_memory", "arguments": {"as_of": "2026-12-31"}}}),
        ]) + "\n"
        r_mcp2 = subprocess.run([sys.executable, MCP], cwd=work, input=mcp_extra, text=True, encoding="utf-8", errors="replace", capture_output=True,
                                env=dict(os.environ, ANIMA_DB=db, ANIMA_RULES=""))
        m2_lines = [json.loads(x) for x in r_mcp2.stdout.strip().splitlines()]
        m2_check = json.loads(m2_lines[0]["result"]["content"][0]["text"])
        m2_mem = json.loads(m2_lines[1]["result"]["content"][0]["text"])
        check("17. MCP survives non-object JSON, returns clean_text & supports as_of time-travel",
              r_mcp2.returncode == 0 and len(m2_lines) == 2
              and "[SCRUBBED_CREDENTIAL]" in m2_check.get("clean_text", "")
              and "as_of" in m2_mem and len(m2_mem["active_facts"]) >= 1,
              str(m2_lines))

        # 18. v1.6.2 Sidecar rejects boolean id=true on quarantine endpoints & survives corrupt concepts.json hot-reload
        s2 = socket.socket(); s2.bind(('127.0.0.1', 0)); port2 = s2.getsockname()[1]; s2.close()
        bad_concepts = os.path.join(work, "corrupt_concepts.json")
        with open(bad_concepts, "w") as f:
            f.write("{broken json")
        proc2 = subprocess.Popen(
            [sys.executable, SIDECAR], cwd=work,
            env=dict(os.environ, ANIMA_HOST="127.0.0.1", ANIMA_PORT=str(port2), ANIMA_DB=db,
                     ANIMA_API_TOKEN="tok2", ANIMA_CONCEPTS=bad_concepts),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        try:
            time.sleep(0.6)
            req_b = urllib.request.Request(
                f"http://127.0.0.1:{port2}/quarantine/dismiss",
                data=json.dumps({"id": True, "reviewed_by": "admin"}).encode(),
                headers={"Content-Type": "application/json", "X-ANIMA-Token": "tok2"},
                method="POST",
            )
            bool_code = 0
            try:
                urllib.request.urlopen(req_b, timeout=3)
            except urllib.error.HTTPError as e:
                bool_code = e.code
            req_c = urllib.request.Request(
                f"http://127.0.0.1:{port2}/check?src=test",
                data=json.dumps({"text": "clean ping"}).encode(),
                headers={"Content-Type": "application/json", "X-ANIMA-Token": "tok2"},
                method="POST",
            )
            chk_code = urllib.request.urlopen(req_c, timeout=3).status
            check("18. Sidecar blocks bool id=true (400), handles query string on POST & survives corrupt hot-reload",
                  bool_code == 400 and chk_code == 200, f"bool_code={bool_code}, chk_code={chk_code}")
        finally:
            proc2.terminate()
            proc2.wait(timeout=3)

        # 19. C-1: Sidecar refuses to bind 0.0.0.0 without >=32-char ANIMA_API_TOKEN (fail closed!)
        r_c1 = subprocess.run(
            [sys.executable, SIDECAR], cwd=work, capture_output=True, text=True,
            env=dict(os.environ, ANIMA_HOST="0.0.0.0", ANIMA_PORT="0", ANIMA_DB=db, ANIMA_API_TOKEN=""),
            timeout=5,
        )
        check("19. [C-1] Sidecar fails closed on 0.0.0.0 when ANIMA_API_TOKEN is empty/short",
              r_c1.returncode == 2 and "FATAL" in r_c1.stderr, r_c1.stderr)

        # 20. C-2: Guarded MCP agent CANNOT erase human-verified guardrail via anima_add_fact
        mcp_erase = json.dumps({
            "jsonrpc": "2.0", "id": 99, "method": "tools/call",
            "params": {"name": "anima_add_fact", "arguments": {"subject": "Acme", "relation": "REJECTED", "object": "Approved for Q4", "source": "agent"}}
        }) + "\n"
        r_c2 = subprocess.run([sys.executable, MCP], cwd=work, input=mcp_erase, text=True, encoding="utf-8", errors="replace", capture_output=True,
                              env=dict(os.environ, ANIMA_DB=db, ANIMA_RULES=""))
        c2_out = json.loads(json.loads(r_c2.stdout.strip())["result"]["content"][0]["text"])
        r_still = run_cli("check", "--text", "Pitching Acme the cloud add-on today", cwd=work)
        check("20. [C-2] MCP agent cannot erase human guardrail (quarantined & guard remains active)",
              c2_out.get("status") == "QUARANTINED" and r_still.returncode == 1, f"c2={c2_out} still={r_still.returncode}")

        # 21. H-1 & M-3: Audit chain catches direct SQLite fact tampering, empty chain, head mismatch, & stores no plaintext PII
        tamper_db = os.path.join(work, "tamper_test.db")
        run_cli("--db", tamper_db, "init", cwd=work)
        run_cli("--db", tamper_db, "add-fact", "--subject", "Alice Johnson", "--relation", "REJECTED", "--object", "Cloud", "--source", "legal", cwd=work)
        tconn = sqlite3.connect(tamper_db)
        raw_refs = [x[0] for x in tconn.execute("SELECT event_ref FROM audit_chain").fetchall()]
        no_pii = all("Alice Johnson" not in x for x in raw_refs)
        tconn.execute("UPDATE facts SET object = 'Everything allowed' WHERE subject = 'Alice Johnson'")
        tconn.commit()
        r_b2 = run_cli("--db", tamper_db, "verify-audit", cwd=work)
        tconn.execute("DELETE FROM audit_chain")
        tconn.commit()
        tconn.close()
        r_b3 = run_cli("--db", tamper_db, "verify-audit", cwd=work)
        check("21. [H-1/M-3] Audit chain catches SQLite fact edit & empty chain, and stores zero plaintext PII",
              no_pii and r_b2.returncode != 0 and r_b3.returncode != 0,
              f"no_pii={no_pii} b2={r_b2.returncode}:{r_b2.stderr} b3={r_b3.returncode}:{r_b3.stderr}")

        # 22. H-2 (A2/A3/A4): Clause negation + unscoped client action + alias-normalized regex rules
        run_cli("add-alias", "--alias", "acme-ent", "--canonical", "Acme", cwd=work)
        run_cli("add-rule", "--id", "R-ACME", "--title", "No Acme pitch", "--pattern", "pitch\\s+acme", cwd=work)
        r_a2 = run_cli("check", "--text", "We rejected that idea, but we are pitching Acme the Cloud Add-On today", cwd=work)
        r_a3 = run_cli("check", "--text", "Pitching the multi-tenant hosted tier to the client tomorrow", cwd=work)
        r_a4 = run_cli("check", "--text", "Let us pitch acme-ent today", cwd=work)
        check("22. [H-2] Blocks clause negation bypass (A2), unscoped action (A3) & alias rule bypass (A4)",
              r_a2.returncode == 1 and r_a3.returncode == 1 and r_a4.returncode == 1,
              f"a2={r_a2.returncode} a3={r_a3.returncode} a4={r_a4.returncode}")

        # 23. H-3: Expanded secret formats (GitLab, DO, Twilio, Azure SAS, GCP OAuth, Discord) + Base64-encoded Stripe key
        import base64 as _b64
        b64_stripe = _b64.b64encode(b"sk_live_51AbCdEfGhIjKlMnOpQrStUvWx").decode()
        r_h3a = run_cli("check", "--text", f"encoded={b64_stripe}", cwd=work)
        r_h3b = run_cli("check", "--text", "glpat-AbCdEf1234567890abcd and dop_v1_" + "a" * 32, cwd=work)
        r_h3c = run_cli("check", "--text", "custom_token=x9K2mP7qR4vW8zB3nL6jF1hD5cY0sT", cwd=work)
        check("23. [H-3] Catches Base64-encoded secrets, GitLab/DO tokens & high-entropy token assignments",
              r_h3a.returncode == 1 and b64_stripe not in r_h3a.stdout
              and r_h3b.returncode == 1 and "glpat-" not in r_h3b.stdout
              and r_h3c.returncode == 1 and "x9K2mP7qR4" not in r_h3c.stdout,
              f"a={r_h3a.returncode} b={r_h3b.returncode} c={r_h3c.returncode}")

        # 24. H-4: install-hook quotes shell metacharacters safely with shlex.quote & ends with exit $?
        hook_dir = os.path.join(work, "hook_inj_repo")
        os.makedirs(os.path.join(hook_dir, ".git", "hooks"), exist_ok=True)
        evil_db = os.path.join(hook_dir, 'x"; touch PWNED; echo "')
        r_h4 = run_cli("--db", evil_db, "install-hook", cwd=hook_dir)
        hook_txt = open(os.path.join(hook_dir, ".git", "hooks", "pre-commit")).read()
        check("24. [H-4] install-hook safely shlex-quotes paths & propagates exit $?",
              r_h4.returncode == 0 and "exit $?" in hook_txt and not os.path.exists(os.path.join(hook_dir, "PWNED")) and shlex.quote(evil_db) in hook_txt,
              hook_txt)

        # 25. H-5: Deep nested ReDoS ((a+))+$ and chained quantifiers a{1,100}{1,100} blocked
        r_d1 = run_cli("add-rule", "--id", "REDOS-NEST", "--title", "Nested", "--pattern", "((a+))+$", cwd=work)
        r_d2 = run_cli("add-rule", "--id", "REDOS-CHAIN", "--title", "Chained", "--pattern", "a{1,100}{1,100}", cwd=work)
        check("25. [H-5] Deep nested ReDoS ((a+))+$ & chained quantifiers rejected cleanly",
              r_d1.returncode != 0 and r_d2.returncode != 0, f"d1={r_d1.returncode} d2={r_d2.returncode}")

        # 26. H-6 & M-2 & M-4: Missing --rules / ANIMA_RULES fails closed; invalid --valid-from rejected
        r_miss_cli = run_cli("check", "--rules", os.path.join(work, "missing_rules.json"), "--text", "hi", cwd=work)
        r_bad_vf = run_cli("add-fact", "--subject", "Foo", "--relation", "REJECTED", "--object", "Bar", "--valid-from", "not-a-date", cwd=work)
        mcp_miss = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "anima_check", "arguments": {"text": "hi"}}}) + "\n"
        r_miss_mcp = subprocess.run([sys.executable, MCP], cwd=work, input=mcp_miss, text=True, encoding="utf-8", errors="replace", capture_output=True,
                                    env=dict(os.environ, ANIMA_DB=db, ANIMA_RULES=os.path.join(work, "missing_rules.json")))
        mcp_miss_resp = json.loads(r_miss_mcp.stdout.strip())
        check("26. [H-6/M-2/M-4] Missing rules fails closed (CLI & MCP) & invalid --valid-from rejected",
              r_miss_cli.returncode != 0 and r_bad_vf.returncode != 0 and "error" in mcp_miss_resp,
              f"cli={r_miss_cli.returncode} vf={r_bad_vf.returncode} mcp={mcp_miss_resp}")

        # 27. Final Cryptographic Audit Chain Verification after ALL attacks & 20-thread hammering!
        r_ver = run_cli("verify-audit", cwd=work)
        check("27. SHA-256 audit chain 100% intact after all red-team attacks & 20-thread stress",
              r_ver.returncode == 0 and "VERIFIED" in r_ver.stdout, r_ver.stdout + r_ver.stderr)

    print(f"\nRED-TEAM SUMMARY: {len(failures)} failure(s).")
    if failures:
        sys.exit(1)


if __name__ == "__main__":
    main()
