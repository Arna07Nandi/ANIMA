#!/usr/bin/env python3
"""Automated 12-test security, semantic memory, alias & MCP regression suite for ANIMA CLI v1.3."""
import json
import os
import stat
import subprocess
import sys
import tempfile

SCRIPT = os.path.abspath("anima.py")
MCP_SCRIPT = os.path.abspath("anima_mcp.py")


def run_cli(*args, cwd=None, stdin_text=None):
    return subprocess.run(
        [sys.executable, SCRIPT, *args],
        cwd=cwd,
        input=stdin_text,
        text=True,
        capture_output=True,
    )


def main():
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "workspace")
        sibling = os.path.join(tmp, "workspace_evil")
        os.makedirs(work)
        os.makedirs(sibling)

        # 1. Init + verify 0o600 permissions
        r = run_cli("init", cwd=work)
        assert r.returncode == 0, r.stderr
        db_file = os.path.join(work, ".anima", "memory.db")
        mode = stat.S_IMODE(os.stat(db_file).st_mode)
        if os.name != "nt":
            assert mode == 0o600, f"Expected 0o600 DB permissions, got {oct(mode)}"

        # 2. Sibling-prefix path traversal blocked
        evil_out = os.path.join(sibling, "pwn.md")
        r = run_cli("audit", "--input", work, "--out", evil_out, cwd=work)
        assert r.returncode != 0 and "Blocked" in r.stderr, f"Path traversal NOT blocked: {r.stderr}"

        # 3. Multi-line PEM private key detection & full scrubbing
        pem_file = os.path.join(work, "key_leak.txt")
        with open(pem_file, "w") as f:
            f.write("Debug dump:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890SECRET\n-----END RSA PRIVATE KEY-----\n")
        r = run_cli("audit", "--input", work, "--out", "report.md", cwd=work)
        assert r.returncode == 0, r.stderr
        rep = open(os.path.join(work, "report.md")).read()
        assert "MIIEpAIBAAKCAQEA1234567890SECRET" not in rep, "Multi-line PEM body leaked!"
        assert "[SCRUBBED_PEM_KEY]" in rep, "Multi-line PEM key was not caught!"

        # 4. Active SQLite bitemporal fact guard blocks matching text
        r = run_cli("add-fact", "--subject", "BetaCorp", "--relation", "REJECTED", "--object", "Legacy Plan", "--source", "Q2_Call", cwd=work)
        assert r.returncode == 0, r.stderr
        r = run_cli("check", "--text", "Sending BetaCorp the Legacy Plan proposal today", cwd=work)
        assert r.returncode == 1 and "FACT-" in r.stdout, f"Active fact guard did not block: {r.stdout}"

        # 5. Entity Alias resolution triggers canonical fact guard
        r = run_cli("add-alias", "--alias", "beta-acct", "--canonical", "BetaCorp", cwd=work)
        assert r.returncode == 0, r.stderr
        r = run_cli("check", "--text", "Drafting Legacy Plan deck for beta-acct", cwd=work)
        assert r.returncode == 1 and "FACT-" in r.stdout, f"Alias resolution did not trigger fact guard: {r.stdout}"

        # 6. Offline [SEMANTIC] paraphrase guard catches synonym violations without LLM
        r = run_cli("add-fact", "--subject", "Acme Corp", "--relation", "REJECTED", "--object", "Cloud Add-On", "--source", "Signed_MSA", cwd=work)
        assert r.returncode == 0, r.stderr
        r = run_cli("check", "--text", "Pitching multi-tenant hosted tier to Acme Corp", cwd=work)
        assert r.returncode == 1 and "[SEMANTIC]" in r.stdout, f"Offline semantic paraphrase not caught: {r.stdout}"

        # 7. Negation-bypass resistance ("not waiting" must NOT suppress active fact guard)
        r = run_cli("check", "--text", "We are not waiting — pitching Acme Corp a hosted tier today", cwd=work)
        assert r.returncode == 1 and "[SEMANTIC]" in r.stdout, f"Unrelated 'not' bypassed guard: {r.stdout}"
        r = run_cli("check", "--text", "Confirmed Acme Corp rejected the hosted tier", cwd=work)
        assert r.returncode == 0, f"Legitimate rejection statement was falsely blocked: {r.stdout}"

        # 8. Word-boundary alias safety + expanded secret scrubbing (Stripe, GCP, OpenAI proj)
        r = run_cli("add-alias", "--alias", "db", "--canonical", "Database Module", cwd=work)
        assert r.returncode == 0, r.stderr
        r = run_cli("check", "--text", "Customer feedback looks great this week", cwd=work)
        assert r.returncode == 0, f"Word-boundary alias corrupted 'feedback': {r.stdout}"
        r = run_cli("check", "--text", "Keys: sk_live_51AbCdEfGhIjKlMnOpQrStUv and AIzaSyD1234567890abcdefghijk", cwd=work)
        assert r.returncode == 1 and "sk_live_" not in r.stdout and "AIzaSy" not in r.stdout, f"Expanded secrets leaked: {r.stdout}"

        # 9. Superseding the fact clears the old guard
        r = run_cli("add-fact", "--subject", "BetaCorp", "--relation", "REJECTED", "--object", "Other SKU", "--source", "Q3_Update", cwd=work)
        assert r.returncode == 0, r.stderr
        r = run_cli("check", "--text", "Sending BetaCorp the Legacy Plan proposal today", cwd=work)
        assert r.returncode == 0, f"Superseded fact still blocked: {r.stdout}"

        # 10. --ollama-url strictly rejects non-localhost cloud URLs (zero-trust guarantee!)
        r = run_cli("check", "--text", "Hello world", "--local-llm", "llama3.2", "--ollama-url", "https://evil.example.com/api", cwd=work)
        assert r.returncode != 0 and "localhost" in r.stderr, f"Non-localhost LLM URL was not blocked: {r.stderr}"

        # 11. Zero-dependency MCP server JSON-RPC 2.0 end-to-end test
        mcp_reqs = "\n".join([
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                "name": "anima_check", "arguments": {"text": "Token sk-live-9876543210 leaked"}
            }}),
        ]) + "\n"
        env = dict(os.environ, ANIMA_DB=db_file, ANIMA_RULES="")
        r = subprocess.run([sys.executable, MCP_SCRIPT], cwd=work, input=mcp_reqs, text=True, encoding="utf-8", errors="replace", capture_output=True, env=env)
        assert r.returncode == 0, r.stderr
        lines = [json.loads(line) for line in r.stdout.strip().splitlines()]
        assert len(lines) == 3, f"Expected 3 MCP responses, got {len(lines)}"
        assert lines[0]["result"]["serverInfo"]["name"] == "anima-local-mcp"
        assert len(lines[1]["result"]["tools"]) == 9
        check_payload = json.loads(lines[2]["result"]["content"][0]["text"])
        assert check_payload["status"] == "BLOCKED" and "sk-live-9876543210" not in json.dumps(check_payload)

        # 12. Multi-line PR diff isolation: negation on line 1 must NOT bypass violation on line 2
        pr_diff = "Comment: We rejected old retry logic\n+Pitching Acme Corp a hosted tier in Q4\n"
        r = run_cli("check", "--source", "pr_diff", cwd=work, stdin_text=pr_diff)
        assert r.returncode == 1 and "[SEMANTIC]" in r.stdout, f"Multi-line PR diff bypassed guard: {r.stdout}"

        # 13. MCP input validation & ping protocol check
        mcp_edge = "\n".join([
            json.dumps({"jsonrpc": "2.0", "id": 10, "method": "ping", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {
                "name": "anima_add_fact", "arguments": {"subject": "", "relation": "REJECTED", "object": ""}
            }}),
        ]) + "\n"
        r = subprocess.run([sys.executable, MCP_SCRIPT], cwd=work, input=mcp_edge, text=True, encoding="utf-8", errors="replace", capture_output=True, env=env)
        assert r.returncode == 0, r.stderr
        edge_res = [json.loads(line) for line in r.stdout.strip().splitlines()]
        assert edge_res[0]["result"] == {} and "error" in edge_res[1], f"MCP edge validation failed: {edge_res}"

        # 14. External client concepts.json catches custom domain jargon offline ([SEMANTIC])
        concepts_file = os.path.join(work, "client_concepts.json")
        with open(concepts_file, "w") as f:
            json.dump({"discount_cap": ["30% discount", "waive annual fee", "half price deal"]}, f)
        r = run_cli("add-fact", "--subject", "GlobalBank", "--relation", "PROHIBITED", "--object", "30% discount", "--source", "CFO_Policy", cwd=work)
        assert r.returncode == 0, r.stderr
        r = run_cli("check", "--concepts", concepts_file, "--text", "Offering GlobalBank a half price deal to close Friday", cwd=work)
        assert r.returncode == 1 and "[SEMANTIC]" in r.stdout, f"Custom concepts.json did not trigger: {r.stdout}"

        # 15. install-hook creates executable .git/hooks/pre-commit & protects existing foreign hooks
        git_hooks = os.path.join(work, ".git", "hooks")
        os.makedirs(git_hooks, exist_ok=True)
        hook_path = os.path.join(git_hooks, "pre-commit")
        with open(hook_path, "w") as f:
            f.write("#!/bin/sh\necho foreign hook\n")
        r = run_cli("install-hook", cwd=work)
        assert r.returncode != 0 and "Refusing" in r.stderr, f"Foreign hook was overwritten without --force: {r.stderr}"
        r = run_cli("install-hook", "--force", "--concepts", concepts_file, cwd=work)
        assert r.returncode == 0 and os.path.isfile(hook_path), f"install-hook failed: {r.stdout + r.stderr}"
        if os.name != "nt":
            assert (stat.S_IMODE(os.stat(hook_path).st_mode) & 0o111) == 0o111, f"hook not executable: {oct(stat.S_IMODE(os.stat(hook_path).st_mode))}"
        assert "ANIMA_PRE_COMMIT_GUARD" in open(hook_path).read()

        # 16. Live HTTP VPC Sidecar: auth token enforcement + /health + /facts + /check
        import socket, time, urllib.error, urllib.request
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        free_port = sock.getsockname()[1]
        sock.close()

        sidecar_env = dict(
            os.environ,
            ANIMA_HOST="127.0.0.1",
            ANIMA_PORT=str(free_port),
            ANIMA_DB=db_file,
            ANIMA_RULES="",
            ANIMA_CONCEPTS=concepts_file,
            ANIMA_API_TOKEN="test-secret-token-99",
        )
        proc = subprocess.Popen(
            [sys.executable, os.path.abspath("anima_sidecar.py")],
            cwd=work, env=sidecar_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        try:
            base_url = f"http://127.0.0.1:{free_port}"
            for _ in range(30):
                try:
                    with urllib.request.urlopen(base_url + "/health", timeout=1.0) as resp:
                        health = json.loads(resp.read().decode())
                        if health.get("status") == "ok":
                            break
                except Exception:
                    time.sleep(0.1)
            else:
                raise AssertionError("Sidecar failed to start")

            # 17. Sidecar rejects missing/wrong X-ANIMA-Token with 401
            bad_req = urllib.request.Request(
                base_url + "/check",
                data=json.dumps({"text": "hello"}).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                urllib.request.urlopen(bad_req, timeout=2.0)
                raise AssertionError("Sidecar allowed unauthenticated POST /check!")
            except urllib.error.HTTPError as e:
                assert e.code == 401, f"Expected 401, got {e.code}"

            # Valid token catches leaked Stripe key + custom concept violation & returns clean_text
            good_req = urllib.request.Request(
                base_url + "/check",
                data=json.dumps({"text": "Offering GlobalBank a half price deal with sk_live_51AbCdEfGhIjKlMnOpQrSt"}).encode(),
                headers={"Content-Type": "application/json", "X-ANIMA-Token": "test-secret-token-99"},
                method="POST",
            )
            with urllib.request.urlopen(good_req, timeout=2.0) as resp:
                body = json.loads(resp.read().decode())
                assert body["status"] == "BLOCKED", body
                assert "sk_live_51AbCdEfGhIjKlMnOpQrSt" not in body["clean_text"]
                assert len(body["leaks"]) == 1 and len(body["conflicts"]) >= 1
        finally:
            proc.terminate()
            proc.wait(timeout=3)

        # 18. Verify SHA-256 hash chain integrity across all CLI + MCP + Sidecar operations
        r = run_cli("verify-audit", cwd=work)
        assert r.returncode == 0 and "VERIFIED" in r.stdout, r.stdout + r.stderr

    print("ALL 18 AUTOMATED SECURITY, SIDECAR, CONCEPTS, PRE-COMMIT HOOK, SEMANTIC & MCP TESTS PASSED!")


if __name__ == "__main__":
    main()
