# ANIMA v1.8.0 — AI Agent Memory & Safety Engine

**Git-style version control, secret scrubbing, and deterministic guardrails for AI agents. Single SQLite file. Zero external dependencies. Pure Python 3 standard library.**

ANIMA sits inside your developer and AI agent workflows to:
1. **Version-control agent memory like Git** — Save tamper-evident snapshots (`mem-commit`), isolate risky runs on branches (`mem-branch`, `mem-checkout`), inspect exact changes (`mem-diff`), catch conflicts with 3-way merges (`mem-merge`), undo bad updates without erasing history (`mem-rollback`), and trace why an agent believed any fact (`mem-blame`).
2. **Scrub secrets first** — Redacts PEM private keys, Stripe (`sk_live_`), OpenAI (`sk-proj-`), Anthropic (`sk-ant-`), GCP (`AIza`), AWS (`AKIA`), GitHub PATs, JWTs, passwords, and Luhn-valid payment cards *before* saving or evaluating.
3. **Block repeat mistakes deterministically** — Enforces active bitemporal SQLite facts (`REJECTED`, `BLOCKED`, `FORBIDDEN`, `PROHIBITED`), word-boundary entity aliases (`payments-api` → `Payment Service`), offline `[SEMANTIC]` concept clusters, and custom regex rules.
4. **Quarantine unverified rumors & protect human guardrails** — Prevents agents from overwriting human-verified rules via MCP or chat claims.
5. **Log tamper-evident proofs** — Atomic `BEGIN IMMEDIATE` SQLite WAL SHA-256 hash chaining (`verify-audit` + `mem-verify`) with zero plaintext PII.

## Run Offline in 30 Seconds
```bash
python3 anima.py init
python3 anima.py add-fact --subject "Acme Corp" --relation REJECTED --object "Cloud Add-On" --source "Signed_MSA"
python3 anima.py mem-commit -m "Baseline customer rules" --author human

# Let an agent experiment on an isolated branch
python3 anima.py mem-checkout -b agent/experiment
python3 anima.py add-fact --subject "db" --relation host --object "wrong-staging.local" --source agent
python3 anima.py mem-commit -m "Agent staging update" --author agent

# Inspect changes, trace history, or safely roll back
python3 anima.py mem-diff main agent/experiment
python3 anima.py mem-checkout main
python3 anima.py mem-blame "Acme Corp" REJECTED
python3 anima.py mem-verify && python3 anima.py verify-audit

# Run all verification suites
python3 test_anima.py && python3 redteam_anima.py && python3 test_anima_git.py
```

## Connect to Cursor / Claude Desktop (Local MCP Server)
`anima_mcp.py` exposes 9 local stdio JSON-RPC 2.0 tools (`anima_check`, `anima_add_fact`, `anima_list_memory`, `anima_mem_commit`, `anima_mem_branch`, `anima_mem_checkout`, `anima_mem_diff`, `anima_mem_rollback`, `anima_mem_blame`) with zero open ports:
```json
{
  "mcpServers": {
    "anima-guard": {
      "command": "python3",
      "args": ["/path/to/anima/anima_mcp.py"],
      "env": {
        "ANIMA_DB": "/path/to/anima/.anima/memory.db",
        "ANIMA_RULES": "/path/to/anima/sample_data/rules.json"
      }
    }
  }
}
```

## Measured Performance (`benchmark/anima_bench_1m.py` & `test_anima_git.py`)
- **1,000,000 Live `anima.py` Engine Calls:** **100.00% pass rate** in 15.88 s (**62,972 ops/sec**), `p50 = 16.5 µs`, `p99 = 27.3 µs`, 67.3 MB peak RSS, and **53,757 tx/s** across 1,000 atomic SQLite WAL SHA-256 commits.
- **Memory Version Control (`mem_diff`, 200 ops over 40-fact commits):** **~2,050 ops/sec**, `p50 = 470.6 µs`, `p95 = 543.1 µs`, `p99 = 786.4 µs`, `72.9 KB` peak memory, `0` errors.

## Work With ANIMA
Need an **AI Workflow Intelligence Assessment ($300–$500, 3–5 days)** or a **Focused Pilot ($1,500–$3,000)** wired into your GitHub CI, Cursor/Claude agents, or private VPC? Reach out at `arnanandi77@gmail.com`.

## License
MIT License — see [LICENSE](LICENSE).
