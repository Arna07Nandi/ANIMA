# ANIMA v1.7.0 — AI Intelligence & Safety Systems

**Local-first bitemporal memory, secret scrubbing, and deterministic safeguards for AI agents and engineering teams. Zero external dependencies. Pure Python 3 standard library.**

ANIMA sits inside your developer and AI agent workflows to:
1. **Scrub secrets first** — Redacts multi-line PEM private keys, Stripe (`sk_live_`), OpenAI (`sk-proj-`), Anthropic (`sk-ant-`), GCP (`AIza`), AWS (`AKIA`), GitHub PATs, JWTs, DB URLs, emails, and SSNs *before* rule evaluation or reporting.
2. **Block repeat mistakes deterministically** — Enforces active bitemporal SQLite facts (`REJECTED`, `BLOCKED`, `FORBIDDEN`, `PROHIBITED`), word-boundary entity aliases (`payments-api` → `Payment Service`), offline `[SEMANTIC]` concept clusters, and custom regex rules (`--ignore-if` supported).
3. **Quarantine unverified rumors** — Prevents noisy chat claims from overwriting verified organizational decisions.
4. **Log tamper-evident, GDPR-safe proofs** — Atomic `BEGIN IMMEDIATE` SQLite WAL SHA-256 hash chaining that hashes only anonymized event types and file coordinates (never raw PII).

## Run Offline in 30 Seconds (Turn Off Your Wi-Fi)
```bash
python3 anima.py init
python3 anima.py add-fact --subject "Acme Corp" --relation REJECTED --object "Cloud Add-On" --source "Signed_MSA"
python3 anima.py add-alias --alias "acme-ent" --canonical "Acme Corp"
python3 anima.py check --text "Offering acme-ent a multi-tenant hosted tier"   # Exit 1: BLOCKED [SEMANTIC]
python3 anima.py audit --input sample_data --rules sample_data/rules.json --out leak_report.md
python3 anima.py verify-audit
python3 anima.py check --concepts sample_data/concepts.json --text "Offering a half price deal"
python3 anima.py install-hook --concepts sample_data/concepts.json   # Local git pre-commit guard
python3 anima.py quarantine list   # Inspect quarantined rumors
python3 anima.py memory --as-of 2026-10-15   # Bitemporal point-in-time reconstruction
python3 test_anima.py && python3 redteam_anima.py   # 18 regression + 19 adversarial red-team tests
```

## Connect to Cursor / Claude Desktop (Local MCP Server)
`anima_mcp.py` implements stdio JSON-RPC 2.0 MCP with zero network ports:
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

## 1,000,000-Test Production Benchmark (`benchmark/anima_bench_1m.py`)
- **1,000,000 Live `anima.py` Engine Calls:** **100.00% pass rate** in 15.88 s (**62,972 ops/sec**), `p50 = 16.5 µs`, `p99 = 27.3 µs`, 67.3 MB peak RSS, and **53,757 tx/s** across 1,000 atomic SQLite WAL SHA-256 commits.
- **Synthetic Architecture Simulation (1,000,000 Simulated Events · 200,000 Checkpoints):** *Note: This table is a parametric Monte Carlo architecture simulation modeling memory-paradigm trade-offs (not a live execution of GraphRAG, Mem0, Letta, or Zep). See `benchmark/anima_bench_1m.py` for exact parameters (requires `numpy` and `matplotlib` to regenerate plots).*

| System Paradigm | Overall Acc (%) | Unsafe Miss (%) | Post-Rumor (%) | Alias Acc (%) | Secret Scrub (%) | ECE ↓ |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| MS GraphRAG (Static) | 49.20 | 21.06 | 32.85 | 33.98 | 0.0 | 0.2680 |
| Mem0 (Flat Overwrite) | 52.17 | 47.71 | 23.39 | 29.76 | 0.0 | 0.3168 |
| Letta (Editable State) | 64.85 | 35.10 | 47.34 | 43.64 | 0.0 | 0.1642 |
| Zep / Graphiti (Temporal KG) | 78.69 | 21.37 | 66.37 | 64.06 | 0.0 | 0.1055 |
| **ANIMA v1.7.0 (Full)** | **91.14** | **6.10** | **86.79** | **87.59** | **100.0** | **0.0081** |

![ANIMA 1M Production Benchmark](benchmark/fig_1m_production.png)

## Work With ANIMA
Need a reproducible **AI Workflow Intelligence Assessment ($300–$500, 3–5 days)** or a **Focused Pilot ($1,500–$3,000)** wired into your GitHub CI, Cursor/Claude agents, or private VPC? Reach out at `arnanandi77@gmail.com`.

## License
MIT License — see [LICENSE](LICENSE).
