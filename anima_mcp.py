#!/usr/bin/env python3
"""
ANIMA Zero-Dependency Local MCP Server (JSON-RPC 2.0 over stdio)
Exposes ANIMA's scrub-first guardrails and bitemporal memory directly to Cursor, Claude Desktop, and Claude Code.
"""
import json
import os
import sys

import anima

DB_PATH = os.environ.get("ANIMA_DB", ".anima/memory.db")
RULES_PATH = os.environ.get("ANIMA_RULES", "")
CONCEPTS_PATH = os.environ.get("ANIMA_CONCEPTS", "")
AGENT_WRITE_ENABLED = os.environ.get("ANIMA_AGENT_WRITE", "0").strip() == "1"

TOOLS = [
    {
        "name": "anima_check",
        "description": "Scrub secrets and check a proposed message, email, or code change against active ANIMA company rules and bitemporal memory.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Draft message, email, or code diff to verify"},
                "source": {"type": "string", "description": "Originating tool or channel (default: mcp_agent)"}
            },
            "required": ["text"]
        }
    },
    {
        "name": "anima_add_fact",
        "description": "Store a verified bitemporal company fact (auto-supersedes older conflicting values).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "subject": {"type": "string"},
                "relation": {"type": "string"},
                "object": {"type": "string"},
                "source": {"type": "string"}
            },
            "required": ["subject", "relation", "object"]
        }
    },
    {
        "name": "anima_list_memory",
        "description": "List active verified facts (or bitemporal point-in-time snapshot via optional as_of YYYY-MM-DD).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "as_of": {"type": "string", "description": "Optional ISO date (YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ) for bitemporal time-travel"}
            }
        }
    }
]


def handle_call(name, arguments):
    if not isinstance(arguments, dict):
        raise ValueError("Tool arguments must be a JSON object.")
    conn = anima.connect_db(DB_PATH)
    try:
        if name == "anima_check":
            if CONCEPTS_PATH:
                anima.load_custom_concepts(CONCEPTS_PATH)
            if RULES_PATH:
                rules = anima.load_all_rules(conn, RULES_PATH, required=True)
            else:
                default_r = "sample_data/rules.json"
                rules = anima.load_all_rules(conn, default_r if (os.path.exists(default_r) and not os.path.islink(default_r)) else None, required=False)
            fact_guards = anima.load_active_blocking_facts(conn)
            aliases = anima.load_aliases(conn)
            compiled_aliases = anima.compile_alias_matcher(aliases)
            raw_text = arguments.get("text")
            if not isinstance(raw_text, str):
                raise ValueError("'text' argument must be a string.")
            text = raw_text[:anima.MAX_FILE_BYTES]
            src = str(arguments.get("source", "mcp_agent"))[:40]
            clean_text, _ = anima.scrub_text(text)
            leaks, conflicts, rumors = anima.analyze_text(
                conn, src, text, rules, fact_guards, aliases=aliases, compiled_aliases=compiled_aliases
            )
            return {
                "status": "BLOCKED" if (leaks or conflicts) else "CLEAN",
                "clean_text": clean_text,
                "leaks": leaks,
                "conflicts": conflicts,
                "rumors": rumors,
            }
        elif name == "anima_add_fact":
            subj, _ = anima.scrub_text(str(arguments.get("subject", "")).strip())
            rel, _ = anima.scrub_text(str(arguments.get("relation", "")).strip().upper().replace(" ", "_"))
            obj, _ = anima.scrub_text(str(arguments.get("object", "")).strip())
            raw_src, _ = anima.scrub_text(str(arguments.get("source", "mcp_agent")).strip() or "mcp_agent")
            if len(subj) < 2 or len(rel) < 2 or len(obj) < 2:
                raise ValueError("subject, relation, and object must each be at least 2 characters.")
            now = anima.utc_now()
            agent_src = raw_src if raw_src.startswith("agent:") else f"agent:{raw_src}"
            # C-2: By default (ANIMA_AGENT_WRITE=0), agent fact submissions go to quarantine for human approval.
            # Even when ANIMA_AGENT_WRITE=1, an agent can NEVER supersede a human-verified (non-agent) fact.
            existing_human = conn.execute(
                "SELECT id FROM facts WHERE subject = ? AND relation = ? AND superseded_at IS NULL AND source NOT LIKE 'agent:%'",
                (subj, rel),
            ).fetchone()
            if (not AGENT_WRITE_ENABLED) or existing_human is not None:
                claim = f"{subj} --[{rel}]--> {obj} (proposed by {agent_src})"
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    cur = conn.execute(
                        "INSERT INTO quarantine (source, claim_text, status, created_at) VALUES (?, ?, 'PENDING', ?)",
                        (agent_src[:80], claim[:2000], now),
                    )
                    q_id = cur.lastrowid
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
                h = anima.log_audit_event(conn, "MCP_FACT_QUARANTINED", f"q#{q_id}:{subj}:{rel}")
                reason = "cannot supersede human-verified fact" if existing_human else "ANIMA_AGENT_WRITE=0 (quarantine-only default)"
                return {"status": "QUARANTINED", "quarantine_id": q_id, "reason": reason, "audit_hash": f"0x{h}"}
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    "UPDATE facts SET superseded_at = ? WHERE subject = ? AND relation = ? AND superseded_at IS NULL AND source LIKE 'agent:%'",
                    (now, subj, rel),
                )
                conn.execute(
                    "INSERT INTO facts (subject, relation, object, source, valid_from, observed_at, superseded_at) VALUES (?, ?, ?, ?, ?, ?, NULL)",
                    (subj, rel, obj, agent_src, now, now),
                )
                conn.execute("COMMIT;")
            except Exception:
                conn.execute("ROLLBACK;")
                raise
            f_digest = anima.compute_fact_digest(subj, rel, obj, agent_src, now)
            h = anima.log_audit_event(conn, "UNVERIFIED_AGENT_FACT", f"{subj}:{rel}", fact_digest=f_digest)
            return {"status": "SAVED", "fact": f"{subj} --[{rel}]--> {obj}", "source": agent_src, "audit_hash": f"0x{h}"}
        elif name == "anima_list_memory":
            as_of = arguments.get("as_of")
            if as_of is not None:
                if not isinstance(as_of, str):
                    raise ValueError("'as_of' must be a YYYY-MM-DD or ISO timestamp string.")
                rows = anima.query_facts(conn, as_of=as_of)
                return {
                    "as_of": anima.normalize_as_of(as_of),
                    "active_facts": [
                        {"id": r[0], "subject": r[1], "relation": r[2], "object": r[3], "source": r[4], "valid_from": r[5], "superseded_at": r[6]}
                        for r in rows
                    ],
                }
            rows = conn.execute(
                "SELECT id, subject, relation, object, source, valid_from FROM facts WHERE superseded_at IS NULL ORDER BY id DESC"
            ).fetchall()
            return {"active_facts": [
                {"id": r[0], "subject": r[1], "relation": r[2], "object": r[3], "source": r[4], "valid_from": r[5]}
                for r in rows
            ]}
        raise ValueError(f"Unknown tool: {name}")
    finally:
        conn.close()


def send_response(req_id, result=None, error=None):
    msg = {"jsonrpc": "2.0", "id": req_id}
    if error is not None:
        msg["error"] = error
    else:
        msg["result"] = result
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def main():
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(req, dict):
            continue
        req_id = req.get("id")
        method = req.get("method")
        if method == "initialize":
            send_response(req_id, {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "anima-local-mcp", "version": anima.__version__}
            })
        elif method == "ping":
            send_response(req_id, {})
        elif method == "tools/list":
            send_response(req_id, {"tools": TOOLS})
        elif method == "tools/call":
            params = req.get("params", {})
            try:
                out = handle_call(params.get("name"), params.get("arguments", {}))
                send_response(req_id, {"content": [{"type": "text", "text": json.dumps(out)}]})
            except Exception as exc:
                send_response(req_id, error={"code": -32000, "message": str(exc)})
        elif req_id is not None:
            send_response(req_id, error={"code": -32601, "message": f"Method not found: {method}"})


if __name__ == "__main__":
    main()
