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
RULES_PATH = os.environ.get("ANIMA_RULES", "sample_data/rules.json")
CONCEPTS_PATH = os.environ.get("ANIMA_CONCEPTS", "")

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
        "description": "List active verified facts currently protecting this workspace.",
        "inputSchema": {"type": "object", "properties": {}}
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
            rules = anima.load_all_rules(conn, RULES_PATH if os.path.exists(RULES_PATH) else None)
            fact_guards = anima.load_active_blocking_facts(conn)
            aliases = anima.load_aliases(conn)
            compiled_aliases = anima.compile_alias_matcher(aliases)
            text = str(arguments.get("text", ""))[:anima.MAX_FILE_BYTES]
            src = str(arguments.get("source", "mcp_agent"))[:40]
            leaks, conflicts, rumors = anima.analyze_text(
                conn, src, text, rules, fact_guards, aliases=aliases, compiled_aliases=compiled_aliases
            )
            return {
                "status": "BLOCKED" if (leaks or conflicts) else "CLEAN",
                "leaks": leaks,
                "conflicts": conflicts,
                "rumors": rumors,
            }
        elif name == "anima_add_fact":
            subj, _ = anima.scrub_text(str(arguments.get("subject", "")).strip())
            rel, _ = anima.scrub_text(str(arguments.get("relation", "")).strip().upper().replace(" ", "_"))
            obj, _ = anima.scrub_text(str(arguments.get("object", "")).strip())
            src, _ = anima.scrub_text(str(arguments.get("source", "mcp_verified")).strip() or "mcp_verified")
            if len(subj) < 2 or len(rel) < 2 or len(obj) < 2:
                raise ValueError("subject, relation, and object must each be at least 2 characters.")
            now = anima.utc_now()
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    "UPDATE facts SET superseded_at = ? WHERE subject = ? AND relation = ? AND superseded_at IS NULL",
                    (now, subj, rel),
                )
                conn.execute(
                    "INSERT INTO facts (subject, relation, object, source, valid_from, observed_at, superseded_at) VALUES (?, ?, ?, ?, ?, ?, NULL)",
                    (subj, rel, obj, src, now, now),
                )
                conn.execute("COMMIT;")
            except Exception:
                conn.execute("ROLLBACK;")
                raise
            h = anima.log_audit_event(conn, "MCP_FACT_SAVED", f"{subj}:{rel}")
            return {"status": "SAVED", "fact": f"{subj} --[{rel}]--> {obj}", "audit_hash": f"0x{h}"}
        elif name == "anima_list_memory":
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
