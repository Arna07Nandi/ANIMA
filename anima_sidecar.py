#!/usr/bin/env python3
"""
ANIMA v1.6.0 — Zero-Dependency Local/VPC HTTP Sidecar (Python 3 Stdlib Only)
Upgrades in v1.6.0:
  - Thread-safe live hot-reloading of rules.json and concepts.json via mtime tracking
  - Authenticated GET /facts?as_of=YYYY-MM-DD (bitemporal time-travel endpoint)
  - Authenticated GET /quarantine (pending rumor queue inspection)
  - Strict input validation, 1 MB payload cap, and constant-time X-ANIMA-Token auth
"""
import hmac
import json
import os
import signal
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import anima

HOST = os.environ.get("ANIMA_HOST", "127.0.0.1")
PORT = int(os.environ.get("ANIMA_PORT", "8088"))
DB_PATH = os.environ.get("ANIMA_DB", ".anima/memory.db")
RULES_PATH = os.environ.get("ANIMA_RULES", "")
CONCEPTS_PATH = os.environ.get("ANIMA_CONCEPTS", "")
API_TOKEN = os.environ.get("ANIMA_API_TOKEN", "")
ALLOW_BACKDATE = os.environ.get("ANIMA_ALLOW_BACKDATE", "0").strip() == "1"
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
MAX_BODY_BYTES = 1 * 1024 * 1024  # 1 MB per HTTP request

_RELOAD_LOCK = threading.Lock()
_DB_WRITE_LOCK = threading.Lock()
_LAST_CONCEPTS_MTIME = None
_LAST_RULES_MTIME = None
_CACHED_FILE_RULES = []


def get_fresh_rules(conn):
    """Thread-safe mtime-cached loader for rules.json merged with SQLite rules."""
    global _LAST_RULES_MTIME, _CACHED_FILE_RULES
    db_rules = anima.load_all_rules(conn, None)
    if not RULES_PATH or not os.path.exists(RULES_PATH) or os.path.islink(RULES_PATH):
        return db_rules
    try:
        mtime = os.path.getmtime(RULES_PATH)
    except OSError:
        return db_rules
    if mtime != _LAST_RULES_MTIME:
        with _RELOAD_LOCK:
            if mtime != _LAST_RULES_MTIME:
                try:
                    _CACHED_FILE_RULES = anima.load_all_rules(conn, RULES_PATH)
                    _LAST_RULES_MTIME = mtime
                except (OSError, ValueError, json.JSONDecodeError) as exc:
                    sys.stderr.write(f"[anima-sidecar] Warning: skipped invalid rules.json reload ({exc})\n")
    seen = {r["id"] for r in db_rules}
    merged = list(db_rules)
    for r in _CACHED_FILE_RULES:
        if r["id"] not in seen:
            merged.append(r)
    return merged


def ensure_concepts_fresh():
    """Thread-safe hot-reload of external concepts.json whenever its mtime changes."""
    global _LAST_CONCEPTS_MTIME
    if not CONCEPTS_PATH or not os.path.exists(CONCEPTS_PATH) or os.path.islink(CONCEPTS_PATH):
        return False
    try:
        mtime = os.path.getmtime(CONCEPTS_PATH)
    except OSError:
        return False
    if mtime == _LAST_CONCEPTS_MTIME:
        return False
    with _RELOAD_LOCK:
        if mtime != _LAST_CONCEPTS_MTIME:
            try:
                anima.load_custom_concepts(CONCEPTS_PATH)
                _LAST_CONCEPTS_MTIME = mtime
                return True
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                sys.stderr.write(f"[anima-sidecar] Warning: skipped invalid concepts.json reload ({exc})\n")
                return False
    return False


class AnimaSidecarHandler(BaseHTTPRequestHandler):
    server_version = "ANIMA-Sidecar"

    def log_message(self, format, *args):
        sys.stderr.write(f"[anima-sidecar] {self.address_string()} - {format % args}\n")

    def _send_json(self, code, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        if code in (400, 401, 413):
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(body)

    def _check_auth(self):
        if not API_TOKEN:
            return True
        provided = self.headers.get("X-ANIMA-Token", "")
        if not hmac.compare_digest(provided, API_TOKEN):
            self._send_json(401, {"error": "Unauthorized: invalid or missing X-ANIMA-Token"})
            return False
        return True

    def _read_json_body(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length"})
            return None
        if length <= 0 or length > MAX_BODY_BYTES:
            self._send_json(413 if length > MAX_BODY_BYTES else 400, {"error": "Payload empty or exceeds 1 MB cap"})
            return None
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "Malformed JSON body"})
            return None
        if not isinstance(data, dict):
            self._send_json(400, {"error": "JSON body must be an object"})
            return None
        return data

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        route = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if route == "/health":
            conn = anima.connect_db(DB_PATH, init_schema=False)
            try:
                active = conn.execute("SELECT COUNT(*) FROM facts WHERE superseded_at IS NULL").fetchone()[0]
                pending_q = conn.execute("SELECT COUNT(*) FROM quarantine WHERE status = 'PENDING'").fetchone()[0]
            finally:
                conn.close()
            self._send_json(200, {
                "status": "ok",
                "version": anima.__version__,
                "active_facts": active,
                "pending_quarantine": pending_q,
            })
            return

        if route == "/facts":
            if not self._check_auth():
                return
            as_of = qs.get("as_of", [None])[0]
            conn = anima.connect_db(DB_PATH, init_schema=False)
            try:
                try:
                    rows = anima.query_facts(conn, as_of=as_of)
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
                self._send_json(200, {
                    "as_of": anima.normalize_as_of(as_of) if as_of else None,
                    "facts": [
                        {
                            "id": r[0], "subject": r[1], "relation": r[2], "object": r[3],
                            "source": r[4], "valid_from": r[5], "superseded_at": r[6],
                        }
                        for r in rows
                    ],
                })
            finally:
                conn.close()
            return

        if route == "/quarantine":
            if not self._check_auth():
                return
            conn = anima.connect_db(DB_PATH, init_schema=False)
            try:
                rows = conn.execute(
                    "SELECT id, status, source, claim_text, created_at, reviewed_by "
                    "FROM quarantine WHERE status = 'PENDING' ORDER BY id DESC LIMIT 200"
                ).fetchall()
                self._send_json(200, {
                    "pending": [
                        {"id": r[0], "status": r[1], "source": r[2], "claim_text": r[3], "created_at": r[4], "reviewed_by": r[5]}
                        for r in rows
                    ]
                })
            finally:
                conn.close()
            return

        if route == "/mem/branches":
            if not self._check_auth():
                return
            import anima_git
            conn = anima.connect_db(DB_PATH, init_schema=False)
            try:
                self._send_json(200, anima_git.mem_branch(conn, utc_now_fn=anima.utc_now, audit_fn=anima.log_audit_event))
            finally:
                conn.close()
            return

        if route == "/mem/log":
            if not self._check_auth():
                return
            import anima_git
            ref = qs.get("ref", [None])[0]
            try:
                limit = int(qs.get("limit", ["20"])[0])
            except ValueError:
                self._send_json(400, {"error": "'limit' must be an integer"})
                return
            conn = anima.connect_db(DB_PATH, init_schema=False)
            try:
                self._send_json(200, {"commits": anima_git.mem_log(conn, ref=ref, limit=limit, utc_now_fn=anima.utc_now)})
            except anima_git.MemoryGitError as exc:
                self._send_json(400, {"error": str(exc)})
            finally:
                conn.close()
            return

        if route == "/mem/diff":
            if not self._check_auth():
                return
            import anima_git
            ref_a = qs.get("ref_a", [None])[0]
            ref_b = qs.get("ref_b", ["WORKTREE"])[0]
            if not ref_a:
                self._send_json(400, {"error": "'ref_a' query param is required"})
                return
            conn = anima.connect_db(DB_PATH, init_schema=False)
            try:
                self._send_json(200, anima_git.mem_diff(conn, ref_a, ref_b, utc_now_fn=anima.utc_now))
            except anima_git.MemoryGitError as exc:
                self._send_json(400, {"error": str(exc)})
            finally:
                conn.close()
            return

        if route == "/mem/blame":
            if not self._check_auth():
                return
            import anima_git
            subj = qs.get("subject", [None])[0]
            rel = qs.get("relation", [None])[0]
            ref = qs.get("ref", [None])[0]
            if not subj or not rel:
                self._send_json(400, {"error": "'subject' and 'relation' query params are required"})
                return
            conn = anima.connect_db(DB_PATH, init_schema=False)
            try:
                self._send_json(200, {"events": anima_git.mem_blame(conn, subj, rel, ref=ref, utc_now_fn=anima.utc_now)})
            except anima_git.MemoryGitError as exc:
                self._send_json(400, {"error": str(exc)})
            finally:
                conn.close()
            return

        if route == "/mem/verify":
            if not self._check_auth():
                return
            import anima_git
            conn = anima.connect_db(DB_PATH, init_schema=False)
            try:
                self._send_json(200, anima_git.mem_verify(conn, utc_now_fn=anima.utc_now))
            except anima_git.MemoryIntegrityError as exc:
                self._send_json(409, {"ok": False, "error": str(exc)})
            finally:
                conn.close()
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self):
        if not self._check_auth():
            return
        data = self._read_json_body()
        if data is None:
            return

        conn = anima.connect_db(DB_PATH, init_schema=False)
        try:
            route = urllib.parse.urlparse(self.path).path
            if route == "/check":
                ensure_concepts_fresh()
                rules = get_fresh_rules(conn)
                fact_guards = anima.load_active_blocking_facts(conn)
                aliases = anima.load_aliases(conn)
                compiled_aliases = anima.compile_alias_matcher(aliases)
                raw_text = data.get("text", "")
                if not isinstance(raw_text, str):
                    self._send_json(400, {"error": "'text' field must be a string"})
                    return
                source = str(data.get("source", "http_sidecar"))[:40]
                clean_text, _ = anima.scrub_text(raw_text)
                with _DB_WRITE_LOCK:
                    leaks, conflicts, rumors = anima.analyze_text(
                        conn, source, raw_text, rules, fact_guards,
                        aliases=aliases, compiled_aliases=compiled_aliases
                    )
                self._send_json(200, {
                    "status": "BLOCKED" if (leaks or conflicts) else "CLEAN",
                    "clean_text": clean_text,
                    "leaks": leaks,
                    "conflicts": conflicts,
                    "rumors": rumors,
                })
                return

            if route == "/facts":
                for k in ("subject", "relation", "object"):
                    if not isinstance(data.get(k), str):
                        self._send_json(400, {"error": f"'{k}' must be a non-empty string"})
                        return
                subj, _ = anima.scrub_text(data["subject"].strip())
                rel, _ = anima.scrub_text(data["relation"].strip().upper().replace(" ", "_"))
                obj, _ = anima.scrub_text(data["object"].strip())
                src, _ = anima.scrub_text(str(data.get("source", "api_verified")).strip() or "api_verified")
                if len(subj) < 2 or len(rel) < 2 or len(obj) < 2:
                    self._send_json(400, {"error": "subject, relation, and object must each be >= 2 chars"})
                    return
                now = anima.utc_now()
                valid_from = data.get("valid_from")
                if valid_from is not None:
                    try:
                        valid_from = anima.normalize_as_of(valid_from)
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    if valid_from < now and not ALLOW_BACKDATE:
                        self._send_json(403, {"error": "Backdating valid_from requires ANIMA_ALLOW_BACKDATE=1"})
                        return
                else:
                    valid_from = now
                with _DB_WRITE_LOCK:
                    conn.execute("BEGIN IMMEDIATE;")
                    try:
                        conn.execute(
                            "UPDATE facts SET superseded_at = CASE WHEN valid_from > ? THEN valid_from ELSE ? END "
                            "WHERE subject = ? AND relation = ? AND superseded_at IS NULL",
                            (valid_from, valid_from, subj, rel),
                        )
                        conn.execute(
                            "INSERT INTO facts (subject, relation, object, source, valid_from, observed_at, superseded_at) VALUES (?, ?, ?, ?, ?, ?, NULL)",
                            (subj, rel, obj, src, valid_from, now),
                        )
                        conn.execute("COMMIT;")
                    except Exception:
                        conn.execute("ROLLBACK;")
                        raise
                    f_digest = anima.compute_fact_digest(subj, rel, obj, src, valid_from)
                    h = anima.log_audit_event(conn, "API_FACT_SAVED", f"{subj}:{rel}", fact_digest=f_digest)
                self._send_json(201, {"status": "SAVED", "fact": f"{subj} --[{rel}]--> {obj}", "audit_hash": f"0x{h}"})
                return

            if route == "/quarantine/promote":
                qid = data.get("id")
                if isinstance(qid, bool) or not isinstance(qid, int) or qid <= 0:
                    self._send_json(400, {"error": "'id' must be a positive integer"})
                    return
                for k in ("subject", "relation", "object", "approved_by"):
                    if not isinstance(data.get(k), str) or len(data[k].strip()) < 2:
                        self._send_json(400, {"error": f"'{k}' must be a string >= 2 chars"})
                        return
                subj, _ = anima.scrub_text(data["subject"].strip())
                rel, _ = anima.scrub_text(data["relation"].strip().upper().replace(" ", "_"))
                obj, _ = anima.scrub_text(data["object"].strip())
                rev, _ = anima.scrub_text(data["approved_by"].strip())
                now = anima.utc_now()
                with _DB_WRITE_LOCK:
                    conn.execute("BEGIN IMMEDIATE;")
                    try:
                        cur = conn.execute(
                            "UPDATE quarantine SET status='PROMOTED', reviewed_at=?, reviewed_by=? WHERE id=? AND status='PENDING'",
                            (now, rev, qid),
                        )
                        if cur.rowcount != 1:
                            conn.execute("ROLLBACK;")
                            self._send_json(409, {"error": f"Quarantine item Q#{qid} not found or already reviewed"})
                            return
                        conn.execute(
                            "UPDATE facts SET superseded_at=? WHERE subject=? AND relation=? AND superseded_at IS NULL",
                            (now, subj, rel),
                        )
                        conn.execute(
                            "INSERT INTO facts (subject,relation,object,source,valid_from,observed_at,superseded_at) VALUES (?,?,?,?,?,?,NULL)",
                            (subj, rel, obj, f"quarantine#{qid}:approved_by:{rev}", now, now),
                        )
                        conn.execute("COMMIT;")
                    except Exception:
                        conn.execute("ROLLBACK;")
                        raise
                    f_digest = anima.compute_fact_digest(subj, rel, obj, f"quarantine#{qid}:approved_by:{rev}", now)
                    h = anima.log_audit_event(conn, "API_QUARANTINE_PROMOTED", f"Q#{qid}:{subj}:{rel}", fact_digest=f_digest)
                self._send_json(200, {"status": "PROMOTED", "id": qid, "fact": f"{subj} --[{rel}]--> {obj}", "audit_hash": f"0x{h}"})
                return

            if route == "/quarantine/dismiss":
                qid = data.get("id")
                rev_raw = data.get("reviewed_by", "")
                if isinstance(qid, bool) or not isinstance(qid, int) or qid <= 0 or not isinstance(rev_raw, str) or len(rev_raw.strip()) < 2:
                    self._send_json(400, {"error": "'id' (int) and 'reviewed_by' (>=2 chars) required"})
                    return
                rev, _ = anima.scrub_text(rev_raw.strip())
                now = anima.utc_now()
                with _DB_WRITE_LOCK:
                    conn.execute("BEGIN IMMEDIATE;")
                    try:
                        cur = conn.execute(
                            "UPDATE quarantine SET status='DISMISSED', reviewed_at=?, reviewed_by=? WHERE id=? AND status='PENDING'",
                            (now, rev, qid),
                        )
                        if cur.rowcount != 1:
                            conn.execute("ROLLBACK;")
                            self._send_json(409, {"error": f"Quarantine item Q#{qid} not found or already reviewed"})
                            return
                        conn.execute("COMMIT;")
                    except Exception:
                        conn.execute("ROLLBACK;")
                        raise
                    h = anima.log_audit_event(conn, "API_QUARANTINE_DISMISSED", f"Q#{qid}")
                self._send_json(200, {"status": "DISMISSED", "id": qid, "audit_hash": f"0x{h}"})
                return

            if route == "/mem/commit":
                import anima_git
                msg = data.get("message")
                author = data.get("author", "sidecar")
                if not isinstance(msg, str) or not msg.strip():
                    self._send_json(400, {"error": "'message' (non-empty string) required"})
                    return
                with _DB_WRITE_LOCK:
                    try:
                        res = anima_git.mem_commit(
                            conn, msg, author=str(author), allow_empty=(data.get("allow_empty") is True),
                            utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
                        )
                    except anima_git.MemoryGitError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                self._send_json(200, res)
                return

            if route == "/mem/branch":
                import anima_git
                name = data.get("name")
                delete = data.get("delete")
                with _DB_WRITE_LOCK:
                    try:
                        res = anima_git.mem_branch(
                            conn, name=name, start_ref=data.get("start_ref"), delete=delete,
                            utc_now_fn=anima.utc_now, audit_fn=anima.log_audit_event,
                        )
                    except anima_git.MemoryGitError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                self._send_json(200, res)
                return

            if route == "/mem/checkout":
                import anima_git
                branch = data.get("branch")
                if not isinstance(branch, str) or not branch.strip():
                    self._send_json(400, {"error": "'branch' (string) required"})
                    return
                with _DB_WRITE_LOCK:
                    try:
                        res = anima_git.mem_checkout(
                            conn, branch, create=(data.get("create") is True),
                            force=(data.get("force") is True),
                            allow_human_overwrite=(bool(API_TOKEN) and os.environ.get("ANIMA_ALLOW_HTTP_ADMIN_OVERWRITE") == "1" and (data.get("allow_human_overwrite") is True)),
                            utc_now_fn=anima.utc_now, audit_fn=anima.log_audit_event,
                        )
                    except anima_git.HumanGuardrailError as exc:
                        self._send_json(403, {"error": str(exc)})
                        return
                    except anima_git.DirtyMemoryError as exc:
                        self._send_json(409, {"error": str(exc)})
                        return
                    except anima_git.MemoryGitError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                self._send_json(200, res)
                return

            if route == "/mem/merge":
                import anima_git
                branch = data.get("branch")
                if not isinstance(branch, str) or not branch.strip():
                    self._send_json(400, {"error": "'branch' (string) required"})
                    return
                with _DB_WRITE_LOCK:
                    try:
                        res = anima_git.mem_merge(
                            conn, branch, strategy=str(data.get("strategy", "fail")),
                            author=str(data.get("author", "sidecar")),
                            message=data.get("message"),
                            allow_human_overwrite=(bool(API_TOKEN) and os.environ.get("ANIMA_ALLOW_HTTP_ADMIN_OVERWRITE") == "1" and (data.get("allow_human_overwrite") is True)),
                            utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
                        )
                    except anima_git.MergeConflictError as exc:
                        self._send_json(409, {"error": str(exc), "conflicts": exc.conflicts})
                        return
                    except anima_git.HumanGuardrailError as exc:
                        self._send_json(403, {"error": str(exc)})
                        return
                    except anima_git.MemoryGitError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                self._send_json(200, res)
                return

            if route == "/mem/rollback":
                import anima_git
                target = data.get("target")
                if not isinstance(target, str) or not target.strip():
                    self._send_json(400, {"error": "'target' (string) required"})
                    return
                with _DB_WRITE_LOCK:
                    try:
                        res = anima_git.mem_rollback(
                            conn, target, author=str(data.get("author", "sidecar")),
                            message=data.get("message"),
                            allow_human_overwrite=(bool(API_TOKEN) and os.environ.get("ANIMA_ALLOW_HTTP_ADMIN_OVERWRITE") == "1" and (data.get("allow_human_overwrite") is True)),
                            utc_now_fn=anima.utc_now, scrub_fn=anima.scrub_text, audit_fn=anima.log_audit_event,
                        )
                    except anima_git.HumanGuardrailError as exc:
                        self._send_json(403, {"error": str(exc)})
                        return
                    except anima_git.MemoryGitError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                self._send_json(200, res)
                return

            self._send_json(404, {"error": "Not found"})
        finally:
            conn.close()


def main():
    if HOST not in LOOPBACK_HOSTS and len(API_TOKEN) < 32:
        sys.stderr.write(
            f"[anima-sidecar] FATAL: Refusing to bind non-loopback host '{HOST}' without ANIMA_API_TOKEN (>= 32 chars).\n"
        )
        sys.exit(2)
    if HOST in LOOPBACK_HOSTS and not API_TOKEN:
        sys.stderr.write(f"[anima-sidecar] WARNING: Running on loopback ({HOST}) without ANIMA_API_TOKEN.\n")
    ensure_concepts_fresh()
    _ic = anima.connect_db(DB_PATH)
    import anima_git as _ag
    _ag.init_git_schema(_ic, anima.utc_now)
    _ic.close()
    class HighBacklogServer(ThreadingHTTPServer):
        request_queue_size = 128
        daemon_threads = True
        allow_reuse_address = True

    httpd = HighBacklogServer((HOST, PORT), AnimaSidecarHandler)
    sys.stderr.write(f"ANIMA Sidecar v{anima.__version__} listening on http://{HOST}:{PORT} (DB: {DB_PATH})\n")
    def _graceful_stop(signum, frame):
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _graceful_stop)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
