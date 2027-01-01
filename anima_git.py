#!/usr/bin/env python3
"""ANIMA Memory Version Control (anima_git.py)

Zero-dependency Git-style version control built directly on ANIMA's bitemporal
SQLite `facts` table and HMAC-SHA256 `audit_chain`.

Plain-English mental model:
  - Your active `facts` table is the current working memory on the active branch (`main`).
  - `mem_commit` saves a tamper-evident SHA-256 snapshot of all active facts.
  - `mem_branch` / `mem_checkout` lets an agent test changes on an isolated branch.
  - `mem_diff` shows exact added, removed, and changed facts between any two states.
  - `mem_merge` runs a 3-way merge using the common ancestor and blocks on conflicts.
  - `mem_rollback` safely restores an older snapshot without erasing audit history.
  - `mem_blame` shows every commit that touched a fact so you know why an agent believed it.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections import deque
from typing import Any, Dict, List, Optional, Tuple

_HEX_PREFIX_RE = re.compile(r"^[0-9a-f]{4,64}$")
MAX_ANCESTOR_NODES = 10000


class MemoryGitError(Exception):
    """Base error for ANIMA memory version control."""


class DirtyMemoryError(MemoryGitError):
    """Raised when switching branches with uncommitted fact changes."""


class HumanGuardrailError(MemoryGitError):
    """Raised when an untrusted agent tries to erase or overwrite a human fact."""


class MergeConflictError(MemoryGitError):
    """Raised when two branches change the same (subject, relation) differently."""

    def __init__(self, conflicts: List[Dict[str, Any]]) -> None:
        self.conflicts = conflicts
        names = ", ".join(f"{c['subject']}:{c['relation']}" for c in conflicts)
        super().__init__(f"Merge conflict on {len(conflicts)} fact(s): {names}")


class MemoryIntegrityError(MemoryGitError):
    """Raised when a commit hash, state root, or DAG link fails verification."""


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _is_valid_branch_name(name: Any) -> bool:
    if not isinstance(name, str):
        return False
    if not name or len(name) > 128 or name.startswith("-") or ".." in name:
        return False
    if name in ("HEAD", "WORKTREE"):
        return False
    return all(ch.isalnum() or ch in ("-", "_", "/", ".") for ch in name)


def _is_agent_source(source: str) -> bool:
    """Strict C-2 agent predicate aligned with anima_mcp.py ('agent:*' or exact agent IDs).

    Protects human sources like 'agency_legal', 'agent_ops', or 'human'.
    """
    s = (source or "").strip().lower()
    return s.startswith("agent:") or s in ("agent", "mcp_agent", "unverified_agent")


def _fact_canonical(fact: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "subject": fact["subject"],
        "relation": fact["relation"],
        "object": fact["object"],
        "source": fact["source"],
        "valid_from": fact["valid_from"],
    }


def compute_state_root(facts: Dict[Tuple[str, str], Dict[str, Any]]) -> str:
    ordered = [_fact_canonical(facts[k]) for k in sorted(facts.keys())]
    return hashlib.sha256(_canonical_json(ordered).encode("utf-8")).hexdigest()


def compute_commit_id(
    parent_id: Optional[str],
    second_parent_id: Optional[str],
    state_root: str,
    author: str,
    message: str,
    timestamp: str,
) -> str:
    header = {
        "parent_id": parent_id,
        "second_parent_id": second_parent_id,
        "state_root": state_root,
        "author": author,
        "message": message,
        "timestamp": timestamp,
    }
    return hashlib.sha256(_canonical_json(header).encode("utf-8")).hexdigest()


def init_git_schema(conn: sqlite3.Connection, utc_now_fn) -> str:
    """Create additive memory-git tables if missing and ensure `main` exists."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS mem_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS mem_commits (
            commit_id TEXT PRIMARY KEY,
            parent_id TEXT,
            second_parent_id TEXT,
            state_root TEXT NOT NULL,
            author TEXT NOT NULL,
            message TEXT NOT NULL,
            timestamp TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS mem_commit_facts (
            commit_id TEXT NOT NULL,
            subject TEXT NOT NULL,
            relation TEXT NOT NULL,
            object TEXT NOT NULL,
            source TEXT NOT NULL,
            valid_from TEXT NOT NULL,
            PRIMARY KEY (commit_id, subject, relation),
            FOREIGN KEY (commit_id) REFERENCES mem_commits(commit_id)
        );

        CREATE TABLE IF NOT EXISTS mem_branches (
            name TEXT PRIMARY KEY,
            commit_id TEXT NOT NULL,
            FOREIGN KEY (commit_id) REFERENCES mem_commits(commit_id)
        );

        CREATE INDEX IF NOT EXISTS idx_mem_commit_facts_sr
            ON mem_commit_facts(subject, relation);
        """
    )
    row = conn.execute("SELECT value FROM mem_meta WHERE key='head_branch'").fetchone()
    if row is not None:
        br = str(row[0])
        b_row = conn.execute("SELECT commit_id FROM mem_branches WHERE name=?", (br,)).fetchone()
        if b_row is None:
            raise MemoryIntegrityError(
                f"Corrupted metadata: active branch {br!r} is missing from mem_branches."
            )
        return str(b_row[0])

    # Empty genesis baseline on `main` so active facts remain uncommitted until explicit mem_commit
    active: Dict[Tuple[str, str], Dict[str, Any]] = {}
    ts = utc_now_fn()
    state_root = compute_state_root(active)
    cid = compute_commit_id(None, None, state_root, "system", "initial memory snapshot", ts)
    conn.execute("BEGIN IMMEDIATE;")
    try:
        # Re-check inside lock in case another process initialized concurrently
        row2 = conn.execute("SELECT value FROM mem_meta WHERE key='head_branch'").fetchone()
        if row2 is not None:
            b_row2 = conn.execute(
                "SELECT commit_id FROM mem_branches WHERE name=?", (row2[0],)
            ).fetchone()
            conn.execute("ROLLBACK;")
            if b_row2 is None:
                raise MemoryIntegrityError(f"Corrupted metadata: active branch {row2[0]!r} missing.")
            return str(b_row2[0])

        conn.execute(
            """
            INSERT INTO mem_commits
                (commit_id, parent_id, second_parent_id, state_root, author, message, timestamp)
            VALUES (?, NULL, NULL, ?, 'system', 'initial memory snapshot', ?)
            """,
            (cid, state_root, ts),
        )
        conn.execute("INSERT INTO mem_branches (name, commit_id) VALUES ('main', ?)", (cid,))
        conn.execute("INSERT OR REPLACE INTO mem_meta (key, value) VALUES ('head_branch', 'main')")
        conn.execute("COMMIT;")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK;")
        raise
    return cid


def _load_working_facts(conn: sqlite3.Connection) -> Dict[Tuple[str, str], Dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT subject, relation, object, source, valid_from
        FROM facts
        WHERE superseded_at IS NULL
        ORDER BY id ASC
        """
    ).fetchall()
    out: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for r in rows:
        out[(r[0], r[1])] = {
            "subject": r[0],
            "relation": r[1],
            "object": r[2],
            "source": r[3],
            "valid_from": r[4],
        }
    return out


def _load_commit_facts(conn: sqlite3.Connection, commit_id: str) -> Dict[Tuple[str, str], Dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT subject, relation, object, source, valid_from
        FROM mem_commit_facts
        WHERE commit_id = ?
        ORDER BY subject ASC, relation ASC
        """,
        (commit_id,),
    ).fetchall()
    return {
        (r[0], r[1]): {
            "subject": r[0],
            "relation": r[1],
            "object": r[2],
            "source": r[3],
            "valid_from": r[4],
        }
        for r in rows
    }


def _insert_commit_facts(
    conn: sqlite3.Connection,
    commit_id: str,
    facts: Dict[Tuple[str, str], Dict[str, Any]],
) -> None:
    conn.executemany(
        """
        INSERT INTO mem_commit_facts (commit_id, subject, relation, object, source, valid_from)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        [
            (commit_id, f["subject"], f["relation"], f["object"], f["source"], f["valid_from"])
            for f in facts.values()
        ],
    )


def _head_branch(conn: sqlite3.Connection) -> str:
    row = conn.execute("SELECT value FROM mem_meta WHERE key='head_branch'").fetchone()
    if row is None:
        raise MemoryGitError("Memory version control is not initialized.")
    return str(row[0])


def _resolve_ref(conn: sqlite3.Connection, ref: Optional[str]) -> str:
    if ref is None or ref == "HEAD":
        br = _head_branch(conn)
        row = conn.execute("SELECT commit_id FROM mem_branches WHERE name=?", (br,)).fetchone()
        if row is None:
            raise MemoryIntegrityError(f"Active branch {br!r} is missing.")
        return str(row[0])
    if not isinstance(ref, str) or not ref.strip():
        raise MemoryGitError(f"Invalid ref: {ref!r}")
    row = conn.execute("SELECT commit_id FROM mem_branches WHERE name=?", (ref,)).fetchone()
    if row is not None:
        return str(row[0])
    # Strict hex validation prevents SQL LIKE wildcard ('%', '_') injection
    if not _HEX_PREFIX_RE.match(ref):
        raise MemoryGitError(f"Unknown branch or invalid commit hash: {ref!r}")
    rows = conn.execute(
        "SELECT commit_id FROM mem_commits WHERE commit_id LIKE ? ESCAPE '\\'", (f"{ref}%",)
    ).fetchall()
    if len(rows) == 1:
        return str(rows[0][0])
    if len(rows) > 1:
        raise MemoryGitError(f"Ref prefix {ref!r} matches {len(rows)} commits; use a longer prefix.")
    raise MemoryGitError(f"Unknown branch or commit: {ref!r}")


def _row_to_commit_dict(row: Any) -> Dict[str, Any]:
    return {
        "commit_id": row[0],
        "parent_id": row[1],
        "second_parent_id": row[2],
        "state_root": row[3],
        "author": row[4],
        "message": row[5],
        "timestamp": row[6],
    }


def _check_human_guardrails(
    current_facts: Dict[Tuple[str, str], Dict[str, Any]],
    target_facts: Dict[Tuple[str, str], Dict[str, Any]],
    *,
    allow_human_overwrite: bool,
) -> None:
    """Prevent untrusted agents from erasing or altering human-verified facts."""
    if allow_human_overwrite:
        return
    for k, cur in current_facts.items():
        if not _is_agent_source(cur["source"]):
            nxt = target_facts.get(k)
            if nxt is None or _fact_canonical(nxt) != _fact_canonical(cur):
                raise HumanGuardrailError(
                    f"Blocked: agent cannot erase or alter human-verified fact "
                    f"{k[0]}:{k[1]} (source={cur['source']}). Human approval required."
                )


def _apply_working_facts(
    conn: sqlite3.Connection,
    target_facts: Dict[Tuple[str, str], Dict[str, Any]],
    now: str,
) -> None:
    """Synchronize live `facts` table to `target_facts` without deleting history."""
    current = _load_working_facts(conn)
    for k, cur in current.items():
        nxt = target_facts.get(k)
        if nxt is None or _fact_canonical(nxt) != _fact_canonical(cur):
            conn.execute(
                "UPDATE facts SET superseded_at=? WHERE subject=? AND relation=? AND superseded_at IS NULL",
                (now, k[0], k[1]),
            )
    for k, nxt in target_facts.items():
        cur = current.get(k)
        if cur is None or _fact_canonical(nxt) != _fact_canonical(cur):
            conn.execute(
                """
                INSERT INTO facts (subject, relation, object, source, valid_from, observed_at, superseded_at)
                VALUES (?, ?, ?, ?, ?, ?, NULL)
                """,
                (nxt["subject"], nxt["relation"], nxt["object"], nxt["source"], nxt["valid_from"], now),
            )


def _ancestors_with_depth(conn: sqlite3.Connection, commit_id: str) -> Dict[str, int]:
    depths: Dict[str, int] = {commit_id: 0}
    q: deque[Tuple[str, int]] = deque([(commit_id, 0)])
    while q and len(depths) < MAX_ANCESTOR_NODES:
        cid, d = q.popleft()
        row = conn.execute(
            "SELECT parent_id, second_parent_id FROM mem_commits WHERE commit_id=?", (cid,)
        ).fetchone()
        if row is None:
            continue
        for p in (row[0], row[1]):
            if p and p not in depths:
                depths[p] = d + 1
                q.append((p, d + 1))
    return depths


def _find_lca(conn: sqlite3.Connection, cid_a: str, cid_b: str) -> Optional[str]:
    anc_a = _ancestors_with_depth(conn, cid_a)
    anc_b = _ancestors_with_depth(conn, cid_b)
    common = set(anc_a.keys()) & set(anc_b.keys())
    if not common:
        return None
    return min(common, key=lambda c: anc_a[c] + anc_b[c])


def _scrub_facts_snapshot(
    facts: Dict[Tuple[str, str], Dict[str, Any]], scrub_fn
) -> Dict[Tuple[str, str], Dict[str, Any]]:
    """Ensure no raw secret from facts.object enters immutable commit snapshots."""
    cleaned: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for k, f in facts.items():
        clean_obj, _ = scrub_fn(f["object"])
        cleaned[k] = {
            "subject": f["subject"],
            "relation": f["relation"],
            "object": clean_obj,
            "source": f["source"],
            "valid_from": f["valid_from"],
        }
    return cleaned


# ---------------------------------------------------------------------------
# Public Operations
# ---------------------------------------------------------------------------

def mem_status(conn: sqlite3.Connection, utc_now_fn) -> Dict[str, Any]:
    init_git_schema(conn, utc_now_fn)
    branch = _head_branch(conn)
    head_id = _resolve_ref(conn, "HEAD")
    head_facts = _load_commit_facts(conn, head_id)
    work_facts = _load_working_facts(conn)
    diff = _compute_diff(head_facts, work_facts, ref_a=head_id[:12], ref_b="WORKTREE")
    return {
        "branch": branch,
        "head": head_id,
        "dirty": not diff["is_empty"],
        "changes": diff,
    }


def mem_commit(
    conn: sqlite3.Connection,
    message: str,
    *,
    author: str = "human",
    allow_empty: bool = False,
    utc_now_fn,
    scrub_fn,
    audit_fn,
) -> Dict[str, Any]:
    init_git_schema(conn, utc_now_fn)
    if not isinstance(message, str) or not message.strip():
        raise MemoryGitError("Commit message cannot be empty.")
    clean_msg, _ = scrub_fn(message.strip()[:512])
    clean_author, _ = scrub_fn(((author or "human").strip() or "human")[:128])

    conn.execute("BEGIN IMMEDIATE;")
    try:
        branch = _head_branch(conn)
        head_id = _resolve_ref(conn, "HEAD")
        head_facts = _load_commit_facts(conn, head_id)
        work_facts = _scrub_facts_snapshot(_load_working_facts(conn), scrub_fn)

        if compute_state_root(work_facts) == compute_state_root(head_facts) and not allow_empty:
            conn.execute("ROLLBACK;")
            raise MemoryGitError("Nothing changed since last commit (pass allow_empty=True to force).")

        ts = utc_now_fn()
        state_root = compute_state_root(work_facts)
        cid = compute_commit_id(head_id, None, state_root, clean_author, clean_msg, ts)

        conn.execute(
            """
            INSERT INTO mem_commits
                (commit_id, parent_id, second_parent_id, state_root, author, message, timestamp)
            VALUES (?, ?, NULL, ?, ?, ?, ?)
            """,
            (cid, head_id, state_root, clean_author, clean_msg, ts),
        )
        _insert_commit_facts(conn, cid, work_facts)
        conn.execute("UPDATE mem_branches SET commit_id=? WHERE name=?", (cid, branch))
        conn.execute("COMMIT;")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK;")
        raise

    audit_hash = audit_fn(conn, "MEM_COMMIT", f"{branch}:{cid[:12]}", fact_digest=state_root)
    return {
        "branch": branch,
        "commit_id": cid,
        "parent_id": head_id,
        "state_root": state_root,
        "author": clean_author,
        "message": clean_msg,
        "timestamp": ts,
        "fact_count": len(work_facts),
        "audit_hash": f"0x{audit_hash}",
    }


def mem_branch(
    conn: sqlite3.Connection,
    name: Optional[str] = None,
    *,
    start_ref: Optional[str] = None,
    delete: Optional[str] = None,
    utc_now_fn,
    audit_fn,
) -> Dict[str, Any]:
    init_git_schema(conn, utc_now_fn)
    if delete is not None:
        if not isinstance(delete, str) or not delete.strip():
            raise MemoryGitError("Branch name to delete must be a non-empty string.")
        conn.execute("BEGIN IMMEDIATE;")
        try:
            if delete == _head_branch(conn):
                conn.execute("ROLLBACK;")
                raise MemoryGitError(f"Cannot delete active branch {delete!r}.")
            cur = conn.execute("DELETE FROM mem_branches WHERE name=?", (delete,))
            if cur.rowcount == 0:
                conn.execute("ROLLBACK;")
                raise MemoryGitError(f"Branch {delete!r} does not exist.")
            conn.execute("COMMIT;")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        h = audit_fn(conn, "MEM_BRANCH_DELETE", delete)
        return {"deleted": delete, "audit_hash": f"0x{h}"}

    if name is not None:
        if not _is_valid_branch_name(name):
            raise MemoryGitError(f"Invalid branch name: {name!r}")
        conn.execute("BEGIN IMMEDIATE;")
        try:
            cid = _resolve_ref(conn, start_ref)
            exists = conn.execute("SELECT 1 FROM mem_branches WHERE name=?", (name,)).fetchone()
            if exists:
                conn.execute("ROLLBACK;")
                raise MemoryGitError(f"Branch {name!r} already exists.")
            conn.execute("INSERT INTO mem_branches (name, commit_id) VALUES (?, ?)", (name, cid))
            conn.execute("COMMIT;")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        h = audit_fn(conn, "MEM_BRANCH_CREATE", f"{name}:{cid[:12]}")
        return {"branch": name, "commit_id": cid, "audit_hash": f"0x{h}"}

    cur_br = _head_branch(conn)
    rows = conn.execute("SELECT name, commit_id FROM mem_branches ORDER BY name ASC").fetchall()
    return {"current": cur_br, "branches": {r[0]: r[1] for r in rows}}


def mem_checkout(
    conn: sqlite3.Connection,
    branch_name: str,
    *,
    create: bool = False,
    force: bool = False,
    allow_human_overwrite: bool = False,
    utc_now_fn,
    audit_fn,
) -> Dict[str, Any]:
    init_git_schema(conn, utc_now_fn)
    if not _is_valid_branch_name(branch_name):
        raise MemoryGitError(f"Invalid branch name: {branch_name!r}")

    conn.execute("BEGIN IMMEDIATE;")
    try:
        cur_branch = _head_branch(conn)
        head_id = _resolve_ref(conn, "HEAD")
        head_facts = _load_commit_facts(conn, head_id)
        work_facts = _load_working_facts(conn)

        if compute_state_root(work_facts) != compute_state_root(head_facts) and not force:
            conn.execute("ROLLBACK;")
            raise DirtyMemoryError(
                "You have uncommitted memory changes. Commit them first or pass force=True."
            )

        row = conn.execute("SELECT commit_id FROM mem_branches WHERE name=?", (branch_name,)).fetchone()
        if row is None:
            if not create:
                conn.execute("ROLLBACK;")
                raise MemoryGitError(f"Branch {branch_name!r} does not exist.")
            target_id = head_id
            target_facts = head_facts
        else:
            target_id = str(row[0])
            target_facts = _load_commit_facts(conn, target_id)

        _check_human_guardrails(work_facts, target_facts, allow_human_overwrite=allow_human_overwrite)

        now = utc_now_fn()
        if row is None:
            conn.execute(
                "INSERT INTO mem_branches (name, commit_id) VALUES (?, ?)", (branch_name, target_id)
            )
        _apply_working_facts(conn, target_facts, now)
        conn.execute(
            "INSERT OR REPLACE INTO mem_meta (key, value) VALUES ('head_branch', ?)", (branch_name,)
        )
        conn.execute("COMMIT;")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK;")
        raise

    h = audit_fn(conn, "MEM_CHECKOUT", f"{cur_branch}->{branch_name}:{target_id[:12]}")
    return {
        "previous_branch": cur_branch,
        "branch": branch_name,
        "commit_id": target_id,
        "active_facts": len(target_facts),
        "audit_hash": f"0x{h}",
    }


def _compute_diff(
    facts_a: Dict[Tuple[str, str], Dict[str, Any]],
    facts_b: Dict[Tuple[str, str], Dict[str, Any]],
    *,
    ref_a: str,
    ref_b: str,
) -> Dict[str, Any]:
    added: List[Dict[str, Any]] = []
    removed: List[Dict[str, Any]] = []
    modified: List[Dict[str, Any]] = []

    for k in sorted(set(facts_a.keys()) | set(facts_b.keys())):
        fa = facts_a.get(k)
        fb = facts_b.get(k)
        if fa is None and fb is not None:
            added.append(fb)
        elif fa is not None and fb is None:
            removed.append(fa)
        elif fa is not None and fb is not None and _fact_canonical(fa) != _fact_canonical(fb):
            modified.append({"subject": k[0], "relation": k[1], "before": fa, "after": fb})

    return {
        "ref_a": ref_a,
        "ref_b": ref_b,
        "is_empty": not (added or removed or modified),
        "added": added,
        "removed": removed,
        "modified": modified,
    }


def mem_diff(
    conn: sqlite3.Connection,
    ref_a: str,
    ref_b: str = "WORKTREE",
    *,
    utc_now_fn,
) -> Dict[str, Any]:
    init_git_schema(conn, utc_now_fn)
    facts_a = _load_working_facts(conn) if ref_a == "WORKTREE" else _load_commit_facts(conn, _resolve_ref(conn, ref_a))
    facts_b = _load_working_facts(conn) if ref_b == "WORKTREE" else _load_commit_facts(conn, _resolve_ref(conn, ref_b))
    return _compute_diff(facts_a, facts_b, ref_a=ref_a, ref_b=ref_b)


def mem_merge(
    conn: sqlite3.Connection,
    source_branch: str,
    *,
    strategy: str = "fail",
    author: str = "human",
    message: Optional[str] = None,
    allow_human_overwrite: bool = False,
    utc_now_fn,
    scrub_fn,
    audit_fn,
) -> Dict[str, Any]:
    init_git_schema(conn, utc_now_fn)
    if strategy not in ("fail", "ours", "theirs", "latest_valid"):
        raise MemoryGitError(f"Unknown merge strategy: {strategy!r}")

    conn.execute("BEGIN IMMEDIATE;")
    try:
        target_branch = _head_branch(conn)
        ours_id = _resolve_ref(conn, target_branch)
        ours_facts = _load_commit_facts(conn, ours_id)
        work_facts = _load_working_facts(conn)
        if compute_state_root(work_facts) != compute_state_root(ours_facts):
            conn.execute("ROLLBACK;")
            raise DirtyMemoryError("Commit or discard uncommitted changes before merging.")

        theirs_id = _resolve_ref(conn, source_branch)
        if ours_id == theirs_id:
            conn.execute("ROLLBACK;")
            return {"status": "UP_TO_DATE", "branch": target_branch, "commit_id": ours_id}

        lca_id = _find_lca(conn, ours_id, theirs_id)
        if lca_id == theirs_id:
            conn.execute("ROLLBACK;")
            return {"status": "UP_TO_DATE", "branch": target_branch, "commit_id": ours_id}

        theirs_facts = _load_commit_facts(conn, theirs_id)

        if lca_id == ours_id:
            _check_human_guardrails(work_facts, theirs_facts, allow_human_overwrite=allow_human_overwrite)
            now = utc_now_fn()
            _apply_working_facts(conn, theirs_facts, now)
            conn.execute("UPDATE mem_branches SET commit_id=? WHERE name=?", (theirs_id, target_branch))
            conn.execute("COMMIT;")
            is_ff = True
        else:
            is_ff = False
            base_facts = _load_commit_facts(conn, lca_id) if lca_id else {}
            merged: Dict[Tuple[str, str], Dict[str, Any]] = {}
            conflicts: List[Dict[str, Any]] = []

            all_keys = sorted(set(base_facts.keys()) | set(ours_facts.keys()) | set(theirs_facts.keys()))
            for k in all_keys:
                fb = base_facts.get(k)
                fo = ours_facts.get(k)
                ft = theirs_facts.get(k)

                b_sig = _fact_canonical(fb) if fb else None
                o_sig = _fact_canonical(fo) if fo else None
                t_sig = _fact_canonical(ft) if ft else None

                if o_sig == t_sig:
                    if fo is not None:
                        merged[k] = fo
                elif o_sig == b_sig:
                    if ft is not None:
                        merged[k] = ft
                elif t_sig == b_sig:
                    if fo is not None:
                        merged[k] = fo
                else:
                    if strategy == "fail":
                        conflicts.append({"subject": k[0], "relation": k[1], "base": fb, "ours": fo, "theirs": ft})
                    elif strategy == "ours":
                        if fo is not None:
                            merged[k] = fo
                    elif strategy == "theirs":
                        if ft is not None:
                            merged[k] = ft
                    elif strategy == "latest_valid":
                        if fo is None:
                            if ft is not None:
                                merged[k] = ft
                        elif ft is None:
                            merged[k] = fo
                        else:
                            merged[k] = ft if ft["valid_from"] >= fo["valid_from"] else fo

            if conflicts:
                conn.execute("ROLLBACK;")
                raise MergeConflictError(conflicts)

            _check_human_guardrails(work_facts, merged, allow_human_overwrite=allow_human_overwrite)

            raw_msg = message or f"merge '{source_branch}' into '{target_branch}'"
            clean_msg, _ = scrub_fn(raw_msg[:512])
            clean_author, _ = scrub_fn(((author or "human").strip() or "human")[:128])
            now = utc_now_fn()
            state_root = compute_state_root(merged)
            cid = compute_commit_id(ours_id, theirs_id, state_root, clean_author, clean_msg, now)

            conn.execute(
                """
                INSERT INTO mem_commits
                    (commit_id, parent_id, second_parent_id, state_root, author, message, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (cid, ours_id, theirs_id, state_root, clean_author, clean_msg, now),
            )
            _insert_commit_facts(conn, cid, merged)
            _apply_working_facts(conn, merged, now)
            conn.execute("UPDATE mem_branches SET commit_id=? WHERE name=?", (cid, target_branch))
            conn.execute("COMMIT;")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK;")
        raise

    if is_ff:
        h = audit_fn(conn, "MEM_MERGE_FF", f"{source_branch}->{target_branch}:{theirs_id[:12]}")
        return {
            "status": "FAST_FORWARD",
            "branch": target_branch,
            "commit_id": theirs_id,
            "audit_hash": f"0x{h}",
        }

    h = audit_fn(conn, "MEM_MERGE", f"{source_branch}->{target_branch}:{cid[:12]}", fact_digest=state_root)
    return {
        "status": "MERGED",
        "branch": target_branch,
        "commit_id": cid,
        "parent_id": ours_id,
        "second_parent_id": theirs_id,
        "state_root": state_root,
        "audit_hash": f"0x{h}",
    }


def mem_rollback(
    conn: sqlite3.Connection,
    target_ref: str,
    *,
    author: str = "human",
    message: Optional[str] = None,
    allow_human_overwrite: bool = False,
    utc_now_fn,
    scrub_fn,
    audit_fn,
) -> Dict[str, Any]:
    """Append-only rollback: creates a new commit restoring target_ref's facts."""
    init_git_schema(conn, utc_now_fn)

    conn.execute("BEGIN IMMEDIATE;")
    try:
        branch = _head_branch(conn)
        head_id = _resolve_ref(conn, "HEAD")
        target_id = _resolve_ref(conn, target_ref)
        target_facts = _load_commit_facts(conn, target_id)
        work_facts = _load_working_facts(conn)

        _check_human_guardrails(work_facts, target_facts, allow_human_overwrite=allow_human_overwrite)

        raw_msg = message or f"rollback '{branch}' to {target_id[:12]}"
        clean_msg, _ = scrub_fn(raw_msg[:512])
        clean_author, _ = scrub_fn(((author or "human").strip() or "human")[:128])
        now = utc_now_fn()
        state_root = compute_state_root(target_facts)
        cid = compute_commit_id(head_id, None, state_root, clean_author, clean_msg, now)

        conn.execute(
            """
            INSERT INTO mem_commits
                (commit_id, parent_id, second_parent_id, state_root, author, message, timestamp)
            VALUES (?, ?, NULL, ?, ?, ?, ?)
            """,
            (cid, head_id, state_root, clean_author, clean_msg, now),
        )
        _insert_commit_facts(conn, cid, target_facts)
        _apply_working_facts(conn, target_facts, now)
        conn.execute("UPDATE mem_branches SET commit_id=? WHERE name=?", (cid, branch))
        conn.execute("COMMIT;")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK;")
        raise

    h = audit_fn(conn, "MEM_ROLLBACK", f"{branch}->{target_id[:12]}", fact_digest=state_root)
    return {
        "status": "ROLLED_BACK",
        "branch": branch,
        "restored_ref": target_id,
        "commit_id": cid,
        "state_root": state_root,
        "active_facts": len(target_facts),
        "audit_hash": f"0x{h}",
    }


def mem_log(
    conn: sqlite3.Connection,
    *,
    ref: Optional[str] = None,
    limit: int = 20,
    utc_now_fn,
) -> List[Dict[str, Any]]:
    init_git_schema(conn, utc_now_fn)
    bounded = max(1, min(int(limit), 500))
    cur: Optional[str] = _resolve_ref(conn, ref)
    out: List[Dict[str, Any]] = []
    seen = set()
    while cur is not None and len(out) < bounded and cur not in seen:
        seen.add(cur)
        row = conn.execute(
            """
            SELECT commit_id, parent_id, second_parent_id, state_root, author, message, timestamp
            FROM mem_commits WHERE commit_id=?
            """,
            (cur,),
        ).fetchone()
        if row is None:
            break
        c = _row_to_commit_dict(row)
        out.append(c)
        cur = c["parent_id"]
    return out


def mem_blame(
    conn: sqlite3.Connection,
    subject: str,
    relation: str,
    *,
    ref: Optional[str] = None,
    utc_now_fn,
) -> List[Dict[str, Any]]:
    """Trace commits (including merged branches) that added, changed, or removed (subject, relation)."""
    init_git_schema(conn, utc_now_fn)
    head_cid = _resolve_ref(conn, ref)
    # Collect reachable DAG commits (both parents) bounded at 5000
    visited: Dict[str, Dict[str, Any]] = {}
    q: deque[str] = deque([head_cid])
    while q and len(visited) < 5000:
        cid = q.popleft()
        if cid in visited:
            continue
        row = conn.execute(
            """
            SELECT commit_id, parent_id, second_parent_id, state_root, author, message, timestamp
            FROM mem_commits WHERE commit_id=?
            """,
            (cid,),
        ).fetchone()
        if row is None:
            continue
        c = _row_to_commit_dict(row)
        visited[cid] = c
        for p in (c["parent_id"], c["second_parent_id"]):
            if p and p not in visited:
                q.append(p)

    # Topological sort (parents always before children, tie-broken by timestamp then commit_id)
    in_deg: Dict[str, int] = {cid: 0 for cid in visited}
    children: Dict[str, List[str]] = {cid: [] for cid in visited}
    for cid, c in visited.items():
        for p in (c["parent_id"], c["second_parent_id"]):
            if p and p in visited:
                children[p].append(cid)
                in_deg[cid] += 1
    ready = sorted(
        [cid for cid, d in in_deg.items() if d == 0],
        key=lambda cid: (visited[cid]["timestamp"], cid),
    )
    ordered: List[Dict[str, Any]] = []
    while ready:
        cur_cid = ready.pop(0)
        ordered.append(visited[cur_cid])
        for ch in children[cur_cid]:
            in_deg[ch] -= 1
            if in_deg[ch] == 0:
                ready.append(ch)
                ready.sort(key=lambda cid: (visited[cid]["timestamp"], cid))
    events: List[Dict[str, Any]] = []
    prev_sig: Optional[Dict[str, Any]] = None
    for c in ordered:
        row = conn.execute(
            """
            SELECT subject, relation, object, source, valid_from
            FROM mem_commit_facts
            WHERE commit_id=? AND subject=? AND relation=?
            """,
            (c["commit_id"], subject, relation),
        ).fetchone()
        cur_fact = (
            {"subject": row[0], "relation": row[1], "object": row[2], "source": row[3], "valid_from": row[4]}
            if row is not None
            else None
        )
        cur_sig = _fact_canonical(cur_fact) if cur_fact else None
        if cur_sig != prev_sig:
            action = (
                "ADDED"
                if prev_sig is None and cur_sig is not None
                else "REMOVED"
                if prev_sig is not None and cur_sig is None
                else "MODIFIED"
            )
            events.append(
                {
                    "action": action,
                    "commit_id": c["commit_id"],
                    "author": c["author"],
                    "timestamp": c["timestamp"],
                    "message": c["message"],
                    "fact": cur_fact,
                }
            )
            prev_sig = cur_sig
    return events


def mem_verify(conn: sqlite3.Connection, utc_now_fn) -> Dict[str, Any]:
    """Verify every commit hash, state root, parent link, branch pointer, and DAG acyclicity."""
    init_git_schema(conn, utc_now_fn)
    rows = conn.execute(
        """
        SELECT commit_id, parent_id, second_parent_id, state_root, author, message, timestamp
        FROM mem_commits
        """
    ).fetchall()
    if not rows:
        raise MemoryIntegrityError("No memory commits found.")

    commits: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        c = _row_to_commit_dict(row)
        commits[c["commit_id"]] = c

    # 1. Verify state_root and commit_id for every commit
    for cid, c in commits.items():
        facts = _load_commit_facts(conn, cid)
        expected_root = compute_state_root(facts)
        if expected_root != c["state_root"]:
            raise MemoryIntegrityError(
                f"Tampering detected: state_root mismatch on commit {cid[:12]}"
            )
        expected_id = compute_commit_id(
            c["parent_id"],
            c["second_parent_id"],
            c["state_root"],
            c["author"],
            c["message"],
            c["timestamp"],
        )
        if expected_id != cid:
            raise MemoryIntegrityError(
                f"Tampering detected: commit_id mismatch on {cid[:12]}"
            )
        # 2. Verify parent linkage
        for p in (c["parent_id"], c["second_parent_id"]):
            if p is not None and p not in commits:
                raise MemoryIntegrityError(
                    f"Broken DAG: commit {cid[:12]} references missing parent {p[:12]}"
                )

    # 3. Verify branch pointers
    br_rows = conn.execute("SELECT name, commit_id FROM mem_branches").fetchall()
    for br_name, br_cid in br_rows:
        if br_cid not in commits:
            raise MemoryIntegrityError(
                f"Broken branch ref: {br_name!r} points to missing commit {br_cid[:12]}"
            )

    # 4. Verify DAG is acyclic (3-color DFS)
    color: Dict[str, int] = {}
    for start in commits:
        if color.get(start, 0) != 0:
            continue
        stack = [(start, 0)]
        while stack:
            node, state = stack.pop()
            if state == 0:
                if color.get(node, 0) == 1:
                    raise MemoryIntegrityError(f"Cycle detected in commit DAG at {node[:12]}")
                if color.get(node, 0) == 2:
                    continue
                color[node] = 1
                stack.append((node, 1))
                c = commits[node]
                for p in (c["parent_id"], c["second_parent_id"]):
                    if p:
                        if color.get(p, 0) == 1:
                            raise MemoryIntegrityError(f"Cycle detected in commit DAG at {p[:12]}")
                        if color.get(p, 0) == 0:
                            stack.append((p, 0))
            else:
                color[node] = 2

    return {"ok": True, "commits_verified": len(commits), "branches_verified": len(br_rows)}
