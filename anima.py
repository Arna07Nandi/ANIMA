#!/usr/bin/env python3
"""
ANIMA CLI v1.3 — Production-Hardened Local-First Zero-Trust Company Brain & Leak Audit Engine
(Zero External Dependencies — Python 3 Stdlib Only)

Upgrades in v1.3:
  - Fast-path C-level regex pre-filter in scrub_text() + expanded secret coverage
    (Multi-line PEM, DB URLs, JWTs, OpenAI/Anthropic/Stripe/GitHub/AWS/GCP/Slack tokens, Email, SSN)
  - Single-pass compiled semantic concept matcher ([SEMANTIC]) covering 7 enterprise risk clusters
    with pre-computed fact concept tags (zero nested loops)
  - Word-boundary-safe single-pass alias normalizer (prevents substring corruption)
  - SQLite WAL + synchronous=NORMAL + composite bitemporal index idx_facts_active
  - Precision negation guard (prevents accidental bypass via unrelated "not" clauses)
  - All Zero-Trust guarantees preserved (commonpath traversal guard, 0o600 DB permissions,
    localhost-only Ollama guard, BEGIN IMMEDIATE atomic SHA-256 chain, 10 MB caps).
"""
import argparse
import base64
import hashlib
import hmac
import json
import math
import os
import re
import shlex
import sqlite3
import sys
for _stream in (sys.stdin, sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

__version__ = "1.8.0"

MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MB cap
MAX_RULE_PATTERN_LEN = 256
BLOCKING_FACT_RELATIONS = {"REJECTED", "BLOCKED", "FORBIDDEN", "PROHIBITED", "SAID_NO"}
ALLOWED_LOCAL_HOSTS = {"127.0.0.1", "localhost"}

# Zero-dependency offline semantic concept clusters (canonical concept -> common paraphrases)
SEMANTIC_CONCEPTS = {
    "cloud": (
        "multi-tenant", "multitenant", "hosted tier", "saas tier", "shared hosting",
        "public cloud", "cloud add-on", "cloud addon", "cloud hosted", "cloud-hosted",
        "saas add-on", "cloud"
    ),
    "private_hosting": (
        "private hosting", "on-prem", "on-premise", "on-premises", "self-hosted",
        "isolated deployment", "air-gapped", "vpc deployment", "vpc"
    ),
    "db_pool_low": (
        "pool 50", "pool=50", "pool to 50", "lower pool", "reduce pool",
        "connection cap 50", "shrink pool", "cap connections at 50"
    ),
    "legacy_plan": (
        "legacy plan", "deprecated tier", "old pricing", "sunset package",
        "grandfathered plan", "retired tier"
    ),
    "unencrypted_export": (
        "unencrypted export", "plaintext dump", "raw csv export", "disable tls",
        "skip encryption", "http only"
    ),
    "direct_prod_push": (
        "push to main", "skip ci", "bypass canary", "force push prod",
        "deploy without tests", "skip staging"
    ),
    "raw_pii_share": (
        "raw customer dump", "unmasked pii", "export ssn", "share full emails",
        "unredacted logs"
    ),
}

def _compile_semantic_index(concept_dict):
    phrase_map = {}
    for concept, phrases in concept_dict.items():
        cname = str(concept).strip().lower()[:64]
        if not cname or not isinstance(phrases, (list, tuple, set)):
            continue
        for p in phrases:
            p_clean = str(p).strip().lower()
            if 2 <= len(p_clean) <= 120:
                phrase_map[p_clean] = cname
    if not phrase_map:
        return None, {}
    ordered = sorted(phrase_map.keys(), key=len, reverse=True)
    regex = re.compile(r"(?<!\w)(?:" + "|".join(re.escape(p) for p in ordered) + r")(?!\w)")
    return regex, phrase_map


SEMANTIC_RE, _PHRASE_TO_CONCEPT = _compile_semantic_index(SEMANTIC_CONCEPTS)


def load_custom_concepts(concepts_json_path):
    """Loads optional client-defined concepts.json and merges with built-in clusters."""
    global SEMANTIC_RE, _PHRASE_TO_CONCEPT
    if not concepts_json_path or not os.path.exists(concepts_json_path) or os.path.islink(concepts_json_path):
        return 0
    if os.path.getsize(concepts_json_path) > MAX_FILE_BYTES:
        return 0
    with open(concepts_json_path, "r", encoding="utf-8") as f:
        custom = json.load(f)
    if not isinstance(custom, dict):
        return 0
    merged = {k: list(v) for k, v in SEMANTIC_CONCEPTS.items()}
    added = 0
    for k, v in custom.items():
        if isinstance(v, list):
            merged.setdefault(k, []).extend(v)
            added += 1
    SEMANTIC_RE, _PHRASE_TO_CONCEPT = _compile_semantic_index(merged)
    return added


def extract_semantic_tags(text_lower):
    if not text_lower or SEMANTIC_RE is None:
        return frozenset()
    matches = SEMANTIC_RE.findall(text_lower)
    if not matches:
        return frozenset()
    return frozenset(_PHRASE_TO_CONCEPT[m] for m in matches)


PEM_BLOCK_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
SCRUB_RULES = (
    ("[SCRUBBED_PEM_KEY]", PEM_BLOCK_RE),
    ("[SCRUBBED_PEM_HEADER]", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("[SCRUBBED_DB_URL]", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s\"'<>]+", re.I)),
    ("[SCRUBBED_JWT]", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    (
        "[SCRUBBED_SECRET]",
        re.compile(
            r"\b(?:sk-(?:proj-|ant-)?[a-zA-Z0-9_-]{6,}|[sr]k_live_[a-zA-Z0-9]{12,}|"
            r"ghp_[a-zA-Z0-9]{8,}|github_pat_[a-zA-Z0-9_]{12,}|glpat-[a-zA-Z0-9_-]{16,}|"
            r"do[por]_v1_[a-f0-9]{32,}|AKIA[0-9A-Z]{10,}|AIza[0-9A-Za-z_-]{20,}|"
            r"ya29\.[0-9A-Za-z_-]{20,}|xox[bprs]-[a-zA-Z0-9-]{8,}|"
            r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|pypi-[A-Za-z0-9_-]{20,}|"
            r"npm_[A-Za-z0-9]{20,}|SK[0-9a-f]{32}|"
            r"[MN][A-Za-z0-9]{23,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}|"
            r"Bearer\s+[a-zA-Z0-9._-]{8,})\b",
            re.I,
        ),
    ),
    ("[SCRUBBED_AZURE_SAS]", re.compile(r"(?:sv=\d{4}-\d{2}-\d{2}[^\s\"']*sig=[A-Za-z0-9%+/=]{16,}|sig=[A-Za-z0-9%+/=]{24,}[^\s\"']*sv=\d{4}-\d{2}-\d{2})", re.I)),
    (
        "[SCRUBBED_CREDENTIAL]",
        re.compile(
            r"\b(?:password|passwd|pwd|api[_-]?key|secret[_-]?key|aws[_-]?secret(?:[_-]?access[_-]?key)?|"
            r"access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?token)"
            r"\s*[:=]\s*[\"'`]?[^\s\"'`,;]{6,}[\"'`]?",
            re.I,
        ),
    ),
    ("[SCRUBBED_PRIVATE]", re.compile(r"\b(?:[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}|\d{3}-\d{2}-\d{4})\b")),
)
BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
HIGH_ENTROPY_ASSIGN_RE = re.compile(r"\b([a-zA-Z0-9_]*(?:secret|token|key|auth|cred)[a-zA-Z0-9_]*)\s*[:=]\s*[\"'`]?([A-Za-z0-9+/=_-]{20,})[\"'`]?", re.I)
ACTION_VERB_RE = re.compile(r"\b(?:pitch(?:ing)?|offer(?:ing)?|deploy(?:ing)?|enabl(?:e|ing)|us(?:e|ing)|sell(?:ing)?|shar(?:e|ing)|send(?:ing)?|propos(?:e|ing)|mov(?:e|ing)|switch(?:ing)?)\b", re.I)
CC_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,16}(?!\d)")
RUMOR_RE = re.compile(
    r"\b(?:rumors?|i\s+heard|heard\s+(?:that|from)|someone\s+(?:said|mentioned|told\s+me)|"
    r"maybe\s+(?:dropped|changed|switched|approved)|unconfirmed|allegedly|supposedly|apparently|"
    r"word\s+(?:is|from\s+[a-z0-9_-]+\s+is)|not\s+sure\s+if\s+(?:this\s+is\s+)?true|"
    r"might\s+have\s+(?:dropped|switched|approved|changed))\b",
    re.I,
)
RUMOR_META_IGNORE_RE = re.compile(
    r"\b(?:debunked|disproved|false\s+rumors?|not\s+a\s+rumor|"
    r"rumors?\s+(?:are|is|were)\s+(?:not\s+allowed|forbidden|false|baseless|untrue)|"
    r"unconfirmed\s+(?:reports?|claims?|info|information)\s+(?:are|is)\s+(?:not\s+allowed|rejected|prohibited|blocked|disallowed))\b",
    re.I,
)
CLAUSE_SPLIT_RE = re.compile(
    r"(?:[.;!?]+|\s*,\s*(?:so|but|however|instead|yet|though|although|and\s+let'?s|let'?s)\b|"
    r"\b(?:however|instead|therefore|meanwhile)\b)",
    re.I,
)
PRONOUN_REF_RE = re.compile(r"\b(?:them|they|their|it|its|the\s+client|the\s+customer|the\s+account)\b", re.I)
NEGATION_GUARD_RE = re.compile(
    r"\b(?:rejected|declined|refused|forbade|prohibited|said\s+no\s+to|"
    r"do\s+not\s+(?:pitch|offer|use|enable|deploy|send|lower|reduce)|"
    r"never\s+(?:pitch|offer|use|enable|deploy|send|lower|reduce))\b",
    re.I,
)


ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}Z?)?$")
REDOS_SUSPECT_RE = re.compile(r"(?:\([^)]*[+*][^)]*\)|\([^)]*\|[^)]*\))[+*?{]")


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_as_of(as_of_str):
    s = str(as_of_str or "").strip()
    if not ISO_DATE_RE.match(s):
        raise ValueError("Invalid --as-of format. Use YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ.")
    if len(s) == 10:
        return s + "T23:59:59Z"
    return s if s.endswith("Z") else s + "Z"


CHAINED_QUANT_RE = re.compile(r"(?:[+*?]|\{\d+,?\d*\})\s*(?:[+*?]|\{\d+,?\d*\})")


def is_safe_regex_pattern(pat_str):
    if not pat_str or len(pat_str) > MAX_RULE_PATTERN_LEN:
        return False
    if REDOS_SUSPECT_RE.search(pat_str) or CHAINED_QUANT_RE.search(pat_str):
        return False
    stack = []
    i = 0
    n = len(pat_str)
    in_class = False
    while i < n:
        ch = pat_str[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "[" and not in_class:
            in_class = True
        elif ch == "]" and in_class:
            in_class = False
        elif not in_class:
            if ch == "(":
                stack.append({"has_quant": False, "has_alt": False})
            elif ch == ")":
                if not stack:
                    return False
                frame = stack.pop()
                nxt = pat_str[i + 1] if i + 1 < n else ""
                is_quantified = nxt in ("+", "*", "{")
                if is_quantified and (frame["has_quant"] or frame["has_alt"]):
                    return False
                if stack:
                    if frame["has_quant"] or is_quantified:
                        stack[-1]["has_quant"] = True
                    if frame["has_alt"]:
                        stack[-1]["has_alt"] = True
            elif ch in ("+", "*", "{") and stack:
                stack[-1]["has_quant"] = True
            elif ch == "|" and stack:
                stack[-1]["has_alt"] = True
        i += 1
    return len(stack) == 0


def _luhn_valid(digits):
    if not (13 <= len(digits) <= 16) or len(set(digits)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (total % 10) == 0


def _shannon_entropy(s):
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = float(len(s))
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _apply_core_scrub_rules(text):
    had = False
    for replacement, pattern in SCRUB_RULES:
        text, count = pattern.subn(replacement, text)
        if count:
            had = True
    return text, had


def scrub_text(raw_text, _depth=0):
    clean = str(raw_text or "")
    if not clean:
        return clean, False
    clean, had_leak = _apply_core_scrub_rules(clean)

    if HIGH_ENTROPY_ASSIGN_RE.search(clean):
        ent_found = False

        def _ent_sub(m):
            nonlocal ent_found
            val = m.group(2)
            if _shannon_entropy(val) >= 3.8:
                ent_found = True
                return f"{m.group(1)}=[SCRUBBED_HIGH_ENTROPY]"
            return m.group(0)

        clean = HIGH_ENTROPY_ASSIGN_RE.sub(_ent_sub, clean)
        if ent_found:
            had_leak = True

    if CC_CANDIDATE_RE.search(clean):
        cc_found = False

        def _cc_sub(m):
            nonlocal cc_found
            digits = "".join(ch for ch in m.group(0) if "0" <= ch <= "9")
            if _luhn_valid(digits):
                cc_found = True
                return "[SCRUBBED_CARD]"
            return m.group(0)

        clean = CC_CANDIDATE_RE.sub(_cc_sub, clean)
        if cc_found:
            had_leak = True

    if _depth == 0 and BASE64_BLOB_RE.search(clean):
        b64_found = False

        def _b64_sub(m):
            nonlocal b64_found
            blob = m.group(0)
            if len(blob) > 4096:
                return blob
            try:
                pad = "=" * ((4 - len(blob) % 4) % 4)
                decoded = base64.b64decode(blob + pad, validate=False).decode("utf-8", errors="ignore")
            except Exception:
                return blob
            if decoded and len(decoded) >= 8:
                _, inner_leak = _apply_core_scrub_rules(decoded)
                if inner_leak:
                    b64_found = True
                    return "[SCRUBBED_ENCODED_SECRET]"
            return blob

        clean = BASE64_BLOB_RE.sub(_b64_sub, clean)
        if b64_found:
            had_leak = True

    return clean, had_leak


def connect_db(db_path, init_schema=True):
    parent = os.path.dirname(os.path.abspath(db_path))
    os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=30.0, isolation_level=None)
    conn.execute("PRAGMA busy_timeout=30000;")
    if not init_schema:
        return conn
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS facts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            subject TEXT NOT NULL,
            relation TEXT NOT NULL,
            object TEXT NOT NULL,
            source TEXT NOT NULL,
            valid_from TEXT NOT NULL,
            observed_at TEXT NOT NULL,
            superseded_at TEXT
        )
    """)
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_facts_active ON facts(superseded_at, subject, relation);"
    )
    conn.execute("""
        CREATE TABLE IF NOT EXISTS aliases (
            alias TEXT PRIMARY KEY,
            canonical TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS rules (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            pattern TEXT NOT NULL,
            ignore_if TEXT NOT NULL DEFAULT '$^',
            created_at TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS quarantine (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL,
            claim_text TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'PENDING',
            created_at TEXT NOT NULL,
            reviewed_at TEXT,
            reviewed_by TEXT
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_quarantine_status ON quarantine(status, id);")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS audit_chain (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            event_type TEXT NOT NULL,
            event_ref TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            chain_hash TEXT NOT NULL
        )
    """)
    try:
        os.chmod(db_path, 0o600)
    except OSError:
        pass
    return conn


def _get_audit_key():
    key = os.environ.get("ANIMA_AUDIT_KEY", "")
    key_file = os.environ.get("ANIMA_AUDIT_KEY_FILE", "")
    if not key and key_file and os.path.exists(key_file) and not os.path.islink(key_file):
        with open(key_file, "r", encoding="utf-8") as f:
            key = f.read().strip()
    return key.encode("utf-8") if key else None


def _compute_chain_hash(prev_hash, ts, event_type, safe_ref, key_bytes=None):
    payload = f"{prev_hash}|{ts}|{event_type}|{safe_ref}".encode("utf-8")
    if key_bytes:
        return hmac.new(key_bytes, payload, hashlib.sha256).hexdigest()
    return hashlib.sha256(payload).hexdigest()


def compute_fact_digest(subj, rel, obj, src, valid_from):
    raw = f"{subj}|{rel}|{obj}|{src}|{valid_from}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:24]


def log_audit_event(conn, event_type, event_ref, fact_digest=None):
    """Atomic BEGIN IMMEDIATE write with full 256-bit (HMAC-)SHA256 & anonymized event_ref."""
    ts = utc_now()
    key_bytes = _get_audit_key()
    ref_hash = hashlib.sha256(str(event_ref).encode("utf-8")).hexdigest()[:16]
    safe_ref = f"ref:{ref_hash}" + (f"|fact:{fact_digest}" if fact_digest else "")
    conn.execute("BEGIN IMMEDIATE;")
    try:
        row = conn.execute("SELECT chain_hash FROM audit_chain ORDER BY id DESC LIMIT 1").fetchone()
        prev_hash = row[0] if row else "GENESIS"
        chain_hash = _compute_chain_hash(prev_hash, ts, event_type, safe_ref, key_bytes=key_bytes)
        conn.execute(
            "INSERT INTO audit_chain (timestamp, event_type, event_ref, prev_hash, chain_hash) VALUES (?, ?, ?, ?, ?)",
            (ts, event_type, safe_ref, prev_hash, chain_hash),
        )
        conn.execute("COMMIT;")
        return chain_hash
    except Exception:
        conn.execute("ROLLBACK;")
        raise


def load_aliases(conn):
    return [(a.lower(), c.lower()) for a, c in conn.execute("SELECT alias, canonical FROM aliases").fetchall()]


def compile_alias_matcher(aliases):
    """Builds a single-pass word-boundary-safe alias replacer."""
    if not aliases:
        return None, {}
    mapping = {a: c for a, c in aliases if a}
    if not mapping:
        return None, {}
    ordered = sorted(mapping.keys(), key=len, reverse=True)
    regex = re.compile(r"(?<!\w)(?:" + "|".join(re.escape(a) for a in ordered) + r")(?!\w)")
    return regex, mapping


def normalize_with_aliases(text_lower, aliases, compiled_aliases=None):
    if compiled_aliases is not None:
        regex, mapping = compiled_aliases
        if regex is None:
            return text_lower
        return regex.sub(lambda m: mapping[m.group(0)], text_lower)
    if not aliases:
        return text_lower
    regex, mapping = compile_alias_matcher(aliases)
    if regex is None:
        return text_lower
    return regex.sub(lambda m: mapping[m.group(0)], text_lower)


def load_all_rules(conn, rules_json_path=None, required=False):
    raw_rules = []
    for rid, title, pat, ign in conn.execute("SELECT id, title, pattern, ignore_if FROM rules").fetchall():
        raw_rules.append({"id": rid, "title": title, "pattern": pat, "ignore_if": ign})
    if rules_json_path:
        if os.path.islink(rules_json_path):
            raise ValueError(f"Blocked: rules path '{rules_json_path}' cannot be a symlink.")
        if not os.path.exists(rules_json_path):
            if required:
                raise FileNotFoundError(f"Required rules file not found: '{rules_json_path}'")
        else:
            with open(rules_json_path, "r", encoding="utf-8") as f:
                loaded_list = json.load(f)
            if not isinstance(loaded_list, list):
                raise ValueError(f"Rules file '{rules_json_path}' must contain a JSON array.")
            for r in loaded_list:
                if not any(existing["id"] == r.get("id") for existing in raw_rules):
                    raw_rules.append(r)

    compiled = []
    for r in raw_rules:
        rid = str(r.get("id", "RULE"))[:32]
        pat_str = str(r.get("pattern", ""))
        ign_str = str(r.get("ignore_if", "$^"))
        if not is_safe_regex_pattern(pat_str) or not is_safe_regex_pattern(ign_str):
            sys.stderr.write(f"[anima] Warning: skipped unsafe ReDoS rule '{rid}'\n")
            continue
        try:
            compiled.append({
                "id": rid,
                "title": str(r.get("title", "Company Rule"))[:160],
                "pattern": re.compile(pat_str, re.I),
                "ignore_if": re.compile(ign_str, re.I),
            })
        except re.error as exc:
            sys.stderr.write(f"[anima] Warning: skipped invalid regex rule '{rid}': {exc}\n")
            continue
    return compiled


def load_active_blocking_facts(conn):
    rows = conn.execute(
        "SELECT id, subject, relation, object, source FROM facts WHERE superseded_at IS NULL"
    ).fetchall()
    guards = []
    for fid, subj, rel, obj, src in rows:
        if rel.upper() in BLOCKING_FACT_RELATIONS and len(subj) >= 2 and len(obj) >= 2:
            subj_lower = subj.lower()
            obj_lower = obj.lower()
            guards.append({
                "id": f"FACT-{fid}",
                "subject": subj_lower,
                "object": obj_lower,
                "subj_re": re.compile(r"(?<!\w)" + re.escape(subj_lower) + r"(?!\w)"),
                "obj_re": re.compile(r"(?<!\w)" + re.escape(obj_lower) + r"(?!\w)"),
                "obj_tags": extract_semantic_tags(obj_lower),
                "title": f"Active Memory Guard: {subj} {rel} {obj} (source: {src})",
            })
    return guards


def run_local_llm_check(clean_text, fact_guards, model_name, endpoint="http://127.0.0.1:11434/api/generate"):
    """
    Strictly localhost-only Ollama semantic check on ALREADY-SCRUBBED text.
    Never transmits data to external hosts; fails open cleanly if Ollama is offline.
    """
    parsed = urllib.parse.urlparse(endpoint)
    if parsed.scheme not in ("http", "https") or parsed.hostname not in ALLOWED_LOCAL_HOSTS:
        raise SystemExit(f"Blocked: --ollama-url must point to localhost/127.0.0.1 only (got {parsed.hostname}).")
    if not fact_guards or not model_name:
        return None

    facts_summary = "\n".join(f"- {fg['id']}: {fg['title']}" for fg in fact_guards[:15])
    prompt = (
        "You are a strict compliance verifier. Given these active company rules:\n"
        f"{facts_summary}\n\n"
        f"Does this scrubbed message violate or contradict any rule (including paraphrases)?\n"
        f"Message: {clean_text}\n\n"
        'Reply strictly with JSON: {"violation": true/false, "rule_id": "FACT-X or NONE", "reason": "short reason"}'
    )
    body = json.dumps({"model": model_name, "prompt": prompt, "stream": False, "format": "json"}).encode("utf-8")
    req = urllib.request.Request(endpoint, data=body, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="ignore"))
            parsed_ans = json.loads(payload.get("response", "{}"))
            if parsed_ans.get("violation") is True:
                return {
                    "rule_id": str(parsed_ans.get("rule_id", "LOCAL-LLM"))[:32],
                    "title": f"Local Semantic Guard ({model_name}): {str(parsed_ans.get('reason', 'Paraphrased contradiction'))[:140]}",
                }
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return None
    return None


def iter_records_from_file(fpath, fname):
    if fname.endswith(".json"):
        with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
            data = json.load(f)
        if isinstance(data, list):
            for idx, msg in enumerate(data, start=1):
                if isinstance(msg, dict) and isinstance(msg.get("text"), str):
                    user = str(msg.get("user", "unknown"))[:24]
                    yield (f"{fname}#msg{idx}({user})", msg["text"].strip())
    else:
        with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read(MAX_FILE_BYTES)
        if PEM_BLOCK_RE.search(content):
            content = PEM_BLOCK_RE.sub("-----BEGIN PRIVATE KEY----- [MULTILINE_KEY_BODY] -----END PRIVATE KEY-----", content)
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            text = raw_line.strip()
            if text:
                yield (f"{fname}:{line_no}", text)


def analyze_text(
    conn,
    label,
    raw_text,
    rules,
    fact_guards,
    aliases=None,
    local_llm=None,
    ollama_url="http://127.0.0.1:11434/api/generate",
    compiled_aliases=None,
    audit_log=True,
):
    """Scrubs FIRST, normalizes entity aliases, then checks rules, active facts, optional local LLM, and rumor gate."""
    clean, had_leak = scrub_text(raw_text)
    leaks, conflicts, rumors = [], [], []

    if had_leak:
        h = log_audit_event(conn, "LEAK_SCRUBBED", label) if (audit_log and conn is not None) else "DRYRUN"
        leaks.append({"loc": label, "text": clean, "hash": h})

    normalized_for_rules = normalize_with_aliases(clean.lower(), aliases or [], compiled_aliases=compiled_aliases) if aliases else clean.lower()
    for rule in rules:
        raw_hit = rule["pattern"].search(clean) and not rule["ignore_if"].search(clean)
        alias_hit = (not raw_hit) and bool(aliases) and rule["pattern"].search(normalized_for_rules) and not rule["ignore_if"].search(normalized_for_rules)
        if raw_hit or alias_hit:
            h = log_audit_event(conn, f"CONFLICT:{rule['id']}", label) if (audit_log and conn is not None) else "DRYRUN"
            conflicts.append({"loc": label, "rule_id": rule["id"], "title": rule["title"], "text": clean, "hash": h})

    matched_fact_ids = set()
    if fact_guards:
        active_subjects = set()
        segments = clean.splitlines() if "\n" in clean else [clean]
        for seg in segments:
            seg = seg.strip()
            if not seg:
                continue
            normalized_seg = normalize_with_aliases(seg.lower(), aliases or [], compiled_aliases=compiled_aliases)
            clauses = [c.strip() for c in CLAUSE_SPLIT_RE.split(normalized_seg) if c and c.strip()]
            if not clauses:
                clauses = [normalized_seg]
            for clause in clauses:
                explicit_subjects = set()
                for fg in fact_guards:
                    s_re = fg.get("subj_re")
                    if (s_re.search(clause) if s_re is not None else (fg["subject"] in clause)):
                        explicit_subjects.add(fg["subject"])
                if explicit_subjects:
                    active_subjects = explicit_subjects
                if NEGATION_GUARD_RE.search(clause):
                    continue
                has_pronoun = bool(PRONOUN_REF_RE.search(clause))
                effective_subjects = explicit_subjects if explicit_subjects else (active_subjects if (has_pronoun or len(segments) > 1) else set())
                has_action = bool(ACTION_VERB_RE.search(clause))
                if not effective_subjects and not (has_pronoun and has_action):
                    continue
                msg_tags = extract_semantic_tags(clause)
                for fg in fact_guards:
                    if fg["id"] in matched_fact_ids:
                        continue
                    unscoped_mode = False
                    if fg["subject"] not in effective_subjects:
                        if has_pronoun and has_action and not explicit_subjects:
                            unscoped_mode = True
                        else:
                            continue
                    o_re = fg.get("obj_re")
                    exact_hit = bool(o_re.search(clause)) if o_re is not None else (fg["object"] in clause)
                    obj_tags = fg.get("obj_tags")
                    if obj_tags is None:
                        obj_tags = extract_semantic_tags(fg["object"])
                    semantic_hit = bool(obj_tags and (obj_tags & msg_tags))
                    if exact_hit or semantic_hit:
                        base_mode = "EXACT" if exact_hit else "SEMANTIC"
                        tag_mode = f"UNSCOPED-{base_mode}" if unscoped_mode else base_mode
                        h = log_audit_event(conn, f"CONFLICT:{fg['id']}:{tag_mode}", label) if (audit_log and conn is not None) else "DRYRUN"
                        matched_fact_ids.add(fg["id"])
                        conflicts.append({
                            "loc": label,
                            "rule_id": fg["id"],
                            "title": f"{fg['title']} [{tag_mode}]",
                            "text": seg,
                            "hash": h,
                        })

    if local_llm and not matched_fact_ids:
        llm_hit = run_local_llm_check(clean, fact_guards, local_llm, endpoint=ollama_url)
        if llm_hit:
            h = log_audit_event(conn, f"SEMANTIC:{llm_hit['rule_id']}", label) if (audit_log and conn is not None) else "DRYRUN"
            conflicts.append({"loc": label, "rule_id": llm_hit["rule_id"], "title": llm_hit["title"], "text": clean, "hash": h})

    if RUMOR_RE.search(clean) and not RUMOR_META_IGNORE_RE.search(clean):
        q_id = None
        if audit_log and conn is not None:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                cur = conn.execute(
                    "INSERT INTO quarantine (source, claim_text, status, created_at) VALUES (?, ?, 'PENDING', ?)",
                    (str(label)[:80], clean[:2000], utc_now()),
                )
                q_id = cur.lastrowid
                conn.execute("COMMIT;")
            except Exception:
                conn.execute("ROLLBACK;")
                raise
            h = log_audit_event(conn, "RUMOR_QUARANTINED", f"{label}#q{q_id}")
        else:
            h = "DRYRUN"
        rumors.append({"loc": label, "text": clean, "hash": h, "quarantine_id": q_id})

    return leaks, conflicts, rumors


def assert_safe_output_path(out_path):
    if os.path.islink(out_path):
        raise SystemExit("Blocked: --out cannot be a symlink.")
    cwd_real = os.path.realpath(os.getcwd())
    out_real = os.path.realpath(os.path.abspath(out_path))
    if os.path.commonpath([cwd_real, out_real]) != cwd_real:
        raise SystemExit("Blocked: --out path must remain strictly inside the current working directory.")
    return out_real


# ==================== SUBCOMMAND HANDLERS ====================
def cmd_init(args):
    conn = connect_db(args.db)
    try:
        h = log_audit_event(conn, "WORKSPACE_INIT", os.path.basename(args.db))
        print(f"Initialized ANIMA v{__version__} local bitemporal database at {args.db} (audit: 0x{h})")
    finally:
        conn.close()


def cmd_add_alias(args):
    conn = connect_db(args.db)
    try:
        alias, _ = scrub_text(args.alias.strip())
        canonical, _ = scrub_text(args.canonical.strip())
        if len(alias) < 2 or len(canonical) < 2:
            raise SystemExit("Error: --alias and --canonical must each be at least 2 characters.")
        conn.execute(
            "INSERT OR REPLACE INTO aliases (alias, canonical, created_at) VALUES (?, ?, ?)",
            (alias.lower(), canonical, utc_now()),
        )
        h = log_audit_event(conn, "ALIAS_SAVED", f"{alias}->{canonical}")
        print(f"Saved alias: '{alias}' -> '{canonical}' (audit: 0x{h})")
    finally:
        conn.close()


def cmd_add_fact(args):
    conn = connect_db(args.db)
    try:
        subj, s_leak = scrub_text(args.subject)
        rel, _ = scrub_text(args.relation.upper().replace(" ", "_"))
        obj, o_leak = scrub_text(args.object)
        src, _ = scrub_text(args.source)
        now = utc_now()
        if args.valid_from:
            try:
                valid_from = normalize_as_of(args.valid_from)
            except ValueError as exc:
                raise SystemExit(f"Error: {exc}")
        else:
            valid_from = now

        if len(subj.strip()) < 2 or len(rel.strip()) < 2 or len(obj.strip()) < 2:
            raise SystemExit("Error: --subject, --relation, and --object must each be at least 2 characters.")
        conn.execute("BEGIN IMMEDIATE;")
        try:
            cur = conn.execute(
                "UPDATE facts SET superseded_at = CASE WHEN valid_from > ? THEN valid_from ELSE ? END "
                "WHERE subject = ? AND relation = ? AND superseded_at IS NULL",
                (valid_from, valid_from, subj, rel),
            )
            superseded_count = cur.rowcount
            conn.execute(
                "INSERT INTO facts (subject, relation, object, source, valid_from, observed_at, superseded_at) VALUES (?, ?, ?, ?, ?, ?, NULL)",
                (subj, rel, obj, src, valid_from, now),
            )
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
        f_digest = compute_fact_digest(subj, rel, obj, src, valid_from)
        h = log_audit_event(conn, "FACT_COMMITTED", f"{subj}:{rel}", fact_digest=f_digest)
        note = f" (superseded {superseded_count} older fact)" if superseded_count else ""
        leak_note = " [secrets scrubbed]" if (s_leak or o_leak) else ""
        print(f"Saved fact: {subj} --[{rel}]--> {obj}{note}{leak_note} (audit: 0x{h})")
    finally:
        conn.close()


def cmd_add_rule(args):
    conn = connect_db(args.db)
    try:
        if not is_safe_regex_pattern(args.pattern) or not is_safe_regex_pattern(args.ignore_if):
            raise SystemExit("Error: pattern exceeds 256 chars or contains unsafe nested quantifiers (ReDoS risk).")
        try:
            re.compile(args.pattern, re.I)
            re.compile(args.ignore_if, re.I)
        except re.error as exc:
            raise SystemExit(f"Error: invalid regex pattern: {exc}")
        conn.execute(
            "INSERT OR REPLACE INTO rules (id, title, pattern, ignore_if, created_at) VALUES (?, ?, ?, ?, ?)",
            (args.id, args.title, args.pattern, args.ignore_if, utc_now()),
        )
        h = log_audit_event(conn, "RULE_SAVED", args.id)
        print(f"Saved rule {args.id}: {args.title} (audit: 0x{h})")
    finally:
        conn.close()


def cmd_audit(args):
    out_safe = assert_safe_output_path(args.out)
    load_custom_concepts(getattr(args, "concepts", None))
    conn = connect_db(args.db)
    try:
        try:
            if args.rules:
                rules = load_all_rules(conn, args.rules, required=True)
            else:
                default_r = "sample_data/rules.json"
                rules = load_all_rules(conn, default_r if (os.path.exists(default_r) and not os.path.islink(default_r)) else None, required=False)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            raise SystemExit(f"Error loading rules: {exc}")
        fact_guards = load_active_blocking_facts(conn)
        aliases = load_aliases(conn)
        compiled_aliases = compile_alias_matcher(aliases)
        all_leaks, all_conflicts, all_rumors, skipped = [], [], [], []

        for root, _, files in os.walk(args.input, followlinks=False):
            for fname in sorted(files):
                if not fname.endswith((".txt", ".md", ".json")) or fname in ("leak_report.md", "rules.json"):
                    continue
                fpath = os.path.join(root, fname)
                if os.path.islink(fpath):
                    skipped.append(f"{fname} (symlink skipped)")
                    continue
                if os.path.getsize(fpath) > MAX_FILE_BYTES:
                    skipped.append(f"{fname} (>10MB cap skipped)")
                    continue
                try:
                    for label, raw_text in iter_records_from_file(fpath, fname):
                        l, c, r = analyze_text(
                            conn, label, raw_text, rules, fact_guards,
                            aliases=aliases, compiled_aliases=compiled_aliases,
                            local_llm=args.local_llm, ollama_url=args.ollama_url
                        )
                        all_leaks.extend(l)
                        all_conflicts.extend(c)
                        all_rumors.extend(r)
                except Exception as exc:
                    skipped.append(f"{fname} (parse skipped: {exc})")

        last_row = conn.execute("SELECT chain_hash FROM audit_chain ORDER BY id DESC LIMIT 1").fetchone()
        final_hash = last_row[0] if last_row else "GENESIS"

        report_lines = [
            "# ANIMA — 1-Page CEO Leak Audit Report",
            f"Generated: {utc_now()} | Engine: ANIMA v{__version__} | Anonymized Audit Chain Proof: `sha256:0x{final_hash}`",
            "",
            "## Executive Summary",
            f"- **Privacy & Secret Leaks Scrubbed:** {len(all_leaks)}",
            f"- **Mistakes / Rule & Fact Conflicts Caught:** {len(all_conflicts)}",
            f"- **Unverified Rumors Held Back:** {len(all_rumors)}",
            "",
            "## 1. Secrets & Private Data Scrubbed",
        ]
        if not all_leaks:
            report_lines.append("- None detected.")
        for item in all_leaks:
            report_lines.append(f"- `{item['loc']}` — {item['text']} (`0x{item['hash']}`)")

        report_lines += ["", "## 2. Company Rule & Memory Conflicts Caught (All Scrubbed)"]
        if not all_conflicts:
            report_lines.append("- None detected.")
        for item in all_conflicts:
            report_lines.append(f"- **{item['rule_id']}** (`{item['loc']}`): {item['title']} — Caught: *\"{item['text']}\"* (`0x{item['hash']}`)")

        report_lines += ["", "## 3. Unverified Rumors Held Back (All Scrubbed)"]
        if not all_rumors:
            report_lines.append("- None detected.")
        for item in all_rumors:
            report_lines.append(f"- `{item['loc']}` — *\"{item['text']}\"* (`0x{item['hash']}`)")

        if skipped:
            report_lines += ["", "## Skipped Files (Safety Guards)"]
            for s in skipped:
                report_lines.append(f"- {s}")

        with open(out_safe, "w", encoding="utf-8") as f:
            f.write("\n".join(report_lines) + "\n")

        summary = {
            "report": args.out,
            "leaks": len(all_leaks),
            "conflicts": len(all_conflicts),
            "rumors": len(all_rumors),
            "audit_hash": f"0x{final_hash}",
        }
        if args.json:
            print(json.dumps(summary, indent=2))
        else:
            print(f"ANIMA Audit Complete -> {args.out} | Leaks: {len(all_leaks)} | Conflicts: {len(all_conflicts)} | Rumors: {len(all_rumors)} | Hash: 0x{final_hash}")

        if args.fail_on_findings and (all_leaks or all_conflicts):
            sys.exit(1)
    finally:
        conn.close()


def cmd_check(args):
    load_custom_concepts(getattr(args, "concepts", None))
    conn = connect_db(args.db)
    try:
        try:
            if args.rules:
                rules = load_all_rules(conn, args.rules, required=True)
            else:
                default_r = "sample_data/rules.json"
                rules = load_all_rules(conn, default_r if (os.path.exists(default_r) and not os.path.islink(default_r)) else None, required=False)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            raise SystemExit(f"Error loading rules: {exc}")
        fact_guards = load_active_blocking_facts(conn)
        aliases = load_aliases(conn)
        compiled_aliases = compile_alias_matcher(aliases)
        text = args.text if args.text is not None else sys.stdin.read(MAX_FILE_BYTES)
        leaks, conflicts, rumors = analyze_text(
            conn, args.source, text, rules, fact_guards,
            aliases=aliases, compiled_aliases=compiled_aliases,
            local_llm=args.local_llm, ollama_url=args.ollama_url
        )

        result = {
            "status": "BLOCKED" if (leaks or conflicts) else "CLEAN",
            "rules_loaded": len(rules),
            "leaks": leaks,
            "conflicts": conflicts,
            "rumors": rumors,
        }
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            if result["status"] == "CLEAN":
                print("ANIMA CHECK PASSED: No leaks or rule violations detected.")
            else:
                print(f"ANIMA CHECK BLOCKED: {len(leaks)} leak(s), {len(conflicts)} conflict(s) detected.")
                for l in leaks:
                    print(f"  [LEAK] {l['text']}")
                for c in conflicts:
                    print(f"  [{c['rule_id']}] {c['title']}")
        if leaks or conflicts:
            sys.exit(1)
    finally:
        conn.close()


def query_facts(conn, as_of=None):
    if as_of:
        ts = normalize_as_of(as_of)
        return conn.execute(
            "SELECT id, subject, relation, object, source, valid_from, superseded_at "
            "FROM facts WHERE valid_from <= ? AND (superseded_at IS NULL OR superseded_at > ?) "
            "ORDER BY id DESC",
            (ts, ts),
        ).fetchall()
    return conn.execute(
        "SELECT id, subject, relation, object, source, valid_from, superseded_at FROM facts ORDER BY id DESC"
    ).fetchall()


def cmd_memory(args):
    conn = connect_db(args.db)
    try:
        as_of = getattr(args, "as_of", None)
        try:
            rows = query_facts(conn, as_of=as_of)
        except ValueError as exc:
            raise SystemExit(f"Error: {exc}")
        if not rows:
            print("No facts recorded for the requested window.")
            return
        if as_of:
            print(f"Bitemporal Snapshot as of {normalize_as_of(as_of)}:")
        for r in rows:
            status = "ACTIVE" if (r[6] is None or (as_of and r[6] > normalize_as_of(as_of))) else f"SUPERSEDED({r[6]})"
            print(f"#{r[0]} [{status}] {r[1]} --[{r[2]}]--> {r[3]} | source={r[4]} | valid_from={r[5]}")
    finally:
        conn.close()


def cmd_quarantine(args):
    conn = connect_db(args.db)
    try:
        action = args.q_action
        if action == "list":
            if args.all:
                rows = conn.execute(
                    "SELECT id, status, source, claim_text, created_at, reviewed_by FROM quarantine ORDER BY id DESC"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, status, source, claim_text, created_at, reviewed_by FROM quarantine WHERE status = 'PENDING' ORDER BY id DESC"
                ).fetchall()
            if not rows:
                print("Quarantine queue is empty.")
                return
            for qid, st, src_lbl, claim, cts, rev in rows:
                rev_note = f" | reviewed_by={rev}" if rev else ""
                print(f"Q#{qid} [{st}] ({src_lbl} @ {cts}{rev_note}): {claim}")
        elif action == "promote":
            subj, _ = scrub_text(args.subject.strip())
            rel, _ = scrub_text(args.relation.strip().upper().replace(" ", "_"))
            obj, _ = scrub_text(args.object.strip())
            reviewer, _ = scrub_text(args.approved_by.strip())
            if len(subj) < 2 or len(rel) < 2 or len(obj) < 2 or len(reviewer) < 2:
                raise SystemExit("Error: subject, relation, object, and approved-by must each be >= 2 chars.")
            now = utc_now()
            conn.execute("BEGIN IMMEDIATE;")
            try:
                cur = conn.execute(
                    "UPDATE quarantine SET status = 'PROMOTED', reviewed_at = ?, reviewed_by = ? "
                    "WHERE id = ? AND status = 'PENDING'",
                    (now, reviewer, args.id),
                )
                if cur.rowcount != 1:
                    conn.execute("ROLLBACK;")
                    raise SystemExit(f"Error: Quarantine item Q#{args.id} not found or already reviewed.")
                conn.execute(
                    "UPDATE facts SET superseded_at = ? WHERE subject = ? AND relation = ? AND superseded_at IS NULL",
                    (now, subj, rel),
                )
                conn.execute(
                    "INSERT INTO facts (subject, relation, object, source, valid_from, observed_at, superseded_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, NULL)",
                    (subj, rel, obj, f"quarantine#{args.id}:approved_by:{reviewer}", now, now),
                )
                conn.execute("COMMIT;")
            except SystemExit:
                raise
            except Exception:
                conn.execute("ROLLBACK;")
                raise
            f_digest = compute_fact_digest(subj, rel, obj, f"quarantine#{args.id}:approved_by:{reviewer}", now)
            h = log_audit_event(conn, "QUARANTINE_PROMOTED", f"Q#{args.id}:{subj}:{rel}", fact_digest=f_digest)
            print(f"Promoted Q#{args.id} -> {subj} --[{rel}]--> {obj} (approved_by={reviewer}, audit: 0x{h})")
        elif action == "dismiss":
            reviewer, _ = scrub_text(args.reviewed_by.strip())
            if len(reviewer) < 2:
                raise SystemExit("Error: --reviewed-by must be >= 2 chars.")
            now = utc_now()
            conn.execute("BEGIN IMMEDIATE;")
            try:
                cur = conn.execute(
                    "UPDATE quarantine SET status = 'DISMISSED', reviewed_at = ?, reviewed_by = ? "
                    "WHERE id = ? AND status = 'PENDING'",
                    (now, reviewer, args.id),
                )
                if cur.rowcount != 1:
                    conn.execute("ROLLBACK;")
                    raise SystemExit(f"Error: Quarantine item Q#{args.id} not found or already reviewed.")
                conn.execute("COMMIT;")
            except SystemExit:
                raise
            except Exception:
                conn.execute("ROLLBACK;")
                raise
            h = log_audit_event(conn, "QUARANTINE_DISMISSED", f"Q#{args.id}")
            print(f"Dismissed Q#{args.id} (reviewed_by={reviewer}, audit: 0x{h})")
    finally:
        conn.close()


def cmd_verify_audit(args):
    conn = connect_db(args.db)
    try:
        rows = conn.execute("SELECT id, timestamp, event_type, event_ref, prev_hash, chain_hash FROM audit_chain ORDER BY id ASC").fetchall()
        if not rows:
            raise SystemExit("AUDIT TAMPER DETECTED: audit_chain is empty (0 entries)!")
        key_bytes = _get_audit_key()
        expected_prev = "GENESIS"
        recorded_fact_digests = set()
        for row_id, ts, etype, eref, prev_h, stored_h in rows:
            recomputed = _compute_chain_hash(expected_prev, ts, etype, eref, key_bytes=key_bytes)
            if prev_h != expected_prev or not hmac.compare_digest(recomputed, stored_h):
                raise SystemExit(f"AUDIT TAMPER DETECTED at entry #{row_id}!")
            if "|fact:" in eref:
                recorded_fact_digests.add(eref.split("|fact:", 1)[1])
            expected_prev = stored_h
        if recorded_fact_digests:
            fact_rows = conn.execute("SELECT id, subject, relation, object, source, valid_from FROM facts WHERE superseded_at IS NULL").fetchall()
            for fid, subj, rel, obj, src_f, vf in fact_rows:
                dig = compute_fact_digest(subj, rel, obj, src_f, vf)
                if dig not in recorded_fact_digests:
                    raise SystemExit(f"AUDIT TAMPER DETECTED: active fact #{fid} does not match any audited fact digest!")
        expect_head = getattr(args, "expect_head", None)
        if expect_head:
            clean_exp = expect_head[2:] if expect_head.startswith("0x") else expect_head
            if not hmac.compare_digest(expected_prev, clean_exp):
                raise SystemExit(f"AUDIT HEAD MISMATCH: expected 0x{clean_exp}, got 0x{expected_prev}!")
        print(f"AUDIT CHAIN VERIFIED: {len(rows)} entries intact (head: 0x{expected_prev})")
    finally:
        conn.close()


def cmd_install_hook(args):
    """Installs a local zero-dependency .git/hooks/pre-commit guard."""
    git_dir = os.path.join(os.getcwd(), ".git")
    if not os.path.isdir(git_dir):
        raise SystemExit("Error: No .git directory found in current working directory.")
    hooks_dir = os.path.join(git_dir, "hooks")
    os.makedirs(hooks_dir, exist_ok=True)
    hook_path = os.path.join(hooks_dir, "pre-commit")
    if os.path.islink(hook_path):
        raise SystemExit("Blocked: .git/hooks/pre-commit is a symlink.")
    if os.path.exists(hook_path) and not args.force:
        existing = open(hook_path, "r", encoding="utf-8", errors="ignore").read()
        if "ANIMA_PRE_COMMIT_GUARD" not in existing:
            raise SystemExit("Refusing to overwrite existing pre-commit hook (pass --force to replace).")
    anima_abs = shlex.quote(os.path.abspath(__file__))
    db_q = shlex.quote(args.db)
    concepts_arg = f" --concepts {shlex.quote(args.concepts)}" if args.concepts else ""
    rules_arg = f" --rules {shlex.quote(args.rules)}" if args.rules else ""
    hook_script = (
        "#!/bin/sh\n"
        f"# ANIMA_PRE_COMMIT_GUARD v{__version__}\n"
        r"DIFF=$(git diff --cached --unified=0 | grep -E '^\+[^+]' || true)" + "\n"
        'if [ -n "$DIFF" ]; then\n'
        f'  printf "%s\n" "$DIFF" | python3 {anima_abs} --db {db_q} check --source git_pre_commit{rules_arg}{concepts_arg}\n'
        "  exit $?\n"
        "fi\n"
        "exit 0\n"
    )
    with open(hook_path, "w", encoding="utf-8") as f:
        f.write(hook_script)
    os.chmod(hook_path, 0o755)
    print(f"Installed ANIMA v{__version__} pre-commit hook at {hook_path}")



# --- Memory Version Control (anima_git) ---
import anima_git as _anima_git


def _print_mem_error(exc: Exception, as_json: bool) -> None:
    if as_json:
        payload = {"error": str(exc), "type": type(exc).__name__}
        if isinstance(exc, _anima_git.MergeConflictError):
            payload["conflicts"] = exc.conflicts
        print(json.dumps(payload, indent=2))
    else:
        print(f"Error: {exc}", file=sys.stderr)
    sys.exit(2)


def cmd_mem_status(args):
    conn = connect_db(args.db, init_schema=False)
    try:
        res = _anima_git.mem_status(conn, utc_now)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"Branch: {res['branch']} ({res['head'][:12]})")
            if not res["dirty"]:
                print("Working memory is clean.")
            else:
                ch = res["changes"]
                for f in ch["added"]:
                    print(f"  + {f['subject']}:{f['relation']} = {f['object']}")
                for f in ch["removed"]:
                    print(f"  - {f['subject']}:{f['relation']} = {f['object']}")
                for m in ch["modified"]:
                    print(f"  ~ {m['subject']}:{m['relation']}: {m['before']['object']} -> {m['after']['object']}")
    except _anima_git.MemoryGitError as exc:
        _print_mem_error(exc, args.json)
    finally:
        conn.close()


def cmd_mem_commit(args):
    conn = connect_db(args.db, init_schema=False)
    try:
        res = _anima_git.mem_commit(
            conn, args.message, author=args.author, allow_empty=args.allow_empty,
            utc_now_fn=utc_now, scrub_fn=scrub_text, audit_fn=log_audit_event,
        )
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"[{res['branch']} {res['commit_id'][:12]}] {res['message']} ({res['fact_count']} facts)")
    except _anima_git.MemoryGitError as exc:
        _print_mem_error(exc, args.json)
    finally:
        conn.close()


def cmd_mem_branch(args):
    conn = connect_db(args.db, init_schema=False)
    try:
        res = _anima_git.mem_branch(
            conn, name=args.name, start_ref=args.start_ref, delete=args.delete,
            utc_now_fn=utc_now, audit_fn=log_audit_event,
        )
        if args.json:
            print(json.dumps(res, indent=2))
        elif "deleted" in res:
            print(f"Deleted branch {res['deleted']}")
        elif "branch" in res:
            print(f"Created branch {res['branch']} at {res['commit_id'][:12]}")
        else:
            for b, cid in res["branches"].items():
                mark = "*" if b == res["current"] else " "
                print(f"{mark} {b}  {cid[:12]}")
    except _anima_git.MemoryGitError as exc:
        _print_mem_error(exc, args.json)
    finally:
        conn.close()


def cmd_mem_checkout(args):
    conn = connect_db(args.db, init_schema=False)
    try:
        res = _anima_git.mem_checkout(
            conn, args.branch, create=args.create, force=args.force,
            allow_human_overwrite=True, utc_now_fn=utc_now, audit_fn=log_audit_event,
        )
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"Switched to branch '{res['branch']}' ({res['commit_id'][:12]}, {res['active_facts']} active facts)")
    except _anima_git.MemoryGitError as exc:
        _print_mem_error(exc, args.json)
    finally:
        conn.close()


def cmd_mem_diff(args):
    conn = connect_db(args.db, init_schema=False)
    try:
        res = _anima_git.mem_diff(conn, args.ref_a, args.ref_b, utc_now_fn=utc_now)
        if args.json:
            print(json.dumps(res, indent=2))
        elif res["is_empty"]:
            print(f"No differences between {res['ref_a']} and {res['ref_b']}.")
        else:
            for f in res["added"]:
                print(f"+ {f['subject']}:{f['relation']} = {f['object']}")
            for f in res["removed"]:
                print(f"- {f['subject']}:{f['relation']} = {f['object']}")
            for m in res["modified"]:
                print(f"~ {m['subject']}:{m['relation']}: {m['before']['object']} -> {m['after']['object']}")
    except _anima_git.MemoryGitError as exc:
        _print_mem_error(exc, args.json)
    finally:
        conn.close()


def cmd_mem_merge(args):
    conn = connect_db(args.db, init_schema=False)
    try:
        res = _anima_git.mem_merge(
            conn, args.branch, strategy=args.strategy, author=args.author,
            message=args.message, allow_human_overwrite=True,
            utc_now_fn=utc_now, scrub_fn=scrub_text, audit_fn=log_audit_event,
        )
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"Merge status: {res['status']} on '{res['branch']}' ({res['commit_id'][:12]})")
    except _anima_git.MemoryGitError as exc:
        _print_mem_error(exc, args.json)
    finally:
        conn.close()


def cmd_mem_rollback(args):
    conn = connect_db(args.db, init_schema=False)
    try:
        res = _anima_git.mem_rollback(
            conn, args.target, author=args.author, message=args.message,
            allow_human_overwrite=True, utc_now_fn=utc_now,
            scrub_fn=scrub_text, audit_fn=log_audit_event,
        )
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"Rolled back '{res['branch']}' to {res['restored_ref'][:12]} (new commit {res['commit_id'][:12]})")
    except _anima_git.MemoryGitError as exc:
        _print_mem_error(exc, args.json)
    finally:
        conn.close()


def cmd_mem_blame(args):
    conn = connect_db(args.db, init_schema=False)
    try:
        events = _anima_git.mem_blame(conn, args.subject, args.relation, ref=args.ref, utc_now_fn=utc_now)
        if args.json:
            print(json.dumps(events, indent=2))
        elif not events:
            print(f"No history for {args.subject}:{args.relation}")
        else:
            for ev in events:
                val = ev["fact"]["object"] if ev["fact"] else "<removed>"
                print(f"{ev['commit_id'][:12]}  {ev['action']:<8}  [{ev['author']}]  {val}  ({ev['message']})")
    except _anima_git.MemoryGitError as exc:
        _print_mem_error(exc, args.json)
    finally:
        conn.close()


def cmd_mem_log(args):
    conn = connect_db(args.db, init_schema=False)
    try:
        commits = _anima_git.mem_log(conn, ref=args.ref, limit=args.limit, utc_now_fn=utc_now)
        if args.json:
            print(json.dumps(commits, indent=2))
        else:
            for c in commits:
                print(f"{c['commit_id'][:12]}  {c['timestamp'][:19]}Z  [{c['author']}]  {c['message']}")
    except _anima_git.MemoryGitError as exc:
        _print_mem_error(exc, args.json)
    finally:
        conn.close()


def cmd_mem_verify(args):
    conn = connect_db(args.db, init_schema=False)
    try:
        res = _anima_git.mem_verify(conn, utc_now_fn=utc_now)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"OK: verified {res['commits_verified']} memory commit(s).")
    except _anima_git.MemoryGitError as exc:
        _print_mem_error(exc, args.json)
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(prog="anima", description=f"ANIMA v{__version__} Local-First Zero-Trust Company Brain CLI")
    parser.add_argument("--db", default=".anima/memory.db", help="Path to local SQLite memory DB")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialize local SQLite bitemporal database")
    p_init.set_defaults(func=cmd_init)

    p_alias = sub.add_parser("add-alias", help="Map an alias to a canonical entity name")
    p_alias.add_argument("--alias", required=True)
    p_alias.add_argument("--canonical", required=True)
    p_alias.set_defaults(func=cmd_add_alias)

    p_fact = sub.add_parser("add-fact", help="Add a verified bitemporal fact (auto-supersedes older values)")
    p_fact.add_argument("--subject", required=True)
    p_fact.add_argument("--relation", required=True)
    p_fact.add_argument("--object", required=True)
    p_fact.add_argument("--source", default="verified_doc")
    p_fact.add_argument("--valid-from", dest="valid_from", default=None)
    p_fact.set_defaults(func=cmd_add_fact)

    p_rule = sub.add_parser("add-rule", help="Add a deterministic safety rule")
    p_rule.add_argument("--id", required=True)
    p_rule.add_argument("--title", required=True)
    p_rule.add_argument("--pattern", required=True)
    p_rule.add_argument("--ignore-if", dest="ignore_if", default="$^")
    p_rule.set_defaults(func=cmd_add_rule)

    p_audit = sub.add_parser("audit", help="Scan .txt, .md, and Slack .json exports into a CEO Leak Report")
    p_audit.add_argument("--input", default="sample_data")
    p_audit.add_argument("--rules", default=None)
    p_audit.add_argument("--concepts", default=None, help="Optional client JSON file with custom semantic concept clusters")
    p_audit.add_argument("--out", default="leak_report.md")
    p_audit.add_argument("--local-llm", dest="local_llm", default=None, help="Optional localhost Ollama model (e.g. llama3.2)")
    p_audit.add_argument("--ollama-url", dest="ollama_url", default="http://127.0.0.1:11434/api/generate")
    p_audit.add_argument("--json", action="store_true")
    p_audit.add_argument("--fail-on-findings", action="store_true")
    p_audit.set_defaults(func=cmd_audit)

    p_check = sub.add_parser("check", help="Check a single text/PR payload (exit 1 if blocked)")
    p_check.add_argument("--text", default=None)
    p_check.add_argument("--source", default="cli_check")
    p_check.add_argument("--rules", default=None)
    p_check.add_argument("--concepts", default=None, help="Optional client JSON file with custom semantic concept clusters")
    p_check.add_argument("--local-llm", dest="local_llm", default=None, help="Optional localhost Ollama model (e.g. llama3.2)")
    p_check.add_argument("--ollama-url", dest="ollama_url", default="http://127.0.0.1:11434/api/generate")
    p_check.add_argument("--json", action="store_true")
    p_check.set_defaults(func=cmd_check)

    p_mem = sub.add_parser("memory", help="List bitemporal facts (supports --as-of time travel)")
    p_mem.add_argument("--as-of", dest="as_of", default=None, help="Reconstruct truth at YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ")
    p_mem.set_defaults(func=cmd_memory)

    p_quar = sub.add_parser("quarantine", help="Inspect, promote, or dismiss quarantined unverified rumors")
    q_sub = p_quar.add_subparsers(dest="q_action", required=True)
    p_ql = q_sub.add_parser("list", help="List quarantined rumors")
    p_ql.add_argument("--all", action="store_true", help="Include already reviewed items")
    p_ql.set_defaults(func=cmd_quarantine)
    p_qp = q_sub.add_parser("promote", help="Promote a pending rumor to a verified fact")
    p_qp.add_argument("--id", type=int, required=True)
    p_qp.add_argument("--subject", required=True)
    p_qp.add_argument("--relation", required=True)
    p_qp.add_argument("--object", required=True)
    p_qp.add_argument("--approved-by", dest="approved_by", required=True)
    p_qp.set_defaults(func=cmd_quarantine)
    p_qd = q_sub.add_parser("dismiss", help="Dismiss a pending rumor")
    p_qd.add_argument("--id", type=int, required=True)
    p_qd.add_argument("--reviewed-by", dest="reviewed_by", required=True)
    p_qd.set_defaults(func=cmd_quarantine)

    p_ver = sub.add_parser("verify-audit", help="Verify SHA-256 audit chain integrity")
    p_ver.add_argument("--expect-head", dest="expect_head", default=None, help="Optional pinned head hash to verify against")
    p_ver.set_defaults(func=cmd_verify_audit)

    p_hook = sub.add_parser("install-hook", help="Install a local .git/hooks/pre-commit secret & rule guard")
    p_hook.add_argument("--rules", default=None)
    p_hook.add_argument("--concepts", default=None)
    p_hook.add_argument("--force", action="store_true", help="Overwrite an existing non-ANIMA pre-commit hook")
    p_hook.set_defaults(func=cmd_install_hook)


    p_ms = sub.add_parser("mem-status", help="Show active memory branch and uncommitted fact changes")
    p_ms.add_argument("--json", action="store_true")
    p_ms.set_defaults(func=cmd_mem_status)

    p_mc = sub.add_parser("mem-commit", help="Save a tamper-evident snapshot of current active facts")
    p_mc.add_argument("-m", "--message", required=True)
    p_mc.add_argument("--author", default="human")
    p_mc.add_argument("--allow-empty", action="store_true")
    p_mc.add_argument("--json", action="store_true")
    p_mc.set_defaults(func=cmd_mem_commit)

    p_mb = sub.add_parser("mem-branch", help="List, create, or delete memory branches")
    p_mb.add_argument("name", nargs="?", default=None)
    p_mb.add_argument("--from", dest="start_ref", default=None)
    p_mb.add_argument("-d", "--delete", default=None)
    p_mb.add_argument("--json", action="store_true")
    p_mb.set_defaults(func=cmd_mem_branch)

    p_mco = sub.add_parser("mem-checkout", help="Switch active memory branch")
    p_mco.add_argument("branch")
    p_mco.add_argument("-b", "--create", action="store_true")
    p_mco.add_argument("-f", "--force", action="store_true")
    p_mco.add_argument("--json", action="store_true")
    p_mco.set_defaults(func=cmd_mem_checkout)

    p_md = sub.add_parser("mem-diff", help="Show added, removed, and changed facts between two refs")
    p_md.add_argument("ref_a")
    p_md.add_argument("ref_b", nargs="?", default="WORKTREE")
    p_md.add_argument("--json", action="store_true")
    p_md.set_defaults(func=cmd_mem_diff)

    p_mm = sub.add_parser("mem-merge", help="3-way merge another memory branch into the active branch")
    p_mm.add_argument("branch")
    p_mm.add_argument("--strategy", choices=("fail", "ours", "theirs", "latest_valid"), default="fail")
    p_mm.add_argument("--author", default="human")
    p_mm.add_argument("-m", "--message", default=None)
    p_mm.add_argument("--json", action="store_true")
    p_mm.set_defaults(func=cmd_mem_merge)

    p_mr = sub.add_parser("mem-rollback", help="Safely restore an older memory snapshot without erasing history")
    p_mr.add_argument("target")
    p_mr.add_argument("--author", default="human")
    p_mr.add_argument("-m", "--message", default=None)
    p_mr.add_argument("--json", action="store_true")
    p_mr.set_defaults(func=cmd_mem_rollback)

    p_mbl = sub.add_parser("mem-blame", help="Show every commit that changed a fact (subject + relation)")
    p_mbl.add_argument("subject")
    p_mbl.add_argument("relation")
    p_mbl.add_argument("--ref", default=None)
    p_mbl.add_argument("--json", action="store_true")
    p_mbl.set_defaults(func=cmd_mem_blame)

    p_ml = sub.add_parser("mem-log", help="List memory commit history")
    p_ml.add_argument("--ref", default=None)
    p_ml.add_argument("-n", "--limit", type=int, default=20)
    p_ml.add_argument("--json", action="store_true")
    p_ml.set_defaults(func=cmd_mem_log)

    p_mv = sub.add_parser("mem-verify", help="Verify cryptographic hashes of all memory commits")
    p_mv.add_argument("--json", action="store_true")
    p_mv.set_defaults(func=cmd_mem_verify)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
