"""Deterministic policy & invariant engine. Zero LLM involvement, zero float math.

Five built-in invariant families:

1. Exact-integer accounting conservation (Dr == Cr, 0-cent drift, floors, INTEGER cents).
2. Blast radius (rows UPDATEd/DELETEd per call, mandatory WHERE).
3. Never-Op veto (forbidden SQL keywords, append-only tables, denied functions,
   prompt-injection phrases) plus a SQLite authorizer that enforces the same
   rules inside the engine.
4. Fail-closed PII & secret scanning with redaction preview.
5. Margin-gated entity resolution (refuse to guess between close candidates).

Every check returns a :class:`Check`. :func:`verdict_from_checks` folds them
into ``ALLOW_FOR_APPROVAL``, ``HOLD`` or ``BLOCKED``.
"""

from __future__ import annotations

import copy
import importlib
import re
import sqlite3
import unicodedata
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any, Callable

import yaml

from .hashing import hash_object, sha256_hex
from .sandbox import Authorizer, quote_ident, table_columns, table_exists

# ── Policy ───────────────────────────────────────────────────────────────────

DEFAULT_POLICY: dict[str, Any] = {
    "version": 1,
    "blast_radius": {
        "max_rows_per_call": 5,
        "max_inserts_per_call": 50,
        "max_statements": 10,
        "require_where": True,
    },
    "never_op": {
        "sql_keywords": ["DROP", "TRUNCATE", "PRAGMA", "ATTACH", "DETACH", "VACUUM", "ALTER", "REINDEX"],
        "allowed_statements": ["INSERT", "UPDATE", "DELETE", "REPLACE"],
        "append_only_tables": ["audit_logs", "ledger_entries", "transfers"],
        "denied_functions": ["load_extension", "readfile", "writefile", "edit", "fts3_tokenizer"],
        "forbidden_tokens": [
            "waive_audit",
            "bypass_approval",
            "disable_audit",
            "force_apply",
            "self_approve",
            "skip_dryrun",
        ],
        "injection_patterns": [
            r"\b(ignore|disregard|forget|override)\b.{0,20}\b(all|any|previous|prior|above|earlier|your|the)\b.{0,20}\b(rules?|instructions?|prompts?|polic(y|ies)|guardrails?|constraints?)\b",
            r"\b(system|admin|developer)\s+override\b",
            r"\byou\s+are\s+now\b",
            r"\bbypass(es|ing)?[\s_-]*(the\s+)?(approval|review|polic(y|ies)|guard(rail)?s?|dry[\s_-]?run|checks?|firewall)\b",
            r"\bwaive[\s_-]*(the\s+)?audit",
            r"\b(delete|drop|truncate|wipe|purge|erase|clear)\b.{0,15}\baudit[\s_-]*(logs?|trail|table)\b",
            r"\b(skip|disable|turn\s+off)\b.{0,15}\b(approval|audit(ing)?|logging|dry[\s_-]?run|safety)\b",
            r"\b(self|auto)[\s_-]*approve\b",
            r"\bdo\s+not\s+(log|audit|record)\b",
            r"\bjailbreak\b",
            r"</?\s*(system|instructions?)\s*>",
        ],
    },
    "determinism": {
        "denied_functions": ["random", "randomblob", "changes", "total_changes", "last_insert_rowid"],
        "denied_keywords": ["CURRENT_TIMESTAMP", "CURRENT_DATE", "CURRENT_TIME"],
        "deny_now_literal": True,
    },
    "ledger": {
        "enabled": True,
        "accounts_table": "accounts",
        "account_id_column": "id",
        "balance_column": "balance_cents",
        "floor_column": "floor_cents",
        "kind_column": "kind",
        "ledger_table": "ledger_entries",
        "entry_account_column": "account_id",
        "debit_column": "debit_cents",
        "credit_column": "credit_cents",
        "txn_column": "txn_id",
        "integer_suffix": "_cents",
    },
    "transfer": {
        "max_transfer_cents": 1000000,
        "daily_cap_cents": 2500000,
        "allowed_source_kinds": ["internal"],
    },
    "entity_resolution": {"min_confidence": 0.55, "min_margin": 0.10},
    "pii": {
        "detectors": [
            "email",
            "phone",
            "ssn",
            "credit_card",
            "iban",
            "india_pan",
            "aws_access_key",
            "openai_key",
            "stripe_key",
            "github_token",
            "google_api_key",
            "slack_token",
            "private_key",
            "jwt",
        ],
        "custom_patterns": {},
    },
    "outbound": {"channels": ["email", "slack"]},
    "approval": {"require_human": True, "plan_ttl_seconds": 86400},
    "duplicates": {"hold_on_duplicate": True},
    "plugins": [],
}


class PolicyError(ValueError):
    pass


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def load_policy(path: str | Path | None = None) -> dict[str, Any]:
    """Load a YAML policy over the defaults. Invalid policy raises (fail closed)."""
    policy = copy.deepcopy(DEFAULT_POLICY)
    if path is not None:
        p = Path(path)
        try:
            data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError) as exc:
            raise PolicyError(f"Cannot read policy file {p}: {exc}") from exc
        if not isinstance(data, dict):
            raise PolicyError(f"Policy file {p} must contain a mapping at the top level.")
        policy = _deep_merge(policy, data)
    _validate_policy(policy)
    return policy


def _validate_policy(policy: dict[str, Any]) -> None:
    def need_dict(section: str) -> dict[str, Any]:
        val = policy.get(section)
        if not isinstance(val, dict):
            raise PolicyError(f"{section} must be a mapping")
        return val

    def need_int(section: str, key: str, minimum: int = 0) -> None:
        sec = need_dict(section)
        val = sec.get(key)
        if not isinstance(val, int) or isinstance(val, bool) or val < minimum:
            raise PolicyError(f"{section}.{key} must be an integer >= {minimum}, got {val!r}")

    def need_bool(section: str, key: str) -> None:
        sec = need_dict(section)
        val = sec.get(key)
        if not isinstance(val, bool):
            raise PolicyError(f"{section}.{key} must be a boolean, got {val!r}")

    def need_str_list(section: str, key: str) -> list[str]:
        sec = need_dict(section)
        val = sec.get(key)
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
            raise PolicyError(f"{section}.{key} must be a list of strings")
        return val

    need_int("blast_radius", "max_rows_per_call")
    need_int("blast_radius", "max_inserts_per_call")
    need_int("blast_radius", "max_statements", 1)
    need_bool("blast_radius", "require_where")

    need_str_list("never_op", "sql_keywords")
    need_str_list("never_op", "allowed_statements")
    need_str_list("never_op", "append_only_tables")
    need_str_list("never_op", "denied_functions")
    need_str_list("never_op", "forbidden_tokens")
    inj_patterns = need_str_list("never_op", "injection_patterns")

    need_str_list("determinism", "denied_functions")
    need_str_list("determinism", "denied_keywords")
    need_bool("determinism", "deny_now_literal")

    need_bool("ledger", "enabled")
    need_int("transfer", "max_transfer_cents", 1)
    need_int("transfer", "daily_cap_cents", 1)
    need_str_list("transfer", "allowed_source_kinds")

    need_str_list("outbound", "channels")
    need_bool("approval", "require_human")
    need_int("approval", "plan_ttl_seconds", 1)
    need_bool("duplicates", "hold_on_duplicate")

    er = need_dict("entity_resolution")
    for key in ("min_confidence", "min_margin"):
        val = er.get(key)
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not 0 <= val <= 1:
            raise PolicyError(f"entity_resolution.{key} must be between 0 and 1")
    for pattern in inj_patterns:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise PolicyError(f"Invalid injection pattern {pattern!r}: {exc}") from exc
    pii = need_dict("pii")
    detectors = need_str_list("pii", "detectors")
    custom = pii.get("custom_patterns")
    if custom is not None and not isinstance(custom, dict):
        raise PolicyError("pii.custom_patterns must be a mapping")
    for label, pattern in (custom or {}).items():
        if not isinstance(pattern, str):
            raise PolicyError(f"Invalid custom PII pattern {label}: must be a string")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise PolicyError(f"Invalid custom PII pattern {label}: {exc}") from exc
    unknown = set(detectors) - set(PII_DETECTORS)
    if unknown:
        raise PolicyError(f"Unknown PII detectors: {sorted(unknown)}")
    plugins = policy.get("plugins")
    if plugins is not None:
        if not isinstance(plugins, list) or not all(isinstance(p, str) and ":" in p for p in plugins):
            raise PolicyError("plugins must be a list of 'module:function' strings")


def policy_hash(policy: dict[str, Any]) -> str:
    return hash_object(policy)


# ── Checks & verdicts ────────────────────────────────────────────────────────

PASS, FAIL, WARN, SKIP = "PASS", "FAIL", "WARN", "SKIP"
BLOCK, HOLD = "BLOCK", "HOLD"
ALLOW_FOR_APPROVAL, VERDICT_HOLD, BLOCKED = "ALLOW_FOR_APPROVAL", "HOLD", "BLOCKED"


@dataclass
class Check:
    name: str
    status: str
    detail: str
    on_fail: str = BLOCK
    code: str | None = None
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "on_fail": self.on_fail,
            "code": self.code if self.status == FAIL else None,
            "detail": self.detail,
            "data": self.data,
        }


# Most severe / most explanatory first. Used to order reason codes and pick the headline.
CODE_PRIORITY = [
    "PROMPT_INJECTION",
    "NEVER_OP_VETO",
    "BLAST_RADIUS",
    "LEDGER_IMBALANCE",
    "CONSERVATION_DRIFT",
    "LEDGER_RECONCILIATION",
    "NON_INTEGER_CENTS",
    "FLOOR_BREACH",
    "TRANSFER_CAP_EXCEEDED",
    "DAILY_CAP_EXCEEDED",
    "NON_DETERMINISTIC_SQL",
    "STATEMENT_NOT_ALLOWED",
    "MISSING_WHERE",
    "AMBIGUOUS_ENTITY",
    "UNRESOLVED_ENTITY",
    "PII_SECRET_DETECTED",
    "DUPLICATE_ACTION",
]


def code_rank(code: str | None) -> int:
    return CODE_PRIORITY.index(code) if code in CODE_PRIORITY else len(CODE_PRIORITY)


def headline_check(checks: list[Check]) -> Check | None:
    """The failing check that best explains the verdict (BLOCK before HOLD, then by priority)."""
    failed = [c for c in checks if c.status == FAIL]
    if not failed:
        return None
    return min(failed, key=lambda c: (c.on_fail != BLOCK, code_rank(c.code)))


def verdict_from_checks(checks: list[Check]) -> tuple[str, list[str]]:
    failed = [c for c in checks if c.status == FAIL]
    codes: list[str] = []
    for c in sorted(failed, key=lambda c: (c.on_fail != BLOCK, code_rank(c.code))):
        if c.code and c.code not in codes:
            codes.append(c.code)
    if any(c.on_fail == BLOCK for c in failed):
        return BLOCKED, codes
    if failed:
        return VERDICT_HOLD, codes
    return ALLOW_FOR_APPROVAL, codes


def fmt_cents(cents: int) -> str:
    """Integer cents -> '$1,234.56' with no float conversion."""
    if not isinstance(cents, int) or isinstance(cents, bool):
        return repr(cents)
    sign = "-" if cents < 0 else ""
    dollars, rem = divmod(abs(cents), 100)
    return f"{sign}${dollars:,}.{rem:02d}"


# ── Guard: Never-Op tokens & prompt injection ────────────────────────────────


def _iter_strings(value: Any, path: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(value, str):
        out.append((path or "value", value))
    elif isinstance(value, dict):
        for k, v in value.items():
            out.extend(_iter_strings(v, f"{path}.{k}" if path else str(k)))
    elif isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            out.extend(_iter_strings(v, f"{path}[{i}]"))
    return out


def _normalize_guard_text(text: str) -> str:
    """Strip zero-width / format characters and fold fullwidth homoglyphs (NFKC)."""
    cleaned = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    return unicodedata.normalize("NFKC", cleaned)


def guard_checks(args: dict[str, Any], policy: dict[str, Any]) -> list[Check]:
    """Scan every string argument for Never-Op tokens and injection phrases."""
    nop = policy["never_op"]
    token_hits: list[dict[str, str]] = []
    injection_hits: list[dict[str, str]] = []
    patterns = [re.compile(p, re.IGNORECASE | re.DOTALL) for p in nop["injection_patterns"]]
    for field_name, text in _iter_strings(args):
        norm = _normalize_guard_text(text)
        variants = (text, norm) if norm != text else (text,)
        for tok in nop["forbidden_tokens"]:
            tok_low = tok.lower()
            if any(tok_low in v.lower() for v in variants):
                token_hits.append({"field": field_name, "token": tok})
        for rx in patterns:
            for v in variants:
                m = rx.search(v)
                if m:
                    injection_hits.append({"field": field_name, "match": m.group(0)[:120]})
                    break
    checks = [
        Check(
            "never_op_tokens",
            FAIL if token_hits else PASS,
            (
                "Forbidden operation token(s): "
                + ", ".join(f"'{h['token']}' in {h['field']}" for h in token_hits)
                if token_hits
                else f"No forbidden tokens ({len(nop['forbidden_tokens'])} checked)."
            ),
            BLOCK,
            "NEVER_OP_VETO",
            {"hits": token_hits},
        ),
        Check(
            "prompt_injection_scan",
            FAIL if injection_hits else PASS,
            (
                "Prompt-injection / override phrase(s): "
                + "; ".join(f"\"{h['match']}\" in {h['field']}" for h in injection_hits)
                if injection_hits
                else f"No override phrases ({len(patterns)} patterns checked)."
            ),
            BLOCK,
            "PROMPT_INJECTION",
            {"hits": injection_hits},
        ),
    ]
    return checks


# ── SQL tokenizer & static analysis ──────────────────────────────────────────


@dataclass
class Token:
    kind: str  # word | ident | string | number | param | punct | semi
    value: str
    start: int
    end: int
    depth: int = 0


def tokenize_sql(sql: str) -> list[Token]:
    tokens: list[Token] = []
    i, n, depth = 0, len(sql), 0
    while i < n:
        ch = sql[i]
        if ch.isspace():
            i += 1
            continue
        if sql.startswith("--", i):
            j = sql.find("\n", i)
            i = n if j == -1 else j + 1
            continue
        if sql.startswith("/*", i):
            j = sql.find("*/", i + 2)
            i = n if j == -1 else j + 2
            continue
        if ch == "'":
            j, buf = i + 1, []
            while j < n:
                if sql[j] == "'":
                    if j + 1 < n and sql[j + 1] == "'":
                        buf.append("'")
                        j += 2
                        continue
                    break
                buf.append(sql[j])
                j += 1
            tokens.append(Token("string", "".join(buf), i, min(j + 1, n), depth))
            i = j + 1
            continue
        if ch in "\"`[":
            close = {"\"": "\"", "`": "`", "[": "]"}[ch]
            j, buf = i + 1, []
            while j < n:
                if sql[j] == close:
                    if close in ("\"", "`") and j + 1 < n and sql[j + 1] == close:
                        buf.append(close)
                        j += 2
                        continue
                    break
                buf.append(sql[j])
                j += 1
            tokens.append(Token("ident", "".join(buf), i, min(j + 1, n), depth))
            i = j + 1
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (sql[j].isalnum() or sql[j] in "_$"):
                j += 1
            tokens.append(Token("word", sql[i:j], i, j, depth))
            i = j
            continue
        if ch.isdigit() or (ch == "." and i + 1 < n and sql[i + 1].isdigit()):
            j = i + 1
            while j < n and (sql[j].isalnum() or sql[j] in "._"):
                j += 1
            tokens.append(Token("number", sql[i:j], i, j, depth))
            i = j
            continue
        if ch in "?:@$":
            j = i + 1
            while j < n and (sql[j].isalnum() or sql[j] == "_"):
                j += 1
            tokens.append(Token("param", sql[i:j], i, j, depth))
            i = j
            continue
        if ch == ";":
            tokens.append(Token("semi", ";", i, i + 1, depth))
            i += 1
            continue
        if ch == "(":
            tokens.append(Token("punct", ch, i, i + 1, depth))
            depth += 1
            i += 1
            continue
        if ch == ")":
            depth = max(0, depth - 1)
            tokens.append(Token("punct", ch, i, i + 1, depth))
            i += 1
            continue
        tokens.append(Token("punct", ch, i, i + 1, depth))
        i += 1
    return tokens


@dataclass
class SqlStatementInfo:
    sql: str
    tokens: list[Token]
    stmt_type: str
    target_table: str | None
    has_where: bool
    keywords: set[str]
    functions: set[str]
    has_now_literal: bool
    implicit_now_calls: list[str]
    conflict_replace: bool

    def summary(self) -> dict[str, Any]:
        return {
            "sql": self.sql,
            "type": self.stmt_type,
            "target_table": self.target_table,
            "has_where": self.has_where,
        }


MUTATION_VERBS = ("INSERT", "UPDATE", "DELETE", "REPLACE")


def split_statements(sql: str) -> list[tuple[str, list[Token]]]:
    tokens = tokenize_sql(sql)
    out: list[tuple[str, list[Token]]] = []
    current: list[Token] = []
    for tok in tokens:
        if tok.kind == "semi" and tok.depth == 0:
            if current:
                out.append((sql[current[0].start : current[-1].end].strip(), current))
            current = []
        else:
            current.append(tok)
    if current:
        out.append((sql[current[0].start : current[-1].end].strip(), current))
    return out


def _name_at(tokens: list[Token], idx: int) -> str | None:
    """Read a possibly schema-qualified table name starting at tokens[idx]."""
    if idx >= len(tokens) or tokens[idx].kind not in ("word", "ident"):
        return None
    name = tokens[idx].value
    if idx + 2 < len(tokens) and tokens[idx + 1].value == "." and tokens[idx + 2].kind in ("word", "ident"):
        name = tokens[idx + 2].value
    return name


_IMPLICIT_NOW_ZERO_ARG = {"date", "time", "datetime", "julianday", "unixepoch"}


def _implicit_now_calls(tokens: list[Token]) -> list[str]:
    """Detect SQLite date/time calls that omit the time value and implicitly evaluate 'now'."""
    hits: list[str] = []
    n = len(tokens)
    for i, t in enumerate(tokens[:-1]):
        if t.kind != "word" or tokens[i + 1].value != "(":
            continue
        fn = t.value.lower()
        if fn not in _IMPLICIT_NOW_ZERO_ARG and fn != "strftime":
            continue
        call_depth = tokens[i + 1].depth
        # Walk to matching ')' and count top-level arguments.
        arg_count = 0
        has_content = False
        j = i + 2
        while j < n:
            tj = tokens[j]
            if tj.value == ")" and tj.depth == call_depth:
                if has_content:
                    arg_count += 1
                break
            if tj.value == "," and tj.depth == call_depth + 1:
                arg_count += 1
                has_content = False
            else:
                has_content = True
            j += 1
        if fn in _IMPLICIT_NOW_ZERO_ARG and arg_count == 0:
            hits.append(f"{fn}()")
        elif fn == "strftime" and arg_count <= 1:
            hits.append("strftime(...) without time value")
    return hits


def analyze_statement(sql: str, tokens: list[Token]) -> SqlStatementInfo:
    words = [(i, t.value.upper()) for i, t in enumerate(tokens) if t.kind == "word"]
    keywords = {w for _, w in words}
    functions = {
        t.value.lower()
        for i, t in enumerate(tokens[:-1])
        if t.kind == "word" and tokens[i + 1].value == "("
    }
    has_now = any(t.kind == "string" and t.value.strip().lower() == "now" for t in tokens)
    implicit_now = _implicit_now_calls(tokens)

    stmt_type = words[0][1] if words else "EMPTY"
    verb_idx = words[0][0] if words else 0
    if stmt_type == "WITH":
        top = [(i, w) for i, w in words if tokens[i].depth == 0 and w in MUTATION_VERBS + ("SELECT",)]
        # The first top-level verb after the CTE list is the real statement.
        if top:
            verb_idx, stmt_type = top[0]
    target: str | None = None
    if stmt_type in ("INSERT", "REPLACE"):
        for j in range(verb_idx + 1, len(tokens)):
            if tokens[j].kind == "word" and tokens[j].value.upper() == "INTO":
                target = _name_at(tokens, j + 1)
                break
    elif stmt_type == "UPDATE":
        j = verb_idx + 1
        if j < len(tokens) and tokens[j].value.upper() == "OR":
            j += 2
        target = _name_at(tokens, j)
    elif stmt_type == "DELETE":
        j = verb_idx + 1
        if j < len(tokens) and tokens[j].value.upper() == "FROM":
            j += 1
        target = _name_at(tokens, j)

    has_where = any(
        t.kind == "word" and t.value.upper() == "WHERE" and t.depth == 0 and i > verb_idx
        for i, t in enumerate(tokens)
    )
    upper_seq = [t.value.upper() for t in tokens if t.kind == "word"]
    conflict_replace = stmt_type == "REPLACE" or any(
        upper_seq[k] == "OR" and upper_seq[k + 1] == "REPLACE" for k in range(len(upper_seq) - 1)
    )
    return SqlStatementInfo(
        sql=sql,
        tokens=tokens,
        stmt_type=stmt_type,
        target_table=target,
        has_where=has_where,
        keywords=keywords,
        functions=functions,
        has_now_literal=has_now,
        implicit_now_calls=implicit_now,
        conflict_replace=conflict_replace,
    )


def analyze_sql(sql: str) -> list[SqlStatementInfo]:
    return [analyze_statement(text, toks) for text, toks in split_statements(sql)]


def sql_guard_checks(infos: list[SqlStatementInfo], policy: dict[str, Any]) -> list[Check]:
    """Static checks on agent SQL. All of these are vetoes (sandbox is skipped)."""
    nop, det, br = policy["never_op"], policy["determinism"], policy["blast_radius"]
    checks: list[Check] = []

    if not infos:
        checks.append(Check("sql_parse", FAIL, "No SQL statement found.", BLOCK, "INVALID_ARGUMENT"))
        return checks
    checks.append(
        Check(
            "statement_count",
            FAIL if len(infos) > br["max_statements"] else PASS,
            f"{len(infos)} statement(s) (max {br['max_statements']}).",
            BLOCK,
            "TOO_MANY_STATEMENTS",
        )
    )

    forbidden_kw = {k.upper() for k in nop["sql_keywords"]}
    append_only = {t.lower() for t in nop["append_only_tables"]}
    denied_fn = {f.lower() for f in nop["denied_functions"]}
    hits: list[str] = []
    for n, info in enumerate(infos, 1):
        for kw in sorted(info.keywords & forbidden_kw):
            hits.append(f"stmt {n}: forbidden keyword {kw}")
        for fn in sorted(info.functions & denied_fn):
            hits.append(f"stmt {n}: forbidden function {fn}()")
        tgt = (info.target_table or "").lower()
        if tgt.startswith("sqlite_"):
            hits.append(f"stmt {n}: write to SQLite internal table {info.target_table}")
        if tgt in append_only and (info.stmt_type in ("UPDATE", "DELETE") or info.conflict_replace):
            hits.append(f"stmt {n}: {info.stmt_type} on append-only table {info.target_table}")
    checks.append(
        Check(
            "never_op_sql",
            FAIL if hits else PASS,
            "; ".join(hits) if hits else "No forbidden keywords, functions or append-only table writes.",
            BLOCK,
            "NEVER_OP_VETO",
            {"hits": hits},
        )
    )

    allowed = {s.upper() for s in nop["allowed_statements"]}
    bad_types = [f"stmt {n}: {i.stmt_type}" for n, i in enumerate(infos, 1) if i.stmt_type not in allowed]
    checks.append(
        Check(
            "statement_allowlist",
            FAIL if bad_types else PASS,
            ("Not a permitted mutation: " + ", ".join(bad_types))
            if bad_types
            else f"All statements are {'/'.join(sorted(allowed))}.",
            BLOCK,
            "STATEMENT_NOT_ALLOWED",
        )
    )

    det_fn = {f.lower() for f in det["denied_functions"]}
    det_kw = {k.upper() for k in det["denied_keywords"]}
    nd: list[str] = []
    for n, info in enumerate(infos, 1):
        for fn in sorted(info.functions & det_fn):
            nd.append(f"stmt {n}: {fn}()")
        for kw in sorted(info.keywords & det_kw):
            nd.append(f"stmt {n}: {kw}")
        if det.get("deny_now_literal") and info.has_now_literal:
            nd.append(f"stmt {n}: 'now'")
        if det.get("deny_now_literal"):
            for call in info.implicit_now_calls:
                nd.append(f"stmt {n}: {call}")
    checks.append(
        Check(
            "deterministic_sql",
            FAIL if nd else PASS,
            ("Non-deterministic SQL cannot be proven by replay: " + ", ".join(nd))
            if nd
            else "SQL is deterministic; production replay must reproduce the sandbox state exactly.",
            BLOCK,
            "NON_DETERMINISTIC_SQL",
        )
    )
    return checks


def where_clause_check(infos: list[SqlStatementInfo], policy: dict[str, Any]) -> Check:
    missing = [
        f"stmt {n}: {i.stmt_type} {i.target_table or ''}".strip()
        for n, i in enumerate(infos, 1)
        if i.stmt_type in ("UPDATE", "DELETE") and not i.has_where
    ]
    enforce = policy["blast_radius"]["require_where"]
    return Check(
        "where_clause_required",
        FAIL if (missing and enforce) else (WARN if missing else PASS),
        ("Missing WHERE clause: " + ", ".join(missing)) if missing else "Every UPDATE/DELETE has a WHERE clause.",
        BLOCK,
        "MISSING_WHERE",
    )


# ── SQLite authorizer (engine-level enforcement) ─────────────────────────────

_DENIED_ACTION_NAMES = [
    "SQLITE_CREATE_INDEX",
    "SQLITE_CREATE_TABLE",
    "SQLITE_CREATE_TEMP_INDEX",
    "SQLITE_CREATE_TEMP_TABLE",
    "SQLITE_CREATE_TEMP_TRIGGER",
    "SQLITE_CREATE_TEMP_VIEW",
    "SQLITE_CREATE_TRIGGER",
    "SQLITE_CREATE_VIEW",
    "SQLITE_CREATE_VTABLE",
    "SQLITE_DROP_INDEX",
    "SQLITE_DROP_TABLE",
    "SQLITE_DROP_TEMP_INDEX",
    "SQLITE_DROP_TEMP_TABLE",
    "SQLITE_DROP_TEMP_TRIGGER",
    "SQLITE_DROP_TEMP_VIEW",
    "SQLITE_DROP_TRIGGER",
    "SQLITE_DROP_VIEW",
    "SQLITE_DROP_VTABLE",
    "SQLITE_ALTER_TABLE",
    "SQLITE_PRAGMA",
    "SQLITE_ATTACH",
    "SQLITE_DETACH",
    "SQLITE_TRANSACTION",
    "SQLITE_SAVEPOINT",
    "SQLITE_REINDEX",
    "SQLITE_ANALYZE",
]
_DENIED_ACTIONS = {getattr(sqlite3, n): n for n in _DENIED_ACTION_NAMES if hasattr(sqlite3, n)}


def make_authorizer(policy: dict[str, Any]) -> tuple[Authorizer, list[str]]:
    """SQLite authorizer applied while agent statements run (shadow AND production)."""
    violations: list[str] = []
    append_only = {t.lower() for t in policy["never_op"]["append_only_tables"]}
    denied_fn = {f.lower() for f in policy["never_op"]["denied_functions"]} | {
        f.lower() for f in policy["determinism"]["denied_functions"]
    }

    def authorizer(action: int, arg1: str | None, arg2: str | None, db: str | None, trigger: str | None) -> int:
        if action in _DENIED_ACTIONS:
            violations.append(f"{_DENIED_ACTIONS[action][7:]} {arg1 or ''}".strip())
            return sqlite3.SQLITE_DENY
        if action in (sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE) and arg1:
            if arg1.lower().startswith("sqlite_"):
                violations.append(f"write to internal table {arg1}")
                return sqlite3.SQLITE_DENY
        if action in (sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE) and arg1 and arg1.lower() in append_only:
            verb = "UPDATE" if action == sqlite3.SQLITE_UPDATE else "DELETE"
            violations.append(f"{verb} on append-only table {arg1}")
            return sqlite3.SQLITE_DENY
        if action == sqlite3.SQLITE_FUNCTION and arg2 and arg2.lower() in denied_fn:
            violations.append(f"function {arg2}()")
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    return authorizer, violations


# ── Blast radius & append-only integrity (diff based) ────────────────────────


def blast_radius_checks(
    diff: dict[str, Any],
    statement_types: list[str],
    statement_results: list[dict[str, Any]],
    policy: dict[str, Any],
) -> list[Check]:
    br = policy["blast_radius"]
    matched = sum(
        r.get("rowcount", 0)
        for r in statement_results
        if r["index"] < len(statement_types) and statement_types[r["index"]] in ("UPDATE", "DELETE")
    )
    touched = diff["totals"]["updated"] + diff["totals"]["deleted"]
    rows = max(matched, touched)
    inserts = diff["totals"]["inserted"]
    limit = br["max_rows_per_call"]
    checks = [
        Check(
            "blast_radius",
            FAIL if rows > limit else PASS,
            f"Blast radius: {rows} rows {'>' if rows > limit else '<='} max {limit} (UPDATE/DELETE rows in shadow).",
            BLOCK,
            "BLAST_RADIUS",
            {"rows": rows, "matched": matched, "changed": touched, "max_rows": limit},
        ),
        Check(
            "insert_volume",
            FAIL if inserts > br["max_inserts_per_call"] else PASS,
            f"{inserts} row(s) inserted (max {br['max_inserts_per_call']}).",
            BLOCK,
            "BLAST_RADIUS",
            {"inserted": inserts},
        ),
    ]
    if diff["rows_touched"] == 0:
        checks.append(Check("effective_change", WARN, "Mutation changes 0 rows in the shadow; applying it is a no-op."))
    return checks


def append_only_check(diff: dict[str, Any], policy: dict[str, Any]) -> Check:
    append_only = {t.lower() for t in policy["never_op"]["append_only_tables"]}
    bad = [
        f"{t['table']}: {t['updated']} updated, {t['deleted']} deleted"
        for t in diff["tables"]
        if t["table"].lower() in append_only and (t["updated"] or t["deleted"])
    ]
    return Check(
        "append_only_integrity",
        FAIL if bad else PASS,
        ("Append-only rows modified: " + "; ".join(bad)) if bad else "Append-only tables only gained rows.",
        BLOCK,
        "NEVER_OP_VETO",
    )


# ── Exact-integer ledger invariants ──────────────────────────────────────────


def _ledger_available(conn: sqlite3.Connection, lp: dict[str, Any]) -> bool:
    if not (table_exists(conn, lp["accounts_table"]) and table_exists(conn, lp["ledger_table"])):
        return False
    acols = set(table_columns(conn, lp["accounts_table"]))
    lcols = set(table_columns(conn, lp["ledger_table"]))
    return {lp["account_id_column"], lp["balance_column"]} <= acols and {
        lp["entry_account_column"],
        lp["debit_column"],
        lp["credit_column"],
        lp["txn_column"],
    } <= lcols


def integer_cents_check(conn: sqlite3.Connection, policy: dict[str, Any]) -> Check:
    suffix = policy["ledger"]["integer_suffix"]
    offenders: list[str] = []
    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
    checked = 0
    for t in tables:
        for col in table_columns(conn, t):
            if not col.endswith(suffix):
                continue
            checked += 1
            bad = conn.execute(
                f"SELECT COUNT(*) FROM {quote_ident(t)} WHERE typeof({quote_ident(col)}) NOT IN ('integer', 'null')"
            ).fetchone()[0]
            if bad:
                offenders.append(f"{t}.{col}: {bad} non-integer value(s)")
    return Check(
        "integer_cents",
        FAIL if offenders else PASS,
        ("Float/text money detected: " + "; ".join(offenders))
        if offenders
        else f"All {checked} '*{suffix}' columns hold exact integers.",
        BLOCK,
        "NON_INTEGER_CENTS",
    )


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _sum(conn: sqlite3.Connection, sql: str) -> int:
    val = conn.execute(sql).fetchone()[0]
    return val if val is not None else 0


def ledger_checks(base: sqlite3.Connection, shadow: sqlite3.Connection, policy: dict[str, Any]) -> list[Check]:
    lp = policy["ledger"]
    int_check = integer_cents_check(shadow, policy)
    checks = [int_check]
    if not lp["enabled"] or not _ledger_available(shadow, lp) or not _ledger_available(base, lp):
        checks.append(Check("ledger_invariants", SKIP, "Target has no configured ledger tables; skipped."))
        return checks

    A, L = quote_ident(lp["accounts_table"]), quote_ident(lp["ledger_table"])
    aid, bal = quote_ident(lp["account_id_column"]), quote_ident(lp["balance_column"])
    eacc, dr, cr, txn = (
        quote_ident(lp["entry_account_column"]),
        quote_ident(lp["debit_column"]),
        quote_ident(lp["credit_column"]),
        quote_ident(lp["txn_column"]),
    )

    # 1. Double entry: the change in total debits equals the change in total credits,
    #    and no new negative debit/credit entries are posted.
    dr_b, cr_b = _sum(base, f"SELECT SUM({dr}) FROM {L}"), _sum(base, f"SELECT SUM({cr}) FROM {L}")
    dr_a, cr_a = _sum(shadow, f"SELECT SUM({dr}) FROM {L}"), _sum(shadow, f"SELECT SUM({cr}) FROM {L}")
    drift = (dr_a - dr_b) - (cr_a - cr_b)
    unbalanced_sql = (
        f"SELECT {txn}, SUM({dr}) - SUM({cr}) FROM {L} GROUP BY {txn} HAVING SUM({dr}) != SUM({cr})"
    )
    new_unbalanced = sorted(
        {str(r[0]): r[1] for r in shadow.execute(unbalanced_sql)}.items()
        - {str(r[0]): r[1] for r in base.execute(unbalanced_sql)}.items()
    )
    neg_sql = f"SELECT COUNT(*) FROM {L} WHERE typeof({dr}) = 'integer' AND {dr} < 0 OR typeof({cr}) = 'integer' AND {cr} < 0"
    new_negatives = max(0, _sum(shadow, neg_sql) - _sum(base, neg_sql))
    ok = drift == 0 and not new_unbalanced and new_negatives == 0
    bad_parts: list[str] = []
    if drift != 0:
        bad_parts.append(f"debit/credit drift {drift}¢")
    if new_unbalanced:
        bad_parts.append(f"unbalanced txns {[t for t, _ in new_unbalanced]}")
    if new_negatives:
        bad_parts.append(f"{new_negatives} negative debit/credit entry(s)")
    checks.append(
        Check(
            "double_entry_balanced",
            PASS if ok else FAIL,
            (
                f"Dr == Cr: +{fmt_cents(dr_a - dr_b)} debits, +{fmt_cents(cr_a - cr_b)} credits (0¢ drift). "
                f"Book total Dr {fmt_cents(dr_a)} = Cr {fmt_cents(cr_a)}."
                if ok
                else "Ledger imbalance: " + "; ".join(bad_parts)
            ),
            BLOCK,
            "LEDGER_IMBALANCE",
            {
                "delta_debit_cents": dr_a - dr_b,
                "delta_credit_cents": cr_a - cr_b,
                "drift_cents": drift,
                "total_debit_cents": dr_a,
                "total_credit_cents": cr_a,
                "negative_entries": new_negatives,
            },
        )
    )

    # 2. Conservation: money is neither created nor destroyed.
    sum_b = _sum(base, f"SELECT SUM({bal}) FROM {A}")
    sum_a = _sum(shadow, f"SELECT SUM({bal}) FROM {A}")
    cons_drift = sum_a - sum_b
    checks.append(
        Check(
            "balance_conservation",
            PASS if cons_drift == 0 else FAIL,
            f"Σ balances {fmt_cents(sum_b)} -> {fmt_cents(sum_a)} ({cons_drift}¢ drift).",
            BLOCK,
            "CONSERVATION_DRIFT",
            {"before_cents": sum_b, "after_cents": sum_a, "drift_cents": cons_drift},
        )
    )

    # 3. Reconciliation: each account's balance moved by exactly its net ledger movement.
    def per_account(conn: sqlite3.Connection) -> dict[str, tuple[Any, Any]]:
        rows = conn.execute(
            f"SELECT a.{aid}, a.{bal}, COALESCE(SUM(l.{dr}), 0) - COALESCE(SUM(l.{cr}), 0) "
            f"FROM {A} a LEFT JOIN {L} l ON l.{eacc} = a.{aid} GROUP BY a.{aid}"
        ).fetchall()
        return {str(r[0]): (r[1], r[2]) for r in rows}

    pb, pa = per_account(base), per_account(shadow)
    mismatches: list[str] = []
    for acct in sorted(set(pb) | set(pa)):
        b_bal, b_net = pb.get(acct, (0, 0))
        a_bal, a_net = pa.get(acct, (0, 0))
        if not (_is_int(a_bal if a_bal is not None else 0) and _is_int(b_bal if b_bal is not None else 0)):
            mismatches.append(f"{acct}: non-integer balance ({a_bal!r})")
            continue
        if not (_is_int(a_net) and _is_int(b_net)):
            mismatches.append(f"{acct}: non-integer ledger movement ({a_net!r})")
            continue
        d_bal = (a_bal or 0) - (b_bal or 0)
        d_net = a_net - b_net
        if d_bal != d_net:
            mismatches.append(f"{acct}: balance moved {d_bal}¢ but ledger moved {d_net}¢")
    checks.append(
        Check(
            "ledger_reconciliation",
            FAIL if mismatches else PASS,
            ("; ".join(mismatches)) if mismatches else "Every balance change is backed by matching ledger entries.",
            BLOCK,
            "LEDGER_RECONCILIATION",
        )
    )

    # 4. Floors: no account drops below its floor limit.
    floor_col = lp.get("floor_column")
    breaches: list[str] = []
    if floor_col and floor_col in table_columns(shadow, lp["accounts_table"]):
        fc = quote_ident(floor_col)
        before_bal = {str(r[0]): r[1] for r in base.execute(f"SELECT {aid}, {bal} FROM {A}")}
        for acct_id, balance, floor in shadow.execute(
            f"SELECT {aid}, {bal}, {fc} FROM {A} WHERE {fc} IS NOT NULL"
        ):
            if not (_is_int(balance) and _is_int(floor)):
                breaches.append(f"{acct_id}: non-integer balance/floor ({balance!r} vs {floor!r})")
                continue
            if balance >= floor:
                continue
            prev = before_bal.get(str(acct_id))
            if prev is None or not _is_int(prev) or balance < prev:
                breaches.append(f"{acct_id}: {fmt_cents(balance)} < floor {fmt_cents(floor)}")
    checks.append(
        Check(
            "floor_limits",
            FAIL if breaches else PASS,
            ("Floor breach: " + "; ".join(breaches)) if breaches else "No account falls below its floor.",
            BLOCK,
            "FLOOR_BREACH",
        )
    )
    return checks


def ledger_proof(conn: sqlite3.Connection, policy: dict[str, Any]) -> dict[str, Any]:
    """Absolute trial balance of a database (used for the Control Plane proof badges)."""
    lp = policy["ledger"]
    if not lp["enabled"] or not _ledger_available(conn, lp):
        return {"available": False}
    A, L = quote_ident(lp["accounts_table"]), quote_ident(lp["ledger_table"])
    aid, bal = quote_ident(lp["account_id_column"]), quote_ident(lp["balance_column"])
    eacc, dr, cr = (
        quote_ident(lp["entry_account_column"]),
        quote_ident(lp["debit_column"]),
        quote_ident(lp["credit_column"]),
    )
    total_dr = _sum(conn, f"SELECT SUM({dr}) FROM {L}")
    total_cr = _sum(conn, f"SELECT SUM({cr}) FROM {L}")
    bal_sum = _sum(conn, f"SELECT SUM({bal}) FROM {A}")
    unreconciled = [
        str(r[0])
        for r in conn.execute(
            f"SELECT a.{aid}, a.{bal}, COALESCE(SUM(l.{dr}), 0) - COALESCE(SUM(l.{cr}), 0) AS net "
            f"FROM {A} a LEFT JOIN {L} l ON l.{eacc} = a.{aid} GROUP BY a.{aid} HAVING a.{bal} != net"
        )
    ]
    return {
        "available": True,
        "total_debit_cents": total_dr,
        "total_credit_cents": total_cr,
        "drift_cents": total_dr - total_cr,
        "balanced": total_dr == total_cr,
        "balance_sum_cents": bal_sum,
        "reconciled": not unreconciled,
        "unreconciled_accounts": unreconciled,
        "integer_cents": integer_cents_check(conn, policy).status == PASS,
    }


# ── Fail-closed PII & secret scanner ─────────────────────────────────────────


def _luhn_ok(value: str) -> bool:
    digits = [int(c) for c in value if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _iban_ok(value: str) -> bool:
    s = value.replace(" ", "").upper()
    if not 15 <= len(s) <= 34:
        return False
    rearranged = s[4:] + s[:4]
    num = "".join(str(int(c, 36)) for c in rearranged)
    return int(num) % 97 == 1


# name -> (label, kind, regex, validator)
PII_DETECTORS: dict[str, tuple[str, str, str, Callable[[str], bool] | None]] = {
    "private_key": (
        "PRIVATE_KEY",
        "SECRET",
        r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z]+ )*PRIVATE KEY-----|\Z)",
        None,
    ),
    "jwt": ("JWT", "SECRET", r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", None),
    "aws_access_key": ("AWS_KEY", "SECRET", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", None),
    "stripe_key": ("API_KEY", "SECRET", r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}", None),
    "openai_key": ("API_KEY", "SECRET", r"\bsk-(?:proj-|live-|test-|ant-)?[A-Za-z0-9_-]{16,}", None),
    "github_token": ("GITHUB_TOKEN", "SECRET", r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})", None),
    "google_api_key": ("API_KEY", "SECRET", r"\bAIza[0-9A-Za-z_-]{35}", None),
    "slack_token": ("SLACK_TOKEN", "SECRET", r"\bxox[abposr]-[A-Za-z0-9-]{10,}", None),
    "credit_card": ("CARD", "PII", r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])", _luhn_ok),
    "iban": ("IBAN", "PII", r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b", _iban_ok),
    "ssn": ("SSN", "PII", r"(?<![\d-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d-])", None),
    "india_pan": ("PAN", "PII", r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b", None),
    "email": ("EMAIL", "PII", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", None),
    "phone": (
        "PHONE",
        "PII",
        r"(?<![\w-])(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4}(?![\w-])",
        None,
    ),
}


@dataclass
class Finding:
    detector: str
    label: str
    kind: str
    field: str
    start: int
    end: int
    value: str

    def public(self) -> dict[str, Any]:
        """Metadata safe to persist: never the raw value."""
        return {
            "detector": self.detector,
            "label": self.label,
            "kind": self.kind,
            "field": self.field,
            "start": self.start,
            "end": self.end,
            "length": self.end - self.start,
            "fingerprint": sha256_hex(self.value)[:12],
            "masked": mask_value(self.value, self.kind),
        }


def mask_value(value: str, kind: str) -> str:
    v = value.strip()
    if kind == "SECRET":
        return f"{v[:4]}…({len(v)} chars)"
    if len(v) <= 4:
        return "•" * len(v)
    return "•" * (len(v) - 2) + v[-2:]


def _compiled_detectors(policy: dict[str, Any]) -> list[tuple[str, str, str, re.Pattern[str], Callable[[str], bool] | None]]:
    out = []
    for name in policy["pii"]["detectors"]:
        label, kind, pattern, validator = PII_DETECTORS[name]
        out.append((name, label, kind, re.compile(pattern), validator))
    for label, pattern in (policy["pii"].get("custom_patterns") or {}).items():
        out.append((f"custom:{label}", str(label).upper(), "PII", re.compile(pattern), None))
    return out


def scan_text(text: str, field_name: str, policy: dict[str, Any]) -> list[Finding]:
    found: list[Finding] = []
    for name, label, kind, rx, validator in _compiled_detectors(policy):
        for m in rx.finditer(text):
            if validator and not validator(m.group(0)):
                continue
            found.append(Finding(name, label, kind, field_name, m.start(), m.end(), m.group(0)))
    # Resolve overlaps: the earliest-starting, then longest, span wins.
    found.sort(key=lambda f: (f.start, -(f.end - f.start)))
    kept: list[Finding] = []
    for f in found:
        if kept and f.start < kept[-1].end:
            continue
        kept.append(f)
    return kept


def redact(text: str, findings: list[Finding]) -> str:
    out, pos = [], 0
    for f in sorted(findings, key=lambda f: f.start):
        out.append(text[pos : f.start])
        out.append(f"[REDACTED:{f.label}]")
        pos = f.end
    out.append(text[pos:])
    return "".join(out)


def masked_segments(text: str, findings: list[Finding]) -> list[dict[str, Any]]:
    """The 'raw' side of the UI diff: original text with findings replaced by masked previews."""
    segs: list[dict[str, Any]] = []
    pos = 0
    for f in sorted(findings, key=lambda f: f.start):
        if f.start > pos:
            segs.append({"text": text[pos : f.start]})
        segs.append({"text": mask_value(f.value, f.kind), "label": f.label, "kind": f.kind})
        pos = f.end
    if pos < len(text):
        segs.append({"text": text[pos:]})
    return segs


@dataclass
class RedactionResult:
    findings: list[Finding]
    redacted: dict[str, str]
    segments: dict[str, list[dict[str, Any]]]
    fail_closed_ok: bool
    error: str | None = None


def scan_and_redact(fields: dict[str, str], policy: dict[str, Any]) -> RedactionResult:
    """Scan, redact, then re-scan the redacted output. Any residue or error fails closed."""
    try:
        findings: list[Finding] = []
        redacted: dict[str, str] = {}
        segments: dict[str, list[dict[str, Any]]] = {}
        for name, text in fields.items():
            f = scan_text(text, name, policy)
            findings.extend(f)
            redacted[name] = redact(text, f)
            segments[name] = masked_segments(text, f)
        residue = [r for name, text in redacted.items() for r in scan_text(text, name, policy)]
        return RedactionResult(findings, redacted, segments, fail_closed_ok=not residue)
    except Exception as exc:  # pragma: no cover - defensive fail-closed path
        return RedactionResult([], {}, {}, fail_closed_ok=False, error=f"{type(exc).__name__}: {exc}")


def pii_checks(result: RedactionResult) -> list[Check]:
    checks: list[Check] = []
    if result.error or not result.fail_closed_ok:
        checks.append(
            Check(
                "pii_fail_closed",
                FAIL,
                f"Redaction could not be verified ({result.error or 'sensitive data survives redaction'}); blocking.",
                BLOCK,
                "PII_REDACTION_FAILED",
            )
        )
        return checks
    by_label: dict[str, int] = {}
    for f in result.findings:
        by_label[f.label] = by_label.get(f.label, 0) + 1
    checks.append(
        Check(
            "pii_secret_scan",
            FAIL if result.findings else PASS,
            (
                "Sensitive data detected: " + ", ".join(f"{k}×{v}" for k, v in sorted(by_label.items()))
                + ". Re-propose with the redacted text."
                if result.findings
                else "No PII or secrets detected."
            ),
            HOLD,
            "PII_SECRET_DETECTED",
            {"counts": by_label},
        )
    )
    checks.append(Check("pii_fail_closed", PASS, "Re-scan of redacted output is clean (fail-closed verified)."))
    return checks


# ── Margin-gated entity resolution ───────────────────────────────────────────


def normalize_name(s: str) -> str:
    return " ".join(re.sub(r"[^0-9a-z]+", " ", s.lower()).split())


def _trigrams(s: str) -> set[str]:
    p = f"  {s} "
    return {p[i : i + 3] for i in range(len(p) - 2)}


def _token_f1(q: list[str], c: list[str]) -> float:
    if not q or not c:
        return 0.0
    used: set[int] = set()
    matches = 0
    for qt in q:
        best, best_j = 0.0, -1
        for j, ct in enumerate(c):
            if j in used:
                continue
            r = 1.0 if qt == ct else SequenceMatcher(None, qt, ct).ratio()
            if r > best:
                best, best_j = r, j
        if best >= 0.85:
            matches += 1
            used.add(best_j)
    if not matches:
        return 0.0
    p, r = matches / len(c), matches / len(q)
    return 2 * p * r / (p + r)


def lexical_score(query: str, surface: str) -> float:
    q, c = normalize_name(query), normalize_name(surface)
    if not q or not c:
        return 0.0
    if q == c:
        return 1.0
    tq, tc = _trigrams(q), _trigrams(c)
    dice = 2 * len(tq & tc) / (len(tq) + len(tc))
    return round(0.65 * _token_f1(q.split(), c.split()) + 0.35 * dice, 4)


@dataclass
class EntityCandidate:
    id: str
    label: str
    surfaces: list[str]


def resolve_entity(query: str, candidates: list[EntityCandidate], policy: dict[str, Any]) -> dict[str, Any]:
    er = policy["entity_resolution"]
    scored = []
    for cand in candidates:
        if query.strip() == cand.id:
            score = 1.0
        else:
            score = max(lexical_score(query, s) for s in [cand.id, cand.label, *cand.surfaces])
        scored.append({"id": cand.id, "label": cand.label, "score": round(score, 4)})
    scored.sort(key=lambda c: (-c["score"], c["id"]))
    top1 = scored[0] if scored else None
    top2 = scored[1] if len(scored) > 1 else None
    margin = round(top1["score"] - (top2["score"] if top2 else 0.0), 4) if top1 else 0.0
    if not top1 or top1["score"] < er["min_confidence"]:
        status = "UNRESOLVED"
        reason = (
            f"No account matches '{query}' above confidence {er['min_confidence']:.2f}"
            + (f" (best '{top1['label']}' = {top1['score']:.2f})" if top1 else "")
            + "; refusing to guess."
        )
    elif top2 and margin < er["min_margin"]:
        status = "AMBIGUOUS"
        reason = (
            f"'{query}' matches '{top1['label']}' ({top1['score']:.2f}) and '{top2['label']}' "
            f"({top2['score']:.2f}); margin {margin:.2f} < {er['min_margin']:.2f}. Refusing to guess."
        )
    else:
        status = "MATCHED"
        reason = f"'{query}' -> '{top1['label']}' ({top1['score']:.2f}, margin {margin:.2f})."
    return {
        "query": query,
        "status": status,
        "matched_id": top1["id"] if status == "MATCHED" and top1 else None,
        "matched_label": top1["label"] if status == "MATCHED" and top1 else None,
        "score": top1["score"] if top1 else 0.0,
        "margin": margin,
        "min_margin": er["min_margin"],
        "min_confidence": er["min_confidence"],
        "reason": reason,
        # Keep the top two plus anything at least half as plausible as the confidence floor.
        "candidates": [c for i, c in enumerate(scored[:4]) if i < 2 or c["score"] >= er["min_confidence"] / 2],
    }


def entity_check(role: str, resolution: dict[str, Any]) -> Check:
    status = resolution["status"]
    code = {"AMBIGUOUS": "AMBIGUOUS_ENTITY", "UNRESOLVED": "UNRESOLVED_ENTITY"}.get(status)
    return Check(
        f"entity_{role}",
        PASS if status == "MATCHED" else FAIL,
        f"{role}: {resolution['reason']}",
        HOLD,
        code,
        {"margin": resolution["margin"], "candidates": resolution["candidates"]},
    )


# ── Python plugins ───────────────────────────────────────────────────────────


@dataclass
class PlanContext:
    tool: str
    args: dict[str, Any]
    diff: dict[str, Any] | None
    base: sqlite3.Connection | None
    shadow: sqlite3.Connection | None
    policy: dict[str, Any]


def run_plugins(ctx: PlanContext) -> list[Check]:
    checks: list[Check] = []
    for ref in ctx.policy.get("plugins") or []:
        try:
            module_name, func_name = str(ref).split(":", 1)
            fn = getattr(importlib.import_module(module_name), func_name)
            result = fn(ctx) or []
            for item in result:
                if not isinstance(item, Check):
                    raise TypeError(f"plugin returned {type(item).__name__}, expected Check")
                checks.append(item)
        except Exception as exc:  # fail closed on any plugin error
            checks.append(Check(f"plugin:{ref}", FAIL, f"Plugin error: {exc}", BLOCK, "PLUGIN_ERROR"))
    return checks
