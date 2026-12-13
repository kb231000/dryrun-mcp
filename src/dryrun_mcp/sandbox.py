"""Shadow sandbox: clone the target SQLite database, run a mutation in isolation,
and compute an exact row-level diff plus a content hash of the whole state.

The production target is only ever written by :meth:`ProductionTarget.apply`
(replaying a proven plan) and :meth:`ProductionTarget.restore` (rolling one
back). Both run inside ``BEGIN IMMEDIATE`` and verify state hashes before
committing, so a replay that does not reproduce the sandbox result exactly
is rolled back instead of committed.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .hashing import canonical_json, hash_object

Authorizer = Callable[[int, str | None, str | None, str | None, str | None], int]


class SandboxError(Exception):
    """Base class for sandbox / production replay failures."""

    code = "SANDBOX_ERROR"


class StateDriftError(SandboxError):
    code = "STATE_DRIFT"


class ReplayMismatchError(SandboxError):
    code = "REPLAY_MISMATCH"


class RestoreError(SandboxError):
    code = "RESTORE_FAILED"


@dataclass
class Statement:
    sql: str
    params: list[Any] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"sql": self.sql, "params": list(self.params)}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Statement":
        return cls(sql=data["sql"], params=list(data.get("params") or []))


# ── Connections & schema helpers ─────────────────────────────────────────────


def connect(path: str | Path) -> sqlite3.Connection:
    """Autocommit connection; callers open explicit transactions when needed."""
    conn = sqlite3.connect(str(path), isolation_level=None, timeout=15)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def clone_to_memory(src: sqlite3.Connection) -> sqlite3.Connection:
    dst = sqlite3.connect(":memory:", isolation_level=None)
    src.backup(dst)
    dst.execute("PRAGMA foreign_keys = ON")
    return dst


def quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def list_tables(conn: sqlite3.Connection, include_internal: bool = False) -> list[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
    ).fetchall()
    names = [r[0] for r in rows]
    if include_internal:
        return [n for n in names if not n.startswith("sqlite_") or n == "sqlite_sequence"]
    return [n for n in names if not n.startswith("sqlite_")]


def table_info(conn: sqlite3.Connection, table: str) -> list[tuple[Any, ...]]:
    return conn.execute(f"PRAGMA table_info({quote_ident(table)})").fetchall()


def table_columns(conn: sqlite3.Connection, table: str) -> list[str]:
    return [r[1] for r in table_info(conn, table)]


def primary_key(conn: sqlite3.Connection, table: str) -> list[str]:
    info = [r for r in table_info(conn, table) if r[5]]
    return [r[1] for r in sorted(info, key=lambda r: r[5])]


def _is_without_rowid(conn: sqlite3.Connection, table: str) -> bool:
    row = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
    return bool(row and row[0] and "WITHOUT ROWID" in row[0].upper())


def _has_integer_pk_alias(conn: sqlite3.Connection, table: str) -> bool:
    pk = [r for r in table_info(conn, table) if r[5]]
    return len(pk) == 1 and str(pk[0][2]).upper() == "INTEGER"


def table_exists(conn: sqlite3.Connection, table: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone() is not None


# ── State hashing ────────────────────────────────────────────────────────────


def _jsonable(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"__bytes__": bytes(value).hex()}
    return value


def table_hash(conn: sqlite3.Connection, table: str) -> str:
    rows = conn.execute(f"SELECT * FROM {quote_ident(table)}").fetchall()
    encoded = sorted(canonical_json([_jsonable(v) for v in row]) for row in rows)
    return hash_object({"columns": table_columns(conn, table), "rows": encoded})


def table_hashes(conn: sqlite3.Connection) -> dict[str, str]:
    return {t: table_hash(conn, t) for t in list_tables(conn, include_internal=True)}


def state_hash(conn: sqlite3.Connection) -> str:
    """SHA-256 over schema + every row of every table (row order independent)."""
    schema = conn.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_autoindex%' ORDER BY type, name"
    ).fetchall()
    return hash_object({"schema": [list(r) for r in schema], "tables": table_hashes(conn)})


# ── Snapshots & diffs ────────────────────────────────────────────────────────


@dataclass
class TableSnapshot:
    name: str
    columns: list[str]
    key_columns: list[str]
    rows: dict[str, dict[str, Any]]


def snapshot_table(conn: sqlite3.Connection, table: str) -> TableSnapshot:
    columns = table_columns(conn, table)
    pk = primary_key(conn, table)
    rows: dict[str, dict[str, Any]] = {}
    if pk:
        cur = conn.execute(f"SELECT * FROM {quote_ident(table)}")
        for raw in cur.fetchall():
            row = {c: _jsonable(v) for c, v in zip(columns, raw)}
            rows[canonical_json([row[c] for c in pk])] = row
        key_cols = pk
    else:
        cur = conn.execute(f"SELECT rowid, * FROM {quote_ident(table)}")
        for raw in cur.fetchall():
            row = {c: _jsonable(v) for c, v in zip(columns, raw[1:])}
            rows[canonical_json([raw[0]])] = row
        key_cols = ["rowid"]
    return TableSnapshot(name=table, columns=columns, key_columns=key_cols, rows=rows)


def snapshot(conn: sqlite3.Connection) -> dict[str, TableSnapshot]:
    return {t: snapshot_table(conn, t) for t in list_tables(conn)}


def _key_label(key_json: str) -> str:
    parts = [str(p) for p in json.loads(key_json)]
    return parts[0] if len(parts) == 1 else "|".join(parts)


def compute_diff(
    before: dict[str, TableSnapshot],
    after: dict[str, TableSnapshot],
    max_rows_listed: int = 200,
) -> dict[str, Any]:
    """Row-level diff keyed by primary key (rowid when the table has none)."""
    tables: list[dict[str, Any]] = []
    totals = {"inserted": 0, "updated": 0, "deleted": 0}
    for name in sorted(set(before) | set(after)):
        b = before.get(name)
        a = after.get(name)
        b_rows = b.rows if b else {}
        a_rows = a.rows if a else {}
        added_keys = sorted(k for k in a_rows if k not in b_rows)
        removed_keys = sorted(k for k in b_rows if k not in a_rows)
        changed: list[dict[str, Any]] = []
        for k in sorted(k for k in a_rows if k in b_rows):
            br, ar = b_rows[k], a_rows[k]
            # Compare canonical JSON, not ==, so 100 -> 100.0 (int -> float) counts as a change.
            if canonical_json(br) == canonical_json(ar):
                continue
            cols = [c for c in ar if br.get(c) != ar.get(c) or type(br.get(c)) is not type(ar.get(c))]
            changed.append({"key": _key_label(k), "before": br, "after": ar, "columns": cols})
        if not (added_keys or removed_keys or changed) and a is not None and b is not None:
            continue
        entry = {
            "table": name,
            "key_columns": (a or b).key_columns,  # type: ignore[union-attr]
            "inserted": len(added_keys),
            "updated": len(changed),
            "deleted": len(removed_keys),
            "added": [{"key": _key_label(k), "row": a_rows[k]} for k in added_keys[:max_rows_listed]],
            "removed": [{"key": _key_label(k), "row": b_rows[k]} for k in removed_keys[:max_rows_listed]],
            "changed": changed[:max_rows_listed],
            "truncated": max(0, len(added_keys) - max_rows_listed)
            + max(0, len(removed_keys) - max_rows_listed)
            + max(0, len(changed) - max_rows_listed),
            "table_created": b is None,
            "table_dropped": a is None,
        }
        totals["inserted"] += entry["inserted"]
        totals["updated"] += entry["updated"]
        totals["deleted"] += entry["deleted"]
        tables.append(entry)
    return {"tables": tables, "totals": totals, "rows_touched": sum(totals.values())}


def _fmt(value: Any) -> str:
    if isinstance(value, str):
        return canonical_json(value)
    if value is None:
        return "null"
    return canonical_json(value)


def render_plan_text(diff: dict[str, Any], max_rows: int = 12) -> str:
    """Terraform-style textual plan for MCP clients that only show text."""
    lines: list[str] = []
    for t in diff.get("tables", []):
        name = t["table"]
        shown = 0
        for item in t["changed"]:
            if shown >= max_rows:
                break
            lines.append(f'  ~ {name}["{item["key"]}"]  (update in-place)')
            for col in item["columns"]:
                lines.append(f"      ~ {col} = {_fmt(item['before'].get(col))} -> {_fmt(item['after'].get(col))}")
            shown += 1
        for item in t["added"]:
            if shown >= max_rows:
                break
            lines.append(f'  + {name}["{item["key"]}"]  (create)')
            for col, val in item["row"].items():
                lines.append(f"      + {col} = {_fmt(val)}")
            shown += 1
        for item in t["removed"]:
            if shown >= max_rows:
                break
            lines.append(f'  - {name}["{item["key"]}"]  (destroy)')
            for col, val in item["row"].items():
                lines.append(f"      - {col} = {_fmt(val)}")
            shown += 1
        hidden = t["inserted"] + t["updated"] + t["deleted"] - shown
        if hidden > 0:
            lines.append(f"  … {hidden} more row change(s) in {name}")
    tot = diff.get("totals", {"inserted": 0, "updated": 0, "deleted": 0})
    lines.append("")
    lines.append(
        f"Plan: {tot['inserted']} to add, {tot['updated']} to change, {tot['deleted']} to destroy."
    )
    return "\n".join(lines)


# ── Execution ────────────────────────────────────────────────────────────────


@dataclass
class ExecResult:
    statement_results: list[dict[str, Any]]
    error: str | None = None
    error_type: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None


def execute_statements(
    conn: sqlite3.Connection,
    statements: list[Statement],
    authorizer: Authorizer | None = None,
) -> ExecResult:
    results: list[dict[str, Any]] = []
    for idx, stmt in enumerate(statements):
        try:
            if authorizer is not None:
                conn.set_authorizer(authorizer)
            cur = conn.execute(stmt.sql, stmt.params)
            results.append({"index": idx, "rowcount": max(cur.rowcount, 0)})
        except sqlite3.Error as exc:
            results.append({"index": idx, "rowcount": 0, "error": str(exc)})
            return ExecResult(results, error=f"statement {idx + 1}: {exc}", error_type=type(exc).__name__)
        finally:
            if authorizer is not None:
                conn.set_authorizer(None)
    return ExecResult(results)


@dataclass
class SimulationResult:
    base_hash: str
    after_hash: str
    diff: dict[str, Any]
    exec: ExecResult
    base: sqlite3.Connection
    shadow: sqlite3.Connection

    def close(self) -> None:
        self.base.close()
        self.shadow.close()


class ShadowSandbox:
    """Clones the target into memory and runs statements there only."""

    def __init__(self, target_path: str | Path, max_rows_listed: int = 200) -> None:
        self.target_path = Path(target_path)
        self.max_rows_listed = max_rows_listed

    def clone(self) -> sqlite3.Connection:
        prod = connect(self.target_path)
        try:
            return clone_to_memory(prod)
        finally:
            prod.close()

    def simulate(self, statements: list[Statement], authorizer: Authorizer | None = None) -> SimulationResult:
        base = self.clone()
        shadow = clone_to_memory(base)
        base_hash = state_hash(base)
        before = snapshot(base)
        result = execute_statements(shadow, statements, authorizer)
        after = snapshot(shadow)
        diff = compute_diff(before, after, self.max_rows_listed)
        return SimulationResult(
            base_hash=base_hash,
            after_hash=state_hash(shadow),
            diff=diff,
            exec=result,
            base=base,
            shadow=shadow,
        )


# ── Production replay & restore ──────────────────────────────────────────────


@dataclass
class ApplyResult:
    before_hash: str
    after_hash: str
    snapshot: bytes
    statement_results: list[dict[str, Any]]


class ProductionTarget:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def state_hash(self) -> str:
        conn = connect(self.path)
        try:
            return state_hash(conn)
        finally:
            conn.close()

    def apply(
        self,
        statements: list[Statement],
        expected_base_hash: str,
        expected_after_hash: str,
        authorizer: Authorizer | None = None,
        before_commit: Callable[[ApplyResult], None] | None = None,
    ) -> ApplyResult:
        """Replay statements inside one IMMEDIATE transaction.

        ``before_commit`` runs after every hash check has passed but before
        COMMIT (used to persist the commit record + snapshot); if it raises,
        production is rolled back.
        """
        conn = connect(self.path)
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                current = state_hash(conn)
                if current != expected_base_hash:
                    raise StateDriftError(
                        f"Production state changed since the plan was made "
                        f"(planned against {expected_base_hash[:12]}, now {current[:12]}). Re-propose."
                    )
                snap = conn.serialize()
                result = execute_statements(conn, statements, authorizer)
                if not result.ok:
                    raise ReplayMismatchError(f"Replay failed on production: {result.error}")
                after = state_hash(conn)
                if after != expected_after_hash:
                    raise ReplayMismatchError(
                        f"Replay produced state {after[:12]} but the approved plan proved "
                        f"{expected_after_hash[:12]}. Rolled back."
                    )
                applied = ApplyResult(current, after, snap, result.statement_results)
                if before_commit is not None:
                    before_commit(applied)
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            return applied
        finally:
            conn.close()

    def restore(self, snapshot_blob: bytes, expected_current_hash: str, expected_restored_hash: str) -> str:
        """Logically restore every table that differs from the snapshot, atomically."""
        snap = sqlite3.connect(":memory:", isolation_level=None)
        snap.deserialize(snapshot_blob)
        conn = connect(self.path)
        try:
            # Disable FK enforcement outside the transaction so DELETE during restore
            # does not fire ON DELETE CASCADE on unchanged child tables. We verify FK
            # integrity explicitly with PRAGMA foreign_key_check before COMMIT.
            conn.execute("PRAGMA foreign_keys = OFF")
            conn.execute("BEGIN IMMEDIATE")
            try:
                current = state_hash(conn)
                if current != expected_current_hash:
                    raise StateDriftError(
                        f"Production changed after this commit (expected {expected_current_hash[:12]}, "
                        f"found {current[:12]}). Roll back newer commits first."
                    )
                snap_tables = set(list_tables(snap, include_internal=True))
                live_tables = set(list_tables(conn, include_internal=True))
                if live_tables - snap_tables:
                    raise RestoreError(f"Tables created after snapshot: {sorted(live_tables - snap_tables)}")
                live_hashes = table_hashes(conn)
                # Restore user tables first, sqlite_sequence last so AUTOINCREMENT counters
                # are not overwritten by table re-inserts.
                ordered = sorted(snap_tables, key=lambda t: (t == "sqlite_sequence", t))
                for table in ordered:
                    if table not in live_tables:
                        raise RestoreError(f"Table {table} missing on production; refusing logical restore.")
                    if live_hashes.get(table) == table_hash(snap, table):
                        continue
                    self._restore_table(snap, conn, table)
                fk_issues = conn.execute("PRAGMA foreign_key_check").fetchall()
                if fk_issues:
                    raise RestoreError(f"Foreign key violation after restore ({len(fk_issues)} issue(s)).")
                restored = state_hash(conn)
                if restored != expected_restored_hash:
                    raise RestoreError(
                        f"Restored state {restored[:12]} != pre-commit state {expected_restored_hash[:12]}."
                    )
                conn.execute("COMMIT")
                return restored
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
        finally:
            conn.close()
            snap.close()

    @staticmethod
    def _restore_table(snap: sqlite3.Connection, conn: sqlite3.Connection, table: str) -> None:
        q = quote_ident(table)
        cols = table_columns(snap, table)
        has_rowid_col = "rowid" in {c.lower() for c in cols}
        use_rowid = not has_rowid_col and not _is_without_rowid(snap, table) and not _has_integer_pk_alias(snap, table)
        conn.execute(f"DELETE FROM {q}")
        if use_rowid:
            rows = snap.execute(f"SELECT rowid, * FROM {q}").fetchall()
            col_sql = ", ".join(["rowid"] + [quote_ident(c) for c in cols])
            marks = ", ".join(["?"] * (len(cols) + 1))
        else:
            rows = snap.execute(f"SELECT * FROM {q}").fetchall()
            col_sql = ", ".join(quote_ident(c) for c in cols)
            marks = ", ".join(["?"] * len(cols))
        if rows:
            conn.executemany(f"INSERT INTO {q} ({col_sql}) VALUES ({marks})", rows)
