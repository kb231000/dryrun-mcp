"""Plan store, commit snapshots, and the SHA-256 hash-chained audit log.

The store is a separate SQLite file (WAL mode) so the stdio MCP server and the
web Control Plane can run as two processes and share plans, approvals and the
audit chain.
"""

from __future__ import annotations

import hmac
import json
import sqlite3
from pathlib import Path
from typing import Any

from .hashing import GENESIS_HASH, canonical_json, hash_object, hmac_sha256, iso, sha256_hex, utc_now

SCHEMA = """
CREATE TABLE IF NOT EXISTS plans (
    plan_id          TEXT PRIMARY KEY,
    tool             TEXT NOT NULL,
    verdict          TEXT NOT NULL,
    status           TEXT NOT NULL,
    plan_hash        TEXT NOT NULL,
    content_hash     TEXT NOT NULL,
    idempotency_key  TEXT UNIQUE,
    payload_json     TEXT NOT NULL,
    approved_by      TEXT,
    approved_at      TEXT,
    decided_by       TEXT,
    decision_note    TEXT,
    commit_id        TEXT,
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS plans_content ON plans(content_hash, status);
CREATE TABLE IF NOT EXISTS commits (
    commit_id        TEXT PRIMARY KEY,
    plan_id          TEXT NOT NULL REFERENCES plans(plan_id),
    status           TEXT NOT NULL,
    before_hash      TEXT NOT NULL,
    after_hash       TEXT NOT NULL,
    snapshot         BLOB NOT NULL,
    receipt_json     TEXT NOT NULL,
    signature        TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    rolled_back_at   TEXT,
    rollback_json    TEXT
);
CREATE TABLE IF NOT EXISTS audit_log (
    seq           INTEGER PRIMARY KEY,
    ts            TEXT NOT NULL,
    event         TEXT NOT NULL,
    plan_id       TEXT,
    commit_id     TEXT,
    actor         TEXT,
    verdict       TEXT,
    payload_json  TEXT NOT NULL,
    prev_hash     TEXT NOT NULL,
    entry_hash    TEXT NOT NULL
);
"""


def compute_plan_hash(payload: dict[str, Any]) -> str:
    """plan_hash commits to everything in the plan except the hash itself."""
    return hash_object({k: v for k, v in payload.items() if k != "plan_hash"})


def _entry_material(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "seq": row["seq"],
        "ts": row["ts"],
        "event": row["event"],
        "plan_id": row["plan_id"],
        "commit_id": row["commit_id"],
        "actor": row["actor"],
        "verdict": row["verdict"],
        "payload": json.loads(row["payload_json"]) if isinstance(row["payload_json"], str) else row["payload_json"],
        "prev_hash": row["prev_hash"],
    }


class PlanStore:
    def __init__(self, path: str | Path, receipt_key: bytes) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._key = receipt_key
        self.key_id = sha256_hex(receipt_key)[:12]
        conn = self._connect()
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(SCHEMA)
        finally:
            conn.close()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), isolation_level=None, timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 15000")
        return conn

    # ── Plans ────────────────────────────────────────────────────────────────

    def save_plan(self, payload: dict[str, Any], status: str) -> None:
        now = iso(utc_now())
        conn = self._connect()
        try:
            conn.execute(
                """INSERT INTO plans (plan_id, tool, verdict, status, plan_hash, content_hash,
                   idempotency_key, payload_json, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    payload["plan_id"],
                    payload["tool"],
                    payload["verdict"],
                    status,
                    payload["plan_hash"],
                    payload["content_hash"],
                    payload.get("idempotency_key"),
                    canonical_json(payload),
                    payload["created_at"],
                    now,
                ),
            )
        finally:
            conn.close()

    @staticmethod
    def _plan_row(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        rec = dict(row)
        rec["payload"] = json.loads(rec.pop("payload_json"))
        return rec

    def get_plan(self, plan_id: str) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            return self._plan_row(conn.execute("SELECT * FROM plans WHERE plan_id = ?", (plan_id,)).fetchone())
        finally:
            conn.close()

    def list_plans(self, limit: int = 50) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM plans ORDER BY created_at DESC, rowid DESC LIMIT ?", (limit,)
            ).fetchall()
            return [self._plan_row(r) for r in rows]  # type: ignore[misc]
        finally:
            conn.close()

    def find_by_idempotency_key(self, key: str) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            return self._plan_row(conn.execute("SELECT * FROM plans WHERE idempotency_key = ?", (key,)).fetchone())
        finally:
            conn.close()

    def find_committed(self, content_hash: str) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT plan_id, commit_id, updated_at FROM plans WHERE content_hash = ? AND status = 'COMMITTED'",
                (content_hash,),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def transition(self, plan_id: str, from_statuses: tuple[str, ...], to_status: str, **fields: Any) -> bool:
        """Compare-and-set status change. Returns False if the plan was not in from_statuses."""
        allowed = {"approved_by", "approved_at", "decided_by", "decision_note", "commit_id"}
        if set(fields) - allowed:
            raise ValueError(f"Unknown plan fields: {set(fields) - allowed}")
        sets = ["status = ?", "updated_at = ?"] + [f"{k} = ?" for k in fields]
        params = [to_status, iso(utc_now()), *fields.values(), plan_id, *from_statuses]
        marks = ", ".join("?" for _ in from_statuses)
        conn = self._connect()
        try:
            cur = conn.execute(
                f"UPDATE plans SET {', '.join(sets)} WHERE plan_id = ? AND status IN ({marks})", params
            )
            return cur.rowcount == 1
        finally:
            conn.close()

    # ── Commits ──────────────────────────────────────────────────────────────

    def sign(self, receipt: dict[str, Any]) -> str:
        return hmac_sha256(self._key, receipt)

    def verify_signature(self, receipt: dict[str, Any], signature: str) -> bool:
        return hmac.compare_digest(self.sign(receipt), signature)

    def record_commit(
        self,
        commit_id: str,
        plan_id: str,
        before_hash: str,
        after_hash: str,
        snapshot_blob: bytes,
        receipt: dict[str, Any],
    ) -> str:
        signature = self.sign(receipt)
        conn = self._connect()
        try:
            conn.execute(
                """INSERT INTO commits (commit_id, plan_id, status, before_hash, after_hash, snapshot,
                   receipt_json, signature, created_at) VALUES (?, ?, 'COMMITTED', ?, ?, ?, ?, ?, ?)""",
                (
                    commit_id,
                    plan_id,
                    before_hash,
                    after_hash,
                    sqlite3.Binary(snapshot_blob),
                    canonical_json(receipt),
                    signature,
                    receipt["applied_at"],
                ),
            )
        finally:
            conn.close()
        return signature

    def delete_commit(self, commit_id: str) -> None:
        conn = self._connect()
        try:
            conn.execute("DELETE FROM commits WHERE commit_id = ?", (commit_id,))
        finally:
            conn.close()

    @staticmethod
    def _commit_row(row: sqlite3.Row | None, with_snapshot: bool) -> dict[str, Any] | None:
        if row is None:
            return None
        rec = dict(row)
        rec["receipt"] = json.loads(rec.pop("receipt_json"))
        rec["rollback"] = json.loads(rec["rollback_json"]) if rec.get("rollback_json") else None
        rec.pop("rollback_json", None)
        blob = rec.pop("snapshot")
        rec["snapshot_bytes"] = len(blob)
        if with_snapshot:
            rec["snapshot"] = bytes(blob)
        return rec

    def get_commit(self, commit_id: str, with_snapshot: bool = False) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM commits WHERE commit_id = ?", (commit_id,)).fetchone()
            return self._commit_row(row, with_snapshot)
        finally:
            conn.close()

    def list_commits(self, limit: int = 50) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM commits ORDER BY created_at DESC, rowid DESC LIMIT ?", (limit,)
            ).fetchall()
            return [self._commit_row(r, False) for r in rows]  # type: ignore[misc]
        finally:
            conn.close()

    def mark_rolled_back(self, commit_id: str, info: dict[str, Any]) -> bool:
        conn = self._connect()
        try:
            cur = conn.execute(
                """UPDATE commits SET status = 'ROLLED_BACK', rolled_back_at = ?, rollback_json = ?
                   WHERE commit_id = ? AND status = 'COMMITTED'""",
                (info["rolled_back_at"], canonical_json(info), commit_id),
            )
            return cur.rowcount == 1
        finally:
            conn.close()

    # ── Audit chain ──────────────────────────────────────────────────────────

    def append_event(
        self,
        event: str,
        *,
        plan_id: str | None = None,
        commit_id: str | None = None,
        actor: str | None = None,
        verdict: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                last = conn.execute("SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
                seq = (last["seq"] + 1) if last else 1
                prev = last["entry_hash"] if last else GENESIS_HASH
                row = {
                    "seq": seq,
                    "ts": iso(utc_now()),
                    "event": event,
                    "plan_id": plan_id,
                    "commit_id": commit_id,
                    "actor": actor,
                    "verdict": verdict,
                    "payload_json": canonical_json(payload or {}),
                    "prev_hash": prev,
                }
                row["entry_hash"] = hash_object(_entry_material(row))
                conn.execute(
                    """INSERT INTO audit_log (seq, ts, event, plan_id, commit_id, actor, verdict,
                       payload_json, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    tuple(row[k] for k in ("seq", "ts", "event", "plan_id", "commit_id", "actor", "verdict",
                                           "payload_json", "prev_hash", "entry_hash")),
                )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        finally:
            conn.close()
        return self._public_entry(row)

    @staticmethod
    def _public_entry(row: dict[str, Any]) -> dict[str, Any]:
        out = {k: row[k] for k in ("seq", "ts", "event", "plan_id", "commit_id", "actor", "verdict",
                                   "prev_hash", "entry_hash")}
        out["payload"] = json.loads(row["payload_json"])
        return out

    def audit_entries(self, limit: int = 20, after_seq: int | None = None) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            if after_seq is not None:
                rows = conn.execute(
                    "SELECT * FROM audit_log WHERE seq > ? ORDER BY seq ASC LIMIT ?", (after_seq, limit)
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM audit_log ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
            return [self._public_entry(dict(r)) for r in rows]
        finally:
            conn.close()

    def last_seq(self) -> int:
        conn = self._connect()
        try:
            row = conn.execute("SELECT MAX(seq) FROM audit_log").fetchone()
            return row[0] or 0
        finally:
            conn.close()

    def audit_head(self) -> tuple[int, str]:
        """Return (seq, entry_hash) of the latest audit entry, or (0, GENESIS_HASH) if empty."""
        conn = self._connect()
        try:
            row = conn.execute("SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
            return (row["seq"], row["entry_hash"]) if row else (0, GENESIS_HASH)
        finally:
            conn.close()

    def verify_chain(self) -> dict[str, Any]:
        """Recompute every entry hash and prev-link. Any edit, insert or deletion breaks it."""
        conn = self._connect()
        try:
            rows = [dict(r) for r in conn.execute("SELECT * FROM audit_log ORDER BY seq ASC")]
        finally:
            conn.close()
        prev = GENESIS_HASH
        for expected_seq, row in enumerate(rows, 1):
            if row["seq"] != expected_seq:
                return {"valid": False, "length": len(rows), "broken_at": row["seq"], "reason": "sequence gap"}
            if row["prev_hash"] != prev:
                return {"valid": False, "length": len(rows), "broken_at": row["seq"], "reason": "prev_hash link broken"}
            if hash_object(_entry_material(row)) != row["entry_hash"]:
                return {"valid": False, "length": len(rows), "broken_at": row["seq"], "reason": "entry content altered"}
            prev = row["entry_hash"]
        return {"valid": True, "length": len(rows), "head_hash": prev, "broken_at": None, "reason": None}

    # ── Maintenance ──────────────────────────────────────────────────────────

    def reset(self) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM commits")
                conn.execute("DELETE FROM plans")
                conn.execute("DELETE FROM audit_log")
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
        finally:
            conn.close()
