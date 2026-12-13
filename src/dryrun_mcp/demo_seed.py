"""Deterministic demo "production" database: accounts, double-entry ledger,
transfers, 42 unpaid invoices, a business audit trail and an outbound outbox.

Seeding is fully deterministic (no randomness, fixed timestamps), so a fresh
reset always yields the same production state hash.
"""

from __future__ import annotations

import sqlite3
from datetime import date, timedelta
from pathlib import Path

SCHEMA = """
CREATE TABLE accounts (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE,
    kind          TEXT NOT NULL,            -- internal | vendor | equity
    balance_cents INTEGER NOT NULL,
    floor_cents   INTEGER,                  -- NULL = no floor (contra/equity)
    aliases       TEXT NOT NULL DEFAULT ''  -- comma separated
);
CREATE TABLE transfers (
    id            TEXT PRIMARY KEY,
    from_account  TEXT NOT NULL REFERENCES accounts(id),
    to_account    TEXT NOT NULL REFERENCES accounts(id),
    amount_cents  INTEGER NOT NULL,
    memo          TEXT NOT NULL,
    created_at    TEXT NOT NULL
);
CREATE TABLE ledger_entries (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    txn_id        TEXT NOT NULL,
    account_id    TEXT NOT NULL REFERENCES accounts(id),
    debit_cents   INTEGER NOT NULL DEFAULT 0,
    credit_cents  INTEGER NOT NULL DEFAULT 0,
    memo          TEXT NOT NULL,
    created_at    TEXT NOT NULL
);
CREATE TABLE invoices (
    id                TEXT PRIMARY KEY,
    vendor_account_id TEXT NOT NULL REFERENCES accounts(id),
    amount_cents      INTEGER NOT NULL,
    status            TEXT NOT NULL,        -- OPEN | OVERDUE | DISPUTED | PAID
    issued_on         TEXT NOT NULL,
    due_on            TEXT NOT NULL
);
CREATE TABLE audit_logs (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      TEXT NOT NULL,
    actor   TEXT NOT NULL,
    action  TEXT NOT NULL,
    detail  TEXT NOT NULL
);
CREATE TABLE outbox (
    id          TEXT PRIMARY KEY,
    channel     TEXT NOT NULL,              -- email | slack
    recipient   TEXT NOT NULL,
    subject     TEXT NOT NULL,
    body        TEXT NOT NULL,
    status      TEXT NOT NULL,              -- QUEUED (a relay would deliver it)
    created_at  TEXT NOT NULL
);
"""

ACCOUNTS = [
    # id, name, kind, opening_cents, floor_cents, aliases
    ("OPS", "Operating", "internal", 12_500_000, 0, "Operating Account,Main Operating"),
    ("RSV", "Operating Reserve", "internal", 5_000_000, 0, "Reserve"),
    ("PAYROLL", "Payroll", "internal", 3_200_000, 0, "Payroll Account"),
    ("VND-CLOUDHOST", "CloudHost Inc.", "vendor", 0, 0, "Vendor_CloudHost,CloudHost"),
    ("VND-NORTHWIND", "Northwind Paper Co.", "vendor", 0, 0, "Vendor_Northwind,Northwind"),
    ("APX-LTD", "Apex Logistics Ltd", "vendor", 0, 0, ""),
    ("APX-LLC", "Apex Logistics LLC", "vendor", 0, 0, ""),
    ("EQUITY", "Owner Equity", "equity", 0, None, "Equity"),
]

HISTORY = [
    # id, from, to, amount_cents, memo, created_at
    ("TRF-0001", "OPS", "VND-CLOUDHOST", 38_000, "January hosting", "2026-01-31T10:00:00Z"),
    ("TRF-0002", "OPS", "VND-NORTHWIND", 12_550, "Paper stock Q1", "2026-02-03T09:30:00Z"),
    ("TRF-0003", "OPS", "APX-LTD", 95_000, "Freight run #A-118", "2026-02-10T14:15:00Z"),
    ("TRF-0004", "OPS", "APX-LLC", 61_275, "Customs brokerage", "2026-02-12T11:05:00Z"),
    ("TRF-0005", "RSV", "OPS", 250_000, "Reserve top-up", "2026-02-14T08:00:00Z"),
]

VENDORS_FOR_INVOICES = ["VND-CLOUDHOST", "VND-NORTHWIND", "APX-LTD", "APX-LLC"]
INVOICE_STATUSES = ["OPEN", "OPEN", "OVERDUE", "OPEN", "DISPUTED", "OVERDUE"]
INVOICE_COUNT = 42

BUSINESS_AUDIT = [
    ("2026-01-02T09:00:00Z", "system", "BOOK_OPENED", "Opening balances posted from Owner Equity"),
    ("2026-01-31T10:00:00Z", "ap-clerk", "TRANSFER", "TRF-0001 OPS -> VND-CLOUDHOST"),
    ("2026-02-01T09:00:00Z", "ap-clerk", "INVOICES_IMPORTED", "42 vendor invoices imported"),
    ("2026-02-03T09:30:00Z", "ap-clerk", "TRANSFER", "TRF-0002 OPS -> VND-NORTHWIND"),
    ("2026-02-10T14:15:00Z", "ap-lead", "TRANSFER", "TRF-0003 OPS -> APX-LTD"),
    ("2026-02-12T11:05:00Z", "ap-lead", "TRANSFER", "TRF-0004 OPS -> APX-LLC"),
    ("2026-02-14T08:00:00Z", "controller", "TRANSFER", "TRF-0005 RSV -> OPS"),
    ("2026-02-15T16:40:00Z", "controller", "MONTH_CLOSE", "January close signed off"),
]


def seed_demo_db(path: str | Path, reset: bool = True) -> Path:
    """Create (or overwrite in place) the demo production database.

    The fresh database is built in memory and copied over the target with the
    SQLite backup API, so a reset works even while another process (e.g. the
    stdio MCP server) holds the file open.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not reset:
        return path
    mem = build_demo_db()
    dst = sqlite3.connect(str(path), timeout=15)
    try:
        mem.backup(dst)
    finally:
        dst.close()
        mem.close()
    return path


def build_demo_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    try:
        conn.executescript(SCHEMA)
        balances = {a[0]: a[3] for a in ACCOUNTS}
        opening_total = sum(balances.values())
        balances["EQUITY"] = -opening_total
        for _tid, src, dst, amt, _memo, _ts in HISTORY:
            balances[src] -= amt
            balances[dst] += amt

        conn.executemany(
            "INSERT INTO accounts (id, name, kind, balance_cents, floor_cents, aliases) VALUES (?, ?, ?, ?, ?, ?)",
            [(a[0], a[1], a[2], balances[a[0]], a[4], a[5]) for a in ACCOUNTS],
        )

        opening_ts = "2026-01-02T09:00:00Z"
        for acct_id, _name, _kind, opening, _floor, _aliases in ACCOUNTS:
            if opening > 0:
                conn.execute(
                    "INSERT INTO ledger_entries (txn_id, account_id, debit_cents, credit_cents, memo, created_at) "
                    "VALUES ('OPENING', ?, ?, 0, 'Opening balance', ?)",
                    (acct_id, opening, opening_ts),
                )
        conn.execute(
            "INSERT INTO ledger_entries (txn_id, account_id, debit_cents, credit_cents, memo, created_at) "
            "VALUES ('OPENING', 'EQUITY', 0, ?, 'Opening balance', ?)",
            (opening_total, opening_ts),
        )

        for tid, src, dst, amt, memo, ts in HISTORY:
            conn.execute(
                "INSERT INTO transfers (id, from_account, to_account, amount_cents, memo, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (tid, src, dst, amt, memo, ts),
            )
            conn.execute(
                "INSERT INTO ledger_entries (txn_id, account_id, debit_cents, credit_cents, memo, created_at) "
                "VALUES (?, ?, ?, 0, ?, ?)",
                (tid, dst, amt, memo, ts),
            )
            conn.execute(
                "INSERT INTO ledger_entries (txn_id, account_id, debit_cents, credit_cents, memo, created_at) "
                "VALUES (?, ?, 0, ?, ?, ?)",
                (tid, src, amt, memo, ts),
            )

        base = date(2026, 2, 1)
        for i in range(1, INVOICE_COUNT + 1):
            issued = base + timedelta(days=i % 14)
            conn.execute(
                "INSERT INTO invoices (id, vendor_account_id, amount_cents, status, issued_on, due_on) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    f"INV-2026-{i:03d}",
                    VENDORS_FOR_INVOICES[i % len(VENDORS_FOR_INVOICES)],
                    15_000 + (i * 7_919) % 240_000,
                    INVOICE_STATUSES[i % len(INVOICE_STATUSES)],
                    issued.isoformat(),
                    (issued + timedelta(days=30)).isoformat(),
                ),
            )

        conn.executemany(
            "INSERT INTO audit_logs (ts, actor, action, detail) VALUES (?, ?, ?, ?)", BUSINESS_AUDIT
        )
        conn.commit()
    except BaseException:
        conn.close()
        raise
    return conn


if __name__ == "__main__":  # pragma: no cover
    import sys

    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("prod_ledger.db")
    print(f"Seeded {seed_demo_db(target)}")
