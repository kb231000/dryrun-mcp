"""DryRun gateway: the Plan -> Prove -> Apply -> Rollback lifecycle.

Both the MCP server (server.py) and the Control Plane (web.py) are thin
transports over :class:`DryRunGateway`. Every decision is made here by
deterministic code; nothing in this module asks a model for an opinion.

Pipeline for every proposal:

    guard      Never-Op tokens + prompt-injection phrases in any argument
    gate       tool-specific static gate (SQL analysis / entity resolution / PII scan)
    sandbox    clone production, run the mutation in the shadow, diff it
    invariants blast radius, append-only, exact-cent ledger, caps, duplicates, plugins
    plan       persist plan + diff + SHA-256 plan_hash, append to the audit chain
"""

from __future__ import annotations

import os
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from . import invariants as inv
from .demo_seed import seed_demo_db
from .hashing import hash_object, iso, utc_now
from .invariants import BLOCK, FAIL, HOLD, PASS, SKIP, Check
from .sandbox import (
    ApplyResult,
    ProductionTarget,
    ReplayMismatchError,
    RestoreError,
    ShadowSandbox,
    SimulationResult,
    StateDriftError,
    Statement,
    connect,
    quote_ident,
    render_plan_text,
    state_hash,
    table_columns,
    table_exists,
)
from .store import PlanStore, compute_plan_hash

SOURCE_ROOT = Path(__file__).resolve().parents[2]

# Plan statuses
PENDING_APPROVAL = "PENDING_APPROVAL"
APPROVED = "APPROVED"
APPLYING = "APPLYING"
COMMITTED = "COMMITTED"
ROLLED_BACK = "ROLLED_BACK"
REJECTED = "REJECTED"
HOLD_STATUS = "HOLD"
BLOCKED_STATUS = "BLOCKED"
STALE = "STALE"
FAILED = "FAILED"

VERDICT_TO_STATUS = {
    inv.ALLOW_FOR_APPROVAL: PENDING_APPROVAL,
    inv.VERDICT_HOLD: HOLD_STATUS,
    inv.BLOCKED: BLOCKED_STATUS,
}

STAGES = ("guard", "gate", "sandbox", "invariants", "plan")
STAGE_LABELS = {
    "propose_sql_mutation": {"gate": "SQL static analysis"},
    "propose_payment_transfer": {"gate": "Margin-gated entity resolution"},
    "propose_outbound_message": {"gate": "PII & secret scanner"},
}
DEFAULT_STAGE_LABELS = {
    "guard": "Guard & Never-Op veto",
    "gate": "Gate",
    "sandbox": "Shadow sandbox",
    "invariants": "Invariant engine",
    "plan": "Plan store",
}

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
SLACK_RE = re.compile(r"^(#[a-z0-9][a-z0-9_-]{0,79}|@[A-Za-z0-9._-]{1,80}|[CDGU][A-Z0-9]{8,12})$")


# ── Settings ─────────────────────────────────────────────────────────────────


@dataclass
class Settings:
    home: Path
    target_db: Path
    store_db: Path
    policy_path: Path | None
    demo_mode: bool
    control_plane_url: str
    receipt_key: bytes

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None, home: str | Path | None = None) -> "Settings":
        env = dict(os.environ if env is None else env)
        home_path = Path(home or env.get("DRYRUN_HOME") or (Path.home() / ".dryrun-mcp")).expanduser()
        home_path.mkdir(parents=True, exist_ok=True)
        target = env.get("DRYRUN_TARGET_DB")
        policy = env.get("DRYRUN_POLICIES")
        if policy:
            policy_path: Path | None = Path(policy).expanduser()
        elif (SOURCE_ROOT / "policies.yaml").exists():
            policy_path = SOURCE_ROOT / "policies.yaml"
        else:
            policy_path = None
        return cls(
            home=home_path,
            target_db=Path(target).expanduser() if target else home_path / "prod_ledger.db",
            store_db=home_path / "dryrun_store.db",
            policy_path=policy_path,
            demo_mode=(not target) or env.get("DRYRUN_DEMO") == "1",
            control_plane_url=env.get("DRYRUN_CONTROL_PLANE_URL", "http://127.0.0.1:8080"),
            receipt_key=_load_receipt_key(home_path, env.get("DRYRUN_RECEIPT_KEY")),
        )


def _load_receipt_key(home: Path, from_env: str | None) -> bytes:
    if from_env:
        return from_env.encode("utf-8")
    key_file = home / "receipt.key"
    if key_file.exists():
        return bytes.fromhex(key_file.read_text(encoding="utf-8").strip())
    key = secrets.token_bytes(32)
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    try:
        fd = os.open(str(key_file), flags, 0o600)
        try:
            os.write(fd, key.hex().encode("utf-8"))
        finally:
            os.close(fd)
    except FileExistsError:
        return bytes.fromhex(key_file.read_text(encoding="utf-8").strip())
    try:
        os.chmod(key_file, 0o600)
    except OSError:  # pragma: no cover - best effort on Windows
        pass
    return key


# ── Draft plan accumulator ───────────────────────────────────────────────────


@dataclass
class _Draft:
    tool: str
    plan_id: str
    created: datetime
    actor: str
    checks: list[tuple[str, Check]] = field(default_factory=list)
    skipped: dict[str, str] = field(default_factory=dict)
    notes: dict[str, str] = field(default_factory=dict)
    statements: list[Statement] = field(default_factory=list)
    sim: SimulationResult | None = None
    extra: dict[str, Any] = field(default_factory=dict)
    suggestions: list[dict[str, Any]] = field(default_factory=list)
    description: str = ""

    @property
    def created_at(self) -> str:
        return iso(self.created)

    def add(self, stage: str, *checks: Check) -> None:
        self.checks.extend((stage, c) for c in checks)

    def skip(self, stage: str, reason: str) -> None:
        self.skipped.setdefault(stage, reason)

    def failed(self, stage: str | None = None) -> bool:
        return any(c.status == FAIL for s, c in self.checks if stage is None or s == stage)

    def all_checks(self) -> list[Check]:
        return [c for _, c in self.checks]

    def stages_out(self, tool: str, verdict: str) -> list[dict[str, Any]]:
        labels = {**DEFAULT_STAGE_LABELS, **STAGE_LABELS.get(tool, {})}
        out = []
        for stage in STAGES:
            if stage == "plan":
                out.append({"stage": stage, "label": labels[stage], "status": verdict, "summary": self.notes.get(stage, "")})
                continue
            cs = [c for s, c in self.checks if s == stage]
            if not cs:
                out.append(
                    {"stage": stage, "label": labels[stage], "status": SKIP,
                     "summary": self.skipped.get(stage, "Not applicable.")}
                )
                continue
            fails = [c for c in cs if c.status == FAIL]
            if any(c.on_fail == BLOCK for c in fails):
                status = "FAIL"
            elif fails:
                status = "HOLD"
            else:
                status = PASS
            summary = self.notes.get(stage) or (
                fails[0].detail if fails else f"{sum(1 for c in cs if c.status == PASS)} check(s) passed."
            )
            out.append({"stage": stage, "label": labels[stage], "status": status, "summary": summary})
        return out


def _new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(5)}"



# ── Gateway ──────────────────────────────────────────────────────────────────


class DryRunGateway:
    def __init__(self, settings: Settings, clock: Callable[[], datetime] = utc_now) -> None:
        self.settings = settings
        self.clock = clock
        self.policy = inv.load_policy(settings.policy_path)
        self.policy_hash = inv.policy_hash(self.policy)
        if settings.demo_mode and not settings.target_db.exists():
            seed_demo_db(settings.target_db)
        if not settings.target_db.exists():
            raise FileNotFoundError(f"Target database not found: {settings.target_db}")
        self.sandbox = ShadowSandbox(settings.target_db)
        self.prod = ProductionTarget(settings.target_db)
        self.store = PlanStore(settings.store_db, settings.receipt_key)

    # ── Proposal tools ───────────────────────────────────────────────────────

    def propose_sql_mutation(
        self, sql: str, reason: str, idempotency_key: str | None = None, actor: str = "agent"
    ) -> dict[str, Any]:
        tool = "propose_sql_mutation"
        args = {"sql": sql, "reason": reason, "idempotency_key": idempotency_key}
        d = self._draft(tool, actor)
        problems = []
        if not isinstance(sql, str) or not sql.strip():
            problems.append("sql must be a non-empty string")
        if not isinstance(reason, str):
            problems.append("reason must be a string")
        idempotency_key = self._validate_idempotency_key(idempotency_key, problems)
        args["idempotency_key"] = idempotency_key
        d.add("guard", self._arg_check(problems))
        d.add("guard", *inv.guard_checks(args, self.policy))

        infos = inv.analyze_sql(sql) if isinstance(sql, str) else []
        normalized = ";\n".join(i.sql for i in infos)
        content_hash = hash_object({"tool": tool, "sql": normalized})
        replay = self._idempotency(d, idempotency_key, content_hash)
        if replay is not None:
            return replay

        d.description = f"SQL mutation ({len(infos)} statement{'s' if len(infos) != 1 else ''})"
        static = inv.sql_guard_checks(infos, self.policy)
        d.add("gate", *static, inv.where_clause_check(infos, self.policy))
        d.extra["sql_analysis"] = [i.summary() for i in infos]
        d.statements = [Statement(i.sql) for i in infos]

        if d.failed("guard") or any(c.status == FAIL for c in static):
            d.skip("sandbox", "Vetoed before simulation: hostile or non-permitted SQL never runs, not even in the shadow.")
            d.skip("invariants", "Vetoed before simulation.")
        else:
            self._simulate(d, [i.stmt_type for i in infos], args)
        self._duplicates(d, content_hash, idempotency_key)
        return self._finalize(d, args, content_hash, idempotency_key)

    def propose_payment_transfer(
        self,
        from_account: str,
        to_account: str,
        amount_cents: int,
        memo: str,
        idempotency_key: str | None = None,
        actor: str = "agent",
    ) -> dict[str, Any]:
        tool = "propose_payment_transfer"
        args = {
            "from_account": from_account,
            "to_account": to_account,
            "amount_cents": amount_cents,
            "memo": memo,
            "idempotency_key": idempotency_key,
        }
        d = self._draft(tool, actor)
        problems = []
        if not isinstance(amount_cents, int) or isinstance(amount_cents, bool):
            problems.append(
                f"amount_cents must be an integer number of cents, got {type(amount_cents).__name__} "
                f"{amount_cents!r}. DryRun never accepts float money."
            )
        elif amount_cents <= 0:
            problems.append(f"amount_cents must be positive, got {amount_cents}")
        for name in ("from_account", "to_account"):
            if not isinstance(args[name], str) or not args[name].strip():
                problems.append(f"{name} must be a non-empty string")
        if not isinstance(memo, str):
            problems.append("memo must be a string")
        idempotency_key = self._validate_idempotency_key(idempotency_key, problems)
        args["idempotency_key"] = idempotency_key
        d.add("guard", self._arg_check(problems))
        d.add("guard", *inv.guard_checks(args, self.policy))
        amount_txt = inv.fmt_cents(amount_cents) if not problems else repr(amount_cents)
        d.description = f"Transfer {amount_txt} {from_account} -> {to_account}"

        if d.failed("guard"):
            content_hash = hash_object({"tool": tool, "raw": args})
            replay = self._idempotency(d, idempotency_key, content_hash)
            if replay is not None:
                return replay
            for stage in ("gate", "sandbox", "invariants"):
                d.skip(stage, "Vetoed by guard; nothing downstream runs.")
            return self._finalize(d, args, content_hash, idempotency_key)

        lp = self.policy["ledger"]
        accounts = self._load_accounts()
        if accounts is None:
            d.add("gate", Check("target_schema", FAIL, "Target database has no accounts table for transfers.",
                                BLOCK, "TARGET_NOT_SUPPORTED"))
            content_hash = hash_object({"tool": tool, "raw": args})
            return self._finalize(d, args, content_hash, idempotency_key)

        cands = [inv.EntityCandidate(a["id"], a["name"], a["aliases"]) for a in accounts]
        res_from = inv.resolve_entity(from_account, cands, self.policy)
        res_to = inv.resolve_entity(to_account, cands, self.policy)
        d.add("gate", inv.entity_check("from_account", res_from), inv.entity_check("to_account", res_to))
        d.extra["entity_resolution"] = {"from_account": res_from, "to_account": res_to}
        for role, res in (("from_account", res_from), ("to_account", res_to)):
            if res["status"] == "AMBIGUOUS":
                top = res["candidates"][0]["score"]
                for cand in res["candidates"]:
                    if top - cand["score"] < res["min_margin"]:
                        d.suggestions.append({
                            "label": f"Use {cand['label']} ({cand['id']})",
                            "tool": tool,
                            "args": {**{k: v for k, v in args.items() if k != "idempotency_key"}, role: cand["id"]},
                        })

        fid, tid = res_from["matched_id"], res_to["matched_id"]
        content_hash = hash_object({
            "tool": tool,
            "from": fid or inv.normalize_name(from_account),
            "to": tid or inv.normalize_name(to_account),
            "amount_cents": amount_cents,
            "memo": " ".join(memo.split()).lower(),
        })
        replay = self._idempotency(d, idempotency_key, content_hash)
        if replay is not None:
            return replay

        if not (fid and tid):
            d.skip("sandbox", "Refusing to guess the account; nothing is simulated until the entity is unambiguous.")
            d.skip("invariants", "Waiting on entity resolution.")
            self._duplicates(d, content_hash, idempotency_key)
            return self._finalize(d, args, content_hash, idempotency_key)

        d.description = f"Transfer {inv.fmt_cents(amount_cents)} {fid} -> {tid}"
        by_id = {a["id"]: a for a in accounts}
        tp = self.policy["transfer"]
        policy_checks = [
            Check("distinct_accounts", FAIL if fid == tid else PASS,
                  "Source and destination are the same account." if fid == tid else "Source and destination differ.",
                  BLOCK, "INVALID_ARGUMENT"),
            Check(
                "source_kind",
                PASS if by_id[fid]["kind"] in tp["allowed_source_kinds"] else FAIL,
                f"Source {fid} is a '{by_id[fid]['kind']}' account "
                f"(allowed: {', '.join(tp['allowed_source_kinds'])}).",
                BLOCK,
                "SOURCE_NOT_ALLOWED",
            ),
            Check(
                "transfer_cap",
                PASS if amount_cents <= tp["max_transfer_cents"] else FAIL,
                f"{inv.fmt_cents(amount_cents)} {'<=' if amount_cents <= tp['max_transfer_cents'] else '>'} "
                f"per-transfer cap {inv.fmt_cents(tp['max_transfer_cents'])}.",
                BLOCK,
                "TRANSFER_CAP_EXCEEDED",
            ),
        ]
        today = d.created_at[:10]
        sent_today = self._sent_today(fid, today)
        if sent_today is None:
            policy_checks.append(Check("daily_cap", SKIP, "No transfers table; daily cap not evaluated."))
        else:
            total = sent_today + amount_cents
            policy_checks.append(Check(
                "daily_cap",
                PASS if total <= tp["daily_cap_cents"] else FAIL,
                f"{fid} out today {inv.fmt_cents(sent_today)} + {inv.fmt_cents(amount_cents)} = "
                f"{inv.fmt_cents(total)} {'<=' if total <= tp['daily_cap_cents'] else '>'} "
                f"daily cap {inv.fmt_cents(tp['daily_cap_cents'])} ({today} UTC).",
                BLOCK,
                "DAILY_CAP_EXCEEDED",
                {"sent_today_cents": sent_today, "after_cents": total},
            ))
        d.add("invariants", *policy_checks)

        txn = "TXN-" + d.plan_id.split("_", 1)[1].upper()
        A, L = quote_ident(lp["accounts_table"]), quote_ident(lp["ledger_table"])
        c_txn = quote_ident(lp["txn_column"])
        c_eacc = quote_ident(lp["entry_account_column"])
        c_dr = quote_ident(lp["debit_column"])
        c_cr = quote_ident(lp["credit_column"])
        c_bal = quote_ident(lp["balance_column"])
        c_aid = quote_ident(lp["account_id_column"])
        d.statements = [
            Statement(
                "INSERT INTO transfers (id, from_account, to_account, amount_cents, memo, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [txn, fid, tid, amount_cents, memo, d.created_at],
            ),
            Statement(
                f"INSERT INTO {L} ({c_txn}, {c_eacc}, {c_dr}, "
                f"{c_cr}, memo, created_at) VALUES (?, ?, ?, 0, ?, ?)",
                [txn, tid, amount_cents, memo, d.created_at],
            ),
            Statement(
                f"INSERT INTO {L} ({c_txn}, {c_eacc}, {c_dr}, "
                f"{c_cr}, memo, created_at) VALUES (?, ?, 0, ?, ?, ?)",
                [txn, fid, amount_cents, memo, d.created_at],
            ),
            Statement(
                f"UPDATE {A} SET {c_bal} = {c_bal} - ? WHERE {c_aid} = ?",
                [amount_cents, fid],
            ),
            Statement(
                f"UPDATE {A} SET {c_bal} = {c_bal} + ? WHERE {c_aid} = ?",
                [amount_cents, tid],
            ),
        ]
        self._simulate(d, ["INSERT", "INSERT", "INSERT", "UPDATE", "UPDATE"], args)
        self._duplicates(d, content_hash, idempotency_key)
        return self._finalize(d, args, content_hash, idempotency_key)

    def propose_outbound_message(
        self,
        channel: str,
        recipient: str,
        subject: str,
        body: str,
        idempotency_key: str | None = None,
        actor: str = "agent",
    ) -> dict[str, Any]:
        tool = "propose_outbound_message"
        args = {
            "channel": channel,
            "recipient": recipient,
            "subject": subject,
            "body": body,
            "idempotency_key": idempotency_key,
        }
        d = self._draft(tool, actor)
        problems = []
        channels = self.policy["outbound"]["channels"]
        if channel not in channels:
            problems.append(f"channel must be one of {channels}, got {channel!r}")
        if not isinstance(recipient, str) or not recipient.strip():
            problems.append("recipient must be a non-empty string")
        elif channel == "email" and not EMAIL_RE.match(recipient.strip()):
            problems.append(f"recipient {recipient!r} is not a valid email address")
        elif channel == "slack" and not SLACK_RE.match(recipient.strip()):
            problems.append(f"recipient {recipient!r} is not a Slack #channel, @user or channel id")
        if not isinstance(subject, str):
            problems.append("subject must be a string")
        if not isinstance(body, str) or not body.strip():
            problems.append("body must be a non-empty string")
        idempotency_key = self._validate_idempotency_key(idempotency_key, problems)
        args["idempotency_key"] = idempotency_key

        # The scan always runs first so raw secrets are never persisted, even in vetoed/injected calls.
        fields = {"subject": subject if isinstance(subject, str) else "", "body": body if isinstance(body, str) else ""}
        red = inv.scan_and_redact(fields, self.policy)
        if red.error or not red.fail_closed_ok:
            safe = {"subject": "[WITHHELD: redaction unverified]", "body": "[WITHHELD: redaction unverified]"}
        else:
            safe = red.redacted
        stored_args = {**args, "subject": safe["subject"], "body": safe["body"]}

        d.add("guard", self._arg_check(problems))
        d.add("guard", *self._sanitize_guard_checks(inv.guard_checks(args, self.policy), red))
        d.description = f"{str(channel).capitalize()} message to {recipient}"
        d.extra["redaction"] = {
            "findings": [f.public() for f in red.findings],
            "segments": red.segments if red.fail_closed_ok else {},
            "redacted": safe,
            "fail_closed_ok": red.fail_closed_ok,
            "args_redacted": bool(red.findings),
        }
        content_hash = hash_object({
            "tool": tool,
            "channel": channel,
            "recipient": str(recipient).strip().lower(),
            "subject": safe["subject"],
            "body": safe["body"],
        })
        replay = self._idempotency(d, idempotency_key, content_hash)
        if replay is not None:
            return replay

        if d.failed("guard"):
            for stage in ("gate", "sandbox", "invariants"):
                d.skip(stage, "Vetoed by guard; nothing downstream runs.")
            return self._finalize(d, stored_args, content_hash, idempotency_key)

        d.add("gate", *inv.pii_checks(red))
        if red.findings and red.fail_closed_ok:
            d.suggestions.append({
                "label": "Re-propose with redacted text",
                "tool": tool,
                "args": {k: v for k, v in stored_args.items() if k != "idempotency_key"},
            })
        if not self._has_outbox():
            d.add("sandbox", Check("target_schema", FAIL, "Target database has no outbox table.",
                                   BLOCK, "TARGET_NOT_SUPPORTED"))
            return self._finalize(d, stored_args, content_hash, idempotency_key)

        msg_id = "MSG-" + d.plan_id.split("_", 1)[1].upper()
        # The shadow only ever sees the redacted text, so raw secrets never enter a diff.
        d.statements = [
            Statement(
                "INSERT INTO outbox (id, channel, recipient, subject, body, status, created_at) "
                "VALUES (?, ?, ?, ?, ?, 'QUEUED', ?)",
                [msg_id, channel, recipient.strip(), safe["subject"], safe["body"], d.created_at],
            )
        ]
        self._simulate(d, ["INSERT"], stored_args)
        self._duplicates(d, content_hash, idempotency_key)
        return self._finalize(d, stored_args, content_hash, idempotency_key)

    # ── Lifecycle tools ──────────────────────────────────────────────────────

    def approve(self, plan_id: str, approver: str) -> dict[str, Any]:
        rec = self.store.get_plan(plan_id)
        if rec is None:
            return _err("PLAN_NOT_FOUND", f"No plan {plan_id!r}.")
        if not isinstance(approver, str) or not approver.strip():
            return _err("INVALID_ARGUMENT", "approver must be a non-empty string.")
        if not self._intact(rec):
            return self._refuse("APPROVE_REFUSED", "PLAN_TAMPERED", "Stored plan no longer matches its plan_hash.",
                                plan_id, approver)
        if rec["status"] != PENDING_APPROVAL:
            return self._refuse("APPROVE_REFUSED", "INVALID_STATE",
                                f"Plan is {rec['status']}; only PENDING_APPROVAL plans can be approved.",
                                plan_id, approver)
        payload = rec["payload"]
        if payload["policy_hash"] != self.policy_hash:
            self.store.transition(plan_id, (PENDING_APPROVAL,), STALE)
            return self._refuse("APPROVE_REFUSED", "POLICY_CHANGED",
                                "Policies changed since this plan was proven; re-propose.", plan_id, approver.strip())
        created = datetime.fromisoformat(payload["created_at"].replace("Z", "+00:00"))
        if (self.clock() - created).total_seconds() > self.policy["approval"]["plan_ttl_seconds"]:
            self.store.transition(plan_id, (PENDING_APPROVAL,), STALE)
            return self._refuse("APPROVE_REFUSED", "PLAN_EXPIRED",
                                "Plan is older than approval.plan_ttl_seconds.", plan_id, approver.strip())
        now = iso(self.clock())
        if not self.store.transition(plan_id, (PENDING_APPROVAL,), APPROVED, approved_by=approver.strip(),
                                     approved_at=now):
            return _err("INVALID_STATE", "Plan changed state concurrently; reload.")
        self.store.append_event("APPROVED", plan_id=plan_id, actor=approver.strip(), verdict=rec["verdict"],
                                payload={"plan_hash": rec["plan_hash"]})
        return {"ok": True, "plan_id": plan_id, "status": APPROVED, "plan_hash": rec["plan_hash"],
                "approved_by": approver.strip(), "approved_at": now}

    def reject(self, plan_id: str, approver: str, note: str = "") -> dict[str, Any]:
        rec = self.store.get_plan(plan_id)
        if rec is None:
            return _err("PLAN_NOT_FOUND", f"No plan {plan_id!r}.")
        if not isinstance(approver, str) or not approver.strip():
            return _err("INVALID_ARGUMENT", "approver must be a non-empty string.")
        actor = approver.strip()
        clean_note = str(note or "")[:500]
        if not self.store.transition(plan_id, (PENDING_APPROVAL, APPROVED, HOLD_STATUS), REJECTED,
                                     decided_by=actor, decision_note=clean_note):
            return _err("INVALID_STATE", f"Plan is {rec['status']}; it cannot be rejected.")
        self.store.append_event("REJECTED", plan_id=plan_id, actor=actor, verdict=rec["verdict"],
                                payload={"note": clean_note})
        return {"ok": True, "plan_id": plan_id, "status": REJECTED}

    def apply(self, plan_id: str, plan_hash: str, approver: str) -> dict[str, Any]:
        if not isinstance(approver, str) or not approver.strip():
            return _err("INVALID_ARGUMENT", "approver must be a non-empty string.")
        approver = approver.strip()
        rec = self.store.get_plan(plan_id)
        if rec is None:
            return _err("PLAN_NOT_FOUND", f"No plan {plan_id!r}.")
        payload = rec["payload"]
        if not self._intact(rec):
            return self._refuse("APPLY_REFUSED", "PLAN_TAMPERED",
                                "Stored plan content does not hash to its plan_hash; refusing to execute.",
                                plan_id, approver)
        if plan_hash != rec["plan_hash"]:
            return self._refuse("APPLY_REFUSED", "HASH_MISMATCH",
                                "plan_hash does not match the stored plan; you can only apply exactly what was proven.",
                                plan_id, approver)
        if rec["status"] == COMMITTED:
            commit = self.store.get_commit(rec["commit_id"])
            return {"ok": True, "already_applied": True, "status": COMMITTED, "commit_id": rec["commit_id"],
                    "receipt": commit["receipt"] if commit else None,
                    "signature": commit["signature"] if commit else None}
        if payload["verdict"] != inv.ALLOW_FOR_APPROVAL:
            return self._refuse("APPLY_REFUSED", "NOT_APPROVABLE",
                                f"Plan verdict is {payload['verdict']}; it can never be applied.", plan_id, approver)
        require_human = self.policy["approval"]["require_human"]
        allowed = (APPROVED,) if require_human else (APPROVED, PENDING_APPROVAL)
        if rec["status"] not in allowed:
            hint = (" A human must approve it in the DryRun Control Plane first."
                    if rec["status"] == PENDING_APPROVAL else "")
            return self._refuse("APPLY_REFUSED", "NOT_APPROVED", f"Plan status is {rec['status']}.{hint}",
                                plan_id, approver)
        if payload["policy_hash"] != self.policy_hash:
            self.store.transition(plan_id, allowed, STALE)
            return self._refuse("APPLY_REFUSED", "POLICY_CHANGED",
                                "Policies changed since this plan was proven; re-propose.", plan_id, approver)
        created = datetime.fromisoformat(payload["created_at"].replace("Z", "+00:00"))
        if (self.clock() - created).total_seconds() > self.policy["approval"]["plan_ttl_seconds"]:
            self.store.transition(plan_id, allowed, STALE)
            return self._refuse("APPLY_REFUSED", "PLAN_EXPIRED", "Plan is older than approval.plan_ttl_seconds.",
                                plan_id, approver)
        if not self.store.transition(plan_id, allowed, APPLYING):
            return _err("INVALID_STATE", "Plan is being applied by another caller.")

        commit_id = _new_id("cmt")
        approved_by = rec["approved_by"] or approver
        holder: dict[str, Any] = {}

        def before_commit(result: ApplyResult) -> None:
            receipt = {
                "receipt_version": 1,
                "commit_id": commit_id,
                "plan_id": plan_id,
                "plan_hash": rec["plan_hash"],
                "tool": payload["tool"],
                "summary": payload["summary"],
                "approved_by": approved_by,
                "approved_at": rec["approved_at"],
                "applied_by": approver,
                "applied_at": iso(self.clock()),
                "prod_before_hash": result.before_hash,
                "prod_after_hash": result.after_hash,
                "rows": (payload.get("diff") or {}).get("totals"),
                "policy_hash": self.policy_hash,
                "key_id": self.store.key_id,
            }
            holder["receipt"] = receipt
            holder["signature"] = self.store.record_commit(
                commit_id, plan_id, result.before_hash, result.after_hash, result.snapshot, receipt
            )

        authorizer, _violations = inv.make_authorizer(self.policy)
        statements = [Statement.from_dict(s) for s in payload["statements"]]
        try:
            result = self.prod.apply(
                statements, payload["base_state_hash"], payload["expected_after_hash"], authorizer, before_commit
            )
        except StateDriftError as exc:
            self.store.transition(plan_id, (APPLYING,), STALE)
            return self._refuse("APPLY_REFUSED", "STATE_DRIFT", str(exc), plan_id, approver)
        except ReplayMismatchError as exc:
            self._discard_commit(holder, commit_id)
            self.store.transition(plan_id, (APPLYING,), FAILED)
            return self._refuse("APPLY_REFUSED", "REPLAY_MISMATCH", str(exc), plan_id, approver)
        except Exception as exc:
            self._discard_commit(holder, commit_id)
            self.store.transition(plan_id, (APPLYING,), rec["status"])
            return self._refuse("APPLY_REFUSED", "APPLY_ERROR", f"{type(exc).__name__}: {exc}", plan_id, approver)

        self.store.transition(plan_id, (APPLYING,), COMMITTED, commit_id=commit_id, approved_by=approved_by)
        self.store.append_event(
            "COMMITTED", plan_id=plan_id, commit_id=commit_id, actor=approver, verdict=payload["verdict"],
            payload={"plan_hash": rec["plan_hash"], "prod_before_hash": result.before_hash,
                     "prod_after_hash": result.after_hash, "signature": holder["signature"]},
        )
        return {
            "ok": True,
            "status": COMMITTED,
            "plan_id": plan_id,
            "commit_id": commit_id,
            "prod_before_hash": result.before_hash,
            "prod_after_hash": result.after_hash,
            "matches_proven_plan": result.after_hash == payload["expected_after_hash"],
            "receipt": holder["receipt"],
            "signature": holder["signature"],
            "ledger": self.ledger_proof(),
            "rollback": f"dryrun_rollback(commit_id='{commit_id}')",
        }

    def rollback(self, commit_id: str, actor: str = "agent") -> dict[str, Any]:
        if not isinstance(actor, str) or not actor.strip():
            return _err("INVALID_ARGUMENT", "actor must be a non-empty string.")
        actor = actor.strip()
        commit = self.store.get_commit(commit_id, with_snapshot=True)
        if commit is None:
            return _err("COMMIT_NOT_FOUND", f"No commit {commit_id!r}.")
        if commit["status"] == ROLLED_BACK:
            return {"ok": True, "already_rolled_back": True, "commit_id": commit_id, "rollback": commit["rollback"]}
        if not self.store.verify_signature(commit["receipt"], commit["signature"]):
            return self._refuse("ROLLBACK_REFUSED", "RECEIPT_INVALID", "Commit receipt signature does not verify.",
                                commit["plan_id"], actor, commit_id)
        try:
            restored = self.prod.restore(commit["snapshot"], commit["after_hash"], commit["before_hash"])
        except StateDriftError as exc:
            newer = [c["commit_id"] for c in self.store.list_commits(200)
                     if c["status"] == COMMITTED and c["commit_id"] != commit_id
                     and c["created_at"] >= commit["created_at"]]
            res = self._refuse("ROLLBACK_REFUSED", "STATE_DRIFT", str(exc), commit["plan_id"], actor, commit_id)
            res["newer_commits"] = newer
            return res
        except RestoreError as exc:
            return self._refuse("ROLLBACK_REFUSED", "RESTORE_FAILED", str(exc), commit["plan_id"], actor, commit_id)

        info = {
            "rolled_back_at": iso(self.clock()),
            "actor": actor,
            "restored_state_hash": restored,
            "pre_commit_state_hash": commit["before_hash"],
            "zero_drift": restored == commit["before_hash"],
        }
        self.store.mark_rolled_back(commit_id, info)
        self.store.transition(commit["plan_id"], (COMMITTED,), ROLLED_BACK)
        self.store.append_event("ROLLED_BACK", plan_id=commit["plan_id"], commit_id=commit_id, actor=actor,
                                payload=info)
        return {"ok": True, "commit_id": commit_id, "plan_id": commit["plan_id"], **info, "ledger": self.ledger_proof()}

    # ── Read APIs ────────────────────────────────────────────────────────────

    def audit_log(self, limit: int = 20) -> dict[str, Any]:
        limit = max(1, min(int(limit), 500))
        return {"chain": self.store.verify_chain(), "entries": self.store.audit_entries(limit)}

    def get_plan(self, plan_id: str) -> dict[str, Any] | None:
        rec = self.store.get_plan(plan_id)
        if rec is None:
            return None
        rec["intact"] = self._intact(rec)
        return rec

    def list_plans(self, limit: int = 50) -> list[dict[str, Any]]:
        return self.store.list_plans(limit)

    def prod_state_hash(self) -> str:
        return self.prod.state_hash()

    def ledger_proof(self) -> dict[str, Any]:
        conn = connect(self.settings.target_db)
        try:
            return inv.ledger_proof(conn, self.policy)
        finally:
            conn.close()

    def prod_overview(self) -> dict[str, Any]:
        conn = connect(self.settings.target_db)
        try:
            out: dict[str, Any] = {"state_hash": state_hash(conn), "ledger": inv.ledger_proof(conn, self.policy)}
            if table_exists(conn, "accounts"):
                cols = table_columns(conn, "accounts")
                sel = [c for c in ("id", "name", "kind", "balance_cents", "floor_cents") if c in cols]
                out["accounts"] = [dict(zip(sel, r)) for r in conn.execute(
                    f"SELECT {', '.join(sel)} FROM accounts ORDER BY "
                    + ("CASE kind WHEN 'internal' THEN 0 WHEN 'vendor' THEN 1 ELSE 2 END, " if "kind" in cols else "")
                    + "id")]
            if table_exists(conn, "invoices"):
                out["invoices"] = {r[0]: r[1] for r in conn.execute(
                    "SELECT status, COUNT(*) FROM invoices GROUP BY status ORDER BY status")}
            for t in ("transfers", "ledger_entries", "audit_logs", "outbox"):
                if table_exists(conn, t):
                    out.setdefault("row_counts", {})[t] = conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            if table_exists(conn, "outbox"):
                out["outbox"] = [dict(zip(("id", "channel", "recipient", "subject", "created_at"), r))
                                 for r in conn.execute("SELECT id, channel, recipient, subject, created_at FROM outbox "
                                                       "ORDER BY created_at DESC LIMIT 5")]
            return out
        finally:
            conn.close()

    def reset_demo(self, actor: str = "control-plane") -> dict[str, Any]:
        if not self.settings.demo_mode:
            return _err("NOT_DEMO", "Reset is only available for the built-in demo database.")
        seed_demo_db(self.settings.target_db, reset=True)
        self.store.reset()
        state = self.prod_state_hash()
        self.store.append_event("DEMO_RESET", actor=actor, payload={"prod_state_hash": state})
        return {"ok": True, "prod_state_hash": state}

    # ── Internals ────────────────────────────────────────────────────────────

    def _draft(self, tool: str, actor: str) -> _Draft:
        return _Draft(tool=tool, plan_id=_new_id("pln"), created=self.clock(), actor=actor or "agent")

    @staticmethod
    def _arg_check(problems: list[str]) -> Check:
        return Check(
            "argument_validation",
            FAIL if problems else PASS,
            "; ".join(problems) if problems else "Arguments are well-formed.",
            BLOCK,
            "INVALID_ARGUMENT",
        )

    @staticmethod
    def _validate_idempotency_key(key: Any, problems: list[str]) -> str | None:
        if key is None:
            return None
        if not isinstance(key, str):
            problems.append(f"idempotency_key must be a string, got {type(key).__name__}")
            return None
        stripped = key.strip()
        return stripped or None

    def _sanitize_guard_checks(self, checks: list[Check], red: inv.RedactionResult) -> list[Check]:
        """Ensure raw PII/secrets from outbound subject/body never leak into guard check snippets."""
        if not red.findings and red.fail_closed_ok and not red.error:
            return checks
        sanitized: list[Check] = []
        for c in checks:
            if c.name == "prompt_injection_scan" and c.status == FAIL and c.data.get("hits"):
                new_hits: list[dict[str, str]] = []
                for h in c.data["hits"]:
                    fld = h["field"]
                    match_txt = h["match"]
                    if fld in ("subject", "body"):
                        if red.error or not red.fail_closed_ok:
                            match_txt = "[WITHHELD: redaction unverified]"
                        else:
                            sub = inv.scan_and_redact({fld: match_txt}, self.policy)
                            match_txt = sub.redacted[fld] if sub.fail_closed_ok and not sub.error else "[WITHHELD]"
                    new_hits.append({"field": fld, "match": match_txt})
                detail = "Prompt-injection / override phrase(s): " + "; ".join(
                    f"\"{h['match']}\" in {h['field']}" for h in new_hits
                )
                sanitized.append(Check(c.name, c.status, detail, c.on_fail, c.code, {"hits": new_hits}))
            else:
                sanitized.append(c)
        return sanitized

    def _simulate(self, d: _Draft, statement_types: list[str], args: dict[str, Any]) -> None:
        authorizer, violations = inv.make_authorizer(self.policy)
        sim = self.sandbox.simulate(d.statements, authorizer)
        d.sim = sim
        try:
            if not sim.exec.ok:
                if violations:
                    d.add("sandbox", Check("engine_authorizer", FAIL,
                                           "SQLite authorizer denied: " + "; ".join(dict.fromkeys(violations)),
                                           BLOCK, "NEVER_OP_VETO"))
                else:
                    d.add("sandbox", Check("sandbox_execution", FAIL, f"Shadow execution failed: {sim.exec.error}",
                                           BLOCK, "SQL_ERROR"))
                d.skip("invariants", "Shadow execution failed; invariants not evaluated.")
                return
            t = sim.diff["totals"]
            d.add("sandbox", Check("engine_authorizer", PASS, "SQLite authorizer allowed every operation."))
            d.notes["sandbox"] = (
                f"Shadow {sim.base_hash[:10]}… -> {sim.after_hash[:10]}…: "
                f"+{t['inserted']} ~{t['updated']} -{t['deleted']} rows. Production untouched."
            )
            checks = inv.blast_radius_checks(sim.diff, statement_types, sim.exec.statement_results, self.policy)
            checks.append(inv.append_only_check(sim.diff, self.policy))
            checks.extend(inv.ledger_checks(sim.base, sim.shadow, self.policy))
            checks.extend(inv.run_plugins(inv.PlanContext(d.tool, args, sim.diff, sim.base, sim.shadow, self.policy)))
            d.add("invariants", *checks)
        finally:
            sim.close()

    def _idempotency(self, d: _Draft, key: str | None, content_hash: str) -> dict[str, Any] | None:
        if not key:
            return None
        existing = self.store.find_by_idempotency_key(key)
        if existing is None:
            return None
        if existing["content_hash"] == content_hash:
            resp = self.plan_response(existing["payload"], existing["status"])
            resp["idempotent_replay"] = True
            return resp
        d.add("guard", Check("idempotency_key", FAIL,
                             f"idempotency_key {key!r} was already used by {existing['plan_id']} for a different action.",
                             BLOCK, "IDEMPOTENCY_CONFLICT"))
        # Store the conflicting attempt without the key (the key is unique to the first plan).
        d.extra["idempotency_conflict_with"] = existing["plan_id"]
        return None

    def _duplicates(self, d: _Draft, content_hash: str, key: str | None) -> None:
        if key or not self.policy["duplicates"]["hold_on_duplicate"]:
            return
        prior = self.store.find_committed(content_hash)
        d.add("invariants", Check(
            "duplicate_action",
            FAIL if prior else PASS,
            (f"Identical action already committed ({prior[0]['commit_id']}). Pass a new idempotency_key if the "
             f"repeat is intentional." if prior else "No identical committed action (SHA-256 content lock)."),
            HOLD,
            "DUPLICATE_ACTION",
        ))

    def _finalize(self, d: _Draft, stored_args: dict[str, Any], content_hash: str,
                  idempotency_key: str | None) -> dict[str, Any]:
        checks = d.all_checks()
        verdict, codes = inv.verdict_from_checks(checks)
        status = VERDICT_TO_STATUS[verdict]
        sim = d.sim
        base_hash = sim.base_hash if sim else self.prod_state_hash()
        diff = sim.diff if sim else None
        fails = [c for c in checks if c.status == FAIL]
        if verdict == inv.ALLOW_FOR_APPROVAL:
            t = diff["totals"] if diff else {"inserted": 0, "updated": 0, "deleted": 0}
            summary = (f"PLAN READY: {d.description}. +{t['inserted']} ~{t['updated']} -{t['deleted']} rows; "
                       f"all invariants pass. Awaiting approval.")
        else:
            lead = inv.headline_check(checks) or fails[0]
            summary = f"{verdict} ({', '.join(codes)}): {lead.detail}"
        d.notes["plan"] = {
            PENDING_APPROVAL: "Persisted with plan_hash; needs human approval before dryrun_apply.",
            HOLD_STATUS: "Persisted as HOLD; resolve and re-propose.",
            BLOCKED_STATUS: "Persisted as BLOCKED; can never be applied.",
        }[status]
        if "idempotency_conflict_with" in d.extra:
            idempotency_key = None
        payload = {
            "schema": "dryrun.plan/v1",
            "plan_id": d.plan_id,
            "tool": d.tool,
            "actor": d.actor,
            "created_at": d.created_at,
            "args": stored_args,
            "description": d.description,
            "verdict": verdict,
            "reason_codes": codes,
            "summary": summary,
            "stages": d.stages_out(d.tool, verdict),
            "checks": [c.to_dict() for c in checks],
            "statements": [s.to_dict() for s in d.statements],
            "base_state_hash": base_hash,
            "expected_after_hash": sim.after_hash if sim and sim.exec.ok else None,
            "diff": diff,
            "diff_text": render_plan_text(diff) if diff else "",
            "extra": d.extra,
            "suggestions": d.suggestions,
            "policy_hash": self.policy_hash,
            "content_hash": content_hash,
            "idempotency_key": idempotency_key,
        }
        payload["plan_hash"] = compute_plan_hash(payload)
        if sim:
            sim.close()
        self.store.save_plan(payload, status)
        self.store.append_event(
            "PROPOSED", plan_id=d.plan_id, actor=d.actor, verdict=verdict,
            payload={"tool": d.tool, "plan_hash": payload["plan_hash"], "reason_codes": codes,
                     "summary": summary[:300], "rows": diff["totals"] if diff else None},
        )
        return self.plan_response(payload, status)

    def plan_response(self, payload: dict[str, Any], status: str) -> dict[str, Any]:
        """Compact, agent-facing view of a plan (what MCP clients receive)."""
        verdict = payload["verdict"]
        pid, phash = payload["plan_id"], payload["plan_hash"]
        url = self.settings.control_plane_url
        if verdict == inv.ALLOW_FOR_APPROVAL:
            if self.policy["approval"]["require_human"]:
                nxt = (f"Nothing has touched production. Ask a human to approve plan {pid} in the DryRun Control "
                       f"Plane ({url}), then call dryrun_apply(plan_id='{pid}', plan_hash='{phash}', approver=...).")
            else:
                nxt = f"Call dryrun_apply(plan_id='{pid}', plan_hash='{phash}', approver=...) to commit exactly this plan."
        elif verdict == inv.VERDICT_HOLD:
            nxt = "Not applicable as-is. Resolve the hold (see suggestions / candidates) and propose again."
        else:
            nxt = "Hard policy block. This action can never be approved or applied; do not retry with rephrased arguments."
        extra = payload.get("extra") or {}
        resp: dict[str, Any] = {
            "plan_id": pid,
            "plan_hash": phash,
            "verdict": verdict,
            "status": status,
            "reason_codes": payload["reason_codes"],
            "summary": payload["summary"],
            "checks": [{"name": c["name"], "status": c["status"], "detail": c["detail"]}
                       for c in payload["checks"] if c["status"] != SKIP],
            "diff": payload["diff_text"] or "(no simulation: vetoed or held before the sandbox)",
            "rows": (payload.get("diff") or {}).get("totals"),
            "prod_state_hash": payload["base_state_hash"],
            "prod_mutated": False,
            "next_step": nxt,
            "control_plane": f"{url}/#plan={pid}",
        }
        if "entity_resolution" in extra:
            resp["entity_resolution"] = {
                role: {k: r[k] for k in ("status", "matched_id", "score", "margin", "reason", "candidates")}
                for role, r in extra["entity_resolution"].items()
            }
        if "redaction" in extra:
            r = extra["redaction"]
            resp["redaction"] = {
                "findings": [{k: f[k] for k in ("label", "kind", "field", "masked")} for f in r["findings"]],
                "redacted": r["redacted"],
                "fail_closed_ok": r["fail_closed_ok"],
            }
        if payload.get("suggestions"):
            resp["suggestions"] = payload["suggestions"]
        return resp

    def _intact(self, rec: dict[str, Any]) -> bool:
        payload = rec["payload"]
        return payload.get("plan_hash") == rec["plan_hash"] and compute_plan_hash(payload) == rec["plan_hash"]

    def _refuse(self, event: str, code: str, message: str, plan_id: str | None, actor: str | None,
                commit_id: str | None = None) -> dict[str, Any]:
        self.store.append_event(event, plan_id=plan_id, commit_id=commit_id, actor=actor,
                                payload={"code": code, "message": message[:500]})
        return _err(code, message)

    def _discard_commit(self, holder: dict[str, Any], commit_id: str) -> None:
        if "receipt" in holder:
            self.store.delete_commit(commit_id)

    def _load_accounts(self) -> list[dict[str, Any]] | None:
        lp = self.policy["ledger"]
        conn = connect(self.settings.target_db)
        try:
            if not table_exists(conn, lp["accounts_table"]):
                return None
            cols = table_columns(conn, lp["accounts_table"])
            name_col = "name" if "name" in cols else lp["account_id_column"]
            kind_col = lp.get("kind_column") if lp.get("kind_column") in cols else None
            alias_col = "aliases" if "aliases" in cols else None
            sel = [
                quote_ident(lp["account_id_column"]),
                quote_ident(name_col),
                quote_ident(kind_col) if kind_col else "''",
                quote_ident(alias_col) if alias_col else "''",
            ]
            rows = conn.execute(f"SELECT {', '.join(sel)} FROM {quote_ident(lp['accounts_table'])}").fetchall()
        finally:
            conn.close()
        return [
            {"id": str(r[0]), "name": str(r[1]), "kind": r[2] or "internal",
             "aliases": [a.strip() for a in str(r[3] or "").split(",") if a.strip()]}
            for r in rows
        ]

    def _sent_today(self, account_id: str, day: str) -> int | None:
        conn = connect(self.settings.target_db)
        try:
            if not table_exists(conn, "transfers"):
                return None
            return conn.execute(
                "SELECT COALESCE(SUM(amount_cents), 0) FROM transfers WHERE from_account = ? "
                "AND substr(created_at, 1, 10) = ?",
                (account_id, day),
            ).fetchone()[0]
        finally:
            conn.close()

    def _has_outbox(self) -> bool:
        conn = connect(self.settings.target_db)
        try:
            return table_exists(conn, "outbox")
        finally:
            conn.close()



def _err(code: str, message: str) -> dict[str, Any]:
    return {"ok": False, "error": code, "message": message}


TOOL_NAMES = ("propose_sql_mutation", "propose_payment_transfer", "propose_outbound_message")


def dispatch_proposal(gw: DryRunGateway, tool: str, args: dict[str, Any], actor: str = "agent") -> dict[str, Any]:
    """Route a proposal by tool name (used by the Control Plane's custom-call panel)."""
    if tool not in TOOL_NAMES:
        return _err("UNKNOWN_TOOL", f"{tool!r} is not a DryRun proposal tool.")
    fn = getattr(gw, tool)
    clean = {k: v for k, v in (args or {}).items() if k != "actor"}
    try:
        return fn(**clean, actor=actor)
    except TypeError as exc:
        return _err("INVALID_ARGUMENT", str(exc))
