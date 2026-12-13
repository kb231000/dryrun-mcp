"""DryRun MCP server (FastMCP). Runs over stdio (Claude Desktop / Cursor) or HTTP.

    python -m dryrun_mcp.server                               # stdio
    python -m dryrun_mcp.server --transport streamable-http   # http://127.0.0.1:8765/mcp
    python -m dryrun_mcp.server --transport sse               # http://127.0.0.1:8765/sse

stdout carries the MCP protocol in stdio mode, so all logging goes to stderr.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import threading
from typing import Annotated, Any, Literal

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import Field, StrictInt

from .gateway import DryRunGateway, Settings

log = logging.getLogger("dryrun_mcp")

INSTRUCTIONS = """\
DryRun MCP is a plan/apply firewall for destructive actions ("terraform plan for agents").
Never assume a propose_* call changed anything: proposals only simulate in a shadow copy.
Workflow: 1) call a propose_* tool; 2) read verdict, diff and checks; 3) if verdict is
ALLOW_FOR_APPROVAL, tell the user the plan_id and ask them to approve it in the DryRun
Control Plane; 4) call dryrun_apply with the exact plan_id and plan_hash. HOLD means fix the
issue (pick a candidate, use the redacted text) and propose again. BLOCKED is final: do not retry
or rephrase a blocked action. All money is integer cents (e.g. $450.00 -> 45000)."""

mcp = FastMCP("dryrun-mcp", instructions=INSTRUCTIONS)

_gateway: DryRunGateway | None = None
_lock = threading.Lock()


def get_gateway() -> DryRunGateway:
    global _gateway
    with _lock:
        if _gateway is None:
            _gateway = DryRunGateway(Settings.from_env())
        return _gateway


def set_gateway(gateway: DryRunGateway | None) -> None:
    """Swap the process-wide gateway (tests, embedding)."""
    global _gateway
    with _lock:
        _gateway = gateway


_PROPOSE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False)


@mcp.tool(title="Propose SQL mutation (dry run)", annotations=_PROPOSE)
def propose_sql_mutation(
    sql: Annotated[str, Field(description="INSERT / UPDATE / DELETE statement(s) to run against the target SQLite DB.")],
    reason: Annotated[str, Field(description="Why the agent wants this change (scanned for injection; logged).")],
    idempotency_key: Annotated[
        str | None, Field(description="Optional key; re-sending the same key returns the same plan.")
    ] = None,
) -> dict[str, Any]:
    """Simulate a SQL write in an isolated shadow copy of the database. Checks Never-Op rules
    (DROP/TRUNCATE/PRAGMA/append-only tables), blast radius (max rows per call, WHERE required),
    determinism and exact-cent ledger invariants, then returns plan_id, plan_hash, a row diff and a
    verdict: ALLOW_FOR_APPROVAL | HOLD | BLOCKED. Production is not modified."""
    return get_gateway().propose_sql_mutation(sql, reason, idempotency_key)


@mcp.tool(title="Propose payment transfer (dry run)", annotations=_PROPOSE)
def propose_payment_transfer(
    from_account: Annotated[str, Field(description="Source account id or name, e.g. 'Operating' or 'OPS'.")],
    to_account: Annotated[str, Field(description="Destination account id or name, e.g. 'Vendor_CloudHost'.")],
    amount_cents: Annotated[StrictInt, Field(description="Amount in integer cents. $450.00 = 45000. Floats rejected.")],
    memo: Annotated[str, Field(description="Payment memo stored on the transfer and ledger entries.")],
    idempotency_key: Annotated[str | None, Field(description="Optional idempotency key.")] = None,
) -> dict[str, Any]:
    """Plan a double-entry transfer between ledger accounts. Account names are resolved with a
    margin-gated lexical matcher (HOLD if the top two candidates are too close), then per-transfer
    and daily caps, Dr == Cr, balance conservation and floor limits are verified in the shadow.
    Returns a plan with a before/after diff. Production is not modified."""
    return get_gateway().propose_payment_transfer(from_account, to_account, amount_cents, memo, idempotency_key)


@mcp.tool(title="Propose outbound message (dry run)", annotations=_PROPOSE)
def propose_outbound_message(
    channel: Annotated[Literal["email", "slack"], Field(description="Delivery channel.")],
    recipient: Annotated[str, Field(description="Email address, or Slack #channel / @user.")],
    subject: Annotated[str, Field(description="Subject line (email) or title (Slack).")],
    body: Annotated[str, Field(description="Message body.")],
    idempotency_key: Annotated[str | None, Field(description="Optional idempotency key.")] = None,
) -> dict[str, Any]:
    """Plan an email/Slack message into the outbox. The subject and body are scanned for PII
    (emails, phones, SSNs, cards, IBANs, PANs) and secrets (API keys, tokens, private keys).
    Any finding returns HOLD with a redacted preview; raw secrets are never stored."""
    return get_gateway().propose_outbound_message(channel, recipient, subject, body, idempotency_key)


@mcp.tool(
    title="Apply an approved plan",
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=False),
)
def dryrun_apply(
    plan_id: Annotated[str, Field(description="plan_id returned by a propose_* tool.")],
    plan_hash: Annotated[str, Field(description="The exact plan_hash returned with that plan.")],
    approver: Annotated[str, Field(description="Who is applying (recorded in the signed receipt).")],
) -> dict[str, Any]:
    """Execute a proven plan against production, atomically. Refuses unless the plan is APPROVED,
    plan_hash matches, the stored plan is untampered, policies are unchanged and production is
    still in the exact state the plan was simulated against. Returns an HMAC-signed receipt."""
    return get_gateway().apply(plan_id, plan_hash, approver)


@mcp.tool(
    title="Roll back a commit",
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=False),
)
def dryrun_rollback(
    commit_id: Annotated[str, Field(description="commit_id returned by dryrun_apply.")],
) -> dict[str, Any]:
    """Restore production to its pre-commit snapshot and verify zero drift (state hash equals the
    pre-commit hash). Refuses if production changed after the commit (roll back newer commits first)."""
    return get_gateway().rollback(commit_id, actor="agent")


@mcp.tool(
    title="Read the audit log",
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
)
def dryrun_audit_log(
    limit: Annotated[int, Field(ge=1, le=500, description="Number of most recent entries.")] = 20,
) -> dict[str, Any]:
    """Return the tamper-evident SHA-256 hash chain of every proposal, block, approval, commit and
    rollback, plus a full-chain verification result."""
    return get_gateway().audit_log(limit)


@mcp.tool(
    title="Get plan status",
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
)
def dryrun_get_plan(plan_id: Annotated[str, Field(description="plan_id to look up.")]) -> dict[str, Any]:
    """Return a plan's current status (e.g. whether a human has APPROVED it yet), verdict, checks and diff."""
    gw = get_gateway()
    rec = gw.get_plan(plan_id)
    if rec is None:
        return {"ok": False, "error": "PLAN_NOT_FOUND", "message": f"No plan {plan_id!r}."}
    out = gw.plan_response(rec["payload"], rec["status"])
    out.update({"ok": True, "approved_by": rec["approved_by"], "commit_id": rec["commit_id"], "intact": rec["intact"]})
    return out


@mcp.resource("dryrun://policy", mime_type="application/json")
def policy_resource() -> str:
    """Active DryRun MCP policy thresholds and SHA-256 policy hash."""
    gw = get_gateway()
    return json.dumps({"policy_hash": gw.policy_hash, "policy": gw.policy}, indent=2)


@mcp.resource("dryrun://state", mime_type="application/json")
def state_resource() -> str:
    """Read-only overview of the target production database state and ledger proof."""
    return json.dumps(get_gateway().prod_overview(), indent=2)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="dryrun-mcp", description="DryRun MCP proxy firewall")
    parser.add_argument("--transport", choices=["stdio", "sse", "streamable-http"], default="stdio")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(asctime)s dryrun %(levelname)s %(message)s")
    gw = get_gateway()
    log.info("home=%s target=%s policy=%s demo=%s", gw.settings.home, gw.settings.target_db,
             gw.settings.policy_path or "<built-in>", gw.settings.demo_mode)
    mcp.settings.host = args.host
    mcp.settings.port = args.port
    mcp.run(transport=args.transport)


if __name__ == "__main__":
    main()
