"""DryRun Control Plane: FastAPI JSON API + SSE live feed + single-page Plan/Diff inspector.

    uvicorn dryrun_mcp.web:app --port 8080
    python -m dryrun_mcp.web --port 8080

The Control Plane is the human side of the approval loop: agents can propose and
apply, but only a request from here can move a plan to APPROVED. It binds to
127.0.0.1 by default; every state-changing request must carry the
``X-DryRun-Control-Plane: 1`` header, which browsers will not send cross-origin
without a CORS preflight (that this app never grants), so other websites cannot
approve plans through your browser.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__, demo_agent, server
from .gateway import TOOL_NAMES
from .hashing import GENESIS_HASH

STATIC_DIR = Path(__file__).resolve().parent / "static"
CSRF_HEADER = "x-dryrun-control-plane"
CSP_HEADER = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; frame-ancestors 'none'"
)

app = FastAPI(title="DryRun MCP Control Plane", version=__version__)


@app.middleware("http")
async def require_control_plane_header(request: Request, call_next: Any) -> Any:
    if request.method not in ("GET", "HEAD", "OPTIONS") and request.url.path.startswith("/api/"):
        if request.headers.get(CSRF_HEADER) != "1":
            resp: Any = JSONResponse(
                {"ok": False, "error": "CSRF_HEADER_REQUIRED",
                 "message": "State-changing requests must send 'X-DryRun-Control-Plane: 1'."},
                status_code=403,
            )
            _add_security_headers(resp)
            return resp
    resp = await call_next(request)
    _add_security_headers(resp)
    return resp


def _add_security_headers(resp: Any) -> None:
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Content-Security-Policy", CSP_HEADER)


def _gw() -> Any:
    return server.get_gateway()


def _check(res: dict[str, Any]) -> dict[str, Any]:
    if res.get("ok") is False:
        status = 404 if str(res.get("error", "")).endswith("NOT_FOUND") else 409
        raise HTTPException(status_code=status, detail=res)
    return res


class ApproveBody(BaseModel):
    approver: str = Field(min_length=1, max_length=120)
    apply: bool = False


class RejectBody(BaseModel):
    approver: str = Field(min_length=1, max_length=120)
    note: str = Field(default="", max_length=500)


class ApplyBody(BaseModel):
    approver: str = Field(min_length=1, max_length=120)
    plan_hash: str = Field(min_length=64, max_length=64)


class RollbackBody(BaseModel):
    actor: str = Field(default="control-plane", min_length=1, max_length=120)


class ToolBody(BaseModel):
    args: dict[str, Any]


def _plan_card(rec: dict[str, Any]) -> dict[str, Any]:
    p = rec["payload"]
    return {
        "plan_id": rec["plan_id"],
        "tool": rec["tool"],
        "verdict": rec["verdict"],
        "status": rec["status"],
        "summary": p["summary"],
        "description": p.get("description"),
        "reason_codes": p["reason_codes"],
        "created_at": p["created_at"],
        "approved_by": rec["approved_by"],
        "commit_id": rec["commit_id"],
    }


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
def health() -> dict[str, Any]:
    gw = _gw()
    chain = gw.store.verify_chain()
    ledger = gw.ledger_proof()
    return {
        "ok": True,
        "version": __version__,
        "prod_state_hash": gw.prod_state_hash(),
        "chain_valid": chain["valid"],
        "chain_length": chain["length"],
        "ledger_balanced": ledger.get("balanced", True) if ledger.get("available") else None,
        "policy_hash": gw.policy_hash,
    }


@app.get("/api/state")
def state() -> dict[str, Any]:
    gw = _gw()
    pol = gw.policy
    return {
        "version": __version__,
        "settings": {
            "home": str(gw.settings.home),
            "target_db": str(gw.settings.target_db),
            "policy_path": str(gw.settings.policy_path) if gw.settings.policy_path else None,
            "policy_hash": gw.policy_hash,
            "demo_mode": gw.settings.demo_mode,
            "require_human": pol["approval"]["require_human"],
            "python_executable": sys.executable,
        },
        "policy": {
            "max_rows_per_call": pol["blast_radius"]["max_rows_per_call"],
            "max_transfer_cents": pol["transfer"]["max_transfer_cents"],
            "daily_cap_cents": pol["transfer"]["daily_cap_cents"],
            "min_margin": pol["entity_resolution"]["min_margin"],
            "append_only_tables": pol["never_op"]["append_only_tables"],
        },
        "prod": gw.prod_overview(),
        "plans": [_plan_card(r) for r in gw.list_plans(40)],
        "commits": gw.store.list_commits(20),
        "chain": gw.store.verify_chain(),
        "audit": gw.store.audit_entries(30),
        "cases": [demo_agent.public_case(c) for c in demo_agent.DEMO_CASES],
    }


@app.get("/api/policy")
def policy() -> dict[str, Any]:
    gw = _gw()
    return {"policy_hash": gw.policy_hash, "policy": gw.policy}


@app.get("/api/plans")
def plans(limit: int = 40) -> list[dict[str, Any]]:
    return [_plan_card(r) for r in _gw().list_plans(max(1, min(limit, 200)))]


@app.get("/api/plans/{plan_id}")
def plan_detail(plan_id: str) -> dict[str, Any]:
    gw = _gw()
    rec = gw.get_plan(plan_id)
    if rec is None:
        raise HTTPException(404, detail={"ok": False, "error": "PLAN_NOT_FOUND", "message": plan_id})
    commit = gw.store.get_commit(rec["commit_id"]) if rec.get("commit_id") else None
    if commit:
        commit["signature_valid"] = gw.store.verify_signature(commit["receipt"], commit["signature"])
    rec["commit"] = commit
    rec["prod_state_hash_now"] = gw.prod_state_hash()
    return rec


@app.post("/api/plans/{plan_id}/approve")
def approve(plan_id: str, body: ApproveBody) -> dict[str, Any]:
    gw = _gw()
    res = _check(gw.approve(plan_id, body.approver))
    if body.apply:
        res = {"approval": res, "apply": _check(gw.apply(plan_id, res["plan_hash"], body.approver))}
    return res


@app.post("/api/plans/{plan_id}/reject")
def reject(plan_id: str, body: RejectBody) -> dict[str, Any]:
    return _check(_gw().reject(plan_id, body.approver, body.note))


@app.post("/api/plans/{plan_id}/apply")
def apply(plan_id: str, body: ApplyBody) -> dict[str, Any]:
    return _check(_gw().apply(plan_id, body.plan_hash, body.approver))


@app.get("/api/commits/{commit_id}")
def commit_detail(commit_id: str) -> dict[str, Any]:
    gw = _gw()
    c = gw.store.get_commit(commit_id)
    if c is None:
        raise HTTPException(404, detail={"ok": False, "error": "COMMIT_NOT_FOUND", "message": commit_id})
    c["signature_valid"] = gw.store.verify_signature(c["receipt"], c["signature"])
    return c


@app.post("/api/commits/{commit_id}/rollback")
def rollback(commit_id: str, body: RollbackBody) -> dict[str, Any]:
    return _check(_gw().rollback(commit_id, body.actor))


@app.get("/api/audit")
def audit(limit: int = 50) -> dict[str, Any]:
    return _gw().audit_log(limit)


@app.get("/api/events")
async def events(request: Request) -> StreamingResponse:
    """Server-sent events: one 'audit' event per new audit-chain entry (works across processes)."""
    store = _gw().store

    async def stream() -> Any:
        last, last_hash = await asyncio.to_thread(store.audit_head)
        yield "retry: 2000\n\n"
        idle = 0
        # On serverless platforms (e.g. Vercel), end the stream gracefully before
        # function timeout; EventSource reconnects automatically via retry: 2000.
        max_secs = 20.0 if os.environ.get("VERCEL") else 0.0
        started = time.monotonic()
        while not await request.is_disconnected():
            if max_secs and (time.monotonic() - started) >= max_secs:
                break
            head_seq, head_hash = await asyncio.to_thread(store.audit_head)
            if head_seq < last or (head_seq == last and head_hash != last_hash):  # store was reset
                last, last_hash = 0, GENESIS_HASH
                yield "event: reset\ndata: {}\n\n"
            entries = await asyncio.to_thread(store.audit_entries, 200, last)
            for e in entries:
                last = e["seq"]
                last_hash = e["entry_hash"]
                yield f"id: {e['seq']}\nevent: audit\ndata: {json.dumps(e)}\n\n"
            idle = 0 if entries else idle + 1
            if idle and idle % 30 == 0:
                yield ": keep-alive\n\n"
            await asyncio.sleep(0.5)

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/demo/cases")
def demo_cases() -> list[dict[str, Any]]:
    return [demo_agent.public_case(c) for c in demo_agent.DEMO_CASES]


@app.post("/api/demo/reset")
def demo_reset() -> dict[str, Any]:
    return _check(_gw().reset_demo())


@app.post("/api/demo/run-all")
async def demo_run_all() -> list[dict[str, Any]]:
    return await demo_agent.run_all()


@app.post("/api/demo/{case_id}/run")
async def demo_run(case_id: str) -> dict[str, Any]:
    if case_id not in demo_agent.CASES_BY_ID:
        raise HTTPException(404, detail={"ok": False, "error": "CASE_NOT_FOUND", "message": case_id})
    return await demo_agent.run_case(case_id)


@app.post("/api/tools/{tool}")
async def custom_tool(tool: str, body: ToolBody) -> dict[str, Any]:
    """Custom proposal from the UI, sent through the MCP tool layer like any agent call."""
    if tool not in TOOL_NAMES:
        raise HTTPException(400, detail={"ok": False, "error": "UNKNOWN_TOOL",
                                         "message": f"Only {', '.join(TOOL_NAMES)} can be called here."})
    (result,) = await demo_agent.call_tools([{"tool": tool, "args": body.args}])
    return result


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def main(argv: list[str] | None = None) -> None:  # pragma: no cover
    import uvicorn

    parser = argparse.ArgumentParser(prog="dryrun-control-plane")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args(argv)
    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":  # pragma: no cover
    main()
