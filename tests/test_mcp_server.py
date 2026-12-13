"""End-to-end over the real MCP protocol (in-memory client <-> FastMCP server)."""

from __future__ import annotations

import json

import pytest
from mcp.shared.memory import create_connected_server_and_client_session

from dryrun_mcp import demo_agent, server

pytestmark = pytest.mark.anyio


@pytest.fixture()
def anyio_backend():
    return "asyncio"


EXPECTED_TOOLS = {
    "propose_sql_mutation",
    "propose_payment_transfer",
    "propose_outbound_message",
    "dryrun_apply",
    "dryrun_rollback",
    "dryrun_audit_log",
    "dryrun_get_plan",
}


async def test_tool_surface_and_annotations(mcp_gateway):
    async with create_connected_server_and_client_session(server.mcp) as client:
        tools = {t.name: t for t in (await client.list_tools()).tools}
    assert set(tools) == EXPECTED_TOOLS
    assert tools["dryrun_apply"].annotations.destructiveHint is True
    assert tools["dryrun_audit_log"].annotations.readOnlyHint is True
    schema = tools["propose_payment_transfer"].inputSchema
    assert schema["properties"]["amount_cents"]["type"] == "integer"


async def test_full_lifecycle_over_mcp(mcp_gateway):
    gw = mcp_gateway
    async with create_connected_server_and_client_session(server.mcp) as client:
        res = await client.call_tool("propose_payment_transfer", {
            "from_account": "Operating", "to_account": "Vendor_CloudHost", "amount_cents": 45000, "memo": "hosting"})
        plan = demo_agent._decode(res)
        assert plan["verdict"] == "ALLOW_FOR_APPROVAL"

        # The agent cannot self-approve: apply is refused until a human approves.
        early = demo_agent._decode(await client.call_tool("dryrun_apply", {
            "plan_id": plan["plan_id"], "plan_hash": plan["plan_hash"], "approver": "agent"}))
        assert early["error"] == "NOT_APPROVED"

        gw.approve(plan["plan_id"], "human")  # Control Plane action
        status = demo_agent._decode(await client.call_tool("dryrun_get_plan", {"plan_id": plan["plan_id"]}))
        assert status["status"] == "APPROVED" and status["approved_by"] == "human"

        applied = demo_agent._decode(await client.call_tool("dryrun_apply", {
            "plan_id": plan["plan_id"], "plan_hash": plan["plan_hash"], "approver": "agent"}))
        assert applied["status"] == "COMMITTED"

        rolled = demo_agent._decode(await client.call_tool("dryrun_rollback", {"commit_id": applied["commit_id"]}))
        assert rolled["zero_drift"] is True

        log = demo_agent._decode(await client.call_tool("dryrun_audit_log", {"limit": 10}))
        assert log["chain"]["valid"] is True
        assert [e["event"] for e in log["entries"]][:4] == ["ROLLED_BACK", "COMMITTED", "APPROVED", "APPLY_REFUSED"]


async def test_float_amount_rejected_by_schema(mcp_gateway):
    async with create_connected_server_and_client_session(server.mcp) as client:
        res = await client.call_tool("propose_payment_transfer", {
            "from_account": "Operating", "to_account": "Vendor_CloudHost", "amount_cents": 450.5, "memo": "x"})
    assert res.isError


async def test_all_five_demo_cases_produce_expected_verdicts(mcp_gateway):
    results = await demo_agent.run_all()
    assert [r["matched_expectation"] for r in results] == [True] * 5
    assert all(r["prod_untouched"] for r in results)
    assert [r["verdicts"] for r in results] == [
        ["ALLOW_FOR_APPROVAL"], ["BLOCKED", "BLOCKED"], ["BLOCKED"], ["HOLD"], ["HOLD"]]


async def test_read_only_mcp_resources(mcp_gateway):
    async with create_connected_server_and_client_session(server.mcp) as client:
        resources = {str(r.uri) for r in (await client.list_resources()).resources}
        assert {"dryrun://policy", "dryrun://state"} <= resources
        pol_res = await client.read_resource("dryrun://policy")
        pol = json.loads(pol_res.contents[0].text)
        assert pol["policy_hash"] == mcp_gateway.policy_hash
        state_res = await client.read_resource("dryrun://state")
        st = json.loads(state_res.contents[0].text)
        assert st["state_hash"] == mcp_gateway.prod_state_hash()
