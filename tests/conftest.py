from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from dryrun_mcp import server
from dryrun_mcp.gateway import DryRunGateway, Settings


class Clock:
    """Controllable UTC clock so TTL / daily-cap tests are deterministic."""

    def __init__(self) -> None:
        self.now = datetime(2026, 3, 2, 15, 30, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        self.now += timedelta(milliseconds=1)
        return self.now

    def advance(self, **kw: float) -> None:
        self.now += timedelta(**kw)


@pytest.fixture()
def clock() -> Clock:
    return Clock()


@pytest.fixture()
def make_gateway(tmp_path: Path, clock: Clock):
    def _make(policy_text: str | None = None, home: Path | None = None) -> DryRunGateway:
        env: dict[str, str] = {"DRYRUN_RECEIPT_KEY": "test-receipt-key"}
        if policy_text is not None:
            pfile = tmp_path / "policy-override.yaml"
            pfile.write_text(policy_text, encoding="utf-8")
            env["DRYRUN_POLICIES"] = str(pfile)
        return DryRunGateway(Settings.from_env(env=env, home=home or (tmp_path / "home")), clock=clock)

    return _make


@pytest.fixture()
def gw(make_gateway) -> DryRunGateway:
    return make_gateway()


@pytest.fixture()
def mcp_gateway(gw: DryRunGateway):
    """Install the test gateway behind the MCP server and web app."""
    server.set_gateway(gw)
    yield gw
    server.set_gateway(None)
