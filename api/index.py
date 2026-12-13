"""Vercel serverless entrypoint for the DryRun MCP Control Plane."""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

# Vercel's filesystem is read-only outside /tmp.
os.environ.setdefault("DRYRUN_HOME", "/tmp/dryrun-mcp")
os.environ.setdefault("DRYRUN_DEMO", "1")
os.environ.setdefault("DRYRUN_POLICIES", str(ROOT / "policies.yaml"))
os.environ.setdefault("DRYRUN_RECEIPT_KEY", "dryrun-vercel-demo-receipt-key-v1")

from dryrun_mcp.web import app  # noqa: E402, F401
