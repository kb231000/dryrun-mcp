"""DryRun MCP: Terraform Plan for AI agents.

An MCP proxy firewall that simulates destructive tool calls in a shadow SQLite
sandbox, proves deterministic invariants, and only touches production when a
human-approved plan is applied with its exact SHA-256 plan_hash.
"""

__version__ = "0.1.0"
