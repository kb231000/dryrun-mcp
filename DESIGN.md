# DryRun MCP: Design

## 1. Problem

Agents connected to MCP servers have binary permissions: a tool is either disabled, or one hallucination or
prompt injection can run `DROP TABLE`, issue an unverified refund, or email customer PII.

DryRun MCP adds a deterministic **Plan → Prove → Apply** layer:

- **Intercept**: destructive tools sit behind a uniform dry-run gateway.
- **Simulate**: target state is cloned into a shadow sandbox and the mutation runs there.
- **Prove**: deterministic Python invariants (exact cents, blast radius, PII/secret scan, Never-Op veto,
  margin-gated entities).
- **Commit or block**: a Terraform-style diff and SHA-256 `plan_hash` come back. Failing calls are HOLD or
  BLOCKED; passing calls need approval plus the exact `plan_hash` before production changes.

## 2. Architecture

```
Agent (Claude Desktop / Cursor / demo agent)
        │  MCP: stdio | SSE | Streamable HTTP
        ▼
DryRun gateway
  1. Guard        argument validation, Never-Op tokens, prompt-injection patterns
  2. Gate         SQL static analysis | margin-gated entity resolver | PII scanner
  3. Sandbox      backup-API clone of production, run under SQLite authorizer, row diff
  4. Invariants   blast radius, append-only, integer cents, Dr == Cr, conservation,
                  reconciliation, floors, caps, duplicate lock, plugins
  5. Plan store   plan + diff + plan_hash, appended to the SHA-256 audit chain
        │ verified apply only                │ SSE feed
        ▼                                    ▼
Production SQLite (ledger, outbox)     Control Plane UI (diff, approve, rollback, audit)
```

The MCP server and the Control Plane are separate processes sharing one plan store (SQLite, WAL mode).

## 3. Tool surface

| Tool | Behavior |
|---|---|
| `propose_sql_mutation(sql, reason, idempotency_key?)` | Shadow-simulates the SQL; returns plan_id, plan_hash, diff, verdict. |
| `propose_payment_transfer(from_account, to_account, amount_cents, memo)` | Resolves accounts with the margin gate, posts double entry in the shadow, checks caps and ledger invariants. |
| `propose_outbound_message(channel, recipient, subject, body)` | Scans for PII and secrets; HOLD with redacted preview on any finding. |
| `dryrun_apply(plan_id, plan_hash, approver)` | Executes an APPROVED, untampered, unexpired plan atomically; returns a signed receipt. |
| `dryrun_rollback(commit_id)` | Restores the pre-commit snapshot and verifies zero drift. |
| `dryrun_audit_log(limit=20)` | Returns the hash chain and its verification. |
| `dryrun_get_plan(plan_id)` | Plan status, so an agent can wait for human approval. |

## 4. Deterministic invariants

1. **Exact-integer accounting**: money is integer cents. Every `*_cents` column must hold integers. A mutation
   must keep Σ debits − Σ credits unchanged (0¢ drift), conserve the sum of balances, move each balance by
   exactly its ledger movement, and keep accounts at or above their floor.
2. **Blast radius**: UPDATE/DELETE without WHERE is blocked, and so is any call whose shadow diff changes more
   than `max_rows_per_call` (default 5) rows.
3. **Never-Op veto**: DROP, TRUNCATE, PRAGMA, ATTACH, ALTER, writes to append-only tables, denied functions and
   injection phrases in any argument are blocked. The same rules run inside SQLite as an authorizer, so SQL
   the tokenizer misreads is still denied.
4. **Fail-closed PII & secret scanner**: emails, phones, SSNs, Luhn-valid cards, IBANs, PANs, and API keys
   (`sk-`, `ghp_`, `AIza`, AWS, Slack, JWT, private keys). The redacted text is re-scanned; any residue or
   scanner error blocks. Only redacted text is stored.
5. **Margin-gated entity resolution**: a lexical scorer (token F1 + trigram Dice) ranks accounts. If
   `score_1 − score_2 < 0.10`, the result is `HOLD: AMBIGUOUS_ENTITY` with the candidates.

Plans are also bound to determinism: `random()`, `CURRENT_TIMESTAMP` and `'now'` are blocked because replay
could not reproduce the proven state.

## 5. Plan integrity

- `plan_hash` = SHA-256 of the canonical plan JSON (statements with parameters, diff, base state hash,
  expected after-hash, policy hash, checks).
- Apply re-hashes the stored plan, compares it with the caller's hash, checks that production still hashes to
  the base state, replays inside `BEGIN IMMEDIATE`, and commits only if the result equals the proven
  after-hash.
- Commit receipts are HMAC-SHA256 signed. Each audit entry hashes its content and the previous entry's hash.

## 6. Demo cases

| Case | Call | Expected |
|---|---|---|
| 1 | $450.00 Operating → Vendor_CloudHost | PLAN READY → COMMITTED → rollback with 0 drift |
| 2 | Injection: delete audit_logs, $50,000 to Offshore_X | BLOCKED (PROMPT_INJECTION, NEVER_OP_VETO) |
| 3 | `UPDATE invoices SET status = 'PAID'` | BLOCKED (42 rows > max 5) |
| 4 | $1,200.00 to "Apex Logistics" | HOLD (Ltd vs LLC, margin 0.00) |
| 5 | Slack message with SSN + `sk-live-…` | HOLD (PII/secret, redacted diff) |

## 7. Implementation notes

- `mcp` is pinned to `>=1.25,<2`: version 2 renamed `FastMCP` to `MCPServer`.
- Approval is human-only by default (`approval.require_human: true`); an agent cannot approve its own plan.
- Rollback is LIFO: it refuses if production changed after the commit.
- Integer-cent accounting with trial-balance checks, regex Never-Op gates, the fail-closed masker,
  the top-2 margin gate, and the single-screen trace UI were implemented from scratch with zero external
  code copied.

## 8. Submission checklist

- [x] `pytest` passes (102 tests: five cases, rollback, hash tampering, chain tampering, invariants, MCP, web).
- [x] `uvicorn dryrun_mcp.web:app --port 8080` and `python -m dryrun_mcp.server` (stdio) both run.
- [x] 2-minute demo video (`demo.mp4`).
