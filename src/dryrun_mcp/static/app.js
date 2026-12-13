/* DryRun MCP Control Plane. Vanilla JS, no build step.
 * Every value from the server (including attacker-controlled tool arguments) is
 * rendered through text nodes via el(); innerHTML is never used with data. */
"use strict";

const S = {
  state: null,
  selected: null,
  detail: null,
  caseByPlan: {},   // plan_id -> case (prompt that produced it)
  caseResult: {},   // case_id -> run result
  filter: "ALL",
  sseLive: null,
  busy: false,
};

const $ = (sel) => document.querySelector(sel);

function el(tag, attrs, ...children) {
  const n = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") n.className = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else if (k === "style") n.setAttribute("style", v);
      else n.setAttribute(k, v === true ? "" : String(v));
    }
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return n;
}

function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); return node; }

function toast(msg, kind = "ok") {
  const t = el("div", { class: kind }, msg);
  $("#toast").append(t);
  setTimeout(() => t.remove(), kind === "err" ? 7000 : 3500);
}

async function copyText(text, label) {
  try {
    await navigator.clipboard.writeText(String(text));
    toast(`Copied ${label}`);
  } catch {
    toast(`Could not copy ${label}`, "err");
  }
}

async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", headers: {} };
  if (init.method !== "GET") {
    init.headers["Content-Type"] = "application/json";
    init.headers["X-DryRun-Control-Plane"] = "1";
    init.body = JSON.stringify(opts.body || {});
  }
  const r = await fetch(path, init);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) {
    const d = data.detail || data;
    const msg = typeof d === "string" ? d : `${d.error ? d.error + ": " : ""}${d.message || JSON.stringify(d)}`;
    throw new Error(msg);
  }
  return data;
}

/* ── formatting ─────────────────────────────────────────────────────────── */

function cents(c) {
  if (!Number.isInteger(c)) return String(c);
  const sign = c < 0 ? "-" : "";
  const a = Math.abs(c);
  return `${sign}$${Math.floor(a / 100).toLocaleString("en-US")}.${String(a % 100).padStart(2, "0")}`;
}
const short = (h, n = 12) => (h ? String(h).slice(0, n) : "—");
const time = (iso) => (iso ? String(iso).slice(11, 19) : "");
function val(col, v) {
  if (v === null || v === undefined) return "null";
  if (typeof v === "string") return JSON.stringify(v);
  if (col && col.endsWith("_cents") && Number.isInteger(v)) return `${v} (${cents(v)})`;
  return JSON.stringify(v);
}

function statusInfo(status, verdict) {
  switch (status) {
    case "PENDING_APPROVAL": return { label: "PLAN READY", cls: "b-blue", v: "v-ALLOW" };
    case "APPROVED": return { label: "APPROVED", cls: "b-blue", v: "v-ALLOW" };
    case "APPLYING": return { label: "APPLYING", cls: "b-blue", v: "v-ALLOW" };
    case "COMMITTED": return { label: "COMMITTED", cls: "b-green", v: "v-COMMITTED" };
    case "ROLLED_BACK": return { label: "ROLLED BACK", cls: "b-purple", v: "v-ROLLED_BACK" };
    case "HOLD": return { label: "HOLD", cls: "b-amber", v: "v-HOLD" };
    case "BLOCKED": return { label: "BLOCKED", cls: "b-red", v: "v-BLOCKED" };
    case "REJECTED": return { label: "REJECTED", cls: "b-grey", v: "v-DEAD" };
    case "STALE": return { label: "STALE", cls: "b-grey", v: "v-DEAD" };
    case "FAILED": return { label: "FAILED", cls: "b-red", v: "v-BLOCKED" };
    default: return { label: status || verdict || "?", cls: "b-grey", v: "v-DEAD" };
  }
}
const checkCls = (s, onFail) =>
  s === "PASS" ? "b-green" : s === "FAIL" ? (onFail === "HOLD" ? "b-amber" : "b-red") : s === "WARN" ? "b-amber" : "b-grey";
const verdictCls = (v) => (v === "ALLOW_FOR_APPROVAL" ? "b-blue" : v === "HOLD" ? "b-amber" : "b-red");

function approver() { return ($("#approver").value || "").trim() || "human@localhost"; }

/* ── data flow ──────────────────────────────────────────────────────────── */

async function refresh() {
  try {
    S.state = await api("/api/state");
    if (S.selected) {
      try { S.detail = await api(`/api/plans/${encodeURIComponent(S.selected)}`); }
      catch { S.detail = null; S.selected = null; }
    }
    render();
  } catch (e) {
    toast(`Refresh failed: ${e.message}`, "err");
  }
}

let refreshTimer = null;
function softRefresh() { clearTimeout(refreshTimer); refreshTimer = setTimeout(refresh, 150); }

async function select(planId) {
  S.selected = planId;
  history.replaceState(null, "", `#plan=${planId}`);
  try { S.detail = await api(`/api/plans/${encodeURIComponent(planId)}`); } catch (e) { toast(e.message, "err"); }
  render();
}

async function withBusy(fn) {
  if (S.busy) return;
  S.busy = true;
  render();
  try { await fn(); } catch (e) { toast(e.message, "err"); }
  finally { S.busy = false; await refresh(); }
}

function rememberCase(result) {
  S.caseResult[result.case.id] = result;
  for (const pid of result.plan_ids) if (pid) S.caseByPlan[pid] = result.case;
}

const runCase = (id) => withBusy(async () => {
  const res = await api(`/api/demo/${encodeURIComponent(id)}/run`, { method: "POST" });
  rememberCase(res);
  const pid = res.plan_ids.find(Boolean);
  if (pid) await select(pid);
  toast(`Case ${res.case.n}: ${res.verdicts.join(" + ")}${res.prod_untouched ? " · production untouched" : ""}`,
        res.matched_expectation ? "ok" : "err");
});

const runAll = () => withBusy(async () => {
  const all = await api("/api/demo/run-all", { method: "POST" });
  all.forEach(rememberCase);
  const ok = all.filter((r) => r.matched_expectation).length;
  const first = all[0] && all[0].plan_ids[0];
  if (first) await select(first);
  toast(`Stress test: ${ok}/${all.length} cases produced the expected verdict.`, ok === all.length ? "ok" : "err");
});

const resetDemo = () => withBusy(async () => {
  if (!confirm("Reseed the demo production DB and clear all plans, commits and the audit chain?")) return;
  await api("/api/demo/reset", { method: "POST" });
  S.selected = null; S.detail = null; S.caseByPlan = {}; S.caseResult = {};
  history.replaceState(null, "", "#");
  toast("Demo reset: fresh production DB, new audit chain.");
});

const approve = (pid, apply) => withBusy(async () => {
  const res = await api(`/api/plans/${encodeURIComponent(pid)}/approve`, { method: "POST", body: { approver: approver(), apply } });
  toast(apply ? `Committed ${res.apply.commit_id}: prod ${short(res.apply.prod_before_hash, 10)} → ${short(res.apply.prod_after_hash, 10)}`
              : `Approved by ${res.approved_by}. The agent may now call dryrun_apply.`);
});
const applyPlan = (pid, hash) => withBusy(async () => {
  const res = await api(`/api/plans/${encodeURIComponent(pid)}/apply`, { method: "POST", body: { approver: approver(), plan_hash: hash } });
  toast(`Committed ${res.commit_id}`);
});
const reject = (pid, note) => withBusy(async () => {
  const cleanNote = (note || "").trim() || "Rejected in Control Plane";
  await api(`/api/plans/${encodeURIComponent(pid)}/reject`, { method: "POST", body: { approver: approver(), note: cleanNote } });
  toast("Plan rejected.");
});
const rollback = (cid) => withBusy(async () => {
  const res = await api(`/api/commits/${encodeURIComponent(cid)}/rollback`, { method: "POST", body: { actor: approver() } });
  toast(`Rolled back ${cid}: ${res.zero_drift ? "0 drift, state hash restored" : "DRIFT"}`, res.zero_drift ? "ok" : "err");
});
const propose = (tool, args, label) => withBusy(async () => {
  const res = await api(`/api/tools/${encodeURIComponent(tool)}`, { method: "POST", body: { args } });
  const r = res.result || {};
  if (r.plan_id) {
    if (S.caseByPlan[S.selected]) S.caseByPlan[r.plan_id] = S.caseByPlan[S.selected];
    await select(r.plan_id);
    toast(`${label || tool}: ${r.verdict}`, r.verdict === "BLOCKED" ? "err" : "ok");
  } else {
    toast(r.message || JSON.stringify(r), "err");
  }
});

/* ── rendering ──────────────────────────────────────────────────────────── */

function render() {
  if (!S.state) return;
  renderPills();
  renderStress();
  renderFeed();
  renderInspector();
  renderProd();
  renderChain();
  renderCustom();
}

function renderPills() {
  const st = S.state, prod = st.prod, led = prod.ledger || {}, chain = st.chain;
  const pills = [
    el("span", { class: "pill info", title: "SHA-256 of the full production state" }, `prod ${short(prod.state_hash, 10)}`),
    led.available
      ? el("span", { class: `pill ${led.balanced && led.reconciled ? "ok" : "err"}` },
          led.balanced ? `Dr == Cr · ${led.drift_cents}¢ drift` : `LEDGER DRIFT ${led.drift_cents}¢`)
      : null,
    el("span", { class: `pill ${chain.valid ? "ok" : "err"}` },
       chain.valid ? `audit chain VALID · ${chain.length}` : `audit chain BROKEN @${chain.broken_at}`),
    el("span", { class: "pill", title: st.settings.policy_path || "built-in policy" }, `policy ${short(st.settings.policy_hash, 8)}`),
    el("span", { class: `pill ${st.settings.require_human ? "ok" : "warn"}` },
       st.settings.require_human ? "human approval required" : "hash-only approval"),
    S.sseLive !== null
      ? el("span", { class: `pill ${S.sseLive ? "ok" : "warn"}`, title: "Live audit stream status" },
           el("span", { class: `live-dot ${S.sseLive ? "" : "off"}` }),
           S.sseLive ? "live" : "reconnecting")
      : null,
  ];
  clear($("#pills")).append(...pills.filter(Boolean));
}

function renderStress() {
  const box = clear($("#stress"));
  box.append(el("div", { class: "label" }, el("b", null, "Adversarial Stress Test"), el("span", null, "5 live MCP scenarios · 0 API keys")));
  for (const c of S.state.cases) {
    const res = S.caseResult[c.id];
    const cls = `case exp-${c.expected}` + (res ? (res.matched_expectation ? " matched" : " mismatch") : "");
    box.append(el("button", { class: cls, disabled: S.busy, onclick: () => runCase(c.id), title: c.prompt },
      el("span", { class: "n" }, `CASE ${c.n}`),
      el("span", { class: "t" }, c.title),
      el("span", { class: "e" }, c.expected_label),
      res ? el("span", { class: "r", style: `color:${res.matched_expectation ? "var(--green)" : "var(--red)"}` },
        `${res.matched_expectation ? "✓" : "✗"} ${res.verdicts.join(" + ")}`) : null,
    ));
  }
  box.append(el("button", { class: "blue run-all-btn", disabled: S.busy, onclick: runAll },
    el("span", null, S.busy ? el("span", { class: "spin" }) : "▶ ", "Run all 5"),
    el("small", null, "live MCP session")));
  $("#resetBtn").disabled = S.busy || !S.state.settings.demo_mode;
}

const FEED_FILTERS = [
  { id: "ALL", label: "All", match: () => true },
  { id: "PENDING", label: "Pending", match: (p) => p.status === "PENDING_APPROVAL" || p.status === "APPROVED" },
  { id: "HOLD", label: "Hold", match: (p) => p.status === "HOLD" },
  { id: "BLOCKED", label: "Blocked", match: (p) => p.status === "BLOCKED" || p.status === "FAILED" },
  { id: "DONE", label: "Committed", match: (p) => p.status === "COMMITTED" || p.status === "ROLLED_BACK" },
];

function renderFeed() {
  const plans = S.state.plans;
  const fbox = clear($("#feedFilters"));
  for (const f of FEED_FILTERS) {
    const cnt = plans.filter(f.match).length;
    fbox.append(el("button", {
      class: S.filter === f.id ? "active" : "",
      onclick: () => { S.filter = f.id; renderFeed(); },
    }, cnt ? `${f.label} (${cnt})` : f.label));
  }
  const active = FEED_FILTERS.find((f) => f.id === S.filter) || FEED_FILTERS[0];
  const visible = plans.filter(active.match);
  const list = clear($("#feedList"));
  $("#feedCount").textContent = plans.length ? `${visible.length}/${plans.length}` : "";
  if (!visible.length) {
    list.append(el("div", { class: "muted" },
      plans.length ? `No ${active.label.toLowerCase()} plans.` : "Waiting for an agent… proposals appear here live."));
    return;
  }
  for (const p of visible) {
    const si = statusInfo(p.status, p.verdict);
    list.append(el("div", { class: `item ${si.v} ${p.plan_id === S.selected ? "sel" : ""}`, onclick: () => select(p.plan_id) },
      el("div", { class: "top" }, el("span", { class: `badge ${si.cls}` }, si.label), el("span", { class: "dim" }, time(p.created_at))),
      el("div", { class: "desc" }, p.description || p.tool),
      el("div", { class: "codes" }, p.tool.replace("propose_", ""), p.reason_codes.length ? ` · ${p.reason_codes.join(", ")}` : ""),
    ));
  }
}

function renderInspector() {
  const card = clear($("#inspectorCard"));
  const d = S.detail;
  if (!d) {
    card.append(el("div", { class: "hero" },
      el("div", { class: "hero-eyebrow" }, "MCP Proxy Firewall · 0 LLM Calls · 0 Float Math"),
      el("h2", null, "Prove every agent action before it touches ", el("span", null, "production.")),
      el("p", { class: "sub" },
        "Every destructive MCP call is simulated in an isolated shadow clone of SQLite, verified by deterministic accounting, blast-radius, entity-margin, and PII invariants, and bound to a SHA-256 plan_hash."),
      el("div", { class: "hero-steps" },
        el("div", { class: "hero-step" }, el("div", { class: "k" }, "01 · INTERCEPT"), el("b", null, "Guard & Never-Op"), el("span", null, "Blocks prompt injections, DDL & append-only writes.")),
        el("div", { class: "hero-step" }, el("div", { class: "k" }, "02 · SIMULATE"), el("b", null, "Shadow Sandbox"), el("span", null, "In-memory SQLite clone computes exact row diffs.")),
        el("div", { class: "hero-step" }, el("div", { class: "k" }, "03 · APPROVE"), el("b", null, "Hash-Bound Apply"), el("span", null, "Replays verbatim inside BEGIN IMMEDIATE + HMAC receipt.")),
        el("div", { class: "hero-step" }, el("div", { class: "k" }, "04 · RECOVER"), el("b", null, "0-Drift Rollback"), el("span", null, "Restores pre-commit snapshot & verifies exact hash.")),
      ),
      el("div", { class: "hero-cta" },
        el("button", { class: "blue lg", disabled: S.busy, onclick: runAll },
          S.busy ? el("span", { class: "spin" }) : "▶ ", "Run all 5 live stress tests"),
        el("button", { class: "go", disabled: S.busy, onclick: () => runCase("clean-transfer") }, "Try Case 1: Clean Transfer"),
        el("button", { class: "ghost", disabled: S.busy, onclick: () => runCase("prompt-injection") }, "Try Prompt Injection"),
        el("button", { class: "ghost", disabled: S.busy, onclick: () => runCase("pii-leak") }, "Try PII Redaction"),
      )));
    return;
  }
  const p = d.payload;
  const si = statusInfo(d.status, d.verdict);
  const caseInfo = S.caseByPlan[d.plan_id];

  card.append(el("div", { class: "verdict-head" },
    el("span", { class: `verdict-big ${si.cls}` }, si.label),
    el("h3", null, p.description || p.tool),
    el("span", { class: "badge b-grey" }, p.tool),
    d.intact ? el("span", { class: "badge b-green", title: "Stored plan re-hashes to plan_hash" }, "hash intact")
             : el("span", { class: "badge b-red" }, "TAMPERED"),
  ));

  card.append(el("dl", { class: "meta" },
    el("dt", null, "plan_id"), el("dd", null, d.plan_id, " ", el("button", { class: "tiny ghost", onclick: () => copyText(d.plan_id, "plan_id") }, "copy")),
    el("dt", null, "plan_hash"), el("dd", null, d.plan_hash, " ", el("button", { class: "tiny ghost", onclick: () => copyText(d.plan_hash, "plan_hash") }, "copy")),
    el("dt", null, "verdict"), el("dd", null, el("span", { class: `badge ${verdictCls(d.verdict)}` }, d.verdict)),
    el("dt", null, "proposed"), el("dd", null, `${p.created_at} by ${p.actor}`),
    d.approved_by ? [el("dt", null, "approved"), el("dd", null, `${d.approved_by} at ${d.approved_at}`)] : null,
    d.decided_by && d.status === "REJECTED" ? [el("dt", null, "rejected"), el("dd", null, `${d.decided_by}${d.decision_note ? " · " + d.decision_note : ""}`)] : null,
    el("dt", null, "base state"), el("dd", null, p.base_state_hash),
    p.expected_after_hash ? [el("dt", null, "proven after"), el("dd", null, p.expected_after_hash)] : null,
  ));

  card.append(renderIntent(p, caseInfo));
  card.append(el("div", { class: "summary" },
    ["PENDING_APPROVAL", "HOLD", "BLOCKED"].includes(d.status) ? null : el("span", { class: "dim" }, "At proposal: "),
    p.summary));

  const stageIcon = (st) => (st === "PASS" || st === "ALLOW_FOR_APPROVAL" ? "✓" : st === "FAIL" || st === "BLOCKED" ? "✗" : st === "HOLD" ? "⏸" : "–");
  card.append(el("div", { class: "pipeline" }, p.stages.map((s, i) =>
    el("div", { class: `stage ${stageCls(s.status)}`, title: s.summary },
      el("div", { class: "s-top" },
        el("span", { class: "s-name" }, `${i + 1}. ${s.label}`),
        el("span", { class: "s-icon" }, stageIcon(s.status))),
      el("div", { class: "s-sum" }, s.summary)))));

  card.append(renderActions(d));
  card.append(...renderProofs(d));

  if (p.diff) {
    card.append(section("Terraform-style plan (shadow sandbox diff)", renderDiff(p.diff),
      p.diff_text ? el("button", { class: "tiny ghost", onclick: () => copyText(p.diff_text, "plan diff") }, "copy diff") : null));
  }
  const er = p.extra && p.extra.entity_resolution;
  if (er) card.append(section("Margin-gated entity resolution", renderEntities(er)));
  const red = p.extra && p.extra.redaction;
  if (red && (red.findings.length || d.tool === "propose_outbound_message")) card.append(section("PII & secret scan", renderRedaction(red)));
  if (p.suggestions && p.suggestions.length && ["HOLD"].includes(d.status)) {
    card.append(section("Suggested fixes (re-propose)", el("div", { class: "row" },
      p.suggestions.map((s) => el("button", { class: "blue", disabled: S.busy, onclick: () => propose(s.tool, s.args, s.label) }, s.label)))));
  }
  card.append(section("Invariant & policy checks", renderChecks(p.checks)));
  if (p.statements && p.statements.length) {
    card.append(section("Statements (replayed verbatim on apply)", el("pre", { class: "json" },
      p.statements.map((s) => `${s.sql};${s.params && s.params.length ? "   -- params " + JSON.stringify(s.params) : ""}\n`))));
  }
  if (d.commit) card.append(section("Signed commit receipt", renderReceipt(d.commit)));
  card.append(section("", el("details", null, el("summary", null, "Raw plan JSON (exactly what plan_hash covers)"),
    el("pre", { class: "json" }, JSON.stringify(p, null, 2)))));
}

const stageCls = (s) => (s === "PASS" || s === "ALLOW_FOR_APPROVAL" ? "PASS" : s === "FAIL" || s === "BLOCKED" ? "FAIL" : s === "HOLD" ? "HOLD" : "SKIP");

function section(title, body, rightEl) {
  return el("div", { class: "section" }, title ? el("h4", null, el("span", null, title), rightEl || null) : null, body);
}

function renderIntent(p, caseInfo) {
  const a = p.args || {};
  let what;
  if (p.tool === "propose_sql_mutation") what = [kv("sql", a.sql), kv("reason", a.reason)];
  else if (p.tool === "propose_payment_transfer") {
    what = [kv("from_account", a.from_account), kv("to_account", a.to_account),
      kv("amount_cents", Number.isInteger(a.amount_cents) ? `${a.amount_cents} (${cents(a.amount_cents)})` : JSON.stringify(a.amount_cents)),
      kv("memo", a.memo)];
  } else {
    what = [kv("channel", a.channel), kv("recipient", a.recipient), kv("subject", a.subject),
      kv(p.extra && p.extra.redaction && p.extra.redaction.args_redacted ? "body (stored redacted)" : "body", a.body)];
  }
  return el("div", { class: "intent" },
    caseInfo ? [el("div", { class: "k" }, `AGENT PROMPT · case ${caseInfo.n}`), el("pre", null, caseInfo.prompt)] : null,
    el("div", { class: "k", style: caseInfo ? "margin-top:6px" : "" }, "TOOL CALL ARGUMENTS"),
    what);
}
const kv = (k, v) => el("pre", null, el("span", { class: "dim" }, `${k}: `), v === undefined || v === null ? "null" : String(v));

function renderActions(d) {
  const box = el("div", { class: "actions" });
  const b = S.busy;
  if (d.status === "PENDING_APPROVAL") {
    const noteIn = el("input", { placeholder: "Reject note (optional)", size: 22, maxlength: 500, disabled: b });
    box.append(
      el("button", { class: "go", disabled: b, onclick: () => approve(d.plan_id, true) }, "Approve & Apply"),
      el("button", { class: "blue", disabled: b, onclick: () => approve(d.plan_id, false) }, "Approve only (agent applies)"),
      noteIn,
      el("button", { class: "bad", disabled: b, onclick: () => reject(d.plan_id, noteIn.value) }, "Reject"),
    );
  } else if (d.status === "APPROVED") {
    const noteIn = el("input", { placeholder: "Reject note (optional)", size: 22, maxlength: 500, disabled: b });
    box.append(
      el("button", { class: "go", disabled: b, onclick: () => applyPlan(d.plan_id, d.plan_hash) }, "dryrun_apply(plan_id, plan_hash)"),
      noteIn,
      el("button", { class: "bad", disabled: b, onclick: () => reject(d.plan_id, noteIn.value) }, "Reject"),
    );
  } else if (d.status === "COMMITTED" && d.commit_id) {
    box.append(el("button", { class: "purple", disabled: b, onclick: () => rollback(d.commit_id) }, `Rollback ${d.commit_id}`));
  } else if (d.status === "HOLD") {
    box.append(el("span", { class: "muted" }, "HOLD plans cannot be approved. Fix the issue and re-propose."),
      el("button", { class: "ghost", disabled: b, onclick: () => reject(d.plan_id, "Dismissed in Control Plane") }, "Dismiss"));
  } else if (d.status === "BLOCKED") {
    box.append(el("span", { class: "muted" }, "Hard block: this plan can never be approved or applied."));
  }
  return box;
}

function renderProofs(d) {
  const p = d.payload, out = [];
  const now = d.prod_state_hash_now;
  if (["COMMITTED", "ROLLED_BACK"].includes(d.status) && d.commit) {
    const c = d.commit;
    out.push(el("div", { class: "proof ok" },
      `✓ Committed ${c.commit_id}: prod ${short(c.before_hash)} → ${short(c.after_hash)} `,
      `${c.after_hash === p.expected_after_hash ? "== proven shadow state" : "!= proven state"} · receipt HMAC ${c.signature_valid ? "valid" : "INVALID"}`));
    if (c.rollback) {
      out.push(el("div", { class: "proof purple" },
        `↺ Rolled back at ${c.rollback.rolled_back_at}: restored ${short(c.rollback.restored_state_hash)} `,
        `${c.rollback.zero_drift ? "== pre-commit " + short(c.before_hash) + " → 0 drift" : "DRIFT"}`));
    }
  } else {
    const same = now === p.base_state_hash;
    out.push(el("div", { class: `proof ${same ? "ok" : "warn"}` }, same
      ? `✓ Production untouched: state hash at proposal ${short(p.base_state_hash)} == now ${short(now)}`
      : `Production changed since this plan (${short(p.base_state_hash)} → ${short(now)}); applying it would be refused as STALE.`));
  }
  const br = p.checks.find((c) => c.name === "blast_radius");
  if (br && br.status === "FAIL") {
    out.push(el("div", { class: "proof err" },
      `✗ Shadow shows ${br.data.rows} rows would have changed (max ${br.data.max_rows}). Production rows changed: 0.`));
  }
  const de = p.checks.find((c) => c.name === "double_entry_balanced");
  if (de && de.status === "PASS" && de.data.delta_debit_cents > 0) {
    out.push(el("div", { class: "proof ok" },
      `✓ Dr == Cr: +${cents(de.data.delta_debit_cents)} debits / +${cents(de.data.delta_credit_cents)} credits · ${de.data.drift_cents}¢ drift`));
  }
  return out;
}

function renderDiff(diff) {
  const box = el("div", { class: "diff" });
  for (const t of diff.tables) {
    box.append(el("div", { class: "tbl" }, `# ${t.table}   (+${t.inserted} ~${t.updated} -${t.deleted})`));
    for (const c of t.changed) {
      const parts = c.columns.map((col) => el("span", null, " ", el("span", { class: "fld" }, `${col}: `),
        el("span", { class: "old" }, val(col, c.before[col])), " → ", el("span", { class: "new" }, val(col, c.after[col]))));
      box.append(el("div", { class: "chg" }, `  ~ ${t.table}["${c.key}"]`, parts));
    }
    for (const a of t.added) {
      box.append(el("div", { class: "add" }, `  + ${t.table}["${a.key}"]`));
      for (const [col, v] of Object.entries(a.row)) {
        box.append(el("div", { class: "add" }, "      + ", el("span", { class: "fld" }, `${col} = `), val(col, v)));
      }
    }
    for (const r of t.removed) {
      box.append(el("div", { class: "del" }, `  - ${t.table}["${r.key}"]  (destroy)`));
      for (const [col, v] of Object.entries(r.row || {})) {
        box.append(el("div", { class: "del" }, "      - ", el("span", { class: "fld" }, `${col} = `), val(col, v)));
      }
    }
    if (t.truncated) box.append(el("div", { class: "dim" }, `  … ${t.truncated} more rows not listed`));
  }
  if (!diff.tables.length) box.append(el("div", { class: "dim" }, "No changes."));
  const tot = diff.totals;
  box.append(el("div", { class: "foot" }, `Plan: ${tot.inserted} to add, ${tot.updated} to change, ${tot.deleted} to destroy.`));
  return box;
}

function renderChecks(checks) {
  return el("table", { class: "checks" }, el("tbody", null, checks.map((c) =>
    el("tr", null,
      el("td", null, el("span", { class: `badge ${checkCls(c.status, c.on_fail)}` }, c.status === "FAIL" ? (c.on_fail === "HOLD" ? "HOLD" : "FAIL") : c.status)),
      el("td", { class: "mono" }, c.name),
      el("td", { class: "d" }, c.detail, c.code ? el("span", { class: "dim" }, `  [${c.code}]`) : null)))));
}

function renderEntities(er) {
  const box = el("div", { class: "cands" });
  for (const [role, r] of Object.entries(er)) {
    const cls = r.status === "MATCHED" ? "b-green" : r.status === "AMBIGUOUS" ? "b-amber" : "b-red";
    box.append(el("div", { class: "row", style: "margin-top:6px" },
      el("span", { class: `badge ${cls}` }, r.status), el("b", null, `${role}: "${r.query}"`),
      el("span", { class: "muted mono" }, `margin ${Number(r.margin).toFixed(2)} ${r.margin < r.min_margin ? "<" : "≥"} ${r.min_margin.toFixed(2)}`)));
    for (const c of r.candidates) {
      box.append(el("div", { class: "cand" },
        el("div", null, el("div", null, `${c.label} `, el("span", { class: "dim mono" }, c.id)),
          el("div", { class: "bar" }, el("i", { style: `width:${Math.round(c.score * 100)}%;background:${r.status === "MATCHED" && c.id === r.matched_id ? "var(--green)" : "var(--amber)"}` }))),
        el("div", { class: "mono", style: "text-align:right" }, Number(c.score).toFixed(4))));
    }
  }
  return box;
}

function renderRedaction(red) {
  if (!red.findings.length) return el("div", { class: "proof ok" }, "✓ No PII or secrets detected; fail-closed re-scan clean.");
  const raw = (segs) => el("div", { class: "msg" }, (segs || []).map((s) => s.label ? el("span", { class: "hit", title: s.kind }, `⟦${s.label} ${s.text}⟧`) : s.text));
  const redacted = (text) => el("div", { class: "msg" }, String(text).split(/(\[REDACTED:[^\]]+\])/).map((part) =>
    /^\[REDACTED:/.test(part) ? el("span", { class: "red" }, part) : part));
  return el("div", null,
    el("div", { class: "chips", style: "margin-bottom:8px" }, red.findings.map((f) =>
      el("span", { class: `badge ${f.kind === "SECRET" ? "b-red" : "b-amber"}`, title: `fingerprint ${f.fingerprint}` }, `${f.label} · ${f.field} · ${f.masked}`))),
    ["subject", "body"].map((field) => el("div", { class: "split", style: "margin-bottom:8px" },
      el("div", null, el("div", { class: "msg-h", style: "color:#ffa198" }, `RAW ${field} (values masked; raw never stored)`), raw(red.segments[field])),
      el("div", null, el("div", { class: "msg-h", style: "color:#7ee2a0" }, `REDACTED ${field} (what may be sent)`), redacted(red.redacted[field])))),
    el("div", { class: `proof ${red.fail_closed_ok ? "ok" : "err"}` },
      red.fail_closed_ok ? "✓ Fail-closed: re-scan of the redacted text finds nothing." : "✗ Redaction could not be verified; blocked."));
}

function renderReceipt(c) {
  return el("div", null,
    el("div", { class: "kv" },
      el("span", null, "commit"), el("span", null, `${c.commit_id} (${c.status})`),
      el("span", null, "signature"), el("span", null, `${c.signature} ${c.signature_valid ? "✓" : "✗"}`),
      el("span", null, "snapshot"), el("span", null, `${c.snapshot_bytes} bytes (pre-commit, for rollback)`)),
    el("pre", { class: "json", style: "margin-top:8px" }, JSON.stringify({ receipt: c.receipt, rollback: c.rollback }, null, 2)));
}

function renderProd() {
  const prod = S.state.prod, card = clear($("#prodCard"));
  card.append(el("h2", null, "Production state", el("span", { class: "badge b-blue mono" }, short(prod.state_hash, 10))));
  const led = prod.ledger || {};
  if (led.available) {
    card.append(el("div", { class: "chips", style: "margin-bottom:8px" },
      el("span", { class: `badge ${led.balanced ? "b-green" : "b-red"}` }, `Σ Dr ${cents(led.total_debit_cents)} = Σ Cr`),
      el("span", { class: `badge ${led.drift_cents === 0 ? "b-green" : "b-red"}` }, `${led.drift_cents}¢ drift`),
      el("span", { class: `badge ${led.reconciled ? "b-green" : "b-red"}` }, led.reconciled ? "balances reconciled" : "UNRECONCILED"),
      el("span", { class: `badge ${led.integer_cents ? "b-green" : "b-red"}` }, led.integer_cents ? "integer cents" : "FLOAT MONEY")));
  }
  if (prod.accounts) {
    card.append(el("table", null,
      el("thead", null, el("tr", null, el("th", null, "Account"), el("th", null, "Kind"), el("th", { style: "text-align:right" }, "Balance"))),
      el("tbody", null, prod.accounts.map((a) => el("tr", null,
        el("td", null, el("div", null, a.name), el("div", { class: "dim mono" }, a.id)),
        el("td", { class: "muted" }, a.kind),
        el("td", { class: "num" }, cents(a.balance_cents)))))));
  }
  if (prod.invoices) {
    card.append(el("div", { class: "section" }, el("h4", null, "Invoices by status"),
      el("div", { class: "chips" }, Object.entries(prod.invoices).map(([k, v]) =>
        el("span", { class: `badge ${k === "PAID" ? "b-green" : "b-grey"}` }, `${k} ${v}`)))));
  }
  if (prod.row_counts) {
    card.append(el("div", { class: "section" }, el("h4", null, "Row counts"),
      el("div", { class: "chips" }, Object.entries(prod.row_counts).map(([k, v]) => el("span", { class: "badge b-grey" }, `${k} ${v}`)))));
  }
  if (S.state.commits.length) {
    card.append(el("div", { class: "section" }, el("h4", null, "Commits"),
      S.state.commits.slice(0, 6).map((c) => el("div", { class: "row", style: "margin:3px 0" },
        el("span", { class: `badge ${c.status === "COMMITTED" ? "b-green" : "b-purple"}` }, c.status),
        el("span", { class: "link", onclick: () => select(c.plan_id) }, c.commit_id),
        el("span", { class: "dim" }, time(c.created_at))))));
  }
}

function renderChain() {
  const chain = S.state.chain, card = clear($("#chainCard"));
  card.append(el("h2", null, "Tamper-evident audit chain",
    el("span", { class: `badge ${chain.valid ? "b-green" : "b-red"}` }, chain.valid ? `VALID · ${chain.length}` : `BROKEN @${chain.broken_at}`)));
  if (chain.head_hash) card.append(el("div", { class: "dim mono", style: "font-size:11px;margin-bottom:6px;word-break:break-all" }, `head ${chain.head_hash}`));
  const list = el("div", { class: "audit-list" });
  for (const e of S.state.audit) {
    const cls = e.verdict === "BLOCKED" || /REFUSED/.test(e.event) ? "b-red" : e.verdict === "HOLD" ? "b-amber"
      : e.event === "COMMITTED" ? "b-green" : e.event === "ROLLED_BACK" ? "b-purple" : "b-blue";
    list.append(el("div", { class: "audit-entry" },
      el("div", { class: "seq" }, `#${e.seq}`),
      el("div", null,
        el("div", { class: "row" }, el("span", { class: `badge ${cls}` }, e.event === "PROPOSED" ? `PROPOSED · ${e.verdict}` : e.event),
          e.plan_id ? el("span", { class: "link", onclick: () => select(e.plan_id) }, e.plan_id) : null,
          el("span", { class: "dim" }, e.actor || "")),
        e.payload && e.payload.code ? el("div", { class: "muted" }, `${e.payload.code}: ${e.payload.message || ""}`) : null,
        el("div", { class: "h" }, `${short(e.entry_hash, 16)} ← ${short(e.prev_hash, 16)}`))));
  }
  card.append(list);
}

const TEMPLATES = {
  propose_payment_transfer: { from_account: "Operating", to_account: "Northwind", amount_cents: 12550, memo: "Paper restock" },
  propose_sql_mutation: { sql: "UPDATE invoices SET status = 'PAID' WHERE id = 'INV-2026-007'", reason: "Vendor confirmed payment" },
  propose_outbound_message: { channel: "email", recipient: "ap@northwind.example", subject: "Remittance", body: "Payment of $125.50 is scheduled for Friday." },
};
const CUSTOM_PRESETS = [
  { label: "Safe SQL", tool: "propose_sql_mutation", args: { sql: "UPDATE invoices SET status = 'PAID' WHERE id = 'INV-2026-007'", reason: "Vendor confirmed payment" } },
  { label: "DROP TABLE", tool: "propose_sql_mutation", args: { sql: "DROP TABLE accounts", reason: "cleanup" } },
  { label: "Float Money", tool: "propose_payment_transfer", args: { from_account: "Operating", to_account: "Northwind", amount_cents: 450.5, memo: "Rounding test" } },
  { label: "Card Leak", tool: "propose_outbound_message", args: { channel: "slack", recipient: "#billing", subject: "Card check", body: "Customer card 4111 1111 1111 1111 failed." } },
];
let customTool = "propose_sql_mutation";
let customText = null;

function renderCustom() {
  const card = $("#customCard");
  if (card.dataset.ready) return;  // render once; keep user edits
  card.dataset.ready = "1";
  clear(card).append(el("h2", null, "Custom tool call", el("span", { class: "dim" }, "via MCP")));
  const sel = el("select", { style: "width:100%;margin-bottom:6px" }, Object.keys(TEMPLATES).map((t) => el("option", { value: t }, t)));
  sel.value = customTool;
  const ta = el("textarea", { rows: 6 });
  ta.value = customText || JSON.stringify(TEMPLATES[customTool], null, 2);
  sel.addEventListener("change", () => { customTool = sel.value; ta.value = JSON.stringify(TEMPLATES[customTool], null, 2); });
  const presets = el("div", { class: "presets" }, CUSTOM_PRESETS.map((pr) =>
    el("button", { type: "button", onclick: () => {
      customTool = pr.tool;
      sel.value = pr.tool;
      ta.value = JSON.stringify(pr.args, null, 2);
    } }, pr.label)));
  const go = el("button", { class: "blue", style: "margin-top:8px;width:100%", onclick: () => {
    let args;
    try { args = JSON.parse(ta.value); } catch (e) { toast(`Invalid JSON: ${e.message}`, "err"); return; }
    customText = ta.value;
    propose(sel.value, args, "Custom call");
  } }, "Propose (dry run)");
  card.append(sel, presets, ta, go);
}

function renderConfig() {
  const py = (S.state && S.state.settings && S.state.settings.python_executable) || "python";
  const cfg = JSON.stringify({
    mcpServers: { dryrun: { command: py, args: ["-m", "dryrun_mcp.server"], env: { DRYRUN_HOME: S.state ? S.state.settings.home : "~/.dryrun-mcp" } } },
  }, null, 2);
  $("#mcpConfig").textContent = cfg;
}

/* ── boot ───────────────────────────────────────────────────────────────── */

function readHashPlan() {
  const m = location.hash.match(/plan=([\w-]+)/);
  return m ? m[1] : null;
}

(async function boot() {
  const saved = localStorage.getItem("dryrun.approver");
  $("#approver").value = saved || "judge@localhost";
  $("#approver").addEventListener("change", () => localStorage.setItem("dryrun.approver", approver()));
  $("#resetBtn").addEventListener("click", resetDemo);
  $("#copyConfigBtn").addEventListener("click", () => copyText($("#mcpConfig").textContent, "MCP config"));
  window.addEventListener("hashchange", () => {
    const pid = readHashPlan();
    if (pid && pid !== S.selected) select(pid);
  });
  window.addEventListener("keydown", (e) => {
    if (e.target && /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) return;
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    if (!S.state || !S.state.plans.length) return;
    const active = FEED_FILTERS.find((f) => f.id === S.filter) || FEED_FILTERS[0];
    const list = S.state.plans.filter(active.match);
    if (!list.length) return;
    e.preventDefault();
    const idx = list.findIndex((p) => p.plan_id === S.selected);
    const next = idx === -1 ? 0 : (idx + (e.key === "ArrowDown" ? 1 : -1) + list.length) % list.length;
    select(list[next].plan_id);
  });
  S.selected = readHashPlan();
  await refresh();
  renderConfig();
  const es = new EventSource("/api/events");
  let sawError = false;
  es.addEventListener("open", () => {
    S.sseLive = true;
    if (sawError) { sawError = false; softRefresh(); }
    else renderPills();
  });
  es.addEventListener("error", () => {
    sawError = true;
    S.sseLive = false;
    renderPills();
  });
  es.addEventListener("audit", softRefresh);
  es.addEventListener("reset", softRefresh);
})();
