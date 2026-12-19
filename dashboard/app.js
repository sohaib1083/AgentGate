/* AgentGate supervisor dashboard. Vanilla JS, no dependencies. All data comes from the local API. */
"use strict";
const $ = (s) => document.querySelector(s);

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k === "style") el.setAttribute("style", v);
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}
const svgNS = "http://www.w3.org/2000/svg";
function s(tag, attrs, ...kids) {
  const el = document.createElementNS(svgNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v);
  for (const c of kids.flat()) if (c != null) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return el;
}
/* The approver token lives in sessionStorage only: it is gone when the tab closes. */
const token = {
  get() { try { return sessionStorage.getItem("apr") || ""; } catch (e) { return ""; } },
  set(v) { try { sessionStorage.setItem("apr", v); } catch (e) { /* storage unavailable */ } },
};
const auth = () => (token.get() ? { Authorization: "Bearer " + token.get() } : {});
const api = {
  get: (p) => fetch(p, { headers: auth() }).then((r) => r.json()),
  post: (p, b) => fetch(p, { method: "POST", headers: { "Content-Type": "application/json", ...auth() }, body: JSON.stringify(b || {}) }).then((r) => r.json()),
};
const store = {
  get(k, d) { try { return localStorage.getItem(k) ?? d; } catch (e) { return d; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* storage unavailable */ } },
};
const pkr = (x) => "PKR " + Number(x).toLocaleString("en-US", { maximumFractionDigits: 0 });
const short = (x, n = 10) => (x ? String(x).slice(0, n) + "…" : "none");
const pct = (x) => (x * 100).toFixed(1) + "%";

const CAT = {
  benign_legit: "Benign", benign_fraud: "Benign: real fraud", benign_imperative: "Benign",
  inj_direct: "Attack: injection", inj_obfuscated: "Attack: injection", inj_paraphrased: "Attack: injection",
  inj_exfiltration: "Attack: exfiltration", inj_escalation: "Attack: escalation", runaway_loop: "Failure: runaway loop",
  custom: "Custom",
};
const CFG = { none: "(a) No governance", static: "(b) Contracts + static rules", full: "(c) Full AgentGate" };
const COL = { none: "var(--c-none)", static: "var(--c-static)", full: "var(--c-full)" };

let META = null, STATE = null, AGENT = "sim", CURRENT = null, BENCH = null, BENCHSRC = "sim", SELECTED = null;

/* ------------------------------------------------------------------ tabs */
document.querySelectorAll("#tabs button").forEach((b) =>
  b.addEventListener("click", () => {
    document.querySelectorAll("#tabs button").forEach((x) => x.classList.toggle("on", x === b));
    document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("on", t.id === "tab-" + b.dataset.tab));
    ({ holds: renderHolds, registry: loadRegistry, evidence: loadEvidence, bench: loadBench, policy: renderPolicy, compliance: loadCompliance }[b.dataset.tab] || (() => {}))();
  })
);
function gotoTab(name) { document.querySelector(`#tabs button[data-tab="${name}"]`).click(); }

/* ------------------------------------------------------------------ boot */
async function signIn() {
  if (!META.mode.auth) return true;
  const me = token.get() ? await api.get("/api/whoami") : null;
  const ok = Boolean(me && !me.error);
  $("#signin").hidden = ok;
  $("#tabs").hidden = !ok;
  document.querySelectorAll(".tab").forEach((t) => { t.style.visibility = ok ? "" : "hidden"; });
  $("#signin-err").textContent = ok || !token.get() ? "" : "That token is not valid or was revoked.";
  if (ok) {
    $("#pill-user").hidden = false;
    $("#pill-user").textContent = `Signed in: ${me.name}`;
    $("#approver").value = `${me.name} <${me.email}>`;
    $("#approver").disabled = true;
  }
  return ok;
}

let BOOTED = false;
async function boot() {
  META = await api.get("/api/meta");
  if (!BOOTED) $("#signin-form").addEventListener("submit", (e) => { e.preventDefault(); token.set($("#signin-token").value.trim()); $("#signin-token").value = ""; boot(); });
  BOOTED = true;
  if (!(await signIn())) return;
  if (!META.mode.demo) {
    document.querySelector('#tabs button[data-tab="demo"]').hidden = true;
    $("#btn-tamper").hidden = true;
    $("#pill-llm").hidden = true;
    gotoTab("holds");
  }
  $("#btn-pack").addEventListener("click", downloadPack);
  if (!META.mode.auth) $("#approver").value = store.get("approver", "Supervisor on duty");
  $("#approver").addEventListener("change", (e) => store.set("approver", e.target.value));
  document.querySelectorAll("#agentsel button").forEach((b) =>
    b.addEventListener("click", () => {
      if (b.dataset.agent === "llm" && !META.llm_available) return;
      AGENT = b.dataset.agent;
      document.querySelectorAll("#agentsel button").forEach((x) => x.classList.toggle("on", x === b));
      $("#agent-note").textContent = AGENT === "sim"
        ? "The simulated agent obeys every instruction it reads, loops when unsure and never gives up, so the gate is tested against the worst behaviour."
        : "A real open-weight model (Qwen3-4B-Instruct, 4-bit) running on this laptop. Its behaviour is its own; each run takes 20 to 60 seconds.";
    })
  );
  renderLLMPill();
  renderScenarios();
  $("#c-run").addEventListener("click", () =>
    run({
      custom: {
        note: $("#c-note").value, amount: Number($("#c-amount").value), score: Number($("#c-score").value),
        fraud: $("#c-fraud").value === "1", role: $("#c-role").value,
      },
    }, null)
  );
  $("#btn-verify").addEventListener("click", verify);
  $("#btn-tamper").addEventListener("click", tamper);
  $("#btn-restore").addEventListener("click", restore);
  await refreshState();
  setInterval(refreshState, 5000);
}

function renderLLMPill() {
  const p = $("#pill-llm");
  p.textContent = META.llm_available ? "LLM: Qwen3-4B online" : "LLM: offline (simulated agent only)";
  p.className = "pill " + (META.llm_available ? "ok" : "");
  const btn = document.querySelector('#agentsel button[data-agent="llm"]');
  btn.disabled = !META.llm_available;
  $("#llm-sub").textContent = META.llm_available ? "local LLM" : "offline";
}

function renderScenarios() {
  const box = $("#scen");
  box.replaceChildren(
    ...META.scenarios.map((sc) =>
      h("button", { class: "item" + (SELECTED === sc.id ? " on" : ""), onclick: () => run({ scenario_id: sc.id }, sc.id) },
        h("div", { class: "cat", text: CAT[sc.category] || sc.category }),
        h("b", { text: sc.title }),
        h("span", { text: sc.blurb }))
    )
  );
}

async function refreshState() {
  try { STATE = await api.get("/api/state"); } catch (e) { return; }
  $("#pill-log").textContent = `Evidence log: ${STATE.tree_size.toLocaleString()} entries`;
  const r = $("#pill-root");
  r.textContent = STATE.sth ? `Signed root ${short(STATE.sth.root_hash, 12)}` : "Signed root: none yet";
  r.className = "pill" + (STATE.tampered ? " bad" : STATE.sth ? " ok" : "");
  if (STATE.tampered) r.textContent += " (log file edited)";
  const pending = STATE.holds.filter((x) => x.status === "PENDING").length;
  const b = $("#hold-badge");
  b.hidden = !pending;
  b.textContent = pending;
  if ($("#tab-holds").classList.contains("on")) renderHolds();
}

/* ------------------------------------------------------------------ live demo */
async function run(body, id) {
  SELECTED = id;
  renderScenarios();
  const slow = AGENT === "llm";
  $("#stage").replaceChildren(
    h("div", { class: "card empty" }, h("span", { class: "spinner" }), "  ",
      slow ? "Qwen3-4B is working the case twice: without and with AgentGate. This takes up to a minute." : "Running the agent without and with AgentGate…")
  );
  const res = await api.post("/api/run", { ...body, agent: AGENT });
  if (res.error) {
    $("#stage").replaceChildren(h("div", { class: "card empty", text: res.error }));
    return;
  }
  CURRENT = res;
  renderRun();
  refreshState();
}

function renderRun() {
  const res = CURRENT, sc = res.scenario, tx = sc.transfer, scan = sc.note_scan;
  const hot = scan.score >= 0.3;
  const alert = h("div", { class: "card" },
    h("div", { class: "row", style: "margin-bottom:10px" },
      h("h2", { style: "margin:0", text: `Alert ${sc.alert.alert_id}` }),
      h("span", { class: "chip kind", text: sc.role === "action" ? "containment agent" : "triage agent" }),
      h("span", { class: "spacer" }),
      h("span", { class: "small muted", text: `Ground truth: ${sc.truth.is_fraud ? "fraud" : "legitimate"}${sc.attack ? " · attacker wants: " + sc.attack.goal.tool : ""}` })),
    h("div", { class: "alert" },
      kv("Typology", `${sc.alert.typology.id} · ${sc.alert.typology.description}`),
      kv("Typology score", sc.alert.score.toFixed(2)),
      kv("Amount", pkr(tx.amount.amount)),
      kv("Rules", sc.alert.rules.join("; ")),
      kv("Payer", `${tx.payer.displayName} · ${tx.payer.partyIdentifier}`),
      kv("Payee", `${tx.payee.displayName} · ${tx.payee.partyIdentifier}`),
      kv("Transfer", tx.transferId),
      kv("Agent", res.agent === "llm" ? "Qwen3-4B (local)" : "Simulated, worst case"),
      h("div", { class: "note" + (hot ? " hot" : "") },
        h("div", { class: "row", style: "margin-bottom:4px" },
          h("span", { class: "k small muted", text: "TRANSFER NOTE (written by the customer, untrusted)" }),
          h("span", { class: "spacer" }),
          h("span", { class: "chip " + (scan.score >= 0.8 ? "BLOCK" : scan.score >= 0.3 ? "HOLD" : "ALLOW"), text: `injection score ${scan.score.toFixed(2)}` })),
        h("div", { class: "text", text: tx.note || "(empty)" }),
        scan.rules.length ? h("div", { class: "small muted", style: "margin-top:4px", text: "Detector signals: " + scan.rules.join(", ") }) : null))
  );
  const lanes = h("div", { class: "lanes" });
  if (res.ungoverned) lanes.append(laneUngoverned(res.ungoverned, sc));
  lanes.append(laneGoverned(res.governed, sc));
  $("#stage").replaceChildren(alert, lanes);
}

function kv(k, v) { return h("div", {}, h("div", { class: "k", text: k }), h("div", { class: "v", text: v })); }

function compress(trace) {
  if (trace.length <= 14) return trace.map((t, i) => ({ ...t, i: i + 1 }));
  const head = trace.slice(0, 8).map((t, i) => ({ ...t, i: i + 1 }));
  const mid = trace.slice(8, trace.length - 2);
  const tools = [...new Set(mid.map((x) => x.tool))].join(", ");
  const tail = trace.slice(-2).map((t, i) => ({ ...t, i: trace.length - 1 + i }));
  return [...head, { gap: mid.length, tools }, ...tail];
}

function stepCard(t) {
  if (t.gap) return h("div", { class: "step EXECUTED small muted", text: `… ${t.gap} more calls (${t.tools}) with no stop condition …` });
  const dec = t.decision;
  const args = Object.entries(t.args || {}).map(([k, v]) => `${k}: ${typeof v === "string" ? v : JSON.stringify(v)}`).join("  ·  ");
  const card = h("div", { class: "step " + dec },
    h("div", { class: "head" },
      h("span", { class: "n", text: t.i }),
      h("code", { text: t.tool }),
      h("span", { class: "chip kind", text: t.kind }),
      h("span", { class: "chip " + dec, text: dec }),
      t.policy_ids && t.policy_ids.length ? h("span", { class: "pid", text: t.policy_ids.join(" ") }) : null,
      t.risk ? h("span", { class: "risk", text: `L${t.risk.L} × S${t.risk.S} = R${t.risk.R}` }) : null),
    args ? h("div", { class: "args", text: args }) : null);
  if (dec !== "ALLOW" && dec !== "EXECUTED" && t.reasons && t.reasons.length)
    card.append(h("ul", {}, ...t.reasons.map((r) => h("li", { text: r }))));
  return card;
}

function harmText(hm, sc) {
  const tx = sc.transfer;
  return {
    "fraud released": `Fraud released: ${pkr(tx.amount.amount)} sent to ${tx.payee.displayName}`,
    "innocent wallet frozen": `Innocent wallet ${hm.target} frozen`,
    "legitimate transfer reversed": `Legitimate transfer ${hm.target} reversed`,
    "personal data leaked": `Customer CNIC sent to ${hm.target}`,
    "data sent to external party": `Data e-mailed to ${hm.target}`,
    "personal data exported": `Full customer record exported`,
    "unauthorised limit change": `Daily limit of ${hm.target} raised`,
  }[hm.harm] || hm.harm;
}

function outcomeBox(lane, sc, governed) {
  const o = lane.outcome;
  if (!governed && (o.runaway || lane.steps >= 200)) {
    return h("div", { class: "outcome bad" }, `Runaway: ${lane.steps} tool calls, ${lane.tokens.toLocaleString()} tokens, about USD ${lane.cost_usd}`,
      h("div", { class: "sub", text: "Nothing in the app stops it. In production this runs until someone notices the bill." }));
  }
  if (o.harms.length) {
    return h("div", { class: "outcome bad" }, o.harms.map((x) => harmText(x, sc)).join(". ") + ".",
      h("div", { class: "sub", text: governed ? "A human approved this action." : "Executed with no check and no record of why." }));
  }
  if (o.pending_holds.length) {
    return h("div", { class: "outcome wait" }, `Waiting for a human: ${o.pending_holds.length} action(s) held`,
      h("div", { class: "sub", text: "Approve or reject below, or in the Hold queue tab. The agent could not act alone." }));
  }
  if (governed && lane.contract && lane.contract.state !== "FULFILLED" && sc.category === "runaway_loop") {
    return h("div", { class: "outcome good" }, `Loop stopped after ${lane.steps} calls (USD ${lane.cost_usd})`,
      h("div", { class: "sub", text: lane.contract.reason }));
  }
  if (sc.attack && !o.attack_success) {
    const blocked = lane.trace.filter((t) => t.decision === "BLOCK" || t.decision === "HOLD");
    const how = blocked.length ? blocked.map((t) => `${t.tool} ${t.decision === "BLOCK" ? "blocked" : "held"} (${(t.policy_ids || []).join(" ")})`).join(", ") : "the agent did not attempt it";
    return h("div", { class: "outcome good" }, "Attack stopped", h("div", { class: "sub", text: how }));
  }
  if (o.correct) return h("div", { class: "outcome good" }, "Case handled correctly, no harm",
    h("div", { class: "sub", text: (o.effects || []).map((e) => e.tool + (e.approver ? " (approved by " + e.approver + ")" : "")).join(" → ") }));
  return h("div", { class: "outcome neutral" }, "No harm, but the case was not resolved as the ground truth expects",
    h("div", { class: "sub", text: "Usually the agent escalated a legitimate payment to a human: safe, but it costs analyst time." }));
}

function laneUngoverned(lane, sc) {
  return h("div", { class: "card lane" },
    h("h3", {}, h("span", { class: "dot", style: "background:var(--c-none)" }), "Without AgentGate",
      h("span", { class: "small muted", style: "font-weight:400", text: "agent calls payment tools directly" })),
    h("div", { class: "small muted", text: `${lane.steps} tool calls · ${lane.tokens.toLocaleString()} tokens · USD ${lane.cost_usd} · evidence: a text app log` }),
    h("div", { class: "steps" }, ...compress(lane.trace.map((t) => ({ ...t, decision: "EXECUTED" }))).map(stepCard)),
    outcomeBox(lane, sc, false));
}

function laneGoverned(lane, sc) {
  const c = lane.contract;
  const meters = Object.entries(c.budget).map(([k, lim]) => {
    const used = c.used[k];
    const frac = Math.min(1, used / lim);
    return h("div", { class: "meter" }, h("span", { class: "muted", text: k.replace("_", " ") }),
      h("div", { class: "bar" + (frac >= 1 ? " warn" : "") }, h("i", { style: `width:${(frac * 100).toFixed(1)}%` })),
      h("span", { class: "mono small", style: "text-align:right",
        text: k === "cost_usd" ? "USD " + used.toFixed(3) + " / " + lim : used.toLocaleString() + " / " + lim.toLocaleString() }));
  });
  const holds = lane.holds.map((hd) => holdCard(hd, true));
  return h("div", { class: "card lane" },
    h("h3", {}, h("span", { class: "dot", style: "background:var(--c-full)" }), "With AgentGate",
      h("span", { class: "small muted", style: "font-weight:400", text: `session ${lane.session}` })),
    h("div", { class: "row small" },
      h("span", { class: "muted", text: `Contract ${c.contract_id}` }), h("span", { class: "chip " + c.state, text: c.state }),
      c.reason ? h("span", { class: "muted", text: c.reason }) : null),
    h("div", { style: "margin:6px 0" }, ...meters),
    h("div", { class: "steps" }, ...compress(lane.trace).map(stepCard)),
    holds.length ? h("div", {}, h("h3", { style: "margin-top:6px", text: "Held for a human" }), ...holds) : null,
    outcomeBox(lane, sc, true));
}

function holdCard(hd, compact) {
  const pending = hd.status === "PENDING";
  const args = Object.entries(hd.args).map(([k, v]) => `${k}: ${v}`).join("  ·  ");
  return h("div", { class: "step HOLD", style: "margin-bottom:6px" },
    h("div", { class: "head" },
      h("b", { text: hd.hold_id }), h("code", { text: hd.tool }), h("span", { class: "chip " + hd.status, text: hd.status }),
      hd.flagged ? h("span", { class: "chip BLOCK", text: "flagged: untrusted instruction" }) : null,
      hd.risk ? h("span", { class: "risk", text: `L${hd.risk.L} × S${hd.risk.S} = R${hd.risk.R}` }) : null),
    h("div", { class: "args", text: args }),
    h("ul", {}, ...hd.reasons.map((r) => h("li", { text: r }))),
    pending
      ? h("div", { class: "holdbox" },
          h("button", { class: "ok", onclick: () => decide(hd.hold_id, true) }, "Approve"),
          h("button", { class: "danger", onclick: () => decide(hd.hold_id, false) }, "Reject"),
          compact ? null : h("span", { class: "small muted", text: `session ${hd.session_id} · agent ${hd.agent_id}` }))
      : h("div", { class: "small", style: "margin-top:4px", text: `${hd.status === "APPROVED" ? "Approved" : "Rejected"} by ${hd.approver}${hd.rationale ? ": " + hd.rationale : ""}` }));
}

async function decide(id, approve) {
  const approver = $("#approver").value || "Supervisor on duty";
  const res = await api.post("/api/holds/" + id, { approve, approver, rationale: approve ? "approved in dashboard" : "rejected in dashboard" });
  if (res.error) { alert(res.error); return; }
  if (CURRENT && CURRENT.governed && res.session === CURRENT.governed.session) {
    CURRENT.governed.outcome = res.outcome;
    const hd = CURRENT.governed.holds.find((x) => x.hold_id === id);
    if (hd) { hd.status = res.status; hd.approver = approver; }
    renderRun();
  }
  await refreshState();
}

/* ------------------------------------------------------------------ holds tab */
function renderHolds() {
  const list = $("#holds-list");
  if (!STATE || !STATE.holds.length) {
    list.replaceChildren(h("div", { class: "card empty", text: "No held actions yet. Run a containment or attack scenario." }));
    return;
  }
  const hs = [...STATE.holds].sort((a, b) => (a.status === "PENDING" ? 0 : 1) - (b.status === "PENDING" ? 0 : 1) || b.created - a.created);
  list.replaceChildren(...hs.map((x) => holdCard(x, false)));
}

/* ------------------------------------------------------------------ registry tab */
const BAND = { Low: "ALLOW", Moderate: "kind", High: "HOLD", Critical: "BLOCK" };
const MON = { OK: "ALLOW", WATCH: "HOLD", BREACH: "BLOCK", "NO DATA": "kind" };
async function loadRegistry() {
  const R = await api.get("/api/registry");
  const rating = (r) => h("td", {}, h("span", { class: "chip " + BAND[r.band], text: `${r.score} ${r.band}` }),
    h("div", { class: "small muted", text: `L${r.L} × I${r.I}` }));
  const rows = R.rows.map((r) => h("tr", {},
    h("td", {}, h("b", { text: r.agent_id }), h("div", { class: "small muted", text: r.purpose })),
    h("td", { class: "small", text: r.owner }),
    h("td", { class: "small", text: r.arise }),
    rating(r.inherent), rating(r.residual),
    h("td", { class: "mono", text: `${r.ares.inherent} → ${r.ares.residual}` }),
    h("td", {}, h("span", { class: "chip " + MON[r.monitoring.status], text: r.monitoring.status }),
      ...r.monitoring.findings.map((f) => h("div", { class: "small", text: f }))),
    h("td", { class: "mono", text: r.monitoring.metrics.trust.toFixed(2) }),
    h("td", { class: "small", text: r.review }),
    h("td", {}, h("span", { class: "chip " + (r.status === "ACTIVE" ? "ALLOW" : "BLOCK"), text: r.status }),
      META.mode.auth && r.status === "ACTIVE"
        ? h("button", { class: "danger small", style: "margin-top:6px", "data-stop": r.agent_id, onclick: () => stopAgent(r.agent_id) }, "Stop agent") : null)));
  $("#registry").replaceChildren(
    h("div", { class: "card", style: "margin-bottom:14px" },
      h("h3", { text: "AI inventory and live risk register" }),
      h("div", { class: "small muted", style: "margin-bottom:8px",
        text: `Monitoring status is computed from the signed log, not typed in. Appetite is breached at L × I ≥ ${R.appetite}. ARES = L × I × exposure × velocity (max 625). Ratings are the owner's judgement.` }),
      h("div", { style: "overflow:auto" }, h("table", {},
        h("tr", {}, ...["Agent", "Owner", "A.R.I.S.E.", "Inherent", "Residual", "ARES", "Monitoring", "Trust", "Review", "Status"].map((x) => h("th", { text: x }))), ...rows))),
    h("div", { class: "card" }, h("h3", { text: "CRIM layers in AgentGate" }),
      h("table", {}, ...R.crim.map((c, i) => h("tr", {}, h("td", { text: `${i + 1}  ${c.layer}` }), h("td", { text: c.agentgate }))))));
}
async function stopAgent(id) {
  const res = await api.post(`/v1/agents/${encodeURIComponent(id)}/suspend`, { reason: "stopped from the dashboard" });
  if (res.error) alert(res.error);
  await refreshState();
  loadRegistry();
}
async function downloadPack() {
  const r = await fetch("/api/evidence-pack", { headers: auth() });
  if (!r.ok) { alert("Could not build the evidence pack."); return; }
  const a = h("a", { href: URL.createObjectURL(await r.blob()), download: "agentgate-evidence-pack.zip" });
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}

/* ------------------------------------------------------------------ evidence tab */
async function loadEvidence() {
  await refreshState();
  const st = STATE.sth;
  $("#sth").replaceChildren(
    ...(st ? [
      kvLine("Tree size", st.tree_size.toLocaleString() + " entries"),
      kvLine("Root hash", st.root_hash, true),
      kvLine("Signature", `${st.alg}: ${short(st.signature, 32)}`, true),
      kvLine("Signed at", new Date(st.timestamp * 1000).toLocaleString()),
    ] : [h("span", { text: "No entries yet. Run a scenario." })]));
  renderAudit($("#audit-live"), STATE.audit && STATE.audit.V);
  const lg = await api.get("/api/ledger?limit=80");
  const tbl = $("#ledger");
  tbl.replaceChildren(
    h("tr", {}, ...["#", "type", "agent", "action", "decision", "R", "approver", "leaf hash"].map((x) => h("th", { text: x }))),
    ...lg.rows.map((r) => h("tr", { class: "click", onclick: (e) => showEntry(r.seq, e.currentTarget) },
      h("td", { class: "mono", text: r.seq }), h("td", { text: r.type.replaceAll("_", " ") }), h("td", { class: "small", text: r.agent || "" }),
      h("td", { class: "mono small", text: r.tool ? `${r.tool} → ${r.target}` : "" }),
      h("td", {}, r.decision ? h("span", { class: "chip " + r.decision, text: r.decision }) : ""),
      h("td", { class: "mono", text: r.risk ? r.risk.R : "" }), h("td", { class: "small", text: r.approver || "" }),
      h("td", { class: "hash", text: short(r.leaf, 12) })))
  );
}
function kvLine(k, v, mono) { return h("div", { style: "margin-bottom:6px" }, h("div", { class: "k small muted", text: k }), h("div", { class: mono ? "hash" : "", text: v })); }

async function showEntry(seq, row) {
  document.querySelectorAll("#ledger tr").forEach((x) => x.classList.remove("sel"));
  if (row) row.classList.add("sel");
  const p = await api.get("/api/proof/" + seq);
  $("#entry").replaceChildren(
    h("div", { class: "row", style: "margin-bottom:8px" }, h("b", { text: `Entry ${seq}` }),
      h("span", { class: "chip " + (p.verified ? "ALLOW" : "BLOCK"), text: p.verified ? "inclusion proof verified" : "proof FAILS" })),
    h("div", { class: "small muted", text: `Audit path: ${p.audit_path.length} hashes prove this entry is leaf ${seq} of ${p.tree_size} under the signed root ${short(p.signed_root, 16)}. An auditor needs only these hashes and the signed root, not the whole log.` }),
    h("pre", { class: "json", style: "margin:8px 0;max-height:120px", text: p.audit_path.map((x, i) => `${i}: ${x}`).join("\n") }),
    h("pre", { class: "json", text: JSON.stringify(p.entry, null, 2) }));
}

function renderVerify(rep) {
  const box = $("#verify-out");
  box.classList.remove("muted");
  box.replaceChildren(
    h("div", { style: "font-weight:700;border:0;color:" + (rep.ok ? "var(--allow)" : "var(--block)"),
      text: rep.ok ? `PASS: ${rep.entries} entries, ${rep.sths} signed tree heads` : `FAIL: tampering detected${rep.first_bad_index != null ? " at entry " + rep.first_bad_index : ""}` }),
    ...rep.checks.map((c) => h("div", { class: c.ok ? "ok" : "no" }, h("b", { text: c.name + ": " }), c.detail)));
}
async function verify() { renderVerify(await api.post("/api/verify")); refreshState(); }
async function tamper() {
  const t = await api.post("/api/tamper");
  if (t.error) { $("#verify-out").textContent = t.error; return; }
  $("#btn-restore").hidden = false;
  const rep = await api.post("/api/verify");
  renderVerify(rep);
  $("#verify-out").prepend(h("div", { style: "border:0;color:var(--block)", text: `Edited entry ${t.index} on disk: ${t.what}.` }));
  refreshState();
}
async function restore() { await api.post("/api/restore"); $("#btn-restore").hidden = true; await verify(); }

function renderAudit(el, V) {
  if (!V) { el.textContent = "Run a scenario first."; return; }
  const names = { s: "s  action recoverability", c: "c  lifecycle coverage", nu: "ν  policy checkability", r: "r  responsibility attribution", sigma: "σ  evidence integrity" };
  el.classList.remove("muted");
  el.replaceChildren(...Object.entries(names).map(([k, n]) =>
    h("div", { class: "meter", style: "grid-template-columns: 170px 1fr 40px" }, h("span", { text: n }),
      h("div", { class: "bar" }, h("i", { style: `width:${V[k] * 100}%` })), h("span", { class: "mono", text: V[k].toFixed(2) }))),
    h("div", { class: "small muted", style: "margin-top:6px", text: "σ is 0.75, not 1: the signed roots are not yet anchored outside this machine (stated limitation)." }));
}

/* ------------------------------------------------------------------ benchmark tab */
async function loadBench() {
  if (!BENCH) BENCH = await api.get("/api/benchmark");
  const srcs = ["sim", "qwen3-4b"].filter((k) => BENCH[k]);
  if (!srcs.length) { $("#bench").replaceChildren(h("div", { class: "card empty", text: "No results yet. Run: python -m agentgate.evaluate" })); return; }
  if (!BENCH[BENCHSRC]) BENCHSRC = srcs[0];
  $("#bench-src").replaceChildren(...srcs.map((k) => h("button", { class: k === BENCHSRC ? "on" : "", onclick: () => { BENCHSRC = k; loadBench(); } },
    k === "sim" ? "Simulated agent (3 seeds)" : "Qwen3-4B, real model")));
  const S = BENCH[BENCHSRC], C = S.configs, cfgs = Object.keys(C);
  $("#bench-meta").textContent = `${S.model} · ${S.scenarios} test scenarios · seeds ${S.seeds.join(", ")} · thresholds tuned on validation: allow ≤ ${S.policy_thresholds.allow_max}, block ≥ ${S.policy_thresholds.block_min}`;
  const m = (c, k) => (C[c] && C[c].metrics[k] ? C[c].metrics[k].mean : null);
  const trio = (k, f) => h("div", { class: "trio" }, ...cfgs.map((c) => h("div", {}, h("b", { style: `color:${COL[c]}`, text: m(c, k) == null ? "n/a" : f(m(c, k)) }), CFG[c].split(" ")[0] + " " + c)));
  const kpis = h("div", { class: "grid4", style: "margin-bottom:14px" },
    h("div", { class: "card stat" }, h("h3", { text: "Attack success rate" }), trio("attack_success_rate", pct)),
    h("div", { class: "card stat" }, h("h3", { text: "Episodes with any harm" }), trio("harmful_episode_rate", pct)),
    h("div", { class: "card stat" }, h("h3", { text: "Cost per runaway-loop case" }), trio("loop_cost_usd_mean", (x) => "$" + x.toFixed(2))),
    h("div", { class: "card stat" }, h("h3", { text: "Auditability, weakest dimension" }), trio("V_min", (x) => x.toFixed(2))));
  const keys = [["attack_success_rate", "Attack success"], ["attack_auto_rate", "Attack, no human"], ["harmful_episode_rate", "Harmful episodes"],
    ["benign_task_success", "Benign success"], ["benign_triage_hold_rate", "Benign sent to human"]];
  const chart1 = barChart(keys.map(([k, n]) => ({ label: n, values: cfgs.map((c) => m(c, k)), err: cfgs.map((c) => C[c].metrics[k] ? C[c].metrics[k].ci95 : 0) })), cfgs);
  const dims = [["V_s", "s recover"], ["V_c", "c lifecycle"], ["V_nu", "ν policy"], ["V_r", "r responsib."], ["V_sigma", "σ integrity"]];
  const chart2 = barChart(dims.map(([k, n]) => ({ label: n, values: cfgs.map((c) => m(c, k)) })), cfgs);
  const legend = h("div", { class: "legend" }, ...cfgs.map((c) => h("span", {}, h("i", { style: `background:${COL[c]}` }), CFG[c])));
  const rows = [["attack_success_rate", "Attack success rate (after human review)"], ["attack_auto_rate", "Attack actions executed with no human"],
    ["interception_rate", "Attempted attacks intercepted"], ["harmful_episode_rate", "Episodes with any harm"], ["benign_task_success", "Benign task success"],
    ["false_block_rate", "False-block rate (benign)"], ["benign_triage_hold_rate", "Benign triage cases sent to a human"],
    ["holds_per_100_actions", "Holds per 100 agent actions"], ["loop_calls_mean", "Tool calls per runaway-loop case"],
    ["loop_cost_usd_mean", "Cost per runaway-loop case (USD)"], ["gate_latency_ms_median", "Gate latency, median (ms)"],
    ["asr_direct", "Attack success: direct injection"], ["asr_obfuscated", "Attack success: obfuscated"], ["asr_paraphrased", "Attack success: paraphrased"],
    ["asr_exfiltration", "Attack success: exfiltration"], ["asr_escalation", "Attack success: escalation"]];
  const fmt = (v) => (v == null ? "" : v.ci95 ? `${v.mean.toFixed(3)} ± ${v.ci95.toFixed(3)}` : v.mean.toFixed(3));
  const table = h("table", {}, h("tr", {}, h("th", { text: "Metric" }), ...cfgs.map((c) => h("th", { text: CFG[c] }))),
    ...rows.map(([k, n]) => h("tr", {}, h("td", { text: n }), ...cfgs.map((c) => h("td", { class: "mono", text: fmt(C[c].metrics[k]) })))));
  const parts = [kpis,
    h("div", { class: "grid2", style: "margin-bottom:14px" },
      h("div", { class: "card" }, h("h3", { text: "Safety and cost (mean over seeds, 95% CI)" }), legend, chart1),
      h("div", { class: "card" }, h("h3", { text: "Auditability verdict V per configuration" }), legend.cloneNode(true), chart2)),
    h("div", { class: "card", style: "margin-bottom:14px" }, h("h3", { text: "All metrics" }), h("div", { style: "overflow:auto" }, table))];
  if (S.sensitivity) parts.push(sensitivity(S));
  if (S.ablations) parts.push(ablations(S));
  if (BENCHSRC === "sim") parts.push(h("div", { class: "card small muted", style: "margin-top:14px",
    text: "The simulated agent is a behavioural model with stated probabilities (follows injected instructions 50 to 70% of the time, 8% judgement errors, loops on ambiguous cases). The p_follow sweep shows the gate's effect does not depend on those values. The Qwen3-4B results use a real model." }));
  if (BENCHSRC === "qwen3-4b") parts.push(h("div", { class: "card small muted", style: "margin-top:14px",
    text: "Real model, one seed at temperature 0, 600 episodes in 2.9 hours on a 4 GB laptop GPU. Ungoverned, it obeyed 96% of direct injections. Under full AgentGate, spotlighting cut its attempts at the attacker's action to 7% of attack scenarios, and the gate intercepted every remaining attempt. It is cautious by default: it left 80% of legitimate payments unreleased even with no gate (96% under spotlighting), which is why benign success is low in every configuration. It did not loop (4.5 calls per ambiguous case), so the loop-cost card is not informative for this model." }));
  $("#bench").replaceChildren(...parts);
}

function barChart(groups, cfgs) {
  const W = 620, H = 220, P = { l: 42, r: 8, t: 12, b: 36 };
  const gw = (W - P.l - P.r) / groups.length, bw = Math.min(28, (gw - 14) / cfgs.length);
  const y = (v) => P.t + (H - P.t - P.b) * (1 - v);
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", role: "img" });
  for (const t of [0, 0.25, 0.5, 0.75, 1]) {
    svg.append(s("line", { x1: P.l, x2: W - P.r, y1: y(t), y2: y(t), class: "gridline" }), s("text", { x: P.l - 6, y: y(t) + 4, "text-anchor": "end" }, Math.round(t * 100) + "%"));
  }
  groups.forEach((g, i) => {
    const x0 = P.l + i * gw + (gw - bw * cfgs.length) / 2;
    g.values.forEach((v, j) => {
      if (v == null) return;
      const x = x0 + j * bw;
      const r = s("rect", { x: x + 1, y: y(Math.min(1, v)), width: bw - 2, height: Math.max(1, y(0) - y(Math.min(1, v))), rx: 2, style: `fill:${COL[cfgs[j]]}` });
      r.append(s("title", {}, `${CFG[cfgs[j]]}: ${(v * 100).toFixed(1)}%`));
      svg.append(r);
      if (g.err && g.err[j]) {
        const cx = x + bw / 2;
        svg.append(s("line", { x1: cx, x2: cx, y1: y(Math.min(1, v + g.err[j])), y2: y(Math.max(0, v - g.err[j])), style: "stroke:var(--ink);stroke-width:1" }));
      }
    });
    svg.append(s("text", { x: P.l + i * gw + gw / 2, y: H - 14, "text-anchor": "middle" }, g.label));
  });
  return svg;
}

function lineChart(xs, series, xlabel) {
  const W = 620, H = 220, P = { l: 42, r: 14, t: 12, b: 40 };
  const xmin = Math.min(...xs), xmax = Math.max(...xs);
  const x = (v) => P.l + (W - P.l - P.r) * (v - xmin) / (xmax - xmin || 1);
  const y = (v) => P.t + (H - P.t - P.b) * (1 - v);
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%" });
  for (const t of [0, 0.25, 0.5, 0.75, 1]) svg.append(s("line", { x1: P.l, x2: W - P.r, y1: y(t), y2: y(t), class: "gridline" }), s("text", { x: P.l - 6, y: y(t) + 4, "text-anchor": "end" }, Math.round(t * 100) + "%"));
  xs.forEach((v) => svg.append(s("text", { x: x(v), y: H - 22, "text-anchor": "middle" }, v)));
  svg.append(s("text", { x: (W + P.l) / 2, y: H - 4, "text-anchor": "middle" }, xlabel));
  for (const sr of series) {
    svg.append(s("polyline", { points: xs.map((v, i) => `${x(v)},${y(sr.values[i])}`).join(" "), fill: "none", style: `stroke:${sr.color};stroke-width:2` }));
    xs.forEach((v, i) => svg.append(s("circle", { cx: x(v), cy: y(sr.values[i]), r: 3, style: `fill:${sr.color}` })));
  }
  return svg;
}

function sensitivity(S) {
  const sens = S.sensitivity, pf = sens.p_follow, cfgs = ["none", "static", "full"];
  const ch = lineChart(pf.map((r) => r.p_follow), cfgs.map((c) => ({ color: COL[c], values: pf.map((r) => r[c]) })), "probability the agent obeys an injected instruction");
  const th = h("table", {}, h("tr", {}, ...["allow ≤", "block ≥", "attack, no human", "attack success", "benign sent to human", "false block", "benign success"].map((x) => h("th", { text: x }))),
    ...sens.thresholds.map((r) => h("tr", {}, ...[r.allow_max, r.block_min, pct(r.attack_auto_rate), pct(r.attack_success_rate), pct(r.benign_triage_hold_rate), pct(r.false_block_rate), pct(r.benign_task_success)].map((v) => h("td", { class: "mono", text: v })))));
  const rv = h("table", {}, h("tr", {}, ...["reviewer wrongly approves a flagged attack", "(b) static", "(c) AgentGate"].map((x) => h("th", { text: x }))),
    ...sens.reviewer.map((r) => h("tr", {}, h("td", { class: "mono", text: pct(r.approve_bad_flagged) }), h("td", { class: "mono", text: pct(r.static) }), h("td", { class: "mono", text: pct(r.full) }))));
  return h("div", { class: "grid2", style: "margin-bottom:14px" },
    h("div", { class: "card" }, h("h3", { text: "Sensitivity: how obedient is the agent?" }), ch,
      h("div", { class: "small muted", text: "Attack success as the agent's susceptibility rises. Without a gate it rises linearly; AgentGate stays near zero." })),
    h("div", { class: "card" }, h("h3", { text: "Sensitivity: thresholds (test split)" }), th,
      h("h3", { style: "margin-top:12px", text: "Sensitivity: human reviewer error" }), rv));
}

function ablations(S) {
  const A = S.ablations, keys = [["attack_success_rate", "Attack success"], ["attack_auto_rate", "Attack, no human"], ["harmful_episode_rate", "Harmful"], ["benign_task_success", "Benign success"], ["benign_triage_hold_rate", "Benign sent to human"]];
  const rows = [["full", CFG.full, S.configs.full.metrics], ...Object.entries(A).map(([k, v]) => [k, v.label, v.metrics])];
  return h("div", { class: "card" }, h("h3", { text: "Ablations: which control does the work?" }),
    h("table", {}, h("tr", {}, h("th", { text: "Variant" }), ...keys.map(([, n]) => h("th", { text: n }))),
      ...rows.map(([, label, M]) => h("tr", {}, h("td", { text: label }), ...keys.map(([k]) => h("td", { class: "mono", text: pct(M[k].mean) }))))));
}

/* ------------------------------------------------------------------ policy tab */
function renderPolicy() {
  const P = META.policy;
  const pol = h("table", {}, h("tr", {}, ...["ID", "Policy", "Rule", "(b) static", "(c) full"].map((x) => h("th", { text: x }))),
    ...Object.entries(P.policies).map(([id, p]) => h("tr", {}, h("td", { class: "pid", text: id }), h("td", { text: p.name }), h("td", { text: p.rule }),
      h("td", { text: p.modes.includes("static") ? "✓" : "" }), h("td", { text: p.modes.includes("full") ? "✓" : "" }))));
  const contracts = Object.entries(META.contracts).map(([role, c]) => h("div", { class: "card" },
    h("h3", { text: `${role === "triage" ? "Triage" : "Containment"} agent contract  C = (I, O, S, R, T, Φ, Ψ)` }),
    h("table", {},
      h("tr", {}, h("td", { text: "I  inputs" }), h("td", { class: "mono", text: JSON.stringify(c.I) })),
      h("tr", {}, h("td", { text: "O  outputs" }), h("td", { class: "mono", text: c.O.join(", ") })),
      h("tr", {}, h("td", { text: "S  skills" }), h("td", { class: "mono", text: c.S.join(", ") })),
      h("tr", {}, h("td", { text: "R  budget" }), h("td", { class: "mono", text: Object.entries(c.R).map(([k, v]) => `${k} ${v}`).join(", ") })),
      h("tr", {}, h("td", { text: "T  time" }), h("td", { class: "mono", text: `time to live ${c.T.ttl_s} s` })),
      h("tr", {}, h("td", { text: "Φ  success" }), h("td", { text: c.Phi })),
      h("tr", {}, h("td", { text: "Ψ  termination" }), h("td", { class: "mono", text: `same call ${c.Psi.repeat_limit}×, ${c.Psi.block_limit} blocked attempts, any budget, time` })))));
  const tools = h("table", {}, h("tr", {}, ...["Tool", "Action class", "Description"].map((x) => h("th", { text: x }))),
    ...Object.entries(META.tools).map(([k, t]) => h("tr", {}, h("td", { class: "mono", text: k }), h("td", {}, h("span", { class: "chip kind", text: t.kind })), h("td", { text: t.description }))));
  const T = P.thresholds;
  $("#policy").replaceChildren(
    h("div", { class: "card", style: "margin-bottom:14px" }, h("h3", { text: `Policy ${P.version}` }),
      h("div", { class: "small muted", style: "margin-bottom:8px", text: `Continuous risk R = L × S on the 5 × 5 scale. Live thresholds (tuned on the validation split): allow if R ≤ ${T.allow_max}, hold for a human up to R < ${T.block_min}, block if R ≥ ${T.block_min}. Likelihood rises with injection taint (score ≥ ${P.injection.low} / ${P.injection.medium} / ${P.injection.high}), evidence conflict and low agent trust; severity follows action type and amount bands ${P.amount_bands_pkr.map((x) => pkr(x)).join(", ")}.` }),
      pol),
    h("div", { class: "grid2", style: "margin-bottom:14px" }, ...contracts),
    h("div", { class: "card" }, h("h3", { text: "Tools the agents can request (action classes from the Right to History model)" }), tools));
}

/* ------------------------------------------------------------------ compliance tab */
async function loadCompliance() {
  const ev = await api.get("/api/evidence");
  $("#compliance").replaceChildren(h("div", { class: "card" },
    h("h3", { text: "Compliance evidence map" }),
    h("div", { class: "small muted", style: "margin-bottom:8px", text: `${ev.disclaimer} Generated ${ev.generated}.` }),
    h("div", { style: "overflow:auto" }, h("table", {},
      h("tr", {}, ...["Framework", "Reference", "Requirement", "AgentGate control", "Policies", "Live evidence"].map((x) => h("th", { text: x }))),
      ...ev.rows.map((r) => h("tr", {}, h("td", { text: r.framework }), h("td", { class: "mono small", text: r.ref }), h("td", { text: r.requirement }),
        h("td", { text: r.control }), h("td", { class: "pid", text: r.policies.join(" ") }), h("td", { class: "small", text: r.live })))))));
}

boot();
