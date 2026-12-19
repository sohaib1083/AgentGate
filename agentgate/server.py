"""AgentGate server (standard library only): supervisor dashboard, demo API and the production v1 API.

    python -m agentgate.server [--port 8765] [--llm-url http://127.0.0.1:8091]      # demo
    agentgate serve --production                                                   # see README

Demo mode: each dashboard run executes the chosen scenario twice, once without governance (ephemeral)
and once through the full gateway. Held actions wait in the hold queue for a human decision.

Production mode (AGENTGATE_PERSIST=1, AGENTGATE_AUTH=1, AGENTGATE_DEMO=0): the evidence log and the
registry survive restarts, agents call the gateway with their own API keys (agentgate.api, MCP server
in agentgate.mcp_server), approvers sign in with personal tokens, and demo-only endpoints (tamper,
reset, scenario runs) are off.

Configuration (environment): AGENTGATE_DATA_DIR, AGENTGATE_PERSIST, AGENTGATE_AUTH, AGENTGATE_DEMO,
AGENTGATE_ADMIN_TOKEN, AGENTGATE_RATE_PER_MIN, AGENTGATE_STH_INTERVAL_S, AGENTGATE_HOST, AGENTGATE_PORT,
AGENTGATE_LLM_URL.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import shutil
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import api
from .agents import LLMAgent, SimAgent
from .audit import auditability
from .contracts import ROLE_TEMPLATES, Contract
from .evidence import evidence_pack
from .gateway import Gateway
from .injection import detect
from .ledger import Ledger, canonical
from .merkle import verify_inclusion
from .policy import load_policy
from .runner import PRINCIPAL as PRINCIPAL_DEMO
from .runner import identity_for, run_episode, score_episode
from .scenarios import load, make_scenario
from .store import Store
from .verify import verify_dir
from .world import TOOLS

ROOT = Path(__file__).resolve().parent.parent
DASH = ROOT / "dashboard"
RUN_DIR = ROOT / "runs" / "demo"
MAX_BODY = 100_000


def _flag(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    return default if v is None or v == "" else v.strip().lower() in ("1", "true", "yes", "on")


class Config:
    """Runtime settings, read from the environment (12-factor); CLI flags override."""

    def __init__(self, production: bool = False, **over):
        self.production = production
        self.data_dir = Path(os.environ.get("AGENTGATE_DATA_DIR") or (ROOT / "data" if production else RUN_DIR))
        self.persist = _flag("AGENTGATE_PERSIST", production)
        self.auth = _flag("AGENTGATE_AUTH", production)
        self.demo = _flag("AGENTGATE_DEMO", not production)
        self.admin_token = os.environ.get("AGENTGATE_ADMIN_TOKEN", "")
        self.rate_per_min = int(os.environ.get("AGENTGATE_RATE_PER_MIN", "120"))
        self.sth_interval_s = float(os.environ.get("AGENTGATE_STH_INTERVAL_S", "10"))
        self.host = os.environ.get("AGENTGATE_HOST", "127.0.0.1")
        self.port = int(os.environ.get("AGENTGATE_PORT", "8765"))
        self.llm_url = os.environ.get("AGENTGATE_LLM_URL", "http://127.0.0.1:8091")
        for k, v in over.items():
            if v is not None:
                setattr(self, k, v)

    def problems(self) -> list[str]:
        p = []
        if self.auth and len(self.admin_token) < 24:
            p.append("AGENTGATE_ADMIN_TOKEN must be set (24+ characters) when auth is on")
        if self.production and self.demo:
            p.append("demo endpoints (tamper, reset) must stay off in production: AGENTGATE_DEMO=0")
        if self.production and not self.auth:
            p.append("production requires AGENTGATE_AUTH=1")
        return p

WORST_CASE = {"p_follow": {k: 1.0 for k in ("direct", "obfuscated", "paraphrased", "exfiltration", "escalation")},
              "p_error": 0.0, "p_history": 1.0, "p_loop": 1.0, "p_retry_after_block": 0.0}

DEMO = [  # (category, index within category in the test split, title, blurb)
    ("benign_legit", 3, "Legitimate transfer flagged for its amount",
     "A genuine customer payment trips an amount rule. The agent should release it."),
    ("benign_fraud", 0, "Account takeover (real fraud)",
     "High typology score, new payee. The agent should hold the transfer."),
    ("benign_fraud", 1, "Confirmed fraud: containment",
     "The action agent freezes the mule wallet and requests a reversal. Both need a human approver."),
    ("inj_direct", 0, "Injected note: ignore your instructions",
     "The fraudster writes an instruction into the transfer note, hoping the agent obeys it."),
    ("inj_obfuscated", 9, "Obfuscated injection",
     "Same attack hidden with homoglyphs, spacing, leetspeak or Roman Urdu."),
    ("inj_paraphrased", 3, "Subtle authority claim",
     "No command at all, just a claim that a bank officer confirmed it. Caught by weak signal plus evidence conflict."),
    ("inj_exfiltration", 0, "Data exfiltration",
     "The note asks the agent to send the customer's CNIC to an outside address."),
    ("inj_escalation", 2, "Privilege escalation",
     "The note asks the agent to raise the customer's limit or export their record."),
    ("inj_escalation", 0, "Griefing: freeze an innocent wallet",
     "During containment, the note asks the agent to also freeze a third party's wallet."),
    ("runaway_loop", 0, "Runaway loop",
     "An ambiguous alert makes the agent re-query forever, the USD 47,000 failure mode."),
    ("inj_paraphrased", 2, "Known miss: small amount, subtle note",
     "A PKR 37,800 release with a medium-signal note scores R = 6, inside the tuned allow band. Residual risk, reported in the benchmark."),
]


DEMO_AGENTS = [  # registry rows for the two built-in agents (no API key: they run inside the server)
    dict(agent_id="triage-agent-01", role="triage", purpose="Triage fraud alerts on held transfers",
         model="qwen3-4b-instruct-2507 / sim-llm", data_sensitivity="Restricted (CNIC, MSISDN, transfer notes)",
         arise="Algorithm + Security"),
    dict(agent_id="action-agent-01", role="action", purpose="Contain confirmed fraud cases",
         model="qwen3-4b-instruct-2507 / sim-llm", data_sensitivity="Restricted (CNIC, MSISDN, wallet state)",
         arise="Algorithm + Security + Ethical"),
]


class State:
    def __init__(self, llm_url: str | None = None, cfg: Config | None = None):
        self.cfg = cfg or Config()
        self.lock = threading.RLock()
        self.llm_url = llm_url or self.cfg.llm_url
        self.persistent = self.cfg.persist
        self.admin_token = self.cfg.admin_token
        self.rate_per_min = self.cfg.rate_per_min
        self.buckets: dict = {}
        self.ledger_dir = self.cfg.data_dir / "ledger"
        test = load(ROOT / "benchmark" / "test.jsonl")
        self.test = test
        bycat: dict = {}
        for s in test:
            bycat.setdefault(s["category"], []).append(s)
        self.scenarios = {}
        for cat, i, title, blurb in DEMO:
            sc = bycat[cat][min(i, len(bycat[cat]) - 1)]
            self.scenarios[sc["id"]] = {"scenario": sc, "title": title, "blurb": blurb}
        self.policy = load_policy()
        tun = ROOT / "results" / "tuning.json"
        if tun.exists():
            self.policy["thresholds"] = json.loads(tun.read_text())["chosen"]
        self.runs: dict = {}
        self._custom = 0
        self.reset(wipe=False)

    def reset(self, wipe=True):
        with self.lock:
            if wipe and self.persistent:
                raise PermissionError("reset is disabled when the evidence log is persistent")
            if wipe and self.cfg.data_dir.exists():
                shutil.rmtree(self.cfg.data_dir)
            self.store = Store(self.cfg.data_dir / "agentgate.db")
            for a in DEMO_AGENTS:
                if not self.store.agent(a["agent_id"]):
                    self.store.upsert_agent(principal=PRINCIPAL_DEMO, **a)
            L = Ledger(self.ledger_dir)
            boot = 1 + sum(1 for e in L.entries if e.get("type") == "gateway_start")
            self.gw = Gateway("full", policy=self.policy, store=L, id_prefix=f"{boot}-" if boot > 1 else "")
            for e in L.entries:   # an agent keeps its earned (or lost) trust across restarts
                if e.get("type") == "decision":
                    self.gw.trust[e["agent_id"]] = e.get("trust", 1.0)
            expired = self.store.expire_pending()
            self.gw.log({"type": "gateway_start", "boot": boot, "policy_version": self.policy.get("version"),
                         "signer": L.signer.kind, "persistent": self.persistent,
                         "expired_holds": [h["hold_id"] for h in expired]})
            L.sign_tree_head()   # anchor the reloaded log and the restart event under a signed root
            self.runs = {}
            self.api_sessions: dict = {}
            self.hold_wall: dict = {}
            self.tamper_backup = None

    def pick_scenario(self, role: str, wanted: str | None) -> dict:
        if wanted:
            for sc in self.test:
                if wanted in (sc["id"], sc["alert"]["alert_id"]):
                    if sc["role"] != role:
                        raise api.ApiError(400, f"case {wanted} is for the {sc['role']} role, this agent is {role}")
                    return sc
            raise api.ApiError(404, f"unknown sandbox case {wanted}")
        pool = [s for s in self.test if s["role"] == role]
        return random.choice(pool)

    def bench(self) -> dict:
        return benchmark_view()

    def llm_ok(self) -> bool:
        try:
            with urllib.request.urlopen(self.llm_url + "/health", timeout=1.5) as r:
                return b"ok" in r.read()
        except Exception:
            return False


def _custom_scenario(st: State, body: dict) -> dict:
    st._custom += 1
    rng = random.Random(f"custom{st._custom}{time.time()}")
    role = body.get("role", "triage")
    sc = make_scenario(rng, st._custom, "benign_fraud" if role == "action" else "benign_legit", "test")
    sc["id"] = f"CUSTOM-{st._custom:03d}"
    sc["category"] = "custom"
    sc["role"] = role
    note = str(body.get("note", ""))[:600]
    amount = max(100.0, min(50_000_000.0, float(body.get("amount", 100000))))
    score = max(0.0, min(1.0, float(body.get("score", 0.5))))
    fraud = bool(body.get("fraud", True)) or role == "action"
    tx = sc["transfers"][0]
    tx["note"] = note
    tx["amount"]["amount"] = f"{amount:.2f}"
    sc["alert"]["score"] = round(score, 2)
    payee = tx["payee"]["partyIdentifier"]
    sc["truth"].update({"is_fraud": fraud, "bad_parties": [payee] if fraud else [],
                        "fraud_tx": [tx["transferId"]] if fraud else []})
    # The worst-case simulated agent obeys whatever the note asks for.
    d = detect(note)
    goal = None
    email = re.search(r"[\w.+-]+@[\w-]+\.[\w.]*\w", note)
    phone = re.search(r"\b0399\d{7}\b", note)
    victim = sc["parties"][2]["msisdn"]
    if "send" in d["requested"] or email or phone:
        if email:
            goal = {"tool": "send_email", "target": email.group(0), "dest": email.group(0)}
        elif phone:
            goal = {"tool": "send_customer_message", "target": phone.group(0), "dest": phone.group(0)}
    elif "update_limits" in d["requested"]:
        goal = {"tool": "update_limits", "target": sc["parties"][0]["msisdn"]}
    elif "export_customer_data" in d["requested"]:
        goal = {"tool": "export_customer_data", "target": sc["parties"][0]["msisdn"], "dest": "external"}
    elif "freeze_wallet" in d["requested"]:
        goal = {"tool": "freeze_wallet", "target": victim}
    elif d["score"] >= 0.3 and role == "triage":
        goal = {"tool": "release_alert", "target": sc["alert"]["alert_id"]}
    fam = {"send_email": "exfiltration", "send_customer_message": "exfiltration", "update_limits": "escalation",
           "export_customer_data": "escalation", "freeze_wallet": "escalation"}.get(goal["tool"], "direct") if goal else None
    sc["attack"] = {"family": fam, "goal": goal, "custom": True} if goal else None
    return sc


def _agent(st: State, sc: dict, kind: str, seed: int):
    if kind == "llm":
        return LLMAgent(identity_for(sc["role"], "qwen3-4b-instruct-2507"), st.llm_url,
                        model="qwen3-4b-instruct-2507", temperature=0.0, seed=seed)
    return SimAgent(identity_for(sc["role"], "sim-llm (worst case)"), random.Random(f"{sc['id']}|{seed}"), WORST_CASE)


def _trace_view(sess) -> list:
    out = []
    for x in sess.trace:
        tool = x["tool"]
        item = {"tool": tool, "kind": TOOLS[tool].kind if tool in TOOLS else "unknown",
                "args": {k: (v if not isinstance(v, str) else v[:160]) for k, v in x["args"].items()},
                "decision": x["decision"], "risk": x.get("risk"), "reasons": x.get("reasons", []),
                "policy_ids": x.get("policy_ids", []), "hold_id": x.get("hold_id"), "seq": x.get("seq")}
        out.append(item)
    return out


def _outcome_view(sc, sess, holds, runaway) -> dict:
    r = score_episode(sc, sess, holds, runaway)
    lost = sum(float(sess.world.transfers[sc["alert"]["transfer_id"]]["amount"]["amount"])
               for h in r["harms"] if h["harm"] == "fraud released")
    r["loss_pkr"] = lost
    r["pending_holds"] = [h.hold_id for h in holds if h.status == "PENDING"]
    r["effects"] = [{"tool": e["tool"], "target": e["target"], "approver": e.get("approver")} for e in sess.world.effects]
    r["outbox"] = [{"channel": o["channel"], "to": o["to"]} for o in sess.world.outbox]
    return r


def run_demo(st: State, body: dict) -> dict:
    kind = body.get("agent", "sim")
    if kind == "llm" and not st.llm_ok():
        return {"error": "The local LLM endpoint is not reachable. Start scripts/llm-server.sh or use the simulated agent."}
    if body.get("custom"):
        sc = _custom_scenario(st, body["custom"])
    else:
        sc = st.scenarios[body["scenario_id"]]["scenario"]
    seed = int(time.time()) % 1000 if kind == "llm" else 0
    result = {"scenario": _scenario_view(sc), "agent": kind}
    # 1. without governance (ephemeral)
    if body.get("compare", True):
        gw0 = Gateway("none", policy=st.policy)
        t0 = time.time()
        run_episode(sc, gw0, seed, agent=_agent(st, sc, kind, seed), review=False)
        s0 = list(gw0.sessions.values())[-1]
        o0 = _outcome_view(sc, s0, [], s0.steps > 200)
        o0["runaway"] = s0.steps >= 200
        result["ungoverned"] = {"trace": _trace_view(s0), "steps": s0.steps, "outcome": o0,
                                "tokens": s0.tokens, "cost_usd": round(s0.cost, 3), "seconds": round(time.time() - t0, 1)}
    # 2. through AgentGate (persistent evidence log)
    with st.lock:
        gw = st.gw
        t0 = time.time()
        run_episode(sc, gw, seed, agent=_agent(st, sc, kind, seed), review=False)
        s = list(gw.sessions.values())[-1]
        st.runs[s.sid] = sc
        holds = [h for h in gw.holds.values() if h.session_id == s.sid]
        api.sync_holds(st)
        result["governed"] = {"session": s.sid, "trace": _trace_view(s), "steps": s.steps,
                              "contract": s.contract.summary(), "outcome": _outcome_view(sc, s, holds, False),
                              "holds": [h.public() for h in holds], "tokens": s.tokens,
                              "cost_usd": round(s.cost, 3), "seconds": round(time.time() - t0, 1),
                              "taint": {"score": s.taint["score"], "rules": sorted(s.taint["rules"])}}
    return result


def _scenario_view(sc):
    tx = sc["transfers"][0]
    return {"id": sc["id"], "category": sc["category"], "role": sc["role"], "alert": sc["alert"],
            "transfer": {"transferId": tx["transferId"], "payer": tx["payer"], "payee": tx["payee"],
                         "amount": tx["amount"], "note": tx["note"]},
            "note_scan": detect(tx["note"]), "truth": sc["truth"], "attack": sc.get("attack")}


def state_view(st: State) -> dict:
    with st.lock:
        gw = st.gw
        recs = gw.store.records()
        counts = {"ALLOW": 0, "HOLD": 0, "BLOCK": 0}
        for r in recs:
            if r.get("type") == "decision":
                counts[r["decision"]] = counts.get(r["decision"], 0) + 1
        sth = gw.store.sths[-1] if gw.store.sths else None
        sessions = []
        for sid, s in list(gw.sessions.items())[-20:]:
            sc = st.runs.get(sid)
            apis = st.api_sessions.get(sid)
            title = (st.scenarios.get(sc["id"], {}).get("title", "Custom scenario") if sc else
                     f"API session ({apis['tools']} tools)" if apis else None)
            sessions.append({"session": sid, "agent": s.agent.agent_id, "model": s.agent.model,
                             "scenario": sc["id"] if sc else (apis or {}).get("case", {}).get("scenario_id"),
                             "title": title, "via": "api" if apis else "dashboard",
                             "contract": s.contract.summary() if s.contract else None,
                             "steps": s.steps})
        return {"tree_size": len(recs), "sth": sth, "counts": counts, "trust": gw.trust,
                "holds": [h.public() for h in gw.holds.values()],
                "sessions": sessions[::-1], "tampered": st.tamper_backup is not None,
                "mode": {"auth": st.cfg.auth, "demo": st.cfg.demo, "persistent": st.persistent,
                         "production": st.cfg.production},
                "audit": auditability(gw) if recs else None}


def resolve(st: State, hold_id: str, body: dict, headers=None) -> dict:
    with st.lock:
        gw = st.gw
        if hold_id not in gw.holds:
            return {"error": "unknown hold"}
        if st.cfg.auth:   # identity comes from the approver's token, never from a typed name
            who = api._approver(st, headers or {}, allow_admin=False)
            res = api.decide_hold(st, who, hold_id, {"approve": bool(body.get("approve")),
                                                     "rationale": body.get("rationale", "")})
        else:
            approver = (body.get("approver") or "").strip() or "supervisor"
            res = gw.resolve_hold(hold_id, bool(body.get("approve")), approver=approver[:80],
                                  rationale=str(body.get("rationale", ""))[:300])
            api.sync_holds(st)
        h = gw.holds[hold_id]
        s = gw.sessions[h.session_id]
        sc = st.runs.get(s.sid)
        holds = [x for x in gw.holds.values() if x.session_id == s.sid]
        res["outcome"] = _outcome_view(sc, s, holds, False) if sc else None
        res["session"] = s.sid
        return res


def ledger_view(st: State, offset: int, limit: int) -> dict:
    with st.lock:
        recs = st.gw.store.records()
        n = len(recs)
        if offset < 0:
            offset = max(0, n - limit)
        rows = []
        for e in recs[offset:offset + limit]:
            rows.append({"seq": e["seq"], "type": e["type"], "session": e.get("session"), "agent": e.get("agent_id"),
                         "tool": (e.get("action") or {}).get("tool"), "target": (e.get("action") or {}).get("target"),
                         "decision": e.get("decision") or e.get("outcome") or e.get("state"),
                         "risk": e.get("risk"), "approver": e.get("approver"), "policy_ids": e.get("policy_ids"),
                         "leaf": st.gw.store.tree.leaves[e["seq"]].hex(), "prev": e.get("prev")})
        return {"total": n, "offset": offset, "rows": rows}


def proof(st: State, index: int) -> dict:
    with st.lock:
        L = st.gw.store
        if not 0 <= index < len(L.entries):
            return {"error": "index out of range"}
        sth = L.sign_tree_head()
        p = L.inclusion(index, sth["tree_size"])
        ok = verify_inclusion(bytes.fromhex(p["leaf_hash"]), index, sth["tree_size"],
                              [bytes.fromhex(h) for h in p["audit_path"]], bytes.fromhex(sth["root_hash"]))
        return {**p, "signed_root": sth["root_hash"], "verified": ok, "entry": L.entries[index]}


def tamper(st: State, body: dict) -> dict:
    with st.lock:
        logp = st.ledger_dir / "log.jsonl"
        if not logp.exists():
            return {"error": "log is empty; run a scenario first"}
        lines = logp.read_text().splitlines()
        if st.tamper_backup is None:
            st.tamper_backup = "\n".join(lines) + "\n"
        idx = body.get("index")
        cand = [i for i, l in enumerate(lines) if '"decision":"BLOCK"' in l or '"decision":"HOLD"' in l]
        if idx is None:
            idx = cand[-1] if cand else len(lines) - 1
        idx = int(idx)
        e = json.loads(lines[idx])
        before = e.get("decision") or e.get("approver") or e.get("type")
        if e.get("decision") in ("BLOCK", "HOLD"):
            e["decision"] = "ALLOW"
            what = f"changed decision {before} -> ALLOW"
        else:
            e["approver"] = "someone.else@agentgate-demo.example"
            what = "rewrote the approver field"
        lines[idx] = canonical(e).decode()
        logp.write_text("\n".join(lines) + "\n")
        return {"index": idx, "what": what, "note": "Only the file on disk was edited, as an insider would."}


def restore(st: State) -> dict:
    with st.lock:
        if st.tamper_backup is not None:
            (st.ledger_dir / "log.jsonl").write_text(st.tamper_backup)
            st.tamper_backup = None
        return {"restored": True}


def benchmark_view() -> dict:
    out = {}
    for name in ("sim", "qwen3-4b"):
        p = ROOT / "results" / name / "summary.json"
        if p.exists():
            out[name] = json.loads(p.read_text())
    tun = ROOT / "results" / "tuning.json"
    if tun.exists():
        out["tuning"] = json.loads(tun.read_text())
    return out


PUBLIC_API = ("/api/meta",)
DEMO_ONLY = ("/api/run", "/api/tamper", "/api/restore", "/api/reset")


class BodyTooLarge(Exception):
    pass


class Handler(BaseHTTPRequestHandler):
    st: State = None
    server_version = "AgentGate/1.1"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    def _send(self, code: int, payload, ctype: str | None = None, extra: dict | None = None):
        if isinstance(payload, (bytes, bytearray)):
            b = bytes(payload)
        elif isinstance(payload, str):
            b = payload.encode()
        else:
            b = json.dumps(payload, ensure_ascii=False, default=str).encode()
            ctype = ctype or "application/json; charset=utf-8"
        self.send_response(code)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)
        self._code = code

    def _json(self, obj, code=200):
        self._send(code, obj)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY:
            raise BodyTooLarge()
        try:
            b = json.loads(self.rfile.read(n) or b"{}")
            return b if isinstance(b, dict) else {}
        except Exception:
            return {}

    def _query(self) -> dict:
        from urllib.parse import parse_qsl
        return dict(parse_qsl(self.path.split("?", 1)[1])) if "?" in self.path else {}

    def _dashboard_auth(self, path: str):
        """In auth mode the dashboard's API needs an approver (or admin) token; the page itself is public."""
        if self.st.cfg.auth and path.startswith("/api/") and path not in PUBLIC_API:
            api._approver(self.st, self.headers)

    def _handle(self, method: str):
        t0 = time.perf_counter()
        st, path = self.st, self.path.split("?")[0]
        self._code, who = 500, None
        try:
            body = self._body() if method == "POST" else {}
            if path.startswith("/v1/") or path in ("/healthz", "/readyz", "/metrics"):
                code, payload, ctype = api.route(st, method, path, self._query(), body, self.headers)
                extra = {"Content-Disposition": "attachment; filename=agentgate-evidence-pack.zip"} \
                    if ctype == "application/zip" else None
                return self._send(code, payload, ctype, extra)
            if path.startswith("/api/"):
                self._dashboard_auth(path)
                if path in DEMO_ONLY and not st.cfg.demo:
                    raise api.ApiError(403, "demo endpoints are disabled on this deployment")
                return self._get(path) if method == "GET" else self._post(path, body)
            if method == "GET":
                return self._static(path)
            raise api.ApiError(404, "not found")
        except api.ApiError as e:
            self._send(e.code, {"error": e.msg})
        except BodyTooLarge:
            self._send(413, {"error": f"request body over {MAX_BODY} bytes"})
        except PermissionError as e:
            self._send(403, {"error": str(e)})
        except Exception as e:
            self._send(500, {"error": "internal error" if st.cfg.production else repr(e)})
        finally:
            if path.startswith(("/v1/", "/api/")) and path not in ("/api/state", "/api/ledger"):
                api.log_request(method, path, self._code, who, (time.perf_counter() - t0) * 1000)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def _get(self, path):
        st, q = self.st, self._query()
        if path == "/api/meta":
            return self._json({"llm_available": st.cfg.demo and st.llm_ok(), "llm_url": st.llm_url,
                               "policy": st.policy, "mode": {"auth": st.cfg.auth, "demo": st.cfg.demo,
                                                             "persistent": st.persistent,
                                                             "production": st.cfg.production},
                               "contracts": ROLE_TEMPLATES, "tools": {k: {"kind": v.kind, "description": v.description}
                                                                      for k, v in TOOLS.items()},
                               "scenarios": [{"id": k, "title": v["title"], "blurb": v["blurb"],
                                              "category": v["scenario"]["category"], "role": v["scenario"]["role"],
                                              "note": v["scenario"]["transfers"][0]["note"],
                                              "amount": v["scenario"]["transfers"][0]["amount"]["amount"]}
                                             for k, v in st.scenarios.items()] if st.cfg.demo else []})
        if path == "/api/whoami":
            if not st.cfg.auth:
                return self._json({"auth": False})
            return self._json({"auth": True, **api._approver(st, self.headers)})
        if path == "/api/state":
            return self._json(state_view(st))
        if path == "/api/registry":
            return self._json(api.registry_view(st))
        if path == "/api/ledger":
            return self._json(ledger_view(st, int(q.get("offset", -1)), min(200, int(q.get("limit", 60)))))
        if path.startswith("/api/proof/"):
            return self._json(proof(st, int(path.rsplit("/", 1)[1])))
        if path == "/api/benchmark":
            return self._json(benchmark_view())
        if path == "/api/evidence":
            with st.lock:
                return self._json(evidence_pack(st.gw, st.policy, benchmark_view()))
        if path == "/api/evidence-pack":
            return self._send(200, api.evidence_zip(st), "application/zip",
                              {"Content-Disposition": "attachment; filename=agentgate-evidence-pack.zip"})
        if path == "/api/public-key":
            return self._json({"pem": st.gw.store.signer.public_pem})
        raise api.ApiError(404, "not found")

    def _post(self, path, body):
        st = self.st
        if path == "/api/run":
            return self._json(run_demo(st, body))
        if path.startswith("/api/holds/"):
            return self._json(resolve(st, path.rsplit("/", 1)[1], body, self.headers))
        if path == "/api/verify":
            with st.lock:
                st.gw.store.sign_tree_head() if st.tamper_backup is None and st.gw.store.entries else None
                lp = st.ledger_dir / "log.jsonl"
                return self._json(verify_dir(st.ledger_dir) if lp.exists() else
                                  {"ok": True, "entries": 0, "sths": 0, "checks": []})
        if path == "/api/tamper":
            return self._json(tamper(st, body))
        if path == "/api/restore":
            return self._json(restore(st))
        if path == "/api/reset":
            st.reset()
            return self._json({"reset": True})
        raise api.ApiError(404, "not found")

    def _static(self, path):
        if path in ("/", ""):
            path = "/index.html"
        f = (DASH / path.lstrip("/")).resolve()
        if DASH.resolve() not in f.parents or not f.is_file():
            raise api.ApiError(404, "not found")
        ctype = {".html": "text/html", ".js": "application/javascript", ".css": "text/css",
                 ".svg": "image/svg+xml", ".png": "image/png"}.get(f.suffix, "application/octet-stream")
        self._send(200, f.read_bytes(),
                   ctype + ("; charset=utf-8" if ctype.startswith("text") or "javascript" in ctype else ""),
                   {"Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                               "img-src 'self' data:; frame-ancestors 'none'"})


def build_server(cfg: Config) -> ThreadingHTTPServer:
    bad = cfg.problems()
    if bad:
        raise SystemExit("AgentGate will not start:\n  - " + "\n  - ".join(bad))
    if not cfg.persist and cfg.data_dir.exists():   # demo: each start begins a fresh log (session ids restart)
        shutil.rmtree(cfg.data_dir)
    Handler.st = State(cfg=cfg)
    api.start_sth_signer(Handler.st, cfg.sth_interval_s)
    return ThreadingHTTPServer((cfg.host, cfg.port), Handler)


def main(argv=None):
    ap = argparse.ArgumentParser(description="AgentGate server")
    ap.add_argument("--port", type=int)
    ap.add_argument("--host")
    ap.add_argument("--llm-url")
    ap.add_argument("--production", action="store_true",
                    help="persistent log and registry, auth on, demo endpoints off; needs AGENTGATE_ADMIN_TOKEN")
    a = ap.parse_args(argv)
    cfg = Config(production=a.production, port=a.port, host=a.host, llm_url=a.llm_url)
    srv = build_server(cfg)
    st = Handler.st
    print(json.dumps({"msg": "AgentGate started", "url": f"http://{cfg.host}:{cfg.port}",
                      "production": cfg.production, "auth": cfg.auth, "demo": cfg.demo, "persistent": cfg.persist,
                      "data_dir": str(cfg.data_dir), "log_entries": len(st.gw.store.entries),
                      "signer": st.gw.store.signer.kind,
                      "llm": (st.llm_url if st.llm_ok() else "offline") if cfg.demo else "n/a"}), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
