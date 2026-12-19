"""Persistent registry (SQLite, standard library).

Holds the things that must survive a restart and are not evidence:
  * agents     - the AI inventory: identity, owner, purpose, data sensitivity, A.R.I.S.E. class,
                 inherent and residual ratings, and a hashed API key;
  * approvers  - named humans who may resolve holds, with a hashed token;
  * holds      - a mirror of every hold and its resolution (the evidence itself is in the Merkle log).

Secrets are never stored: keys are shown once at creation and only their SHA-256 is kept.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
  agent_id TEXT PRIMARY KEY, role TEXT NOT NULL, principal TEXT NOT NULL, purpose TEXT NOT NULL,
  model TEXT NOT NULL DEFAULT 'unknown', data_sensitivity TEXT NOT NULL DEFAULT 'Restricted',
  arise TEXT NOT NULL DEFAULT 'Algorithm', ratings TEXT NOT NULL DEFAULT '{}',
  key_hash TEXT, status TEXT NOT NULL DEFAULT 'ACTIVE', created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS approvers (
  email TEXT PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'ACTIVE', created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS holds (
  hold_id TEXT PRIMARY KEY, session_id TEXT, agent_id TEXT, tool TEXT, target TEXT, risk INTEGER,
  status TEXT NOT NULL, approver TEXT, rationale TEXT, created REAL, resolved REAL);
"""

# Default ratings follow the course risk-register method: likelihood x impact on 1..5 before and after
# controls, plus exposure and velocity for ARES = L x I x E x V (AI Risk 1.2).
DEFAULT_RATINGS = {
    "triage": {"inherent": {"L": 5, "I": 5}, "residual": {"L": 2, "I": 5}, "exposure": 4, "velocity": 4},
    "action": {"inherent": {"L": 4, "I": 5}, "residual": {"L": 1, "I": 5}, "exposure": 3, "velocity": 3},
}


def hash_secret(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


class Store:
    def __init__(self, path: str | Path | None):
        self.path = str(path) if path else ":memory:"
        if path:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(self.path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._db.executescript(SCHEMA)
            self._db.commit()

    # ------------------------------------------------------------------ agents
    def upsert_agent(self, agent_id: str, role: str, principal: str, purpose: str, model: str = "unknown",
                     data_sensitivity: str = "Restricted", arise: str = "Algorithm",
                     ratings: dict | None = None, issue_key: bool = False) -> str | None:
        """Create or update an agent. Returns a new API key when issue_key is set (shown once)."""
        key = f"agk_{agent_id}_{secrets.token_urlsafe(24)}" if issue_key else None
        ratings = ratings or DEFAULT_RATINGS.get(role, DEFAULT_RATINGS["triage"])
        with self._lock:
            row = self._db.execute("SELECT key_hash FROM agents WHERE agent_id=?", (agent_id,)).fetchone()
            kh = hash_secret(key) if key else (row["key_hash"] if row else None)
            self._db.execute(
                "INSERT INTO agents(agent_id,role,principal,purpose,model,data_sensitivity,arise,ratings,key_hash,created)"
                " VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(agent_id) DO UPDATE SET role=excluded.role,"
                " principal=excluded.principal, purpose=excluded.purpose, model=excluded.model,"
                " data_sensitivity=excluded.data_sensitivity, arise=excluded.arise, ratings=excluded.ratings,"
                " key_hash=excluded.key_hash",
                (agent_id, role, principal, purpose, model, data_sensitivity, arise, json.dumps(ratings), kh,
                 time.time()))
            self._db.commit()
        return key

    def agents(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM agents ORDER BY created").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["ratings"] = json.loads(d["ratings"] or "{}")
            d["has_key"] = bool(d.pop("key_hash"))
            out.append(d)
        return out

    def agent(self, agent_id: str) -> dict | None:
        return next((a for a in self.agents() if a["agent_id"] == agent_id), None)

    def agent_for_key(self, key: str) -> dict | None:
        if not key:
            return None
        h = hash_secret(key)
        with self._lock:
            rows = self._db.execute("SELECT agent_id, key_hash, status FROM agents").fetchall()
        for r in rows:
            if r["key_hash"] and hmac.compare_digest(r["key_hash"], h) and r["status"] == "ACTIVE":
                return self.agent(r["agent_id"])
        return None

    def set_agent_status(self, agent_id: str, status: str):
        with self._lock:
            self._db.execute("UPDATE agents SET status=? WHERE agent_id=?", (status, agent_id))
            self._db.commit()

    # ------------------------------------------------------------------ approvers
    def add_approver(self, email: str, name: str) -> str:
        token = f"apr_{secrets.token_urlsafe(24)}"
        with self._lock:
            self._db.execute("INSERT INTO approvers(email,name,token_hash,created) VALUES(?,?,?,?) "
                             "ON CONFLICT(email) DO UPDATE SET name=excluded.name, token_hash=excluded.token_hash,"
                             " status='ACTIVE'", (email.lower(), name, hash_secret(token), time.time()))
            self._db.commit()
        return token

    def approver_for_token(self, token: str) -> dict | None:
        if not token:
            return None
        h = hash_secret(token)
        with self._lock:
            rows = self._db.execute("SELECT email,name,token_hash,status FROM approvers").fetchall()
        for r in rows:
            if hmac.compare_digest(r["token_hash"], h) and r["status"] == "ACTIVE":
                return {"email": r["email"], "name": r["name"]}
        return None

    def approvers(self) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._db.execute("SELECT email,name,status,created FROM approvers").fetchall()]

    # ------------------------------------------------------------------ holds
    def record_hold(self, h) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO holds(hold_id,session_id,agent_id,tool,target,risk,status,approver,rationale,created,resolved)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(hold_id) DO UPDATE SET status=excluded.status,"
                " approver=excluded.approver, rationale=excluded.rationale, resolved=excluded.resolved",
                (h["hold_id"], h["session_id"], h["agent_id"], h["tool"], h.get("target"),
                 (h.get("risk") or {}).get("R"), h["status"], h.get("approver"), h.get("rationale"),
                 h.get("created_wall", time.time()), time.time() if h["status"] != "PENDING" else None))
            self._db.commit()

    def holds(self, status: str | None = None) -> list[dict]:
        with self._lock:
            q = "SELECT * FROM holds" + (" WHERE status=?" if status else "") + " ORDER BY created"
            return [dict(r) for r in self._db.execute(q, (status,) if status else ()).fetchall()]

    def expire_pending(self) -> list[dict]:
        """Mark holds left PENDING by a previous process as EXPIRED (their sessions no longer exist)."""
        with self._lock:
            rows = [dict(r) for r in self._db.execute("SELECT * FROM holds WHERE status='PENDING'").fetchall()]
            self._db.execute("UPDATE holds SET status='EXPIRED', rationale='gateway restarted before a decision',"
                             " resolved=? WHERE status='PENDING'", (time.time(),))
            self._db.commit()
        return rows
