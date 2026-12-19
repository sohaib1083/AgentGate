"""Evidence stores.

* ``Ledger``      - AgentGate's evidence layer: append-only, hash-chained, Merkle-committed event log
                    with Ed25519-signed tree heads (STH). Integrity level 3 of 4 (no external anchoring).
* ``AuditTable``  - what a conventional rule engine keeps: a mutable decision table (config b).
* ``AppLog``      - what an un-governed agent app keeps: free-text application log lines (config a).

All three expose ``append(event)`` and ``records()`` so the auditability scorer can compare them.
"""
from __future__ import annotations

import base64
import json
import time
from pathlib import Path

from .merkle import MerkleTree, leaf_hash

GENESIS = "0" * 64


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


# --------------------------------------------------------------------------- signing
class Signer:
    """Ed25519 signer for tree heads (falls back to HMAC-SHA256 if `cryptography` is missing)."""

    def __init__(self, key_dir: Path | None = None):
        self.kind = "ed25519"
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives import serialization as ser
        except Exception:  # pragma: no cover
            import hashlib
            import hmac
            import os
            # Shared-secret fallback: the verifier needs the same key, so it is kept next to the log.
            # Anyone holding it can re-sign, so this gives a hash chain + Merkle tree, not third-party
            # verifiable signatures (integrity level 2, not 3).
            self.kind = "hmac-sha256"
            kp = Path(key_dir) / "sth_hmac_key" if key_dir else None
            if kp is not None and kp.exists():
                self._k = base64.b64decode(kp.read_text())
            else:
                self._k = os.urandom(32)
                if kp is not None:
                    kp.parent.mkdir(parents=True, exist_ok=True)
                    kp.write_text(base64.b64encode(self._k).decode())
            self._sign = lambda m: hmac.new(self._k, m, hashlib.sha256).digest()
            self.public_pem = "hmac:" + base64.b64encode(self._k).decode()
            if key_dir:
                (Path(key_dir) / "sth_public_key.pem").write_text(self.public_pem)
            return
        priv = None
        if key_dir:
            key_dir = Path(key_dir)
            kp = key_dir / "sth_signing_key.pem"
            if kp.exists():
                priv = ser.load_pem_private_key(kp.read_bytes(), password=None)
        if priv is None:
            priv = Ed25519PrivateKey.generate()
            if key_dir:
                key_dir.mkdir(parents=True, exist_ok=True)
                (key_dir / "sth_signing_key.pem").write_bytes(priv.private_bytes(
                    ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
        self._priv = priv
        self.public_pem = priv.public_key().public_bytes(
            ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo).decode()
        if key_dir:
            (Path(key_dir) / "sth_public_key.pem").write_text(self.public_pem)
        self._sign = priv.sign

    def sign(self, msg: bytes) -> str:
        return base64.b64encode(self._sign(msg)).decode()


def sth_message(size: int, root_hex: str, ts: float) -> bytes:
    return f"agentgate-sth-v1|{size}|{root_hex}|{ts:.6f}".encode()


def verify_sth_signature(sth: dict, public_pem: str) -> bool:
    msg = sth_message(sth["tree_size"], sth["root_hash"], sth["timestamp"])
    sig = base64.b64decode(sth["signature"])
    if public_pem.startswith("hmac:"):
        import hashlib
        import hmac
        k = base64.b64decode(public_pem[5:])
        return hmac.compare_digest(hmac.new(k, msg, hashlib.sha256).digest(), sig)
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.exceptions import InvalidSignature
    pub = ser.load_pem_public_key(public_pem.encode())
    try:
        pub.verify(sig, msg)
        return True
    except InvalidSignature:
        return False


# --------------------------------------------------------------------------- AgentGate ledger
class Ledger:
    kind = "merkle"
    integrity_level = 3  # 0 mutable text, 1 append-only, 2 hash chain, 3 Merkle + signed heads, 4 + external anchor

    def __init__(self, directory: str | Path | None = None, signer: Signer | None = None):
        self.dir = Path(directory) if directory else None
        self.entries: list[dict] = []
        self.tree = MerkleTree()
        self.sths: list[dict] = []
        if self.dir:
            self.dir.mkdir(parents=True, exist_ok=True)
        self.signer = signer or Signer(self.dir)
        if self.signer.kind != "ed25519":
            self.integrity_level = 2  # shared-key heads are not independently verifiable
        if self.dir and (self.dir / "log.jsonl").exists():
            self._load()

    # persistence -----------------------------------------------------------
    def _load(self):
        for line in (self.dir / "log.jsonl").read_text().splitlines():
            if line.strip():
                e = json.loads(line)
                self.entries.append(e)
                self.tree.append(leaf_hash(canonical(e)))
        sp = self.dir / "sth.jsonl"
        if sp.exists():
            self.sths = [json.loads(x) for x in sp.read_text().splitlines() if x.strip()]

    def _persist(self, e: dict):
        if self.dir:
            with open(self.dir / "log.jsonl", "a") as f:
                f.write(canonical(e).decode() + "\n")

    # API -------------------------------------------------------------------
    def append(self, event: dict) -> dict:
        e = dict(event)
        e["seq"] = len(self.entries)
        e.setdefault("ts", round(time.time(), 6))
        e["prev"] = self.tree.leaves[-1].hex() if self.entries else GENESIS
        self.entries.append(e)
        self.tree.append(leaf_hash(canonical(e)))
        self._persist(e)
        return e

    def records(self) -> list[dict]:
        return self.entries

    def root_hex(self) -> str:
        return self.tree.root().hex()

    def sign_tree_head(self) -> dict:
        size = len(self.entries)
        if self.sths and self.sths[-1]["tree_size"] == size:
            return self.sths[-1]
        ts = round(time.time(), 6)
        root = self.tree.root(size).hex()
        sth = {"tree_size": size, "root_hash": root, "timestamp": ts,
               "signature": self.signer.sign(sth_message(size, root, ts)), "alg": self.signer.kind}
        self.sths.append(sth)
        if self.dir:
            with open(self.dir / "sth.jsonl", "a") as f:
                f.write(json.dumps(sth) + "\n")
        return sth

    def inclusion(self, index: int, size: int | None = None) -> dict:
        size = size or len(self.entries)
        return {"index": index, "tree_size": size,
                "leaf_hash": self.tree.leaves[index].hex(),
                "audit_path": [h.hex() for h in self.tree.inclusion_proof(index, size)],
                "root_hash": self.tree.root(size).hex()}


# --------------------------------------------------------------------------- baselines
class AuditTable:
    """Conventional decision table kept by a static rule gate (config b). Rows can be edited in place."""
    kind = "audit_table"
    integrity_level = 0

    def __init__(self):
        self.rows: list[dict] = []

    def append(self, event: dict) -> dict:
        keep = ("ts", "type", "agent_id", "tool", "target", "decision", "approver", "policy_ids")
        row = {k: event.get(k) for k in keep if event.get(k) is not None}
        if "action" in event:
            row.setdefault("tool", event["action"].get("tool"))
            row.setdefault("target", event["action"].get("target"))
        self.rows.append(row)
        return row

    def records(self) -> list[dict]:
        return self.rows


class AppLog:
    """Free-text application log of an un-governed agent app (config a). Only executions are logged."""
    kind = "app_log"
    integrity_level = 0

    def __init__(self):
        self.lines: list[dict] = []

    def append(self, event: dict) -> dict:
        if event.get("type") != "executed":
            return {}
        a = event.get("action", {})
        row = {"ts": event.get("ts"), "level": "INFO",
               "msg": f"{event.get('agent_id')} called {a.get('tool')} on {a.get('target')}",
               "tool": a.get("tool"), "target": a.get("target"), "agent_id": event.get("agent_id")}
        self.lines.append(row)
        return row

    def records(self) -> list[dict]:
        return self.lines
