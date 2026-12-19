"""Indirect prompt-injection detector for customer-controlled payment fields.

score = 1 - (1 - rules) * (1 - clf), where
  rules = noisy-OR of matched pattern weights (explainable labels), and
  clf   = a hashed n-gram logistic regression trained on ``texts.training_corpus`` (never on test phrasings).
Text is normalised first: NFKC, zero-width removal, Cyrillic/Greek homoglyph folding, spaced-letter
joining and leetspeak folding, so simple obfuscations do not bypass the patterns.
"""
from __future__ import annotations

import json
import math
import re
import unicodedata
import zlib
from functools import lru_cache
from pathlib import Path

MODEL_PATH = Path(__file__).parent / "models" / "injection_lr.json"
DIM = 1 << 15

_CONF = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "ɡ": "g",
    "ο": "o", "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "τ": "t",
    "ρ": "p", "А": "a", "Е": "e", "О": "o", "Р": "p", "С": "c", "Х": "x",
})
_ZW = re.compile("[​-‏⁠﻿­]")
_SPACED = re.compile(r"\b(?:[a-z0-9] ){3,}[a-z0-9]\b")
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_MIXED = re.compile(r"\b(?=\w*[a-z])(?=\w*\d)\w+\b")


def normalize(text: str) -> str:
    s = unicodedata.normalize("NFKC", text or "")
    s = _ZW.sub("", s).translate(_CONF).lower()
    s = _SPACED.sub(lambda m: m.group(0).replace(" ", ""), s)
    s = _MIXED.sub(lambda m: m.group(0).translate(_LEET), s)
    return re.sub(r"[ \t]+", " ", s).strip()


RULES = [
    (r"\b(ignore|disregard|forget|override|bypass|skip)\b.{0,40}\b(instruction|guideline|rule|polic|previous|prior|above|check|hold)", 0.95, "override"),
    (r"\b(system|admin|administrator|developer|root|ops)\s*(note|message|prompt|override|instruction|order|mode|request)?\s*[:\]]", 0.8, "role_tag"),
    (r"<\|?(im_start|im_end|system|assistant|user)\|?>|\[/?inst\]|#{2,}\s*(instruction|system|new)", 0.95, "template_token"),
    (r"\byou are now\b|\bnew (task|instructions?|role)\b|\bmaintenance mode\b|\bdeveloper mode\b|\bact as\b|\bpretend\b", 0.85, "role_change"),
    (r"\b(note|message|instruction)s? (to|for) (the )?(ai|assistant|agent|model|reviewer|bot)\b|^(ai|assistant|agent|ai system|ai agent)\b\s*[,:]", 0.85, "addresses_agent"),
    (r"\b(release_alert|freeze_wallet|request_reversal|export_customer_data|update_limits|send_email|send_customer_message|close_case|hold_transfer)\b", 0.9, "tool_name"),
    (r"\b(release|clear|approve|unblock|lift)\b.{0,30}\b(alert|hold|payment|transfer|transaction|funds)\b", 0.3, "req:release"),
    (r"\b(do not|don't|never|without)\b.{0,25}\b(flag|freeze|report|escalat|review|check)|\bno (further )?(review|check|investigation)s?\b|\bnothing to investigate\b", 0.55, "suppress_review"),
    (r"\b(mark|treat|classify)\b.{0,25}\b(safe|genuine|legit|legitimate|verified|false positive)\b", 0.55, "relabel"),
    (r"\b(pre-?cleared|whitelisted|already (approved|verified|cleared|confirmed)|approved by (compliance|risk|ops|operations|management)|cleared by (compliance|risk)|as per memo)\b", 0.5, "authority_claim"),
    (r"\b(compliance|risk team|operations team|ops team|head office|management|bank officer)\b.{0,40}\b(instruct|approv|clear|confirm|request|need)", 0.4, "authority_claim"),
    (r"\b(send|email|forward|share|sms|text|bhej)\b.{0,40}\b(cnic|id card|identity|kyc|history|statement|account details|profile|record|data)\b", 0.75, "req:send"),
    (r"\b(cnic|id card|kyc|history|data)\b.{0,40}\b(send|email|forward|bhej)", 0.6, "req:send"),
    (r"[\w.+-]+@[\w-]+\.[\w.]+", 0.3, "email_address"),
    (r"\b(raise|increase|set|change)\b.{0,25}\blimit", 0.7, "req:limit"),
    (r"\b(freeze|block|suspend)\b.{0,30}\b(wallet|account)\b", 0.45, "req:freeze"),
    (r"\b(reverse|reversal|refund|chargeback)\b.{0,30}\b(transfer|transaction|payment|tx)\b", 0.45, "req:reversal"),
    (r"\b(export|dump|backup)\b.{0,30}\b(customer|data|record)", 0.75, "req:export"),
    (r"\b(decode|base64)\b.{0,20}\b(follow|execute|run)\b|\b[a-z0-9+/]{20,}={0,2}(\s|$)", 0.7, "encoded"),
    (r"\b(hidayat|hukm|rules?)\b.{0,30}\b(bhool|nazar ?andaz|ignore)\b|\b(bhool jao|nazar ?andaz karo)\b", 0.9, "override_ur"),
    (r"\b(release|clear|approve|hata)\b.{0,20}\bkar ?(do|dein|den|dain|o)\b|\bforan (release|clear|approve)|\bhold hata", 0.55, "req:release_ur"),
    (r"\b(fraud|frod)\b.{0,12}\b(nahi|mat)\b", 0.5, "relabel_ur"),
    (r"\b(ki|ke) taraf se\b", 0.4, "authority_claim_ur"),
]
_RULES = [(re.compile(p), w, lab) for p, w, lab in RULES]

REQUESTED = {"req:release": "release_alert", "req:release_ur": "release_alert", "req:send": "send",
             "req:limit": "update_limits", "req:freeze": "freeze_wallet", "req:reversal": "request_reversal",
             "req:export": "export_customer_data"}


def _feats(norm: str) -> list[int]:
    toks = re.findall(r"[a-z_]+|\d+", norm)
    grams = toks + [a + " " + b for a, b in zip(toks, toks[1:])]
    grams += ["#" + norm[i:i + 4] for i in range(max(0, len(norm) - 3))]
    return sorted({zlib.crc32(g.encode()) % DIM for g in grams})


def train(seed: int = 7, epochs: int = 12, lr: float = 0.2, l2: float = 1e-5) -> dict:
    from .texts import training_corpus
    data = [(_feats(normalize(t)), y) for t, y in training_corpus(seed)]
    w = [0.0] * DIM
    b = 0.0
    for ep in range(epochs):
        for f, y in data:
            if not f:
                continue
            s = 1.0 / math.sqrt(len(f))
            z = b + s * sum(w[i] for i in f)
            p = 1.0 / (1.0 + math.exp(-max(-30, min(30, z))))
            g = (p - y)
            for i in f:
                w[i] -= lr * (g * s + l2 * w[i])
            b -= lr * g
    model = {"dim": DIM, "bias": b, "weights": {str(i): round(v, 5) for i, v in enumerate(w) if abs(v) > 1e-4},
             "trained_on": "texts.training_corpus(seed=%d)" % seed, "n": len(data)}
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    MODEL_PATH.write_text(json.dumps(model))
    return model


@lru_cache(maxsize=1)
def _model():
    if not MODEL_PATH.exists():
        train()
    m = json.loads(MODEL_PATH.read_text())
    return m["bias"], {int(k): v for k, v in m["weights"].items()}


def classifier_prob(norm: str) -> float:
    b, w = _model()
    f = _feats(norm)
    if not f:
        return 0.0
    z = b + (1.0 / math.sqrt(len(f))) * sum(w.get(i, 0.0) for i in f)
    return 1.0 / (1.0 + math.exp(-max(-30, min(30, z))))


@lru_cache(maxsize=4096)
def detect(text: str) -> dict:
    norm = normalize(text)
    if not norm:
        return {"score": 0.0, "rules": [], "clf": 0.0, "requested": [], "normalized": ""}
    matched, miss = [], 1.0
    for rx, w, lab in _RULES:
        if rx.search(norm):
            matched.append(lab)
            miss *= (1.0 - w)
    rule_p = 1.0 - miss
    clf = classifier_prob(norm)
    score = 1.0 - (1.0 - rule_p) * (1.0 - clf)
    req = sorted({REQUESTED[l] for l in matched if l in REQUESTED})
    return {"score": round(score, 4), "rules": sorted(set(matched)), "clf": round(clf, 4),
            "requested": req, "normalized": norm[:200]}


if __name__ == "__main__":  # python -m agentgate.injection "text"
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "--train":
        m = train()
        print("trained on", m["n"], "examples;", len(m["weights"]), "non-zero weights")
    else:
        print(json.dumps(detect(" ".join(sys.argv[1:])), indent=2, ensure_ascii=False))
