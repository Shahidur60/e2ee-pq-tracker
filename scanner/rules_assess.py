"""Free, deterministic assessor (no AI). Rules live in agent/rules.json (versioned).

Same input -> same output. Documents come from the user's links plus, for tracked
apps, the security documents the daily scan already follows (scanner/config.json).
Output has the same shape as the AI assessor so the website shows both the same way.
"""
from __future__ import annotations

import hashlib
import json
import re

from scan import CONFIG, ROOT

RULES = json.loads((ROOT / "agent" / "rules.json").read_text(encoding="utf-8"))
LAYERS = json.loads((ROOT / "data" / "apps.json").read_text(encoding="utf-8"))["layers"]
AUTH = {"L5", "L6", "L7", "L8"}
WB = lambda p: re.compile(rf"(?<![a-z0-9])(?:{p})(?![a-z0-9])", re.I)   # whole words only  # noqa: E731
RX = {k: WB(RULES[k]) for k in ("pq_kem", "pq_sig", "pq_generic", "classical", "negation", "optional")}
TOPIC = {k: re.compile(rf"(?<![a-z0-9])(?:{v})", re.I) for k, v in RULES["topics"].items()}
HEDGE = re.compile(RULES["skip_hedge"], re.I)
REF = re.compile(RULES["skip_reference"], re.I)
OTHER = WB(RULES["other_tech"])


def known_docs(app_id: str | None) -> list[dict]:
    if not app_id:
        return []
    return [{"url": d["url"], "title": d["title"], "origin": "tracker"} for d in CONFIG["doc_targets"] if d.get("app") == app_id]


def sentences(text: str):
    text = re.sub(r"-\s*\n\s*", "", text)            # undo PDF hyphenation
    text = re.sub(r"\s+", " ", text)
    for s in re.split(r"(?<=[.!?])\s+(?=[A-Z0-9(\"'])|\s[•▪●]\s", text):
        s = s.strip()
        words = s.split()
        if not (25 <= len(s) <= 700) or len(words) < RULES["min_words"]:
            continue
        if sum(len(w) for w in words) / len(words) > RULES["max_avg_word_length"]:
            continue                                   # words run together by the PDF extractor
        if HEDGE.search(s) or REF.search(s):
            continue
        yield s


def _cut(sentence: str, m: re.Match) -> str:
    words = sentence.split()
    n = RULES["max_quote_words"]
    if len(words) <= n:
        return sentence
    # keep a window of n words around the match (verbatim, contiguous)
    pos = len(sentence[: m.start()].split())
    start = max(0, min(pos - n // 2, len(words) - n))
    return " ".join(words[start:start + n])


def _topic_apart(lid: str, s: str, m: re.Match) -> bool:
    """The layer's topic must be named separately from the algorithm: 'PQXDH has deniability'
    names PQXDH (both a topic and an algorithm word) but says nothing about session setup."""
    return any(t.end() <= m.start() or t.start() >= m.end() for t in TOPIC[lid].finditer(s))


def classify(lid: str, s: str):
    """Return (kind, match) for one sentence and layer, kind in pq/partial/classical, or None."""
    if not TOPIC[lid].search(s):
        return None
    neg = RX["negation"].search(s)
    if neg:
        return ("classical", neg) if _topic_apart(lid, s, neg) else None
    pq = RX["pq_sig"].search(s) if lid in AUTH else (RX["pq_kem"].search(s) or RX["pq_sig"].search(s))
    if not pq and RX["pq_generic"].search(s) and not (lid in AUTH and RX["pq_kem"].search(s)):
        pq = RX["pq_generic"].search(s)
    if pq and _topic_apart(lid, s, pq):
        return ("partial" if RX["optional"].search(s) else "pq"), pq
    cl = RX["classical"].search(s)
    if cl and not pq and _topic_apart(lid, s, cl):
        return "classical", cl
    return None


def _context_filter(text: str, names: list[str]):
    """For multi-product documents, keep only sentences near a mention of the app."""
    if not names:
        return lambda s: True
    rx = re.compile("|".join(re.escape(n) for n in names), re.I)
    hits = [m.start() for m in rx.finditer(text)]
    if len(hits) < RULES["app_context"]["min_mentions"]:
        return lambda s: True
    flat = re.sub(r"\s+", " ", re.sub(r"-\s*\n\s*", "", text))   # same normalisation as sentences()
    hits = [m.start() for m in rx.finditer(flat)]
    w = RULES["app_context"]["window_chars"]
    import bisect

    def near(s):
        i = flat.find(s)
        if i < 0:
            return False
        k = bisect.bisect_left(hits, i - w)
        return k < len(hits) and hits[k] <= i + len(s) + w
    return near


def _other(s: str, names: list[str] | None) -> bool:
    """A sentence about another technology, not naming the app."""
    return bool(OTHER.search(s)) and not any(n in s.lower() for n in (names or []))


def assess(docs: list[dict], scans: dict, names: list[str] | None = None) -> dict:
    usable = [d for d in docs if d.get("ok")]
    best: dict = {}
    for d in usable:
        near = _context_filter(d["text"], names or [])
        for s in sentences(d["text"]):
            if not near(s) or _other(s, names):
                continue
            for l in LAYERS:
                lid = l["id"]
                if lid == "L1":
                    continue
                r = classify(lid, s)
                if not r:
                    continue
                kind, m = r
                rank = {"pq": 3, "partial": 2, "classical": 1}[kind]
                cur = best.get(lid)
                # higher kind wins; on a tie the shorter (more specific) sentence wins; then document order
                key = (rank, -len(s))
                if not cur or key > cur["key"]:
                    best[lid] = {"key": key, "status": kind, "source": d["id"], "quote": _cut(s, m),
                                 "reasoning": f"Sentence mentions this layer's topic and '{m.group(0)}'."}
    layers = []
    for l in LAYERS:
        lid = l["id"]
        if lid in best:
            b = best[lid]
            layers.append({"id": lid, "status": b["status"], "evidence": "documented", "source": b["source"], "quote": b["quote"], "reasoning": b["reasoning"]})
        else:
            layers.append({"id": lid, "status": "unknown", "evidence": "none", "source": "none", "quote": "", "reasoning": "No matching sentence in the documents."})
    by = {l["id"]: l for l in layers}

    # L1 from the TLS scan (computed in verify)
    if any(r.get("ok") for r in scans.get("tls") or []):
        by["L1"].update(status="pq", evidence="observed", source="scan:tls", reasoning="Key exchange negotiated by the servers tested.")
    # L2/L3 from shipped code when documents are silent
    apk = scans.get("apk") or {}
    kem_code = [k for k in (apk.get("pq_terms") or {}) if k in ("ML-KEM / Kyber", "X-Wing", "sntrup761", "Classic McEliece", "FrodoKEM", "PQXDH", "SPQR / Triple Ratchet")]
    if apk.get("ok") and kem_code:
        for lid in ("L2", "L3"):
            if by[lid]["status"] == "unknown":
                by[lid].update(status="partial", evidence="observed", source="scan:apk",
                               reasoning=f"Documents are silent, but the app ships code naming {', '.join(kem_code[:3])} (code shipped, use not confirmed).")
    # inference for L6/L7 from classical identity keys
    if by["L5"]["status"] == "classical":
        for lid in ("L6", "L7"):
            if by[lid]["status"] != "unknown":
                continue
            for d in usable:
                near = _context_filter(d["text"], names or [])
                hit = next((s for s in sentences(d["text"]) if TOPIC[lid].search(s) and not RX["pq_sig"].search(s) and near(s) and not _other(s, names)), None)
                if hit:
                    m = TOPIC[lid].search(hit)
                    by[lid].update(status="classical", evidence="inferred", source=d["id"], quote=_cut(hit, m),
                                   reasoning="Identity keys (L5) are classical and this describes the layer with no post-quantum signature, so it inherits classical authentication.")
                    break
    return {"layers": layers}


def run(app_name: str, app_id: str | None, user_docs: list[str], scans: dict, collect, verify) -> dict:
    """collect/verify are the AI module's code-only steps, shared so both assessors are checked the same way."""
    urls = [{"url": u, "title": "", "origin": "user"} for u in user_docs] + known_docs(app_id)
    docs = collect(urls, max_chars=5_000_000, max_docs=6) if urls else []   # no AI cost, so read whole documents
    names = RULES["app_context"]["aliases"].get(app_id or "", [app_name.lower()] if app_name else [])
    raw = assess(docs, scans, names)
    out = {"ok": True, "kind": "rules",
           "agent": {"name": RULES["name"], "version": RULES["version"], "model": "fixed rules (no AI)", "effort": "-"},
           "spec_sha256": hashlib.sha256((ROOT / "agent" / "rules.json").read_bytes()).hexdigest()[:16],
           "documents": [{k: v for k, v in d.items() if k != "text"} for d in docs],
           "model_answer": {"overall_note": "" if docs else "No documents to read: add security document links for a fuller result."},
           "usage": {"estimated_cost_usd": 0}}
    out.update(verify(raw, docs, scans))
    return out
