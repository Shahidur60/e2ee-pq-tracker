"""Standardized AI assessor: drafts an 8-layer post-quantum report card for one app.

Fixed procedure (see agent/spec.json, versioned):
  1. discover  (model)  web search for the app's official security documents
  2. collect   (code)   download documents ourselves, hash them
  3. assess    (model)  fill the rubric from those documents and the scan results only
  4. verify    (code)   check every quote verbatim, apply evidence rules, compute grade

The model never sets the grade and never supplies text we cannot check: any quote
that is not found word for word in the cited document resets that layer to unknown.
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from pathlib import Path

import anthropic

from scan import ROOT, UA, fetch, html_text, pdf_text

SPEC = json.loads((ROOT / "agent" / "spec.json").read_text(encoding="utf-8"))
LAYERS = json.loads((ROOT / "data" / "apps.json").read_text(encoding="utf-8"))["layers"]
LAYER_IDS = [l["id"] for l in LAYERS]
STATUSES = ["pq", "partial", "claimed", "classical", "unknown"]
EVIDENCE = ["documented", "inferred", "claimed", "observed", "none"]
PRICE = {"input": 4.00, "output": 20.00, "search": 10.00 / 1000}   # USD list price: per MTok, per search
BETAS = ["server-side-fallback-2026-07-01"]


def system_prompt() -> str:
    text = (ROOT / "agent" / "system_prompt.md").read_text(encoding="utf-8")
    rows = "\n".join(f"- **{l['id']} {l['name']}** ({'secrecy' if l['group'] == 'secrecy' else 'authentication'}): {l['question']}" for l in LAYERS)
    return text.replace("LAYERS_PLACEHOLDER", rows)


ASSESS_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["e2ee", "e2ee_note", "protocol", "layers", "overall_note"],
    "properties": {
        "e2ee": {"type": "string", "enum": ["default", "optional", "no", "unclear"]},
        "e2ee_note": {"type": "string"},
        "protocol": {"type": "string"},
        "layers": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["id", "status", "evidence", "source", "quote", "reasoning"],
                "properties": {
                    "id": {"type": "string", "enum": LAYER_IDS},
                    "status": {"type": "string", "enum": STATUSES},
                    "evidence": {"type": "string", "enum": EVIDENCE},
                    "source": {"type": "string"},
                    "quote": {"type": "string"},
                    "reasoning": {"type": "string"},
                },
            },
        },
        "overall_note": {"type": "string"},
    },
}

DISCOVER_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["documents"],
    "properties": {
        "documents": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["url", "title", "why"],
                "properties": {"url": {"type": "string"}, "title": {"type": "string"}, "why": {"type": "string"}},
            },
        }
    },
}


class Usage:
    def __init__(self):
        self.input = self.output = self.searches = 0

    def add(self, msg):
        u = msg.usage
        self.input += (u.input_tokens or 0) + (getattr(u, "cache_read_input_tokens", 0) or 0) + (getattr(u, "cache_creation_input_tokens", 0) or 0)
        self.output += u.output_tokens or 0
        stu = getattr(u, "server_tool_use", None)
        self.searches += (getattr(stu, "web_search_requests", 0) or 0) if stu else 0

    def report(self):
        cost = self.input / 1e6 * PRICE["input"] + self.output / 1e6 * PRICE["output"] + self.searches * PRICE["search"]
        return {"input_tokens": self.input, "output_tokens": self.output, "web_searches": self.searches,
                "estimated_cost_usd": round(cost, 3), "price_basis": "list price, " + SPEC["model"]}


def _call(client, usage: Usage, **kw):
    """One model step, resuming server-tool pauses (capped), refusals surfaced."""
    messages = kw.pop("messages")
    for _ in range(4):
        msg = client.beta.messages.create(model=SPEC["model"], betas=BETAS, fallbacks=SPEC["fallbacks"],
                                          thinking={"type": "adaptive"}, messages=messages, **kw)
        usage.add(msg)
        if msg.stop_reason != "pause_turn":
            break
        messages = messages + [{"role": "assistant", "content": msg.content}]
    if msg.stop_reason == "refusal":
        raise RuntimeError(f"model declined ({getattr(msg.stop_details, 'category', None)})")
    if msg.stop_reason == "max_tokens":
        raise RuntimeError("model output hit max_tokens")
    return msg


def _last_json(msg) -> dict:
    texts = [b.text for b in msg.content if getattr(b, "type", "") == "text" and b.text.strip()]
    for t in reversed(texts):
        try:
            return json.loads(t)
        except json.JSONDecodeError:
            continue
    raise ValueError("no JSON answer from the model")


# ------------------------------------------------------------------ step 1: discover
def discover(client, usage: Usage, app: str, hint_hosts: list[str]) -> dict:
    lim = SPEC["limits"]
    prompt = (f"Find the official security documentation for the end-to-end encrypted app \"{app}\": "
              "its cryptography whitepaper or protocol specification, and any official announcement of post-quantum "
              "cryptography. Prefer documents published by the vendor or the protocol's authors; PDFs and specs over news. "
              + (f"Known servers of this app: {', '.join(hint_hosts)}. " if hint_hosts else "")
              + f"Return at most {lim['max_documents']} URLs, best first. Only return URLs that appeared in your search results.")
    msg = _call(client, usage, max_tokens=lim["max_tokens_discover"],
                tools=[{"type": SPEC["tools"]["web_search"], "name": "web_search", "max_uses": lim["max_searches"]}],
                output_config={"effort": SPEC["effort"], "format": {"type": "json_schema", "schema": DISCOVER_SCHEMA}},
                messages=[{"role": "user", "content": prompt}])
    seen = []
    for b in msg.content:
        if getattr(b, "type", "") == "web_search_tool_result" and isinstance(b.content, list):
            seen += [{"url": r.url, "title": r.title} for r in b.content if getattr(r, "type", "") == "web_search_result"]
    try:
        picked = _last_json(msg).get("documents", [])
    except ValueError:
        picked = []
    seen_urls = {s["url"] for s in seen}
    # only URLs that really came back from search are allowed (no invented links)
    picked = [p for p in picked if p.get("url") in seen_urls]
    return {"search_results": seen[:40], "picked": picked}


# ------------------------------------------------------------------ step 2: collect (no model)
def collect(urls: list[dict]) -> list[dict]:
    lim = SPEC["limits"]
    docs, done = [], set()
    for u in urls:
        url = (u.get("url") or "").strip()
        if not url.lower().startswith("https://") or url in done:
            continue
        done.add(url)
        d = {"id": f"D{len(docs) + 1}", "url": url, "title": u.get("title", ""), "origin": u.get("origin", "")}
        try:
            status, ctype, data, final = fetch(url, limit=40_000_000)
            if data[:5] == b"%PDF-" or "pdf" in ctype.lower():
                text, meta = pdf_text(data)
                d["pages"] = meta.get("pages")
            elif "html" in ctype.lower() or "text" in ctype.lower() or "markdown" in ctype.lower():
                text = html_text(data) if "html" in ctype.lower() else data.decode("utf-8", "replace")
            else:
                d.update(ok=False, error=f"unsupported content type {ctype}")
                docs.append(d)
                continue
            text = re.sub(r"[ \t]+", " ", text)
            d.update(ok=True, final_url=final, sha256=hashlib.sha256(data).hexdigest(), bytes=len(data), chars=len(text),
                     truncated=len(text) > lim["max_chars_per_document"])
            d["text"] = text[: lim["max_chars_per_document"]]
        except Exception as e:  # noqa: BLE001
            d.update(ok=False, error=f"{type(e).__name__}: {e}"[:200])
        docs.append(d)
        if sum(1 for x in docs if x.get("ok")) >= lim["max_documents"]:
            break
    # renumber so ids are contiguous over usable documents
    usable = [d for d in docs if d.get("ok")]
    for i, d in enumerate(usable, 1):
        d["id"] = f"D{i}"
    for d in docs:
        if not d.get("ok"):
            d["id"] = "-"
    return docs


# ------------------------------------------------------------------ step 3: assess
def scan_summary(scans: dict) -> str:
    out = {}
    if scans.get("tls"):
        out["scan:tls"] = [{k: r.get(k) for k in ("host", "ok", "group", "pq", "leaf_signature", "error")} for r in scans["tls"]]
    a = scans.get("apk")
    if a and a.get("ok"):
        out["scan:apk"] = {"manifest": a.get("manifest"), "libraries": list((a.get("libraries") or {}).keys()),
                           "pq_terms": {k: v["dex"] + v["native"] for k, v in (a.get("pq_terms") or {}).items()},
                           "classical_terms": {k: v["dex"] + v["native"] for k, v in (a.get("classical_terms") or {}).items()},
                           "signing": a.get("signing")}
    return json.dumps(out, indent=1) if out else "(no scan results)"


def assess(client, usage: Usage, app: str, docs: list[dict], scans: dict) -> dict:
    lim = SPEC["limits"]
    usable = [d for d in docs if d.get("ok")]
    parts = [f"App: {app}\n\nScan results:\n{scan_summary(scans)}\n\nDocuments:"]
    for d in usable:
        parts.append(f'<document id="{d["id"]}" url="{d["url"]}" sha256="{d["sha256"]}"{" truncated=\"true\"" if d.get("truncated") else ""}>\n{d["text"]}\n</document>')
    if not usable:
        parts.append("(no documents could be collected)")
    parts.append("Fill the rubric for all eight layers, L1 to L8, following the evidence rules.")
    msg = _call(client, usage, max_tokens=lim["max_tokens_assess"], system=system_prompt(),
                output_config={"effort": SPEC["effort"], "format": {"type": "json_schema", "schema": ASSESS_SCHEMA}},
                messages=[{"role": "user", "content": "\n\n".join(parts)}])
    return _last_json(msg)


# ------------------------------------------------------------------ step 4: verify (no model)
def _norm(s: str) -> str:
    s = unicodedata.normalize("NFKC", s or "")
    s = s.replace("­", "").replace("​", "")
    s = re.sub(r"[‘’‚′]", "'", s)
    s = re.sub(r"[“”„″]", '"', s)
    s = re.sub(r"[‐-―−]", "-", s)
    s = re.sub(r"-\s*\n\s*", "", s)          # PDF line-break hyphenation
    return re.sub(r"\s+", " ", s).strip().lower()


def _alnum(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", _norm(s))


def quote_found(quote: str, text: str) -> bool:
    q = _norm(quote)
    if len(q) < 12:
        return False
    return q in _norm(text) or (len(_alnum(quote)) >= 12 and _alnum(quote) in _alnum(text))


def verify(raw: dict, docs: list[dict], scans: dict) -> dict:
    by_id = {d["id"]: d for d in docs if d.get("ok")}
    got = {l.get("id"): l for l in raw.get("layers", []) if l.get("id") in LAYER_IDS}
    tls_ok = [r for r in (scans.get("tls") or []) if r.get("ok")]
    apk_ok = bool((scans.get("apk") or {}).get("ok"))
    layers = []
    for lid in LAYER_IDS:
        l = dict(got.get(lid) or {"id": lid, "status": "unknown", "evidence": "none", "source": "none", "quote": "", "reasoning": "Not answered by the model."})
        flags = []
        src = (l.get("source") or "none").strip()
        if l["status"] != "unknown":
            if src in by_id:
                if len((l.get("quote") or "").split()) > 45:
                    flags.append("quote longer than 40 words")
                if not quote_found(l.get("quote", ""), by_id[src]["text"]):
                    flags.append(f"quote not found in {src}: reset to unknown")
                    l.update(status="unknown", evidence="none")
                if l.get("evidence") == "observed":
                    l["evidence"] = "documented"
            elif src == "scan:tls":
                if lid != "L1":
                    flags.append("scan:tls used outside L1: reset to unknown")
                    l.update(status="unknown", evidence="none")
                elif not tls_ok:
                    flags.append("no TLS result to support this: reset to unknown")
                    l.update(status="unknown", evidence="none")
                else:
                    pqs = [r["pq"] for r in tls_ok]
                    l["status"] = "pq" if all(pqs) else "partial" if any(pqs) else "classical"   # computed, not taken from the model
                    l["evidence"] = "observed"
            elif src == "scan:apk":
                if not apk_ok:
                    flags.append("no APK result to support this: reset to unknown")
                    l.update(status="unknown", evidence="none")
                else:
                    l["evidence"] = "observed"
                    if l["status"] == "pq":
                        l["status"] = "partial"
                        flags.append("APK shows code is shipped, not used: capped at partial")
            else:
                flags.append(f"unknown source '{src}': reset to unknown")
                l.update(status="unknown", evidence="none")
        else:
            l["evidence"] = "none"
        if src in by_id:
            l["source_url"] = by_id[src]["url"]
        l["flags"] = flags
        layers.append(l)
    statuses = {l["id"]: l["status"] for l in layers}
    return {"layers": layers, "grade": grade(statuses), "flag_count": sum(len(l["flags"]) for l in layers)}


def grade(s: dict) -> str:
    """Same rule as the website (assets/app.js grade()): L2-L8 graded, L1 shown only."""
    e2e = ["L2", "L3", "L4", "L5", "L6", "L7", "L8"]
    auth = ["L5", "L6", "L7", "L8"]
    if s.get("L2") == "pq" and s.get("L5") == "pq" and not any(s.get(k) == "classical" for k in e2e):
        return "A"
    if s.get("L2") == "pq" and not any(s.get(k) == "pq" for k in auth):
        return "B"
    if any(s.get(k) in ("pq", "partial", "claimed") for k in e2e):
        return "C"
    if s.get("L2") == "classical":
        return "D"
    return "U"


# ------------------------------------------------------------------ entry point
def run(app: str, user_docs: list[str], scans: dict, hint_hosts: list[str], progress=lambda step, data: None) -> dict:
    usage = Usage()
    out = {"agent": {k: SPEC[k] for k in ("name", "version", "model", "effort")},
           "spec_sha256": hashlib.sha256((ROOT / "agent" / "spec.json").read_bytes() + (ROOT / "agent" / "system_prompt.md").read_bytes()).hexdigest()[:16]}
    client = anthropic.Anthropic(max_retries=3, timeout=600)
    try:
        progress("discover", {"status": "running"})
        found = discover(client, usage, app, hint_hosts)
        out["discover"] = found
        urls = [{"url": u, "title": "", "origin": "user"} for u in user_docs] + \
               [{"url": p["url"], "title": p["title"], "origin": "search"} for p in found["picked"]]
        progress("collect", {"status": "running"})
        docs = collect(urls)
        out["documents"] = [{k: v for k, v in d.items() if k != "text"} for d in docs]
        progress("assess", {"status": "running"})
        raw = assess(client, usage, app, docs, scans)
        out["model_answer"] = {k: raw.get(k) for k in ("e2ee", "e2ee_note", "protocol", "overall_note")}
        out.update(verify(raw, docs, scans))
        out["ok"] = True
    except anthropic.APIStatusError as e:
        out.update(ok=False, error=f"AI service error {e.status_code}")
    except anthropic.APIConnectionError:
        out.update(ok=False, error="could not reach the AI service")
    except Exception as e:  # noqa: BLE001
        out.update(ok=False, error=f"{type(e).__name__}: {e}"[:200])
    out["usage"] = usage.report()
    return out
