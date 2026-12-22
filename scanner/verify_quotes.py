#!/usr/bin/env python3
"""Check that every quote in data/apps.json still appears in the source it cites.

For each report-card cell that carries a quote, download each cited source
(web page, PDF, or GitHub file) and look for the quote in its text. Text is
compared with case, whitespace, and quote/dash styles removed, because PDF
extraction changes spacing. Writes data/quotes.json.

A cell passes if the quote is found in at least one of its sources. A cell
whose sources cannot be downloaded is reported as "unreachable", never as a pass.

Usage: python scanner/verify_quotes.py
"""
from __future__ import annotations

import datetime as dt
import json
import re
import sys
import unicodedata
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scan import fetch, html_text, pdf_text  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "data" / "quotes.json"
LOCAL = {"lab", "analysis", "linking"}  # sources that are this tracker's own data


def norm(s: str) -> str:
    s = unicodedata.normalize("NFKC", s).lower()
    s = re.sub(r"(?m)^\s*(///?!?|#+|\*+|--+|>+)\s?", "", s)  # comment and quote markers at line starts
    s = s.translate(str.maketrans({"–": "-", "—": "-", "‐": "-", "‑": "-", "\u00ad": ""}))
    return re.sub(r"[\s'\"`‘’“”*_]+", "", s)  # spacing, quote marks and markdown emphasis differ between renderings


def raw_url(url: str) -> str:
    """GitHub 'blob' pages are rendered by script; read the raw file instead."""
    m = re.match(r"https://github\.com/([^/]+/[^/]+)/blob/([^#?]+)", url)
    if m:
        return f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}"
    if re.search(r"/-/wikis/[^/?#.]+$", url.split("#")[0]):  # GitLab wiki pages are rendered by script
        return url.split("#")[0] + ".md"
    if "/-/blob/" in url:  # GitLab
        return url.split("#")[0].replace("/-/blob/", "/-/raw/")
    return url.split("#")[0]


def source_text(url: str, cache: dict) -> str:
    u = raw_url(url)
    if u not in cache:
        try:
            _, ctype, body, final = fetch(u, headers={"User-Agent": "Mozilla/5.0 (compatible; e2ee-pq-tracker quote check)"})
            if body[:5] == b"%PDF-" or "pdf" in ctype.lower():
                text = pdf_text(body)[0]
            elif "raw.githubusercontent.com" in u or "text/plain" in ctype.lower():
                text = body.decode("utf-8", "replace")
            else:
                text = html_text(body) + " " + body.decode("utf-8", "replace")  # visible text, then raw markup as a fallback
            if len(body) < 200:  # an empty answer (for example a bot check) is not a source we read
                raise ValueError(f"empty response ({len(body)} bytes)")
            cache[u] = norm(text)
        except Exception as e:  # noqa: BLE001
            cache[u] = None
            print("  unreachable:", u, f"{type(e).__name__}: {e}"[:100], file=sys.stderr)
    return cache[u]


def main():
    data = json.loads((ROOT / "data" / "apps.json").read_text(encoding="utf-8"))
    src, cache, cells = data["sources"], {}, []
    for app in data["apps"]:
        for lid, L in app["layers"].items():
            cell = {"app": app["id"], "layer": lid, "status": L.get("status"), "evidence": L.get("evidence")}
            q = L.get("quote")
            if not q:
                cell["result"] = "measured" if L.get("status") == "auto" else "no_quote"
                cells.append(cell)
                continue
            keys = [k for k in L.get("sources", []) if k in src and k not in LOCAL]
            urls = [src[k]["url"] for k in keys]
            texts = [(u, source_text(u, cache)) for u in urls]
            # when the vendor's site refuses automated download, fall back to an archived copy of the same URL
            for k in keys:
                if src[k].get("archive") and source_text(src[k]["url"], cache) is None:
                    texts.append((src[k]["archive"], source_text(src[k]["archive"], cache)))
                    cell["via_archive"] = True
            # a quote may join two passages with "..." or a line break; every part must be present
            parts = [norm(p) for p in re.split(r"\.\.\.|…|\n", q) if len(norm(p)) >= 8] or [norm(q)]
            found = next((u for u, t in texts if t and all(p in t for p in parts)), None)
            cell["result"] = "found" if found else ("unreachable" if texts and all(t is None for _, t in texts) else "not_found")
            cell["checked_url"] = found or (urls[0] if urls else None)
            cells.append(cell)
            print(f"{cell['result']:<11} {app['id']} {lid}", file=sys.stderr)
    # the device-linking table carries its own quoted sources
    lp = ROOT / "data" / "linking.json"
    if lp.exists():
        for app, v in json.loads(lp.read_text(encoding="utf-8"))["apps"].items():
            for i, sref in enumerate(v.get("sources", [])):
                t = source_text(sref["url"], cache)
                parts = [norm(p) for p in re.split(r"\.\.\.|…|\n", sref["quote"]) if len(norm(p)) >= 8] or [norm(sref["quote"])]
                res = "unreachable" if t is None else ("found" if all(p in t for p in parts) else "not_found")
                cells.append({"app": app, "layer": f"L7 linking source {i + 1}", "result": res, "checked_url": sref["url"]})
                print(f"{res:<11} {app} linking {i + 1}", file=sys.stderr)
    count = {}
    for c in cells:
        count[c["result"]] = count.get(c["result"], 0) + 1
    out = {"generated": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "cells": len(cells), "summary": count,
           "problems": [c for c in cells if c["result"] in ("not_found", "unreachable")], "all": cells}
    OUT.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(count), file=sys.stderr)


if __name__ == "__main__":
    main()
