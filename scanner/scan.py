#!/usr/bin/env python3
"""Daily scanner for the E2EE Post-Quantum Tracker.

Three automatic scans, each read from scanner/config.json:
  tls   - one TLS handshake per server, offering X25519MLKEM768 and X25519,
          records which key exchange the server chose (needs OpenSSL >= 3.5)
  code  - GitHub code search for post-quantum primitives in each repository,
          plus a scan of public web-client JavaScript bundles
  docs  - downloads each security whitepaper/spec, hashes its text and
          counts post-quantum keywords

Results go to data/scans/latest.json; anything that differs from the previous
run is appended to data/changes.json for a human to review.

Usage: python scanner/scan.py [--only tls,code,web,docs]
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG = json.loads((ROOT / "scanner" / "config.json").read_text(encoding="utf-8"))
LATEST = ROOT / "data" / "scans" / "latest.json"
CHANGES = ROOT / "data" / "changes.json"
HISTORY = ROOT / "data" / "history.json"
UA = CONFIG["user_agent"]
NOW = dt.datetime.now(dt.timezone.utc)
TODAY = NOW.date().isoformat()

PQ_GROUP = re.compile(r"mlkem|kyber", re.I)
WEB_PATTERNS = {
    "ML-KEM/Kyber": re.compile(r"ml[-_]?kem|kyber", re.I),
    "ML-DSA/Dilithium": re.compile(r"ml[-_]?dsa|dilithium", re.I),
    "X-Wing": re.compile(r"x[-_]?wing", re.I),
    "sntrup": re.compile(r"sntrup", re.I),
    "PQXDH": re.compile(r"pqxdh", re.I),
}


def log(*a):
    print(*a, file=sys.stderr, flush=True)


def fetch(url: str, limit: int = 40_000_000, headers: dict | None = None, timeout: int = 40):
    h = {"User-Agent": UA, "Accept": "*/*"}
    h.update(headers or {})
    req = urllib.request.Request(url, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.headers.get("Content-Type", ""), r.read(limit), r.geturl()


# --------------------------------------------------------------------- TLS
def openssl_info():
    exe = shutil.which("openssl")
    if not exe:
        return None, "openssl not found"
    out = subprocess.run([exe, "version"], capture_output=True, text=True).stdout.strip()
    m = re.search(r"OpenSSL (\d+)\.(\d+)", out)
    if not m or (int(m.group(1)), int(m.group(2))) < (3, 5):
        return exe, f"{out} (ML-KEM needs OpenSSL 3.5 or later)"
    return exe, out


def tls_scan(exe: str, host: str) -> dict:
    res = {"host": host, "ok": False}
    try:
        p = subprocess.run(
            [exe, "s_client", "-connect", f"{host}:443", "-servername", host,
             "-groups", "X25519MLKEM768:X25519", "-brief"],
            input="", capture_output=True, text=True, timeout=30)
        out = p.stdout + p.stderr
        g = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", out) or re.search(r"(?:Server|Peer) Temp Key:\s*([^,\n]+)", out)
        proto = re.search(r"Protocol version:\s*(\S+)", out)
        sig = re.search(r"Signature type:\s*(\S+)", out)
        if g:
            res.update(ok=True, group=g.group(1).strip(), pq=bool(PQ_GROUP.search(g.group(1))))
        else:
            err = re.search(r"(?i)(connect:.*|errno=\d+|.*error.*)", out)
            res["error"] = (err.group(0) if err else "no handshake")[:160]
        if proto:
            res["protocol"] = proto.group(1)
        if sig:
            res["leaf_signature"] = sig.group(1)
    except subprocess.TimeoutExpired:
        res["error"] = "timeout"
    except Exception as e:  # noqa: BLE001
        res["error"] = f"{type(e).__name__}: {e}"[:160]
    return res


# -------------------------------------------------------------------- code
def git(*args, cwd=None, timeout=900) -> str:
    p = subprocess.run(["git", "-c", "core.longpaths=true", *args], cwd=cwd,
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    if p.returncode not in (0, 1):  # git grep exits 1 when nothing matches
        raise RuntimeError((p.stderr or p.stdout).strip()[:160])
    return p.stdout


def _rm_tree(path: Path):
    def onerror(func, p, _exc):  # git marks pack files read-only on Windows
        os.chmod(p, 0o700)
        func(p)
    shutil.rmtree(path, onerror=onerror)


SOURCE_EXT = (".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".go", ".java", ".kt", ".swift", ".m",
              ".ts", ".tsx", ".js", ".py", ".hs", ".zig", ".dart", ".cs")


def _source_first(path: str):
    p = path.lower()
    is_src = p.endswith(SOURCE_EXT) and "test" not in p and "bench" not in p
    return (0 if is_src else 1, p)


def code_scan(target: dict) -> dict:
    """Shallow-clone the repository's default branch and git-grep it.

    Earlier versions used GitHub's code search API; it handled OR inconsistently
    ("kyber" alone: 107 files in libsignal, "kyber OR mlkem": 7) and was too slow,
    so counts here are exact file counts from the checked-out tree instead.
    """
    import tempfile
    repo = target["repo"]
    res = {"repo": repo, **{k: target[k] for k in ("app", "library", "used_by") if k in target}}
    tmp = Path(tempfile.mkdtemp(prefix="pqscan-"))
    try:
        d = tmp / "r"
        git("clone", "--depth", "1", "--single-branch", "--no-tags", "--quiet",
            f"https://github.com/{repo}.git", str(d))
        sha = git("rev-parse", "HEAD", cwd=d).strip()
        res.update(
            commit=sha,
            branch=git("rev-parse", "--abbrev-ref", "HEAD", cwd=d).strip(),
            commit_date=git("log", "-1", "--format=%cI", cwd=d).strip(),
            files=len(git("ls-files", cwd=d).splitlines()),
        )
        for kind, pattern in CONFIG["code_patterns"].items():
            hits = [p for p in git("grep", "-I", "-i", "-l", "-E", pattern, cwd=d).splitlines() if p]
            hits.sort(key=_source_first)  # show real source files as examples before lock files and docs
            res[kind] = {
                "count": len(hits),  # number of files that mention the pattern
                "source_files": sum(1 for p in hits if _source_first(p)[0] == 0),
                "examples": [{"path": p, "url": f"https://github.com/{repo}/blob/{sha}/{p}"} for p in hits[:5]],
            }
    except Exception as e:  # noqa: BLE001
        res["error"] = f"{type(e).__name__}: {e}"[:160]
        for kind in CONFIG["code_patterns"]:
            res[kind] = {"count": None, "error": res["error"]}  # unknown, never "0 hits"
    finally:
        _rm_tree(tmp)
    return res


def web_scan(target: dict) -> dict:
    url = target["url"]
    res = {"url": url, "app": target.get("app")}
    try:
        _, _, body, final = fetch(url, limit=5_000_000)
        html = body.decode("utf-8", "replace")
        base_host = urllib.parse.urlparse(final).hostname or ""
        root = ".".join(base_host.split(".")[-2:])
        srcs = []
        for s in re.findall(r"<script[^>]+src=[\"']([^\"']+)", html, re.I) + re.findall(r"<link[^>]+rel=[\"'](?:modulepreload|preload)[\"'][^>]+href=[\"']([^\"']+\.js[^\"']*)", html, re.I):
            full = urllib.parse.urljoin(final, s)
            h = urllib.parse.urlparse(full).hostname or ""
            # same site, or a script host the vendor serves this client from (listed in config)
            if (h.endswith(root) or h in target.get("script_hosts", [])) and full not in srcs:
                srcs.append(full)
        hits = {k: 0 for k in WEB_PATTERNS}
        total = len(body)
        texts = [html]
        for s in srcs[:30]:
            if total > 30_000_000:
                break
            try:
                _, _, js, _ = fetch(s, limit=15_000_000)
                total += len(js)
                texts.append(js.decode("utf-8", "replace"))
            except Exception:  # noqa: BLE001
                continue
        for t in texts:
            for k, pat in WEB_PATTERNS.items():
                hits[k] += len(pat.findall(t))
        res.update(ok=True, scripts=len(srcs), scripts_scanned=len(texts) - 1, bytes=total, hits=hits)
    except Exception as e:  # noqa: BLE001
        res["error"] = f"{type(e).__name__}: {e}"[:160]
    return res


# -------------------------------------------------------------------- docs
def pdf_text(data: bytes) -> tuple[str, dict]:
    from pypdf import PdfReader  # imported lazily: only docs need it
    r = PdfReader(io.BytesIO(data))
    meta = {"pages": len(r.pages)}
    try:
        if r.metadata and r.metadata.title:
            meta["pdf_title"] = str(r.metadata.title)[:200]
    except Exception:  # noqa: BLE001
        pass
    return "\n".join((p.extract_text() or "") for p in r.pages), meta


def html_text(data: bytes) -> str:
    t = data.decode("utf-8", "replace")
    t = re.sub(r"(?is)<(script|style|noscript)[^>]*>.*?</\1>", " ", t)
    t = re.sub(r"(?s)<[^>]+>", " ", t)
    return re.sub(r"&[a-z#0-9]+;", " ", t)


def doc_scan(target: dict) -> dict:
    res = {k: target[k] for k in ("id", "app", "title", "url")}
    try:
        _, ctype, data, final = fetch(target["url"])
        if data[:5] == b"%PDF-" or "pdf" in ctype:
            text, meta = pdf_text(data)
            res.update(meta, format="pdf")
        else:
            text = html_text(data)
            res["format"] = "html"
        norm = re.sub(r"\s+", " ", text).strip()
        res.update(
            ok=True,
            bytes=len(data),
            chars=len(norm),
            text_sha256=hashlib.sha256(norm.encode()).hexdigest(),
            # PDFs: hash the file itself, since extracted text varies across pypdf versions
            content_sha256=hashlib.sha256(data if res["format"] == "pdf" else norm.encode()).hexdigest(),
            keywords={k: len(re.findall(p, norm, re.I)) for k, p in CONFIG["doc_keywords"].items()},
        )
    except Exception as e:  # noqa: BLE001
        res["error"] = f"{type(e).__name__}: {e}"[:160]
    return res


# ------------------------------------------------------------------ diffing
# ------------------------------------------------------------------- watch
def _ver(s: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", s))


def watch_scan(target: dict) -> dict:
    """Read the version of a library that an app's source pins, and compare it
    with the first version that contains a known fix. A pin at or past that
    version shows the app ships the library with the fix, not that it uses it."""
    res = {k: target[k] for k in ("id", "app", "layer", "client", "what", "page", "fixed_from")}
    try:
        _, _, body, _ = fetch(target["url"], limit=2_000_000)
        m = re.search(target["pattern"], body.decode("utf-8", "replace"))
        if not m:
            raise ValueError("version pin not found")
        res.update(ok=True, version=m.group(1), has_fix=_ver(m.group(1)) >= _ver(target["fixed_from"]))
    except Exception as e:  # noqa: BLE001
        res.update(ok=False, error=f"{type(e).__name__}: {e}"[:160])
    return res


PQ_DOC_KEYS = ("post-quantum", "ML-KEM/Kyber", "ML-DSA/Dilithium", "PQXDH", "PQ3", "SPQR", "sntrup")


def diff(prev: dict, cur: dict) -> list[dict]:
    out = []

    def add(kind, target, app, summary, level="info"):
        out.append({"date": TODAY, "kind": kind, "target": target, "app": app, "summary": summary, "level": level})

    old = {r["host"]: r for r in prev.get("tls", [])}
    for r in cur.get("tls", []):
        o = old.get(r["host"])
        if r.get("ok") and o and o.get("ok") and o.get("group") != r.get("group"):
            lvl = "important" if r.get("pq") != o.get("pq") else "notable"
            add("tls", r["host"], r.get("app"), f"Key exchange changed: {o.get('group')} -> {r.get('group')}", lvl)

    old = {r["repo"]: r for r in prev.get("code", [])}
    for r in cur.get("code", []):
        o = old.get(r["repo"])
        if not o:
            continue
        for kind, label in (("pq_kem", "post-quantum KEM"), ("pq_sig", "post-quantum signature")):
            a, b = (o.get(kind) or {}).get("count"), (r.get(kind) or {}).get("count")
            if a is None or b is None or a == b:
                continue
            lvl = "important" if (a == 0) != (b == 0) else "info"
            add("code", r["repo"], r.get("app") or r.get("library"), f"{label} references: {a} -> {b}", lvl)

    old = {r["url"]: r for r in prev.get("web", [])}
    for r in cur.get("web", []):
        o = old.get(r["url"])
        if not (o and o.get("ok") and r.get("ok")):
            continue
        for k, b in r["hits"].items():
            a = o["hits"].get(k, 0)
            if (a == 0) != (b == 0):
                add("web", r["url"], r.get("app"), f"{k} strings in web client: {a} -> {b}", "important")

    old = {r["id"]: r for r in prev.get("docs", [])}
    for r in cur.get("docs", []):
        o = old.get(r["id"])
        if not (o and o.get("ok") and r.get("ok")):
            continue
        moved = [k for k in PQ_DOC_KEYS if o["keywords"].get(k, 0) != r["keywords"].get(k, 0)]
        if moved:
            parts = ", ".join(f"{k} {o['keywords'].get(k, 0)}->{r['keywords'].get(k, 0)}" for k in moved)
            lvl = "important" if any(o["keywords"].get(k, 0) == 0 for k in moved) else "notable"
            add("docs", r["title"], r.get("app"), f"Post-quantum wording changed: {parts}", lvl)
        elif o.get("content_sha256") and r.get("content_sha256") and o["content_sha256"] != r["content_sha256"]:
            add("docs", r["title"], r.get("app"), "Document text changed (no change in post-quantum wording)")
    old = {r["id"]: r for r in prev.get("watch", [])}
    for r in cur.get("watch", []):
        o = old.get(r["id"])
        if not (o and o.get("ok") and r.get("ok")) or o.get("version") == r.get("version"):
            continue
        flip = bool(o.get("has_fix")) != bool(r.get("has_fix"))
        add("watch", r["client"], r.get("app"),
            f"Pinned library version changed: {o.get('version')} -> {r.get('version')}"
            + (f". It now includes: {r['what']}. Needs review." if flip and r.get("has_fix") else ""),
            "important" if flip else "info")
    return out


SITE = "https://shahidur60.github.io/e2ee-pq-tracker/"


def write_feed(changes: list[dict]):
    from xml.sax.saxutils import escape
    items = []
    for i, c in enumerate(changes[:50]):
        title = f"[{c['kind']}] {c.get('app') or ''} {c['target']}: {c['summary']}".strip()
        items.append(
            "<entry>"
            f"<id>{SITE}#change-{c['date']}-{i}-{hashlib.sha1(title.encode()).hexdigest()[:10]}</id>"
            f"<title>{escape(title)}</title><updated>{c['date']}T00:00:00Z</updated>"
            f"<link href=\"{SITE}#changes\"/><summary>{escape(c['summary'])}</summary></entry>")
    feed = ('<?xml version="1.0" encoding="utf-8"?>\n<feed xmlns="http://www.w3.org/2005/Atom">'
            f"<title>E2EE Post-Quantum Tracker: changes</title><id>{SITE}</id>"
            f"<link href=\"{SITE}\"/><link rel=\"self\" href=\"{SITE}feed.xml\"/>"
            f"<updated>{NOW.isoformat(timespec='seconds')}</updated>" + "".join(items) + "</feed>\n")
    (ROOT / "feed.xml").write_text(feed, encoding="utf-8")


# --------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="tls,code,web,docs,watch")
    args = ap.parse_args()
    only = set(args.only.split(","))

    prev = json.loads(LATEST.read_text(encoding="utf-8")) if LATEST.exists() else {}
    cur = dict(prev)  # sections not re-run keep their last result
    cur["generated_at"] = NOW.isoformat(timespec="seconds")

    if "tls" in only:
        exe, ver = openssl_info()
        cur["openssl"] = ver
        if exe and "needs" not in ver:
            cur["tls"] = []
            targets = list(CONFIG["tls_targets"])
            # also test the servers the real Android apps used in the live lab (data/lab/latest.json)
            lab_p = ROOT / "data" / "lab" / "latest.json"
            if lab_p.exists():
                known = {t["host"] for t in targets}
                lab = json.loads(lab_p.read_text(encoding="utf-8"))
                for app, rec in sorted(lab.get("apps", {}).items()):
                    for c in (rec.get("traffic") or {}).get("tls", []):
                        h = c.get("sni") or ""
                        if c.get("category") == "vendor" and h and h not in known and re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", h):
                            known.add(h)
                            targets.append({"host": h, "app": app, "role": "Android app server (seen in lab)"})
            for t in targets:
                r = tls_scan(exe, t["host"])
                r.update(app=t["app"], role=t["role"], checked=TODAY)
                log("tls ", t["host"], r.get("group") or r.get("error"))
                cur["tls"].append(r)
        else:
            log("tls  skipped:", ver)
    if "code" in only:
        cur["code"] = []
        old_code = {r["repo"]: r for r in prev.get("code", [])}
        for t in CONFIG["code_targets"]:
            r = code_scan(t)
            failed = all((r.get(k) or {}).get("count") is None for k in CONFIG["code_patterns"])
            if failed and t["repo"] in old_code:
                # keep the last good result rather than overwrite it with an error
                r = {**old_code[t["repo"]], "stale": True, "last_error": r.get("error") or "code search failed"}
            else:
                r["checked"] = TODAY
            log("code", t["repo"], {k: (r.get(k) or {}).get("count") for k in ("pq_kem", "pq_sig")}, r.get("error", ""))
            cur["code"].append(r)
    if "web" in only:
        cur["web"] = []
        for t in CONFIG["web_targets"]:
            r = web_scan(t)
            r["checked"] = TODAY
            log("web ", t["url"], r.get("hits") or r.get("error"))
            cur["web"].append(r)
    if "docs" in only:
        cur["docs"] = []
        for t in CONFIG["doc_targets"]:
            r = doc_scan(t)
            r["checked"] = TODAY
            log("doc ", t["id"], r.get("keywords") or r.get("error"))
            cur["docs"].append(r)

    if "watch" in only:
        cur["watch"] = []
        old_watch = {r["id"]: r for r in prev.get("watch", [])}
        for t in CONFIG.get("watch_targets", []):
            r = watch_scan(t)
            if not r.get("ok") and t["id"] in old_watch and old_watch[t["id"]].get("ok"):
                r = {**old_watch[t["id"]], "stale": True, "last_error": r.get("error")}
            else:
                r["checked"] = TODAY
            log("watch", t["id"], r.get("version") or r.get("error"))
            cur["watch"].append(r)

    changes = json.loads(CHANGES.read_text(encoding="utf-8")) if CHANGES.exists() else []
    new = diff(prev, cur) if prev else [{
        "date": TODAY, "kind": "baseline", "target": "all", "app": None,
        "summary": "First scan: baseline recorded for every server, repository and document.", "level": "info"}]
    changes = (new + changes)[:1000]

    tls = [r for r in cur.get("tls", []) if r.get("ok")]
    hist = json.loads(HISTORY.read_text(encoding="utf-8")) if HISTORY.exists() else []
    hist = [h for h in hist if h["date"] != TODAY] + [{
        "date": TODAY,
        "tls_scanned": len(tls),
        "tls_pq": sum(1 for r in tls if r.get("pq")),
        "repos_with_pq_kem": sum(1 for r in cur.get("code", []) if (r.get("pq_kem") or {}).get("count")),
        "repos_with_pq_sig": sum(1 for r in cur.get("code", []) if (r.get("pq_sig") or {}).get("count")),
        "docs_mentioning_pq": sum(1 for r in cur.get("docs", []) if r.get("ok") and r["keywords"].get("post-quantum")),
    }]

    LATEST.parent.mkdir(parents=True, exist_ok=True)
    LATEST.write_text(json.dumps(cur, indent=1, ensure_ascii=False), encoding="utf-8")
    CHANGES.write_text(json.dumps(changes, indent=1, ensure_ascii=False), encoding="utf-8")
    HISTORY.write_text(json.dumps(hist[-400:], indent=1), encoding="utf-8")
    write_feed(changes)
    log(f"done: {len(new)} change(s) recorded")


if __name__ == "__main__":
    main()
