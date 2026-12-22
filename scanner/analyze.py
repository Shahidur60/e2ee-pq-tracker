#!/usr/bin/env python3
"""Longitudinal and matched client-server analysis of the tracker's own data.

Reads every past version of data/lab/latest.json and data/scans/latest.json
from git history (one snapshot per day, the newest commit of each day) and
writes data/analysis.json.

What it computes
  1. Matched pairs. Every connection a real Android app opened to its own
     vendor's servers (lab) is joined with our own handshake to the SAME host
     on the nearest scan day (scan). Each pair falls in one class:
       negotiated   app offered a post-quantum group and the server chose it
       app_gap      server accepts post-quantum (scan) but the app did not offer it
       server_gap   app offered post-quantum but the server chose a classical group
       classical    app did not offer it and the server does not accept it
       unmatched    app did not offer it and we have no scan of that host
     The unit is stated with every number: connection-day, (app, host) pair, or app.
  2. Transitions. Days on which an app's behaviour changed, with the app
     version before and after.
  3. Stability. How repeatable one 90-second run is: the share of days on which
     an app's class matches its usual class for that app version, and how much
     the set of contacted hosts overlaps between consecutive days.
  4. Code versus behaviour. Apps whose APK contains post-quantum code names
     compared with apps that actually used post-quantum key exchange.
  5. Infrastructure. The network operator (ASN) of each vendor host, so shared
     CDN infrastructure is not counted as independent adoption.

Usage: python scanner/analyze.py [--no-asn]
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import re
import math
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "data" / "analysis.json"
LAB = "data/lab/latest.json"
SCAN = "data/scans/latest.json"


def log(*a):
    print(*a, file=sys.stderr, flush=True)


def git(*args) -> str:
    p = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return p.stdout


def snapshots(path: str, day_of) -> dict:
    """{day: parsed file}, the newest commit of each day."""
    out = {}
    f = ROOT / path
    if f.exists():  # today's file may not be committed yet
        d = json.loads(f.read_text(encoding="utf-8"))
        if day_of(d):
            out[day_of(d)[:10]] = d
    for line in git("log", "--format=%H %cI", "--", path).splitlines():
        sha, when = line.split()
        try:
            d = json.loads(git("show", f"{sha}:{path}"))
        except ValueError:
            continue
        day = (day_of(d) or when)[:10]
        out.setdefault(day, d)  # log is newest first
    return out


def wilson(k: int, n: int, z: float = 1.96):
    """Wilson 95% score interval for a proportion; sound for small n."""
    if not n:
        return None
    p = k / n
    den = 1 + z * z / n
    mid = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return [round(max(0.0, mid - half), 3), round(min(1.0, mid + half), 3)]


def asn_of(ip: str, cache: dict) -> dict:
    """Origin ASN of an IPv4 address from Team Cymru's public DNS zone, over DNS-over-HTTPS."""
    if ip in cache:
        return cache[ip]
    res = {"asn": None, "operator": None}
    try:
        def txt(name):
            req = urllib.request.Request(f"https://dns.google/resolve?name={name}&type=TXT",
                                         headers={"User-Agent": "e2ee-pq-tracker"})
            with urllib.request.urlopen(req, timeout=15) as r:
                ans = json.loads(r.read()).get("Answer") or []
            return ans[0]["data"].strip('"') if ans else ""
        rev = ".".join(reversed(ip.split(".")))
        a = txt(f"{rev}.origin.asn.cymru.com")  # "32934 | 57.144.0.0/14 | US | arin | 2021-..."
        if a:
            asn = a.split("|")[0].strip().split()[0]
            name = txt(f"AS{asn}.asn.cymru.com")  # "32934 | US | arin | 2004-.. | FACEBOOK, US"
            res = {"asn": int(asn), "operator": name.split("|")[-1].strip() if name else None}
    except Exception as e:  # noqa: BLE001
        res["error"] = f"{type(e).__name__}: {e}"[:120]
    cache[ip] = res
    return res


def app_class(offered: int, total: int) -> str:
    if not total:
        return "no_vendor_tls"
    return "all" if offered == total else ("some" if offered else "none")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-asn", action="store_true")
    args = ap.parse_args()

    labs = snapshots(LAB, lambda d: d.get("started") or d.get("generated"))
    scans = snapshots(SCAN, lambda d: d.get("generated_at"))
    days = sorted(labs)
    scan_days = sorted(scans)
    log(f"lab days {len(days)}, scan days {len(scan_days)}")

    # ---- server scan: host -> {day: accepts_pq}
    server = collections.defaultdict(dict)
    for day, s in scans.items():
        for r in s.get("tls", []):
            if r.get("ok"):
                server[r["host"]][day] = {"pq": bool(r.get("pq")), "group": r.get("group")}

    def server_on(host: str, day: str):
        """Scan result for host on the nearest scan day (ties go to the earlier day)."""
        got = server.get(host)
        if not got:
            return None
        d0 = dt.date.fromisoformat(day)
        best = min(got, key=lambda x: (abs((dt.date.fromisoformat(x) - d0).days), x))
        return {**got[best], "scan_day": best, "gap_days": abs((dt.date.fromisoformat(best) - d0).days)}

    # ---- lab: one row per vendor connection per day
    conns, per_app_day, not_tls = [], {}, collections.defaultdict(set)
    for day in days:
        for app, rec in (labs[day].get("apps") or {}).items():
            if rec.get("carried_from"):
                continue  # result copied from an earlier run, not measured that day
            s = rec.get("summary") or {}
            if not s.get("ran"):
                continue
            tr = rec.get("traffic") or {}
            mine = [c for c in tr.get("tls", []) if c.get("category") == "vendor"]
            for c in tr.get("other_tcp", []):
                not_tls[app].add(day)
            off = sum(1 for c in mine if c.get("pq_offered"))
            per_app_day[(app, day)] = {"version": s.get("version"), "vendor_tls": len(mine), "pq_offered": off,
                                       "pq_selected": sum(1 for c in mine if c.get("pq_selected")),
                                       "class": app_class(off, len(mine)),
                                       "hosts": sorted({c.get("sni") for c in mine if c.get("sni")}),
                                       "pq_code": s.get("pq_code") or [],
                                       "other_tcp": len(tr.get("other_tcp", []))}
            for c in mine:
                sv = server_on(c.get("sni") or "", day)
                if c.get("pq_offered") and c.get("pq_selected"):
                    cls = "negotiated"
                elif c.get("pq_offered"):
                    cls = "server_gap"
                elif sv is None:
                    cls = "unmatched"
                else:
                    cls = "app_gap" if sv["pq"] else "classical"
                conns.append({"day": day, "app": app, "version": s.get("version"), "host": c.get("sni"), "ip": c.get("ip"),
                              "proto": c.get("proto"), "offered": c.get("offered"), "selected": c.get("selected"), "stack": c.get("stack") or "",
                              "app_offered_pq": bool(c.get("pq_offered")), "negotiated_pq": bool(c.get("pq_selected")),
                              "server_accepts_pq": None if sv is None else sv["pq"],
                              "server_scan_day": None if sv is None else sv["scan_day"], "class": cls})
    apps = sorted({a for a, _ in per_app_day})
    CLASSES = ("negotiated", "app_gap", "server_gap", "classical", "unmatched")

    # ---- 1. matched pairs
    def tally(rows):
        c = collections.Counter(r["class"] for r in rows)
        return {k: c.get(k, 0) for k in CLASSES} | {"total": len(rows)}

    last = days[-1]
    today = [r for r in conns if r["day"] == last]
    pair_today = {}
    for r in today:  # one row per (app, host, did the app offer PQ)
        pair_today[(r["app"], r["host"], r["app_offered_pq"])] = r
    matched = {
        "unit_note": "connection-day = one distinct (app, protocol, host, offered groups, selected group) signature on one day, as the lab records them (repeated identical connections on a day count once); pair = one (app, host, offered or not) on the latest day",
        "all_days_connection_days": tally(conns),
        "latest_day": last,
        "latest_day_connections": tally(today),
        "latest_day_pairs": tally(list(pair_today.values())),
        "by_app_latest": {a: tally([r for r in today if r["app"] == a]) for a in apps if any(r["app"] == a for r in today)},
        "by_app_all_days": {a: tally([r for r in conns if r["app"] == a]) for a in apps if any(r["app"] == a for r in conns)},
    }
    scanned = [r for r in conns if r["server_accepts_pq"] is not None]
    k = sum(1 for r in scanned if r["server_accepts_pq"])
    k2 = sum(1 for r in conns if r["app_offered_pq"])
    # Counts only. Connection-days are repeated measurements of a few apps and operators, so they are
    # not independent samples and we report no confidence intervals on them (see "sensitivity" below).
    matched["server_accepts_pq_share"] = {"k": k, "n": len(scanned), "unit": "connection-days with a scan"}
    matched["app_offers_pq_share"] = {"k": k2, "n": len(conns), "unit": "connection-days"}
    matched["classes"] = {
        "negotiated": "the app offered a post-quantum group and the server selected it",
        "app_gap": "the app offered none; our own handshake to the same host on the nearest scan day was accepted with a post-quantum group",
        "server_gap": "the app offered a post-quantum group; the server selected a classical one",
        "classical": "the app offered none and the same host did not accept one from us either",
        "unmatched": "the app offered none and we have no scan of that host",
        "rule": "every connection-day is in exactly one class; the five counts add up to the total",
    }
    assert sum(matched["all_days_connection_days"][c] for c in CLASSES) == len(conns)
    # which TLS library sent the hello (recorded from 2026-12-23 on; earlier days are blank)
    matched["by_stack"] = {st: tally([r for r in conns if r["stack"] == st]) for st in sorted({r["stack"] for r in conns if r["stack"]})}
    matched["stack_note"] = "conscrypt-platform = Android's built-in TLS library; conscrypt-bundled = a newer copy shipped inside the app; fizz = Meta's own library; boringssl-app = the app's own BoringSSL (e.g. libsignal-net); chromium = WebView/Cronet"

    # ---- app level, latest day
    measurable = [a for a in apps if per_app_day.get((a, last), {}).get("vendor_tls")]
    app_level = {
        "latest_day": last,
        "apps_run": sorted(a for a in apps if (a, last) in per_app_day),
        "measurable": measurable,
        "not_measurable": {a: ("own protocol, not TLS" if per_app_day[(a, last)]["other_tcp"] else "no connection to its own servers before sign-in")
                           for a in apps if (a, last) in per_app_day and a not in measurable},
        "class": {a: per_app_day[(a, last)]["class"] for a in measurable},
    }
    n = len(measurable)
    for cls in ("all", "some", "none"):
        kk = sum(1 for a in measurable if per_app_day[(a, last)]["class"] == cls)
        app_level[f"n_{cls}"] = {"k": kk, "n": n}

    # ---- 2. transitions
    transitions = []
    for a in apps:
        prev = None
        for day in days:
            cur = per_app_day.get((a, day))
            if not cur or not cur["vendor_tls"]:
                continue
            if prev and prev[1]["class"] != cur["class"]:
                transitions.append({"app": a, "from_day": prev[0], "to_day": day, "from_class": prev[1]["class"], "to_class": cur["class"],
                                    "from_version": prev[1]["version"], "to_version": cur["version"],
                                    "version_changed": prev[1]["version"] != cur["version"],
                                    "from": f"{prev[1]['pq_offered']} of {prev[1]['vendor_tls']}", "to": f"{cur['pq_offered']} of {cur['vendor_tls']}"})
            prev = (day, cur)
    # a transition that flips back within the same version is run-to-run noise, not a migration
    for t in transitions:
        back = [u for u in transitions if u["app"] == t["app"] and u["from_class"] == t["to_class"] and u["to_class"] == t["from_class"]]
        t["kind"] = "migration" if t["version_changed"] and not back else "run-to-run variation"

    # ---- 3. stability
    stability = {}
    for a in apps:
        seq = [(d, per_app_day[(a, d)]) for d in days if (a, d) in per_app_day and per_app_day[(a, d)]["vendor_tls"]]
        if len(seq) < 2:
            continue
        by_ver = collections.defaultdict(list)
        for d, x in seq:
            by_ver[x["version"]].append(x["class"])
        agree = sum(max(collections.Counter(v).values()) for v in by_ver.values())
        jac = []
        for (d1, x1), (d2, x2) in zip(seq, seq[1:]):
            s1, s2 = set(x1["hosts"]), set(x2["hosts"])
            if s1 | s2:
                jac.append(len(s1 & s2) / len(s1 | s2))
        stability[a] = {"days": len(seq), "versions": len(by_ver),
                        "class_agreement_within_version": round(agree / len(seq), 3),
                        "host_set_jaccard_mean": round(sum(jac) / len(jac), 3) if jac else None}
    tot = sum(v["days"] for v in stability.values())
    stability_overall = round(sum(v["class_agreement_within_version"] * v["days"] for v in stability.values()) / tot, 3) if tot else None

    # ---- 4. code versus behaviour (latest day, every app whose APK was scanned)
    code = {}
    for a, rec in (labs[last].get("apps") or {}).items():
        s = rec.get("summary") or {}
        if not s.get("apk_ok"):
            continue
        d = per_app_day.get((a, last)) or {}
        code[a] = {"pq_code_names": s.get("pq_code") or [], "has_pq_code": bool(s.get("pq_code")),
                   "used_pq_key_exchange": bool(d.get("pq_offered")), "measurable": bool(d.get("vendor_tls"))}
    code_summary = {
        "apks_scanned": len(code),
        "with_pq_code": sum(1 for v in code.values() if v["has_pq_code"]),
        "with_pq_code_and_measurable": sum(1 for v in code.values() if v["has_pq_code"] and v["measurable"]),
        "with_pq_code_measurable_and_used": sum(1 for v in code.values() if v["has_pq_code"] and v["measurable"] and v["used_pq_key_exchange"]),
        "note": "A code name in the APK shows a library is bundled, not that the app uses it.",
    }

    # ---- 5. infrastructure
    prev = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else {}
    cache = dict(prev.get("asn_cache") or {})
    infra = {}
    if not args.no_asn:
        for r in today:
            if r.get("ip") and ":" not in r["ip"]:
                infra[r["host"]] = {"app": r["app"], "ip": r["ip"], **asn_of(r["ip"], cache)}
    ops = collections.defaultdict(set)
    for h, v in infra.items():
        ops[v.get("operator") or "unknown"].add(h)

    # ---- 5b. sensitivity: does the headline hold when one app, or one operator, is left out?
    def op_name(ip):
        if args.no_asn or not ip or ":" in ip:
            return "unknown"
        o = (asn_of(ip, cache).get("operator") or "unknown")
        return re.split(r"[ ,]", o)[0] or "unknown"
    for r in conns:
        r["operator"] = op_name(r.get("ip"))

    def headline(rows):
        t = tally(rows)
        gap = t["app_gap"] + t["server_gap"] + t["classical"]  # matched, not post-quantum
        return {**t, "app_offered": sum(1 for r in rows if r["app_offered_pq"]),
                "non_pq_matched": gap, "app_gap_share_of_non_pq": round(t["app_gap"] / gap, 3) if gap else None}
    op_list = sorted({r["operator"] for r in conns})
    sensitivity = {
        "note": "Descriptive only. Independent units are apps and operators, not connection-days.",
        "all": headline(conns),
        "by_operator": {o: headline([r for r in conns if r["operator"] == o]) for o in op_list},
        "leave_one_app_out": {a: headline([r for r in conns if r["app"] != a]) for a in apps if any(r["app"] == a for r in conns)},
        "leave_one_operator_out": {o: headline([r for r in conns if r["operator"] != o]) for o in op_list},
        # one vote per app: is the app's most common non-post-quantum class "app_gap"?
        "apps_where_app_gap_dominates": sorted(a for a in apps if (lambda t: t["app_gap"] > 0 and t["app_gap"] >= t["classical"] + t["server_gap"])(tally([r for r in conns if r["app"] == a]))),
        "apps_with_any_server_gap": sorted({r["app"] for r in conns if r["class"] == "server_gap"}),
        "apps_with_any_non_pq": sorted({r["app"] for r in conns if r["class"] in ("app_gap", "server_gap", "classical")}),
    }

    # ---- 6. web clients: on which days did the downloaded scripts contain post-quantum names?
    web = collections.defaultdict(list)
    for day in scan_days:
        for w in scans[day].get("web", []):
            if w.get("ok"):
                hits = {k: v for k, v in (w.get("hits") or {}).items() if v}
                web[w.get("app")].append({"day": day, "hits": hits, "scripts": w.get("scripts_scanned")})
    web_summary = {a: {"days": len(v), "days_with_pq_names": sum(1 for x in v if x["hits"]),
                       "first_day_with_pq_names": next((x["day"] for x in v if x["hits"]), None),
                       "pq_days": [x for x in v if x["hits"]]} for a, v in web.items()}

    out = {
        "generated": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "lab_days": days, "scan_days": scan_days,
        "missing_lab_days": [str(dt.date.fromisoformat(days[0]) + dt.timedelta(days=i))
                             for i in range((dt.date.fromisoformat(days[-1]) - dt.date.fromisoformat(days[0])).days + 1)
                             if str(dt.date.fromisoformat(days[0]) + dt.timedelta(days=i)) not in labs],
        "matched": matched, "sensitivity": sensitivity, "app_level": app_level, "transitions": transitions,
        "stability": {"overall_class_agreement": stability_overall, "by_app": stability},
        "web_clients": web_summary,
        "code_vs_behaviour": {"summary": code_summary, "by_app": code},
        "infrastructure": {"hosts": infra, "operators": {k: sorted(v) for k, v in sorted(ops.items())}},
        "timeline": {a: [{"day": d, **{k: per_app_day[(a, d)][k] for k in ("version", "vendor_tls", "pq_offered", "pq_selected", "class")}}
                         for d in days if (a, d) in per_app_day] for a in apps},
        "connections_latest_day": today,
        "asn_cache": cache,
    }
    OUT.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    log(f"wrote {OUT.relative_to(ROOT)}: {len(conns)} connection-days, {len(transitions)} transitions")


if __name__ == "__main__":
    main()
