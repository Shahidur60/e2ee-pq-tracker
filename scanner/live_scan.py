"""On-demand scan behind the website's Scan button.

Runs in GitHub Actions (live-scan.yml), started by the Cloudflare Worker with a
repository_dispatch event. One request runs, in order:
  1. TLS      key exchange each named server negotiates (OpenSSL 3.5+)
  2. APK      static scan of the Android app from a direct https link
  3. Code     shallow clone + git grep of a public GitHub repository (optional)
  4. AI       the standardized assessor (agent/spec.json), daily capped
Progress and the final result are written to results/<date>/<id>.json on the
scan-results branch after every step, which the Worker serves to the page.

Local test:  python scanner/live_scan.py --local request.json   (writes ./live-result.json)
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(__file__))
from scan import UA, code_scan, openssl_info, tls_scan  # noqa: E402

BRANCH = "scan-results"
ID_RE = re.compile(r"^\d{8}-[a-z0-9]{10}$")
HOST_RE = re.compile(r"^(?=.{4,253}$)(?!-)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100}$")
BLOCKED_HOST = re.compile(r"(^|\.)(localhost|local|internal|lan|home|corp|test|example|invalid)$")


def clean_request(req: dict) -> tuple[dict, list[str]]:
    """Validate again here: never trust what arrives, even from our own Worker."""
    errs = []
    app = re.sub(r"[\x00-\x1f<>]", "", str(req.get("app") or "")).strip()[:80]
    if not app:
        errs.append("app name is required")
    hosts = []
    for h in (req.get("hosts") or [])[:5]:
        h = str(h).strip().lower().removeprefix("https://").split("/")[0]
        if HOST_RE.match(h) and not BLOCKED_HOST.search(h):
            hosts.append(h)
        else:
            errs.append(f"ignored server name: {h[:60]}")
    apk = str(req.get("apk") or "").strip()
    if apk and not re.match(r"^https://[^\s]{4,500}$", apk):
        errs.append("APK link must be an https URL")
        apk = ""
    docs = [d.strip() for d in (req.get("docs") or [])[:3] if re.match(r"^https://[^\s]{4,500}$", str(d).strip())]
    repo = str(req.get("repo") or "").strip().removeprefix("https://github.com/").strip("/")
    if repo and not REPO_RE.match(repo):
        errs.append("repository must look like owner/name")
        repo = ""
    return {"app": app, "hosts": hosts, "apk": apk, "docs": docs, "repo": repo, "ai": bool(req.get("ai", True))}, errs


class Store:
    """Writes the result file to the scan-results branch with the contents API."""

    def __init__(self, repo: str, token: str, path: str, local: str | None = None):
        self.repo, self.token, self.path, self.local, self.sha = repo, token, path, local, None

    def _api(self, method, url, body=None):
        req = urllib.request.Request(f"https://api.github.com/repos/{self.repo}{url}", method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": f"Bearer {self.token}", "Accept": "application/vnd.github+json",
                                              "User-Agent": UA, "X-GitHub-Api-Version": "2022-11-28"})
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read() or b"{}")

    def ensure_branch(self):
        if self.local:
            return
        try:
            self._api("GET", f"/git/ref/heads/{BRANCH}")
            return
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
        blob = self._api("POST", "/git/blobs", {"content": "Results of on-demand scans from the website's Scan button.\n", "encoding": "utf-8"})
        tree = self._api("POST", "/git/trees", {"tree": [{"path": "README.md", "mode": "100644", "type": "blob", "sha": blob["sha"]}]})
        commit = self._api("POST", "/git/commits", {"message": "Start scan-results branch", "tree": tree["sha"], "parents": []})
        try:
            self._api("POST", "/git/refs", {"ref": f"refs/heads/{BRANCH}", "sha": commit["sha"]})
        except urllib.error.HTTPError as e:
            if e.code != 422:   # 422: another run created it first
                raise

    def put(self, data: dict):
        text = json.dumps(data, indent=1, ensure_ascii=False)
        if self.local:
            open(self.local, "w", encoding="utf-8").write(text)
            return
        for attempt in range(4):
            body = {"message": f"scan {data['id']}: {data['status']}", "branch": BRANCH,
                    "content": base64.b64encode(text.encode()).decode()}
            if self.sha:
                body["sha"] = self.sha
            try:
                self.sha = self._api("PUT", f"/contents/{self.path}", body)["content"]["sha"]
                return
            except urllib.error.HTTPError as e:
                if e.code in (409, 422) and attempt < 3:      # branch moved under us: retry
                    time.sleep(1.5 * (attempt + 1))
                    continue
                raise

    def ai_runs_today(self, day: str) -> int:
        if self.local:
            return 0
        try:
            items = self._api("GET", f"/contents/results/{day}?ref={BRANCH}")
        except urllib.error.HTTPError:
            return 0
        n = 0
        for it in items if isinstance(items, list) else []:
            if it["name"].endswith(".ai"):
                n += 1
        return n

    def mark_ai(self, rid: str, day: str):
        if self.local:
            return
        body = {"message": f"ai run {rid}", "branch": BRANCH, "content": base64.b64encode(b"1").decode()}
        try:
            self._api("PUT", f"/contents/results/{day}/{rid}.ai", body)
        except urllib.error.HTTPError:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--local", help="request JSON file; write result to ./live-result.json instead of GitHub")
    args = ap.parse_args()
    if args.local:
        payload = json.load(open(args.local, encoding="utf-8"))
        payload.setdefault("id", dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d") + "-localtest0")
    else:
        payload = json.loads(os.environ["SCAN_PAYLOAD"])
    rid = str(payload.get("id", ""))
    if not ID_RE.match(rid):
        sys.exit("bad scan id")
    day = f"{rid[:4]}-{rid[4:6]}-{rid[6:8]}"
    req, notes = clean_request(payload.get("req") or {})
    store = Store(os.environ.get("GITHUB_REPOSITORY", ""), os.environ.get("GITHUB_TOKEN", ""),
                  f"results/{day}/{rid}.json", local="live-result.json" if args.local else None)
    store.ensure_branch()

    now = lambda: dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")  # noqa: E731
    res = {"id": rid, "status": "running", "started": now(), "request": req, "notes": notes,
           "run_url": f"https://github.com/{os.environ.get('GITHUB_REPOSITORY', '')}/actions/runs/{os.environ.get('GITHUB_RUN_ID', '')}",
           "steps": {"tls": {"status": "pending" if req["hosts"] else "skipped"},
                     "apk": {"status": "pending" if req["apk"] else "skipped"},
                     "code": {"status": "pending" if req["repo"] else "skipped"},
                     "rules": {"status": "pending"},
                     "ai": {"status": "pending" if req["ai"] else "skipped"}}}
    if not req["app"]:
        res.update(status="error", error="; ".join(notes))
        store.put(res)
        return
    store.put(res)
    scans: dict = {}

    def step(name, fn):
        res["steps"][name] = {"status": "running", "started": now()}
        store.put(res)
        try:
            out = fn()
            res["steps"][name] = {"status": "done", "finished": now(), "result": out}
        except Exception as e:  # noqa: BLE001
            res["steps"][name] = {"status": "error", "finished": now(), "error": f"{type(e).__name__}: {e}"[:200]}
        store.put(res)
        return res["steps"][name].get("result")

    if req["hosts"]:
        exe, ver = openssl_info()
        res["openssl"] = ver
        scans["tls"] = step("tls", lambda: [{**tls_scan(exe, h), "checked": now()} for h in req["hosts"]])
    if req["apk"]:
        from apk_scan import scan_apk
        scans["apk"] = step("apk", lambda: scan_apk(req["apk"], UA))
    if req["repo"]:
        step("code", lambda: code_scan({"repo": req["repo"]}))
    # Free rule-based assessment: always runs, no AI, no cost
    import agent as _agent
    import rules_assess
    apps = json.load(open(os.path.join(os.path.dirname(__file__), "..", "data", "apps.json"), encoding="utf-8"))["apps"]
    key = req["app"].lower()
    app_id = next((a["id"] for a in apps if a["id"] == key or a["name"].lower() == key), None) or next((a["id"] for a in apps if a["name"].lower().startswith(key)), None)
    step("rules", lambda: rules_assess.run(req["app"], app_id, req["docs"], scans, _agent.collect, _agent.verify))
    if req["ai"]:
        from agent import SPEC
        cap = SPEC["limits"]["daily_ai_runs"]
        if not os.environ.get("ANTHROPIC_API_KEY"):
            res["steps"]["ai"] = {"status": "skipped", "reason": "The AI assessor is not configured yet (no API key)."}
        elif store.ai_runs_today(day) >= cap:
            res["steps"]["ai"] = {"status": "skipped", "reason": f"Daily limit of {cap} AI assessments reached. Try again tomorrow (UTC)."}
        else:
            store.mark_ai(rid, day)
            import agent

            def progress(sub, data):
                res["steps"]["ai"] = {"status": "running", "substep": sub, "started": res["steps"]["ai"].get("started", now())}
                store.put(res)
            res["steps"]["ai"] = {"status": "running", "started": now()}
            out = agent.run(req["app"], req["docs"], scans, req["hosts"], progress)
            res["steps"]["ai"] = {"status": "done" if out.get("ok") else "error", "finished": now(), "result": out,
                                  **({"error": out.get("error")} if not out.get("ok") else {})}
        store.put(res)
    res.update(status="done", finished=now())
    store.put(res)


if __name__ == "__main__":
    main()
