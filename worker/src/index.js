// Cloudflare Worker: the only server piece of the tracker.
// POST /scan        -> validates the request, starts the "Live scan" GitHub Action, returns { id }
// GET  /result/:id  -> returns the scan's progress/result file from the scan-results branch
// GET  /health      -> { ok: true }
// The GitHub token lives only here (as a Worker secret); the page never sees it.

const ID_RE = /^\d{8}-[a-z0-9]{10}$/;
const HOST_RE = /^(?=.{4,253}$)(?!-)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$/;
const REPO_RE = /^[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}$/;
const URL_RE = /^https:\/\/[^\s"'<>]{4,500}$/;

function cors(env, req) {
  const origin = req.headers.get("Origin") || "";
  const allowed = (env.ALLOWED_ORIGINS || "").split(",").map((s) => s.trim()).filter(Boolean);
  const ok = allowed.includes(origin) || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);
  return {
    _ok: ok,
    "Access-Control-Allow-Origin": ok ? origin : allowed[0] || "null",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin",
  };
}

const json = (data, status, headers) =>
  new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...headers } });

function gh(env, path, init = {}) {
  return fetch(`https://api.github.com/repos/${env.REPO}${path}`, {
    ...init,
    headers: {
      Authorization: `Bearer ${env.GH_TOKEN}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "e2ee-pq-tracker-worker",
      ...(init.headers || {}),
    },
  });
}

function clean(body) {
  const errors = [];
  const app = String(body.app || "").replace(/[\x00-\x1f<>]/g, "").trim().slice(0, 80);
  if (!app) errors.push("Enter an app name.");
  const hosts = [];
  for (const raw of (Array.isArray(body.hosts) ? body.hosts : []).slice(0, 5)) {
    const h = String(raw).trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0];
    if (!h) continue;
    if (HOST_RE.test(h)) hosts.push(h);
    else errors.push(`"${h.slice(0, 60)}" is not a server name.`);
  }
  const apk = String(body.apk || "").trim();
  if (apk && !URL_RE.test(apk)) errors.push("The APK link must be a direct https:// link.");
  const docs = (Array.isArray(body.docs) ? body.docs : []).map((d) => String(d).trim()).filter(Boolean).slice(0, 3);
  for (const d of docs) if (!URL_RE.test(d)) errors.push("Document links must start with https://.");
  const repo = String(body.repo || "").trim().replace(/^https?:\/\/github\.com\//, "").replace(/\/+$/, "");
  if (repo && !REPO_RE.test(repo)) errors.push("Repository must look like owner/name.");
  return { req: { app, hosts, apk: URL_RE.test(apk) ? apk : "", docs: docs.filter((d) => URL_RE.test(d)), repo: REPO_RE.test(repo) ? repo : "", ai: body.ai !== false }, errors };
}

function newId() {
  const d = new Date();
  const day = `${d.getUTCFullYear()}${String(d.getUTCMonth() + 1).padStart(2, "0")}${String(d.getUTCDate()).padStart(2, "0")}`;
  const bytes = crypto.getRandomValues(new Uint8Array(10));
  const abc = "abcdefghijklmnopqrstuvwxyz0123456789";
  return `${day}-${Array.from(bytes, (b) => abc[b % 36]).join("")}`;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const { _ok: originOk, ...h } = cors(env, req);
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: h });
    if (url.pathname === "/health") return json({ ok: true }, 200, h);

    if (url.pathname === "/scan" && req.method === "POST") {
      // Only the tracker's own page may start scans (other sites would spend our runner minutes).
      if (!originOk) return json({ error: "Scans can only be started from the tracker website." }, 403, h);
      const ip = req.headers.get("CF-Connecting-IP") || "unknown";
      if (env.LIMITER) {
        const { success } = await env.LIMITER.limit({ key: ip });
        if (!success) return json({ error: "Too many scans from your address. Wait a minute and try again." }, 429, h);
      }
      const text = await req.text();
      if (text.length > 4000) return json({ error: "Request too large." }, 413, h);
      let body;
      try { body = JSON.parse(text); } catch { return json({ error: "Bad request." }, 400, h); }
      const { req: scanReq, errors } = clean(body);
      if (errors.length) return json({ error: errors.join(" ") }, 400, h);
      if (!scanReq.hosts.length && !scanReq.apk && !scanReq.repo && !scanReq.ai) return json({ error: "Nothing to scan." }, 400, h);
      const id = newId();
      const r = await gh(env, "/dispatches", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ event_type: "live-scan", client_payload: { id, req: scanReq } }),
      });
      if (r.status !== 204) return json({ error: `Could not start the scan (GitHub ${r.status}).` }, 502, h);
      return json({ id }, 202, h);
    }

    const m = url.pathname.match(/^\/result\/([^/]+)$/);
    if (m && req.method === "GET") {
      const id = m[1];
      if (!ID_RE.test(id)) return json({ error: "Bad scan id." }, 400, h);
      const day = `${id.slice(0, 4)}-${id.slice(4, 6)}-${id.slice(6, 8)}`;
      const r = await gh(env, `/contents/results/${day}/${id}.json?ref=scan-results`, { headers: { Accept: "application/vnd.github.raw+json" } });
      if (r.status === 404) return json({ id, status: "queued" }, 200, h);
      if (!r.ok) return json({ error: `GitHub ${r.status}` }, 502, h);
      return new Response(await r.text(), { status: 200, headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...h } });
    }
    return json({ error: "Not found." }, 404, h);
  },
};
