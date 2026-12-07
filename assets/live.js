/* Live strip: what the tracker is doing right now, and a rolling log of its latest measurements.
   Data: data/lab/latest.json, data/scans/latest.json, data/changes.json, and the public GitHub Actions run list. */
(async function () {
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const box = document.getElementById("live");
  if (!box) return;
  const REPO = "Shahidur60/e2ee-pq-tracker";
  const load = (p) => fetch(p, { cache: "no-store" }).then((r) => (r.ok ? r.json() : null)).catch(() => null);
  const [lab, scan, changes, appsData] = await Promise.all([load("data/lab/latest.json"), load("data/scans/latest.json"), load("data/changes.json"), load("data/apps.json")]);
  const names = Object.fromEntries(((appsData && appsData.apps) || []).map((a) => [a.id, a.name]));
  const nm = (id) => names[id] || id;

  // ---- events, newest first
  const ev = [];
  for (const [id, r] of Object.entries((lab && lab.apps) || {})) {
    const s = r.summary, t = Date.parse((r.run && r.run.started) || lab.generated);
    if (!s || !t) continue;
    const ver = s.version ? ` ${String(s.version).split(" ")[0]}` : "";
    if (!s.ran) ev.push({ t, kind: "Lab", st: "unknown", text: `${nm(id)}${ver}: could not run (${s.run_error || "download failed"})` });
    else if (!s.app_tls) ev.push({ t, kind: "Lab", st: "unknown", text: `${nm(id)}${ver}: ran, ${s.other_tcp ? "used its own protocol (not TLS)" : "no connection to its own servers before sign-in"}` });
    else ev.push({ t, kind: "Lab", st: s.app_tls_pq_selected === s.app_tls ? "pq" : s.app_tls_pq_selected ? "partial" : "classical",
      text: `${nm(id)}${ver}: ${s.app_tls_pq_selected} of ${s.app_tls} connections to its own servers used post-quantum` });
    ((r.traffic && r.traffic.tls) || []).filter((c) => c.category === "vendor" && c.sni).forEach((c, i) => ev.push({
      t: t - 1 - i, kind: "Handshake", st: c.pq_selected ? "pq" : "classical",
      text: `${nm(id)} → ${c.sni}: app offered ${c.offered.join(", ") || "nothing readable"}; server chose ${c.selected || "not seen"}` }));
  }
  const st = scan && Date.parse(scan.generated_at);
  if (st) (scan.tls || []).forEach((r, i) => ev.push({ t: st - i, kind: "Scan", st: !r.ok ? "unknown" : r.pq ? "pq" : "classical",
    text: `${r.host} (${nm(r.app)}): ${r.ok ? `server chose ${r.group}` : "no answer"}` }));
  for (const c of Array.isArray(changes) ? changes : []) {
    const t = Date.parse(c.date + "T00:00:00Z");
    if (t) ev.push({ t, kind: "Change", st: c.level === "important" ? "partial" : "unknown", text: `${c.target}: ${c.summary}` });
  }
  ev.sort((a, b) => b.t - a.t);
  const events = ev.slice(0, 80);

  // ---- helpers
  const ago = (t) => { const m = Math.max(0, Math.round((Date.now() - t) / 6e4)); return m < 1 ? "just now" : m < 60 ? `${m} min ago` : m < 2880 ? `${Math.floor(m / 60)} h ${m % 60} min ago` : `${Math.floor(m / 1440)} days ago`; };
  const nextAt = (h, m) => { const n = new Date(); const d = Date.UTC(n.getUTCFullYear(), n.getUTCMonth(), n.getUTCDate(), h, m); return d > Date.now() ? d : d + 864e5; };
  const hms = (ms) => { const s = Math.max(0, Math.floor(ms / 1e3)); return `${String(Math.floor(s / 3600)).padStart(2, "0")}:${String(Math.floor(s / 60) % 60).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`; };
  const LABEL = { pq: "Post-quantum", partial: "Partial", classical: "Classical", unknown: "No result" };

  box.innerHTML = `<div class="live-bar">
      <span class="live-dot" aria-hidden="true"></span><strong id="live-state">Live</strong>
      <span id="live-now" class="live-now"></span>
      <span class="live-times">
        <span>Last app-lab run <b id="live-lab">-</b></span>
        <span>Last server scan <b id="live-scan">-</b></span>
        <span>Next scan in <b id="live-next-scan" class="mono">-</b></span>
        <span>Next lab run in <b id="live-next-lab" class="mono">-</b></span>
      </span>
    </div>
    <div class="live-feed" id="live-feed" tabindex="0" aria-label="Latest measurements, newest first">
      <ul id="live-list">${events.map((e) => `<li><span class="lf-time" data-t="${e.t}"></span><span class="lf-kind">${e.kind}</span><span class="chip s-${e.st}">${LABEL[e.st]}</span><span class="lf-text">${esc(e.text)}</span></li>`).join("") || "<li>No measurements yet.</li>"}</ul>
    </div>
    <div class="live-foot"><button type="button" id="live-toggle" class="view-btn" aria-pressed="false">Pause</button>
      <span class="muted small">${events.length} latest measurements, newest first, on a loop. Scans run daily at 06:17 UTC and the app lab at 07:41 UTC on GitHub's servers; start times can slip by a few minutes.</span>
      <span id="live-fresh"></span></div>`;

  const labT = lab && Date.parse(lab.generated);
  const tick = () => {
    document.getElementById("live-lab").textContent = labT ? ago(labT) : "not yet";
    document.getElementById("live-scan").textContent = st ? ago(st) : "not yet";
    document.getElementById("live-next-scan").textContent = hms(nextAt(6, 17) - Date.now());
    document.getElementById("live-next-lab").textContent = hms(nextAt(7, 41) - Date.now());
  };
  const stamp = () => box.querySelectorAll(".lf-time").forEach((el) => { el.textContent = ago(+el.dataset.t); });
  tick(); stamp();
  setInterval(tick, 1000);
  setInterval(stamp, 60000);

  // ---- rolling log: the top row slides out and goes to the back of the queue
  const list = document.getElementById("live-list"), feed = document.getElementById("live-feed"), btn = document.getElementById("live-toggle");
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  let paused = false, hover = false;   // with reduced motion the log still advances, but steps without sliding
  const setBtn = () => { btn.textContent = paused ? "Play" : "Pause"; btn.setAttribute("aria-pressed", String(paused)); feed.classList.toggle("scrollable", paused); };
  setBtn();
  btn.addEventListener("click", () => { paused = !paused; setBtn(); });
  feed.addEventListener("mouseenter", () => { hover = true; });
  feed.addEventListener("mouseleave", () => { hover = false; });
  feed.addEventListener("focusin", () => { hover = true; });
  feed.addEventListener("focusout", () => { hover = false; });
  setInterval(() => {
    if (paused || hover || document.hidden || list.children.length < 6) return;
    const first = list.firstElementChild, h = first.offsetHeight;
    if (still) { list.appendChild(first); return; }
    list.style.transition = "transform .6s ease"; list.style.transform = `translateY(-${h}px)`;
    setTimeout(() => { list.style.transition = "none"; list.style.transform = "none"; list.appendChild(first); }, 650);
  }, 2800);

  // ---- is a run in progress right now? (public GitHub API, no login; checked every 2 minutes)
  const nowEl = document.getElementById("live-now"), stateEl = document.getElementById("live-state"), fresh = document.getElementById("live-fresh");
  let wasRunning = false;
  async function checkRuns() {
    if (document.hidden) return;
    try {
      const r = await fetch(`https://api.github.com/repos/${REPO}/actions/runs?per_page=8`, { headers: { Accept: "application/vnd.github+json" } });
      if (!r.ok) return;
      const runs = ((await r.json()).workflow_runs || []).filter((x) => /App lab|scan/i.test(x.name));
      const active = runs.filter((x) => x.status === "in_progress" || x.status === "queued");
      box.classList.toggle("running", active.length > 0);
      stateEl.textContent = active.length ? "Running now" : "Live";
      nowEl.innerHTML = active.length ? active.map((x) => `<a href="${esc(x.html_url)}">${esc(x.name)}</a> started ${ago(Date.parse(x.run_started_at || x.created_at))}`).join(" · ") : "";
      if (wasRunning && !active.length) checkFresh();
      wasRunning = active.length > 0;
    } catch (e) { /* offline or rate limited: keep the last state */ }
  }
  async function checkFresh() {
    const [l2, s2] = await Promise.all([load("data/lab/latest.json"), load("data/scans/latest.json")]);
    if ((l2 && lab && l2.generated !== lab.generated) || (s2 && scan && s2.generated_at !== scan.generated_at))
      fresh.innerHTML = `<button type="button" class="fresh-btn" onclick="location.reload()">New results are in · show them</button>`;
  }
  checkRuns();
  setInterval(checkRuns, 120000);
  setInterval(checkFresh, 300000);
})();
