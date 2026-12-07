/* Live strip: what the tracker is doing right now, and an animated replay of the handshakes the lab recorded.
   Data: data/lab/latest.json, data/scans/latest.json, data/changes.json, and the public GitHub Actions run list. */
(async function () {
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const box = document.getElementById("live");
  if (!box) return;
  const REPO = "Shahidur60/e2ee-pq-tracker";
  const load = (p) => fetch(p, { cache: "no-store" }).then((r) => (r.ok ? r.json() : null)).catch(() => null);
  const [lab, scan, changes, appsData] = await Promise.all([load("data/lab/latest.json"), load("data/scans/latest.json"), load("data/changes.json"), load("data/apps.json")]);
  const names = Object.fromEntries(((appsData && appsData.apps) || []).map((a) => [a.id, a.name]));
  const nm = (id) => (names[id] || id).replace(/ \(.*\)$/, "");
  const LABEL = { pq: "Post-quantum", partial: "Partial", classical: "Classical", unknown: "No result" };

  // ---- what the lab saw: one entry per app-to-server handshake
  const shakes = [], quiet = [], ev = [];
  for (const [id, r] of Object.entries((lab && lab.apps) || {})) {
    const s = r.summary, t = Date.parse((r.run && r.run.started) || lab.generated);
    if (!s || !t) continue;
    const ver = s.version ? ` ${String(s.version).split(" ")[0]}` : "";
    const seen = new Set();
    for (const c of ((r.traffic && r.traffic.tls) || []).filter((c) => c.category === "vendor" && c.sni)) {
      const key = `${c.sni}|${c.pq_selected}`;
      if (seen.has(key)) continue;
      seen.add(key);
      shakes.push({ app: id, host: c.sni, st: c.pq_selected ? "pq" : "classical", proto: c.proto, offered: c.offered, selected: c.selected || "not seen" });
    }
    for (const o of ((r.traffic && r.traffic.other_tcp) || []).slice(0, 1))
      shakes.push({ app: id, host: o.host, st: "unknown", proto: "own protocol", offered: [], selected: "", own: true });
    if (s.ran && !s.app_tls && !s.other_tcp) quiet.push(nm(id));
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

  // ---- the handshake map: apps on the left, their own servers on the right
  const W = 900, ROW = 19, TOP = 34, XA = 250, XS = 560;
  const appIds = [...new Set(shakes.map((h) => h.app))];
  shakes.sort((a, b) => appIds.indexOf(a.app) - appIds.indexOf(b.app));
  shakes.forEach((h, i) => { h.y = TOP + i * ROW + (appIds.indexOf(h.app)) * 8; });
  const appY = Object.fromEntries(appIds.map((id) => { const ys = shakes.filter((h) => h.app === id).map((h) => h.y); return [id, (ys[0] + ys[ys.length - 1]) / 2]; }));
  const H = shakes.length ? shakes[shakes.length - 1].y + 22 : 60;
  const COL = { pq: "var(--st-good)", classical: "var(--st-crit)", unknown: "var(--st-none)" };
  const tipOf = (h) => h.own ? `<strong>${esc(nm(h.app))} → ${esc(h.host)}</strong>Not TLS: the app's own protocol. Its key exchange cannot be read from outside.`
    : `<strong>${esc(nm(h.app))} → ${esc(h.host)}</strong>${esc(h.proto)} · app offered: ${esc(h.offered.join(", "))}<br>Server chose: ${esc(h.selected)} (${LABEL[h.st]})`;
  const map = shakes.length ? `<svg class="hs" viewBox="0 0 ${W} ${H}" role="img" aria-label="Handshakes recorded by the app lab: ${shakes.length} connections from ${appIds.length} Android apps to their own servers">
      <text x="${XA - 14}" y="16" text-anchor="end" class="hs-head">Android app (in our lab)</text><text x="${XS + 14}" y="16" class="hs-head">Its own server · key exchange the server chose</text>
      ${shakes.map((h, i) => { const ya = appY[h.app], m = (XA + XS) / 2;
        return `<path id="hs-p${i}" class="hs-path${h.own ? " own" : ""}" d="M${XA} ${ya} C${m} ${ya} ${m} ${h.y} ${XS} ${h.y}" stroke="${COL[h.st]}" data-tip="${esc(tipOf(h))}"/>`; }).join("")}
      ${appIds.map((id) => `<circle class="hs-app" cx="${XA}" cy="${appY[id]}" r="6"/><text x="${XA - 14}" y="${appY[id] + 4}" text-anchor="end" class="hs-appname">${esc(nm(id))}</text>`).join("")}
      ${shakes.map((h, i) => `<circle id="hs-n${i}" class="hs-node" cx="${XS}" cy="${h.y}" r="5" fill="${COL[h.st]}" data-tip="${esc(tipOf(h))}"/>` +
        `<text x="${XS + 14}" y="${h.y + 4}" class="hs-host">${esc(h.host)}<tspan class="hs-group"> · ${esc(h.own ? "own protocol, not readable" : h.selected)}</tspan></text>`).join("")}
      <circle id="hs-dot" class="hs-dot" r="4.5" cx="-20" cy="-20"/>
    </svg>` : `<p class="muted" style="padding:10px 14px">The first lab run has not finished yet.</p>`;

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
    <div class="hs-wrap" id="hs-wrap">${map}</div>
    <div class="hs-cap" id="hs-cap" aria-live="off"><span class="muted">Replaying what each real Android app sent in the latest lab run…</span></div>
    <div class="live-foot">
      <button type="button" id="live-toggle" class="view-btn" aria-pressed="false">Pause</button>
      <span class="vlegend" style="margin:0"><span><i style="background:var(--st-good)"></i>Post-quantum</span><span><i style="background:var(--st-crit)"></i>Classical</span><span><i style="background:var(--st-none)"></i>Own protocol, not readable</span></span>
      <span id="live-fresh"></span>
    </div>
    <p class="muted small live-note">A replay of the latest daily lab run, not a live wiretap: each line is one connection a real app opened to its own server. Hover a line for details.
      ${quiet.length ? `No connection before sign-in: ${esc(quiet.join(", "))}.` : ""} Scans run daily at 06:17 UTC and the app lab at 07:41 UTC on GitHub's servers.</p>
    <details class="fold live-log"><summary>Full log (${events.length} latest measurements)</summary>
      <div class="live-feed scrollable"><ul>${events.map((e) => `<li><span class="lf-time" data-t="${e.t}"></span><span class="lf-kind">${e.kind}</span><span class="chip s-${e.st}">${LABEL[e.st]}</span><span class="lf-text">${esc(e.text)}</span></li>`).join("")}</ul></div>
    </details>`;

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

  // ---- replay: one handshake at a time, a pulse travels from the app to its server
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;   // then: gentle fades only, no travelling pulse
  const btn = document.getElementById("live-toggle"), cap = document.getElementById("hs-cap"), wrap = document.getElementById("hs-wrap"), dot = document.getElementById("hs-dot");
  let paused = false, hover = false, k = 0;
  btn.addEventListener("click", () => { paused = !paused; btn.textContent = paused ? "Play" : "Pause"; btn.setAttribute("aria-pressed", String(paused)); });
  wrap.addEventListener("mouseenter", () => { hover = true; });
  wrap.addEventListener("mouseleave", () => { hover = false; });
  const ease = (x) => (x < 0.5 ? 2 * x * x : 1 - Math.pow(-2 * x + 2, 2) / 2);
  function fire(i) {
    const h = shakes[i], p = document.getElementById(`hs-p${i}`), n = document.getElementById(`hs-n${i}`);
    if (!p) return;
    p.classList.add("hot");
    cap.style.opacity = 0;
    setTimeout(() => {
      cap.innerHTML = `<span class="chip s-${h.st}">${h.own ? "Not readable" : LABEL[h.st]}</span> <strong>${esc(nm(h.app))}</strong> → <code>${esc(h.host)}</code> ` +
        (h.own ? `<span class="muted">used its own protocol instead of TLS</span>` : `<span class="muted">app offered</span> ${esc(h.offered.join(", "))} <span class="muted">· server chose</span> <strong>${esc(h.selected)}</strong>`);
      cap.style.opacity = 1;
    }, 180);
    const land = () => { n.classList.add("ping"); setTimeout(() => n.classList.remove("ping"), 700); setTimeout(() => p.classList.remove("hot"), 1300); };
    if (still || !dot) { setTimeout(land, 500); return; }
    const len = p.getTotalLength(), t0 = performance.now(), dur = 1000;
    dot.setAttribute("fill", COL[h.st]); dot.style.opacity = 1;
    (function step(now) {
      const x = Math.min(1, (now - t0) / dur), pt = p.getPointAtLength(len * ease(x));
      dot.setAttribute("cx", pt.x); dot.setAttribute("cy", pt.y);
      if (x < 1) requestAnimationFrame(step); else { dot.style.opacity = 0; land(); }
    })(t0);
  }
  if (shakes.length) {
    setTimeout(() => fire(k++ % shakes.length), 600);
    setInterval(() => { if (!paused && !hover && !document.hidden) fire(k++ % shakes.length); }, 2300);
  }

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
