/* Live lab: renders data/lab/latest.json (scanner/lab.py) into #lab. */
(async function () {
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const $ = (id) => document.getElementById(id);
  const load = (p) => fetch(p, { cache: "no-store" }).then((r) => (r.ok ? r.json() : null)).catch(() => null);
  const [lab, appsData, scan] = await Promise.all([load("data/lab/latest.json"), load("data/apps.json"), load("data/scans/latest.json")]);
  const box = $("lab-body");
  const names = Object.fromEntries(((appsData && appsData.apps) || []).map((a) => [a.id, a.name]));
  const chip = (cls, text, title) => `<span class="chip s-${cls}"${title ? ` title="${esc(title)}"` : ""}>${esc(text)}</span>`;

  // ---- countdown to Chrome's P-256 CA distrust
  const deadline = Date.parse((lab && lab.chrome_p256_distrust) || "2027-03-15T00:00:00Z");
  const tick = () => {
    const ms = Math.max(0, deadline - Date.now());
    const d = Math.floor(ms / 864e5), h = Math.floor(ms / 36e5) % 24, m = Math.floor(ms / 6e4) % 60, s = Math.floor(ms / 1e3) % 60;
    const el = $("lab-countdown");
    if (el) el.textContent = `${d} days, ${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
  };

  if (!lab) {
    box.innerHTML = `<p class="muted">The first lab run has not finished yet. Results appear here after the daily run.</p>`;
    return;
  }
  const apps = Object.entries(lab.apps);
  const measured = apps.filter(([, r]) => r.summary);
  const chains = lab.chains || {};
  const chainVals = Object.values(chains).filter((c) => !c.error);
  const p256 = chainVals.filter((c) => c.p256_ca).length;
  const ran = measured.filter(([, r]) => r.summary.ran).length;
  const conns = measured.reduce((n, [, r]) => n + r.summary.app_tls, 0);
  const pqSel = measured.reduce((n, [, r]) => n + r.summary.app_tls_pq_selected, 0);

  const tiles = [
    ["Apps downloaded and run today", ran, measured.length, "Official APKs, launched in an Android emulator with no account"],
    ["App connections that used post-quantum key exchange", pqSel, conns, "TLS/QUIC connections the apps opened, server's choice"],
    ["App servers whose certificate chain has a P-256 CA key", p256, chainVals.length, `Chrome blocks these from 15 Mar 2027`],
  ];
  let h = `<div class="tiles">${tiles.map(([l, n, d, sub]) => `<div class="tile"><div class="label">${esc(l)}</div><div class="value">${n} <small>of ${d}</small></div><div class="sub">${esc(sub)}</div></div>`).join("")}
    <div class="tile"><div class="label">Until Chrome stops trusting P-256 CA keys</div><div class="value lab-cd" id="lab-countdown"></div><div class="sub">15 March 2027, 00:00 UTC. Affects server certificates (L1) only, not end-to-end keys.</div></div></div>`;

  // ---- web app vs Android app, read together
  const webBy = {};
  for (const r of (scan && scan.tls) || []) {
    if (!/^web/.test(r.role || "") || !r.ok) continue;      // browser versions only (not project sites or backends)
    (webBy[r.app] = webBy[r.app] || []).push(r);
  }
  const webState = (id) => {
    const w = webBy[id];
    if (!w) return { s: "none", html: '<span class="muted">no web app</span>' };
    const pq = w.every((r) => r.pq);
    return { s: pq ? "pq" : "classical", html: w.map((r) => `${chip(r.pq ? "pq" : "classical", r.pq ? "Post-quantum" : "Classical")} <span class="muted small"><code>${esc(r.host)}</code> ${esc(r.group)}</span>`).join("<br>") };
  };
  const androidState = (r) => {
    if (!r || r.not_measured) return { s: "na", html: `<span class="muted">${esc((r && r.not_measured) || "not measured")}</span>` };
    const s = r.summary;
    if (!s.ran) return { s: "notrun", html: `<span class="muted">did not run (${esc(s.run_error || "download failed")})</span>` };
    if (!s.app_tls) return s.other_tcp ? { s: "other", html: chip("unknown", "Own protocol only", "Only non-TLS connections: key exchange not visible from outside") } : { s: "quiet", html: '<span class="muted">no connection to its own servers before sign-in</span>' };
    const st = s.app_tls_pq_selected === s.app_tls ? "pq" : s.app_tls_pq_selected ? "some" : "classical";
    // servers our own scan found post-quantum-capable, but the app did not ask for it
    const scanHost = Object.fromEntries(((scan && scan.tls) || []).filter((x) => x.ok).map((x) => [x.host, x]));
    const notAsked = ((r.traffic && r.traffic.tls) || []).filter((c) => c.category === "vendor" && !c.pq_offered && scanHost[c.sni] && scanHost[c.sni].pq).map((c) => c.sni);
    if (notAsked.length) {
      const base = `${chip(st === "pq" ? "pq" : st === "some" ? "partial" : "classical", `${s.app_tls_pq_selected} of ${s.app_tls} post-quantum`)}`;
      return { s: st, html: `${base}<div class="small">Server supports post-quantum, but the app did not ask for it: <code>${notAsked.map(esc).join("</code>, <code>")}</code></div>` };
    }
    return { s: st, html: `${chip(st === "pq" ? "pq" : st === "some" ? "partial" : "classical", `${s.app_tls_pq_selected} of ${s.app_tls} post-quantum`)}${s.other_tcp ? ` <span class="muted small">+ ${s.other_tcp} non-TLS</span>` : ""}` };
  };
  const together = (w, a) => {
    const web = { pq: "the web app is post-quantum", classical: "the web app is not post-quantum", none: "there is no web app to test" }[w];
    const and = {
      pq: "the Android app is post-quantum on every connection",
      some: "the Android app is post-quantum on only some connections",
      classical: "the Android app's connections are not post-quantum",
      other: "the Android app uses its own protocol, which cannot be read from outside",
      quiet: "the Android app did not contact its own servers before sign-in",
      notrun: "the Android app could not be run",
      na: "the Android app is not available to test",
    }[a];
    const tag = w === "pq" && a === "pq" ? ["pq", "Both"] : w === "pq" && ["classical", "some"].includes(a) ? ["partial", "Web only"]
      : w !== "pq" && a === "pq" ? ["partial", "Android only"] : w !== "pq" && a === "classical" ? ["classical", "Neither"] : ["unknown", "Incomplete"];
    return `${chip(tag[0], tag[1])} <span class="small">${esc(web[0].toUpperCase() + web.slice(1))}; ${esc(and)}.</span>`;
  };
  const ids = [...new Set([...Object.keys(lab.apps), ...Object.keys(webBy)])];
  h += `<h3>Web app vs Android app</h3><p class="muted small">Two separate measurements of the outer TLS connection (L1), read together. <strong>Web app</strong>: our daily scan connects to the browser version's server.
    <strong>Android app</strong>: the real app, run in the lab, and the key exchange its servers picked. Neither shows the end-to-end encryption inside.</p>
    <div class="table-scroll"><table class="plain lab"><thead><tr><th>App</th><th>Web app (browser)</th><th>Android app (real client)</th><th>Together</th></tr></thead><tbody>`;
  for (const id of ids) {
    const w = webState(id), a = androidState(lab.apps[id]);
    h += `<tr><td><strong>${esc(names[id] || id)}</strong></td><td>${w.html}</td><td>${a.html}</td><td>${together(w.s, a.s)}</td></tr>`;
  }
  h += `</tbody></table></div><h3>Android app details</h3>`;

  // ---- per-app table
  const signTxt = (keys) => keys.map((k) => {
    const weak = /(RSA|DSA) (512|768|1024)\b/.test(k.key);
    return `${weak ? chip("classical", k.key, "Too short even without a quantum computer: RSA-896 has been factored") : esc(k.key)} <span class="muted small">(${esc(k.schemes.join(", "))})</span>`;
  }).join("<br>");
  h += `<div class="table-scroll"><table class="plain lab"><thead><tr><th>App</th><th>Ran?</th><th>Connections to the app's own servers</th><th>Other protocols</th><th>APK signing key</th><th>P-256 CA chain</th><th>Post-quantum names in the code <span class="muted small">(often from bundled crypto libraries; not proof of use)</span></th></tr></thead><tbody>`;
  for (const [id, r] of measured) {
    const s = r.summary;
    const conn = s.app_tls
      ? `${s.app_tls_pq_selected === s.app_tls ? chip("pq", `${s.app_tls_pq_selected} of ${s.app_tls} post-quantum`) : s.app_tls_pq_selected ? chip("partial", `${s.app_tls_pq_selected} of ${s.app_tls} post-quantum`) : chip("classical", `0 of ${s.app_tls} post-quantum`)}
         <div class="muted small">app offered post-quantum on ${s.app_tls_pq_offered} of ${s.app_tls}</div>`
      : `<span class="muted">${s.ran ? "no TLS seen" : "-"}</span>`;
    const other = s.other_tcp ? chip("unknown", `${s.other_tcp} non-TLS`, "TCP connections that never started TLS: the app's own protocol (e.g. MTProto, Noise). Their key exchange cannot be read from outside.") : `<span class="muted">none</span>`;
    const p = s.p256_ca_hosts && s.p256_ca_hosts.length ? chip("classical", `${s.p256_ca_hosts.length} server${s.p256_ca_hosts.length > 1 ? "s" : ""}`, s.p256_ca_hosts.join(", ")) : `<span class="muted">${s.app_tls ? "none" : "-"}</span>`;
    const code = s.pq_code.length ? s.pq_code.map((t) => `<span class="pill">${esc(t)}</span>`).join(" ") : `<span class="muted">none</span>`;
    h += `<tr><td><strong>${esc(names[id] || id)}</strong><div class="muted small">${esc(s.version || "")} · ${r.source.url ? `<a href="${esc(r.source.url)}">${esc(r.source.kind)}</a>` : esc(r.source.kind)}</div></td>
      <td>${s.ran ? '<span class="yes">Yes</span>' : `<span class="no">No</span><div class="muted small">${esc(s.run_error || (s.apk_ok ? "did not start" : "download failed"))}</div>`}</td>
      <td>${conn}</td><td>${other}</td><td class="small">${s.apk_ok ? signTxt(s.signing_keys) : "-"}</td><td>${p}</td><td class="small">${code}</td></tr>`;
  }
  h += `</tbody></table></div>`;
  const skipped = apps.filter(([, r]) => r.not_measured);
  if (skipped.length) h += `<p class="muted small">Not measured: ${skipped.map(([id, r]) => `${esc(names[id] || id)} (${esc(r.not_measured)})`).join(" · ")}</p>`;

  // ---- connection details
  h += `<details class="lab-detail"><summary>Every connection the apps opened</summary>`;
  for (const [id, r] of measured) {
    const t = (r.traffic && r.traffic.tls) || [];
    const o = (r.traffic && r.traffic.other_tcp) || [];
    if (!t.length && !o.length) continue;
    h += `<h4>${esc(names[id] || id)}</h4><div class="table-scroll"><table class="plain small"><thead><tr><th>Server</th><th>Protocol</th><th>App offered</th><th>Server chose</th><th>Certificate chain</th></tr></thead><tbody>`;
    for (const c of t) {
      const ch = chains[`${c.sni}:${c.port || 443}`];
      const chainTxt = ch ? (ch.error ? esc(ch.error) : `${ch.chain.map((x) => esc(x.key)).join(" → ")}${ch.p256_ca ? " " + chip("classical", "P-256 CA") : ""}`) : "";
      const who = { vendor: "app's own server", third: "third-party service", system: "Android / test machine, not the app" }[c.category] || "";
      h += `<tr${c.category === "system" ? ' class="muted"' : ""}><td><code>${esc(c.sni || c.ip)}</code><div class="muted small">${esc(who)}</div></td><td>${esc(c.proto)}</td>
        <td>${c.offered.map((g) => /mlkem|kyber/i.test(g) ? `<strong>${esc(g)}</strong>` : esc(g)).join(", ")}</td>
        <td>${c.selected ? (c.pq_selected ? `<span class="yes">${esc(c.selected)}</span>` : `<span class="no">${esc(c.selected)}</span>`) : '<span class="muted">not seen</span>'}</td><td class="small">${chainTxt}</td></tr>`;
    }
    for (const x of o) h += `<tr><td><code>${esc(x.host)}</code> port ${esc(x.port)}</td><td colspan="4" class="muted">Not TLS (${x.connections} connection${x.connections > 1 ? "s" : ""}): the app's own protocol, key exchange not visible from outside</td></tr>`;
    h += `</tbody></table></div>`;
  }
  h += `</details>`;
  h += `<p class="muted small">Run ${esc(lab.generated)} on Android ${esc((lab.emulator || {}).sdk || "?")} (emulator, ${esc((lab.emulator || {}).abis || "")}). Each app was installed from its official APK, opened, and watched for ${lab.launch_seconds} seconds without signing in.
    Recordings and screenshots are kept for 14 days in the <a href="https://github.com/Shahidur60/e2ee-pq-tracker/actions/workflows/app-lab.yml">App lab runs</a>. Raw data: <a href="data/lab/latest.json">latest.json</a>.</p>`;
  box.innerHTML = h;
  tick();
  setInterval(tick, 1000);
})();
