/* E2EE Post-Quantum Tracker: renders data/*.json into the page. */
(async function () {
  const REPO = "https://github.com/Shahidur60/e2ee-pq-tracker";
  const load = (p) => fetch(p, { cache: "no-store" }).then((r) => (r.ok ? r.json() : null)).catch(() => null);
  const [appsData, libsData, scan, changes] = await Promise.all([
    load("data/apps.json"), load("data/libraries.json"), load("data/scans/latest.json"), load("data/changes.json"),
  ]);
  if (!appsData) { document.getElementById("lead").textContent = "Could not load tracker data."; return; }

  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const $ = (id) => document.getElementById(id);
  const LAYERS = appsData.layers;
  const SRC = appsData.sources;
  const tls = (scan && scan.tls) || [];
  const tlsByHost = Object.fromEntries(tls.map((r) => [r.host, r]));
  const LABEL = { pq: "Post-quantum", partial: "Partial", classical: "Classical", unknown: "Unknown", claimed: "Claimed" };

  const PACKAGES = {
    "com.whatsapp": "whatsapp", "com.whatsapp.w4b": "whatsapp", "org.thoughtcrime.securesms": "signal",
    "com.facebook.orca": "messenger", "com.google.android.apps.messaging": "google-messages",
    "org.telegram.messenger": "telegram", "ch.threema.app": "threema", "ch.threema.app.work": "threema",
    "im.vector.app": "element", "chat.simplex.app": "simplex", "com.wire": "wire",
    "network.loki.messenger": "session", "com.viber.voip": "viber", "com.discord": "discord",
    "org.briarproject.briar.android": "briar",
  };

  // A layer marked "auto" takes its status from the daily TLS scan of its hosts.
  function layerStatus(app, id) {
    const L = app.layers[id] || { status: "unknown", evidence: "none" };
    if (L.status !== "auto") return L;
    const rows = (L.scan_hosts || []).map((h) => tlsByHost[h]).filter((r) => r && r.ok);
    if (!rows.length) return { ...L, status: "unknown", evidence: "none" };
    const allPq = rows.every((r) => r.pq);
    return { ...L, status: allPq ? "pq" : rows.some((r) => r.pq) ? "partial" : "classical", evidence: "observed" };
  }

  // Grades use end-to-end layers L2-L8; transport (L1) is shown but not graded.
  function grade(app) {
    const s = Object.fromEntries(LAYERS.map((l) => [l.id, layerStatus(app, l.id).status]));
    const e2e = ["L2", "L3", "L4", "L5", "L6", "L7", "L8"];
    const auth = ["L5", "L6", "L7", "L8"];
    const anyPqish = e2e.some((k) => ["pq", "partial", "claimed"].includes(s[k]));
    if (s.L2 === "pq" && s.L5 === "pq" && !e2e.some((k) => s[k] === "classical")) return "A";
    if (s.L2 === "pq" && !auth.some((k) => s[k] === "pq")) return "B";
    if (anyPqish) return "C";
    if (s.L2 === "classical") return "D";
    return "U";
  }

  function chip(L, appId, layerId) {
    const ev = L.evidence === "inferred" ? " inferred" : L.evidence === "claimed" ? " claimedev" : "";
    return `<button class="chip s-${esc(L.status)}${ev}" data-app="${esc(appId)}" data-layer="${esc(layerId)}" title="${esc(L.note || "")}">${esc(LABEL[L.status] || L.status)}</button>`;
  }

  const sourceLinks = (ids) => (ids || []).filter((k) => SRC[k]).map((k) => `<a href="${esc(SRC[k].url)}">${esc(SRC[k].title)}</a>`).join("<br>") || "<span class='muted'>None yet</span>";

  // ---------------------------------------------------------------- lead and findings
  const apps = appsData.apps;
  const graded = apps.map((a) => ({ a, g: grade(a) }));
  const pqSecrecy = graded.filter((x) => ["A", "B"].includes(x.g)).length;
  const pqAuth = apps.filter((a) => layerStatus(a, "L5").status === "pq").length;
  const tlsOk = tls.filter((r) => r.ok);
  const scanned = scan && scan.generated_at ? new Date(scan.generated_at).toUTCString().replace(" GMT", " UTC") : "not yet";
  $("lead").innerHTML = `Tracking <strong>${apps.length}</strong> end-to-end encrypted apps across eight layers. ` +
    `<strong>${pqSecrecy}</strong> have post-quantum secrecy; <strong>${pqAuth}</strong> have post-quantum authentication. ` +
    `<span class="muted">Last scan: ${esc(scanned)}.</span>`;

  const findings = [
    `<strong>Outer connections are already post-quantum.</strong> ${tlsOk.filter((r) => r.pq).length} of ${tlsOk.length} app servers we scanned negotiate X25519MLKEM768 TLS. That protects only the connection to the server, not the end-to-end encrypted message inside it.`,
    `<strong>Secrecy is moving, authentication is not.</strong> Apps with post-quantum session setup (Signal's PQXDH, Apple's PQ3) still authenticate users with classical keys. Signal's own spec says PQXDH "still relies on the hardness of the discrete log problem for mutual authentication".`,
    `<strong>Safety numbers would not catch a quantum attacker.</strong> Verification codes are hashes of classical identity public keys. An attacker who derives the private key from the public key keeps the same public key, so the codes still match.`,
    `<strong>WhatsApp is classical end to end.</strong> Its v10 whitepaper (Oct 30, 2026) uses Curve25519 for session setup, ratchet, identity, verification and device linking, and never mentions post-quantum cryptography.`,
  ];
  $("findings").innerHTML = findings.map((f) => `<li>${f}</li>`).join("");

  // ---------------------------------------------------------------- legend and grid
  $("legend").innerHTML = ["pq", "partial", "claimed", "classical", "unknown"].map((s) => `<span class="chip s-${s}">${LABEL[s]}</span>`).join("") +
    `<span class="muted">Dashed border = inferred or claimed, weaker than documented or observed.</span>`;

  const order = { A: 0, B: 1, C: 2, D: 3, U: 4 };
  graded.sort((x, y) => order[x.g] - order[y.g] || x.a.name.localeCompare(y.a.name));
  const secrecy = LAYERS.filter((l) => l.group === "secrecy");
  const authL = LAYERS.filter((l) => l.group === "auth");
  let html = `<thead><tr><th></th><th></th><th class="groupcap" colspan="${secrecy.length}">Secrecy (harvest now, decrypt later)</th><th class="groupcap sep" colspan="${authL.length}">Authentication (impersonation)</th></tr>`;
  html += `<tr><th>App</th><th>Grade</th>${LAYERS.map((l, i) => `<th class="layer${i === secrecy.length ? " sep" : ""}" title="${esc(l.question)}">${l.id}<br>${esc(l.name)}</th>`).join("")}</tr></thead><tbody>`;
  for (const { a, g } of graded) {
    html += `<tr><td class="app"><button data-app="${esc(a.id)}">${esc(a.name)}</button><small>${esc(a.tier)}</small></td>`;
    html += `<td><span class="grade g-${g}" title="Grade ${g}">${g}</span></td>`;
    html += LAYERS.map((l, i) => `<td class="cell${i === secrecy.length ? " sep" : ""}">${chip(layerStatus(a, l.id), a.id, l.id)}</td>`).join("");
    html += `</tr>`;
  }
  $("grid").innerHTML = html + "</tbody>";

  const detail = $("detail");
  function showCell(appId, layerId) {
    const a = apps.find((x) => x.id === appId);
    const l = LAYERS.find((x) => x.id === layerId);
    const L = layerStatus(a, layerId);
    const scans = (L.scan_hosts || []).map((h) => tlsByHost[h]).filter(Boolean)
      .map((r) => `${esc(r.host)}: ${r.ok ? `<span class="${r.pq ? "yes" : "no"}">${esc(r.group)}</span>` : esc(r.error || "no result")}`).join("<br>");
    detail.hidden = false;
    detail.innerHTML = `<button class="close" aria-label="Close">×</button><h3>${esc(a.name)} · ${l.id} ${esc(l.name)}</h3>
      <p class="muted">${esc(l.question)}</p>
      <dl><dt>Status</dt><dd><span class="chip s-${esc(L.status)}">${esc(LABEL[L.status])}</span></dd>
      <dt>Evidence</dt><dd>${esc(L.evidence)}</dd>
      <dt>Note</dt><dd>${esc(L.note || "—")}</dd>
      ${scans ? `<dt>Latest TLS scan</dt><dd>${scans}</dd>` : ""}
      <dt>Sources</dt><dd>${sourceLinks(L.sources)}</dd></dl>`;
    detail.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }
  function showApp(appId) {
    const a = apps.find((x) => x.id === appId);
    detail.hidden = false;
    detail.innerHTML = `<button class="close" aria-label="Close">×</button>${appCard(a)}`;
    detail.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }
  function appCard(a) {
    const g = grade(a);
    const claims = (a.claims || []).map((c) => `<li>${esc(c.text)} <a href="${esc((SRC[c.source] || {}).url || "#")}">source</a></li>`).join("");
    const rows = LAYERS.map((l) => { const L = layerStatus(a, l.id); return `<tr><td>${l.id} ${esc(l.name)}</td><td><span class="chip s-${esc(L.status)}">${esc(LABEL[L.status])}</span></td><td>${esc(L.evidence)}</td><td>${esc(L.note || "")}</td></tr>`; }).join("");
    return `<h3>${esc(a.name)} <span class="grade g-${g}">${g}</span></h3><p>${esc(a.summary)}</p><p class="muted">Protocol: ${esc(a.protocol)} · ${esc(a.tier)}</p>
      ${claims ? `<p><strong>Announcements (not verified):</strong></p><ul>${claims}</ul>` : ""}
      <div class="table-scroll"><table class="plain"><thead><tr><th>Layer</th><th>Status</th><th>Evidence</th><th>Note</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  }
  document.addEventListener("click", (ev) => {
    const t = ev.target.closest("button");
    if (!t) return;
    if (t.classList.contains("close")) { detail.hidden = true; return; }
    if (t.dataset.layer) showCell(t.dataset.app, t.dataset.layer);
    else if (t.dataset.app) showApp(t.dataset.app);
  });

  // ---------------------------------------------------------------- libraries
  const codeByRepo = Object.fromEntries(((scan && scan.code) || []).map((r) => [r.repo, r]));
  const refs = (r, k) => { const v = r && r[k]; if (!v) return "<span class='muted'>—</span>"; if (v.error && !v.count) return "<span class='muted'>error</span>"; return v.count ? `<span class="yes">${v.count}</span>${v.source_files != null ? ` <span class="muted">(${v.source_files} source)</span>` : ""}` : "<span class='no'>0</span>"; };
  if (libsData) {
    $("lib-note").textContent = libsData.note;
    $("lib-table").innerHTML = `<thead><tr><th>Library</th><th>Protocol</th><th>Used by</th><th>Files with PQ KEM</th><th>Files with PQ signatures</th><th>Note</th></tr></thead><tbody>` +
      libsData.libraries.map((l) => { const r = codeByRepo[l.repo]; return `<tr><td><a href="https://github.com/${esc(l.repo)}">${esc(l.name)}</a></td><td>${esc(l.protocol)}</td><td>${esc(l.used_by)}</td><td>${refs(r, "pq_kem")}</td><td>${refs(r, "pq_sig")}</td><td>${esc(l.note)}</td></tr>`; }).join("") + "</tbody>";
  }

  // ---------------------------------------------------------------- scan tables
  if (scan) {
    $("scan-meta").textContent = `Generated ${scanned}${scan.openssl ? " with " + scan.openssl : ""}.`;
    $("tls-table").innerHTML = `<thead><tr><th>Server</th><th>App</th><th>Role</th><th>Key exchange</th><th>Post-quantum</th><th>Leaf signature</th><th>Checked</th></tr></thead><tbody>` +
      tls.map((r) => `<tr><td><code>${esc(r.host)}</code></td><td>${esc(r.app)}</td><td>${esc(r.role)}</td><td>${r.ok ? `<code>${esc(r.group)}</code>` : `<span class="muted">${esc(r.error)}</span>`}</td><td>${r.ok ? (r.pq ? '<span class="yes">Yes</span>' : '<span class="no">No</span>') : "—"}</td><td>${esc(r.leaf_signature || "")}</td><td>${esc(r.checked || "")}</td></tr>`).join("") + "</tbody>";
    const PQK = ["post-quantum", "ML-KEM/Kyber", "ML-DSA/Dilithium", "PQXDH", "PQ3", "SPQR", "sntrup"];
    $("doc-table").innerHTML = `<thead><tr><th>Document</th><th>App</th><th>Post-quantum terms found</th><th>Classical terms</th><th>Checked</th></tr></thead><tbody>` +
      (scan.docs || []).map((d) => {
        if (!d.ok) return `<tr><td><a href="${esc(d.url)}">${esc(d.title)}</a></td><td>${esc(d.app)}</td><td colspan="2" class="muted">${esc(d.error)}</td><td>${esc(d.checked || "")}</td></tr>`;
        const pq = PQK.filter((k) => d.keywords[k]).map((k) => `${esc(k)} ×${d.keywords[k]}`).join(", ");
        const cl = ["Curve25519/X25519", "P-256/ECDSA"].filter((k) => d.keywords[k]).map((k) => `${esc(k)} ×${d.keywords[k]}`).join(", ");
        return `<tr><td><a href="${esc(d.url)}">${esc(d.title)}</a>${d.pages ? ` <span class="muted">(${d.pages} pp.)</span>` : ""}</td><td>${esc(d.app)}</td><td>${pq ? `<span class="yes">${pq}</span>` : '<span class="no">None</span>'}</td><td>${cl || "—"}</td><td>${esc(d.checked || "")}</td></tr>`;
      }).join("") + "</tbody>";
    $("code-table").innerHTML = `<thead><tr><th>Repository</th><th>App / library</th><th>Files with PQ KEM</th><th>Files with PQ signatures</th><th>Example match</th><th>Commit scanned</th></tr></thead><tbody>` +
      (scan.code || []).map((r) => { const ex = ((r.pq_kem || {}).examples || [])[0] || ((r.pq_sig || {}).examples || [])[0]; return `<tr><td><a href="https://github.com/${esc(r.repo)}">${esc(r.repo)}</a></td><td>${esc(r.app || r.library || "")}</td><td>${refs(r, "pq_kem")}</td><td>${refs(r, "pq_sig")}</td><td>${ex ? `<a href="${esc(ex.url)}"><code>${esc(ex.path)}</code></a>` : r.error ? `<span class="muted">${esc(r.error)}</span>` : "—"}</td><td>${esc((r.commit_date || "").slice(0, 10))}</td></tr>`; }).join("") + "</tbody>";
    $("web-table").innerHTML = `<thead><tr><th>Web client</th><th>App</th><th>Scripts scanned</th><th>Post-quantum names found</th><th>Checked</th></tr></thead><tbody>` +
      (scan.web || []).map((w) => { const hits = w.ok ? Object.entries(w.hits).filter(([, n]) => n).map(([k, n]) => `${esc(k)} ×${n}`).join(", ") : ""; return `<tr><td><a href="${esc(w.url)}">${esc(w.url)}</a></td><td>${esc(w.app)}</td><td>${w.ok ? `${w.scripts_scanned} (${(w.bytes / 1e6).toFixed(1)} MB)` : `<span class="muted">${esc(w.error)}</span>`}</td><td>${w.ok ? (hits ? `<span class="yes">${hits}</span>` : '<span class="no">None</span>') : "—"}</td><td>${esc(w.checked || "")}</td></tr>`; }).join("") + "</tbody>";
  }

  // ---------------------------------------------------------------- changes
  $("change-list").innerHTML = (changes || []).slice(0, 60).map((c) => `<li><span class="date">${esc(c.date)}</span><span class="tag ${esc(c.level)}">${esc(c.kind)}</span>${c.app ? `<strong>${esc(c.app)}</strong> · ` : ""}${esc(c.target)}: ${esc(c.summary)}</li>`).join("") || "<li class='muted'>No changes recorded yet.</li>";

  // ---------------------------------------------------------------- check box
  const libs = (libsData && libsData.libraries) || [];
  function check(q) {
    const raw = q.trim();
    if (!raw) return "";
    const s = raw.toLowerCase().replace(/^https?:\/\//, "").replace(/\/+$/, "");
    const playId = (raw.match(/[?&]id=([\w.]+)/) || [])[1];
    const pkg = PACKAGES[(playId || s).toLowerCase()];
    const app = apps.find((a) => a.id === pkg || a.id === s || a.name.toLowerCase() === s || a.name.toLowerCase().startsWith(s) || a.name.toLowerCase().includes(s));
    const repoPath = s.replace(/^github\.com\//, "");
    const lib = libs.find((l) => l.repo.toLowerCase() === repoPath || l.name.toLowerCase() === s || l.id === s);
    const host = tls.find((r) => r.host === s.split("/")[0]);
    const out = [];
    if (app) out.push(`<div class="result">${appCard(app)}</div>`);
    if (lib) { const r = codeByRepo[lib.repo]; out.push(`<div class="result"><h4>Library: ${esc(lib.name)}</h4><p>${esc(lib.note)}</p><p>Post-quantum KEM references: ${refs(r, "pq_kem")} · signature references: ${refs(r, "pq_sig")} <span class="muted">(GitHub code search, ${esc((r && r.checked) || "not scanned")})</span></p><p class="muted">Used by: ${esc(lib.used_by)}</p></div>`); }
    if (host) out.push(`<div class="result"><h4>Server: ${esc(host.host)}</h4><p>Key exchange: ${host.ok ? `<code>${esc(host.group)}</code> ${host.pq ? '<span class="yes">post-quantum</span>' : '<span class="no">classical</span>'}` : esc(host.error)}. Checked ${esc(host.checked)}.</p><p class="muted">This covers only the TLS connection to this server, not the end-to-end encryption of messages.</p></div>`);
    if (out.length) return out.join("");
    const issue = `${REPO}/issues/new?template=track-request.yml&title=${encodeURIComponent("Track: " + raw)}`;
    const looksHost = /^[a-z0-9.-]+\.[a-z]{2,}$/.test(s.split("/")[0]) && !s.includes("github.com");
    return `<div class="result"><h4>Not tracked yet: ${esc(raw)}</h4><p>${looksHost
      ? "A browser cannot test which key exchange a server negotiates, so new servers are added to the daily scan on request."
      : "New apps go through onboarding: we confirm it is end-to-end encrypted, identify its protocol family, add its servers, code and documents to the daily scans, then grade it."}</p><p><a href="${esc(issue)}">Request tracking on GitHub</a></p></div>`;
  }
  $("check-form").addEventListener("submit", (ev) => { ev.preventDefault(); $("check-result").innerHTML = check($("check-input").value); });
})();
