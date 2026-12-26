/* E2EE Post-Quantum Tracker: renders data/*.json into the page. */
(async function () {
  const REPO = "https://github.com/Shahidur60/e2ee-pq-tracker";
  const load = (p) => fetch(p, { cache: "no-store" }).then((r) => (r.ok ? r.json() : null)).catch(() => null);
  // Theme toggle: light by default, dark only when picked.
  const themeBtn = document.getElementById("theme-btn");
  const syncTheme = () => { themeBtn.textContent = document.documentElement.dataset.theme === "dark" ? "Light mode" : "Dark mode"; };
  themeBtn.addEventListener("click", () => {
    const dark = document.documentElement.dataset.theme !== "dark";
    if (dark) document.documentElement.dataset.theme = "dark"; else delete document.documentElement.dataset.theme;
    try { localStorage.setItem("theme", dark ? "dark" : "light"); } catch (e) {}
    syncTheme();
  });
  syncTheme();

  const [appsData, libsData, scan, changes, history, lab, analysis, linking] = await Promise.all([
    load("data/apps.json"), load("data/libraries.json"), load("data/scans/latest.json"), load("data/changes.json"), load("data/history.json"),
    load("data/lab/latest.json"), load("data/analysis.json"), load("data/linking.json"),
  ]);
  if (!appsData) { document.getElementById("lead").textContent = "Could not load tracker data."; return; }

  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const $ = (id) => document.getElementById(id);
  const LAYERS = appsData.layers;
  const SRC = appsData.sources;
  const tls = (scan && scan.tls) || [];
  const tlsByHost = Object.fromEntries(tls.map((r) => [r.host, r]));
  const LABEL = { pq: "Post-quantum", partial: "Partial", classical: "Classical", unknown: "Unknown", claimed: "Claimed", none: "Not offered" };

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
    // L1: the live lab's measurement of the real Android app beats our own server test
    const la = lab && lab.apps && lab.apps[app.id];
    if (id === "L1" && (L.status === "auto" || L.status === "unknown") && la && la.summary && la.summary.app_tls) {
      const s = la.summary;
      const st = s.app_tls_pq_selected === s.app_tls ? "pq" : s.app_tls_pq_selected ? "partial" : "classical";
      const hosts = ((la.traffic && la.traffic.tls) || []).filter((c) => c.category === "vendor").map((c) => `${c.sni} (${c.selected || "no answer"})`).join(", ");
      return { ...L, status: st, evidence: "observed",
        note: `Measured in the live lab (${String(lab.generated).slice(0, 10)}): the real Android app, fresh install before sign-in, connected to its own servers ${hosts}. ${s.app_tls_pq_selected} of ${s.app_tls} used post-quantum key exchange.${L.context ? " " + L.context : ""}`,
        sources: (L.sources || []).filter((k) => k !== "lab") };
    }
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

  // Findings: one card each, plain words first, technical detail folded underneath.
  const cnt = (layer, st) => apps.filter((a) => layerStatus(a, layer).status === st).length;
  const short = (a) => a.name.replace(/ \(.*\)$/, "");
  const lname = (id) => (LAYERS.find((l) => l.id === id) || {}).name || id;
  const findings = [
    (() => {
      const names = graded.filter((x) => ["A", "B"].includes(x.g)).map((x) => short(x.a));
      return { tone: "good", stat: `${pqSecrecy} of ${apps.length}`, unit: "apps keep new chats secret from a future quantum computer",
        title: "Some apps already protect your messages.",
        text: names.length ? `${esc(names.join(", "))} start chats with a quantum-safe key exchange. A recording of those chats made today should stay unreadable later.` : "No tracked app does this yet.",
        detail: `These apps use a post-quantum key agreement for session setup (for example Signal's PQXDH or Apple's PQ3). This card is about secrecy only, not about proving who you are talking to.`,
        href: "#apps", link: "See every app" };
    })(),
    (() => {
      const la = Object.entries((lab && lab.apps) || []).map(([id, r]) => [id, r.summary]).filter(([, x]) => x && x.app_tls);
      const full = la.filter(([, x]) => x.app_tls_pq_selected === x.app_tls).map(([id]) => (apps.find((a) => a.id === id) || {}).name || id);
      const none = la.filter(([, x]) => !x.app_tls_pq_selected).length;
      const srv = `${tlsOk.filter((r) => r.pq).length} of ${tlsOk.length}`;
      return { tone: "warn", stat: la.length ? `${none} of ${la.length}` : srv, unit: la.length ? "apps we tested never used a quantum-safe connection" : "servers accept a quantum-safe connection",
        title: "Servers are ready. Many apps are not.",
        text: `Almost every server (${srv}) can make a quantum-safe connection, but the app has to ask for it.` + (la.length ? ` In our lab, ${none} of ${la.length} real Android apps never asked.` : ""),
        detail: `Servers were offered X25519MLKEM768 in a TLS handshake. The lab records the handshake each real Android app sends to its own servers` +
          (full.length ? `; only ${esc(full.join(", "))} used post-quantum key exchange on every connection` : "") +
          `. This outer connection protects only the link to the server, not the end-to-end encrypted message inside it.`,
        href: "#lab", link: "See the lab results" };
    })(),
    { tone: "bad", stat: `${pqAuth} of ${apps.length}`, unit: "apps can prove who you are in a quantum-safe way",
      title: "Keeping secrets is improving. Proving identity is not.",
      text: `The keys that prove "this is really your friend" are still the old kind. A future quantum computer could use them to pretend to be someone else.`,
      detail: `Apps with post-quantum session setup still authenticate users with classical identity keys. Signal's own spec says PQXDH "still relies on the hardness of the discrete log problem for mutual authentication".`,
      href: "#apps", link: `See the “${esc(lname("L5"))}” column` },
    { tone: "bad", stat: `${cnt("L6", "pq")} of ${apps.length}`, unit: "apps have a quantum-safe safety-number check",
      title: "Safety numbers would not catch a quantum attacker.",
      text: `A safety number is a fingerprint of the old-style key. An attacker who breaks that key gets the same fingerprint, so the check still passes.`,
      detail: `The hash is not the weak point: a quantum computer does not break SHA-512. The weak point is what gets hashed, the classical identity public key. An attacker who derives the matching private key (Shor's algorithm) can act as that user with the same public key, so the code is unchanged and still matches. What would fix this: fingerprint a post-quantum key instead, deliver that fingerprint over two separate channels (for example a QR scan and a text message), and let the app compare every copy itself and accept only when all match. One observed channel is then not enough. No app we track does this yet.`,
      href: "#apps", link: `See the “${esc(lname("L6"))}” column` },
    (() => {
      const la = (linking && linking.apps) || {}, ids = Object.keys(la);
      if (!ids.length) return null;
      const c = (v) => ids.filter((id) => la[id].server === v).length;
      return { tone: "warn", stat: `${c("can")} of ${ids.length}`, unit: "apps where a recording of adding a device could be opened later by the service",
        title: "Adding a device: what is kept off the network matters more than the encryption used.",
        text: `Adding a phone or laptop often sends secret keys or old chats to it. In ${c("can")} apps the service could open a recording of that later with a quantum computer. In ${c("cannot")} apps it stays closed, because a needed value travels only in the QR code, never over the network. ${cnt("L7", "pq")} of ${apps.length} apps check the new device in a quantum-safe way.`,
        detail: `${c("nothing")} apps send nothing secret, and ${c("unknown")} do not document enough to tell. Signal's linking uses classical X25519, yet a recording cannot be opened by the network or the server, because the new device's public key is only in the QR code. ` +
          `Authentication of the new device is post-quantum in ${cnt("L7", "pq")} of ${apps.length} apps (a strong secret key in the QR code counts) and classical in ${cnt("L7", "classical")}; that matters only against an attacker who has a quantum computer at the time. What would fix this: pin the new device's post-quantum key only after its fingerprint arrives over two separate channels (the QR code plus a message to the account's phone or email) and all copies match; an attacker then has to control every channel at once, not just see the QR code. No app we track does this yet.`,
        href: "#link-chart", link: "See each app" };
    })(),
    (() => {
      const mig = ((analysis && analysis.transitions) || []).filter((t) => t.kind === "migration");
      if (!mig.length) return null;
      const nm = (id) => short(apps.find((a) => a.id === id) || { name: id });
      const day = (d) => new Date(d + "T00:00:00Z").toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC" });
      const wa = mig.find((t) => t.app === "whatsapp");
      return { tone: "warn", stat: String(mig.length), unit: `app${mig.length === 1 ? "" : "s"} changed while we were watching`,
        title: wa ? "We first saw WhatsApp use it three days before the announcement." : "We saw apps change while we watched.",
        text: (wa ? `On ${day(wa.to_day)}, in our test lab, the WhatsApp Android app first used quantum-safe connections to its servers. Meta announced this on Dec 21. This is what we saw in one lab, not a claim about every user. ` : "") +
          `The servers already accepted it. The change came together with a new app version, so we cannot tell whether the new version or a remote switch turned it on.`,
        detail: mig.map((t) => `${esc(nm(t.app))}: ${esc(t.from)} connections post-quantum (v${esc(t.from_version)}, ${esc(t.from_day)}) → ${esc(t.to)} (v${esc(t.to_version)}, ${esc(t.to_day)})`).join("; ") +
          `. The lab measures connections made before sign-in only. Meta's announcement also covers end-to-end encryption for one-to-one chats, which we have not yet verified.`,
        href: "#time-chart", link: "See the timeline" };
    })(),
  ].filter(Boolean);
  const TONE = { good: "Quantum-safe", warn: "Partly", bad: "Not safe yet" };
  $("quick").innerHTML += apps.map((a) => `<button type="button" class="pill-btn" data-app="${esc(a.id)}">${esc(a.name.replace(/ \(.*\)$/, ""))}</button>`).join("");
  $("findings").innerHTML = findings.map((f) => `<article class="finding f-${f.tone}"><span class="f-badge">${TONE[f.tone]}</span>` +
    `<p class="f-stat">${esc(f.stat)} <span>${esc(f.unit)}</span></p><h3>${f.title}</h3><p class="f-text">${f.text}</p>` +
    `<details><summary>Technical detail</summary><p>${f.detail}</p></details>` +
    `<a class="f-link" href="${f.href}"${f.app ? ` data-app="${esc(f.app)}"` : ""}>${f.link} →</a></article>`).join("");


  // ---------------------------------------------------------------- at a glance: tiles and charts
  const BUCKET = { pq: "pq", partial: "partial", claimed: "partial", classical: "classical", none: "none" };
  const KEYS = ["pq", "partial", "classical", "none", "unknown"];
  const KNAME = { pq: "Post-quantum", partial: "Partial or claimed", classical: "Classical", none: "Not offered", unknown: "Unknown" };
  const tip = document.createElement("div"); tip.className = "tip"; tip.hidden = true; document.body.appendChild(tip);
  document.addEventListener("mouseover", (ev) => { const t = ev.target.closest("[data-tip]"); if (!t) { tip.hidden = true; return; } tip.innerHTML = t.dataset.tip; tip.hidden = false; });
  document.addEventListener("mousemove", (ev) => { if (tip.hidden) return; const x = Math.min(ev.clientX + 14, innerWidth - tip.offsetWidth - 8); tip.style.left = x + "px"; tip.style.top = (ev.clientY + 16) + "px"; });
  document.addEventListener("focusin", (ev) => { const t = ev.target.closest("[data-tip]"); if (!t) return; const r = t.getBoundingClientRect(); tip.innerHTML = t.dataset.tip; tip.hidden = false; tip.style.left = r.left + "px"; tip.style.top = (r.bottom + 6) + "px"; });
  document.addEventListener("focusout", () => { tip.hidden = true; });

  const hist = Array.isArray(history) ? history : [];
  function spark(key, denomKey) {
    const pts = hist.map((h) => denomKey ? h[key] / (h[denomKey] || 1) : h[key]).filter((v) => typeof v === "number");
    if (pts.length < 3) return "";
    const p = pts.slice(-30), w = 180, h = 30, lo = Math.min(...p), hi = Math.max(...p), span = hi - lo || 1;
    const xy = p.map((v, i) => [i * (w - 8) / (p.length - 1) + 4, h - 4 - (v - lo) / span * (h - 8)]);
    const last = xy[xy.length - 1];
    return `<svg width="${w}" height="${h}" aria-hidden="true"><polyline fill="none" stroke="var(--spark)" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" points="${xy.map((q) => q.join(",")).join(" ")}"/><circle cx="${last[0]}" cy="${last[1]}" r="4" fill="var(--spark-now)" stroke="var(--viz-surface)" stroke-width="2"/></svg>`;
  }
  const codeRows = ((scan && scan.code) || []).filter((r) => r.pq_kem && r.pq_kem.count != null);
  const docRows = ((scan && scan.docs) || []).filter((d) => d.ok);
  const docPq = docRows.filter((d) => ["post-quantum", "ML-KEM/Kyber", "ML-DSA/Dilithium", "PQXDH", "PQ3", "SPQR", "sntrup"].some((k) => d.keywords[k])).length;
  const authLayers = ["L5", "L6", "L7", "L8"];
  const anyPqAuth = apps.filter((a) => authLayers.some((k) => layerStatus(a, k).status === "pq")).length;
  const pqL2 = apps.filter((a) => layerStatus(a, "L2").status === "pq").length;
  const tiles = [
    ["Servers that accept post-quantum TLS", tlsOk.filter((r) => r.pq).length, tlsOk.length, "Web and API servers. Often not the phone app's own connection, so L1 can stay unknown", spark("tls_pq")],
    ["Apps with post-quantum session setup", pqL2, apps.length, "End-to-end key agreement (L2)", ""],
    ["Apps with any post-quantum authentication", anyPqAuth, apps.length, "Identity, verification, linking, directory (L5–L8)", ""],
  ];
  $("tiles").innerHTML = tiles.map(([label, n, d, sub, sp]) => `<div class="tile"><div class="label">${esc(label)}</div><div class="value">${n} <small>of ${d}</small></div><div class="sub">${esc(sub)}</div>${sp}</div>`).join("");

  // Chart frame with a chart/table toggle.
  function frame(el, title, subtitle, legend, body, table) {
    el.innerHTML = `<div class="chart-head"><div><h3>${title}</h3><p class="subtitle">${subtitle}</p></div><button class="view-btn" type="button" aria-pressed="false">Table view</button></div>` +
      (legend ? `<div class="vlegend">${legend}</div>` : "") + `<div class="vbody">${body}</div><div class="vtable table-scroll" hidden>${table}</div>`;
    const btn = el.querySelector(".view-btn");
    btn.addEventListener("click", () => {
      const showTable = el.querySelector(".vtable").hidden;
      el.querySelector(".vtable").hidden = !showTable; el.querySelector(".vbody").hidden = showTable;
      const lg = el.querySelector(".vlegend"); if (lg) lg.hidden = showTable;
      btn.textContent = showTable ? "Chart view" : "Table view"; btn.setAttribute("aria-pressed", String(showTable));
    });
  }
  const legendHtml = (keys) => keys.map((k) => `<span><i style="background:var(--st-${{ pq: "good", partial: "warn", classical: "crit", unknown: "none", none: "off" }[k]})"></i>${KNAME[k]}</span>`).join("");
  // Plain-language names for the eight layers.
  const PLAIN = { L1: "Connection to the server", L2: "Starting a chat", L3: "Keeping the chat secret over time", L4: "Backups and history",
    L5: "Proving who you are", L6: "Safety-number check", L7: "Adding a new device", L8: "Public key list" };
  const pickHtml = (title, items) => `<strong>${title}</strong><div class="pick-items">${items || "<span class='muted'>none</span>"}</div>`;
  const appBtn = (a, layer) => `<button class="pill-btn" data-app="${esc(a.id)}"${layer ? ` data-layer="${esc(layer)}"` : ""}>${esc(a.name)}</button>`;
  // A stacked bar whose segments are buttons: click one to list what is inside it.
  function stack(counts, total, rowLabel, picks) {
    return `<div class="stack" role="group" aria-label="${esc(rowLabel)}">` +
      KEYS.filter((k) => counts[k]).map((k) =>
        `<button type="button" class="seg k-${k}" style="flex:${counts[k]} 0 0" data-pick="${esc(pickHtml(`${esc(rowLabel)} · ${KNAME[k]} · ${counts[k]} of ${total}`, picks[k]))}" ` +
        `data-tip="<strong>${esc(rowLabel)}</strong>${KNAME[k]}: ${counts[k]} of ${total}<br><span class='muted'>Click to see which</span>">${counts[k] / total >= 0.08 ? counts[k] : ""}</button>`
      ).join("") + `</div>`;
  }
  const PICK0 = `<div class="pick" aria-live="polite"><span class="muted">Click any coloured block to see what is inside it.</span></div>`;

  // Chart 1: for each protection, how many apps are quantum-safe.
  {
    let body = `<div class="bars wide">`, rows = "", lastGroup = "";
    for (const l of LAYERS) {
      if (l.group !== lastGroup) { body += `<div class="grp">${l.group === "secrecy" ? "Keeping messages secret" : "Stopping impersonation"}</div>`; lastGroup = l.group; }
      const counts = { pq: 0, partial: 0, classical: 0, none: 0, unknown: 0 }, picks = { pq: "", partial: "", classical: "", none: "", unknown: "" };
      for (const a of apps) { const b = BUCKET[layerStatus(a, l.id).status] || "unknown"; counts[b]++; picks[b] += appBtn(a, l.id); }
      body += `<div class="rl" title="${esc(l.question)}">${esc(PLAIN[l.id] || l.name)} <b>${l.id}</b></div>${stack(counts, apps.length, PLAIN[l.id] || l.name, picks)}`;
      rows += `<tr><td>${l.id} ${esc(PLAIN[l.id] || l.name)}</td>${KEYS.map((k) => `<td>${counts[k]}</td>`).join("")}</tr>`;
    }
    body += `</div>${PICK0}`;
    frame($("layer-chart"), "Which protections are quantum-safe?",
      `Each bar is all ${apps.length} apps. Green means safe against a quantum computer, red means not. Click a colour to see which apps, then an app to see the evidence.`,
      legendHtml(KEYS), body,
      `<table class="plain"><thead><tr><th>Protection</th>${KEYS.map((k) => `<th>${KNAME[k]}</th>`).join("")}</tr></thead><tbody>${rows}</tbody></table>`);
  }

  // Chart 2: one ring per app. Eight arcs = eight protections, clockwise from the top; the grade sits in the middle.
  {
    const GN = { A: "Fully quantum-safe", B: "Messages are quantum-safe, identity is not", C: "Partly quantum-safe", D: "Not quantum-safe", U: "Not enough evidence" };
    const by = { A: [], B: [], C: [], D: [], U: [] };
    graded.forEach(({ a, g }) => by[g].push(a));
    const pt = (r, deg) => { const t = deg * Math.PI / 180; return `${(40 + r * Math.sin(t)).toFixed(2)} ${(40 - r * Math.cos(t)).toFixed(2)}`; };
    const ring = (a, g, big) => {
      const arcs = LAYERS.map((l, i) => {
        const L = layerStatus(a, l.id), b = BUCKET[L.status] || "unknown", a0 = i * 45 + 4, a1 = (i + 1) * 45 - 4;
        return `<path class="arc k-${b}" style="--i:${i}" pathLength="1" d="M${pt(30, a0)} A30 30 0 0 1 ${pt(30, a1)}" data-tip="<strong>${esc(a ? a.name : "")}</strong>${l.id} ${esc(PLAIN[l.id] || l.name)}: ${esc(LABEL[L.status] || L.status)}"/>`;
      }).join("");
      return `<svg viewBox="0 0 80 80" width="${big || 84}" height="${big || 84}" aria-hidden="true">${arcs}<line x1="40" y1="4" x2="40" y2="76" class="ring-split"/><text x="40" y="46" text-anchor="middle" class="ring-grade">${g}</text></svg>`;
    };
    let body = `<div class="ring-key"><svg viewBox="0 0 80 80" width="92" height="92" aria-hidden="true">` +
      LAYERS.map((l, i) => `<path class="arc k-unknown" pathLength="1" d="M${pt(30, i * 45 + 4)} A30 30 0 0 1 ${pt(30, (i + 1) * 45 - 4)}"/><text x="${pt(30, i * 45 + 22.5).split(" ")[0]}" y="${+pt(30, i * 45 + 22.5).split(" ")[1] + 3}" text-anchor="middle" class="ring-num">${i + 1}</text>`).join("") +
      `<line x1="40" y1="4" x2="40" y2="76" class="ring-split"/></svg>` +
      `<div class="small"><strong>How to read a ring.</strong> Eight arcs, one per protection, clockwise from the top. ` +
      `<strong>Right half (1–4)</strong> keeps messages secret: ${LAYERS.slice(0, 4).map((l) => esc((PLAIN[l.id] || l.name).toLowerCase())).join(", ")}. ` +
      `<strong>Left half (5–8)</strong> stops impersonation: ${LAYERS.slice(4).map((l) => esc((PLAIN[l.id] || l.name).toLowerCase())).join(", ")}. ` +
      `A fully green ring would be fully quantum-safe. The letter is the grade.</div></div><div class="rings">`;
    for (const { a, g } of [...graded].sort((x, y) => "ABCDU".indexOf(x.g) - "ABCDU".indexOf(y.g) || x.a.name.localeCompare(y.a.name)))
      body += `<button type="button" class="ringcard" data-app="${esc(a.id)}" aria-label="${esc(a.name)}, grade ${g}: ${esc(GN[g])}. Open report card">${ring(a, g)}<span class="ring-name">${esc(a.name)}</span><span class="ring-sub">${esc(GN[g])}</span></button>`;
    body += `</div>`;
    frame($("grade-chart"), "Every app at a glance",
      "One ring per app. Hover an arc to see what it is; click a ring for the full report card.", legendHtml(KEYS), body,
      `<table class="plain"><thead><tr><th>Grade</th><th>Apps</th><th>Which</th></tr></thead><tbody>${Object.keys(GN).map((g) => `<tr><td>${g} · ${esc(GN[g])}</td><td>${by[g].length}</td><td>${esc(by[g].map((a) => a.name).join(", "))}</td></tr>`).join("")}</tbody></table>`);
  }

  // Chart 3: every connection an app made, matched with our own handshake to the same server.
  if (analysis && analysis.matched) {
    const M = analysis.matched, all = M.all_days_connection_days, nd = analysis.lab_days.length;
    const MAP = { negotiated: "pq", app_gap: "classical", server_gap: "partial", classical: "none", unmatched: "unknown" };
    const MN = { negotiated: "Post-quantum used", app_gap: "Server accepts it, app did not ask", server_gap: "App asked, server refused", classical: "Neither side", unmatched: "Server not scanned" };
    const rows = analysis.connections_latest_day || [];
    let body = `<div class="bars wide">`, trs = "";
    for (const a of apps) {
      const mine = rows.filter((r) => r.app === a.id);
      if (!mine.length) continue;
      const counts = { pq: 0, partial: 0, classical: 0, none: 0, unknown: 0 }, picks = { pq: "", partial: "", classical: "", none: "", unknown: "" };
      for (const r of mine) { const k = MAP[r.class]; counts[k]++; picks[k] += `<span class="pill">${esc(r.host)} · ${esc(r.proto)} · ${esc(r.selected || "no answer")}</span>`; }
      body += `<div class="rl">${esc(short(a))}</div>${stack(counts, mine.length, short(a) + " connections", picks)}`;
      const t = M.by_app_latest[a.id] || {};
      trs += `<tr><td>${esc(short(a))}</td><td>${t.negotiated || 0}</td><td>${t.app_gap || 0}</td><td>${t.server_gap || 0}</td><td>${t.classical || 0}</td><td>${t.unmatched || 0}</td></tr>`;
    }
    body += `</div>${PICK0}`;
    const no = analysis.app_level && analysis.app_level.not_measurable ? Object.keys(analysis.app_level.not_measurable).map((id) => short(apps.find((a) => a.id === id) || { name: id })) : [];
    const lg = ["negotiated", "app_gap", "server_gap", "classical"].map((k) => `<span><i style="background:var(--st-${{ pq: "good", classical: "crit", partial: "warn", none: "off" }[MAP[k]]})"></i>${MN[k]}</span>`).join("");
    frame($("tls-chart"), "When a connection was not quantum-safe, the app had not asked for it.",
      `Each bar is one app's connections to its own servers on ${esc(M.latest_day)}. For every connection we also connect to the same server ourselves and ask for post-quantum. ` +
      `Over ${nd} days and ${all.total} connections: ${all.negotiated} were post-quantum, ${all.app_gap} went to a server that accepts it but the app did not ask, and ${all.server_gap} times a server refused an app that asked. We see that the app did not ask, not why. Part of these hellos come from Android's own built-in TLS library, which the app simply uses, and part from a library the vendor ships itself; from Dec 23 the lab records which. ` + (analysis.sensitivity ? (() => { const v = Object.values(analysis.sensitivity.leave_one_app_out).concat(Object.values(analysis.sensitivity.leave_one_operator_out)).map((h) => h.app_gap_share_of_non_pq).filter((x) => x != null); return `These are repeated measurements of ${Object.keys(analysis.sensitivity.leave_one_app_out).length} apps, not independent samples. Leaving out any one app or server operator, the share stays between ${Math.round(Math.min(...v) * 100)}% and ${Math.round(Math.max(...v) * 100)}%.`; })() : "") +
      (no.length ? ` Not shown: ${esc(no.join(", "))} (no readable connection before sign-in).` : ""),
      lg, body,
      `<table class="plain"><thead><tr><th>App (${esc(M.latest_day)})</th><th>${MN.negotiated}</th><th>${MN.app_gap}</th><th>${MN.server_gap}</th><th>${MN.classical}</th><th>${MN.unmatched}</th></tr></thead><tbody>${trs}` +
      `<tr><td><strong>All ${nd} days</strong></td><td>${all.negotiated}</td><td>${all.app_gap}</td><td>${all.server_gap}</td><td>${all.classical}</td><td>${all.unmatched}</td></tr></tbody></table>`);
  }

  // Device linking, by attacker.
  if (linking && linking.apps && $("link-chart")) {
    const LG = linking.legend, K = { cannot: "pq", can: "classical", nothing: "none", unknown: "unknown", no_extra: "none", code_is_key: "partial" };
    const chipL = (v) => `<span class="chip s-${{ pq: "pq", classical: "classical", none: "none", unknown: "unknown", partial: "partial" }[K[v]]}">${esc(LG[v] || v)}</span>`;
    const rows = apps.filter((a) => linking.apps[a.id]).map((a) => { const v = linking.apps[a.id];
      return `<tr><td><button class="pill-btn" data-app="${esc(a.id)}" data-layer="L7">${esc(short(a))}</button></td><td>${esc(v.moves)}</td><td>${chipL(v.network)}</td><td>${chipL(v.server)}</td><td>${chipL(v.with_code)}</td>` +
        `<td>${esc(v.basis)}${v.sources && v.sources.length ? ` <span class="muted small">${v.sources.slice(0, 3).map((x, i) => `<a href="${esc(x.url)}" title="${esc(x.quote)}">[${i + 1}]</a>`).join(" ")}</span>` : ""}</td></tr>`; }).join("");
    $("link-chart").innerHTML = `<h3>Adding a device: what could a recording reveal later?</h3>` +
      `<p class="subtitle">${esc(linking.question)} Three attackers: someone on the network, the service that relays the messages, and someone who also saw the QR code or link code.</p>` +
      `<div class="table-scroll"><table class="plain linkt"><thead><tr><th>App</th><th>What is sent to the new device</th><th>Network</th><th>Service</th><th>Also saw the code</th><th>Why</th></tr></thead><tbody>${rows}</tbody></table></div>` +
      `<p class="muted small">${esc(linking.note)} Assessed on ${esc(linking.generated)} from each vendor's published documents and source code; hover a source number for the quoted text.</p>`;
  }

  // Chart 4: one row per app, one square per day. Shows when an app changed.
  if (analysis && analysis.timeline && $("time-chart")) {
    const days = analysis.lab_days, CK = { all: "pq", some: "partial", none: "classical", no_vendor_tls: "unknown" };
    const CN = { all: "Every connection post-quantum", some: "Some connections post-quantum", none: "No connection post-quantum", no_vendor_tls: "No readable connection" };
    const mig = (analysis.transitions || []).filter((t) => t.kind === "migration");
    let body = `<div class="tl" style="--n:${days.length}"><div></div>${days.map((d) => `<div class="tl-d">${esc(d.slice(8))}</div>`).join("")}`, trs = "";
    for (const a of apps) {
      const tl = analysis.timeline[a.id];
      if (!tl || !tl.some((x) => x.vendor_tls)) continue;
      const by = Object.fromEntries(tl.map((x) => [x.day, x]));
      body += `<div class="rl">${esc(short(a))}</div>` + days.map((d, i) => {
        const x = by[d];
        if (!x) return `<div class="tl-c tl-x" data-tip="<strong>${esc(short(a))} · ${esc(d)}</strong>Not measured"></div>`;
        const prev = by[days[i - 1]], newv = prev && prev.version !== x.version, m = mig.some((t) => t.app === a.id && t.to_day === d);
        return `<div class="tl-c k-${CK[x.class]}${m ? " tl-m" : ""}" tabindex="0" data-tip="<strong>${esc(short(a))} · ${esc(d)}</strong>${CN[x.class]}: ${x.pq_offered} of ${x.vendor_tls}<br>Version ${esc(x.version)}${newv ? " (new version)" : ""}${m ? "<br><strong>Changed here</strong>" : ""}">${newv ? "•" : ""}</div>`;
      }).join("");
      trs += `<tr><td>${esc(short(a))}</td>${days.map((d) => `<td>${by[d] ? `${by[d].pq_offered}/${by[d].vendor_tls}` : "–"}</td>`).join("")}</tr>`;
    }
    body += `</div>`;
    const st = analysis.stability || {};
    frame($("time-chart"), "Day by day: which apps changed",
      `One square per daily lab run, ${esc(days[0])} to ${esc(days[days.length - 1])}. A dot marks a new app version; an outlined square marks a real change. ` +
      (mig.length ? `${mig.map((t) => `${esc(short(apps.find((a) => a.id === t.app) || { name: t.app }))} changed on ${esc(t.to_day)} with version ${esc(t.to_version)}`).join("; ")}. ` : "") +
      (st.overall_class_agreement ? `Runs of the same app version agreed ${Math.round(st.overall_class_agreement * 100)}% of the time.` : ""),
      ["all", "some", "none"].map((k) => `<span><i style="background:var(--st-${{ pq: "good", partial: "warn", classical: "crit" }[CK[k]]})"></i>${CN[k]}</span>`).join(""), body,
      `<table class="plain"><thead><tr><th>App</th>${days.map((d) => `<th>${esc(d.slice(5))}</th>`).join("")}</tr></thead><tbody>${trs}</tbody></table>`);
  }
  document.addEventListener("click", (ev) => {
    const seg = ev.target.closest("[data-pick]");
    if (seg) { const box = seg.closest(".chart").querySelector(".pick"); box.innerHTML = seg.dataset.pick; seg.closest(".chart").querySelectorAll(".seg").forEach((x) => x.classList.toggle("on", x === seg)); return; }
    const f = ev.target.closest("[data-filter]");
    if (f) {
      const g = $("grid"), on = g.dataset.filter === f.dataset.filter;
      if (on) delete g.dataset.filter; else g.dataset.filter = f.dataset.filter;
      document.querySelectorAll("[data-filter]").forEach((b) => b.setAttribute("aria-pressed", String(!on && b === f)));
    }
  });

  // ---------------------------------------------------------------- legend and grid
  $("legend").innerHTML = `<span class="muted">Highlight:</span>` + ["pq", "partial", "claimed", "classical", "none", "unknown"].map((s) => `<button type="button" class="chip s-${s}" data-filter="${s}" aria-pressed="false">${LABEL[s]}</button>`).join("") +
    `<span class="muted">Click a status to highlight it in the table. Dashed border = inferred or claimed, weaker than documented or observed.</span>`;

  const order = { A: 0, B: 1, C: 2, D: 3, U: 4 };
  graded.sort((x, y) => order[x.g] - order[y.g] || x.a.name.localeCompare(y.a.name));
  const secrecy = LAYERS.filter((l) => l.group === "secrecy");
  const authL = LAYERS.filter((l) => l.group === "auth");
  let html = `<thead><tr><th></th><th></th><th class="groupcap" colspan="${secrecy.length}">Secrecy (harvest now, decrypt later)</th><th class="groupcap sep" colspan="${authL.length}">Authentication (impersonation)</th></tr>`;
  html += `<tr><th>App</th><th>Grade</th>${LAYERS.map((l, i) => `<th class="layer${i === secrecy.length ? " sep" : ""}" title="${esc(l.question + (l.attacker ? " Attacker: " + l.attacker : ""))}">${l.id}<br>${esc(l.name)}</th>`).join("")}</tr></thead><tbody>`;
  for (const { a, g } of graded) {
    html += `<tr><td class="app"><button data-app="${esc(a.id)}">${esc(a.name)}</button><small>${esc(a.tier)}</small></td>`;
    html += `<td><span class="grade g-${g}" title="Grade ${g}">${g}</span></td>`;
    html += LAYERS.map((l, i) => `<td class="cell${i === secrecy.length ? " sep" : ""}">${chip(layerStatus(a, l.id), a.id, l.id)}</td>`).join("");
    html += `</tr>`;
  }
  $("grid").innerHTML = html + "</tbody>";

  const detail = $("detail");
  function showCell(appId, layerId) {
    if (window.showTab) window.showTab("apps");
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
      ${L.quote ? `<dt>Source says</dt><dd><q class="src-quote">${esc(L.quote)}</q></dd>` : ""}
      ${scans ? `<dt>Latest TLS scan</dt><dd>${scans}</dd>` : ""}
      <dt>Sources</dt><dd>${sourceLinks(L.sources)}</dd></dl>`;
    detail.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }
  function showApp(appId) {
    if (window.showTab) window.showTab("apps");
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
    if ($("watch-table")) $("watch-table").innerHTML = `<thead><tr><th>App build</th><th>Fix we are waiting for</th><th>Library version pinned</th><th>Fix arrives in</th><th>Includes the fix</th><th>Checked</th></tr></thead><tbody>` +
      (scan.watch || []).map((w) => `<tr><td><a href="${esc(w.page)}">${esc(w.client)}</a></td><td>${esc(w.what)}</td><td>${w.ok ? `<code>${esc(w.version)}</code>` : `<span class="muted">${esc(w.error || "")}</span>`}</td><td><code>${esc(w.fixed_from)}</code></td><td>${w.ok ? (w.has_fix ? '<span class="yes">Yes</span>' : '<span class="no">Not yet</span>') : "—"}</td><td>${esc(w.checked || "")}</td></tr>`).join("") + "</tbody>";
  }

  if ($("threat-table")) $("threat-table").innerHTML = `<thead><tr><th>Layer</th><th>Attacker</th><th>When it matters</th><th>What the attacker gains</th></tr></thead><tbody>` +
    LAYERS.map((l) => `<tr><td><strong>${esc(l.id)} ${esc(l.name)}</strong></td><td>${esc(l.attacker || "")}</td><td>${esc(l.when || "")}</td><td>${esc(l.gain || "")}</td></tr>`).join("") + "</tbody>";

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
    if (window.SCAN_API) return `<div class="result"><h4>Not in the tracker yet: ${esc(raw)}</h4><p class="muted">The live scan below tests it now. To add it to the reviewed tracker, <a href="${esc(issue)}">request tracking on GitHub</a>.</p></div>`;
    return `<div class="result"><h4>Not tracked yet: ${esc(raw)}</h4><p>${looksHost
      ? "A browser cannot test which key exchange a server negotiates, so new servers are added to the daily scan on request."
      : "New apps go through onboarding: we confirm it is end-to-end encrypted, identify its protocol family, add its servers, code and documents to the daily scans, then grade it."}</p><p><a href="${esc(issue)}">Request tracking on GitHub</a></p></div>`;
  }
  // ---------------------------------------------------------------- live scan (Worker -> GitHub Action)
  const API = (window.SCAN_API || "").replace(/\/+$/, "");
  const live = $("live-result");
  const STEP_NAME = { tls: "Server TLS test", apk: "APK scan", code: "Code scan", rules: "Rule-based check (free)", ai: "AI assessor" };
  const SUB = { discover: "searching for official documents", collect: "downloading documents", assess: "filling the rubric" };
  let pollTimer = null;

  function resolveApp(raw) {
    const s = raw.trim().toLowerCase();
    if (!s) return null;
    const pkg = PACKAGES[((raw.match(/[?&]id=([\w.]+)/) || [])[1] || s)];
    return apps.find((a) => a.id === pkg || a.id === s || a.name.toLowerCase() === s) ||
      apps.find((a) => a.name.toLowerCase().startsWith(s)) || null;
  }
  // Pre-fill known servers when a tracked app is typed.
  $("check-input").addEventListener("change", () => {
    const a = resolveApp($("check-input").value);
    if (a && !$("f-hosts").value.trim()) $("f-hosts").value = tls.filter((r) => r.app === a.id).map((r) => r.host).join(", ");
  });

  function buildRequest(raw) {
    const s = raw.trim();
    const lower = s.toLowerCase().replace(/^https?:\/\//, "").replace(/\/+$/, "");
    const a = resolveApp(s);
    const lib = libs.find((l) => l.repo.toLowerCase() === lower.replace(/^github\.com\//, ""));
    const isRepo = /^(github\.com\/)?[\w.-]+\/[\w.-]+$/.test(lower) && !/\.[a-z]{2,}\//.test(lower.split("/")[0] + "/");
    const isHost = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(lower);
    let hosts = $("f-hosts").value.split(/[,\s]+/).map((x) => x.trim()).filter(Boolean);
    if (!hosts.length && a) hosts = tls.filter((r) => r.app === a.id).map((r) => r.host);
    if (!hosts.length && isHost) hosts = [lower];
    let repo = $("f-repo").value.trim();
    if (!repo && isRepo) repo = lower.replace(/^github\.com\//, "");
    const name = a ? a.name : lib ? lib.name : isHost ? lower : isRepo ? repo.split("/")[1] : s;
    return { app: name.slice(0, 80), hosts: hosts.slice(0, 5), apk: $("f-apk").value.trim(),
      docs: $("f-docs").value.split(/\s+/).filter(Boolean).slice(0, 3), repo, ai: $("f-ai").checked };
  }

  async function startScan(raw) {
    clearTimeout(pollTimer);
    if (!API) { live.innerHTML = `<div class="result"><h4>Live scanning is not switched on yet</h4><p class="muted">The tracker's own data is shown above. The live scan needs its backend (a Cloudflare Worker) to be deployed; see the project README.</p></div>`; return; }
    const body = buildRequest(raw);
    live.innerHTML = `<div class="result"><h4>Starting live scan of ${esc(body.app)}…</h4></div>`;
    $("scan-btn").disabled = true;
    try {
      const r = await fetch(`${API}/scan`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      const j = await r.json().catch(() => ({}));
      if (!r.ok || !j.id) throw new Error(j.error || `HTTP ${r.status}`);
      window.history.replaceState(null, "", `?scan=${j.id}#check`);
      poll(j.id, Date.now());
    } catch (e) {
      live.innerHTML = `<div class="result"><h4>Could not start the scan</h4><p>${esc(e.message)}</p></div>`;
    } finally { $("scan-btn").disabled = false; }
  }

  async function poll(id, t0) {
    let data = null;
    try { const r = await fetch(`${API}/result/${id}`, { cache: "no-store" }); data = await r.json(); } catch (e) { data = null; }
    if (data) live.innerHTML = renderLive(id, data);
    const done = data && (data.status === "done" || data.status === "error");
    if (!done && Date.now() - t0 < 20 * 60 * 1000) pollTimer = setTimeout(() => poll(id, t0), 4000);
    else if (!done) live.innerHTML += `<p class="muted">Still not finished after 20 minutes. Reload this page later; the link keeps working.</p>`;
  }

  const stepBadge = (st) => {
    const s = st.status;
    const label = s === "running" ? `running${st.substep ? ": " + SUB[st.substep] : ""}…` : s === "done" ? "done" : s === "error" ? "error" : s === "skipped" ? "skipped" : "waiting";
    return `<span class="step step-${esc(s)}">${esc(label)}</span>`;
  };

  function renderLive(id, d) {
    if (d.status === "queued") return `<div class="result live"><h4>Scan ${esc(id)} is queued</h4><p class="muted">Waiting for a GitHub runner to start (usually under a minute)…</p></div>`;
    const req = d.request || {};
    const steps = d.steps || {};
    let h = `<div class="result live"><h4>Live scan: ${esc(req.app || "")} <span class="muted">· ${esc(d.status)}</span></h4>
      <p class="muted small">Scan <code>${esc(id)}</code> · started ${esc(d.started || "")}${d.run_url ? ` · <a href="${esc(d.run_url)}">run log</a>` : ""} · <a href="?scan=${esc(id)}#check">link to this result</a></p>`;
    if ((d.notes || []).length) h += `<p class="muted small">${d.notes.map(esc).join("; ")}</p>`;
    if (d.error) h += `<p class="no">${esc(d.error)}</p>`;
    h += `<ul class="steps">${Object.keys(STEP_NAME).map((k) => steps[k] ? `<li>${STEP_NAME[k]} ${stepBadge(steps[k])}${steps[k].reason ? ` <span class="muted">${esc(steps[k].reason)}</span>` : ""}${steps[k].error ? ` <span class="no">${esc(steps[k].error)}</span>` : ""}</li>` : "").join("")}</ul>`;

    const t = steps.tls && steps.tls.result;
    if (t) h += `<h5>Server key exchange</h5><div class="table-scroll"><table class="plain"><thead><tr><th>Server</th><th>Key exchange</th><th>Post-quantum</th><th>Leaf signature</th></tr></thead><tbody>` +
      t.map((r) => `<tr><td><code>${esc(r.host)}</code></td><td>${r.ok ? `<code>${esc(r.group)}</code>` : `<span class="muted">${esc(r.error)}</span>`}</td><td>${r.ok ? (r.pq ? '<span class="yes">Yes</span>' : '<span class="no">No</span>') : "—"}</td><td>${esc(r.leaf_signature || "")}</td></tr>`).join("") +
      `</tbody></table></div><p class="muted small">Covers only the connection to the server, not the end-to-end encryption inside it.</p>`;

    const a = steps.apk && steps.apk.result;
    if (a) h += renderApk(a);

    const c = steps.code && steps.code.result;
    if (c) h += `<h5>Code: ${esc(c.repo)}</h5><p>Files mentioning post-quantum key exchange: ${refs(c, "pq_kem")} · post-quantum signatures: ${refs(c, "pq_sig")}${c.commit ? ` <span class="muted">(commit ${esc(String(c.commit).slice(0, 10))})</span>` : ""}</p>`;

    const ru = steps.rules && steps.rules.result;
    if (ru) h += renderAi(ru, req.app);
    const ai = steps.ai && steps.ai.result;
    if (ai) h += renderAi(ai, req.app);
    return h + `</div>`;
  }

  function renderApk(a) {
    if (!a.ok) return `<h5>APK</h5><p class="no">${esc(a.error || "scan failed")}</p>`;
    const m = a.manifest || {};
    const certs = Object.entries(a.signing || {}).filter(([k]) => k !== "error").flatMap(([scheme, list]) => (list || []).map((c) => ({ scheme, ...c })));
    const uniq = [];
    for (const c of certs) { const u = uniq.find((x) => x.sha256 && x.sha256 === c.sha256); if (u) u.schemes.push(c.scheme); else uniq.push({ ...c, schemes: [c.scheme] }); }
    const pq = Object.entries(a.pq_terms || {});
    const cl = Object.entries(a.classical_terms || {});
    let h = `<h5>APK: ${esc(m.package || "unknown package")} ${m.versionName ? `v${esc(m.versionName)}` : ""}</h5>
      <p class="muted small">${(a.download.bytes / 1e6).toFixed(1)} MB · SHA-256 <code>${esc(a.download.sha256.slice(0, 16))}…</code> · ${a.files.dex} DEX files, ${a.files.native_libs} native libraries</p>`;
    const keyName = (c) => `${/rsa/i.test(c.public_key || "") ? "RSA" : /ec/i.test(c.public_key || "") ? "Elliptic curve" : esc(c.public_key || "?")}${c.key_bits ? ` ${c.key_bits}-bit` : ""}`;
    if (uniq.length) h += `<p>App signing key${uniq.length > 1 ? "s" : ""}: ${uniq.map((c) => `<strong>${keyName(c)}</strong> <span class="muted small">(${esc(c.schemes.join(", "))}${c.signature_algorithm ? ", " + esc(c.signature_algorithm) : ""})</span>`).join(" · ")} <span class="no">classical</span><br><span class="muted small">Phones trust app updates because of this key${uniq.length > 1 ? " (scheme v3.1 means the key was rotated; newer Android versions check the rotated key, older ones the original)" : ""}. Anyone who can break the key's math could sign a fake update.</span></p>`;
    h += `<p>Crypto libraries found: ${Object.keys(a.libraries || {}).length ? Object.entries(a.libraries).map(([k, v]) => `<span class="pill" title="${esc(v.note)}">${esc(k)}</span>`).join(" ") : '<span class="muted">none recognised</span>'}</p>`;
    h += `<p>Post-quantum names in the code: ${pq.length ? pq.map(([k, v]) => `<span class="yes">${esc(k)}</span> <span class="muted">(${v.dex} in Java/Kotlin code, ${v.native} in native code)</span>`).join("; ") : '<span class="no">none found</span>'}</p>`;
    h += `<p class="muted small">Classical names: ${cl.length ? cl.map(([k, v]) => `${esc(k)} ×${v.dex + v.native}`).join(", ") : "none"}. Finding a name shows the code is shipped, not that it is used.</p>`;
    return h;
  }

  function renderAi(ai, appName) {
    const isRules = ai.kind === "rules";
    if (!ai.ok) return `<h5>${isRules ? "Rule-based check" : "AI assessor"}</h5><p class="no">${esc(ai.error || "failed")}</p>`;
    const tracked = resolveApp(appName || "");
    const docs = (ai.documents || []).filter((x) => x.ok);
    let h = `<h5>${isRules ? "Rule-based draft" : "AI assessor draft"} <span class="grade g-${esc(ai.grade)}">${esc(ai.grade)}</span> <span class="tag notable">Not reviewed</span></h5>
      <p class="muted small">${esc(ai.agent.name)} v${esc(ai.agent.version)} · ${esc(ai.agent.model)} · rules ${esc(ai.spec_sha256)} · ${ai.flag_count} automatic correction${ai.flag_count === 1 ? "" : "s"}${ai.usage && ai.usage.estimated_cost_usd ? ` · about $${ai.usage.estimated_cost_usd}` : " · free"}</p>
      ${isRules ? `<p class="muted small">Fixed keyword rules (<a href="${REPO}/blob/main/agent/rules.json">agent/rules.json</a>): the same documents always give the same answer. Rules cannot understand meaning, so treat this as a first pass.</p>` : ""}`;
    const mA = ai.model_answer || {};
    if (mA.e2ee) h += `<p>End-to-end encryption: <strong>${esc(mA.e2ee)}</strong>. ${esc(mA.e2ee_note || "")} ${mA.protocol ? `<span class="muted">Protocol: ${esc(mA.protocol)}.</span>` : ""}</p>`;
    h += `<div class="table-scroll"><table class="plain"><thead><tr><th>Layer</th><th>${isRules ? "Rule draft" : "AI draft"}</th>${tracked ? "<th>Tracker (reviewed)</th>" : ""}<th>Evidence</th><th>Quote and reasoning</th></tr></thead><tbody>` +
      ai.layers.map((l) => {
        const L = LAYERS.find((x) => x.id === l.id) || { name: "" };
        const tr = tracked ? layerStatus(tracked, l.id) : null;
        return `<tr><td>${esc(l.id)} ${esc(L.name)}</td><td><span class="chip s-${esc(l.status)}">${esc(LABEL[l.status] || l.status)}</span></td>${tracked ? `<td><span class="chip s-${esc(tr.status)}">${esc(LABEL[tr.status] || tr.status)}</span></td>` : ""}<td>${esc(l.evidence)}${l.source && l.source !== "none" ? `<br><span class="muted small">${l.source_url ? `<a href="${esc(l.source_url)}">${esc(l.source)}</a>` : esc(l.source)}</span>` : ""}</td>
          <td>${l.quote ? `<q>${esc(l.quote)}</q><br>` : ""}<span class="muted small">${esc(l.reasoning)}</span>${(l.flags || []).length ? `<br><span class="no small">${l.flags.map(esc).join("; ")}</span>` : ""}</td></tr>`;
      }).join("") + `</tbody></table></div>`;
    h += `<p class="muted small">Documents read: ${docs.length ? docs.map((x) => `${esc(x.id)} <a href="${esc(x.url)}">${esc(x.title || x.url)}</a>${x.truncated ? " (first part only)" : ""}`).join(" · ") : "none could be downloaded"}.
      Every quote was checked word for word against these documents by code. ${esc(mA.overall_note || "")}</p>`;
    return h;
  }

  $("check-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const q = $("check-input").value;
    if (!q.trim()) {
      $("check-result").innerHTML = `<div class="result"><h4>Type an app name first</h4><p class="muted">For example WhatsApp, Signal or org.telegram.messenger.</p></div>`;
      live.innerHTML = "";
      $("check-input").focus();
      return;
    }
    $("check-result").innerHTML = check(q);
    startScan(q);
    // the details panel can push the answer below the fold: bring it into view
    $("check-result").scrollIntoView({ behavior: "smooth", block: "start" });
  });
  const scanParam = new URLSearchParams(location.search).get("scan");
  if (scanParam && /^\d{8}-[a-z0-9]{10}$/.test(scanParam) && API) { live.innerHTML = `<div class="result"><h4>Loading scan ${esc(scanParam)}…</h4></div>`; poll(scanParam, Date.now()); }
})();
