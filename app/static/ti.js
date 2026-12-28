/* Sungur threat intel UI (VirusTotal, AbuseIPDB): verdict pills, table cells, the indicator card, the case
 * enrichment bar and Administration > Settings. Every value from the services is third-party text: textContent only (h()). */
"use strict";

const TI_VCLS = { malicious: "bad", suspicious: "warn", clean_or_unknown: "ok", not_looked_up: "muted" };
const TI_VLBL = { malicious: "MALICIOUS", suspicious: "SUSPICIOUS", clean_or_unknown: "CLEAN", not_looked_up: "not looked up" };
const tiVtColor = (m) => (m >= 15 ? "var(--bad)" : m >= 5 ? "var(--warn)" : m > 0 ? "var(--accent)" : "var(--ok)");
const tiAbuseColor = (s) => (s >= 75 ? "var(--bad)" : s >= 25 ? "var(--warn)" : s >= 10 ? "var(--accent)" : "var(--ok)");
const tiPill = (v) => pill(TI_VLBL[v] || v || "?", TI_VCLS[v] || "muted");
const tiAgo = (t) => (t ? `${Math.max(0, Math.round((Date.now() / 1000 - t) / 3600))} h ago` : "");

/** Compact cell for tables: verdict + "VT m/t" + "Abuse n%". c = the API's compact summary or null. */
function tiCell(c) {
  if (!c) return h("span", { class: "muted small" }, "–");
  const unseen = c.vt === "0/0" && c.abuse == null && c.verdict === "clean_or_unknown";
  return h("span", { class: "ticell" }, unseen ? pill("UNKNOWN", "muted") : tiPill(c.verdict),
    c.vt === "0/0" ? h("span", { class: "small muted", title: "VirusTotal has no record of it" }, " VT not seen")
      : c.vt ? h("span", { class: "small", title: "VirusTotal engines flagging it", style: `color:${tiVtColor(c.vt_malicious || 0)}` }, ` VT ${c.vt}`) : null,
    c.abuse != null ? h("span", { class: "small", title: `AbuseIPDB confidence score, ${c.reports || 0} report(s)`, style: `color:${tiAbuseColor(c.abuse)}` }, ` AbIPDB ${c.abuse}%`) : null,
    c.tor ? h("span", { class: "pill warn", style: "margin-left:4px" }, "Tor") : null);
}

/** Full card for one indicator (IP or hash). Cached by default; analysts can look up live. */
async function tiCard(value, cid, box) {
  box = box || h("div", { class: "ticard" });
  const seenBox = tiSeen(value, cid);  // built once, kept across redraws
  box.replaceChildren(h("div", { class: "muted small" }, h("span", { class: "spin" }), " threat intel…"));
  const draw = (r, msg) => {
    const vt = r.sources.find((s) => s.source === "virustotal") || {};
    const ab = r.sources.find((s) => s.source === "abuseipdb") || {};
    const errs = r.sources.filter((s) => (s.error && s.error !== "not_looked_up") || s._note)
      .map((s) => s._note ? `${s.source}: ${s._note.replace(/: (\w+)$/, (m, e) => `: ${TI_ERR[e] || e}`)}` : `${s.source}: ${TI_ERR[s.error] || s.error}${s.retry_in ? ` (retry in ${s.retry_in}s)` : ""}`);
    const det = vt.detections || {};
    const rows = [];
    if (vt.found) {
      rows.push(["VirusTotal", h("b", { style: `color:${tiVtColor(det.malicious || 0)}` }, vt.detection_rate || "0/0"),
        det.suspicious ? h("span", { class: "muted" }, ` · ${det.suspicious} suspicious`) : null, vt.reputation != null ? h("span", { class: "muted" }, ` · reputation ${vt.reputation}`) : null]);
      if (r.kind === "ip") rows.push(["Network", [vt.as_owner, vt.asn ? `AS${vt.asn}` : null, vt.country, vt.network].filter(Boolean).join(" · ")]);
      else rows.push(["File", [vt.file_name, vt.file_type, vt.file_size ? bytes(vt.file_size) : null].filter(Boolean).join(" · ")],
        ["Family", vt.popular_threat_names || "–"]);
      if ((vt.tags || []).length) rows.push(["Tags", vt.tags.join(", ")]);
    } else if (vt.source && !vt.error) rows.push(["VirusTotal", h("span", { class: "muted" }, "not known to VirusTotal")]);
    if (ab.found) {
      rows.push(["AbuseIPDB", h("b", { style: `color:${tiAbuseColor(ab.abuse_confidence_score || 0)}` }, `${ab.abuse_confidence_score}%`),
        h("span", { class: "muted" }, ` · ${ab.total_reports || 0} report(s) from ${ab.num_distinct_users || 0} user(s)${ab.last_reported ? ` · last ${String(ab.last_reported).slice(0, 10)}` : ""}`)]);
      rows.push(["Owner", [ab.isp, ab.usage_type, ab.domain, ab.country].filter(Boolean).join(" · ")]);
      if (ab.is_tor) rows.push(["Tor", h("b", { style: "color:var(--warn)" }, "Tor exit node")]);
      if (ab.is_whitelisted) rows.push(["Allow-listed", "yes (AbuseIPDB)"]);
    }
    if ((vt.resolutions || []).length) rows.push(["Passive DNS", h("div", {}, vt.resolutions.map((x) => h("div", { class: "mono small" }, `${x.hostname}${x.last_resolved ? `  (${x.last_resolved})` : ""}`)))]);
    const ext = r.kind === "ip"
      ? [["VirusTotal", `https://www.virustotal.com/gui/ip-address/${encodeURIComponent(value)}`], ["AbuseIPDB", `https://www.abuseipdb.com/check/${encodeURIComponent(value)}`]]
      : [["VirusTotal", `https://www.virustotal.com/gui/file/${encodeURIComponent(value)}`]];
    const looked = r.verdict !== "not_looked_up";
    box.replaceChildren(...[
      h("div", { class: "tihead" }, h("b", {}, "Threat intel "), tiPill(r.verdict), r.confidence && looked ? h("span", { class: "muted small" }, ` confidence ${r.confidence}`) : null,
        h("div", { class: "spacer" }), r.fetched ? h("span", { class: "muted small" }, `checked ${tiAgo(r.fetched)}`) : null,
        can("analyst") ? h("button", { class: "small", title: looked ? "Ask VirusTotal / AbuseIPDB again (uses quota)" : "Look this up on VirusTotal / AbuseIPDB (uses quota, sends the indicator out)",
          onclick: async (e) => { e.stopPropagation(); e.target.disabled = true; try { draw(await api(`/api/ti/lookup?${new URLSearchParams({ v: value, live: 1, refresh: looked ? 1 : 0, case: cid || "" })}`)); } catch (x) { draw(r, x.message); } } },
        looked ? "Refresh" : "Look up") : null),
      rows.length ? h("div", { class: "tikv" }, rows.map(([k, ...v]) => [h("div", { class: "muted small" }, k), h("div", { class: "small" }, ...v)])) : null,
      errs.length || msg ? h("div", { class: "muted small", style: "color:var(--warn)" }, [msg, ...errs].filter(Boolean).join(" · ")) : null,
      h("div", { class: "small" }, ext.map(([l, u]) => h("a", { href: u, target: "_blank", rel: "noopener noreferrer", style: "margin-right:10px", onclick: (e) => e.stopPropagation() }, `${l} ↗`))),
      seenBox].filter(Boolean));
  };
  try { draw(await api(`/api/ti/lookup?${new URLSearchParams({ v: value })}`)); } catch (e) { box.replaceChildren(h("div", { class: "muted small" }, `Threat intel: ${e.message}`)); }
  return box;
}
/** "Seen in Sungur": the other cases and the HX alerts holding this IP or hash (a local search). */
function tiSeen(value, cid) {
  const box = h("div", { class: "small tiseen" }, h("span", { class: "muted" }, "Seen in Sungur: …"));
  api(`/api/ti/seen?${new URLSearchParams({ v: value })}`).then((d) => {
    const others = d.cases.filter((c) => c.id !== cid);
    const here = d.cases.length - others.length;
    const parts = [h("b", {}, "Seen in Sungur: ")];
    if (!others.length && !d.alerts.total) parts.push(h("span", { class: "muted" }, here ? "only in this case" : "nowhere else"));
    others.slice(0, 8).forEach((c, i) => parts.push(i ? ", " : "", h("a", { href: `#/case/${c.id}`, title: [c.what, c.path, c.first && `${c.first} → ${c.last}`].filter(Boolean).join("\n"),
      onclick: (e) => e.stopPropagation() }, c.host), h("span", { class: "muted" }, ` (${c.what})`)));
    if (others.length > 8) parts.push(h("span", { class: "muted" }, ` and ${others.length - 8} more case(s)`));
    if (d.alerts.total) parts.push(others.length ? " · " : "", h("a", { href: `#/hx/alerts`, title: d.alerts.recent.map((a) => `${a.reported_at || ""} ${a.title || ""}`).join("\n"),
      onclick: (e) => {
        e.stopPropagation(); e.preventDefault(); closeDrawer();
        Object.assign(aState, { q: value, status: "", days: "", source: "", offset: 0 });
        if (location.hash === "#/hx/alerts") hxAlerts(); else location.hash = "#/hx/alerts";  // same hash: no route change
      } }, `${d.alerts.total} HX alert(s)`));
    if (d.aliases.length) parts.push(h("span", { class: "muted", title: d.aliases.join("\n") }, " · also by its other hashes"));
    box.replaceChildren(...parts);
  }).catch((e) => box.replaceChildren(h("span", { class: "muted" }, `Seen in Sungur: ${e.message}`)));
  return box;
}
const TI_ERR = { no_api_key: "no key configured", rate_limited_local: "free-tier limit reached", quota_today: "daily quota used",
  rate_limited: "service says too many requests", unauthorized: "key refused", timeout: "timed out" };

/** Threat intel bar on the Connections page: counts, Enrich button, job progress.
 * onFilter() after st.tiFlag changes; onProgress() when new results arrived (reload the table). */
function tiCaseBar(cid, st, onFilter, onProgress) {
  const box = h("div", { class: "tibar" });
  let timer = null, lastDone = -1, wasRunning = false;
  async function draw() {
    if (!document.body.contains(box) && timer) { clearTimeout(timer); return; }
    let d;
    try { d = await api(`/api/cases/${cid}/ti`); } catch (e) { box.replaceChildren(h("span", { class: "muted small" }, `Threat intel: ${e.message}`)); return; }
    const c = d.counts, job = (d.jobs || [])[0], running = job && job.state === "running";
    const srcs = d.status.sources, keyed = Object.values(srcs).some((s) => s.configured);
    const quota = Object.entries(srcs).filter(([, s]) => s.configured).map(([k, s]) => `${k === "virustotal" ? "VT" : "AbuseIPDB"} ${s.used_today}/${s.limits.per_day} today`).join(" · ");
    box.replaceChildren(...[
      h("b", {}, "Threat intel"),
      h("span", { class: "muted small" }, ` ${fmt(c.looked_up)} of ${fmt(c.public_ips)} public IPs checked`),
      c.malicious ? h("span", { class: "pill bad", style: "margin-left:6px" }, `${c.malicious} malicious`) : null,
      c.suspicious ? h("span", { class: "pill warn", style: "margin-left:6px" }, `${c.suspicious} suspicious`) : null,
      (c.malicious || c.suspicious) ? h("span", { class: `chip ${st.tiFlag ? "on" : ""}`, style: "margin-left:8px", onclick: () => { st.tiFlag = !st.tiFlag; draw(); onFilter(); } }, "only flagged") : null,
      h("div", { class: "spacer" }),
      running ? h("span", { class: "small" }, h("span", { class: "spin" }), ` ${fmt(job.done)} / ${fmt(job.total)} · ${job.message || ""} `,
        h("button", { class: "ghost small", onclick: async () => { await api(`/api/ti/jobs/${job.id}`, { method: "DELETE" }); draw(); } }, "Cancel")) : null,
      !running && job && job.state === "done" ? h("span", { class: "muted small" }, `last run ${when(job.updated)} · `) : null,
      h("span", { class: "muted small", title: "Free-tier usage, shared by every case and tenant" }, quota || "no key configured"),
      can("analyst") && !running ? h("button", { class: "small", style: "margin-left:8px", disabled: !keyed || !c.public_ips,
        title: keyed ? "Look up this case's public IPs on VirusTotal and AbuseIPDB (cached results are reused; only public IPs leave Sungur)" : "Add a key on Administration > Settings first",
        onclick: async (e) => { e.target.disabled = true; try { const r = await jsend(`/api/cases/${cid}/ti/enrich`, { kind: "ips" }); if (r && r.over_cap) alert(`${r.queued} IPs queued; ${r.over_cap} more are over the bulk cap (Settings).`); } catch (x) { alert(x.message); } draw(); } },
      c.looked_up && c.looked_up >= c.public_ips ? "Refresh stale" : "Enrich public IPs") : null].filter(Boolean));
    // refresh the table while results arrive, and once more when the job ends
    if (running && lastDone >= 0 && job.done !== lastDone) onProgress();
    if (!running && wasRunning) onProgress();
    wasRunning = !!running;
    lastDone = running ? job.done : -1;
    clearTimeout(timer);
    if (running) timer = setTimeout(draw, 5000);
  }
  draw();
  return box;
}

/* ---------------- Administration > Settings ---------------- */
async function settingsPage() {
  crumbs(h("span", {}, "Administration"), h("span", {}, "›"), h("b", {}, "Settings"));
  tabs(null, null, false);
  const msg = h("div");
  const box = h("div");
  main(h("div", { class: "page" }, h("h2", {}, "Settings"), msg, box));
  async function draw() {
    const s = await api("/api/ti/status");
    const admin = can("admin");
    const src = (key, label, fields) => {
      const x = s.sources[key];
      const keyIn = h("input", { type: "password", placeholder: x.configured ? `stored key ${x.hint} (type to replace)` : "paste the API key", style: "width:360px", autocomplete: "off" });
      const lim = fields.map(([f, l]) => [f, l, h("input", { type: "text", value: x.limits[f.split("_").slice(1).join("_")] ?? "", style: "width:90px" })]);
      return h("div", { class: "card", style: "margin-bottom:14px" },
        h("h3", {}, label),
        kv([["Key", x.configured ? h("span", {}, pill("configured", "ok"), ` ${x.hint} · from ${x.origin}`) : pill("not configured", "muted")],
          ["Used", `${fmt(x.used_minute)} in the last minute · ${fmt(x.used_today)} today (UTC) of ${fmt(x.limits.per_day)}`],
          x.backoff_until * 1000 > Date.now() ? ["Paused", `until ${when(x.backoff_until)} (the service refused: too many requests or a bad key)`] : null].filter(Boolean)),
        admin ? h("div", { class: "frow", style: "margin-top:10px;flex-wrap:wrap;gap:8px" }, keyIn,
          h("button", { class: "primary", onclick: async () => { if (!keyIn.value.trim()) return; try { await jsend("/api/ti/settings", { [`${key === "virustotal" ? "vt" : "abuseipdb"}_key`]: keyIn.value.trim() }, "PUT"); flash(msg, `${label} key saved (encrypted).`); draw(); } catch (e) { err(msg, e); } } }, "Save key"),
          x.origin === "settings" ? h("button", { onclick: async () => { if (!confirm(`Remove the ${label} key stored in Sungur? The .env key (if any) is used instead.`)) return; await jsend("/api/ti/settings", { [`${key === "virustotal" ? "vt" : "abuseipdb"}_key`]: "" }, "PUT"); flash(msg, "Stored key removed."); draw(); } }, "Remove stored key") : null) : null,
        admin ? h("div", { class: "frow", style: "margin-top:10px;gap:8px" }, lim.map(([f, l, inp]) => h("label", { class: "muted small" }, `${l} `, inp)),
          h("button", { onclick: async () => { const body = {}; lim.forEach(([f, , inp]) => { if (inp.value.trim()) body[f] = Number(inp.value.trim()); });
            try { await jsend("/api/ti/settings", body, "PUT"); flash(msg, "Limits saved."); draw(); } catch (e) { err(msg, e); } } }, "Save limits")) : null);
    };
    const capIn = h("input", { type: "text", value: s.bulk_cap, style: "width:90px" });
    const irisCard = await irisSettingsCard(msg);
    const tokensCard = admin ? await apiTokensCard(msg) : null;
    box.replaceChildren(
      irisCard,
      tokensCard || "",
      h("p", { class: "muted" }, "Threat intel keys are shared by all tenants. Keys saved here are encrypted (", s.key_file, ") and take precedence over SUNGUR_VT_KEY / SUNGUR_ABUSEIPDB_KEY in .env. Only public IP addresses and file hashes are ever sent, as lookups; every lookup is in the audit log. Defaults match the free tiers; raise them only for a paid plan."),
      src("virustotal", "VirusTotal", [["vt_per_min", "per minute"], ["vt_per_day", "per day"]]),
      src("abuseipdb", "AbuseIPDB", [["abuseipdb_per_day", "per day"]]),
      h("div", { class: "card" }, h("h3", {}, "Bulk enrichment"),
        h("p", { class: "muted small" }, `Largest number of indicators one "Enrich" queues. Bulk jobs use at most 3 of VirusTotal's 4 lookups a minute, so single clicks still go through. ${fmt(s.cached)} results cached.`),
        can("admin") ? h("div", { class: "frow", style: "gap:8px" }, capIn, h("button", { onclick: async () => { try { await jsend("/api/ti/settings", { bulk_cap: Number(capIn.value) }, "PUT"); flash(msg, "Saved."); draw(); } catch (e) { err(msg, e); } } }, "Save"),
          h("div", { class: "spacer" }), h("button", { title: "Looks up 8.8.8.8 once per configured service (uses one call each)", onclick: async () => {
            try { const r = await jsend("/api/ti/test", {}); flash(msg, Object.entries(r).map(([k, v]) => `${k}: ${v.ok ? "OK" : (TI_ERR[v.error] || v.error)}`).join(" · "), Object.values(r).every((v) => v.ok) ? "ok" : "warn"); draw(); } catch (e) { err(msg, e); } } }, "Test keys")) : null));
  }
  await draw();
}

/* ---------------- hashes (Findings page) and the row drawer ---------------- */
const TI_TIER = ["already flagged by a rule", "running or networked processes, agent detections", "execution and persistence", "other executables"];

/** Bar on the Findings page: the case's file hashes, Enrich (top N by priority), progress. onProgress() reloads findings. */
function tiHashBar(cid, onProgress) {
  const box = h("div", { class: "tibar" });
  let timer = null, lastDone = -1, wasRunning = false;
  async function draw() {
    if (!document.body.contains(box) && timer) { clearTimeout(timer); return; }
    let d;
    try { d = await api(`/api/cases/${cid}/ti/hashes`); } catch (e) { box.replaceChildren(h("span", { class: "muted small" }, `Threat intel: ${e.message}`)); return; }
    const c = d.counts, job = (d.jobs || [])[0], running = job && job.state === "running";
    if (!c.hashes) { box.replaceChildren(); box.hidden = true; return; }
    box.hidden = false;
    const vt = d.status.sources.virustotal;
    const todo = c.hashes - c.checked;
    box.replaceChildren(...[
      h("b", {}, "File hashes"),
      h("span", { class: "muted small", title: d.tiers.map((t) => `${TI_TIER[t.tier]}: ${fmt(t.checked)} of ${fmt(t.hashes)} checked`).join("\n") },
        ` ${fmt(c.checked)} of ${fmt(c.hashes)} checked on VirusTotal`),
      c.malicious_in_case ? h("span", { class: "pill bad", style: "margin-left:6px", title: "Every row with one of these hashes is a finding (source: threat intel)" },
        `${c.malicious_in_case} malicious → ${fmt(c.finding_rows)} finding rows`) : null,
      c.suspicious ? h("span", { class: "pill warn", style: "margin-left:6px", title: "1 to 5 engines: not made a finding" }, `${c.suspicious} suspicious`) : null,
      h("div", { class: "spacer" }),
      running ? h("span", { class: "small" }, h("span", { class: "spin" }), ` ${fmt(job.done)} / ${fmt(job.total)} · ${job.message || ""} `,
        h("button", { class: "ghost small", onclick: async () => { await api(`/api/ti/jobs/${job.id}`, { method: "DELETE" }); draw(); } }, "Cancel")) : null,
      h("span", { class: "muted small", title: "Free-tier usage, shared by every case and tenant" }, vt.configured ? `VT ${fmt(vt.used_today)}/${fmt(vt.limits.per_day)} today` : "no VirusTotal key"),
      can("analyst") && !running && todo > 0 ? h("button", { class: "small", style: "margin-left:8px", disabled: !vt.configured,
        title: vt.configured ? `Looks up the ${fmt(Math.min(todo, d.bulk_cap))} most interesting unchecked hashes first (${TI_TIER.join(", then ")}; unusual folders before system folders). Only the hash is sent. A malicious result becomes a finding.`
          : "Add a VirusTotal key on Administration > Settings first",
        onclick: async (e) => { e.target.disabled = true; try { await jsend(`/api/cases/${cid}/ti/enrich`, { kind: "hashes" }); } catch (x) { alert(x.message); } draw(); } },
      `Check ${fmt(Math.min(todo, d.bulk_cap))} hashes`) : null].filter(Boolean));
    if (running && lastDone >= 0 && job.done !== lastDone) onProgress();
    if (!running && wasRunning) onProgress();
    wasRunning = !!running;
    lastDone = running ? job.done : -1;
    clearTimeout(timer);
    if (running) timer = setTimeout(draw, 5000);
  }
  draw();
  return box;
}

const TI_HASH_RE = /^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/i;
const TI_EMPTY = new Set(["d41d8cd98f00b204e9800998ecf8427e", "da39a3ee5e6b4b0d3255bfef95601890afd80709",
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"]);
const TI_IP_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const tiPrivate = (ip) => /^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|22[4-9]\.|2[3-5]\d\.)/.test(ip);

/** Hashes and public IPs in a row's fields (Amcache's file_identifier is "0000" + SHA1). At most 6. */
function tiIndicators(fields) {
  const out = new Map();
  for (const [k, v] of fields) {
    if (v == null) continue;
    let s = String(v).trim();
    if (k === "file_identifier" && /^0000[0-9a-f]{40}$/i.test(s)) s = s.slice(4);
    if (TI_HASH_RE.test(s) && !TI_EMPTY.has(s.toLowerCase())) out.set(s.toLowerCase(), k);
    else if (TI_IP_RE.test(s) && !tiPrivate(s)) out.set(s, k);
  }
  return [...out].slice(0, 6);
}

function tiCompactOf(r) {
  const vt = r.sources.find((s) => s.source === "virustotal" && s.found);
  const ab = r.sources.find((s) => s.source === "abuseipdb" && s.found);
  const vtAnswered = r.sources.some((s) => s.source === "virustotal" && !s.error);
  return { verdict: r.verdict, vt: vt ? vt.detection_rate : vtAnswered ? "0/0" : null, vt_malicious: vt ? (vt.detections || {}).malicious || 0 : 0,
    abuse: ab ? ab.abuse_confidence_score : null, reports: ab ? ab.total_reports : 0, tor: ab && ab.is_tor };
}

/** One line per indicator: value, where it came from, cached verdict; a click opens the full card (lookup, seen). */
function tiIndicatorLines(pairs, cid) {
  const box = h("div");
  for (const [v, k] of pairs) {
    const cell = h("span", { class: "muted small" }, "…");
    const card = h("div", { hidden: true });
    box.append(h("div", { class: "tiline", title: "Show the threat intel card", onclick: () => { card.hidden = !card.hidden; if (!card.hidden && !card.firstChild) tiCard(v, cid, card); } },
      h("span", { class: "mono small ellip" }, v), k ? h("span", { class: "muted small" }, ` ${k} `) : null, cell), card);
    api(`/api/ti/lookup?${new URLSearchParams({ v })}`).then((r) => cell.replaceWith(r.verdict === "not_looked_up" ? h("span", { class: "muted small" }, "not checked") : tiCell(tiCompactOf(r))))
      .catch((e) => cell.replaceWith(h("span", { class: "muted small", title: e.message }, "–")));
  }
  return box;
}

/** Drawer section for a row's (or an alert's) hashes and public IPs. */
function tiDrawerSection(cid, fields) {
  const inds = tiIndicators(fields);
  if (!inds.length) return null;
  return h("div", { class: "field" }, h("div", { class: "k" }, "Threat intel"), tiIndicatorLines(inds, cid));
}
