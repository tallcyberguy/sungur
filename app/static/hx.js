/* Sungur: sidebar navigation and the multi-tenant Trellix HX pages.
 * Loaded before app.js; uses its helpers (h, api, main, crumbs, pill, when, bytes, fmt) at call time.
 * HX data is customer data and partly attacker-influenced: textContent only, never innerHTML. */
"use strict";

let ME = { user: "", role: "viewer" };
let HXSUM = null;
const ROLE_RANK = { viewer: 0, analyst: 1, admin: 2 };
const can = (r) => (ROLE_RANK[ME.role] ?? 0) >= ROLE_RANK[r];
const jsend = (url, body, method = "POST") => api(url, { method, headers: { "content-type": "application/json" }, body: JSON.stringify(body || {}) });
const hxTenant = () => localStorage.getItem("sungur-tenant") || "";
function ago(t) {
  if (!t) return "";
  const s = typeof t === "number" ? t : Date.parse(t) / 1000;
  if (!s) return String(t);
  const d = Date.now() / 1000 - s;
  if (d < 60) return "just now";
  if (d < 3600) return `${Math.round(d / 60)} min ago`;
  if (d < 86400) return `${Math.round(d / 3600)} h ago`;
  return `${Math.round(d / 86400)} d ago`;
}
const isoLocal = (t) => (t ? new Date(t).toLocaleString("en-GB") : "");
const CONT_CLS = (s) => (!s || s === "normal" ? "muted" : /contained$/.test(s) ? "bad" : "warn");
const contPill = (s) => (s && s !== "normal" ? pill(s.replace(/_/g, " "), CONT_CLS(s)) : null);
const SRC_CLS = { IOC: "info", MAL: "bad", EXD: "warn" };
const STATE_CLS = (s) => (/COMPLETE|done/i.test(s || "") ? "ok" : /ERROR|FAIL|reject|CANCEL/i.test(s || "") ? "bad" : /pending|QUEUED|NEW|REQUESTED/i.test(s || "") ? "muted" : "info");
function flash(box, msg, cls = "ok") { box.replaceChildren(h("div", { class: `banner ${cls}` }, msg)); }
function err(box, e) { flash(box, "Error: " + e.message, "bad"); }

/* ---------------- sidebar ---------------- */
const NAV = [
  ["Operations", [["#/dashboard", "Dashboard", "dash"]]],
  ["Forensics", [["#/", "Cases", "cases"], ["#/iocs", "IOCs", "iocs"]]],
  ["Trellix HX", [["#/hx", "Overview", "hx"], ["#/hx/alerts", "Alerts", "alerts"], ["#/hx/hosts", "Hosts", "hosts"],
    ["#/hx/acquisitions", "Acquisitions", "acq"], ["#/hx/sweeps", "IOC sweeps", "sweeps"],
    ["#/hx/searches", "Enterprise searches", "searches"], ["#/hx/rules", "Rules", "rules"], ["#/hx/containment", "Containment", "cont"]]],
  ["Administration", [["#/hx/tenants", "Tenants", "tenants"], ["#/customers", "Customers", "customers"], ["#/playbooks", "Playbooks", "playbooks"], ["#/time-limits", "Time limits", "limits"], ["#/users", "Users", "users", "admin"], ["#/rules", "Detection rules", "detrules"], ["#/settings", "Settings", "settings"], ["#/hx/audit", "Audit log", "audit"]]],
];
function navBuild() {
  const nav = $("#sidenav");
  nav.replaceChildren(...NAV.map(([sec, items]) => h("div", { class: "navsec" }, h("div", { class: "navhead" }, sec),
    items.filter(([, , , need]) => !need || can(need)).map(([href, label, key]) => h("a", { href, "data-key": key }, h("span", { class: "navlbl" }, label), h("span", { class: "badge", hidden: true }))))));
  navMark();
  navBadges();
}
function navMark() {
  const hsh = location.hash || "#/";
  const key = hsh.startsWith("#/settings") ? "settings" : hsh.startsWith("#/users") ? "users" : hsh.startsWith("#/customers") ? "customers" : hsh.startsWith("#/playbooks") ? "playbooks" : hsh.startsWith("#/time-limits") ? "limits" : hsh.startsWith("#/rules") ? "detrules" : hsh.startsWith("#/dashboard") ? "dash" : hsh.startsWith("#/iocs") ? "iocs" : hsh.startsWith("#/case") || hsh.startsWith("#/inv/") || hsh === "#/" || hsh === "#" ? "cases"
    : { "": "hx", alerts: "alerts", hosts: "hosts", host: "hosts", acquisitions: "acq", sweeps: "sweeps", sweep: "sweeps", searches: "searches", search: "searches", rules: "rules", containment: "cont", tenants: "tenants", audit: "audit" }[(hsh.split("/")[2] || "")];
  document.querySelectorAll("#sidenav a").forEach((a) => a.classList.toggle("active", a.dataset.key === key));
}
async function navBadges() {
  try { HXSUM = await api("/api/hx/summary"); } catch (e) { return; }
  const t = HXSUM.totals;
  const set = (key, n, cls) => {
    const b = document.querySelector(`#sidenav a[data-key="${key}"] .badge`);
    if (!b) return;
    b.hidden = !n; b.textContent = n > 999 ? "999+" : String(n); b.className = `badge ${cls || ""}`;
  };
  set("alerts", t.new_groups, "bad");
  const ab = document.querySelector('#sidenav a[data-key="alerts"] .badge');
  if (ab) ab.title = `${fmt(t.new_alerts)} new alerts in ${fmt(t.new_groups)} groups`;
  set("cont", t.pending_containment, "warn");
  set("rules", t.pending_rules, "warn");
  set("acq", t.active_jobs, "");
  set("sweeps", t.running_sweeps, "");
  set("tenants", HXSUM.tenants.filter((x) => x.enabled && x.last_error).length, "bad");
}
setInterval(navBadges, 60000);
document.addEventListener("DOMContentLoaded", () => {
  const tog = $("#navToggle");
  if (localStorage.getItem("sungur-nav") === "hidden") document.body.classList.add("navhidden");
  if (tog) tog.onclick = () => { document.body.classList.toggle("navhidden"); localStorage.setItem("sungur-nav", document.body.classList.contains("navhidden") ? "hidden" : ""); };
});

async function tenantPicker(onchange) {
  const sel = $("#tenantPick");
  if (!HXSUM) HXSUM = await api("/api/hx/summary");
  const list = HXSUM.tenants;
  sel.replaceChildren(h("option", { value: "" }, "All tenants"), ...list.map((t) => h("option", { value: t.id, selected: t.id === hxTenant() }, t.name)));
  sel.onchange = () => { localStorage.setItem("sungur-tenant", sel.value); onchange(); };
  $("#tenantSel").hidden = false;
  return list;
}

/* ---------------- router ---------------- */
async function hxRoute(p) {
  view = { name: "hx" };
  setPoll(null);
  tabs(null, null, false);
  $("#tenantSel").hidden = true;
  const page = p[0] || "";
  const pages = { "": hxOverview, alerts: hxAlerts, hosts: hxHosts, acquisitions: hxAcq, sweeps: hxSweeps, searches: hxSearches, rules: hxRules, containment: hxContain, tenants: hxTenants, audit: hxAudit };
  if (page === "host") return hxHost(p[1], p[2]);
  if (page === "sweep") return hxSweep(p[1]);
  if (page === "search") return hxSearch(p[1], p[2]);
  return (pages[page] || hxOverview)();
}
function hxCrumbs(label, ...more) { crumbs(h("span", {}, "Trellix HX"), h("span", {}, "›"), h("b", {}, label), ...more); }

function emptyTenants() {
  return h("div", { class: "card" }, h("h3", {}, "No tenants yet"),
    h("p", {}, "A tenant is one customer's HX controller. ", can("admin") ? h("a", { href: "#/hx/tenants" }, "Add the first tenant") : "Ask an admin to add one", "."),
    h("p", { class: "muted" }, "Sungur talks to each controller over its REST API (port 3000) with an API account per customer, and pins the controller's TLS certificate."));
}

/* ---------------- overview ---------------- */
async function hxOverview() {
  hxCrumbs("Overview");
  const box = h("div", { class: "page" });
  main(box);
  async function refresh() {
    const [s, al] = await Promise.all([api("/api/hx/summary"), api(`/api/hx/alerts?status=open&limit=12&group=1&tenant=${hxTenant()}`)]);
    HXSUM = s;
    navBadges();
    if (!s.tenants.length) { box.replaceChildren(emptyTenants()); return; }
    const ts = hxTenant() ? s.tenants.filter((t) => t.id === hxTenant()) : s.tenants;
    const sum = (f) => ts.reduce((a, t) => a + (f(t) || 0), 0);
    box.replaceChildren(
      h("div", { class: "kpis" },
        kpiLink(fmt(sum((t) => t.alerts.new)), "New alerts", "#/hx/alerts", sum((t) => t.alerts.new) ? "var(--bad)" : null),
        kpiLink(fmt(sum((t) => t.alerts.open)), "Open alerts", "#/hx/alerts"),
        kpiLink(fmt(sum((t) => t.alerts.d1)), "Alerts last 24 h", "#/hx/alerts"),
        kpiLink(fmt(sum((t) => t.contained)), "Contained hosts", "#/hx/containment", sum((t) => t.contained) ? "var(--warn)" : null),
        kpiLink(fmt(s.totals.pending_containment), "Pending approvals", "#/hx/containment", s.totals.pending_containment ? "var(--warn)" : null),
        kpiLink(fmt(sum((t) => t.host_total)), "Managed hosts", "#/hx/hosts")),
      h("div", { class: "tgrid" }, ts.map(tenantCard)),
      h("div", { class: "card", style: "margin-top:14px;padding:0" },
        h("div", { class: "lhead" }, h("b", {}, "Latest open alerts"), " ", h("a", { href: "#/hx/alerts", class: "muted" }, "all alerts ›")),
        alertTable(al.rows, () => refresh())));
  }
  function kpiLink(v, l, href, color) { const k = kpi(v, l, color); k.classList.add("fcard"); k.onclick = () => (location.hash = href); return k; }
  function tenantCard(t) {
    const stale = t.enabled && t.last_ok && Date.now() / 1000 - t.last_ok > 3 * 60 * (t.poll_minutes || 5);
    const status = !t.enabled ? pill("disabled", "muted") : t.last_error ? pill("error", "bad") : !t.last_ok ? pill("not synced", "muted") : stale ? pill("stale", "warn") : pill("ok", "ok");
    return h("div", { class: "card tcard fcard", onclick: () => { localStorage.setItem("sungur-tenant", t.id); location.hash = "#/hx/alerts"; } },
      h("div", { class: "tchead" }, h("b", {}, t.name), h("div", { class: "spacer" }), status),
      h("div", { class: "muted small mono" }, `${t.controller} · HX ${t.version || "?"}`),
      h("div", { class: "tstats" },
        h("div", {}, h("span", { class: "v" }, fmt(t.host_total)), h("span", { class: "l" }, "hosts")),
        h("div", {}, h("span", { class: "v", style: t.alerts.new ? "color:var(--bad)" : null }, fmt(t.alerts.new || 0)), h("span", { class: "l" }, "new")),
        h("div", {}, h("span", { class: "v" }, fmt(t.alerts.open || 0)), h("span", { class: "l" }, "open")),
        h("div", {}, h("span", { class: "v" }, fmt(t.alerts.d7 || 0)), h("span", { class: "l" }, "7 days")),
        h("div", {}, h("span", { class: "v", style: t.contained ? "color:var(--warn)" : null }, fmt(t.contained)), h("span", { class: "l" }, "contained"))),
      t.last_error ? h("div", { class: "small", style: "color:var(--bad);margin-top:6px" }, t.last_error) : null,
      h("div", { class: "muted small", style: "margin-top:6px" }, t.last_ok ? `synced ${ago(t.last_ok)}` : "waiting for first sync", t.jobs ? ` · ${t.jobs} acquisition(s) running` : ""));
  }
  await tenantPicker(refresh);
  await refresh();
  setPoll(refresh, 30000);
}

/* ---------------- alerts ---------------- */
const aState = { status: "open", source: "", days: "", q: "", offset: 0, group: localStorage.getItem("sungur-alertgroup") !== "off" };
/* rows: alerts, or groups of them (n > 1). filters: the list's filters, so a group opens with the alerts it was counted from */
function alertTable(rows, onChange, filters) {
  if (!rows.length) return h("div", { class: "empty" }, "No alerts match.");
  const multi = !hxTenant();
  return h("table", { class: "t" },
    h("tr", {}, ["Reported", multi ? "Tenant" : null, "Host", "Source", "Alert", "Threat intel", "SOC status", "Assignee"].filter(Boolean).map((x) => h("th", {}, x))),
    rows.map((r) => h("tr", { class: `click ${r.soc_status === "new" ? "anew" : ""}`, onclick: () => openAlert(r, onChange, filters) },
      h("td", { class: "mono small", title: r.n > 1 ? `First ${r.first_at}, latest ${r.reported_at}` : r.reported_at }, isoLocal(r.reported_at),
        r.n > 1 ? h("div", { class: "muted" }, `since ${isoLocal(r.first_at)}`) : null),
      multi ? h("td", {}, (HXSUM && (HXSUM.tenants.find((t) => t.id === r.tenant_id) || {}).name) || r.tenant_id) : null,
      h("td", {}, h("b", {}, r.hostname || r.agent_id || ""), " ", contPill(r.containment_state)),
      h("td", {}, pill(r.source || "?", SRC_CLS[r.source] || "muted")),
      h("td", { class: "ellip", style: "max-width:480px" }, r.n > 1 ? h("span", { class: "acount", title: `${r.n} alerts of this detection on this host` }, `${fmt(r.n)}×`) : null, r.title, inCases(r.cases)),
      h("td", { class: "nowrap", title: r.ti ? `${r.ti.value} (cached VirusTotal / AbuseIPDB result)` : "No checked IP or hash in this alert" }, r.ti ? tiCell(r.ti) : null),
      h("td", {}, pill(r.soc_status, r.soc_status === "new" ? "bad" : /^closed/.test(r.soc_status) ? "ok" : "info")),
      h("td", { class: "muted" }, r.assignee || ""))));
}
async function hxAlerts() {
  hxCrumbs("Alerts");
  const bar = h("div", { class: "fbar frow" });
  const list = h("div");
  const pager = h("div", { class: "pager" });
  main(h("div", { class: "page wide" }, bar, h("div", { class: "card", style: "padding:0" }, list, pager)));
  let meta = null;
  async function refresh() {
    const q = new URLSearchParams({ tenant: hxTenant(), status: aState.status, source: aState.source, days: aState.days, q: aState.q, offset: aState.offset, limit: 100, group: aState.group ? 1 : 0 });
    const d = await api("/api/hx/alerts?" + q);
    if (!meta) { meta = d; drawBar(); }
    list.replaceChildren(alertTable(d.rows, refresh, { source: aState.source, days: aState.days, q: aState.q }));
    pager.replaceChildren(h("span", {}, aState.group ? `${fmt(d.total)} groups · ${fmt(d.alerts)} alerts` : `${fmt(d.total)} alerts`), h("div", { class: "spacer" }),
      h("button", { disabled: aState.offset === 0, onclick: () => { aState.offset = Math.max(0, aState.offset - 100); refresh(); } }, "‹ Prev"),
      h("span", {}, `${fmt(Math.min(d.total, aState.offset + 1))}–${fmt(Math.min(d.total, aState.offset + 100))}`),
      h("button", { disabled: aState.offset + 100 >= d.total, onclick: () => { aState.offset += 100; refresh(); } }, "Next ›"));
  }
  function drawBar() {
    const st = h("select", { onchange: (e) => { aState.status = e.target.value; aState.offset = 0; refresh(); } },
      [["open", "Open (not closed)"], ["", "All statuses"], ...meta.statuses.map((s) => [s, s])].map(([v, l]) => h("option", { value: v, selected: v === aState.status }, l)));
    const days = h("select", { onchange: (e) => { aState.days = e.target.value; aState.offset = 0; refresh(); } },
      [["", "Any time"], ["1", "Last 24 h"], ["7", "Last 7 days"], ["30", "Last 30 days"]].map(([v, l]) => h("option", { value: v, selected: v === aState.days }, l)));
    const q = h("input", { type: "search", placeholder: "Search alert, host, IP, hash, assignee…", value: aState.q, style: "width:280px" });
    let tm = null;
    q.oninput = () => { clearTimeout(tm); tm = setTimeout(() => { aState.q = q.value; aState.offset = 0; refresh(); }, 300); };
    bar.replaceChildren(st, days,
      h("div", { class: "chips", style: "margin:0" }, ["", ...meta.sources].map((s) => h("span", { class: `chip ${aState.source === s ? "on" : ""}`, onclick: () => { aState.source = s; aState.offset = 0; meta = null; refresh(); } }, s || "All sources"))),
      h("span", { class: `chip ${aState.group ? "on" : ""}`, title: "Show repeats of one detection on one host as one row", onclick: () => { aState.group = !aState.group; localStorage.setItem("sungur-alertgroup", aState.group ? "on" : "off"); aState.offset = 0; drawBar(); refresh(); } }, "Group repeats"),
      h("div", { class: "spacer" }), q);
  }
  await tenantPicker(() => { aState.offset = 0; refresh(); });
  await refresh();
  setPoll(refresh, 30000);
}
async function openAlert(r, onChange, filters) {
  if (!(r.n > 1)) return alertDrawer(r.tenant_id, r.alert_id, onChange);
  const g = await api(`/api/hx/alerts/${r.tenant_id}/${r.alert_id}/group?` + new URLSearchParams(filters || {}));
  return alertDrawer(r.tenant_id, r.alert_id, onChange, { ...g, all: true });
}
/* the group an alert was opened from: step through its alerts, what differs between them, and the scope of a change */
function groupSection(tid, aid, onChange, g) {
  const go = (id) => alertDrawer(tid, id, onChange, g);
  const pos = g.ids.indexOf(aid);
  const step = (label, to, title) => h("button", { title, disabled: to < 0 || to >= g.ids.length || to === pos, onclick: () => go(g.ids[to]) }, label);
  const shown = g.variants.slice(0, 8);
  return h("div", { class: "agroup" },
    h("div", { class: "frow" }, step("«", 0, "Latest"), step("‹", pos - 1, "Newer"), h("b", {}, `${fmt(pos + 1)} of ${fmt(g.ids.length)}`), step("›", pos + 1, "Older"), step("»", g.ids.length - 1, "Oldest"),
      h("span", { class: "muted small" }, `${isoLocal(g.first_at)} to ${isoLocal(g.last_at)}`)),
    g.total > g.ids.length ? h("div", { class: "muted small" }, `Only the latest ${fmt(g.ids.length)} of ${fmt(g.total)} alerts are loaded; changes apply to those.`) : null,
    can("analyst") ? h("label", { class: "small" }, h("input", { type: "checkbox", checked: g.all, onchange: (e) => { g.all = e.target.checked; } }), ` Apply status, assignee and note to all ${fmt(g.ids.length)} alerts`) : null,
    h("details", { open: g.variant_count > 1 }, h("summary", { class: "muted" }, g.variant_count > 1 ? `${fmt(g.variant_count)} different events in this group, rarest first` : "Every alert has the same event"),
      shown.map((v) => h("div", { class: "avar", title: v.what, onclick: () => go(v.alert_id) }, h("span", { class: "acount" }, `${fmt(v.n)}×`), h("span", { class: "mono small ellip" }, v.what || "(no command line, file or address)"), h("span", { class: "muted small nowrap" }, v.user))),
      g.variant_count > shown.length ? h("div", { class: "muted small" }, `and ${fmt(g.variant_count - shown.length)} more`) : null));
}
async function alertDrawer(tid, aid, onChange, grp) {
  const a = await api(`/api/hx/alerts/${tid}/${aid}`);
  drawerData = a.raw;
  $("#drawerTitle").textContent = `${a.tenant_name} · alert ${aid}`;
  const raw = a.raw || {};
  const ev = raw.event_values || {};
  const host = a.host || {};
  const msg = h("div");
  const save = async (f) => {
    try {
      if (grp && grp.all) {
        const r = await jsend(`/api/hx/alerts/${tid}/bulk`, { ...f, ids: grp.ids, was: a.soc_status, prev_note: a.note || "" });
        const left = grp.ids.length - r.updated;
        flash(msg, `Saved on ${fmt(r.updated)} alerts` + (left ? `; ${fmt(left)} left as they were (another status${"note" in f ? " or their own note" : ""})` : ""));
      } else {
        await jsend(`/api/hx/alerts/${tid}/${aid}`, f, "PATCH");
        flash(msg, "Saved");
      }
      Object.assign(a, f);
      st.value = a.soc_status;
      onChange && onChange(); navBadges();
    } catch (e) { err(msg, e); }
  };
  const st = h("select", { disabled: !can("analyst"), onchange: (e) => save({ soc_status: e.target.value }) },
    ["new", "investigating", "escalated", "closed: true positive", "closed: false positive", "closed: benign"].map((s) => h("option", { value: s, selected: s === a.soc_status }, s)));
  const asg = h("input", { type: "text", value: a.assignee || "", placeholder: "Assignee", disabled: !can("analyst"), onchange: (e) => save({ assignee: e.target.value }) });
  const note = h("textarea", { class: "notes", rows: 3, placeholder: "SOC note (ticket, finding, customer contact)…", disabled: !can("analyst"), onchange: (e) => save({ note: e.target.value }) });
  note.value = a.note || "";
  $("#drawerBody").replaceChildren(
    grp ? groupSection(tid, aid, onChange, grp) : "",
    h("div", { class: "drawer-actions" },
      h("button", { class: "primary", onclick: () => { closeDrawer(); location.hash = `#/hx/host/${tid}/${a.agent_id}`; } }, "Open host"),
      can("analyst") ? h("button", { onclick: () => alertCaseDialog(tid, grp && grp.all ? grp.ids : [aid]).catch((e) => err(msg, e)) }, "Open case…") : null,
      can("analyst") ? h("button", { onclick: () => { asg.value = ME.user; save({ assignee: ME.user, soc_status: a.soc_status === "new" ? "investigating" : a.soc_status }); } }, "Assign to me") : null),
    h("div", { class: "frow", style: "margin-bottom:6px" }, st, asg), note, msg, inCases(a.cases, true) || "",
    kv([["Alert", a.title], ["Source", a.source], ["Event type", a.event_type], ["Resolution", a.resolution],
      ["Reported", `${isoLocal(a.reported_at)} (${a.reported_at || ""})`], ["Event time", a.event_at],
      ["Host", host.hostname ? `${host.hostname} · ${host.ip || ""}` : a.agent_id], ["OS", host.os], ["Containment", host.containment_state],
      ["Indicator", raw.indicator ? `${raw.indicator.display_name || raw.indicator.name || ""} (${raw.indicator.category || ""})` : null]]),
    tiDrawerSection("", Object.entries(ev)) || "",
    h("h4", { class: "dsub" }, "Event values"),
    ...Object.entries(ev).map(([k, v]) => h("div", { class: "field" }, h("div", { class: "k" }, k), h("div", { class: "v" }, typeof v === "object" ? JSON.stringify(v, null, 2) : String(v)))),
    h("details", { style: "margin-top:10px" }, h("summary", { class: "muted" }, "Raw alert JSON"), h("pre", { class: "log" }, JSON.stringify(raw, null, 2))));
  $("#drawer").hidden = false;
}

/* ---------------- hosts ---------------- */
let hostQuery = "";
async function hxHosts() {
  hxCrumbs("Hosts");
  const out = h("div");
  const q = h("input", { type: "search", placeholder: "Host name or IP, in every tenant (live search on the controllers)", value: hostQuery, style: "width:460px" });
  const go = async () => {
    hostQuery = q.value.trim();
    if (hostQuery.length < 2) return;
    out.replaceChildren(h("div", { class: "muted" }, h("span", { class: "spin" }), " Searching the controllers…"));
    try {
      const res = await api(`/api/hx/hosts/search?q=${encodeURIComponent(hostQuery)}&tenant=${hxTenant()}`);
      const n = res.reduce((a, t) => a + t.hosts.length, 0);
      out.replaceChildren(h("div", { class: "muted", style: "margin-bottom:8px" }, `${n} host(s) in ${res.length} tenant(s)`),
        ...res.filter((t) => t.hosts.length || t.error).map((t) => h("div", { class: "card", style: "padding:0;margin-bottom:12px" },
          h("div", { class: "lhead" }, h("b", {}, t.tenant), " ", h("span", { class: "muted" }, `· ${t.hosts.length}`), t.error ? h("span", { style: "color:var(--bad)" }, ` · ${t.error}`) : null),
          t.hosts.length ? h("table", { class: "t" }, h("tr", {}, ["Host", "IP", "OS", "Agent", "Last seen", "Containment"].map((x) => h("th", {}, x))),
            t.hosts.map((x) => h("tr", { class: "click", onclick: () => (location.hash = `#/hx/host/${t.tenant_id}/${x.agent_id}`) },
              h("td", {}, h("b", {}, x.hostname), h("div", { class: "muted small mono" }, x.agent_id)), h("td", { class: "mono" }, x.ip || ""),
              h("td", {}, x.os || ""), h("td", { class: "muted" }, x.agent_version || ""), h("td", { class: "muted", title: x.last_poll || "" }, ago(x.last_poll)),
              h("td", {}, contPill(x.containment_state) || h("span", { class: "muted" }, "normal"))))) : null)));
    } catch (e) { err(out, e); }
  };
  q.onkeydown = (e) => { if (e.key === "Enter") go(); };
  main(h("div", { class: "page" }, h("div", { class: "frow", style: "margin-bottom:14px" }, q, h("button", { class: "primary", onclick: go }, "Search")), out));
  await tenantPicker(go);
  q.focus();
  if (hostQuery) go();
}

async function hxHost(tid, aid) {
  hxCrumbs("Host");
  const page = h("div", { class: "page wide" }, h("div", { class: "muted" }, h("span", { class: "spin" }), " Loading from the controller…"));
  main(page);
  const d = await api(`/api/hx/hosts/${tid}/${aid}`);
  const s = d.summary || d.cached || {};
  const si = d.sysinfo || {};
  const name = s.hostname || (d.cached || {}).hostname || aid;
  const cstate = (d.containment || {}).state || s.containment_state || (d.cached || {}).containment_state;
  crumbs(h("a", { href: "#/hx" }, "Trellix HX"), h("span", {}, "›"), h("span", {}, d.tenant), h("span", {}, "›"), h("b", {}, name));
  const msg = h("div");
  const pending = (d.requests || []).find((r) => r.state === "pending");
  const reload = () => hxHost(tid, aid);
  async function act(fn) { try { await fn(); reload(); navBadges(); } catch (e) { err(msg, e); } }
  const tsIn = h("input", { type: "text", placeholder: "Around UTC time (optional), e.g. 2026-12-09T20:45:00Z", style: "width:330px" });
  const tcomment = h("input", { type: "text", placeholder: "Comment / ticket", style: "width:200px" });
  const fpath = h("input", { type: "text", placeholder: "C:\\Windows\\System32\\config\\SYSTEM", style: "width:380px" });
  const fraw = h("input", { type: "checkbox", checked: true });
  const actions = can("analyst") ? h("div", { class: "card", style: "margin-bottom:14px" }, h("h3", {}, "Actions"),
    h("div", { class: "frow", style: "margin-bottom:8px" }, h("b", { style: "width:120px" }, "Triage"), tsIn, tcomment,
      h("button", { class: "primary", onclick: () => act(() => jsend(`/api/hx/hosts/${tid}/${aid}/triage`, { req_timestamp: tsIn.value, comment: tcomment.value })) }, "Request triage")),
    h("div", { class: "frow", style: "margin-bottom:8px" }, h("b", { style: "width:120px" }, "File"), fpath,
      h("label", { title: "Raw NTFS read: gets locked files such as registry hives and event logs" }, fraw, "raw read"),
      h("button", { class: "primary", onclick: () => act(() => jsend(`/api/hx/hosts/${tid}/${aid}/file`, { path: fpath.value, raw: fraw.checked })) }, "Acquire file")),
    h("div", { class: "frow" }, h("b", { style: "width:120px" }, "Containment"),
      pending ? h("span", {}, pill(`${pending.action} pending approval`, "warn"), ` requested by ${pending.requested_by}. `, h("a", { href: "#/hx/containment" }, "Containment queue ›"))
        : h("button", { class: /contain/.test(cstate || "") && cstate !== "normal" ? "" : "danger", onclick: () => {
          containDialog(tid, aid, name, !!cstate && cstate !== "normal", () => { reload(); navBadges(); }).catch((e) => err(msg, e));
        } }, cstate && cstate !== "normal" ? "Request release" : "Request containment")),
    msg) : null;
  const acq = [...(d.jobs || []).map((j) => ({ when: j.created, kind: j.kind, what: j.kind === "file" ? j.params.path : j.params.req_timestamp ? `around ${j.params.req_timestamp}` : "standard", state: j.state, by: j.params.imported ? `${j.params.original_actor || "HX console"} → ${j.requested_by}` : j.requested_by, src: j.params.imported ? "Imported" : "Sungur", job: j })),
    ...(d.acquisitions || []).filter((x) => !(d.jobs || []).some((j) => j.hx_id === x._id && j.kind === (x._kind === "files" ? "file" : "triage")))
      .map((x) => ({ when: Date.parse(x.request_time || x.request_actor || "") / 1000 || null, kind: x._kind === "files" ? "file" : "triage", what: x.req_filename || x.req_path || "", state: x.state, by: (x.request_actor || {}).username || "HX console", src: "Controller", hx_id: x._id }))];
  // Reload shows the row as "Imported" with its download/parse progress.
  const importAcq = (x, parse) => act(() => jsend(`/api/hx/hosts/${tid}/${aid}/import`, { kind: x.kind, hx_id: x.hx_id, parse }));
  const acqAction = (x) => {
    const j = x.job;
    if (j) {
      if (j.case_id) return h("a", { class: "btn", style: "white-space:nowrap", href: `#/case/${j.case_id}` }, "Open case");
      if (j.fetch || (j.auto_case && !j.local_path)) return h("span", { class: "muted small" }, j.message || "Waiting to download");
      if (j.local_path && j.kind === "triage" && can("analyst")) return h("button", { onclick: () => act(async () => {
        const r = await jsend(`/api/hx/jobs/${j.id}/case`); if (r && r.case) location.hash = `#/case/${r.case}`; }) }, "Open as case");
      return j.message ? h("span", { class: "muted small" }, j.message) : "";
    }
    if (!can("analyst") || x.hx_id == null || ["ERROR", "FAILED", "CANCELLED", "CANCELED", "STOPPED", "DELETED"].includes((x.state || "").toUpperCase())) return "";
    return x.kind === "triage"
      ? h("button", { style: "white-space:nowrap", title: "Download this triage from the controller and parse it as a Sungur case", onclick: () => importAcq(x, true) }, "Fetch & parse")
      : h("button", { title: "Download this file acquisition from the controller to Sungur", onclick: () => importAcq(x, false) }, "Fetch");
  };
  page.replaceChildren(...[
    d.error ? h("div", { class: "banner bad" }, d.error) : null,
    h("div", { class: "hosthead" }, h("h2", {}, name), contPill(cstate) || pill("not contained", "muted"),
      h("span", { class: "muted" }, `${d.tenant} · ${s.primary_ip_address || (d.cached || {}).ip || ""} · agent ${aid}`)),
    actions,
    h("div", { class: "grid2" },
      h("div", { class: "card" }, h("h3", {}, "Host"),
        kv([["Host name", name], ["Domain", s.domain], ["IP", s.primary_ip_address], ["OS", (s.os || {}).product_name || si.OS],
          ["Agent version", s.agent_version], ["Last poll", s.last_poll_timestamp ? `${isoLocal(s.last_poll_timestamp)} (${ago(s.last_poll_timestamp)})` : ""],
          ["Logged-on user", si.loggedOnUser], ["Time zone", si.timezone], ["MAC", si.MAC], ["Uptime", si.uptime]])),
      h("div", { class: "card", style: "padding:0" }, h("div", { class: "lhead" }, h("b", {}, "Acquisitions"), h("span", { class: "muted" }, ` · ${acq.length}`), " ", h("a", { href: "#/hx/acquisitions", class: "muted" }, "all ›")),
        acq.length ? h("table", { class: "t" }, acq.map((x) => h("tr", {}, h("td", { class: "small muted" }, when(x.when)), h("td", {}, x.kind), h("td", { class: "mono small ellip", style: "max-width:260px" }, x.what || ""),
          h("td", {}, pill(x.state || "?", STATE_CLS(x.state))), h("td", { class: "muted small" }, `${x.by || ""} · ${x.src}`), h("td", {}, acqAction(x))))) : h("div", { class: "empty" }, "No acquisitions."))),
    h("div", { class: "card", style: "padding:0;margin-top:14px" }, h("div", { class: "lhead" }, h("b", {}, "Alerts on this host"), h("span", { class: "muted" }, ` · ${fmt(d.alerts.reduce((n, x) => n + x.n, 0))}`)), alertTable(d.alerts, reload)),
    (d.requests || []).length ? h("div", { class: "card", style: "padding:0;margin-top:14px" }, h("div", { class: "lhead" }, h("b", {}, "Containment history")), containTable(d.requests, reload)) : null].filter(Boolean));
}

/* ---------------- acquisitions ---------------- */
async function hxAcq() {
  hxCrumbs("Acquisitions");
  const box = h("div");
  main(h("div", { class: "page wide" }, h("p", { class: "muted" }, "Triage and file acquisitions requested from Sungur, or imported from the controller with Fetch & parse on a host page. When one is complete, Fetch downloads it from the controller to Sungur; then Download saves it to your computer. Open as case parses a triage package (.mans) in Sungur's forensic pipeline."), h("div", { class: "card", style: "padding:0" }, box)));
  async function refresh() {
    const rows = await api(`/api/hx/jobs?tenant=${hxTenant()}`);
    const names = Object.fromEntries(((HXSUM && HXSUM.tenants) || []).map((t) => [t.id, t.name]));
    box.replaceChildren(rows.length ? h("table", { class: "t" },
      h("tr", {}, ["Requested", "Tenant", "Host", "Kind", "Detail", "State", "By", "Package", ""].map((x) => h("th", {}, x))),
      rows.map((j) => h("tr", {},
        h("td", { class: "small" }, when(j.created)), h("td", {}, names[j.tenant_id] || j.tenant_id),
        h("td", {}, h("a", { href: `#/hx/host/${j.tenant_id}/${j.agent_id}` }, j.hostname || j.agent_id)),
        h("td", {}, j.kind), h("td", { class: "mono small ellip", style: "max-width:300px" }, j.kind === "file" ? `${j.params.path}${j.params.raw ? " (raw)" : ""}` : j.params.req_timestamp ? `around ${j.params.req_timestamp}` : "standard triage"),
        h("td", {}, pill(j.state, STATE_CLS(j.state)), j.message ? h("div", { class: "muted small" }, j.message) : null),
        h("td", { class: "muted" }, j.params.imported ? `${j.params.original_actor || "HX console"} (imported by ${j.requested_by})` : j.requested_by),
        h("td", {}, j.local_path ? h("span", {}, h("a", { class: "btn", href: `/api/hx/jobs/${j.id}/download` }, `Download ${bytes(j.size)}`),
            j.kind === "triage" ? (j.case_id ? h("a", { class: "btn", style: "margin-left:6px", href: `#/case/${j.case_id}` }, "Open case")
              : can("analyst") ? h("button", { style: "margin-left:6px", onclick: async () => {
                const r = await jsend(`/api/hx/jobs/${j.id}/case`); if (r && r.case) location.hash = `#/case/${r.case}`; } }, "Open as case") : null) : null)
          : j.fetch ? h("span", { class: "muted" }, h("span", { class: "spin" }), " fetching")
          : j.state === "COMPLETE" && can("analyst") ? h("button", { onclick: async () => { await jsend(`/api/hx/jobs/${j.id}/fetch`); refresh(); } }, "Fetch") : ""),
        h("td", { class: "num" }, can("analyst") ? h("button", { class: "ghost danger", onclick: async () => {
          if (!confirm("Remove this job from Sungur (and its downloaded package)? The acquisition stays on the controller.")) return;
          await api(`/api/hx/jobs/${j.id}`, { method: "DELETE" }); refresh();
        } }, "Remove") : null))))
      : h("div", { class: "empty" }, "No acquisitions yet. Request one from a host page."));
  }
  await tenantPicker(refresh);
  await refresh();
  setPoll(refresh, 10000);
}

/* ---------------- sweeps ---------------- */
const IOC_GUESS = [
  [/^[a-f0-9]{32}$/i, "File MD5 Hash"], [/^[a-f0-9]{40}$/i, "File SHA1 Hash"], [/^[a-f0-9]{64}$/i, "File SHA256 Hash"],
  [/^(\d{1,3}\.){3}\d{1,3}$/, "Remote IP Address"], [/^[a-z]:\\|^\\\\/i, "File Full Path"],
  [/^https?:\/\//i, "URL"],
  [/\.(exe|dll|sys|js|jse|vbs|vbe|ps1|psm1|bat|cmd|hta|lnk|scr|msi|zip|rar|7z|iso|img|docm?|xlsm?|xlsx|pptm?|pdf|aspx?|ashx|php|jsp|jar|py|sh|elf|bin|dat|tmp)$/i, "File Name"],
  [/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i, "DNS Hostname"], [/./, "File Name"]];
let hxSweepWith = null;  // {name, terms: [[field, value, operator]]} from the IOC list, for the next new sweep

/** Save rows as CSV that a spreadsheet shows as text: evidence can hold formulas, also behind a ";" where that separates cells. */
function csvSave(name, cols, rows) {
  const esc = (v) => `"${String(v ?? "").replace(/^(?=[=+\-@\t\r])/, "'").replace(/([;\t\r\n]\s*)(?=[=+\-@])/g, "$1'").replace(/"/g, '""')}"`;
  const text = [cols, ...rows].map((r) => r.map(esc).join(",")).join("\n");
  const a = h("a", { href: URL.createObjectURL(new Blob(["\ufeff", text], { type: "text/csv" })), download: `${name.replace(/[^\w.-]+/g, "_")}.csv` });
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}

async function hxSweeps() {
  const given = hxSweepWith;
  hxSweepWith = null;
  hxCrumbs("IOC sweeps");
  const [meta, sum] = await Promise.all([api("/api/hx/sweeps/fields"), api("/api/hx/summary")]);
  HXSUM = sum;
  const list = h("div");
  const msg = h("div");
  const terms = h("div");
  const name = h("input", { type: "text", placeholder: "Sweep name (case, ticket or threat)", style: "width:360px", value: given ? given.name : "" });
  const paste = h("textarea", { class: "notes", rows: 4, placeholder: "Paste IOCs, one per line: hashes, IPs, domains, paths, file names. Sungur picks the HX field for each; change it below if needed." });
  const tsel = sum.tenants.map((t) => ({ t, cb: h("input", { type: "checkbox", 
    // a list belongs to one customer: with several tenants the analyst picks where to search
    checked: t.enabled && (given ? sum.tenants.length === 1 : !hxTenant() || hxTenant() === t.id) }) }));
  function termRow(field = meta.fields[0], value = "", op = "equals") {
    const f = h("select", {}, meta.fields.map((x) => h("option", { value: x, selected: x === field }, x)));
    const o = h("select", {}, meta.operators.map((x) => h("option", { value: x, selected: x === op }, x)));
    const v = h("input", { type: "text", value, style: "width:340px" });
    const row = h("div", { class: "frow term", style: "margin-bottom:6px" }, f, o, v, h("button", { class: "ghost", onclick: () => row.remove() }, "✕"));
    row.get = () => ({ field: f.value, operator: o.value, value: v.value });
    terms.append(row);
  }
  paste.onchange = () => {
    paste.value.split(/\r?\n/).map((x) => x.trim().replace(/\[\.\]/g, ".")).filter(Boolean).forEach((v) => termRow(IOC_GUESS.find(([re]) => re.test(v))[1], v));
    paste.value = "";
    [...terms.children].forEach((r) => { if (!r.get().value) r.remove(); });
  };
  if (given) given.terms.forEach((t) => termRow(...t));
  else termRow();
  const form = can("analyst") ? h("div", { class: "card", style: "margin-bottom:14px" }, h("h3", {}, "New sweep (enterprise search)"),
    h("div", { class: "frow", style: "margin-bottom:8px" }, name),
    h("div", { class: "frow", style: "margin-bottom:8px" }, h("span", { class: "muted" }, "Tenants:"), tsel.map(({ t, cb }) => h("label", { title: t.enabled ? "" : "tenant disabled" }, cb, t.name))),
    paste, terms,
    h("div", { class: "frow" }, h("button", { onclick: () => termRow() }, "+ Term"), h("div", { class: "spacer" }),
      h("span", { class: "muted small" }, "A host matches with any of the terms: every field is a search of its own. Each tenant searches its default sweep host set. HX limits how many searches run at once."),
      h("button", { class: "primary", onclick: async () => {
        const body = { name: name.value || "IOC sweep", tenants: tsel.filter((x) => x.cb.checked).map((x) => x.t.id), terms: [...terms.children].map((r) => r.get()).filter((x) => x.value.trim()) };
        try { const r = await jsend("/api/hx/sweeps", body); location.hash = `#/hx/sweep/${r.id}`; } catch (e) { err(msg, e); }
      } }, "Start sweep")), msg) : null;
  async function refresh() {
    const rows = await api("/api/hx/sweeps");
    list.replaceChildren(rows.length ? h("table", { class: "t" }, h("tr", {}, ["Started", "Sweep", "Terms", "Progress", "Matches", "By"].map((x) => h("th", {}, x))),
      rows.map((s) => h("tr", { class: "click", onclick: () => (location.hash = `#/hx/sweep/${s.id}`) },
        h("td", { class: "small" }, when(s.created)), h("td", {}, h("b", {}, s.name), " ", pill(s.status, s.status === "running" ? "info" : "ok")),
        h("td", { class: "mono small ellip", style: "max-width:320px" }, s.terms.map((t) => t.value).join(", ")),
        h("td", {}, [...new Set(s.runs.map((r) => r.tenant_id))].map((tid) => {  // the slowest search of each tenant
          const all = s.runs.filter((r) => r.tenant_id === tid), ok = all.filter((r) => r.state !== "FAILED"), bad = all.length - ok.length;
          return h("span", { class: "chip", style: "cursor:default;margin-right:4px" }, `${all[0].tenant || "?"} `,
            ok.length ? `${Math.min(...ok.map((r) => r.hosts_done))}/${Math.max(...ok.map((r) => r.hosts_total || 0)) || "?"}` : "failed", ok.length && bad ? ` · ${bad} of ${all.length} searches failed` : null);
        })),
        h("td", { class: "num" }, h("b", { style: s.runs.some((r) => r.matched) ? "color:var(--bad)" : null }, fmt(s.runs.reduce((a, r) => a + (r.matched || 0), 0)))),
        h("td", { class: "muted" }, s.created_by))))
      : h("div", { class: "empty" }, "No sweeps yet."));
  }
  main(h("div", { class: "page wide" }, form, h("div", { class: "card", style: "padding:0" }, h("div", { class: "lhead" }, h("b", {}, "Sweeps")), list)));
  await refresh();
  setPoll(refresh, 15000);
}
async function hxSweep(sid) {
  hxCrumbs("IOC sweep");
  const page = h("div", { class: "page wide" });
  main(page);
  async function refresh() {
    const s = await api(`/api/hx/sweeps/${sid}`);
    crumbs(h("a", { href: "#/hx/sweeps" }, "IOC sweeps"), h("span", {}, "›"), h("b", {}, s.name));
    const rows = [];
    s.runs.forEach((r) => (r.results || []).forEach((e) => (e.results || []).forEach((x) => rows.push({ tenant: r.tenant, tid: r.tenant_id, host: e.host || {}, type: x.type, data: x.data || {} }))));
    const csv = () => csvSave(`sweep_${s.name}`, ["tenant", "host", "agent_id", "type", "data"],
      rows.map((r) => [r.tenant, r.host.hostname, r.host._id, r.type, JSON.stringify(r.data)]));
    page.replaceChildren(
      h("div", { class: "hosthead" }, h("h2", {}, s.name), pill(s.status, s.status === "running" ? "info" : "ok"), h("span", { class: "muted" }, `started ${when(s.created)} by ${s.created_by}`), h("div", { class: "spacer" }),
        rows.length ? h("button", { onclick: csv }, "Export CSV") : null,
        can("analyst") && s.status === "running" ? h("button", { onclick: async () => { await jsend(`/api/hx/sweeps/${sid}/stop`); refresh(); } }, "Stop") : null,
        can("analyst") ? h("button", { class: "danger", onclick: async () => { if (!confirm("Delete this sweep here and its searches on the controllers?")) return; await api(`/api/hx/sweeps/${sid}`, { method: "DELETE" }); location.hash = "#/hx/sweeps"; } }, "Delete") : null),
      h("div", { class: "card", style: "margin-bottom:14px" }, h("h3", {}, "Terms"), h("div", { class: "mono small" }, s.terms.map((t) => h("div", {}, `${t.field} ${t.operator} ${t.value}`)))),
      h("div", { class: "card", style: "padding:0;margin-bottom:14px" }, h("table", { class: "t" }, h("tr", {}, ["Tenant", "Field", "State", "Hosts done", "Matched hosts", "HX search", "Message"].map((x) => h("th", {}, x))),
        s.runs.map((r) => h("tr", {}, h("td", {}, h("b", {}, r.tenant || r.tenant_id)), h("td", {}, r.field || "all terms"), h("td", {}, pill(r.state || "?", STATE_CLS(r.state))),
          h("td", {}, r.hosts_total ? h("div", { class: "progress", style: "width:160px;margin:0" }, h("div", { style: `width:${(100 * r.hosts_done) / r.hosts_total}%` })) : "", h("span", { class: "muted small" }, `${r.hosts_done}/${r.hosts_total || "?"}`)),
          h("td", { class: "num" }, h("b", { style: r.matched ? "color:var(--bad)" : null }, fmt(r.matched))), h("td", { class: "muted mono" }, r.search_id ?? ""), h("td", { class: "muted small" }, r.message || ""))))),
      h("div", { class: "card", style: "padding:0" }, h("div", { class: "lhead" }, h("b", {}, "Matches"), h("span", { class: "muted" }, ` · ${rows.length}`)),
        rows.length ? h("table", { class: "t" }, h("tr", {}, ["Tenant", "Host", "Item", "Details"].map((x) => h("th", {}, x))),
          rows.map((r) => h("tr", {}, h("td", {}, r.tenant), h("td", {}, h("a", { href: `#/hx/host/${r.tid}/${r.host._id}` }, r.host.hostname || r.host._id)),
            h("td", {}, r.type), h("td", { class: "mono small" }, Object.entries(r.data).map(([k, v]) => h("div", {}, h("span", { class: "muted" }, k + ": "), String(v)))))))
          : h("div", { class: "empty" }, s.status === "running" ? "No matches yet. Results appear while hosts answer." : "No matches.")));
    setPoll(s.status === "running" ? refresh : null, 10000);
  }
  await refresh();
}

/* ---------------- containment ---------------- */
function containTable(rows, onChange) {
  const msg = h("div");
  const t = h("table", { class: "t" }, h("tr", {}, ["Requested", "Tenant", "Host", "Action", "Reason", "By", "State", "Decision", ""].map((x) => h("th", {}, x))),
    rows.map((r) => h("tr", {},
      h("td", { class: "small" }, when(r.requested_at)), h("td", {}, r.tenant || ""),
      h("td", {}, h("a", { href: `#/hx/host/${r.tenant_id}/${r.agent_id}` }, r.hostname || r.agent_id)),
      h("td", {}, pill(r.action, r.action === "contain" ? "bad" : "ok")), h("td", { class: "small", style: "max-width:300px" }, r.reason, r.case ? h("div", {}, h("a", { href: invUrl(r.case.id, "response") }, r.case.number || r.case.name)) : null),
      h("td", { class: "muted" }, r.requested_by), h("td", {}, pill(r.state, STATE_CLS(r.state))),
      h("td", { class: "muted small" }, r.decided_by ? `${r.decided_by} · ${when(r.decided_at)}` : "", r.message ? h("div", {}, r.message) : null),
      h("td", { class: "num" }, r.state !== "pending" ? null : [
        can("admin") && !(ME.four_eyes && r.requested_by === ME.user) ? h("button", { class: "primary", onclick: async (e) => {
          if (!confirm(`${r.action === "contain" ? "CONTAIN" : "RELEASE"} ${r.hostname} (${r.tenant}) now?\n\nReason: ${r.reason}`)) return;
          e.target.disabled = true;
          let x;
          try { x = await jsend(`/api/hx/containment/${r.id}/approve`); } catch (y) { err(msg, y); }
          if (x && x.logged === false) alert("Done on the controller, but not written into the response log of the case (closed, deleted or an error). Add it by hand.");
          onChange(); navBadges();
        } }, "Approve") : null,
        can("admin") && r.requested_by !== ME.user ? h("button", { onclick: async () => { const why = prompt("Reason for rejecting"); if (why === null) return; await jsend(`/api/hx/containment/${r.id}/reject`, { reason: why }); onChange(); navBadges(); } }, "Reject") : null,
        r.requested_by === ME.user ? h("button", { onclick: async () => { await jsend(`/api/hx/containment/${r.id}/reject`, { reason: "withdrawn" }); onChange(); navBadges(); } }, "Withdraw") : null,
        can("admin") && ME.four_eyes && r.requested_by === ME.user ? h("div", { class: "muted small" }, "Another admin approves (four-eyes)") : null]))));
  return h("div", {}, msg, t);
}
async function hxContain() {
  hxCrumbs("Containment");
  const page = h("div", { class: "page wide" });
  main(page);
  async function refresh() {
    const d = await api("/api/hx/containment");
    const pend = d.requests.filter((r) => r.state === "pending");
    page.replaceChildren(
      h("div", { class: "banner" }, h("div", {}, h("b", {}, "How containment works here. "),
        "An analyst requests containment or release on a host page with a reason. ",
        d.four_eyes ? "A different admin approves it here (four-eyes rule). " : "An admin approves it here. ",
        "Sungur then calls the controller: the request with the tenant's API account and the approval with its api_admin account. Every step is in the audit log.")),
      h("div", { class: "card", style: "padding:0;margin-bottom:14px" }, h("div", { class: "lhead" }, h("b", {}, "Waiting for approval"), h("span", { class: "muted" }, ` · ${pend.length}`)),
        pend.length ? containTable(pend, refresh) : h("div", { class: "empty" }, "Nothing waiting.")),
      h("div", { class: "card", style: "padding:0;margin-bottom:14px" }, h("div", { class: "lhead" }, h("b", {}, "Contained or containing now"), h("span", { class: "muted" }, ` · ${d.contained.length} (from the last sync)`)),
        d.contained.length ? h("table", { class: "t" }, h("tr", {}, ["Tenant", "Host", "IP", "State", "Last seen"].map((x) => h("th", {}, x))),
          d.contained.map((x) => h("tr", { class: "click", onclick: () => (location.hash = `#/hx/host/${x.tenant_id}/${x.agent_id}`) },
            h("td", {}, x.tenant), h("td", {}, h("b", {}, x.hostname || x.agent_id)), h("td", { class: "mono" }, x.ip || ""), h("td", {}, contPill(x.containment_state)), h("td", { class: "muted" }, ago(x.last_poll)))))
          : h("div", { class: "empty" }, "No contained hosts.")),
      h("div", { class: "card", style: "padding:0" }, h("div", { class: "lhead" }, h("b", {}, "History")),
        d.requests.length - pend.length ? containTable(d.requests.filter((r) => r.state !== "pending"), refresh) : h("div", { class: "empty" }, "No decisions yet.")));
  }
  await refresh();
  setPoll(refresh, 20000);
}

/* ---------------- tenants ---------------- */
async function hxTenants(editId) {
  hxCrumbs("Tenants");
  const d = await api("/api/hx/tenants");
  const page = h("div", { class: "page" });
  const formBox = h("div");
  main(page);
  const list = h("table", { class: "t" }, h("tr", {}, ["Tenant", "Controller", "HX version", "Hosts", "Accounts", "Sync", "Status", ""].map((x) => h("th", {}, x))),
    d.tenants.map((t) => h("tr", {},
      h("td", {}, h("b", {}, t.name), t.notes ? h("div", { class: "muted small" }, t.notes) : null),
      h("td", { class: "mono small" }, `${t.controller}:${t.port}`, h("div", { class: "muted", title: t.pin || "" }, t.pin ? `pin ${t.pin.slice(0, 16)}…` : "no pinned certificate")),
      h("td", {}, t.version || ""), h("td", { class: "num" }, fmt(t.host_total)),
      h("td", { class: "small" }, t.api_user ? `${t.api_user}${t.has_api_password ? "" : " (no password)"}` : h("span", { style: "color:var(--bad)" }, "none"),
        h("div", { class: "muted" }, t.admin_user ? `admin: ${t.admin_user}` : "no api_admin account (containment off)")),
      h("td", { class: "small muted" }, `every ${t.poll_minutes} min`, h("div", {}, t.last_ok ? `ok ${ago(t.last_ok)}` : "")),
      h("td", {}, !t.enabled ? pill("disabled", "muted") : t.last_error ? h("span", { title: t.last_error }, pill("error", "bad"), h("div", { class: "small", style: "color:var(--bad);max-width:260px" }, t.last_error)) : t.last_ok ? pill("ok", "ok") : pill("not synced", "muted")),
      h("td", { class: "num" }, can("admin") ? h("button", { onclick: () => edit(t) }, "Edit") : null))));
  page.replaceChildren(
    d.key_source !== "environment" ? h("div", { class: "banner warn" }, "HX passwords are encrypted with a key in data/.sungur_hxkey. For production set SUNGUR_HX_KEY in .env, so a copy of data/ alone cannot decrypt them.") : "",
    h("div", { class: "card", style: "padding:0;margin-bottom:14px" }, h("div", { class: "lhead frow" }, h("b", {}, "Tenants"), h("span", { class: "muted" }, `· ${d.tenants.length}`), h("div", { class: "spacer" }),
      can("admin") ? h("button", { class: "primary", onclick: () => edit(null) }, "+ Add tenant") : null),
      d.tenants.length ? list : h("div", { class: "empty" }, "No tenants yet.")),
    formBox);
  function edit(t) {
    const isNew = !t;
    t = t || { port: 3000, poll_minutes: 5, enabled: 1 };
    const f = {};
    const inp = (k, attrs = {}) => (f[k] = h("input", { type: "text", value: t[k] ?? "", ...attrs }));
    const pw = (k, has) => (f[k] = h("input", { type: "password", autocomplete: "new-password", placeholder: has ? "stored · leave empty to keep" : "not set" }));
    const msg = h("div");
    const certBox = h("div", { class: "small" });
    const hsSel = h("select", {}, t.sweep_host_set ? h("option", { value: t.sweep_host_set }, t.sweep_host_set_name || t.sweep_host_set) : h("option", { value: "" }, "not set"));
    const enabled = h("input", { type: "checkbox", checked: !!t.enabled });
    const row = (label, ...kids) => h("div", { class: "frow formrow" }, h("label", { class: "flabel" }, label), ...kids);
    formBox.replaceChildren(h("div", { class: "card" }, h("h3", {}, isNew ? "Add tenant" : `Edit ${t.name}`),
      row("Customer name", inp("name", { style: "width:320px", placeholder: "Customer or controller name" })),
      row("Controller", inp("controller", { style: "width:260px", placeholder: "hx.customer.local or 10.0.0.5" }), inp("port", { style: "width:80px" }),
        h("button", { onclick: async () => {
          certBox.replaceChildren(h("span", { class: "spin" }), " Connecting…");
          try {
            const c = await jsend("/api/hx/cert", { controller: f.controller.value, port: Number(f.port.value) || 3000 });
            certBox.replaceChildren(kv([["SHA-256", h("span", { class: "mono" }, c.sha256)], ["Subject", c.subject], ["Issuer", c.issuer], ["Valid", `${c.not_before || ""} to ${c.not_after || ""}`]]),
              h("div", { class: "frow", style: "margin-top:6px" }, h("span", { class: "muted" }, "Compare the fingerprint with the controller's certificate (HX web UI or the appliance) before pinning."),
                h("button", { class: "primary", onclick: () => { f.pin.value = c.sha256; certBox.append(h("div", { style: "color:var(--ok)" }, "Pinned in the form; save to keep it.")); } }, "Pin this certificate")));
          } catch (e) { err(certBox, e); }
        } }, "Fetch certificate")),
      row("Pinned SHA-256", inp("pin", { style: "width:520px", class: "mono", placeholder: "64 hex characters" })), certBox,
      row("API account", inp("api_user", { style: "width:200px", placeholder: "api_analyst user" }), pw("api_password", t.has_api_password)),
      row("Admin account", inp("admin_user", { style: "width:200px", placeholder: "api_admin user (containment)" }), pw("admin_password", t.has_admin_password),
        !isNew && t.has_admin_password ? h("button", { class: "ghost danger", onclick: async () => { await api(`/api/hx/tenants/${t.id}/secret/admin_password`, { method: "DELETE" }); hxTenants(); } }, "Remove") : null),
      row("File zip password", pw("zip_password", t.has_zip_password), h("span", { class: "muted small" }, "the passphrase of file acquisition zips, if known")),
      row("Sweep host set", hsSel, !isNew ? h("button", { onclick: async () => {
        try {
          const sets = await api(`/api/hx/tenants/${t.id}/host_sets`);
          hsSel.replaceChildren(...sets.map((s) => h("option", { value: s._id, selected: String(s._id) === String(t.sweep_host_set) }, `${s.name} (${s._id})`)));
        } catch (e) { err(msg, e); }
      } }, "Load host sets") : h("span", { class: "muted small" }, "save first, then load the host sets")),
      row("Poll every", inp("poll_minutes", { style: "width:60px" }), h("span", { class: "muted" }, "minutes"), h("label", {}, enabled, "enabled")),
      row("Notes", inp("notes", { style: "width:520px", placeholder: "Contacts, contract scope, VPN" })),
      h("div", { class: "frow", style: "margin-top:12px" },
        h("button", { class: "primary", onclick: async () => {
          const body = { name: f.name.value, controller: f.controller.value, port: Number(f.port.value) || 3000, pin: f.pin.value, api_user: f.api_user.value,
            admin_user: f.admin_user.value, poll_minutes: Number(f.poll_minutes.value) || 5, enabled: enabled.checked ? 1 : 0, notes: f.notes.value,
            sweep_host_set: hsSel.value || null, sweep_host_set_name: hsSel.value ? hsSel.selectedOptions[0].textContent.replace(/ \(\d+\)$/, "") : null };
          for (const k of ["api_password", "admin_password", "zip_password"]) if (f[k].value) body[k] = f[k].value;
          try {
            if (isNew) { const r = await jsend("/api/hx/tenants", body); flash(msg, "Saved."); t.id = r.id; }
            else { await jsend(`/api/hx/tenants/${t.id}`, body, "PATCH"); flash(msg, "Saved."); }
            hxTenants(); navBadges();
          } catch (e) { err(msg, e); }
        } }, "Save"),
        !isNew ? h("button", { onclick: async () => {
          flash(msg, "Testing…", "warn");
          try { const r = await jsend(`/api/hx/tenants/${t.id}/test`); flash(msg, `Connected: HX ${r.version}, ${fmt(r.hosts)} hosts, ${r.seconds} s${r.admin_account ? ", admin account ok" : ""}.`); } catch (e) { err(msg, e); }
        } }, "Test connection") : null,
        h("button", { class: "ghost", onclick: () => formBox.replaceChildren() }, "Cancel"), h("div", { class: "spacer" }),
        !isNew ? h("button", { class: "ghost danger", onclick: async () => {
          if (prompt(`Delete tenant ${t.name} and its cached alerts, jobs and requests in Sungur? Nothing changes on the controller. Type the name to confirm.`) !== t.name) return;
          await api(`/api/hx/tenants/${t.id}`, { method: "DELETE" }); formBox.replaceChildren(); hxTenants(); navBadges();
        } }, "Delete tenant") : null),
      msg));
    formBox.scrollIntoView({ behavior: "smooth" });
  }
}

/* ---------------- audit ---------------- */
async function hxAudit() {
  hxCrumbs("Audit log");
  const st = { tenant: "", user: "", action: "", offset: 0 };
  const box = h("div");
  const pager = h("div", { class: "pager" });
  const names = Object.fromEntries(((HXSUM && HXSUM.tenants) || (await api("/api/hx/summary")).tenants).map((t) => [t.id, t.name]));
  const tsel = h("select", { onchange: (e) => { st.tenant = e.target.value; st.offset = 0; refresh(); } }, h("option", { value: "" }, "All tenants"), Object.entries(names).map(([id, n]) => h("option", { value: id }, n)));
  const usr = h("input", { type: "search", placeholder: "User", style: "width:140px", onchange: (e) => { st.user = e.target.value; st.offset = 0; refresh(); } });
  const act = h("input", { type: "search", placeholder: "Action contains (auth, containment, triage…)", style: "width:260px", onchange: (e) => { st.action = e.target.value; st.offset = 0; refresh(); } });
  main(h("div", { class: "page wide" }, h("div", { class: "frow fbar" }, tsel, usr, act, h("span", { class: "muted small" }, "Sign-ins and sign-outs, every tenant change and every call that changes something on a controller.")),
    h("div", { class: "card", style: "padding:0" }, box, pager)));
  async function refresh() {
    const d = await api(`/api/hx/audit?${new URLSearchParams({ ...st, limit: 200 })}`);
    box.replaceChildren(d.rows.length ? h("table", { class: "t" }, h("tr", {}, ["Time", "User", "Tenant", "Action", "Target", "Result", "Detail"].map((x) => h("th", {}, x))),
      d.rows.map((r) => h("tr", { class: "click", onclick: () => { drawerData = r; $("#drawerTitle").textContent = `Audit #${r.id}`; $("#drawerBody").replaceChildren(h("pre", { class: "log" }, JSON.stringify({ ...r, detail: r.detail ? JSON.parse(r.detail) : null }, null, 2))); $("#drawer").hidden = false; } },
        h("td", { class: "small" }, when(r.ts)), h("td", {}, r.user), h("td", {}, r.tenant || ""), h("td", { class: "mono small" }, r.action),
        h("td", { class: "ellip", style: "max-width:220px" }, r.target), h("td", {}, pill(r.result, r.result === "ok" ? "ok" : "bad")),
        h("td", { class: "mono small ellip muted", style: "max-width:380px" }, r.detail || ""))))
      : h("div", { class: "empty" }, "No entries."));
    pager.replaceChildren(h("span", {}, `${fmt(d.total)} entries`), h("div", { class: "spacer" }),
      h("button", { disabled: st.offset === 0, onclick: () => { st.offset = Math.max(0, st.offset - 200); refresh(); } }, "‹ Newer"),
      h("button", { disabled: st.offset + 200 >= d.total, onclick: () => { st.offset += 200; refresh(); } }, "Older ›"));
  }
  await refresh();
}


/* ---------------- tenant chooser (one, several or all) ---------------- */
function tenantChooser(tenants, preset) {
  const all = h("input", { type: "checkbox" });
  const boxes = tenants.map((t) => ({ t, cb: h("input", { type: "checkbox", checked: preset ? preset(t) : t.enabled && (!hxTenant() || hxTenant() === t.id) }) }));
  all.onchange = () => boxes.forEach((b) => { b.cb.checked = all.checked && b.t.enabled; b.cb.disabled = all.checked; });
  const el = h("div", { class: "frow", style: "flex-wrap:wrap;gap:10px" }, h("span", { class: "muted" }, "Tenants:"),
    h("label", { title: "Every tenant that is enabled now" }, all, h("b", {}, "All")),
    boxes.map(({ t, cb }) => h("label", { title: t.enabled ? "" : "tenant disabled" }, cb, t.name)));
  return { el, value: () => (all.checked ? ["*"] : boxes.filter((b) => b.cb.checked).map((b) => b.t.id)) };
}
const RULE_ASK = "Reason (ticket, alert or finding). An admin approves it on the Rules page before anything changes on the controllers.";
const ruleConds = (conditions) => (conditions || []).map((c) => h("div", {}, `${c.cls}: `, c.tests.map((t) => `${t.token} ${t.negate ? "not " : ""}${t.operator} ${t.value}`).join(" AND ")));
function ruleReqTable(rows, onChange, msg) {
  const decide = (r, verb, body) => async (e) => {
    e.target.disabled = true;
    try { await jsend(`/api/hx/rules/requests/${r.id}/${verb}`, body); } catch (x) { err(msg, x); }
    onChange(); navBadges();
  };
  return h("table", { class: "t" }, h("tr", {}, ["Requested", "Action", "Rule", "Conditions", "Tenants", "Reason", "By", "State", "Decision", ""].map((x) => h("th", {}, x))),
    rows.map((r) => h("tr", {},
      h("td", { class: "small" }, when(r.requested_at)), h("td", {}, pill(r.action, r.action === "push" ? "info" : "bad")),
      h("td", {}, h("b", {}, r.rule_name), h("div", { class: "muted small" }, [r.category, (r.platforms || []).join(", ")].filter(Boolean).join(" · ")), r.description ? h("div", { class: "muted small" }, r.description) : null),
      h("td", { class: "mono small", style: "word-break:break-word" }, ruleConds(r.conditions)),
      h("td", { class: "small" }, r.tenant_names.map((n) => h("div", {}, n))), h("td", { class: "small", style: "max-width:260px" }, r.reason),
      h("td", { class: "muted" }, r.requested_by), h("td", {}, pill(r.state, STATE_CLS(r.state))),
      h("td", { class: "muted small" }, r.decided_by ? `${r.decided_by} · ${when(r.decided_at)}` : "", r.message ? h("div", {}, r.message) : null),
      h("td", { class: "num" }, r.state !== "pending" ? null : [
        can("admin") && !(ME.four_eyes && r.requested_by === ME.user) ? h("button", { class: "primary", onclick: (e) => {
          if (confirm(`${r.action === "push" ? "PUSH" : "REMOVE"} "${r.rule_name}" ${r.action === "push" ? "to" : "from"} ${r.tenant_names.join(", ")} now?\n\nReason: ${r.reason}`)) decide(r, "approve")(e);
        } }, "Approve") : null,
        can("admin") && r.requested_by !== ME.user ? h("button", { onclick: (e) => { const why = prompt("Reason for rejecting"); if (why !== null) decide(r, "reject", { reason: why })(e); } }, "Reject") : null,
        r.requested_by === ME.user ? h("button", { onclick: decide(r, "reject", { reason: "withdrawn" }) }, "Withdraw") : null,
        can("admin") && ME.four_eyes && r.requested_by === ME.user ? h("div", { class: "muted small" }, "Another admin approves (four-eyes)") : null]))));
}

/* ---------------- rules (HX indicators) ---------------- */
async function hxRules() {
  hxCrumbs("Rules");
  const [meta, sum] = await Promise.all([api("/api/hx/rules/meta"), api("/api/hx/summary")]);
  HXSUM = sum;
  if (!sum.tenants.length) { main(h("div", { class: "page" }, emptyTenants())); return; }
  const msg = h("div"), mine = h("div"), live = h("div"), reqs = h("div"), reqMsg = h("div");
  const events = Object.keys(meta.fields);
  const asked = () => h("div", { class: "banner ok" }, "Requested. An admin approves it under Waiting for approval on this page.");

  // ---- requests: nothing reaches a controller before an admin approves
  async function refreshReqs() {
    const d = await api("/api/hx/rules/requests");
    const pend = d.requests.filter((r) => r.state === "pending"), old = d.requests.filter((r) => r.state !== "pending");
    const open = reqs.querySelector("details")?.open;
    const onChange = () => { refreshReqs(); refreshMine(); refreshLive(); };
    reqs.replaceChildren(
      pend.length ? ruleReqTable(pend, onChange, reqMsg) : h("div", { class: "empty", style: "padding:16px" }, "Nothing waiting."),
      old.length ? h("details", { open }, h("summary", { class: "muted", style: "padding:8px 14px" }, `History · ${fmt(old.length)}`), ruleReqTable(old, onChange, reqMsg)) : "");
  }
  const label = (e) => e.replace(/Event$/, "").replace(/([A-Z])/g, " $1").replace(/^./, (c) => c.toUpperCase()).trim();

  // ---- editor (same model as HXTool: conditions OR'ed, tests inside one condition AND'ed)
  const name = h("input", { type: "text", placeholder: "Rule name", style: "width:100%" });
  const desc = h("textarea", { class: "notes", rows: 3, placeholder: "Rule description (what it detects, case or ticket)" });
  const cat = h("select", {}, h("option", { value: "Custom" }, "Custom"));
  api("/api/hx/rules/categories").then((d) => {
    cat.replaceChildren(...d.categories.filter((c) => !c.system).map((c) => h("option", { value: c.uri_name, selected: c.uri_name === "Custom", title: `on ${c.tenants.length} tenant(s)` }, c.name)));
    if (!cat.children.length) cat.append(h("option", { value: "Custom" }, "Custom"));
  }).catch(() => {});
  const plats = meta.platforms.map((p) => ({ p, cb: h("input", { type: "checkbox", checked: p === "win" }) }));
  const conds = h("div");
  function testRow(box, event) {
    const fields = meta.fields[event];
    const f = h("select", {}, fields.map((x) => h("option", { value: x.name }, x.name)));
    const o = h("select");
    const setOps = () => { const ty = fields.find((x) => x.name === f.value).type; o.replaceChildren(...meta.operators[ty].map((x) => h("option", { value: x }, x))); v.placeholder = ty === "text" ? "value" : ty; };
    const v = h("input", { type: "text", style: "width:360px" });
    const neg = h("input", { type: "checkbox" }), pc = h("input", { type: "checkbox" });
    f.onchange = setOps; setOps();
    const row = h("tr", {}, h("td", {}, f), h("td", {}, o), h("td", { class: "num" }, neg), h("td", { class: "num" }, pc), h("td", {}, v),
      h("td", { class: "num" }, h("button", { class: "ghost danger", onclick: () => row.remove() }, "Remove")));
    row.get = () => ({ event, field: f.value, operator: o.value, value: v.value, negate: neg.checked, preservecase: pc.checked });
    box.append(row);
  }
  function condBlock(cls = "execution", event = "processEvent") {
    const c = h("select", {}, meta.classes.map((x) => h("option", { value: x, selected: x === cls }, x === "execution" ? "Execution condition" : "Presence condition")));
    const ev = h("select", {}, events.map((x) => h("option", { value: x, selected: x === event }, label(x))));
    const body = h("tbody");
    ev.onchange = () => { body.replaceChildren(); testRow(body, ev.value); };
    const block = h("div", { class: "card", style: "margin:8px 0;padding:10px" },
      h("div", { class: "frow", style: "margin-bottom:6px" }, c, ev, h("span", { class: "muted small" }, "all tests below must match (AND)"), h("div", { class: "spacer" }),
        h("button", { class: "ghost danger", onclick: () => block.remove() }, "Remove condition")),
      h("table", { class: "t" }, h("thead", {}, h("tr", {}, ["Field", "Operator", "Negate", "Preserve case", "Matching value", ""].map((x) => h("th", {}, x)))), body),
      h("button", { class: "ghost", style: "margin-top:6px", onclick: () => testRow(body, ev.value) }, "+ Test"));
    testRow(body, event);
    block.get = () => ({ cls: c.value, tests: [...body.children].map((r) => r.get()) });
    conds.append(block);
  }
  condBlock();
  const chooser = tenantChooser(sum.tenants);
  const editor = can("analyst") ? h("div", { class: "card", style: "margin-bottom:14px" }, h("h3", {}, "New rule (HX indicator)"),
    h("div", { class: "grid2" },
      h("div", {}, h("div", { class: "muted small" }, "Rule name"), name, h("div", { class: "muted small", style: "margin-top:8px" }, "Rule description"), desc),
      h("div", {}, h("div", { class: "muted small" }, "Rule category"), cat,
        h("div", { class: "muted small", style: "margin-top:8px" }, "Platform"), h("div", { class: "frow" }, plats.map(({ p, cb }) => h("label", {}, cb, { win: "Microsoft Windows", osx: "macOS", linux: "Linux" }[p] || p))),
        h("div", { class: "muted small", style: "margin-top:8px" }, "Conditions are OR'ed: any one condition that matches raises an alert. Execution conditions alert when a process starts; presence conditions on any matching event."))),
    conds,
    h("div", { class: "frow", style: "margin:6px 0 10px" }, h("button", { onclick: () => condBlock("presence") }, "+ Presence condition"), h("button", { onclick: () => condBlock("execution") }, "+ Execution condition")),
    chooser.el,
    h("div", { class: "frow", style: "margin-top:10px" }, h("div", { class: "spacer" }),
      h("button", { class: "primary", onclick: async () => {
        const body = { name: name.value, description: desc.value, category: cat.value, platforms: plats.filter((x) => x.cb.checked).map((x) => x.p),
          conditions: [...conds.children].map((b) => b.get()), tenants: chooser.value() };
        if (!body.tenants.length) { flash(msg, "Pick at least one tenant", "bad"); return; }
        body.reason = prompt(`Create "${body.name}" on ${body.tenants[0] === "*" ? "every tenant enabled now" : body.tenants.length + " tenant(s)"}.\n\n${RULE_ASK}`);
        if (body.reason === null) return;
        try { await jsend("/api/hx/rules", body); msg.replaceChildren(asked()); refreshReqs(); refreshMine(); navBadges(); }
        catch (e) { err(msg, e); }
      } }, "Submit")), msg) : null;

  // ---- rules created from Sungur
  async function refreshMine() {
    const rows = await api("/api/hx/rules");
    mine.replaceChildren(rows.length ? h("table", { class: "t" }, h("tr", {}, ["Created", "Rule", "Category", "Conditions", "Tenants", "By", ""].map((x) => h("th", {}, x))),
      rows.map((r) => {
        const out = h("div");
        const act = (verb) => {
          const ch = tenantChooser(sum.tenants, (t) => verb === "push" ? !r.tenants.some((x) => x.tenant_id === t.id && x.state === "active") && t.enabled : r.tenants.some((x) => x.tenant_id === t.id));
          out.replaceChildren(h("div", { class: "card", style: "padding:8px;margin-top:6px" }, ch.el, h("div", { class: "frow", style: "margin-top:6px" },
            h("button", { class: verb === "push" ? "primary" : "danger", onclick: async () => {
              const reason = prompt(RULE_ASK);
              if (reason === null) return;
              try { await jsend(`/api/hx/rules/${r.id}/${verb}`, { tenants: ch.value(), reason }); out.replaceChildren(asked()); refreshReqs(); navBadges(); } catch (e) { err(out, e); }
            } }, verb === "push" ? "Push" : "Remove from controllers"), h("button", { class: "ghost", onclick: () => out.replaceChildren() }, "Cancel"))));
        };
        return h("tr", {},
          h("td", { class: "small" }, when(r.created)),
          h("td", {}, h("b", {}, r.name), r.description ? h("div", { class: "muted small" }, r.description) : null, r.source && r.source !== "editor" ? h("div", { class: "muted small" }, r.source) : null, out),
          h("td", {}, r.category),
          h("td", { class: "mono small" }, ruleConds(r.conditions)),
          h("td", {}, r.tenants.length ? r.tenants.map((x) => h("div", { class: "small", title: x.message || "" }, pill(x.state, x.state === "active" ? "ok" : "bad"), " ", x.tenant || x.tenant_id)) : h("span", { class: "muted" }, "none")),
          h("td", { class: "muted" }, r.created_by),
          h("td", { class: "num" }, can("analyst") ? h("div", { class: "frow", style: "justify-content:flex-end" },
            h("button", { onclick: () => act("push") }, "Push to…"),
            r.tenants.length ? h("button", { class: "ghost danger", onclick: () => act("remove") }, "Remove…") : null,
            !r.tenants.some((x) => x.state === "active") ? h("button", { class: "ghost danger", onclick: async () => { if (!confirm("Forget this rule in Sungur?")) return; await api(`/api/hx/rules/${r.id}`, { method: "DELETE" }); refreshMine(); } }, "Forget") : null) : null));
      })) : h("div", { class: "empty" }, "No rules created from Sungur yet."));
  }

  // ---- indicators on the controllers
  const q = h("input", { type: "search", placeholder: "Search indicator names…", style: "width:260px" });
  const vendor = h("input", { type: "checkbox" });
  let timer;
  q.oninput = () => { clearTimeout(timer); timer = setTimeout(refreshLive, 400); };
  vendor.onchange = refreshLive;
  async function refreshLive() {
    live.replaceChildren(h("div", { class: "empty" }, h("span", { class: "spin" }), " loading indicators from the controllers…"));
    const d = await api(`/api/hx/indicators?${new URLSearchParams({ tenant: hxTenant(), q: q.value, system: vendor.checked ? 1 : 0 })}`);
    live.replaceChildren(
      d.errors.length ? h("div", { class: "banner warn" }, d.errors.map((e) => h("div", {}, e))) : "",
      d.indicators.length ? h("table", { class: "t" }, h("tr", {}, ["Tenant", "Category", "Indicator", "Platforms", "Conditions", "Alerted hosts", "Created by", ""].map((x) => h("th", {}, x))),
        d.indicators.slice(0, 1000).map((i) => {
          const more = h("div");
          const showConds = async () => {
            if (more.children.length) { more.replaceChildren(); return; }
            try {
              const c = await api(`/api/hx/indicators/${i.tenant_id}/${encodeURIComponent(i.category)}/${encodeURIComponent(i.uri_name)}`);
              more.replaceChildren(h("div", { class: "mono small", style: "margin-top:6px" }, Object.entries(c.conditions).flatMap(([cls, rows]) => rows.map((x) => h("div", {}, `${cls}: `, (x.tests || []).map((t) => `${t.token} ${t.negate ? "not " : ""}${t.operator} ${t.value}`).join(" AND ")))) ));
              if (!more.textContent) more.append(h("span", { class: "muted" }, "no conditions"));
            } catch (e) { err(more, e); }
          };
          const copy = () => {
            const ch = tenantChooser(sum.tenants, (t) => t.enabled && t.id !== i.tenant_id);
            more.replaceChildren(h("div", { class: "card", style: "padding:8px;margin-top:6px" }, h("div", { class: "muted small" }, "Copy this indicator's conditions to other tenants (category Custom):"), ch.el,
              h("div", { class: "frow", style: "margin-top:6px" }, h("button", { class: "primary", onclick: async () => {
                const reason = prompt(RULE_ASK);
                if (reason === null) return;
                try { await jsend(`/api/hx/indicators/${i.tenant_id}/${encodeURIComponent(i.category)}/${encodeURIComponent(i.uri_name)}/copy`, { tenants: ch.value(), reason }); more.replaceChildren(asked()); refreshReqs(); refreshMine(); navBadges(); } catch (e) { err(more, e); }
              } }, "Copy"), h("button", { class: "ghost", onclick: () => more.replaceChildren() }, "Cancel"))));
          };
          return h("tr", {},
            h("td", {}, i.tenant), h("td", {}, i.category, i.system ? h("span", { class: "muted small" }, " (vendor)") : null),
            h("td", {}, h("b", {}, i.name), i.sungur_rule ? h("span", { class: "muted small" }, " · from Sungur") : null, i.description ? h("div", { class: "muted small ellip", style: "max-width:420px" }, i.description) : null, more),
            h("td", { class: "small" }, (i.platforms || []).join(", ")), h("td", { class: "num" }, fmt(i.conditions)),
            h("td", { class: "num" }, h("b", { style: i.alerted_hosts ? "color:var(--bad)" : null }, fmt(i.alerted_hosts))),
            h("td", { class: "muted small" }, i.created_by || ""),
            h("td", { class: "num" }, h("div", { class: "frow", style: "justify-content:flex-end" },
              h("button", { class: "ghost", onclick: showConds }, "Conditions"),
              can("analyst") ? h("button", { onclick: copy }, "Copy to…") : null,
              can("admin") && !i.system ? h("button", { class: "ghost danger", onclick: async () => {
                if (!confirm(`Delete indicator "${i.name}" on ${i.tenant}? HX stops alerting on it.`)) return;
                try { await api(`/api/hx/indicators/${i.tenant_id}/${encodeURIComponent(i.category)}/${encodeURIComponent(i.uri_name)}`, { method: "DELETE" }); refreshLive(); refreshMine(); } catch (e) { err(more, e); }
              } }, "Delete") : null)));
        })) : h("div", { class: "empty" }, "No indicators match."),
      d.indicators.length > 1000 ? h("div", { class: "muted", style: "padding:8px" }, `Showing 1,000 of ${fmt(d.indicators.length)}; search to narrow down.`) : "");
  }
  main(h("div", { class: "page wide" },
    h("div", { class: "card", style: "padding:0;margin-bottom:14px" }, h("div", { class: "lhead" }, h("b", {}, "Waiting for approval"), h("span", { class: "muted" }, " · a rule reaches or leaves the controllers only after an admin approves")), reqMsg, reqs),
    editor,
    h("div", { class: "card", style: "padding:0;margin-bottom:14px" }, h("div", { class: "lhead" }, h("b", {}, "Rules created from Sungur")), mine),
    h("div", { class: "card", style: "padding:0" }, h("div", { class: "lhead frow" }, h("b", {}, "Indicators on the controllers"), h("div", { class: "spacer" }), q, h("label", {}, vendor, "include vendor indicators")), live)));
  await tenantPicker(() => refreshLive());
  await Promise.all([refreshReqs(), refreshMine()]);
  refreshLive();
  setPoll(refreshReqs, 20000);
}

/* ---------------- enterprise searches (everything on the controllers) ---------------- */
async function hxSearches() {
  hxCrumbs("Enterprise searches");
  const box = h("div"), msg = h("div");
  const sum = await api("/api/hx/summary");
  if (!sum.tenants.length) { main(h("div", { class: "page" }, emptyTenants())); return; }
  const terms = (r) => r.query.length ? r.query.map((x) => `${x.field} ${x.operator} ${x.value}`).join(" · ") : r.input_type || r.displayname || "";
  const running = (r) => /RUNNING|PENDING|STARTING/i.test(r.state || "");
  async function act(r, verb) {
    try {
      if (verb === "stop") await jsend(`/api/hx/searches/${r.tenant_id}/${r.id}/stop`);
      if (verb === "delete") { if (!confirm(`Delete search ${r.id} on ${r.tenant}? Its results are removed from the controller.`)) return; await api(`/api/hx/searches/${r.tenant_id}/${r.id}`, { method: "DELETE" }); }
      if (verb === "rerun") { const n = await jsend(`/api/hx/searches/${r.tenant_id}/${r.id}/rerun`); flash(msg, `Started search ${n.id} on ${r.tenant}`); }
      refresh();
    } catch (e) { err(msg, e); }
  }
  async function refresh() {
    const d = await api(`/api/hx/searches?tenant=${hxTenant()}`);
    box.replaceChildren(
      d.errors.length ? h("div", { class: "banner warn" }, d.errors.map((e) => h("div", {}, e))) : "",
      d.searches.length ? h("table", { class: "t" }, h("tr", {}, ["Created", "Tenant", "ID", "Query", "Host set", "State", "Hosts", "Matched", "By", ""].map((x) => h("th", {}, x))),
        d.searches.map((r) => h("tr", {},
          h("td", { class: "small" }, when(r.created)), h("td", {}, r.tenant),
          h("td", {}, h("a", { href: `#/hx/search/${r.tenant_id}/${r.id}` }, r.id)),
          h("td", { class: "mono small ellip", style: "max-width:380px", title: terms(r) }, terms(r), r.sungur_sweep ? h("div", {}, h("a", { href: `#/hx/sweep/${r.sungur_sweep}` }, "Sungur sweep")) : null),
          h("td", { class: "small" }, r.host_set || ""),
          h("td", {}, pill(r.state || "?", running(r) ? "info" : STATE_CLS(r.state))),
          h("td", { class: "num" }, fmt(r.hosts)),
          h("td", { class: "num" }, h("b", { style: r.matched ? "color:var(--bad)" : null }, fmt(r.matched || 0))),
          h("td", { class: "muted small" }, r.created_by || ""),
          h("td", { class: "num" }, can("analyst") ? h("div", { class: "frow", style: "justify-content:flex-end" },
            running(r) ? h("button", { onclick: () => act(r, "stop") }, "Stop") : h("button", { disabled: !r.query.length, title: r.query.length ? "Start the same search again" : "OpenIOC searches cannot be re-run here", onclick: () => act(r, "rerun") }, "Run again"),
            h("button", { class: "ghost danger", onclick: () => act(r, "delete") }, "Delete")) : null))))
        : h("div", { class: "empty" }, "No enterprise searches on the controllers."));
  }
  main(h("div", { class: "page wide" },
    h("div", { class: "frow", style: "margin-bottom:10px" }, h("p", { class: "muted", style: "margin:0" }, "Every enterprise search on the controllers, including ones started in the HX console. Start a new one from IOC sweeps (one or more tenants at once)."), h("div", { class: "spacer" }),
      can("analyst") ? h("a", { class: "btn primary", href: "#/hx/sweeps" }, "New search") : null),
    msg, h("div", { class: "card", style: "padding:0" }, box)));
  await tenantPicker(refresh);
  await refresh();
  setPoll(refresh, 15000);
}
async function hxSearch(tid, sid) {
  hxCrumbs("Enterprise search");
  const page = h("div", { class: "page wide" });
  main(page);
  async function refresh() {
    const d = await api(`/api/hx/searches/${tid}/${sid}`);
    const r = d.search;
    crumbs(h("a", { href: "#/hx/searches" }, "Enterprise searches"), h("span", {}, "›"), h("b", {}, `${r.tenant} · ${r.id}`));
    const rows = [];
    d.results.forEach((e) => (e.results || []).forEach((x) => rows.push({ host: e.host || {}, type: x.type, data: x.data || {} })));
    page.replaceChildren(
      h("div", { class: "hosthead" }, h("h2", {}, `Search ${r.id}`), pill(r.state || "?", STATE_CLS(r.state)), h("span", { class: "muted" }, `${r.tenant} · ${r.host_set || ""} · by ${r.created_by || "?"} · ${when(r.created)}`)),
      h("div", { class: "card", style: "margin-bottom:14px" }, h("h3", {}, "Query"), h("div", { class: "mono small" }, r.query.length ? r.query.map((x) => h("div", {}, `${x.field} ${x.operator} ${x.value}`)) : r.input_type || "OpenIOC")),
      h("div", { class: "card", style: "padding:0;margin-bottom:14px" }, h("div", { class: "lhead" }, h("b", {}, `Matches (${fmt(rows.length)})`)),
        rows.length ? h("table", { class: "t" }, h("tr", {}, ["Host", "Type", "Data"].map((x) => h("th", {}, x))),
          rows.map((x) => h("tr", {}, h("td", {}, h("a", { href: `#/hx/host/${tid}/${x.host._id}` }, x.host.hostname || x.host._id)), h("td", {}, x.type), h("td", { class: "mono small wrap" }, JSON.stringify(x.data)))))
          : h("div", { class: "empty" }, "No matches yet.")),
      d.hosts.length ? h("div", { class: "card", style: "padding:0" }, h("div", { class: "lhead" }, h("b", {}, `Hosts (${fmt(d.hosts.length)})`)),
        h("table", { class: "t" }, h("tr", {}, ["Host", "State", "Error"].map((x) => h("th", {}, x))),
          d.hosts.slice(0, 500).map((x) => h("tr", {}, h("td", {}, (x.host || {}).hostname || (x.host || {})._id || ""), h("td", {}, x.state || x.result || ""), h("td", { class: "muted small" }, (x.errors || x.error) ? JSON.stringify(x.errors || x.error) : ""))))) : "");
  }
  await refresh();
  setPoll(refresh, 15000);
}
