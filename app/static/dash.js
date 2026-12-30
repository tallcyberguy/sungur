/* SOC dashboard: KPIs and charts over every tenant, plus a TV mode for wall screens.
   Charts are plain SVG (no external assets). Colours: categorical slots follow the tenant (fixed by creation
   order, never by rank), severity uses the status colours with a text label, magnitude a single blue ramp.
   Palette: dataviz reference palette, validated against Sungur's dark (#161b23) and light (#ffffff) cards.
   URL options: #/dashboard?days=7|14|30|90&tenant=<id>&tv=1&rotate=<seconds>&pages=<seconds>&theme=dark|light&table=1
   TV mode shows one screen at a time: page 1 operations, page 2 activity (alternating when pages= is set). */

const DASH = { timer: null, rotateTimer: null, pageTimer: null, clock: null, wake: null, data: null, tip: null, page: 0 };
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const nfmt = (n) => (n == null ? "–" : Number(n).toLocaleString("en-GB"));
const LEVEL_STATUS = [["critical", "critical", "Critical"], ["high", "serious", "High"], ["medium", "warning", "Medium"], ["low", "neutral", "Low"]];

function dashParams() {
  const q = (location.hash.split("?")[1] || "");
  const p = Object.fromEntries(new URLSearchParams(q));
  return { days: [7, 14, 30, 90].includes(+p.days) ? +p.days : 30, tenant: p.tenant || "", tv: p.tv === "1",
    rotate: Math.max(0, Math.min(3600, +p.rotate || 0)), pages: Math.max(0, Math.min(3600, +p.pages || 0)),
    theme: p.theme || "", table: p.table === "1" };
}
function dashHash(p) {
  const q = new URLSearchParams();
  if (p.days !== 30) q.set("days", p.days);
  if (p.tenant) q.set("tenant", p.tenant);
  if (p.tv) q.set("tv", "1");
  if (p.tv && p.rotate) q.set("rotate", p.rotate);
  if (p.tv && p.pages) q.set("pages", p.pages);
  if (p.tv && p.theme) q.set("theme", p.theme);
  if (p.table) q.set("table", "1");
  const s = q.toString();
  return "#/dashboard" + (s ? "?" + s : "");
}
function dashStop() {
  clearInterval(DASH.timer); clearInterval(DASH.rotateTimer); clearInterval(DASH.pageTimer); clearInterval(DASH.clock);
  DASH.timer = DASH.rotateTimer = DASH.pageTimer = DASH.clock = null;
  DASH.page = 0;
  if (DASH.wake) { DASH.wake.release().catch(() => {}); DASH.wake = null; }
  if (document.documentElement.classList.contains("tv")) applyTheme();  // TV may have forced a theme
  document.documentElement.classList.remove("tv");
  document.removeEventListener("keydown", dashKeys);
}
function dashKeys(e) { if (e.key === "Escape" && dashParams().tv) { const p = dashParams(); p.tv = false; location.hash = dashHash(p); } }

/* ---------------- tooltip ---------------- */
function tipEl() {
  if (!DASH.tip) { DASH.tip = h("div", { class: "dtip", hidden: true }); document.body.append(DASH.tip); }
  return DASH.tip;
}
function tipBind(box, items) {  // items[i] -> () => [title, rows[[label, value, swatchVar?]]]
  const tip = tipEl();
  box.addEventListener("mousemove", (e) => {
    const t = e.target.closest("[data-tip]");
    if (!t || !box.contains(t)) { tip.hidden = true; box.querySelectorAll(".hot").forEach((x) => x.classList.remove("hot")); return; }
    const [title, rows] = items[+t.dataset.tip]();
    box.querySelectorAll(".hot").forEach((x) => x !== t && x.classList.remove("hot"));
    t.classList.add("hot");
    tip.replaceChildren(h("div", { class: "dtip-t" }, title), ...rows.map(([l, v, sw]) => h("div", { class: "dtip-r" },
      sw ? h("i", { style: `background:var(${sw})` }) : null, h("span", {}, l), h("b", {}, v))));
    tip.hidden = false;
    const r = tip.getBoundingClientRect();
    let x = e.clientX + 14, y = e.clientY + 14;
    if (x + r.width > innerWidth - 8) x = e.clientX - r.width - 14;
    if (y + r.height > innerHeight - 8) y = e.clientY - r.height - 14;
    tip.style.left = x + "px"; tip.style.top = y + "px";
  });
  box.addEventListener("mouseleave", () => { tip.hidden = true; box.querySelectorAll(".hot").forEach((x) => x.classList.remove("hot")); });
}
function svgBox(markup, items, cls = "") {
  const box = h("div", { class: `chart ${cls}` });
  box.innerHTML = markup;
  if (items) tipBind(box, items);
  return box;
}
const niceMax = (v) => { if (v <= 4) return 4; const p = 10 ** Math.floor(Math.log10(v)); const m = v / p; return (m <= 2 ? 2 : m <= 5 ? 5 : 10) * p; };

/* ---------------- charts ---------------- */
// Stacked columns over days, one segment per series (2px surface gap between segments).
// Drawn at the box's real pixel size (redrawn on resize) so text never stretches.
function stackedColumns(days, series, opts = {}) {
  const totals = days.map((_, i) => series.reduce((a, s) => a + (s.values[i] || 0), 0));
  const max = niceMax(Math.max(1, ...totals));
  const items = days.map((d, i) => () => [`${d} · ${nfmt(totals[i])}`, series.filter((s) => s.values[i]).map((s) => [s.name, nfmt(s.values[i]), s.color])]);
  const box = svgBox("", items, "cols");
  function draw() {
    const W = Math.max(200, box.clientWidth), H = Math.max(120, box.clientHeight), L = 40, R = 6, T = 8, B = 24;
    const cw = (W - L - R) / days.length, bw = Math.max(3, Math.min(34, cw * 0.62));
    const y = (v) => T + (H - T - B) * (1 - v / max);
    let g = "";
    const nt = max % 4 === 0 ? 4 : 5;  // whole-number ticks (50 -> 0,10,...,50)
    for (let k = 0; k <= nt; k++) {
      const v = (max / nt) * k, yy = Math.round(y(v)) + 0.5;
      g += `<line x1="${L}" x2="${W - R}" y1="${yy}" y2="${yy}" class="${k ? "grid" : "base"}"/><text x="${L - 6}" y="${yy + 4}" class="tick" text-anchor="end">${nfmt(v)}</text>`;
    }
    const step = Math.ceil(days.length / Math.max(2, Math.floor((W - L) / 56)));
    days.forEach((d, i) => {
      const x = L + cw * i + (cw - bw) / 2;
      if (i % step === 0 || i === days.length - 1) g += `<text x="${x + bw / 2}" y="${H - 6}" class="tick" text-anchor="middle">${esc(d.slice(5))}</text>`;
      let acc = 0;
      const segs = series.filter((s) => s.values[i]);
      segs.forEach((s, j) => {
        const v = s.values[i], y1 = y(acc + v), y0 = y(acc) - (j ? 2 : 0);
        const hh = Math.max(1, y0 - y1);
        g += j === segs.length - 1 && hh > 4
          ? `<path d="M${x},${y0} V${y1 + 4} q0,-4 4,-4 H${x + bw - 4} q4,0 4,4 V${y0} Z" fill="var(${s.color})"/>`
          : `<rect x="${x}" y="${y0 - hh}" width="${bw}" height="${hh}" fill="var(${s.color})"/>`;
        acc += v;
      });
      g += `<rect x="${L + cw * i}" y="${T}" width="${cw}" height="${H - T - B}" class="hit" data-tip="${i}"/>`;
    });
    box.innerHTML = `<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(opts.label || "")}">${g}</svg>`;
  }
  let last = "";
  new ResizeObserver(() => { const k = `${box.clientWidth}x${box.clientHeight}`; if (k !== last && box.clientWidth) { last = k; draw(); } }).observe(box);
  if (opts.height) box.style.height = opts.height + "px";
  return box;
}
// Horizontal bars, one hue (magnitude), value at the end, label above.
function hbars(rows, opts = {}) {
  const max = Math.max(1, ...rows.map((r) => r.n));
  const box = h("div", { class: "dbars" });
  const items = [];
  rows.forEach((r, i) => {
    items.push(() => [r.label, (r.tip || [["Alerts", nfmt(r.n)]])]);
    box.append(h("div", { class: "dbar", "data-tip": i },
      h("div", { class: "dbar-l" }, h("span", { class: "ellip", title: r.label }, r.label), h("b", {}, nfmt(r.n))),
      h("div", { class: "dbar-t" }, h("div", { class: "dbar-f", style: `width:${Math.max(1.5, (100 * r.n) / max)}%;background:var(${opts.color || "--s1"})` }))));
  });
  tipBind(box, items);
  return box;
}
// One whole split into parts (no baseline); legend below with counts and share.
function segmented(parts) {
  const total = parts.reduce((a, p) => a + p.n, 0) || 1;
  const bar = h("div", { class: "seg-bar" });
  const items = [];
  parts.filter((p) => p.n).forEach((p, i) => {
    items.push(() => [p.label, [["Count", nfmt(p.n), p.color], ["Share", `${Math.round((100 * p.n) / total)}%`]]]);
    bar.append(h("div", { class: "seg-p", "data-tip": i, style: `flex:${p.n};background:var(${p.color})` }));
  });
  tipBind(bar, items);
  return h("div", {}, bar, h("div", { class: "legend" }, parts.map((p) => h("span", {}, h("i", { style: `background:var(${p.color})` }), p.label, h("b", {}, nfmt(p.n)), h("span", { class: "muted" }, `${Math.round((100 * p.n) / total)}%`)))));
}
// Weekday x hour heatmap, single blue ramp (sequential), UTC.
function heatmap(m) {
  const W = 900, H = 200, L = 40, T = 6, B = 20, R = 4;
  const max = Math.max(1, ...m.flat());
  const cw = (W - L - R) / 24, ch = (H - T - B) / 7;
  const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
  let g = "", n = 0;
  const items = [];
  m.forEach((row, d) => {
    g += `<text x="${L - 6}" y="${T + ch * d + ch / 2 + 4}" class="tick" text-anchor="end">${DAYS[d]}</text>`;
    row.forEach((v, hr) => {
      const step = v ? 1 + Math.min(6, Math.floor((v / max) * 6.999)) : 0;
      items.push(() => [`${DAYS[d]} ${String(hr).padStart(2, "0")}:00–${String(hr).padStart(2, "0")}:59 UTC`, [["Alerts", nfmt(v)]]]);
      g += `<rect x="${L + cw * hr + 1}" y="${T + ch * d + 1}" width="${cw - 2}" height="${ch - 2}" rx="3" fill="var(--q${step})" class="mark" data-tip="${n++}"/>`;
    });
  });
  for (let hr = 0; hr < 24; hr += 3) g += `<text x="${L + cw * hr + cw / 2}" y="${H - 5}" class="tick" text-anchor="middle">${String(hr).padStart(2, "0")}</text>`;
  return svgBox(`<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Alerts by weekday and hour (UTC)">${g}</svg>`, items, "heat");
}
// Sparkline: 2px line, end dot with a 2px surface ring.
function sparkline(values, color, w = 160, hgt = 36) {
  const max = Math.max(1, ...values), n = values.length;
  const pts = values.map((v, i) => [2 + ((w - 8) * i) / Math.max(1, n - 1), hgt - 4 - ((hgt - 8) * v) / max]);
  const d = pts.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  const [lx, ly] = pts[pts.length - 1] || [0, 0];
  const area = `${d} L${lx.toFixed(1)},${hgt - 2} L2,${hgt - 2} Z`;
  return svgBox(`<svg viewBox="0 0 ${w} ${hgt}" class="spark"><path d="${area}" fill="var(${color})" opacity=".12"/><path d="${d}" fill="none" stroke="var(${color})" stroke-width="2" stroke-linejoin="round"/><circle cx="${lx}" cy="${ly}" r="4" fill="var(${color})" stroke="var(--panel)" stroke-width="2"/></svg>`);
}
function dataTable(head, rows) {
  return h("table", { class: "t dtable" }, h("tr", {}, head.map((x, i) => h("th", { class: i ? "num" : "" }, x))),
    rows.map((r) => h("tr", {}, r.map((x, i) => h("td", { class: i ? "num" : "" }, x)))));
}
// Card with a chart/table switch (table view is the relief for low-contrast colours and for screen readers).
function chartCard(title, sub, chart, table, opts = {}) {
  const body = h("div", { class: "dcard-b" });
  let asTable = dashParams().table;
  const sw = table ? h("button", { class: "ghost small", title: "Show as table", onclick: () => { asTable = !asTable; draw(); } }) : null;
  function draw() { body.replaceChildren(asTable && table ? table() : chart()); if (sw) sw.textContent = asTable ? "Chart" : "Table"; }
  draw();
  return h("section", { class: `dcard ${opts.cls || ""}` },
    h("header", {}, h("div", {}, h("h3", {}, title), sub ? h("div", { class: "dsub" }, sub) : null), h("div", { class: "spacer" }), opts.extra || null, sw), body);
}
function legend(series) {
  return h("div", { class: "legend" }, series.map((s) => h("span", {}, h("i", { style: `background:var(${s.color})` }), s.name, s.total != null ? h("b", {}, nfmt(s.total)) : null)));
}
function delta(cur, prev, upIsBad = true) {
  if (!prev && !cur) return h("span", { class: "delta flat" }, "no change");
  if (!prev) return h("span", { class: `delta ${upIsBad ? "up-bad" : "up-good"}` }, "▲ new");
  const p = Math.round(((cur - prev) / prev) * 100);
  if (!p) return h("span", { class: "delta flat" }, "● same as before");
  const up = p > 0;
  return h("span", { class: `delta ${up === upIsBad ? "up-bad" : "up-good"}` }, `${up ? "▲" : "▼"} ${Math.abs(p) > 999 ? ">999" : Math.abs(p)}%`);
}
function tile(label, value, sub, opts = {}) {
  return h("a", { class: `tile ${opts.tone || ""}`, href: opts.href || null },
    h("div", { class: "tile-l" }, opts.icon ? h("span", { class: "tile-i" }, opts.icon) : null, label),
    h("div", { class: "tile-v" }, value), h("div", { class: "tile-s" }, sub || " "));
}

/* ---------------- page ---------------- */
async function dashRoute() {
  dashStop();
  const p = dashParams();
  view = { name: "dashboard" };
  setPoll(null);
  tabs(null, null, false);
  $("#tenantSel").hidden = true;
  crumbs(h("b", {}, "SOC dashboard"));
  document.documentElement.classList.toggle("tv", p.tv);
  if (p.tv) {
    document.addEventListener("keydown", dashKeys);
    if (p.theme) document.documentElement.classList.toggle("light", p.theme === "light");
    try { DASH.wake = await navigator.wakeLock.request("screen"); } catch (e) { /* not supported or not allowed */ }
  }
  const root = h("div", { class: `dash ${p.tv ? "is-tv" : ""}` });
  main(root);
  let tenantIdx = -1, lastTenants = [];
  async function load() {
    const cur = dashParams();
    let tenant = cur.tenant;
    if (cur.tv && cur.rotate && lastTenants.length > 1) tenant = tenantIdx < 0 ? "" : lastTenants[tenantIdx].id;
    let d;
    try { d = await api(`/api/dashboard?${new URLSearchParams({ days: cur.days, tenant })}`); }
    catch (e) { root.querySelector(".dash-err")?.remove(); root.prepend(h("div", { class: "banner bad dash-err" }, `Dashboard not updated: ${e.message}. Retrying.`)); return; }
    if (!tenant) lastTenants = d.tenants;
    DASH.data = d; DASH.shown = tenant;
    render(root, d, cur, tenant);
  }
  await load();
  DASH.timer = setInterval(load, p.tv ? 60000 : 120000);
  if (p.tv && p.rotate) DASH.rotateTimer = setInterval(() => { tenantIdx = tenantIdx + 1 >= lastTenants.length ? -1 : tenantIdx + 1; load(); }, p.rotate * 1000);
  if (p.tv && p.pages) DASH.pageTimer = setInterval(() => { DASH.page = 1 - DASH.page; if (DASH.data) render(root, DASH.data, dashParams(), DASH.shown); }, p.pages * 1000);
  if (p.tv) DASH.clock = setInterval(() => { const c = root.querySelector(".tv-clock"); if (c) c.replaceChildren(...clockText()); }, 1000);
}
function clockText() {
  const n = new Date();
  return [h("b", {}, n.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })),
    h("span", {}, `${n.toLocaleDateString("en-GB", { weekday: "short", day: "2-digit", month: "short" })} · UTC ${n.toISOString().slice(11, 16)}`)];
}

function render(root, d, p, shownTenant) {
  const k = d.kpis;
  const slot = (t) => (t.slot ? `--s${t.slot}` : "--sother");
  const cap = (a) => (p.tv ? a.slice(0, 7) : a);
  const tname = shownTenant ? (d.tenants[0] || {}).name : "All tenants";
  const go = (patch) => { location.hash = dashHash({ ...dashParams(), ...patch }); };

  // ---- header / toolbar
  const head = p.tv
    ? h("div", { class: "tv-head" }, h("img", { src: "/static/sungur.svg", width: 44, height: 44, alt: "" }),
      h("div", {}, h("div", { class: "tv-title" }, "SOC operations"), h("div", { class: "tv-scope" }, tname, " · last ", d.range.days, " days",
        p.rotate ? h("span", { class: "muted" }, ` · rotating every ${p.rotate}s`) : null)),
      p.pages ? h("div", { class: "tv-pages" }, [0, 1].map((i) => h("i", { class: i === DASH.page ? "on" : "" })), DASH.page ? "Activity" : "Operations") : null,
      h("div", { class: "spacer" }), h("div", { class: "tv-live" }, h("i"), "Live · updated ", new Date(d.range.generated * 1000).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })),
      h("div", { class: "tv-clock" }, ...clockText()),
      h("div", { class: "tv-ctl" },
        h("button", { class: "ghost", title: "Full screen", onclick: () => document.documentElement.requestFullscreen?.() }, "⤢"),
        h("button", { class: "ghost", title: "Leave TV mode (Esc)", onclick: () => go({ tv: false }) }, "✕")))
    : h("div", { class: "dash-bar" },
      h("div", {}, h("h1", {}, "SOC dashboard"), h("div", { class: "muted" }, `${tname} · ${d.range.from} to ${d.range.to} · updated ${new Date(d.range.generated * 1000).toLocaleTimeString("en-GB")}`)),
      h("div", { class: "spacer" }),
      h("div", { class: "seg-ctl" }, [7, 14, 30, 90].map((n) => h("button", { class: n === p.days ? "on" : "", onclick: () => go({ days: n }) }, `${n}d`))),
      h("select", { onchange: (e) => go({ tenant: e.target.value }) }, h("option", { value: "" }, "All tenants"),
        (HXSUM && HXSUM.tenants ? HXSUM.tenants : d.tenants).map((t) => h("option", { value: t.id, selected: t.id === p.tenant }, t.name))),
      h("button", { onclick: () => tvDialog(p) }, "📺 TV mode"));

  // ---- KPI tiles
  const tiles = h("div", { class: "tiles" },
    tile("Open alerts", nfmt(k.open_alerts), `${nfmt(k.unassigned)} new and unassigned`, { href: "#/hx/alerts", tone: k.open_alerts ? "t-bad" : "", icon: "⚠" }),
    tile("New in 24 h", nfmt(k.new_24h), delta(k.new_24h, k.new_prev_24h), { href: "#/hx/alerts", icon: "◷" }),
    tile(`Alerts, ${d.range.days} days`, nfmt(k.alerts_period), [delta(k.alerts_period, k.alerts_prev_period), h("span", { class: "muted" }, " vs previous")], { icon: "Σ" }),
    tile("Contained hosts", nfmt(k.contained), k.pending_containment ? `${k.pending_containment} awaiting approval` : "no approvals waiting", { href: "#/hx/containment", tone: k.pending_containment ? "t-warn" : "", icon: "⛨" }),
    tile("Acquisitions running", nfmt(k.active_jobs), `${nfmt(k.running_sweeps)} sweeps running`, { href: "#/hx/acquisitions", icon: "⇩" }),
    tile("Detection rules", nfmt(k.rules_active), `${nfmt(k.rule_deployments)} tenant deployments`, { href: "#/hx/rules", icon: "⚑" }),
    tile("Tenants healthy", `${k.tenants_ok}/${k.tenants}`, k.stale.length ? `not syncing: ${k.stale.join(", ")}` : "all syncing", { href: "#/hx/tenants", tone: k.stale.length ? "t-warn" : "t-ok", icon: "◉" }),
    tile("Open cases", nfmt(k.cases_open), `${k.tasks_overdue ? `${nfmt(k.tasks_overdue)} overdue tasks · ` : ""}${k.limits_overdue ? `${nfmt(k.limits_overdue)} past a time limit · ` : ""}${nfmt((k.findings_open.critical || 0) + (k.findings_open.high || 0))} critical/high findings`, { href: "#/", tone: k.tasks_overdue || k.limits_overdue ? "t-warn" : "", icon: "▣" }));

  // ---- alerts over time, stacked by tenant (fold past 8 into Other)
  const series = d.tenants.filter((t) => t.slot).map((t) => ({ name: t.name, color: slot(t), values: t.series, total: t.period }));
  const other = d.tenants.filter((t) => !t.slot);
  if (other.length) series.push({ name: `Other (${other.length})`, color: "--sother", values: d.days.map((_, i) => other.reduce((a, t) => a + t.series[i], 0)), total: other.reduce((a, t) => a + t.period, 0) });
  const shownSeries = series.filter((s) => s.total);
  const overTime = chartCard("Alerts over time", `Per day (UTC), stacked by tenant`,
    () => h("div", {}, shownSeries.length ? stackedColumns(d.days, shownSeries, { height: p.tv ? 0 : 240, label: "Alerts per day by tenant" }) : h("div", { class: "empty" }, "No alerts in this period."), series.length > 1 ? legend(shownSeries) : null),
    () => dataTable(["Day", ...shownSeries.map((s) => s.name), "Total"], d.days.map((day, i) => [day, ...shownSeries.map((s) => nfmt(s.values[i])), nfmt(shownSeries.reduce((a, s) => a + s.values[i], 0))])),
    { cls: "span8" });

  // ---- SOC status of alerts
  const ST = { new: "--st-critical", investigating: "--st-warning", escalated: "--st-serious", "closed: true positive": "--s7", "closed: false positive": "--sother", "closed: benign": "--st-good" };
  const statusParts = Object.keys(ST).map((s) => ({ label: s.replace("closed: ", "closed · "), n: (d.by_status.find((x) => x.name === s) || {}).n || 0, color: ST[s] }));
  const status = chartCard("Triage status", "Open alerts, and alerts closed in this period",
    () => statusParts.some((x) => x.n) ? segmented(statusParts) : h("div", { class: "empty" }, "No alerts."),
    () => dataTable(["Status", "Alerts"], statusParts.map((x) => [x.label, nfmt(x.n)])), { cls: "span4" });

  // ---- by source
  const SRC = { IOC: "Indicator (IOC)", MAL: "Malware protection (MAL)", EXD: "Exploit guard (EXD)", PRO: "Process guard (PRO)" };
  const bySource = chartCard("Alerts by detection source", null,
    () => d.by_source.length ? hbars(d.by_source.map((x) => ({ label: SRC[x.name] || x.name, n: x.n }))) : h("div", { class: "empty" }, "No alerts."),
    () => dataTable(["Source", "Alerts"], d.by_source.map((x) => [SRC[x.name] || x.name, nfmt(x.n)])), { cls: "span4" });

  // ---- top threats
  const threats = chartCard("Top detections", "Alert titles by count",
    () => d.top_threats.length ? hbars(cap(d.top_threats).map((x) => ({ label: x.title, n: x.n, tip: [["Alerts", nfmt(x.n)], ["Hosts", nfmt(x.hosts)], ["Tenants", nfmt(x.tenants)], ["Last", (x.last || "").slice(0, 16).replace("T", " ")]] })), { color: "--s2" }) : h("div", { class: "empty" }, "No alerts."),
    () => dataTable(["Detection", "Alerts", "Hosts", "Tenants"], d.top_threats.map((x) => [x.title, nfmt(x.n), nfmt(x.hosts), nfmt(x.tenants)])), { cls: "span4" });

  // ---- top hosts
  const tn = Object.fromEntries(d.tenants.map((t) => [t.id, t]));
  const hostMax = Math.max(1, ...d.top_hosts.map((x) => x.n));
  const hosts = chartCard("Most alerted hosts", null,
    () => d.top_hosts.length ? h("table", { class: "t hosts" }, h("tr", {}, ["Host", "Tenant", "Alerts", "Open", ""].map((x, i) => h("th", { class: i > 1 ? "num" : "" }, x))),
      cap(d.top_hosts).map((x) => h("tr", { class: "click", onclick: () => (location.hash = `#/hx/host/${x.tenant_id}/${x.agent_id}`) },
        h("td", {}, h("b", {}, x.hostname), x.containment === "contained" ? h("span", { class: "pill bad", style: "margin-left:6px" }, "⛨ contained") : null),
        h("td", {}, tn[x.tenant_id] ? h("span", { class: "tdot" }, h("i", { style: `background:var(${slot(tn[x.tenant_id])})` }), tn[x.tenant_id].name) : ""),
        h("td", { class: "num" }, nfmt(x.n)), h("td", { class: "num" }, x.open ? h("b", {}, nfmt(x.open)) : "0"),
        h("td", { style: "width:28%;min-width:60px" }, h("div", { class: "dbar-t" }, h("div", { class: "dbar-f", style: `width:${(100 * x.n) / hostMax}%;background:var(--s1)` }))))))
      : h("div", { class: "empty" }, "No alerted hosts."), null, { cls: "span4" });

  // ---- heatmap
  const heat = chartCard("When alerts happen", "Weekday by hour, UTC; darker is more",
    () => h("div", {}, heatmap(d.heat), h("div", { class: "ramp" }, h("span", { class: "muted small" }, "fewer"), [1, 2, 3, 4, 5, 6, 7].map((i) => h("i", { style: `background:var(--q${i})` })), h("span", { class: "muted small" }, "more"))),
    () => dataTable(["Day", ...Array.from({ length: 24 }, (_, i) => String(i).padStart(2, "0"))], d.heat.map((r, i) => [["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"][i], ...r.map(nfmt)])),
    { cls: "span6" });

  // ---- response work (audit), stacked by kind; kinds keep fixed slots
  const KIND = ["Alert triage", "Acquisitions", "Containment", "Searches", "Rules"];
  const work = d.activity.map((a) => ({ name: a.name, values: a.series, total: a.series.reduce((x, y) => x + y, 0), color: `--s${KIND.indexOf(a.name) + 1 || 8}` }))
    .sort((a, b) => KIND.indexOf(a.name) - KIND.indexOf(b.name));
  const response = chartCard("Response activity", "Actions taken from Sungur per day (audit log)",
    () => work.length ? h("div", {}, stackedColumns(d.days, work, { height: p.tv ? 0 : 210, label: "Response actions per day" }), work.length > 1 ? legend(work) : null) : h("div", { class: "empty" }, "No response actions in this period."),
    () => dataTable(["Day", ...work.map((w) => w.name)], d.days.map((day, i) => [day, ...work.map((w) => nfmt(w.values[i]))])),
    { cls: "span6" });

  // ---- tenant health
  const health = h("section", { class: "dcard span12" }, h("header", {}, h("div", {}, h("h3", {}, "Tenants"), h("div", { class: "dsub" }, "Sync status, hosts and alert trend per customer controller"))),
    d.tenants.length ? h("div", { class: "tenants" }, d.tenants.map((t) => h("a", { class: "tcard", href: p.tv ? null : dashHash({ ...dashParams(), tenant: t.id }) },
      h("div", { class: "tcard-h" }, h("i", { class: "sw", style: `background:var(${slot(t)})` }), h("b", {}, t.name), h("div", { class: "spacer" }),
        !t.enabled ? h("span", { class: "pill muted" }, "disabled") : t.ok ? h("span", { class: "pill ok" }, "● syncing") : h("span", { class: "pill bad", title: t.error || "" }, "▲ not syncing")),
      h("div", { class: "tcard-k" },
        h("div", {}, h("b", {}, nfmt(t.open)), h("span", {}, "open")),
        h("div", {}, h("b", {}, nfmt(t.period)), h("span", {}, `${d.range.days}d alerts`)),
        h("div", {}, h("b", {}, nfmt(t.hosts)), h("span", {}, "hosts"))),
      sparkline(t.series, slot(t), 220, 40),
      h("div", { class: "tcard-f muted small" }, t.version ? `HX ${t.version}` : "", t.last_ok ? ` · synced ${new Date(t.last_ok * 1000).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })}` : "")))) : h("div", { class: "empty" }, "No tenants yet."));

  // ---- forensics
  const lv = k.findings_open;
  const forensics = chartCard("Forensic cases", "Findings in open cases, by level",
    () => h("div", {}, segmented(LEVEL_STATUS.map(([key, st, label]) => ({ label, n: lv[key] || 0, color: `--st-${st}` }))),
      h("table", { class: "t", style: "margin-top:10px" }, d.cases.recent.map((c) => h("tr", { class: "click", onclick: () => (location.hash = `#/case/${c.id}`) },
        h("td", {}, h("b", {}, c.host || c.name), h("div", { class: "muted small" }, c.name)), h("td", {}, pill(c.case_status || "open", c.case_status === "closed" ? "muted" : "info")),
        h("td", { class: "num small" }, LEVEL_STATUS.filter(([key]) => (c.levels || {})[key]).map(([key, st, label]) => h("span", { class: `lv lv-${st}`, title: label }, `${label[0]} ${c.levels[key]}`))))))),
    () => dataTable(["Level", "Findings in open cases"], LEVEL_STATUS.map(([key, , label]) => [label, nfmt(lv[key] || 0)])), { cls: "span6" });

  // ---- acquisitions and containment in the period
  const jobsBy = {};
  d.jobs.forEach((j) => { jobsBy[j.kind] = (jobsBy[j.kind] || 0) + j.n; });
  const contBy = {};
  d.containment.forEach((c) => { contBy[`${c.action} · ${c.state}`] = (contBy[`${c.action} · ${c.state}`] || 0) + c.n; });
  const respRows = [...Object.entries(jobsBy).map(([kk, n]) => ({ label: kk === "triage" ? "Triage acquisitions" : kk === "file" ? "File acquisitions" : kk, n })),
    { label: "IOC sweeps", n: k.sweeps_period }, ...Object.entries(contBy).map(([kk, n]) => ({ label: `Containment ${kk}`, n }))].filter((x) => x.n);
  const respCard = chartCard("Response work", `Requested in the last ${d.range.days} days`,
    () => respRows.length ? hbars(respRows, { color: "--s3" }) : h("div", { class: "empty" }, "Nothing requested in this period."),
    () => dataTable(["Work", "Count"], respRows.map((x) => [x.label, nfmt(x.n)])), { cls: "span6" });

  let grid;
  if (!p.tv) grid = h("div", { class: "dgrid" }, overTime, status, bySource, threats, hosts, heat, response, health, forensics, respCard);
  else if (!DASH.page) grid = h("div", { class: "dgrid tv-grid tv-p1" }, overTime, status, bySource, threats, hosts, health);
  else grid = h("div", { class: "dgrid tv-grid tv-p2" }, heat, response, forensics, respCard);
  root.replaceChildren(head, tiles, grid);
}

function tvDialog(p) {
  const days = h("select", {}, [7, 14, 30, 90].map((n) => h("option", { value: n, selected: n === p.days }, `${n} days`)));
  const ten = h("select", {}, h("option", { value: "" }, "All tenants"), ((HXSUM && HXSUM.tenants) || []).map((t) => h("option", { value: t.id, selected: t.id === p.tenant }, t.name)));
  const rot = h("select", {}, [[0, "Off"], [30, "every 30 s"], [60, "every 60 s"], [120, "every 2 min"], [300, "every 5 min"]].map(([v, l]) => h("option", { value: v }, l)));
  const pages = h("select", {}, [[0, "Off (operations page only)"], [30, "every 30 s"], [60, "every 60 s"], [120, "every 2 min"]].map(([v, l]) => h("option", { value: v }, l)));
  const theme = h("select", {}, [["", "Same as this browser"], ["dark", "Dark"], ["light", "Light"]].map(([v, l]) => h("option", { value: v }, l)));
  const link = h("input", { type: "text", readonly: true, style: "width:100%", class: "mono" });
  const build = () => { const q = { days: +days.value, tenant: ten.value, tv: true, rotate: +rot.value, pages: +pages.value, theme: theme.value, table: false }; link.value = location.origin + "/" + dashHash(q); return q; };
  [days, ten, rot, pages, theme].forEach((x) => (x.onchange = build));
  build();
  const close = () => wrap.remove();
  const wrap = h("div", { class: "modal-bg", onclick: (e) => e.target === wrap && close() },
    h("div", { class: "modal" }, h("h3", {}, "TV mode"),
      h("p", { class: "muted" }, "A full-screen view for SOC wall screens: no menus, larger type, refreshes every minute and keeps the screen awake where the browser allows it. Press Esc to leave."),
      h("div", { class: "form2" },
        h("label", {}, "Period"), days, h("label", {}, "Tenant"), ten,
        h("label", {}, "Rotate through tenants"), rot, h("label", {}, "Alternate with activity page"), pages, h("label", {}, "Theme"), theme),
      h("div", { class: "muted small", style: "margin:12px 0 4px" }, "Link for the TV browser (sign in there once, ideally with a viewer account):"), link,
      h("div", { class: "frow", style: "margin-top:14px" }, h("button", { class: "ghost", onclick: () => { navigator.clipboard?.writeText(link.value); } }, "Copy link"), h("div", { class: "spacer" }),
        h("button", { onclick: close }, "Cancel"), h("button", { class: "primary", onclick: () => { const q = build(); close(); location.hash = dashHash(q); document.documentElement.requestFullscreen?.().catch(() => {}); } }, "Start TV mode"))));
  document.body.append(wrap);
}
