/* Chronicle: the case on one time axis, a lane per attack stage (from each finding's ATT&CK tactics),
   plus remote access and logons and the analyst's verdicts. Lanes with few events show each one; busy lanes
   show bins. Drag across the chart to zoom, click a dot to open the row, click a bin to zoom into it. */
"use strict";

const CH_STATE = {};
const CH_SVG = "http://www.w3.org/2000/svg";
const CH_LEVELS = ["critical", "high", "medium", "low"];
const CH_GUTTER = 200, CH_LANE = 34, CH_DENS = 40, CH_AXIS = 26;

function sv(tag, attrs, ...kids) {
  const el = document.createElementNS(CH_SVG, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v != null) el.setAttribute(k, v);
  kids.flat().forEach((k) => k != null && el.append(k));
  return el;
}
function chIso(sec) { return new Date(sec * 1000).toISOString().slice(0, 19); }
function chTicks(lo, hi, px) {
  const steps = [60, 300, 900, 1800, 3600, 3 * 3600, 6 * 3600, 12 * 3600, 86400, 2 * 86400, 7 * 86400, 14 * 86400,
    30 * 86400, 91 * 86400, 182 * 86400, 365 * 86400];
  const want = Math.max(2, Math.floor(px / 120));
  const step = steps.find((s) => (hi - lo) / s <= want) || steps[steps.length - 1];
  const out = [];
  for (let t = Math.ceil(lo / step) * step; t <= hi; t += step) out.push(t);
  const fmtT = (t) => {
    const s = chIso(t);
    if (step < 86400) return (hi - lo > 86400 ? s.slice(5, 10) + " " : "") + s.slice(11, 16);
    if (step < 30 * 86400) return s.slice(0, 10);
    return s.slice(0, 7);
  };
  return out.map((t) => [t, fmtT(t)]);
}

async function chronicleView(cid) {
  const st = CH_STATE[cid] || (CH_STATE[cid] = { min: "medium", stack: [], start: "", end: "", open: null });
  const bar = h("div", { class: "fbar" });
  const box = h("div", { class: "card ch-card" });
  const tip = h("div", { class: "nm-tip", hidden: true });
  const rules = h("div");
  const story = h("div");
  main(h("div", { class: "page wide" }, bar, h("div", { class: "ch-wrap" }, box, tip), rules, story));
  let data = null;

  async function load() {
    const qs = new URLSearchParams({ min_level: st.min, start: st.start, end: st.end, bins: Math.max(40, Math.min(300, Math.floor((box.clientWidth - CH_GUTTER) / 6))) });
    box.replaceChildren(h("div", { class: "muted", style: "padding:16px" }, "Loading…"));
    data = await api(`/api/cases/${cid}/chronicle?${qs}`);
    if (!data.available) { box.replaceChildren(h("div", { class: "banner warn" }, "Nothing to show yet: this case has no timeline.")); return; }
    drawBar(); draw(); drawRules(); drawStory();
  }
  function zoom(a, b) {
    if (b - a < 60) { const m = (a + b) / 2; a = m - 30; b = m + 30; }
    st.stack.push([st.start, st.end]);
    st.start = chIso(a); st.end = chIso(b);
    load();
  }
  function drawBar() {
    bar.replaceChildren(h("div", { class: "frow" },
      h("span", { class: "muted small" }, "Findings from"),
      h("div", { class: "chips", style: "margin:0" }, CH_LEVELS.map((l) => h("span", { class: `chip ${st.min === l ? "on" : ""}`, onclick: () => { st.min = l; load(); } }, lvl(l), l === "low" ? "" : " +"))),
      h("span", { class: "mono small" }, `${chIso(data.start).replace("T", " ")} → ${chIso(data.end).replace("T", " ")} UTC`),
      h("span", { class: "spacer" }),
      st.stack.length ? h("button", { class: "ghost", onclick: () => { [st.start, st.end] = st.stack.pop(); load(); } }, "⤺ Zoom out") : null,
      st.start || st.end ? h("button", { class: "ghost", onclick: () => { st.stack = []; st.start = st.end = ""; load(); } }, "Whole case") : null,
      h("a", { class: "btn ghost", href: `#/case/${cid}/timeline/${encodeURIComponent(chIso(data.start))}`, title: "Open the Timeline at the start of this window" }, "Open in Timeline")));
  }

  function draw() {
    const W = Math.max(600, box.clientWidth), plotW = W - CH_GUTTER - 16;
    const lanes = data.lanes;
    const H = CH_AXIS + CH_DENS + lanes.length * CH_LANE + 8;
    const x = (t) => CH_GUTTER + ((t - data.start) / (data.end - data.start)) * plotW;
    const svg = sv("svg", { width: W, height: H, class: "ch-svg" });
    // axis and grid
    for (const [t, label] of chTicks(data.start, data.end, plotW)) {
      svg.append(sv("line", { x1: x(t), x2: x(t), y1: CH_AXIS - 4, y2: H - 4, class: "ch-grid" }));
      svg.append(sv("text", { x: x(t) + 3, y: CH_AXIS - 9, class: "ch-tick" }, label));
    }
    // all events density
    const dmax = Math.max(1, ...data.density);
    const bw = plotW / data.bins;
    svg.append(sv("text", { x: 10, y: CH_AXIS + CH_DENS / 2 + 4, class: "ch-lab muted" }, "All events"));
    data.density.forEach((n, i) => {
      if (!n) return;
      const hgt = Math.max(1.5, (CH_DENS - 8) * Math.log1p(n) / Math.log1p(dmax));
      const r = sv("rect", { x: CH_GUTTER + i * bw, y: CH_AXIS + CH_DENS - 4 - hgt, width: Math.max(1, bw - 1), height: hgt, class: "ch-dens" });
      r.dataset.tip = `${chIso(data.start + i * data.width).replace("T", " ")} · ${fmt(n)} events`;
      r.dataset.zoom = i;
      svg.append(r);
    });
    // lanes
    lanes.forEach((L, li) => {
      const y0 = CH_AXIS + CH_DENS + li * CH_LANE;
      svg.append(sv("rect", { x: 0, y: y0, width: W, height: CH_LANE, class: li % 2 ? "ch-band" : "ch-band alt" }));
      const lab = sv("text", { x: 10, y: y0 + CH_LANE / 2 + 4, class: `ch-lab ${st.open === L.id ? "on" : ""}` }, L.label);
      lab.append(sv("tspan", { class: "ch-cnt", dx: 6 }, fmt(L.total)));
      lab.dataset.lane = L.id;
      svg.append(lab);
      if (L.items) {
        const rows = [[], [], []];
        for (const it of L.items) {
          const t = Date.parse(it.ts.replace(" ", "T") + (it.ts.endsWith("Z") ? "" : "Z")) / 1000;
          const cx = x(t);
          let r = rows.findIndex((row) => !row.length || cx - row[row.length - 1] > 9);
          if (r < 0) r = rows.length - 1;
          rows[r].push(cx);
          const cy = y0 + CH_LANE / 2 + (r - 1) * 8;
          const cls = L.kind === "analyst" ? `ch-v-${it.verdict}` : L.kind === "logons" ? (it.level === "high" ? "ch-fail" : "ch-logon") : `ch-${it.level}`;
          const c = sv("circle", { cx, cy, r: L.kind === "analyst" ? 5.5 : 4.5, class: `ch-dot ${cls} ${it.verdict ? "ch-marked" : ""}` });
          c.dataset.tip = `${it.ts.slice(0, 19).replace("T", " ")}\n${it.title}${it.verdict ? `  [${it.verdict}]` : ""}\n${it.source || ""}${it.summary ? `\n${it.summary.slice(0, 200)}` : ""}`;
          c.dataset.node = it.node; c.dataset.rid = it.row_id; c.dataset.src = it.source || "";
          svg.append(c);
        }
      } else {
        const lmax = Math.max(1, ...L.bins.map((b) => b[1]));
        for (const [i, n, lv, failed] of L.bins) {
          const hgt = Math.max(3, (CH_LANE - 10) * Math.log1p(n) / Math.log1p(lmax));
          const cls = L.kind === "logons" ? (failed ? "ch-fail" : "ch-logon") : `ch-${lv}`;
          const r = sv("rect", { x: CH_GUTTER + i * bw, y: y0 + (CH_LANE - hgt) / 2, width: Math.max(2, bw - 1), height: hgt, rx: 1.5, class: `ch-bin ${cls}` });
          r.dataset.tip = `${chIso(data.start + i * data.width).replace("T", " ")} → ${chIso(data.start + (i + 1) * data.width).slice(11)}\n${fmt(n)} ${L.kind === "logons" ? "connections and logons" : "hits"}${failed ? ` · ${fmt(failed)} failed` : ""}${lv && L.kind !== "logons" ? ` · up to ${lv}` : ""}\nclick to zoom in`;
          r.dataset.zoom = i;
          svg.append(r);
        }
      }
    });
    const brush = sv("rect", { class: "ch-brush", x: 0, y: CH_AXIS, width: 0, height: H - CH_AXIS - 4 });
    svg.append(brush);
    box.replaceChildren(svg);

    // interaction: hover tips, click dots/bins/labels, drag to zoom
    const pt = (e) => { const r = svg.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
    const tOf = (px) => data.start + ((Math.min(Math.max(px, CH_GUTTER), CH_GUTTER + plotW) - CH_GUTTER) / plotW) * (data.end - data.start);
    let drag = null;
    svg.addEventListener("pointermove", (e) => {
      const [px, py] = pt(e);
      if (drag) {
        drag.moved = drag.moved || Math.abs(px - drag.x) > 4;
        brush.setAttribute("x", Math.min(px, drag.x)); brush.setAttribute("width", Math.abs(px - drag.x));
        tip.hidden = true;
        return;
      }
      const t = e.target.dataset && e.target.dataset.tip;
      if (t) {
        tip.textContent = t; tip.hidden = false;
        const left = Math.min(px + 14, W - 380);
        tip.style.left = `${left}px`; tip.style.top = `${py + 14}px`;
      } else tip.hidden = true;
    });
    svg.addEventListener("pointerleave", () => { tip.hidden = true; });
    svg.addEventListener("pointerdown", (e) => {
      const [px] = pt(e);
      if (px < CH_GUTTER || e.button !== 0) return;
      drag = { x: px, moved: false, target: e.target };
      svg.setPointerCapture(e.pointerId);
    });
    svg.addEventListener("pointerup", (e) => {
      const [px] = pt(e);
      const d = drag; drag = null;
      brush.setAttribute("width", 0);
      if (d && d.moved) { const a = tOf(Math.min(px, d.x)), b = tOf(Math.max(px, d.x)); zoom(a, b); return; }
      const el = d ? d.target : e.target;
      if (el.dataset && el.dataset.node) { openRow(cid, el.dataset.node, +el.dataset.rid, el.dataset.src || el.dataset.node); return; }
      if (el.dataset && el.dataset.zoom != null) {
        const i = +el.dataset.zoom;
        zoom(data.start + Math.max(0, i - 1) * data.width, data.start + (i + 2) * data.width);
      }
    });
    svg.addEventListener("click", (e) => {
      const lane = e.target.closest && e.target.closest("text") && e.target.closest("text").dataset.lane;
      if (lane) { st.open = st.open === lane ? null : lane; draw(); drawRules(); }
    });
    window.addEventListener("keydown", function esc(ev) {
      if (!document.body.contains(svg)) { window.removeEventListener("keydown", esc); return; }
      if (ev.key === "Escape" && drag) { drag = null; brush.setAttribute("width", 0); }
    });
  }

  function drawRules() {
    const L = data.lanes.find((l) => l.id === st.open);
    if (!L) { rules.replaceChildren(); return; }
    rules.replaceChildren(h("div", { class: "card", style: "margin-top:12px" },
      h("div", { class: "frow" }, h("h3", { style: "margin:0" }, `${L.label}: ${L.kind === "logons" ? "services" : "rules"} in this window`),
        h("span", { class: "spacer" }), h("button", { class: "ghost small", onclick: () => { st.open = null; draw(); drawRules(); } }, "Close")),
      h("table", { class: "t" }, L.rules.map((r) => h("tr", {}, h("td", {}, lvl(r.level)), h("td", {}, r.title),
        h("td", { class: "muted" }, r.source ? (SRC_LABEL[r.source.split(":")[0]] || r.source) : ""), h("td", { class: "num" }, fmt(r.count)))))));
  }

  function drawStory() {
    const items = [];
    for (const L of data.lanes) {
      if (!L.items || L.id === "other") continue;
      for (const it of L.items) items.push(Object.assign({ lane: L.label, kind: L.kind }, it));
    }
    const seen = new Set();
    const rows = items.sort((a, b) => a.ts.localeCompare(b.ts)).filter((it) => {
      const k = `${it.node}:${it.row_id}:${it.title}`;
      if (seen.has(k)) return false;
      seen.add(k); return true;
    });
    if (!rows.length) { story.replaceChildren(); return; }
    const busy = data.lanes.filter((l) => !l.items).map((l) => l.label);
    story.replaceChildren(h("div", { class: "card", style: "margin-top:12px;padding:0" },
      h("div", { class: "lhead" }, h("b", {}, `Story: ${fmt(rows.length)} events in order`),
        busy.length ? h("span", { class: "muted small" }, ` · not listed (too many here, zoom in): ${busy.join(", ")}`) : null),
      h("table", { class: "g" }, h("tr", {}, ["Time (UTC)", "Stage", "", "What", "Source"].map((x) => h("th", {}, x))),
        rows.slice(0, 400).map((it) => h("tr", { class: "click", onclick: () => openRow(cid, it.node, it.row_id, it.source || it.node) },
          h("td", { class: "mono small nowrap" }, it.ts.slice(0, 19).replace("T", " ")),
          h("td", { class: "muted small nowrap" }, it.lane),
          h("td", {}, it.kind === "analyst" ? vbadge(it.verdict) : it.kind === "logons" ? (it.level === "high" ? h("span", { class: "vd vd-confirmed" }, "failed") : "") : lvl(it.level)),
          h("td", { class: "wrap" }, h("div", {}, it.title, it.verdict && it.kind !== "analyst" ? [" ", vbadge(it.verdict)] : null), it.summary ? h("div", { class: "muted small ellip" }, it.summary) : null),
          h("td", { class: "muted small" }, it.kind === "analyst" ? "analyst" : (SRC_LABEL[(it.source || "").split(":")[0]] || it.source || "")))))));
  }

  await load();
  const onMarked = (e) => { if (!document.body.contains(box)) { window.removeEventListener("sungur:marked", onMarked); return; } if (e.detail.cid === cid) load(); };
  window.addEventListener("sungur:marked", onMarked);
}
