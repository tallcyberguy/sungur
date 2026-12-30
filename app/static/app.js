/* Sungur UI: hash router, no framework, no external assets.
 * Evidence values are attacker-influenced: everything goes through textContent, never innerHTML. */
"use strict";

const $ = (s) => document.querySelector(s);
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
async function api(path, opts) {
  const r = await fetch(path, opts);
  if (r.status === 401) { location.replace("/login"); throw new Error("login required"); }
  if (!r.ok) {
    let m = r.statusText, data = null;
    try { data = await r.json(); m = data.detail || m; } catch (e) { /* not json */ }
    if (typeof m !== "string") m = Array.isArray(m) ? m.map((x) => `${(x.loc || []).slice(-1)[0] || ""}: ${x.msg || JSON.stringify(x)}`).join("; ") : JSON.stringify(m);
    throw Object.assign(new Error(m), { data });
  }
  return r.json();
}
const fmt = (n) => (n == null ? "" : Number(n).toLocaleString("en-US"));
function bytes(n) {
  if (n == null) return "";
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; n = Number(n);
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
}
const when = (t) => (t ? new Date(typeof t === "number" ? t * 1000 : t).toLocaleString("en-GB") : ""); // epoch seconds or ISO text
const dur = (a, b) => (a && b ? `${Math.max(0, Math.round(b - a))} s` : "");
const STATUS_PILL = { done: "ok", running: "info", queued: "muted", failed: "bad", uploading: "muted" };
const pill = (text, cls) => h("span", { class: `pill ${cls}` }, text);
function collPill(s) {
  const cls = !s ? "muted" : /evtx/i.test(s) ? "info" : /finished|complete/i.test(s) ? "ok" : /cancel|error|fail/i.test(s) ? "bad" : "warn";
  return pill(s || "unknown", cls);
}

let poll = null;
let view = { name: "", cid: "" };
const gridState = {};

function setPoll(fn, ms) { clearInterval(poll); poll = fn ? setInterval(fn, ms) : null; }
function main(...kids) { const m = $("#main"); m.replaceChildren(...kids); m.scrollTop = 0; }
function crumbs(...kids) { $("#crumbs").replaceChildren(...kids.filter((k) => k != null)); }
function tabs(cid, active, show) {
  const t = $("#tabs");
  t.hidden = !show;
  if (!show) return;
  const items = [["overview", "Overview"], ["findings", "Findings"], ["timeline", "Timeline"], ["chronicle", "Chronicle"], ["connections", "Connections"], ["evidence", "Evidence"], ["iocs", "IOCs"], ["health", "Collection health"], ["log", "Parser log"]];
  t.replaceChildren(...items.map(([k, l]) => h("a", { href: `#/case/${cid}/${k}`, class: k === active ? "active" : "" }, l)));
}
function closeDrawer() { $("#drawer").hidden = true; document.querySelectorAll("table.g tr.sel").forEach((r) => r.classList.remove("sel")); }

/* ---------------- router ---------------- */
async function route() {
  const parts = location.hash.replace(/^#\/?/, "").split("/").map(decodeURIComponent);
  closeDrawer();
  if (!parts[0].startsWith("dashboard")) dashStop();
  $("#main").style.overflow = parts[0] === "case" && parts[2] === "evidence" ? "hidden" : "";
  try {
    if (parts[0] === "case" && parts[1]) {
      const cid = parts[1], tab = parts[2] || "overview", node = parts[3] || "";
      if (view.name === "evidence" && view.cid === cid && tab === "evidence" && view.ready) {
        selectNode(node);
        return;
      }
      await caseView(cid, tab, node);
    } else if (parts[0].startsWith("dashboard")) {
      await dashRoute();
    } else if (parts[0] === "hx") {
      await hxRoute(parts.slice(1));
    } else if (parts[0] === "settings") {
      await settingsPage();
    } else if (parts[0] === "iris" && parts[1]) {
      await irisPage(parts[1]);
    } else if (parts[0] === "inv" && parts[1]) {
      await invPage(parts[1], parts[2] || "overview", parts[3] || "");
    } else if (parts[0] === "iocs") {
      await iocPage(parts[1] || "");
    } else if (parts[0] === "users") {
      await usersPage();
    } else if (parts[0] === "rules") {
      await rulesPage();
    } else if (parts[0] === "customers") {
      await customersPage();
    } else if (parts[0] === "playbooks") {
      await playbooksPage(parts[1], parts[2]);
    } else if (parts[0] === "time-limits") {
      await timeLimitsPage();
    } else {
      await home();
    }
  } catch (e) {
    main(h("div", { class: "page" }, h("div", { class: "banner bad" }, "Error: ", e.message)));
  } finally {
    navMark();
  }
}

/* ---------------- home ---------------- */
async function home() {
  view = { name: "home" };
  $("#tenantSel").hidden = true;
  setPoll(null);
  tabs(null, null, false);
  crumbs();
  const list = h("div");
  let invs = [];
  const irisOn = (await api("/api/iris/settings").catch(() => ({}))).configured;
  const panel = evidencePanel((item) => {
    if (view.name !== "home") return;
    const r = item.result;  // one file, one host, new investigation: straight to its progress, as there is nothing to compare
    if (item.batch.items === 1 && r.cases.length === 1 && !item.target && !r.warning && !upq.items.some((i) => i !== item && i.state !== "added")) location.hash = `#/case/${r.cases[0]}/overview`;
    else refresh();
  });

  async function refresh() {
    const [all, files] = await Promise.all([api("/api/investigations"), api("/api/inbox")]);
    if (view.name !== "home") return;
    invs = all;
    panel.update(invs.filter((i) => i.status !== "closed"), files);
    drawList();
    const busy = invs.some((i) => i.cases.some((c) => ["queued", "running"].includes(c.status)));
    setPoll(busy ? refresh : null, 3000);
  }
  const bar = caseFilterBar(() => drawList());
  function drawList() {
    const shown = bar.apply(invs);
    list.replaceChildren(shown.length ? h("div", {}, shown.map(invCard)) : h("div", { class: "muted" }, invs.length ? "No case matches the filters." : "No cases yet."));
  }
  function invCard(inv) {
    const edit = can("analyst") && inv.status !== "closed";
    const notes = h("textarea", { class: "notes", rows: 2, placeholder: "Investigation notes (scope, ticket, contacts)…", hidden: !inv.notes, readonly: !edit,
      onchange: (e) => api(`/api/investigations/${inv.id}`, { method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify({ notes: e.target.value }) }) });
    notes.value = inv.notes || "";
    const statusSel = !edit ? pill(inv.status || "open", CASE_STATUS_CLS[inv.status] || "muted") : h("select", { title: "Closing needs an outcome: open the case, then Close case", onchange: (e) => api(`/api/investigations/${inv.id}`, { method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify({ status: e.target.value }) }) },
      ["open", "in review"].map((s) => h("option", { value: s, selected: s === (inv.status || "open") }, s)));
    const done = inv.cases.filter((c) => c.status === "done").length, groups = hostGroups(inv);
    const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
    const exp = (fmt_) => `/api/investigations/${inv.id}/export/findings?format=${fmt_}&levels=critical,high,medium,low`;
    return h("div", { class: `inv ${inv.status === "closed" ? "closed" : ""}` },
      h("div", { class: "invhead" },
        h("a", { class: "invname", href: invUrl(inv.id), title: "All hosts together: timeline, connections, IOCs" }, h("b", {}, inv.name)),
        inv.number ? h("span", { class: "mono small" }, inv.number) : null, sevPill(inv.severity), lockPill(inv), inv.status === "closed" ? null : [taskPill(inv.tasks), limitPill(inv.limits_overdue)],
        inv.customer_name || inv.owner ? h("span", { class: "muted small" }, [inv.customer_name, inv.owner && `owner ${inv.owner}`, inv.phase].filter(Boolean).join(" · ")) : null,
        h("span", { class: "muted" }, `${plural(groups.length, "host")}${inv.cases.length > groups.length ? ` · ${plural(inv.cases.length, "collection")}` : ""} · ${done} done · ${when(inv.created)}`),
        h("div", { class: "spacer" }),
        edit ? h("button", { class: "ghost", title: "Add files to this investigation", onclick: () => panel.target(inv.id) }, "Add evidence") : null,
        done ? h("a", { class: "btn ghost", href: invUrl(inv.id, "timeline"), title: "One timeline of all hosts and collections" }, "Timeline") : null,
        done ? h("a", { class: "btn ghost", href: invUrl(inv.id, "connections"), title: "Who went from which computer to which" }, "Connections") : null,
        inv.iris ? h("a", { class: "pill info", href: inv.iris.url, target: "_blank", rel: "noopener noreferrer", title: `${inv.iris.name} · ${inv.iris.customer}` }, `IRIS #${inv.iris.id} ↗`) : null,
        h("a", { class: "btn ghost", href: `#/iocs/${inv.id}`, title: "IOCs found in marked items or added by hand" }, "IOCs"),
        irisOn && edit && !inv.restricted ? h("a", { class: "btn ghost", href: `#/iris/${inv.id}`, title: "Preview, then send hosts, marked items, IOCs, evidence entries and notes to a DFIR-IRIS case" }, inv.iris ? "Update IRIS" : "Send to IRIS") : null,
        statusSel,
        h("button", { class: "ghost", title: "Notes", onclick: () => { notes.hidden = !notes.hidden; if (!notes.hidden) notes.focus(); } }, "Notes"),
        edit ? h("button", { class: "ghost", title: "Rename", onclick: async () => {
          const n = prompt("Investigation name", inv.name); if (!n) return;
          await api(`/api/investigations/${inv.id}`, { method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify({ name: n }) }); refresh();
        } }, "Rename") : null,
        done ? h("a", { class: "btn ghost", href: exp("csv"), title: "Findings of all hosts (critical to low, not suppressed)" }, "Export CSV") : null,
        done ? h("a", { class: "btn ghost", href: exp("json") }, "JSON") : null,
        can("admin") ? h("button", { class: "ghost danger", onclick: async () => {
          if (!confirm(`Delete investigation ${inv.name} with ${plural(groups.length, "host")}, the evidence files and all parsed data?`)) return;
          await api(`/api/investigations/${inv.id}`, { method: "DELETE" }); refresh();
        } }, "Delete") : null),
      notes,
      !inv.cases.length ? h("div", { class: "muted small" }, "No evidence yet.") : h("table", { class: "t" },
        h("tr", {}, ["Host", "Evidence", "Processing", "Findings", "Case status", "Notes", ""].map((x) => h("th", {}, x))),
        groups.map((g) => g.cases.map((c, n) => {
          const lv = (c.summary || {}).levels || {}, at = collectedAt((c.facts || {}).collected);
          const twin = c.same_name && groups.find((x) => x.id === c.same_name);
          return h("tr", { class: `click ${n < g.cases.length - 1 ? "samehost" : ""}`, onclick: () => (location.hash = `#/case/${c.id}/overview`) },
            h("td", {}, n ? h("span", { class: "muted small" }, "same host") : h("b", {}, c.host || "…"),
              !n && g.cases.length > 1 ? h("div", { class: "muted small" }, plural(g.cases.length, "collection")) : null,
              twin && !n ? h("div", { class: "small", style: "color:var(--warn)", title: "Same computer name, but not grouped: the network cards differ, or more than one host matches. Use Move if it is the same computer." }, "same name as another host") : null),
            h("td", {}, SOURCE_LABEL[c.source_format] || c.source_format, at ? h("span", { class: "muted" }, ` · ${at}`) : null,
              h("div", { class: "muted small ellip", style: "max-width:170px", title: c.zip_name }, c.zip_name)),
            h("td", {}, pill(c.status, STATUS_PILL[c.status] || "muted"), " ",
              h("span", { class: "muted small" }, c.status === "running" ? `${c.stage}: ${c.message}` : c.status === "done" ? "" : c.message || "")),
            h("td", {}, c.summary ? h("span", { class: "lvls" }, ["critical", "high", "medium"].map((l) => lv[l] ? h("span", {}, lvl(l), " ", fmt(lv[l]), " ") : null),
              !lv.critical && !lv.high && !lv.medium ? h("span", { class: "muted" }, "no medium+ hits") : null) : ""),
            h("td", {}, h("span", { class: `pill ${c.case_status === "closed" ? "ok" : c.case_status === "in review" ? "info" : "muted"}` }, c.case_status || "open")),
            h("td", { class: "muted small ellip", style: "max-width:160px" }, c.notes || ""),
            h("td", { class: "num", style: "white-space:nowrap" },
              edit ? h("button", { class: "ghost", title: "Move to another host or investigation", onclick: (e) => { e.stopPropagation(); moveDialog(c, inv, invs.filter((i) => i.status !== "closed"), refresh); } }, "Move") : null,
              edit ? h("button", { class: "ghost danger", title: "Delete this collection", onclick: async (e) => {
                e.stopPropagation();
                if (!confirm(`Delete ${c.zip_name} of ${c.host || c.name} and its parsed data?`)) return;
                await api(`/api/cases/${c.id}`, { method: "DELETE" }); refresh();
              } }, "Delete") : null));
        }))));
  }
  main(h("div", { class: "page" }, panel.el,
    h("div", { class: "card" }, h("div", { class: "frow", style: "margin-bottom:10px" }, h("h3", { style: "margin:0" }, "Investigations"), h("div", { class: "spacer" }),
      can("analyst") ? h("button", { class: "primary", title: "A case with a number, before there is any evidence", onclick: () => newCaseDialog().catch((e) => alert(e.message)) }, "Open a case") : null), bar.el, list)));
  await refresh();
}

/* ---------------- case shell ---------------- */
async function caseView(cid, tab, node) {
  $("#tenantSel").hidden = true;
  setPoll(null);
  const c = await api(`/api/cases/${cid}`);
  iocKnown[cid] = c.investigation;
  crumbs(h("span", {}, "›"), c.investigation_name ? h("a", { href: invUrl(c.investigation), class: "muted", title: "All hosts of this case" }, c.investigation_name) : null,
    c.investigation_name ? h("span", {}, "›") : null, h("b", {}, c.host || c.name),
    c.collections.length > 1 ? h("select", { title: "Collections of this host", style: "max-width:190px", onchange: (e) => (location.hash = `#/case/${e.target.value}/${tab}`) },
      c.collections.map((x) => h("option", { value: x.id, selected: x.id === cid }, `${SOURCE_LABEL[x.source_format] || x.source_format} · ${collectedAt(x.collected) || x.zip_name}`))) : null,
    c.status === "done" ? null : pill(c.status, STATUS_PILL[c.status] || "muted"), shutPill(c.closed));
  if (!c.ready) {
    tabs(cid, "", false);
    view = { name: "progress", cid };
    return progressView(c);
  }
  tabs(cid, tab, true);
  if (c.status === "running" || c.status === "queued") setPoll(async () => {
    const n = await api(`/api/cases/${cid}`);
    if (n.status !== c.status) route();
  }, 4000);
  if (tab === "evidence") return evidenceView(cid, node);
  view = { name: tab, cid };
  if (tab === "findings") return findingsView(cid);
  if (tab === "timeline") return timelineView(cid, node);
  if (tab === "chronicle") return chronicleView(cid);
  if (tab === "connections") return connectionsView(cid, node || "map");
  if (tab === "iocs") return iocView(c.investigation);
  if (tab === "health") return healthView(cid);
  if (tab === "log") return logView(cid);
  return overviewView(cid);
}

function stageList(c) {
  return h("ul", { class: "stages" }, c.stages.map((s) => h("li", {},
    s.status === "running" ? h("span", { class: "spin" }) : h("span", {}, { done: "✓", failed: "✕", pending: "·" }[s.status] || "·"),
    h("b", {}, s.stage), h("span", { class: "muted" }, s.status === "running" ? dur(s.started, Date.now() / 1000) : dur(s.started, s.ended)),
    h("span", { class: s.status === "failed" ? "" : "muted", style: s.status === "failed" ? "color:var(--bad)" : "" }, s.message || ""))));
}

async function progressView(c) {
  const body = h("div");
  const logPre = h("pre", { class: "log" });
  async function refresh() {
    const n = await api(`/api/cases/${c.id}`);
    if (n.ready) { route(); return; }
    body.replaceChildren(
      h("div", { class: `banner ${n.status === "failed" ? "bad" : ""}` },
        n.status === "running" ? h("span", { class: "spin" }) : null,
        h("div", {}, h("b", {}, n.status === "failed" ? "Processing failed" : n.status === "queued" ? "Queued" : "Processing"),
          h("div", { class: "muted" }, n.error || n.message || "")),
        h("div", { class: "spacer" }),
        n.status === "failed" ? h("button", { onclick: async () => { await api(`/api/cases/${c.id}/rerun`, { method: "POST" }); refresh(); } }, "Retry") : null),
      h("div", { class: "card" }, h("h3", {}, "Pipeline"), stageList(n)));
    const r = await api(`/api/cases/${c.id}/runs`);
    logPre.textContent = r.pipeline_log || "";
    if (n.status === "failed") setPoll(null);
  }
  main(h("div", { class: "page" }, body, h("div", { class: "card", style: "margin-top:14px" }, h("h3", {}, "Pipeline log"), logPre)));
  await refresh();
  setPoll(refresh, 2000);
}

/* ---------------- overview ---------------- */
function caseCard(cid, c) {
  const save = (body) => api(`/api/cases/${cid}`, { method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  const notes = h("textarea", { class: "notes", rows: 3, placeholder: "Case notes: what you checked, conclusions, next steps…", onchange: (e) => save({ notes: e.target.value }) });
  notes.value = c.notes || "";
  const ex = `/api/cases/${cid}/export`;
  return h("div", { class: "card", style: "margin-bottom:14px" },
    h("div", { class: "frow" }, h("h3", { style: "margin:0" }, "Case"),
      h("select", { onchange: (e) => save({ case_status: e.target.value }) },
        (c.statuses || ["open", "in review", "closed"]).map((s) => h("option", { value: s, selected: s === (c.case_status || "open") }, s))),
      h("div", { class: "spacer" }),
      h("span", { class: "muted" }, "Export:"),
      h("a", { class: "btn ghost", href: `${ex}/findings?format=csv&levels=critical,high,medium,low`, title: "Findings, critical to low, suppressed noise left out" }, "Findings CSV"),
      h("a", { class: "btn ghost", href: `${ex}/findings?format=json&levels=critical,high,medium,low` }, "Findings JSON"),
      h("a", { class: "btn ghost", href: `${ex}/report`, title: "Collection facts, findings, analyst items, network and registry highlights" }, "Report JSON")),
    notes);
}

async function overviewView(cid) {
  const o = await api(`/api/cases/${cid}/overview`);
  const i = o.info, host = i.host || {}, col = i.collection || {}, hs = (i.health || {}).states || {};
  const evidenceRows = o.groups.filter((g) => g.group !== "Velociraptor results").reduce((a, g) => a + g.rows, 0);
  const nodesWithData = o.groups.filter((g) => g.group !== "Velociraptor results").reduce((a, g) => a + g.nodes, 0);
  const notUp = (hs.not_uploaded || {}).files || 0;
  const procSecs = (o.case.stages || []).reduce((a, s) => a + (s.started && s.ended ? s.ended - s.started : 0), 0);
  const targets = Object.values(col.parameters || {}).map((p) => p.Targets || p.HighLevelTargets).filter(Boolean);
  const maxRows = Math.max(1, ...o.groups.map((g) => g.rows));
  const order = ["Execution", "Persistence", "User activity", "File system", "Event logs", "Network", "Browsers", "Accounts", "System", "Velociraptor results", "Other"];
  const groups = [...o.groups].sort((a, b) => order.indexOf(a.group) - order.indexOf(b.group));
  const status = col.status || "";
  const src = i.source || null, isEvtx = src && src.format === "evtx", isMans = src && src.format === "mans";
  const srcFiles = isEvtx ? (src.files || []).filter((f) => f.state === "complete") : [];
  main(h("div", { class: "page" },
    h("div", { class: `banner ${/finished|complete/i.test(status) ? "ok" : /cancel|error/i.test(status) ? "bad" : "warn"}` },
      h("div", {}, h("div", { style: "font-size:16px;font-weight:650" }, host.hostname || "Unknown host"),
        h("div", { class: "muted" }, [host.release, host.ip_address && `client ${host.ip_address}`, col.started && `collected ${col.started}`].filter(Boolean).join(" · "))),
      h("div", { class: "spacer" }), h("span", { class: "muted" }, "Collection "), collPill(status)),
    h("div", { class: "kpis" },
      kpi(fmt(evidenceRows), "Parsed rows"), kpi(fmt(nodesWithData), "Artifacts with data"),
      isMans ? kpi(fmt((src.audits || []).filter((a) => a.state === "parsed").length), "HX payloads parsed")
        : isEvtx ? kpi(fmt(srcFiles.length), "EVTX files") : kpi(`${bytes(col.uploaded_bytes)} / ${bytes(col.expected_bytes)}`, "Uploaded / expected"),
      isMans ? kpi(fmt(src.hits || 0), "HX alerts in package", src.hits ? "var(--bad)" : null)
        : isEvtx ? kpi(bytes(col.uploaded_bytes), "EVTX size") : kpi(fmt(notUp), "Matched, not uploaded", notUp ? "var(--bad)" : null),
      kpi(`${Math.round(procSecs / 60)} min`, "Processing time")),
    isMans ? h("div", { class: "banner warn", style: "margin-bottom:14px" }, h("div", {},
      h("b", {}, "Trellix HX triage"),
      h("div", { class: "muted" }, `The agent's own audits and event buffer${src.hits ? `, with ${fmt(src.hits)} HX alerts as findings` : ""}. There are no raw registry hives, event log files or $MFT unless the triage script collected them, so Hayabusa, Chainsaw and registry parsers have little or nothing to work on.`))) : null,
    isEvtx ? h("div", { class: "banner warn", style: "margin-bottom:14px" }, h("div", {},
      h("b", {}, "Event logs only"),
      h("div", { class: "muted" }, "This case has no registry, file system or Velociraptor results. Findings come from Hayabusa, Chainsaw and event-log rules only, so few findings does not mean a clean host."))) : null,
    caseCard(cid, o.case),
    i.findings ? h("div", { class: "card fcard", style: "margin-bottom:14px", onclick: () => (location.hash = `#/case/${cid}/findings`) },
      h("h3", {}, "Findings"), h("div", { class: "frow" }, LEVELS.map((l) => h("div", { class: "fk" }, lvl(l), h("b", {}, fmt((i.findings[l] || {}).visible || 0)))),
        h("span", { class: "muted" }, `${fmt((i.findings_linked || {}).total)} hits from Hayabusa, Chainsaw, own rules and reference lists · suppressed noise excluded`))) : null,
    o.marks && o.marks.total ? h("div", { class: "card fcard", style: "margin-bottom:14px", onclick: () => (location.hash = `#/case/${cid}/findings`) },
      h("h3", {}, "Analyst review"), h("div", { class: "frow" }, [["confirmed"], ["suspicious"], ["benign"]].map(([v]) => h("div", { class: "fk" }, vbadge(v), h("b", {}, fmt(o.marks.counts[v] || 0)))),
        o.marks.tags.length ? h("span", { class: "muted" }, o.marks.tags.slice(0, 8).map(([t, n]) => `#${t} ${n}`).join("  ")) : null)) : null,
    i.connections ? h("div", { class: "card fcard", style: "margin-bottom:14px", onclick: () => (location.hash = `#/case/${cid}/connections`) },
      h("h3", {}, "Connections"), h("div", { class: "frow" },
        h("div", { class: "fk" }, h("b", {}, fmt(i.connections.endpoints)), h("span", { class: "muted small" }, "remote endpoints")),
        h("div", { class: "fk" }, h("b", { style: i.connections.public ? "color:var(--bad)" : "" }, fmt(i.connections.public)), h("span", { class: "muted small" }, "public")),
        h("div", { class: "fk" }, h("b", {}, fmt(i.connections.inbound_logon_sources)), h("span", { class: "muted small" }, "sources with inbound logons")),
        h("div", { class: "fk" }, h("b", { style: i.connections.failed_logon_sources ? "color:var(--warn)" : "" }, fmt(i.connections.failed_logon_sources)), h("span", { class: "muted small" }, "with failed logons")))) : null,
    (i.pipeline_warnings || []).length ? h("div", { class: "banner warn" }, h("div", {}, h("b", {}, "Pipeline warnings"), i.pipeline_warnings.map((w) => h("div", { class: "muted" }, w)))) : null,
    h("div", { class: "grid2" },
      h("div", { class: "card" }, h("h3", {}, "Rows per category"),
        h("div", { class: "bars" }, groups.map((g) => h("div", { class: "bar", onclick: () => (location.hash = `#/case/${cid}/evidence/${firstNodeOf(o.top, g.group) || ""}`) },
          h("span", { class: "lbl" }, g.group), h("div", { class: "track" }, h("div", { class: "fill", style: `width:${(100 * g.rows) / maxRows}%` })),
          h("span", { class: "num muted" }, fmt(g.rows)))))),
      h("div", { class: "card" }, h("h3", {}, "Largest artifacts"),
        h("table", { class: "t" }, o.top.map((t) => h("tr", { class: "click", onclick: () => (location.hash = `#/case/${cid}/evidence/${t.id}`) },
          h("td", {}, t.label), h("td", { class: "muted" }, t.group), h("td", { class: "num" }, fmt(t.count)))))),
      h("div", { class: "card" }, h("h3", {}, "Host"), kv([
        ["Hostname", host.hostname], ["Hostname from", host.hostname_source], ["FQDN", host.fqdn], ["OS", host.release], ["Architecture", host.architecture],
        ["Last client IP", host.ip_address], ["MAC", (host.mac_addresses || []).join(", ")],
        [isMans ? "Agent ID" : "Client ID", host.client_id], [isMans ? "Agent" : "Velociraptor", host.client_version],
        ["Time zone", host.timezone], ["Logged-on user", host.logged_on_user]])),
      isMans ? h("div", { class: "card" }, h("h3", {}, "HX triage"),
        kv([["Triage ID", src.triage_id], ["Requested by", src.requested_by], ["Requested", src.requested_at], ["Created", src.created],
          ["Triggering alert", src.trigger ? [src.trigger.threat, src.trigger.source, src.trigger.event_at && `event ${src.trigger.event_at}`].filter(Boolean).join(" · ") : null],
          ["Comment", src.comment], ["Package", (i.zip || {}).name], ["SHA-256", h("span", { class: "mono" }, (i.zip || {}).sha256 || "")],
          ["Collection issues", src.issues ? `${fmt(src.issues)} warnings from the agent (HX collection issues)` : null]]),
        h("table", { class: "t", style: "margin-top:8px" },
          h("tr", {}, ["Generator", "Rows", "State", "Finished"].map((x) => h("th", {}, x))),
          (src.audits || []).filter((a) => !/issues/.test(a.type || "")).map((a) => h("tr", {},
            h("td", { class: "mono" }, a.generator), h("td", { class: "num" }, fmt(a.rows)),
            h("td", {}, a.state === "parsed" ? pill("parsed", "ok") : pill(a.state || "?", "bad")),
            h("td", { class: "small muted" }, a.finished || ""))))) :
      isEvtx ? h("div", { class: "card" }, h("h3", {}, "Evidence"),
        kv([["Source", { zip: "ZIP of .evtx files", "7z": ".7z of .evtx files" }[src.container] || "Single .evtx file"],
          ["Upload", (i.zip || {}).name], ["Password protected", src.encrypted ? "yes (password kept with the evidence, not in case data)" : null], ["SHA-256", h("span", { class: "mono" }, (i.zip || {}).sha256 || "")],
          ["Computer names, oldest first", ((i.host || {}).computers || []).join(", ")]]),
        h("table", { class: "t", style: "margin-top:8px" },
          h("tr", {}, ["File", "Records", "Size", "SHA-256"].map((x) => h("th", {}, x))),
          (src.files || []).map((f) => h("tr", {},
            h("td", { class: "mono" }, f.original, f.state !== "complete" ? h("span", { class: "muted" }, ` (skipped: ${f.reason})`) : null),
            h("td", { class: "num" }, fmt(f.records)), h("td", { class: "num" }, bytes(f.size)),
            h("td", { class: "mono small", title: f.sha256 || "" }, (f.sha256 || "").slice(0, 16)))))) :
      h("div", { class: "card" }, h("h3", {}, "Collection"), kv([
        ["Status", collPill(status)], ["Collector", src && src.format === "kape" ? `KAPE (${src.container === "7z" ? ".7z" : "ZIP"}${src.prefix ? `, folder ${src.prefix}` : ""})` : null],
        ["Password protected", src && src.encrypted ? "yes (password kept with the evidence, not in case data)" : null],
        ["Artifacts", (col.artifacts || []).join(", ")], ["Targets", targets.join(", ")],
        ["Created", col.created], ["Duration", col.duration_s != null ? `${col.duration_s} s` : ""],
        ["Files uploaded", fmt(col.uploaded_files)], ["Rows collected", fmt(col.collected_rows)],
        ["Flow", col.flow_id], ["Hunt", (i.hunt || {}).hunt_id], ["ZIP SHA-256", h("span", { class: "mono" }, (i.zip || {}).sha256 || "")]])))));
}
function firstNodeOf(top, group) { const t = top.find((x) => x.group === group); return t && t.id; }
function kpi(v, l, color) { return h("div", { class: "kpi" }, h("div", { class: "v", style: color ? `color:${color}` : null }, v), h("div", { class: "l" }, l)); }
function kv(pairs) { return h("div", { class: "kv" }, pairs.filter(([, v]) => v != null && v !== "").map(([k, v]) => [h("div", { class: "k" }, k), h("div", { class: "v" }, v)])); }

/* ---------------- evidence ---------------- */
let treeData = null;
const openGroups = new Set();

async function evidenceView(cid, node) {
  view = { name: "evidence", cid, ready: false };
  treeData = await api(`/api/cases/${cid}/tree`);
  const search = h("input", { type: "search", placeholder: "Filter artifacts…", oninput: () => renderTree(cid, search.value) });
  const layout = h("div", { class: "evidence" },
    h("div", { class: "tree" }, h("div", { class: "tree-search" }, search), h("div", { class: "tree-body", id: "treeBody" })),
    h("div", { class: "gridpane", id: "gridPane" }));
  main(layout);
  if (!openGroups.size) treeData.groups.forEach((g) => { if (treeData.nodes.some((n) => n.group === g && n.count > 0 && !n.parent)) openGroups.add(g); });
  renderTree(cid, "");
  view.ready = true;
  if (!node) {
    const first = treeData.groups.map((g) => treeData.nodes.find((n) => n.group === g && !n.parent && n.count > 0)).find(Boolean);
    if (first) { history.replaceState(null, "", `#/case/${cid}/evidence/${first.id}`); node = first.id; }
  }
  selectNode(node);
}

function renderTree(cid, filter) {
  const f = filter.trim().toLowerCase();
  const body = $("#treeBody");
  const out = [];
  for (const g of treeData.groups) {
    const nodes = treeData.nodes.filter((n) => n.group === g && !n.parent);
    if (!nodes.length) continue;
    const match = (n) => !f || n.label.toLowerCase().includes(f) || treeData.nodes.some((c) => c.parent === n.id && c.label.toLowerCase().includes(f));
    const shown = nodes.filter(match);
    if (!shown.length) continue;
    const open = f ? true : openGroups.has(g);
    const total = nodes.reduce((a, n) => a + (n.count || 0), 0);
    out.push(h("div", { class: "tg" },
      h("div", { class: "th", onclick: () => { openGroups.has(g) ? openGroups.delete(g) : openGroups.add(g); renderTree(cid, filter); } },
        h("span", { class: "caret" }, open ? "▾" : "▸"), h("span", { style: "flex:1" }, g), h("span", { class: "cnt" }, fmt(total))),
      open ? shown.sort((a, b) => a.label.localeCompare(b.label)).map((n) => {
        const kids = treeData.nodes.filter((c) => c.parent === n.id && (!f || c.label.toLowerCase().includes(f) || n.label.toLowerCase().includes(f)));
        const openKids = f || openGroups.has("node:" + n.id);
        return [treeNode(cid, n, false, kids.length ? h("span", { class: "caret", onclick: (e) => {
            e.stopPropagation(); openGroups.has("node:" + n.id) ? openGroups.delete("node:" + n.id) : openGroups.add("node:" + n.id); renderTree(cid, filter);
          } }, openKids ? "▾" : "▸") : h("span", { class: "caret" })),
          openKids ? kids.map((k) => treeNode(cid, k, true)) : null];
      }) : null));
  }
  body.replaceChildren(...(out.length ? out : [h("div", { class: "empty" }, "No match")]));
  markSelected();
}
function treeNode(cid, n, child, caret) {
  const tag = n.status === "planned" ? h("span", { class: "tag planned", title: n.note }, "planned")
    : n.status === "error" ? h("span", { class: "tag error", title: n.note }, "error") : null;
  return h("div", { class: `tn ${child ? "child" : ""} ${n.count ? "" : "zero"}`, "data-id": n.id, title: n.note || n.label,
    onclick: () => (location.hash = `#/case/${cid}/evidence/${encodeURIComponent(n.id)}`) },
    caret || null, h("span", { class: "lbl" }, n.label), tag, h("span", { class: "cnt" }, n.count ? fmt(n.count) : n.status === "ok" ? "0" : ""));
}
function markSelected() {
  document.querySelectorAll(".tn").forEach((el) => el.classList.toggle("sel", el.dataset.id === view.node));
}

function selectNode(node) {
  view.node = node;
  markSelected();
  const pane = $("#gridPane");
  if (!node) { pane.replaceChildren(h("div", { class: "empty" }, "Select an artifact on the left")); return; }
  const st = gridState[node] || (gridState[node] = { offset: 0, limit: 100, sort: "", dir: "asc", q: "" });
  loadGrid(view.cid, node, st);
}

async function loadGrid(cid, node, st) {
  const pane = $("#gridPane");
  const qs = new URLSearchParams({ offset: st.offset, limit: st.limit, sort: st.sort, dir: st.dir, q: st.q, ioc: st.ioc || "", part: st.part ? 1 : 0 });
  let d;
  try { d = await api(`/api/cases/${cid}/nodes/${encodeURIComponent(node)}/rows?${qs}`); }
  catch (e) { pane.replaceChildren(h("div", { class: "empty" }, e.message)); return; }
  if (view.node !== node) return;
  const filter = h("input", { type: "search", placeholder: "Filter rows (all columns)…", value: st.q });
  let timer;
  filter.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => { st.q = filter.value; st.offset = 0; loadGrid(cid, node, st); }, 350); });
  const head = h("div", { class: "gridbar" },
    h("div", {}, h("div", { class: "path" }, d.group), h("h2", {}, d.label)),
    h("span", { class: "pill muted" }, `${fmt(d.total)} rows`),
    st.ioc ? h("button", { class: "small", title: `Only rows with this ${st.found ? "text" : "IOC"}. Click to show all rows`, style: "max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap", onclick: () => { st.ioc = ""; st.offset = 0; loadGrid(cid, node, st); } }, `${st.found ? "Found" : "IOC"}: ${st.ioc} ✕`) : null,
    h("div", { class: "spacer" }), d.columns.length ? filter : null, d.about ? aboutArtifact(d.about) : null);
  if (!d.columns.length) {
    pane.replaceChildren(head, h("div", { class: "empty" }, d.note || (d.status === "empty" ? "Not collected" : "No data")));
    return;
  }
  const cols = d.columns.map((c, i) => ({ ...c, i })).filter((c) => c.name !== "row_id");
  const ridIdx = d.columns.findIndex((c) => c.name === "row_id");
  const thead = h("tr", {}, cols.map((c) => h("th", { title: `${c.name} (${c.type})`, onclick: () => {
    if (st.sort === c.name) st.dir = st.dir === "asc" ? "desc" : "asc"; else { st.sort = c.name; st.dir = /TIMESTAMP/.test(c.type) ? "desc" : "asc"; }
    st.offset = 0; loadGrid(cid, node, st);
  } }, c.name, st.sort === c.name ? h("span", { class: "arr" }, st.dir === "asc" ? "▲" : "▼") : null)));
  const rows = d.rows.map((r) => {
    const tr = h("tr", { onclick: () => {
      document.querySelectorAll("table.g tr.sel").forEach((x) => x.classList.remove("sel"));
      tr.classList.add("sel"); openRow(cid, node, r[ridIdx], d.label);
    } }, cols.map((c) => cell(r[c.i], c.type)));
    return tr;
  });
  const wrap = h("div", { class: "gridwrap" }, h("table", { class: "g" }, h("thead", {}, thead), h("tbody", {}, rows)));
  const last = Math.min(st.offset + st.limit, d.total);
  const pager = h("div", { class: "pager" },
    h("span", {}, d.total ? `${fmt(st.offset + 1)}–${fmt(last)} of ${fmt(d.total)}` : "No rows match"),
    h("div", { class: "spacer" }),
    h("button", { disabled: st.offset === 0, onclick: () => { st.offset = 0; loadGrid(cid, node, st); } }, "⏮"),
    h("button", { disabled: st.offset === 0, onclick: () => { st.offset = Math.max(0, st.offset - st.limit); loadGrid(cid, node, st); } }, "◀ Prev"),
    h("button", { disabled: last >= d.total, onclick: () => { st.offset += st.limit; loadGrid(cid, node, st); } }, "Next ▶"),
    h("button", { disabled: last >= d.total, onclick: () => { st.offset = Math.max(0, Math.floor((d.total - 1) / st.limit) * st.limit); loadGrid(cid, node, st); } }, "⏭"));
  const keepFocus = document.activeElement && document.activeElement.type === "search" && pane.contains(document.activeElement);
  pane.replaceChildren(head, wrap, pager);
  if (keepFocus) { filter.focus(); filter.setSelectionRange(filter.value.length, filter.value.length); }
}
function cell(v, type) {
  if (v == null || v === "") return h("td", { class: "nil" }, "");
  const s = String(v);
  if (/TIMESTAMP/.test(type)) return h("td", { class: "ts", title: s }, s.slice(0, 23));
  if (type === "BOOLEAN") return h("td", {}, v ? "✓" : "");
  return h("td", { title: s.length > 60 ? s.slice(0, 2000) : null, class: /INT|DOUBLE|DECIMAL|FLOAT/.test(type) ? "num" : "" }, s.length > 300 ? s.slice(0, 300) + "…" : s);
}

let drawerData = null;
/* ---------------- analyst verdicts, notes and tags ---------------- */
const VERDICTS = [["suspicious", "Suspicious"], ["confirmed", "Confirmed"], ["benign", "Benign"]];
const DECISIONS = [["", "Not reviewed"], ["benign", "Benign"], ["suspicious", "Suspicious"], ["confirmed", "Confirmed"]];
const DEFAULT_LEVEL = { suspicious: "medium", confirmed: "high" };
function vbadge(v) { return v ? h("span", { class: `vd vd-${v}` }, v) : null; }
function tagChips(tags, onTag) {
  return (tags || []).map((t) => h("span", { class: "tagc", title: onTag ? `Show rows tagged #${t}` : null,
    onclick: onTag ? (e) => { e.stopPropagation(); onTag(t); } : null }, `#${t}`));
}
function markKey(node, rid) { return `${node}:${rid}`; }
/* One analyst decision per row. Suspicious and Confirmed make it an analyst finding (title + level);
   Benign hides the tool hits on this row; tags and a note go with any of them. */
function markEditor(cid, node, rid, mark) {
  const st = { verdict: (mark && mark.verdict) || "", note: (mark && mark.note) || "", tags: [...((mark && mark.tags) || [])],
    title: (mark && mark.title) || "", level: (mark && mark.level) || "", titleTouched: false, levelTouched: false, noteOpen: !!(mark && mark.note) };
  const when = (m) => `${m.by || ""} · ${new Date(m.at * 1000).toISOString().slice(0, 16).replace("T", " ")} UTC`;
  const status = h("span", { class: "muted small ad-status" }, mark ? when(mark) : "");
  const seg = h("div", { class: "seg-ctl ad-seg" });
  const findingRow = h("div", { class: "ad-finding" });
  const extras = h("div", { class: "ad-extras" });
  const noteBox = h("div");
  let timer = null;
  async function save() {
    try {
      const r = await api(`/api/cases/${cid}/marks`, { method: "PUT", headers: { "content-type": "application/json" },
        body: JSON.stringify({ node, row_id: rid, verdict: st.verdict, note: st.note, tags: st.tags, title: st.title, level: st.level }) });
      const m = r.mark;
      status.textContent = m ? `saved · ${when(m)}` : "cleared";
      st.tags = m ? m.tags : [];
      if (m && m.verdict in DEFAULT_LEVEL) { st.title = m.title; st.level = m.level; }
      drawFinding(); drawExtras();
      window.dispatchEvent(new CustomEvent("sungur:marked", { detail: { cid, key: markKey(node, rid), mark: m } }));
    } catch (e) { status.textContent = `not saved: ${e.message || e}`; }
  }
  function setVerdict(v) {
    if (v === st.verdict) return;
    const wasFinding = st.verdict in DEFAULT_LEVEL, isFinding = v in DEFAULT_LEVEL;
    if (wasFinding && !isFinding && st.titleTouched && !confirm("This removes the analyst finding and its edited title. Continue?")) return;
    if (isFinding && (!st.levelTouched || !wasFinding)) st.level = DEFAULT_LEVEL[v];
    if (!isFinding) { st.title = ""; st.level = ""; st.titleTouched = st.levelTouched = false; }
    st.verdict = v;
    drawSeg(); drawFinding(); save();
  }
  function drawSeg() {
    seg.replaceChildren(...DECISIONS.map(([v, l]) => h("button", { class: `ad-b ad-${v || "none"} ${st.verdict === v ? "on" : ""}`, onclick: () => setVerdict(v) }, l)));
  }
  function drawFinding() {
    if (!(st.verdict in DEFAULT_LEVEL)) {
      findingRow.replaceChildren(st.verdict === "benign" ? h("span", { class: "muted small" }, "Tool findings on this row are hidden as false positives (other rows keep them).") : "");
      return;
    }
    const title = h("input", { type: "text", class: "ad-title", value: st.title, placeholder: "Finding title",
      oninput: (e) => { st.title = e.target.value; st.titleTouched = true; clearTimeout(timer); timer = setTimeout(save, 700); } });
    const level = h("select", { class: "ad-level", onchange: (e) => { st.level = e.target.value; st.levelTouched = true; save(); } },
      LEVELS.slice(0, 4).map((l) => h("option", { value: l, selected: l === st.level }, l)));
    if (document.activeElement && document.activeElement.classList.contains("ad-title") && findingRow.contains(document.activeElement)) return;
    findingRow.replaceChildren(h("span", { class: "muted small" }, "Finding"), title, level);
  }
  const tagIn = h("input", { type: "text", placeholder: "+ tag", class: "taginput",
    onkeydown: (e) => {
      if ((e.key === "Enter" || e.key === ",") && tagIn.value.trim()) { e.preventDefault(); st.tags.push(tagIn.value.trim()); tagIn.value = ""; drawExtras(); save(); }
      else if (e.key === "Backspace" && !tagIn.value && st.tags.length) { st.tags.pop(); drawExtras(); save(); }
    } });
  const note = h("textarea", { class: "vnote", rows: 3, placeholder: "Why, and what to check next",
    oninput: (e) => { st.note = e.target.value; clearTimeout(timer); status.textContent = "typing…"; timer = setTimeout(save, 700); } });
  note.value = st.note;
  function drawExtras() {
    const focused = document.activeElement === tagIn;
    extras.replaceChildren(...st.tags.map((t, i) => h("span", { class: "tagc" }, `#${t}`,
      h("button", { class: "tagx", title: "Remove tag", onclick: () => { st.tags.splice(i, 1); drawExtras(); save(); } }, "×"))), tagIn,
      h("span", { class: "spacer" }),
      h("button", { class: "ghost small", onclick: () => { st.noteOpen = !st.noteOpen; drawExtras(); if (st.noteOpen) note.focus(); } },
        st.note ? "✎ note (1)" : "✎ note"));
    noteBox.replaceChildren(st.noteOpen ? note : "");
    if (focused) tagIn.focus();
  }
  drawSeg(); drawFinding(); drawExtras();
  return h("div", { class: "field adec" }, h("div", { class: "ad-head" }, h("span", { class: "ad-label" }, "Analyst"), seg), findingRow, extras, noteBox,
    h("div", { class: "ad-foot" }, status),
    mark && mark.lost ? h("div", { class: "banner warn small" }, "This row was not found again after the case was re-parsed.") : null);
}

let drawerRow = null;  // where the open row panel comes from: the source of an IOC added from it
async function openRow(cid, node, rid, label, extra, opts) {
  const onFilter = opts && opts.onFilter;
  const fx = (flt) => onFilter ? fxButtons((x) => { onFilter(x); }, { f: "field", node, ...flt }) : null;
  const d = await api(`/api/cases/${cid}/nodes/${encodeURIComponent(node)}/rows/${rid}`);
  drawerData = Object.fromEntries(d.fields);
  $("#drawerTitle").textContent = `${label || d.label || node} · row ${rid}`;
  const head = [markEditor(cid, node, rid, d.mark)];
  if ((d.findings || []).length) {
    head.push(h("div", { class: "field" }, h("div", { class: "k" }, `Findings on this row (${d.findings.length})`),
      h("div", { class: "flist" }, d.findings.map((f) => h("div", {}, lvl(f.level), " ", h("span", { class: f.suppressed ? "muted" : "" }, f.title),
        h("span", { class: "muted" }, ` · ${f.source}`))))));
  }
  const tiSec = tiDrawerSection(cid, d.fields);
  if (tiSec) head.push(tiSec);
  head.push(iocRowSection(cid, node, rid), conclusionRowSection(cid, node, Number(rid)));
  if (d.about) head.push(h("div", { class: "field" }, aboutArtifact(d.about)));
  drawerRow = { case: cid, node, row: Number(rid) };
  head.push(h("div", { class: "drawer-actions" },
    node !== view.evNode ? h("button", { onclick: () => { location.hash = `#/case/${cid}/evidence/${node}`; } }, "Open artifact") : null,
    extra || null));
  $("#drawerBody").replaceChildren(...head, ...d.fields.filter(([k, v]) => k !== "row_id" && v != null && v !== "").map(([k, v]) => {
    let s = String(v), obj = null;
    if (/^[[{]/.test(s)) { try { obj = JSON.parse(s); s = JSON.stringify(obj, null, 2); } catch (e) { /* keep raw */ } }
    if (onFilter && obj && !Array.isArray(obj) && typeof obj === "object") {  // one row per key, each filterable
      return h("div", { class: "field" }, h("div", { class: "k" }, k),
        h("div", { class: "ekv" }, Object.entries(obj).filter(([, x]) => x != null && x !== "").map(([kk, x]) => {
          const xs = typeof x === "object" ? JSON.stringify(x) : String(x);
          return h("div", { class: "ekr" }, h("span", { class: "ekk" }, kk), h("span", { class: "evv" }, xs),
            typeof x === "object" ? null : fx({ col: k, key: kk, v: xs }), tbx(xs));
        })));
    }
    return h("div", { class: "field" }, h("div", { class: "k" }, k, s.length <= 500 ? fx({ col: k, v: s }) : null, tbx(s)), h("div", { class: "v" }, s));
  }));
  $("#drawer").hidden = false;
}
$("#drawerClose").onclick = closeDrawer;
window.addEventListener("sungur:marked", (e) => {  // hit tables outside the timeline: refresh the verdict cell in place
  document.querySelectorAll(`table.g td.vcell[data-k="${CSS.escape(e.detail.key)}"]`).forEach((td) => {
    if (td.closest("table.tl")) return;
    const m = e.detail.mark || {};
    td.replaceChildren(...[vbadge(m.verdict), ...tagChips(m.tags)].filter(Boolean));
  });
});
$("#drawerCopy").onclick = () => navigator.clipboard && navigator.clipboard.writeText(JSON.stringify(drawerData, null, 2));
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });

/* ---------------- health ---------------- */
const STATE_INFO = {
  not_uploaded: ["Matched, not uploaded", "bad", "The target glob matched the file but it never reached the server (cancelled collection, size limit)."],
  missing_in_zip: ["Missing in archive", "bad", "The collector recorded the file (Velociraptor upload list or KAPE CopyLog) but it is not in the archive."],
  partial: ["Partial", "warn", "Fewer bytes uploaded than the file size."],
  sparse: ["Sparse", "info", "Sparse file: only allocated ranges uploaded (normal for $J)."],
  empty: ["Empty (0 bytes)", "muted", "Matched but empty; Velociraptor does not upload 0-byte files."],
  complete: ["Complete", "ok", "Uploaded in full."],
};
async function healthView(cid) {
  const d = await api(`/api/cases/${cid}/health`);
  const col = d.collection || {}, states = (d.health || {}).states || {};
  const active = new Set(Object.keys(STATE_INFO).filter((s) => !["complete", "empty", "sparse"].includes(s) && states[s]));
  if (!active.size) Object.keys(STATE_INFO).forEach((s) => active.add(s));
  const search = h("input", { type: "search", placeholder: "Filter paths…", style: "width:320px" });
  const tableBox = h("div");
  const chips = h("div", { class: "chips" });
  function renderTable() {
    const q = search.value.toLowerCase();
    const rows = d.files.filter((f) => active.has(f.state) && (!q || f.path.toLowerCase().includes(q)));
    chips.replaceChildren(...Object.entries(STATE_INFO).map(([s, [l]]) => h("span", { class: `chip ${active.has(s) ? "on" : ""}`, title: STATE_INFO[s][2],
      onclick: () => { active.has(s) ? active.delete(s) : active.add(s); renderTable(); } }, `${l} · ${fmt((states[s] || {}).files || 0)}`)));
    tableBox.replaceChildren(h("table", { class: "t" },
      h("tr", {}, ["State", "Path", "Accessor", "Size", "Uploaded"].map((x) => h("th", {}, x))),
      rows.slice(0, 1500).map((f) => h("tr", {},
        h("td", {}, pill(STATE_INFO[f.state] ? STATE_INFO[f.state][0] : f.state, STATE_INFO[f.state] ? STATE_INFO[f.state][1] : "muted")),
        h("td", { class: "mono" }, f.path), h("td", { class: "muted" }, f.accessor),
        h("td", { class: "num" }, bytes(f.file_size)), h("td", { class: "num" }, bytes(f.uploaded_size))))),
      rows.length > 1500 ? h("div", { class: "muted", style: "padding:8px" }, `Showing 1,500 of ${fmt(rows.length)}; filter to narrow down.`) : "");
  }
  search.addEventListener("input", renderTable);
  const st = col.status || "";
  const bad = /cancel|error|fail/i.test(st);
  if (d.source && d.source.format === "mans") {
    const a = d.source.audits || [];
    main(h("div", { class: "page" },
      h("div", { class: `banner ${a.every((x) => x.state === "parsed") ? "ok" : "warn"}` }, h("div", {}, h("div", { style: "font-weight:650;font-size:15px" }, "Trellix HX triage ", collPill(st)),
        h("div", { class: "muted" }, d.source.note || ""))),
      d.warnings.length ? h("div", { class: "card", style: "margin-bottom:14px" }, h("h3", {}, "Pipeline warnings"), d.warnings.map((w) => h("div", {}, w))) : null,
      h("div", { class: "card" }, h("h3", {}, "Payloads in the package"), h("table", { class: "t" },
        h("tr", {}, ["Generator", "Type", "Payload", "Rows", "State", "Started", "Finished", "Clock skew"].map((x) => h("th", {}, x))),
        a.map((x) => h("tr", {},
          h("td", { class: "mono" }, x.generator), h("td", { class: "muted small" }, /issues/.test(x.type || "") ? "issues" : "items"),
          h("td", { class: "mono small" }, x.payload), h("td", { class: "num" }, fmt(x.rows)),
          h("td", {}, x.state === "parsed" ? pill("parsed", "ok") : pill(x.state || "?", "bad")),
          h("td", { class: "small muted" }, x.started || ""), h("td", { class: "small muted" }, x.finished || ""),
          h("td", { class: "small muted" }, x.skew || "")))))));
    return;
  }
  if (d.source && d.source.format === "evtx") {
    main(h("div", { class: "page" },
      h("div", { class: "banner ok" }, h("div", {}, h("div", { style: "font-weight:650;font-size:15px" }, "EVTX upload ", collPill(st)),
        h("div", { class: "muted" }, d.source.note || "Loose event logs: there is no collection to check."))),
      d.warnings.length ? h("div", { class: "card", style: "margin-bottom:14px" }, h("h3", {}, "Pipeline warnings"), d.warnings.map((w) => h("div", {}, w))) : null,
      h("div", { class: "card" }, h("h3", {}, "Files"), h("table", { class: "t" },
        h("tr", {}, ["File", "Placed as", "Records", "Size", "Computers", "SHA-256"].map((x) => h("th", {}, x))),
        (d.source.files || []).map((f) => h("tr", {},
          h("td", { class: "mono" }, f.original), h("td", { class: "mono" }, f.placed_as || h("span", { class: "muted" }, `skipped: ${f.reason}`)),
          h("td", { class: "num" }, fmt(f.records)), h("td", { class: "num" }, bytes(f.size)),
          h("td", {}, (f.computers || []).join(", ")), h("td", { class: "mono small" }, f.sha256 || "")))))));
    return;
  }
  main(h("div", { class: "page" },
    h("div", { class: `banner ${bad ? "bad" : /finished|complete/i.test(st) ? "ok" : "warn"}` },
      h("div", {}, h("div", { style: "font-weight:650;font-size:15px" }, "Collection ", collPill(st)),
        bad ? h("div", { class: "muted" }, "The collection did not finish: files matched by the targets are missing below. Re-collect with a higher upload limit or narrower targets.") :
          h("div", { class: "muted" }, "All matched files were uploaded unless listed below."))),
    h("div", { class: "kpis" },
      kpi(`${bytes(col.uploaded_bytes)}`, "Uploaded bytes"), kpi(`${bytes(col.expected_bytes)}`, "Expected bytes"),
      kpi(fmt(col.uploaded_files), "Files uploaded"), kpi(fmt((d.health || {}).matched_files), "Files matched by targets"),
      kpi(fmt((states.not_uploaded || {}).files || 0), "Not uploaded", (states.not_uploaded || {}).files ? "var(--bad)" : null),
      kpi(col.outstanding_transactions != null ? fmt(col.outstanding_transactions) : "", "Outstanding uploads")),
    coverageCard(cid),
    d.issues.length ? h("div", { class: "card", style: "margin-bottom:14px" }, h("h3", {}, "Collection log errors"),
      d.issues.map((m) => h("div", { class: "mono", style: "padding:3px 0;color:var(--bad)" }, m))) : null,
    d.warnings.length ? h("div", { class: "card", style: "margin-bottom:14px" }, h("h3", {}, "Pipeline warnings"), d.warnings.map((w) => h("div", {}, w))) : null,
    h("div", { class: "card" }, h("h3", {}, "Files"),
      h("div", { style: "display:flex;gap:10px;align-items:center;flex-wrap:wrap" }, chips, h("div", { class: "spacer" }), search),
      tableBox)));
  renderTable();
}

/* ---------------- parser log ---------------- */
async function logView(cid) {
  const d = await api(`/api/cases/${cid}/runs`);
  main(h("div", { class: "page" },
    h("div", { class: "grid2", style: "margin-bottom:14px" },
      h("div", { class: "card" }, h("div", { style: "display:flex;align-items:center" }, h("h3", { style: "margin:0" }, "Pipeline stages"), h("div", { class: "spacer" }),
        h("button", { disabled: ["queued", "running"].includes(d.case.status), onclick: async () => {
          if (!confirm("Re-run the whole pipeline for this case? Current results stay visible until it finishes.")) return;
          await api(`/api/cases/${cid}/rerun`, { method: "POST" }); route();
        } }, "Re-run pipeline"),
        h("button", { style: "margin-left:8px", disabled: ["queued", "running"].includes(d.case.status), onclick: async () => {
          await api(`/api/cases/${cid}/rerun?scope=detect`, { method: "POST" }); route();
        } }, "Re-run connections + detections")), stageList(d.case))),
    h("div", { class: "card", style: "margin-bottom:14px" }, h("h3", {}, "Parser runs"),
      h("table", { class: "t" }, h("tr", {}, ["Stage", "Tool", "Version", "Status", "Rows", "Warnings", "Time", "Notes"].map((x) => h("th", {}, x))),
        d.runs.map((r) => h("tr", {}, h("td", {}, r.stage), h("td", {}, h("div", {}, r.tool), h("div", { class: "mono muted", style: "font-size:11px" }, r.command)),
          h("td", { class: "muted" }, r.version), h("td", {}, pill(r.status, r.status === "ok" ? "ok" : "bad")),
          h("td", { class: "num" }, fmt(r.rows)), h("td", { class: "num" }, fmt(r.warnings)), h("td", { class: "num" }, `${r.seconds} s`),
          h("td", { class: "muted" }, r.message))))),
    h("div", { class: "card", style: "margin-bottom:14px" }, h("h3", {}, "Pipeline log"), h("pre", { class: "log" }, d.pipeline_log)),
    h("div", { class: "card" }, h("h3", {}, "Plaso output (tail)"), h("pre", { class: "log" }, d.plaso_log || "(empty)"))));
}


/* ---------------- findings ---------------- */
const LEVELS = ["critical", "high", "medium", "low", "info"];
const lvl = (l) => h("span", { class: `lv lv-${l}` }, l === "medium" ? "med" : l === "critical" ? "crit" : l);
const SRC_LABEL = { hayabusa: "Hayabusa", "velociraptor": "Velociraptor (live results)",
  "velociraptor:hayabusa": "Velociraptor (live Hayabusa)", "velociraptor:sigma": "Velociraptor (live Sigma)", chainsaw: "Chainsaw", "tv-rule": "Sungur rules",
  "list:lolrmm": "LOLRMM", "list:loldrivers": "LOLDrivers", "list:signature-base": "signature-base IOCs", "list:keywords": "ThreatHunting-Keywords", hx: "Trellix HX alerts", threatintel: "Threat intel (VirusTotal)" };
const fState = {};

async function findingsView(cid) {
  view = { name: "findings", cid };
  const st = fState[cid] || (fState[cid] = { levels: new Set(["critical", "high", "medium", "low"]), sources: new Set(), q: "", sup: false, open: null });
  const bar = h("div", { class: "fbar" });
  const marksBox = h("div");
  const list = h("div", { class: "card", style: "padding:0" });
  const tiBox = tiHashBar(cid, () => load());
  main(h("div", { class: "page wide" }, bar, tiBox, marksBox, list));
  st.mv = st.mv || ""; st.mt = st.mt || "";
  async function loadMarks() {
    const m = await api(`/api/cases/${cid}/marks`);
    benignKeys.clear();
    m.marks.forEach((x) => { if (x.verdict === "benign") benignKeys.add(markKey(x.node, x.row_id)); });
    if (!m.total) { marksBox.replaceChildren(); return; }
    const order = { confirmed: 0, suspicious: 1, benign: 3, "": 4 };
    const shown = m.marks.filter((x) => (!st.mv || (st.mv === "note" ? !x.verdict : x.verdict === st.mv)) && (!st.mt || (x.tags || []).includes(st.mt)))
      .sort((a, b) => (order[a.verdict || ""] - order[b.verdict || ""]) || (LEVELS.indexOf(a.level) - LEVELS.indexOf(b.level)) || String(a.ts || "").localeCompare(String(b.ts || "")));
    const chip = (key, label, n, on, set) => h("span", { class: `chip ${on ? "on" : ""}`, onclick: set }, label, h("span", { class: "muted" }, ` ${fmt(n)}`));
    marksBox.replaceChildren(h("div", { class: "card", style: "margin-bottom:12px" },
      h("div", { class: "frow" }, h("h3", { style: "margin:0" }, `Analyst findings (${(m.counts.confirmed || 0) + (m.counts.suspicious || 0)})`),
        h("span", { class: "muted small" }, `${fmt(m.total)} rows reviewed`), h("div", { class: "spacer" }),
        h("a", { class: "btn ghost", href: `#/case/${cid}/timeline`, onclick: () => { const t = tState[cid]; if (t) { t.filters = [{ f: "verdict", v: "*", neg: false }]; } } }, "Open in timeline")),
      h("div", { class: "chips" },
        [["confirmed"], ["suspicious"], ["benign"]].map(([v]) => chip(v, vbadge(v), m.counts[v] || 0, st.mv === v, () => { st.mv = st.mv === v ? "" : v; loadMarks(); })),
        m.counts.note_only ? chip("note", "note or tags only", m.counts.note_only, st.mv === "note", () => { st.mv = st.mv === "note" ? "" : "note"; loadMarks(); }) : null,
        m.tags.map(([t, n]) => chip(t, `#${t}`, n, st.mt === t, () => { st.mt = st.mt === t ? "" : t; loadMarks(); }))),
      h("table", { class: "t" }, shown.slice(0, 200).map((x) => h("tr", { class: `click ${x.lost ? "muted" : ""} ${x.verdict === "benign" ? "dim" : ""}`, onclick: () => openRow(cid, x.node, x.row_id, x.label) },
        h("td", {}, vbadge(x.verdict)), h("td", {}, x.level ? lvl(x.level) : ""),
        h("td", { class: "wrap" }, x.title ? h("b", {}, x.title) : null, h("div", { class: "muted small ellip" }, x.summary), x.note ? h("div", { class: "vnote-ro" }, x.note) : null),
        h("td", { class: "muted" }, x.label), h("td", { class: "mono small" }, (x.ts || "").slice(0, 19)),
        h("td", {}, tagChips(x.tags, (t) => { st.mt = t; loadMarks(); })), h("td", { class: "muted small" }, x.by || ""))))));
  }
  const benignKeys = new Set();
  const onMarked = (e) => {
    if (e.detail.cid === cid && document.body.contains(marksBox)) {
      // a row cleared as benign (or no longer benign) changes which tool hits are hidden
      const nowBenign = e.detail.mark && e.detail.mark.verdict === "benign";
      if (nowBenign !== benignKeys.has(e.detail.key)) { nowBenign ? benignKeys.add(e.detail.key) : benignKeys.delete(e.detail.key); load(); }
      loadMarks();
    } else if (!document.body.contains(marksBox)) window.removeEventListener("sungur:marked", onMarked); };
  window.addEventListener("sungur:marked", onMarked);
  loadMarks();
  let timer = null;
  async function load() {
    const qs = new URLSearchParams({ levels: [...st.levels].join(","), sources: [...st.sources].join(","), q: st.q, suppressed: st.sup ? 1 : 0 });
    const d = await api(`/api/cases/${cid}/findings?${qs}`);
    if (!d.available) { list.replaceChildren(h("div", { class: "banner warn" }, "No findings yet: re-run detections from the Parser log tab.")); return; }
    const search = h("input", { type: "search", placeholder: "Filter title, summary, MITRE…", value: st.q, oninput: (e) => { st.q = e.target.value; clearTimeout(timer); timer = setTimeout(load, 300); } });
    bar.replaceChildren(
      h("div", { class: "chips" }, LEVELS.map((l) => h("span", { class: `chip ${st.levels.has(l) ? "on" : ""}`, onclick: () => { st.levels.has(l) ? st.levels.delete(l) : st.levels.add(l); load(); } },
        lvl(l), " ", fmt(d.by_level[l] || 0)))),
      h("div", { class: "chips" }, Object.entries(d.by_source).sort((a, b) => b[1] - a[1]).map(([s, n]) => h("span", { class: `chip ${st.sources.has(s) ? "on" : ""}`,
        onclick: () => { st.sources.has(s) ? st.sources.delete(s) : st.sources.add(s); load(); } }, SRC_LABEL[s] || s, h("span", { class: "muted" }, ` ${fmt(n)}`)))),
      h("div", { class: "frow" }, search,
        h("label", { class: "muted" }, h("input", { type: "checkbox", checked: st.sup, onchange: (e) => { st.sup = e.target.checked; load(); } }), " show suppressed"),
        !st.sup && d.suppressed_hidden ? h("span", { class: "muted" }, `${fmt(d.suppressed_hidden)} suppressed hits hidden`) : null,
        h("div", { class: "spacer" }),
        ["csv", "json"].map((f) => h("a", { class: "btn ghost", title: "Export the hits of the selected levels",
          href: `/api/cases/${cid}/export/findings?${new URLSearchParams({ format: f, levels: [...st.levels].join(","), suppressed: st.sup ? 1 : 0 })}` }, `Export ${f.toUpperCase()}`))));
    if (document.activeElement && document.activeElement.type === "search") { /* keep typing focus */ }
    const total = d.groups.reduce((a, g) => a + g.count, 0);
    list.replaceChildren(
      h("div", { class: "lhead" }, h("b", {}, `${fmt(d.groups.length)} rules`), h("span", { class: "muted" }, ` · ${fmt(total)} hits`)),
      d.groups.length ? h("table", { class: "g fg" },
        h("tr", {}, ["Level", "Rule", "Source", "Hits", "Rows", "First", "Last", ""].map((x) => h("th", {}, x))),
        d.groups.map((g) => {
          const key = `${g.source}||${g.title}||${g.level}`;
          const tr = h("tr", { class: `${g.suppressed ? "supp" : ""} ${st.open === key ? "sel" : ""}`, onclick: () => { st.open = st.open === key ? null : key; load(); } },
            h("td", {}, lvl(g.level)),
            h("td", { class: "wrap" }, h("div", {}, g.title, " ", Object.entries(g.verdicts || {}).map(([v, n]) => h("span", { class: `vd vd-${v}`, title: `${n} row(s) marked ${v}` }, `${n} ${v}`))),
              h("div", { class: "muted small" }, [g.mitre, g.author && `by ${g.author}`].filter(Boolean).join(" · "))),
            h("td", { class: "muted" }, SRC_LABEL[g.source] || SRC_LABEL[g.source.split(":")[0]] || g.source),
            h("td", { class: "num" }, fmt(g.count)), h("td", { class: "num muted" }, fmt(g.rows)),
            h("td", { class: "ts" }, (g.first || "").slice(0, 19)), h("td", { class: "ts" }, (g.last || "").slice(0, 19)),
            h("td", {}, h("button", { class: "ghost small", title: g.suppressed ? "Show again" : "Hide this rule for this case",
              onclick: async (e) => { e.stopPropagation(); await api(`/api/cases/${cid}/findings/suppress`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ source: g.source, title: g.title, suppressed: !g.suppressed }) }); load(); } },
              g.suppressed ? "Unsuppress" : "Suppress")));
          if (st.open !== key) return tr;
          const box = h("td", { colspan: 8, class: "hits" });
          hitsTable(cid, g, box);
          return [tr, h("tr", { class: "hitsrow" }, box)];
        })) : h("div", { class: "muted", style: "padding:14px" }, "No findings match the filters."));
  }
  await load();
}

async function hitsTable(cid, g, box, offset = 0) {
  const d = await api(`/api/cases/${cid}/findings/hits?${new URLSearchParams({ source: g.source, title: g.title, level: g.level, offset, limit: 50 })}`);
  box.replaceChildren(...[
    h("table", { class: "g" }, h("tr", {}, ["Time (UTC)", "Verdict", "Summary", "Evidence", ""].map((x) => h("th", {}, x))),
      d.rows.map((r) => h("tr", { onclick: (e) => { e.stopPropagation(); hitDrawer(cid, g, r); } },
        h("td", { class: "ts" }, (r.ts || "").slice(0, 23)),
        h("td", { class: "vcell", "data-k": r.node ? markKey(r.node, r.row_id) : "" }, vbadge(r.verdict), ...tagChips(r.tags)),
        h("td", { class: "wrap" }, r.summary),
        h("td", { class: "muted" }, r.node ? `${r.node} #${r.row_id}` : "not linked"),
        h("td", {}, r.ts ? h("a", { href: `#/case/${cid}/timeline/${encodeURIComponent(r.ts)}`, onclick: (e) => e.stopPropagation() }, "timeline") : null)))),
    d.total > 50 ? h("div", { class: "pager" }, h("span", { class: "muted" }, `${fmt(offset + 1)}–${fmt(Math.min(offset + 50, d.total))} of ${fmt(d.total)}`),
      h("button", { disabled: offset === 0, onclick: (e) => { e.stopPropagation(); hitsTable(cid, g, box, offset - 50); } }, "‹ Prev"),
      h("button", { disabled: offset + 50 >= d.total, onclick: (e) => { e.stopPropagation(); hitsTable(cid, g, box, offset + 50); } }, "Next ›")) : null].filter(Boolean));
}

function hitDrawer(cid, g, r) {
  const ruleBox = h("div", { class: "field" }, h("div", { class: "k" }, "Detection"),
    h("div", { class: "v" }, `${g.title}\n${SRC_LABEL[g.source] || g.source} · ${r.level}${r.rule_id ? " · " + r.rule_id : ""}${r.author ? "\nAuthor: " + r.author : ""}${r.mitre ? "\nMITRE: " + r.mitre : ""}`));
  let det = r.details || "";
  try { det = JSON.stringify(JSON.parse(det), null, 2); } catch (e) { /* raw */ }
  const detBox = det ? h("div", { class: "field" }, h("div", { class: "k" }, "Tool output"), h("div", { class: "v" }, det)) : null;
  if (r.node) {
    openRow(cid, r.node, r.row_id, null).then(() => {
      const b = $("#drawerBody"), vf = b.querySelector(".adec");
      b.prepend(...[vf, ruleBox, detBox].filter(Boolean));
    });
  } else {
    drawerData = r;
    $("#drawerTitle").textContent = g.title;
    $("#drawerBody").replaceChildren(ruleBox, h("div", { class: "field" }, h("div", { class: "k" }, "Summary"), h("div", { class: "v" }, r.summary)), detBox || "");
    $("#drawer").hidden = false;
  }
}

/* ---------------- drop-down lists with tick boxes (details.subs) ---------------- */
/** Opens to the right; moved left as far as needed when it would leave the page. */
function placeMenu(d) {
  const list = d.querySelector(".subslist");
  if (!d.open || !list) return;
  list.style.left = "0";
  list.style.maxWidth = `${$("#main").clientWidth - 20}px`;
  const r = list.getBoundingClientRect(), m = $("#main").getBoundingClientRect();
  const over = Math.min(r.right - (m.left + $("#main").clientWidth - 12), r.left - m.left - 8);
  if (over > 0) list.style.left = `${-over}px`;
}
document.addEventListener("toggle", (e) => { if (e.target.matches && e.target.matches("details.subs")) placeMenu(e.target); }, true);
document.addEventListener("mousedown", (e) => document.querySelectorAll("details.subs[open]").forEach((d) => { if (!d.contains(e.target)) d.open = false; }), true);
/** Draw a filter bar again without closing the list the analyst is ticking in. */
function keepMenu(bar, draw) {
  const old = bar.querySelector("details.subs[open]"), at = old && [old.dataset.menu, old.querySelector(".subslist").scrollTop, (old.querySelector("input[type=search]") || {}).value];
  draw();
  const d = at && bar.querySelector(`details.subs[data-menu="${at[0]}"]`);
  if (!d) return;
  d.open = true;
  const search = d.querySelector("input[type=search]");
  if (search && at[2]) { search.value = at[2]; search.dispatchEvent(new Event("input")); }
  placeMenu(d);
  d.querySelector(".subslist").scrollTop = at[1];
}

/* ---------------- timeline ---------------- */
const tState = {};
function fmtTs(sec) { return new Date(sec * 1000).toISOString().slice(0, 19).replace("T", " "); }

/* Field filters, Kibana style: pills that include (+) or exclude (-) a value, plus a query bar that
   understands  word  "a phrase"  -word  field:value  -field:value  field:wild*card  */
const TL_BUILTIN = ["artifact", "channel", "type", "group", "level", "summary", "verdict", "tag"];
function parseTlQuery(text) {
  const out = [];
  const re = /(-)?(?:([A-Za-z_][\w.]+):(?![\\/]))?(?:"([^"]*)"|(\S+))/g;
  let m;
  while ((m = re.exec(text || ""))) {
    const neg = !!m[1], field = m[2], v = m[3] != null ? m[3] : m[4];
    if (!v) continue;
    if (!field) out.push({ f: "text", v, neg });
    else if (TL_BUILTIN.includes(field.toLowerCase())) out.push({ f: field.toLowerCase(), v, neg });
    else {
      const [col, ...key] = field.split(".");
      out.push(key.length ? { f: "field", col, key: key.join("."), v, neg } : { f: "field", col, v, neg });
    }
  }
  return out;
}
function filterLabel(x) {
  if (x.f === "text") return ["text", x.v];
  if (x.f === "verdict" && x.v === "*") return ["verdict", "any"];
  if (x.f === "field") return [x.key ? `${x.col}.${x.key}` : x.col, x.v];
  return [x.f, x.label || x.v];
}
const sameFilter = (a, b) => a.f === b.f && a.v === b.v && (a.col || "") === (b.col || "") && (a.key || "") === (b.key || "") && (a.node || "") === (b.node || "");
// drawer field -> Investigator Toolbox (toolbox.js); shown on hover like the filter buttons
function tbx(v) {
  if (!window.Toolbox || String(v).length < 6) return null;
  return h("span", { class: "fx" }, h("button", { class: "fxb", title: "Decode this value in the Toolbox (Base64, PowerShell, timestamps…)",
    onmousedown: (e) => e.stopPropagation(), onclick: (e) => { e.stopPropagation(); window.Toolbox.open(String(v)); } }, "⚒"));
}
function fxButtons(add, flt) {
  const b = (neg, sym, tip) => h("button", { class: "fxb", title: tip, onmousedown: (e) => e.stopPropagation(),
    onclick: (e) => { e.stopPropagation(); add({ ...flt, neg }); } }, sym);
  return h("span", { class: "fx" }, b(false, "+", "Filter for this value"), b(true, "−", "Filter out this value"));
}

/** The timeline of one collection, or with inv (see investigation.js) of all hosts of an investigation. */
async function timelineView(cid, around, inv) {
  if (!inv) view = { name: "timeline", cid };
  const url = inv ? `/api/investigations/${inv.id}/timeline` : `/api/cases/${cid}/timeline`, key = inv ? `inv ${inv.id}` : cid;
  const off = () => (inv ? [...st.off].join(",") : "");
  let f = await api(`${url}/facets?${new URLSearchParams({ off: inv && tState[key] ? [...tState[key].off].join(",") : "" })}`);
  if (!f.available) { main(h("div", { class: "page" }, h("div", { class: "banner warn" }, "No timeline yet: re-run detections from the Parser log tab."))); return; }
  const st = tState[key] || (tState[key] = { start: "", end: "", q: "", groups: new Set(), subsOff: new Set(f.hide_subs), mft: false, onlyF: !!inv, minLevel: "medium", offset: 0, order: "asc", focus: null, filters: [], zoom: [], off: new Set(), onlyNew: false });
  st.filters = st.filters || []; st.zoom = st.zoom || [];
  if (around) {
    const t = Date.parse(around.replace(" ", "T") + "Z") / 1000;
    if (!isNaN(t)) { st.start = fmtTs(t - 1800); st.end = fmtTs(t + 1800); st.offset = 0; st.focus = around.slice(0, 19); st.q = ""; st.onlyF = false; }
  }
  const ctl = h("div", { class: "fbar" });
  const pills = h("div", { class: "pills" });
  const hist = h("div", { class: "hist" });
  const histInfo = h("div", { class: "hinfo muted small" });
  const tableBox = h("div", { class: "card", style: "padding:0" });
  main(h("div", { class: "page wide" }, ctl, pills, h("div", { class: "card", style: "margin-bottom:12px" }, hist, histInfo), tableBox));
  let timer = null;
  const allFilters = () => [...st.filters.filter((x) => !x.off), ...parseTlQuery(st.q)].map(({ label, off, ...x }) => x);
  const hostAt = new Map(inv ? inv.hosts.flatMap((x, i) => x.cases.map((c) => [c.id, i])) : []), rowKey = (c, node, rid) => (inv ? `${c} ` : "") + markKey(node, rid);
  const params = () => new URLSearchParams({ off: off(), new: st.onlyNew ? 1 : 0, start: st.start, end: st.end, groups: [...st.groups].join(","), subs_off: [...st.subsOff].join(",") || "none",
    mft: st.mft ? 1 : 0, only_findings: st.onlyF ? 1 : 0, min_level: st.minLevel, filters: JSON.stringify(allFilters()) });
  const refresh = () => { st.offset = 0; drawPills(); Promise.all([loadHist(), loadRows()]).catch((e) => { if (inv) err(histInfo, e); else throw e; }); };
  const reload = () => { drawCtl(); refresh(); };
  const loadFacets = async () => { f = await api(`${url}/facets?${new URLSearchParams({ off: off() })}`); if (document.body.contains(tableBox)) reload(); };
  let rowMarkCell = null;
  const onMarked = (e) => {
    if ((!inv && e.detail.cid !== cid) || !document.body.contains(tableBox)) { window.removeEventListener("sungur:marked", onMarked); return; }
    const td = tableBox.querySelector(`td.vcell[data-k="${CSS.escape((inv ? `${e.detail.cid} ` : "") + e.detail.key)}"]`);
    if (!td || !rowMarkCell) return;
    const m = e.detail.mark || {};
    const [node, rid] = [e.detail.key.slice(0, e.detail.key.lastIndexOf(":")), e.detail.key.slice(e.detail.key.lastIndexOf(":") + 1)];
    const lv = td.querySelector(".lv");
    const flevel = lv ? ([...lv.classList].find((c) => c.startsWith("lv-")) || "").slice(3) : "";
    td.replaceChildren(...rowMarkCell({ node, row_id: rid, flevel, verdict: m.verdict || "", tags: m.tags || [], note: !!m.note }).filter(Boolean));
  };
  window.addEventListener("sungur:marked", onMarked);
  const addFilter = (flt) => {
    const i = st.filters.findIndex((x) => sameFilter(x, flt));
    if (i >= 0) st.filters[i] = { ...st.filters[i], neg: flt.neg, off: false };
    else st.filters.push(flt);
    refresh();
  };
  const setRange = (a, b, push = true) => {
    if (push) st.zoom.push([st.start, st.end]);
    st.start = a; st.end = b; st.focus = null; reload();
  };
  function drawPills() {
    const typed = parseTlQuery(st.q);
    if (!st.filters.length && !typed.length) { pills.replaceChildren(); return; }
    pills.replaceChildren(...[
      ...st.filters.map((x, i) => {
        const [k, v] = filterLabel(x);
        return h("span", { class: `pill ${x.neg ? "neg" : ""} ${x.off ? "off" : ""}`, title: "Click: include/exclude · double-click: enable/disable" },
          h("span", { class: "pk", onclick: () => { x.neg = !x.neg; refresh(); }, ondblclick: () => { x.off = !x.off; refresh(); } },
            x.neg ? "NOT " : "", `${k}: `, h("b", {}, v)),
          h("button", { class: "px", title: "Remove", onclick: () => { st.filters.splice(i, 1); refresh(); } }, "×"));
      }),
      typed.length ? h("span", { class: "muted small" }, "query: ", typed.map((x) => { const [k, v] = filterLabel(x); return `${x.neg ? "NOT " : ""}${k === "text" ? "" : k + ":"}${v}`; }).join(" AND ")) : null,
      st.filters.length ? h("button", { class: "ghost small", onclick: () => { st.filters = []; refresh(); } }, "Clear filters") : null].filter(Boolean));
  }
  const drawCtl = () => keepMenu(ctl, drawControls);
  function drawControls() {
    const inp = (k, ph) => h("input", { type: "text", class: "mono", placeholder: ph, value: st[k], style: "width:170px",
      onchange: (e) => { st[k] = e.target.value.trim(); st.zoom = []; reload(); } });
    const subsBox = h("details", { class: "subs", "data-menu": "channels" }, h("summary", {}, `Channels (${st.subsOff.size} hidden)`),
      h("div", { class: "subslist" }, f.subs.map((s) => h("label", {}, h("input", { type: "checkbox", checked: !st.subsOff.has(s.name),
        onchange: (e) => { e.target.checked ? st.subsOff.delete(s.name) : st.subsOff.add(s.name); reload(); } }), ` ${s.name} `, h("span", { class: "muted" }, fmt(s.count))))));
    const flip = (ids) => { const hide = ids.some((id) => !st.off.has(id)); ids.forEach((id) => st.off[hide ? "add" : "delete"](id)); loadFacets(); };
    const cases = inv ? inv.hosts.flatMap((x) => x.cases.map((c) => [x, c])) : [], fresh = cases.reduce((a, [, c]) => a + ((c.timeline || {}).new || 0), 0);
    ctl.replaceChildren(!inv ? "" : h("div", { class: "frow", style: "margin-bottom:8px" },
      h("div", { class: "chips", style: "margin:0" }, inv.hosts.map((x, i) => h("span", { class: `chip ${x.cases.some((c) => !st.off.has(c.id)) ? "on" : ""}`, title: "Show or hide this host", onclick: () => flip(x.cases.map((c) => c.id)) }, hostDot(i), x.name))),
      cases.length > inv.hosts.length ? h("details", { class: "subs", "data-menu": "collections" }, h("summary", {}, `Collections (${st.off.size} hidden)`),
        h("div", { class: "subslist" }, cases.map(([x, c]) => h("label", {}, h("input", { type: "checkbox", checked: !st.off.has(c.id), onchange: () => flip([c.id]) }), ` ${x.name} · ${collName(c)}`)))) : null,
      cases.some(([, c]) => c.timeline && c.timeline.new != null) ? h("label", { class: "muted", title: "Rows that no earlier collection of the same kind has, for hosts collected more than once" }, h("input", { type: "checkbox", checked: st.onlyNew, onchange: (e) => { st.onlyNew = e.target.checked; reload(); } }), ` only new since the last collection (${fmt(fresh)})`) : null,
      f.comparing ? h("span", { class: "muted small" }, h("span", { class: "spin" }), " Comparing collections: until this is done, rows can show twice.") : null,
      f.failed.length ? h("span", { class: "small", style: "color:var(--warn)" }, `Could not read: ${f.failed.join(", ")}`) : null),
      h("div", { class: "frow" }, inp("start", "from (UTC)"), h("span", { class: "muted" }, "→"), inp("end", "to (UTC)"),
        st.zoom.length ? h("button", { class: "ghost", title: "Back to the previous range", onclick: () => { const [a, b] = st.zoom.pop(); setRange(a, b, false); } }, "⤺ Zoom out") : null,
        (st.start || st.end) ? h("button", { class: "ghost", onclick: () => { st.zoom = []; setRange("", "", false); } }, "All time") : null,
        h("input", { type: "search", class: "tlq", value: st.q, style: "width:380px",
          placeholder: 'Search: powershell  -svchost  channel:Security  -eid:5156  TargetUserName:adm*',
          title: 'word or "a phrase" searches summaries · field:value matches a field (wildcards with *) · a leading - excludes\nfields: artifact, channel, type, group, level, summary, verdict, tag, eid, or any artifact column / event_data key',
          oninput: (e) => { st.q = e.target.value; clearTimeout(timer); timer = setTimeout(refresh, 400); } }),
        h("select", { title: "Add a verdict filter", onchange: (e) => { const v = e.target.value; e.target.value = ""; if (v) addFilter({ f: "verdict", v, neg: false }); } },
          h("option", { value: "" }, "Verdict…"), h("option", { value: "*" }, "any verdict"), VERDICTS.map(([v, l]) => h("option", { value: v }, l))),
        h("label", { class: "muted" }, h("input", { type: "checkbox", checked: st.onlyF, onchange: (e) => { st.onlyF = e.target.checked; reload(); } }), " only rows with findings ≥ "),
        h("select", { onchange: (e) => { st.minLevel = e.target.value; if (st.onlyF) reload(); } }, LEVELS.map((l) => h("option", { value: l, selected: l === st.minLevel }, l))),
        inv ? h("span", { class: "muted" }, "or a verdict") : null,
        h("label", { class: "muted" }, h("input", { type: "checkbox", checked: st.mft, onchange: (e) => { st.mft = e.target.checked; reload(); } }), ` $MFT file creations (${fmt(f.mft_rows)})`),
        subsBox),
      h("div", { class: "chips" }, f.groups.map((g) => h("span", { class: `chip ${st.groups.has(g.name) ? "on" : ""}`,
        onclick: () => { st.groups.has(g.name) ? st.groups.delete(g.name) : st.groups.add(g.name); reload(); } }, g.name, h("span", { class: "muted" }, ` ${fmt(g.count)}`)))));
  }
  async function loadHist() {
    const d = await api(`${url}/hist?${params()}&bins=150`);
    if (!d.bins.length) { hist.replaceChildren(); histInfo.textContent = "No events."; return; }
    const max = Math.max(1, ...d.bins.map((b) => b[0]));
    const n = d.bins.length, edge = (i) => d.start + i * d.width;
    const sel = h("div", { class: "hsel", hidden: true });
    const bars = d.bins.map((b, i) => h("div", { class: "hb", title: `${fmtTs(edge(i))} → ${fmtTs(edge(i + 1))}\n${fmt(b[0])} events${b[1] ? `, ${fmt(b[1])} with findings` : ""}\nclick to zoom · drag to select a range` },
      h("div", { class: "hbar", style: `height:${b[0] ? Math.max(3, (100 * Math.log1p(b[0])) / Math.log1p(max)) : 0}%` }),
      b[1] ? h("div", { class: "hflag" }) : null));
    hist.replaceChildren(...bars, sel);
    const info = `${fmtTs(d.start)} → ${fmtTs(edge(n))} UTC · log scale · red marks = medium+ findings · click a bar to zoom, or drag across bars to select a range`;
    histInfo.textContent = info;
    const binAt = (x) => { const r = hist.getBoundingClientRect(); return Math.min(n - 1, Math.max(0, Math.floor(((x - r.left) / r.width) * n))); };
    let a = null, b = null;
    const paint = () => {
      const lo = Math.min(a, b), hi = Math.max(a, b);
      sel.hidden = false;
      sel.style.left = `${(100 * lo) / n}%`; sel.style.width = `${(100 * (hi - lo + 1)) / n}%`;
      const cnt = d.bins.slice(lo, hi + 1).reduce((s, x) => s + x[0], 0);
      histInfo.textContent = `Selecting ${fmtTs(edge(lo))} → ${fmtTs(edge(hi + 1))} UTC · ${fmt(cnt)} events · release to zoom, Esc to cancel`;
    };
    const cancel = () => { a = b = null; sel.hidden = true; histInfo.textContent = info; document.removeEventListener("keydown", onKey); };
    const onKey = (e) => { if (e.key === "Escape") cancel(); };
    hist.onpointerdown = (e) => {
      if (e.button !== 0) return;
      e.preventDefault(); hist.setPointerCapture(e.pointerId);
      a = b = binAt(e.clientX); paint(); document.addEventListener("keydown", onKey);
    };
    hist.onpointermove = (e) => { if (a == null) return; const nb = binAt(e.clientX); if (nb !== b) { b = nb; paint(); } };
    hist.onpointerup = () => {
      if (a == null) return;
      const lo = Math.min(a, b), hi = Math.max(a, b);
      cancel();
      setRange(fmtTs(edge(lo)), fmtTs(edge(hi + 1) + 1));
    };
    hist.onpointercancel = cancel;
  }
  async function loadRows() {
    const d = await api(`${url}?${params()}&offset=${st.offset}&limit=200&order=${st.order}`);
    const cellF = (content, flt, cls) => h("td", { class: `cf ${cls || ""}` }, content, fxButtons(addFilter, flt));
    const markCell = (r) => [r.flevel ? h("span", {}, lvl(r.flevel)) : null,
      r.verdict ? h("span", { class: "vclick", title: "Filter on this verdict", onclick: (e) => { e.stopPropagation(); addFilter({ f: "verdict", v: r.verdict, neg: false }); } }, vbadge(r.verdict)) : null,
      r.note ? h("span", { class: "muted", title: "Has an analyst note" }, "✎") : null,
      ...tagChips(r.tags, (t) => addFilter({ f: "tag", v: t, neg: false })),
      r.flevel ? fxButtons(addFilter, { f: "level", v: r.flevel }) : null];
    rowMarkCell = markCell;
    const summaryCell = (s) => {
      const parts = String(s || "").split(" · ");
      if (parts.length < 2) return h("td", { class: "wrap" }, s);
      return h("td", { class: "wrap" }, parts.map((p, i) => h("span", { class: "sgm" }, i ? h("span", { class: "muted" }, " · ") : null, h("span", { class: "sgv" }, p),
        p.trim() ? fxButtons(addFilter, { f: "summary", v: p.trim() }) : null)));
    };
    tableBox.replaceChildren(
      h("table", { class: `g tl ${inv ? "inv" : ""}` }, h("tr", {}, h("th", { onclick: () => { st.order = st.order === "asc" ? "desc" : "asc"; st.offset = 0; loadRows(); } }, "Time (UTC) ", h("span", { class: "arr" }, st.order === "asc" ? "▲" : "▼")),
        [...(inv ? ["Host"] : []), "", "Artifact", "Time type", "Summary"].map((x) => h("th", {}, x))),
        d.rows.map((r) => {
          const tr = h("tr", { onclick: () => {
            if (String(window.getSelection() || "").trim()) return;  // selecting text is not a click
            document.querySelectorAll("table.g tr.sel").forEach((x) => x.classList.remove("sel")); tr.classList.add("sel");
            openRow(r.case || cid, r.node, r.row_id, inv ? `${r.host} · ${r.label}` : r.label, null, { onFilter: addFilter }); } },
            h("td", { class: "ts" }, (r.ts || "").slice(0, 23)),
            inv ? h("td", { title: r.host + (r.also.length ? `: the same row is in ${r.also.length + 1} collections of this host` : "") }, hostDot(hostAt.get(r.case) || 0), r.also.length ? h("span", { class: "muted small" }, `×${r.also.length + 1} `) : null,
              h("a", { href: `#/case/${r.case}/timeline/${encodeURIComponent(r.ts)}`, title: `${r.host} alone, 30 minutes around this row`, onclick: (e) => e.stopPropagation() }, r.host)) : null,
            h("td", { class: "cf vcell", "data-k": rowKey(r.case, r.node, r.row_id) }, ...markCell(r)),
            cellF(h("span", { class: "muted", title: r.sub ? `${r.label} · ${r.sub}` : r.label }, r.sub ? r.sub.replace(/^Microsoft-Windows-/, "") : r.label),
              r.sub ? { f: "channel", v: r.sub } : { f: "artifact", v: r.node, label: r.label }),
            cellF(h("span", { class: "muted small" }, r.desc), { f: "type", v: r.desc }),
            summaryCell(r.summary));
          return tr;
        })),
      h("div", { class: "pager" }, h("span", { class: "muted" }, d.total ? `${fmt(st.offset + 1)}–${fmt(Math.min(st.offset + 200, d.total))} of ${fmt(d.total)}` : "0 events"),
        inv && !d.total && st.onlyF ? h("button", { onclick: () => { st.onlyF = false; reload(); } }, "Show rows without findings too") : null,
        h("button", { disabled: st.offset === 0, onclick: () => { st.offset = Math.max(0, st.offset - 200); loadRows(); } }, "‹ Prev"),
        h("button", { disabled: st.offset + 200 >= d.total, onclick: () => { st.offset += 200; loadRows(); } }, "Next ›")));
    if (st.focus) {  // highlight the first event at or after the jump target
      const i = d.rows.findIndex((r) => (r.ts || "") >= st.focus);
      const fr = i >= 0 ? tableBox.querySelectorAll("table.g tr")[i + 1] : null;
      if (fr) { fr.classList.add("focus"); fr.scrollIntoView({ block: "center" }); }
    }
  }
  // select any text in the table: a small popover offers include / exclude as a summary filter
  const pop = h("div", { class: "selpop", hidden: true });
  document.body.append(pop);
  tableBox.addEventListener("mouseup", () => setTimeout(() => {
    const s = window.getSelection(), t = String(s || "").trim();
    if (!t || t.length > 300 || !s.rangeCount || !tableBox.contains(s.anchorNode)) { pop.hidden = true; return; }
    const rc = s.getRangeAt(0).getBoundingClientRect();
    const go = (neg) => { pop.hidden = true; s.removeAllRanges(); addFilter({ f: "summary", v: t, neg }); };
    pop.replaceChildren(h("button", { onclick: () => go(false) }, "+ contains"), h("button", { onclick: () => go(true) }, "− not contains"),
      ...(window.Toolbox ? window.Toolbox.selButtons(t, () => { pop.hidden = true; s.removeAllRanges(); }) : []));
    pop.style.left = `${rc.left + window.scrollX}px`; pop.style.top = `${rc.bottom + window.scrollY + 6}px`; pop.hidden = false;
  }, 0));
  document.addEventListener("mousedown", (e) => { if (!pop.contains(e.target)) pop.hidden = true; });
  const obs = new MutationObserver(() => { if (!document.body.contains(tableBox)) { pop.remove(); obs.disconnect(); } });
  obs.observe(document.body, { childList: true, subtree: true });
  drawCtl(); drawPills();
  if (inv && f.comparing) setPoll(async () => {
    const n = await api(`/api/investigations/${inv.id}`);
    if (n.comparing || !document.body.contains(tableBox)) return;
    setPoll(null);
    inv = n;
    await loadFacets();
  }, 3000);
  await Promise.all([loadHist(), loadRows()]);
}


/* ---------------- connections ---------------- */
const cState = {};
const SCOPE_CLS = { public: "bad", private: "info", name: "muted", loopback: "muted", "link-local": "muted", "multicast/broadcast": "muted" };
const dirArrow = (d) => ({ in: "⇠ in", out: "⇢ out", local: "· local" }[d] || d || "");

async function connectionsView(cid, sub) {
  view = { name: "connections", cid };
  const s = await api(`/api/cases/${cid}/connections/summary`);
  if (!s.available) { main(h("div", { class: "page" }, h("div", { class: "banner warn" }, "No connection data yet: use Parser log → Re-run detections."))); return; }
  const st = cState[cid] || (cState[cid] = { direction: "", scope: new Set(), service: "", q: "", noise: false, sort: "events", dir: "desc", offset: 0, open: null, lq: "", loff: 0 });
  const body = h("div");
  const seg = (k, l) => h("a", { class: `seg ${sub === k ? "on" : ""}`, href: `#/case/${cid}/connections/${k}` }, l);
  main(h("div", { class: "page wide" },
    h("div", { class: "kpis" },
      kpi(fmt(s.endpoints), "Remote endpoints"), kpi(fmt(s.public), "Public addresses", s.public ? "var(--bad)" : null),
      kpi(fmt(s.inbound_logon_sources), "Sources with inbound logons"), kpi(fmt(s.failed_logon_sources), "Sources with failed logons", s.failed_logon_sources ? "var(--warn)" : null),
      kpi(fmt(s.public_processes), "Processes talking to public IPs")),
    h("div", { class: "frow", style: "margin-bottom:10px" }, h("div", { class: "segs" }, seg("map", "Map"), seg("endpoints", "Endpoints"), seg("logons", "Logons & remote access"), seg("host", "Host network")),
      h("span", { class: "muted" }, `${fmt(s.events)} connection events (${fmt(s.noise_events)} local noise) · ${(s.first || "").slice(0, 10)} → ${(s.last || "").slice(0, 10)}`)),
    body));
  if (sub === "logons") return connLogons(cid, st, body);
  if (sub === "host") return connHost(cid, body);
  if (sub === "map") return connMap(cid, body);
  return connEndpoints(cid, st, s, body);
}

async function connEndpoints(cid, st, s, body) {
  const bar = h("div", { class: "fbar" });
  const box = h("div", { class: "card", style: "padding:0" });
  const tiBar = tiCaseBar(cid, st, () => reload(), () => load());  // filter toggled / enrichment progressed
  body.replaceChildren(tiBar, bar, box);
  let timer = null;
  function drawBar() {
    const chip = (on, label, fn) => h("span", { class: `chip ${on ? "on" : ""}`, onclick: fn }, label);
    bar.replaceChildren(
      h("div", { class: "frow" },
        h("div", { class: "chips", style: "margin:0" }, chip(st.direction === "", "All", () => { st.direction = ""; reload(); }),
          chip(st.direction === "in", "Inbound", () => { st.direction = "in"; reload(); }), chip(st.direction === "out", "Outbound", () => { st.direction = "out"; reload(); })),
        h("div", { class: "chips", style: "margin:0" }, ["public", "private", "name"].map((x) => chip(st.scope.has(x), x === "name" ? "host names" : x,
          () => { st.scope.has(x) ? st.scope.delete(x) : st.scope.add(x); reload(); }))),
        h("select", { onchange: (e) => { st.service = e.target.value; reload(); } }, h("option", { value: "" }, "All services"),
          s.services.map((x) => h("option", { value: x.name, selected: x.name === st.service }, `${x.name} (${fmt(x.count)})`))),
        h("input", { type: "search", placeholder: "Address, account, process…", value: st.q, style: "width:240px",
          oninput: (e) => { st.q = e.target.value; clearTimeout(timer); timer = setTimeout(() => { st.offset = 0; load(); }, 300); } }),
        h("label", { class: "muted" }, h("input", { type: "checkbox", checked: st.noise, onchange: (e) => { st.noise = e.target.checked; reload(); } }), ` show local noise (${fmt(s.noise_endpoints)})`)));
  }
  const reload = () => { st.offset = 0; drawBar(); load(); };
  async function load() {
    const qs = new URLSearchParams({ direction: st.direction, scope: [...st.scope].join(","), service: st.service, q: st.q, noise: st.noise ? 1 : 0, sort: st.sort, dir: st.dir, offset: st.offset, limit: 200, ti_flag: st.tiFlag ? 1 : 0 });
    const d = await api(`/api/cases/${cid}/connections/endpoints?${qs}`);
    const th = (k, l) => h("th", { onclick: () => { st.dir = st.sort === k && st.dir === "desc" ? "asc" : "desc"; st.sort = k; load(); } }, l, st.sort === k ? h("span", { class: "arr" }, st.dir === "desc" ? "▼" : "▲") : null);
    box.replaceChildren(
      h("table", { class: "g fg" }, h("tr", {}, th("remote", "Remote"), th("scope", "Scope"), h("th", { title: "VirusTotal / AbuseIPDB (cached results)" }, "Threat intel"), th("services", "Services"), th("inbound", "In"), th("outbound", "Out"),
        th("logons_ok", "Logons ok"), th("logons_failed", "Failed"), th("accounts", "Accounts"), th("processes", "Processes"), th("First Seen", "First seen"), th("Last Seen", "Last seen"), th("sources", "Sources")),
        d.rows.map((r) => {
          const open = st.open === r.remote;
          const tr = h("tr", { class: open ? "sel" : "", onclick: () => { st.open = open ? null : r.remote; load(); } },
            h("td", {}, h("b", { class: "mono" }, r.remote), r.names ? h("div", { class: "muted small" }, r.names) : null),
            h("td", {}, pill(r.scope || "?", SCOPE_CLS[r.scope] || "muted")), h("td", { class: "nowrap" }, r.scope === "public" ? tiCell(r.ti) : null), h("td", {}, r.services),
            h("td", { class: "num" }, fmt(r.inbound)), h("td", { class: "num" }, fmt(r.outbound)),
            h("td", { class: "num" }, r.logons_ok ? fmt(r.logons_ok) : ""), h("td", { class: "num", style: r.logons_failed ? "color:var(--warn)" : "" }, r.logons_failed ? fmt(r.logons_failed) : ""),
            h("td", { class: "wrap small" }, r.accounts), h("td", { class: "wrap small" }, r.processes),
            h("td", { class: "ts" }, (r["First Seen"] || "").slice(0, 19)), h("td", { class: "ts" }, (r["Last Seen"] || "").slice(0, 19)), h("td", { class: "muted small" }, r.sources));
          if (!open) return tr;
          const cell = h("td", { colspan: 13, class: "hits" });
          const evBox = h("div");
          cell.append(...(r.scope === "public" ? [h("div", { class: "ticard", onclick: (e) => e.stopPropagation() }), evBox] : [evBox]));
          if (r.scope === "public") tiCard(r.remote, cid, cell.firstChild);
          connEventsTable(cid, { remote: r.remote, noise: 1 }, evBox);
          return [tr, h("tr", { class: "hitsrow" }, cell)];
        })),
      h("div", { class: "pager" }, h("span", { class: "muted" }, d.total ? `${fmt(st.offset + 1)}–${fmt(Math.min(st.offset + 200, d.total))} of ${fmt(d.total)} endpoints` : "No endpoints match."),
        h("button", { disabled: st.offset === 0, onclick: () => { st.offset -= 200; load(); } }, "‹ Prev"),
        h("button", { disabled: st.offset + 200 >= d.total, onclick: () => { st.offset += 200; load(); } }, "Next ›")));
  }
  drawBar();
  await load();
}

async function connEventsTable(cid, filt, cell, offset = 0) {
  const d = await api(`/api/cases/${cid}/connections/events?${new URLSearchParams({ ...filt, offset, limit: 50 })}`);
  cell.replaceChildren(...[
    h("table", { class: "g" }, h("tr", {}, ["Time (UTC)", "Dir", "Service", "Result", "Remote port", "Local", "Account", "Process", "Source", "Detail", ""].map((x) => h("th", {}, x))),
      d.rows.map((r) => h("tr", { onclick: (e) => { e.stopPropagation(); openRow(cid, r.evidence_node, r.evidence_row, null); } },
        h("td", { class: "ts" }, (r["Event Time"] || "").slice(0, 23)), h("td", {}, dirArrow(r.direction)), h("td", {}, r.service), h("td", {}, r.result),
        h("td", { class: "mono" }, r.remote_port || ""), h("td", { class: "mono small" }, [r.local_ip, r.local_port].filter(Boolean).join(":")),
        h("td", { class: "small" }, r.account || ""), h("td", { class: "small wrap" }, r.process || ""), h("td", { class: "muted small" }, r.source),
        h("td", { class: "small wrap" }, r.detail || ""),
        h("td", {}, r["Event Time"] ? h("a", { href: `#/case/${cid}/timeline/${encodeURIComponent(r["Event Time"])}`, onclick: (e) => e.stopPropagation() }, "timeline") : null)))),
    d.total > 50 ? h("div", { class: "pager" }, h("span", { class: "muted" }, `${fmt(offset + 1)}–${fmt(Math.min(offset + 50, d.total))} of ${fmt(d.total)}`),
      h("button", { disabled: offset === 0, onclick: (e) => { e.stopPropagation(); connEventsTable(cid, filt, cell, offset - 50); } }, "‹ Prev"),
      h("button", { disabled: offset + 50 >= d.total, onclick: (e) => { e.stopPropagation(); connEventsTable(cid, filt, cell, offset + 50); } }, "Next ›")) : null].filter(Boolean));
}

async function connLogons(cid, st, body) {
  const box = h("div", { class: "card", style: "padding:0" });
  let timer = null;
  body.replaceChildren(h("div", { class: "fbar" }, h("div", { class: "frow" }, h("input", { type: "search", placeholder: "Source, account, service…", value: st.lq, style: "width:280px",
    oninput: (e) => { st.lq = e.target.value; clearTimeout(timer); timer = setTimeout(() => { st.loff = 0; load(); }, 300); } }),
    h("span", { class: "muted" }, "From masstin (event logs, 37 event IDs), UAL and WMI. Logoffs are left out."))), box);
  async function load() {
    const d = await api(`/api/cases/${cid}/connections/logons?${new URLSearchParams({ q: st.lq, offset: st.loff, limit: 200 })}`);
    box.replaceChildren(h("table", { class: "g fg" }, h("tr", {}, ["Direction", "Source / destination", "Scope", "Service", "Account", "Result", "Events", "First", "Last", "Event IDs"].map((x) => h("th", {}, x))),
      d.rows.map((r) => {
        const key = `${r.remote}|${r.account}|${r.service}|${r.result}|${r.direction}`;
        const open = st.lopen === key;
        const tr = h("tr", { class: open ? "sel" : "", onclick: () => { st.lopen = open ? null : key; load(); } },
          h("td", {}, dirArrow(r.direction)), h("td", { class: "mono" }, r.remote), h("td", {}, r.scope ? pill(r.scope, SCOPE_CLS[r.scope] || "muted") : ""),
          h("td", {}, r.service), h("td", {}, r.account || ""), h("td", { style: r.result === "failed" ? "color:var(--warn)" : "" }, r.result),
          h("td", { class: "num" }, fmt(r.count)), h("td", { class: "ts" }, (r.first || "").slice(0, 19)), h("td", { class: "ts" }, (r.last || "").slice(0, 19)), h("td", { class: "muted small" }, r.ids));
        if (!open) return tr;
        const cell = h("td", { colspan: 10, class: "hits" });
        connEventsTable(cid, { remote: r.remote === "(local)" ? "" : r.remote, direction: r.direction, service: r.service, q: r.account || "", noise: 1 }, cell);
        return [tr, h("tr", { class: "hitsrow" }, cell)];
      })),
      h("div", { class: "pager" }, h("span", { class: "muted" }, d.total ? `${fmt(st.loff + 1)}–${fmt(Math.min(st.loff + 200, d.total))} of ${fmt(d.total)} logon rows` : "No logons match."),
        h("button", { disabled: st.loff === 0, onclick: () => { st.loff -= 200; load(); } }, "‹ Prev"),
        h("button", { disabled: st.loff + 200 >= d.total, onclick: () => { st.loff += 200; load(); } }, "Next ›")));
  }
  await load();
}

async function connHost(cid, body) {
  const d = await api(`/api/cases/${cid}/connections/host`);
  const groups = {};
  d.rows.forEach((r) => (groups[r.kind] = groups[r.kind] || []).push(r));
  const fwKinds = Object.keys(groups).filter((k) => k.startsWith("Firewall"));
  const main_ = Object.keys(groups).filter((k) => !k.startsWith("Firewall"));
  const table = (rows) => h("table", { class: "g" }, h("tr", {}, ["Item", "Detail", "Time (UTC)", "Source"].map((x) => h("th", {}, x))),
    rows.map((r) => h("tr", { onclick: () => r.node ? openRow(cid, r.node, r.row_id, null) : null },
      h("td", { class: "wrap" }, r.item), h("td", { class: "wrap small muted" }, (r.detail || "").slice(0, 400)), h("td", { class: "ts" }, (r.ts || "").slice(0, 19)),
      h("td", { class: "muted small" }, r.source))));
  body.replaceChildren(
    h("div", { class: "grid2" }, main_.map((k) => h("div", { class: "card", style: "padding:0" }, h("div", { class: "lhead" }, h("b", {}, k), h("span", { class: "muted" }, ` · ${groups[k].length}`)), table(groups[k])))),
    fwKinds.length ? h("div", { class: "card", style: "padding:0;margin-top:14px" }, h("div", { class: "lhead" }, h("b", {}, "Firewall changes"),
      h("span", { class: "muted" }, " · " + fwKinds.map((k) => `${k.replace("Firewall ", "")} ${groups[k].length}`).join(", "))),
      table(fwKinds.flatMap((k) => groups[k]).sort((a, b) => (a.ts || "").localeCompare(b.ts || "")))) : "",  // "" and not null: replaceChildren writes null as text
    main_.length ? "" : h("div", { class: "muted" }, "No registry network data found."));
}

/* ---------------- boot ---------------- */
function applyTheme() { document.documentElement.classList.toggle("light", localStorage.getItem("sungur-theme") === "light"); }
$("#logoutBtn").onclick = async () => { await fetch("/api/logout", { method: "POST" }); location.replace("/login"); };
$("#who").onclick = () => accountDialog();
api("/api/me").then((m) => { ME = m; $("#who").textContent = m.user ? `${m.user} · ${m.role}` : ""; $("#defpw").hidden = !m.default_password; navBuild(); }).catch(() => {}).finally(route);  // pages ask for the role
$("#themeBtn").onclick = () => { localStorage.setItem("sungur-theme", localStorage.getItem("sungur-theme") === "light" ? "dark" : "light"); applyTheme(); };
applyTheme();
window.addEventListener("hashchange", route);
