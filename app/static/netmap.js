/* Network map: the case host in the middle and every address it talked to around it (Cytoscape.js, MIT).
   Rings: private addresses nearest, host names next, public addresses outside. One edge per direction and service.
   Filters narrow the events first; the map is drawn from what is left. */
"use strict";

const NM_STATE = {};
const NM_SCOPE_RING = { private: 4, loopback: 4, "link-local": 4, name: 3, "multicast/broadcast": 3, public: 2 };
const NM_REMOTE_ACCESS = /^(rdp|smb|winrm|wmi|ssh|psexec|rpc|dcom|vnc|teamviewer|anydesk|network logon|logon type|remote interactive|ntlm)/i;
const NM_AUTH = /^(kerberos|ldap|ldaps|gc|logon|ntlm|radius)/i;
const NM_WEB = /^(https?|proxy|quic|tls)/i;
const NM_NAME = /^(dns|mdns|llmnr|netbios|wins)/i;

function nmVar(name, fallback) {
  const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return v || fallback;
}
function nmPalette() {
  return {
    text: nmVar("--text", "#e6e9ef"), muted: nmVar("--muted", "#8b93a3"), line: nmVar("--line", "#2a313c"), panel: nmVar("--panel", "#161b23"),
    private: nmVar("--s1", "#338ced"), public: nmVar("--s2", "#e76624"), name: nmVar("--s3", "#00a888"), other: nmVar("--st-neutral", "#6b7484"),
    host: nmVar("--accent", "#4f8cff"), remote: nmVar("--s7", "#9887ef"), auth: nmVar("--s4", "#d28e05"), web: nmVar("--s1", "#338ced"),
    dns: nmVar("--s3", "#00a888"), failed: nmVar("--st-critical", "#dc3c3d"), flagged: nmVar("--st-serious", "#f18a59"),
  };
}
function nmServiceKind(svc) {
  if (NM_REMOTE_ACCESS.test(svc)) return "remote";
  if (NM_AUTH.test(svc)) return "auth";
  if (NM_WEB.test(svc)) return "web";
  if (NM_NAME.test(svc)) return "dns";
  return "other";
}
function nmShort(s, n = 26) { s = String(s || ""); return s.length > n ? s.slice(0, n - 1) + "…" : s; }

async function connMap(cid, body) {
  const st = NM_STATE[cid] || (NM_STATE[cid] = { services: new Set(), directions: new Set(), results: new Set(), scopes: new Set(),
    accounts: new Set(), processes: new Set(), q: "", noise: false, start: "", end: "", max: 150, layout: "rings", sel: null, events: null });
  const bar = h("div", { class: "fbar" });
  const legend = h("div", { class: "nm-legend muted small" });
  const graphBox = h("div", { class: "nm-graph" });
  const tip = h("div", { class: "nm-tip", hidden: true });
  const side = h("div", { class: "nm-side" });
  const info = h("div", { class: "muted small nm-info" });
  const eventsBox = h("div", { class: "card", style: "padding:0;margin-top:12px", hidden: true });
  body.replaceChildren(bar, h("div", { class: "nm-wrap" }, h("div", { class: "card nm-card" }, graphBox, tip, info, legend), side), eventsBox);
  if (typeof cytoscape !== "function") { graphBox.replaceChildren(h("div", { class: "banner warn" }, "The graph library did not load (static/vendor/cytoscape.min.js).")); return; }
  let cy = null, data = null, timer = null;

  const params = () => new URLSearchParams({ start: st.start, end: st.end, q: st.q, noise: st.noise ? 1 : 0, max_nodes: st.max,
    services: [...st.services].join(","), directions: [...st.directions].join(","), results: [...st.results].join(","),
    scopes: [...st.scopes].join(","), accounts: [...st.accounts].join(","), processes: [...st.processes].join(",") });

  function multiBox(key, label, items, fmtName) {
    const set = st[key];
    const search = h("input", { type: "search", placeholder: "filter…", class: "nm-msearch",
      oninput: (e) => { const t = e.target.value.toLowerCase(); list.querySelectorAll("label").forEach((l) => { l.hidden = !l.textContent.toLowerCase().includes(t); }); } });
    const list = h("div", { class: "subslist" }, items.map((x) => h("label", {}, h("input", { type: "checkbox", checked: set.has(x.name),
      onchange: (e) => { e.target.checked ? set.add(x.name) : set.delete(x.name); drawBar(); load(); } }), ` ${fmtName ? fmtName(x.name) : (x.name || "(none)")} `, h("span", { class: "muted" }, fmt(x.count)))));
    const d = h("details", { class: "subs", "data-menu": key }, h("summary", { class: set.size ? "on" : "" }, set.size ? `${label}: ${set.size}` : label), h("div", {}, items.length > 8 ? search : null, list));
    return d;
  }
  function chips(key, items, names) {
    const set = st[key];
    return h("div", { class: "chips", style: "margin:0" }, items.map((x) => h("span", { class: `chip ${set.has(x.name) ? "on" : ""}`,
      onclick: () => { set.has(x.name) ? set.delete(x.name) : set.add(x.name); drawBar(); load(); } }, (names && names[x.name]) || x.name || "(none)", h("span", { class: "muted" }, ` ${fmt(x.count)}`))));
  }
  const drawBar = () => { if (data) keepMenu(bar, drawFilters); };
  function drawFilters() {
    const f = data.facets;
    const active = ["services", "directions", "results", "scopes", "accounts", "processes"].some((k) => st[k].size) || st.q || st.start || st.end;
    const inp = (k, ph) => h("input", { type: "text", class: "mono", placeholder: ph, value: st[k], style: "width:160px", onchange: (e) => { st[k] = e.target.value.trim(); load(); } });
    bar.replaceChildren(
      h("div", { class: "frow" },
        chips("directions", f.directions, { in: "⇠ inbound", out: "⇢ outbound", local: "· local" }),
        chips("scopes", f.scopes, { name: "host names" }),
        multiBox("services", "Services", f.services),
        multiBox("results", "Result", f.results),
        multiBox("accounts", "Accounts", f.accounts),
        multiBox("processes", "Processes", f.processes, (n) => n ? n.split(/[\\/]/).pop() : "(none)"),
        h("input", { type: "search", placeholder: "Address, host, account, process…", value: st.q, style: "width:220px",
          oninput: (e) => { st.q = e.target.value; clearTimeout(timer); timer = setTimeout(load, 350); } })),
      h("div", { class: "frow" },
        inp("start", "from (UTC)"), h("span", { class: "muted" }, "→"), inp("end", "to (UTC)"),
        h("label", { class: "muted" }, h("input", { type: "checkbox", checked: st.noise, onchange: (e) => { st.noise = e.target.checked; load(); } }), " local noise"),
        h("select", { title: "How many remote addresses to draw (the busiest first)", onchange: (e) => { st.max = +e.target.value; load(); } },
          [50, 150, 300, 500].map((n) => h("option", { value: n, selected: n === st.max }, `top ${n}`))),
        h("div", { class: "seg-ctl" }, [["rings", "Rings"], ["force", "Force"]].map(([k, l]) => h("button", { class: st.layout === k ? "on" : "",
          onclick: () => { st.layout = k; drawBar(); runLayout(); } }, l))),
        h("button", { class: "ghost", title: "Fit the map to the window", onclick: () => cy && cy.fit(undefined, 30) }, "Fit"),
        h("button", { class: "ghost", title: "Save the map as a PNG", onclick: savePng }, "PNG"),
        active ? h("button", { class: "ghost", onclick: () => { ["services", "directions", "results", "scopes", "accounts", "processes"].forEach((k) => st[k].clear()); st.q = st.start = st.end = ""; drawBar(); load(); } }, "Clear filters") : null));
  }
  function drawLegend(p) {
    const dot = (c, l, ring) => h("span", { class: "nm-lg" }, h("i", { style: `background:${ring ? "transparent" : c};border-color:${c}` }), l);
    const lineL = (c, l, dash) => h("span", { class: "nm-lg" }, h("b", { style: `border-top:2px ${dash ? "dashed" : "solid"} ${c}` }), l);
    legend.replaceChildren(dot(p.private, "private"), dot(p.name, "host name"), dot(p.public, "public"), dot(p.other, "other"),
      dot(p.flagged, "rows with findings", true), lineL(p.remote, "remote access / logon"), lineL(p.auth, "authentication"), lineL(p.web, "web"),
      lineL(p.dns, "name resolution"), lineL(p.other, "other"), lineL(p.failed, "failed"), h("span", {}, "size and width = events (log) · arrow = direction"));
  }

  async function load() {
    data = await api(`/api/cases/${cid}/connections/graph?${params()}`);
    if (!data.available) { graphBox.replaceChildren(h("div", { class: "banner warn" }, "No connection data in this case.")); return; }
    drawBar();
    draw();
  }

  function elements() {
    const els = [{ group: "nodes", data: { id: "__host__", label: data.host, kind: "host", ring: 10000, size: 54, tip: `${data.host}\n${data.local_ips.join(", ")}` } }];
    const maxE = Math.max(1, ...data.nodes.map((n) => n.events));
    const labelled = new Set(data.nodes.slice(0, 30).map((n) => n.id));
    // each scope band is split into rings that grow outwards (busiest nearest the host), so 150 public
    // addresses become four readable rings instead of one huge circle
    const ringOf = {};
    const bands = {};
    for (const n of data.nodes) (bands[NM_SCOPE_RING[n.scope] || 1] = bands[NM_SCOPE_RING[n.scope] || 1] || []).push(n);
    for (const [band, list] of Object.entries(bands)) {
      list.sort((a, b) => b.events - a.events);
      let i = 0, ring = 0, cap = 14;
      for (const n of list) {
        if (i >= cap) { ring += 1; i = 0; cap += 10; }
        ringOf[n.id] = band * 100 - ring;
        i += 1;
      }
    }
    for (const n of data.nodes) {
      const size = 14 + 26 * Math.log10(1 + n.events) / Math.log10(1 + maxE);
      const tiv = n.ti && (n.ti.verdict === "malicious" || n.ti.verdict === "suspicious") ? n.ti.verdict : "";
      const show = data.nodes.length <= 60 || labelled.has(n.id) || n.flagged || n.failed || n.scope === "private" || tiv;
      els.push({ group: "nodes", data: { id: `n:${n.id}`, remote: n.id, label: show ? nmShort(n.names ? `${n.id} (${n.names.split(", ")[0]})` : n.id, 34) : "",
        kind: n.scope || "other", ring: ringOf[n.id], size, failed: n.failed, flagged: n.flagged, tiv, n } });
    }
    const maxEdge = Math.max(1, ...data.edges.map((e) => e.events));
    for (const e of data.edges) {
      const other = `n:${e.remote}`;
      const [source, target] = e.direction === "in" ? [other, "__host__"] : ["__host__", other];
      els.push({ group: "edges", data: { id: `e:${e.remote}|${e.direction}|${e.service}`, source, target, kind: e.failed && e.failed === e.events ? "failed" : nmServiceKind(e.service),
        partfail: e.failed > 0 && e.failed < e.events, local: e.direction === "local", width: 1 + 5 * Math.log10(1 + e.events) / Math.log10(1 + maxEdge), e } });
    }
    return els;
  }

  function style(p) {
    const scopeColor = (k) => ({ private: p.private, loopback: p.private, "link-local": p.private, public: p.public, name: p.name }[k] || p.other);
    return [
      { selector: "node", style: { width: "data(size)", height: "data(size)", "background-color": (n) => scopeColor(n.data("kind")), "background-opacity": 0.9,
        label: "data(label)", color: p.text, "font-size": 10, "text-valign": "bottom", "text-margin-y": 4, "text-outline-color": p.panel, "text-outline-width": 2,
        "border-width": 2, "border-color": p.panel, "min-zoomed-font-size": 4 } },
      { selector: "node[kind = 'host']", style: { "background-color": p.host, shape: "round-rectangle", "font-size": 13, "font-weight": 700, "border-color": p.text, "border-width": 2 } },
      { selector: "node[failed > 0]", style: { "border-color": p.failed, "border-width": 3 } },
      // threat intel: a solid ring for VirusTotal / AbuseIPDB malicious, a dashed one for suspicious
      { selector: 'node[tiv = "malicious"]', style: { "border-width": 4, "border-color": p.failed, "border-style": "solid" } },
      { selector: 'node[tiv = "suspicious"]', style: { "border-width": 3, "border-color": nmVar("--warn", "#e0a339"), "border-style": "dashed" } },
      { selector: "node[flagged > 0]", style: { "underlay-color": p.flagged, "underlay-opacity": 0.45, "underlay-padding": 7, "underlay-shape": "ellipse" } },
      { selector: "edge", style: { width: "data(width)", "curve-style": "bezier", "line-color": (e) => p[e.data("kind")] || p.other, "target-arrow-shape": "triangle",
        "target-arrow-color": (e) => p[e.data("kind")] || p.other, "arrow-scale": 0.7, opacity: 0.7 } },
      { selector: "edge[?partfail]", style: { "line-style": "dashed", "line-dash-pattern": [6, 3] } },
      { selector: "edge[?local]", style: { "line-style": "dotted", "target-arrow-shape": "none" } },
      { selector: ".faded", style: { opacity: 0.12 } },
      { selector: "node:selected", style: { "border-color": p.text, "border-width": 4 } },
      { selector: "edge:selected", style: { opacity: 1, width: (e) => e.data("width") + 2 } },
    ];
  }

  function runLayout() {
    if (!cy) return;
    const opts = st.layout === "force"
      ? { name: "cose", animate: false, nodeRepulsion: () => 9000, idealEdgeLength: () => 90, gravity: 0.4, padding: 30, randomize: true }
      : { name: "concentric", concentric: (n) => n.data("ring"), levelWidth: () => 1, minNodeSpacing: 22, spacingFactor: 0.9, padding: 30, animate: false,
          sort: (a, b) => (b.data("n") ? b.data("n").events : 0) - (a.data("n") ? a.data("n").events : 0) };
    cy.one("layoutstop", () => { if (cy.zoom() > 1.3) { cy.zoom(1.3); cy.center(); } });
    cy.layout(opts).run();
  }

  function draw() {
    const p = nmPalette();
    drawLegend(p);
    if (cy) cy.destroy();
    graphBox.replaceChildren();
    cy = cytoscape({ container: graphBox, elements: elements(), style: style(p), wheelSensitivity: 0.25, minZoom: 0.1, maxZoom: 4, boxSelectionEnabled: false });
    runLayout();
    info.textContent = `${fmt(data.nodes.length)} of ${fmt(data.total_nodes)} remote addresses · ${fmt(data.edges.length)} links · ${fmt(data.events)} events`
      + (data.total_nodes > data.nodes.length ? " · the quietest are left out, raise the limit or filter" : "") + " · click a node or a link, wheel to zoom, drag to move";
    cy.on("mouseover", "node, edge", (ev) => {
      const t = ev.target, d = t.data();
      let txt;
      if (t.isNode()) txt = d.kind === "host" ? d.tip : `${d.remote}${d.n.names ? `\n${d.n.names}` : ""}\n${d.kind} · ${fmt(d.n.events)} events${d.n.failed ? ` · ${fmt(d.n.failed)} failed` : ""}${d.n.flagged ? ` · ${fmt(d.n.flagged)} with findings` : ""}\n${d.n.services.join(", ")}`;
      else txt = `${d.e.service} · ${d.e.direction} · ${fmt(d.e.events)} events${d.e.failed ? ` · ${fmt(d.e.failed)} failed` : ""}${d.e.accounts.length ? `\n${d.e.accounts.join(", ")}` : ""}`;
      tip.textContent = txt;
      const pos = ev.renderedPosition || t.renderedMidpoint();
      tip.style.left = `${pos.x + 14}px`; tip.style.top = `${pos.y + 10}px`; tip.hidden = false;
    });
    cy.on("mouseout", "node, edge", () => { tip.hidden = true; });
    cy.on("tap", (ev) => {
      if (ev.target === cy) { st.sel = null; cy.elements().removeClass("faded"); drawSide(); }
    });
    cy.on("tap", "node", (ev) => { select(ev.target); });
    cy.on("tap", "edge", (ev) => { select(ev.target); });
    if (st.sel) { const el = cy.getElementById(st.sel); if (el && el.length) select(el); else { st.sel = null; drawSide(); } } else drawSide();
  }

  function select(el) {
    st.sel = el.id();
    cy.elements().addClass("faded");
    (el.isNode() ? el.closedNeighborhood() : el.connectedNodes().union(el)).removeClass("faded");
    el.select();
    drawSide(el);
  }

  function filterTo(key, value) { st[key].clear(); st[key].add(value); load(); }

  function drawSide(el) {
    const kvs = (pairs) => kv(pairs.filter(([, v]) => v != null && v !== "" && !(Array.isArray(v) && !v.length)));
    const list = (xs, key) => h("div", { class: "nm-vals" }, xs.map((x) => h("span", { class: "tagc", title: key ? "Show only this" : null, onclick: key ? () => filterTo(key, x) : null }, nmShort(x.split(/[\\/]/).pop() || x, 40))));
    if (!el) {
      const pub = data.nodes.filter((n) => n.scope === "public").length, priv = data.nodes.filter((n) => n.scope === "private").length;
      const failed = data.nodes.filter((n) => n.failed).sort((a, b) => b.failed - a.failed).slice(0, 8);
      const flagged = data.nodes.filter((n) => n.flagged).sort((a, b) => b.flagged - a.flagged).slice(0, 8);
      side.replaceChildren(h("div", {}, h("h3", {}, data.host), kvs([["Local addresses", data.local_ips.join(", ")], ["Private peers", fmt(priv)], ["Public peers", fmt(pub)],
        ["Events drawn", fmt(data.events)], ["Case span", `${(data.first || "").slice(0, 16)} → ${(data.last || "").slice(0, 16)}`]]),
        failed.length ? [h("div", { class: "k nm-k" }, "Most failed"), failed.map((n) => h("div", { class: "nm-row", onclick: () => select(cy.getElementById(`n:${n.id}`)) }, h("span", { class: "mono" }, nmShort(n.id, 30)), h("b", { style: "color:var(--st-critical)" }, fmt(n.failed))))] : null,
        flagged.length ? [h("div", { class: "k nm-k" }, "With findings"), flagged.map((n) => h("div", { class: "nm-row", onclick: () => select(cy.getElementById(`n:${n.id}`)) }, h("span", { class: "mono" }, nmShort(n.id, 30)), h("b", { style: "color:var(--st-serious)" }, fmt(n.flagged))))] : null,
        h("p", { class: "muted small" }, "Click an address or a link to see who, how and when.")));
      return;
    }
    if (el.isNode() && el.data("kind") === "host") { drawSide(); return; }
    if (el.isNode()) {
      const n = el.data("n");
      side.replaceChildren(h("div", {}, h("h3", { class: "mono" }, n.id), n.names ? h("div", { class: "muted" }, n.names) : null,
        kvs([["Scope", pill(n.scope || "?", SCOPE_CLS[n.scope] || "muted")], ["Events", fmt(n.events)], ["Inbound / outbound", `${fmt(n.inbound)} / ${fmt(n.outbound)}`],
          ["Failed", n.failed ? h("b", { style: "color:var(--st-critical)" }, fmt(n.failed)) : "0"], ["Rows with findings", n.flagged ? h("b", { style: "color:var(--st-serious)" }, fmt(n.flagged)) : "0"],
          ["First seen", (n.first || "").slice(0, 19)], ["Last seen", (n.last || "").slice(0, 19)], ["Ports", n.ports.join(", ")],
          n.scope === "public" ? ["Threat intel", tiCell(n.ti)] : null].filter(Boolean)),
        h("div", { class: "k nm-k" }, "Services"), list(n.services, "services"),
        n.accounts.length ? [h("div", { class: "k nm-k" }, "Accounts"), list(n.accounts, "accounts")] : null,
        n.processes.length ? [h("div", { class: "k nm-k" }, "Processes"), list(n.processes, "processes")] : null,
        h("div", { class: "drawer-actions", style: "margin-top:10px" },
          h("button", { onclick: () => showEvents({ remote: n.id, noise: 1 }, n.id) }, "Show events"),
          n.first ? h("a", { class: "btn ghost", href: `#/case/${cid}/timeline/${encodeURIComponent(n.first)}` }, "Timeline at first seen") : null,
          h("button", { class: "ghost", onclick: () => { st.q = n.id; load(); } }, "Only this address"))));
      return;
    }
    const e = el.data("e");
    side.replaceChildren(h("div", {}, h("h3", {}, `${e.service} · ${e.direction === "in" ? "inbound" : e.direction === "out" ? "outbound" : "local"}`),
      h("div", { class: "mono muted" }, e.direction === "in" ? `${e.remote} → ${data.host}` : `${data.host} → ${e.remote}`),
      kvs([["Events", fmt(e.events)], ["Failed", e.failed ? h("b", { style: "color:var(--st-critical)" }, fmt(e.failed)) : "0"],
        ["Rows with findings", e.flagged ? fmt(e.flagged) : "0"], ["First", (e.first || "").slice(0, 19)], ["Last", (e.last || "").slice(0, 19)]]),
      e.accounts.length ? [h("div", { class: "k nm-k" }, "Accounts"), list(e.accounts, "accounts")] : null,
      h("div", { class: "drawer-actions", style: "margin-top:10px" },
        h("button", { onclick: () => showEvents({ remote: e.remote, direction: e.direction, service: e.merged || e.service === "?" ? "" : e.service, noise: 1 }, `${e.remote} · ${e.service}`) }, "Show events"),
        e.first ? h("a", { class: "btn ghost", href: `#/case/${cid}/timeline/${encodeURIComponent(e.first)}` }, "Timeline at first") : null)));
  }

  function showEvents(filt, label) {
    const cell = h("div");
    eventsBox.hidden = false;
    eventsBox.replaceChildren(h("div", { class: "lhead" }, h("b", {}, `Events: ${label}`), h("span", { class: "spacer" }),
      h("button", { class: "ghost small", onclick: () => { eventsBox.hidden = true; } }, "Close")), cell);
    connEventsTable(cid, filt, cell);
    eventsBox.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function savePng() {
    if (!cy) return;
    const a = document.createElement("a");
    a.href = cy.png({ full: true, scale: 2, bg: nmVar("--bg", "#0f1318") });
    a.download = `network_map_${cid}.png`;
    a.click();
  }

  await load();
}
