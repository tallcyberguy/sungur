/* Sungur: the pages of an investigation, all its hosts together: overview, findings by rule, timeline (timelineView in app.js),
 * search, connections between computers, conclusions (conclusions.js), IOCs (ioc.js). Uses the helpers of app.js at call time. */
"use strict";

const HOST_COLORS = ["--s1", "--s2", "--s3", "--s4", "--s7", "--s5", "--s6", "--s8"];
const hostDot = (i) => h("span", { class: "hostdot", style: `background:var(${HOST_COLORS[i % HOST_COLORS.length]}, var(--accent))` });
const invUrl = (iid, tab, arg) => `#/inv/${iid}/${tab || "overview"}${arg ? `/${encodeURIComponent(arg)}` : ""}`;

async function invPage(iid, tab, arg) {
  $("#tenantSel").hidden = true;
  setPoll(null);
  view = { name: `inv-${tab}`, cid: "" };
  const inv = await api(`/api/investigations/${iid}`);
  crumbs(h("span", {}, "›"), h("a", { href: "#/", class: "muted" }, "Cases"), h("span", {}, "›"), h("b", {}, inv.name),
    inv.record.number ? h("span", { class: "mono small muted", style: "white-space:nowrap" }, inv.record.number) : null, lockPill(inv.record), shutPill(inv.status === "closed"));
  const t = $("#tabs");
  t.hidden = false;
  t.replaceChildren(...[["overview", "Overview"], ["tasks", "Tasks"], ["response", "Response"], ["findings", "Findings"], ["timeline", "Timeline"], ["search", "Search"], ["connections", "Connections"], ["conclusions", "Conclusions"], ["iocs", "IOCs"], ["custody", "Custody"], ["report", "Report"]]
    .map(([k, l]) => h("a", { href: invUrl(iid, k), class: k === tab ? "active" : "" }, l)));
  if (tab === "timeline") return timelineView("", arg, inv);
  if (tab === "tasks") return invTasks(inv);
  if (tab === "response") return invResponse(inv);
  if (tab === "findings") return invFindings(inv);
  if (tab === "search") return invSearch(inv, arg);
  if (tab === "connections") return invConnections(inv, arg);
  if (tab === "conclusions") return invConclusions(inv);
  if (tab === "iocs") return iocView(iid);
  if (tab === "custody") return invCustody(inv);
  if (tab === "report") return invReport(inv);
  return invOverview(inv);
}

const invBusy = (inv) => inv.comparing || inv.hosts.some((x) => x.cases.some((c) => ["queued", "running"].includes(c.status)));
const collName = (c) => `${SOURCE_LABEL[c.source_format] || c.source_format} · ${collectedAt(c.collected) || c.zip_name}`;

function invOverview(inv) {
  const box = h("div"), notes = h("textarea", { class: "notes", rows: 2, placeholder: "Investigation notes (scope, ticket, contacts)…", readonly: inv.status === "closed" || !can("analyst"),
    onchange: (e) => jsend(`/api/investigations/${inv.id}`, { notes: e.target.value }, "PATCH") });
  notes.value = inv.notes || "";
  function draw() {
    const all = inv.hosts.flatMap((x) => x.cases);
    const sum = (k) => all.reduce((a, c) => a + (((c.summary || {}).levels || {})[k] || 0), 0);
    box.replaceChildren(
      h("div", { class: "kpis" }, kpi(fmt(inv.hosts.length), "Hosts"), kpi(fmt(all.length), "Collections"),
        kpi(fmt(sum("critical")), "Critical findings", sum("critical") ? "var(--bad)" : null), kpi(fmt(sum("high")), "High findings", sum("high") ? "var(--warn)" : null),
        kpi(fmt(all.reduce((a, c) => a + (c.timeline ? c.timeline.rows - c.timeline.repeated : 0), 0)), "Timeline rows")),
      inv.failed.length ? h("div", { class: "banner warn" }, `Could not read: ${inv.failed.join(", ")}`) : "",
      inv.comparing ? h("div", { class: "muted small", style: "margin-bottom:8px" }, h("span", { class: "spin" }), " Comparing the collections of the same host…") : "",
      h("div", { class: "card" }, h("h3", {}, "Hosts and collections"), h("table", { class: "t" },
        h("tr", {}, ["Host", "Collection", "Findings", "First and last finding, medium or higher (UTC)", "Timeline rows", "Host notes"].map((x) => h("th", {}, x))),
        inv.hosts.map((x, i) => x.cases.map((c, n) => {
          const lv = (c.summary || {}).levels || {}, t = c.timeline;
          return h("tr", { class: `click ${n < x.cases.length - 1 ? "samehost" : ""}`, onclick: () => { location.hash = `#/case/${c.id}/overview`; } },
            h("td", {}, n ? h("span", { class: "muted small" }, "same host") : [hostDot(i), h("b", {}, x.name)]),
            h("td", {}, collName(c), h("div", { class: "muted small ellip", style: "max-width:220px", title: c.zip_name }, c.zip_name),
              c.status === "done" ? null : pill(c.status, STATUS_PILL[c.status] || "muted")),
            h("td", {}, h("span", { class: "lvls" }, ["critical", "high", "medium"].map((l) => (lv[l] ? h("span", {}, lvl(l), " ", fmt(lv[l]), " ") : null)))),
            h("td", { class: "small" }, t && t.first ? [t.first.slice(0, 19), h("br"), t.last.slice(0, 19)] : ""),
            h("td", { class: "small" }, t ? fmt(t.rows) : "",
              t && t.repeated ? h("div", { class: "muted" }, `${fmt(t.repeated)} also in a newer collection`) : null,
              t && t.new != null ? h("div", {}, `${fmt(t.new)} new since the last collection`) : null),
            h("td", { class: "muted small ellip", style: "max-width:200px" }, c.notes || ""));
        })))));
  }
  main(h("div", { class: "page" }, caseCardOf(inv), caseAlertsCard(inv), box, h("div", { class: "card", style: "margin-top:12px" }, h("h3", {}, "Notes"), notes)));
  draw();
  if (invBusy(inv)) setPoll(async () => {
    const n = await api(`/api/investigations/${inv.id}`);
    if (view.name !== "inv-overview") return;
    inv = n;
    draw();
    if (!invBusy(inv)) setPoll(null);
  }, 3000);
}

/* ---------------- findings: every rule with the hosts it hit ---------------- */
const spreadState = {};
const SPREAD_SORT = { level: "highest severity first", most: "on most hosts first", fewest: "on fewest hosts first", first: "earliest first" };

async function invFindings(inv) {
  const st = spreadState[inv.id] || (spreadState[inv.id] = { levels: new Set(["critical", "high", "medium"]), sources: new Set(), q: "", sup: false, sort: "level", several: false, open: null, host: null });
  const bar = h("div", { class: "fbar" }), chips = h("div"), list = h("div", { class: "card", style: "padding:0" }), mine = view, edit = can("analyst");
  const at = new Map(inv.hosts.map((x, i) => [x.id, i])), collection = new Map(inv.hosts.flatMap((x) => x.cases.map((c) => [c.id, c])));
  main(h("div", { class: "page wide" }, bar, chips, list));
  let timer = null, asked = 0, d = null;
  const flip = (set, k) => { set.has(k) ? set.delete(k) : set.add(k); load(); };
  bar.append(h("div", { class: "frow" },
    h("input", { type: "search", placeholder: "Filter title, summary, MITRE…", value: st.q, oninput: (e) => { st.q = e.target.value; clearTimeout(timer); timer = setTimeout(load, 300); } }),
    h("select", { title: "Order", onchange: (e) => { st.sort = e.target.value; draw(); } }, Object.entries(SPREAD_SORT).map(([k, l]) => h("option", { value: k, selected: k === st.sort }, l))),
    inv.hosts.length > 1 ? h("label", { class: "muted" }, h("input", { type: "checkbox", checked: st.several, onchange: (e) => { st.several = e.target.checked; draw(); } }), " only on several hosts") : null,
    h("label", { class: "muted" }, h("input", { type: "checkbox", checked: st.sup, onchange: (e) => { st.sup = e.target.checked; load(); } }), " show suppressed")));
  async function suppress(g) {
    await Promise.all([...collection.keys()].map((id) => jsend(`/api/cases/${id}/findings/suppress`, { source: g.source, title: g.title, suppressed: !g.suppressed })));
    load();
  }
  async function load() {
    const n = ++asked;
    if (!d) list.replaceChildren(h("div", { class: "muted", style: "padding:14px" }, h("span", { class: "spin" }), " Reading the findings of all hosts…"));
    let r;
    try { r = await api(`/api/investigations/${inv.id}/findings?${new URLSearchParams({ levels: [...st.levels].join(","), sources: [...st.sources].join(","), q: st.q, suppressed: st.sup ? 1 : 0 })}`); }
    catch (e) { if (n === asked) err(list, e); return; }
    if (n !== asked || view !== mine) return;
    d = r;
    draw();
  }
  function draw() {
    if (!d) return;
    chips.replaceChildren(
      d.failed.length ? h("div", { class: "banner warn" }, `Could not read: ${d.failed.join(", ")}`) : "",
      h("div", { class: "chips" }, LEVELS.map((l) => h("span", { class: `chip ${st.levels.has(l) ? "on" : ""}`, onclick: () => flip(st.levels, l) }, lvl(l), " ", fmt(d.by_level[l] || 0)))),
      h("div", { class: "chips" }, Object.entries(d.by_source).sort((a, b) => b[1] - a[1]).map(([s, n]) => h("span", { class: `chip ${st.sources.has(s) ? "on" : ""}`, onclick: () => flip(st.sources, s) },
        SRC_LABEL[s] || s, h("span", { class: "muted" }, ` ${fmt(n)}`)))),
      d.hidden ? h("div", { class: "muted small", style: "margin-bottom:8px" }, `${fmt(d.hidden)} suppressed hits are hidden.`) : "");
    const by = { level: () => 0, most: (a, b) => b.hosts.length - a.hosts.length, fewest: (a, b) => a.hosts.length - b.hosts.length, first: (a, b) => (a.first || "9").localeCompare(b.first || "9") }[st.sort];
    const rules = d.groups.filter((g) => !st.several || g.hosts.length > 1).sort(by), cols = edit ? 6 : 5;  // the order for "level" is the server's
    list.replaceChildren(
      h("div", { class: "lhead" }, h("b", {}, `${fmt(rules.length)} rule${rules.length === 1 ? "" : "s"}`), h("span", { class: "muted" }, ` · ${fmt(rules.reduce((a, g) => a + g.count, 0))} hits on ${fmt(new Set(rules.flatMap((g) => g.hosts.map((x) => x.id))).size)} of ${fmt(d.hosts)} hosts`,
        d.rules > d.groups.length ? ` · only the first ${fmt(d.groups.length)} of ${fmt(d.rules)} rules are shown` : "")),
      rules.length ? h("table", { class: "g fg" }, h("tr", {}, ["Level", "Rule", "Hosts", "Hits", "First and last (UTC)", ...(edit ? [""] : [])].map((x) => h("th", {}, x))),
        rules.map((g) => {
          const key = `${g.source}||${g.title}||${g.level}`, open = st.open === key;
          const names = g.hosts.map((x) => `${x.host}: ${fmt(x.hits)}`);
          return [h("tr", { class: `${st.sup && g.suppressed ? "supp" : ""} ${open ? "sel" : ""}`, onclick: () => { st.open = open ? null : key; st.host = null; draw(); } },
            h("td", {}, lvl(g.level)),
            h("td", { class: "wrap", style: "min-width:240px" }, h("div", {}, g.title), h("div", { class: "muted small" }, [SRC_LABEL[g.source] || SRC_LABEL[g.source.split(":")[0]] || g.source, g.mitre, g.author && `by ${g.author}`].filter(Boolean).join(" · "))),
            h("td", { class: "spread", title: names.slice(0, 30).join("\n") }, h("b", {}, `${g.hosts.length} of ${d.hosts}`),
              g.hosts.length < 3 ? g.hosts.map((x) => h("div", { class: "small" }, hostDot(at.get(x.id) || 0), x.host)) : h("div", {}, g.hosts.slice(0, 12).map((x) => hostDot(at.get(x.id) || 0)), g.hosts.length > 12 ? h("span", { class: "muted small" }, `+${g.hosts.length - 12}`) : null)),
            h("td", { class: "num" }, fmt(g.count)), h("td", { class: "ts" }, (g.first || "").slice(0, 19), h("br"), (g.last || "").slice(0, 19)),
            edit ? h("td", {}, h("button", { class: "ghost small", title: g.suppressed ? "Show this rule again on all hosts" : "Hide this rule on all hosts of this case", onclick: (e) => { e.stopPropagation(); suppress(g); } }, st.sup && g.suppressed ? "Unsuppress" : "Suppress")) : null),
          open ? h("tr", { class: "hitsrow" }, h("td", { colspan: cols, class: "hits" }, h("table", { class: "g" },
            h("tr", {}, ["Host", "Collection", "Hits", "First", "Last"].map((x) => h("th", {}, x))),
            [...g.hosts].sort((a, b) => (a.first || "9").localeCompare(b.first || "9")).map((x) => x.cases.map((c, i) => {
              const box = st.host === c.id ? h("td", { colspan: 5 }) : null;
              if (box) hitsTable(c.id, g, box).catch((e) => err(box, e));
              return [h("tr", { class: box ? "sel" : "", title: "Show the hits on this host", onclick: (e) => { e.stopPropagation(); st.host = box ? null : c.id; draw(); } },
                h("td", {}, i ? "" : [hostDot(at.get(x.id) || 0), h("b", {}, x.host)]), h("td", { class: "muted" }, collection.has(c.id) ? collName(collection.get(c.id)) : ""),
                h("td", { class: "num" }, fmt(c.hits)), h("td", { class: "ts" }, (c.first || "").slice(0, 19)), h("td", { class: "ts" }, (c.last || "").slice(0, 19))),
              box ? h("tr", { class: "hitsrow" }, box) : null];
            }))),
            g.hosts.some((x) => x.cases.length > 1) ? h("div", { class: "muted small", style: "padding:6px 8px" }, `A hit that two collections of one host share counts once in the total of ${fmt(g.count)}.`) : null)) : null];
        })) : h("div", { class: "muted", style: "padding:14px" }, "No findings match the filters."));
  }
  await load();
}

/* ---------------- search: one value in every artifact of every host ---------------- */
const searchState = {};

async function invSearch(inv, arg) {
  const st = searchState[inv.id] || (searchState[inv.id] = { q: "", match: "", got: null, open: new Set() }), mine = view;
  const at = new Map(inv.hosts.map((x, i) => [x.id, i]));
  const field = h("input", { type: "search", class: "mono", style: "width:460px", maxlength: 1000, placeholder: "Hash, IP address, account, file name or text…", value: arg || st.q });
  const match = h("select", { title: "How the value has to match" }, [["", "match: automatic"], ["part", "part of a text"], ["whole", "whole value only"]].map(([v, l]) => h("option", { value: v, selected: v === st.match }, l)));
  const note = h("div", { class: "muted small", style: "margin:8px 0 10px" }), box = h("div");
  const go = () => {
    const q = field.value.trim();
    st.match = match.value;
    if (!q) return;
    if (invUrl(inv.id, "search", q) === location.hash) run(q); else { st.got = null; location.hash = invUrl(inv.id, "search", q); }
  };
  match.addEventListener("change", go);
  main(h("div", { class: "page wide" }, h("form", { class: "fbar", onsubmit: (e) => { e.preventDefault(); go(); } }, h("div", { class: "frow" }, field, match, h("button", { type: "submit" }, "Search all hosts"))), note, box));
  const cases = inv.hosts.flatMap((x) => x.cases.map((c) => ({ host: x, c })));

  /** Each collection is asked by itself, three at a time: hosts fill in as the answers come. */
  async function run(q) {
    const got = st.got = { q, match: st.match, answers: new Map(), whole: null }, todo = cases.map((x) => x.c.id);
    st.q = q;
    st.open.clear();
    draw();
    const worker = async () => {
      while (todo.length && st.got === got && view === mine) {
        const id = todo.shift();
        let r;
        try { r = await api(`/api/cases/${id}/search?${new URLSearchParams({ q, match: got.match })}`); got.whole = r.whole; got.value = r.value; } catch (e) { r = { error: e.message || String(e), hits: [] }; }
        got.answers.set(id, r);
        if (st.got === got && view === mine) draw();
      }
    };
    await Promise.all([worker(), worker(), worker()]);
  }
  function openHits(got, cid, x) {
    if (x.rows === 1) return openRow(cid, x.node, x.row, x.label);
    gridState[x.node] = { offset: 0, limit: 100, sort: "", dir: "asc", q: "", ioc: got.value, part: !got.whole, found: true };
    location.hash = `#/case/${cid}/evidence/${encodeURIComponent(x.node)}`;
  }
  function draw() {
    const got = st.got, short = (t) => (t || "").slice(0, 19);
    const hosts = inv.hosts.map((x) => {
      const mineHits = x.cases.flatMap((c) => ((got.answers.get(c.id) || {}).hits || []).map((y) => ({ ...y, c })));
      const times = (k) => mineHits.map((y) => y[k]).filter(Boolean).sort();
      return { x, hits: mineHits, rows: mineHits.reduce((a, y) => a + y.rows, 0), first: times("first")[0], last: times("last").pop(),
        left: x.cases.filter((c) => !got.answers.has(c.id)).length, errors: x.cases.map((c) => (got.answers.get(c.id) || {}).error).filter(Boolean) };
    }).sort((a, b) => (!a.rows - !b.rows) || (a.first || "9").localeCompare(b.first || "9") || a.x.name.localeCompare(b.x.name));
    const found = hosts.filter((x) => x.rows).length, left = cases.length - got.answers.size;
    const wrong = [...got.answers.values()].map((r) => r.error).filter(Boolean);
    if (wrong.length === cases.length) { note.replaceChildren(); box.replaceChildren(h("div", { class: "banner warn" }, wrong[0])); return; }
    note.replaceChildren(left ? h("span", {}, h("span", { class: "spin" }), ` ${got.answers.size} of ${cases.length} collections searched… `) : "",
      h("b", {}, `On ${fmt(found)} of ${fmt(inv.hosts.length)} hosts. `),
      got.whole === null ? "" : got.whole ? `“${got.value}” as a whole value: not inside a longer one. ` : `“${got.value}” anywhere in a text, upper and lower case alike. `, "The host with the earliest time is first. All times are UTC.");
    box.replaceChildren(h("div", { class: "card", style: "padding:0;overflow-x:auto" }, h("table", { class: "g fg" },
      h("tr", {}, ["Host", "First seen", "Last seen", "Rows", "Earliest row"].map((x) => h("th", {}, x))),
      hosts.map(({ x, hits, rows, first, last, left: open, errors }) => {
        const more = st.open.has(x.id), top = hits.filter((y) => y.first === first)[0];
        return [h("tr", { class: `${more ? "sel" : ""} ${rows ? "" : "dim"}`, onclick: () => { if (!rows) return; more ? st.open.delete(x.id) : st.open.add(x.id); draw(); } },
          h("td", { class: "nowrap" }, hostDot(at.get(x.id)), h("b", {}, x.name)),
          h("td", { class: "ts" }, short(first)), h("td", { class: "ts" }, short(last)),
          h("td", { class: "num" }, open ? h("span", { class: "spin" }) : errors.length ? h("span", { style: "color:var(--warn)", title: errors.join("\n") }, "not readable") : rows ? fmt(rows) : "not found"),
          h("td", { class: "wrap" }, first ? h("div", { class: "small ellip2" }, h("span", { class: "muted" }, `${top.label}: `), top.text) : rows ? h("span", { class: "muted small" }, "only in artifacts without a time") : "")),
        more ? h("tr", { class: "hitsrow" }, h("td", { colspan: 5, class: "hits" }, h("table", { class: "g" },
          h("tr", {}, ["Artifact", x.cases.length > 1 ? "Collection" : null, "Rows", "First seen", "Last seen", ""].filter((t) => t !== null).map((t) => h("th", {}, t))),
          hits.map((y) => h("tr", { title: y.rows === 1 ? "Open the row" : "Open these rows", onclick: () => openHits(got, y.c.id, y) },
            h("td", {}, y.label), x.cases.length > 1 ? h("td", { class: "muted" }, collName(y.c)) : null, h("td", { class: "num" }, fmt(y.rows)),
            h("td", { class: "ts" }, short(y.first)), h("td", { class: "ts" }, short(y.last)),
            h("td", {}, y.first ? h("a", { href: invUrl(inv.id, "timeline", y.first), title: "Timeline of all hosts around the first time", onclick: (e) => e.stopPropagation() }, "timeline") : null)))),
          x.cases.length > 1 ? h("div", { class: "muted small", style: "padding:6px 8px" }, "Two collections of one host can hold the same rows, they are counted in each.") : null)) : null];
      }))));
  }
  if (arg && st.got && st.got.q === arg && st.got.match === st.match && st.got.answers.size === cases.length) draw();  // back from a row
  else if (arg) await run(arg);
  else {
    note.replaceChildren("Searches every artifact of every host, not only the timeline. An IP address has to match as a whole (10.0.0.1 is not in 10.0.0.12), everything else is also found inside a longer text. ");
    field.focus();
  }
}

/* ---------------- connections between computers ---------------- */
const jumpState = {};

async function invConnections(inv, who) {
  const st = jumpState[inv.id] || (jumpState[inv.id] = { user: "", q: "", service: "", start: "", end: "", failed: false, network: false, machines: false, inside: false, open: new Set() });
  if (who) { st.user = who.toLowerCase(); st.q = ""; }
  const bar = h("div", { class: "fbar" }), note = h("div", { class: "muted small", style: "margin-bottom:10px" }), title = h("h3");
  const people = h("div", { class: "card jumpusers" }), graph = h("div", { class: "jumpmap" }), rowsBox = h("div", { style: "overflow-x:auto" });
  main(h("div", { class: "page wide" }, bar, note, h("div", { class: "jumpwrap" }, people, h("div", { class: "card" }, title, graph)), h("div", { class: "card", style: "margin-top:12px" }, rowsBox)));
  let timer = null, d = null, cy = null, asked = 0;
  const index = new Map(inv.hosts.map((x, i) => [x.id, i]));
  const place = (k) => { const p = d.places[k]; return h("span", { class: "nowrap", title: p.names.join(", ") }, p.inside ? hostDot(index.get(k) || 0) : null, p.label, p.inside ? null : h("span", { class: "muted small" }, p.names.length ? ` (${p.names[0]})` : "")); };
  const pick = (u) => { st.user = st.user === u ? "" : u; st.open.clear(); load(); };

  function drawBar() {
    const text = (k, ph, width) => h("input", { type: "text", class: "mono", placeholder: ph, value: st[k], style: `width:${width}px`, onchange: (e) => { st[k] = e.target.value.trim(); load(); } });
    const box = (k, label, tip) => h("label", { class: "muted", title: tip || "" }, h("input", { type: "checkbox", checked: st[k], onchange: (e) => { st[k] = e.target.checked; load(); } }), ` ${label}`);
    bar.replaceChildren(
      h("div", { class: "frow" }, h("input", { type: "search", placeholder: "User, host or address…", value: st.q, style: "width:240px",
        oninput: (e) => { st.q = e.target.value; clearTimeout(timer); timer = setTimeout(load, 300); } }),
      text("start", "from (UTC)", 165), h("span", { class: "muted" }, "→"), text("end", "to (UTC)", 165),
      box("failed", "failed attempts"),
      box("network", "file shares and network logons", "SMB, RPC and logon type 3. On a domain controller these are mostly normal work."),
      box("machines", "computer and system accounts"),
      box("inside", "only between hosts of this case")),
      h("div", { class: "chips svc" }));
  }
  function drawServices() {
    const names = new Set([...Object.keys(d.services), ...(st.service ? [st.service] : [])]);
    bar.querySelector(".svc").replaceChildren(...[...names].sort((a, b) => (d.services[b] || 0) - (d.services[a] || 0)).map((s) => h("span", { class: `chip ${st.service === s ? "on" : ""}`,
      onclick: () => { st.service = st.service === s ? "" : s; load(); } }, s, h("span", { class: "muted" }, ` ${fmt(d.services[s] || 0)}`))));
  }
  function drawPeople() {
    people.replaceChildren(h("h3", {}, "Users"), d.users.length ? h("table", { class: "t" }, h("tr", {}, ["User", "To", "Jumps"].map((x) => h("th", {}, x))),
      d.users.map((u) => h("tr", { class: `click ${u.user === st.user && st.user ? "sel" : ""}`, title: `${fmt(u.hosts)} computers · ${fmtTs(u.first)} → ${fmtTs(u.last)} UTC`, onclick: () => (u.user ? pick(u.user) : null) },
        h("td", { style: "overflow-wrap:anywhere" }, u.user || h("span", { class: "muted" }, "not recorded")), h("td", { class: "num" }, fmt(u.hosts)), h("td", { class: "num" }, fmt(u.jumps))))) : h("div", { class: "muted" }, "None"));
  }
  /** Computers from left to right in the order they were reached; an arrow carries the numbers of its jumps. */
  function drawMap() {
    if (cy) { cy.destroy(); cy = null; }
    graph.hidden = !d.jumps.length || typeof cytoscape !== "function";
    if (graph.hidden) return;
    const depth = new Map(), ways = new Map(), rowsAt = [], p = nmPalette();
    for (const j of d.jumps) {
      if (!depth.has(j.from)) depth.set(j.from, 0);
      if (!depth.has(j.to)) depth.set(j.to, depth.get(j.from) + 1);
      const k = `${j.from}\n${j.to}`;
      if (!ways.has(k)) ways.set(k, []);
      ways.get(k).push(j);
    }
    const nodes = [...depth].map(([k, x]) => { const y = rowsAt[x] = (rowsAt[x] || 0) + 1; return { data: { id: k, label: nmShort(d.places[k].label, 18), color: d.places[k].inside ? nmVar(HOST_COLORS[(index.get(k) || 0) % HOST_COLORS.length], p.host) : p.other }, position: { x: x * 125, y: y * 70 + (x % 2) * 34 } }; });
    const edges = [...ways].map(([k, js]) => ({ data: { id: `e${k}`, source: js[0].from, target: js[0].to, n: js[0].n, failed: js.every((j) => j.result === "failed") ? 1 : 0,
      label: js.length > 4 ? `${js.slice(0, 3).map((j) => j.n).join(", ")} … ${js[js.length - 1].n}` : js.map((j) => j.n).join(", ") } }));
    graph.style.height = `${Math.min(420, Math.max(170, Math.max(...rowsAt.filter(Boolean)) * 70 + 90))}px`;
    cy = cytoscape({ container: graph, elements: [...nodes, ...edges], layout: { name: "preset", fit: true, padding: 34 }, maxZoom: 1.4, minZoom: 0.1, wheelSensitivity: 0.2, style: [
      { selector: "node", style: { width: 26, height: 26, shape: "round-rectangle", "background-color": "data(color)", label: "data(label)", color: p.text, "font-size": 12, "text-valign": "bottom", "text-margin-y": 5, "text-outline-color": p.panel, "text-outline-width": 2 } },
      { selector: "edge", style: { width: 2, "curve-style": "bezier", "control-point-step-size": 50, "line-color": p.remote, "target-arrow-color": p.remote, "target-arrow-shape": "triangle", label: "data(label)", color: p.text, "font-size": 11, "text-background-color": p.panel, "text-background-opacity": 1, "text-background-padding": 2 } },
      { selector: "edge[failed = 1]", style: { "line-color": p.failed, "target-arrow-color": p.failed, "line-style": "dashed" } }] });
    cy.on("tap", "edge", (e) => { st.open.add(e.target.data("n")); drawRows(); const tr = rowsBox.querySelector(`tr[data-n="${e.target.data("n")}"]`); if (tr) tr.scrollIntoView({ block: "center" }); });
  }
  const RESULT = { success: ["logged on", "ok"], connection: ["connected", "info"], failed: ["failed", "bad"] };
  function drawRows() {
    rowsBox.replaceChildren(d.jumps.length ? h("table", { class: "t" },
      h("tr", {}, ["#", "Time (UTC)", "From", "To", "Service", "Account", "Result", "Events"].map((x) => h("th", {}, x))),
      d.jumps.map((j) => {
        const open = st.open.has(j.n), via = j.via && d.jumps[j.via - 1];
        const tr = h("tr", { class: "click", "data-n": j.n, onclick: () => { open ? st.open.delete(j.n) : st.open.add(j.n); drawRows(); } },
          h("td", { class: "num" }, j.n), h("td", { class: "mono small nowrap" }, fmtTs(j.first)), h("td", {}, place(j.from), via ? h("div", { class: "small muted nowrap", title: "The user came to this computer with that jump" }, `after jump ${via.n}, ${span(j.first - via.first)}`) : null), h("td", {}, place(j.to)), h("td", {}, j.services.join(", ")),
          h("td", { class: "small", style: "overflow-wrap:anywhere;min-width:90px" }, j.accounts.length ? j.accounts.map((a) => h("div", {}, a)) : h("span", { class: "muted" }, "not recorded")), h("td", {}, pill(...RESULT[j.result])), h("td", { class: "num" }, fmt(j.count)));
        if (!open) return tr;
        return [tr, h("tr", {}, h("td", { colspan: 8 }, h("table", { class: "t" }, h("tr", {}, ["Recorded on", "First (UTC)", "Service", "Result", "Events", "Source", ""].map((x) => h("th", {}, x))),
          j.seen.map((s) => h("tr", {}, h("td", {}, s.host), h("td", { class: "mono small" }, fmtTs(s.first)), h("td", {}, s.service), h("td", {}, s.result), h("td", { class: "num" }, fmt(s.count)), h("td", { class: "muted small" }, s.source),
            h("td", {}, s.node ? h("button", { class: "small", onclick: () => openRow(s.case, s.node, s.row_id, `${s.host} · ${s.service}`) }, "Open first row") : null)))),
        h("a", { class: "btn small", href: invUrl(inv.id, "timeline", fmtTs(j.first)) }, "Timeline of all hosts around this time")))];
      })) : h("div", { class: "muted" }, "No jump matches."));
  }
  const span = (s) => (s < 90 ? `${Math.round(s)} s` : s < 5400 ? `${Math.round(s / 60)} min` : s < 172800 ? `${Math.round(s / 3600)} h` : `${Math.round(s / 86400)} days`);

  async function load() {
    const mine = ++asked, n = (k) => (st[k] ? 1 : 0);
    let r;
    try { r = await api(`/api/investigations/${inv.id}/connections?${new URLSearchParams({ user: st.user, q: st.q, service: st.service, start: st.start, end: st.end, failed: n("failed"), network: n("network"), machines: n("machines"), inside: n("inside") })}`); } catch (e) { if (mine === asked) err(note, e); return; }
    if (mine !== asked || !document.body.contains(rowsBox)) return;
    d = r;
    const jumpsText = `${fmt(d.total)} jump${d.total === 1 ? "" : "s"}`, ends = new Set(d.jumps.map((j) => j.to)).size;
    title.replaceChildren(st.user ? `${st.user}: ${jumpsText} to ${fmt(ends)} computer${ends === 1 ? "" : "s"}` : `All users: ${jumpsText}`,
      st.user ? h("button", { class: "ghost small", style: "margin-left:8px", onclick: () => pick(st.user) }, "All users") : "");
    note.replaceChildren("A jump is one session or logon from one computer to another. Events on both computers within 5 minutes count as one. Grey computers are not part of this case. ",
      [d.hidden.network && `${fmt(d.hidden.network)} by file share or network logon`, d.hidden.machines && `${fmt(d.hidden.machines)} by computer or system accounts`].filter(Boolean).join(" and ") + (d.hidden.network || d.hidden.machines ? " are hidden. " : ""),
      d.total > d.jumps.length ? h("b", {}, `Only the first ${fmt(d.jumps.length)} are shown: choose a user or a time range. `) : "",
      d.cut.length ? h("b", {}, `Too many events, only the earliest were read: ${d.cut.join(", ")}. Set a time range. `) : "",
      d.failed.length ? h("b", {}, `Could not read: ${d.failed.join(", ")}. `) : "");
    drawServices(); drawPeople(); drawRows(); drawMap();
  }
  drawBar();
  await load();
}
