/* Sungur: the IOC list of an investigation, and the dialog that adds to it (row panel, selected text, Toolbox, by hand).
 * Loaded before app.js; uses at call time h, api, jsend, main, crumbs, tabs, pill, flash, err, can, modal (users.js),
 * tiCell, tiCard (ti.js) and TB (toolbox.js). Values come from evidence: textContent only, and never a link. */
"use strict";

const IOC_VERDICT = { "": "from a marked item", suspicious: "suspicious", confirmed: "confirmed", benign: "not an IOC" };
const iocSelect = (options, value, title, onchange) => h("select", { title, onchange },
  options.map((o) => { const [v, label] = Array.isArray(o) ? o : [o, o]; return h("option", { value: v, selected: v === value }, label); }));
const iocTlp = (tlps, value, onchange) => iocSelect(tlps.map((t) => [t, `TLP:${t}`]), value, "TLP: who may see it", onchange);

/** Read text, show what was recognised, save the ticked ones. iid may be empty: then the investigation is chosen here.
 * source: {case, node, row} when the text comes from an evidence row. */
async function iocDialog(iid, text = "", source = null, done = () => {}) {
  const input = h("textarea", { rows: 5, class: "notes mono", style: "width:100%", spellcheck: "false", placeholder: "One per line, or any text. hxxp and [.] are fine." });
  input.value = text;
  const found = h("div", { style: "max-height:300px;overflow:auto;margin:8px 0" }), msg = h("div");
  const verdict = iocSelect([["suspicious", "suspicious"], ["confirmed", "confirmed"]], "suspicious", "Verdict");
  const tlp = iocTlp(["red", "amber+strict", "amber", "green", "clear"], "amber");
  const note = h("input", { type: "text", maxlength: 2000, placeholder: "Note (optional, stays with this case)", style: "flex:1;min-width:200px" });
  let picks = [], run = 0;
  const inv = iid ? null : h("select", { title: "Investigation", style: "width:100%;margin-bottom:8px", onchange: () => read() }, h("option", { value: "" }, "Choose the investigation…"));
  const target = () => iid || inv.value;
  const save = h("button", { class: "primary", disabled: true, onclick: async () => {
    save.disabled = true;
    try {
      const chosen = picks.filter((p) => p.tick.checked);
      const r = await jsend(`/api/iocs/${target()}`, { iocs: chosen.map((p) => ({ value: p.value, type: p.type.value })), verdict: verdict.value, tlp: tlp.value, note: note.value.trim() || null, source });
      close(); done(r, target());
    } catch (e) { err(msg, e); save.disabled = false; }
  } }, "Add");
  const check = () => { const n = picks.filter((p) => p.tick.checked).length; save.disabled = !n; save.textContent = n > 1 ? `Add ${n} IOCs` : "Add"; };

  async function read() {
    const mine = ++run;
    msg.replaceChildren();
    if (!input.value.trim() || !target()) { picks = []; found.replaceChildren(); check(); return; }
    let r;
    try { r = await jsend(`/api/iocs/${target()}/parse`, { text: input.value }); } catch (e) { if (mine === run) err(msg, e); return; }
    if (mine !== run) return;  // typed on since
    picks = [];
    found.replaceChildren(h("table", { class: "t" }, r.iocs.map((e) => {
      if (e.error) return h("tr", {}, h("td", {}), h("td", { class: "muted", style: "overflow-wrap:anywhere" }, e.value), h("td", { class: "muted small", colspan: 2 }, e.error));
      const p = { value: e.value, tick: h("input", { type: "checkbox", checked: true, "aria-label": `Add ${e.value}`, onchange: check }), type: iocSelect(r.types, e.type, "Type") };
      picks.push(p);
      return h("tr", {}, h("td", { style: "width:24px" }, p.tick), h("td", { class: "mono", style: "overflow-wrap:anywhere" }, e.value), h("td", {}, p.type),
        h("td", { class: "small" }, e.listed ? h("span", { class: "muted" }, "on the list already: verdict and TLP are changed") : null, e.warning ? h("div", { style: "color:var(--warn)" }, e.warning) : null));
    })));
    check();
  }
  let timer = null;
  input.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(read, 250); });
  const close = modal("Add IOCs", inv || "", input, found, h("div", { class: "frow", style: "gap:8px;flex-wrap:wrap" }, verdict, tlp, note), msg,
    h("div", { class: "frow", style: "margin-top:12px;justify-content:flex-end;gap:8px" }, h("button", { onclick: () => close() }, "Cancel"), save));
  if (inv) {
    try { inv.append(...(await api("/api/investigations")).map((i) => h("option", { value: i.id }, i.name))); } catch (e) { err(msg, e); }
  }
  read();
  if (!text) input.focus();
}

/** The investigation of the case that is open now, or "". */
const iocKnown = {};  // case id: investigation id, filled by app.js and the row panel
const iocCase = () => { const m = location.hash.match(/^#\/case\/([^/]+)/); return (m && iocKnown[m[1]]) || ""; };

function iocSaid(r) {
  const el = h("div", { class: "toast", role: "status" }, r.added ? `${r.added} IOC${r.added === 1 ? "" : "s"} added` : r.changed ? "Updated on the IOC list" : "Already on the IOC list");
  document.body.append(el);
  setTimeout(() => el.remove(), 2500);
}

/** Row panel: the indicators in this row, each with a button. Filled when the server has answered. */
function iocRowSection(cid, node, row) {
  const box = h("div", { class: "field", hidden: true });
  async function draw() {
    const d = await api(`/api/iocs/row/${cid}/${encodeURIComponent(node)}/${row}`);
    iocKnown[cid] = d.investigation;
    box.hidden = !d.iocs.length;
    const add = (e) => async (ev) => {
      ev.target.disabled = true;
      try { iocSaid(await jsend(`/api/iocs/${d.investigation}`, { iocs: [{ value: e.value, type: e.type }], source: { case: cid, node, row } })); await draw(); } catch (x) { ev.target.disabled = false; ev.target.title = x.message; ev.target.textContent = "failed"; }
    };
    box.replaceChildren(h("div", { class: "k" }, "IOCs in this row ", h("a", { href: `#/iocs/${d.investigation}`, class: "small" }, "open the list")),
      ...d.iocs.map((e) => h("div", { class: "frow", style: "gap:8px;margin:3px 0" }, h("span", { class: "mono small", style: "overflow-wrap:anywhere" }, e.value), h("span", { class: "muted small" }, e.type), h("div", { class: "spacer" }),
        e.listed ? pill(IOC_VERDICT[e.verdict], e.verdict === "confirmed" ? "bad" : e.verdict === "benign" ? "muted" : "warn") : can("analyst") ? h("button", { class: "small", onclick: add(e) }, "Add as IOC") : null)));
  }
  draw().catch(() => {});  // the panel is complete without it
  return box;
}

/** IOCs in the left menu: all investigations. With iid: the list of one, as opened from its card. */
async function iocPage(iid) {
  view = { name: "iocs" };
  setPoll(null);
  tabs(null, null, false);
  crumbs(h("span", {}, "›"), iid ? h("a", { href: "#/iocs", class: "muted" }, "IOCs") : h("b", {}, "IOCs"));
  await iocView(iid);
}

const IOC_SHOWN = 200, IOC_NO_HOST = "\n";  // no host has this name
const IOC_COMMON = 1000;  // rows; a value this common is often no indicator

/** The HX search term for an IOC: [field, value, operator]. HX writes registry hives in full, HKCU as HKEY_USERS and the user. */
const IOC_HX = {
  ip: (v) => ["Remote IP Address", v], domain: (v) => ["DNS Hostname", v], url: (v) => ["URL", v], md5: (v) => ["File MD5 Hash", v], sha1: (v) => ["File SHA1 Hash", v],
  sha256: (v) => ["File SHA256 Hash", v], filename: (v) => ["File Name", v], "file-path": (v) => ["File Full Path", v],
  regkey: (v) => ["Registry Key Full Path", v.replace(/^HKLM\\/i, "HKEY_LOCAL_MACHINE\\").replace(/^HKU\\/i, "HKEY_USERS\\").replace(/^(HKCU|HKEY_CURRENT_USER)\\/i, ""), "contains"],
};
const IOC_HX_MAX = 50;  // terms in one sweep, as in hxapi.py

/** Open the rows that contain an IOC: the one row, or the artifact filtered by this value. */
function iocOpen(e, s) {
  if (s.rows === 1) return openRow(s.case, s.node, s.row, s.label);
  gridState[s.node] = { offset: 0, limit: 100, sort: "", dir: "asc", q: "", ioc: e.value };
  location.hash = `#/case/${s.case}/evidence/${encodeURIComponent(s.node)}`;
}
const iocAll = {};  // filters of the page with all IOCs: still set when you come back from a row

/** The list itself: on its own page, and as a tab of a case. Without iid: all investigations. */
async function iocView(iid) {
  const mine = view, edit = can("analyst"), f = iid ? {} : iocAll;
  const msg = h("div"), box = h("div", {}, h("div", { class: "muted" }, h("span", { class: "spin" }), " Reading the marked items…"));
  main(h("div", { class: "page" }, h("h2", {}, "IOCs"), msg, box));
  const ticked = new Set(), id = (e) => `${e.investigation} ${e.key}`;
  const acts = h("div", { class: "frow", style: "gap:8px;flex-wrap:wrap;margin-bottom:10px" }), span = (iid ? 5 : 6) + (edit ? 1 : 0);
  const irisOn = iid && edit && (await api("/api/iris/settings").catch(() => ({}))).configured;
  const bar = h("div", { class: "frow", style: "gap:8px;flex-wrap:wrap;margin-bottom:10px" }), on = h("div"), off = h("div"), count = h("span", { class: "muted" });
  const busy = h("span", { class: "muted small", hidden: true }, h("span", { class: "spin" }), h("span", {}));
  let d, limit = IOC_SHOWN;

  const row = (e) => {
    const url = `/api/iocs/${e.investigation}`;
    const change = (g) => async () => {
      try { await jsend(url, { iocs: [{ value: e.value, type: e.type }], ...g() }); msg.replaceChildren(); await load(); } catch (x) { err(msg, x); }
    };
    const card = h("tr", { class: "iocmore", hidden: true }, h("td", { colspan: span }));
    const v = edit ? iocSelect(Object.entries(IOC_VERDICT).filter(([k]) => k || !e.verdict), e.verdict, "Verdict") : h("span", {}, IOC_VERDICT[e.verdict]);
    v.onchange = change(() => ({ verdict: v.value }));
    const t = edit ? iocTlp(d.tlps, e.tlp) : h("span", {}, `TLP:${e.tlp}`);
    t.style.maxWidth = "130px";
    t.onchange = change(() => ({ tlp: t.value, verdict: e.verdict || null }));
    const n = edit ? h("input", { type: "text", maxlength: 2000, value: e.note, placeholder: "note", style: "width:100%;min-width:80px" }) : h("span", {}, e.note);
    n.onchange = change(() => ({ note: n.value, verdict: e.verdict || null }));
    const rowsText = (k) => `${fmt(k)} row${k === 1 ? "" : "s"}`, total = e.seen.reduce((a, s) => a + s.rows, 0);
    const per = new Map(e.hosts.map((x) => [x, 0]));
    e.seen.forEach((s) => per.set(s.host, per.get(s.host) + s.rows));
    const where = h("tr", { class: "iocmore", hidden: true }, h("td", { colspan: span }, h("table", { class: "t" },
      h("tr", {}, ["Host", "Where", "Rows", "First (UTC)", "Last (UTC)"].map((x) => h("th", {}, x))),
      e.seen.map((s) => h("tr", {}, h("td", {}, s.host), h("td", {}, h("a", { href: `#/case/${s.case}/evidence/${encodeURIComponent(s.node)}`, onclick: (ev) => { ev.preventDefault(); iocOpen(e, s); } }, s.label)),
        h("td", { class: "num" }, fmt(s.rows)), h("td", { style: "white-space:nowrap" }, s.first || ""), h("td", { style: "white-space:nowrap" }, s.last || ""))))));
    const lookup = ["ip", "md5", "sha1", "sha256"].includes(e.type);
    return [h("tr", {},
      edit ? h("td", { style: "width:20px;padding-right:0" }, e.verdict === "benign" ? null : h("input", { type: "checkbox", checked: ticked.has(id(e)), "aria-label": `Choose ${e.value}`,
        onchange: (ev) => { ticked[ev.target.checked ? "add" : "delete"](id(e)); buttons(); } })) : null,
      h("td", { style: iid ? "min-width:200px" : "min-width:150px" }, h("div", { class: "mono", style: "overflow-wrap:anywhere" }, e.value), h("span", { class: "muted small" }, e.type), " ",
        h("button", { class: "ghost small", title: "Copy, defanged", onclick: () => navigator.clipboard && navigator.clipboard.writeText(["ip", "domain", "url", "email"].includes(e.type) ? TB.defang(e.value) : e.value) }, "Copy"),
        e.warning ? h("div", { class: "small", style: "color:var(--warn)" }, `${e.warning}: not sent to IRIS unless you tick it`) : null,
        e.also.length ? h("div", { class: "muted small" }, "also in ", e.also.slice(0, 5).map((x, i) => [i ? ", " : "", h("a", { href: `#/iocs/${x.id}` }, x.name), x.verdict === "suspicious" || !x.verdict ? "" : ` (${IOC_VERDICT[x.verdict]})`]),
          e.also.length > 5 ? ` and ${e.also.length - 5} more` : "") : null),
      iid ? null : h("td", { style: "min-width:90px" }, h("a", { href: `#/iocs/${e.investigation}`, title: "The IOC list of this case" }, e.case)),
      h("td", {}, h("div", { style: "margin-bottom:4px" }, v), t),
      h("td", { class: "small", style: "min-width:120px" }, [...per].slice(0, 5).map(([x, k]) => h("div", {}, x, k ? h("span", { class: "muted" }, ` ${rowsText(k)}`) : null)),
        per.size > 5 ? h("div", { class: "muted" }, `and ${per.size - 5} more hosts`) : null,
        per.size ? null : h("div", { class: "muted" }, e.verdict === "benign" ? "" : d.searching ? "searching…" : "not found on a host"),
        total >= IOC_COMMON ? h("div", { style: "color:var(--warn)" }, "very common: is it really an IOC?") : null,
        e.seen.length ? h("button", { class: "ghost small", title: "Artifacts, number of rows, first and last time", onclick: () => { where.hidden = !where.hidden; } }, "Show where") : null,
        e.source.slice(0, 5).map((s) => h("div", { class: "muted" }, "from ", s.open ? h("a", { href: `#/case/${s.case}/evidence/${encodeURIComponent(s.node)}`, onclick: (ev) => { ev.preventDefault(); openRow(s.case, s.node, s.row, s.label); } }, `${s.label}, row ${s.row}`) : `${s.label}, row ${s.row}`)),
        e.source.length > 5 ? h("div", { class: "muted" }, `and ${e.source.length - 5} more rows`) : null),
      h("td", {}, n),
      h("td", {}, lookup ? h("button", { class: "ghost small", style: "text-align:left;max-width:140px", title: "Threat intel, and where else Sungur has seen it", onclick: () => { card.hidden = !card.hidden; if (!card.hidden && !card.firstChild.firstChild) tiCard(e.value, "", (() => { const b = h("div", { class: "ticard" }); card.firstChild.append(b); return b; })()); } }, e.ti ? tiCell(e.ti) : "Threat intel") : null,
        edit && e.id ? h("button", { class: "ghost danger small", title: e.found ? "Back to what was found: it stays on the list, because a marked item has it" : "Remove from the list", onclick: async () => {
          try { await api(`${url}/${e.id}`, { method: "DELETE" }); await load(); } catch (x) { err(msg, x); }
        } }, e.found ? "Reset" : "Remove") : null)), where, card];
  };
  const table = (list) => h("div", { style: "overflow-x:auto" }, h("table", { class: "t" },
    h("tr", {}, [...(edit ? [""] : []), "Value", ...(iid ? [] : ["Case"]), "Verdict and TLP", "Seen in", "Note", ""].map((x) => h("th", {}, x))), list.slice(0, limit).map(row)),
  list.length > limit ? h("button", { onclick: () => { limit += IOC_SHOWN; rows(); } }, `Show more (${(list.length - limit).toLocaleString("en-US")} left)`) : null);

  const filters = { case: (e) => [[e.investigation, e.case]], host: (e) => (e.hosts.length ? e.hosts.map((x) => [x, x]) : [[IOC_NO_HOST, "not found on a host"]]),
    type: (e) => [[e.type, e.type]], verdict: (e) => (e.verdict === "benign" ? [] : [[e.verdict || "marked", IOC_VERDICT[e.verdict]]]) };
  const text = (n) => `${n.toLocaleString("en-US")} IOC${n === 1 ? "" : "s"}`;
  let good = [];
  /** The buttons work on the ticked IOCs that the filters show, or on all of them when none is ticked. */
  function buttons() {
    const some = good.filter((e) => ticked.has(id(e))), use = some.length ? some : good;
    const look = use.filter((e) => ["ip", "md5", "sha1", "sha256"].includes(e.type) && !e.warning && e.tlp !== "red");
    const terms = new Map(use.filter((e) => IOC_HX[e.type]).map((e) => { const t = IOC_HX[e.type](e.value); return [t.join("\n"), t]; }));
    const all = h("input", { type: "checkbox", checked: some.length > 0 && some.length === good.length, onchange: (ev) => { good.forEach((e) => ticked[ev.target.checked ? "add" : "delete"](id(e))); rows(); } });
    all.indeterminate = some.length > 0 && some.length < good.length;
    acts.replaceChildren(...(!good.length ? [] : [
      edit ? h("label", { class: "small" }, all, some.length ? `${some.length} ticked` : "Tick all") : null,
      edit ? h("button", { class: "small", disabled: !d.keyed || !!d.job || !look.length, onclick: async (ev) => {
        ev.target.disabled = true;
        try {
          const r = await jsend("/api/iocs/lookup", { investigation: iid || "", values: look.map((e) => e.value) });
          await load();
          flash(msg, r.existing ? "A lookup is running already." : !r.queued ? "All of them were looked up less than a week ago." : `${text(r.queued)} queued for lookup.${r.recent ? ` ${text(r.recent)} answered less than a week ago.` : ""}${r.over_cap ? ` ${text(r.over_cap)} over the bulk limit in Settings: start again when this is done.` : ""}`);
        } catch (x) { err(msg, x); buttons(); }
      }, title: !d.keyed ? "Add a key on Administration > Settings first" : `Asks VirusTotal and AbuseIPDB. Only public IPs and hashes are sent, nothing with TLP:red.${look.length < use.length ? ` ${use.length - look.length} of ${use.length} are left out.` : ""}` }, `Look up threat intel (${look.length})`) : null,
      edit && d.hx ? h("button", { class: "small", disabled: !terms.size, title: "Opens a new HX sweep with these IOCs. You choose the tenants and start it there.", onclick: () => {
        if (terms.size > IOC_HX_MAX) { flash(msg, `One sweep takes ${IOC_HX_MAX} IOCs at most, these are ${terms.size}. Tick or filter fewer.`, "warn"); return; }
        const cases = [...new Set(use.map((e) => e.case))], quiet = use.some((e) => d.restricted.includes(e.investigation));  // everybody sees sweeps
        hxSweepWith = { name: quiet ? "IOCs" : `IOCs: ${cases.length === 1 ? cases[0] : `${cases.length} cases`}`, terms: [...terms.values()] };
        location.hash = "#/hx/sweeps";
      } }, `Sweep in HX (${terms.size})`) : null,
      h("button", { class: "small", title: "The IOCs with verdict, hosts, times and threat intel. Values are not defanged.", onclick: () => {
        const times = (e, k) => e.seen.map((s) => s[k]).filter(Boolean).sort();
        csvSave(`iocs_${iid ? d.name : "all_cases"}`, ["value", "type", "verdict", "tlp", "case", "hosts", "rows", "first_utc", "last_utc", "threat_intel", "virustotal", "abuseipdb_percent", "also_in", "note", "added_by"],
          use.map((e) => [e.value, e.type, IOC_VERDICT[e.verdict], e.tlp, e.case, e.hosts.join(" | "), e.seen.reduce((a, s) => a + s.rows, 0), times(e, "first")[0], times(e, "last").pop(),
            e.ti && TI_VLBL[e.ti.verdict], e.ti && e.ti.vt, e.ti && e.ti.abuse, e.also.map((x) => x.name).join(" | "), e.note, e.created_by]));
      } }, `Export CSV (${use.length})`)]).filter(Boolean));
  }

  function rows() {
    const q = (f.q || "").trim().toLowerCase(), raw = TB.refang(q);  // a defanged value finds the real one
    const hits = d.iocs.filter((e) => Object.entries(filters).every(([k, of]) => !f[k] || of(e).some(([x]) => x === f[k]))
      && (!q || [e.value, e.note, e.case, ...e.hosts].some((x) => { const s = x.toLowerCase(); return s.includes(q) || s.includes(raw); })));
    good = hits.filter((e) => e.verdict !== "benign");
    const bad = hits.filter((e) => e.verdict === "benign");
    const all = d.iocs.filter((e) => e.verdict !== "benign").length, wasOpen = !!off.querySelector("details[open]");
    count.textContent = `${good.length === all ? "" : `${good.length} of `}${all} IOC${all === 1 ? "" : "s"}`;
    on.replaceChildren(good.length ? table(good) : h("div", { class: "muted" }, all ? "No IOC matches the filters." : "No IOCs yet."));
    off.replaceChildren(bad.length ? h("details", { class: "card", open: wasOpen }, h("summary", { style: "cursor:pointer" }, `Not an IOC (${bad.length}): kept out of IRIS`), table(bad)) : "");
    buttons();
  }
  function selects() {
    const pick = (k, all) => {
      const o = new Map(d.iocs.flatMap(filters[k]));
      if (!o.has(f[k])) f[k] = "";  // gone since
      return o.size > 1 || !iid ? iocSelect([["", all], ...[...o].sort((a, b) => a[1].localeCompare(b[1]))], f[k], all, (ev) => { f[k] = ev.target.value; limit = IOC_SHOWN; rows(); }) : null;
    };
    bar.replaceChildren(...(d.iocs.length > 1 ? [search, iid ? null : pick("case", "All cases"), pick("host", "All hosts"), pick("type", "All types"), pick("verdict", "All verdicts")] : []).filter(Boolean));
  }
  // Results come in while the search runs. Not while someone types or reads something opened here.
  let timer = null;
  function again() {
    clearTimeout(timer);
    timer = setTimeout(() => {
      if (view !== mine) return;
      const a = document.activeElement;
      if (document.querySelector(".modal-bg") || (box.contains(a) && a.matches("table input:not([type=checkbox]), table select")) || box.querySelector(".iocmore:not([hidden])")) again();
      else load().catch(again);
    }, 3000);
  }
  const search = h("input", { type: "text", placeholder: "Search value, host or note…", "aria-label": "Search", style: "flex:1;min-width:180px", value: f.q || "", oninput: (ev) => { f.q = ev.target.value; limit = IOC_SHOWN; rows(); } });

  async function load() {
    const n = await api(iid ? `/api/iocs/${iid}` : "/api/iocs");
    if (view !== mine) return;
    d = n;
    if (d.failed && d.failed.length) flash(msg, `Could not read: ${d.failed.join(", ")}. Try again in a moment, or parse these cases again.`, "warn");
    busy.hidden = !d.searching && !d.job;
    busy.lastChild.replaceChildren(d.searching ? ` Searching ${d.searching} collection${d.searching === 1 ? "" : "s"} for IOCs…` : "",
      ...(d.job ? [` Threat intel ${d.job.done} of ${d.job.total} · ${d.job.message} `,
        edit ? h("button", { class: "ghost small", onclick: async () => { try { await api(`/api/ti/jobs/${d.job.id}`, { method: "DELETE" }); await load(); } catch (x) { err(msg, x); } } }, "Cancel") : ""] : []));
    if (d.searching || d.job) again();
    selects();
    rows();
    return true;
  }
  try {
    if (!(await load())) return;
    box.replaceChildren(h("div", { class: "card", style: "margin-bottom:14px" },
      h("div", { class: "frow", style: "margin-bottom:8px;gap:8px;flex-wrap:wrap" }, h("b", {}, iid ? d.name : "All cases"), count, busy, h("div", { class: "spacer" }),
        irisOn ? h("a", { class: "btn ghost", href: `#/iris/${iid}` }, d.iris ? "Update IRIS" : "Send to IRIS") : null,
        edit ? h("button", { class: "primary", onclick: () => iocDialog(iid || "", "", null, (r) => { iocSaid(r); load().catch((x) => err(msg, x)); }) }, "Add IOCs") : null),
      h("p", { class: "muted" }, "File hashes, public IPs and domains in items marked suspicious or confirmed are listed by themselves. Set those that are harmless to \"not an IOC\". You can also add one from the panel of an evidence row, from selected text there, or from the Toolbox. Sungur searches all collections of the case for each IOC."),
      bar, acts, on), off);
  } catch (e) { box.replaceChildren(); err(msg, e); }
}
