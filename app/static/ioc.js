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

async function iocPage(iid) {
  view = { name: "iocs" };
  setPoll(null);
  tabs(null, null, false);
  crumbs(h("span", {}, "›"), h("a", { href: "#/", class: "muted" }, "Cases"), h("span", {}, "›"), h("b", {}, "IOCs"));
  const msg = h("div"), box = h("div", {}, h("div", { class: "muted" }, h("span", { class: "spin" }), " Reading the marked items…"));
  main(h("div", { class: "page" }, h("h2", {}, "IOCs"), msg, box));
  const irisOn = can("analyst") && (await api("/api/iris/settings").catch(() => ({}))).configured;
  const edit = can("analyst");

  async function draw() {
    const d = await api(`/api/iocs/${iid}`);
    if (view.name !== "iocs") return;
    const change = (e, f) => async () => {
      try { await jsend(`/api/iocs/${iid}`, { iocs: [{ value: e.value, type: e.type }], ...f() }); msg.replaceChildren(); await draw(); } catch (x) { err(msg, x); }
    };
    const row = (e) => {
      const card = h("tr", { hidden: true }, h("td", { colspan: 5 }));
      const v = edit ? iocSelect(Object.entries(IOC_VERDICT).filter(([k]) => k || !e.verdict), e.verdict, "Verdict") : h("span", {}, IOC_VERDICT[e.verdict]);
      v.onchange = change(e, () => ({ verdict: v.value }));
      const t = edit ? iocTlp(d.tlps, e.tlp) : h("span", {}, `TLP:${e.tlp}`);
      t.onchange = change(e, () => ({ tlp: t.value, verdict: e.verdict || null }));
      const n = edit ? h("input", { type: "text", maxlength: 2000, value: e.note, placeholder: "note", style: "width:100%;min-width:120px" }) : h("span", {}, e.note);
      n.onchange = change(e, () => ({ note: n.value, verdict: e.verdict || null }));
      const lookup = ["ip", "md5", "sha1", "sha256"].includes(e.type);
      return [h("tr", {},
        h("td", { style: "min-width:220px" }, h("div", { class: "mono", style: "overflow-wrap:anywhere" }, e.value), h("span", { class: "muted small" }, e.type), " ",
          h("button", { class: "ghost small", title: "Copy, defanged", onclick: () => navigator.clipboard && navigator.clipboard.writeText(["ip", "domain", "url", "email"].includes(e.type) ? TB.defang(e.value) : e.value) }, "Copy"),
          e.warning ? h("div", { class: "small", style: "color:var(--warn)" }, `${e.warning}: not sent to IRIS unless you tick it`) : null),
        h("td", {}, h("div", { style: "margin-bottom:4px" }, v), t),
        h("td", { class: "small" }, h("div", {}, e.hosts.join(", ") || h("span", { class: "muted" }, "added by hand")),
          e.source.slice(0, 5).map((s) => h("div", { class: "muted" }, s.open ? h("a", { href: `#/case/${s.case}/evidence/${encodeURIComponent(s.node)}`, onclick: (ev) => { ev.preventDefault(); openRow(s.case, s.node, s.row, s.label); } }, `${s.label}, row ${s.row}`) : `${s.label}, row ${s.row}`)),
          e.source.length > 5 ? h("div", { class: "muted" }, `and ${e.source.length - 5} more rows`) : null),
        h("td", {}, n),
        h("td", {}, lookup ? h("button", { class: "ghost small", title: "Threat intel, and where else Sungur has seen it", onclick: () => { card.hidden = !card.hidden; if (!card.hidden && !card.firstChild.firstChild) tiCard(e.value, "", (() => { const b = h("div", { class: "ticard" }); card.firstChild.append(b); return b; })()); } }, e.ti ? tiCell(e.ti) : "Threat intel") : null,
          edit && e.id ? h("button", { class: "ghost danger small", title: e.found ? "Back to what was found: it stays on the list, because a marked item has it" : "Remove from the list", onclick: async () => {
            try { await api(`/api/iocs/${iid}/${e.id}`, { method: "DELETE" }); await draw(); } catch (x) { err(msg, x); }
          } }, e.found ? "Reset" : "Remove") : null)), card];
    };
    const table = (list) => h("div", { style: "overflow-x:auto" }, h("table", { class: "t" }, h("tr", {}, ["Value", "Verdict and TLP", "Seen in", "Note", ""].map((x) => h("th", {}, x))), list.map(row)));
    const on = d.iocs.filter((e) => e.verdict !== "benign"), off = d.iocs.filter((e) => e.verdict === "benign");
    const wasOpen = !!box.querySelector("details[open]");
    box.replaceChildren(h("div", { class: "card", style: "margin-bottom:14px" },
      h("div", { class: "frow", style: "margin-bottom:8px;gap:8px;flex-wrap:wrap" }, h("b", {}, d.name), h("span", { class: "muted" }, `${on.length} IOC${on.length === 1 ? "" : "s"}`), h("div", { class: "spacer" }),
        irisOn ? h("a", { class: "btn ghost", href: `#/iris/${iid}` }, d.iris ? "Update IRIS" : "Send to IRIS") : null,
        edit ? h("button", { class: "primary", onclick: () => iocDialog(iid, "", null, (r) => { iocSaid(r); draw(); }) }, "Add IOCs") : null),
      h("p", { class: "muted" }, "File hashes, public IPs and domains in items marked suspicious or confirmed are listed by themselves. Set those that are harmless to \"not an IOC\". You can also add one from the panel of an evidence row, from selected text there, or from the Toolbox."),
      on.length ? table(on) : h("div", { class: "muted" }, "No IOCs yet.")),
    off.length ? h("details", { class: "card", open: wasOpen }, h("summary", { style: "cursor:pointer" }, `Not an IOC (${off.length}): kept out of IRIS`), table(off)) : "");
  }
  try { await draw(); } catch (e) { box.replaceChildren(); err(msg, e); }
}
