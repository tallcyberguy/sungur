/* Sungur: the Custody tab of an investigation: every piece of evidence, who collected it, where it is, who had it (app/custody.py).
 * Loaded before app.js; uses at call time h, api, jsend, main, modal, wideModal, err, pill, bytes, can, ME, and trtNow and forField of
 * responselog.js. Text comes from evidence and people: textContent only (h()). */
"use strict";

const PROOF_KINDS = { triage: "Triage package", memory: "Memory image", disk: "Disk image", logs: "Logs", files: "Files", device: "Device", other: "Other" };

async function invCustody(inv) {
  const edit = can("analyst") && inv.status !== "closed", base = `/api/investigations/${inv.id}/custody`, mine = view;
  const msg = h("div"), box = h("div");
  let d = await api(base);
  const took = (r) => { if (view === mine) { d = r; draw(); } };
  const input = (v, more) => h("input", { type: "text", value: v || "", style: "width:100%", ...more });
  const people = { list: "custodyPeople", maxlength: 200, autocomplete: "off" };

  /* A dialog with fields: [label, element, hint]. send() saves and gives the new page back. */
  function ask(title, intro, rows, button, send, danger) {
    const m = h("div"), go = h("button", { class: danger ? "danger" : "primary", onclick: async () => {
      go.disabled = true;
      try { const r = await send(); close(); took(r); } catch (e) { err(m, e); go.disabled = false; }
    } }, button);
    const close = wideModal(title, intro ? h("p", { class: "muted" }, intro) : null,
      h("div", { class: "form2" }, rows.filter(Boolean).map(([l, el, hint]) => [h("label", {}, l), h("div", {}, el, hint ? h("div", { class: "muted small" }, hint) : null)])), m,
      h("div", { class: "frow", style: "margin-top:14px" }, h("div", { class: "spacer" }), h("button", { onclick: () => close() }, "Cancel"), go));
  }

  function itemDialog(x) {
    const e = x || {};
    const f = {
      name: input(e.name, { maxlength: 300, disabled: !!e.file, placeholder: "For example: disk of the file server, serial number" }),
      kind: h("select", {}, h("option", { value: "" }, "choose…"), d.kinds.map((k) => h("option", { value: k, selected: k === e.kind }, PROOF_KINDS[k]))),
      host: input(e.host, { maxlength: 300 }), tool: input(e.tool, { maxlength: 200, placeholder: "For example: Trellix HX acquisition, offline collector, FTK Imager" }),
      at_trt: h("input", { type: "datetime-local", value: forField(e.at_trt) }), who: input(e.who, { ...people, placeholder: "Name and role" }),
      storage: input(e.storage, { maxlength: 500, placeholder: "Path, cabinet or safe, and who has access" }),
      sha256: input(e.sha256, { class: "mono", maxlength: 200, disabled: !!e.file }), noted: input(e.noted, { class: "mono", maxlength: 200 }), note: h("textarea", { rows: 2, maxlength: 1000 }),
    };
    f.note.value = e.note || "";
    const moved = e.id && e.moves.some((m) => !m.struck && m.storage);
    ask(x ? `${x.no} ${x.name}` : "Add evidence that is not in Sungur", x ? null : "For a disk, a memory image in the evidence store or a paper. Files added to the case are in the register by themselves.",
      [["What it is", f.name], ["Kind", f.kind], ["Source host", f.host], ["Tool and method", f.tool], ["Collected (TRT)", f.at_trt], ["Collected by", f.who],
        moved ? null : ["Kept where", f.storage, "Stays in Sungur, it is not in the Word report."],
        ["SHA-256", f.sha256, e.file ? "Sungur worked it out from the file." : "As noted when it was collected."],
        e.file ? ["SHA-256 noted at collection", f.noted, "Optional. Sungur says whether it is the one of the file."] : null, ["Note", f.note, "Stays in Sungur."]],
      x ? "Save" : "Add", () => {
        const v = Object.fromEntries(Object.entries(f).map(([k, el]) => [k, el.value]));
        if (moved) delete v.storage;  // the last handover says where it is
        if (e.file) { delete v.name; delete v.sha256; } else delete v.noted;
        return x ? jsend(`${base}/${x.id}`, v, "PATCH") : jsend(base, v);
      });
  }
  function moveDialog(x) {
    const f = { at_trt: h("input", { type: "datetime-local", value: trtNow() }), giver: input(x.holder, people), taker: input("", people),
      why: input("", { maxlength: 500, placeholder: "For example: analysis, storage, request of the prosecutor" }), storage: input("", { maxlength: 500, placeholder: x.storage || "Path, cabinet or safe, and who has access" }) };
    ask(`Hand over ${x.no}`, "A handover cannot be changed later. A wrong one is struck out with a reason.",
      [["Time (TRT)", f.at_trt], ["Given by", f.giver], ["Taken by", f.taker], ["Purpose", f.why], ["Kept where from now on", f.storage, "Empty: it stays where it is."]], "Hand over",
      () => jsend(`${base}/${x.id}/moves`, Object.fromEntries(Object.entries(f).map(([k, el]) => [k, el.value]))));
  }
  function strikeDialog(what, url) {
    const why = input("", { maxlength: 300, placeholder: "For example: typed twice" });
    ask(`Strike out ${what}`, "It stays on this page with your name and the reason, and is not in the report. This cannot be undone.", [["Reason", why]], "Strike out", () => jsend(url, { reason: why.value }), true);
  }

  const gone = (y) => h("div", { class: "muted small" }, `Struck out ${y.struck_trt} by ${y.struck_by}: ${y.reason}`);
  const cross = (y) => (y.struck ? "text-decoration:line-through;opacity:.65" : "");
  function card(x) {
    const line = (l, v, more) => h("div", {}, h("span", { class: "muted small" }, l), h("div", { style: "overflow-wrap:anywhere" }, v || h("span", { class: "muted" }, "not written"), more || null));
    const live = !x.struck && x.id;
    return h("div", { class: "card", style: "margin-top:12px" },
      h("div", { class: "frow" }, x.no ? h("b", { class: "mono" }, x.no) : h("span", { class: "muted small" }, "no number yet"), h("b", { style: `overflow-wrap:anywhere;${cross(x)}` }, x.name), x.kind ? pill(PROOF_KINDS[x.kind], "muted") : null,
        x.file ? (x.here ? pill("in Sungur", "info") : pill("file no longer in this case", "warn")) : pill("outside Sungur", "muted"),
        h("div", { class: "spacer" }), edit && live ? [h("button", { class: "small", onclick: () => moveDialog(x) }, "Hand over…"), h("button", { class: "small", onclick: () => itemDialog(x) }, "Edit"),
          x.here ? null : h("button", { class: "ghost small", onclick: () => strikeDialog(`${x.no} ${x.name}`, `${base}/${x.id}/strike`) }, "Strike out…")] : null),
      x.struck ? gone(x) : [
        x.odd.length ? h("div", { class: "banner warn", style: "margin:8px 0 0" }, h("div", {}, x.odd.map((t) => h("div", {}, t)))) : null,
        h("div", { style: "display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px 18px;margin-top:10px" },
          line("Source host", x.host), line("Tool and method", x.tool), line("Collected (TRT)", x.at_trt), line("Collected by", x.who),
          line("Now with", x.holder), line("Kept where", x.storage || (x.here ? "in Sungur" : "")), x.size != null ? line("Size", bytes(x.size)) : null,
          x.added_trt ? line("Added to Sungur (TRT)", x.added_trt, x.added_by ? h("div", { class: "muted small" }, `by ${x.added_by}`) : null) : null),
        h("div", { style: "margin-top:10px" }, h("span", { class: "muted small" }, "SHA-256 "), x.sha256 ? h("span", { class: "mono small", style: "overflow-wrap:anywhere" }, x.sha256) : h("span", { class: "muted" }, x.file ? "not known. This file was added by an older version of Sungur: open the collection, Parser log, Re-run pipeline. It then gets its number too." : "not written"), " ",
          x.same === null ? null : x.same ? pill("same as noted at collection", "ok") : pill("not the one noted at collection", "bad"), x.same === false ? h("div", { class: "mono small", style: "overflow-wrap:anywhere" }, h("span", { class: "muted" }, "noted: "), x.noted) : null),
        x.note ? h("div", { class: "muted small", style: "margin-top:6px;white-space:pre-wrap;overflow-wrap:anywhere" }, x.note) : null,
        x.moves.length ? h("div", { style: "overflow-x:auto;margin-top:10px" }, h("table", { class: "t" }, h("tr", {}, ["Handover (TRT)", "Given by", "Taken by", "Purpose", "Kept where", ""].map((t) => h("th", {}, t))),
          x.moves.map((m) => h("tr", {}, h("td", { style: `white-space:nowrap;${cross(m)}` }, m.at_trt), ["giver", "taker", "why", "storage"].map((k, i) => h("td", { style: "overflow-wrap:anywhere" }, h("span", { style: cross(m) }, m[k]), i === 2 && m.struck ? gone(m) : null)),
            h("td", { style: "text-align:right" }, edit && !m.struck ? h("button", { class: "ghost small", onclick: () => strikeDialog(`the handover of ${m.at_trt}`, `${base}/${x.id}/moves/${m.id}/strike`) }, "Strike out…") : null))))) : null]);
  }
  function draw() {
    const open = d.items.filter((x) => !x.struck && !x.who).length;
    box.replaceChildren(h("div", { class: "card" }, h("div", { class: "frow" }, h("h3", { style: "margin:0" }, "Chain of custody"), h("span", { class: "muted small" }, `${d.items.filter((x) => !x.struck).length} pieces of evidence`),
      open ? pill(`${open} without a collector`, "warn") : null, h("div", { class: "spacer" }), edit ? h("button", { class: "primary", onclick: () => itemDialog() }, "Add evidence outside Sungur…") : null),
    h("p", { class: "muted small", style: "margin-bottom:0" }, "Files of the case are here by themselves. Add who collected each one and every handover. The list and the handovers go into section 3.6 of the Word report; where a piece is kept and the notes do not.")),
    ...(d.items.length ? d.items.map(card) : [h("div", { class: "empty" }, "No evidence yet.")]));
  }
  main(h("div", { class: "page wide" }, msg, h("datalist", { id: "custodyPeople" }, d.people.map((p) => h("option", { value: p }))), box));
  draw();
}
