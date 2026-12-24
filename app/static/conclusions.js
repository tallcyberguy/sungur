/* Sungur: the Conclusions tab of an investigation, "Add to conclusion" in the row panel, and the note on what an artifact
 * proves. Uses the helpers of app.js, hx.js and users.js at call time. Row text comes from evidence: textContent only. */
"use strict";

const CONCL_STATUS = { open: ["open", "info"], supported: ["supported", "ok"], rejected: ["rejected", "muted"] };
const ROW_STATE = { lost: "This row was not found again after the case was re-parsed.", gone: "The collection of this row is no longer in this investigation." };

/** "What this proves": closed until it is opened. */
function aboutArtifact(a) {
  const list = (title, xs) => h("div", {}, h("b", {}, title), h("ul", {}, xs.map((x) => h("li", {}, x))));
  return h("details", { class: "about" }, h("summary", {}, `ⓘ What ${a.title} proves`),
    h("div", { class: "about-b" }, list("Proves", a.proves), list("Does not prove", a.not)),
    a.time ? h("div", {}, h("b", {}, "Time: "), a.time) : null, a.note ? h("div", {}, h("b", {}, "Note: "), a.note) : null);
}

/** A new conclusion. row: {case, node, row}, linked right away. */
function conclusionDialog(iid, types, row, done) {
  const msg = h("div"), title = h("input", { type: "text", maxlength: 200, style: "width:100%", placeholder: "What happened, in one sentence" });
  const type = iocSelect(Object.entries(types), "other", "Type");
  const save = async () => {
    try { const r = await jsend(`/api/conclusions/${iid}`, { title: title.value, type: type.value, row }); close(); done(r.id); } catch (e) { err(msg, e); }
  };
  const close = modal("New conclusion", h("form", { onsubmit: (e) => { e.preventDefault(); save(); } }, title,
    h("div", { class: "frow", style: "margin-top:10px;gap:8px" }, type, h("div", { class: "spacer" }), h("button", { type: "button", onclick: () => close() }, "Cancel"), h("button", { class: "primary", type: "submit" }, "Create"))), msg);
  title.focus();
}

/** Row panel: the conclusions this row belongs to, and adding it to one. */
function conclusionRowSection(cid, node, row) {
  const box = h("div", { class: "field", hidden: true }), msg = h("div");
  async function draw() {
    const d = await api(`/api/conclusions/row/${cid}/${encodeURIComponent(node)}/${row}`), iid = d.investigation, edit = can("analyst");
    const has = d.conclusions.filter((c) => c.linked), rest = d.conclusions.filter((c) => !c.linked), ref = { case: cid, node, row };
    box.hidden = !edit && !has.length;
    const pick = h("select", { onchange: async () => {
      const v = pick.value;
      pick.value = "";
      if (v === "new") { conclusionDialog(iid, d.types, ref, draw); return; }
      try { await jsend(`/api/conclusions/${iid}/${v}/rows`, ref); await draw(); } catch (e) { err(msg, e); }
    } }, h("option", { value: "" }, "Add to conclusion…"), h("option", { value: "new" }, "New conclusion…"), rest.map((c) => h("option", { value: c.id }, c.title)));
    box.replaceChildren(h("div", { class: "k" }, "Conclusions"), ...has.map((c) => h("div", { class: "small" }, "✓ ", h("a", { href: invUrl(iid, "conclusions") }, c.title))), edit ? pick : "", msg);
  }
  draw().catch(() => {});  // the panel is complete without it
  return box;
}

async function invConclusions(inv) {
  const edit = can("analyst"), url = `/api/conclusions/${inv.id}`, mine = view;
  const at = new Map(inv.hosts.flatMap((x, i) => x.cases.map((c) => [c.id, i])));
  const qBox = h("div", { class: "card" }), list = h("div"), msg = h("div");
  main(h("div", { class: "page" }, msg, qBox, list));
  let d = null;
  const act = (fn) => async () => { msg.replaceChildren(); try { await fn(); await load(); } catch (e) { err(msg, e); } };

  function drawQuestions() {
    const text = h("input", { type: "text", maxlength: 500, style: "flex:1", placeholder: "How did they get in? Which accounts were used? Did data leave?" });
    qBox.replaceChildren(h("h3", {}, "Questions of this case"),
      d.questions.length ? h("table", { class: "t" }, d.questions.map((q) => {
        const answers = d.conclusions.filter((c) => c.question === q.id && c.status !== "rejected");
        return h("tr", {}, h("td", { class: "wrap" }, q.text), h("td", { class: "small" }, answers.length ? answers.map((c) => h("div", {}, c.title, " ", pill(...CONCL_STATUS[c.status]))) : h("span", { class: "muted" }, "not answered yet")),
          edit ? h("td", { style: "width:30px" }, h("button", { class: "ghost small", title: "Remove the question", onclick: () => { if (confirm("Remove this question? Its conclusions stay.")) act(() => jsend(`${url}/questions/${q.id}`, {}, "DELETE"))(); } }, "✕")) : null);
      })) : h("div", { class: "muted small" }, "None yet. Write down what this case has to answer."),
      edit ? h("form", { class: "frow", style: "margin-top:10px;gap:8px", onsubmit: (e) => { e.preventDefault(); if (text.value.trim()) act(() => jsend(`${url}/questions`, { text: text.value }))(); } }, text, h("button", { type: "submit" }, "Add question")) : "");
  }

  function card(c) {
    const said = h("span", { class: "muted small" }, `${c.updated_by} · ${fmtTs(c.updated)} UTC`);
    const send = async (k, el, redraw) => {
      try { await jsend(`${url}/${c.id}`, { [k]: el.value }, "PATCH"); said.textContent = "saved"; if (redraw) await load(); } catch (e) { said.textContent = `not saved: ${e.message}`; }
    };
    const field = (k, el, redraw) => { el.disabled = !edit; el.addEventListener("change", () => send(k, el, redraw)); return el; };
    const text = h("textarea", { class: "notes", rows: 3, maxlength: 10000, placeholder: "Why you conclude this, and what speaks against it" });
    text.value = c.text;
    return h("div", { class: "card concl", id: `c-${c.id}` },
      h("div", { class: "frow", style: "gap:8px;flex-wrap:nowrap" }, pill(...CONCL_STATUS[c.status]), field("title", h("input", { type: "text", class: "concl-t", maxlength: 200, value: c.title, "aria-label": "Title" }), true),
        edit ? h("button", { class: "ghost small", title: "Delete this conclusion", onclick: () => { if (confirm(`Delete "${c.title}"? The evidence rows and their verdicts stay.`)) act(() => jsend(`${url}/${c.id}`, {}, "DELETE"))(); } }, "Delete") : null),
      h("div", { class: "frow", style: "gap:8px;margin:8px 0" },
        field("status", iocSelect(d.statuses, c.status, "Status"), true),
        field("type", iocSelect(Object.entries(d.types), c.type, "Type"), true),
        field("technique", h("input", { type: "text", class: "mono", value: c.technique, placeholder: "ATT&CK, T1053.005", style: "width:150px", "aria-label": "ATT&CK technique" })),
        d.questions.length ? field("question", iocSelect([["", "answers no question"], ...d.questions.map((q) => [q.id, `answers: ${q.text}`])], c.question, "Which question it answers"), true) : null),
      field("text", text),
      c.rows.length ? h("div", { style: "overflow-x:auto" }, h("table", { class: "t concl-r" }, h("tr", {}, ["Time (UTC)", "Host", "Artifact", "Evidence", ""].map((x) => h("th", {}, x))),
        c.rows.map((r) => h("tr", { class: r.state === "ok" ? "click" : "dim", onclick: () => { if (r.state === "ok") openRow(r.case_id, r.node, r.row_id, r.label); } },
          h("td", { class: "mono small nowrap" }, (r.ts || "").slice(0, 19)), h("td", { class: "nowrap" }, at.has(r.case_id) ? hostDot(at.get(r.case_id)) : null, r.host), h("td", { class: "small" }, r.label),
          h("td", { class: "small wrap" }, h("div", { class: "ellip2", title: r.summary }, r.summary), ROW_STATE[r.state] ? h("div", { style: "color:var(--warn)" }, ROW_STATE[r.state]) : null),
          h("td", {}, edit ? h("button", { class: "ghost small", title: "Remove the row from this conclusion", onclick: (e) => { e.stopPropagation(); act(() => jsend(`${url}/${c.id}/rows/${r.id}`, {}, "DELETE"))(); } }, "✕") : null)))))
        : h("div", { class: "muted small", style: "margin:8px 0" }, "No evidence yet: open a row in the timeline, the findings or an artifact and choose “Add to conclusion”."),
      h("div", { style: "text-align:right" }, said));
  }

  function draw() {
    drawQuestions();
    list.replaceChildren(h("div", { class: "frow", style: "margin:16px 0 10px" }, h("h2", { style: "margin:0;font-size:17px" }, `Conclusions (${d.conclusions.length})`), h("div", { class: "spacer" }),
      edit ? h("button", { class: "primary", onclick: () => conclusionDialog(inv.id, d.types, null, load) }, "New conclusion") : null),
    ...(d.conclusions.length ? d.conclusions.map(card) : [h("div", { class: "empty" }, "No conclusions yet. A conclusion says what happened, with the evidence rows behind it.")]));
  }
  async function load() {
    const r = await api(url);
    if (view !== mine) return;
    d = r;
    draw();
  }
  await load();
}
