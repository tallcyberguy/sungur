/* Sungur: the Conclusions and Report tabs of an investigation, "Add to conclusion" in the row panel, and the note on what an artifact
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

const STRENGTH = { strong: "ok", single: "warn", weak: "bad" };
const ANSWER = { checked: ["sources present", "ok"], partly: ["partly", "warn"], no: ["cannot be answered", "bad"] };
const SOURCE_STATE = { ok: ["present", "ok"], empty: ["empty", "muted"], failed: ["not in the archive", "bad"], none: ["not in the collection", "bad"] };

/** What the collections can answer. hosts: [{host, coverage}] */
function answersTable(hosts) {
  const rows = hosts.flatMap((x) => (x.coverage ? x.coverage.answers.map((a, i) => h("tr", {}, x.host ? h("td", { class: "nowrap" }, i ? "" : h("b", {}, x.host)) : null, h("td", {}, a.question),
    h("td", {}, pill(...ANSWER[a.state])),
    h("td", { class: "small wrap" }, a.missing.length ? h("div", {}, `Missing: ${a.missing.join(", ")}`) : null,
      a.since ? h("div", {}, `Goes back only to ${a.since.slice(0, 16)} UTC (${a.since_source})`) : null)))
    : [h("tr", {}, h("td", {}, h("b", {}, x.host)), h("td", { class: "muted small", colspan: 3 }, "Not worked out: Trellix HX package, or not parsed yet"))]));
  if (!hosts.length) return h("div", { class: "muted" }, "No evidence yet.");
  return h("table", { class: "t" }, h("tr", {}, [...(hosts[0].host ? ["Host"] : []), "Question", "Evidence", "Limits"].map((t) => h("th", {}, t))), rows);
}

/** Collection health: the same for one collection, with each source. Filled when the server has answered. */
function coverageCard(cid) {
  const box = h("div");
  api(`/api/cases/${cid}/coverage`).then(({ coverage: d }) => {
    if (!d) return;
    box.replaceChildren(h("div", { class: "card", style: "margin-bottom:14px" }, h("h3", {}, "What this collection can answer"),
      h("div", { class: "muted small", style: "margin-bottom:8px" }, "Nothing found counts as an answer only when the source is there and goes back far enough."),
      answersTable([{ host: "", coverage: d }]),
      h("table", { class: "t", style: "margin-top:14px" }, h("tr", {}, ["Source", "State", "Rows", "First (UTC)", "Last (UTC)"].map((t) => h("th", {}, t))),
        d.sources.map((s) => h("tr", {}, h("td", {}, s.name), h("td", {}, pill(...SOURCE_STATE[s.state])), h("td", { class: "num" }, s.rows ? fmt(s.rows) : ""),
          h("td", { class: "mono small" }, (s.first || "").slice(0, 19)), h("td", { class: "mono small" }, (s.last || "").slice(0, 19)))))));
  }).catch((e) => err(box, e));
  return box;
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
  const qBox = h("div", { class: "card" }), list = h("div"), msg = h("div"), cover = h("div");
  main(h("div", { class: "page" }, msg, qBox, cover, list));
  api(`/api/investigations/${inv.id}/coverage`).then((r) => cover.replaceChildren(h("details", { class: "card about", style: "margin-top:12px" },
    h("summary", {}, "What the collected evidence can answer, by host"), answersTable(r.hosts)))).catch((e) => err(cover, e));
  let d = null;
  const act = (fn) => async () => { msg.replaceChildren(); try { await fn(); await load(); } catch (e) { err(msg, e); } };

  function drawQuestions() {
    const text = h("input", { type: "text", maxlength: 500, style: "flex:1", placeholder: "How did they get in? Which accounts were used? Did data leave?" });
    qBox.replaceChildren(h("h3", {}, "Questions of this case"),
      d.questions.length ? h("table", { class: "t" }, d.questions.map((q) => {
        const answers = d.conclusions.filter((c) => c.question === q.id && c.status !== "rejected");
        return h("tr", {}, h("td", { class: "wrap" }, q.text), h("td", { class: "small" }, answers.length ? answers.map((c) => h("div", {}, c.title, " ", pill(...CONCL_STATUS[c.status]))) : h("span", { class: "muted" }, "not answered yet")),
          edit ? h("td", { style: "width:30px" }, h("button", { class: "ghost small", title: "Remove the question", onclick: () => { if (confirm("Remove this question? Its conclusions stay.")) act(() => jsend(`${url}/questions/${q.id}`, {}, "DELETE"))(); } }, "✕")) : null);
      })) : h("div", { class: "muted small" }, "None yet. Write down what this case has to answer. The report lists the open ones too."),
      edit ? h("form", { class: "frow", style: "margin-top:10px;gap:8px", onsubmit: (e) => { e.preventDefault(); if (text.value.trim()) act(() => jsend(`${url}/questions`, { text: text.value }))(); } }, text, h("button", { type: "submit" }, "Add question")) : "");
  }

  /** How strong the evidence is, why, and the analyst's own value. */
  function strengthBox(c, send) {
    const s = c.strength, level = c.strength_set || (s && s.level);
    if (!level && !edit) return null;
    const set = h("select", { title: "Your own value", disabled: !edit, onchange: () => {
      const why = set.value ? prompt("Why? The reason is shown with the conclusion.", c.strength_reason) : "";
      if (set.value && !(why || "").trim()) { set.value = c.strength_set; return; }
      send({ strength_set: set.value, strength_reason: why });
    } }, h("option", { value: "" }, "as worked out"), Object.entries(d.strengths).map(([k, l]) => h("option", { value: k, selected: k === c.strength_set }, `set to: ${l}`)));
    return h("div", { class: "strength small" }, h("b", {}, "Evidence "), level ? pill(d.strengths[level], STRENGTH[level]) : h("span", { class: "muted" }, "not rated"), " ", set,
      c.strength_set ? h("div", {}, `Set by an analyst: ${c.strength_reason}`, s && s.level !== c.strength_set ? h("span", { class: "muted" }, ` (worked out: ${d.strengths[s.level]})`) : null) : null,
      s ? h("div", { class: "muted" }, [s.sources.length ? `Sources: ${s.sources.join(", ")}.` : "No linked row can show this on its own.", s.supports.length ? `Only supporting: ${s.supports.join(", ")}.` : "",
        s.raise.length ? `Stronger with: ${s.raise.join(", ")}.` : "", Object.entries(s.by_host).map(([x, l]) => `${x}: ${d.strengths[l]}.`).join(" ")].filter(Boolean).join(" ")) : null);
  }

  /** Which artifacts to look at for this type of conclusion. Asked for when it is opened. */
  function nextBox(c) {
    const box = h("div", { class: "small" }, "…");
    const el = h("details", { class: "about", ontoggle: async () => {
      if (!el.open) return;
      try {
        const { sources } = await api(`${url}/${c.id}/next`);
        box.replaceChildren(sources.length ? h("table", { class: "t" }, sources.map((s) => h("tr", {}, h("td", { class: "nowrap" }, s.source, " ", s.linked ? pill("linked", "ok") : null),
          h("td", {}, s.places.map((p) => h("div", {}, h("b", {}, p.host), " ", h("a", { href: `#/case/${p.case}/evidence/${encodeURIComponent(p.node)}` }, p.label), h("span", { class: "muted" }, ` ${fmt(p.rows)} rows`)))))))
          : "No collected artifact can show this on its own.");
      } catch (e) { err(box, e); }
    } }, h("summary", {}, "Where to look next"), box);
    return el;
  }

  function card(c) {
    const said = h("span", { class: "muted small" }, `${c.updated_by} · ${fmtTs(c.updated)} UTC`);
    const send = async (fields, redraw) => {
      try { await jsend(`${url}/${c.id}`, fields, "PATCH"); said.textContent = "saved"; if (redraw) await load(); } catch (e) { said.textContent = `not saved: ${e.message}`; }
    };
    const field = (k, el, redraw) => { el.disabled = !edit; el.addEventListener("change", () => send({ [k]: el.value }, redraw)); return el; };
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
      field("text", text), strengthBox(c, (f) => send(f, true)), c.type === "other" ? null : nextBox(c),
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

/* ---------------- report ---------------- */
async function invReport(inv) {
  const url = `/api/investigations/${inv.id}/report`, d = await api(url), edit = can("analyst"), said = h("span", { class: "muted small" }), msg = h("div");
  const field = (el, k) => { el.value = d[k] || ""; el.disabled = !edit; el.addEventListener("change", save); return el; };
  const title = field(h("input", { type: "text", maxlength: 200, placeholder: inv.name, style: "width:100%" }), "title");
  const author = field(h("input", { type: "text", maxlength: 200, placeholder: "Name or team", style: "width:100%" }), "author");
  const summary = field(h("textarea", { class: "notes", rows: 8, maxlength: 20000, placeholder: "What happened, how bad it is, and what to do next. For readers who read nothing else." }), "summary");
  let saving = Promise.resolve();
  function save() {
    saving = saving.then(() => jsend(url, { title: title.value, author: author.value, summary: summary.value }, "PUT"))
      .then(() => { said.textContent = "saved"; }, (e) => { said.textContent = `not saved: ${e.message}`; });
  }
  const ticks = Object.entries(d.sections).map(([k, l]) => ({ k, l, box: h("input", { type: "checkbox", checked: d.default.includes(k) }) }));
  const get = (format, inline) => async () => {
    await saving;  // a text typed just now belongs in it
    const picked = ticks.filter((t) => t.box.checked).map((t) => t.k);
    if (!picked.length) { flash(msg, "Tick at least one section.", "warn"); return; }
    msg.replaceChildren();
    const href = `${url}/file?${new URLSearchParams({ format, sections: picked.join(","), inline: inline ? 1 : 0 })}`;
    const a = h("a", { href, ...(inline ? { target: "_blank", rel: "noopener" } : { download: "" }) });
    a.click();
  };
  const label = (t, el) => h("div", { style: "margin-bottom:10px" }, h("div", { class: "muted small" }, t), el);
  const word = await wordReport(inv);
  main(h("div", { class: "page" }, word, h("h2", { style: "margin-top:26px" }, "Technical report (HTML)"), msg, h("div", { class: "card" }, h("h3", {}, "Report"), label("Title", title), label("Prepared by", author), label("Summary", summary), said),
    h("div", { class: "card", style: "margin-top:12px" }, h("h3", {}, "Sections"),
      ticks.map((t) => h("label", { style: "display:block;margin:4px 0;cursor:pointer" }, t.box, ` ${t.l}`, t.k === "notes" ? h("span", { class: "muted small" }, " (often internal)") : null)),
      h("div", { class: "frow", style: "margin-top:12px" }, h("button", { class: "primary", onclick: get("html", true) }, "Open report"), h("button", { onclick: get("html") }, "Download HTML"), h("button", { onclick: get("json") }, "Download JSON")),
      h("div", { class: "muted small", style: "margin-top:8px" }, "One file that opens without a network. Print it to get a PDF. Benign rows, suppressed findings and values that are “not an IOC” are left out."))));
}
