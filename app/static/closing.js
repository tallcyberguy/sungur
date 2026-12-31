/* Sungur: closing a case: what is still open, the closing criteria of its playbooks, the closing note, and lessons learned (app/closing.py).
 * Loaded before app.js; uses at call time h, api, jsend, modal helpers, err, can and the names of casefile.js. textContent only (h()). */
"use strict";

/* The lines a closed case has on its card. */
const closedWith = (c) => (c ? [["Closing note", c.note ? h("span", { style: "white-space:pre-wrap;overflow-wrap:anywhere" }, c.note) : null],
  ["Open when closed", c.points.length ? h("div", {}, c.points.map((p) => h("div", { style: "overflow-wrap:anywhere" }, p))) : "nothing"]] : []);

const markOf = (ok) => h("span", { class: `cmark ${ok ? "ok" : "warn"}`, role: "img", "aria-label": ok ? "In order" : "Open" }, ok ? "✓" : "!");

async function closeCaseDialog(inv, done, kept) {
  const r = inv.record, base = `/api/investigations/${inv.id}`, needsName = ["P1", "P2"].includes(r.severity);
  let d = await api(`${base}/closing`);
  const v = { outcome: "", approver: "", note: "", alerts: true, ...kept }, msg = h("div"), list = h("div"), count = h("span", { class: "muted", "aria-live": "polite" });
  const outcome = h("select", { onchange: () => { v.outcome = outcome.value; draw(); } }, h("option", { value: "" }, "choose…"),
    Object.entries(OUTCOME_LABEL).map(([k, l]) => h("option", { value: k, selected: k === v.outcome }, l)));
  const approver = h("input", { type: "text", maxlength: 200, autocomplete: "off", placeholder: "Name", value: v.approver, style: "width:100%", oninput: () => { v.approver = approver.value; } });
  const note = h("textarea", { rows: 2, maxlength: 2000, oninput: () => { v.note = note.value; } });
  note.value = v.note;
  const withAlerts = h("input", { type: "checkbox", checked: v.alerts, onchange: () => { v.alerts = withAlerts.checked; } }), alerts = h("div");
  const go = h("button", { class: "primary", onclick: async () => {
    go.disabled = true;
    try { await jsend(`${base}/close`, v); close(); done(); } catch (e) {
      err(msg, e); go.disabled = false;
      try { d = await api(`${base}/closing`); draw(); } catch { /* the message above says what is wrong */ }
    }
  } }, "Close case");
  const lessons = () => { close(); lessonsDialog(inv, () => closeCaseDialog(inv, done, v)); };

  function draw() {
    const short = d.short.includes(v.outcome), points = d.points.filter((p) => p.always || !short), crit = short ? [] : d.criteria;
    const open = points.filter((p) => !p.ok).length + crit.filter((x) => !x.done).length, books = [...new Set(crit.map((x) => x.playbook))];
    list.replaceChildren(h("h4", { class: "dsub" }, "Checked by Sungur"),
      ...points.map((p) => h("div", { class: "crow" }, markOf(p.ok), h("div", { class: "grow" }, p.text, p.more ? h("div", { class: "muted small" }, p.more) : null),
        p.ok ? null : p.tab === "lessons" ? h("button", { class: "small", onclick: lessons }, "Write them down…") : h("a", { href: p.tab === "acquisitions" ? "#/hx/acquisitions" : invUrl(inv.id, p.tab), onclick: () => close() }, "Open"))),
      ...(crit.length ? [h("h4", { class: "dsub" }, "Confirmed by a person")] : []),
      ...books.flatMap((b) => [books.length > 1 ? h("div", { class: "muted small" }, b) : null, ...crit.filter((x) => x.playbook === b).map((x) => {
        const tick = h("input", { type: "checkbox", checked: x.done, onchange: async () => {
          tick.disabled = true;
          try { d = await jsend(`${base}/closing/criteria/${x.key}`, { done: tick.checked }, "PUT"); msg.replaceChildren(); } catch (e) { err(msg, e); }
          draw();
        } });
        return h("label", { class: "crow" }, tick, h("div", { class: "grow" }, x.text, x.done ? h("div", { class: "muted small" }, `${x.by}, ${x.at_trt}`) : null));
      })].filter(Boolean)));
    const as = d.close_as[v.outcome];
    alerts.replaceChildren(!d.alerts || !v.outcome ? "" : as ? h("label", { class: "crow", style: "margin-top:12px" }, withAlerts, h("div", { class: "grow" }, `Close the ${d.alerts} open HX alert${d.alerts > 1 ? "s" : ""} of this case as “${as.replace("closed: ", "")}”`,
      h("div", { class: "muted small" }, "In Sungur only, not on the HX controller."))) : h("p", { class: "muted small" }, `The ${d.alerts} open HX alert${d.alerts > 1 ? "s" : ""} of this case stay as they are: this outcome does not say what they were.`));
    count.textContent = open ? `${open} open point${open > 1 ? "s" : ""}: the closing note has to say why` : "Nothing is open";
    note.placeholder = open ? "Why the case is closed with open points" : v.outcome === "false_positive" ? "Why it is a false positive (optional)" : "Optional";
    go.textContent = open ? "Close with open points" : "Close case";
  }
  const close = wideModal(`Close ${caseTitle({ ...r, name: inv.name })}`,
    h("p", { class: "muted" }, "A closed case is read only: evidence, marks, IOCs, conclusions and notes stay as they are. Only an admin opens it again."),
    h("div", { class: "form2" }, h("label", {}, "Outcome"), h("div", {}, outcome), h("label", {}, needsName ? "Approved by" : "Approved by (optional)"),
      h("div", {}, approver, needsName ? h("div", { class: "muted small" }, `A ${r.severity} case is closed with an approval. Sungur keeps the name; it does not ask that person.`) : null)),
    list, alerts, h("div", { class: "form2" }, h("label", {}, "Closing note"), note), msg,
    h("div", { class: "frow", style: "margin-top:14px" }, count, h("div", { class: "spacer" }), h("button", { onclick: () => close() }, "Cancel"), go));
  draw();
}

/* The lessons learned meeting. done() runs after saving and after leaving, so that the closing dialog comes back. */
async function lessonsDialog(inv, done) {
  const edit = can("analyst") && inv.status !== "closed", base = `/api/investigations/${inv.id}/closing`, x = (await api(base)).lessons, msg = h("div");
  const area = (v, rows, hint) => { const t = h("textarea", { rows, disabled: !edit, placeholder: edit ? hint : "" }); t.value = v; return t; };
  const f = { held: h("input", { type: "date", value: x.held, disabled: !edit }), people: area(x.people, 2, "Names and roles, also from the customer"),
    good: area(x.good, 4, "What helped, what was fast"), improve: area(x.improve, 4, "What was missing or slow, new rules, changes to the playbook") };
  const leave = () => { close(); done(); };
  const close = wideModal("Lessons learned", h("p", { class: "muted" }, "For the team: it stays in Sungur and is not in the Word report. For P1 and P2 it is an open point at closing until the date, who took part and what to improve are written."),
    h("div", { class: "form2" }, h("label", {}, "Meeting held on"), h("div", {}, f.held), h("label", {}, "Who took part"), f.people, h("label", {}, "What went well"), f.good, h("label", {}, "What to improve"), f.improve),
    x.updated_trt ? h("p", { class: "muted small" }, `Last changed ${x.updated_trt} by ${x.updated_by}`) : null, msg,
    h("div", { class: "frow", style: "margin-top:14px" }, h("div", { class: "spacer" }), h("button", { onclick: leave }, edit ? "Cancel" : "Close"), edit ? h("button", { class: "primary", onclick: async () => {
      try { await jsend(`${base}/lessons`, Object.fromEntries(Object.entries(f).map(([k, el]) => [k, el.value])), "PUT"); leave(); } catch (e) { err(msg, e); }
    } }, "Save") : null));
}
