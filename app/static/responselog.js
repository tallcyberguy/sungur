/* Sungur: the Response tab of an investigation (time limits, milestones, log of what the team did), Administration > Time limits, and
 * the dialog that asks for a containment. Loaded before app.js; uses at call time h, api, jsend, main, modal, err, pill, can, crumbs,
 * tabs, sevPill, dueText, dueMinutes, invUrl, ME. Text comes from people: textContent only (h()). */
"use strict";

const LOG_KINDS = { notification: ["Customer notified", "info"], containment: ["Containment", "warn"], eradication: ["Eradication", "warn"], recovery: ["Recovery", "ok"], other: ["Other", "muted"] };
const LIMIT_CLS = { met: "ok", late: "bad", overdue: "bad", running: "info" };
const trtNow = () => new Date(Date.now() + 3 * 3600e3).toISOString().slice(0, 16);  // for a datetime-local field, whatever the clock of this computer is set to
const forField = (s) => (s || "").replace(" ", "T");
const spanText = (m) => [[Math.floor(m / 1440), "d"], [Math.floor(m / 60) % 24, "h"], [m % 60, "m"]].filter(([n]) => n).map(([n, u]) => `${n}${u}`).join(" ") || "0m";

/* "overdue: first notification" for lists. late: labels of the limits that ran out. */
const limitPill = (late) => (late && late.length ? h("span", { class: "pill bad", title: "Time limits that ran out, see the Response tab" }, `overdue: ${late.join(", ").toLowerCase()}`) : null);

async function invResponse(inv) {
  const edit = can("analyst") && inv.status !== "closed", base = `/api/investigations/${inv.id}/response`, mine = view;
  const msg = h("div"), top = h("div"), log = h("div");
  let d = await api(base);
  const names = h("datalist", { id: "logPeople" }, d.people.map((p) => h("option", { value: p })));
  main(h("div", { class: "page wide" }, msg, names, top, edit ? form() : null, log));
  const act = async (fn) => { try { const r = await fn(); msg.replaceChildren(); if (view === mine) d = r; } catch (e) { err(msg, e); } if (view === mine) draw(); };

  /* The fields of an entry, for the form of a new one and the dialog of an old one. */
  function fields(e) {
    const f = {
      kind: h("select", { "aria-label": "Kind" }, d.kinds.map((k) => h("option", { value: k, selected: k === (e.kind || "notification") }, LOG_KINDS[k][0]))),
      at_trt: h("input", { type: "datetime-local", "aria-label": "Turkish time", value: forField(e.at_trt) || trtNow(), disabled: !!e.auto }),
      text: h("textarea", { rows: 2, maxlength: 2000, "aria-label": "What was done", placeholder: "What was done or said, as it should be in the report" }),
      who: h("input", { type: "text", maxlength: 200, list: "logPeople", "aria-label": "Done by", placeholder: "Done by", disabled: !!e.auto }),
      approver: h("input", { type: "text", maxlength: 200, list: "logPeople", "aria-label": "Approved by", placeholder: "Approved by (optional)", disabled: !!e.auto }),
      contact: h("input", { type: "text", maxlength: 300, "aria-label": "To whom and how", placeholder: "To whom and how (name, phone)", style: "min-width:230px" }),
    };
    f.text.value = e.text || ""; f.who.value = e.id ? e.who : ME.user; f.approver.value = e.approver || ""; f.contact.value = e.contact || "";
    const only = () => { const told = f.kind.value === "notification"; f.contact.hidden = !told; f.approver.hidden = told; };
    f.kind.addEventListener("change", only); only();
    const told = () => f.kind.value === "notification";
    return { f, value: () => ({ kind: f.kind.value, text: f.text.value, contact: told() ? f.contact.value : "", ...(e.auto ? {} : { at_trt: f.at_trt.value, who: f.who.value, approver: told() ? "" : f.approver.value }) }) };
  }
  function form() {
    let x = fields({});
    const m = h("div"), box = h("div"), draw1 = () => box.replaceChildren(h("div", { class: "frow" }, x.f.kind, x.f.at_trt, h("span", { class: "muted small" }, "TRT"), x.f.who, x.f.approver, x.f.contact), x.f.text,
      h("div", { class: "frow" }, m, h("div", { class: "spacer" }), h("button", { class: "primary", onclick: async () => {
        try { d = await jsend(base, x.value()); const kind = x.f.kind.value; x = fields({ kind }); m.replaceChildren(); draw1(); draw(); } catch (e) { err(m, e); }
      } }, "Add to the log")));
    draw1();
    return h("div", { class: "card logform", style: "margin-top:12px" }, h("h3", {}, "New entry"), box);
  }
  function editDialog(e) {
    const x = fields(e), m = h("div");
    const close = modal("Change entry", e.auto ? h("p", { class: "muted" }, "Time and names come from Trellix HX and stay as they are.") : null,
      h("div", { class: "form2" }, [["Kind", x.f.kind], ["Turkish time", x.f.at_trt], ["Text", x.f.text], ["Done by", x.f.who], ["Approved by", x.f.approver], ["To whom and how", x.f.contact]].map(([l, i]) => [h("label", {}, l), h("div", {}, i)])), m,
      h("div", { class: "frow", style: "margin-top:14px" }, h("button", { class: "danger", onclick: async () => {
        if (!confirm("Delete this entry? What it said stays in the audit log.")) return;
        try { d = await api(`${base}/${e.id}`, { method: "DELETE" }); close(); draw(); } catch (y) { err(m, y); }
      } }, "Delete"), h("div", { class: "spacer" }), h("button", { onclick: () => close() }, "Cancel"), h("button", { class: "primary", onclick: async () => {
        try { d = await jsend(`${base}/${e.id}`, x.value(), "PATCH"); close(); draw(); } catch (y) { err(m, y); }
      } }, "Save")));
  }
  const typed = {};  // times typed but not set yet: they stay when something else on the page is saved
  const limitText = (x) => ({ met: `met, ${x.done_trt}`, late: `late: due ${x.due_trt}, done ${x.done_trt}`, overdue: `overdue since ${x.due_trt}`, running: `due ${x.due_trt}` })[x.state];
  function milestone(x) {
    const set = (v) => act(async () => { const r = await jsend(`${base}/times/${x.key}`, { at_trt: v }, "PUT"); delete typed[x.key]; return r; });
    const at = h("input", { type: "datetime-local", "aria-label": `${x.label}, Turkish time`, value: typed[x.key] ?? forField(x.at_trt), oninput: () => { typed[x.key] = at.value; } });
    return h("tr", {}, h("td", {}, x.label), h("td", {}, edit ? h("div", { class: "frow" }, at, h("button", { class: "small", onclick: () => (at.value || x.at ? set(at.value) : at.focus()) }, "Set"),
      x.offer_trt ? h("button", { class: "ghost small", title: x.key === "responded" ? "The opening of the case" : "The last entry of this kind in the log", onclick: () => set(forField(x.offer_trt)) }, `Use ${x.offer_trt}`) : null) : x.at_trt || h("span", { class: "muted" }, "not set")));
  }
  function draw() {
    const sev = inv.record.severity;
    top.replaceChildren(
      d.odd.length ? h("div", { class: "banner warn", style: "margin-bottom:12px" }, h("div", {}, d.odd.map((x) => h("div", {}, x)))) : "",
      h("div", { class: "card" }, h("div", { class: "frow" }, h("h3", { style: "margin:0" }, "Time limits"), sevPill(sev), d.limits.length ? h("span", { class: "muted small" }, `counted from the ${d.from_detection ? "detection" : "opening of the case, until a detection time is set"}`) : null),
        d.limits.length ? h("div", { class: "frow", style: "margin-top:8px;gap:18px" }, d.limits.map((x) => h("span", {}, h("b", {}, x.label), " ", pill(limitText(x), LIMIT_CLS[x.state]))))
          : h("p", { class: "muted", style: "margin-bottom:0" }, inv.status === "closed" ? "The case is closed." : !d.limits_set ? ["Sungur has no time limits yet. ", can("admin") ? h("a", { href: "#/time-limits" }, "Set them") : "An admin sets them under Administration › Time limits."]
            : !sev ? "The case has no severity, so no limits run. Set it with Edit on the Overview tab." : `There are no limits for ${sev}, or nothing is due.`)),
      h("div", { class: "card", style: "margin-top:12px" }, h("h3", {}, "Milestones (TRT)"), h("table", { class: "t milestones" },
        h("tr", {}, h("td", {}, "Case opened"), h("td", {}, d.opened_trt)), h("tr", {}, h("td", {}, "Customer first notified"), h("td", {}, d.informed_trt || h("span", { class: "muted" }, "from the log, no entry yet"))), d.milestones.map(milestone)),
      d.spans.length ? h("p", { class: "muted small", style: "margin-bottom:0" }, d.spans.map((x) => `${x.label}: ${spanText(x.minutes)}`).join(" · ")) : null));
    log.replaceChildren(h("div", { class: "card", style: "margin-top:12px;overflow-x:auto" }, h("h3", {}, "Response log"), d.entries.length ? h("table", { class: "t" }, h("tr", {}, ["Time (TRT)", "Kind", "What", "Done by", "Approved by", ""].map((x) => h("th", {}, x))),
      d.entries.map((e) => h("tr", {}, h("td", { style: "white-space:nowrap" }, e.at_trt), h("td", {}, pill(...LOG_KINDS[e.kind])), h("td", { style: "white-space:pre-wrap;overflow-wrap:anywhere" }, e.text, e.contact ? h("div", { class: "muted small" }, e.contact) : null),
        h("td", {}, e.who, e.auto ? h("div", { class: "muted small" }, "from Trellix HX") : null), h("td", {}, e.approver), h("td", { style: "text-align:right" }, edit ? h("button", { class: "ghost small", onclick: () => editDialog(e) }, "Edit") : null))))
      : h("p", { class: "muted", style: "margin-bottom:0" }, "Nothing yet. Write down what was done and who was told; a containment asked for on HX with this case chosen comes in by itself."),
    h("p", { class: "muted small", style: "margin-bottom:0" }, "Notifications, containment, eradication, recovery and the milestones go into the Word report. “Other” is for decisions and stays in Sungur.")));
  }
  draw();
}

/* ---------------- asking for a containment or a release on HX ---------------- */
async function containDialog(tid, aid, name, release, done) {
  const { cases, likely } = await api(`/api/hx/containment/cases?${new URLSearchParams({ tenant_id: tid, agent_id: aid })}`);
  const why = h("textarea", { rows: 2, maxlength: 1000, placeholder: "Ticket, alert or finding" }), m = h("div");
  const sel = h("select", {}, h("option", { value: "" }, "no case"), cases.map((c) => h("option", { value: c.id, selected: c.id === likely }, [c.number, c.name].filter(Boolean).join(" · "))));
  const close = modal(`${release ? "Release" : "Contain"} ${name}`, h("p", { class: "muted" }, "Nothing happens on the controller until an admin approves it on the Containment page."),
    h("div", { class: "form2" }, h("label", {}, "Reason"), why, h("label", {}, "Case"), h("div", {}, sel, h("div", { class: "muted small" }, "Once approved, it goes into the response log of this case, with both names."))), m,
    h("div", { class: "frow", style: "margin-top:14px" }, h("div", { class: "spacer" }), h("button", { onclick: () => close() }, "Cancel"), h("button", { class: release ? "primary" : "danger", onclick: async () => {
      try { await jsend("/api/hx/containment", { tenant_id: tid, agent_id: aid, action: release ? "release" : "contain", reason: why.value, investigation: sel.value }); close(); done(); } catch (e) { err(m, e); }
    } }, release ? "Request release" : "Request containment")));
  why.focus();
}

/* ---------------- Administration > Time limits ---------------- */
async function timeLimitsPage() {
  crumbs(h("span", {}, "Administration"), h("span", {}, "›"), h("b", {}, "Time limits"));
  tabs(null, null, false);
  const d = await api("/api/response-limits"), admin = can("admin"), msg = h("div");
  const hint = { response: "from the detection", notice: "from the detection", update: "from the last notification" };
  const cell = {};
  const table = h("table", { class: "t" }, h("tr", {}, h("th", {}, "Severity"), Object.entries(d.kinds).map(([k, l]) => h("th", {}, l, h("div", { class: "muted small" }, hint[k])))),
    d.severities.map((s) => h("tr", {}, h("td", {}, sevPill(s)), Object.keys(d.kinds).map((k) => h("td", {}, cell[`${s} ${k}`] = h("input", { type: "text", style: "width:90px", value: dueText((d.limits[s] || {})[k]), placeholder: "none", "aria-label": `${s}: ${d.kinds[k]}`, disabled: !admin }))))));
  main(h("div", { class: "page" }, h("h2", { style: "margin:0" }, "Time limits"),
    h("p", { class: "muted" }, "How soon a case needs its first response, the first word to the customer and the next status update, by severity. Write 30m, 4h or 1d; empty means no limit. Days are calendar days. While a case has no detection time, the limits count from its opening. A change applies to all cases at once."),
    msg, h("div", { class: "card" }, table, admin ? h("div", { class: "frow", style: "margin-top:12px" }, h("div", { class: "spacer" }), h("button", { class: "primary", onclick: async () => {
      try {
        const limits = Object.fromEntries(d.severities.map((s) => [s, Object.fromEntries(Object.keys(d.kinds).map((k) => [k, dueMinutes(cell[`${s} ${k}`].value)]))]));
        await jsend("/api/response-limits", { limits }, "PUT"); flash(msg, "Saved");
      } catch (e) { err(msg, e); }
    } }, "Save")) : null)));
}
