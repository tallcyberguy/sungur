/* Sungur: the case record of an investigation (number, customer, severity, people, outcome, related cases), opening a case
 * without evidence, closing and reopening, the filters of the Cases page, and Administration > Customers.
 * Loaded before app.js; uses at call time h, api, jsend, modal, flash, err, pill, can, ME, route, invUrl.
 * Names, notes and reasons are typed by people: textContent only (h()). */
"use strict";

const SEV_CLS = { P1: "bad", P2: "bad", P3: "warn", P4: "info" };
const CASE_STATUS_CLS = { open: "info", "in review": "warn", closed: "muted" };
const OUTCOME_LABEL = { resolved: "Resolved", false_positive: "False positive", handed_over: "Handed over to IT", not_confirmed: "Not confirmed" };
const sevPill = (s) => (s ? pill(s, SEV_CLS[s] || "muted") : null);
const lockPill = (r) => (r.restricted ? h("span", { class: "pill warn", title: "Only the owner and the people named on the case see it" }, "restricted") : null);
const shutPill = (closed) => (closed ? h("span", { class: "pill warn", title: "The case is closed: nothing in it can be changed" }, "closed") : null);
const caseTitle = (i) => (i.number ? `${i.number} · ${i.name}` : i.name);

/* The fields of the form, for a new case and for changing one. r: the record so far. Returns {rows, value()}. */
function caseFields(o, r, fresh) {
  const mayShare = !r.restricted || r.owner === ME.user;  // the server checks it too
  const text = (v, attrs) => h("input", { type: "text", value: v || "", autocomplete: "off", ...attrs });
  const pick = (v, options, attrs) => {
    if (v && !options.some(([k]) => k === v)) options.push([v, `${v} (no active account)`]);
    return h("select", attrs || {}, options.map(([k, l]) => h("option", { value: k, selected: k === (v || "") }, l)));
  };
  const people = [["", "nobody yet"], ...o.people.map((p) => [p.name, p.name])];
  const f = {
    name: text(r.name, { maxlength: 200 }),
    customer: pick(r.customer, [...(r.customer ? [] : [["", "choose…"]]), ...o.customers.map((c) => [c.code, `${c.name} (${c.code})`])]),
    itsm: text(r.itsm, { maxlength: 60, placeholder: "Ticket number in the ITSM" }),
    severity: pick(r.severity, [["", "not set"], ...o.severities.map((s) => [s, s])]),
    classification: text(r.classification, { maxlength: 100, list: "caseClasses", placeholder: "Pick one or write your own" }),
    owner: pick(fresh ? ME.user : r.owner, [...people], { disabled: !mayShare }),
    reviewer: pick(r.reviewer, [...people]),
    phase: pick(r.phase, [["", "not set"], ...o.phases.map((p) => [p, p])]),
  };
  const lock = h("input", { type: "checkbox", checked: r.restricted, disabled: !mayShare, onchange: () => show() });
  const names = new Set(r.people || []);
  const who = h("div", { class: "frow" });
  const note = h("div", { class: "muted small", style: "margin-top:4px" });
  function show() {
    who.hidden = !lock.checked;
    who.replaceChildren(...o.people.filter((p) => p.name !== f.owner.value).map((p) => h("label", {},
      h("input", { type: "checkbox", checked: names.has(p.name), disabled: !mayShare, onchange: (e) => (e.target.checked ? names.add(p.name) : names.delete(p.name)) }), p.name)));
    note.textContent = !mayShare ? `Only the owner (${r.owner}) changes who sees this case.`
      : lock.checked ? "Only the owner and the ticked people see this case. An admin who is not ticked does not see it either. Files in the inbox, HX alerts, acquisitions and containment of its hosts stay visible to everybody."
        : "Everybody who can sign in sees this case.";
  }
  f.owner.addEventListener("change", show);
  show();
  const row = (label, el) => [h("label", {}, label), el];
  if (fresh) {
    f.playbook = pick(r.playbook, [["", o.playbooks.length ? "none, or add one later" : "none in Sungur yet"], ...o.playbooks.map((p) => [p.key, p.title])]);
    f.playbook.addEventListener("change", suggest);
    suggest();
  }
  function suggest() {  // what is still empty comes from the playbook
    const p = o.playbooks.find((x) => x.key === f.playbook.value);
    if (p && !f.severity.value) f.severity.value = p.severity;
    if (p && !f.classification.value) f.classification.value = p.classification;
    if (p && p.restricted) { lock.checked = true; show(); }  // choosing another playbook afterwards does not open the case up again
  }
  const rows = h("div", { class: "form2" }, h("datalist", { id: "caseClasses" }, o.classes.map((c) => h("option", { value: c }))),
    row("Name", f.name), fresh ? row("Playbook", f.playbook) : null, row("Customer", h("div", {}, f.customer,
      r.number ? h("div", { class: "muted small" }, "The case number stays as it is.") : h("div", { class: "muted small" }, "Gives the case its number, which never changes afterwards."))),
    row("ITSM number", f.itsm), row("Severity", f.severity), row("Classification", f.classification), row("Owner", f.owner), row("Reviewer", f.reviewer),
    row("Phase", f.phase), row("Restricted", h("div", {}, lock, who, note)));
  return { rows, value() {
    const v = Object.fromEntries(Object.entries(f).map(([k, el]) => [k, el.value]));
    if (!v.customer) delete v.customer;
    if (mayShare) Object.assign(v, { restricted: lock.checked, people: [...names].filter((n) => n !== v.owner) }); else delete v.owner;
    return v;
  } };
}

async function caseDialog(title, r, button, send) {
  const o = await api("/api/case-options"), form = caseFields(o, r, !r.id), msg = h("div");
  const go = h("button", { class: "primary", onclick: async () => {
    go.disabled = true;
    try { await send(form.value()); close(); } catch (e) { err(msg, e); go.disabled = false; }
  } }, button);
  const close = wideModal(title, o.customers.length ? null : h("div", { class: "banner warn" }, "No customers yet. ",
    can("admin") ? h("a", { href: "#/customers", onclick: () => close() }, "Add the first one") : "An admin adds them under Administration › Customers."),
  form.rows, msg, h("div", { class: "frow", style: "margin-top:14px" }, h("div", { class: "spacer" }), h("button", { onclick: () => close() }, "Cancel"), go));
}

/* pre: values to start with; related_to and reason when it is opened from another case. */
const newCaseDialog = (pre = {}) => caseDialog(pre.related_to ? "Open a related case" : "Open a case", pre, "Open case", async (v) => {
  const r = await jsend("/api/investigations", { ...v, related_to: pre.related_to || "", reason: pre.reason || "" });
  location.hash = invUrl(r.id, v.playbook ? "tasks" : "overview");
});

function closeCaseDialog(inv, done) {
  const r = inv.record, msg = h("div"), needsName = ["P1", "P2"].includes(r.severity);
  const outcome = h("select", {}, h("option", { value: "" }, "choose…"), Object.entries(OUTCOME_LABEL).map(([k, l]) => h("option", { value: k }, l)));
  const approver = h("input", { type: "text", maxlength: 200, autocomplete: "off", placeholder: "Name" });
  const close = modal(`Close ${caseTitle({ ...r, name: inv.name })}`,
    r.tasks && r.tasks.done < r.tasks.total ? h("div", { class: "banner warn" }, `${r.tasks.total - r.tasks.done} of ${r.tasks.total} tasks are not finished. They stay as they are.`) : null,
    h("p", { class: "muted" }, "A closed case is read only: evidence, marks, IOCs, conclusions and notes stay as they are. Only an admin opens it again."),
    h("div", { class: "form2" }, h("label", {}, "Outcome"), outcome, h("label", {}, needsName ? "Approved by" : "Approved by (optional)"), approver),
    needsName ? h("p", { class: "muted small" }, `A ${r.severity} case is closed with an approval. Sungur keeps the name you write here; it does not ask that person.`) : null,
    msg, h("div", { class: "frow", style: "margin-top:14px" }, h("div", { class: "spacer" }), h("button", { onclick: () => close() }, "Cancel"),
      h("button", { class: "primary", onclick: async () => {
        try { await jsend(`/api/investigations/${inv.id}/close`, { outcome: outcome.value, approver: approver.value }); close(); done(); } catch (e) { err(msg, e); }
      } }, "Close case")));
}

/* The card on the Overview tab of an investigation. */
function caseCardOf(inv) {
  const r = inv.record, msg = h("div"), shut = inv.status === "closed", edit = can("analyst") && !shut;
  const act = async (fn) => { try { await fn(); route(); } catch (e) { err(msg, e); } };
  const other = h("input", { type: "text", class: "mono", placeholder: "Case number", "aria-label": "Number of the related case", style: "width:210px" });
  const why = h("input", { type: "text", maxlength: 300, placeholder: "Why, for example: opened in parallel", "aria-label": "Reason", style: "width:270px" });
  const status = edit ? h("select", { title: "Status", onchange: (e) => act(() => jsend(`/api/investigations/${inv.id}`, { status: e.target.value }, "PATCH")) },
    ["open", "in review"].map((s) => h("option", { value: s, selected: s === inv.status }, s))) : pill(inv.status, CASE_STATUS_CLS[inv.status]);
  return h("div", { class: "card", style: "margin-bottom:12px" },
    h("div", { class: "frow", style: "margin-bottom:10px" }, h("h3", { style: "margin:0" }, "Case"),
      r.number ? h("b", { class: "mono" }, r.number) : h("span", { class: "muted small" }, "No number yet: choose a customer"), sevPill(r.severity), lockPill(r), h("div", { class: "spacer" }), status,
      edit ? h("button", { onclick: () => caseDialog("Case record", { ...r, id: inv.id, name: inv.name }, "Save", async (v) => {
        await jsend(`/api/investigations/${inv.id}/record`, v, "PATCH"); route();
      }).catch((e) => err(msg, e)) }, "Edit") : null,
      edit ? h("button", { onclick: () => closeCaseDialog(inv, route) }, "Close case…") : null,
      shut && can("admin") ? h("button", { onclick: () => {
        const reason = prompt("Why is the case opened again?");
        if (reason) act(() => jsend(`/api/investigations/${inv.id}/reopen`, { reason }));
      } }, "Reopen…") : null),
    msg,
    kv([["Customer", r.customer_name || r.customer], ["ITSM number", r.itsm], ["Classification", r.classification], ["Owner", r.owner], ["Reviewer", r.reviewer], ["Phase", r.phase], ["Tasks", r.tasks ? h("a", { href: invUrl(inv.id, "tasks") }, taskPill(shut ? { ...r.tasks, overdue: 0 } : r.tasks)) : null],
      ["Opened (TRT)", `${r.opened_trt}${r.created_by ? ` by ${r.created_by}` : ""}`], ["Seen by", r.restricted ? [r.owner, ...r.people].join(", ") : null],
      ["Closed (TRT)", shut ? [r.closed_trt, r.closed_by && `by ${r.closed_by}`].filter(Boolean).join(" ") || "before case records existed" : null], ["Outcome", OUTCOME_LABEL[r.outcome]], ["Approved by", r.approver]]),
    r.related.length || edit ? h("div", { style: "margin-top:12px" }, h("div", { class: "muted small" }, "Related cases"),
      r.related.map((x) => h("div", { class: "frow", style: "margin-top:4px" }, h("a", { href: invUrl(x.id) }, caseTitle(x)), pill(x.status, CASE_STATUS_CLS[x.status]), h("span", { class: "muted" }, x.reason),
        edit ? h("button", { class: "ghost small", title: "Remove this relation", onclick: () => act(() => api(`/api/investigations/${inv.id}/related?other=${x.id}`, { method: "DELETE" })) }, "Remove") : null)),
      edit ? h("div", { class: "frow", style: "margin-top:6px" }, other, why, h("button", { onclick: () => act(() => jsend(`/api/investigations/${inv.id}/related`, { other: other.value, reason: why.value })) }, "Add")) : null) : null);
}

/* ---------------- filters of the Cases page ---------------- */
const caseFilter = { q: "", status: "", severity: "", customer: "", mine: false };

/* Returns {el, apply(investigations)}; changed() is called when the choice changes. */
function caseFilterBar(changed) {
  const set = (k) => (e) => { caseFilter[k] = e.target.type === "checkbox" ? e.target.checked : e.target.value; changed(); };
  const customer = h("select", { title: "Customer", onchange: set("customer") });
  const pick = (k, title, options) => h("select", { title, onchange: set(k) }, options.map(([v, l]) => h("option", { value: v, selected: v === caseFilter[k] }, l)));
  const count = h("span", { class: "muted small" });
  const el = h("div", { class: "frow", style: "margin-bottom:12px" },
    h("input", { type: "search", placeholder: "Number, name, ITSM number, host…", value: caseFilter.q, style: "min-width:260px", oninput: set("q") }),
    pick("status", "Status", [["", "Any status"], ["active", "Not closed"], ["open", "Open"], ["in review", "In review"], ["closed", "Closed"]]),
    pick("severity", "Severity", [["", "Any severity"], ...["P1", "P2", "P3", "P4"].map((s) => [s, s]), ["none", "Not set"]]),
    customer, h("label", {}, h("input", { type: "checkbox", checked: caseFilter.mine, onchange: set("mine") }), "mine"), count);
  return { el, apply(invs) {
    const names = new Map(invs.filter((i) => i.customer).map((i) => [i.customer, i.customer_name || i.customer]));
    if (caseFilter.customer && caseFilter.customer !== "none" && !names.has(caseFilter.customer)) caseFilter.customer = "";
    const options = [["", "Any customer"], ...[...names].sort((a, b) => a[1].localeCompare(b[1])), ["none", "No customer"]], key = options.join();
    if (customer._key !== key) customer.replaceChildren(...options.map(([v, l]) => h("option", { value: v }, l)));
    customer._key = key;
    customer.value = caseFilter.customer;
    const f = caseFilter, q = f.q.trim().toLowerCase();
    const got = invs.filter((i) => (!f.status || (f.status === "active" ? i.status !== "closed" : i.status === f.status))
      && (!f.severity || (i.severity || "none") === f.severity) && (!f.customer || (i.customer || "none") === f.customer)
      && (!f.mine || i.owner === ME.user || i.reviewer === ME.user)
      && (!q || [i.number, i.name, i.itsm, i.classification, i.customer_name, ...i.cases.map((c) => c.host)].some((x) => (x || "").toLowerCase().includes(q))));
    count.textContent = got.length === invs.length ? `${invs.length}` : `${got.length} of ${invs.length}`;
    return got;
  } };
}

/* ---------------- Administration > Customers ---------------- */
async function customersPage() {
  crumbs(h("span", {}, "Administration"), h("span", {}, "›"), h("b", {}, "Customers"));
  tabs(null, null, false);
  const msg = h("div"), box = h("div"), admin = can("admin");
  main(h("div", { class: "page" },
    h("div", { class: "frow" }, h("h2", { style: "margin:0" }, "Customers"), h("div", { class: "spacer" }), admin ? h("button", { class: "primary", onclick: () => edit(null) }, "New customer") : null),
    h("p", { class: "muted" }, "The code is part of every case number, for example 1121-ACME-2027-001, so it cannot be changed later. A customer that has or had cases stays."), msg, box));
  let d;
  function edit(u) {
    const name = h("input", { type: "text", maxlength: 200, value: u ? u.name : "" });
    const code = h("input", { type: "text", class: "mono", maxlength: 12, value: u ? u.code : "", disabled: !!u, placeholder: "A to Z and digits, 2 to 12", oninput: () => { code.value = code.value.toUpperCase(); } });
    const tenant = h("select", {}, h("option", { value: "" }, "none"), d.tenants.map((t) => h("option", { value: t.id, selected: !!u && t.id === u.tenant_id }, t.name)));
    const m = h("div");
    const close = modal(u ? u.name : "New customer", h("div", { class: "form2" }, h("label", {}, "Name"), name, h("label", {}, "Code"), code, h("label", {}, "HX tenant"), tenant), m,
      h("div", { class: "frow", style: "margin-top:14px" }, h("div", { class: "spacer" }), h("button", { onclick: () => close() }, "Cancel"), h("button", { class: "primary", onclick: async () => {
        try {
          await jsend(u ? `/api/customers/${u.code}` : "/api/customers", { name: name.value, code: code.value, tenant_id: tenant.value }, u ? "PATCH" : "POST");
          close(); flash(msg, `Saved: ${name.value}`); draw();
        } catch (e) { err(m, e); }
      } }, "Save")));
    name.focus();
  }
  async function draw() {
    d = await api("/api/customers");
    const tenant = Object.fromEntries(d.tenants.map((t) => [t.id, t.name]));
    box.replaceChildren(d.customers.length ? h("table", { class: "t" }, h("tr", {}, ["Name", "Code", "HX tenant", ""].map((x) => h("th", {}, x))),
      d.customers.map((u) => h("tr", {}, h("td", {}, h("b", {}, u.name)), h("td", { class: "mono" }, u.code), h("td", {}, tenant[u.tenant_id] || ""),
        h("td", { style: "text-align:right" }, admin ? [h("button", { class: "small", onclick: () => edit(u) }, "Edit"), " ",
          u.used ? null : h("button", { class: "small", onclick: async () => {
            if (!confirm(`Remove ${u.name}?`)) return;
            try { await api(`/api/customers/${u.code}`, { method: "DELETE" }); flash(msg, `Removed: ${u.name}`); draw(); } catch (e) { err(msg, e); }
          } }, "Remove")] : null)))) : h("div", { class: "muted" }, admin ? "None yet. Add one to open the first case with a number." : "None yet. An admin adds them."));
  }
  await draw();
}
