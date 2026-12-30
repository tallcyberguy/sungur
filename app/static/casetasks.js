/* Sungur: the Tasks tab of an investigation (checklist, tasks, and the playbook to read next to them) and Administration > Playbooks.
 * Loaded before app.js; uses at call time h, api, jsend, main, modal, flash, err, pill, can, crumbs, tabs, when, ME, invUrl, newCaseDialog.
 * Playbook text comes from files and people: textContent only (h()). */
"use strict";

const TASK_CLS = { open: "info", "in progress": "warn", done: "ok", "not needed": "muted" };
/* What a task can open: label and address. The keys are playbooks.ACTIONS. */
const TASK_ACTIONS = {
  evidence: ["Add evidence", () => "#/"], findings: ["Findings", (i) => invUrl(i, "findings")], timeline: ["Timeline", (i) => invUrl(i, "timeline")],
  search: ["Search", (i) => invUrl(i, "search")], conclusions: ["Conclusions", (i) => invUrl(i, "conclusions")], iocs: ["IOCs", (i) => invUrl(i, "iocs")],
  report: ["Report", (i) => invUrl(i, "report")], sweep: ["HX IOC sweeps", () => "#/hx/sweeps"], hosts: ["HX hosts", () => "#/hx/hosts"], acquisitions: ["HX acquisitions", () => "#/hx/acquisitions"],
};

/* ---------------- due times: minutes, written as 30m, 4h or 1d ---------------- */
const dueText = (m) => (!m ? "" : m % 1440 === 0 ? `${m / 1440}d` : m % 60 === 0 ? `${m / 60}h` : `${m}m`);
function dueMinutes(s) {
  const x = /^\s*(\d{1,6})\s*([mhd])\s*$/i.exec(s);
  if (!s.trim()) return null;
  if (!x || !Number(x[1])) throw new Error(`“${s}” is not a time: write 30m, 4h or 1d`);
  return Number(x[1]) * { m: 1, h: 60, d: 1440 }[x[2].toLowerCase()];
}
const dueLine = (by) => Object.entries(by || {}).sort().map(([s, m]) => `${s} ${dueText(m)}`).join(" · ");

/* "2 of 9 tasks" with the overdue ones, for lists. n: {total, done, overdue} or nothing. */
const taskPill = (n) => (n ? h("span", { class: `pill ${n.overdue ? "bad" : n.done === n.total ? "ok" : "muted"}`, title: "Checklist and tasks that are done or not needed" },
  `${n.done} of ${n.total} tasks${n.overdue ? `, ${n.overdue} overdue` : ""}`) : null);

/* ---------------- reading a playbook ---------------- */
function copyButton(text) {
  const b = h("button", { class: "ghost small", onclick: () => { navigator.clipboard?.writeText(text); b.textContent = "Copied"; } }, "Copy");
  return b;
}

/* The parts that are not tasks. on: {raise(severity), open(key)} on a case that can be changed; a decision then offers its step. */
function playbookGuide(p, on, titles) {
  const part = (title, rows, open) => (rows.length ? h("details", { class: "card about", style: "margin-top:12px", open }, h("summary", {}, h("b", {}, title), h("span", { class: "muted" }, ` ${rows.length}`)), h("div", { style: "margin-top:8px" }, rows)) : null);
  return [
    p.summary ? h("p", { class: "muted", style: "white-space:pre-wrap" }, p.summary) : null,
    part("Severity", p.severity_rules.map((r) => h("div", { class: "frow pbrow" }, sevPill(r.severity), h("span", {}, r.when))), true),
    part("Decision points", p.decisions.map((d) => h("div", { class: "pbrow" }, h("b", {}, d.when), d.then ? h("div", { style: "white-space:pre-wrap" }, d.then) : null,
      on && (d.raise_to || d.open) ? h("div", { class: "frow", style: "margin-top:4px" },
        d.raise_to ? h("button", { class: "small", onclick: () => on.raise(d.raise_to) }, `Set severity to ${d.raise_to}`) : null,
        d.open ? h("button", { class: "small", onclick: () => on.open(d.open, d.when) }, `Open a related case: ${(titles || {})[d.open] || d.open}`) : null)
        : d.raise_to || d.open ? h("div", { class: "muted small" }, [d.raise_to && `severity to ${d.raise_to}`, d.open && `related case with ${d.open}`].filter(Boolean).join(" · ")) : null)), true),
    part("Queries", p.queries.map((q) => h("div", { class: "pbrow" }, h("div", { class: "frow" }, h("b", {}, q.title), copyButton(q.query)), h("pre", { class: "log rulecode" }, q.query)))),
    part("Closing criteria", p.closing.map((c) => h("div", { class: "pbrow" }, c))),
    part("Notes", p.notes.map((n) => h("div", { class: "pbrow" }, h("b", {}, n.title), n.folder ? h("span", { class: "muted small" }, ` ${n.folder}`) : null, n.content ? h("div", { style: "white-space:pre-wrap;overflow-wrap:anywhere" }, n.content) : null))),
    p.monitoring_days ? h("p", { class: "muted small" }, `Extra monitoring after recovery: ${p.monitoring_days} days.`) : null,
  ];
}

/* ---------------- the Tasks tab ---------------- */
const taskView = { left: false, mine: false };

async function invTasks(inv) {
  const edit = can("analyst") && inv.status !== "closed", msg = h("div"), box = h("div"), base = `/api/investigations/${inv.id}`, mine = view;
  main(h("div", { class: "page wide" }, msg, box));
  let d = await api(`${base}/tasks`);
  const act = async (fn, redraw = true) => {
    try { const r = await fn(); msg.replaceChildren(); if (view !== mine) return; d = r; if (redraw) draw(); } catch (e) { err(msg, e); draw(); }
  };
  const send = (t, body, redraw) => act(() => jsend(`${base}/tasks/${t.id}`, body, "PATCH"), redraw);
  const on = edit && {
    raise: (severity) => act(async () => { await jsend(`${base}/record`, { severity }, "PATCH"); inv.record.severity = severity; return api(`${base}/tasks`); }),
    open: (key, why) => newCaseDialog({ playbook: key, customer: inv.record.customer, itsm: inv.record.itsm, owner: ME.user, restricted: inv.record.restricted,
      people: [inv.record.owner, ...inv.record.people].filter((x) => x && x !== ME.user), related_to: inv.id, reason: why.slice(0, 300) }).catch((e) => err(msg, e)),
  };
  function dueDialog(t) {
    const at = h("input", { type: "datetime-local", value: (t.due_trt || "").replace(" ", "T") }), m = h("div");
    const save = async (v) => { try { d = await jsend(`${base}/tasks/${t.id}`, { due_trt: v }, "PATCH"); close(); draw(); } catch (e) { err(m, e); } };
    const close = modal("Due time", h("p", { class: "muted" }, t.title), h("div", { class: "form2" }, h("label", {}, "Turkish time"), at), m,
      h("div", { class: "frow", style: "margin-top:14px" }, t.by_hand ? h("button", { onclick: () => save("") }, t.timed ? "Back to the playbook's time" : "No due time") : null, h("div", { class: "spacer" }),
        h("button", { onclick: () => close() }, "Cancel"), h("button", { class: "primary", onclick: () => (at.value ? save(at.value) : err(m, new Error("choose a day and a time"))) }, "Save")));
  }
  function row(t) {
    const note = h("textarea", { rows: 1, maxlength: 5000, placeholder: "Note", "aria-label": `Note: ${t.title}`, readonly: !edit, onchange: () => send(t, { note: note.value }, false) });
    note.value = t.note;
    const status = (v) => {  // the note goes with it: a task that is not needed has to say why
      if (v === "not needed" && !note.value.trim()) note.value = prompt("Why is this task not needed?") || "";
      send(t, { status: v, note: note.value });
    };
    const finished = ["done", "not needed"].includes(t.status), action = TASK_ACTIONS[t.action];
    const who = d.people.includes(t.assignee) || !t.assignee ? d.people : [t.assignee, ...d.people];
    return h("tr", { class: finished ? "tdone" : "" },
      h("td", {}, t.kind === "check" ? h("input", { type: "checkbox", checked: t.status === "done", disabled: !edit, "aria-label": t.title, onchange: (e) => status(e.target.checked ? "done" : "open") }) : null,
        edit && (t.kind !== "check" || t.status === "not needed") ? h("select", { "aria-label": `Status: ${t.title}`, onchange: (e) => status(e.target.value) }, d.statuses.map((s) => h("option", { value: s, selected: s === t.status }, s)))
          : t.kind !== "check" ? pill(t.status, TASK_CLS[t.status]) : null),
      h("td", {}, h("div", { class: "ttitle" }, t.title), t.text ? h("div", { class: "muted small", style: "white-space:pre-wrap" }, t.text) : null,
        h("div", { class: "frow small" }, t.phase ? h("span", { class: "muted" }, t.phase) : null, action ? h("a", { href: action[1](inv.id) }, action[0]) : null,
          t.finished_by ? h("span", { class: "muted" }, `${t.status} ${t.finished_trt} by ${t.finished_by}`) : null,
          t.kind === "own" && edit ? h("button", { class: "ghost small", onclick: () => confirm(`Delete the task “${t.title}”?`) && act(() => api(`${base}/tasks/${t.id}`, { method: "DELETE" })) }, "Delete") : null)),
      h("td", { style: "white-space:nowrap" }, edit ? h("button", { class: "ghost small", title: "Change the due time", onclick: () => dueDialog(t) }, t.due_trt || "set") : t.due_trt,
        t.overdue ? h("div", {}, pill("overdue", "bad")) : t.late ? h("div", { class: "small", style: "color:var(--warn)" }, "finished late") : null, t.by_hand ? h("div", { class: "muted small" }, "set by hand") : null),
      h("td", {}, edit ? h("select", { "aria-label": `Assignee: ${t.title}`, onchange: (e) => send(t, { assignee: e.target.value }) }, ["", ...who].map((p) => h("option", { value: p, selected: p === t.assignee }, p || "nobody"))) : t.assignee),
      h("td", { class: "tnote" }, note));
  }
  const table = (rows) => h("table", { class: "t tasktable" }, h("tr", {}, ["Status", "Task", "Due (TRT)", "Assignee", "Note"].map((x) => h("th", {}, x))), rows.map(row));
  function draw() {
    const all = d.tasks, left = all.filter((t) => !["done", "not needed"].includes(t.status));
    const shown = all.filter((t) => (!taskView.left || left.includes(t)) && (!taskView.mine || t.assignee === ME.user));
    const has = new Set(d.playbooks.map((p) => p.key)), more = d.available.filter((p) => !has.has(p.key));
    const titles = Object.fromEntries(d.available.map((p) => [p.key, p.title]));
    const choose = h("select", { "aria-label": "Playbook" }, h("option", { value: "" }, "choose a playbook…"), more.map((p) => h("option", { value: p.key }, p.title)));
    const own = h("input", { type: "text", maxlength: 300, placeholder: "Another task", "aria-label": "New task", style: "min-width:260px" });
    const phase = h("select", { "aria-label": "Phase of the new task" }, h("option", { value: "" }, "no phase"), d.phases.map((p) => h("option", { value: p }, p)));
    const tick = (k, label) => h("label", {}, h("input", { type: "checkbox", checked: taskView[k], onchange: (e) => { taskView[k] = e.target.checked; draw(); } }), label);
    const part = (kind) => shown.filter((t) => (kind === "check") === (t.kind === "check"));
    const n = { total: all.length, done: all.length - left.length, overdue: inv.status === "closed" ? 0 : all.filter((t) => t.overdue).length };
    box.replaceChildren(
      h("div", { class: "frow", style: "margin-bottom:12px" }, all.length ? taskPill(n) : null, sevPill(inv.record.severity),
        d.playbooks.map((p) => h("span", { class: "muted small", title: `Version ${p.version}, added ${p.added_trt} by ${p.added_by}` }, p.title,
          edit && !all.some((t) => t.playbook === p.key && t.updated_by) ? h("button", { class: "ghost small", title: "Take this playbook away; possible until work on its tasks starts", onclick: () => act(() => api(`${base}/playbooks/${p.key}`, { method: "DELETE" })) }, "✕") : null)),
        h("div", { class: "spacer" }), all.length ? [tick("left", "not finished"), tick("mine", "mine")] : null,
        edit && more.length ? [choose, h("button", { class: d.playbooks.length ? "" : "primary", onclick: () => (choose.value ? act(() => jsend(`${base}/playbooks`, { playbook: choose.value })) : choose.focus()) }, "Add playbook")] : null),
      !inv.record.severity && all.some((t) => t.timed && !t.by_hand) ? h("div", { class: "banner warn" }, "The case has no severity, so the playbook's due times do not run. Set it with Edit on the Overview tab.") : "",
      edit && !inv.record.restricted && d.playbooks.some((p) => p.restricted) ? h("div", { class: "banner warn" }, "This playbook is meant for restricted cases, but everybody can see this case. Restrict it with Edit on the Overview tab.") : "",
      !all.length ? h("div", { class: "card muted" }, d.available.length ? "No tasks yet. Add a playbook, or write a task of your own below."
        : ["No tasks yet, and Sungur has no playbooks. ", can("admin") ? h("a", { href: "#/playbooks" }, "Import them") : "An admin imports them under Administration › Playbooks."]) : "",
      part("check").length ? h("div", { class: "card", style: "margin-bottom:12px" }, h("h3", {}, "Checklist for the first hour"), table(part("check"))) : "",
      part("task").length || edit ? h("div", { class: "card" }, h("h3", {}, "Tasks"), part("task").length ? table(part("task")) : all.length ? h("div", { class: "muted" }, "Nothing to show.") : null,
        edit ? h("div", { class: "frow", style: "margin-top:10px" }, own, phase, h("button", { onclick: () => (own.value.trim() ? act(() => jsend(`${base}/tasks`, { title: own.value, phase: phase.value })) : own.focus()) }, "Add task")) : null) : "",
      ...d.playbooks.map((p) => h("div", { style: "margin-top:18px" }, h("h2", {}, p.title), playbookGuide(p, on, titles))));
  }
  draw();
}

/* ---------------- Administration > Playbooks ---------------- */
const startsLocked = (p) => (p.restricted ? h("span", { class: "pill warn", title: "A new case with this playbook starts as restricted" }, "restricted cases") : null);

async function playbooksPage(key, mode) {
  const admin = can("admin"), msg = h("div"), box = h("div");
  crumbs(h("span", {}, "Administration"), h("span", {}, "›"), key ? h("a", { href: "#/playbooks", class: "muted" }, "Playbooks") : h("b", {}, "Playbooks"), ...(key ? [h("span", {}, "›"), h("b", {}, key === "+" ? "New" : key)] : []));
  tabs(null, null, false);
  if (key === "+" || (key && mode === "edit" && admin)) return playbookEditor(key === "+" ? null : await api(`/api/playbooks/${encodeURIComponent(key)}`));
  if (key) return playbookView(await api(`/api/playbooks/${encodeURIComponent(key)}`));
  const pick = h("input", { type: "file", accept: ".json,application/json", multiple: true, hidden: true, onchange: () => importFiles([...pick.files]).finally(() => { pick.value = ""; }) });
  main(h("div", { class: "page wide" },
    h("div", { class: "frow" }, h("h2", { style: "margin:0" }, "Playbooks"), h("div", { class: "spacer" }), admin ? [pick, h("button", { onclick: () => pick.click() }, "Import files…"), h("a", { class: "btn", href: "#/playbooks/+" }, "New playbook")] : null),
    h("p", { class: "muted" }, "A playbook gives a case its checklist and tasks. The case gets a copy: changing a playbook does not change cases that have it. Files can be DFIR-IRIS case templates (JSON) or exports from Sungur."), msg, box));

  async function importFiles(files) {
    const done = [], bad = [];
    for (const f of files) {
      const text = await f.text(), put = (replace) => jsend("/api/playbooks/import", { text, replace });
      try {
        let r;
        try { r = await put(false); } catch (e) {
          if (!/^already in Sungur/.test(e.message)) throw e;
          if (!confirm(`${f.name}: ${e.message}. Replace with the file? What was added in Sungur, such as due times, is then only in the older version.`)) continue;
          r = await put(true);
        }
        done.push(...r.playbooks.map((p) => `${p.title}. Tasks: ${p.tasks}, checklist items: ${p.checklist}`));
      } catch (e) { bad.push(`${f.name}: ${e.message}`); }
    }
    msg.replaceChildren(done.length ? h("div", { class: "banner ok" }, "Imported. ", done.map((x) => h("div", { class: "small" }, x))) : "", bad.length ? h("div", { class: "banner bad" }, "Not imported. ", bad.map((x) => h("div", { class: "small" }, x))) : "");
    draw();
  }
  async function draw() {
    const d = await api("/api/playbooks");
    const act = async (fn) => { try { await fn(); } catch (e) { err(msg, e); } draw(); };
    box.replaceChildren(d.playbooks.length ? h("div", { class: "card", style: "overflow-x:auto" }, h("table", { class: "t" }, h("tr", {}, ["Playbook", "Classification", "Severity", "Tasks", "Checklist", "With due time", "Version", ""].map((x) => h("th", {}, x))),
      d.playbooks.map((p) => h("tr", {}, h("td", {}, h("a", { href: `#/playbooks/${p.key}` }, p.title), h("div", { class: "muted small mono" }, p.key), startsLocked(p)), h("td", { class: "small" }, p.classification), h("td", {}, sevPill(p.severity)),
        h("td", { class: "num" }, p.tasks), h("td", { class: "num" }, p.checklist), h("td", { class: "num" }, p.timed ? `${p.timed} of ${p.tasks + p.checklist}` : "none"), h("td", { class: "small" }, `${p.version} · ${when(p.updated)} · ${p.updated_by}`),
        h("td", { style: "white-space:nowrap;text-align:right" }, p.active ? null : pill("off", "muted"), admin ? [" ", h("a", { class: "btn small", href: `#/playbooks/${p.key}/edit` }, "Edit"), " ",
          h("button", { class: "small", title: "A playbook that is off cannot be chosen for a case", onclick: () => act(() => jsend(`/api/playbooks/${p.key}`, { active: !p.active }, "PATCH")) }, p.active ? "Switch off" : "Switch on"), " ",
          h("button", { class: "small", onclick: () => confirm(`Delete the playbook “${p.title}”? Cases that have it keep their copy.`) && act(() => api(`/api/playbooks/${p.key}`, { method: "DELETE" })) }, "Delete")] : null)))))
      : h("div", { class: "muted" }, admin ? "None yet. Import your DFIR-IRIS case templates, or write one." : "None yet. An admin adds them."));
  }
  await draw();
}

function playbookView(p) {
  const list = (title, rows) => (rows.length ? h("div", { class: "card", style: "margin-top:12px" }, h("h3", {}, title), h("table", { class: "t" }, h("tr", {}, ["", "Task", "Phase", "Due after opening"].map((x) => h("th", {}, x))),
    rows.map((t, i) => h("tr", {}, h("td", { class: "muted" }, i + 1), h("td", {}, t.title, t.text ? h("div", { class: "muted small", style: "white-space:pre-wrap" }, t.text) : null), h("td", {}, t.phase || ""), h("td", { class: "small" }, dueLine(t.due)))))) : null);
  main(h("div", { class: "page wide" }, h("div", { class: "frow" }, h("h2", { style: "margin:0" }, p.title), sevPill(p.severity), startsLocked(p), p.active ? null : pill("off", "muted"), h("div", { class: "spacer" }),
    h("button", { onclick: async () => {
      const d = await api(`/api/playbooks/${p.key}/export`), url = URL.createObjectURL(new Blob([JSON.stringify(d, null, 1)], { type: "application/json" }));
      h("a", { href: url, download: `playbook-${p.key}.json` }).click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } }, "Export"), can("admin") ? h("a", { class: "btn", href: `#/playbooks/${p.key}/edit` }, "Edit") : null),
  p.description ? h("p", {}, p.description) : null, list("Checklist for the first hour", p.checklist), list("Tasks", p.tasks), playbookGuide(p),
  h("p", { class: "muted small", style: "margin-top:14px" }, `Version ${p.version}. `, p.history.map((v) => `${v.version}: ${when(v.at)} by ${v.by}`).join(" · "))));
}

/* A list of rows with the same fields. fields: [key, label, kind, options]; kind: text, area, pick, due. Returns {el, value()}. */
function rowsEditor(title, hint, fields, rows, empty) {
  const box = h("div"), items = rows.map((r) => make(r));
  function make(r) {
    const get = {}, el = h("div", { class: "pbedit" });
    const inputs = fields.map(([k, label, kind, options]) => {
      let x;
      if (kind === "due") {
        const f = ["P1", "P2", "P3", "P4"].map((s) => [s, h("input", { type: "text", value: dueText((r.due || {})[s]), placeholder: s, title: `${s}: 30m, 4h or 1d after the case was opened`, "aria-label": `${label} ${s}`, style: "width:62px" })]);
        get[k] = () => Object.fromEntries(f.map(([s, i]) => [s, dueMinutes(i.value)]).filter(([, v]) => v));
        x = h("div", { class: "frow" }, f.map(([, i]) => i));
      } else {
        x = kind === "pick" ? h("select", { "aria-label": label }, options.map(([v, l]) => h("option", { value: v, selected: v === (r[k] || "") }, l)))
          : kind === "area" ? h("textarea", { rows: 2, "aria-label": label, placeholder: label }) : h("input", { type: "text", "aria-label": label, placeholder: label });
        if (kind !== "pick") x.value = r[k] || "";
        get[k] = () => x.value;
      }
      return h("div", { class: kind === "text" || kind === "area" ? "wide" : "" }, x);
    });
    const it = { el, value: () => Object.fromEntries(Object.entries(get).map(([k, f]) => [k, f()])) };
    const move = (by) => { const i = items.indexOf(it), to = i + by; if (to < 0 || to >= items.length) return; items.splice(i, 1); items.splice(to, 0, it); show(); };
    el.append(h("div", { class: "pbfields" }, inputs), h("div", { class: "pbtools" }, h("button", { class: "ghost small", title: "Move up", onclick: () => move(-1) }, "↑"), h("button", { class: "ghost small", title: "Move down", onclick: () => move(1) }, "↓"),
      h("button", { class: "ghost small", title: "Remove", onclick: () => { items.splice(items.indexOf(it), 1); show(); } }, "✕")));
    return it;
  }
  const show = () => box.replaceChildren(...items.map((i) => i.el));
  show();
  return { value: () => items.map((i) => i.value()), el: h("div", { class: "card", style: "margin-top:12px" }, h("h3", {}, title), hint ? h("p", { class: "muted small" }, hint) : null, box,
    h("button", { class: "small", style: "margin-top:8px", onclick: () => { items.push(make(empty || {})); show(); box.lastElementChild.querySelector("input,textarea,select").focus(); } }, "Add")) };
}

async function playbookEditor(p) {
  const o = await api("/api/playbooks"), old = p, msg = h("div");
  p = p || { tasks: [], checklist: [], severity_rules: [], decisions: [], queries: [], closing: [], notes: [] };
  const input = (k, attrs) => { const x = h("input", { type: "text", ...attrs }); x.value = p[k] || ""; return x; };
  const sev = [["", "not set"], ...o.severities.map((s) => [s, s])];
  const f = { title: input("title", { maxlength: 200 }), key: input("key", { class: "mono", maxlength: 40, disabled: !!old, placeholder: "for example pb-01" }), classification: input("classification", { maxlength: 100 }),
    severity: h("select", {}, sev.map(([v, l]) => h("option", { value: v, selected: v === (p.severity || "") }, l))), description: h("textarea", { rows: 2 }), summary: h("textarea", { rows: 3 }), monitoring_days: h("input", { type: "text", inputmode: "numeric", value: p.monitoring_days || 0 }) };
  const lock = h("input", { type: "checkbox", checked: p.restricted });
  f.description.value = p.description || ""; f.summary.value = p.summary || "";
  const phases = [["", "no phase"], ...o.phases.map((x) => [x, x])], actions = [["", "opens nothing"], ...o.actions.filter(Boolean).map((a) => [a, `opens ${TASK_ACTIONS[a][0]}`])];
  const books = [["", "no related case"], ...o.playbooks.filter((x) => x.key !== p.key).map((x) => [x.key, `related case: ${x.title}`])];
  for (const d of p.decisions) if (d.open && !books.some(([k]) => k === d.open)) books.push([d.open, `related case: ${d.open} (not in Sungur)`]);
  const parts = {
    checklist: rowsEditor("Checklist for the first hour", "Due times count from the opening of the case, by severity: 30m, 4h or 1d. Days are calendar days.", [["title", "Item", "text"], ["due", "Due", "due"]], p.checklist),
    tasks: rowsEditor("Tasks", null, [["title", "Task", "text"], ["text", "What to do", "area"], ["phase", "Phase", "pick", phases], ["action", "Opens", "pick", actions], ["due", "Due", "due"]], p.tasks),
    severity_rules: rowsEditor("Severity", "When which severity applies.", [["severity", "Severity", "pick", sev.slice(1)], ["when", "When", "text"]], p.severity_rules, { severity: "P1" }),
    decisions: rowsEditor("Decision points", "The step is offered as a button on the case.", [["when", "When", "text"], ["then", "Then", "area"], ["raise_to", "Severity", "pick", [["", "severity stays"], ...o.severities.map((s) => [s, `severity to ${s}`])]], ["open", "Related case", "pick", books]], p.decisions),
    queries: rowsEditor("Queries", null, [["title", "Title", "text"], ["query", "Query", "area"]], p.queries),
    closing: rowsEditor("Closing criteria", null, [["text", "Criterion", "text"]], p.closing.map((text) => ({ text }))),
    notes: rowsEditor("Notes", null, [["title", "Title", "text"], ["folder", "Folder", "text"], ["content", "Text", "area"]], p.notes),
  };
  const save = async () => {
    try {
      const v = Object.fromEntries([...Object.entries(f).map(([k, x]) => [k, x.value]), ...Object.entries(parts).map(([k, x]) => [k, x.value()])]);
      v.monitoring_days = Number(v.monitoring_days);  // not a number: the server refuses it
      v.closing = v.closing.map((x) => x.text);
      v.restricted = lock.checked;
      const r = await jsend("/api/playbooks", { playbook: v, base: old ? old.version : null }, "PUT");
      location.hash = `#/playbooks/${r.key}`;
    } catch (e) { err(msg, e); msg.scrollIntoView({ block: "center" }); }
  };
  const buttons = () => h("div", { class: "frow", style: "margin:12px 0" }, h("div", { class: "spacer" }), h("a", { class: "btn", href: old ? `#/playbooks/${old.key}` : "#/playbooks" }, "Cancel"), h("button", { class: "primary", onclick: save }, "Save"));
  main(h("div", { class: "page" }, h("h2", { style: "margin:0" }, old ? `Edit ${old.title}` : "New playbook"), old ? h("p", { class: "muted" }, "Saving makes a new version. Cases that have this playbook keep the version they got.") : null, buttons(), msg,
    h("div", { class: "card" }, h("div", { class: "form2", style: "margin-top:0" }, [["Title", f.title], ["Key", f.key], ["Classification", f.classification], ["Severity of a new case", f.severity], ["Restricted", h("label", { style: "color:var(--text)" }, lock, " A new case starts as restricted: only its owner and the people named on it see it")], ["Purpose", f.description], ["Summary", f.summary], ["Extra monitoring (days)", f.monitoring_days]].map(([l, x]) => [h("label", {}, l), x]))),
    Object.values(parts).map((x) => x.el), buttons()));
}
