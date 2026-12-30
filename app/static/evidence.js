/* Sungur: adding evidence (upload queue, inbox) and moving collections between hosts and investigations.
 * Loaded before app.js, uses its helpers (h, api, bytes, pill, modal from users.js) at call time.
 * A file is uploaded once and then added; a password or "already there" question is answered without sending it again. */
"use strict";

const EVIDENCE_RE = /\.(zip|7z|evtx|mans|mem|raw|lime|vmem|dmp|e01|ex01|dd|img|vmdk|vhd|vhdx|qcow2|001)$/i;
const SOURCE_LABEL = { velociraptor: "Velociraptor", kape: "KAPE", mans: "HX triage", evtx: "Event logs",
  memory: "Memory image", disk: "Disk image" };
const jpost = (path, body) => api(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
const collectedAt = (t) => String(t || "").slice(0, 16).replace("T", " ");

/* The queue outlives the page view: uploads go on while the analyst looks at a case. */
const upq = { items: [], running: false, onAdded: null };
window.addEventListener("beforeunload", (e) => { if (upq.items.some((i) => i.state === "uploading")) e.preventDefault(); });

/* One queue item per archive; loose .evtx files of one drop are one set (one computer's logs, usually). */
function evidenceItems(entries, batch) {
  const ok = entries.filter((e) => EVIDENCE_RE.test(e.name)), logs = ok.filter((e) => /\.evtx$/i.test(e.name));
  const set = logs.length > 1 ? logs : [];
  const item = (label, files, extra) => ({ label, files, batch, state: "waiting", staged: [], done: 0, msg: "",
    target: batch.investigation, size: files.reduce((a, f) => a + f.size, 0), ...extra });
  return [
    ...ok.filter((e) => !set.includes(e)).map((e) => item(e.name, [e])),
    ...(set.length ? [item(`${set.length} event log files (one set)`, set)] : []),
    ...entries.filter((e) => !EVIDENCE_RE.test(e.name)).map((e) => item(e.name, [e], { state: "error", msg: "Unsupported file type" })),
  ];
}

function enqueue(entries, target) {
  if (!entries.length) return;
  const batch = { investigation: target.investigation, title: target.title, password: target.password,
    disk_full: !!target.disk_full, items: 0 };
  const items = evidenceItems(entries, batch);
  batch.items = items.length;
  upq.items = upq.items.filter((i) => i.state !== "added").concat(items);
  runQueue();
}

function sendFile(item, file) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("PUT", "/api/evidence?name=" + encodeURIComponent(file.name));
    xhr.upload.onprogress = (e) => { item.sent = e.loaded; drawQueue(); };
    xhr.onload = () => {
      if (xhr.status === 401) { location.replace("/login"); return; }
      let d = {};
      try { d = JSON.parse(xhr.responseText); } catch (e) { /* not json */ }
      if (xhr.status === 200) resolve(d.id); else reject(new Error(typeof d.detail === "string" ? d.detail : `HTTP ${xhr.status}`));
    };
    xhr.onerror = () => reject(new Error("connection lost"));
    xhr.send(file);
  });
}

async function runItem(item, opts = {}) {
  const inbox = item.files.every((f) => f.inbox);
  try {
    if (!inbox) {
      item.state = "uploading";
      while (item.staged.length < item.files.length) {
        item.sent = 0;
        const f = item.files[item.staged.length];
        item.staged.push(await sendFile(item, f));
        item.done += f.size;
      }
      item.sent = 0;
    }
    item.state = "checking"; drawQueue();
    const r = await jpost("/api/evidence/add", { staged: item.staged, inbox: inbox ? item.files.map((f) => f.name) : [],
      investigation: item.batch.investigation, title: item.batch.title, password: opts.password ?? item.batch.password,
      force: !!opts.force, disk_full: !!item.batch.disk_full });
    item.batch.investigation = r.investigation;  // the other files of this drop go to the same one
    Object.assign(item, { state: "added", result: r, msg: r.warning || "" });
  } catch (e) {
    const d = e.data || {};
    Object.assign(item, { state: d.duplicate ? "duplicate" : d.password ? "password" : "error", msg: e.message, dup: d.duplicate });
    if (item.state === "error" && item.staged.length === item.files.length) dropStaged(item);
  }
  drawQueue();
  if (item.state === "added" && upq.onAdded) upq.onAdded(item);
}

async function runQueue() {
  if (upq.running) return;
  upq.running = true;
  drawQueue();
  try {
    for (let i; (i = upq.items.find((x) => x.state === "waiting"));) await runItem(i, i.opts);
  } finally { upq.running = false; drawQueue(); }
}
function retry(item, opts) { item.opts = opts; item.state = "waiting"; runQueue(); }
function dropStaged(item) { item.staged.forEach((s) => api(`/api/evidence/${s}`, { method: "DELETE" }).catch(() => {})); item.staged = []; item.done = 0; }
function dismiss(item) { dropStaged(item); upq.items = upq.items.filter((x) => x !== item); drawQueue(); }

function queueRow(i) {
  const pct = i.size ? Math.min(100, (100 * (i.done + (i.sent || 0))) / i.size) : 0;
  const act = [];
  if (i.state === "password") {
    const pw = h("input", { type: "password", placeholder: "Archive password", autocomplete: "off", style: "width:170px",
      onkeydown: (e) => e.key === "Enter" && pw.value && retry(i, { password: pw.value }) });
    act.push(pw, h("button", { onclick: () => pw.value && retry(i, { password: pw.value }) }, "Try again"));
  }
  if (i.state === "duplicate") act.push(h("a", { class: "btn ghost", href: `#/case/${i.dup[0].id}/overview` }, "Open it"),
    h("button", { onclick: () => retry(i, { ...i.opts, force: true }) }, "Add anyway"));
  if (i.state === "error" && EVIDENCE_RE.test(i.files[0].name)) act.push(h("button", { class: "ghost", onclick: () => retry(i) }, "Try again"));
  if (!["uploading", "checking"].includes(i.state)) act.push(h("button", { class: "ghost", title: "Remove from this list", onclick: () => dismiss(i) }, i.state === "added" ? "Hide" : "Skip"));
  const text = { waiting: "Waiting", uploading: `Uploading ${bytes(i.done + (i.sent || 0))} of ${bytes(i.size)}`, checking: "Checking the file…",
    added: i.result ? `Added to ${i.result.name}${i.result.cases.length > 1 ? `, ${i.result.cases.length} hosts` : ""}. ${i.msg}` : "" }[i.state] || i.msg;
  const cls = { added: "ok", error: "bad", password: "warn", duplicate: "warn" }[i.state] || "info";
  return h("div", { class: "upq" },
    h("div", { class: "upq-main" }, h("div", {}, h("b", {}, i.label), " ", h("span", { class: "muted small" }, bytes(i.size))),
      h("div", { class: "small" }, pill({ added: "added", error: "not added", password: "password", duplicate: "already there" }[i.state] || i.state, cls), " ", text),
      i.state === "uploading" ? h("div", { class: "progress", style: "margin-top:6px" }, h("div", { style: `width:${pct}%` })) : null),
    h("div", { class: "upq-act" }, act));
}
/* Rows are redrawn only when their state changes; progress just moves the bar, so a typed password is not lost. */
function drawQueue() {
  const box = $("#upq");
  if (!box) return;
  const old = new Map([...box.children].map((el) => [el._item, el]));
  box.replaceChildren(...upq.items.map((i) => {
    const el = old.get(i), key = i.state === "uploading" ? Math.random() : i.state + i.msg;
    if (el && el._key === key) return el;
    const row = queueRow(i);
    row._item = i; row._key = key;
    return row;
  }));
}

/* The card on the start page. Returns {el, update(investigations, inboxFiles), target(investigation id)}. */
function evidencePanel(onAdded) {
  upq.onAdded = onAdded;
  const sel = h("select", { title: "Where the files go", style: "max-width:260px", onchange: () => { title.hidden = !!sel.value; } });
  const title = h("input", { type: "text", placeholder: "Name (optional)", maxlength: 200, style: "width:170px" });
  const pw = h("input", { type: "password", placeholder: "Archive password (optional)", autocomplete: "off", style: "width:200px",
    title: "For password-protected .7z or ZIP files. If only one file needs it, leave this empty: Sungur asks." });
  const dfbox = h("input", { type: "checkbox" });
  const df = h("label", { class: "frow", style: "gap:5px;cursor:pointer",
    title: "Disk images only: parse the whole file system instead of the triage artifact set (much slower). Ignored for other evidence." },
    dfbox, h("span", { class: "muted" }, "Full disk parse"));
  const take = (entries) => { enqueue(entries, { investigation: sel.value, title: title.value, password: pw.value, disk_full: dfbox.checked }); pw.value = ""; title.value = ""; dfbox.checked = false; };
  const input = h("input", { type: "file", multiple: true, hidden: true,
    accept: ".zip,.7z,.evtx,.mans,.mem,.raw,.lime,.vmem,.dmp,.e01,.ex01,.dd,.img,.vmdk,.vhd,.vhdx,.qcow2,.001",
    onchange: () => { take([...input.files]); input.value = ""; } });
  const drop = h("div", { class: "drop" },
    h("div", { style: "font-size:15px;color:var(--text);margin-bottom:6px" }, "Drop one or more Velociraptor, KAPE or Trellix HX collections, Windows event logs, or memory / disk images here"),
    h("div", {}, "Velociraptor hunt export or offline collection, KAPE target output (ZIP or .7z), Trellix HX triage packages (.mans), event logs (.evtx, or a ZIP or .7z of them), memory images (.mem/.raw/.lime/.vmem/.dmp) and disk images (.e01/raw/.vmdk/.vhdx/.qcow2). Loose .evtx files dropped together are kept as one set. Large images are best placed in the inbox."),
    h("div", { style: "margin-top:12px" }, h("button", { class: "primary", onclick: () => input.click() }, "Choose files…")), input);
  drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("over"); take([...e.dataTransfer.files]); });

  const picked = new Set();
  const inbox = h("div");
  const imp = h("button", { disabled: true, onclick: () => { take(files.filter((f) => picked.has(f.name)).map((f) => ({ ...f, inbox: true }))); picked.clear(); drawInbox(); } }, "Import selected");
  let files = [];
  function drawInbox() {
    const busy = new Set(upq.items.filter((i) => ["waiting", "checking"].includes(i.state)).flatMap((i) => i.files.map((f) => f.inbox && f.name)));
    imp.disabled = !picked.size;
    imp.hidden = !files.length;
    inbox.replaceChildren(files.length
      ? h("table", { class: "t" }, files.map((f) => h("tr", {},
          h("td", { style: "width:24px" }, h("input", { type: "checkbox", "aria-label": `Select ${f.name}`, checked: picked.has(f.name), disabled: busy.has(f.name),
            onchange: (e) => { if (e.target.checked) picked.add(f.name); else picked.delete(f.name); imp.disabled = !picked.size; } })),
          h("td", { class: "mono" }, f.name), h("td", { class: "num muted" }, busy.has(f.name) ? "importing…" : bytes(f.size)))))
      : h("div", { class: "muted" }, "Empty. Copy evidence files into ", h("span", { class: "mono" }, "data/inbox/"), " to import large files without uploading."));
  }
  const el = h("div", {},
    h("div", { class: "grid2", style: "margin-bottom:14px" },
      h("div", { class: "card" }, h("h3", {}, "Add evidence"),
        h("div", { class: "frow", style: "margin-bottom:10px" }, h("span", { class: "muted" }, "Into"), sel, title, pw, df), drop, h("div", { id: "upq" })),
      h("div", { class: "card" }, h("h3", {}, "Inbox"), inbox, h("div", { style: "margin-top:10px" }, imp))));
  return {
    el,
    update(invs, inboxFiles) {
      const cur = sel.value, key = invs.map((i) => i.id + i.name + i.number).join();
      if (sel._key !== key) sel.replaceChildren(h("option", { value: "" }, "New investigation"), ...invs.map((i) => h("option", { value: i.id }, caseTitle(i))));
      sel._key = key;  // unchanged: leave it alone, a rebuild would close an open list
      sel.value = invs.some((i) => i.id === cur) ? cur : "";
      title.hidden = !!sel.value;
      files = inboxFiles;
      for (const n of [...picked]) if (!files.some((f) => f.name === n)) picked.delete(n);
      drawInbox(); drawQueue();
    },
    target(iid) { sel.value = iid; title.hidden = true; el.scrollIntoView({ block: "start" }); drop.classList.add("over"); setTimeout(() => drop.classList.remove("over"), 900); },
  };
}

/* ---------------- hosts of an investigation ---------------- */
/* Cases of one investigation grouped by host, each host's collections oldest first. */
function hostGroups(inv) {
  const by = new Map();
  for (const c of inv.cases) {
    const k = c.host_id || c.id;
    if (!by.has(k)) by.set(k, []);
    by.get(k).push(c);
  }
  const at = (c) => collectedAt((c.facts || {}).collected);
  return [...by].map(([id, cases]) => ({ id, cases: cases.sort((a, b) => at(a).localeCompare(at(b)) || a.created - b.created) }));
}
const groupName = (g) => g.cases[g.cases.length - 1].host || g.cases[0].name;

function moveDialog(c, inv, invs, done) {
  const groups = hostGroups(inv), mine = groups.find((g) => g.cases.includes(c));
  const opt = (v, label) => h("option", { value: v }, label);
  const here = [
    ...groups.filter((g) => g !== mine && g.cases[0].host_id).map((g) => opt(`host:${g.id}`, `Same host as ${groupName(g)}`)),
    mine.cases.length > 1 ? opt("host:new", "A host of its own") : null].filter(Boolean);
  const sel = h("select", { style: "width:100%", onchange: () => { name.hidden = sel.value !== "inv:new"; } },
    here.length ? h("optgroup", { label: "In this investigation" }, here) : null,
    h("optgroup", { label: "Another investigation" }, invs.filter((i) => i.id !== inv.id).map((i) => opt(`inv:${i.id}`, caseTitle(i))), opt("inv:new", "New investigation")));
  const name = h("input", { type: "text", placeholder: "Name of the new investigation", maxlength: 200, style: "width:100%;margin-top:8px", hidden: true });
  name.hidden = sel.value !== "inv:new";
  const msg = h("div", { class: "muted small", style: "margin-top:8px" }, "Evidence, marks and notes stay with the collection. You can move it back at any time.");
  const close = modal(`Move ${c.host || c.name}`, h("p", { class: "muted" }, c.zip_name), sel, name, msg,
    h("div", { style: "display:flex;gap:8px;justify-content:flex-end;margin-top:14px" },
      h("button", { onclick: () => close() }, "Cancel"),
      h("button", { class: "primary", onclick: async () => {
        const [kind, id] = sel.value.split(":");
        try { await jpost(`/api/cases/${c.id}/move`, kind === "host" ? { host: id } : { investigation: id, title: name.value }); close(); done(); } catch (e) { msg.textContent = e.message; msg.style.color = "var(--bad)"; }
      } }, "Move")));
}
