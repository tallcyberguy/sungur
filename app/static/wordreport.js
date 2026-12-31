/* Sungur: the Word report on the Report tab: written sections, pictures, versions and the template. app/wordreport.py builds the file.
 * Loaded before app.js; uses at call time h, api, jsend, err, pill, can, when, modal, invUrl.
 * Text comes from evidence and people: textContent only (h()). */
"use strict";

const WR_FROM = { systems: ["hosts", "overview"], kill_chain: ["supported conclusions", "conclusions"], iocs: ["IOCs", "iocs"], timeline: ["marked rows and rows of supported conclusions", "timeline"],
  evidence: ["pieces of evidence", "custody"], versions: ["versions so far", null] };
const wrGaps = (s) => (s.match(/«[^»]*»/g) || []).length;

async function wordReport(inv) {
  const base = `/api/investigations/${inv.id}/word`, edit = can("analyst") && inv.status !== "closed";
  const msg = h("div"), box = h("div"), side = h("div");
  let d = await api(base);
  const waiting = new Set();  // texts on their way to the server
  const upload = (url, file, method = "POST") => api(url, { method, headers: { "content-type": "application/octet-stream" }, body: file });

  function state(s) {
    if (s.built) return h("span", { class: "muted small" }, `${s.key === "versions" ? d.versions.length : s.count} ${WR_FROM[s.key][0]}`);
    const n = wrGaps(s.text);
    if (s.logged && !n) return pill("from the response log", "ok");
    const on = (s.alerts || []).filter((g) => g.in_report).length;
    if (on && !n) return pill(`${on} HX alert${on > 1 ? "s" : ""}`, "ok");
    return !s.text ? pill("not written", "muted") : n ? pill(`${n} to fill in`, "warn") : pill("written", "ok");
  }
  function pictureRow(p) {
    return h("div", { class: "frow", style: "margin:6px 0" }, h("img", { src: `${base}/pictures/${p.id}`, alt: p.caption || "Picture", style: "max-width:160px;max-height:90px;border:1px solid var(--line)" }),
      h("span", { class: "small" }, p.caption || "no caption"), edit ? h("button", { class: "ghost small", onclick: async () => {
        if (!confirm("Remove this picture from the report?")) return;
        try { d.pictures = await api(`${base}/pictures/${p.id}`, { method: "DELETE" }); drawSections(); } catch (e) { err(msg, e); }
      } }, "Remove") : null);
  }
  function addPicture(s) {
    const file = h("input", { type: "file", accept: "image/png,image/jpeg" }), caption = h("input", { type: "text", maxlength: 300, placeholder: "What it shows" }), m = h("div");
    const close = modal(`Picture: ${s.title}`, h("div", { class: "form2" }, h("label", {}, "PNG or JPEG, up to 4 MB"), file, h("label", {}, "Caption"), caption), m,
      h("div", { class: "frow", style: "margin-top:14px" }, h("div", { class: "spacer" }), h("button", { onclick: () => close() }, "Cancel"), h("button", { class: "primary", onclick: async () => {
        if (!file.files.length) { err(m, new Error("choose a file")); return; }
        try { d.pictures = await upload(`${base}/pictures?${new URLSearchParams({ section: s.key, caption: caption.value })}`, file.files[0]); close(); drawSections(); } catch (e) { err(m, e); }
      } }, "Add")));
  }
  const opened = new Set();
  /* The HX alerts of the case, with a tick for those in the report. */
  function alertPicks(s, st) {
    if (!s.alerts.length) return h("p", { class: "muted small" }, "HX alerts of the case are put here by themselves. This case has none; “Open case…” on an alert in ", h("a", { href: "#/hx/alerts" }, "HX alerts"), " adds them. Alerts of other systems are written in the text.");
    const pick = (g) => h("input", { type: "checkbox", checked: g.in_report, disabled: !edit, "aria-label": `${g.title} on ${g.host} in the report`, onchange: async (e) => {
      const box = e.target, on = box.checked;
      box.disabled = true;
      try { await jsend(`/api/investigations/${inv.id}/alerts/report`, { tenant_id: g.tenant_id, alert_id: g.alert_id, on }); g.in_report = on; st.replaceChildren(state(s)); await check(); } catch (x) { box.checked = g.in_report; err(msg, x); }
      box.disabled = false;
    } });
    return h("div", { style: "margin-bottom:10px" }, h("p", { class: "muted small" }, "HX alerts of the case. Ticked ones are in the report, each with host, time, user and command line, below the text."),
      s.alerts.map((g) => h("label", { class: "frow", style: "align-items:flex-start;flex-wrap:nowrap;margin:6px 0;color:inherit" }, pick(g), h("span", { style: "min-width:0;overflow-wrap:anywhere" },
        h("b", {}, g.host), " ", g.n > 1 ? h("span", { class: "acount" }, `${g.n}×`) : null, g.title, h("span", { class: "muted small" }, ` ${g.first_trt || "time unknown"}`),
        g.what.slice(0, 2).map((w) => h("div", { class: "mono small muted" }, w.length > 200 ? `${w.slice(0, 200)}…` : w))))));
  }
  function section(s) {
    const mine = d.pictures.filter((p) => p.section === s.key), st = h("span", {}, state(s)), said = h("span", { class: "muted small" });
    const parts = [];
    if (s.built) {
      const [what, tab] = WR_FROM[s.key];
      parts.push(h("p", { class: "muted small" }, `Built from the case: ${what}. `, tab ? h("a", { href: invUrl(inv.id, tab) }, "Open") : null));
    } else {
      const area = h("textarea", { class: "notes", rows: Math.min(22, Math.max(6, (s.text || "").split("\n").length + 2)), maxlength: 50000, readonly: !edit, "aria-label": s.title, style: "width:100%" });
      area.value = s.text;
      const save = () => {
        if (area.value.trim() === s.text) return Promise.resolve();
        const text = area.value.trim();
        const p = Promise.resolve(s.saving).then(() => jsend(`${base}/texts/${s.key}`, { text, base: s.updated }, "PUT")).then((r) => {
          Object.assign(s, r, { text }); said.textContent = "saved"; st.replaceChildren(state(s)); s.failed = false; check();
        }).catch((e) => { said.textContent = `not saved: ${e.message}`; s.failed = true; }).finally(() => waiting.delete(p));
        s.saving = p; waiting.add(p);
        return p;
      };
      area.addEventListener("change", save);
      if (s.logged) parts.push(h("p", { class: "muted small" }, "The table comes from the response log. A text here stands above it. ", h("a", { href: invUrl(inv.id, "response") }, "Open the log")));
      if (s.alerts) parts.push(alertPicks(s, st));
      parts.push(area, h("div", { class: "frow", style: "margin-top:6px" }, edit && s.draft ? h("button", { class: "small", title: "Text prefilled from the case, with «gaps» to fill in", onclick: () => {
        if (area.value.trim() && !confirm("Replace the text of this section with the draft?")) return;
        area.value = s.draft; area.rows = Math.min(22, s.draft.split("\n").length + 2); save();
      } }, "Insert draft from the case") : null, said, h("div", { class: "spacer" }), s.updated ? h("span", { class: "muted small" }, `${when(s.updated)} by ${s.updated_by}`) : null));
    }
    if (s.key !== "versions") parts.push(mine.map(pictureRow), edit ? h("button", { class: "small", style: "margin-top:8px", onclick: () => addPicture(s) }, "Add picture…") : null);
    return h("details", { class: "card about", style: "margin-top:8px", open: opened.has(s.key), ontoggle: (e) => { if (e.target.open) opened.add(s.key); else opened.delete(s.key); } },
      h("summary", {}, h("b", {}, s.title), " ", st, mine.length ? h("span", { class: "muted small" }, ` · ${mine.length} picture${mine.length > 1 ? "s" : ""}`) : null), h("div", { style: "margin-top:8px" }, parts));
  }
  function drawSections() { box.replaceChildren(...d.sections.filter((s) => s.in_template).map(section)); }

  async function settled() {  // a text typed just now belongs in the file
    document.activeElement?.blur();
    await Promise.all([...waiting]);
    const bad = d.sections.filter((s) => s.failed);
    if (bad.length) throw new Error(`not saved: ${bad.map((s) => s.title).join(", ")}`);
  }
  async function check() { const x = await api(base); Object.assign(d, { stop: x.stop, know: x.know, versions: x.versions }); drawSide(); }
  const fetchFile = (href) => h("a", { href, download: "" }).click();

  function issue(final) {
    const author = h("input", { type: "text", maxlength: 200, value: inv.record.owner || ME.user }), note = h("input", { type: "text", maxlength: 300, placeholder: final ? "For example: sent to the customer" : "What changed" }), m = h("div");
    const close = modal(final ? "Final version" : "Draft version", h("p", { class: "muted" }, "The file is kept as it is now, with its SHA-256. It appears in the version history of this and later reports."),
      h("div", { class: "form2" }, h("label", {}, "Written by"), author, h("label", {}, "Description"), note), m,
      h("div", { class: "frow", style: "margin-top:14px" }, h("div", { class: "spacer" }), h("button", { onclick: () => close() }, "Cancel"), h("button", { class: "primary", onclick: async () => {
        try { await settled(); d.versions = await jsend(`${base}/versions`, { final, note: note.value, author: author.value }); close(); drawSide(); drawSections(); fetchFile(`${base}/versions/${d.versions.length}`); } catch (e) { err(m, e); }
      } }, "Make and download")));
  }
  function drawSide() {
    side.replaceChildren(h("div", { class: "frow" }, h("button", { onclick: async () => { try { await settled(); fetchFile(`${base}/preview`); } catch (e) { err(msg, e); } } }, "Preview"),
      edit ? [h("button", { onclick: () => issue(false) }, "Make draft version…"), h("button", { class: "primary", disabled: d.stop.length > 0, title: d.stop.length ? "Not ready yet, see below" : "", onclick: () => issue(true) }, "Make final version…")] : null,
      h("div", { class: "spacer" }), d.techniques.length ? h("button", { class: "ghost", title: "The techniques of supported conclusions, for the ATT&CK Navigator", onclick: () => fetchFile(`${base}/navigator`) }, "Navigator layer") : null),
    d.know.length ? h("div", { class: "banner warn", style: "margin-top:10px" }, d.know.map((x) => h("div", {}, x))) : "",
    edit && d.stop.length ? h("details", { style: "margin-top:10px" }, h("summary", { class: "small" }, `${d.stop.length} thing${d.stop.length > 1 ? "s" : ""} to do before a final version`), h("ul", { class: "small" }, d.stop.map((x) => h("li", {}, x)))) : "",
    d.versions.length ? h("table", { class: "t", style: "margin-top:12px" }, h("tr", {}, ["Version", "Made (TRT)", "Written by", "Description", "SHA-256"].map((x) => h("th", {}, x))), [...d.versions].reverse().map((v) => h("tr", {},
      h("td", {}, h("a", { href: `${base}/versions/${v.n}`, download: "" }, v.label), " ", v.final ? pill("final", "ok") : pill("draft", "muted")), h("td", { style: "white-space:nowrap" }, v.made_trt), h("td", {}, v.author), h("td", {}, v.note),
      h("td", { class: "mono small", title: v.sha256 }, `${v.sha256.slice(0, 16)}…`)))) : "");
  }
  function templateLine() {
    const line = h("div", { class: "frow small muted", style: "margin-top:12px" }), t = d.template;
    const pick = h("input", { type: "file", accept: ".docx", hidden: true, onchange: async () => {
      const f = pick.files[0];
      pick.value = "";
      if (!f) return;
      try {
        const r = await upload(`/api/report-template?${new URLSearchParams({ name: f.name })}`, f, "PUT");
        d = await api(base); drawSide(); drawSections(); line.replaceWith(templateLine());
        msg.replaceChildren(h("div", { class: `banner ${r.missing.length ? "warn" : "ok"}` }, `Template ${r.name} is used for all cases now.`, r.missing.length ? ` It has no place for: ${r.missing.join(", ")}.` : ""));
      } catch (e) { err(msg, e); }
    } });
    line.append(h("span", {}, "Template: "), h("a", { href: "/api/report-template/file", download: "" }, t.own ? t.name : "the plain one that comes with Sungur"), t.own ? h("span", {}, ` (${when(t.updated)} by ${t.updated_by})`) : "");
    if (can("admin")) {
      line.append(pick, h("button", { class: "small", onclick: () => pick.click() }, "Upload template…"));
      if (t.own) line.append(h("button", { class: "small", onclick: async () => {
        if (!confirm("Go back to the plain template for all cases? The uploaded one is removed from Sungur.")) return;
        try { await api("/api/report-template", { method: "DELETE" }); d = await api(base); drawSide(); drawSections(); line.replaceWith(templateLine()); } catch (e) { err(msg, e); }
      } }, "Use the plain one"));
    }
    return line;
  }
  drawSide(), drawSections();
  return h("div", {}, h("h2", { style: "margin-top:0" }, "Incident report (Word)"), msg, h("div", { class: "card" }, side, templateLine()),
    h("p", { class: "muted small", style: "margin:14px 0 0" }, "Tables come from the case each time. In written sections, lines with “- ” become a list, lines in | bars | a table, and text between ``` lines an evidence box. «Gaps» have to be filled in before a final version."), box);
}
