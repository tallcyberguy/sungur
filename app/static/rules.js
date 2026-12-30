/* Sungur: Administration > Detection rules. Everyone reads; admins switch rules on or off, change their level,
 * and write or edit Sungur's own SQL rules (tried on a parsed case before saving).
 * Loaded before app.js; uses at call time h, api, jsend, main, crumbs, tabs, pill, flash, err, can, when, modal, fmt.
 * Rule text comes from files and admins: textContent only (h()). */
"use strict";

const LEVEL_CLS = { critical: "bad", high: "bad", medium: "warn", low: "info", info: "muted" };
const ruleView = { q: "", source: "", level: "", state: "", offset: 0 };
const RULE_PAGE = 100;

async function rulesPage() {
  crumbs(h("span", {}, "Administration"), h("span", {}, "›"), h("b", {}, "Detection rules"));
  tabs(null, null, false);
  const admin = can("admin"), msg = h("div"), box = h("div");
  let meta = { sources: {}, levels: [], counts: {} };
  const search = h("input", { type: "search", placeholder: "Search title, id, node, MITRE…", value: ruleView.q, style: "min-width:280px" });
  let typing = null;
  search.addEventListener("input", () => { clearTimeout(typing); typing = setTimeout(() => { ruleView.q = search.value; ruleView.offset = 0; draw(); }, 300); });
  const pick = (key) => {
    const s = h("select", { onchange: () => { ruleView[key] = s.value; ruleView.offset = 0; draw(); } });
    return s;
  };
  const source = pick("source"), level = pick("level"), state = pick("state");
  const fill = (sel, key, options) => sel.replaceChildren(...options.map(([v, t]) => h("option", { value: v, selected: v === ruleView[key] }, t)));

  main(h("div", { class: "page wide" },
    h("div", { class: "frow" }, h("h2", { style: "margin:0" }, "Detection rules"), h("div", { class: "spacer" }),
      admin ? h("button", { class: "primary", onclick: () => ruleEditor(null, draw, msg) }, "New rule") : null),
    h("p", { class: "muted" }, "Changes apply to new analyses. For a finished case use “Re-run connections + detections”. A rule that is off still runs: its hits are hidden, not lost (“show suppressed” on the Findings tab). A * marks a level other than the shipped one. Trellix HX IOC rules are managed under ",
      h("a", { href: "#/hx/rules" }, "Trellix HX › Rules"), "."),
    h("div", { class: "frow", style: "margin-bottom:12px" }, search, source, level, state),
    msg, box));

  async function draw() {
    let d;
    try { d = await api(`/api/rules?${new URLSearchParams({ ...ruleView, limit: RULE_PAGE })}`); }
    catch (e) { err(box, e); return; }
    meta = d;
    const total = Object.values(d.counts).reduce((a, b) => a + b, 0);
    fill(source, "source", [["", `All sources (${fmt(total)})`], ...Object.entries(d.sources).map(([k, v]) => [k, `${v} (${fmt(d.counts[k] || 0)})`])]);
    fill(level, "level", [["", "Any level"], ...d.levels.map((l) => [l, l])]);
    fill(state, "state", [["", "Any state"], ["off", "Switched off"], ["changed", "Changed here"], ["custom", "Written or edited here"]]);

    const change = async (r, enabled, lvl) => {
      try {
        await jsend("/api/rules/settings", { source: r.source, key: r.key, enabled, level: lvl }, "PUT");
        flash(msg, `Saved: ${r.title}. Applies to new analyses and re-runs.`);
      } catch (e) { err(msg, e); }
      draw();
    };
    const rows = d.rows.map((r) => {
      const override = r.level === r.shipped_level ? "" : r.level;
      const onOff = r.enabled === null ? "" : r.enabled ? "on" : "off";
      const statusCell = admin ? h("select", { title: "On also shows a rule that is hidden by default" },
        [["", "As shipped"], ["on", "On"], ["off", "Off"]].map(([v, t]) => h("option", { value: v, selected: v === onOff }, t)))
        : pill(onOff === "off" ? "off" : "on", onOff === "off" ? "muted" : "ok");
      if (admin) statusCell.onchange = () => change(r, statusCell.value === "" ? null : statusCell.value === "on", override);
      let levelCell = r.level ? pill(r.level, LEVEL_CLS[r.level] || "muted") : h("span", { class: "muted small" }, "per hit");
      if (admin && r.source !== "list") {
        levelCell = h("select", { title: `Shipped: ${r.shipped_level}` },
          meta.levels.map((l) => h("option", { value: l, selected: l === r.level }, l === r.shipped_level ? l : `${l} *`)));
        levelCell.onchange = () => change(r, r.enabled, levelCell.value === r.shipped_level ? "" : levelCell.value);
      }
      return h("tr", { class: r.enabled === false ? "muted" : "" },
        h("td", {}, levelCell),
        h("td", {}, h("a", { href: "#/rules", onclick: (e) => { e.preventDefault(); ruleDetail(r, draw, msg); } }, r.title),
          h("div", { class: "muted small mono" }, r.source === "chainsaw" ? "" : r.key)),
        h("td", { class: "small", style: "white-space:nowrap" }, d.sources[r.source], r.state ? [" ", pill(r.state, "info")] : null),
        h("td", { class: "small mono" }, r.target),
        h("td", { class: "small mono" }, r.mitre.join(", ")),
        h("td", {}, statusCell));
    });
    const last = Math.min(ruleView.offset + RULE_PAGE, d.total);
    box.replaceChildren(h("div", { class: "card", style: "overflow-x:auto" },
      h("table", { class: "t ruletable" }, h("tr", {}, ["Level", "Rule", "Source", "Target", "MITRE", "Status"].map((x) => h("th", {}, x))), rows),
      h("div", { class: "frow", style: "margin-top:10px" },
        h("span", { class: "muted small" }, d.total ? `${fmt(ruleView.offset + 1)}–${fmt(last)} of ${fmt(d.total)}` : "No rule matches."),
        h("div", { class: "spacer" }),
        h("button", { class: "small", disabled: ruleView.offset === 0, onclick: () => { ruleView.offset = Math.max(0, ruleView.offset - RULE_PAGE); draw(); } }, "Previous"),
        h("button", { class: "small", disabled: last >= d.total, onclick: () => { ruleView.offset += RULE_PAGE; draw(); } }, "Next"))));
  }
  await draw();
}

/** modal() with room for rule text */
function wideModal(title, ...body) {
  const close = modal(title, ...body);
  document.body.lastElementChild.querySelector(".modal").classList.add("wide");
  return close;
}

const codeBlock = (text) => h("pre", { class: "log rulecode" }, text);

async function ruleDetail(r, done, msg) {
  let d;
  try { d = await api(`/api/rules/item?${new URLSearchParams({ source: r.source, key: r.key })}`); } catch (e) { err(msg, e); return; }
  const body = [];
  if (d.source === "tv") {
    const rule = d.rule;
    body.push(h("p", { class: "muted small mono" }, `${rule.id} · ${rule.node}${rule.mitre.length ? " · " + rule.mitre.join(", ") : ""}`),
      rule.description ? h("p", {}, rule.description) : null,
      h("h4", {}, "where"), codeBlock(rule.where),
      rule.summary ? [h("h4", {}, "summary"), codeBlock(rule.summary)] : null,
      rule.time ? [h("h4", {}, "time"), codeBlock(rule.time)] : null,
      d.shipped ? [h("h4", {}, "where, as shipped"), codeBlock(d.shipped.where)] : null,
      d.history.length ? h("p", { class: "muted small" }, "History: ", d.history.map((x) => `${x.user} ${x.rule ? "saved" : "removed"} ${when(x.at)}`).join(" · ")) : null,
      d.editable ? null : h("p", { class: "muted small" }, "This shipped rule uses a subquery or window function, so it can be switched off or re-levelled but not edited here."));
  } else if (d.files) {
    body.push(d.files.map((f) => [h("p", { class: "muted small mono" }, f.path), codeBlock(f.text)]));
  } else {
    body.push(h("p", { class: "muted" }, `A reference list of indicators (${d.target || "not dated"}). It is switched on or off as a whole.`));
  }
  const actions = [];
  if (can("admin") && d.source === "tv") {
    if (d.state) actions.push(h("button", { onclick: async () => {
      const back = d.state === "edited" ? "Go back to the shipped rule" : "Delete this rule";
      if (!confirm(`${back}: ${d.title}?`)) return;
      try { await api(`/api/rules/custom/${encodeURIComponent(d.key)}`, { method: "DELETE" }); close(); flash(msg, `${back}: done.`); done(); } catch (e) { err(msg, e); }
    } }, d.state === "edited" ? "Revert to shipped" : "Delete"));
    if (d.editable) actions.push(h("button", { class: "primary", onclick: () => { close(); ruleEditor(d.rule, done, msg); } }, "Edit"));
  }
  const close = wideModal(d.title, ...body,
    h("div", { class: "frow", style: "margin-top:14px" }, h("div", { class: "spacer" }), ...actions, h("button", { onclick: () => close() }, "Close")));
}

async function ruleEditor(rule, done, msg) {
  const fresh = !rule;
  const r = rule || { id: "tv-custom-", title: "", level: "medium", node: "", where: "", summary: "", time: "", mitre: [], description: "" };
  const input = (value, attrs) => h("input", { type: "text", value, spellcheck: "false", autocomplete: "off", ...attrs });
  const area = (value, rows, placeholder) => { const a = h("textarea", { class: "rulesql", rows, placeholder, spellcheck: "false" }); a.value = value || ""; return a; };
  const id = input(r.id, { readonly: !fresh }), title = input(r.title, {});
  const level = h("select", {}, ["critical", "high", "medium", "low", "info"].map((l) => h("option", { value: l, selected: l === r.level }, l)));
  const node = input(r.node, { list: "ruleNodes", placeholder: "e.g. windows_registry_service" });
  const mitre = input((r.mitre || []).join(", "), { placeholder: "T1543.003, T1218" });
  const desc = input(r.description || "", {});
  const where = area(r.where, 5, "regexp_matches(lower(image_path), 'powershell')");
  const summary = area(r.summary, 2, "name || ' → ' || image_path");
  const time = area(r.time, 1, "\"Content Modification Time\"");
  const nodeList = h("datalist", { id: "ruleNodes" });
  const columns = h("div", { class: "muted small mono" });
  const testCase = h("select", {}, h("option", { value: "" }, "Pick a parsed case…"));
  const result = h("div"), saveMsg = h("div");

  const readCase = async () => {
    columns.textContent = "";
    if (!testCase.value) return;
    try {
      const d = await api(`/api/rules/nodes?${new URLSearchParams({ case_id: testCase.value, node: node.value.trim() })}`);
      nodeList.replaceChildren(...d.nodes.map((n) => h("option", { value: n })));
      columns.textContent = d.columns.length ? `Columns: ${d.columns.join(", ")}` : "";
    } catch (e) { columns.textContent = e.message; }
  };
  testCase.onchange = readCase;
  node.addEventListener("change", readCase);
  api("/api/cases").then((cases) => testCase.append(...cases.filter((c) => c.status === "done")
    .map((c) => h("option", { value: c.id }, `${c.host || c.name} (${c.name})`)))).catch(() => {});

  const values = () => ({ id: id.value.trim(), title: title.value.trim(), level: level.value, node: node.value.trim(),
    mitre: mitre.value.split(",").map((s) => s.trim()).filter(Boolean), description: desc.value,
    where: where.value, summary: summary.value, time: time.value });
  const test = h("button", { onclick: async () => {
    if (!testCase.value) { flash(result, "Pick a case to test on.", "warn"); return; }
    test.disabled = true;
    result.replaceChildren(h("span", { class: "muted" }, "Running…"));
    try {
      const v = values();
      const d = await jsend("/api/rules/test", { case_id: testCase.value, node: v.node, where: v.where, summary: v.summary, time: v.time });
      if (!d.present) flash(result, "This case has no evidence node with that id.", "warn");
      else result.replaceChildren(h("p", {}, h("b", {}, fmt(d.total)), ` matching rows${d.total > d.rows.length ? `, first ${d.rows.length}:` : ""}`),
        d.rows.length ? h("table", { class: "t" }, h("tr", {}, ["Row", "Time", "Summary"].map((x) => h("th", {}, x))),
          d.rows.map((x) => h("tr", {}, h("td", { class: "small" }, x.row_id), h("td", { class: "small mono", style: "white-space:nowrap" }, x.ts), h("td", { class: "small mono" }, x.summary)))) : null);
    } catch (e) { err(result, e); }
    test.disabled = false;
  } }, "Test");

  const close = wideModal(fresh ? "New rule" : `Edit ${r.id}`,
    h("div", { class: "form2" },
      h("label", {}, "Id"), id, h("label", {}, "Title"), title, h("label", {}, "Level"), h("div", {}, level),
      h("label", {}, "Evidence node"), h("div", {}, node, nodeList, columns),
      h("label", {}, "MITRE"), mitre, h("label", {}, "Description"), desc,
      h("label", {}, "where (SQL)"), where, h("label", {}, "summary (SQL)"), summary, h("label", {}, "time (SQL)"), time,
      h("label", {}, "Try on"), h("div", { class: "frow" }, testCase, test)),
    h("p", { class: "muted small" }, "One expression per field over the node's table: comparisons, AND/OR, LIKE, regexp_matches and other text and date functions. Subqueries and file functions are refused."),
    result, saveMsg,
    h("div", { class: "frow", style: "margin-top:14px" }, h("div", { class: "spacer" }),
      h("button", { onclick: () => close() }, "Cancel"),
      h("button", { class: "primary", onclick: async () => {
        try {
          await jsend("/api/rules/custom", { ...values(), new: fresh }, "PUT");
          close();
          flash(msg, "Rule saved. Applies to new analyses and re-runs.");
          done();
        } catch (e) { err(saveMsg, e); }
      } }, "Save")));
}
