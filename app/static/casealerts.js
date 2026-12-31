/* Sungur: a case from HX alerts: the dialog on an alert, the case numbers on the alert list, the alerts card of a case (app/casealerts.py).
 * Loaded before app.js; uses at call time h, api, jsend, wideModal, err, pill, can, fmt, ME, invUrl, the fields of casefile.js, forField of
 * responselog.js and alertDrawer of hx.js. Alert text comes from customers' computers: textContent only (h()). */
"use strict";

/* The cases an alert or a group of them is in. full: with the name, for the drawer. */
function inCases(cases, full) {
  if (!(cases || []).length) return null;
  const title = (x) => (x.repeat ? "Repeats of a detection in this open case. These alerts are not in it." : "In this case");
  const link = (x) => h("a", { class: "small nowrap", href: invUrl(x.id), title: title(x), onclick: (e) => { e.stopPropagation(); if (full) closeDrawer(); } }, `${x.repeat ? "repeats of " : ""}${x.number || x.name}`);
  return full ? h("div", { style: "margin:8px 0" }, cases.map((x) => h("div", {}, h("span", { class: "muted small" }, x.repeat ? "An earlier alert is in " : "In case "), h("a", { href: invUrl(x.id), title: title(x), onclick: closeDrawer }, caseTitle(x)))))
    : h("div", {}, cases.map((x, i) => [i ? ", " : null, link(x)]));
}

async function alertCaseDialog(tid, ids) {
  const [d, o] = await Promise.all([jsend("/api/hx/case-draft", { tenant_id: tid, ids }), api("/api/case-options")]);
  const form = caseFields(o, { name: d.name, customer: d.customer }, true), msg = h("div"), what = `${fmt(d.n)} alert${d.n > 1 ? "s" : ""}`;
  const detected = h("input", { type: "datetime-local", value: forField(d.detected_trt) });
  const triage = h("input", { type: "checkbox", disabled: !d.agent });
  const pick = h("select", { style: "width:100%" }, d.likely ? null : h("option", { value: "" }, "choose…"), d.cases.map((x) => h("option", { value: x.id, selected: x.id === d.likely }, caseTitle(x))));
  const fresh = h("div", {}, form.rows, h("div", { class: "form2" }, h("label", {}, "Detected (TRT)"), h("div", {}, detected,
    h("div", { class: "muted small" }, `${d.n > 1 ? "The first of the alerts" : "The alert"}, as HX reported it. The time limits count from here.`))));
  const old = h("div", {}, h("div", { class: "form2" }, h("label", {}, "Case"), h("div", {}, d.cases.length ? pick : h("span", { class: "muted" }, "No open case of this customer."),
    h("div", { class: "muted small" }, d.likely ? `Suggested: ${d.host} is in this case. ` : "", "“Detected” of the case stays as it is."))));
  let add = false;
  const tabs = [h("button", { onclick: () => show(false) }, "New case"), h("button", { onclick: () => show(true) }, "Add to an open case")];
  const go = h("button", { class: "primary", onclick: async () => {
    if (add && !pick.value) return err(msg, new Error("choose a case"));
    go.disabled = true;
    try {
      const more = { tenant_id: tid, ids, triage: triage.checked };
      const r = add ? await jsend(`/api/investigations/${pick.value}/alerts`, more) : await jsend("/api/hx/case", { ...more, case: form.value(), detected_trt: detected.value });
      close(); closeDrawer(); location.hash = invUrl(r.id);
      if (r.message) {
        const shut = modal("HX triage", h("p", {}, r.message), h("div", { class: "frow" }, h("div", { class: "spacer" }), h("button", { onclick: () => shut() }, "OK")));
      }
    } catch (e) { err(msg, e); go.disabled = false; }
  } });
  function show(x) {
    add = x; fresh.hidden = x; old.hidden = !x;
    tabs.forEach((b, i) => { b.className = (i === 1) === x ? "primary small" : "small"; b.setAttribute("aria-pressed", String((i === 1) === x)); });
    go.textContent = x ? `Add ${what}` : "Open case";
  }
  const close = wideModal(`${what}${d.host ? ` on ${d.host}` : ""}`, h("div", { class: "frow", style: "margin:8px 0" }, tabs),
    o.customers.length ? null : h("div", { class: "banner warn" }, "No customers yet. An admin adds them under Administration › Customers."),
    fresh, old, h("div", { class: "form2" }, h("label", {}, "Evidence"), h("label", { style: "color:inherit" }, triage, d.agent ? ` Collect a triage package from ${d.host} into this case` : " These alerts name no host to collect from")),
    h("p", { class: "muted small" }, "New alerts become “investigating” and are assigned to you. Nothing changes on the HX controller, except for the collection if you tick it."), msg,
    h("div", { class: "frow", style: "margin-top:14px" }, h("div", { class: "spacer" }), h("button", { onclick: () => close() }, "Cancel"), go));
  show(Boolean(d.likely));
}

/* On the Overview tab; nothing when the case has no alerts. */
function caseAlertsCard(inv) {
  const box = h("div"), msg = h("div"), edit = can("analyst") && inv.status !== "closed";
  const draw = (groups) => box.replaceChildren(!groups.length ? "" : h("div", { class: "card", style: "margin-bottom:12px" },
    h("div", { class: "frow", style: "margin-bottom:8px" }, h("h3", { style: "margin:0" }, "HX alerts"), h("span", { class: "muted small" }, `${fmt(groups.reduce((n, g) => n + g.n, 0))} in ${groups.length} group${groups.length > 1 ? "s" : ""}`)), msg,
    h("div", { style: "overflow-x:auto" }, h("table", { class: "t" }, h("tr", {}, ["First and latest (TRT)", "Host", "Alert", "SOC status now", ""].map((x) => h("th", {}, x))),
      groups.map((g) => h("tr", { class: "click", title: "Open the latest alert", onclick: () => alertDrawer(g.tenant_id, g.alert_id, null).catch((e) => err(msg, e)) },
        h("td", { class: "nowrap small" }, g.first_trt || "unknown", g.n > 1 ? h("div", { class: "muted" }, `to ${g.last_trt || "unknown"}`) : null), h("td", {}, h("b", {}, g.host)),
        h("td", { style: "overflow-wrap:anywhere;min-width:240px" }, g.n > 1 ? h("span", { class: "acount" }, `${fmt(g.n)}×`) : null, g.title, g.what.map((w) => h("div", { class: "mono small muted" }, w.length > 200 ? `${w.slice(0, 200)}…` : w))),
        h("td", {}, Object.entries(g.status).map(([s, n]) => h("div", { class: "small" }, Object.keys(g.status).length > 1 ? `${fmt(n)} ${s}` : s))),
        h("td", { style: "text-align:right" }, edit ? h("button", { class: "ghost small", title: "Take this group out of the case", onclick: async (e) => {
          e.stopPropagation();
          if (!confirm(`Take ${fmt(g.n)} alert${g.n > 1 ? "s" : ""} out of the case? The SOC status stays as it is.`)) return;
          try { draw((await jsend(`/api/investigations/${inv.id}/alerts/remove`, { tenant_id: g.tenant_id, alert_id: g.alert_id })).groups); } catch (x) { err(msg, x); }
        } }, "Remove") : null)))))));
  draw(inv.alerts || []);
  return box;
}
