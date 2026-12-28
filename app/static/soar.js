/* Sungur: API tokens for a SOAR (Administration > Settings, admins only). Loaded before app.js; uses at call time
 * h, api, jsend, pill, when, flash, err, tenantChooser. */
"use strict";

async function apiTokensCard(msg) {
  const card = h("div", { class: "card", style: "margin-bottom:14px" });
  const fresh = h("div");   // the new token, shown once
  const tenants = (await api("/api/hx/summary")).tenants;
  async function draw() {
    const rows = await api("/api/tokens");
    const name = h("input", { type: "text", placeholder: "Name, for example the SOAR's", style: "width:240px", maxlength: 80 });
    const write = h("input", { type: "checkbox" });
    const days = h("select", {}, [[90, "90 days"], [365, "1 year"], [730, "2 years"]].map(([v, l]) => h("option", { value: v, selected: v === 365 }, l)));
    const pick = tenantChooser(tenants, () => false);
    const state = (t) => t.revoked ? pill("revoked", "muted") : t.expires * 1000 < Date.now() ? pill("expired", "bad") : pill("active", "ok");
    card.replaceChildren(
      h("h3", {}, "API tokens (SOAR)"),
      h("p", { class: "muted" }, "A SOAR reads the HX alerts of every tenant from /api/v1/alerts with a token. A token works for that API only. ", h("b", {}, "All"), " also covers tenants added later."),
      rows.length ? h("table", { class: "t" }, h("tr", {}, ["Name", "Tenants", "Access", "Created", "Expires", "Last used", "State", ""].map((x) => h("th", {}, x))),
        rows.map((t) => h("tr", {}, h("td", {}, h("b", {}, t.name)), h("td", { class: "small" }, t.tenants.map((x) => (x === "*" ? "All" : x)).join(", ")), h("td", {}, t.can_write ? "read and change" : "read"),
          h("td", { class: "small muted" }, `${when(t.created)} · ${t.created_by}`), h("td", { class: "small muted" }, when(t.expires)), h("td", { class: "small muted" }, t.last_used ? when(t.last_used) : "never"), h("td", {}, state(t)),
          h("td", { class: "num" }, t.revoked ? null : h("button", { class: "ghost danger", onclick: async () => {
            if (!confirm(`Revoke the token "${t.name}"? Whatever uses it loses access at once.`)) return;
            try { await api(`/api/tokens/${t.id}`, { method: "DELETE" }); await draw(); } catch (e) { err(msg, e); }
          } }, "Revoke"))))) : null,
      fresh,
      h("div", { class: "frow", style: "margin-top:10px" }, name, days, h("label", {}, write, "may change status, assignee and note")),
      h("div", { class: "frow", style: "margin-top:8px" }, pick.el, h("div", { class: "spacer" }), h("button", { class: "primary", onclick: async () => {
        try {
          const r = await jsend("/api/tokens", { name: name.value, tenants: pick.value(), can_write: write.checked, days: Number(days.value) });
          fresh.replaceChildren(h("div", { class: "banner ok", style: "margin-top:10px" }, h("div", {}, "Copy the token now, it is not shown again: ", h("span", { class: "mono", style: "word-break:break-all;user-select:all" }, r.token))));
          await draw();
        } catch (e) { err(msg, e); }
      } }, "Create token")));
  }
  await draw();
  return card;
}
