/* Sungur: DFIR-IRIS. The settings card (Administration > Settings) and the page that previews an investigation
 * and sends it. Loaded before app.js; uses at call time h, api, jsend, main, crumbs, tabs, pill, when, flash, err, can, kv.
 * Everything shown here is evidence or IRIS text: textContent only (h()). */
"use strict";

const extLink = (url, ...label) => h("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, ...label);

/* ---------------- Administration > Settings ---------------- */
async function irisSettingsCard(msg) {
  const card = h("div", { class: "card", style: "margin-bottom:14px" });
  async function draw() {
    const s = await api("/api/iris/settings");
    const url = h("input", { type: "text", value: s.url, placeholder: "https://iris.example.com", style: "width:320px" });
    const key = h("input", { type: "password", placeholder: s.has_key ? "stored key (type to replace)" : "API key of the service account", style: "width:320px", autocomplete: "off" });
    const cert = h("div", { class: "small", style: "margin-top:8px" });
    let pin = s.pin;
    const run = (fn) => async (e) => { const b = e.target; b.disabled = true; try { await fn(); } catch (x) { err(msg, x); } finally { b.disabled = false; } };
    card.replaceChildren(
      h("h3", {}, "DFIR-IRIS"),
      h("p", { class: "muted" }, "Sends an investigation to an IRIS case: hosts, marked items as timeline events, IOCs, evidence entries and notes. Works with IRIS 2.4. Sungur signs in with the API key of an IRIS service account that has the rights standard_user and customers_read, and can only use the customers assigned to that account. The key is stored encrypted (", s.key_file, ")."),
      kv([["Connection", s.configured ? h("span", {}, pill("configured", "ok"), " ", extLink(s.url, s.url)) : pill("not configured", "muted")],
        s.pin ? ["Certificate", h("span", { class: "mono small", title: s.pin }, `pinned ${s.pin.slice(0, 24)}…`)] : null].filter(Boolean)),
      ...(can("admin") ? [
        h("div", { class: "frow", style: "margin-top:10px;flex-wrap:wrap;gap:8px" }, url,
          h("button", { onclick: run(async () => {
            const c = await jsend("/api/iris/cert", { url: url.value });
            cert.replaceChildren(h("div", {}, `${c.subject || ""} · issued by ${c.issuer || "?"} · valid until ${(c.not_after || "").slice(0, 10)}`), h("div", { class: "mono" }, `SHA-256 ${c.sha256}`),
              h("div", { class: "frow", style: "margin-top:6px" }, h("span", { class: "muted" }, "Compare the fingerprint with the certificate on the IRIS server before you pin it."),
                h("button", { onclick: () => { pin = c.sha256; cert.append(h("div", { style: "color:var(--ok)" }, "Pinned here. Save to keep it.")); } }, "Pin this certificate")));
          }) }, "Fetch certificate")),
        cert,
        h("div", { class: "frow", style: "margin-top:8px;flex-wrap:wrap;gap:8px" }, key,
          h("button", { class: "primary", onclick: run(async () => { await jsend("/api/iris/settings", { url: url.value, pin, key: key.value }, "PUT"); flash(msg, "DFIR-IRIS settings saved."); await draw(); }) }, "Save"),
          s.configured ? h("button", { onclick: run(async () => {
            const r = await jsend("/api/iris/test", {});
            const none = !r.customers;
            flash(msg, `IRIS ${r.version}${r.version === r.tested ? "" : ` (tested with ${r.tested})`}: ${r.customers} customers, ${r.templates} case templates, ${r.cases} open to write.${none ? " Assign customers to the service account in IRIS, or no case can be created." : ""}`, none ? "warn" : "ok");
          }) }, "Test connection") : null,
          s.url ? h("button", { class: "ghost danger", onclick: run(async () => { if (!confirm("Remove the IRIS address, certificate and key from Sungur?")) return; await api("/api/iris/settings", { method: "DELETE" }); flash(msg, "DFIR-IRIS settings removed."); await draw(); }) }, "Remove") : null)] : []));
  }
  await draw();
  return card;
}

/* ---------------- send an investigation ---------------- */
const IRIS_KIND = { asset: "Assets (hosts)", event: "Timeline events (marked suspicious or confirmed)", ioc: "IOCs of the investigation", evidence: "Evidence entries", note: "Notes, folder \"Sungur\"" };
const IRIS_STATE = { new: ["new", "info"], changed: ["changed", "warn"], sent: ["sent", "ok"] };
const IRIS_RESULT = { created: ["created", "ok"], updated: ["updated", "ok"], exists: ["already in IRIS", "muted"], unchanged: ["unchanged", "muted"], skipped: ["left alone", "warn"], failed: ["not accepted", "bad"] };
const irisBusy = (job) => job && ["queued", "running"].includes(job.state);

async function irisPage(iid) {
  view = { name: "iris" };
  setPoll(null);
  tabs(null, null, false);
  crumbs(h("span", {}, "›"), h("a", { href: "#/", class: "muted" }, "Cases"), h("span", {}, "›"), h("b", {}, "Send to DFIR-IRIS"));
  const msg = h("div"), box = h("div", {}, h("div", { class: "muted" }, h("span", { class: "spin" }), " Asking IRIS…"));
  main(h("div", { class: "page" }, h("h2", {}, "Send to DFIR-IRIS"), msg, box));

  async function draw() {
    let d;
    try { d = await api(`/api/iris/investigations/${iid}`); } catch (e) { box.replaceChildren(); err(msg, e); return; }
    if (view.name !== "iris") return;
    const status = h("div"), picks = new Map();

    /* -- target -- */
    const mode = h("select", {}, h("option", { value: "new" }, "A new IRIS case"), h("option", { value: "case" }, "An existing IRIS case"));
    const name = h("input", { type: "text", value: d.name, maxlength: 180, style: "width:100%" });
    const customer = h("select", {}, h("option", { value: "" }, "Choose the customer…"), (d.customers || []).map((c) => h("option", { value: c.id }, c.name)));
    const template = h("select", {}, h("option", { value: "" }, "No template"), (d.templates || []).map((t) => h("option", { value: t.id, title: t.description }, t.name)));
    const ticket = h("input", { type: "text", placeholder: "optional", maxlength: 100 });
    const existing = h("select", { style: "width:100%" }, h("option", { value: "" }, "Choose the case…"),
      [...(d.cases || [])].sort((a, b) => a.customer.localeCompare(b.customer) || b.id - a.id).map((c) => h("option", { value: c.id }, `${c.customer} · ${c.name}`)));
    const label = (text, el) => h("label", { style: "display:block;margin-top:10px" }, h("div", { class: "muted small" }, text), el);
    const newBox = h("div", {}, label("Case name", name), h("div", { class: "frow", style: "gap:14px;flex-wrap:wrap" }, label("Customer", customer), label("IR plan (case template)", template), label("Ticket no.", ticket)));
    const oldBox = h("div", { hidden: true }, label("Open cases Sungur can write to", existing));
    mode.onchange = () => { newBox.hidden = mode.value !== "new"; oldBox.hidden = mode.value === "new"; check(); };
    [customer, existing].forEach((x) => x.addEventListener("change", () => check()));
    const target = h("div", { class: "card", style: "margin-bottom:14px" }, h("h3", {}, "IRIS case"),
      ...(d.iris ? [h("div", { class: "frow" }, extLink(d.iris.url, h("b", {}, d.iris.name)), h("span", { class: "muted" }, d.iris.customer), h("div", { class: "spacer" }),
        h("button", { class: "ghost", title: "Sungur forgets this case. Nothing changes in IRIS.", onclick: async () => {
          if (!confirm("Unlink this IRIS case? What was sent stays in IRIS; the next send can go to another case.")) return;
          try { await api(`/api/iris/investigations/${iid}/link`, { method: "DELETE" }); draw(); } catch (e) { err(msg, e); }
        } }, "Unlink"))]
        : [mode, newBox, oldBox]));

    /* -- preview -- */
    const text = (t) => h("details", {}, h("summary", { class: "muted small", style: "cursor:pointer" }, "Show the text"), h("pre", { class: "small", style: "white-space:pre-wrap;overflow-wrap:anywhere;max-height:420px;overflow:auto" }, t));
    const row = (it) => {
      const [label, cls] = IRIS_STATE[it.state], sent = it.state === "sent";
      const tick = h("input", { type: "checkbox", checked: !sent && it.tick !== false, disabled: sent, "aria-label": `Send ${it.title}`, onchange: () => check() });
      const pick = { it, tick };
      let more = null;
      if (it.kind === "asset") {
        pick.type = h("select", { disabled: it.state !== "new", title: "Asset type in IRIS" }, [...new Set([it.body.type, ...(d.asset_types || [])])].map((t) => h("option", { value: t, selected: t === it.body.type }, t)));
        pick.compromise = h("select", { disabled: it.state !== "new", title: "Compromise status in IRIS" }, d.compromise.map((c) => h("option", { value: c }, c)));
        more = h("div", { class: "frow", style: "gap:8px;flex-wrap:wrap;margin-top:4px" }, pick.type, pick.compromise, h("span", { class: "muted small" }, [it.body.asset_ip, it.body.asset_domain, it.body.asset_description.split("\n")[0]].filter(Boolean).join(" · ")));
      } else if (it.kind === "evidence") {
        more = h("div", { class: "muted small" }, `${bytes(it.body.file_size)} · SHA-256 `, h("span", { class: "mono" }, it.body.file_hash || "unknown"), ` · ${it.body.file_description.split(". SHA-256")[0]}`);
      } else if (it.kind === "ioc") {
        const ip = d.ip_types.includes(it.body.type);
        if (ip) pick.type = h("select", { disabled: sent, title: "IOC type in IRIS" }, d.ip_types.map((t) => h("option", { value: t, selected: t === it.body.type }, t)));
        pick.tlp = h("select", { disabled: sent, title: "TLP: who may see it" }, d.tlps.map((t) => h("option", { value: t, selected: t === it.body.tlp }, `TLP:${t}`)));
        more = h("div", { class: "frow", style: "gap:8px;flex-wrap:wrap;margin-top:4px" }, ip ? pick.type : h("span", { class: "muted small" }, it.body.type), pick.tlp, h("span", { class: "muted small" }, it.body.ioc_description), it.warning ? h("span", { class: "small", style: "color:var(--warn)" }, it.warning) : null);
      } else if (it.kind === "event") {
        pick.category = h("select", { disabled: sent, title: "Event category in IRIS" }, it.state === "changed" ? h("option", { value: "" }, "category as in IRIS") : null,
          d.categories.map((c) => h("option", { value: c, selected: it.state !== "changed" && c === it.body.category }, c)));
        more = h("div", {}, h("div", { class: "frow", style: "gap:8px;flex-wrap:wrap;margin-top:4px" }, h("span", { class: "mono small" }, `${it.body.date.replace("T", " ").replace(/\.?0+$/, "")} UTC`), pick.category, h("span", { class: "muted small" }, `${it.body.host} · ${it.body.source}`)),
          text(`${it.body.content}\n\nEvidence row:\n${it.body.raw || "not stored"}`));
      } else {
        more = text(it.body.content);
      }
      picks.set(it.key, pick);
      return h("tr", {}, h("td", { style: "width:24px;vertical-align:top" }, tick), h("td", {}, h("b", { style: "overflow-wrap:anywhere" }, it.title), " ", pill(label, cls), more));
    };
    const preview = h("div", { class: "card", style: "margin-bottom:14px" }, h("h3", {}, "What is sent"),
      h("p", { class: "muted" }, "Only what is listed and ticked here leaves Sungur. Findings are not sent, except the items you marked suspicious or confirmed: they become timeline events. Marked items without a time are in the host notes. The evidence files stay in Sungur."),
      d.items.some((i) => i.kind === "ioc" && i.state === "new") ? h("p", { class: "muted" }, "Check the IOCs before you send them: a row can also name harmless files and addresses. Set those to \"not an IOC\" on the ", h("a", { href: `#/iocs/${iid}` }, "IOC list"), ". IRIS shares an IOC between the cases of all customers, and its modules may look it up on the internet, so internal addresses and names are not ticked.") : null,
      d.unmarked.length ? h("div", { class: "banner warn" }, `Still in the IRIS timeline, but no longer marked in Sungur: event ${d.unmarked.map((n) => `#${n}`).join(", ")}. Sungur does not delete in IRIS: remove them there if they are wrong.`) : null,
      d.off_list.length ? h("div", { class: "banner warn", style: "overflow-wrap:anywhere" }, `Still in the IRIS case, but no longer on the IOC list: ${d.off_list.join(", ")}. Sungur does not delete in IRIS: remove them there if they are wrong.`) : null,
      d.searching ? h("div", { class: "banner warn" }, `Sungur is still searching ${d.searching} collection${d.searching === 1 ? "" : "s"} for the IOCs: the summary note may not name every host yet. Reload in a moment, or send again later.`) : null,
      d.pending.length ? h("div", { class: "banner warn" }, `Still processing, not included: ${d.pending.join(", ")}`) : null,
      Object.entries(IRIS_KIND).map(([k, title]) => { const list = d.items.filter((i) => i.kind === k); return list.length ? h("div", { style: "margin-top:12px" }, h("div", { class: "muted small" }, title), h("table", { class: "t" }, list.map(row))) : null; }));

    const go = h("button", { class: "primary", onclick: async () => {
      go.disabled = true; msg.replaceChildren();
      const body = { items: [...picks.values()].filter((p) => p.tick.checked).map((p) => ({ key: p.it.key, hash: p.it.hash, type: p.type ? p.type.value : "", compromise: p.compromise ? p.compromise.value : "", tlp: p.tlp ? p.tlp.value : "", category: p.category && p.category.value !== (p.it.state === "changed" ? "" : p.it.body.category) ? p.category.value : "" })) };
      if (!d.iris) {
        if (mode.value === "new") body.new = { name: name.value, customer: Number(customer.value), template: template.value ? Number(template.value) : null, ticket: ticket.value };
        else body.case = Number(existing.value);
      }
      try { await jsend(`/api/iris/investigations/${iid}/send`, body); watch(); } catch (e) { err(msg, e); check(); }
    } }, "Send to IRIS");
    const hint = h("span", { class: "muted small" });
    function check() {
      const n = [...picks.values()].filter((p) => p.tick.checked).length;
      const why = irisBusy(d.job) ? "Sending…" : !n ? (d.iris ? "Everything is in IRIS already." : "Nothing selected.") : d.iris ? "" : mode.value === "new" ? (customer.value ? "" : "Choose the customer first.") : existing.value ? "" : "Choose the case first.";
      go.disabled = !!why;
      const to = d.iris ? d.iris.customer : mode.value === "new" ? customer.selectedOptions[0].textContent : existing.selectedOptions[0].textContent;
      hint.textContent = why || `${n} item${n === 1 ? "" : "s"} to ${to}`;
    }

    /* -- last send -- */
    function showJob(job) {
      if (!job) { status.replaceChildren(); return; }
      const busy = irisBusy(job);
      status.replaceChildren(h("div", { class: "card" }, h("h3", {}, busy ? "Sending" : "Last send"),
        h("div", {}, busy ? h("span", { class: "spin" }) : pill(job.state === "done" ? "done" : "problem", job.state === "done" ? "ok" : "bad"), ` ${job.state === "queued" ? "waiting" : job.message || ""} `, h("span", { class: "muted small" }, `${job.created_by} · ${when(job.updated)}`)),
        job.results.length ? h("table", { class: "t", style: "margin-top:8px" }, job.results.map((r) => h("tr", {}, h("td", { class: "muted" }, r.kind), h("td", {}, r.title), h("td", {}, pill(...IRIS_RESULT[r.state])), h("td", { class: "muted small" }, r.message)))) : null));
    }
    function watch() {
      setPoll(async () => {
        const r = await api(`/api/iris/investigations/${iid}/job`);
        if (view.name !== "iris") return;
        showJob(r.job);
        if (!irisBusy(r.job)) { setPoll(null); draw(); }
      }, 1500);
    }
    box.replaceChildren(target, preview, h("div", { class: "frow", style: "margin-bottom:14px" }, go, hint), status);
    showJob(d.job);
    check();
    if (irisBusy(d.job)) watch();
  }
  await draw();
}
