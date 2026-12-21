/* Sungur: Administration > Users and the account dialog (own password, two-step sign-in).
 * Loaded before app.js (which routes on load); uses at call time h, api, jsend, main, crumbs, tabs, pill, when, ago, flash, err, can, ME.
 * User names and display names are text typed by admins: textContent only (h()). */
"use strict";

const ROLE_HELP = {
  viewer: "reads everything, changes nothing",
  analyst: "works cases and HX: triage, acquisitions, sweeps, containment requests",
  admin: "everything, plus tenants, settings, users, and approving containment",
};

const MFA_HELP = {
  on: "Signs in with password and authenticator code",
  off: "No authenticator app yet: asked to set one up at the next sign-in",
  exempt: "The master admin signs in with its password only",
};

function modal(title, ...body) {
  const close = () => wrap.remove();
  const wrap = h("div", { class: "modal-bg", onclick: (e) => e.target === wrap && close() },
    h("div", { class: "modal", role: "dialog", "aria-label": title }, h("h3", {}, title), ...body));
  const esc = (e) => { if (e.key === "Escape") { close(); document.removeEventListener("keydown", esc); } };
  document.addEventListener("keydown", esc);
  document.body.append(wrap);
  return close;
}

/** The one time a temporary password is visible: copy it, then it is gone. */
function showTempPassword(user, pw, done) {
  const out = h("input", { type: "text", readonly: true, value: pw, class: "mono", style: "width:100%;font-size:15px" });
  const close = modal(`Temporary password for ${user}`,
    h("p", { class: "muted" }, "Give it to the user over a trusted channel. It is shown only now, and must be changed at the first sign-in."),
    out,
    h("div", { class: "frow", style: "margin-top:14px" },
      h("button", { onclick: (e) => { navigator.clipboard?.writeText(pw); e.target.textContent = "Copied"; } }, "Copy"),
      h("div", { class: "spacer" }),
      h("button", { class: "primary", onclick: () => { close(); done && done(); } }, "Done")));
  out.select();
}

async function usersPage() {
  crumbs(h("span", {}, "Administration"), h("span", {}, "›"), h("b", {}, "Users"));
  tabs(null, null, false);
  const msg = h("div"), box = h("div");
  main(h("div", { class: "page wide" },
    h("div", { class: "frow" }, h("h2", { style: "margin:0" }, "Users"), h("div", { class: "spacer" }),
      h("button", { class: "primary", onclick: () => newUser() }, "New user")),  // the server refuses non-admins
    h("p", { class: "muted" }, "Accounts made here are stored in Sungur (passwords hashed). Accounts from .env are shown read-only; the .env admin is the break-glass account and is always admin."),
    msg, box));

  async function draw() {
    let d;
    try { d = await api("/api/users"); } catch (e) { box.replaceChildren(h("div", { class: "banner warn" }, e.message)); return; }  // 403 for non-admins
    const rows = d.users.map((u) => {
      const own = u.username === ME.user, env = u.source === "env";
      const roleSel = h("select", { disabled: env || own, title: env ? "Set in .env (SUNGUR_ROLES)" : own ? "You cannot change your own role" : "" },
        d.roles.map((r) => h("option", { value: r, selected: r === u.role }, r)));
      roleSel.onchange = async () => {
        try { await jsend(`/api/users/${encodeURIComponent(u.username)}`, { role: roleSel.value }, "PATCH"); flash(msg, `${u.username} is now ${roleSel.value}. It applies at once.`); draw(); }
        catch (e) { err(msg, e); draw(); }
      };
      const status = u.disabled ? pill("disabled", "bad") : u.must_change ? pill("must change password", "warn") : pill("active", "ok");
      return h("tr", { class: u.disabled ? "muted" : "" },
        h("td", {}, h("b", {}, u.username), u.display_name ? h("div", { class: "muted small" }, u.display_name) : null),
        h("td", {}, env ? pill(u.break_glass ? ".env · break-glass" : ".env", "info") : pill("Sungur", "muted")),
        h("td", { title: ROLE_HELP[u.role] || "" }, roleSel),
        h("td", {}, env ? pill("active", "ok") : status),
        h("td", { title: MFA_HELP[u.mfa] || "" }, u.mfa === "on" ? pill("on", "ok") : u.mfa === "exempt" ? pill("password only", "info") : pill("not set up", "warn")),
        h("td", { class: "small", style: "white-space:nowrap", title: when(u.last_sign_in) }, u.last_sign_in ? ago(u.last_sign_in) : h("span", { class: "muted" }, "never")),
        h("td", { class: "small muted", style: "white-space:nowrap", title: u.created ? `${when(u.created)}${u.created_by ? ` by ${u.created_by}` : ""}` : "" },
          u.created ? new Date(u.created * 1000).toLocaleDateString("en-GB") : ""),
        h("td", { style: "text-align:right;white-space:nowrap" }, own ? h("span", { class: "muted small" }, "you") : [
          env ? h("span", { class: "muted small" }, "change in .env") : null,
          u.mfa === "on" ? [" ", h("button", { class: "small", title: "Lost phone: they set up two-step sign-in again at the next sign-in", onclick: async () => {
            if (!confirm(`Reset two-step sign-in for ${u.username}? Their sessions end now; at the next sign-in they enter their password and set up their authenticator app again.`)) return;
            try { await jsend(`/api/users/${encodeURIComponent(u.username)}/mfa-reset`, {}); flash(msg, `Two-step sign-in reset for ${u.username}.`); draw(); } catch (e) { err(msg, e); }
          } }, "Reset MFA")] : null,
          env ? null : [" ", h("button", { class: "small", onclick: async () => {
            if (!confirm(`Reset the password of ${u.username}? Their sessions end now, and they must set a new password at the next sign-in.`)) return;
            try { const r = await jsend(`/api/users/${encodeURIComponent(u.username)}/reset`, {}); showTempPassword(r.username, r.password, draw); } catch (e) { err(msg, e); }
          } }, "Reset password"), " ",
          h("button", { class: "small", onclick: async () => {
            const off = !u.disabled;
            if (off && !confirm(`Disable ${u.username}? They are signed out everywhere and cannot sign in until enabled again.`)) return;
            try { await jsend(`/api/users/${encodeURIComponent(u.username)}`, { disabled: off }, "PATCH"); flash(msg, `${u.username} ${off ? "disabled" : "enabled"}.`); draw(); } catch (e) { err(msg, e); }
          } }, u.disabled ? "Enable" : "Disable")]]));
    });
    box.replaceChildren(h("div", { class: "card", style: "overflow-x:auto" }, h("table", { class: "t", style: "width:100%" },
      h("tr", {}, ["User", "Source", "Role", "Status", "Two-step", "Last sign-in", "Created", ""].map((x) => h("th", {}, x))), rows)),
    h("p", { class: "muted small" }, Object.entries(ROLE_HELP).map(([r, t]) => h("span", { style: "margin-right:16px" }, h("b", {}, r), `: ${t}`))));
  }

  function newUser() {
    const name = h("input", { type: "text", autocomplete: "off", spellcheck: "false", placeholder: "e.g. ayse.k" });
    const disp = h("input", { type: "text", autocomplete: "off", placeholder: "optional" });
    const role = h("select", {}, ["viewer", "analyst", "admin"].map((r) => h("option", { value: r, selected: r === "analyst" }, r)));
    const help = h("div", { class: "muted small" }, ROLE_HELP.analyst);
    role.onchange = () => { help.textContent = ROLE_HELP[role.value]; };
    const m = h("div");
    const close = modal("New user",
      h("p", { class: "muted" }, "Sungur makes a temporary password and shows it once. The user sets their own at the first sign-in."),
      h("div", { class: "form2" }, h("label", {}, "User name"), name, h("label", {}, "Display name"), disp, h("label", {}, "Role"), h("div", {}, role, help)),
      m,
      h("div", { class: "frow", style: "margin-top:14px" }, h("div", { class: "spacer" }),
        h("button", { onclick: () => close() }, "Cancel"),
        h("button", { class: "primary", onclick: async () => {
          try {
            const r = await jsend("/api/users", { username: name.value.trim(), display_name: disp.value.trim(), role: role.value });
            close(); showTempPassword(r.username, r.password, draw);
          } catch (e) { err(m, e); }
        } }, "Create")));
    name.focus();
  }

  await draw();
}

/** Header: click your name to change your password (Sungur accounts; .env accounts change in .env). */
function accountDialog() {
  const mfaBox = h("div");
  const close = modal("Your account", h("p", {}, `${ME.user} · ${ME.role}`),
    ME.source === "env"
      ? h("p", { class: "muted" }, "This account is defined in .env on the Sungur host. Its password is changed there (and web restarted).")
      : h("div", { class: "frow" }, h("span", { class: "muted" }, "Password"), h("div", { class: "spacer" }),
          h("button", { onclick: () => { close(); passwordDialog(); } }, "Change password")),
    h("h4", { style: "margin:16px 0 6px" }, "Two-step sign-in"), mfaBox,
    h("div", { class: "frow", style: "margin-top:14px" }, h("div", { class: "spacer" }), h("button", { onclick: () => close() }, "Close")));
  if (ME.mfa_exempt) {
    mfaBox.append(h("p", { class: "muted" }, "The master admin signs in with its password only, so it always works as the way back in. Keep that password long and on the host only."));
    return;
  }
  api("/api/mfa").then((st) => mfaBox.append(
    h("p", { class: "muted" }, `On: every sign-in asks for a code from your authenticator app. Recovery codes left: ${st.recovery_left}.`),
    h("div", { class: "frow" },
      h("button", { onclick: () => { close(); newRecoveryDialog(); } }, "New recovery codes"),
      h("button", { onclick: () => { close(); mfaAgainDialog(); } }, "Set up on a new phone")))).catch((e) => err(mfaBox, e));
}

function passwordDialog() {
  const cur = h("input", { type: "password", autocomplete: "current-password" });
  const nw = h("input", { type: "password", autocomplete: "new-password" });
  const rep = h("input", { type: "password", autocomplete: "new-password" });
  const m = h("div");
  const close = modal("Change password",
    h("p", { class: "muted" }, "At least 12 characters, not containing your user name. Your other sessions are signed out."),
    h("div", { class: "form2" }, h("label", {}, "Current password"), cur, h("label", {}, "New password"), nw, h("label", {}, "Repeat new password"), rep),
    m,
    h("div", { class: "frow", style: "margin-top:14px" }, h("div", { class: "spacer" }),
      h("button", { onclick: () => close() }, "Cancel"),
      h("button", { class: "primary", onclick: async () => {
        if (nw.value !== rep.value) { flash(m, "The new passwords do not match", "bad"); return; }
        try { await jsend("/api/account/password", { current: cur.value, new: nw.value }); close(); alert("Password changed."); }
        catch (e) { err(m, e); }
      } }, "Change password")));
  cur.focus();
}

const codeInput = () => h("input", { type: "text", inputmode: "numeric", autocomplete: "one-time-code", maxlength: 7, class: "mono", style: "font-size:16px;letter-spacing:.15em" });

/** Recovery codes, shown once: copy or download them. */
function showRecoveryCodes(codes) {
  const text = "Sungur recovery codes (each works once)\n\n" + codes.join("\n") + "\n";
  const close = modal("Save your recovery codes",
    h("p", { class: "muted" }, "If you lose your phone, each code signs you in once instead of the app. They are shown only now; older codes no longer work."),
    h("pre", { class: "mono", style: "font-size:14px;line-height:1.6;columns:2" }, codes.join("\n")),
    h("div", { class: "frow", style: "margin-top:14px" },
      h("button", { onclick: (e) => { navigator.clipboard?.writeText(text); e.target.textContent = "Copied"; } }, "Copy"),
      h("button", { onclick: () => {
        const a = h("a", { href: URL.createObjectURL(new Blob([text], { type: "text/plain" })), download: "sungur-recovery-codes.txt" });
        a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
      } }, "Download"),
      h("div", { class: "spacer" }),
      h("button", { class: "primary", onclick: () => close() }, "I saved them")));
}

function newRecoveryDialog() {
  const code = codeInput(), m = h("div");
  const close = modal("New recovery codes",
    h("p", { class: "muted" }, "Enter the code your authenticator app shows now. Your current recovery codes stop working."),
    h("div", { class: "form2" }, h("label", {}, "Code from the app"), code), m,
    h("div", { class: "frow", style: "margin-top:14px" }, h("div", { class: "spacer" }),
      h("button", { onclick: () => close() }, "Cancel"),
      h("button", { class: "primary", onclick: async () => {
        try { const d = await jsend("/api/mfa/recovery", { code: code.value }); close(); showRecoveryCodes(d.recovery_codes); }
        catch (e) { err(m, e); }
      } }, "Make new codes")));
  code.focus();
}

/** New phone: prove password and a current code, then scan the new QR code (or type the key) and confirm. */
function mfaAgainDialog() {
  const pw = h("input", { type: "password", autocomplete: "current-password" }), code = codeInput(), m = h("div");
  const close = modal("Set up on a new phone",
    h("p", { class: "muted" }, "Confirm with your password and a code from your current app. The old phone's codes stop working once the new one is set up, and your other sessions are signed out."),
    h("div", { class: "form2" }, h("label", {}, "Password"), pw, h("label", {}, "Code from the current app"), code), m,
    h("div", { class: "frow", style: "margin-top:14px" }, h("div", { class: "spacer" }),
      h("button", { onclick: () => close() }, "Cancel"),
      h("button", { class: "primary", onclick: async () => {
        try { const d = await jsend("/api/mfa/setup", { password: pw.value, code: code.value }); close(); mfaScanDialog(d); }
        catch (e) { err(m, e); }
      } }, "Continue")));
  pw.focus();
}

function mfaScanDialog(d) {
  const code = codeInput(), m = h("div");
  const close = modal("Scan with the new phone",
    h("p", { class: "muted" }, "In the authenticator app, tap +, then scan this QR code:"),
    h("img", { src: d.qr, alt: "QR code for the authenticator app", width: 200, height: 200, style: "display:block;border-radius:8px;background:#fff" }),
    h("p", { class: "muted" }, "Or choose Enter a setup key: account ", h("b", {}, d.account), ", key ", h("code", { class: "mono", style: "font-size:13px" }, d.key), ", type Time based."),
    h("div", { class: "form2" }, h("label", {}, "Code the new app shows"), code), m,
    h("div", { class: "frow", style: "margin-top:14px" }, h("div", { class: "spacer" }),
      h("button", { onclick: () => close() }, "Cancel"),
      h("button", { class: "primary", onclick: async () => {
        try { const r = await jsend("/api/mfa/confirm", { token: d.token, code: code.value }); close(); showRecoveryCodes(r.recovery_codes); }
        catch (e) { err(m, e); }
      } }, "Turn on")));
  code.focus();
}
