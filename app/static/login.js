// Sign-in page (a separate file: the CSP allows no inline script)
const $ = (id) => document.getElementById(id);
const root = document.documentElement;
const themeBtn = $("theme");
function paintTheme() { themeBtn.textContent = root.classList.contains("light") ? "Dark" : "Light"; }
if (localStorage.getItem("sungur-theme") === "light") root.classList.add("light");
paintTheme();
themeBtn.onclick = () => {
  const light = root.classList.toggle("light");
  localStorage.setItem("sungur-theme", light ? "light" : "dark");
  paintTheme();
};

const pw = $("p"), reveal = $("reveal"), caps = $("caps"), err = $("err"), go = $("go");
reveal.onclick = () => {
  const show = pw.type === "password";
  pw.type = show ? "text" : "password";
  reveal.textContent = show ? "Hide" : "Show";
  reveal.setAttribute("aria-pressed", String(show));
  pw.focus();
};
const capsCheck = (e) => { if (e.getModifierState) caps.hidden = !e.getModifierState("CapsLock"); };
pw.addEventListener("keydown", capsCheck);
pw.addEventListener("keyup", capsCheck);
pw.addEventListener("blur", () => { caps.hidden = true; });

function fail(m) { err.textContent = m; err.hidden = false; }

$("f").onsubmit = async (e) => {
  e.preventDefault();
  const u = $("u").value.trim();
  if (!u || !pw.value) { fail("Enter your user name and password"); (u ? pw : $("u")).focus(); return; }
  go.disabled = true; go.textContent = "Signing in…"; err.hidden = true;
  try {
    const r = await fetch("/api/login", { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ username: u, password: pw.value }) });
    if (r.ok) {
      const d = await r.json();
      if (d.mfa) { askCode(); return; }
      next(d, pw.value); return;
    }
    let m = "Sign-in failed";
    try { m = (await r.json()).detail || m; } catch (x) { /* not json */ }
    fail(m);
  } catch (x) { fail("Server not reachable"); }
  go.disabled = false; go.textContent = "Sign in";
  pw.select();
};

// After the password (and code, if any): a temporary password is changed first, then MFA is set up.
function next(d, current) {
  if (d.must_change) { askNewPassword(d.user, current); return; }
  if (d.mfa_setup) { askSetup(); return; }
  location.replace("/");
}
const show = (id) => { for (const f of ["f", "cf", "mf", "sf", "rf"]) $(f).hidden = f !== id; };
async function post(url, body) {
  const r = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body || {}) });
  let d = {};
  try { d = await r.json(); } catch (x) { /* not json */ }
  return { ok: r.ok, status: r.status, d };
}
const signOut = async () => { await fetch("/api/logout", { method: "POST" }); location.replace("/login"); };

// Second step: a code from the authenticator app, or a recovery code.
let recoveryMode = false;
function askCode() {
  show("mf");
  $("mcode").value = "";
  $("mcode").focus();
}
$("mswap").onclick = () => {
  recoveryMode = !recoveryMode;
  const c = $("mcode");
  $("mfLead").textContent = recoveryMode ? "Enter one of your recovery codes (it then stops working)."
    : "Enter the 6-digit code from your authenticator app.";
  $("mLabel").textContent = recoveryMode ? "Recovery code" : "Code";
  $("mswap").textContent = recoveryMode ? "Use the authenticator app" : "Use a recovery code";
  c.inputMode = recoveryMode ? "text" : "numeric";
  c.value = ""; $("merr").hidden = true; c.focus();
};
$("mback").onclick = signOut;
$("mf").onsubmit = async (e) => {
  e.preventDefault();
  const merr = $("merr"), mgo = $("mgo"), code = $("mcode").value.trim();
  if (!code) { $("mcode").focus(); return; }
  mgo.disabled = true; merr.hidden = true;
  try {
    const r = await post("/api/login/mfa", { code });
    if (r.ok) {
      if (r.d.recovery_left !== undefined && r.d.recovery_left < 3)
        alert(`You have ${r.d.recovery_left} recovery codes left. Make new ones from your account menu.`);
      next(r.d, pw.value); return;
    }
    if (r.status === 401) { show("f"); fail(r.d.detail || "Sign in again"); pw.value = ""; pw.focus(); mgo.disabled = false; return; }
    merr.textContent = r.d.detail || "Wrong code"; merr.hidden = false;
  } catch (x) { merr.textContent = "Server not reachable"; merr.hidden = false; }
  mgo.disabled = false;
  $("mcode").select();
};

// Setting up MFA (required for every account but the master admin): QR code or setup key, then one code.
let setupToken = "";
async function askSetup() {
  show("sf");
  const serr = $("serr");
  try {
    const r = await post("/api/mfa/setup");
    if (!r.ok) { serr.textContent = r.d.detail || "Could not start the setup"; serr.hidden = false; return; }
    setupToken = r.d.token;
    $("sqr").src = r.d.qr;
    $("skey").textContent = r.d.key;
    $("sacct").textContent = r.d.account;
    $("scode").focus();
  } catch (x) { serr.textContent = "Server not reachable"; serr.hidden = false; }
}
$("scopy").onclick = (e) => { navigator.clipboard?.writeText($("skey").textContent.replace(/\s/g, "")); e.target.textContent = "Copied"; };
$("sout").onclick = signOut;
$("sf").onsubmit = async (e) => {
  e.preventDefault();
  const serr = $("serr"), sgo = $("sgo");
  serr.hidden = true; sgo.disabled = true;
  try {
    const r = await post("/api/mfa/confirm", { token: setupToken, code: $("scode").value });
    if (r.ok) { showRecovery(r.d.recovery_codes); return; }
    serr.textContent = r.d.detail || "Wrong code"; serr.hidden = false;
    if (/expired/.test(r.d.detail || "")) askSetup();
  } catch (x) { serr.textContent = "Server not reachable"; serr.hidden = false; }
  sgo.disabled = false;
  $("scode").select();
};
function showRecovery(codes) {
  show("rf");
  $("rcodes").replaceChildren(...codes.map((c) => { const li = document.createElement("li"); li.textContent = c; return li; }));
  const text = "Sungur recovery codes (each works once)\n\n" + codes.join("\n") + "\n";
  $("rcopy").onclick = (e) => { navigator.clipboard?.writeText(text); e.target.textContent = "Copied"; };
  $("rdown").onclick = () => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    a.download = "sungur-recovery-codes.txt";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  };
  $("rgo").onclick = () => location.replace("/");
  $("rgo").focus();
}

// Temporary password (new account or reset): a new one must be set before anything else works.
let tempPw = "";
function askNewPassword(user, current) {
  tempPw = current || "";
  show("cf");
  $("cu").value = user;
  if (!tempPw) $("cfLead").textContent = "Your password was reset. Sign out and sign in again with the temporary password to set a new one.";
  $("cnew").focus();
}
$("cout").onclick = signOut;
$("cf").onsubmit = async (e) => {
  e.preventDefault();
  const cerr = $("cerr"), cgo = $("cgo"), nw = $("cnew").value;
  const bad = (m) => { cerr.textContent = m; cerr.hidden = false; };
  cerr.hidden = true;
  if (!tempPw) { bad("Sign out and sign in again with the temporary password"); return; }
  if (nw !== $("crep").value) { bad("The new passwords do not match"); return; }
  cgo.disabled = true;
  try {
    const r = await fetch("/api/account/password", { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ current: tempPw, new: nw }) });
    if (r.ok) {
      const m = await fetch("/api/me").then((x) => x.json()).catch(() => ({}));
      if (m.mfa_setup) { askSetup(); return; }
      location.replace("/"); return;
    }
    let m = "Could not change the password";
    try { m = (await r.json()).detail || m; } catch (x) { /* not json */ }
    bad(m);
  } catch (x) { bad("Server not reachable"); }
  cgo.disabled = false;
};
// Arriving here already signed in means the password still has to be changed (the server sends others to /).
// The same for MFA setup still to do.
fetch("/api/me").then((r) => (r.ok ? r.json() : null)).then((m) => {
  if (m && m.must_change) askNewPassword(m.user, "");
  else if (m && m.mfa_setup) askSetup();
}).catch(() => {});
