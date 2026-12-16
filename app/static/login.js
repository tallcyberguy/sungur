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
      if (d.must_change) { askNewPassword(u, pw.value); return; }
      location.replace("/"); return;
    }
    let m = "Sign-in failed";
    try { m = (await r.json()).detail || m; } catch (x) { /* not json */ }
    fail(m);
  } catch (x) { fail("Server not reachable"); }
  go.disabled = false; go.textContent = "Sign in";
  pw.select();
};

// Temporary password (new account or reset): a new one must be set before anything else works.
let tempPw = "";
function askNewPassword(user, current) {
  tempPw = current || "";
  $("f").hidden = true; $("cf").hidden = false;
  $("cu").value = user;
  if (!tempPw) $("cfLead").textContent = "Your password was reset. Sign out and sign in again with the temporary password to set a new one.";
  $("cnew").focus();
}
$("cout").onclick = async () => { await fetch("/api/logout", { method: "POST" }); location.replace("/login"); };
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
    if (r.ok) { location.replace("/"); return; }
    let m = "Could not change the password";
    try { m = (await r.json()).detail || m; } catch (x) { /* not json */ }
    bad(m);
  } catch (x) { bad("Server not reachable"); }
  cgo.disabled = false;
};
// Arriving here already signed in means the password still has to be changed (the server sends others to /).
fetch("/api/me").then((r) => (r.ok ? r.json() : null)).then((m) => { if (m && m.must_change) askNewPassword(m.user, ""); }).catch(() => {});
