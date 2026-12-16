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
    if (r.ok) { location.replace("/"); return; }
    let m = "Sign-in failed";
    try { m = (await r.json()).detail || m; } catch (x) { /* not json */ }
    fail(m);
  } catch (x) { fail("Server not reachable"); }
  go.disabled = false; go.textContent = "Sign in";
  pw.select();
};
