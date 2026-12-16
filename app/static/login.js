// Sign-in page (a separate file: the CSP allows no inline script)
if (localStorage.getItem("sungur-theme") === "light") document.documentElement.classList.add("light");
document.getElementById("f").onsubmit = async (e) => {
  e.preventDefault();
  const go = document.getElementById("go"), err = document.getElementById("err");
  go.disabled = true; err.hidden = true;
  try {
    const r = await fetch("/api/login", { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ username: document.getElementById("u").value, password: document.getElementById("p").value }) });
    if (r.ok) { location.replace("/"); return; }
    let m = "Sign-in failed";
    try { m = (await r.json()).detail || m; } catch (x) { /* not json */ }
    err.textContent = m; err.hidden = false;
  } catch (x) { err.textContent = "Server not reachable"; err.hidden = false; }
  go.disabled = false;
  document.getElementById("p").select();
};
