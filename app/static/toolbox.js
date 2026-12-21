/* Sungur Investigator Toolbox: decoders for the strings met in a case, plus a hand-off to the self-hosted
 * CyberChef. Decoding runs in the browser. Only the IOC tab asks Sungur for cached threat intel verdicts; a live
 * lookup (VirusTotal / AbuseIPDB) happens only when an analyst clicks "Look up" on a card.
 * Decoders are pure functions (tested with Node, see tests/toolbox.test.js); the panel needs app.js (h, view).
 * Decoded output is attacker-controlled text: it only ever goes through textContent. */
"use strict";

const TB = (() => {
  const enc = new TextEncoder();
  const MAX_LAYERS = 12;

  /* ---------- bytes and text ---------- */
  const utf8 = (s) => enc.encode(s);
  const hexOf = (b, sep = " ") => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join(sep);

  function hexdump(b, max = 4096) {
    const out = [];
    for (let i = 0; i < Math.min(b.length, max); i += 16) {
      const row = b.subarray(i, i + 16);
      const asc = Array.from(row, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : ".")).join("");
      out.push(`${i.toString(16).padStart(8, "0")}  ${hexOf(row).padEnd(47)}  ${asc}`);
    }
    if (b.length > max) out.push(`… ${b.length - max} more bytes`);
    return out.join("\n");
  }

  function printable(s) {
    if (!s.length) return 1;
    let ok = 0;
    for (const ch of s) {
      const c = ch.codePointAt(0);
      if (c === 9 || c === 10 || c === 13 || (c >= 32 && c !== 127 && !(c >= 0x80 && c < 0xa0) && c !== 0xfffd)) ok++;
    }
    return ok / [...s].length;
  }

  /** Bytes -> {kind: "text", text, encoding} or {kind: "binary"}. UTF-16LE is detected by its zero high bytes. */
  function bytesToText(b) {
    if (!b.length) return { kind: "text", text: "", encoding: "empty" };
    if (b.length >= 4 && b.length % 2 === 0) {
      let zeros = 0;
      for (let i = 1; i < b.length; i += 2) if (b[i] === 0) zeros++;
      if (zeros / (b.length / 2) > 0.6) {
        const t = new TextDecoder("utf-16le").decode(b);
        if (printable(t) > 0.9) return { kind: "text", text: t.replace(/^\ufeff/, ""), encoding: "UTF-16LE" };
      }
    }
    try {
      const t = new TextDecoder("utf-8", { fatal: true }).decode(b);
      if (printable(t) > 0.9) return { kind: "text", text: t.replace(/^\ufeff/, ""), encoding: "UTF-8" };
    } catch (e) { /* not UTF-8 */ }
    const l1 = new TextDecoder("latin1").decode(b);
    if (printable(l1) > 0.95) return { kind: "text", text: l1, encoding: "Latin-1" };
    return { kind: "binary" };
  }

  /* ---------- Base64 ---------- */
  const B64_RE = /^[A-Za-z0-9+/\-_]+={0,2}$/;

  /** Normalise (whitespace, URL-safe alphabet, padding); null when it cannot be Base64. */
  function b64clean(s) {
    const t = String(s).replace(/\s+/g, "");
    if (t.length < 4 || !B64_RE.test(t)) return null;
    const std = t.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
    if (std.length % 4 === 1) return null;
    return std + "=".repeat((4 - (std.length % 4)) % 4);
  }

  function b64decode(s) {
    const c = b64clean(s);
    if (c == null) throw new Error("not Base64");
    const bin = atob(c);
    const b = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i);
    return b;
  }

  function b64encode(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(bin);
  }

  /** Is this text worth trying as Base64? Plain words and hex strings are not. */
  function looksB64(s) {
    const t = String(s).trim();
    if (t.length < 8 || /\s/.test(t.replace(/\r?\n/g, ""))) return false;
    if (b64clean(t) == null) return false;
    if (/^[0-9a-fA-F]+$/.test(t) && t.length % 2 === 0) return false;  // hex, handled elsewhere
    if (/^[A-Za-z]+$/.test(t) && t.length < 16) return false;            // a plain word
    return true;
  }

  /* ---------- compression ---------- */
  function compression(b) {
    if (b.length > 2 && b[0] === 0x1f && b[1] === 0x8b) return "gzip";
    if (b.length > 2 && b[0] === 0x78 && [0x01, 0x5e, 0x9c, 0xda].includes(b[1])) return "deflate";
    return null;
  }

  async function inflate(b, format) {
    const ds = new DecompressionStream(format);
    const w = ds.writable.getWriter();
    w.write(b).catch(() => {});
    w.close().catch(() => {});
    const out = new Uint8Array(await new Response(ds.readable).arrayBuffer());
    if (!out.length) throw new Error("empty");
    return out;
  }

  /* ---------- PowerShell ---------- */
  // -EncodedCommand accepts any unambiguous prefix (-e, -en, -enc, ...) and the alias -ec.
  const PS_ENC_RE = /(?:^|[\s"'])[-/\u2013\u2014](e[a-z]*|ec)\s+["']?([A-Za-z0-9+/=]{8,})/gi;

  function psEncodedArgs(cmd) {
    const out = [];
    for (const m of String(cmd).matchAll(PS_ENC_RE)) {
      const flag = m[1].toLowerCase();
      if (flag === "ec" || "encodedcommand".startsWith(flag)) out.push(m[2]);
    }
    return out;
  }

  /** Simple, safe clean-up of common PowerShell obfuscation. Never executes anything. */
  function psClean(s) {
    let t = String(s);
    t = t.replace(/\[char\]\s*(0x[0-9a-f]+|\d+)/gi, (_, n) => `'${String.fromCharCode(Number(n))}'`);
    for (let i = 0; i < 20; i++) {
      const n = t.replace(/(['"])([^'"\n]*)\1\s*\+\s*(['"])([^'"\n]*)\3/g, (_, q, a, __, b) => `${q}${a}${b}${q}`);
      if (n === t) break;
      t = n;
    }
    t = t.replace(/`(?![0abefnrtuv"'`$])/g, "");  // backticks that are not escape sequences
    return t;
  }

  // FromBase64String('...') with an optional GzipStream / DeflateStream around it
  const PS_INNER_RE = /FromBase64String\s*\(\s*\(?\s*["']([A-Za-z0-9+/=\s]{8,})["']/i;

  /* ---------- the layer peeler ---------- */
  /**
   * Peel encoding layers one by one: Base64, gzip/zlib/raw deflate, UTF-16LE text, PowerShell -enc and
   * FromBase64String wrappers, URL encoding. Returns [{step, text?, bytes?, encoding?}] in order;
   * the last layer is the result.
   */
  async function peel(input, opts = {}) {
    const layers = [];
    let text = String(input);
    let bytes = null;
    const firstStep = opts.powershell ? "PowerShell" : null;
    for (let i = 0; i < MAX_LAYERS; i++) {
      if (bytes) {
        const comp = compression(bytes);
        if (comp) {
          try { bytes = await inflate(bytes, comp); layers.push({ step: `${comp} decompress`, bytes }); continue; } catch (e) { /* not really */ }
        }
        if (opts.rawDeflate) {
          try { const b = await inflate(bytes, "deflate-raw"); bytes = b; layers.push({ step: "raw deflate decompress", bytes }); opts.rawDeflate = false; continue; } catch (e) { /* not deflate */ }
        }
        const t = bytesToText(bytes);
        if (t.kind === "binary") break;
        text = t.text; bytes = null;
        layers.push({ step: `as ${t.encoding} text`, text, encoding: t.encoding });
        continue;
      }
      const enc = psEncodedArgs(text);
      if (enc.length && (i > 0 || firstStep)) {
        try { bytes = b64decode(enc[0]); layers.push({ step: "PowerShell -EncodedCommand (Base64)", bytes }); continue; } catch (e) { /* bad */ }
      }
      const inner = text.match(PS_INNER_RE);
      if (inner && (layers.length || firstStep)) {
        try {
          bytes = b64decode(inner[1]);
          opts.rawDeflate = /DeflateStream/i.test(text);
          layers.push({ step: "FromBase64String(...)", bytes });
          continue;
        } catch (e) { /* bad */ }
      }
      if (looksB64(text)) {
        try { bytes = b64decode(text.trim()); layers.push({ step: "Base64 decode", bytes }); continue; } catch (e) { /* not */ }
      }
      if (/%[0-9a-fA-F]{2}/.test(text)) {
        try { const d = decodeURIComponent(text.replace(/\+/g, " ")); if (d !== text) { text = d; layers.push({ step: "URL decode", text }); continue; } } catch (e) { /* malformed */ }
      }
      break;
    }
    if (bytes) layers.push({ step: "binary (no further text layer)", bytes });
    return layers;
  }

  /* ---------- URL ---------- */
  function urlDecodeAll(s, plusSpace = true) {
    let t = String(s), steps = 0;
    for (; steps < 6; steps++) {
      let d;
      try { d = decodeURIComponent(plusSpace ? t.replace(/\+/g, " ") : t); } catch (e) { d = t.replace(/%([0-9a-fA-F]{2})/g, (_, x) => String.fromCharCode(parseInt(x, 16))); }
      if (d === t) break;
      t = d;
    }
    return { text: t, rounds: steps };
  }
  const urlEncode = (s) => encodeURIComponent(String(s));

  /* ---------- hex ---------- */
  function hexToBytes(s) {
    const t = String(s).replace(/0x|\\x|%|,|;|:|\s+/gi, "");
    if (!t.length || t.length % 2 || !/^[0-9a-fA-F]+$/.test(t)) throw new Error("not hex");
    const b = new Uint8Array(t.length / 2);
    for (let i = 0; i < b.length; i++) b[i] = parseInt(t.substr(i * 2, 2), 16);
    return b;
  }
  /** \uXXXX, %uXXXX and \xXX escapes inside text. */
  function unescapeText(s) {
    return String(s).replace(/(?:\\u|%u)([0-9a-fA-F]{4})/g, (_, x) => String.fromCharCode(parseInt(x, 16)))
      .replace(/\\x([0-9a-fA-F]{2})/g, (_, x) => String.fromCharCode(parseInt(x, 16)));
  }

  /* ---------- timestamps ---------- */
  const EPOCH_1601 = -11644473600000n;   // ms from 1970 to 1601
  const EPOCH_0001 = -62135596800000n;   // ms from 1970 to 0001-01-01
  const EPOCH_2001 = 978307200000n;      // ms from 1970 to 2001-01-01 (Mac / Cocoa)
  const YEAR_LO = Date.UTC(1990, 0, 1), YEAR_HI = Date.UTC(2100, 0, 1);

  function isoMs(ms, frac = "") {
    return new Date(Number(ms)).toISOString().replace("T", " ").replace(/\.\d+Z$/, "") + frac + " UTC";
  }

  /** Every plausible reading of a number or string as a date. Result: [{label, utc, ms}]. */
  function timestamps(input) {
    const s = String(input).trim();
    const out = [];
    const add = (label, ms, frac = "") => {
      const n = Number(ms);
      if (Number.isFinite(n) && n >= YEAR_LO && n < YEAR_HI) out.push({ label, ms: n, utc: isoMs(n, frac) });
    };
    if (!s) return out;
    // ISO / RFC text
    if (/[-/:T]/.test(s) && !/^0x/i.test(s)) {
      const iso = /^\d{4}-\d\d-\d\d[ T]\d\d:\d\d(:\d\d(\.\d+)?)?$/.test(s) ? s.replace(" ", "T") + "Z" : s;
      const t = Date.parse(iso);
      if (!isNaN(t)) add(/Z|[+-]\d\d:?\d\d$|GMT|UTC/i.test(s) || iso.endsWith("Z") ? "Date text" : "Date text (read as UTC)", t);
      return out;
    }
    // hex: FILETIME as big-endian number or as 8 little-endian bytes (registry, binary blobs)
    const hx = s.replace(/^0x/i, "").replace(/[\s:-]/g, "");
    if (/^[0-9a-fA-F]{16}$/.test(hx) && /[a-fA-F]/.test(hx) || /^0x/i.test(s)) {
      if (/^[0-9a-fA-F]{1,16}$/.test(hx)) {
        const be = BigInt("0x" + hx);
        add("FILETIME (hex)", be / 10000n + EPOCH_1601, fracOf(be % 10000n * 100n));
        if (hx.length === 16) {
          const le = BigInt("0x" + hx.match(/../g).reverse().join(""));
          add("FILETIME (hex, little-endian bytes)", le / 10000n + EPOCH_1601, fracOf(le % 10000n * 100n));
        }
        if (hx.length <= 8) add("Unix seconds (hex)", be * 1000n);
      }
      return out;
    }
    // numbers
    if (/^\d{8,}(\.\d+)?$/.test(s)) {  // shorter numbers fit too many epochs to mean anything
      const [ip, fp = ""] = s.split(".");
      const n = BigInt(ip);
      const fracSec = fp ? Number("0." + fp) : 0;
      add("Unix seconds", n * 1000n + BigInt(Math.round(fracSec * 1000)));
      add("Unix milliseconds", n);
      add("Unix microseconds", n / 1000n);
      add("Unix nanoseconds", n / 1000000n);
      add("FILETIME (100 ns since 1601)", n / 10000n + EPOCH_1601, fracOf(n % 10000n * 100n));
      add("WebKit / Chrome (µs since 1601)", n / 1000n + EPOCH_1601);
      add(".NET ticks (100 ns since 0001)", n / 10000n + EPOCH_0001);
      add("Mac absolute / Cocoa (s since 2001)", n * 1000n + EPOCH_2001 + BigInt(Math.round(fracSec * 1000)));
      add("HFS+ (s since 1904)", n * 1000n - 2082844800000n);
    }
    return out;
  }
  function fracOf(ns) {  // nanoseconds (BigInt) -> ".nnnnnnn" (100 ns precision)
    return "." + (ns / 100n).toString().padStart(7, "0");
  }

  /* ---------- defang / refang ---------- */
  function refang(s) {
    return String(s)
      .replace(/h(?:xx|XX|\*\*)p(s?)/g, "http$1").replace(/f(?:xx|XX)p/g, "ftp")
      .replace(/\[(?:\.|dot)\]|\((?:\.|dot)\)|\{(?:\.|dot)\}|\s\[dot\]\s|\[\s*\.\s*\]/gi, ".")
      .replace(/\[(?::|colon)\]/gi, ":").replace(/\[:\/\/\]/g, "://")
      .replace(/\[(?:@|at)\]|\((?:@|at)\)/gi, "@")
      .replace(/\[\/\]/g, "/");
  }

  const URL_RE = /\b(?:https?|ftp):\/\/[^\s"'<>]+/gi;
  const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b/g;
  const IPV4_RE = /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g;
  const DOMAIN_RE = /\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:[A-Za-z]{2,24})\b/g;
  const FILE_EXT = /\.(?:exe|dll|sys|ps1|bat|cmd|vbs|js|jse|hta|lnk|txt|log|tmp|dat|ini|xml|json|cfg|conf|zip|7z|rar|docx?|xlsx?|pptx?|pdf|msi|evtx|db|sqlite|py|sh)$/i;

  function defang(s) {
    const dot = (x) => x.replace(/\./g, "[.]");
    return String(s).replace(new RegExp(`${URL_RE.source}|${EMAIL_RE.source}|${IPV4_RE.source}|${DOMAIN_RE.source}`, "gi"), (m) => {
      if (/^(?:https?|ftp):\/\//i.test(m)) {
        const [, scheme, rest] = m.match(/^([a-z]+):\/\/(.*)$/i);
        const hostEnd = rest.search(/[/?#]/);
        const host = hostEnd < 0 ? rest : rest.slice(0, hostEnd), tail = hostEnd < 0 ? "" : rest.slice(hostEnd);
        return `${scheme.replace(/^http/i, "hxxp").replace(/^ftp/i, "fxp")}[://]${dot(host)}${tail}`;
      }
      if (m.includes("@")) return m.replace("@", "[@]").replace(/\.(?=[^@]*$)/g, "[.]");
      if (FILE_EXT.test(m)) return m;  // file names are not domains
      return dot(m);
    });
  }

  /* ---------- IOC extraction (threat intel lookups: ti.js) ---------- */
  const HASH_RE = /\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b/g;
  function iocs(text) {
    const t = refang(text);
    const uniq = (a) => [...new Set(a)];
    const urls = uniq(t.match(URL_RE) || []);
    const hashes = uniq((t.match(HASH_RE) || []).map((x) => x.toLowerCase()));
    const ips = uniq(t.match(IPV4_RE) || []);
    const emails = uniq(t.match(EMAIL_RE) || []);
    const domains = uniq((t.match(DOMAIN_RE) || []).map((x) => x.toLowerCase()))
      .filter((d) => !FILE_EXT.test(d) && !/^\d+(\.\d+)+$/.test(d) && !emails.some((e) => e.toLowerCase().endsWith("@" + d)));
    return { ipv4: ips, domain: domains, url: urls, email: emails,
      md5: hashes.filter((x) => x.length === 32), sha1: hashes.filter((x) => x.length === 40), sha256: hashes.filter((x) => x.length === 64) };
  }

  /* ---------- CyberChef hand-off ---------- */
  // Recipes in CyberChef's URL syntax; '+', '=' and spaces must be URL-encoded inside the fragment.
  const RECIPES = {
    base64: "From_Base64('A-Za-z0-9+/=',true,false)",
    powershell: "Regular_expression('User defined','(?<=-e[a-zA-Z]*\\\\s%2B)[A-Za-z0-9%2B/=]{8,}',true,true,false,false,false,false,'List matches')From_Base64('A-Za-z0-9+/=',true,false)Decode_text('UTF-16LE (1200)')",
    url: "URL_Decode(true)",
    hex: "From_Hex('Auto')",
    timestamp: "Magic(3,false,false,'')",
    defang: "Fang_URL(true,true,true,true)",
    magic: "Magic(3,false,false,'')",
  };
  function cyberchefUrl(input, kind = "magic") {
    const recipe = (RECIPES[kind] || RECIPES.magic).replace(/\+/g, "%2B").replace(/=/g, "%3D").replace(/ /g, "%20");
    const data = b64encode(utf8(String(input))).replace(/=+$/, "");
    return `/cyberchef/#recipe=${recipe}&input=${encodeURIComponent(data)}`;
  }

  /** The tab that suits a selected string best. */
  function guessTab(s) {
    const t = String(s).trim();
    if (psEncodedArgs(t).length || /FromBase64String|powershell/i.test(t)) return "powershell";
    if (timestamps(t).length && /^(0x)?[0-9a-fA-F]{8,18}$|^\d{9,19}(\.\d+)?$|^\d{4}-\d\d-\d\d[ T]\d\d:\d\d/.test(t)) return "timestamp";
    if (/hxxp|\[\.\]|\[:\/\/\]/i.test(t)) return "defang";
    if (/%[0-9a-fA-F]{2}/.test(t)) return "url";
    if (/^(?:(?:0x|\\x)?[0-9a-fA-F]{2}[\s,]*){4,}$/.test(t) && !looksB64(t)) return "hex";
    if (looksB64(t)) return "base64";
    if (Object.values(iocs(t)).some((a) => a.length)) return "ioc";
    return "base64";
  }

  return { utf8, hexOf, hexdump, bytesToText, b64clean, b64decode, b64encode, looksB64, compression, inflate,
    psEncodedArgs, psClean, peel, urlDecodeAll, urlEncode, hexToBytes, unescapeText, timestamps, refang, defang, iocs,
    cyberchefUrl, guessTab, RECIPES };
})();

if (typeof module !== "undefined") module.exports = TB;

/* ======================================================================== panel ========================== */
if (typeof document !== "undefined") (() => {
  const KEY = "sungur-toolbox";
  const TABS = [["base64", "Base64"], ["powershell", "PowerShell"], ["timestamp", "Timestamp"], ["url", "URL"],
    ["hex", "Hex"], ["defang", "Defang / Refang"], ["ioc", "IOC extract"]];
  const st = Object.assign({ open: false, tab: "base64", inputs: {}, mode: {}, max: false, min: false, x: null, y: null },
    JSON.parse(sessionStorage.getItem(KEY) || "{}"));
  const save = () => sessionStorage.setItem(KEY, JSON.stringify(st));

  const out = h("div", { class: "tb-out" });
  const input = h("textarea", { class: "tb-in", spellcheck: "false", placeholder: "Paste or select text…" });
  const modeBox = h("div", { class: "tb-modes" });
  const tabBar = h("div", { class: "tb-tabs" });
  const desc = h("div", { class: "muted small tb-desc" });
  const head = h("div", { class: "tb-head" },
    h("strong", {}, "⚒ Investigator Toolbox"), h("span", { class: "muted small", title: "Decoding never leaves the browser. The IOC tab shows cached threat intel verdicts from Sungur; nothing goes to VirusTotal or AbuseIPDB unless you click Look up." }, " · decodes in your browser"),
    h("div", { class: "spacer" }),
    h("button", { class: "ghost", title: "Minimise", onclick: () => { st.min = !st.min; st.max = false; draw(); } }, "–"),
    h("button", { class: "ghost", title: "Maximise", onclick: () => { st.max = !st.max; st.min = false; draw(); } }, "□"),
    h("button", { class: "ghost", title: "Close (Esc)", onclick: () => close() }, "✕"));
  const body = h("div", { class: "tb-body" }, desc, input, modeBox,
    h("div", { class: "tb-outhead" }, h("b", {}, "Output"), h("div", { class: "spacer" }),
      h("button", { class: "ghost small", title: "Copy the final result", onclick: () => copy() }, "Copy"),
      h("button", { class: "ghost small", title: "Open the input in Sungur's own CyberChef (new tab, offline)",
        onclick: () => window.open(TB.cyberchefUrl(input.value, st.tab === "ioc" ? "magic" : st.tab), "_blank", "noopener") }, "Open in CyberChef ↗")),
    out);
  const panel = h("div", { class: "toolbox", hidden: true, role: "dialog", "aria-label": "Investigator Toolbox" }, head, tabBar, body);
  document.body.append(panel);

  const DESC = {
    base64: "Decodes Base64 (standard and URL-safe) and peels nested layers on its own: gzip/zlib, UTF-16LE, further Base64.",
    powershell: "Paste a whole command line: finds -e/-enc/-EncodedCommand, decodes the UTF-16LE script, unwraps FromBase64String + Gzip/Deflate and tidies simple obfuscation.",
    timestamp: "Every plausible reading: Unix s/ms/µs/ns, FILETIME (decimal or hex, also little-endian bytes), WebKit/Chrome, .NET ticks, Mac absolute, HFS+, date text.",
    url: "URL decode (repeated while it changes) or encode.",
    hex: "Hex to text (spaces, 0x, \\x and commas are ignored) or text to hex; \\u, %u and \\x escapes too.",
    defang: "Refang (hxxp, [.], [://], [@]) or defang URLs, domains, IPs and e-mail addresses in a block of text.",
    ioc: "Pulls IPs, domains, URLs, e-mails and hashes out of any text (refanged, de-duplicated). Public IPs and hashes show their cached threat intel verdict; click one for the card, a live lookup and where else Sungur has seen it.",
  };
  const MODES = { base64: ["Decode", "Encode"], url: ["Decode", "Encode"], hex: ["Hex → text", "Text → hex", "Unescape"], defang: ["Refang", "Defang"] };

  let timer = null;
  input.addEventListener("input", () => { st.inputs[st.tab] = input.value; save(); clearTimeout(timer); timer = setTimeout(run, 150); });

  function draw() {
    panel.hidden = !st.open;
    panel.classList.toggle("max", st.max);
    panel.classList.toggle("min", st.min);
    if (st.x != null && !st.max) { panel.style.left = `${st.x}px`; panel.style.top = `${st.y}px`; panel.style.right = "auto"; }
    else { panel.style.left = ""; panel.style.top = ""; panel.style.right = ""; }
    tabBar.replaceChildren(...TABS.map(([k, l]) => h("button", { class: k === st.tab ? "on" : "", onclick: () => { st.tab = k; save(); draw(); run(); } }, l)));
    desc.textContent = DESC[st.tab];
    input.value = st.inputs[st.tab] || "";
    const ms = MODES[st.tab];
    modeBox.replaceChildren(...(ms ? ms.map((m, i) => h("button", { class: (st.mode[st.tab] || 0) === i ? "on" : "",
      onclick: () => { st.mode[st.tab] = i; save(); draw(); run(); } }, m)) : []));
    modeBox.hidden = !ms;
    save();
  }

  let result = "";
  const pre = (t, cls) => h("pre", { class: `tb-pre ${cls || ""}` }, t);
  const layerBox = (i, step, content) => h("div", { class: "tb-layer" }, h("div", { class: "tb-step" }, h("span", { class: "pill info" }, String(i + 1)), " ", step), content);
  const empty = () => out.replaceChildren(h("div", { class: "muted" }, "No result"));
  const err = (m) => out.replaceChildren(h("div", { class: "banner warn" }, m));

  async function run() {
    const v = input.value, tab = st.tab, mode = st.mode[tab] || 0;
    result = "";
    if (!v.trim()) return empty();
    try {
      if ((tab === "base64" && mode === 0) || tab === "powershell") {
        const layers = await TB.peel(v, { powershell: tab === "powershell" });
        if (!layers.length) return err(tab === "powershell" ? "No -EncodedCommand or Base64 found in this text." : "This does not decode as Base64.");
        const last = layers[layers.length - 1];
        // intermediate binary layers stay folded; the last layer is the result and is always open
        const shown = layers.map((l, i) => layerBox(i, l.step, l.text != null ? pre(l.text)
          : i < layers.length - 1 ? h("details", {}, h("summary", { class: "muted small" }, `${l.bytes.length} bytes, show hex`), pre(TB.hexdump(l.bytes, 1024), "mono-sm"))
            : pre(TB.hexdump(l.bytes, 4096), "mono-sm")));
        result = last.text != null ? last.text : TB.hexOf(last.bytes, "");
        if (tab === "powershell" && last.text != null) {
          const clean = TB.psClean(last.text);
          if (clean !== last.text) { shown.push(layerBox(layers.length, "simple de-obfuscation (concatenation, [char], backticks)", pre(clean))); result = clean; }
        }
        out.replaceChildren(...shown);
      } else if (tab === "base64") {
        result = TB.b64encode(TB.utf8(v)); out.replaceChildren(pre(result));
      } else if (tab === "timestamp") {
        const rows = TB.timestamps(v);
        if (!rows.length) return err("No reading of this value lands between 1990 and 2100.");
        result = rows[0].utc;
        out.replaceChildren(h("table", { class: "t tb-ts" }, rows.map((r) => h("tr", {}, h("td", { class: "muted" }, r.label), h("td", { class: "mono" }, r.utc),
          h("td", { class: "muted small" }, new Date(r.ms).toLocaleString("en-GB")),
          h("td", {}, view && view.cid ? h("a", { href: `#/case/${view.cid}/timeline/${encodeURIComponent(r.utc.slice(0, 19))}`, title: "Timeline ±30 min around this time" }, "timeline ›") : null)))));
      } else if (tab === "url") {
        if (mode === 0) { const d = TB.urlDecodeAll(v); result = d.text; out.replaceChildren(pre(d.text), h("div", { class: "muted small" }, `${d.rounds} round(s) of decoding`)); }
        else { result = TB.urlEncode(v); out.replaceChildren(pre(result)); }
      } else if (tab === "hex") {
        if (mode === 0) {
          const b = TB.hexToBytes(v), t = TB.bytesToText(b);
          result = t.kind === "text" ? t.text : TB.hexdump(b);
          out.replaceChildren(t.kind === "text" ? h("div", { class: "muted small" }, t.encoding) : null, pre(result));
        } else if (mode === 1) { result = TB.hexOf(TB.utf8(v)); out.replaceChildren(pre(result), pre(TB.hexdump(TB.utf8(v)), "mono-sm")); }
        else { result = TB.unescapeText(v); out.replaceChildren(pre(result)); }
      } else if (tab === "defang") {
        result = mode === 0 ? TB.refang(v) : TB.defang(v); out.replaceChildren(pre(result));
      } else if (tab === "ioc") {
        const r = TB.iocs(v), groups = Object.entries(r).filter(([, a]) => a.length);
        if (!groups.length) return err("No indicators found.");
        result = groups.map(([, a]) => a.join("\n")).join("\n");
        out.replaceChildren(can("analyst") ? h("button", { class: "small", style: "margin-bottom:8px", onclick: () => iocDialog(iocCase(), result, null, iocSaid) }, "Add to an investigation's IOC list") : "", ...groups.map(([k, a]) => h("div", { class: "tb-layer" },
          h("div", { class: "tb-step" }, h("b", {}, k.toUpperCase()), h("span", { class: "muted" }, ` · ${a.length}`),
            h("button", { class: "ghost small", onclick: () => navigator.clipboard && navigator.clipboard.writeText(a.join("\n")) }, "Copy")),
          tiList(k, a) || pre(a.join("\n")))));
      }
    } catch (e) { err(e.message || String(e)); }
  }

  // public IPs and hashes get their threat intel lines (ti.js; the first 40 of each kind)
  function tiList(kind, values) {
    if (typeof tiIndicatorLines !== "function" || !["ipv4", "md5", "sha1", "sha256"].includes(kind)) return null;
    const ok = values.filter((x) => kind !== "ipv4" || !tiPrivate(x)).slice(0, 40);
    if (!ok.length) return null;
    const m = location.hash.match(/^#\/case\/([^/]+)/);
    return h("div", {}, tiIndicatorLines(ok.map((x) => [x, ""]), m ? m[1] : ""),
      values.length > ok.length ? h("div", { class: "muted small" }, `${values.length - ok.length} more (private addresses or over 40) not shown here`) : null);
  }

  function copy() { if (result && navigator.clipboard) navigator.clipboard.writeText(result); }
  function open(text, tab) {
    st.open = true; st.min = false;
    if (text != null) { st.tab = tab || TB.guessTab(text); st.inputs[st.tab] = text; }
    draw(); run();
    if (text == null) input.focus();
  }
  function close() { st.open = false; draw(); }

  // drag by the header
  head.addEventListener("mousedown", (e) => {
    if (e.target.closest("button") || st.max) return;
    const r = panel.getBoundingClientRect(), dx = e.clientX - r.left, dy = e.clientY - r.top;
    const mv = (ev) => {
      st.x = Math.max(0, Math.min(window.innerWidth - 120, ev.clientX - dx));
      st.y = Math.max(0, Math.min(window.innerHeight - 40, ev.clientY - dy));
      panel.style.left = `${st.x}px`; panel.style.top = `${st.y}px`; panel.style.right = "auto";
    };
    const up = () => { document.removeEventListener("mousemove", mv); document.removeEventListener("mouseup", up); save(); };
    document.addEventListener("mousemove", mv); document.addEventListener("mouseup", up);
    e.preventDefault();
  });

  // top bar button, shortcut T, Esc closes
  const btn = document.getElementById("toolboxBtn");
  if (btn) btn.onclick = () => (st.open ? close() : open());
  document.addEventListener("keydown", (e) => {
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test((e.target || {}).tagName || "") || (e.target && e.target.isContentEditable);
    if (!typing && !e.ctrlKey && !e.metaKey && !e.altKey && (e.key === "t" || e.key === "T")) { e.preventDefault(); st.open ? close() : open(); }
    if (e.key === "Escape" && st.open && panel.contains(document.activeElement)) close();
  });

  // selecting text in the row drawer: a small popover offers Decode / CyberChef
  const pop = h("div", { class: "selpop", hidden: true });
  document.body.append(pop);
  document.addEventListener("mouseup", (e) => setTimeout(() => {
    const s = window.getSelection(), t = String(s || "").trim(), drawer = document.getElementById("drawerBody");
    if (!t || t.length > 20000 || !s.rangeCount || !drawer || !drawer.contains(s.anchorNode) || pop.contains(e.target)) { pop.hidden = true; return; }
    const rc = s.getRangeAt(0).getBoundingClientRect();
    pop.replaceChildren(...selButtons(t, () => { pop.hidden = true; }));
    pop.style.left = `${rc.left + window.scrollX}px`; pop.style.top = `${rc.bottom + window.scrollY + 6}px`; pop.hidden = false;
  }, 0));
  document.addEventListener("mousedown", (e) => { if (!pop.contains(e.target)) pop.hidden = true; });

  function selButtons(text, done) {
    const drawer = document.getElementById("drawerBody"), sel = window.getSelection();
    const row = drawerRow && drawer && sel && drawer.contains(sel.anchorNode) ? drawerRow : null;  // else the text is from a list
    return [can("analyst") && (row ? iocKnown[row.case] : iocCase()) ? h("button", { title: "Add to the investigation's IOC list", onclick: () => { done(); iocDialog(row ? iocKnown[row.case] : iocCase(), text, row, iocSaid); } }, "+ IOC") : "",
      h("button", { title: "Open in the Toolbox", onclick: () => { done(); open(text); } }, "⚒ Decode"),
      h("button", { title: "Open in CyberChef (new tab)", onclick: () => { done(); window.open(TB.cyberchefUrl(text, TB.guessTab(text) === "ioc" ? "magic" : TB.guessTab(text)), "_blank", "noopener"); } }, "CyberChef ↗")];
  }

  window.Toolbox = { open, close, selButtons };
  draw();
  if (st.open) run();
})();
