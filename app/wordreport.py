"""The incident report in Word: /api/investigations/{iid}/word, and the template at /api/report-template.

- Tables, the kill chain and the case data are always built new from the case. Written sections are stored as text and never overwritten.
- Only conclusions that are "supported" get into the kill chain. What is left out is said on the page, not in the file.
- Times in the report are Turkish time; evidence is stored in UTC.
- What was done and who was told, with the times, comes from the response log (responselog.py); a text can stand above it. Without
  entries these sections are written like the others.
- Section 3.2 also has the HX alerts of the case (casealerts.py), except those that somebody took out of the report.
- A version is kept as it was sent out: the file itself, with its SHA-256.

The report is in Turkish. Roles: viewer reads and downloads versions; analyst writes; admin changes the template.
"""
import datetime as dt
import hashlib
import json
import re
import sqlite3
import time

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel

from . import casealerts, casefile, casetasks, combined, conclusions, custody, hxstore, report, responselog, store, wordfile
from .casefile import TRT, trt
from .hxapi import need

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS report_texts(investigation TEXT, section TEXT, text TEXT, updated REAL, updated_by TEXT, PRIMARY KEY(investigation, section));
CREATE TABLE IF NOT EXISTS report_pictures(id TEXT PRIMARY KEY, investigation TEXT, section TEXT, caption TEXT, data BLOB, added REAL, added_by TEXT);
CREATE TABLE IF NOT EXISTS report_versions(investigation TEXT, n INTEGER, label TEXT, final INTEGER, note TEXT, author TEXT, sha256 TEXT, data BLOB,
  made REAL, made_by TEXT, PRIMARY KEY(investigation, n));
CREATE TABLE IF NOT EXISTS report_template(id INTEGER PRIMARY KEY CHECK(id = 1), name TEXT, sha256 TEXT, data BLOB, updated REAL, updated_by TEXT);
"""
DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
MAX_TEXT, MAX_PICTURE, MAX_PICTURES, MAX_ROWS, MAX_VERSIONS = 50_000, 4 * 2**20, 40, 500, 200
GAP = re.compile("«[^»]*»")  # a gap that somebody has to fill in

# {{ name }}: heading in the plain template, and its level. Written by people, except those in BUILT.
SECTIONS = {
    "versions": ("Sürüm geçmişi", 2), "summary": ("1. Yönetici özeti", 1), "scope": ("2. Giriş ve kapsam", 1), "systems": ("3.1. İncelenen sistemler", 2),
    "notifications": ("3.2. SOC alarmları ve bildirimler", 2), "kill_chain": ("3.3. İnceleme detayları", 2), "iocs": ("3.4. Göstergeler (IOC)", 2),
    "timeline": ("3.5. Kronoloji", 2), "evidence": ("3.6. Delil kayıtları", 2), "classification": ("4. Sınıflandırma", 1),
    "response_times": ("4.1. Müdahale süreleri", 2), "diamond": ("5. Diamond model", 1), "containment": ("6. Sınırlandırma", 1),
    "eradication": ("7. Yok etme", 1), "recovery": ("8. Kurtarma", 1), "root_causes": ("9.1. Kök nedenler", 2), "recommendations": ("9.2. Öneriler", 2)}
BUILT = ("versions", "systems", "kill_chain", "iocs", "timeline", "evidence")
WRITTEN = [k for k in SECTIONS if k not in BUILT]
LOGGED = {"notifications": "notification", "containment": "containment", "eradication": "eradication", "recovery": "recovery"}  # section: kind of entry
VALUES = {"customer": "Müşteri", "case_name": "Vaka", "case_number": "Vaka no", "itsm": "ITSM no", "severity": "Önem derecesi", "class": "Rapor sınıfı",
          "case_class": "Olay sınıfı", "playbook": "Playbook", "opened": "Vaka açılışı (TRT)", "date": "Rapor tarihi", "version": "Sürüm", "author": "Yazan",
          "owner": "Vaka sahibi", "reviewer": "Kontrol eden", "approver": "Onaylayan"}
KNOWN = {**dict.fromkeys(VALUES, False), **dict.fromkeys(SECTIONS, True)}
# conclusions.TYPES in the order of an attack
TACTICS = {"initial-access": "İlk Erişim (Initial Access)", "logon": "Oturum Açma (Logon)", "execution": "Yürütme (Execution)", "persistence": "Kalıcılık (Persistence)",
           "privilege-escalation": "Yetki Yükseltme (Privilege Escalation)", "defense-evasion": "Savunma Atlatma (Defense Evasion)",
           "credential-access": "Kimlik Bilgisi Erişimi (Credential Access)", "discovery": "Keşif (Discovery)", "lateral-movement": "Yanal Hareket (Lateral Movement)",
           "collection": "Toplama (Collection)", "command-and-control": "Komuta ve Kontrol (Command and Control)", "exfiltration": "Sızdırma (Exfiltration)",
           "impact": "Etki (Impact)", "file-activity": "Dosya İşlemleri", "other": "Diğer Bulgular"}
IOC_TYPES = {"ip": "IP", "domain": "Alan adı", "url": "URL", "email": "E-posta", "md5": "Hash (MD5)", "sha1": "Hash (SHA-1)", "sha256": "Hash (SHA-256)",
             "filename": "Dosya adı", "file-path": "Dosya yolu", "regkey": "Kayıt defteri"}
VERDICTS = {"confirmed": "doğrulandı", "suspicious": "şüpheli", "": "işaretli delilden"}  # benign ones are not in the report
KINDS = {"Event logs": "Windows olay günlükleri", "Trellix HX triage": "Trellix HX triage", "Evidence": "Delil dosyası"}
EVIDENCE = {"triage": "Triage paketi", "memory": "Bellek imajı", "disk": "Disk imajı", "logs": "Log kayıtları", "files": "Dosyalar", "device": "Cihaz", "other": ""}
PHASES_TR = {"started": "İlk şüpheli etkinlik", "detected": "Tespit", "opened": "Vaka açılışı", "responded": "İlk müdahale", "confirmed": "Olayın doğrulanması",
             "informed": "Müşteriye ilk bildirim", "contained": "Sınırlandırma tamamlandı", "recovered": "Hizmete dönüş"}
NARROW = ("red", "amber+strict")  # TLP: worth a word before the report goes to a customer


def init():
    with store.db() as c:
        c.executescript(SCHEMA)


def forget(iid):
    with store.db() as c:
        for t in ("report_texts", "report_pictures", "report_versions"):
            c.execute(f"DELETE FROM {t} WHERE investigation=?", (iid,))


# ---------------- data of the case ----------------

def local(ts, form="%Y-%m-%d %H:%M:%S"):
    """Evidence time (UTC text) as Turkish time."""
    try:
        t = dt.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return (t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)).astimezone(TRT).strftime(form)
    except (ValueError, OverflowError):
        return ""


def gather(iid):
    """What every part of the report is built from, read once."""
    inv = combined.investigation(iid)
    hosts, marks = report._hosts(inv)
    _, items = report._conclusions(iid)
    for h in hosts:
        for c in h["collections"]:
            c["kind"] = KINDS.get(c["kind"], c["kind"])
    kinds = {x["id"]: x["type"] for x in conclusions.load(iid)[1]}
    for x in items:
        x["kind"] = kinds[x["id"]]
    iocs = report._iocs(iid)
    fix = _harmless(iocs["iocs"])
    for x in items:
        x["title"], x["text"] = fix(x["title"]), fix(x["text"])
        for r in x["rows"]:
            r["summary"] = fix(r["summary"])
    for m in marks:
        m["title"], m["summary"] = fix(m["title"]), fix(m["summary"])
    team = responselog.state(store.get_investigation(iid))
    for e in team["entries"]:
        for k in ("text", "who", "approver", "contact"):
            e[k] = fix(e[k])
    alerts = casealerts.groups(iid)
    for g in alerts:
        g["title"], g["what"], g["users"] = fix(g["title"]), [fix(w) for w in g["what"]], [fix(u) for u in g["users"]]
    proof = [x for x in custody.listing(iid) if not x["struck"]]
    for x in proof:
        x["moves"] = [m for m in x["moves"] if not m["struck"]]
        for o, keys in ((x, ("name", "host", "tool", "who")), *((m, ("giver", "taker", "why")) for m in x["moves"])):
            for k in keys:
                o[k] = fix(o[k])
    return {"response": team, "alerts": alerts, "custody": proof, "inv": store.get_investigation(iid), "record": casefile.public(store.get_investigation(iid)), "hosts": hosts, "marks": marks,
            "supported": [x for x in items if x["status"] == "supported"], "open": sum(x["status"] == "open" for x in items),
            "iocs": iocs, "tasks": casetasks.listing(iid),
            "not_ready": [c["host"] or c["zip_name"] for c in inv["cases"] if store.case_db(c["id"]) is None]}


def _harmless(iocs):
    """A function that writes the IOCs of the case, and links, so that nobody opens them by accident: also inside a command line."""
    known = {e["value"].lower(): report._defang(e["value"], e["type"]) for e in iocs if e["type"] in ("ip", "domain", "url", "email")}
    find = re.compile("|".join([*(re.escape(v) for v in sorted(known, key=len, reverse=True)), r"\bhttps?(?=://)"]), re.I)
    # an IOC inside a longer number or name is another one: 1.2.3.4 is not in 11.2.3.45
    def put(m):
        s, a, b = m.string, m.start(), m.end()
        if m[0].lower() not in known:
            return "hxxp" + m[0][4:]
        joined = a and s[a - 1].isalnum() and s[a].isalnum() or b < len(s) and s[b].isalnum() and s[b - 1].isalnum()
        return m[0] if joined else report._defang(m[0], "ip")
    return lambda s: find.sub(put, s) if s else s


def events(d):
    """Marked rows and the rows behind supported conclusions, each once, in time order. Rows without a time are not in it."""
    out = {}
    for x in d["supported"]:
        for r in x["rows"]:
            if r["ts"]:
                out.setdefault((r["host"], str(r["ts"])[:19].replace("T", " "), r["summary"]), (x["title"], r["label"]))
    for m in d["marks"]:
        if m["ts"]:
            out.setdefault((m["host"], str(m["ts"])[:19].replace("T", " "), m["summary"]), (m["title"], m["node_label"]))
    return [{"ts": k[1], "host": k[0], "summary": k[2], "title": v[0], "label": v[1]} for k, v in sorted(out.items(), key=lambda i: (i[0][1], i[0][0]))]


def techniques(d): return sorted({x["technique"] for x in d["supported"] if x["technique"]})


def flat(v): return " ".join(str(v or "").split())


# ---------------- built sections ----------------

NONE = [("text", "Kayıt yok.")]


def _systems(d):
    return [("table", ["Sistem", "İşletim sistemi", "IP", "İncelenen veri"], [
        [h["host"], h["os"], h["ip"], "\n".join(dict.fromkeys(c["kind"] for c in h["collections"]))] for h in d["hosts"]], [25, 30, 17, 28])] if d["hosts"] else NONE


def _kill_chain(d):
    out = []
    for kind, label in TACTICS.items():
        found = [x for x in d["supported"] if x["kind"] == kind]
        if not found:
            continue
        ids = " · ".join(sorted({x["technique"] for x in found if x["technique"]}))
        out.append(("heading", f"{label}    {ids}".rstrip()))
        for x in sorted(found, key=lambda x: min((str(r["ts"]) for r in x["rows"] if r["ts"]), default="9")):
            out.append(("bold", x["title"]))
            if x["text"]:
                out += markup(x["text"])
            for r in x["rows"]:
                when = f"{local(r['ts'])} TRT" if r["ts"] else "zaman bilgisi yok"
                out.append(("code", f"{when} | {r['host']} {r['label']} | {r['summary']}" + ("" if r["state"] == "ok" else " | [kayıt son ayrıştırmada bulunamadı]")))
    return out or NONE


def _iocs(d):
    def row(e):
        ti = e["threat_intel"] or {}
        intel = [ti.get("vt") and f"VirusTotal {ti['vt']}", ti.get("abuse") is not None and f"AbuseIPDB %{ti['abuse']}"]
        note = [VERDICTS.get(e["verdict"], ""), e["note"], ", ".join(x for x in intel if x), e["tlp"] in NARROW and f"TLP:{e['tlp'].upper()}"]
        return [IOC_TYPES.get(e["type"], e["type"]), report._defang(e["value"], e["type"]), ", ".join(e["hosts"]), "\n".join(x for x in note if x)]
    rows = sorted((e for e in d["iocs"]["iocs"]), key=lambda e: (list(IOC_TYPES).index(e["type"]) if e["type"] in IOC_TYPES else 99, e["value"]))
    return [("table", ["Tür", "Gösterge", "Görüldüğü sistemler", "Açıklama"], [row(e) for e in rows], [14, 40, 20, 26])] if rows else NONE


def _timeline(d):
    rows = events(d)
    if not rows:
        return NONE
    more = [("text", f"İlk {MAX_ROWS} kayıt listelenmiştir; toplam {len(rows)} kayıt vardır.")] if len(rows) > MAX_ROWS else []
    return [("text", "Saatler Türkiye saatidir (UTC+3)."), ("table", ["Zaman (TRT)", "Olay", "Kaynak"], [
        [local(r["ts"]), "\n".join(x for x in (r["title"], r["summary"][:600]) if x), f"{r['host']}\n{r['label']}"] for r in rows[:MAX_ROWS]], [20, 55, 25]), *more]


def _evidence(d):
    """Where a piece is kept is for the team, not for the customer: it stays on the Custody tab."""
    def lines(*parts): return "\n".join(p for p in parts if p)
    rows = [[x["no"], lines(x["name"], EVIDENCE.get(x["kind"])), lines(x["host"], x["tool"]), lines(x["at_trt"] or "bilinmiyor", x["who"]), x["sha256"]] for x in d["custody"]]
    if not rows:
        return NONE
    out = [("table", ["No", "Delil", "Kaynak / araç", "Toplama (TRT)", "SHA-256"], rows, [8, 24, 18, 18, 32])]
    moves = [[x["no"], m["at_trt"], m["giver"], m["taker"], m["why"]] for x in d["custody"] for m in x["moves"]]
    return out + ([("bold", "Teslim kayıtları"), ("table", ["No", "Tarih / Saat (TRT)", "Teslim eden", "Teslim alan", "Amaç"], moves, [8, 20, 21, 21, 30])] if moves else [])


def _alerts(d):
    """The HX alerts of the case that are in the report: a box for each detection on a host."""
    out = []
    for i, g in enumerate((g for g in d["alerts"] if g["in_report"]), 1):
        first, last = g["first_trt"] or "zaman bilgisi yok", g["last_trt"] or ""
        lines = [("Kaynak", " ".join(x for x in ("Trellix HX", g["source"] and f"({g['source']})") if x)), ("Sistem", g["host"] + (f" ({g['ip']})" if g["ip"] else "")),
                 ("Zaman (TRT)", first if g["n"] == 1 or last == first else f"{first} (ilk), {last} (son)"), ("Tekrar", str(g["n"]) if g["n"] > 1 else ""), ("Kullanıcı", ", ".join(g["users"])),
                 *(("Ayrıntı" if not n else "", w[:600] + ("..." if len(w) > 600 else "")) for n, w in enumerate(g["what"]))]
        out += [("bold", f"Alarm {i}: {flat(g['title']) or 'adsız'}"), ("code", "\n".join(f"{k:<12}: {flat(v)}" if k else f"{'':<12}  {flat(v)}" for k, v in lines if flat(v)))]
    return out


def phases(d):
    """{milestone: epoch} for the table of response times; empty while nobody set one or notified the customer."""
    r = d["response"]
    at = {m["key"]: m["at"] for m in r["milestones"] if m["at"]} | ({"informed": r["informed"]} if r["informed"] else {})
    return at and {**at, "opened": r["opened"]}


def _span(minutes):
    parts = [(minutes // 1440, "gün"), (minutes // 60 % 24, "sa"), (minutes % 60, "dk")]
    return " ".join(f"{n} {u}" for n, u in parts if n) or "0 dk"


def logged(d, k):
    """The table of a section that comes from the response log; [] when there is nothing for it."""
    if k == "response_times":
        at = phases(d)
        found = at.get("detected")
        # whole minutes on both sides, so that the difference is the one a reader gets from the two times
        return [("table", ["Aşama", "Tarih / Saat (TRT)", "Tespitten itibaren"], [
            [name, trt(at[p]), _span(int(at[p] // 60 - found // 60)) if found and p != "detected" and at[p] >= found else ""]
            for p, name in sorted(((p, name) for p, name in PHASES_TR.items() if p in at), key=lambda x: at[x[0]] // 60)], [40, 32, 28])] if at else []
    rows = [e for e in d["response"]["entries"] if e["kind"] == LOGGED.get(k)]
    if not rows:
        return []
    if k == "notifications":
        return [("table", ["Zaman (TRT)", "Bildirim", "Kime / nasıl", "Bildiren"], [[e["at_trt"], e["text"], e["contact"], e["who"]] for e in rows], [18, 42, 24, 16])]
    return [("table", ["Tarih / Saat (TRT)", "İşlem", "Uygulayan", "Onaylayan"], [[e["at_trt"], e["text"], e["who"], e["approver"]] for e in rows], [18, 48, 17, 17])]


def from_case(d, k):
    """What Sungur puts under the text of a written section; [] when there is nothing."""
    return logged(d, k) + (_alerts(d) if k == "notifications" else [])


# ---------------- first texts for the written sections ----------------

def _table_text(head, rows): return "\n".join("| " + " | ".join(flat(c).replace("|", "/") for c in r) + " |" for r in [head, *rows])


def _done(d, phase):
    """Finished tasks of a phase. The time is when the task was ticked off, so it has to be checked."""
    rows = [[t["finished_trt"], t["title"] + (f": {t['note']}" if t["note"] else ""), t["finished_by"]] for t in d["tasks"]["tasks"]
            if t["phase"] == phase and t["status"] == "done"]
    return _table_text(["Tarih / Saat (TRT)", "İşlem", "Uygulayan"], sorted(rows) or [["«tarih, saat»", "«yapılan işlem»", "«uygulayan»"]]) + (
        "\n«Saatler görevin tamamlandı olarak işaretlendiği andır: gerçek işlem saatleriyle değiştir ve bu satırı sil.»" if rows else "")


def drafts(d):
    r, seen = d["record"], events(d)
    who, first, last = r["customer_name"] or "«müşteri»", seen and local(seen[0]["ts"], "%Y-%m-%d %H:%M"), seen and local(seen[-1]["ts"], "%Y-%m-%d %H:%M")
    hosts = ", ".join(h["host"] for h in d["hosts"]) or "«sistemler»"
    kinds = ", ".join(dict.fromkeys(c["kind"] for h in d["hosts"] for c in h["collections"])) or "«incelenen veri»"
    infra = ", ".join(report._defang(e["value"], e["type"]) for e in d["iocs"]["iocs"] if e["type"] in ("ip", "domain", "url"))[:1500]
    how = next((x["title"] for x in d["supported"] if x["kind"] == "initial-access"), "«ilk erişim»")
    books = ", ".join(p["title"] for p in d["tasks"]["playbooks"])
    out = {
        "summary": f"{who} sistemlerinde «olayın tek cümlelik özeti» tespit edilmiştir. «Nasıl tespit edildi, müşteriye ne zaman bildirildi.»\n\n"
                   f"«Saldırgan nasıl girdi ve ne yaptı.»\n\n«Etki: veri sızdırıldığına dair kanıt var mı, yok mu.»\n\n"
                   f"Doğrulanan etkinlik aralığı: {first or '«başlangıç»'} – {last or '«bitiş»'} (TRT).",
        "scope": f"İncelenen sistemler: {hosts}.\nİncelenen veri: {kinds}.\n\n«Müşteri tarafındaki irtibat ve incelemenin sınırları.»",
        "notifications": _table_text(["Zaman (TRT)", "Alarm", "Kaynak / sistem"], [["«tarih, saat»", "«alarm adı»", "«kaynak, sistem»"]]),
        "classification": _table_text(["Alan", "Değer"], [
            ["Olay sınıfı", r["classification"] or "«sınıf»"], ["Önem derecesi", f"{r['severity'] or '«P1-P4»'} «gerekçe»"], ["Playbook", books or "«yok»"],
            ["İlk erişim", how], ["Etkilenen sistemler", hosts], ["Veri etkisi", "«kanıt var / yok»"],
            ["Kişisel veri / yasal bildirim", "«değerlendirme»"], ["MITRE ATT&CK", ", ".join(techniques(d)) or "«teknikler»"]]),
        "response_times": _table_text(["Aşama", "Tarih / Saat (TRT)"], [
            ["İlk şüpheli etkinlik", first or "«...»"], ["Tespit", "«...»"], ["Vaka açılışı", r["opened_trt"]], ["Müşteriye ilk bildirim", "«...»"],
            ["Sınırlandırma tamamlandı", "«...»"], ["Hizmete dönüş", "«...»"]]),
        "diamond": f"- Saldırgan: «bilinen / bilinmeyen»\n- Altyapı: {infra or '«adresler»'}\n- Yetenek: {', '.join(techniques(d)) or '«teknik ve araçlar»'}\n- Kurban: {who}, {hosts}",
        "containment": _done(d, "containment"), "eradication": _done(d, "eradication"), "recovery": _done(d, "recovery"),
        "root_causes": "- «olaya imkân veren yapılandırma veya süreç eksikliği»",
        "recommendations": _table_text(["#", "Öneri", "Öncelik", "Sorumlu", "Hedef tarih"], [["1", "«öneri»", "«Yüksek / Orta / Düşük»", "«sorumlu»", "«tarih»"]])}
    return {k: "" if from_case(d, k) else v for k, v in out.items()}  # the case says it already


# ---------------- written text to blocks ----------------

def markup(text):
    """Lines that start with "- " are a list, lines in | bars | a table (the first is its head), text between ``` lines an evidence box."""
    out, para, table, code = [], [], [], None

    def close():
        if para:
            out.append(("text", "\n".join(para)))
        if table:
            n = max(map(len, table))
            rows = [r + [""] * (n - len(r)) for r in table]
            wide = [min(60, max(8, *(len(r[i]) for r in rows))) for i in range(n)]
            out.append(("table", rows[0], rows[1:], wide))
        para.clear(), table.clear()
    for line in str(text or "").replace("\r\n", "\n").split("\n"):
        s = line.strip()
        if s.startswith("```"):
            close()
            if code is not None:
                out.append(("code", "\n".join(code)))
            code = [] if code is None else None
        elif code is not None:
            code.append(line)
        elif len(s) > 1 and s[0] == s[-1] == "|":
            if para:
                close()
            cells = [c.strip() for c in s[1:-1].split("|")][:12]
            if not all(re.fullmatch(r":?-{2,}:?", c) for c in cells):  # the line under the head in Markdown
                table.append(cells)
        elif s.startswith(("- ", "* ")):
            close()
            out.append(("bullet", s[2:].strip()))
        elif not s:
            close()
        else:
            if table:
                close()
            para.append(s)
    if code:
        out.append(("code", "\n".join(code)))
    close()
    return out


# ---------------- storage ----------------

def _rows(sql, *args):
    with store.db() as c:
        return [dict(r) for r in c.execute(sql, args)]


def texts(iid): return {r["section"]: r for r in _rows("SELECT * FROM report_texts WHERE investigation=?", iid)}


def versions(iid):
    return [{**r, "final": bool(r["final"]), "made_trt": trt(r["made"])} for r in _rows(
        "SELECT n, label, final, note, author, sha256, length(data) AS size, made, made_by FROM report_versions WHERE investigation=? ORDER BY n", iid)]


def pictures(iid, data=False):
    return _rows(f"SELECT id, section, caption, added_by{', data' if data else ''} FROM report_pictures WHERE investigation=? ORDER BY added, id", iid)


def next_label(have, final):
    """0.1, 0.2 ... for drafts, then 1.0 for the first final one; drafts after it are 1.1, 1.2 ..., and the next final one is 2.0."""
    done = sum(v["final"] for v in have)
    if final:
        return f"{done + 1}.0"
    after = next((i for i, v in enumerate(reversed(have)) if v["final"]), len(have))
    return f"{done}.{after + 1}"


def template():
    r = _rows("SELECT * FROM report_template")
    if r:
        return {**r[0], "own": True}
    details = [(label, "{{ %s }}" % k) for k, label in VALUES.items() if k != "class"]
    return {"name": "sungur-report.docx", "own": False, "updated": None, "updated_by": None,
            "data": wordfile.plain("Olay İnceleme ve Müdahale Raporu", details, [(h, n, k) for k, (h, n) in SECTIONS.items()])}


def used(t): return wordfile.check(t["data"], KNOWN)


# ---------------- the file ----------------

def problems(d, said, names):
    """(what stops a final version, what to know). Both are for the page."""
    stop, know = [], []
    for k in WRITTEN:
        if k not in names:
            continue
        text, table = (said.get(k) or {}).get("text") or "", logged(d, k)
        if table and re.search(r"^\s*\|", text, re.M):
            know.append(f"{SECTIONS[k][0]}: has a table in its text and the one from the response log. Check that nothing is said twice")
        if k == "notifications" and (n := len([g for g in d["alerts"] if g["in_report"]])) and re.search(r"^\s*(\||```)", text, re.M):
            know.append(f"{SECTIONS[k][0]}: has a table or a box in its text and {n} HX alert{'s' if n > 1 else ''} of the case. Check that nothing is said twice")
        if not text and not from_case(d, k):
            stop.append(f"{SECTIONS[k][0]}: not written yet")
        elif n := len(GAP.findall(text)):
            stop.append(f"{SECTIONS[k][0]}: {n} «gap{'s' if n > 1 else ''}» to fill in")
    if not d["record"]["reviewer"]:
        stop.append("The case has no reviewer (Edit on the Overview tab)")
    if "response_times" in names and (at := phases(d)) and (gone := [responselog.TIMES[k].lower() for k in responselog.TIMES if k not in at]
                                                             + ([] if "informed" in at else ["customer first notified"])):
        know.append(f"{SECTIONS['response_times'][0]}: without a time, so not in the table: {', '.join(gone)}")
    if "evidence" in names:
        for text, bad in (("nobody is named as the collector of", lambda x: not x["who"]), ("no SHA-256 for", lambda x: not x["sha256"]),
                          ("the file is no longer in this case:", lambda x: x["file"] and not x["here"]), ("check on the Custody tab", lambda x: x["odd"])):
            if found := [x["no"] or x["name"] for x in d["custody"] if bad(x)]:
                know.append(f"{SECTIONS['evidence'][0]}: {text} {', '.join(found[:20])}{' ...' if len(found) > 20 else ''}")
    if d["not_ready"]:
        know.append(f"Not parsed yet, so not in the report: {', '.join(d['not_ready'])}")
    if d["open"]:
        know.append(f"{d['open']} open conclusion{'s are' if d['open'] > 1 else ' is'} not in the kill chain: only supported ones are")
    if any(r["state"] != "ok" for x in d["supported"] for r in x["rows"]):
        know.append("A supported conclusion has a row that is no longer in the parsed evidence")
    if d["iocs"]["searching"]:
        know.append("Not every collection was searched for all IOCs yet, so hosts can be missing")
    if n := sum(e["tlp"] in NARROW for e in d["iocs"]["iocs"]):
        know.append(f"{n} IOC{'s are' if n > 1 else ' is'} TLP:RED or TLP:AMBER+STRICT and in the report: check who may read it")
    return stop, know


def build(d, said, have, label, final, user):
    """The .docx. have: the versions of the history table, this one included."""
    r, blocks = d["record"], {}
    make = {"systems": _systems, "kill_chain": _kill_chain, "iocs": _iocs, "timeline": _timeline, "evidence": _evidence}
    for k in SECTIONS:
        if k in make:
            blocks[k] = make[k](d)
        elif k != "versions":
            blocks[k] = markup((said.get(k) or {}).get("text")) + from_case(d, k) or [("text", "«Bu bölüm henüz yazılmadı.»")]
    blocks["versions"] = [("table", ["Sürüm", "Tarih", "Yazan", "Açıklama"], [
        [v["label"] + ("" if v["final"] else " (taslak)"), v["made_trt"][:10], v["author"], v["note"]] for v in have], [18, 17, 25, 40])]
    figure = 0
    shown = pictures(d["inv"]["id"], data=True)
    for k in SECTIONS:  # numbered in the order of the report
        for p in shown:
            if p["section"] == k:
                figure += 1
                blocks[k] = blocks[k] + [("picture", p["data"]), ("caption", f"Şekil {figure}. {p['caption']}".rstrip())]
    name = r["customer_name"] or r["customer"] or ""
    values = {"customer": name, "case_name": d["inv"]["name"], "case_number": r["number"] or "", "itsm": r["itsm"] or "", "severity": r["severity"] or "",
              "class": "Gizli", "case_class": r["classification"] or "", "playbook": ", ".join(p["title"] for p in d["tasks"]["playbooks"]),
              "opened": r["opened_trt"] or "", "date": trt(time.time())[:10], "version": label + ("" if final else " (taslak)"),
              "author": user, "owner": r["owner"] or "", "reviewer": r["reviewer"] or "", "approver": r["approver"] or ""}
    return wordfile.fill(template()["data"], values, blocks, f"{r['number'] or ''} {d['inv']['name']}".strip())


def _file(data, name): return Response(data, media_type=DOCX, headers={"Content-Disposition": f'attachment; filename="{name}"', "X-Content-Type-Options": "nosniff"})


def _name(d, label):
    from . import main
    return f"report_{main.safe_name(d['number'] or d['name'])}_{label.replace('.', '-')}.docx"


# ---------------- API: the report of a case ----------------

@router.get("/api/investigations/{iid}/word")
def page(iid: str):
    d, said, t = gather(iid), texts(iid), template()
    names = used(t)
    first = drafts(d)
    stop, know = problems(d, said, names)
    counts = {"systems": len(d["hosts"]), "kill_chain": len(d["supported"]), "iocs": len(d["iocs"]["iocs"]), "timeline": len(events(d)),
              "evidence": len(d["custody"]), "versions": len(versions(iid))}
    return {"sections": [{"key": k, "title": h, "in_template": k in names, "built": k in BUILT, "count": counts.get(k), "draft": first.get(k), "logged": bool(logged(d, k)), **({"alerts": casealerts.groups(iid)} if k == "notifications" else {}),
                          **({"text": "", "updated": None, "updated_by": None} | {x: said[k][x] for x in ("text", "updated", "updated_by")} if k in said
                             else {"text": "", "updated": None, "updated_by": None})} for k, (h, _) in SECTIONS.items()],
            "pictures": pictures(iid), "versions": versions(iid), "stop": stop, "know": know, "techniques": techniques(d),
            "template": {k: t[k] for k in ("name", "own", "updated", "updated_by")}}


class Text(BaseModel):
    text: str
    base: float | None = None   # "updated" of the text it was written over; None: there was none


@router.put("/api/investigations/{iid}/word/texts/{section}")
def write(iid: str, section: str, req: Text, request: Request):
    user, inv = need(request, "analyst"), casefile.the_case(iid)
    if section not in WRITTEN:
        raise HTTPException(404, "no such section")
    if len(req.text) > MAX_TEXT:
        raise HTTPException(400, f"a section has at most {MAX_TEXT:,} characters")
    now = time.time()
    with store.db() as c:
        c.execute("BEGIN IMMEDIATE")
        try:
            r = c.execute("SELECT updated, updated_by FROM report_texts WHERE investigation=? AND section=?", (iid, section)).fetchone()
            if (r["updated"] if r else None) != req.base:
                raise HTTPException(409, f"{r['updated_by'] if r else 'somebody'} changed this section in the meantime: copy your text, then open the page again")
            c.execute("INSERT OR REPLACE INTO report_texts VALUES(?,?,?,?,?)", (iid, section, req.text.strip(), now, user))
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise
    hxstore.audit(user, "report.text", None, inv["name"], detail={"section": section, "characters": len(req.text.strip())})
    return {"updated": now, "updated_by": user}


async def _body(request, most):
    data = b""
    async for chunk in request.stream():
        data += chunk
        if len(data) > most:
            raise HTTPException(413, f"the file is larger than {most // 2**20} MB")
    return data


@router.post("/api/investigations/{iid}/word/pictures")
async def add_picture(iid: str, request: Request, section: str, caption: str = ""):
    user, inv = need(request, "analyst"), casefile.the_case(iid)
    if section not in SECTIONS or section == "versions":
        raise HTTPException(404, "no such section")
    data = await _body(request, MAX_PICTURE)
    if not data.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff")):
        raise HTTPException(400, "not a PNG or JPEG picture")
    try:
        wordfile.picture_size(data)
    except ValueError as e:
        raise HTTPException(400, str(e))
    pid = hxstore.new_id()
    with store.db() as c:
        if c.execute("SELECT count(*) FROM report_pictures WHERE investigation=?", (iid,)).fetchone()[0] >= MAX_PICTURES:
            raise HTTPException(400, f"a report has at most {MAX_PICTURES} pictures")
        c.execute("INSERT INTO report_pictures VALUES(?,?,?,?,?,?,?)", (pid, iid, section, caption.strip()[:300], sqlite3.Binary(data), time.time(), user))
    hxstore.audit(user, "report.picture.add", None, inv["name"], detail={"section": section, "sha256": hashlib.sha256(data).hexdigest()})
    return pictures(iid)


@router.get("/api/investigations/{iid}/word/pictures/{pid}")
def picture(iid: str, pid: str):
    r = _rows("SELECT data FROM report_pictures WHERE id=? AND investigation=?", pid, iid)
    if not r:
        raise HTTPException(404, "no such picture")
    kind = "image/png" if r[0]["data"][:1] == b"\x89" else "image/jpeg"
    return Response(r[0]["data"], media_type=kind, headers={"X-Content-Type-Options": "nosniff"})


@router.delete("/api/investigations/{iid}/word/pictures/{pid}")
def drop_picture(iid: str, pid: str, request: Request):
    user, inv = need(request, "analyst"), casefile.the_case(iid)
    with store.db() as c:
        if not c.execute("DELETE FROM report_pictures WHERE id=? AND investigation=?", (pid, iid)).rowcount:
            raise HTTPException(404, "no such picture")
    hxstore.audit(user, "report.picture.delete", None, inv["name"])
    return pictures(iid)


@router.get("/api/investigations/{iid}/word/preview")
def preview(iid: str, request: Request):
    """The report as it is now, without making a version."""
    d, have = gather(iid), versions(iid)
    label = next_label(have, False)
    row = {"label": label, "final": False, "made_trt": trt(time.time()), "author": request.state.user, "note": "Önizleme"}
    data = build(d, texts(iid), [*have, row], label, False, request.state.user)
    hxstore.audit(request.state.user, "report.preview", None, d["inv"]["name"])
    return _file(data, _name(d["inv"], "preview"))


class Issue(BaseModel):
    final: bool = False
    note: str = ""
    author: str = ""


@router.post("/api/investigations/{iid}/word/versions")
def issue(iid: str, req: Issue, request: Request):
    user = need(request, "analyst")
    d, said, have = gather(iid), texts(iid), versions(iid)
    if len(have) >= MAX_VERSIONS:
        raise HTTPException(400, f"a report has at most {MAX_VERSIONS} versions")
    if len(req.note) > 300 or len(req.author) > 200:
        raise HTTPException(400, "too long: the description has at most 300 characters, the name 200")
    if req.final and (stop := problems(d, said, used(template()))[0]):
        raise HTTPException(400, "not ready for a final version. " + ". ".join(stop))
    label, now, author = next_label(have, req.final), time.time(), req.author.strip() or user
    row = {"label": label, "final": req.final, "made_trt": trt(now), "author": author, "note": req.note.strip()}
    data = build(d, said, [*have, row], label, req.final, author)
    sha = hashlib.sha256(data).hexdigest()
    with store.db() as c:
        try:
            c.execute("INSERT INTO report_versions VALUES(?,?,?,?,?,?,?,?,?,?)",
                      (iid, len(have) + 1, label, int(req.final), row["note"], author, sha, sqlite3.Binary(data), now, user))
        except sqlite3.IntegrityError:  # two at the same moment: the second one would have the wrong history
            raise HTTPException(409, "somebody made a version at the same moment: try again")
    hxstore.audit(user, "report.version", None, d["inv"]["name"], detail={"version": label, "final": req.final, "sha256": sha})
    return versions(iid)


@router.get("/api/investigations/{iid}/word/versions/{n}")
def version(iid: str, n: int, request: Request):
    r = _rows("SELECT label, data FROM report_versions WHERE investigation=? AND n=?", iid, n)
    if not r:
        raise HTTPException(404, "no such version")
    inv = casefile.the_case(iid)
    hxstore.audit(request.state.user, "report.download", None, inv["name"], detail={"version": r[0]["label"]})
    return _file(r[0]["data"], _name(inv, r[0]["label"]))


@router.get("/api/investigations/{iid}/word/navigator")
def navigator(iid: str, request: Request):
    """A layer for the ATT&CK Navigator with the techniques of the supported conclusions."""
    d = gather(iid)
    by = {}
    for x in d["supported"]:
        if x["technique"]:
            by.setdefault(x["technique"], []).append(x["title"])
    layer = {"name": d["record"]["number"] or d["inv"]["name"], "versions": {"layer": "4.5", "navigator": "5.1.0"}, "domain": "enterprise-attack",
             "techniques": [{"techniqueID": t, "score": len(v), "comment": "\n".join(v), "enabled": True, "showSubtechniques": "." in t} for t, v in sorted(by.items())],
             "gradient": {"colors": ["#ffe0b2", "#e53935"], "minValue": 0, "maxValue": max(map(len, by.values()), default=1)}}
    hxstore.audit(request.state.user, "report.navigator", None, d["inv"]["name"])
    return Response(json.dumps(layer, ensure_ascii=False, indent=1), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="{_name(d["inv"], "attack")[:-5]}.json"'})


# ---------------- API: the template ----------------

@router.get("/api/report-template")
def template_info():
    t = template()
    return {**{k: t[k] for k in ("name", "own", "updated", "updated_by")}, "values": VALUES, "sections": {k: h for k, (h, _) in SECTIONS.items()}}


@router.get("/api/report-template/file")
def template_file():
    return _file(template()["data"], "report-template.docx")


@router.put("/api/report-template")
async def put_template(request: Request, name: str = "template.docx"):
    user = need(request, "admin")
    data = await _body(request, wordfile.MAX_FILE)
    try:
        names = wordfile.check(data, KNOWN)
        wordfile.fill(data, dict.fromkeys(VALUES, "x"), {k: [("text", "x"), ("bullet", "x"), ("code", "x"), ("heading", "x"), ("caption", "x"),
                                                               ("table", ["x"], [["x"]], [1])] for k in SECTIONS})  # better now than at the first report
    except ValueError as e:
        raise HTTPException(400, str(e))
    except Exception as e:
        raise HTTPException(400, f"Sungur cannot fill in this file ({type(e).__name__})")
    sha = hashlib.sha256(data).hexdigest()
    with store.db() as c:
        c.execute("INSERT OR REPLACE INTO report_template VALUES(1,?,?,?,?,?)", (wordfile.clean(name)[:200], sha, sqlite3.Binary(data), time.time(), user))
    hxstore.audit(user, "report.template", None, name[:200], detail={"sha256": sha, "size": len(data)})
    return {**template_info(), "missing": [SECTIONS[k][0] for k in SECTIONS if k not in names]}


@router.delete("/api/report-template")
def drop_template(request: Request):
    user = need(request, "admin")
    with store.db() as c:
        c.execute("DELETE FROM report_template")
    hxstore.audit(user, "report.template", None, "the one that comes with Sungur")
    return template_info()
