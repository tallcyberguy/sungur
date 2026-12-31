"""The report of an investigation: one HTML file that needs no network and no script (print it to get a PDF), and the same
data as JSON. Roles: viewer reads and exports; analyst writes the summary.

- It holds what analysts decided (conclusions, marked rows, IOCs), then what the tools found, then what the evidence cannot tell.
- Nothing is looked up for it. Threat intel is what was saved before.
- It can leave the team: names of other investigations that share an IOC are never in it, and the notes only when ticked.
- Rows are written by attackers: every value is escaped, there are no links, and hidden direction marks are made visible.
"""
import html
import json
import re
import time
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel

from . import combined, conclusions, evidence, hxstore, iocapi, marked, spread, store, twins
from .hxapi import need

router = APIRouter(prefix="/api/investigations")

SCHEMA = """
CREATE TABLE IF NOT EXISTS investigation_reports(investigation TEXT PRIMARY KEY, title TEXT, author TEXT, summary TEXT,
  updated_by TEXT, updated REAL);
"""
SECTIONS = {"questions": "Questions of the case", "conclusions": "Conclusions", "marks": "Marked evidence", "findings": "Findings by rule",
            "hosts": "Hosts and collections", "connections": "Movement between computers", "iocs": "Indicators of compromise",
            "limits": "What the evidence can and cannot answer", "notes": "Investigation notes"}
DEFAULT = [k for k in SECTIONS if k != "notes"]  # notes are often internal


def init():
    with store.db() as c:
        c.executescript(SCHEMA)


def forget(iid):
    with store.db() as c:
        c.execute("DELETE FROM investigation_reports WHERE investigation=?", (iid,))


def _head(inv):
    with store.db() as c:
        r = c.execute("SELECT * FROM investigation_reports WHERE investigation=?", (inv["id"],)).fetchone()
    return {"title": r["title"] if r else "", "author": r["author"] if r else "", "summary": r["summary"] if r else "",
            "updated_by": r["updated_by"] if r else None, "updated": r["updated"] if r else None}


# ---------------- data ----------------

def _pick(d, *keys):
    return {k: d.get(k) for k in keys}


def _hosts(inv):
    """Hosts with their collections, and the marked rows of all of them in time order."""
    from . import main
    hosts, marks = [], []
    for _, name, cases in twins.hosts(inv):
        infos, collections, mine = [], [], []
        for c in cases:
            cur, health = store.case_db(c["id"]), {}
            if cur is not None:
                info = main.info(cur)
                infos.insert(0, info.get("host") or {})
                health = (info.get("health") or {}).get("states") or {}
                mine += marked.marks(cur, c, save=False)
            collections.append({"file": c["zip_name"], "sha256": c["evidence_sha256"] or "", "size": c["evidence_size"],
                                "kind": marked.SOURCES.get(c["source_format"], c["source_format"] or "Evidence"),
                                "collected": marked.utc((c["facts"] or {}).get("collected"), "%Y-%m-%d %H:%M:%S"), "status": c["status"],
                                "files_missing": sum((health.get(s) or {}).get("files", 0) for s in ("not_uploaded", "missing_in_zip"))})
        hosts.append({"host": name, **marked.host_facts(infos), "collections": collections})
        marks += [{"host": name, **_pick(m, "verdict", "title", "level", "ts", "node_label", "summary", "mitre", "note", "tags", "row")}
                  for m in marked.once(mine)]
    return hosts, sorted(marks, key=lambda m: m["ts"] or "9")


def _conclusions(iid):
    questions, items = conclusions.load(iid)
    out = []
    for x in items:
        worked = x["strength"] or {}
        out.append({**_pick(x, "id", "title", "text", "status", "technique", "question", "created_by", "updated_by"),
                    "type": conclusions.TYPES[x["type"]],
                    "strength": evidence.LEVELS.get(x["strength_set"] or worked.get("level")),
                    "strength_reason": x["strength_reason"], "sources": worked.get("sources", []), "supports": worked.get("supports", []),
                    "rows": [_pick(r, "host", "label", "ts", "summary", "state") for r in x["rows"]]})
    return [_pick(q, "id", "text") for q in questions], out


def _connections(iid):
    d = combined.connections(iid)
    return {**_pick(d, "total", "hidden", "failed", "cut"), "jumps": [
        {"n": j["n"], "time": _time(j["first"]), "from": d["places"][j["from"]]["label"], "to": d["places"][j["to"]]["label"], "user": j["user"],
         **_pick(j, "services", "accounts", "result", "count")} for j in d["jumps"]]}


def _iocs(iid):
    d = iocapi.listing(iid)
    return {"searching": d["searching"], "iocs": [
        {**_pick(e, "value", "type", "verdict", "tlp", "note", "hosts"),
         "threat_intel": _pick(e["ti"], "verdict", "vt", "abuse", "fetched") if e["ti"] else None}
        for e in d["iocs"] if e["verdict"] != "benign"]}


def _time(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def collect(iid, sections, user):
    inv = combined.investigation(iid)
    hosts, marks = _hosts(inv)
    questions, found = _conclusions(iid) if {"questions", "conclusions"} & set(sections) else ([], [])
    head = _head(inv)
    out = {"tool": "Sungur", "generated": _time(time.time()), "generated_by": user, "investigation": inv["name"],
           "title": head["title"] or inv["name"], "author": head["author"], "summary": head["summary"], "times": "UTC", "sections": sections,
           "not_ready": [c["host"] or c["zip_name"] for c in inv["cases"] if store.case_db(c["id"]) is None]}
    make = {"questions": lambda: questions, "conclusions": lambda: found, "marks": lambda: marks, "hosts": lambda: hosts,
            "findings": lambda: _pick(spread.findings(iid, levels="critical,high,medium"), "groups", "rules", "hidden", "failed"),
            "connections": lambda: _connections(iid), "iocs": lambda: _iocs(iid),
            "limits": lambda: evidence.of_investigation(inv), "notes": lambda: inv["notes"] or ""}
    if "questions" in sections and "conclusions" not in sections:  # the answers
        out["conclusions"] = found
    return {**out, **{k: make[k]() for k in SECTIONS if k in sections}}


# ---------------- HTML ----------------

STYLE = """
body{font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:#1c2430;background:#fff;max-width:1080px;margin:0 auto;padding:32px 24px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:34px 0 10px;padding-bottom:5px;border-bottom:2px solid #d8dee8}h3{font-size:15px;margin:0 0 4px}
table{border-collapse:collapse;width:100%;font-size:12.5px;margin:8px 0}th,td{text-align:left;vertical-align:top;padding:5px 8px;border-bottom:1px solid #e3e8ef;overflow-wrap:anywhere}
th{color:#5a6676;font-weight:600;border-bottom-color:#c3ccd8}.t{white-space:nowrap;font-variant-numeric:tabular-nums}.m{color:#5a6676}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:11.5px}.pre{white-space:pre-wrap;overflow-wrap:anywhere}
.box{border:1px solid #d8dee8;border-radius:8px;padding:12px 14px;margin:0 0 14px}.tag{display:inline-block;border:1px solid #b6c0ce;border-radius:5px;padding:0 6px;font-size:12px;margin-right:5px;white-space:nowrap}
.bad{color:#b3261e;border-color:#b3261e}.warn{color:#8a5300;border-color:#b87a1a}.ok{color:#1b6e36;border-color:#1b6e36}
@media print{body{max-width:none;padding:0;font-size:12px}h2{break-after:avoid}tr,.keep{break-inside:avoid}thead{display:table-header-group}@page{margin:16mm}}
"""
HIDDEN = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
COLOR = {"critical": "bad", "high": "bad", "medium": "warn", "confirmed": "bad", "suspicious": "warn", "supported": "ok", "Strong": "ok",
         "Single source": "warn", "Weak": "bad", "checked": "ok", "partly": "warn", "no": "bad", "failed": "warn", "malicious": "bad"}
RULES = {"tv-rule": "Sungur rule", "hayabusa": "Hayabusa", "chainsaw": "Chainsaw"}
STATE = {"checked": "sources present", "partly": "partly", "no": "cannot be answered"}


def esc(v):
    s = CONTROL.sub("\ufffd", str("" if v is None else v))
    return html.escape(HIDDEN.sub(lambda m: f"[U+{ord(m[0]):04X}]", s), quote=True)


def _defang(v, kind):
    if kind in ("ip", "domain", "url", "email"):
        v = re.sub(r"(?i)^h(tt)p", "hxxp", v).replace(".", "[.]")
    return v


def _tag(text, color=None):
    return f'<span class="tag {COLOR.get(color or text, "")}">{esc(text)}</span>' if text else ""


def _table(head, rows):
    """rows: lists of cells that are HTML already."""
    if not rows:
        return '<p class="m">None.</p>'
    return ("<table><thead><tr>" + "".join(f"<th>{esc(x)}</th>" for x in head) + "</tr></thead><tbody>"
            + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows) + "</tbody></table>")


def _t(v):
    return f'<span class="t">{esc((v or "").replace("T", " ")[:19])}</span>'


def _name(v):
    """A host name: on one line unless it is very long."""
    return f'<span class="t">{esc(v)}</span>' if len(str(v or "")) < 24 else esc(v)


def _para(text):
    return f'<div class="pre">{esc(text)}</div>' if text else ""


def _html_questions(d):
    rows = []
    for q in d["questions"]:
        answers = [c for c in d["conclusions"] if c["question"] == q["id"] and c["status"] != "rejected"]
        rows.append([esc(q["text"]), "<br>".join(f"{esc(c['title'])} {_tag(c['status'])}" for c in answers) or _tag("not answered", "no")])
    return _table(["Question", "Answer"], rows)


def _html_conclusions(d):
    out, rejected = [], []
    for c in d["conclusions"]:
        if c["status"] == "rejected":
            rejected.append(c)
            continue
        rows = [[_t(r["ts"]), _name(r["host"]), esc(r["label"]), f'<span class="mono">{esc(r["summary"])}</span>'
                 + ("" if r["state"] == "ok" else '<div class="warn">No longer in the parsed evidence</div>')] for r in c["rows"]]
        why = f"Set by an analyst: {esc(c['strength_reason'])}" if c["strength_reason"] else " ".join(
            x for x in (c["sources"] and f"Sources: {esc(', '.join(c['sources']))}.", c["supports"] and f"Supporting: {esc(', '.join(c['supports']))}.") if x)
        out.append(f'<div class="box"><div class="keep"><h3>{esc(c["title"])}</h3><div>{_tag(c["status"])}{_tag(c["type"])}{_tag(c["technique"])}'
                   + (f'Evidence: {_tag(c["strength"])}<span class="m">{why}</span>' if c["strength"] else "") + f"</div>{_para(c['text'])}</div>"
                   + (_table(["Time (UTC)", "Host", "Artifact", "Evidence"], rows) if rows else '<p class="warn">No evidence linked.</p>') + "</div>")
    if rejected:
        out.append("<h3>Considered and rejected</h3>" + _table(["Statement", "Why"], [[esc(c["title"]), _para(c["text"])] for c in rejected]))
    return "".join(out) or '<p class="m">None.</p>'


def _html_marks(d):
    return _table(["Time (UTC)", "Host", "Verdict", "What", "Evidence"], [
        [_t(m["ts"]), _name(m["host"]), _tag(m["verdict"]) + _tag(m["level"]), f"<b>{esc(m['title'])}</b>"
         + (f'<div class="m">{esc(m["mitre"])}</div>' if m["mitre"] else "") + _para(m["note"]),
         f'<span class="m">{esc(m["node_label"])}</span><br><span class="mono">{esc(m["summary"])}</span>'] for m in d["marks"]])


def _html_findings(d):
    f = d["findings"]
    note = "Rules with level critical, high or medium. A hit is what a rule matched, not proof of an attack."
    if f["hidden"]:
        note += f" {f['hidden']:,} suppressed hits are left out."
    if f["rules"] > len(f["groups"]):
        note += f" Only the first {len(f['groups'])} of {f['rules']} rules are listed."
    return f'<p class="m">{esc(note)}</p>' + _table(["Level", "Rule", "Hosts", "Hits", "First (UTC)", "Last (UTC)"], [
        [_tag(g["level"]), esc(g["title"]) + f'<div class="m">{esc(" · ".join(x for x in (RULES.get(g["source"], g["source"]), g["mitre"]) if x))}</div>',
         esc(", ".join(x["host"] for x in g["hosts"][:10])) + (f" and {len(g['hosts']) - 10} more" if len(g["hosts"]) > 10 else ""),
         f"{g['count']:,}", _t(g["first"]), _t(g["last"])] for g in f["groups"]])


def _html_hosts(d):
    return _table(["Host", "System", "Collection", "Collected (UTC)", "SHA-256 of the file"], [
        [_name(x["host"]) if not i else "", esc(" · ".join(v for v in (x["os"], x["ip"], x["domain"]) if v)) if not i else "",
         f"{esc(c['kind'])}: {esc(c['file'])}" + (f'<div class="warn">{c["files_missing"]:,} files not in the archive</div>' if c["files_missing"] else ""),
         _t(c["collected"]), f'<span class="mono">{esc(c["sha256"])}</span>'] for x in d["hosts"] for i, c in enumerate(x["collections"])])


def _html_connections(d):
    c = d["connections"]
    left = " and ".join(f"{c['hidden'][k]:,} {t}" for k, t in (("network", "by file share or network logon"), ("machines", "by computer or system accounts")) if c["hidden"][k])
    note = "One line is one session or logon from one computer to another. Only what was logged and collected is shown."
    if left:
        note += f" Left out: {left}."
    if c["total"] > len(c["jumps"]):
        note += f" Only the first {len(c['jumps']):,} of {c['total']:,} are listed."
    if c["cut"]:
        note += f" Too many events, only the earliest were read: {', '.join(c['cut'])}."
    return f'<p class="m">{esc(note)}</p>' + _table(["#", "Time (UTC)", "From", "To", "Service", "Account", "Result"], [
        [j["n"], _t(j["time"]), esc(j["from"]), esc(j["to"]), esc(", ".join(j["services"])), esc(", ".join(j["accounts"]) or "not recorded"),
         esc(j["result"])] for j in c["jumps"]])


def _html_iocs(d):
    def intel(t):
        if not t:
            return '<span class="m">not looked up</span>'
        parts = [t["vt"] and f"VirusTotal {t['vt']}", t["abuse"] is not None and f"AbuseIPDB {t['abuse']}%"]
        return _tag(t["verdict"]) + f'<div class="m">{esc(", ".join(p for p in parts if p))}</div>'
    note = '<p class="m">Addresses are written with [.] so that nobody opens them by accident. The JSON file has the plain values.</p>'
    if d["iocs"]["searching"]:
        note += f'<p class="warn">Not every collection was searched for all of them yet ({d["iocs"]["searching"]} left), so hosts can be missing.</p>'
    return note + _table(["Indicator", "Type", "Verdict", "TLP", "Hosts", "Threat intel", "Note"], [
        [f'<span class="mono">{esc(_defang(e["value"], e["type"]))}</span>', esc(e["type"]), _tag(e["verdict"] or "from marked evidence"), esc(e["tlp"]),
         esc(", ".join(e["hosts"])), intel(e["threat_intel"]), esc(e["note"])] for e in d["iocs"]["iocs"]])


def _html_limits(d):
    rows = []
    for x in d["limits"]:
        for i, a in enumerate(x["coverage"]["answers"] if x["coverage"] else []):
            rows.append([_name(x["host"]) if not i else "", esc(a["question"]), _tag(STATE[a["state"]], a["state"]), "<br>".join(filter(None, (
                a["missing"] and f"Missing: {esc(', '.join(a['missing']))}",
                a["since"] and f"Goes back only to {esc(a['since'][:16])} UTC ({esc(a['since_source'])})")))])
        if not x["coverage"]:
            rows.append([esc(x["host"]), "", "", "Not worked out: Trellix HX package, or not parsed"])
    return ('<p class="m">Nothing found is an answer only when the source is there and goes back far enough.</p>'
            + _table(["Host", "Question", "Evidence", "Limits"], rows))


def render(d):
    body = [f"<h1>{esc(d['title'])}</h1>", '<p class="m">' + esc(" · ".join(x for x in (
        d["author"] and f"Prepared by {d['author']}", f"Generated {d['generated']} UTC by {d['generated_by']} with Sungur", "All times are UTC") if x)) + "</p>"]
    if d["not_ready"]:
        body.append(f'<p class="warn">Not parsed yet, so not in this report: {esc(", ".join(d["not_ready"]))}</p>')
    broken = sorted({x for k in ("findings", "connections") for x in (d.get(k) or {}).get("failed", [])})
    if broken:
        body.append(f'<p class="warn">Could not be read: {esc(", ".join(broken))}</p>')
    if d["summary"]:
        body.append(f"<h2>Summary</h2>{_para(d['summary'])}")
    parts = {"questions": _html_questions, "conclusions": _html_conclusions, "marks": _html_marks, "findings": _html_findings, "hosts": _html_hosts,
             "connections": _html_connections, "iocs": _html_iocs, "limits": _html_limits, "notes": lambda d: _para(d["notes"]) or '<p class="m">None.</p>'}
    body += [f"<h2>{esc(SECTIONS[k])}</h2>{parts[k](d)}" for k in SECTIONS if k in d["sections"]]
    return ('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            f"<title>{esc(d['title'])}</title><style>{STYLE}</style></head><body>{''.join(body)}</body></html>")


# ---------------- API ----------------

@router.get("/{iid}/report")
def settings(iid: str):
    return {**_head(combined.investigation(iid)), "sections": SECTIONS, "default": DEFAULT}


class Head(BaseModel):
    title: str = ""
    author: str = ""
    summary: str = ""


@router.put("/{iid}/report")
def save(iid: str, req: Head, request: Request):
    user, inv = need(request, "analyst"), combined.investigation(iid)
    if len(req.title) > 200 or len(req.author) > 200 or len(req.summary) > 20_000:
        raise HTTPException(400, "too long: title and name have at most 200 characters, the summary 20,000")
    with store.db() as c:
        c.execute("INSERT OR REPLACE INTO investigation_reports VALUES(?,?,?,?,?,?)",
                  (iid, req.title.strip(), req.author.strip(), req.summary.strip(), user, time.time()))
    hxstore.audit(user, "report.change", None, inv["name"])
    return {"ok": True}


@router.get("/{iid}/report/file")
def export(iid: str, request: Request, format: str = "html", sections: str = "", inline: int = 0):
    from . import main
    wanted = main.csv_list(sections) or DEFAULT
    if format not in ("html", "json") or set(wanted) - set(SECTIONS):
        raise HTTPException(400, "unknown format or section")
    user = request.state.user
    d = collect(iid, [k for k in SECTIONS if k in wanted], user)
    hxstore.audit(user, "report.export", None, d["investigation"], detail={"format": format, "sections": d["sections"]})
    body = render(d) if format == "html" else json.dumps(d, ensure_ascii=False, indent=1, default=str)
    name = f"report_{main.safe_name(d['investigation'])}_{d['generated'][:10]}.{format}"
    return Response(body, media_type="text/html" if format == "html" else "application/json",
                    headers={} if inline and format == "html" else {"Content-Disposition": f'attachment; filename="{name}"'})
