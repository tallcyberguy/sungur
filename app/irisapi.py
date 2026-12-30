"""/api/iris: DFIR-IRIS settings, preview and sending. See iris.py.

Roles: admin sets the connection; analyst previews and sends; viewer sees only the link to the IRIS case (it comes
with the investigations list). The API key is never returned."""
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from . import hxclient, hxstore, ioc, iris, irisclient, store
from .hxapi import need, user_of
from .irisclient import IrisError

router = APIRouter(prefix="/api/iris")


def ask(fn):
    """Run an IRIS call for the browser: its errors become a readable 502."""
    try:
        return fn()
    except IrisError as e:
        raise HTTPException(502, str(e))


@router.get("/settings")
def settings(request: Request):
    user_of(request)
    return {"configured": iris.configured(), "url": iris.setting("url"), "pin": iris.setting("pin"),
            "has_key": bool(iris.setting("key")), "key_file": hxstore.key_source()}


class SettingsReq(BaseModel):
    url: str
    pin: str
    key: str = ""              # empty keeps the stored one


@router.put("/settings")
def save(req: SettingsReq, request: Request):
    user = need(request, "admin")
    url, pin, key = req.url.strip().rstrip("/"), req.pin.strip().lower().replace(":", ""), req.key.strip()
    try:
        server = irisclient.parse_url(url)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if len(pin) != 64 or any(ch not in "0123456789abcdef" for ch in pin):
        raise HTTPException(400, "fetch and pin the certificate first")
    if key and (len(key) < 20 or len(key) > 300 or not key.isascii() or any(ch.isspace() for ch in key)):
        raise HTTPException(400, "this does not look like an API key")
    old = iris.setting("url")
    if old and not key and irisclient.parse_url(old) != server:
        raise HTTPException(400, "enter the API key again: the stored one belongs to another address")
    iris.save_settings(url=url, pin=pin, key=key or None)
    hxstore.audit(user, "iris.settings", None, url, detail={"pin": pin, "key": "set" if key else "kept"})
    return settings(request)


@router.delete("/settings")
def remove(request: Request):
    user = need(request, "admin")
    hxstore.audit(user, "iris.settings", None, iris.setting("url"), detail={"removed": True})
    iris.save_settings(url="", pin="", key="")
    return {"ok": True}


class CertReq(BaseModel):
    url: str


@router.post("/cert")
def cert(req: CertReq, request: Request):
    need(request, "admin")
    try:
        return hxclient.fetch_certificate(*irisclient.parse_url(req.url))
    except ValueError as e:
        raise HTTPException(400, str(e))
    except OSError as e:
        raise HTTPException(502, f"IRIS not reachable: {e}")


@router.post("/test")
def test(request: Request):
    """Version and what the service account may see. Changes nothing in IRIS."""
    need(request, "admin")

    def run():
        cl = iris.client()
        return {"version": cl.check_version(), "tested": irisclient.TESTED, "customers": len(cl.customers()),
                "templates": len(cl.templates()), "cases": sum(c["writable"] for c in cl.cases())}
    return ask(run)


def investigation(iid):
    try:
        return iris.build(iid)
    except KeyError:
        raise HTTPException(404, "investigation not found")


@router.get("/investigations/{iid}")
def preview(iid: str, request: Request):
    """What would be sent, compared with what was sent before; for a first send also the lists to choose from."""
    need(request, "analyst")
    inv, items, pending = investigation(iid)
    linked = iris.links().get(iid)
    sent = iris.sent_items(linked["id"]) if linked else {}
    no = iris.declined(iid)
    for i in items:
        old = sent.get(i["key"])
        if i["key"] in no:
            i["tick"] = False
        # an IOC is shared with other cases, so Sungur never updates one: once sent it stays sent
        same = old and (old["hash"] == i["hash"] or i["kind"] == "ioc") and not iris.link_missing(i, sent)
        i["state"] = "new" if not old else "sent" if same else "changed"
    here = {i["key"] for i in items}
    unmarked = sorted(r["iris_id"] for k, r in sent.items() if k not in here and k.startswith("event:")
                      and k.split(":", 2)[1] in inv["hosts"])
    # not for a case that also belongs to another investigation: its IOCs would look like leftovers
    alone = linked and sum(x["id"] == linked["id"] for x in iris.links().values()) == 1
    off_list = sorted(k[4:] for k in sent if alone and k.startswith("ioc:") and k not in here)
    out = {"off_list": off_list, "searching": inv["searching"], "name": inv["name"], "items": items, "pending": pending, "iris": linked, "job": iris.last_job(iid),
           "compromise": list(iris.COMPROMISE), "tlps": ioc.TLPS, "ip_types": iris.IP_TYPES, "unmarked": unmarked}

    def lists():
        cl = iris.client()
        cl.check_version()
        out["asset_types"] = sorted(t for t in cl.asset_types() if "account" not in t.lower())
        out["categories"] = list(cl.categories())
        if not linked:
            out.update(customers=cl.customers(), templates=cl.templates(),
                       cases=[{k: c[k] for k in ("id", "name", "customer", "state")} for c in cl.cases()
                              if c["writable"] and not c["closed"]])
        return out
    return ask(lists)


@router.get("/investigations/{iid}/job")
def job(iid: str, request: Request):
    need(request, "analyst")
    return {"job": iris.last_job(iid), "iris": iris.links().get(iid)}


class NewCase(BaseModel):
    name: str
    customer: int
    template: int | None = None
    ticket: str = ""


class Pick(BaseModel):
    key: str
    hash: str                  # of the item the analyst saw
    type: str = ""             # assets and IP addresses
    compromise: str = ""       # assets
    tlp: str = ""              # IOCs
    category: str = ""         # events; empty keeps what Sungur suggests, or what the event has in IRIS


class SendReq(BaseModel):
    case: int | None = None    # an open IRIS case, or
    new: NewCase | None = None
    items: list[Pick]


@router.post("/investigations/{iid}/send")
def send(iid: str, req: SendReq, request: Request):
    user = need(request, "analyst")
    inv, items, _ = investigation(iid)
    if store.get_investigation(iid)["restricted"]:
        raise HTTPException(409, "this case is restricted: IRIS would show it to others")
    if iris.active_job(iid):
        raise HTTPException(409, "this investigation is being sent already")
    by, out = {i["key"]: i for i in items}, []
    for p in req.items:
        it = by.get(p.key)
        if not it or it["hash"] != p.hash:
            raise HTTPException(409, "the investigation changed since the preview: check it again")
        if it["kind"] == "asset":
            if p.compromise and p.compromise not in iris.COMPROMISE:
                raise HTTPException(400, "unknown compromise status")
            it["body"].update({k: v for k, v in (("type", p.type), ("compromise", p.compromise)) if v})
        elif it["kind"] == "ioc":
            is_ip = it["body"]["type"] in iris.IP_TYPES
            if (p.tlp and p.tlp not in ioc.TLPS) or (p.type and p.type not in (iris.IP_TYPES if is_ip else [it["body"]["type"]])):
                raise HTTPException(400, "unknown IOC type or TLP")
            it["body"].update({k: v for k, v in (("type", p.type), ("tlp", p.tlp)) if v})
        elif it["kind"] == "event" and p.category:
            it["body"].update(category=p.category[:100], chosen=True)
        out.append(it)
    linked, target = iris.links().get(iid), {}
    sent, chosen = iris.sent_items(linked["id"]) if linked else {}, {i["key"] for i in out}
    fresh = {k[4:] for k in chosen if k.startswith("ioc:") and k not in sent}
    for it in items:  # an IOC that goes only now is also linked to the events that are already there
        if it["kind"] == "event" and it["key"] in sent and (iris.link_missing(it, sent) or fresh & set(it["body"]["iocs"])):
            if it["key"] in chosen:
                it["relink"] = True
            elif sent[it["key"]]["hash"] == it["hash"]:
                out.append({**it, "relink": True})
    out.sort(key=lambda i: iris.KINDS.index(i["kind"]))  # events link to assets and IOCs, so those go first
    if not out:
        raise HTTPException(400, "nothing selected")
    if not linked:
        if bool(req.case) == bool(req.new):
            raise HTTPException(400, "choose an IRIS case or a new one")
        cl = ask(iris.client)
        if req.case:
            c = next((c for c in ask(cl.cases) if c["id"] == req.case and c["writable"]), None)
            if not c:
                raise HTTPException(400, "Sungur's IRIS account cannot write to this case")
            target = {"case": c["id"], "name": c["name"], "customer": c["customer"]}
        else:
            name = iris.clean(req.new.name).strip()[:180]
            customer = next((c for c in ask(cl.customers) if c["id"] == req.new.customer), None)
            if len(name) < 2:
                raise HTTPException(400, "the case needs a name")
            if not customer:
                raise HTTPException(400, "choose a customer from the list")
            if req.new.template and req.new.template not in [t["id"] for t in ask(cl.templates)]:
                raise HTTPException(400, "this case template is no longer in IRIS")
            target = {"new": {"name": name, "customer": customer["id"], "customer_name": customer["name"],
                              "template": req.new.template, "ticket": iris.clean(req.new.ticket).strip()[:100]}}
    iris.set_declined(iid, [i["key"] for i in items if i["key"] not in chosen
                            and (i["key"] not in sent or sent[i["key"]]["hash"] != i["hash"])])
    jid = iris.queue(iid, target, out, user)
    kinds = {k: sum(i["kind"] == k for i in out) for k in iris.KINDS}
    hxstore.audit(user, "iris.send", None, inv["name"], "queued",
                  {"job": jid, "iris_case": (linked or {}).get("id") or target.get("case") or "new",
                   "customer": (linked or {}).get("customer") or target.get("customer") or target["new"]["customer_name"], **kinds})
    return {"job": jid}


@router.delete("/investigations/{iid}/link")
def unlink(iid: str, request: Request):
    """Forget the IRIS case, for example after sending to the wrong one. IRIS itself is not changed."""
    user = need(request, "analyst")
    if iris.active_job(iid):
        raise HTTPException(409, "this investigation is being sent: wait until it is done")
    old = iris.links().get(iid)
    iris.forget(iid)
    hxstore.audit(user, "iris.unlink", None, (store.get_investigation(iid) or {}).get("name") or iid, detail={"was": old})
    return {"ok": True}
