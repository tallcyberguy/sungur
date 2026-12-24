"""USB devices: one row per physical device, from the registry (Enum\\USB, USBSTOR, HID) and the setup log.

A device has several entries: itself, and one per function (keyboard, storage, network). Windows gives them one
ContainerID, so a stick that is also a keyboard shows as one device with both kinds. A device that is only in the setup
log is listed too: its registry keys were removed.

The setup log (setupapi.dev.log) has local times without a zone. They are converted with the time zone of the SYSTEM hive.
"""
import re
import struct
from datetime import datetime, timedelta

COLS = ["row_id", "First Install", "First In Setup Log", "Last Connected", "Last Removal", "name", "kinds", "vendor_id", "product_id",
        "serial", "found_in", "Key Last Write", "device_ids", "hive"]
TIMES = {"First Install", "First In Setup Log", "Last Connected", "Last Removal", "Key Last Write"}
CLASSES = {"{4d36e96b-e325-11ce-bfc1-08002be10318}": "keyboard", "{4d36e96f-e325-11ce-bfc1-08002be10318}": "mouse",
           "{4d36e967-e325-11ce-bfc1-08002be10318}": "storage", "{4d36e965-e325-11ce-bfc1-08002be10318}": "storage",
           "{4d36e972-e325-11ce-bfc1-08002be10318}": "network", "{4d36e978-e325-11ce-bfc1-08002be10318}": "serial port",
           "{eec5ad98-8080-425f-922a-dabf3de3f69a}": "phone or media", "{6bdd1fc6-810f-11d0-bec7-08002be2092f}": "camera",
           "{4d36e96c-e325-11ce-bfc1-08002be10318}": "audio", "{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}": "bluetooth"}
SERVICES = {"usbstor": "storage", "uaspstor": "storage"}
DATES, NAMES = "{83da6326-97a6-4088-9453-a1923f573b29}", "{540b947e-8b40-45bc-a8a2-6a0b894cbda2}"
VID = re.compile(r"(?i)VID_([0-9A-F]{4})&PID_([0-9A-F]{4})")
NO_CONTAINER = ("{00000000-0000-0000-ffff-ffffffffffff}", "{00000000-0000-0000-0000-000000000000}")  # part of the computer; none


# ---------------- time zone ----------------

def _signed(v):
    v = int(v or 0)
    return v - 2 ** 32 if v >= 2 ** 31 else v


def zone(hv):
    """The TimeZoneInformation values, or None."""
    k = hv.key(r"{ccs}\Control\TimeZoneInformation")
    v = {n: x for n, x, _ in hv.values(k)} if k is not None else {}
    if "Bias" not in v:
        return None

    def change(name):
        try:
            _, month, dow, week, hour, minute = struct.unpack("<6H", bytes.fromhex(v.get(name) or "")[:12])
        except (ValueError, struct.error, TypeError):
            return None
        return (month, dow, week, hour, minute) if month else None
    off = _signed(v.get("DynamicDaylightTimeDisabled"))
    return {"bias": _signed(v["Bias"]), "standard": _signed(v.get("StandardBias")), "daylight": _signed(v.get("DaylightBias")),
            "to_standard": None if off else change("StandardStart"), "to_daylight": None if off else change("DaylightStart")}


def _day(year, rule):
    """The moment of a clock change: the week-th weekday of the month, 5 is the last one."""
    month, dow, week, hour, minute = rule
    first = datetime(year, month, 1, hour, minute)
    day = first + timedelta(days=(dow - (first.weekday() + 1) % 7) % 7 + 7 * (week - 1))
    while day.month != month:
        day -= timedelta(days=7)
    return day


def to_utc(local, z):
    bias = z["standard"]
    if z["to_standard"] and z["to_daylight"]:
        start, end = _day(local.year, z["to_daylight"]), _day(local.year, z["to_standard"])
        summer = start <= local < end if start < end else not end <= local < start  # southern half of the world
        bias = z["daylight"] if summer else z["standard"]
    return local + timedelta(minutes=z["bias"] + bias)


def fix_setup_log(con, z):
    """Plaso keeps the local times of the setup log as if they were UTC. Computed from the text, so running twice is safe."""
    con.execute("CREATE OR REPLACE TEMP TABLE setup_utc(row_id BIGINT, a TIMESTAMP, e TIMESTAMP)")
    rows = []
    for rid, *texts in con.execute("SELECT row_id, start_time, end_time FROM p_setupapi_log_line").fetchall():
        out = []
        for t in texts:
            try:
                d = datetime.fromisoformat(t) if t else None
                out.append(to_utc(d, z) if d and d.tzinfo is None else None)
            except (ValueError, OverflowError):
                out.append(None)
        rows.append([rid, *out])
    if rows:
        con.executemany("INSERT INTO setup_utc VALUES(?, ?, ?)", rows)
    con.execute("""UPDATE p_setupapi_log_line p SET "Added Time" = coalesce(s.a, p."Added Time"), "End Time" = coalesce(s.e, p."End Time")
                   FROM setup_utc s WHERE s.row_id = p.row_id""")
    con.execute("DELETE FROM timeline WHERE node = 'setupapi_log_line'")
    for c in ("Added Time", "End Time"):
        con.execute(f"INSERT INTO timeline SELECT \"{c}\", '{c}', 'setupapi_log_line', row_id FROM p_setupapi_log_line WHERE \"{c}\" IS NOT NULL")
    con.execute("DROP TABLE setup_utc")


# ---------------- devices ----------------

def _prop(key, group, number):
    try:
        v = key.get_subkey("Properties").get_subkey(group).get_subkey(number).get_value(as_json=True)
        return str(v) if v else None
    except Exception:  # not every device has every property
        return None


def entries(hv):
    """Every USB, USBSTOR and HID entry of the registry."""
    out = []
    for bus in ("USB", "USBSTOR", "HID"):
        top = hv.key(rf"{{ccs}}\Enum\{bus}")
        for dev in (hv.subkeys(top) if top is not None else []):
            if dev.name.upper().startswith("ROOT_HUB"):
                continue
            for inst in hv.subkeys(dev):
                v = {n.lower(): x for n, x, _ in hv.values(inst)}
                out.append({"id": f"{bus}\\{dev.name}\\{inst.name}", "container": str(v.get("containerid") or "").lower(),
                            "kind": SERVICES.get(str(v.get("service") or "").lower()) or CLASSES.get(str(v.get("classguid") or "").lower()),
                            "name": _prop(inst, NAMES, "0004") or v.get("friendlyname") or str(v.get("devicedesc") or "").split(";")[-1],
                            "written": hv_time(inst), "first": _prop(inst, DATES, "0065"), "connected": _prop(inst, DATES, "0066"),
                            "removed": _prop(inst, DATES, "0067")})
    return out


def hv_time(key):
    from .registry import wintime
    return wintime(key)


def _serial(device_id):
    """The serial number of the device, or None when Windows made the id up (second character is &)."""
    s = device_id.rsplit("\\", 1)[-1]
    return None if s[1:2] == "&" else s.split("&")[0]


def _vidpid(device_id):
    m = VID.search(device_id)
    return (m[1].upper(), m[2].upper()) if m else None


def devices(found, log, src):
    """found: entries(); log: [(device id, UTC time)] of the setup log. Rows in the order of COLS."""
    groups, where = {}, {}
    for e in found:
        vp, own = _vidpid(e["id"]), e["container"] and e["container"] not in NO_CONTAINER
        if not own and not e["id"].upper().startswith("USB\\") and not vp:
            continue                                    # built in, and nothing that says it is on USB
        key = e["container"] if own else ("built in", vp or e["id"])
        groups.setdefault(key, []).append(e)
        where[e["id"].upper()] = key
    # a HID entry alone is not on USB: it can be a Bluetooth mouse or a laptop's touchpad
    groups = {k: g for k, g in groups.items() if any(not e["id"].upper().startswith("HID\\") for e in g)}
    logged = {}
    for did, ts in log:
        up = did.upper()
        if not up.startswith(("USB\\VID_", "USBSTOR\\")):
            continue
        key = where.get(up)
        if key not in groups:
            vp, serial = _vidpid(up), _serial(up)
            key = next((k for k, g in groups.items() if serial and any(serial == (_serial(e["id"]) or "").upper() for e in g)), None) \
                or next((k for k, g in groups.items() if vp and "&MI_" in up and any(_vidpid(e["id"]) == vp for e in g)), None) \
                or ("log", vp or up, serial)
            if key not in groups:
                groups[key] = []
            where[up] = key
        x = logged.setdefault(key, {"first": ts, "ids": []})
        x["first"] = min(filter(None, (x["first"], ts)), default=None)
        x["ids"] += [did] if did not in x["ids"] else []
    rows = []
    for key, g in groups.items():
        lg = logged.get(key, {"first": None, "ids": []})
        ids = [e["id"] for e in g] + [i for i in lg["ids"] if i.upper() not in {e["id"].upper() for e in g}]
        vp = next((v for v in map(_vidpid, sorted(ids, key=lambda i: not i.upper().startswith("USB\\"))) if v), ("", ""))
        parents = [i for i in ids if "&MI_" not in i.upper()]
        kinds = {e["kind"] for e in g if e["kind"]} | ({"storage"} if any(i.upper().startswith("USBSTOR\\") for i in ids) else set())
        names = [e["name"] for e in sorted(g, key=lambda e: (not e["id"].startswith("USBSTOR"), "&MI_" in e["id"].upper())) if e["name"]]

        def pick(field, fn):
            return fn((e[field] for e in g if e[field]), default=None)
        rows.append([None, pick("first", min), lg["first"], pick("connected", max), pick("removed", max), names[0] if names else None,
                     ", ".join(sorted(kinds)) or None, vp[0] or None, vp[1] or None, next(filter(None, map(_serial, parents)), None),
                     " and ".join(t for t, x in (("registry", g), ("setup log", lg["ids"])) if x), pick("written", max), "; ".join(ids)[:2000], src])
    return sorted(rows, key=lambda r: str(r[1] or r[2] or r[11] or ""))


def setup_log(con):
    """[(device id, UTC time)] of the devices that were installed, times as fix_setup_log left them."""
    return [(e.split(" - ", 1)[1].strip(), str(t) if t else None) for e, t in con.execute(
        "SELECT entry_type, \"Added Time\" FROM p_setupapi_log_line WHERE entry_type LIKE '%Install%' AND entry_type LIKE '% - USB%'").fetchall()]
