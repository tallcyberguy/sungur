"""WMI event subscriptions (persistence) from the WMI repository, Windows Vista and later.

Files: Windows/System32/wbem/Repository/{OBJECTS.DATA, INDEX.BTR, MAPPING1..3.MAP}
  MAPPING*.MAP  logical page -> physical page of the other two files; the map with the highest version is current
  INDEX.BTR     B-tree of keys such as NS_<hash>\\CI_<hash>\\IL_<hash>.<page>.<record>.<size>; the hashes are SHA-256
                of the upper case namespace / class name in UTF-16
  OBJECTS.DATA  8 KB pages with the class definitions and instances
Class layouts come from the class definitions in the repository, so consumer classes that somebody derived from
__EventConsumer are read too.

Table `g_wmi_persistence`: one row per binding (filter + consumer), and one per filter or consumer without a binding.
  status        active (in the index) / leftover (deleted or replaced, but still in OBJECTS.DATA)
  Written After the object was written after this time. Windows does not store the exact time: the stamp is the start
                of that WMI service session plus a counter, so it can be days too early on a machine that stays on.
                gaps.py adds the Registered Time from the WMI-Activity log (event 5861), exact while the log
                still holds the first event
"""
import hashlib
import re
import struct

from .bits import ft

PAGE = 8192
NONE = 0xFFFFFFFF
WIDTH = {0x0B: 2, 0x02: 2, 0x12: 2, 0x10: 1, 0x11: 1, 0x05: 8, 0x14: 8, 0x15: 8}   # CIM type -> bytes, others 4
S, U32, U16, BOOL, SID = 0x08, 0x13, 0x12, 0x0B, 0x2011
BASE = [("MachineName", S), ("MaximumQueueSize", U32), ("CreatorSID", SID)]
FILTER, BINDING, CONSUMER = "__EventFilter", "__FilterToConsumerBinding", "__EventConsumer"
# the layouts Windows ships, for leftovers and for repositories whose class definitions cannot be read
LAYOUTS = {
    FILTER: [("Name", S), ("CreatorSID", SID), ("QueryLanguage", S), ("Query", S), ("EventNamespace", S), ("EventAccess", S)],
    BINDING: [("Filter", S), ("Consumer", S), ("DeliveryQoS", U32), ("DeliverSynchronously", BOOL),
              ("MaintainSecurityContext", BOOL), ("SlowDownProviders", BOOL), ("CreatorSID", SID)],
    "CommandLineEventConsumer": BASE + [("Name", S), ("ExecutablePath", S), ("CommandLineTemplate", S)] + [
        (n, BOOL) for n in ("UseDefaultErrorMode", "CreateNewConsole", "CreateNewProcessGroup", "CreateSeparateWowVdm",
                            "CreateSharedWowVdm")] + [("Priority", 0x03), ("WorkingDirectory", S), ("DesktopName", S), ("WindowTitle", S)] + [
        (n, U32) for n in ("XCoordinate", "YCoordinate", "XSize", "YSize", "XNumCharacters", "YNumCharacters",
                           "FillAttribute", "ShowWindowCommand")] + [
        (n, BOOL) for n in ("ForceOnFeedback", "ForceOffFeedback", "RunInteractively")] + [("KillTimeout", U32)],
    "ActiveScriptEventConsumer": BASE + [("Name", S), ("ScriptingEngine", S), ("ScriptText", S), ("ScriptFilename", S),
                                         ("KillTimeout", U32)],
    "LogFileEventConsumer": BASE + [("Name", S), ("Filename", S), ("Text", S), ("MaximumFileSize", 0x15), ("IsUnicode", BOOL)],
    "NTEventLogEventConsumer": BASE + [("Name", S), ("UNCServerName", S), ("SourceName", S), ("EventID", U32),
                                       ("EventType", U32), ("Category", U16), ("NumberOfInsertionStrings", U32),
                                       ("InsertionStringTemplates", 0x2008), ("NameOfRawDataProperty", S), ("NameOfUserSIDProperty", S)],
    "SMTPEventConsumer": BASE + [(n, S) for n in ("Name", "SMTPServer", "Subject", "FromLine", "ReplyToLine", "Message",
                                                  "ToLine", "CcLine", "BccLine")] + [("HeaderFields", 0x2008)],
}
COLUMNS = {"row_id": "BIGINT", "Written After": "TIMESTAMP", "status": "VARCHAR", "kind": "VARCHAR",
           "consumer_class": "VARCHAR", "consumer_name": "VARCHAR", "action": "VARCHAR", "filter_name": "VARCHAR",
           "query": "VARCHAR", "event_namespace": "VARCHAR", "namespace": "VARCHAR", "creator_sid": "VARCHAR",
           "windows_default": "BOOLEAN", "details": "VARCHAR", "source": "VARCHAR"}
SHOWN = ["Registered Time", "status", "consumer_name", "action", "consumer_class", "filter_name", "query", "kind",
         "windows_default", "creator_sid", "namespace", "Written After"]
REF_RE = re.compile(r'(?:^|[:\\])([^:\\.]+)\.Name=(?:"(.*)"|\'(.*)\')$', re.S)


def digest(name):
    return hashlib.sha256(name.upper().encode("utf-16-le")).hexdigest().upper()


def sid(b):
    if len(b) < 8 or len(b) < 8 + 4 * b[1]:
        return ""
    return f"S-{b[0]}-{int.from_bytes(b[2:8], 'big')}" + "".join(f"-{x}" for x in struct.unpack_from(f"<{b[1]}I", b, 8))


def width(t):
    return 4 if t & 0x2000 else WIDTH.get(t & 0xFF, 4)


def layout(props):
    out, off = [], 0
    for i, (name, t) in enumerate(props):
        out.append((name, t, i, off))
        off += width(t)
    return out


def heap(data, off):
    """A string of the data area: flag byte (0 = one byte per character, 1 = UTF-16), text, NUL."""
    if off >= len(data):
        raise ValueError("string offset")
    if data[off] == 1:
        end = off + 1
        while data[end:end + 2] not in (b"\0\0", b""):
            end += 2
        return data[off + 1:end].decode("utf-16-le", "replace")
    end = data.find(b"\0", off + 1)
    return data[off + 1:end if end >= 0 else len(data)].decode("latin1")


def data_area(b, off):
    n = struct.unpack_from("<I", b, off)[0]
    if not n & 0x80000000 or off + 4 + (n & 0x7FFFFFFF) > len(b):
        raise ValueError("data area")
    return b[off + 4:off + 4 + (n & 0x7FFFFFFF)]


def parse_instance(rec, props):
    """(class name, written FILETIME, {property: value}) of an instance record. props: layout() of the class."""
    written = struct.unpack_from("<Q", rec, 128)[0]
    b = rec[144:]
    size = struct.unpack_from("<I", b)[0]
    if size > len(b):
        raise ValueError("instance is cut short")
    name_off = struct.unpack_from("<I", b, 5)[0]
    state = b[9:9 + (2 * len(props) + 7) // 8]
    toc = 9 + len(state)
    last = max(props, key=lambda p: p[3])
    o = toc + last[3] + width(last[1])
    o += struct.unpack_from("<I", b, o)[0]   # qualifiers, the length counts itself
    if b[o] == 2:
        raise ValueError("dynamic properties")
    data = data_area(b, o + 1)
    if o + 5 + len(data) != size:   # another version of the class
        raise ValueError("class layout does not fit")
    out = {}
    for name, t, i, off in props:
        if state[i // 4] >> (2 * (i % 4)) & 3:   # null, or the default of the class
            continue
        raw = b[toc + off:toc + off + width(t)]
        v = int.from_bytes(raw, "little")
        if t & 0x2000:
            n = struct.unpack_from("<I", data, v)[0]
            if t & 0xFF == 0x11:
                out[name] = data[v + 4:v + 4 + n]
            elif t & 0xFF == S:
                out[name] = "\n".join(heap(data, x) for x in struct.unpack_from(f"<{n}I", data, v + 4))
        elif t & 0xFF in (S, 0x65, 0x66):
            out[name] = heap(data, v)
        else:
            out[name] = v
    return heap(data, name_off), written, out


def parse_class(rec):
    """(class name, super class, [(property, type, index, offset)]) of a class definition record."""
    n = struct.unpack_from("<I", rec)[0]
    parent = rec[4:4 + 2 * n].decode("utf-16-le")
    b = rec[4 + 2 * n + 8:]
    name_off, defaults = struct.unpack_from("<II", b, 5)
    o = 13
    for _ in range(2):   # super class block, qualifiers
        o += struct.unpack_from("<I", b, o)[0]
    count = struct.unpack_from("<I", b, o)[0]
    refs = struct.unpack_from(f"<{2 * count}I", b, o + 4)
    data = data_area(b, o + 4 + 8 * count + defaults)
    props = []
    for i in range(count):
        if refs[2 * i] & 0x80000000:   # name from the built-in dictionary (Key, Read ...), not used by these classes
            continue
        t, index, off = struct.unpack_from("<IHI", data, refs[2 * i + 1])
        props.append((heap(data, refs[2 * i]), t & 0xFFFF, index, off))
    return heap(data, name_off), parent, sorted(props, key=lambda p: p[2])


def read_map(b):
    """(version, [physical page of each logical page] of OBJECTS.DATA, same of INDEX.BTR, root page of the index)."""
    out, o, root = [], 0, None
    for _ in range(2):
        sig, version, _, _, _, count = struct.unpack_from("<6I", b, o)
        if sig != 0xABCD:
            raise ValueError("not a repository map")
        entries = [struct.unpack_from("<6I", b, o + 24 + 24 * i) for i in range(count)]
        o += 24 + 24 * count
        free = struct.unpack_from("<I", b, o)[0]
        o += 4 + 4 * free
        if struct.unpack_from("<I", b, o)[0] != 0xDCBA:
            raise ValueError("map is cut short")
        o += 4
        out.append([e[0] for e in entries])
        root = entries[0][3] if entries else 0
    return version, out[0], out[1], root


class Repository:
    def __init__(self, folder, names):
        """names: {upper case file name: path} of the repository folder."""
        self.objects = names["OBJECTS.DATA"].read_bytes()
        index = names["INDEX.BTR"].read_bytes()
        maps, self.problems = [], []
        for n in ("MAPPING1.MAP", "MAPPING2.MAP", "MAPPING3.MAP"):
            if n in names:
                try:
                    maps.append(read_map(names[n].read_bytes()))
                except (ValueError, struct.error) as e:
                    self.problems.append(f"{n}: {e}")
        if not maps:
            raise ValueError("no readable MAPPING*.MAP")
        _, self.pages, self.index_pages, root = max(maps, key=lambda m: m[0])
        self.keys = []
        self._walk(index, root, set())
        self.children = {}
        for k in self.keys:
            head, _, leaf = k.rpartition("\\")
            self.children.setdefault(head, []).append(leaf)

    def _walk(self, index, page, seen):
        if page in seen or page >= len(self.index_pages):
            return
        seen.add(page)
        phys = self.index_pages[page]
        p = index[phys * PAGE:phys * PAGE + PAGE]
        if len(p) < PAGE or struct.unpack_from("<I", p)[0] != 0xACCC:
            self.problems.append(f"index page {page} not readable")
            return
        n = struct.unpack_from("<I", p, 16)[0]
        o = 20 + 4 * n
        kids = struct.unpack_from(f"<{n + 1}I", p, o)
        o += 4 * (n + 1)
        offs = struct.unpack_from(f"<{n}H", p, o)
        o += 2 * n
        m = struct.unpack_from("<H", p, o)[0]
        parts = struct.unpack_from(f"<{m}H", p, o + 2)
        o += 2 + 2 * m
        m = struct.unpack_from("<H", p, o)[0]
        soffs = struct.unpack_from(f"<{m}H", p, o + 2)
        o += 2 + 2 * (m + 1)
        strings = [p[o + s:p.index(b"\0", o + s)].decode("latin1") for s in soffs]
        for k in offs:
            self.keys.append("\\".join(strings[i] for i in parts[k + 1:k + 1 + parts[k]]))
        for k in kids:
            if k not in (0, NONE):
                self._walk(index, k, seen)

    def record(self, leaf):
        """(bytes, physical offset) of the record an index key points to."""
        _, page, rid, size = leaf.rsplit(".", 3)
        page, rid, size = int(page), int(rid), int(size)
        base = self.pages[page] * PAGE
        p = self.objects[base:base + PAGE]
        for o in range(0, len(p) - 15, 16):
            i, off, n, _ = struct.unpack_from("<4I", p, o)
            if i == 0:
                break
            if i == rid:
                out = p[off:off + n]
                while len(out) < n:   # a large record goes on in the next logical pages
                    page += 1
                    q = self.pages[page] * PAGE
                    out += self.objects[q:q + min(PAGE, n - len(out))]
                return out, base + off
        raise ValueError("record not found")

    def namespaces(self):
        out, todo = {}, ["root"]
        while todo:
            path = todo.pop()
            h = digest(path)
            if h in out:
                continue
            out[h] = path
            for leaf in self.children.get(f"NS_{h}\\CI_{digest('__NAMESPACE')}", []):
                if leaf.startswith("IL_"):
                    try:
                        todo.append(path + "\\" + parse_instance(self.record(leaf)[0], layout([("Name", S)]))[2]["Name"])
                    except (ValueError, KeyError, IndexError, struct.error):
                        self.problems.append(f"a namespace below {path} is not readable")
        return out

    def consumer_classes(self):
        """{class name: {namespace hash: layout}} of every class derived from __EventConsumer, also through other
        classes. The same class can have more properties in one namespace than in another."""
        defs = {}
        for head, leaves in self.children.items():
            for leaf in leaves:
                if leaf.startswith("CD_"):
                    try:
                        rec = self.record(leaf)[0]
                        n = struct.unpack_from("<I", rec)[0]
                        defs.setdefault(rec[4:4 + 2 * n].decode("utf-16-le").lower(), []).append((head[3:], rec))
                    except (ValueError, IndexError, struct.error):
                        continue
        out, todo = {}, [(CONSUMER, None, layout(BASE))]
        while todo:
            parent, space, props = todo.pop()
            for ns, rec in defs.get(parent.lower(), []):
                if space not in (None, ns):
                    continue
                try:
                    name, _, own = parse_class(rec)
                except (ValueError, IndexError, struct.error):
                    continue
                if ns not in out.setdefault(name, {}):
                    out[name][ns] = sorted({p[0]: p for p in props + own}.values(), key=lambda p: p[2])
                    todo.append((name, ns, out[name][ns]))
        return out


def action(cls, p):
    """What the consumer does, in one line."""
    if cls == "CommandLineEventConsumer":
        exe, cmd = p.get("ExecutablePath"), p.get("CommandLineTemplate")
        return f"{exe} ({cmd})" if exe and cmd else exe or cmd or ""
    if cls == "ActiveScriptEventConsumer":
        return p.get("ScriptText") or p.get("ScriptFilename") or ""
    if cls == "LogFileEventConsumer":
        return f"writes to {p.get('Filename', '')}: {p.get('Text', '')}"
    if cls == "NTEventLogEventConsumer":
        return f"writes an event as {p.get('SourceName', '')}"
    if cls == "SMTPEventConsumer":
        return f"mails {p.get('ToLine', '')} through {p.get('SMTPServer', '')}: {p.get('Message', '')}"
    return "; ".join(f"{k}={v}" for k, v in p.items() if isinstance(v, str) and k not in ("Name", "MachineName"))


def details(p):
    skip = {"Name", "CreatorSID", "Query", "EventNamespace", "Filter", "Consumer", "CommandLineTemplate", "ScriptText"}
    return "; ".join(f"{k}={v}" for k, v in p.items() if k not in skip and not isinstance(v, bytes))


def ref(path):
    m = REF_RE.search(path or "")
    return (m.group(1), re.sub(r"\\(.)", r"\1", m.group(2) if m.group(2) is not None else m.group(3))) if m else ("", path or "")


def objects(repo):
    """Live and leftover filters, consumers and bindings: [(status, namespace, class, written, properties)]."""
    layouts = {k: {"": layout(v)} for k, v in LAYOUTS.items()}
    for cls, versions in repo.consumer_classes().items():
        layouts.setdefault(cls, {}).update(versions)

    def parse(rec, cls, ns=""):
        """The layout of the object's own namespace first, then every other known version of the class."""
        versions = sorted(layouts[cls].items(), key=lambda v: v[0] != ns)
        for i, (_, props) in enumerate(versions):
            try:
                return parse_instance(rec, props)
            except (ValueError, IndexError, struct.error):
                if i == len(versions) - 1:
                    raise

    spaces = repo.namespaces()
    by_hash = {digest(c): c for c in layouts}
    live, places = [], set()
    for head, leaves in repo.children.items():
        ns, _, cls = head.partition("\\CI_")
        if cls not in by_hash:
            continue
        for leaf in leaves:
            if not leaf.startswith("IL_"):
                continue
            try:
                rec, off = repo.record(leaf)
                places.add(off)
                name, written, props = parse(rec, by_hash[cls], ns[3:])
                live.append(("active", spaces.get(ns[3:], ns), name, written, props))
            except (ValueError, IndexError, struct.error) as e:
                repo.problems.append(f"a {by_hash[cls]} object is not readable: {e}")
    known = {(c, repr(sorted(p.items()))) for _, _, c, _, p in live}
    old = {}
    for h, cls in by_hash.items():
        needle = h.encode("utf-16-le")
        o = repo.objects.find(needle)
        while o >= 0:
            if o not in places:
                try:
                    name, written, props = parse(repo.objects[o:o + 0x10000], cls)
                    key = (name, repr(sorted(props.items())))
                    if name == cls and key not in known and (key not in old or old[key][3] < written):
                        old[key] = ("leftover", "", name, written, props)
                except (ValueError, IndexError, struct.error):
                    pass   # a class name in another place, or an object whose space was reused
            o = repo.objects.find(needle, o + 1)
    return live + list(old.values())


def rows(objs):
    """Join bindings with their filter and consumer."""
    filters, consumers, out, used = {}, {}, [], set()
    for o in sorted(objs, key=lambda x: x[0] != "active"):   # active objects win over leftovers of the same name
        st, ns, cls, _, p = o
        name = str(p.get("Name", ""))
        if cls == FILTER:
            filters.setdefault((ns, name.lower()), o)
            filters.setdefault(("", name.lower()), o)
        elif cls != BINDING:
            consumers.setdefault((ns, cls.lower(), name.lower()), o)
            consumers.setdefault(("", cls.lower(), name.lower()), o)

    def row(status, kind, written, ns, cls, cname, f, c, fname, by):
        fp, cp = f[4] if f else {}, c[4] if c else {}
        default = (cls, cname, fname, fp.get("Query")) == (
            "NTEventLogEventConsumer", "SCM Event Log Consumer", "SCM Event Log Filter", "select * from MSFT_SCMEventLogEvent")
        out.append([ft(written), status, kind, cls, cname, action(cls, cp) if c else "", fname, fp.get("Query", ""),
                    fp.get("EventNamespace", ""), ns, by, "true" if default else "false",
                    "; ".join(x for x in (details(cp), details(fp)) if x)])

    for st, ns, cls, written, p in objs:
        if cls != BINDING:
            continue
        ccls, cname = ref(p.get("Consumer"))
        _, fname = ref(p.get("Filter"))
        f = filters.get((ns, fname.lower())) or filters.get(("", fname.lower()))
        c = consumers.get((ns, ccls.lower(), cname.lower())) or consumers.get(("", ccls.lower(), cname.lower()))
        used.update(id(x) for x in (f, c) if x)
        by = sid(p.get("CreatorSID") or (c[4].get("CreatorSID") if c else None) or b"")
        missing = [n for n, x in (("filter", f), ("consumer", c)) if not x]
        row(st, "binding" + (f" ({' and '.join(missing)} missing)" if missing else ""), written, ns, ccls, cname, f, c, fname, by)
    for o in objs:
        st, ns, cls, written, p = o
        if cls == BINDING or id(o) in used:
            continue
        name, by = str(p.get("Name", "")), sid(p.get("CreatorSID") or b"")
        if cls == FILTER:
            row(st, "filter without binding", written, ns, "", "", o, None, name, by)
        else:
            row(st, "consumer without binding", written, ns, cls, name, None, o, "", by)
    return sorted(out, key=lambda r: (r[1] != "active", r[0]))


def read(folder):
    """(rows, problems) of one Repository folder."""
    names = {p.name.upper(): p for p in folder.iterdir() if p.is_file()}
    missing = [n for n in ("OBJECTS.DATA", "INDEX.BTR") if n not in names]
    if missing:
        return [], [f"{' and '.join(missing)} not collected"]
    repo = Repository(folder, names)
    found = rows(objects(repo))
    return found, sorted(set(repo.problems))
