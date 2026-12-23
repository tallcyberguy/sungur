"""Windows parsers: BITS jobs, WMI subscriptions, $LogFile. All data here is built by the test.
python -m unittest tests.test_windows"""
import os
import struct
import tempfile
import types
import unittest
from pathlib import Path

import duckdb
import yaml

os.environ.setdefault("SUNGUR_DATA", tempfile.mkdtemp(prefix="sungur-win-"))
from app.pipeline import Ctx, bits, gaps, logfile_stage as lf, wmi  # noqa: E402

T0 = 134_000_000_000_000_000   # a FILETIME in 2025
SEC = 10_000_000
SID = struct.pack("<BB6s2I", 1, 2, b"\0\0\0\0\0\x05", 32, 544)


# ---------------- BITS ----------------

def utf(s):
    s = s + "\0"
    return struct.pack("<I", len(s)) + s.encode("utf-16-le")


def job(jid, name="Job", files=(), state=3, notify="", args="", modified=T0, tool="C:\\Windows\\System32\\bitsadmin.exe"):
    b = bits.JOB_ID + struct.pack("<4I", 0, 2, state, 0) + jid
    b += b"".join(utf(s) for s in (name, "", notify, args, "S-1-5-18")) + b"\x03\0\0\0" + bytes(40)
    b += bits.LIST_ID + struct.pack("<I", len(files)) + b"".join(files) + bits.LIST_ID
    b += struct.pack("<4I4Q", 0, 0, 600, 1209600, T0, modified, T0, T0 + SEC if state == 6 else 0)
    return b + bytes(50) + utf(tool) + bytes(8) + bits.JOB_ID


def xfer(url="http://203.0.113.9/a.bin", dest="C:\\Temp\\a.bin", total=2 ** 64 - 1):
    return bits.FILE_ID + utf(dest) + utf(url) + utf("C:\\Temp\\BIT1.tmp") + struct.pack("<QQ", 7, total) + bytes(20) + bits.FILE_ID


def lv_page(tree, items, size=16384, flags=2, prefix=b""):
    """An ESE long value leaf page. items: [(key, data, tag flags)]."""
    large = size > 8192
    head = 80 if large else 40
    page = bytearray(size)
    struct.pack_into("<I", page, 24, tree)
    struct.pack_into("<H", page, 34, len(items) + 1)
    struct.pack_into("<I", page, 36, flags)
    struct.pack_into("<HH", page, size - 4, len(prefix), 0)
    page[head:head + len(prefix)] = prefix
    o = len(prefix)
    for t, (key, data, f) in enumerate(items, 2):
        if f & 4:
            n = os.path.commonprefix([key, prefix]).__len__()
            v = struct.pack("<HH", n | (f << 13 if large else 0), len(key) - n) + key[n:] + data
        else:
            v = struct.pack("<H", len(key) | (f << 13 if large else 0)) + key + data
        page[head + o:head + o + len(v)] = v
        struct.pack_into("<HH", page, size - 4 * t, len(v), o | (0 if large else f << 13))
        o += len(v)
    return bytes(page)


def database(pages, size=16384, state=3):
    head = bytearray(2 * size)
    struct.pack_into("<I", head, 52, state)
    struct.pack_into("<I", head, 236, size)
    return bytes(head) + b"".join(pages)


class Bits(unittest.TestCase):
    A, B, F = b"A" * 16, b"B" * 16, b"F" * 16

    def test_job(self):
        j = bits.parse_job(job(self.A, "Upd", [self.F], 6, "C:\\x.exe", "x.exe -q"))
        self.assertEqual((j["name"], j["state"], j["notify_program"], j["notify_arguments"], j["owner_sid"]),
                         ("Upd", "transferred", "C:\\x.exe", "x.exe -q", "S-1-5-18"))
        self.assertEqual((j["files"], j["created"], j["completed"]), ([self.F], T0, T0 + SEC))
        self.assertEqual(j["created_by"], "C:\\Windows\\System32\\bitsadmin.exe")

    def test_broken_job(self):
        good = job(self.A, files=[self.F])
        for bad in (good[:120], good[:40], b"", bits.JOB_ID + b"\xff" * 300):
            with self.assertRaises((ValueError, struct.error)):
                bits.parse_job(bad)

    def test_file(self):
        f = bits.parse_file(xfer())
        self.assertEqual((f["url"], f["dest"], f["done"], f["total"]), ("http://203.0.113.9/a.bin", "C:\\Temp\\a.bin", 7, None))
        self.assertEqual(bits.parse_file(xfer(total=9))["total"], 9)

    def test_long_values(self):
        big = os.urandom(9000)
        for width, size in ((8, 16384), (4, 4096)):
            lid = (0x80000000_80000001 if width == 8 else 5).to_bytes(width, "big")
            gone = (99).to_bytes(width, "big")
            part = 3000 if size == 16384 else 1500
            items = [(lid, struct.pack("<II", 1, len(big)), 0)]
            chunks = [(lid + i.to_bytes(4, "big"), big[i:i + part], 4 if i else 0) for i in range(0, len(big), part)]
            per = 2
            pages = [lv_page(7, items, size, prefix=lid)]
            pages += [lv_page(7, chunks[i:i + per], size, prefix=lid) for i in range(0, len(chunks), per)]
            pages.append(lv_page(7, [(gone + bytes(4), b"deleted", 2)], size))
            pages.append(lv_page(8, [(lid + bytes(4), b"other table", 0)], size))
            got = bits.long_values(database(pages, size), 7, width)
            self.assertEqual(got, {int.from_bytes(lid, "big"): big})

    def test_leftovers(self):
        """A live job, an older copy of a removed one, and its newer copy with the file."""
        page = bytearray(16384)
        blob = job(self.B, "Old", [self.F], 0) + bytes(30) + job(self.B, "Gone", [self.F], 6, modified=T0 + SEC)
        blob += job(self.A, "Live") + self.F + bytes(6) + xfer()
        page[100:100 + len(blob)] = blob
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "qmgr.db"
            p.write_bytes(database([bytes(page)], state=2))
            old, bits.live_rows = bits.live_rows, lambda *_: (({self.A: job(self.A, "Live")}, 0), ({}, 0))
            try:
                rows, problems = bits.read(p)
            finally:
                bits.live_rows = old
        self.assertEqual([(r[3], r[4], r[7]) for r in rows],
                         [("in queue", "Live", ""), ("leftover", "Gone", "http://203.0.113.9/a.bin")])
        self.assertEqual(len(rows[0]) + 2, len(bits.COLUMNS))
        self.assertIn("had it open", problems[0])

    def test_unreadable_tables(self):
        page = bytearray(16384)
        blob = job(self.A, "Found")
        page[100:100 + len(blob)] = blob
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "qmgr.db"
            p.write_bytes(database([bytes(page)]))
            rows, problems = bits.read(p)   # not a real ESE file
        self.assertEqual([(r[3], r[4]) for r in rows], [("leftover", "Found")])
        self.assertIn("only recovered data", problems[0])


# ---------------- WMI ----------------

class Heap:
    def __init__(self):
        self.b = b""

    def raw(self, v):
        o = len(self.b)
        self.b += v
        return o

    def text(self, s):
        try:
            return self.raw(b"\0" + s.encode("latin1") + b"\0")
        except UnicodeEncodeError:
            return self.raw(b"\x01" + s.encode("utf-16-le") + b"\0\0")


def instance(cls, props, values, written=T0):
    lay, h = wmi.layout(props), Heap()
    name = h.text(cls)
    state, toc = bytearray((2 * len(lay) + 7) // 8), bytearray(sum(wmi.width(t) for _, t, _, _ in lay))
    for n, t, i, off in lay:
        if n not in values:
            state[i // 4] |= 3 << (2 * (i % 4))
            continue
        v = values[n]
        if isinstance(v, str):
            v = h.text(v)
        elif isinstance(v, bytes):
            v = h.raw(struct.pack("<I", len(v)) + v)
        toc[off:off + wmi.width(t)] = v.to_bytes(wmi.width(t), "little")
    body = bytes(state) + bytes(toc) + struct.pack("<IB", 4, 1) + struct.pack("<I", len(h.b) | 0x80000000) + h.b
    return wmi.digest(cls).encode("utf-16-le") + struct.pack("<QQIBI", written, T0, 9 + len(body), 0, name) + body


def class_def(cls, parent, props, first=0, offset=0):
    h, refs = Heap(), b""
    name = h.text(cls)
    for i, (n, t) in enumerate(props):
        at = h.text(n)
        refs += struct.pack("<II", at, h.raw(struct.pack("<IHII", t, first + i, offset, 2)))
        offset += wmi.width(t)
    par = (parent + "\0").encode("utf-16-le")[:2 * len(parent)]
    body = struct.pack("<II", name, 3) + struct.pack("<I", 4) + struct.pack("<I", 4) + struct.pack("<I", len(props)) + refs
    body += b"\xff" * 3 + struct.pack("<I", len(h.b) | 0x80000000) + h.b
    return struct.pack("<I", len(parent)) + par + bytes(8) + struct.pack("<IB", 5 + len(body), 0) + body


def index_page(number, keys, kids=None):
    strings, defs, offs = [], [], []
    for k in keys:
        offs.append(len(defs))
        parts = k.split("\\")
        defs.append(len(parts))
        for p in parts:
            if p not in strings:
                strings.append(p)
            defs.append(strings.index(p))
    kids = kids or [wmi.NONE] * (len(keys) + 1)
    b = struct.pack("<5I", 0xACCC, number, 0, 0, len(keys)) + bytes(4 * len(keys)) + struct.pack(f"<{len(kids)}I", *kids)
    b += struct.pack(f"<{len(offs)}H", *offs) + struct.pack("<H", len(defs)) + struct.pack(f"<{len(defs)}H", *defs)
    pos, blob = [], b""
    for s in strings:
        pos.append(len(blob))
        blob += s.encode() + b"\0"
    b += struct.pack("<H", len(strings)) + struct.pack(f"<{len(pos) + 1}H", *pos, len(blob)) + blob
    assert len(b) <= wmi.PAGE
    return b.ljust(wmi.PAGE, b"\0")


def map_file(version, objects, index, root):
    out = b""
    for pages, r in ((objects, 0), (index, root)):
        out += struct.pack("<6I", 0xABCD, version, 1, 1, len(pages), len(pages))
        out += b"".join(struct.pack("<6I", p, 0, 0, r if not i else 0, 1, 3) for i, p in enumerate(pages))
        out += struct.pack("<III", 1, 9, 0xDCBA)
    return out


CMD, FIL, BIN = "CommandLineEventConsumer", wmi.FILTER, wmi.BINDING


def subscription(name, cls=CMD, props=None, values=None):
    return [(FIL, instance(FIL, wmi.LAYOUTS[FIL], {"Name": name + "F", "Query": "SELECT 1", "CreatorSID": SID,
                                                    "EventNamespace": "root\\cimv2", "QueryLanguage": "WQL"})),
            (cls, instance(cls, props or wmi.LAYOUTS[cls], {"Name": name, **(values or {"CommandLineTemplate": f"cmd /c {name}"})})),
            (BIN, instance(BIN, wmi.LAYOUTS[BIN], {"Filter": f'__EventFilter.Name="{name}F"', "Consumer": f'{cls}.Name="{name}"',
                                                    "CreatorSID": SID}, T0 + 5))]


def repository(folder, live, leftover=(), classes=(), ns="root\\subscription", stale_map=True):
    """A small repository: one object per page (or more pages when it is large)."""
    pages, keys, order = [], [], []

    def store(rec):
        rid = 1000 + len(pages)
        first = struct.pack("<4I", rid, 32, min(len(rec), wmi.PAGE - 32) if len(rec) <= wmi.PAGE - 32 else len(rec), 0) + bytes(16)
        chunks = [first + rec[:wmi.PAGE - 32]] + [rec[i:i + wmi.PAGE] for i in range(wmi.PAGE - 32, len(rec), wmi.PAGE)]
        logical = len(order)
        for c in reversed(chunks):   # physical order differs from logical order
            pages.append(c.ljust(wmi.PAGE, b"\0"))
        order.extend(range(len(pages) - 1, len(pages) - 1 - len(chunks), -1))
        return f"{logical}.{rid}.{len(rec)}"

    root, sub = wmi.digest("root"), wmi.digest(ns)
    keys.append(f"NS_{root}\\CI_{wmi.digest('__NAMESPACE')}\\IL_0.{store(instance('__NAMESPACE', [('Name', 8)], {'Name': ns.split(chr(92))[1]}))}")
    for i, (cls, rec) in enumerate(live):
        keys.append(f"NS_{sub}\\CI_{wmi.digest(cls)}\\IL_{i}.{store(rec)}")
    for name, rec in classes:
        keys.append(f"NS_{sub}\\CD_{wmi.digest(name)}.{store(rec)}")
    for _, rec in leftover:
        store(rec)
    keys.sort()
    half = len(keys) // 2
    index = index_page(1, keys[:half]) + index_page(2, keys[half + 1:]) + index_page(0, [keys[half]], [1, 2])
    (folder / "OBJECTS.DATA").write_bytes(b"".join(pages))
    (folder / "INDEX.BTR").write_bytes(index)
    (folder / "Mapping2.map").write_bytes(map_file(9, order, [2, 0, 1], 0))
    if stale_map:
        (folder / "MAPPING1.MAP").write_bytes(map_file(3, [0] * len(order), [0, 0, 0], 0))
        (folder / "MAPPING3.MAP").write_bytes(b"\0" * 50)


class Wmi(unittest.TestCase):
    def read(self, *a, **k):
        with tempfile.TemporaryDirectory() as d:
            repository(Path(d), *a, **k)
            rows, problems = wmi.read(Path(d))
        cols = list(wmi.COLUMNS)[1:-1]
        self.assertTrue(all(len(r) == len(cols) for r in rows))
        return [dict(zip(cols, r)) for r in rows], problems

    def test_active_and_leftover(self):
        rows, problems = self.read(subscription("Live"), subscription("Gone"))
        self.assertEqual([(r["status"], r["kind"], r["consumer_name"], r["action"], r["filter_name"]) for r in rows],
                         [("active", "binding", "Live", "cmd /c Live", "LiveF"), ("leftover", "binding", "Gone", "cmd /c Gone", "GoneF")])
        self.assertEqual((rows[0]["namespace"], rows[0]["creator_sid"], rows[0]["query"]), ("root\\subscription", "S-1-5-32-544", "SELECT 1"))
        self.assertEqual(len(problems), 1)   # only the broken MAPPING3.MAP
        self.assertIn("MAPPING3", problems[0])

    def test_large_and_unicode_script(self):
        script = "' \u015fifre\n" + "x = 1\n" * 3000
        rows, _ = self.read(subscription("S", "ActiveScriptEventConsumer", values={"ScriptText": script, "ScriptingEngine": "VBScript"}))
        self.assertEqual(rows[0]["action"], script)
        self.assertIn("ScriptingEngine=VBScript", rows[0]["details"])

    def test_custom_consumer_class(self):
        own = [("Name", 8), ("Payload", 8)]
        lay = wmi.BASE + own
        rows, _ = self.read(subscription("C", "MyConsumer", lay, {"Payload": "calc.exe"}),
                            classes=[("MyConsumer", class_def("MyConsumer", "__EventConsumer", own, 3, 12))])
        self.assertEqual((rows[0]["consumer_class"], rows[0]["action"]), ("MyConsumer", "Payload=calc.exe"))

    def test_other_class_version(self):
        """A namespace whose class has one property less than the layout Windows ships."""
        short = wmi.LAYOUTS["ActiveScriptEventConsumer"][:-1]
        rows, _ = self.read(subscription("V", "ActiveScriptEventConsumer", short, {"ScriptText": "x"}),
                            classes=[("ActiveScriptEventConsumer", class_def("ActiveScriptEventConsumer", "__EventConsumer", short[3:], 3, 12))])
        self.assertEqual(rows[0]["action"], "x")

    def test_without_binding(self):
        fil, con, _ = subscription("Half")
        rows, _ = self.read([fil, con])
        self.assertEqual({r["kind"] for r in rows}, {"filter without binding", "consumer without binding"})
        rows, _ = self.read([subscription("Half")[2]])
        self.assertEqual(rows[0]["kind"], "binding (filter and consumer missing)")

    def test_windows_default(self):
        live = subscription("SCM Event Log ", "NTEventLogEventConsumer", values={"SourceName": "Service Control Manager"})
        self.assertEqual(self.read(live)[0][0]["windows_default"], "false")   # same style of name, other query

    def test_missing_files(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "OBJECTS.DATA").write_bytes(b"")
            self.assertEqual(wmi.read(Path(d)), ([], ["INDEX.BTR not collected"]))

    def test_reference(self):
        self.assertEqual(wmi.ref('\\\\.\\root\\subscription:CommandLineEventConsumer.Name="a \\"b\\""'), (CMD, 'a "b"'))


# ---------------- $LogFile ----------------

BITS_ = 40
MASK = (1 << (64 - BITS_)) - 1


def fname(name, parent=(40, 1), created=T0, folder=False, space=1):
    n = name.encode("utf-16-le")
    return struct.pack("<7QII", parent[0] | parent[1] << 48, created, created, created, created, 0, 0,
                       0x10000000 if folder else 0x20, 0) + bytes([len(name), space]) + n


def entry(ref, name, **k):
    fn = fname(name, **k)
    return struct.pack("<QHHI", ref[0] | ref[1] << 48, (16 + len(fn) + 7) & ~7, len(fn), 0) + fn


def frs(num, seq, *names, base=0):
    attrs = b""
    for n in names:
        size = (24 + len(n) + 7) & ~7
        attrs += (struct.pack("<IIBBHHHIHH", 0x30, size, 0, 0, 24, 0, 0, len(n), 24, 0) + n).ljust(size, b"\0")
    b = b"FILE" + struct.pack("<HHQHHHHIIQHHI", 48, 3, 0, seq, 1, 56, 1, 0, 1024, base, 1, 0, num)
    return b.ljust(56, b"\0") + attrs + b"\xff\xff\xff\xff" + bytes(4)


def usn(ref, t, name="x"):
    n = name.encode("utf-16-le")
    size = (60 + len(n) + 7) & ~7
    return (struct.pack("<IHHQQqqIIIIHH", size, 2, 0, ref[0] | ref[1] << 48, 5, 0, t, 0x100, 0, 0, 0x20, len(n), 60) + n).ljust(size, b"\0")


def op(redo, undo=0, rd=b"", ud=b"", num=0, rec=0, attr=0):
    ro, uo = 40, 40 + ((len(rd) + 7) & ~7)
    b = struct.pack("<12HQ", redo, undo, ro, len(rd), uo if ud else ro, len(ud), 0, 1, rec, attr, num % 4 * 2, 0, num // 4)
    return b.ljust(40, b"\0") + rd.ljust(uo - ro, b"\0") + ud


def logfile(ops, major=2, pages=48, start=None, lap=1, tail=False, torn=()):
    """ops: [(transaction, client data)]. Writes them one after another from page `start`."""
    first = 34 if major >= 2 else 4
    buf = [bytearray(lf.PAGE) for _ in range(pages)]
    last = {}
    pg, o = start or first, lf.DATA
    for tx, body in ops:
        if lf.PAGE - o < 0x30:
            pg, o = pg + 1, lf.DATA
        if pg >= pages:
            pg, lap = first, lap + 1
        lsn = (lap << (64 - BITS_)) | (pg * lf.PAGE + o) >> 3
        rec = struct.pack("<QQQIHHIIHHHH", lsn, 0, 0, len(body), 0, 0, 1, tx, 0, 0, 0, 0) + body
        rec = rec.ljust((len(rec) + 7) & ~7, b"\0")
        last[pg] = lsn
        while rec:
            n = min(len(rec), lf.PAGE - o)
            buf[pg][o:o + n] = rec[:n]
            rec, o = rec[n:], o + n
            if rec or o >= lf.PAGE:
                pg, o = pg + 1, lf.DATA
                if pg >= pages:
                    pg, lap = first, lap + 1
                if rec:
                    last[pg] = lsn
    for i, p in enumerate(buf[2:], 2):
        p[:4] = b"RCRD"
        struct.pack_into("<HH", p, 4, 0x28, 9)
        struct.pack_into("<Q", p, 8, last.get(i, 0))
        struct.pack_into("<H", p, 0x28, 0x55)
        for k in range(1, 9):
            p[0x28 + 2 * k:0x2A + 2 * k] = p[k * 512 - 2:k * 512]
            p[k * 512 - 2:k * 512] = b"\x55\0"
    if tail:   # the newest page only exists as a copy in the first pages
        newest = max(last, key=last.get)
        buf[5], buf[newest] = buf[newest], bytearray(lf.PAGE)
    for i in torn:
        buf[i][510:512] = b"\0\0"
        buf[i][:4] = b"BAAD"
    for i, lsn in ((0, 5), (1, 3)):
        buf[i][:4] = b"RSTR"
        struct.pack_into("<IIHhh", buf[i], 16, lf.PAGE, lf.PAGE, 48, 0, major)
        struct.pack_into("<QHHHHI", buf[i], 48, lsn, 1, 0, 0, 0, BITS_ if i == 0 else 20)
    return b"".join(buf)


END = op(27, 1)


def story():
    """Create a.txt, rename it to b.txt, set its creation time back, delete it."""
    r = (101, 7)
    si = lambda *t: struct.pack(f"<{len(t)}Q", *t)  # noqa: E731
    return [
        (1, op(14, 15, entry(r, "a.txt"))), (1, op(2, 0, frs(101, 7, fname("A~1.TXT", space=2), fname("a.txt")), num=101)),
        (1, op(8, 0, usn(r, T0))), (1, END),
        (1, op(15, 14, b"", entry(r, "a.txt"))), (1, op(14, 15, entry(r, "b.txt"))), (1, op(8, 0, usn(r, T0 + SEC))), (1, END),
        (1, op(7, 7, si(T0 - 9 * 10 ** 15, T0, T0 + 2 * SEC), si(T0, T0, T0 + SEC), num=101, rec=0x38, attr=0x18)), (1, END),
        (1, op(13, 12, b"", entry(r, "b.txt"))), (1, op(3, 2, num=101)), (1, op(8, 0, usn(r, T0 + 3 * SEC))), (1, END),
        (1, op(3, 2, num=101)), (1, END),   # freed again: no second delete
    ]


class LogFile(unittest.TestCase):
    def run_ops(self, ops, **k):
        recs, torn = lf.records(logfile(ops, **k))
        return list(lf.changes(recs)), torn

    def check_story(self, got):
        self.assertEqual([(c["action"], c["fn"]["name"], c["old"] and c["old"]["name"], c["entry"], c["seq"]) for c in got],
                         [("create", "a.txt", None, 101, 7), ("rename", "b.txt", "a.txt", 101, 7),
                          ("timestamps set", "b.txt", None, 101, 7), ("delete", "b.txt", None, 101, 7)])

    def test_story(self):
        for major in (1, 2):
            got, _ = self.run_ops(story(), major=major)
            self.check_story(got)
            self.assertEqual([(c["time"], c["source"]) for c in got],
                             [(T0, "record"), (T0 + SEC, "record"), (T0 + 2 * SEC, "nearest"), (T0 + 3 * SEC, "record")])
            self.assertEqual(got[2]["times"], (T0, T0 - 9 * 10 ** 15, T0, T0))

    def test_ring_and_page_breaks(self):
        """Long filler records push the story over page ends and the end of the file."""
        ops = []
        for x in story():
            ops += [(9, op(8, 0, os.urandom(1500))), x]
        self.check_story(self.run_ops(ops, start=46)[0])

    def test_newest_page_only_as_copy(self):
        self.check_story(self.run_ops(story(), tail=True)[0])

    def test_torn_page(self):
        got, torn = self.run_ops(story(), torn=[34])
        self.assertEqual((got, torn), ([], 1))

    def test_interleaved_transactions(self):
        a, b = (101, 1), (102, 1)
        got, _ = self.run_ops([(1, op(15, 14, b"", entry(a, "a"))), (2, op(15, 14, b"", entry(b, "b"))),
                               (1, op(14, 15, entry(a, "a2"))), (2, op(14, 15, entry(b, "b2", parent=(41, 1)))), (2, END), (1, END)])
        self.assertEqual([(c["action"], c["old"]["name"], c["fn"]["name"]) for c in got], [("move", "b", "b2"), ("rename", "a", "a2")])

    def test_index_reorganisation_is_no_change(self):
        r = (101, 1)
        self.assertEqual(self.run_ops([(1, op(15, 14, b"", entry(r, "a"))), (1, op(12, 13, entry(r, "a"))), (1, END)])[0], [])

    def test_noise(self):
        """Normal writes, other indexes, extension records and garbage give no rows."""
        si = struct.pack("<3Q", T0, T0 + SEC, T0 + SEC)
        ops = [(1, op(7, 7, si, struct.pack("<3Q", T0, T0, T0), num=5, rec=0x38, attr=0x18)),
               (1, op(14, 15, os.urandom(90))), (1, op(2, 0, frs(103, 1, fname("x"), base=77), num=103)),
               (1, op(2, 0, b"FILE" + b"\xff" * 20)), (1, op(8, 0, os.urandom(88))), (1, END)]
        self.assertEqual(self.run_ops(ops)[0], [])

    def test_not_a_log(self):
        for bad in (b"", b"\0" * 20000):
            with self.assertRaises(ValueError):
                lf.records(bad)

    def test_usn_v3(self):
        n = "x".encode("utf-16-le")
        b = struct.pack("<IHH16s16sqqIIIIHH", 80, 3, 0, (9 | 2 << 48).to_bytes(16, "little"), bytes(16), 0, T0, 1, 0, 0, 0, 2, 76) + n + bytes(2)
        self.assertEqual(lf.usn_times(b), [(9, 2, T0)])


class Stage(unittest.TestCase):
    """The tables, the timeline and the rules, on a small collection."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.ctx = types.SimpleNamespace(
            fs=base / "fs", ntfs=base / "ntfs", parsed=base, con=duckdb.connect(), nodes=[], runs=[], warnings=[], stage="",
            log=lambda *a, **k: None)
        for n in ("add_node", "add_run", "load_csv"):
            setattr(self.ctx, n, types.MethodType(getattr(Ctx, n), self.ctx))
        self.repo = base / "fs/C/Windows/System32/wbem/Repository"
        self.bits = base / "fs/C/ProgramData/Microsoft/Network/Downloader"
        for d in (self.repo, self.bits, base / "ntfs/C"):
            d.mkdir(parents=True)
        self.ctx.con.execute("CREATE TABLE timeline(ts TIMESTAMP, ts_desc VARCHAR, node VARCHAR, row_id BIGINT)")

    def tearDown(self):
        self.ctx.con.close()
        self.tmp.cleanup()

    def rules(self):
        """{rule id: number of hits}"""
        f = Path(__file__).parent.parent / "app/rules/windows_gaps.yaml"
        tables = {n["id"]: n["table"] for n in self.ctx.nodes}
        return {r["id"]: len(self.ctx.con.execute(f"SELECT row_id, {r['time']}, {r['summary']} FROM {tables[r['node']]} WHERE {r['where']}").fetchall())
                for r in yaml.safe_load(f.read_text()) if tables.get(r["node"])}

    def test_logfile(self):
        r, day = (103, 1), 864 * 10 ** 9
        exe = [(1, op(14, 15, entry(r, "x.exe"))), (1, op(2, 0, frs(103, 1, fname("x.exe")), num=103)), (1, END),
               (1, op(7, 7, struct.pack("<3Q", T0 - 9 * day, T0, T0), struct.pack("<3Q", T0, T0, T0), num=103, rec=0x38, attr=0x18)), (1, END)]
        (self.ctx.ntfs / "C/$LogFile").write_bytes(logfile(story() + exe))
        self.ctx.con.execute("CREATE TABLE mft_c(entry BIGINT, seq INTEGER, name VARCHAR, path VARCHAR, is_dir BOOLEAN)")
        self.ctx.con.execute("INSERT INTO mft_c VALUES (40, 1, 'Temp', 'C:\\Temp', true)")
        lf.run(self.ctx)
        got = self.ctx.con.execute("SELECT action, full_path, old_path FROM logfile_c ORDER BY row_id").fetchall()
        self.assertEqual(got[1], ("rename", "C:\\Temp\\b.txt", "C:\\Temp\\a.txt"))
        self.assertEqual(self.ctx.con.execute("SELECT count(*) FROM timeline").fetchone()[0], 6)
        self.assertEqual(self.rules(), {"tv-logfile-timestomp": 1})   # x.exe, not b.txt

    def test_logfile_not_readable(self):
        (self.ctx.ntfs / "C/$LogFile").write_bytes(b"\0" * 9000)
        lf.run(self.ctx)
        self.assertEqual(self.ctx.nodes[0]["status"], "empty")
        self.assertTrue(self.ctx.warnings)

    def test_wmi_and_bits(self):
        script = subscription("Scr", "ActiveScriptEventConsumer", values={"ScriptText": "x"})
        log = subscription("Log", "LogFileEventConsumer", values={"Filename": "C:\\l.txt", "Text": "t"})
        repository(self.repo, subscription("Live") + script + log, subscription("Gone"), stale_map=False)
        page = bytearray(16384)
        blob = job(b"A" * 16, "J", [b"F" * 16], notify="C:\\x.exe") + b"F" * 16 + bytes(6) + xfer()
        page[100:100 + len(blob)] = blob
        (self.bits / "qmgr.db").write_bytes(database([bytes(page)]))
        self.ctx.con.execute(f"CREATE TABLE {gaps.EVTX}(channel VARCHAR, event_identifier VARCHAR, event_data VARCHAR, \"Creation Time\" TIMESTAMP)")
        for name, day in (("Live", "2020-01-01"), ("Live", "2030-01-01"), ("Live", "2030-01-02"), ("Live2", "2029-01-01")):
            self.ctx.con.execute(f"INSERT INTO {gaps.EVTX} VALUES ('Microsoft-Windows-WMI-Activity/Operational', '5861', ?, ?)",
                                 ['{"CONSUMER": "CommandLineEventConsumer=\\"%s\\""}' % name, f"{day} 10:00:00"])
        gaps.wmi_persistence(self.ctx)
        gaps.bits_jobs(self.ctx)
        self.assertEqual(self.ctx.con.execute(
            'SELECT consumer_name, CAST("Registered Time" AS VARCHAR) FROM g_wmi_persistence WHERE "Registered Time" IS NOT NULL').fetchall(),
            [("Live", "2030-01-01 10:00:00")])
        cols = [r[0] for r in self.ctx.con.execute("DESCRIBE g_wmi_persistence").fetchall()]
        self.assertEqual((cols[:4], len(cols)), (["row_id", "Registered Time", "status", "consumer_name"], len(wmi.COLUMNS) + 1))
        self.assertEqual(self.rules(), {"tv-wmi-consumer-exec": 2, "tv-wmi-consumer-other": 1, "tv-wmi-consumer-removed": 1,
                                        "tv-bits-notify-command": 1, "tv-bits-raw-ip": 1, "tv-bits-script-host": 1})
        self.assertEqual(self.ctx.con.execute("SELECT ts_desc, count(*) FROM timeline GROUP BY 1 ORDER BY 1").fetchall(),
                         [("BITS job Creation Time", 1), ("WMI subscription registered", 1)])

    def test_nothing_collected(self):
        self.repo.rmdir()
        self.assertEqual((gaps.wmi_persistence(self.ctx), gaps.bits_jobs(self.ctx), lf.run(self.ctx)), ("", "", "no $LogFile collected"))
        self.assertEqual(self.ctx.nodes, [])

    def test_old_bits_format(self):
        (self.bits / "qmgr0.dat").write_bytes(b"x")
        gaps.bits_jobs(self.ctx)
        self.assertIn("older qmgr0.dat", self.ctx.warnings[0])


if __name__ == "__main__":
    unittest.main()
