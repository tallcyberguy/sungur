"""Stage: NTFS transaction log ($LogFile): files created, deleted, renamed and re-dated.

Why own code: Plaso has no $LogFile parser and dfir_ntfs is GPL-3.0. The log is a ring of 4 KB pages with redo / undo
records. A record's log sequence number (LSN) also encodes its position in the file, so every record is checked
against the place it was found at; log versions 1.1 and 2.0 (Windows 8 and later) are read.

The log covers less time than the USN journal, often only minutes or hours, but it keeps what the journal does not:
the old and new timestamps of a file, and the old and new name of a rename in one place.

Table `logfile_<drive>`: one row per change.
  action       create / delete / rename / move / link added / link removed / timestamps set
  time_source  record (USN record or creation time inside the same transaction) / nearest (the last time written to the
               log before this change: the log has no time of its own)
"""
import csv
import struct
import time

from . import columns_first, qi, slug
from .bits import ft
from .usn_stage import folder_paths

PAGE = 4096
DATA = 0x40   # first record of a page
COLUMNS = {"row_id": "BIGINT", "Event Time": "TIMESTAMP", "time_source": "VARCHAR", "action": "VARCHAR",
           "name": "VARCHAR", "full_path": "VARCHAR", "old_path": "VARCHAR", "is_dir": "BOOLEAN",
           "old_created": "TIMESTAMP", "new_created": "TIMESTAMP", "old_modified": "TIMESTAMP",
           "new_modified": "TIMESTAMP", "entry": "BIGINT", "seq": "INTEGER", "lsn": "BIGINT", "path_source": "VARCHAR"}
SHOWN = ["Event Time", "action", "full_path", "old_path", "old_created", "new_created", "old_modified", "new_modified",
         "time_source"]
ADD, DROP = (12, 14), (13, 15)   # add / delete an index entry in the root / in an index block
LO, HI = 119600064000000000, 157766016000000000   # 1980 .. 2100, a plausible FILETIME


def fixed(p):
    """A log page with its update sequence applied, None when the page is torn or not a record page."""
    if p[:4] != b"RCRD":
        return None
    off, n = struct.unpack_from("<HH", p, 4)
    if n != 9 or off + 18 > PAGE:
        return None
    p = bytearray(p)
    for i in range(1, n):
        if p[i * 512 - 2:i * 512] != p[off:off + 2]:
            return None
        p[i * 512 - 2:i * 512] = p[off + 2 * i:off + 2 * i + 2]
    return bytes(p)


def restart(data):
    """(bits of the LSN that are a sequence number, major version) from the newer restart page."""
    best = None
    for o in (0, PAGE):
        if data[o:o + 4] != b"RSTR":
            continue
        area = struct.unpack_from("<H", data, o + 24)[0]
        major = struct.unpack_from("<h", data, o + 28)[0]
        lsn = struct.unpack_from("<Q", data, o + area)[0]
        bits = struct.unpack_from("<I", data, o + area + 16)[0]
        if 32 <= bits < 64 and (best is None or lsn > best[0]):
            best = (lsn, bits, major)
    if best is None:
        raise ValueError("no valid restart page")
    return best[1], best[2]


def records(data):
    """([(lsn, transaction, client data)] in log order, number of pages that could not be read)."""
    bits, major = restart(data)
    mask = (1 << (64 - bits)) - 1
    count = len(data) // PAGE
    first = 34 if major >= 2 else 4   # the pages before hold copies of the newest pages
    pages = [None, None] + [fixed(data[i * PAGE:(i + 1) * PAGE]) for i in range(2, count)]
    torn = sum(1 for i in range(first, count) if pages[i] is None and data[i * PAGE:i * PAGE + 4] == b"BAAD")
    for i in range(2, min(first, count)):   # newer than the page at its own place: not written there yet
        if pages[i]:
            lsn = struct.unpack_from("<Q", pages[i], 8)[0]
            home = ((lsn & mask) << 3) // PAGE
            if first <= home < count and (pages[home] is None or struct.unpack_from("<Q", pages[home], 8)[0] < lsn):
                pages[home] = pages[i]
    out = []
    for i in range(first, count):
        p = pages[i]
        if not p:
            continue
        o = DATA
        while o <= PAGE - 0x30:
            lsn = struct.unpack_from("<Q", p, o)[0]
            if not lsn or (lsn & mask) << 3 != i * PAGE + o:
                o += 8
                continue
            n, _, _, kind, tx = struct.unpack_from("<IHHII", p, o + 0x18)
            if n > 0x100000:
                o += 8
                continue
            body, j = p[o + 0x30:o + 0x30 + n], i
            while len(body) < n:   # goes on in the next page
                j = j + 1 if j + 1 < count else first
                if not pages[j] or struct.unpack_from("<Q", pages[j], 8)[0] < lsn:
                    break
                body += pages[j][DATA:DATA + n - len(body)]
            if kind == 1 and len(body) == n and n >= 0x20:
                out.append((lsn, tx, body))
            o += (0x30 + n + 7) & ~7
    out.sort(key=lambda r: r[0])
    return out, torn


def file_name(b, o=0):
    """$FILE_NAME content, or None when the bytes are not one."""
    if o + 66 > len(b):
        return None
    parent, c, m, x, a = struct.unpack_from("<5Q", b, o)
    flags = struct.unpack_from("<I", b, o + 56)[0]
    n, space = b[o + 64], b[o + 65]
    if not n or space > 3 or o + 66 + 2 * n > len(b) or not all(LO < t < HI for t in (c, m, x)):
        return None
    return {"parent": (parent & 0xFFFFFFFFFFFF, parent >> 48), "created": c, "modified": m, "dir": bool(flags & 0x10000000),
            "dos": space == 2, "name": b[o + 66:o + 66 + 2 * n].decode("utf-16-le", "replace")}


def index_entry(b):
    """((entry, sequence), $FILE_NAME) of a folder index entry, or None (other indexes have other keys)."""
    if len(b) < 16 + 66:
        return None
    r, _, klen = struct.unpack_from("<QHH", b)
    fn = file_name(b, 16)
    if not fn or klen != 66 + len(fn["name"].encode("utf-16-le")):
        return None
    return (r & 0xFFFFFFFFFFFF, r >> 48), fn


def file_record(b):
    """(entry, sequence, is folder, [names]) of a new file record, None for extension records and system noise."""
    if b[:4] != b"FILE" or len(b) < 0x30:
        return None
    seq, _, attr, flags, _, _, base = struct.unpack_from("<HHHHIIQ", b, 16)
    if base:
        return None
    names = []
    while attr + 24 <= len(b):
        t, n = struct.unpack_from("<II", b, attr)
        if t == 0xFFFFFFFF or n < 24 or n > len(b):
            break
        if t == 0x30:
            fn = file_name(b, attr + struct.unpack_from("<H", b, attr + 20)[0])
            if fn:
                names.append(fn)
        attr += n
    return struct.unpack_from("<I", b, 0x2C)[0], seq, bool(flags & 2), names


def usn_times(b):
    """[(entry, sequence, FILETIME)] when the bytes are USN journal records."""
    out, o = [], 0
    while o + 60 <= len(b):
        n, major = struct.unpack_from("<IH", b, o)
        if n < 60 or n % 8 or o + n > len(b) or major not in (2, 3):
            break
        r = struct.unpack_from("<Q", b, o + 8)[0]
        t, name_off = struct.unpack_from("<Q", b, o + (32 if major == 2 else 48))[0], 58 if major == 2 else 74
        if struct.unpack_from("<H", b, o + name_off)[0] != name_off + 2 or not LO < t < HI:
            break
        out.append((r & 0xFFFFFFFFFFFF, r >> 48, t))
        o += n
    return out


def unit(recs):
    """(cluster size, file record size): the pair that puts new file records at the entry number they carry."""
    seen = []
    for _, _, b in recs:
        if struct.unpack_from("<H", b)[0] == 2:
            ro, rl = struct.unpack_from("<HH", b, 4)
            d = b[ro:ro + rl]
            if d[:4] == b"FILE" and len(d) >= 0x30:
                block, vcn = struct.unpack_from("<H", b, 20)[0], struct.unpack_from("<Q", b, 24)[0]
                seen.append((block, vcn, *struct.unpack_from("<I", d, 0x2C), *struct.unpack_from("<I", d, 0x1C)))
                if len(seen) == 200:
                    break
    best = (0, 4096, 1024)
    for cluster in (4096, 512, 1024, 2048, 8192, 16384, 32768, 65536):
        hits = sum(1 for block, vcn, entry, size in seen if size and (vcn * cluster + block * 512) // size == entry)
        if hits > best[0]:
            best = (hits, cluster, seen[0][3])
    return best[1], best[2]


def changes(recs):
    """Yield one dict per file change, in log order."""
    cluster, size = unit(recs)
    clock, seqs, names = 0, {}, {}
    open_tx = {}

    def close(tx):
        """Turn the collected records of one transaction into changes."""
        for ref, (added, dropped) in tx["index"].items():
            keep = {(f["name"], f["parent"]) for f in added} & {(f["name"], f["parent"]) for f in dropped}
            tx["index"][ref] = ([f for f in added if (f["name"], f["parent"]) not in keep],   # moved inside the index
                                [f for f in dropped if (f["name"], f["parent"]) not in keep])
        for (entry, seq), (added, dropped) in tx["index"].items():
            new, old = (added or [None])[0], (dropped or [None])[0]
            if entry in tx["new"]:
                continue
            if entry in tx["gone"]:
                act = "delete" if old else None
                tx["gone"].discard(entry)
            elif new and old:
                act = "rename" if new["parent"] == old["parent"] else "move"
            else:
                act = "link added" if new else "link removed" if old else None
            if act:
                yield change(tx, act, entry, seq, new or old, old if new else None)
                if act == "delete":
                    names.pop(entry, None)   # a later transaction can free the same record again
        for entry, (seq, _, fns) in tx["new"].items():
            fn = next((f for f in fns if not f["dos"]), fns[0] if fns else None)
            if fn:
                c = change(tx, "create", entry, seq, fn)
                if c["source"] == "nearest" and abs(fn["created"] - c["time"]) < 600_000_000:
                    c["time"], c["source"] = fn["created"], "record"
                yield c
        for entry in tx["gone"]:   # its name was removed in an earlier transaction
            if entry in names:
                yield change(tx, "delete", entry, seqs.get(entry), names.pop(entry))
        for entry, times in tx["times"].items():
            c = change(tx, "timestamps set", entry, seqs.get(entry), names.get(entry))
            c["times"] = times
            yield c

    def change(tx, act, entry, seq, fn, old=None):
        t = tx["usn"].get(entry)
        return {"action": act, "entry": entry, "seq": seq, "fn": fn, "old": old, "lsn": tx["lsn"], "times": None,
                "time": t or tx["clock"], "source": "record" if t else "nearest"}

    for lsn, txid, b in recs:
        redo, undo, ro, rl, uo, ul = struct.unpack_from("<6H", b)
        tx = open_tx.get(txid)
        if redo == 27:   # end of the transaction
            if tx:
                tx["clock"] = tx["clock"] or clock
                yield from close(open_tx.pop(txid))
            continue
        record_off, attr_off, block, _, vcn = struct.unpack_from("<4HQ", b, 16)
        rd, ud = b[ro:ro + rl], b[uo:uo + ul]
        entry = (vcn * cluster + block * 512) // size
        found = None
        if redo in ADD:
            found = ("add", index_entry(rd))
        elif redo in DROP:
            found = ("drop", index_entry(ud))
        elif redo == 2:
            found = ("new", file_record(rd))
        elif redo == 3:
            found = ("gone", entry)
        elif redo == 7 and record_off == 0x38 and rl == ul and 0x18 <= attr_off < 0x38:   # $STANDARD_INFORMATION
            at = attr_off - 0x18
            old, new = bytearray(32), bytearray(32)
            old[at:at + len(ud)] = ud[:32 - at]
            new[at:at + len(rd)] = rd[:32 - at]
            o, n = struct.unpack("<4Q", old), struct.unpack("<4Q", new)
            born = at == 0 and rl >= 8 and o[0] != n[0] and all(LO < x < HI for x in (o[0], n[0]))
            back = at <= 8 and at + rl >= 16 and LO < n[1] < o[1] - 10_000_000 and o[1] < HI
            if at <= 16 and at + rl >= 24 and clock <= n[2] < clock + 36_000_000_000:   # record changed: the system clock
                clock = n[2]
            if born or back:
                whole = at <= 8 and at + rl >= 16
                found = ("times", (o[0] if at == 0 else 0, n[0] if at == 0 else 0, o[1] if whole else 0, n[1] if whole else 0))
        elif redo == 8:
            times = usn_times(rd)
            if times:
                clock = max(clock, times[-1][2])
                found = ("usn", times)
        if not found or found[1] is None:
            continue
        if tx is None:
            tx = open_tx[txid] = {"lsn": lsn, "clock": 0, "index": {}, "new": {}, "gone": set(), "times": {}, "usn": {}}
        kind, v = found
        if kind in ("add", "drop"):
            ref, fn = v
            seqs[ref[0]] = ref[1]
            if not fn["dos"]:
                tx["index"].setdefault(ref, ([], []))[kind == "drop"].append(fn)
                names[ref[0]] = fn
        elif kind == "new":
            tx["new"][v[0]] = v[1:]
            seqs[v[0]] = v[1]
            for fn in v[3]:
                if not fn["dos"]:
                    names[v[0]] = fn
        elif kind == "gone":
            tx["gone"].add(v)
        elif kind == "times":
            before = tx["times"].get(entry)
            tx["times"][entry] = (before[0] or v[0], v[1] or before[1], before[2] or v[2], v[3] or before[3]) if before else v
        else:
            for e, _, t in v:
                tx["usn"][e] = t
        if kind != "usn":
            tx["clock"] = clock
    for tx in open_tx.values():
        tx["clock"] = tx["clock"] or clock
        yield from close(tx)


def run(ctx):
    logs = sorted(ctx.ntfs.glob("*/$LogFile"))
    if not logs:
        return "no $LogFile collected"
    msgs = []
    for path in logs:
        drive = path.parent.name
        node = "logfile" if len(logs) == 1 else f"logfile_{slug(drive)}"
        label = "Transaction log ($LogFile)" if len(logs) == 1 else f"Transaction log ($LogFile, {drive}:)"
        t0 = time.time()
        ctx.log(f"Parsing {drive}:\\$LogFile")
        try:
            recs, torn = records(path.read_bytes())
        except (ValueError, struct.error) as e:
            ctx.add_node(node, "File system", label, None, "sungur", status="empty", note=f"Not readable: {e}")
            ctx.add_run("$LogFile", "tv 0.5", f"{drive}:\\$LogFile", t0, "failed", message=str(e))
            ctx.warnings.append(f"logfile: {drive}:\\$LogFile not readable: {e}")
            continue
        found = list(changes(recs))
        jdirs = {}
        for c in found:
            if c["fn"] and c["fn"]["dir"]:
                jdirs[(c["entry"], c["seq"])] = (c["fn"]["name"], *c["fn"]["parent"])
        folder = folder_paths(ctx, drive, jdirs)
        mft, known = f"mft_{slug(drive)}", {}   # names of files the log only knows by number
        want = [c["entry"] for c in found if not c["fn"]]
        if want and ctx.con.execute("SELECT count(*) FROM information_schema.tables WHERE table_name = ?", [mft]).fetchone()[0]:
            known = {e: (n, p, s, d) for e, n, p, s, d in ctx.con.execute(
                f"SELECT entry, name, path, seq, is_dir FROM {qi(mft)} WHERE entry IN (SELECT unnest(?))", [want]).fetchall()}
        csv_path = ctx.parsed / f"logfile_{drive}.csv"
        with open(csv_path, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(list(COLUMNS))
            for i, c in enumerate(found, 1):
                fn, old, seq = c["fn"], "", c["seq"]
                if fn:
                    parent, how = folder(*fn["parent"])
                    name, full, is_dir = fn["name"], f"{parent}\\{fn['name']}", fn["dir"]
                elif c["entry"] in known:
                    name, full, seq, is_dir = known[c["entry"]]
                    how = "mft (by entry)"
                else:
                    name, full, how, is_dir = "", f"{drive}:\\[entry {c['entry']}]", "unresolved", None
                if c["old"]:
                    old = f"{folder(*c['old']['parent'])[0]}\\{c['old']['name']}"
                w.writerow([i, ft(c["time"]), c["source"], c["action"], name, full, old,
                            "" if is_dir is None else "true" if is_dir else "false",
                            *(ft(x) for x in c["times"] or (0, 0, 0, 0)), c["entry"], seq, c["lsn"], how])
        table = f"logfile_{slug(drive)}"
        ctx.load_csv(table, csv_path, COLUMNS)
        csv_path.unlink()
        columns_first(ctx.con, table, SHOWN)
        count = ctx.add_node(node, "File system", label, table, "sungur", columns=SHOWN)
        has = {r[0] for r in ctx.con.execute("SELECT table_name FROM information_schema.tables").fetchall()}
        if "timeline" in has:   # the USN journal already puts names on the timeline
            only = "AND action = 'timestamps set'" if f"usn_{slug(drive)}" in has else ""
            ctx.con.execute(f"""INSERT INTO timeline SELECT "Event Time", '$LogFile ' || action, '{node}', row_id
                                FROM {qi(table)} WHERE "Event Time" IS NOT NULL {only}""")
        lo, hi = ctx.con.execute(f'SELECT min("Event Time"), max("Event Time") FROM {qi(table)}').fetchone()
        ctx.add_run("$LogFile", "tv 0.5", f"{drive}:\\$LogFile", t0, "ok", rows=count, warnings=torn,
                    message=f"{len(recs):,} log records, {lo} to {hi}" + (f", {torn} torn pages" if torn else ""))
        msgs.append(f"{drive}: {count:,} changes from {len(recs):,} log records ({lo} to {hi})")
    return "; ".join(msgs)
