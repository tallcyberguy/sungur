"""Stage: USN change journal ($Extend/$UsnJrnl:$J) with paths resolved through $MFT.

Why own code: Plaso's usnjrnl parser needs the whole NTFS volume (not a loose $J), MFTECmd needs .NET and
dfir_ntfs is GPL-3.0. USN_RECORD_V2 / V3 is a small documented structure (Microsoft "USN_RECORD_V2").
The $J stream is sparse: only the tail holds records, so reading starts at the first data block (SEEK_DATA).

Table `usn_<drive>`: one row per journal record.
  action       create / delete / rename from / rename to / data / security / info (from the reason flags)
  closed       true for the record written when the handle closed (the final state of one change)
  path         parent folder from $MFT (same entry and sequence), else rebuilt from the journal's own folder
               records, else marked unresolved
"""
import csv
import os
import struct
import time
from datetime import datetime, timedelta

from . import qi, slug

REASONS = [(0x1, "DATA_OVERWRITE"), (0x2, "DATA_EXTEND"), (0x4, "DATA_TRUNCATION"), (0x10, "NAMED_DATA_OVERWRITE"),
           (0x20, "NAMED_DATA_EXTEND"), (0x40, "NAMED_DATA_TRUNCATION"), (0x100, "FILE_CREATE"), (0x200, "FILE_DELETE"),
           (0x400, "EA_CHANGE"), (0x800, "SECURITY_CHANGE"), (0x1000, "RENAME_OLD_NAME"), (0x2000, "RENAME_NEW_NAME"),
           (0x4000, "INDEXABLE_CHANGE"), (0x8000, "BASIC_INFO_CHANGE"), (0x10000, "HARD_LINK_CHANGE"),
           (0x20000, "COMPRESSION_CHANGE"), (0x40000, "ENCRYPTION_CHANGE"), (0x80000, "OBJECT_ID_CHANGE"),
           (0x100000, "REPARSE_POINT_CHANGE"), (0x200000, "STREAM_CHANGE"), (0x400000, "TRANSACTED_CHANGE"),
           (0x800000, "INTEGRITY_CHANGE"), (0x80000000, "CLOSE")]
ATTRS = [(0x1, "R"), (0x2, "H"), (0x4, "S"), (0x10, "D"), (0x20, "A"), (0x400, "L"), (0x800, "C"), (0x4000, "E")]
COLUMNS = {"row_id": "BIGINT", "Update Time": "TIMESTAMP", "action": "VARCHAR", "name": "VARCHAR", "ext": "VARCHAR",
           "path": "VARCHAR", "full_path": "VARCHAR", "reasons": "VARCHAR", "closed": "BOOLEAN", "is_dir": "BOOLEAN",
           "attributes": "VARCHAR", "entry": "BIGINT", "seq": "INTEGER", "parent_entry": "BIGINT",
           "parent_seq": "INTEGER", "usn": "BIGINT", "source_info": "INTEGER", "path_source": "VARCHAR"}
EPOCH = datetime(1601, 1, 1)
V2 = struct.Struct("<IHHQQqqIIIIHH")
V3 = struct.Struct("<IHH16s16sqqIIIIHH")


def action(r):
    if r & 0x100:
        return "create"
    if r & 0x200:
        return "delete"
    if r & 0x1000:
        return "rename from"
    if r & 0x2000:
        return "rename to"
    if r & 0x77:
        return "data"
    if r & 0x800:
        return "security"
    return "info"


def flags(v, table):
    return "|".join(n for b, n in table if v & b)


def records(path):
    """Yield (entry, seq, parent_entry, parent_seq, usn, filetime, reason, source, attrs, name)."""
    fd = os.open(path, os.O_RDONLY)
    try:
        size = os.fstat(fd).st_size
        try:
            start = os.lseek(fd, 0, os.SEEK_DATA)
        except (OSError, AttributeError):
            start = 0
        start -= start % 4096
        os.lseek(fd, start, os.SEEK_SET)
        buf = b""
        pos = start
        while True:
            chunk = os.read(fd, 16 << 20)
            if not chunk:
                break
            buf += chunk
            i = 0
            n = len(buf)
            while i + 60 <= n:
                rl = struct.unpack_from("<I", buf, i)[0]
                if rl == 0:  # padding up to the next page
                    i = (i // 4096 + 1) * 4096 if (pos + i) % 4096 else i + 4096
                    continue
                if rl < 60 or rl > 65536 or rl % 8:
                    i += 8
                    continue
                if i + rl > n:
                    break
                major = struct.unpack_from("<H", buf, i + 4)[0]
                try:
                    if major == 2:
                        (_, _, _, fref, pref, usn, ft, reason, src, _sec, attr, fnl, fno) = V2.unpack_from(buf, i)
                        entry, seq = fref & 0xFFFFFFFFFFFF, fref >> 48
                        pentry, pseq = pref & 0xFFFFFFFFFFFF, pref >> 48
                    elif major == 3:
                        (_, _, _, fref, pref, usn, ft, reason, src, _sec, attr, fnl, fno) = V3.unpack_from(buf, i)
                        f, p = int.from_bytes(fref, "little"), int.from_bytes(pref, "little")
                        entry, seq = f & 0xFFFFFFFFFFFF, (f >> 48) & 0xFFFF
                        pentry, pseq = p & 0xFFFFFFFFFFFF, (p >> 48) & 0xFFFF
                    else:
                        i += 8
                        continue
                    name = buf[i + fno:i + fno + fnl].decode("utf-16-le", "replace")
                except struct.error:
                    i += 8
                    continue
                yield entry, seq, pentry, pseq, usn, ft, reason, src, attr, name
                i += rl
            pos += i
            buf = buf[i:]
            if pos >= size:
                break
    finally:
        os.close(fd)


def ft2s(ft):
    try:
        return (EPOCH + timedelta(microseconds=ft // 10)).isoformat(sep=" ", timespec="microseconds")
    except (OverflowError, ValueError):
        return ""


def folder_paths(ctx, drive, jdirs):
    """folder(entry, sequence) -> (path, where the path comes from). jdirs: folders seen in the journal or log."""
    mft = f"mft_{slug(drive)}"   # folder paths from $MFT: entry -> (sequence, path)
    dirs = {}
    if ctx.con.execute("SELECT count(*) FROM information_schema.tables WHERE table_name = ?", [mft]).fetchone()[0]:
        for e, s, p in ctx.con.execute(f"SELECT entry, seq, path FROM {qi(mft)} WHERE is_dir").fetchall():
            dirs[e] = (s, p.rstrip("\\") if p and p != f"{drive}:\\" else f"{drive}:")
    cache = {}

    def folder(e, s, depth=0):
        key = (e, s)
        if key in cache:
            return cache[key]
        if e == 5:
            res = (f"{drive}:", "mft")
        elif e in dirs and dirs[e][0] == s:
            res = (dirs[e][1], "mft")
        elif key in jdirs and depth < 64:
            name, pe, ps = jdirs[key]
            parent, src = folder(pe, ps, depth + 1)
            res = (f"{parent}\\{name}", "journal" if src != "unresolved" else "unresolved")
        elif e in dirs:
            res = (f"{dirs[e][1]} [entry reused]", "mft (entry reused)")
        else:
            res = (f"{drive}:\\[entry {e}-{s}]", "unresolved")
        cache[key] = res
        return res

    return folder


def run(ctx):
    ctx.nodes = [n for n in ctx.nodes if not n["id"].startswith("usn")]
    journals = sorted(ctx.ntfs.glob("*/$Extend/$UsnJrnl:$J"))
    if not journals:
        return "no $J collected"
    msgs = []
    for path in journals:
        drive = path.parent.parent.name
        t0 = time.time()
        ctx.log(f"Parsing {drive}:\\$Extend\\$UsnJrnl:$J")
        recs = list(records(path))
        # folders seen in the journal (also deleted ones): (entry, seq) -> (name, parent entry, parent seq)
        jdirs = {}
        for e, s, pe, ps, _u, _ft, _r, _src, attr, name in recs:
            if attr & 0x10:
                jdirs[(e, s)] = (name, pe, ps)
        folder = folder_paths(ctx, drive, jdirs)

        csv_path = ctx.parsed / f"usn_{drive}.csv"
        with open(csv_path, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(list(COLUMNS))
            for i, (e, s, pe, ps, usn, ft, r, src, attr, name) in enumerate(recs, 1):
                parent, how = folder(pe, ps)
                ext = name.rsplit(".", 1)[1].lower() if ("." in name and not attr & 0x10) else ""
                w.writerow([i, ft2s(ft), action(r), name, ext, parent, f"{parent}\\{name}", flags(r, REASONS),
                            "true" if r & 0x80000000 else "false", "true" if attr & 0x10 else "false",
                            flags(attr, ATTRS), e, s, pe, ps, usn, src, how])
        table = f"usn_{slug(drive)}"
        ctx.load_csv(table, csv_path, COLUMNS)
        csv_path.unlink()
        node_id = "usn" if len(journals) == 1 else f"usn_{slug(drive)}"
        label = "USN journal ($J)" if len(journals) == 1 else f"USN journal ($J, {drive}:)"
        count = ctx.add_node(node_id, "File system", label, table, "sungur",
                             columns=["Update Time", "action", "full_path", "reasons", "attributes"])
        # timeline: the final record of each change, plus the old name of renames
        if ctx.con.execute("SELECT count(*) FROM information_schema.tables WHERE table_name = 'timeline'").fetchone()[0]:
            ctx.con.execute(f"DELETE FROM timeline WHERE node = '{node_id}'")
            ctx.con.execute(f"""INSERT INTO timeline SELECT "Update Time", 'USN ' || action, '{node_id}', row_id
                                FROM {qi(table)} WHERE "Update Time" IS NOT NULL AND (closed OR action = 'rename from')""")
        res = ctx.con.execute(f"""SELECT count(*) FILTER (WHERE path_source = 'mft'), count(*) FILTER (WHERE path_source = 'journal'),
                                          min("Update Time"), max("Update Time") FROM {qi(table)}""").fetchone()
        ctx.add_run("usn journal", "tv 0.4", f"USN_RECORD_V2/V3 ({drive}:\\$J)", t0, "ok", rows=count,
                    message=f"{res[0]:,} paths from $MFT, {res[1]:,} rebuilt from the journal, {res[2]} to {res[3]}")
        msgs.append(f"{drive}: {count:,} records ({res[2]} to {res[3]})")
    return "; ".join(msgs)
