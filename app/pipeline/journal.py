"""systemd journal files (*.journal, *.journal~), read directly.

Plaso's parser stops at the first entry it cannot read: one field that is not UTF-8 text (libvirt writes such
fields) drops the rest of that file. It also keeps only message, host name, program and pid. This reader
  - decodes odd bytes with replacement characters and carries on after a damaged entry;
  - keeps the trusted fields journald adds itself: executable, command line, uid, login uid, unit ...;
  - compares what it read with the entry count in each file's header, so a shortfall is reported, not hidden.

Format: https://systemd.io/JOURNAL_FILE_FORMAT/ (regular and compact files; XZ, LZ4 and ZSTD values).
"""
import datetime as dt
import json
import lzma
import mmap
import struct
import time

SIGNATURE = b"LPKSHHRH"
DATA, ENTRY, ENTRY_ARRAY = 1, 3, 6
XZ, LZ4, ZSTD = 1, 2, 4            # object flags
COMPACT = 16                       # header: incompatible flag
KNOWN_INCOMPATIBLE = 1 | 2 | 4 | 8 | COMPACT
MAX_VALUE = 64 << 20               # a stored value that unpacks to more is not read (core dumps, bombs)
MAX_BODY, MAX_FIELD = 32000, 4000  # characters kept
PRIORITY = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")
EPOCH = dt.datetime(1970, 1, 1)

# journal field -> column; the first field that has a value wins
COLUMNS = {
    "reporter": ("SYSLOG_IDENTIFIER", "_COMM"), "pid": ("_PID", "SYSLOG_PID"), "body": ("MESSAGE",),
    "hostname": ("_HOSTNAME",), "unit": ("_SYSTEMD_UNIT", "_SYSTEMD_USER_UNIT"), "exe": ("_EXE",),
    "cmdline": ("_CMDLINE",), "uid": ("_UID",), "login_uid": ("_AUDIT_LOGINUID",), "session": ("_AUDIT_SESSION",),
    "priority": ("PRIORITY",), "transport": ("_TRANSPORT",), "boot_id": ("_BOOT_ID",),
}
USED = {f for fields in COLUMNS.values() for f in fields}
# bookkeeping that would only bloat the "fields" column
NOISE = {"_MACHINE_ID", "_CAP_EFFECTIVE", "_SELINUX_CONTEXT", "_SYSTEMD_CGROUP", "_SYSTEMD_SLICE", "_SYSTEMD_USER_SLICE",
         "_SYSTEMD_OWNER_UID", "_SYSTEMD_INVOCATION_ID", "_SOURCE_REALTIME_TIMESTAMP", "_SOURCE_MONOTONIC_TIMESTAMP",
         "_SOURCE_BOOTTIME_TIMESTAMP", "_STREAM_ID", "_RUNTIME_SCOPE", "_LINE_BREAK", "CODE_FILE", "CODE_LINE", "CODE_FUNC",
         "TID", "INVOCATION_ID", "USER_INVOCATION_ID", "JOB_ID", "SYSLOG_FACILITY", "SYSLOG_TIMESTAMP", "SYSLOG_RAW", "COREDUMP"}


class Damaged(ValueError):
    """An object that cannot be read."""


def _zstd_size(data):
    """Unpacked size from the ZSTD frame header, None when it is not stated."""
    if data[:4] != b"\x28\xb5\x2f\xfd" or len(data) < 6:
        raise Damaged("not a ZSTD frame")
    d = data[4]
    single = d >> 5 & 1
    pos = 5 + (0 if single else 1) + (0, 1, 2, 4)[d & 3]
    width = (single, 2, 4, 8)[d >> 6]
    if not width:
        return None
    n = int.from_bytes(data[pos:pos + width], "little")
    return n + 256 if width == 2 else n


def unpack(data, flags):
    """A stored value, decompressed; Damaged when it cannot be or is larger than MAX_VALUE."""
    try:
        if flags & ZSTD:
            size = _zstd_size(data)
            if size is None or size > MAX_VALUE:
                raise Damaged("value too large")
            import zstd
            return zstd.decompress(data)
        if flags & LZ4:
            size = int.from_bytes(data[:8], "little")
            if size > MAX_VALUE:
                raise Damaged("value too large")
            import lz4.block
            return lz4.block.decompress(data[8:], uncompressed_size=size)
        if flags & XZ:
            out = lzma.LZMADecompressor()
            value = out.decompress(data, MAX_VALUE)
            if not out.eof:
                raise Damaged("value too large or cut off")
            return value
    except Damaged:
        raise
    except Exception as e:  # each library raises its own error type
        raise Damaged(str(e)) from None
    return data


class Journal:
    """One journal file. entries() yields (realtime in microseconds, {field: text})."""

    def __init__(self, buf):
        self.buf, self.size = buf, len(buf)
        if self.size < 208 or buf[:8] != SIGNATURE:
            raise Damaged("not a journal file")
        self.incompatible, = struct.unpack_from("<I", buf, 12)
        if self.incompatible & ~KNOWN_INCOMPATIBLE:
            raise Damaged(f"unknown format flags {self.incompatible:#x}")
        self.compact = bool(self.incompatible & COMPACT)
        self.header_size, = struct.unpack_from("<Q", buf, 88)
        self.expected, = struct.unpack_from("<Q", buf, 152)
        self.first_array, = struct.unpack_from("<Q", buf, 176)
        self.read = self.damaged = self.recovered = self.bad_values = 0
        self._values = {}   # values are shared between entries: decode each once

    def _object(self, off, kind=None):
        if off < self.header_size or off % 8 or off + 16 > self.size:
            raise Damaged("offset outside the file")
        typ, flags = self.buf[off], self.buf[off + 1]
        size, = struct.unpack_from("<Q", self.buf, off + 8)
        if size < 16 or off + size > self.size or (kind and typ != kind):
            raise Damaged("damaged object")
        return typ, flags, size

    def _chain(self):
        """Entry offsets in the order of the file's own index."""
        off, seen = self.first_array, set()
        item, width = ("I", 4) if self.compact else ("Q", 8)
        while off and off not in seen:
            seen.add(off)
            _, _, size = self._object(off, ENTRY_ARRAY)
            nxt, = struct.unpack_from("<Q", self.buf, off + 16)
            yield from (o for o in struct.unpack_from(f"<{(size - 24) // width}{item}", self.buf, off + 24) if o)
            off = nxt

    def _scan(self, seen):
        """Entries the index does not lead to: walk every object from the start of the file."""
        off = self.header_size
        while off + 16 <= self.size:
            try:
                typ, _, size = self._object(off)
            except Damaged:
                return
            if typ == ENTRY and off not in seen:
                yield off
            off += size + 7 & ~7

    def _value(self, off):
        v = self._values.get(off)
        if v is None:
            _, flags, size = self._object(off, DATA)
            raw = self.buf[off + (72 if self.compact else 64):off + size]
            try:
                raw = unpack(raw, flags)
                name, eq, value = raw.partition(b"=")
                if not eq:
                    raise Damaged("no field name")
                limit = MAX_BODY if name == b"MESSAGE" else MAX_FIELD
                # cut bytes first (4 per character at most), so a huge value is not decoded in full
                v = (name.decode("ascii", "replace"), value[:limit * 4].decode("utf-8", "replace")[:limit])
            except Damaged:
                self.bad_values += 1
                v = ("", "")
            self._values[off] = v
        return v

    def _entry(self, off):
        _, _, size = self._object(off, ENTRY)
        realtime, = struct.unpack_from("<Q", self.buf, off + 24)
        n = (size - 64) // (4 if self.compact else 16)
        items = struct.unpack_from(f"<{n}I", self.buf, off + 64) if self.compact else \
            struct.unpack_from(f"<{n * 2}Q", self.buf, off + 64)[::2]
        fields = {}
        for o in items:
            try:
                name, value = self._value(o)
            except Damaged:
                self.bad_values += 1
                continue
            if name:
                fields.setdefault(name, value)
        if not fields:
            raise Damaged("entry without readable fields")
        return realtime, fields

    def entries(self):
        seen = set()

        def one(off):
            seen.add(off)
            try:
                row = self._entry(off)
            except (Damaged, struct.error):
                self.damaged += 1
                return None
            self.read += 1
            return row

        try:
            for off in self._chain():
                if off not in seen and (row := one(off)):
                    yield row
        except (Damaged, struct.error):
            pass   # the index is broken: the scan below finds the entries behind it
        if self.read < self.expected:
            for off in self._scan(seen):
                if row := one(off):
                    self.recovered += 1
                    yield row


def to_row(realtime, fields):
    row = {}
    for col, names in COLUMNS.items():
        row[col] = next((fields[n] for n in names if fields.get(n)), None)
    if (row["priority"] or "").isdigit() and int(row["priority"]) < 8:
        row["priority"] = PRIORITY[int(row["priority"])]
    extra = {k: v for k, v in fields.items() if k not in USED and k not in NOISE}
    row["fields"] = json.dumps(extra, ensure_ascii=False, sort_keys=True) if extra else None
    try:
        ts = (EPOCH + dt.timedelta(microseconds=realtime)).isoformat(sep=" ", timespec="microseconds") if realtime else None
    except OverflowError:
        ts = None
    return {"Content Modification Time": ts, **row}


def find(root):
    """Journal files below root, by name and signature."""
    for f in sorted(root.rglob("*.journal*")):
        if f.is_file() and f.suffix in (".journal", ".journal~"):
            with open(f, "rb") as fh:
                if fh.read(8) == SIGNATURE:
                    yield f


VIEW = ["Content Modification Time", "reporter", "pid", "body", "hostname", "unit", "exe", "cmdline", "uid", "login_uid",
        "session", "priority", "transport"]


def build(ctx, root):
    """Table p_systemd_journal: the name and first columns Plaso used, so links from older notes keep working."""
    files = list(find(root))
    if not files:
        return None
    t0 = time.time()
    out = ctx.parsed / "journal.jsonl"
    n, short = 0, []
    totals = dict(expected=0, damaged=0, recovered=0, bad_values=0)
    with open(out, "w", encoding="utf-8") as o:
        for f in files:
            name = "/" + f.relative_to(root).as_posix()
            try:
                with open(f, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as buf:
                    j = Journal(buf)
                    for realtime, fields in j.entries():
                        n += 1
                        o.write(json.dumps({"row_id": n, **to_row(realtime, fields), "source": name}, ensure_ascii=False) + "\n")
            except (Damaged, OSError) as e:
                short.append(f"{name}: not read ({e})")
                continue
            for k in totals:
                totals[k] += getattr(j, k)
            if j.read < j.expected:
                short.append(f"{name}: {j.read:,} of {j.expected:,} entries read")
    cols = {"row_id": "BIGINT", "Content Modification Time": "TIMESTAMP", **{c: "VARCHAR" for c in COLUMNS},
            "fields": "VARCHAR", "source": "VARCHAR"}
    ctx.load_json("p_systemd_journal", out, cols)
    out.unlink()
    msg = f"{n:,} of {totals['expected']:,} entries from {len(files)} files"
    if totals["recovered"]:
        msg += f"; {totals['recovered']:,} found outside the file index"
    if totals["bad_values"]:
        msg += f"; {totals['bad_values']:,} unreadable values left out"
    if short:
        ctx.warnings.append(f"systemd journal: {len(short)} of {len(files)} files not read in full. "
                            + "; ".join(short[:10]) + (f"; and {len(short) - 10} more" if len(short) > 10 else ""))
    ctx.add_run("systemd journal", "tv 0.1", "journal.py", t0, "ok", rows=n, warnings=len(short), message=msg)
    return n
