"""Stage: write the registry transaction logs (.LOG1, .LOG2) into the extracted hives, before anything reads them.

Windows saves registry changes to these logs first and to the hive itself up to an hour later, so a hive copied from
a running computer misses its newest changes. The evidence file is not touched: only the extracted copy is updated.

Why own code: regipy 6.5 has a function for this, but it ignores the sequence numbers. It writes both logs in a fixed
order, with entries left over from earlier rounds, which can put old data back into a hive.

Format: github.com/msuhanov/regf. A log is a 512 byte header, then entries: "HvLE", size, flags, sequence number, size of
the hive data, page count, two checksums, (offset, size) of each page, the pages. Windows starts again at the top of the
log now and then, so behind the newest entries there can be older ones.
"""
import os
import shutil
import struct
import time

NAMES = {"system", "software", "sam", "security", "default", "ntuser.dat", "usrclass.dat", "amcache.hve"}
BASE = 4096      # hive data starts here, page offsets count from here
SEED = 0x82EF4D887A4E55C5
M32 = 0xFFFFFFFF


class LogError(ValueError):
    pass


def marvin32(data):
    """The checksum of a log entry."""
    lo, hi = SEED & M32, SEED >> 32
    tail = len(data) % 4
    last = int.from_bytes(data[len(data) - tail:] + b"\x80", "little")
    for v in (*struct.unpack_from(f"<{len(data) // 4}I", data), last, 0):
        lo = (lo + v) & M32
        hi ^= lo
        lo = ((lo << 20 | lo >> 12) + hi) & M32
        hi = (hi << 9 | hi >> 23) & M32 ^ lo
        lo = ((lo << 27 | lo >> 5) + hi) & M32
        hi = (hi << 19 | hi >> 13) & M32
    return hi << 32 | lo


def header_sum(head):
    x = 0
    for v in struct.unpack_from("<127I", head):
        x ^= v
    return {0: 1, M32: M32 - 1}.get(x, x)


def sequence(head):
    """(first, second) sequence number of a hive. They differ while changes are only in the logs."""
    if len(head) < 512 or head[:4] != b"regf":
        raise LogError("not a registry hive")
    if header_sum(head) != struct.unpack_from("<I", head, 508)[0]:
        raise LogError("damaged hive header")
    return struct.unpack_from("<II", head, 4)


def entries(log):
    """[(sequence number, size of the hive data, [(offset, page)])]: the newest round of one log, whole entries only."""
    if log[512:516] == b"DIRT":
        raise LogError("log format of Windows 8 and older")
    out, o = [], 512
    while log[o:o + 4] == b"HvLE" and o + 40 <= len(log):
        size, _flags, seq, data_size, count = struct.unpack_from("<5I", log, o + 4)
        if size < 40 + 8 * count or size % 512 or o + size > len(log):
            break
        if out and seq != out[-1][0] + 1:
            break   # left over from an earlier round
        entry = log[o:o + size]
        if struct.unpack_from("<QQ", entry, 24) != (marvin32(entry[40:]), marvin32(entry[:32])):
            break   # only partly written
        at, pages = 40 + 8 * count, []
        for i in range(count):
            offset, n = struct.unpack_from("<II", entry, 40 + 8 * i)
            if at + n > size or offset + n > data_size:
                raise LogError("damaged log entry")
            pages.append((offset, entry[at:at + n]))
            at += n
        out.append((seq, data_size, pages))
        o += size
    return out


def check(hive):
    """The blocks of the hive data follow each other without a hole."""
    o, end = BASE, BASE + struct.unpack_from("<I", hive, 40)[0]
    while o < end:
        sig, offset, size = struct.unpack_from("<4sII", hive, o) if o + 12 <= len(hive) else (b"", 0, 0)
        if sig != b"hbin" or offset != o - BASE or not size or size % 4096:
            raise LogError("hive not consistent after the logs were applied")
        o += size


def replay(hive, logs):
    """(hive with its logs applied, number of entries). A hive that needs nothing comes back as it is, with 0."""
    first, second = sequence(hive)
    if first == second:
        return hive, 0
    rounds = sorted((r for r in map(entries, logs) if r), key=lambda r: r[0][0])
    todo = []
    for e in (e for r in rounds for e in r if e[0] >= second):
        if todo and e[0] != todo[-1][0] + 1:
            break
        todo.append(e)
    if not todo:
        raise LogError("logs hold no entry for this hive")
    out, limit = bytearray(hive), len(hive) + sum(map(len, logs))   # what a hive grows by is in its logs
    for _seq, data_size, pages in todo:
        if BASE + data_size > limit:
            raise LogError("damaged log entry")
        out.extend(bytes(max(0, BASE + data_size - len(out))))
        for offset, page in pages:
            out[BASE + offset:BASE + offset + len(page)] = page
        struct.pack_into("<I", out, 40, data_size)
    struct.pack_into("<II", out, 4, todo[-1][0], todo[-1][0])
    struct.pack_into("<I", out, 508, header_sum(out))
    check(out)
    return bytes(out), len(todo)


def find(root):
    """[(hive, [logs])]: the known hives, and any other file that has logs beside it."""
    out = []
    for folder, _dirs, files in os.walk(root):
        by_name = {f.lower(): f for f in files}   # NTUSER.DAT, but ntuser.dat.LOG1
        for low, name in sorted(by_name.items()):
            logs = [os.path.join(folder, by_name[low + e]) for e in (".log1", ".log2") if low + e in by_name]
            if logs or low in NAMES:
                out.append((os.path.join(folder, name), logs))
    return out


def run(ctx):
    from .detect import to_win
    t0, result, applied, missed = time.time(), [], 0, []
    for path, logs in find(ctx.fs):
        src = to_win(path, ctx.fs)
        with open(path, "rb") as f:
            head = f.read(512)
        if head[:4] != b"regf":
            continue
        n, note = 0, ""
        try:
            first, second = sequence(head)
            if first != second:
                data = []
                for p in logs:
                    with open(p, "rb") as f:
                        data.append(f.read())
                if not any(data):
                    raise LogError("logs not collected")
                with open(path, "rb") as f:
                    new, n = replay(f.read(), data)
                tmp = ctx.parsed / "hive.tmp"
                tmp.write_bytes(new)
                shutil.copystat(path, tmp)
                os.replace(tmp, path)
                applied += 1
        except (LogError, OSError, struct.error) as e:
            n, note = 0, str(e)
            missed.append(f"{src} ({note})")
        ctx.log(f"{src}: " + (f"not applied, {note}" if note else f"{n} log entries applied" if n else "up to date"), progress=False)
        result.append({"hive": src, "entries": n, "problem": note})
    if not result:
        return "no registry hives"
    ctx.info["registry_logs"] = result
    if missed:
        ctx.warnings.append("Registry changes not yet saved to the hive may be missing: " + "; ".join(missed))
    msg = f"{applied} of {len(result)} hives updated from their transaction logs"
    ctx.add_run("registry logs", "sungur", "", t0, "ok", rows=sum(r["entries"] for r in result), warnings=len(missed), message=msg)
    return msg + (f", {len(missed)} not possible" if missed else "")
