"""Intake + extract for loose EVTX evidence: one .evtx file, or a ZIP or .7z holding .evtx files.

The files go to fs/C/Windows/System32/winevt/Logs/, the same place the Velociraptor extract puts
them, so Plaso, Hayabusa, Chainsaw and every later stage run unchanged. The C: path is synthetic:
the original names and SHA-256 of every file are kept in case_info "source".
"""
import datetime as dt
import shutil
import zipfile
from pathlib import Path

from .. import store
from ..store import sha256_file

LOGS = ("C", "Windows", "System32", "winevt", "Logs")
MAGIC = store.EVTX_MAGIC
COMPUTER = "computer:"   # host_dir of a case that holds one computer out of an upload with several


def safe_name(member: str) -> str:
    name = member.replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(ch for ch in name if ch not in "\x00:")
    if name in ("", ".", "..") or not name.lower().endswith(".evtx"):
        raise ValueError(f"unusable file name: {member!r}")
    return name


def unique(dest_dir: Path, name: str) -> Path:
    dest = dest_dir / name
    n = 2
    while dest.exists():
        dest = dest_dir / f"{name[:-5]}_{n}.evtx"
        n += 1
    return dest


def samples(path: Path, spread=40, edge=5) -> list:
    """(computer name, written time) of the first and last records and of some in between, in record order.
    A log keeps every name the computer ever had, so the first records alone give the oldest one
    (pyevtx ships with Plaso)."""
    out = []
    try:
        import pyevtx
    except ImportError:
        return out
    f = pyevtx.file()
    try:
        f.open(str(path))
        n = f.number_of_records
        if n:
            picks = {*range(min(edge, n)), *range(max(0, n - edge), n), *(i * (n - 1) // spread for i in range(spread + 1))}
            for i in sorted(picks):
                try:
                    r = f.get_record(i)
                    name, at = r.computer_name, r.get_written_time()
                except Exception:
                    continue
                if name and at:
                    out.append((name, at))
    except Exception:
        pass
    finally:
        try:
            f.close()
        except Exception:
            pass
    return out


def newest_name(path: Path):
    """The computer name of the latest sampled record, or None."""
    s = samples(path)
    return max(s, key=lambda x: x[1])[0] if s else None


SLACK = dt.timedelta(hours=1)  # names may overlap this long around a rename (reboot, buffered writes)


def machines(logs: list) -> tuple:
    """Which computers a set of event logs came from.
    logs: [{"key", "log" (file name in the upload), "records", "samples"}].
    Returns ([{"name" (newest), "names" (oldest first), "keys"}], [keys of collected logs]), most records first.

    One computer that was renamed and several computers both show up as several names. They are one computer when
    a log carries on from one name to the next, or when their periods follow each other and no log exists twice.
    ForwardedEvents (and any log where names alternate) holds other computers' events: it names nobody."""
    spans, forwarded, parent = {}, [], {}

    def root(x):
        while parent[x] != x:
            x = parent[x]
        return x

    for log in logs:
        per = {}
        for name, at in log["samples"]:
            k = store.norm_name(name)
            lo, hi = per.get(k, (at, at))
            per[k] = (min(lo, at), max(hi, at))
        order = sorted(per.values())
        if log["log"].lower().startswith("forwardedevents") or \
                any(b[0] + SLACK < a[1] for a, b in zip(order, order[1:])):
            forwarded.append(log["key"])
            continue
        for k, (lo, hi) in per.items():
            parent.setdefault(k, k)
            s = spans.setdefault(k, {"lo": lo, "hi": hi})
            s["lo"], s["hi"] = min(s["lo"], lo), max(s["hi"], hi)
            parent[root(k)] = root(next(iter(per)))
        log["_names"] = list(per)

    def groups():
        out = {}
        for k, s in spans.items():
            g = out.setdefault(root(k), {"lo": s["lo"], "hi": s["hi"], "logs": set()})
            g["lo"], g["hi"] = min(g["lo"], s["lo"]), max(g["hi"], s["hi"])
        for log in logs:
            if log.get("_names"):
                out[root(log["_names"][0])]["logs"].add(log["log"].lower())
        return out

    def follows(a, b):
        return (a["hi"] <= b["lo"] + SLACK or b["hi"] <= a["lo"] + SLACK) and not a["logs"] & b["logs"]

    gs, done = groups(), set()
    for r in gs:  # names that all follow each other are one computer; if any two clash, which one an older name
        if r in done:  # belongs to is a guess: keep them apart (the analyst can group hosts, not split a case)
            continue
        linked, todo = {r}, [r]
        while todo:
            x = todo.pop()
            new = {o for o in gs if o not in linked and follows(gs[x], gs[o])}
            linked |= new
            todo += new
        done |= linked
        if all(follows(gs[x], gs[y]) for x in linked for y in linked if x < y):
            for x in linked:
                parent[x] = r

    out = []
    for r in groups():
        seen, keys, count = {}, [], 0
        for log in logs:
            if log.get("_names") and root(log["_names"][0]) == r:
                keys.append(log["key"])
                count += log["records"] or 0
                for name, at in log["samples"]:
                    seen[name] = max(at, seen.get(name, at))
        names = sorted(seen, key=seen.get)
        out.append({"name": names[-1], "names": names, "keys": keys, "records": count})
    return sorted(out, key=lambda m: (-m["records"], m["name"])), forwarded


def records(path: Path):
    try:
        import pyevtx
        f = pyevtx.file()
        f.open(str(path))
        n = f.number_of_records
        f.close()
        return n
    except Exception:
        return None


def intake(ctx):
    """Stage 1 for EVTX: hash the upload, list the .evtx files it holds."""
    sha = sha256_file(ctx.zip)
    size = ctx.zip.stat().st_size
    ctx.info["zip"] = {"name": ctx.zip.name, "size": size, "sha256": sha}
    ctx.log(f"evidence sha256 {sha[:16]}…, {size / 1e6:.1f} MB")
    password = getattr(ctx, "password", None)
    encrypted = False
    if store.is_7z(ctx.zip):
        files, encrypted = store.sevenzip_list(ctx.zip, password)
        members = [(n, s) for n, s in files if n.lower().endswith(".evtx")]
        container = "7z"
    elif zipfile.is_zipfile(ctx.zip):
        with zipfile.ZipFile(ctx.zip) as zf:
            evtx = store.evtx_members(zf)
            members = [(i.filename, i.file_size) for i in evtx]
            encrypted = any(i.flag_bits & 1 for i in evtx)
        container = "zip"
    else:
        members = [(ctx.zip.name, size)]
        container = "file"
    if encrypted and not password:
        raise RuntimeError(store.NEEDS_PASSWORD + " (re-upload it with the password)")
    if not members:
        raise RuntimeError("no .evtx files in the upload")
    ctx.info["layout"] = {"type": "evtx", "container": container, "hosts": [], "processed": ""}
    ctx.info["source"] = {"format": "evtx", "container": container, "encrypted": encrypted, "files": [],
                          "note": "Loose event logs: no collection metadata, registry or file system. "
                                  "File paths under C:\\Windows\\System32\\winevt\\Logs are where Sungur "
                                  "placed the files, not where they came from."}
    ctx.info["collection"] = {"status": "EVTX upload", "uploaded_files": len(members),
                              "uploaded_bytes": sum(s for _, s in members)}
    ctx._evtx_members = members
    return f"{len(members)} .evtx files in {container}"


def extract(ctx):
    """Stage 2 for EVTX: copy the files into the Logs folder, check the header, read host names."""
    dest_dir = ctx.fs.joinpath(*LOGS)
    dest_dir.mkdir(parents=True, exist_ok=True)
    files, logs, seen, seen_records = [], [], {}, {}
    skipped = 0

    def take(member, size, open_src):
        nonlocal skipped
        row = {"original": member, "size": size}
        try:
            dest = unique(dest_dir, safe_name(member))
        except ValueError as e:
            row.update(state="skipped", reason=str(e))
            files.append(row)
            skipped += 1
            return
        if not dest.resolve().is_relative_to(dest_dir.resolve()):
            raise RuntimeError(f"unsafe path in upload: {member}")
        with open_src() as s, open(dest, "wb") as d:
            shutil.copyfileobj(s, d, 8 << 20)
        with open(dest, "rb") as f:
            magic = f.read(8)
        if magic != MAGIC:
            dest.unlink()
            row.update(state="skipped", reason="not an EVTX file (bad header)")
            files.append(row)
            skipped += 1
            return
        digest = sha256_file(dest)
        if digest in seen:  # same log twice (copied into two folders): parsing it again doubles every hit
            dest.unlink()
            n = seen_records.get(digest)  # empty logs of one host are byte-identical: say "empty", not "copy"
            row.update(state="skipped", sha256=digest, records=n,
                       reason="empty log (0 records)" if n == 0 else f"identical to {seen[digest]}")
            files.append(row)
            skipped += 1
            return
        seen[digest] = member
        seen_records[digest] = n = records(dest)
        found = samples(dest)
        row.update(state="complete", placed_as=dest.name, sha256=digest, records=n,
                   computers=sorted({name for name, _ in found}))
        files.append(row)
        logs.append({"key": len(files) - 1, "log": safe_name(member), "records": n, "samples": found})

    members = getattr(ctx, "_evtx_members", None)
    if members is None:  # extract re-run without intake in the same process
        intake(ctx)
        members = ctx._evtx_members
    container = ctx.info["layout"]["container"]
    if container == "zip" and not ctx.info["source"].get("encrypted"):
        with zipfile.ZipFile(ctx.zip) as zf:
            for member, size in members:
                take(member, size, lambda m=member: zf.open(m))
    elif container in ("7z", "zip"):  # any .7z, and ZIPs with encrypted entries (zipfile cannot do AES)
        # one 7z run for the whole archive: 7z archives are usually solid, so reading files one by one
        # would decompress the stream again for every file
        tmp = ctx.ext / "7z_unpack"
        shutil.rmtree(tmp, ignore_errors=True)
        tmp.mkdir(parents=True)
        password = getattr(ctx, "password", None)
        p = store.run_7z("x", password, "-y", "-bd", "-ssc-", f"-o{tmp}", "-ir!*.evtx", "--", str(ctx.zip))
        if p.returncode not in (0, 1):  # 1 = warnings (for example a file it could not set times on)
            (ctx.logs / "7z.log").write_text(p.stdout + p.stderr)
            err = store.password_error(p.stdout + p.stderr, password)
            raise RuntimeError(str(err) if err else f"7z failed (exit {p.returncode}), see 7z.log")
        if p.returncode == 1:
            ctx.warnings.append("7z finished with warnings, see 7z.log")
            (ctx.logs / "7z.log").write_text(p.stdout + p.stderr)
        root = tmp.resolve()
        try:
            for member, size in members:
                src = tmp / member
                if (not src.resolve().is_relative_to(root) or src.is_symlink() or not src.is_file()):
                    files.append({"original": member, "size": size, "state": "skipped",
                                  "reason": "not extracted as a regular file"})
                    skipped += 1
                    continue
                take(member, size, lambda s=src: open(s, "rb"))
                src.unlink()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    else:
        take(members[0][0], members[0][1], lambda: open(ctx.zip, "rb"))
    if not logs:
        raise RuntimeError("no readable .evtx files in the upload")

    hostname, names = pick_machine(ctx, logs, files, dest_dir)
    ctx.info["host"] = {"hostname": hostname, "computers": names}
    ctx.info["layout"]["hosts"] = names
    ctx.info["source"]["files"] = files
    store.update_case(ctx.cid, host=hostname)

    kept = [f for f in files if f["state"] == "complete"]
    health = [("C:\\" + "\\".join(LOGS[1:]) + "\\" + f["placed_as"], "evtx", f["size"], f["size"], "complete")
              for f in kept]
    placed = len(kept)
    con = ctx.con
    con.execute("CREATE TABLE health_files(path VARCHAR, accessor VARCHAR, file_size BIGINT, "
                "uploaded_size BIGINT, state VARCHAR)")
    con.executemany("INSERT INTO health_files VALUES(?,?,?,?,?)", health)
    ctx.info["health"] = {"states": {"complete": {"files": placed, "bytes": sum(r[2] for r in health)}},
                          "matched_files": placed, "upload_records": placed}
    ctx.info["extract"] = {"files": placed, "skipped": skipped, "ntfs": 0, "excluded": 0,
                           "sparse_rebuilt": 0, "results": 0, "bytes": sum(r[2] for r in health)}
    return f"{placed} .evtx files placed, {skipped} skipped, host {hostname}"


def pick_machine(ctx, logs, files, dest_dir):
    """This case's computer and its names. An upload with logs of several computers becomes one case each: the
    first run queues a case per further computer, and every case keeps only its own computer's logs."""
    found, forwarded = machines(logs)
    mine = (ctx.host_dir or "")[len(COMPUTER):]
    if mine:
        me = next((m for m in found if mine in {store.norm_name(n) for n in m["names"]}), None)
        if me is None:
            raise RuntimeError(f"no logs of {mine} in this upload")
    else:
        me = found[0] if found else None
        if len(found) > 1:
            row = store.get_case(ctx.cid)
            for m in found:
                key = COMPUTER + store.norm_name(m["name"])
                if m is me:
                    store.update_case(ctx.cid, host_dir=key)
                    continue
                cid = store.new_case(row["name"], row["zip_name"], investigation=row["investigation"], host_dir=key,
                                     zip_path=row["zip_path"], source_format="evtx")
                store.update_case(cid, host=m["name"], evidence_sha256=row["evidence_sha256"],
                                  evidence_size=row["evidence_size"], uploaded_by=row["uploaded_by"])
                store.queue_case(cid)
    others = {k: m["name"] for m in found if m is not me for k in m["keys"]}
    if mine and found and me is not found[0]:  # logs that name nobody stay with the first case
        others.update({log["key"]: found[0]["name"] for log in logs if log["key"] not in me["keys"]
                       and log["key"] not in others})
    for key, name in others.items():
        (dest_dir / files[key].pop("placed_as")).unlink()
        files[key].update(state="skipped", reason=f"from {name}: in that computer's own case")
    for log in logs:  # give the usual name back to logs that were only renamed because of another computer's
        f = files[log["key"]]
        if f["state"] == "complete" and f["placed_as"] != log["log"] and not (dest_dir / log["log"]).exists():
            (dest_dir / f["placed_as"]).rename(dest_dir / log["log"])
            f["placed_as"] = log["log"]
    if len(found) > 1:
        ctx.log(f"event logs of {len(found)} computers: {', '.join(m['name'] for m in found)}; this case: {me['name']}")
    kept = [files[k]["original"] for k in forwarded if k not in others]
    if kept:
        ctx.warnings.append(f"{', '.join(kept)}: events collected from other computers, shown under this host")
    if me is None:  # only collected logs, or no names at all
        return Path(ctx.info["zip"]["name"]).stem, []
    return me["name"], me["names"]
