"""Intake + extract for loose EVTX evidence: one .evtx file, or a ZIP or .7z holding .evtx files.

The files go to fs/C/Windows/System32/winevt/Logs/, the same place the Velociraptor extract puts
them, so Plaso, Hayabusa, Chainsaw and every later stage run unchanged. The C: path is synthetic:
the original names and SHA-256 of every file are kept in case_info "source".
"""
import collections
import hashlib
import shutil
import zipfile
from pathlib import Path

from .. import store

LOGS = ("C", "Windows", "System32", "winevt", "Logs")
MAGIC = store.EVTX_MAGIC


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(8 << 20):
            h.update(chunk)
    return h.hexdigest()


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


def computers(path: Path, sample=5) -> collections.Counter:
    """Computer names from the first records of a log (pyevtx ships with Plaso)."""
    out = collections.Counter()
    try:
        import pyevtx
    except ImportError:
        return out
    f = pyevtx.file()
    try:
        f.open(str(path))
        for i in range(min(sample, f.number_of_records)):
            try:
                name = f.get_record(i).computer_name
            except Exception:
                continue
            if name:
                out[name] += 1
    except Exception:
        pass
    finally:
        try:
            f.close()
        except Exception:
            pass
    return out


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
    files, health, hosts, seen, seen_records = [], [], collections.Counter(), {}, {}
    placed = skipped = 0

    def take(member, size, open_src):
        nonlocal placed, skipped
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
        c = computers(dest)
        hosts.update(c)
        row.update(state="complete", placed_as=dest.name, sha256=digest, records=n,
                   computers=sorted(c))
        files.append(row)
        placed += 1
        health.append(("C:\\" + "\\".join(LOGS[1:]) + "\\" + dest.name, "evtx", size, size, "complete"))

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
    if not placed:
        raise RuntimeError("no readable .evtx files in the upload")

    # host: the Computer name seen most; several names = logs from several machines in one upload
    hostname = hosts.most_common(1)[0][0] if hosts else Path(ctx.info["zip"]["name"]).stem
    if len(hosts) > 1:
        ctx.warnings.append(f"EVTX files name {len(hosts)} computers ({', '.join(sorted(hosts))}); "
                            f"processed as one case under {hostname}")
    ctx.info["host"] = {"hostname": hostname, "computers": sorted(hosts)}
    ctx.info["layout"]["hosts"] = sorted(hosts)
    ctx.info["source"]["files"] = files
    store.update_case(ctx.cid, host=hostname)

    con = ctx.con
    con.execute("CREATE TABLE health_files(path VARCHAR, accessor VARCHAR, file_size BIGINT, "
                "uploaded_size BIGINT, state VARCHAR)")
    con.executemany("INSERT INTO health_files VALUES(?,?,?,?,?)", health)
    ctx.info["health"] = {"states": {"complete": {"files": placed, "bytes": sum(r[2] for r in health)}},
                          "matched_files": placed, "upload_records": placed}
    ctx.info["extract"] = {"files": placed, "skipped": skipped, "ntfs": 0, "excluded": 0,
                           "sparse_rebuilt": 0, "results": 0, "bytes": sum(r[2] for r in health)}
    return f"{placed} .evtx files placed, {skipped} skipped, host {hostname}"
