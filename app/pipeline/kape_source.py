"""Intake + extract for KAPE target collections (KapeTriage, !SANS_Triage or any other target), in a ZIP or .7z.

KAPE writes <tdest>/<drive>/<original path> with the drive letter as a folder (C, D), shadow copies as
VSS<n>, and renames the NTFS streams it cannot write on Windows: $UsnJrnl:$J -> $Extend/$J,
$Secure:$SDS -> $Secure_$SDS. This adapter maps that tree onto the same roots the Velociraptor extract
produces, so every later stage runs unchanged:

  fs/<drive>/...        regular files (Plaso, registry, gaps, masstin, Hayabusa, Chainsaw)
  ntfs/<drive>/...      $MFT, $LogFile, $Boot, $Secure:$SDS, $Extend/$UsnJrnl:$J ...
  excluded/<drive>/...  RegBack hives and shadow copies (VSS<n>)
  meta/kape/            KAPE's CopyLog / SkipLog / ConsoleLog

Collection health comes from the CopyLog: every file KAPE says it copied, checked against the archive.
"""
import csv
import datetime as dt
import os
import re
import shutil
from pathlib import Path

from .. import store
from .evtx_source import computers, sha256_file

NTFS_ROOT = {"$mft": "$MFT", "$logfile": "$LogFile", "$boot": "$Boot", "$mftmirr": "$MFTMirr",
             "$volume": "$Volume", "$bitmap": "$Bitmap", "$secure_$sds": "$Secure:$SDS",
             "$secure:$sds": "$Secure:$SDS", "$sds": "$Secure:$SDS"}
USN = {"$j": "$UsnJrnl:$J", "$usnjrnl$j": "$UsnJrnl:$J", "$usnjrnl_$j": "$UsnJrnl:$J", "$usnjrnl:$j": "$UsnJrnl:$J",
       "$usnjrnl%3a$j": "$UsnJrnl:$J", "$max": "$UsnJrnl:$Max", "$usnjrnl$max": "$UsnJrnl:$Max",
       "$usnjrnl_$max": "$UsnJrnl:$Max", "$usnjrnl:$max": "$UsnJrnl:$Max"}
REGBACK = ["windows", "system32", "config", "regback"]
# <yyyy-MM-ddTHH_mm_ss_fffffff>_<target or (Multiple)>_CopyLog.csv
TARGET_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d_\d\d_\d\d_\d+_(.+)_(?:copylog|skiplog)\.csv$", re.I)


def place(drive: str, rest: list):
    """(root name, drive folder, path parts) for one file under a KAPE drive folder."""
    if drive.lower().startswith("vss"):
        return "excluded", "VSS" + drive[3:], rest
    d = (drive or "C").upper()
    low = [p.lower() for p in rest]
    if len(rest) == 1 and low[0] in NTFS_ROOT:
        return "ntfs", d, [NTFS_ROOT[low[0]]]
    if len(rest) == 1 and low[0] == "$j":  # KAPE's fallback $J target (mounted images) saves it at the root
        return "ntfs", d, ["$Extend", "$UsnJrnl:$J"]
    if low[0] == "$extend":
        return "ntfs", d, ["$Extend", *rest[1:-1], USN.get(low[-1], rest[-1])]
    if len(rest) > 4 and low[:4] == REGBACK:
        return "excluded", d, rest
    return "fs", d, rest


def intake(ctx):
    """Stage 1 for KAPE: hash the upload, find this host's drive tree and KAPE's logs."""
    sha = sha256_file(ctx.zip)
    size = ctx.zip.stat().st_size
    ctx.info["zip"] = {"name": ctx.zip.name, "size": size, "sha256": sha}
    ctx.log(f"evidence sha256 {sha[:16]}…, {size / 1e9:.2f} GB")
    password = getattr(ctx, "password", None)
    listed = store.archive_files(ctx.zip, password)
    if listed is None:
        raise RuntimeError("KAPE evidence must be a ZIP or .7z")
    files, encrypted, container = listed
    if encrypted and not password:
        raise RuntimeError(store.NEEDS_PASSWORD + " (re-upload it with the password)")
    layout = store.kape_layout(n for n, _ in files)
    prefix = ctx.host_dir if ctx.host_dir in layout else (sorted(layout) or [None])[0]
    if prefix is None:
        raise RuntimeError("no KAPE drive tree found in the archive")
    if len(layout) > 1 and ctx.host_dir not in layout:
        ctx.warnings.append(f"archive holds {len(layout)} KAPE trees; this case processes '{prefix}'")
    pre = prefix + "/" if prefix else ""
    mine = [(n, s) for n, s in files if n.replace("\\", "/").startswith(pre)]
    logs = [n for n, _ in mine if "/" not in n[len(pre):] and store.KAPE_LOG.search(n)]
    targets = sorted({m.group(1) for n in logs if (m := TARGET_RE.match(Path(n).name))})
    ctx.info["layout"] = {"type": "kape", "container": container, "hosts": sorted(layout), "processed": prefix}
    ctx.info["source"] = {"format": "kape", "container": container, "encrypted": encrypted, "prefix": prefix,
                          "drives": layout[prefix], "logs": [Path(n).name for n in logs], "targets": targets}
    ctx._kape = {"prefix": prefix, "drives": layout[prefix], "sizes": {n[len(pre):]: s for n, s in mine}}
    return f"KAPE tree '{prefix or '(root)'}', drives {', '.join(d or '(none, as C)' for d in layout[prefix])}, " \
           f"{len(mine)} files, {len(logs)} KAPE logs"


def copylog_rows(paths):
    rows = []
    for p in paths:
        with open(p, encoding="utf-8-sig", errors="replace", newline="") as f:
            rows += list(csv.DictReader(f))
    return rows


def parse_ts(v):
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%m/%d/%Y %H:%M:%S", "%m/%d/%Y %I:%M:%S %p"):
        try:
            return dt.datetime.strptime(v.strip()[:26], fmt)
        except (ValueError, AttributeError):
            continue
    return None


def hostname(ctx):
    """Computer name from the SYSTEM hive, else from event logs, else the wrapper folder name."""
    from .registry import Hive
    for drive in sorted(p for p in ctx.fs.iterdir() if p.is_dir()):
        hive = drive / "Windows" / "System32" / "config" / "SYSTEM"
        if hive.is_file():
            try:
                h = Hive(hive, "")
                k = h.key(r"{ccs}\Control\ComputerName\ComputerName")
                name = k.get_value("ComputerName") if k else None
                if name:
                    return str(name), "SYSTEM hive"
            except Exception:
                pass
    for log in ("Security.evtx", "System.evtx"):
        for p in ctx.fs.glob(f"*/Windows/System32/winevt/Logs/{log}"):
            c = computers(p)
            if c:
                return c.most_common(1)[0][0], "event logs"
    prefix = ctx._kape["prefix"]
    if prefix:
        return prefix.rsplit("/", 1)[-1], "folder name"
    return Path(ctx.zip.name).stem, "file name"


def extract(ctx):
    """Stage 2 for KAPE: unpack once with 7-Zip (ZIP or .7z, encrypted or not), move files into the roots."""
    if not hasattr(ctx, "_kape"):
        intake(ctx)
    k = ctx._kape
    prefix, drives = k["prefix"], set(k["drives"])
    pre = prefix + "/" if prefix else ""
    tmp = ctx.ext / "kape_unpack"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    password = getattr(ctx, "password", None)
    args = ["-y", "-bd", f"-o{tmp}", "-spd", "--", str(ctx.zip)] + ([prefix] if prefix else [])
    p = store.run_7z("x", password, *args)
    if p.returncode not in (0, 1):
        (ctx.logs / "7z.log").write_text(p.stdout + p.stderr)
        err = store.password_error(p.stdout + p.stderr, password)
        raise RuntimeError(str(err) if err else f"7z failed (exit {p.returncode}), see 7z.log")
    if p.returncode == 1:
        (ctx.logs / "7z.log").write_text(p.stdout + p.stderr)
        ctx.warnings.append("7z finished with warnings, see 7z.log")

    (ctx.meta / "kape").mkdir(parents=True, exist_ok=True)
    roots = {"fs": ctx.fs, "ntfs": ctx.ntfs, "excluded": ctx.excluded}
    stats = {"files": 0, "ntfs": 0, "excluded": 0, "skipped": 0, "logs": 0, "other": 0, "bytes": 0,
             "sparse_rebuilt": 0, "results": 0}
    placed = {}  # archive path under the prefix, lower case -> (size, dest)
    skipped, logs = [], []
    base = tmp / prefix if prefix else tmp
    root_real = tmp.resolve()
    try:
        for dirpath, dirnames, filenames in os.walk(base):
            for fn in filenames:
                src = Path(dirpath) / fn
                rel = src.relative_to(base).parts
                if src.is_symlink() or not src.resolve().is_relative_to(root_real):
                    skipped.append("/".join(rel))
                    continue
                if len(rel) == 1 and store.KAPE_LOG.search(fn):
                    shutil.move(src, ctx.meta / "kape" / fn)
                    logs.append(ctx.meta / "kape" / fn)
                    stats["logs"] += 1
                    continue
                if "" in drives and rel[0] not in drives:
                    drive, rest = "", list(rel)
                elif rel[0] in drives and len(rel) > 1:
                    drive, rest = rel[0], list(rel[1:])
                else:
                    stats["other"] += 1  # outside the drive tree (other tools' output, notes)
                    continue
                if any(x in ("", ".", "..") or "\x00" in x for x in rest):
                    skipped.append("/".join(rel))
                    continue
                key, d, parts = place(drive, rest)
                dest = roots[key] / d / Path(*parts)
                if not dest.resolve().is_relative_to(roots[key].resolve()):
                    raise RuntimeError(f"unsafe path in archive: {'/'.join(rel)}")
                if dest.exists():
                    skipped.append("/".join(rel))
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                size = src.stat().st_size
                os.replace(src, dest)
                stats["files" if key == "fs" else key] += 1
                stats["bytes"] += size
                placed["/".join(rel).lower()] = (size, dest)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if not placed:
        raise RuntimeError("no files under the KAPE drive folders")
    stats["skipped"] = len(skipped)
    ctx.info["extract"] = stats
    if skipped:
        ctx.info["extract_skipped"] = skipped[:200]

    # ---- host
    name, how = hostname(ctx)
    ctx.info["host"] = {"hostname": name, "hostname_source": how}
    store.update_case(ctx.cid, host=name)

    # ---- collection health from KAPE's CopyLog: what KAPE copied vs what is in the archive
    copy = [p for p in logs if re.search(r"copylog\.csv$", p.name, re.I)]
    skip = [p for p in logs if re.search(r"skiplog\.csv$", p.name, re.I)]
    console = [p for p in logs if re.search(r"consolelog\.txt$", p.name, re.I)]
    health = []
    rows = copylog_rows(copy)
    seen_keys = set()
    for r in rows:
        dest = (r.get("DestinationFile") or "").replace("\\", "/").split("/")
        size = int(float(r.get("FileSize") or 0)) if (r.get("FileSize") or "").strip() else 0
        key = next(("/".join(dest[j:]).lower() for j in range(len(dest)) if "/".join(dest[j:]).lower() in placed),
                   None)
        if key is None:
            state, got = "missing_in_zip", 0
        else:
            seen_keys.add(key)
            got = placed[key][0]
            state = "partial" if got < size else "complete"
        health.append((r.get("SourceFile") or r.get("DestinationFile") or "?", "kape", size, got, state))
    if not rows:  # no CopyLog in the archive: list what is there
        for key, (size, dest) in placed.items():
            health.append((key, "kape", size, size, "complete"))
    con = ctx.con
    con.execute("CREATE TABLE health_files(path VARCHAR, accessor VARCHAR, file_size BIGINT, "
                "uploaded_size BIGINT, state VARCHAR)")
    con.executemany("INSERT INTO health_files VALUES(?,?,?,?,?)", health)
    states = {}
    for _, _, fs, _, st in health:
        s = states.setdefault(st, {"files": 0, "bytes": 0})
        s["files"] += 1
        s["bytes"] += fs
    ctx.info["health"] = {"states": states, "matched_files": len(rows) or len(placed), "upload_records": len(health)}

    skip_reasons = {}
    for r in copylog_rows(skip):
        reason = (r.get("Reason") or "?").strip()
        skip_reasons[reason] = skip_reasons.get(reason, 0) + 1
    issues = []
    for p in console:
        for line in p.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            if re.search(r"\b(error|warn(ing)?|failed|exception)\b", line, re.I):
                issues.append(line.strip()[:400])
    ctx.info["collection_log_issues"] = issues[:100]

    times = [t for t in (parse_ts(r.get("CopiedTimestamp") or "") for r in rows) if t]
    bad = sum(v["files"] for s, v in states.items() if s in ("missing_in_zip", "partial"))
    ctx.info["collection"] = {
        "status": ("Files missing (KAPE)" if bad else "Complete (KAPE)") if rows else "KAPE (no copy log)",
        "artifacts": ctx.info["source"].get("targets", []),
        "created": min(times).strftime("%Y-%m-%d %H:%M:%S") if times else None,
        "last_active": max(times).strftime("%Y-%m-%d %H:%M:%S") if times else None,
        "uploaded_files": len(placed), "uploaded_bytes": stats["bytes"],
        "expected_bytes": sum(h[2] for h in health) if rows else stats["bytes"],
    }
    ctx.info["source"].update(copied=len(rows), skip_reasons=skip_reasons, missing=bad)
    return (f"{stats['files']} files, {stats['ntfs']} NTFS metadata, {stats['excluded']} excluded, "
            f"{stats['logs']} KAPE logs, host {name} ({how})" + (f", {bad} copied files missing" if bad else ""))
