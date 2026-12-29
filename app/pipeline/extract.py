"""Stage 2: safe extraction of uploads into per-purpose roots, sparse rebuild, metadata copy.

Roots:
  fs/<drive>/...        regular files, Plaso input
  ntfs/<drive>/...      $MFT, $LogFile, $Boot, $Secure:$SDS, $Extend/* (own parsers)
  excluded/<drive>/...  RegBack hives and VSS copies (kept, not parsed in phase 1)
  meta/results/*.json   Velociraptor artifact results
"""
import json
import shutil
import zipfile
from pathlib import Path, PurePosixPath
from urllib.parse import unquote

NTFS_META = {"$mft", "$logfile", "$boot", "$secure:$sds", "$extend", "$mftmirr", "$volume", "$bitmap"}


def drive_of(accessor: str, device: str):
    """Map the device component to a root name: C:, \\\\.\\C: -> C; shadow copies -> VSS<n>."""
    d = device.replace("/", "\\")
    if "HarddiskVolumeShadowCopy" in d:
        return "VSS" + d.rsplit("HarddiskVolumeShadowCopy", 1)[1].strip("\\")
    d = d.removeprefix("\\\\.\\").removeprefix("\\\\?\\")
    if len(d) == 2 and d[1] == ":" and d[0].isalpha():
        return d[0].upper()
    return None


def rebuild_sparse(compact: Path, idx: dict, dest: Path):
    """Write dest at original size: stored ranges go to their original offsets, sparse ranges stay holes."""
    ranges = idx.get("ranges") or []
    total = max((r.get("original_offset", 0) + r.get("length", 0) for r in ranges), default=0)
    with open(compact, "rb") as src, open(dest, "wb") as dst:
        for r in ranges:
            if not r.get("file_length"):
                continue
            src.seek(r.get("file_offset", 0))
            dst.seek(r.get("original_offset", 0))
            remaining = r["file_length"]
            while remaining:
                chunk = src.read(min(remaining, 8 << 20))
                if not chunk:
                    break
                dst.write(chunk)
                remaining -= len(chunk)
        dst.truncate(total)


def run(ctx):
    if getattr(ctx, "format", "velociraptor") == "evtx":
        from . import evtx_source
        return evtx_source.extract(ctx)
    if getattr(ctx, "format", "velociraptor") == "kape":
        from . import kape_source
        return kape_source.extract(ctx)
    if getattr(ctx, "format", "velociraptor") == "mans":
        from . import mans_source
        return mans_source.extract(ctx)
    if getattr(ctx, "format", "velociraptor") == "memory":
        from . import memory_source
        return memory_source.extract(ctx)
    if getattr(ctx, "format", "velociraptor") == "disk":
        from . import disk_source
        return disk_source.extract(ctx)
    from . import linux_source
    linux = linux_source.is_linux(ctx.info)
    pre = ctx.prefix
    stats = {"uac_files": 0, "uac_skipped": 0, "uac_archives": 0, "files": 0, "sparse_rebuilt": 0, "ntfs": 0, "excluded": 0, "skipped": 0,
             "results": 0, "bytes": 0}
    skipped = []
    (ctx.meta / "results").mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(ctx.zip) as zf:
        infos = {i.filename: i for i in zf.infolist()}
        for name, info in sorted(infos.items()):
            if not name.startswith(pre) or name.endswith("/") or name.endswith(".idx"):
                continue
            rel = name[len(pre):]
            # Velociraptor results and metadata
            if rel.startswith("results/") and rel.endswith(".json") and rel.count("/") == 1:
                target = ctx.meta / "results" / PurePosixPath(rel).name
                with zf.open(info) as s, open(target, "wb") as d:
                    shutil.copyfileobj(s, d, 8 << 20)
                stats["results"] += 1
                continue
            if not rel.startswith("uploads/"):
                continue
            parts = [unquote(p) for p in rel.split("/")]
            if linux and len(parts) == 3 and parts[1] == "file" and linux_source.UAC_RE.match(parts[2]):
                tmp = ctx.ext / "uac_archive" / parts[2]
                tmp.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as s, open(tmp, "wb") as d:
                    shutil.copyfileobj(s, d, 8 << 20)
                linux_source.unpack_uac(ctx, tmp, stats)
                tmp.unlink()
                stats["uac_archives"] += 1
                continue
            if linux and len(parts) >= 3 and parts[1] == "auto":  # uploads/auto/<absolute path>
                parts = parts[:2] + [linux_source.ROOT] + parts[2:]
            if len(parts) < 4:
                stats["skipped"] += 1
                continue
            root = linux_source.ROOT if linux and parts[2] == linux_source.ROOT else drive_of(parts[1], parts[2])
            rest = parts[3:]
            if root is None or any(p in ("", ".", "..") or "/" in p or "\x00" in p for p in rest):
                stats["skipped"] += 1
                skipped.append(rel)
                continue
            if linux and linux_source.skip_nested(rest, info.file_size, stats):
                continue
            low = [p.lower() for p in rest]
            if linux:
                base, key = ctx.fs, "files"
            elif root.startswith("VSS") or (len(low) > 4 and low[:4] == ["windows", "system32", "config", "regback"]):
                base, key = ctx.excluded, "excluded"
            elif low[0] in NTFS_META:
                base, key = ctx.ntfs, "ntfs"
            else:
                base, key = ctx.fs, "files"
            dest = base / root / Path(*rest)
            if not dest.resolve().is_relative_to(base.resolve()):
                raise RuntimeError(f"unsafe path in ZIP: {name}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            idx_name = name + ".idx"
            if dest.exists() and dest.stat().st_size >= info.file_size and idx_name not in infos:
                continue  # same file uploaded by two accessors: keep the first full copy
            if idx_name in infos:
                tmp = dest.with_name(dest.name + ".compact")
                with zf.open(info) as s, open(tmp, "wb") as d:
                    shutil.copyfileobj(s, d, 8 << 20)
                rebuild_sparse(tmp, json.loads(zf.read(idx_name)), dest)
                tmp.unlink()
                stats["sparse_rebuilt"] += 1
            else:
                with zf.open(info) as s, open(dest, "wb") as d:
                    shutil.copyfileobj(s, d, 8 << 20)
            stats[key] += 1
            stats["bytes"] += info.file_size
    ctx.info["extract"] = stats
    if skipped:
        ctx.info["extract_skipped"] = skipped[:200]
    if linux:
        if w := linux_source.nested_warning(stats):
            ctx.warnings.append(w)
        return (f"{stats['files']} files, {stats['uac_archives']} UAC archive(s) with {stats['uac_files']} output "
                f"files ({stats['uac_skipped']} links/specials skipped), {stats['results']} result sets")
    return (f"{stats['files']} files, {stats['ntfs']} NTFS metadata, {stats['excluded']} excluded, "
            f"{stats['sparse_rebuilt']} sparse rebuilt, {stats['results']} result sets")
