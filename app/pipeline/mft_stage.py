"""Stage 4: record-based $MFT parsing (one row per file record, $SI and $FN timestamps as columns).

Uses the `mft` library (Rust core, Python bindings). Phase 0 decision D4.
"""
import csv
import time

from . import slug

COLUMNS = {
    "row_id": "BIGINT", "entry": "BIGINT", "seq": "INTEGER", "in_use": "BOOLEAN", "is_dir": "BOOLEAN",
    "path": "VARCHAR", "name": "VARCHAR", "ext": "VARCHAR", "size": "BIGINT",
    "si_created": "TIMESTAMP", "si_modified": "TIMESTAMP", "si_mft_modified": "TIMESTAMP",
    "si_accessed": "TIMESTAMP", "fn_created": "TIMESTAMP", "fn_modified": "TIMESTAMP",
    "fn_mft_modified": "TIMESTAMP", "fn_accessed": "TIMESTAMP", "hard_links": "INTEGER",
    "si_before_fn": "BOOLEAN", "si_usec_zero": "BOOLEAN",
}


def ts(d):
    if d is None:
        return ""
    try:
        if d.tzinfo is not None:
            off = d.utcoffset()
            d = d.replace(tzinfo=None) - off if off else d.replace(tzinfo=None)
        return d.isoformat(sep=" ", timespec="microseconds")
    except Exception:
        return ""


def b(v):
    return "" if v is None else ("true" if v else "false")


def parse_mft(path, drive, writer, start_id):
    from mft import PyMftParser

    rid = start_id
    errors = 0
    for e in PyMftParser(str(path)).entries():
        if isinstance(e, Exception):
            errors += 1
            continue
        if e.base_entry_id not in (0, e.entry_id):
            continue  # extension record, belongs to its base record
        si = fn = fn_dos = None
        for a in e.attributes():
            if isinstance(a, Exception):
                continue
            tn = a.type_name
            if tn == "StandardInformation" and si is None:
                si = a.attribute_content
            elif tn == "FileName":
                c = a.attribute_content
                if str(getattr(c, "namespace", "")).upper() == "DOS":
                    fn_dos = fn_dos or c
                elif fn is None:
                    fn = c
        fn = fn or fn_dos
        if si is None and fn is None:
            continue
        name = fn.name if fn else (e.full_path or "").rsplit("\\", 1)[-1]
        ext = name.rsplit(".", 1)[1].lower() if (not e.is_dir and "." in name) else ""
        si_c = si.created if si else None
        fn_c = fn.created if fn else None
        rid += 1
        writer.writerow([
            rid, e.entry_id, e.sequence, b(e.is_allocated), b(e.is_dir),
            f"{drive}:\\{e.full_path}", name, ext, e.file_size or 0,
            ts(si_c), ts(si.modified if si else None), ts(si.mft_modified if si else None),
            ts(si.accessed if si else None),
            ts(fn_c), ts(fn.modified if fn else None), ts(fn.mft_modified if fn else None),
            ts(fn.accessed if fn else None), e.hard_link_count,
            b(si_c < fn_c) if (si_c and fn_c) else "",
            b(si_c.microsecond == 0) if si_c else "",
        ])
    return rid, errors


def run(ctx):
    mfts = sorted(p for p in ctx.ntfs.glob("*/$MFT"))
    if not mfts:
        ctx.add_node("mft", "File system", "$MFT", None, "mft", status="empty",
                     note="$MFT not collected")
        return "no $MFT collected"
    msgs = []
    for path in mfts:
        drive = path.parent.name
        t0 = time.time()
        ctx.log(f"Parsing {drive}:\\$MFT ({path.stat().st_size / 1e6:.0f} MB)")
        csv_path = ctx.parsed / f"mft_{drive}.csv"
        with open(csv_path, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(list(COLUMNS))
            rows, errors = parse_mft(path, drive, w, 0)
        table = f"mft_{slug(drive)}"
        ctx.load_csv(table, csv_path, COLUMNS)
        csv_path.unlink()
        node_id = "mft" if len(mfts) == 1 else f"mft_{slug(drive)}"
        label = "$MFT" if len(mfts) == 1 else f"$MFT ({drive}:)"
        count = ctx.add_node(node_id, "File system", label, table, "mft")
        ctx.add_run("mft (record-based)", "mft 0.11", f"PyMftParser({drive}:\\$MFT)", t0, "ok",
                    rows=count, warnings=errors)
        msgs.append(f"{drive}: {count:,} records")

    # collected NTFS artifacts whose parsers come in phase 2
    for rel, label in (("$LogFile", "$LogFile"),):
        hits = list(ctx.ntfs.glob(f"*/{rel}"))
        if hits:
            ctx.add_node(f"todo_{slug(label)}", "File system", label, None, "planned", status="planned",
                         note="Collected; no parser yet")
    return "; ".join(msgs)
