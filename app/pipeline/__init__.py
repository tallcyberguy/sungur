"""Pipeline runner: stages write into a building DuckDB file that replaces case.duckdb at the end."""
import json
import shutil
import time
import traceback
from pathlib import Path

import duckdb
import yaml

from .. import store

REGISTRY = yaml.safe_load((Path(__file__).parent.parent / "nodes.yaml").read_text())


def slug(text: str) -> str:
    out = "".join(ch.lower() if ch.isalnum() else "_" for ch in text)
    while "__" in out:
        out = out.replace("__", "_")
    return out.strip("_")


def qi(name: str) -> str:
    """Quote a SQL identifier."""
    return '"' + name.replace('"', '""') + '"'


def ql(text: str) -> str:
    """Quote a SQL string literal."""
    return "'" + text.replace("'", "''") + "'"


def columns_first(con, table, first):
    """Reorder a table: row_id, then `first`, then the rest. The evidence grid shows columns in table order."""
    cols = ", ".join(qi(c) for c in first)
    con.execute(f"CREATE OR REPLACE TABLE {qi(table)} AS SELECT row_id, {cols}, * EXCLUDE (row_id, {cols}) "
                f"FROM {qi(table)} ORDER BY row_id")


class Ctx:
    def __init__(self, cid: str, fresh: bool = True):
        self.cid = cid
        self.dir = store.case_dir(cid)
        row = store.get_case(cid) or {}
        self.host_dir = row.get("host_dir")   # host folder inside a hunt export ("" = single collection)
        self.format = row.get("source_format") or "velociraptor"  # "evtx": loose event logs (evtx_source.py)
        self.disk_full = bool(row.get("disk_full"))   # disk image: parse the whole file system, not just triage
        if row.get("zip_path"):
            self.zip = Path(row["zip_path"])
            if not self.zip.is_file():
                raise RuntimeError(f"ZIP not found: {self.zip.name}")
        else:  # cases from before case management keep the ZIP in their own folder
            zips = sorted((self.dir / "original").glob("*.zip"))
            if not zips:
                raise RuntimeError("no ZIP in case folder")
            self.zip = zips[0]
        self.password = store.load_password(self.zip)  # archive password, only for encrypted evidence
        self.ext = self.dir / "extracted"
        self.fs = self.ext / "fs"            # Plaso input
        self.ntfs = self.ext / "ntfs"        # $MFT, $J, $LogFile ... (own parsers)
        self.excluded = self.ext / "excluded"  # RegBack etc.: kept, not parsed
        self.meta = self.ext / "meta"        # Velociraptor metadata + results/*.json
        self.parsed = self.dir / "parsed"
        self.logs = self.dir / "logs"
        if fresh:
            for d in (self.ext, self.parsed):
                if d.exists():
                    shutil.rmtree(d)
        for d in (self.fs, self.ntfs, self.excluded, self.meta, self.parsed, self.logs):
            d.mkdir(parents=True, exist_ok=True)
        if fresh:
            (self.logs / "pipeline.log").unlink(missing_ok=True)
        self.prefix = ""        # "<HOST>-<client_id>/" inside a hunt export, set by intake
        self.building = self.dir / "case.duckdb.building"
        self.building.unlink(missing_ok=True)
        Path(str(self.building) + ".wal").unlink(missing_ok=True)
        self.nodes = []
        self.runs = []
        self.info = {}
        if not fresh:  # detections only: start from the finished database
            shutil.copyfile(self.dir / "case.duckdb", self.building)
        self.con = duckdb.connect(str(self.building))
        if not fresh:
            con = self.con
            cols = [d[0] for d in con.execute("SELECT * FROM nodes ORDER BY ord").description]
            self.nodes = [dict(zip(cols, r)) for r in con.execute("SELECT * FROM nodes ORDER BY ord").fetchall()]
            for n in self.nodes:
                n.pop("ord", None)
            cols = [d[0] for d in con.execute("SELECT * FROM parser_runs").description]
            self.runs = [dict(zip(cols, r)) for r in con.execute(
                "SELECT * FROM parser_runs WHERE stage <> 'detect'").fetchall()]
            self.info = {k: json.loads(v) for k, v in con.execute("SELECT key, value FROM case_info").fetchall()}
            for k in ("findings", "findings_linked", "detection_versions", "pipeline_warnings"):
                self.info.pop(k, None)
            self.runs = [r for r in self.runs if r["stage"] not in ("registry", "connections")]
            self.info.pop("connections", None)
            self.info.pop("registry", None)
            for t in ("nodes", "parser_runs", "case_info", "findings"):
                con.execute(f"DROP TABLE IF EXISTS {t}")
        self.warnings = []
        self.stage = ""

    # ---- logging / progress
    def log(self, msg: str, progress: bool = True):
        line = time.strftime("%Y-%m-%d %H:%M:%S ") + f"[{self.stage}] {msg}\n"
        with open(self.logs / "pipeline.log", "a") as f:
            f.write(line)
        if progress:
            store.update_case(self.cid, message=msg[:300])

    # ---- registry of tree nodes and parser runs
    def add_node(self, node_id, group, label, table, source, parent=None, status="ok",
                 note="", columns=None, hide=None):
        count = 0
        if table and status == "ok":
            count = self.con.execute(f"SELECT count(*) FROM {qi(table)}").fetchone()[0]
        self.nodes.append(dict(id=node_id, group=group, label=label, table=table, source=source,
                               parent=parent, status=status, note=note, count=count,
                               columns=json.dumps(columns or []), hide=json.dumps(hide or [])))
        return count

    def add_run(self, tool, version, command, started, status, rows=0, warnings=0, message=""):
        self.runs.append(dict(stage=self.stage, tool=tool, version=version, command=command,
                              started=started, seconds=round(time.time() - started, 1),
                              status=status, rows=rows, warnings=warnings, message=message))

    # ---- loading helpers
    def load_json(self, table, path: Path, columns: dict):
        cols = "{" + ",".join(f"{ql(k)}: {ql(v)}" for k, v in columns.items()) + "}"
        self.con.execute(f"DROP TABLE IF EXISTS {qi(table)}")
        self.con.execute(f"CREATE TABLE {qi(table)} AS SELECT * FROM read_json({ql(str(path))}, "
                         f"format='newline_delimited', columns={cols})")

    def load_csv(self, table, path: Path, columns: dict):
        cols = "{" + ",".join(f"{ql(k)}: {ql(v)}" for k, v in columns.items()) + "}"
        self.con.execute(f"DROP TABLE IF EXISTS {qi(table)}")
        self.con.execute(f"CREATE TABLE {qi(table)} AS SELECT * FROM read_csv({ql(str(path))}, "
                         f"header=true, columns={cols}, quote='\"', escape='\"', "
                         f"null_padding=true, strict_mode=false)")


def _finalize(ctx: Ctx):
    con = ctx.con
    con.execute("CREATE TABLE nodes(id VARCHAR, \"group\" VARCHAR, label VARCHAR, \"table\" VARCHAR, "
                "source VARCHAR, parent VARCHAR, status VARCHAR, note VARCHAR, count BIGINT, "
                "columns VARCHAR, hide VARCHAR, ord INTEGER)")
    for i, n in enumerate(ctx.nodes):
        con.execute("INSERT INTO nodes VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    (n["id"], n["group"], n["label"], n["table"], n["source"], n["parent"],
                     n["status"], n["note"], n["count"], n["columns"], n["hide"], i))
    con.execute("CREATE TABLE parser_runs(stage VARCHAR, tool VARCHAR, version VARCHAR, "
                "command VARCHAR, started DOUBLE, seconds DOUBLE, status VARCHAR, \"rows\" BIGINT, "
                "warnings BIGINT, message VARCHAR)")
    for r in ctx.runs:
        con.execute("INSERT INTO parser_runs VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (r["stage"], r["tool"], r["version"], r["command"], r["started"], r["seconds"],
                     r["status"], r["rows"], r["warnings"], r["message"]))
    ctx.info["pipeline_warnings"] = ctx.warnings
    con.execute("CREATE TABLE case_info(key VARCHAR, value VARCHAR)")
    for k, v in ctx.info.items():
        con.execute("INSERT INTO case_info VALUES(?,?)", (k, json.dumps(v, default=str)))
    summary = {"levels": {}, "host": (ctx.info.get("host") or {}).get("hostname"),
               "collection": (ctx.info.get("collection") or {}).get("status"),
               "connections": ctx.info.get("connections"), "registry": ctx.info.get("registry")}
    try:
        summary["levels"] = dict(con.execute("SELECT level, count(*) FROM findings WHERE NOT suppressed GROUP BY 1").fetchall())
        summary["rules"] = con.execute("SELECT count(DISTINCT source || rule_title) FROM findings WHERE NOT suppressed").fetchone()[0]
    except Exception:
        pass
    con.execute("CHECKPOINT")
    con.close()
    store.close_case_db(ctx.cid)
    store.update_case(ctx.cid, summary=json.dumps(summary, default=str))
    ctx.building.replace(ctx.dir / "case.duckdb")


def run_case(cid: str) -> int:
    from . import (connections, detect, extract, gaps, hives, intake, linux_source, logfile_stage, memory_stage, mft_stage,
                   plaso_stage, registry, usn_stage, velo_results)

    marker = store.case_dir(cid) / "redetect"
    redetect = marker.exists() and (store.case_dir(cid) / "case.duckdb").exists()
    marker.unlink(missing_ok=True)
    ctx = Ctx(cid, fresh=not redetect)
    if redetect:
        ctx.stage = "registry"
        ctx.log("re-running registry, connections and detections on parsed data", progress=False)
    plan = [] if redetect else [
        ("intake", intake.run, True),
        ("extract", extract.run, True),
        ("hives", hives.run, False),   # before Plaso: it reads the hives too
        ("plaso", plaso_stage.run, False),
        ("mft", mft_stage.run, False),
        ("usn", usn_stage.run, False),
        ("logfile", logfile_stage.run, False),
        ("gaps", gaps.run, False),
        ("velociraptor", velo_results.run, False),
        ("linux", linux_source.run, False),
        ("memory", memory_stage.run, False),  # no-op unless the case is a memory image
    ]
    plan += [
        ("registry", registry.run, False),
        ("connections", connections.run, False),
        ("detect", detect.run, False),
        ("finalize", _finalize, True),
    ]
    failed = 0
    windows_only = {"hives", "mft", "usn", "logfile", "gaps", "registry"}  # $MFT, $J, $LogFile, task XML / PowerShell, registry hives
    for name, fn, fatal in plan:
        if name in windows_only and ctx.info.get("os") == "linux":
            store.stage_set(cid, name, "done", "skipped: Linux collection")
            continue
        ctx.stage = name
        store.update_case(cid, stage=name)
        store.stage_set(cid, name, "running")
        ctx.log("started")
        try:
            msg = fn(ctx) or ""
            store.stage_set(cid, name, "done", msg)
            if name != "finalize":
                ctx.log(f"done {msg}", progress=False)
        except Exception as e:
            ctx.log("ERROR " + traceback.format_exc(), progress=False)
            store.stage_set(cid, name, "failed", str(e)[:500])
            if fatal:
                try:
                    ctx.con.close()
                except Exception:
                    pass
                raise
            failed += 1
            ctx.warnings.append(f"{name}: {e}")
    return failed
