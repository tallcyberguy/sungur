"""Stage 1: hash the ZIP, detect layout, read host + collection metadata, build collection health."""
import datetime as dt
import hashlib
import json
import zipfile
from urllib.parse import unquote

from .. import store

MATCHES = "results/Windows.Triage.Targets%2FAll_Matches_Metadata.json"
STATE_RANK = {"complete": 0, "sparse": 1, "partial": 2, "missing_in_zip": 3}
CC_STATE = {0: "Unset", 1: "Running", 2: "Finished", 3: "Error"}  # ArtifactCollectorContext.state


def norm(path: str) -> str:
    p = path.replace("/", "\\")
    for pre in ("\\\\.\\", "\\\\?\\"):
        if p.startswith(pre):
            p = p[len(pre):]
    return p.lower()


def usec(v):
    try:
        return dt.datetime.fromtimestamp(int(v) / 1e6, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return None


def jsonl(zf, name):
    out = []
    try:
        with zf.open(name) as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        out.append(json.loads(line))
                    except ValueError:
                        pass
    except KeyError:
        pass
    return out


def jfile(zf, name):
    try:
        return json.loads(zf.read(name))
    except (KeyError, ValueError):
        return {}


def run(ctx):
    if getattr(ctx, "format", "velociraptor") == "evtx":
        from . import evtx_source
        return evtx_source.intake(ctx)
    if getattr(ctx, "format", "velociraptor") == "kape":
        from . import kape_source
        return kape_source.intake(ctx)
    if getattr(ctx, "format", "velociraptor") == "mans":
        from . import mans_source
        return mans_source.intake(ctx)
    if getattr(ctx, "format", "velociraptor") == "memory":
        from . import memory_source
        return memory_source.intake(ctx)
    if getattr(ctx, "format", "velociraptor") == "disk":
        from . import disk_source
        return disk_source.intake(ctx)
    # ---- hash
    h = hashlib.sha256()
    size = 0
    with open(ctx.zip, "rb") as f:
        while chunk := f.read(8 << 20):
            h.update(chunk)
            size += len(chunk)
    ctx.info["zip"] = {"name": ctx.zip.name, "size": size, "sha256": h.hexdigest()}
    ctx.log(f"ZIP sha256 {h.hexdigest()[:16]}…, {size / 1e9:.2f} GB")

    zf = zipfile.ZipFile(ctx.zip)
    names = zf.namelist()
    nameset = set(names)

    # ---- layout: hunt export (<HOST>-<client_id>/collection_context.json) or single collection
    hosts = sorted(n.split("/")[0] for n in names
                   if n.count("/") == 1 and n.endswith("/collection_context.json"))
    if hosts:
        layout = "hunt_export"
    elif "collection_context.json" in nameset:
        layout, hosts = "collection", [""]
    else:
        raise RuntimeError("Not a Velociraptor export: no collection_context.json found")
    host_dir = getattr(ctx, "host_dir", None)
    if host_dir is None or host_dir not in hosts:  # case created before case management
        if len(hosts) > 1:
            ctx.warnings.append(f"ZIP holds {len(hosts)} hosts; this case processes {hosts[0]} (re-upload to split)")
        host_dir = hosts[0]
    ctx.prefix = host_dir + "/" if host_dir else ""
    pre = ctx.prefix
    ctx.info["layout"] = {"type": layout, "hosts": hosts, "processed": host_dir}

    # ---- metadata
    client = jfile(zf, pre + "client_info.json")
    client = {k.lower(): v for k, v in client.items()}  # offline collectors write Hostname, OS, Platform ...
    if not client.get("release") and client.get("platform"):
        client["release"] = " ".join(str(client.get(k) or "") for k in ("platform", "platformversion")).strip() + \
            (f" (kernel {client['kernelversion']})" if client.get("kernelversion") else "")
    cc = jfile(zf, pre + "collection_context.json")
    hunt = jfile(zf, "hunt_info.json") if layout == "hunt_export" else {}
    req = cc.get("request", {}) or {}
    params = {}
    for spec in req.get("specs", []) or []:
        env = {e.get("key"): e.get("value") for e in (spec.get("parameters", {}) or {}).get("env", []) or []}
        if env:
            params[spec.get("artifact", "?")] = env
    hostname = client.get("hostname") or host_dir.rsplit("-C.", 1)[0] or "unknown"
    ctx.info["host"] = {k: client.get(k) for k in ("hostname", "fqdn", "release", "architecture",
                                                     "ip_address", "mac_addresses", "client_id",
                                                     "client_version")}
    ctx.info["host"]["hostname"] = hostname
    from .linux_source import detect_os
    ctx.info["os"] = detect_os(client, req.get("artifacts") or cc.get("artifacts_with_results"))
    ctx.info["collection"] = {
        "status": cc.get("status") or CC_STATE.get(cc.get("state"), "Unknown"),
        "flow_id": cc.get("session_id"),
        "creator": req.get("creator"),
        "artifacts": req.get("artifacts", []),
        "parameters": params,
        "created": usec(cc.get("create_time")),
        "started": usec(cc.get("start_time")),
        "last_active": usec(cc.get("active_time")),
        "duration_s": round((cc.get("execution_duration") or 0) / 1e9, 1),
        "uploaded_files": cc.get("total_uploaded_files"),
        "uploaded_bytes": cc.get("total_uploaded_bytes"),
        "expected_bytes": cc.get("total_expected_uploaded_bytes"),
        "collected_rows": cc.get("total_collected_rows"),
        "outstanding_transactions": cc.get("transactions_outstanding"),
    }
    if hunt:
        ctx.info["hunt"] = {"hunt_id": hunt.get("hunt_id"), "creator": hunt.get("creator"),
                            "created": usec(hunt.get("create_time")), "tags": hunt.get("tags"),
                            "description": hunt.get("hunt_description")}
    issues = [r.get("message", "").strip() for r in jsonl(zf, pre + "log.json")
              if r.get("level") in ("ERROR", "WARN", "WARNING")]
    ctx.info["collection_log_issues"] = issues[:100]
    store.update_case(ctx.cid, host=hostname)

    # ---- health: what was uploaded vs what the target globs matched
    in_zip, sparse = set(), set()
    up_pre = pre + "uploads/"
    for n in names:
        if not n.startswith(up_pre) or n.endswith("/"):
            continue
        is_idx = n.endswith(".idx")
        parts = [unquote(p) for p in n[len(pre):].removesuffix(".idx").split("/")]
        if len(parts) < 4:
            continue
        key = norm("\\".join(parts[2:]))
        (sparse if is_idx else in_zip).add(key)

    files = {}
    for u in jsonl(zf, pre + "uploads.json"):
        comps = u.get("_Components") or []
        key = norm("\\".join(comps[2:])) if len(comps) > 2 else norm(u.get("vfs_path", ""))
        fsize, usize = u.get("file_size") or 0, u.get("uploaded_size") or 0
        if key not in in_zip:
            state = "missing_in_zip"
        elif key in sparse:
            state = "sparse"
        elif usize < fsize:
            state = "partial"
        else:
            state = "complete"
        row = {"path": u.get("vfs_path", key), "accessor": u.get("_accessor", ""),
               "file_size": fsize, "uploaded_size": usize, "state": state}
        old = files.get(key)
        if not old or STATE_RANK[state] < STATE_RANK[old["state"]]:
            files[key] = row

    matches = jsonl(zf, pre + MATCHES)
    for m in matches:
        key = norm(m.get("SourceFile", ""))
        if key and key not in files:
            size = m.get("Size") or 0
            files[key] = {"path": m.get("SourceFile"), "accessor": m.get("Accessor", ""),
                          "file_size": size, "uploaded_size": 0,
                          "state": "not_uploaded" if size else "empty"}

    con = ctx.con
    con.execute("CREATE TABLE health_files(path VARCHAR, accessor VARCHAR, file_size BIGINT, "
                "uploaded_size BIGINT, state VARCHAR)")
    con.executemany("INSERT INTO health_files VALUES(?,?,?,?,?)",
                    [(r["path"], r["accessor"], r["file_size"], r["uploaded_size"], r["state"])
                     for r in files.values()])
    summary = {}
    for r in files.values():
        s = summary.setdefault(r["state"], {"files": 0, "bytes": 0})
        s["files"] += 1
        s["bytes"] += r["file_size"]
    ctx.info["health"] = {"states": summary, "matched_files": len(matches),
                          "upload_records": len(files)}
    nu = summary.get("not_uploaded", {}).get("files", 0)
    status = ctx.info["collection"]["status"]
    return f"{hostname}, collection {status}, {len(files)} files tracked, {nu} not uploaded"
