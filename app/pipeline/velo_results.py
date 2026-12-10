"""Stage 6: Velociraptor artifact results (results/*.json, JSONL) as tree nodes."""
import time
from urllib.parse import unquote

from . import ql, qi, slug


def run(ctx):
    files = sorted((ctx.meta / "results").glob("*.json"))
    loaded = 0
    for f in files:
        if f.stat().st_size == 0:
            continue
        art = unquote(f.stem)  # Windows.EventLogs.Hayabusa%2FResults -> .../Results
        table = "r_" + slug(art)
        t0 = time.time()
        try:
            ctx.con.execute(f"CREATE TABLE {qi(table)} AS SELECT row_number() OVER () AS row_id, * "
                            f"FROM read_json({ql(str(f))}, format='newline_delimited', "
                            f"sample_size=-1, ignore_errors=true)")
            count = ctx.add_node("velo_" + slug(art), "Velociraptor results", art, table,
                                 f"velociraptor:{art}")
            ctx.add_run("velociraptor result", "-", f.name, t0, "ok", rows=count)
            loaded += 1
        except Exception as e:
            ctx.add_node("velo_" + slug(art), "Velociraptor results", art, None,
                         f"velociraptor:{art}", status="error", note=str(e)[:300])
            ctx.add_run("velociraptor result", "-", f.name, t0, "failed", message=str(e)[:300])
    return f"{loaded} of {len(files)} result sets loaded"
