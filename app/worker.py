"""Worker: picks queued cases from app.db and runs the pipeline. Runs with no network."""
import logging
import time
import traceback

from . import store
from .pipeline import run_case

logging.basicConfig(level=logging.INFO, format="%(asctime)s worker %(levelname)s %(message)s")
log = logging.getLogger("worker")


def main():
    store.init()
    store.requeue_stale()
    log.info("worker ready")
    while True:
        cid = store.claim_next()
        if not cid:
            time.sleep(2)
            continue
        log.info("case %s: start", cid)
        t = time.time()
        try:
            warnings = run_case(cid)
            msg = f"Complete in {int(time.time() - t)} s"
            if warnings:
                msg += f" ({warnings} stage warning{'s' if warnings > 1 else ''})"
            store.finish_case(cid)
            store.update_case(cid, status="done", stage="", message=msg)
            log.info("case %s: %s", cid, msg)
        except Exception as e:  # fatal stage failure
            log.error("case %s failed: %s", cid, traceback.format_exc())
            store.update_case(cid, status="failed", error=str(e)[:2000], message="Failed")


if __name__ == "__main__":
    main()
