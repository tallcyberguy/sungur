"""Worker: picks queued cases from app.db and runs the pipeline. Runs with no network.
Starts app.iocseen next to it, so that a long parse does not hold up the IOC search."""
import logging
import subprocess
import sys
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
    iocs, started = None, 0
    while True:
        if (iocs is None or iocs.poll() is not None) and time.time() - started > 60:  # searches collections for the IOCs on the lists
            iocs, started = subprocess.Popen([sys.executable, "-m", "app.iocseen"]), time.time()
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
