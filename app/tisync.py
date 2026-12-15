"""Threat intel bulk worker: works through queued enrichment jobs (VirusTotal, AbuseIPDB) within the
free-tier limits shared with the web process (see ti.reserve). The parse worker stays offline; this is
the only process besides `web` that talks to the TI services.

Run: python -m app.tisync"""
import logging
import signal
import time

from . import hxstore, store, ti

log = logging.getLogger("sungur.tisync")
RUN = True


def stop(*_):
    global RUN
    RUN = False


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    store.init()
    hxstore.init()
    ti.init()
    log.info("tisync started")
    while RUN:
        try:
            wait = ti.work_once()
        except Exception as e:  # noqa: keep the loop alive, the job keeps its state
            log.exception("tisync pass failed: %s", e)
            wait = 30
        end = time.time() + wait
        while RUN and time.time() < end:
            time.sleep(min(1, end - time.time()))


if __name__ == "__main__":
    main()
