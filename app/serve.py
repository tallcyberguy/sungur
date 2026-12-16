"""Start the web service over HTTPS:  python -m app.serve

Prepares the certificate (app/tls.py), logs its fingerprint and names, then runs uvicorn with TLS on port 8443.
There is no plain-HTTP listener, so the session cookie is always marked Secure.
"""
import logging
import os

import uvicorn

from . import tls

PORT = 8443


def main():
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    log = logging.getLogger("sungur.tls")
    cert, key, how = tls.ensure()
    info = tls.describe(cert)
    log.info("Sungur HTTPS: %s, valid until %s", how, info["expires"])
    log.info("Sungur HTTPS: names %s", ", ".join(info["names"]))
    log.info("Sungur HTTPS: SHA-256 fingerprint %s", info["sha256"])
    os.environ["SUNGUR_COOKIE_SECURE"] = "1"
    uvicorn.run("app.main:app", host="0.0.0.0", port=PORT, ssl_certfile=str(cert), ssl_keyfile=str(key),
                server_header=False)


if __name__ == "__main__":
    main()
