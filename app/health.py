"""Container health check for web:  python -m app.health   (exit 0 healthy, 1 not)

Asks the sign-in page over HTTPS on this container's own port. The certificate is not verified: the request
never leaves the container, and a self-signed or company certificate need not name 127.0.0.1.
The other services (worker, hxsync, tisync) serve nothing; compose turns the check off for them.
"""
import ssl
import sys
import urllib.request

URL = "https://127.0.0.1:8443/login"


def main():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE   # own container, loopback only (see above)
    try:
        with urllib.request.urlopen(URL, context=ctx, timeout=5) as r:
            return 0 if r.status == 200 else 1
    except Exception as e:
        print(f"unhealthy: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
