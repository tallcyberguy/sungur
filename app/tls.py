"""HTTPS certificate for the web service.

  SUNGUR_TLS_CERT / SUNGUR_TLS_KEY   PEM files of your own certificate (for example from the company CA).
                                     When set, nothing is generated.
  SUNGUR_TLS_HOSTS                   host names and IPs people type to reach Sungur, comma separated.
                                     Used for the self-signed certificate, with localhost and 127.0.0.1.

Without your own certificate, a self-signed one is created in data/tls/ on first start and reused. It is made
again when SUNGUR_TLS_HOSTS changes or when it has less than 30 days left.
"""
import datetime as dt
import ipaddress
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import store

DIR = store.DATA / "tls"
CERT, KEY = DIR / "cert.pem", DIR / "key.pem"
DAYS, RENEW_DAYS = 730, 30
ALWAYS = ("localhost", "127.0.0.1")


def hosts():
    """Names the self-signed certificate covers, in a stable order (configured ones first)."""
    out = []
    for h in [*(os.environ.get("SUNGUR_TLS_HOSTS") or "").split(","), *ALWAYS]:
        h = h.strip().lower()
        try:
            h = str(ipaddress.ip_address(h))  # one spelling per address, as the certificate stores it
        except ValueError:
            pass
        if h and h not in out:
            out.append(h)
    return out


def _san(names):
    entries = []
    for n in names:
        try:
            entries.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            entries.append(x509.DNSName(n))
    return entries


def _names_of(cert):
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return set()
    return {str(v).lower() for v in san.get_values_for_type(x509.DNSName)} | \
           {str(v) for v in san.get_values_for_type(x509.IPAddress)}


def generate(names, cert_path=CERT, key_path=KEY):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0]),
                         x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Sungur (self-signed)")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=DAYS))
            .add_extension(x509.SubjectAlternativeName(_san(names)), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=False, content_commitment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    key_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert


def _usable(names):
    """The existing self-signed certificate covers exactly these names and is not about to expire."""
    if not (CERT.is_file() and KEY.is_file()):
        return False
    try:
        cert = x509.load_pem_x509_certificate(CERT.read_bytes())
    except ValueError:
        return False
    left = cert.not_valid_after_utc - dt.datetime.now(dt.timezone.utc)
    return _names_of(cert) == set(names) and left > dt.timedelta(days=RENEW_DAYS)


def ensure():
    """(cert path, key path, what happened) for the web server to use."""
    own_cert, own_key = os.environ.get("SUNGUR_TLS_CERT"), os.environ.get("SUNGUR_TLS_KEY")
    if own_cert or own_key:
        if not (own_cert and own_key and Path(own_cert).is_file() and Path(own_key).is_file()):
            raise SystemExit("Sungur: SUNGUR_TLS_CERT and SUNGUR_TLS_KEY must both point to readable PEM files")
        return Path(own_cert), Path(own_key), "own certificate"
    names = hosts()
    if _usable(names):
        return CERT, KEY, "self-signed certificate (reused)"
    generate(names)
    return CERT, KEY, "self-signed certificate (new)"


def describe(cert_path):
    """Fingerprint, names and expiry, for the log: analysts compare the fingerprint on the first browser warning."""
    cert = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
    fp = cert.fingerprint(hashes.SHA256()).hex().upper()
    return {"sha256": ":".join(fp[i:i + 2] for i in range(0, len(fp), 2)),
            "names": sorted(_names_of(cert)), "expires": cert.not_valid_after_utc.date().isoformat()}
