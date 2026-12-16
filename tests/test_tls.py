"""HTTPS certificate handling (app/tls.py): python -m unittest tests.test_tls"""
import datetime as dt
import os
import stat
import tempfile
import unittest

os.environ.setdefault("SUNGUR_DATA", tempfile.mkdtemp(prefix="sungur-tls-"))
from cryptography import x509  # noqa: E402

from app import tls  # noqa: E402


def load(path):
    return x509.load_pem_x509_certificate(path.read_bytes())


class Hosts(unittest.TestCase):
    def tearDown(self):
        os.environ.pop("SUNGUR_TLS_HOSTS", None)

    def test_defaults(self):
        os.environ.pop("SUNGUR_TLS_HOSTS", None)
        self.assertEqual(tls.hosts(), ["localhost", "127.0.0.1"])

    def test_configured_names_first_deduplicated_normalised(self):
        os.environ["SUNGUR_TLS_HOSTS"] = " Sungur.Example.Local , 10.0.0.5,localhost, ,0:0:0:0:0:0:0:1"
        self.assertEqual(tls.hosts(), ["sungur.example.local", "10.0.0.5", "localhost", "::1", "127.0.0.1"])


class SelfSigned(unittest.TestCase):
    def setUp(self):
        for f in (tls.CERT, tls.KEY):
            f.unlink(missing_ok=True)
        os.environ["SUNGUR_TLS_HOSTS"] = "sungur.example.local,10.0.0.5"
        for k in ("SUNGUR_TLS_CERT", "SUNGUR_TLS_KEY"):
            os.environ.pop(k, None)

    def tearDown(self):
        os.environ.pop("SUNGUR_TLS_HOSTS", None)

    def test_first_start_creates_cert_for_all_names(self):
        cert, key, how = tls.ensure()
        self.assertEqual(how, "self-signed certificate (new)")
        c = load(cert)
        self.assertEqual(tls._names_of(c), {"sungur.example.local", "10.0.0.5", "localhost", "127.0.0.1"})
        self.assertEqual(c.subject, c.issuer)   # self-signed
        eku = c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        self.assertIn(x509.oid.ExtendedKeyUsageOID.SERVER_AUTH, eku)
        self.assertFalse(c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)

    def test_ip_names_are_ip_entries(self):
        c = load(tls.ensure()[0])
        san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        self.assertEqual({str(i) for i in san.get_values_for_type(x509.IPAddress)}, {"10.0.0.5", "127.0.0.1"})

    def test_second_start_reuses_it(self):
        first = load(tls.ensure()[0]).serial_number
        cert, _, how = tls.ensure()
        self.assertEqual(how, "self-signed certificate (reused)")
        self.assertEqual(load(cert).serial_number, first)

    def test_changed_names_make_a_new_one(self):
        first = load(tls.ensure()[0]).serial_number
        os.environ["SUNGUR_TLS_HOSTS"] = "other.example.local"
        cert, _, how = tls.ensure()
        self.assertEqual(how, "self-signed certificate (new)")
        self.assertNotEqual(load(cert).serial_number, first)
        self.assertIn("other.example.local", tls._names_of(load(cert)))

    def test_near_expiry_makes_a_new_one(self):
        tls.ensure()
        days = tls.DAYS
        try:   # a certificate valid for 10 days only, then ask again
            tls.DAYS = 10
            tls.generate(tls.hosts())
        finally:
            tls.DAYS = days
        cert, _, how = tls.ensure()
        self.assertEqual(how, "self-signed certificate (new)")
        left = load(cert).not_valid_after_utc - dt.datetime.now(dt.timezone.utc)
        self.assertGreater(left, dt.timedelta(days=700))

    def test_describe_gives_fingerprint_names_expiry(self):
        info = tls.describe(tls.ensure()[0])
        self.assertRegex(info["sha256"], r"^([0-9A-F]{2}:){31}[0-9A-F]{2}$")
        self.assertIn("10.0.0.5", info["names"])
        self.assertRegex(info["expires"], r"^\d{4}-\d{2}-\d{2}$")


class OwnCertificate(unittest.TestCase):
    def tearDown(self):
        for k in ("SUNGUR_TLS_CERT", "SUNGUR_TLS_KEY"):
            os.environ.pop(k, None)

    def test_own_files_are_used_and_nothing_generated(self):
        d = tls.DIR / "own"
        tls.generate(["company.example.local"], d / "c.pem", d / "k.pem")
        for f in (tls.CERT, tls.KEY):
            f.unlink(missing_ok=True)
        os.environ["SUNGUR_TLS_CERT"], os.environ["SUNGUR_TLS_KEY"] = str(d / "c.pem"), str(d / "k.pem")
        cert, key, how = tls.ensure()
        self.assertEqual((cert, key, how), (d / "c.pem", d / "k.pem", "own certificate"))
        self.assertFalse(tls.CERT.exists())

    def test_half_configured_or_missing_files_stop_startup(self):
        os.environ["SUNGUR_TLS_CERT"] = "/nonexistent/c.pem"
        with self.assertRaises(SystemExit):
            tls.ensure()
        os.environ["SUNGUR_TLS_KEY"] = "/nonexistent/k.pem"
        with self.assertRaises(SystemExit):
            tls.ensure()


if __name__ == "__main__":
    unittest.main()
