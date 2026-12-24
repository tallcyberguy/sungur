"""Registry transaction logs written into the hives. All data here is built by the test.
python -m unittest tests.test_hives"""
import os
import struct
import tempfile
import types
import unittest
from pathlib import Path

os.environ.setdefault("SUNGUR_DATA", tempfile.mkdtemp(prefix="sungur-hives-"))
from app.pipeline import hives, registry  # noqa: E402

PAGE = 4096
VALUE = 0x200   # where hbin() puts the value


def cell(data):
    n = (len(data) + 4 + 7) // 8 * 8
    return struct.pack("<i", -n) + data.ljust(n - 4, b"\0")


def hbin(value, at=0):
    """One block of hive data: the root key and its value "Start"."""
    b = bytearray(PAGE)
    struct.pack_into("<4sII", b, 0, b"hbin", at, PAGE)
    key = struct.pack("<2sHQIIIIIIIIIIIIIIIHH", b"nk", 0x2C, 134_000_000_000_000_000, 0, 0xFFFFFFFF, 0, 0, 0xFFFFFFFF, 0xFFFFFFFF,
                      1, 0x100, 0xFFFFFFFF, 0xFFFFFFFF, 0, 0, 10, 4, 0, 4, 0) + b"ROOT"
    for o, data in ((0x20, key), (0x100, struct.pack("<I", VALUE)),
                    (VALUE, struct.pack("<2sHIIIHH", b"vk", 5, 0x80000004, value, 4, 1, 0) + b"Start")):
        c = cell(data)
        b[o:o + len(c)] = c
    return bytes(b)


def header(first, second, size=PAGE):
    h = bytearray(512)
    struct.pack_into("<4sIIQIIIIIII", h, 0, b"regf", first, second, 134_000_000_000_000_000, 1, 5, 0, 1, 0x20, size, 1)
    struct.pack_into("<I", h, 508, hives.header_sum(h))
    return bytes(h)


def hive(value=1, first=11, second=10):
    return header(first, second).ljust(PAGE, b"\0") + hbin(value)


def entry(seq, *pages, size=PAGE):
    """A log entry. pages: [(offset, data)]."""
    b = b"".join(struct.pack("<II", o, len(d)) for o, d in pages) + b"".join(d for _o, d in pages)
    n = (40 + len(b) + 511) // 512 * 512
    b = b.ljust(n - 40, b"\0")
    head = struct.pack("<4s5IQ", b"HvLE", n, 0, seq, size, len(pages), hives.marvin32(b))
    return head + struct.pack("<Q", hives.marvin32(head)) + b


def log(*items):
    return header(1, 1) + b"".join(items)


def start(data):
    return struct.unpack_from("<I", data, PAGE + VALUE + 12)[0]


class Replay(unittest.TestCase):
    def test_checksum(self):   # values of the code that accepted the entries of real logs
        self.assertEqual([hex(hives.marvin32(x)) for x in (b"", b"abcd", b"abcdefg")], ["0xb39efca403966e08", "0x20094fb11a6cd086", "0xc00597ac6bf45f2"])

    def test_applied(self):
        out, n = hives.replay(hive(1), [log(entry(10, (0, hbin(2)))), b""])
        self.assertEqual((n, start(out), hives.sequence(out)), (1, 2, (10, 10)))
        self.assertEqual(hives.replay(out, [log(entry(10, (0, hbin(3))))]), (out, 0))   # a second run changes nothing

    def test_order_of_two_logs(self):
        old, new = log(entry(20, (0, hbin(2))), entry(21, (0, hbin(3)))), log(entry(22, (0, hbin(4))))
        for logs in ((old, new), (new, old)):
            out, n = hives.replay(hive(1), logs)
            self.assertEqual((n, start(out), hives.sequence(out)), (3, 4, (22, 22)))

    def test_leftovers_are_ignored(self):
        """Behind the newest entry there is one from an earlier round. This is what regipy gets wrong."""
        out, n = hives.replay(hive(1), [log(entry(30, (0, hbin(5))), entry(27, (0, hbin(2))))])
        self.assertEqual((n, start(out)), (1, 5))

    def test_entries_already_in_the_hive(self):
        out, n = hives.replay(hive(3, 11, 10), [log(entry(9, (0, hbin(2))), entry(10, (0, hbin(4))))])
        self.assertEqual((n, start(out)), (1, 4))
        with self.assertRaisesRegex(hives.LogError, "no entry"):
            hives.replay(hive(3, 11, 10), [log(entry(9, (0, hbin(2))))])

    def test_hole_between_the_logs(self):
        out, n = hives.replay(hive(1), [log(entry(20, (0, hbin(2)))), log(entry(25, (0, hbin(5))))])
        self.assertEqual((n, start(out)), (1, 2))

    def test_partly_written_entry(self):
        bad = bytearray(entry(11, (0, hbin(3))))
        bad[100] ^= 1
        for last in (bytes(bad), entry(11, (0, hbin(3)))[:-512]):
            out, n = hives.replay(hive(1), [log(entry(10, (0, hbin(2))), last)])
            self.assertEqual((n, start(out)), (1, 2))

    def test_hive_grows(self):
        out, n = hives.replay(hive(1), [log(entry(10, (PAGE, hbin(7, PAGE)), size=2 * PAGE))])
        self.assertEqual((n, len(out), start(out)), (1, 3 * PAGE, 1))

    def test_refused(self):
        for logs, why in (
                ([log(entry(10, (0, bytes(PAGE))))], "not consistent"),
                ([log(entry(10, (PAGE, hbin(2))))], "damaged log entry"),                       # page outside the hive
                ([log(entry(10, (0, hbin(2)), size=0xFFFFF000))], "damaged log entry"),         # would need 4 GB
                ([header(1, 1) + b"DIRT" + bytes(1000)], "Windows 8 and older"),
                ([b"", b"x"], "no entry")):
            with self.subTest(why), self.assertRaisesRegex(hives.LogError, why):
                hives.replay(hive(1), logs)
        damaged = bytearray(hive(1))
        damaged[20] ^= 1
        with self.assertRaisesRegex(hives.LogError, "damaged hive header"):
            hives.replay(bytes(damaged), [])


class Stage(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.config = root / "fs" / "C" / "Windows" / "System32" / "config"
        self.user = root / "fs" / "C" / "Users" / "anna"
        self.lines, self.runs = [], []
        for d in (self.config, self.user, root / "parsed"):
            d.mkdir(parents=True)
        self.ctx = types.SimpleNamespace(fs=root / "fs", parsed=root / "parsed", info={}, warnings=[],
                                         log=lambda m, progress=True: self.lines.append(m), add_run=lambda *a, **k: self.runs.append(k))

    def test_readers_see_the_new_value(self):
        (self.config / "SYSTEM").write_bytes(hive(1))
        (self.config / "SYSTEM.LOG1").write_bytes(log(entry(10, (0, hbin(4)))))
        (self.config / "SYSTEM.LOG2").write_bytes(b"")
        (self.user / "NTUSER.DAT").write_bytes(hive(1))
        (self.user / "ntuser.dat.LOG2").write_bytes(log(entry(10, (0, hbin(3)))))   # Windows mixes the case

        def value(p):
            h = registry.Hive(p, "")
            return [v[:2] for v in h.values(h.h.root)]
        self.assertEqual(value(self.config / "SYSTEM"), [("Start", 1)])
        self.assertEqual(hives.run(self.ctx), "2 of 2 hives updated from their transaction logs")
        self.assertEqual(value(self.config / "SYSTEM"), [("Start", 4)])
        self.assertEqual(value(self.user / "NTUSER.DAT"), [("Start", 3)])
        self.assertEqual((self.ctx.warnings, self.runs[0]["rows"], list(self.ctx.parsed.iterdir())), ([], 2, []))

    def test_warning_and_hive_unchanged(self):
        (self.config / "SYSTEM").write_bytes(hive(1))                    # changes pending, no logs
        (self.config / "SOFTWARE").write_bytes(hive(1))                  # changes pending, bad log
        (self.config / "SOFTWARE.LOG1").write_bytes(log(entry(10, (0, bytes(PAGE)))))
        (self.config / "SAM").write_bytes(hive(1, 10, 10))               # nothing pending
        (self.config / "SECURITY").write_bytes(b"not a hive")
        self.assertEqual(hives.run(self.ctx), "0 of 3 hives updated from their transaction logs, 2 not possible")
        self.assertEqual((self.config / "SOFTWARE").read_bytes(), hive(1))
        self.assertEqual(len(self.ctx.warnings), 1)
        self.assertIn("SYSTEM (logs not collected)", self.ctx.warnings[0])
        self.assertNotIn("SAM", self.ctx.warnings[0])

    def test_no_hives(self):
        self.assertEqual(hives.run(self.ctx), "no registry hives")
        self.assertEqual((self.ctx.info, self.runs), ({}, []))


if __name__ == "__main__":
    unittest.main()
