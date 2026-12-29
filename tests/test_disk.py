"""Disk-image source: content-based detection, the .raw/.img collision with memory images, and the
log2timeline command a disk case builds. Plaso is not run here (it is not installed locally); the real
end-to-end runs in the worker image. python -m unittest tests.test_disk"""
import os
import tempfile
import types
import unittest
from pathlib import Path

os.environ.setdefault("SUNGUR_DATA", tempfile.mkdtemp(prefix="sungur-disk-"))
from app import store                              # noqa: E402
from app.pipeline import disk_source, plaso_stage  # noqa: E402


def blob(head: bytes, size: int = 2048, tail: bytes = b"") -> bytes:
    b = bytearray(head + b"\x00" * max(0, size - len(head)))
    if tail:
        b[-512:] = tail + b"\x00" * (512 - len(tail))
    return bytes(b)


NTFS = blob(b"\xeb\x52\x90" + b"NTFS    ")
_mbr = bytearray(blob(b""))
_mbr[446 + 4] = 0x07          # partition entry type
_mbr[510:512] = b"\x55\xaa"   # boot signature
MBR = bytes(_mbr)
GPT = bytes(bytearray(blob(b""))[:512]) + b"EFI PART" + b"\x00" * 1528
EWF = blob(b"EVF\x09\x0d\x0a\xff\x00")
VMDK = blob(b"KDMV")
VMDK_DESC = blob(b"# Disk DescriptorFile\nversion=1\n")
VHDX = blob(b"vhdxfile")
QCOW = blob(b"QFI\xfb")
VHD = blob(b"\x00", tail=b"conectix")
MEMORY = blob(b"\x53\xff\x00" + b"memory image: no partition table or file-system boot record")


class Detection(unittest.TestCase):
    def test_formats(self):
        self.assertEqual(disk_source.container_format(EWF), "ewf")
        self.assertEqual(disk_source.container_format(VMDK), "vmdk")
        self.assertEqual(disk_source.container_format(VMDK_DESC), "vmdk")
        self.assertEqual(disk_source.container_format(VHDX), "vhdx")
        self.assertEqual(disk_source.container_format(QCOW), "qcow")
        self.assertEqual(disk_source.container_format(VHD, tail=b"conectix"), "vhd")
        self.assertEqual(disk_source.container_format(GPT), "raw")
        self.assertEqual(disk_source.container_format(NTFS), "raw")
        self.assertEqual(disk_source.container_format(MBR), "raw")

    def test_not_a_disk(self):
        self.assertEqual(disk_source.container_format(MEMORY), "")
        self.assertEqual(disk_source.container_format(b"\x00" * 2048), "")

    def _write(self, data, suffix):
        fd, path = tempfile.mkstemp(suffix=suffix)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        self.addCleanup(os.unlink, path)
        return path

    def test_is_disk_file(self):
        self.assertTrue(disk_source.is_disk(self._write(NTFS, ".raw")))
        self.assertTrue(disk_source.is_disk(self._write(EWF, ".e01")))
        self.assertFalse(disk_source.is_disk(self._write(MEMORY, ".raw")))

    def test_raw_collision_routes_by_content(self):
        # the whole point: a .raw with a file system is a disk; a .raw without one is a memory image
        self.assertEqual(store.evidence_kind(self._write(NTFS, ".raw")), "disk")
        self.assertEqual(store.evidence_kind(self._write(MEMORY, ".raw")), "memory")
        self.assertEqual(store.evidence_kind(self._write(EWF, ".e01")), "disk")


class Command(unittest.TestCase):
    def ctx(self, fmt="disk", disk_full=False, os_name="windows"):
        return types.SimpleNamespace(format=fmt, disk_full=disk_full,
                                     info={"os": os_name}, zip="/ev/img.e01", fs="/case/fs")

    def test_disk_triage(self):
        cmd = plaso_stage.build_command(self.ctx(), "/case/main.plaso", "4")
        self.assertIn("--partitions", cmd)
        self.assertEqual(cmd[cmd.index("--partitions") + 1], "all")
        self.assertIn("--artifact-filters", cmd)
        self.assertEqual(cmd[cmd.index("--artifact-filters") + 1], plaso_stage.DISK_TRIAGE_ARTIFACTS)
        self.assertEqual(cmd[-1], "/ev/img.e01")   # the image is the source, not fs/

    def test_disk_full_drops_filter(self):
        cmd = plaso_stage.build_command(self.ctx(disk_full=True), "/case/main.plaso", "4")
        self.assertIn("--partitions", cmd)
        self.assertNotIn("--artifact-filters", cmd)
        self.assertEqual(cmd[-1], "/ev/img.e01")

    def test_collection_unchanged(self):
        cmd = plaso_stage.build_command(self.ctx(fmt="velociraptor"), "/case/main.plaso", "4")
        self.assertNotIn("--partitions", cmd)
        self.assertNotIn("--artifact-filters", cmd)
        self.assertEqual(cmd[-1], "/case/fs")
        self.assertIn(plaso_stage.PARSERS, cmd)


class Extract(unittest.TestCase):
    """image_export output -> Sungur's ntfs/ and fs/ layout (what the own parsers glob for)."""

    def test_target_mapping(self):
        n, f, t = Path("/n"), Path("/f"), disk_source._target
        self.assertEqual(t(("p1", "$MFT"), n, f), n / "C" / "$MFT")
        self.assertEqual(t(("$MFT",), n, f), n / "C" / "$MFT")
        self.assertEqual(t(("p1", "$LogFile"), n, f), n / "C" / "$LogFile")
        self.assertEqual(t(("p1", "$Extend", "$UsnJrnl:$J"), n, f), n / "C" / "$Extend" / "$UsnJrnl:$J")
        self.assertIsNone(t(("p1", "$Extend", "$UsnJrnl"), n, f))          # $Max default stream, not $J
        self.assertEqual(t(("p1", "Windows", "System32", "config", "SYSTEM"), n, f),
                         f / "C" / "Windows" / "System32" / "config" / "SYSTEM")
        self.assertEqual(t(("vol", "Users", "alice", "NTUSER.DAT"), n, f),
                         f / "C" / "Users" / "alice" / "NTUSER.DAT")
        self.assertIsNone(t(("p1", "Boot", "BCD"), n, f))                  # no anchor, not a special file

    def test_place(self):
        root = Path(tempfile.mkdtemp())
        for rel, data in [("p1/$MFT", b"m"), ("p1/$LogFile", b"l"), ("p1/$Extend/$UsnJrnl:$J", b"j"),
                          ("p1/Windows/System32/config/SYSTEM", b"s"), ("p1/Users/bob/NTUSER.DAT", b"n"),
                          ("p1/$Extend/$UsnJrnl", b"x"), ("p1/Boot/BCD", b"b")]:
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        ntfs, fs = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())
        stats = disk_source._place(root, ntfs, fs)
        self.assertEqual((stats["mft"], stats["logfile"], stats["usn"], stats["hives"]), (1, 1, 1, 2))
        self.assertTrue((ntfs / "C" / "$MFT").exists())
        self.assertTrue((ntfs / "C" / "$Extend" / "$UsnJrnl:$J").exists())
        self.assertTrue((fs / "C" / "Windows" / "System32" / "config" / "SYSTEM").exists())
        self.assertTrue((fs / "C" / "Users" / "bob" / "NTUSER.DAT").exists())
        self.assertGreaterEqual(stats["skipped"], 2)   # $UsnJrnl default stream + Boot/BCD


if __name__ == "__main__":
    unittest.main()
