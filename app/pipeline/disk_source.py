"""Single-file disk-image source: a forensic image parsed in place by Plaso.

A disk image (E01 / raw / VMDK / VHDX / QCOW) holds one or more partitions. Plaso's dfvfs backend reads
the container and recurses the file systems, so the existing plaso stage does the work once it is pointed
at the image instead of the extracted fs/ tree (see plaso_stage.run). Intake only hashes the image,
identifies the container format, and records placeholders; the host name comes from the SYSTEM hive once
Plaso has read it. Mirrors the .mans / memory single-file sources: one uploaded file becomes one case.

`.raw` and `.img` are shared with memory images, so detection is by content (is_disk), not by suffix.
"""
import hashlib

# Disk-image containers. `.raw`/`.dd`/`.img` are ambiguous (also raw memory), so they are only treated as
# a disk when is_disk() finds a partition table or file-system boot sector; the unambiguous container
# formats are recognised by their magic.
SUFFIXES = (".e01", ".ex01", ".dd", ".img", ".raw", ".vmdk", ".vhd", ".vhdx", ".qcow2", ".001")

# EnCase EWF (.E01) and logical EWF (.L01); EWF version 2 (.Ex01).
_EWF = (b"EVF\x09\x0d\x0a\xff\x00", b"LVF\x09\x0d\x0a\xff\x00", b"EVF2\x0d\x0a\x81")


def _fs_boot(head: bytes) -> bool:
    """A volume boot record of a file system Windows images use (NTFS / FAT / exFAT), at sector 0."""
    return (head[3:11] == b"NTFS    " or head[3:11] == b"EXFAT   "
            or head[54:59] in (b"FAT12", b"FAT16") or head[82:87] == b"FAT32")


def _has_mbr_partition(head: bytes) -> bool:
    """A classic MBR: the 0x55AA signature at offset 510 and at least one partition entry with a
    non-zero type. The type byte guards against a memory dump that happens to end a sector with 0x55AA."""
    if len(head) < 512 or head[510:512] != b"\x55\xaa":
        return False
    return any(head[446 + 16 * i + 4] != 0 for i in range(4))


def container_format(head: bytes, tail: bytes = b"") -> str:
    """The disk-image container this data is, or '' if it is not a disk image. `head` is the first sectors,
    `tail` the last 512 bytes (only needed to spot a VHD footer)."""
    if head.startswith(_EWF):
        return "ewf"
    if head[:4] == b"KDMV" or head.startswith(b"# Disk DescriptorFile"):
        return "vmdk"
    if head[:8] == b"vhdxfile":
        return "vhdx"
    if head[:4] == b"QFI\xfb":
        return "qcow"
    if tail[:8] == b"conectix" or head[:8] == b"conectix":
        return "vhd"
    if head[512:520] == b"EFI PART":   # GPT protective header at LBA 1
        return "raw"
    if _fs_boot(head) or _has_mbr_partition(head):
        return "raw"
    return ""


def is_disk(path) -> bool:
    try:
        with open(path, "rb") as f:
            head = f.read(2048)
            try:
                f.seek(-512, 2)
                tail = f.read(512)
            except OSError:
                tail = b""
    except OSError:
        return False
    return bool(container_format(head, tail))


def intake(ctx):
    """Stage 1 for a disk image: hash the file and record the container format and placeholders."""
    h = hashlib.sha256()
    size = 0
    with open(ctx.zip, "rb") as f:
        head = f.read(2048)
        try:
            f.seek(-512, 2)
            tail = f.read(512)
        except OSError:
            tail = b""
        f.seek(0)
        while chunk := f.read(8 << 20):
            h.update(chunk)
            size += len(chunk)
    fmt = container_format(head, tail) or "raw"
    coverage = "full file system" if getattr(ctx, "disk_full", False) else "triage artifacts"
    ctx.info["zip"] = {"name": ctx.zip.name, "size": size, "sha256": h.hexdigest()}
    ctx.log(f"disk image ({fmt}) sha256 {h.hexdigest()[:16]}…, {size / 1e9:.2f} GB, {coverage}")
    ctx.info["host"] = {"hostname": "",
                        "hostname_source": "a disk image carries the host name in its SYSTEM hive; "
                                           "set it with Move once known"}
    ctx.info["os"] = "windows"
    ctx.info["source"] = {
        "format": "disk", "container": f"disk image ({fmt})", "encrypted": False,
        "note": "Forensic disk image. Plaso recurses the partitions and reads registry, event logs, "
                f"prefetch, browser and file-system artifacts. Coverage: {coverage}."}
    ctx.info["layout"] = {"type": "disk", "container": fmt, "hosts": [], "processed": ""}
    ctx.info["collection"] = {"status": "disk image", "artifacts": ["Plaso"],
                              "uploaded_files": 1, "uploaded_bytes": size}
    return f"disk image {ctx.zip.name} ({fmt}), {size / 1e9:.2f} GB, {coverage}"


def extract(ctx):
    """Stage 2 for a disk image: nothing to unpack, Plaso parses the image in place."""
    return "disk image ready for Plaso"
