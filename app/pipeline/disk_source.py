"""Single-file disk-image source: a forensic image parsed in place by Plaso.

A disk image (E01 / raw / VMDK / VHDX / QCOW) holds one or more partitions. Plaso's dfvfs backend reads
the container and recurses the file systems, so the existing plaso stage does the work once it is pointed
at the image instead of the extracted fs/ tree (see plaso_stage.run). Intake only hashes the image,
identifies the container format, and records placeholders; the host name comes from the SYSTEM hive once
Plaso has read it. Mirrors the .mans / memory single-file sources: one uploaded file becomes one case.

`.raw` and `.img` are shared with memory images, so detection is by content (is_disk), not by suffix.
"""
import hashlib
import os
import shutil
import subprocess
import time
from pathlib import Path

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


IMAGE_EXPORT = os.environ.get("SUNGUR_IMAGE_EXPORT", "image_export.py")
EXTRACT_TIMEOUT = int(os.environ.get("SUNGUR_IMAGE_EXPORT_TIMEOUT", "3600"))
# ForensicArtifacts whose raw files Sungur's own NTFS / registry parsers need: image_export pulls them
# out of the image so mft/usn/logfile/hives/registry run on a disk case too (they no-op until the files
# are present), exactly as they do for a Velociraptor / KAPE collection. Names verified against the
# ForensicArtifacts definitions. Independent of Full disk parse (that only widens the log2timeline pass).
EXTRACT_ARTIFACTS = "NTFSMFTFiles,NTFSLogFile,NTFSUSNJournal,WindowsSystemRegistryFiles,WindowsUserRegistryFiles"

_FS_ANCHORS = ("windows", "winnt", "users", "documents and settings")


def _target(rel_parts, ntfs: Path, fs: Path, drive: str = "C"):
    """Where an image_export output file belongs in Sungur's tree, or None to skip it. `rel_parts` is the
    file's path components (any image_export prefix included); classification is by file name and a path
    anchor, so it does not depend on image_export's exact output layout. mft/usn/logfile stages read
    ntfs/<drive>/..., the hives stage walks fs/ by name."""
    low = rel_parts[-1].lower()
    if low == "$mft":
        return ntfs / drive / "$MFT"
    if low == "$logfile":
        return ntfs / drive / "$LogFile"
    if "$usnjrnl" in low:
        return ntfs / drive / "$Extend" / "$UsnJrnl:$J" if "$j" in low else None  # the $J stream, not $Max
    lower = [p.lower() for p in rel_parts]
    for anchor in _FS_ANCHORS:
        if anchor in lower:
            return fs / drive / Path(*rel_parts[lower.index(anchor):])
    return None


def _place(root: Path, ntfs: Path, fs: Path) -> dict:
    """Copy image_export output under root into Sungur's ntfs/ and fs/ roots. First volume wins on a clash
    (several NTFS volumes merge under one drive for the own parsers; Plaso keeps them apart)."""
    stats = {"mft": 0, "logfile": 0, "usn": 0, "hives": 0, "skipped": 0}
    for folder, _dirs, files in os.walk(root):
        for f in files:
            src = Path(folder) / f
            dest = _target(src.relative_to(root).parts, ntfs, fs)
            if dest is None:
                stats["skipped"] += 1
                continue
            if dest.exists():
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
            key = ("mft" if dest.name == "$MFT" else "logfile" if dest.name == "$LogFile"
                   else "usn" if "$UsnJrnl" in dest.name else "hives")
            stats[key] += 1
    return stats


def extract(ctx):
    """Stage 2 for a disk image: Plaso parses the image in place (plaso_stage), and image_export pulls the
    raw $MFT, $LogFile, $UsnJrnl:$J and registry hives into ntfs/ and fs/ so Sungur's own parsers run too.
    Non-fatal: if image_export cannot run, Plaso's own parsing of the image still stands."""
    out = ctx.ext / "image_export"
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True, exist_ok=True)
    cmd = [IMAGE_EXPORT, "--partitions", "all", "--artifact-filters", EXTRACT_ARTIFACTS, "-w", str(out), str(ctx.zip)]
    t0 = time.time()
    ctx.log("image_export: extracting $MFT, $LogFile, $UsnJrnl and registry hives for the own parsers")
    try:
        with open(ctx.logs / "image_export.log", "w") as lf:
            p = subprocess.run(cmd, stdout=lf, stderr=subprocess.STDOUT, cwd=ctx.logs, timeout=EXTRACT_TIMEOUT)
    except (OSError, subprocess.SubprocessError) as e:
        ctx.add_run("image_export", "", " ".join(cmd), t0, "failed", message=str(e)[:300])
        ctx.warnings.append(f"image_export did not run ({e}); Plaso still parses the image in place")
        return "image_export unavailable; Plaso parses the image in place"
    if p.returncode != 0:
        ctx.add_run("image_export", "", " ".join(cmd), t0, "failed", message=f"exit code {p.returncode}")
        ctx.warnings.append(f"image_export exit {p.returncode} (see image_export.log); Plaso still parses the image")
        return f"image_export exit {p.returncode}; Plaso parses the image in place"
    stats = _place(out, ctx.ntfs, ctx.fs)
    shutil.rmtree(out, ignore_errors=True)
    rows = stats["mft"] + stats["logfile"] + stats["usn"] + stats["hives"]
    ctx.add_run("image_export", "", " ".join(cmd), t0, "ok", rows=rows,
                message=f"{stats['hives']} hive(s), {stats['mft']} $MFT, {stats['logfile']} $LogFile, {stats['usn']} $J")
    ctx.info["extract"] = stats
    return (f"{stats['hives']} hive(s), {stats['mft']} $MFT, {stats['logfile']} $LogFile, "
            f"{stats['usn']} $J extracted for the own parsers")
