"""Single-file memory-image source: a RAM capture analysed with Volatility 3.

A raw memory image has no file system and no host name until it is parsed, so intake records only the
image hash and placeholders; the memory stage (memory_stage.py) runs Volatility and loads the modules.
Mirrors the .mans single-file source (mans_source.py): one uploaded file becomes one case.
"""
import hashlib

# Raw / crash-dump / hypervisor memory images. `.raw` is also used for disk images; disk-image support
# is a separate evidence type that will disambiguate by content when it lands. `.bin` / `.img` are too
# ambiguous to claim here.
SUFFIXES = (".mem", ".raw", ".lime", ".vmem", ".dmp")


def is_memory(path) -> bool:
    return str(path).lower().endswith(SUFFIXES)


def intake(ctx):
    """Stage 1 for a memory image: hash the file and record placeholders."""
    h = hashlib.sha256()
    size = 0
    with open(ctx.zip, "rb") as f:
        while chunk := f.read(8 << 20):
            h.update(chunk)
            size += len(chunk)
    ctx.info["zip"] = {"name": ctx.zip.name, "size": size, "sha256": h.hexdigest()}
    ctx.log(f"memory image sha256 {h.hexdigest()[:16]}…, {size / 1e9:.2f} GB")
    ctx.info["host"] = {"hostname": "",
                        "hostname_source": "a memory image carries no host name; set it with Move once known"}
    ctx.info["os"] = "windows"  # refined by the memory stage from windows.info
    ctx.info["source"] = {
        "format": "memory", "container": "memory image", "encrypted": False,
        "note": "Raw memory capture. Volatility 3 reconstructs process, network, service and injection "
                "state as it was at the moment of capture: a snapshot, not a timeline of the whole incident."}
    ctx.info["layout"] = {"type": "memory", "container": "memory", "hosts": [], "processed": ""}
    ctx.info["collection"] = {"status": "memory image", "artifacts": ["Volatility 3"],
                              "uploaded_files": 1, "uploaded_bytes": size}
    return f"memory image {ctx.zip.name}, {size / 1e9:.2f} GB"


def extract(ctx):
    """Stage 2 for a memory image: nothing to unpack, the image is analysed in place."""
    return "memory image ready for Volatility"
