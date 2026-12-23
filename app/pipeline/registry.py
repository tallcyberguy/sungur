"""Stage: registry keys Plaso does not cover.

Checked against the 13Cubed Windows Registry Cheat Sheet v2.0 and Ahmed-AL-Maghraby's
Windows-Registry-Analysis-Cheat-Sheet. Plaso already parses Run/RunOnce, services, UserAssist, BAM,
Shimcache, Amcache, ShellBags, MRU lists, TypedPaths, MountPoints2, TaskCache, SAM, time zone and
network profiles; this stage adds the rest with regipy (MIT) and direct key reads.

Tables
  reg_items   one row per value of interest: artifact, user, key, value name, value, meaning, flag
  reg_usb     USB storage devices (USBSTOR + MountedDevices + Portable Devices + EMDMgmt + MountPoints2)
  reg_regback differences between the live hives and the RegBack copies for persistence and security keys
"""
import re
import time

from . import qi, ql, usb as usbdev

ITEM_COLS = ["row_id", "Key Last Write", "artifact", "user", "key_path", "name", "value", "meaning", "flag", "hive"]

# node id -> (group, label, artifacts shown in it)
NODES = {
    "reg_security": ("System", "Security settings (registry)",
                     ["UAC policy", "LSA", "WDigest", "Defender", "Defender exclusion", "Defender policy",
                      "PowerShell execution policy", "PowerShell logging", "Event logging", "RDP settings"]),
    "reg_sysconfig": ("System", "System configuration (registry)",
                      ["Computer name", "Prefetch parameters", "Memory management", "Environment",
                       "Last logged-on user", "Proxy settings", "Explorer policies", "Printers", "NLA cache"]),
    "reg_profilelist": ("Accounts", "Profile list (SID to profile)", ["Profile"]),
    "reg_muicache": ("Execution", "MuiCache", ["MuiCache"]),
    "reg_sysinternals": ("Execution", "Sysinternals EULA accepted", ["Sysinternals EULA"]),
    "reg_autostart": ("Persistence", "Other autostart keys",
                      ["AppInit DLLs", "AppCert DLLs", "IFEO", "Silent process exit", "Winsock provider",
                       "Drivers32", "Policies Run", "App Paths"]),
    "reg_wordwheel": ("User activity", "Explorer search (WordWheelQuery)", ["WordWheelQuery"]),
    "reg_mounted": ("System", "Mounted devices", ["Mounted device"]),
}
OWN_NODES = list(NODES) + ["reg_usb", "usb_devices", "reg_regback"]
# event logs that are on by default, or that the Sysmon installer switches on
CHANNELS = ("Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-PowerShell/Operational",
            "Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-WMI-Activity/Operational",
            "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", "Microsoft-Windows-Bits-Client/Operational")

PREFETCH = {0: "disabled", 1: "application prefetch only", 2: "boot prefetch only", 3: "application and boot (default)"}
UAC = {"EnableLUA": {0: "UAC disabled", 1: "UAC enabled"},
       "LocalAccountTokenFilterPolicy": {1: "remote UAC filtering off: local admins get full token over the network"},
       "ConsentPromptBehaviorAdmin": {0: "elevate without prompting", 1: "prompt for credentials (secure desktop)",
                                      2: "prompt for consent (secure desktop)", 3: "prompt for credentials",
                                      4: "prompt for consent", 5: "prompt for consent for non-Windows binaries (default)"},
       "FilterAdministratorToken": {0: "built-in Administrator not filtered", 1: "built-in Administrator filtered"}}
LSA_DEFAULTS = {"Security Packages": {"", '""', "kerberos", "msv1_0", "schannel", "wdigest", "tspkg", "pku2u",
                                      "cloudap", "negoexts", "livessp"},
                "Authentication Packages": {"msv1_0"},
                "Notification Packages": {"scecli", "rassfm"}}
DRIVERS32_DEFAULT = {"msacm.imaadpcm", "msacm.msadpcm", "msacm.msg711", "msacm.msgsm610", "msacm.l3acm", "msacm.iac2",
                     "vidc.i420", "vidc.iyuv", "vidc.uyvy", "vidc.yuy2", "vidc.yvu9", "vidc.yvyu", "vidc.mrle",
                     "vidc.msvc", "wavemapper", "midimapper", "wave", "midi", "mixer", "aux", "msacm.sl_anet",
                     "msacm.trspch", "vidc.cvid", "vidc.iv32", "vidc.iv41", "vidc.iv50", "msacm.msgsm610"}
SYSTEM32_DLL = ("%systemroot%\\system32\\", "c:\\windows\\system32\\", "%windir%\\system32\\")


def wintime(key):
    from regipy.utils import convert_wintime
    try:
        t = convert_wintime(key.header.last_modified, as_json=True)
        return None if t.startswith("1601") else t.replace("T", " ")[:26]
    except Exception:
        return None


def text(v):
    if v is None:
        return None
    if isinstance(v, bytes):
        return v.hex()[:512]
    if isinstance(v, (list, tuple)):
        return "; ".join(str(x) for x in v if x not in (None, ""))
    return str(v)[:2000]


def utf16(hexstr):
    try:
        return bytes.fromhex(hexstr).decode("utf-16-le").rstrip("\x00")
    except (ValueError, TypeError):
        return None


class Hive:
    def __init__(self, path, src, user=""):
        from regipy.registry import RegistryHive
        self.h = RegistryHive(str(path))
        self.src, self.user = src, user
        self.ccs = None
        try:
            cur = self.h.get_key("\\Select").get_value("Current")
            self.ccs = f"\\ControlSet{int(cur):03d}"
        except Exception:
            pass

    def key(self, path):
        try:
            return self.h.get_key(path.replace("{ccs}", self.ccs or "\\ControlSet001"))
        except Exception:
            return None

    def values(self, key):
        try:
            # binary data as hex text, the same form regipy's plugins return
            return [(v.name, v.value.hex() if isinstance(v.value, bytes) else v.value, v.value_type)
                    for v in key.iter_values(trim_values=False)]
        except Exception:
            return []

    def subkeys(self, key):
        try:
            return list(key.iter_subkeys())
        except Exception:
            return []


def hives(ctx):
    out = {"SYSTEM": [], "SOFTWARE": [], "NTUSER": [], "USRCLASS": [], "REGBACK": {}}
    from .detect import to_win
    for drive in sorted(p for p in ctx.fs.iterdir() if p.is_dir()):
        cfg = drive / "Windows" / "System32" / "config"
        for name in ("SYSTEM", "SOFTWARE"):
            if (cfg / name).exists():
                out[name].append((cfg / name, to_win(str(cfg / name), ctx.fs), ""))
        users = drive / "Users"
        if users.exists():
            for u in sorted(p for p in users.iterdir() if p.is_dir()):
                if (u / "NTUSER.DAT").exists():
                    out["NTUSER"].append((u / "NTUSER.DAT", to_win(str(u / "NTUSER.DAT"), ctx.fs), u.name))
                uc = u / "AppData" / "Local" / "Microsoft" / "Windows" / "UsrClass.dat"
                if uc.exists():
                    out["USRCLASS"].append((uc, to_win(str(uc), ctx.fs), u.name))
        rb = ctx.excluded / drive.name / "Windows" / "System32" / "config" / "RegBack"
        for name in ("SYSTEM", "SOFTWARE", "SAM"):
            live = cfg / name
            if (rb / name).exists() and (rb / name).stat().st_size > 8192 and live.exists():
                out["REGBACK"][f"{drive.name}:{name}"] = (live, rb / name, to_win(str(live), ctx.fs))
    return out


# ---------------- reg_items ----------------

class Items:
    def __init__(self):
        self.rows = []

    def add(self, hv, key, artifact, name, value, meaning=None, flag=None, key_path=None):
        self.rows.append([None, wintime(key) if key is not None else None, artifact, hv.user,
                          key_path or (key.path if key is not None and hasattr(key, "path") else None),
                          name, text(value), meaning, flag, hv.src])

    def dump(self, hv, path, artifact, names=None, meaning=None, flag=None, skip_empty=False):
        k = hv.key(path)
        if k is None:
            return
        kp = path.replace("{ccs}", hv.ccs or "\\ControlSet001")
        for n, v, _t in hv.values(k):
            if names and n not in names:
                continue
            if skip_empty and v in (None, "", 0, []):
                continue
            m = meaning(n, v) if meaning else None
            f = flag(n, v) if flag else None
            self.add(hv, k, artifact, n, v, m, f, kp)


def as_int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def logging_items(hv, it):
    """SYSTEM hive: what keeps Windows from writing its event logs."""
    for svc in ("EventLog", "Sysmon", "Sysmon64", "SysmonDrv"):
        it.dump(hv, rf"{{ccs}}\Services\{svc}", "Event logging", ["Start"], meaning=lambda n, v, s=svc: f"start type of {s}",
                flag=lambda n, v, s=svc: f"service {s} is disabled" if as_int(v) == 4 else None)
    it.dump(hv, r"{ccs}\Control\WMI\Autologger\EventLog-Security", "Event logging", ["Start"], meaning=lambda n, v: "Security log session",
            flag=lambda n, v: "the session of the Security log is switched off" if as_int(v) == 0 else None)
    k = hv.key(r"{ccs}\Control\MiniNt")
    if k is not None:
        it.add(hv, k, "Event logging", "MiniNt", "key exists", None, "Windows takes itself for a setup environment and stops the Security log",
               key_path=rf"{hv.ccs}\Control\MiniNt")


def system_items(hv, it):
    logging_items(hv, it)
    it.dump(hv, r"{ccs}\Control\ComputerName\ComputerName", "Computer name", ["ComputerName"])
    it.dump(hv, r"{ccs}\Services\Tcpip\Parameters", "Computer name",
            ["Hostname", "Domain", "NV Domain", "SearchList", "DhcpDomain"], skip_empty=True)
    it.dump(hv, r"{ccs}\Control\Session Manager\Memory Management\PrefetchParameters", "Prefetch parameters",
            ["EnablePrefetcher", "EnableSuperfetch"],
            meaning=lambda n, v: PREFETCH.get(as_int(v)) if n == "EnablePrefetcher" else None,
            flag=lambda n, v: "prefetch disabled: no Prefetch files to expect" if n == "EnablePrefetcher" and as_int(v) == 0 else None)
    it.dump(hv, r"{ccs}\Control\Session Manager\Memory Management", "Memory management",
            ["PagingFiles", "ClearPageFileAtShutdown", "ExistingPageFiles"])
    it.dump(hv, r"{ccs}\Control\Session Manager\Environment", "Environment")
    it.dump(hv, r"{ccs}\Control\Lsa", "LSA",
            ["Security Packages", "Authentication Packages", "Notification Packages", "RunAsPPL",
             "LmCompatibilityLevel", "NoLMHash", "DisableRestrictedAdmin", "DisableDomainCreds", "LsaCfgFlags"],
            flag=lambda n, v: lsa_flag(n, v))
    it.dump(hv, r"{ccs}\Control\SecurityProviders\WDigest", "WDigest", ["UseLogonCredential", "Negotiate"],
            flag=lambda n, v: "WDigest stores clear-text passwords in LSASS" if n == "UseLogonCredential" and as_int(v) == 1 else None)
    it.dump(hv, r"{ccs}\Control\Terminal Server", "RDP settings", ["fDenyTSConnections", "fSingleSessionPerUser"],
            meaning=lambda n, v: {0: "RDP allowed", 1: "RDP denied"}.get(as_int(v)) if n == "fDenyTSConnections" else None)
    it.dump(hv, r"{ccs}\Control\Terminal Server\WinStations\RDP-Tcp", "RDP settings",
            ["PortNumber", "UserAuthentication", "SecurityLayer"],
            meaning=lambda n, v: ("NLA off" if as_int(v) == 0 else "NLA on") if n == "UserAuthentication" else None,
            flag=lambda n, v: "RDP on a non-standard port" if n == "PortNumber" and as_int(v) not in (None, 3389) else None)
    it.dump(hv, r"{ccs}\Control\Session Manager\AppCertDlls", "AppCert DLLs",
            flag=lambda n, v: "AppCert DLL loaded into every process that calls CreateProcess")
    # Winsock providers: one row per distinct DLL
    seen = {}
    for cat, val in (("Protocol_Catalog9", "PackedCatalogItem"), ("NameSpace_Catalog5", "LibraryPath")):
        base = hv.key(rf"{{ccs}}\Services\WinSock2\Parameters\{cat}\Catalog_Entries")
        for kk in ([base] if base is not None else []):
            for sub in hv.subkeys(kk):
                for n, v, t in hv.values(sub):
                    if n != val:
                        continue
                    dll = v
                    if t == "REG_BINARY" and isinstance(v, str):
                        try:
                            dll = bytes.fromhex(v).split(b"\x00")[0].decode("latin-1")
                        except ValueError:
                            dll = None
                    if dll:
                        seen.setdefault((cat, dll), sub)
    for (cat, dll), sub in seen.items():
        default = dll.lower().startswith(SYSTEM32_DLL)
        it.add(hv, sub, "Winsock provider", cat, dll, None if default else "non-system32 provider",
               None if default else "Winsock provider DLL outside System32",
               key_path=rf"{hv.ccs}\Services\WinSock2\Parameters\{cat}")
    # MountedDevices
    k = hv.key(r"\MountedDevices")
    for n, v, t in (hv.values(k) if k is not None else []):
        dev = utf16(v) if isinstance(v, str) else None
        if not dev or "#" not in dev:
            if isinstance(v, str) and v.startswith("444d494f3a49443a"):
                dev = "GPT partition " + v[16:48]
            elif isinstance(v, str) and len(v) == 24:
                dev = f"MBR disk signature {v[:8]}, offset {v[8:]}"
            else:
                dev = (dev or text(v) or "")[:200]
        it.add(hv, k, "Mounted device", n, dev, "removable / USB" if "USBSTOR" in dev.upper() else None,
               key_path="\\MountedDevices")


def lsa_flag(n, v):
    if n in LSA_DEFAULTS:
        vals = v if isinstance(v, list) else [v]
        odd = [str(x) for x in vals if x is not None and str(x).strip().lower() not in LSA_DEFAULTS[n]]
        return f"non-default LSA package: {', '.join(odd)}" if odd else None
    if n == "DisableRestrictedAdmin" and as_int(v) == 0:
        return "Restricted Admin enabled (pass-the-hash over RDP possible)"
    return None


def software_items(hv, it):
    for ch in CHANNELS:
        it.dump(hv, rf"\Microsoft\Windows\CurrentVersion\WINEVT\Channels\{ch}", "Event logging", ["Enabled"], meaning=lambda n, v, c=ch: c,
                flag=lambda n, v, c=ch: f"event log {c} is switched off" if as_int(v) == 0 else None)
    it.dump(hv, r"\Microsoft\Windows\CurrentVersion\Policies\System", "UAC policy",
            meaning=lambda n, v: UAC.get(n, {}).get(as_int(v)),
            flag=lambda n, v: ("UAC disabled" if n == "EnableLUA" and as_int(v) == 0 else
                               "remote UAC filtering disabled" if n == "LocalAccountTokenFilterPolicy" and as_int(v) == 1 else
                               "admin elevation without prompt" if n == "ConsentPromptBehaviorAdmin" and as_int(v) == 0 else None))
    it.dump(hv, r"\Microsoft\Windows\CurrentVersion\Policies\Explorer", "Explorer policies")
    for base in (r"\Microsoft\Windows NT\CurrentVersion\Windows", r"\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows"):
        it.dump(hv, base, "AppInit DLLs", ["AppInit_DLLs", "LoadAppInit_DLLs", "RequireSignedAppInit_DLLs", "Load", "Run"],
                flag=lambda n, v: (f"{n} set" if n in ("AppInit_DLLs", "Load", "Run") and str(v or "").strip() else None))
    for base in (r"\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
                 r"\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"):
        k = hv.key(base)
        for sub in (hv.subkeys(k) if k is not None else []):
            for n, v, _t in hv.values(sub):
                if n in ("Debugger", "VerifierDlls") or (n == "GlobalFlag" and as_int(v) and as_int(v) & 0x200):
                    it.add(hv, sub, "IFEO", f"{sub.name}: {n}", v, None,
                           f"IFEO {n} on {sub.name}" if n != "GlobalFlag" else f"silent-process-exit monitoring on {sub.name}",
                           key_path=f"{base}\\{sub.name}")
    k = hv.key(r"\Microsoft\Windows NT\CurrentVersion\SilentProcessExit")
    for sub in (hv.subkeys(k) if k is not None else []):
        for n, v, _t in hv.values(sub):
            if n in ("MonitorProcess", "ReportingMode"):
                it.add(hv, sub, "Silent process exit", f"{sub.name}: {n}", v, None,
                       f"process launched when {sub.name} exits" if n == "MonitorProcess" else None,
                       key_path=rf"\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\{sub.name}")
    it.dump(hv, r"\Microsoft\Windows NT\CurrentVersion\Drivers32", "Drivers32",
            flag=lambda n, v: None if n.lower() in DRIVERS32_DEFAULT or str(v).lower().endswith(
                (".drv", ".acm", ".dll")) and "\\" not in str(v) else "Drivers32 entry with a full or unusual path")
    it.dump(hv, r"\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "Policies Run",
            flag=lambda n, v: "autostart via Policies\\Explorer\\Run")
    it.dump(hv, r"\Microsoft\Windows\CurrentVersion\Internet Settings", "Proxy settings",
            ["ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL"],
            flag=lambda n, v: "proxy configured" if n in ("ProxyServer", "AutoConfigURL") and str(v or "").strip() else None)
    k = hv.key(r"\Microsoft\Windows NT\CurrentVersion\Print\Printers")
    for sub in (hv.subkeys(k) if k is not None else []):
        port = next((v for n, v, _t in hv.values(sub) if n == "Port"), None)
        it.add(hv, sub, "Printers", sub.name, port, "port", None,
               key_path=rf"\Microsoft\Windows NT\CurrentVersion\Print\Printers\{sub.name}")
    k = hv.key(r"\Microsoft\Windows NT\CurrentVersion\NetworkList\Nla\Cache\Intranet")
    for sub in (hv.subkeys(k) if k is not None else []):
        it.add(hv, sub, "NLA cache", "intranet name", sub.name, "network name seen by NLA", None,
               key_path=r"\Microsoft\Windows NT\CurrentVersion\NetworkList\Nla\Cache\Intranet")
    k = hv.key(r"\Policies\Microsoft\Windows Defender")
    stack = [(k, r"\Policies\Microsoft\Windows Defender")] if k is not None else []
    while stack:
        kk, p = stack.pop()
        for n, v, _t in hv.values(kk):
            bad = n in ("DisableAntiSpyware", "DisableAntiVirus", "DisableRealtimeMonitoring",
                        "DisableBehaviorMonitoring", "DisableIOAVProtection", "DisableOnAccessProtection") and as_int(v) == 1
            it.add(hv, kk, "Defender policy", n, v, p.rsplit("\\", 1)[-1],
                   f"Defender policy {n}=1" if bad else ("Defender exclusion by policy" if "Exclusions" in p else None),
                   key_path=p)
        for sub in hv.subkeys(kk):
            stack.append((sub, f"{p}\\{sub.name}"))
    # regipy plugins
    for plugin, row in run_plugins(hv, ["profilelist_plugin", "windows_defender", "execution_policy", "last_logon_plugin",
                                        "app_paths", "powershell_logging"]):
        if plugin == "profilelist_plugin":
            path = row.get("path") or ""
            it.rows.append([None, (row.get("last_write") or "").replace("T", " ")[:26] or None, "Profile", "",
                            r"\Microsoft\Windows NT\CurrentVersion\ProfileList\\" + str(row.get("sid")),
                            row.get("sid"), path, path.rsplit("\\", 1)[-1],
                            None, hv.src])
        elif plugin == "windows_defender":
            if row.get("type") == "exclusion":
                for ex in row.get("exclusions") or []:
                    it.rows.append([None, ts(row), "Defender exclusion", "", row.get("key_path"),
                                    row.get("exclusion_type"), text(ex), None,
                                    f"Defender {row.get('exclusion_type')} exclusion", hv.src])
            else:
                for n in ("antispyware_disabled", "antivirus_disabled", "realtime_monitoring_disabled", "product_status",
                          "install_location"):
                    if n in row:
                        bad = n.endswith("_disabled") and row.get(n) is True
                        it.rows.append([None, ts(row), "Defender", "", row.get("key_path"), n, text(row.get(n)), None,
                                        f"Defender {n.replace('_', ' ')}" if bad else None, hv.src])
        elif plugin == "execution_policy":
            if row.get("execution_policy"):
                pol = row["execution_policy"]
                it.rows.append([None, ts(row), "PowerShell execution policy", "", row.get("key_path"), "ExecutionPolicy",
                                pol, row.get("path"),
                                f"execution policy {pol}" if str(pol).lower() in ("unrestricted", "bypass") else None,
                                hv.src])
        elif plugin == "last_logon_plugin":
            for n in ("last_logged_on_user", "last_logged_on_sam_user", "last_logged_on_user_sid", "selected_user_sid"):
                if row.get(n):
                    it.rows.append([None, ts(row), "Last logged-on user", "",
                                    r"\Microsoft\Windows\CurrentVersion\Authentication\LogonUI", n, row[n], None, None, hv.src])
        elif plugin == "powershell_logging":
            kind = row.get("type") or "logging"
            for n, v in row.items():
                if n in ("type", "key_path", "last_write") or v in (None, ""):
                    continue
                flag = None
                if kind == "transcription" and "dir" in n.lower() and str(v).strip():
                    flag = (f"transcripts written to {v}: the PowerShellTranscripts target only collects "
                            "Users\\*\\Documents (and a few fixed folders); collect this folder too")
                it.rows.append([None, ts(row), "PowerShell logging", "", row.get("key_path"), f"{kind}.{n}", text(v),
                                None, flag, hv.src])
        elif plugin == "app_paths":
            p = str(row.get("path") or "")
            odd = p and not p.strip('"').lower().startswith(("c:\\program files", "%programfiles", "%commonprogramfiles",
                                                             "c:\\windows", "%systemroot", "%windir"))
            it.rows.append([None, ts(row), "App Paths", "", row.get("key_path"), row.get("application"), p,
                            row.get("architecture"), "App Paths entry outside Program Files / Windows" if odd else None, hv.src])


def ts(row):
    t = row.get("last_write") or row.get("timestamp")
    return str(t).replace("T", " ")[:26] if t else None


def run_plugins(hv, names):
    from regipy.plugins.utils import run_relevant_plugins
    try:
        res = run_relevant_plugins(hv.h, as_json=True, plugins=names)
    except Exception:
        return []
    out = []
    for plugin, data in res.items():
        items = data if isinstance(data, list) else ([data] if isinstance(data, dict) and data else [])
        out += [(plugin, r) for r in items if isinstance(r, dict)]
    return out


def ntuser_items(hv, it):
    it.dump(hv, r"\Software\Microsoft\Windows\CurrentVersion\Internet Settings", "Proxy settings",
            ["ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL"],
            flag=lambda n, v: "proxy configured" if n in ("ProxyServer", "AutoConfigURL") and str(v or "").strip() else None)
    it.dump(hv, r"\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "Policies Run",
            flag=lambda n, v: "autostart via Policies\\Explorer\\Run")
    it.dump(hv, r"\Software\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit DLLs", ["Load", "Run"],
            flag=lambda n, v: f"user {n} value set" if str(v or "").strip() else None)
    for plugin, row in run_plugins(hv, ["word_wheel_query", "sysinternals", "muicache"]):
        if plugin == "word_wheel_query":
            it.rows.append([None, ts(row), "WordWheelQuery", hv.user,
                            r"\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery",
                            f"MRU {row.get('order')}", row.get("name"), "most recent" if row.get("order") == 0 else None,
                            None, hv.src])
        elif plugin == "sysinternals":
            tool = row.get("tool_name") or row.get("tool") or row.get("name") or row.get("tool_name") or row.get("key_path", "").rsplit("\\", 1)[-1]
            it.rows.append([None, ts(row), "Sysinternals EULA", hv.user, row.get("key_path"), tool,
                            text(row.get("eula_accepted", row.get("EulaAccepted"))), "tool was run (EULA accepted)",
                            f"Sysinternals {tool} used", hv.src])
        elif plugin == "muicache":
            it.rows.append([None, ts(row), "MuiCache", hv.user, row.get("key_path"), row.get("name") or row.get("path"),
                            row.get("value") or row.get("friendly_name"), None, None, hv.src])


def usrclass_items(hv, it):
    base = r"\Local Settings\Software\Microsoft\Windows\Shell\MuiCache"
    k = hv.key(base)
    if k is None:
        return
    apps = {}
    for n, v, _t in hv.values(k):
        if n == "LangID" or "." not in n:
            continue
        path, _, attr = n.rpartition(".")
        apps.setdefault(path, {})[attr] = v
    for path, a in sorted(apps.items()):
        it.add(hv, k, "MuiCache", path, a.get("FriendlyAppName"), a.get("ApplicationCompany"),
               None, key_path=base)


# ---------------- USB storage ----------------

def usb_rows(sys_hv, soft_hvs, nt_hvs, items_rows):
    out, seen = [], set()
    for plugin, row in run_plugins(sys_hv, ["usbstor_plugin"]):  # one row per device, not per control set
        k = (row.get("title"), row.get("serial_number"))
        if k not in seen:
            seen.add(k)
            out.append(row)
    if not out:
        return []
    serials = {}
    for r in out:
        s = str(r.get("serial_number") or "")
        serials[s.split("&")[0].lower()] = r
    # MountedDevices: drive letters and volume GUIDs whose device string has the serial
    mounted = [(r[5], r[6]) for r in items_rows if r[2] == "Mounted device"]
    wpd, emd = {}, {}
    for hv in soft_hvs:
        k = hv.key(r"\Microsoft\Windows Portable Devices\Devices")
        for sub in (hv.subkeys(k) if k is not None else []):
            fn = next((v for n, v, _t in hv.values(sub) if n == "FriendlyName"), None)
            wpd[sub.name.lower()] = fn
        k = hv.key(r"\Microsoft\Windows NT\CurrentVersion\EMDMgmt")
        for sub in (hv.subkeys(k) if k is not None else []):
            emd[sub.name.lower()] = sub.name
    mp2 = {}
    for hv in nt_hvs:
        k = hv.key(r"\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2")
        for sub in (hv.subkeys(k) if k is not None else []):
            mp2.setdefault(sub.name.lower(), []).append((hv.user, wintime(sub)))
    rows = []
    for i, r in enumerate(out, 1):
        serial = str(r.get("serial_number") or "")
        sk = serial.split("&")[0].lower()
        letters = [n.replace("\\DosDevices\\", "") for n, d in mounted if sk and sk in (d or "").lower() and "DosDevices" in n]
        guids = [n.split("{")[-1].rstrip("}") for n, d in mounted if sk and sk in (d or "").lower() and "Volume{" in n]
        users = sorted({f"{u} ({t})" for g in guids for u, t in mp2.get("{" + g.lower() + "}", [])})
        vol = next((v for k, v in wpd.items() if sk and sk in k), None)
        emdk = next((v for k, v in emd.items() if sk and sk in k), None)
        vsn = None
        if emdk and "_" in emdk:
            try:
                vsn = f"{int(emdk.rsplit('_', 1)[-1]):08X}"
            except ValueError:
                vsn = None
        rows.append([i, cut(r.get("first_installed_time") or r.get("first_installed")),
                     cut(r.get("last_connected_time") or r.get("last_connected")),
                     cut(r.get("last_removed_time") or r.get("last_removed")),
                     r.get("manufacturer"), r.get("title") or r.get("product"), r.get("version"), serial,
                     r.get("device_name"), r.get("disk_guid"), ", ".join(letters) or None, ", ".join(guids) or None,
                     vol, vsn, ", ".join(users) or None, cut(r.get("timestamp") or r.get("last_write")),
                     r.get("key_path"), sys_hv.src])
    return rows


def cut(t):
    return str(t).replace("T", " ")[:26] if t else None


USB_COLS = ["row_id", "First Install", "Last Connected", "Last Removal", "vendor", "product", "revision", "serial",
            "device_name", "disk_guid", "drive_letters", "volume_guids", "volume_name", "volume_serial",
            "mounted_by_user", "Key Last Write", "key_path", "hive"]


# ---------------- RegBack ----------------

REGBACK_KEYS = {
    "SOFTWARE": [(r"\Microsoft\Windows\CurrentVersion\Run", 0, None), (r"\Microsoft\Windows\CurrentVersion\RunOnce", 0, None),
                 (r"\Wow6432Node\Microsoft\Windows\CurrentVersion\Run", 0, None),
                 (r"\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce", 0, None),
                 (r"\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", 0, None),
                 (r"\Microsoft\Windows NT\CurrentVersion\Winlogon", 0, {"Shell", "Userinit", "Taskman", "AppSetup", "GinaDLL"}),
                 (r"\Microsoft\Windows NT\CurrentVersion\Windows", 0, {"AppInit_DLLs", "LoadAppInit_DLLs", "Load", "Run"}),
                 (r"\Microsoft\Windows NT\CurrentVersion\Image File Execution Options", 1, {"Debugger", "VerifierDlls"}),
                 (r"\Microsoft\Windows NT\CurrentVersion\SilentProcessExit", 1, None),
                 (r"\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree", 3, {"Id"}),
                 (r"\Microsoft\Windows Defender\Exclusions", 1, None),
                 (r"\Policies\Microsoft\Windows Defender", 2, None),
                 (r"\Microsoft\Windows\CurrentVersion\Policies\System", 0,
                  {"EnableLUA", "LocalAccountTokenFilterPolicy", "ConsentPromptBehaviorAdmin"})],
    "SYSTEM": [(r"{ccs}\Services", 2, {"ImagePath", "Start", "ServiceDll"}),
               (r"{ccs}\Control\Lsa", 0, {"Security Packages", "Authentication Packages", "Notification Packages", "RunAsPPL"}),
               (r"{ccs}\Control\SecurityProviders\WDigest", 0, {"UseLogonCredential"}),
               (r"{ccs}\Control\Session Manager\AppCertDlls", 0, None),
               (r"{ccs}\Control\Terminal Server", 0, {"fDenyTSConnections"})],
    "SAM": [(r"\SAM\Domains\Account\Users\Names", 1, set())],
}


PER_USER_SVC = re.compile(r"_[0-9a-f]{4,8}$", re.I)


def snapshot(hv, kind):
    """{(key_path, value_name): (value, key_last_write)}; value '(key)' marks a key without tracked values."""
    snap = {}
    for path, depth, names in REGBACK_KEYS[kind]:
        root = hv.key(path)
        if root is None:
            continue
        stack = [(root, path.replace("{ccs}", "\\CurrentControlSet"), 0)]
        while stack:
            k, p, d = stack.pop()
            got = False
            for n, v, _t in hv.values(k):
                if names is None or n in names:
                    snap[(p, n)] = (text(v), wintime(k))
                    got = True
            if not got and d > 0 and names is not None and not names:  # key presence matters (SAM user names)
                snap[(p, "(key)")] = ("", wintime(k))
            if d < depth:
                for sub in hv.subkeys(k):
                    if kind == "SYSTEM" and d == 0 and PER_USER_SVC.search(sub.name):
                        continue  # per-logon user service copies (name_<LUID>) come and go with every logon
                    stack.append((sub, f"{p}\\{sub.name}", d + 1))
    return snap


def regback(ctx, pairs):
    rows = []
    for tag, (live, back, src) in pairs.items():
        kind = tag.split(":")[1]
        try:
            a, b = Hive(live, src), Hive(back, src.replace("\\config\\", "\\config\\RegBack\\"))
        except Exception as e:
            ctx.log(f"regback {tag}: {e}", progress=False)
            continue
        if kind == "SAM":
            a.ccs = b.ccs = None
        sa, sb = snapshot(a, kind), snapshot(b, kind)
        # RegBack header times are often empty: use the newest key write time seen in the copy
        backup_time = max((v[1] for v in sb.values() if v[1]), default=None)
        for key in sorted(set(sa) | set(sb)):
            va, vb = sa.get(key), sb.get(key)
            if va and vb and va[0] == vb[0]:
                continue
            status = "added" if va and not vb else "removed" if vb and not va else "changed"
            rows.append([None, (va or vb)[1], status, kind, key[0], key[1],
                         va[0] if va else None, vb[0] if vb else None, backup_time, src])
    return rows


REGBACK_COLS = ["row_id", "Key Last Write", "status", "hive_name", "key_path", "name", "live_value", "regback_value",
                "regback_newest_key", "hive"]


# ---------------- assemble ----------------

def make_table(con, name, cols, rows, ts_cols):
    con.execute(f"DROP TABLE IF EXISTS {qi(name)}")
    defs = ", ".join(f"{qi(c)} {'BIGINT' if c == 'row_id' else 'TIMESTAMP' if c in ts_cols else 'VARCHAR'}" for c in cols)
    con.execute(f"CREATE TABLE {qi(name)} ({defs})")
    for i, r in enumerate(rows, 1):
        r = list(r)
        r[0] = i
        for j, c in enumerate(cols):
            if c in ts_cols and r[j]:
                r[j] = str(r[j])[:26]
        con.execute(f"INSERT INTO {qi(name)} VALUES ({', '.join('?' * len(cols))})",
                    [None if (c in ts_cols and not v) else v for c, v in zip(cols, r)])
    return len(rows)


def run(ctx):
    con = ctx.con
    ctx.nodes = [n for n in ctx.nodes if n["id"] not in OWN_NODES]
    try:
        import regipy  # noqa: F401
    except ImportError:
        return "regipy not installed"
    t0 = time.time()
    hv = hives(ctx)
    it = Items()
    opened = {"SYSTEM": [], "SOFTWARE": [], "NTUSER": [], "USRCLASS": []}
    for kind, fn in (("SYSTEM", system_items), ("SOFTWARE", software_items), ("NTUSER", ntuser_items),
                     ("USRCLASS", usrclass_items)):
        for path, src, user in hv[kind]:
            try:
                h = Hive(path, src, user)
            except Exception as e:  # damaged hive
                ctx.log(f"registry {src}: {e}", progress=False)
                ctx.warnings.append(f"registry: cannot open {src}")
                continue
            opened[kind].append(h)
            try:
                fn(h, it)
            except Exception as e:
                ctx.log(f"registry {kind} {src}: {e}", progress=False)
                ctx.warnings.append(f"registry/{kind}: {e}")
    # regipy's muicache plugin reads NTUSER's XP path; keep only one copy per (user, path)
    seen, rows = set(), []
    for r in it.rows:
        k = (r[2], r[3], r[4], r[5], r[6])
        if k not in seen:
            seen.add(k)
            rows.append(r)
    n_items = make_table(con, "reg_items", ITEM_COLS, rows, {"Key Last Write"})
    usb, devices = [], []
    has = {r[0] for r in con.execute("SELECT table_name FROM information_schema.tables").fetchall()}
    if opened["SYSTEM"]:
        try:
            z = usbdev.zone(opened["SYSTEM"][0])
            if z and {"p_setupapi_log_line", "timeline"} <= has:
                usbdev.fix_setup_log(con, z)
            log = usbdev.setup_log(con) if "p_setupapi_log_line" in has else []
            devices = usbdev.devices(usbdev.entries(opened["SYSTEM"][0]), log, opened["SYSTEM"][0].src)
        except Exception as e:
            ctx.log(f"usb devices: {e}", progress=False)
            ctx.warnings.append(f"registry/USB devices: {e}")
        try:
            usb = usb_rows(opened["SYSTEM"][0], opened["SOFTWARE"], opened["NTUSER"], rows)
        except Exception as e:
            ctx.log(f"registry usb: {e}", progress=False)
    n_usb = make_table(con, "reg_usb", USB_COLS, usb, {"First Install", "Last Connected", "Last Removal", "Key Last Write"})
    n_dev = make_table(con, "usb_devices", usbdev.COLS, devices, usbdev.TIMES)
    rb = regback(ctx, hv["REGBACK"]) if hv["REGBACK"] else []
    n_rb = make_table(con, "reg_regback", REGBACK_COLS, rb, {"Key Last Write", "regback_newest_key"}) if hv["REGBACK"] else 0

    con.execute("DELETE FROM timeline WHERE node IN (" + ", ".join(ql(n) for n in OWN_NODES) + ")") \
        if con.execute("SELECT count(*) FROM information_schema.tables WHERE table_name = 'timeline'").fetchone()[0] else None
    has_tl = con.execute("SELECT count(*) FROM information_schema.tables WHERE table_name = 'timeline'").fetchone()[0]
    cols_items = ["Key Last Write", "artifact", "user", "name", "value", "meaning", "flag", "key_path", "hive"]
    for node, (group, label, arts) in NODES.items():
        view = f"v_{node}"
        con.execute(f"CREATE OR REPLACE VIEW {qi(view)} AS SELECT row_id, \"Key Last Write\", artifact, name, value, "
                    f"meaning, flag, user, key_path, hive FROM reg_items WHERE artifact IN "
                    f"({', '.join(ql(a) for a in arts)})")
        cnt = con.execute(f"SELECT count(*) FROM {qi(view)}").fetchone()[0]
        if cnt:
            ctx.add_node(node, group, label, view, "regipy + sungur", columns=cols_items)
            if has_tl:
                con.execute(f"INSERT INTO timeline SELECT \"Key Last Write\", 'Key last write', {ql(node)}, row_id "
                            f"FROM {qi(view)} WHERE \"Key Last Write\" IS NOT NULL")
    if n_usb:
        ctx.add_node("reg_usb", "System", "USB storage devices (USBSTOR)", "reg_usb", "regipy + sungur")
        if has_tl:
            for c, d in (("First Install", "USB first install"), ("Last Connected", "USB last connected"),
                         ("Last Removal", "USB last removal")):
                con.execute(f"INSERT INTO timeline SELECT {qi(c)}, {ql(d)}, 'reg_usb', row_id FROM reg_usb WHERE {qi(c)} IS NOT NULL")
    if n_dev:
        ctx.add_node("usb_devices", "System", "USB devices (all kinds)", "usb_devices", "regipy + setupapi + sungur", columns=usbdev.COLS[1:])
        if has_tl:  # storage in the registry is on the timeline already, from reg_usb
            for c in ("First Install", "First In Setup Log", "Last Connected", "Last Removal"):
                con.execute(f"INSERT INTO timeline SELECT {qi(c)}, {ql('USB device: ' + c.lower())}, 'usb_devices', row_id FROM usb_devices "
                            f"WHERE {qi(c)} IS NOT NULL AND NOT (coalesce(kinds, '') LIKE '%storage%' AND found_in LIKE '%registry%')")
    if hv["REGBACK"]:
        ctx.add_node("reg_regback", "Persistence", "Changes since RegBack backup", "reg_regback", "regipy + sungur",
                     note="persistence and security keys: live hive compared with C:\\Windows\\System32\\config\\RegBack")
    flagged = con.execute("SELECT count(*) FROM reg_items WHERE flag IS NOT NULL").fetchone()[0]
    ctx.add_run("registry", "regipy " + regipy_version(), "reg_items + reg_usb + reg_regback", t0, "ok",
                rows=n_items + n_usb + n_dev + n_rb, message=f"{flagged} flagged values")
    ctx.info["registry"] = {"items": n_items, "flagged": flagged, "usb": n_usb, "usb_devices": n_dev, "regback_changes": n_rb}
    return f"{n_items:,} values ({flagged} flagged), {n_usb} USB storage devices, {n_dev} USB devices of all kinds, {n_rb} changes since RegBack"


def regipy_version():
    try:
        from importlib.metadata import version
        return version("regipy")
    except Exception:
        return "?"

