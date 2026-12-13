# Developed by: Tehreem Fatima
# Project: USB Shield v2 - Endpoint Protection System (Semester Project)
# Roll No: [YOUR ROLL NO] | GitHub: github.com/YOUR-USERNAME

"""Detailed USB storage inspection (Windows WMI), drive scanning and risk scoring."""
import hashlib
import os
import re
import time

EXEC_EXT = {".exe", ".scr", ".bat", ".cmd", ".com", ".vbs", ".vbe", ".js", ".jse", ".wsf",
            ".ps1", ".msi", ".lnk", ".dll", ".jar", ".hta", ".cpl", ".pif"}
GENERIC_SERIALS = {"0000000000", "1234567890", "0123456789", "000000000000",
                   "123456789ABCDEF", "00000000", "0000000000000000"}
SKIP_HIDDEN = {"system volume information", "$recycle.bin"}


def fmt_size(n):
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "-"
    if n <= 0:
        return "-"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{int(n)} B" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def extract_serial(device_id):
    """USBSTOR\\DISK&VEN_X&PROD_Y&REV_1\\88759307&0  ->  88759307"""
    last = device_id.split("\\")[-1]
    return last.split("&")[0]


def _s(v):
    return "" if v is None else str(v).strip()


def _wmi():
    import win32com.client
    return win32com.client.GetObject("winmgmts:")


def basic_info(pnp_id):
    """Info that can be parsed from the PnP id alone (no WMI needed)."""
    m = re.search(r"VEN_([^&\\]+)&PROD_([^&\\]+)(?:&REV_([^&\\]+))?", pnp_id.upper())
    vendor = model = rev = ""
    if m:
        vendor = m.group(1).replace("_", " ").strip()
        model = m.group(2).replace("_", " ").strip()
        rev = (m.group(3) or "").replace("_", " ").strip()
    serial = extract_serial(pnp_id)
    return {
        "pnp_id": pnp_id, "vendor": vendor, "model": model, "revision": rev,
        "serial": serial, "wmi_serial": "", "size": 0, "size_h": "-", "interface": "-",
        "media_type": "-", "partitions": 0, "status": "-", "physical_drive": "-",
        "vid": "", "pid": "", "usb_manufacturer": "", "usb_service": "",
        "volumes": [], "letters": [],
        "fingerprint": hashlib.sha256(f"||{serial}|{model}".encode()).hexdigest()[:16].upper(),
    }


def _find_usb_parent(wmi, serial):
    out = {"vid": "", "pid": "", "usb_manufacturer": "", "usb_service": ""}
    if not serial:
        return out
    try:
        q = "SELECT * FROM Win32_PnPEntity WHERE DeviceID LIKE 'USB\\\\VID%'"
        for d in wmi.ExecQuery(q):
            did = _s(d.DeviceID).upper()
            if serial.upper() in did:
                m = re.search(r"VID_([0-9A-F]{4})&PID_([0-9A-F]{4})", did)
                if m:
                    out["vid"], out["pid"] = m.group(1), m.group(2)
                out["usb_manufacturer"] = _s(d.Manufacturer)
                out["usb_service"] = _s(d.Service)
                break
    except Exception:
        pass
    return out


def _volumes(wmi, disk):
    vols = []
    try:
        dev = _s(disk.DeviceID).replace("\\", "\\\\")
        parts = wmi.ExecQuery(
            f"ASSOCIATORS OF {{Win32_DiskDrive.DeviceID='{dev}'}} "
            f"WHERE AssocClass=Win32_DiskDriveToDiskPartition")
        for part in parts:
            pid = _s(part.DeviceID)
            lds = wmi.ExecQuery(
                f"ASSOCIATORS OF {{Win32_DiskPartition.DeviceID='{pid}'}} "
                f"WHERE AssocClass=Win32_LogicalDiskToPartition")
            for ld in lds:
                vols.append({
                    "letter": _s(ld.DeviceID),
                    "label": _s(ld.VolumeName),
                    "fs": _s(ld.FileSystem),
                    "size_h": fmt_size(ld.Size),
                    "free_h": fmt_size(ld.FreeSpace),
                    "vol_serial": _s(ld.VolumeSerialNumber),
                })
    except Exception:
        pass
    return vols


def _build(wmi, pnp_id, disk):
    info = basic_info(pnp_id)
    info["model"] = _s(disk.Model) or info["model"]
    info["vendor"] = _s(disk.Manufacturer) if _s(disk.Manufacturer) not in ("", "(Standard disk drives)") \
        else info["vendor"]
    info["revision"] = _s(disk.FirmwareRevision) or info["revision"]
    info["wmi_serial"] = _s(disk.SerialNumber)
    info["size"] = disk.Size or 0
    info["size_h"] = fmt_size(disk.Size)
    info["interface"] = _s(disk.InterfaceType) or "-"
    info["media_type"] = _s(disk.MediaType) or "-"
    info["partitions"] = disk.Partitions or 0
    info["status"] = _s(disk.Status) or "-"
    info["physical_drive"] = _s(disk.DeviceID) or "-"
    info.update(_find_usb_parent(wmi, info["serial"]))
    info["volumes"] = _volumes(wmi, disk)
    info["letters"] = [v["letter"] for v in info["volumes"] if v["letter"]]
    info["fingerprint"] = hashlib.sha256(
        f"{info['vid']}|{info['pid']}|{info['serial']}|{info['model']}".encode()).hexdigest()[:16].upper()
    return info


def get_usb_details(pnp_id, wait_letter=False, tries=2):
    """Collect everything WMI knows about a USB disk. Retries while Windows finishes enumeration."""
    wmi = _wmi()
    esc = pnp_id.replace("\\", "\\\\")
    info = basic_info(pnp_id)
    for attempt in range(max(1, tries)):
        disks = list(wmi.ExecQuery(f"SELECT * FROM Win32_DiskDrive WHERE PNPDeviceID='{esc}'"))
        if disks:
            info = _build(wmi, pnp_id, disks[0])
            if info["letters"] or not wait_letter:
                break
        if attempt < tries - 1:
            time.sleep(1)
    return info


def list_connected():
    """Every USB storage disk currently plugged in."""
    wmi = _wmi()
    out = []
    for d in wmi.ExecQuery("SELECT * FROM Win32_DiskDrive"):
        pnp = _s(d.PNPDeviceID)
        if pnp.upper().startswith("USBSTOR") or _s(d.InterfaceType).upper() == "USB":
            out.append(_build(wmi, pnp, d))
    return out


# ---------------- drive scanning ----------------
def scan_drive(letter, limit=500):
    root = letter + "\\" if letter.endswith(":") else letter
    res = {"letter": letter, "files": 0, "folders": 0, "autorun": False,
           "executables": [], "hidden": [], "error": ""}
    try:
        with os.scandir(root) as it:
            for i, e in enumerate(it):
                if i >= limit:
                    break
                name = e.name
                if e.is_dir(follow_symlinks=False):
                    res["folders"] += 1
                else:
                    res["files"] += 1
                if name.lower() == "autorun.inf":
                    res["autorun"] = True
                if os.path.splitext(name)[1].lower() in EXEC_EXT:
                    res["executables"].append(name)
                try:
                    attrs = getattr(e.stat(follow_symlinks=False), "st_file_attributes", 0)
                    if attrs & 2 and name.lower() not in SKIP_HIDDEN:
                        res["hidden"].append(name)
                except OSError:
                    pass
    except Exception as ex:
        res["error"] = str(ex)
    return res


def scan_drives(letters):
    agg = {"letters": list(letters), "files": 0, "folders": 0, "autorun": False,
           "executables": [], "hidden": [], "error": ""}
    for l in letters:
        r = scan_drive(l)
        agg["files"] += r["files"]
        agg["folders"] += r["folders"]
        agg["autorun"] = agg["autorun"] or r["autorun"]
        agg["executables"] += r["executables"]
        agg["hidden"] += r["hidden"]
        agg["error"] = agg["error"] or r["error"]
    return agg


# ---------------- risk scoring ----------------
def assess_risk(info, authorized, scan=None):
    score, reasons = 0, []
    if not authorized:
        score += 50
        reasons.append("Device is not on the whitelist")
    ser = (info.get("serial") or "").upper()
    if len(ser) < 6 or ser in GENERIC_SERIALS or len(set(ser)) <= 2:
        score += 20
        reasons.append("Missing or generic serial number (possible cloned device)")
    if not info.get("vid"):
        score += 10
        reasons.append("USB vendor/product ID could not be read")
    if scan:
        if scan.get("autorun"):
            score += 30
            reasons.append("autorun.inf found in drive root")
        if scan.get("executables"):
            score += 15
            reasons.append(f"{len(scan['executables'])} executable/script file(s) in drive root")
        if scan.get("hidden"):
            score += 5
            reasons.append(f"{len(scan['hidden'])} hidden item(s) in drive root")
    score = min(score, 100)
    if not reasons:
        reasons = ["No risk indicators found"]
    level = "HIGH" if score >= 60 else "MEDIUM" if score >= 30 else "LOW"
    return score, level, reasons
