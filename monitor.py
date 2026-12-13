# Developed by: Tehreem Fatima
# Project: USB Shield v2 - Endpoint Protection System (Semester Project)
# Roll No: [YOUR ROLL NO] | GitHub: github.com/YOUR-USERNAME

"""Background USB monitor. Runs in a thread and pushes events to a queue."""
import os
import threading
import time
from datetime import datetime

import pythoncom
import win32com.client

from config import EVIDENCE_DIR
from devinfo import (extract_serial, get_usb_details, basic_info,
                     scan_drives, assess_risk)


class USBMonitor(threading.Thread):
    def __init__(self, cfg, events):
        super().__init__(daemon=True)
        self.cfg = cfg            # shared dict, edited live by the UI
        self.events = events      # queue.Queue consumed by the UI
        self._stop_evt = threading.Event()
        self._last_seen = {}

    def stop(self):
        self._stop_evt.set()

    # ---------- helpers ----------
    def _is_authorized(self, device_id):
        return any(s.strip().upper() in device_id for s in self.cfg["whitelist"] if s.strip())

    def _capture_evidence(self):
        try:
            import pyautogui
            os.makedirs(EVIDENCE_DIR, exist_ok=True)
            name = datetime.now().strftime("Breach_%Y%m%d_%H%M%S.png")
            path = os.path.join(EVIDENCE_DIR, name)
            pyautogui.screenshot(path)
            return path
        except Exception:
            return ""

    def _emit(self, **kw):
        kw["time"] = datetime.now().strftime("%H:%M:%S")
        kw["ts"] = time.time()
        self.events.put(kw)

    def _details(self, device_id, wait_letter):
        try:
            return get_usb_details(device_id, wait_letter=wait_letter, tries=8 if wait_letter else 2)
        except Exception:
            return basic_info(device_id)

    # ---------- main loop ----------
    def run(self):
        pythoncom.CoInitialize()
        try:
            wmi = win32com.client.GetObject("winmgmts:")
            watcher = wmi.ExecNotificationQuery(
                "SELECT * FROM __InstanceCreationEvent WITHIN 2 "
                "WHERE TargetInstance ISA 'Win32_PnPEntity'"
            )
        except Exception as e:
            self._emit(kind="error", message=f"WMI start failed: {e}")
            return

        self._emit(kind="started")
        while not self._stop_evt.is_set():
            try:
                event = watcher.NextEvent(1000)   # 1s timeout so we can stop
            except Exception:
                continue                           # timeout -> loop again
            try:
                inst = event.TargetInstance
                device_id = str(inst.DeviceID).upper()
                name = str(inst.Name)

                # only real USB storage disks (not volumes / hubs)
                if "USBSTOR" not in device_id or "DISK" not in device_id:
                    continue

                now = time.time()
                if now - self._last_seen.get(device_id, 0) < self.cfg["cooldown_seconds"]:
                    continue
                self._last_seen[device_id] = now

                serial = extract_serial(device_id)

                if self._is_authorized(device_id):
                    info = self._details(device_id, wait_letter=True)
                    scan = None
                    if self.cfg.get("scan_authorized", True) and info.get("letters"):
                        scan = scan_drives(info["letters"])
                    score, level, reasons = assess_risk(info, True, scan)
                    if self.cfg["open_explorer"]:
                        os.system("explorer shell:MyComputerFolder")
                    self._emit(kind="device", status="AUTHORIZED", name=name, device_id=device_id,
                               serial=serial, evidence="", info=info, scan=scan,
                               risk=score, risk_level=level, risk_reasons=reasons)
                else:
                    # collect hardware details BEFORE the device is removed
                    info = self._details(device_id, wait_letter=False)
                    score, level, reasons = assess_risk(info, False)
                    evidence = ""
                    status = "DETECTED"
                    if self.cfg["auto_block"]:
                        os.system(f'pnputil /remove-device "{device_id}"')
                        status = "BLOCKED"
                    if self.cfg["capture_screenshot"]:
                        evidence = self._capture_evidence()
                    if self.cfg["play_sound"]:
                        try:
                            import winsound
                            winsound.Beep(1500, 600)
                        except Exception:
                            pass
                    self._emit(kind="device", status=status, name=name, device_id=device_id,
                               serial=serial, evidence=evidence, info=info, scan=None,
                               risk=score, risk_level=level, risk_reasons=reasons)
            except Exception as e:
                self._emit(kind="error", message=str(e))

        self._emit(kind="stopped")
        pythoncom.CoUninitialize()
