# Developed by: Tehreem Fatima
# Project: USB Shield v2 - Endpoint Protection System (Semester Project)
# Roll No: [YOUR ROLL NO] | GitHub: github.com/YOUR-USERNAME

"""Settings + persistent storage for USB Shield."""
import json
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(BASE_DIR, "config.json")
EVIDENCE_DIR = os.path.join(BASE_DIR, "evidence")
LOG_FILE = os.path.join(BASE_DIR, "usb_events.csv")

DEFAULTS = {
    "whitelist": ["88759307"],      # serial numbers of allowed USB drives
    "auto_block": True,             # remove unauthorized devices
    "capture_screenshot": True,     # save screenshot on breach
    "play_sound": True,             # beep on breach
    "open_explorer": True,          # open "This PC" for authorized drive
    "scan_authorized": True,        # scan trusted drives for autorun / executables
    "cooldown_seconds": 10,         # ignore repeat events for same device
    "pin_hash": "",                 # optional admin PIN (salted hash)
    "pin_salt": "",
}


def load_config():
    cfg = dict(DEFAULTS)
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                cfg.update(json.load(f))
        except (OSError, ValueError):
            pass
    return cfg


def save_config(cfg):
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
