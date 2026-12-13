# Developed by: Tehreem Fatima
# Project: USB Shield v2 - Endpoint Protection System (Semester Project)
# Roll No: [YOUR ROLL NO] | GitHub: github.com/YOUR-USERNAME

"""Optional admin PIN (salted PBKDF2 hash stored in config.json)."""
import hashlib
import hmac
import os


def _hash(pin, salt_hex):
    return hashlib.pbkdf2_hmac("sha256", pin.encode(), bytes.fromhex(salt_hex), 120000).hex()


def has_pin(cfg):
    return bool(cfg.get("pin_hash"))


def set_pin(cfg, pin):
    if not pin:
        cfg["pin_hash"], cfg["pin_salt"] = "", ""
        return
    salt = os.urandom(16).hex()
    cfg["pin_salt"] = salt
    cfg["pin_hash"] = _hash(pin, salt)


def check_pin(cfg, pin):
    if not has_pin(cfg):
        return True
    return hmac.compare_digest(_hash(pin or "", cfg["pin_salt"]), cfg["pin_hash"])
