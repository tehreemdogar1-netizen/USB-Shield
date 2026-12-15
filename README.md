# USB Shield v2 - Endpoint Protection System

A Windows desktop security tool that controls USB access. Only **whitelisted** USB drives are allowed. Any other drive is inspected, risk-scored, removed, logged and photographed (screenshot evidence), all shown on a live dashboard.

> **Author:** Tehreem Fatima
> **Roll No:** [CSEC231102067]
> **Course:** Assembly Language & Programming (Semester Project)
> **GitHub:** https://github.com/YOUR-USERNAME

---

## Features
- **Complete device information** for every inserted USB: vendor, model, firmware, serial number, VID:PID, capacity, interface, partitions, drive letters, file system, volume label, free space, health status and a unique device fingerprint
- **Risk score (0-100)** with reasons (see "How the risk score works")
- **Drive scan** of trusted drives for autorun files, executables and hidden items
- **Device Inspector tab** to inspect drives that are already plugged in
- **Live charts:** threat gauge, authorized-vs-blocked donut, 10-minute activity bars
- **Admin PIN lock** (salted PBKDF2 hash) to stop protection, change settings or edit the whitelist
- **Reports:** CSV export and printable HTML security report
- **Auto-block**, screenshot evidence, sound alarm and screen flash alert
- Every event is saved to `usb_events.csv`; screenshots are saved in `evidence/`

## Technologies Used
- Python 3 (Tkinter for the GUI)
- Windows WMI via `pywin32` (USB detection and device details)
- `pyautogui` + `Pillow` (screenshot evidence)

## Requirements
- Windows 10 / 11 (the project uses Windows WMI, so it does not run on Linux/macOS)
- Python 3.9 or newer
- Administrator rights (needed to block devices)

## Installation & Setup
1. **Install Python** from https://www.python.org/downloads/ (tick *"Add Python to PATH"* during install).
2. **Clone the repository**
   ```
   git clone https://github.com/YOUR-USERNAME/USB-Shield.git
   cd USB-Shield
   ```
3. **Install dependencies**
   ```
   py -m pip install -r requirements.txt
   ```
4. **Add your own USB to the whitelist (important):** the default whitelist contains the author's USB serial. Run the app, open the **Whitelist & Settings** tab and add your own drive's serial number.
5. **Run as Administrator** (open Command Prompt as Administrator)
   ```
   py app.py
   ```
6. Click **START PROTECTION**, then plug in a USB drive.

## How to Use
1. **Dashboard tab:** start/stop protection, see live events, charts and counters.
2. **Device Inspector tab:** click *Scan connected USB* to see full details and risk reasons for any plugged-in drive.
3. **Whitelist & Settings tab:** add/remove trusted serials, toggle auto-block, screenshots, sound, and set the admin PIN.
4. **Reports:** export events to CSV or generate the printable HTML report.

## How the Risk Score Works
| Indicator | Points |
|-----------|--------|
| Device not on whitelist | +50 |
| Missing or generic serial number (possible clone) | +20 |
| USB vendor/product ID unreadable | +10 |
| `autorun.inf` found in drive root | +30 |
| Executable/script files in drive root | +15 |
| Hidden items in drive root | +5 |

Score is capped at 100. **LOW** < 30, **MEDIUM** 30-59, **HIGH** 60+.

## Project Structure
| File | Purpose |
|------|---------|
| `app.py` | Dashboard UI (tabs, charts, inspector) |
| `monitor.py` | Background WMI USB watcher thread |
| `devinfo.py` | USB detail collection, drive scan, risk scoring |
| `security.py` | Admin PIN (salted PBKDF2 hash) |
| `report.py` | CSV rows and HTML report |
| `config.py` | Settings and paths (saved to `config.json`) |
| `requirements.txt` | Python dependencies |

## How It Works
1. `monitor.py` listens for USB insert events using WMI in a background thread.
2. On insert, `devinfo.py` reads the device details and extracts its serial number.
3. If the serial is on the whitelist, the drive is marked **AUTHORIZED** and scanned for threats.
4. Otherwise it is marked **BLOCKED**: the device is ejected, a screenshot is taken, an alarm plays, and the event is logged.
5. `app.py` receives events through a queue and updates the table and charts in real time.

## Demo Tips
- Insert a non-whitelisted USB to see a red **BLOCKED** row with full details.
- Put an `autorun.inf` or `.bat` file on a trusted drive to see the risk score rise.
- Set a PIN, then press STOP to see the lock.

## Author
**Tehreem Fatima**
Roll No: [CSEC231102067]
GitHub: https://github.com/YOUR-USERNAME
LinkedIn: [https://lnkd.in/p/dgfDFY2r]

*Signature: Tehreem Fatima*
