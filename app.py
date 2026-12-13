# Developed by: Tehreem Fatima
# Project: USB Shield v2 - Endpoint Protection System (Semester Project)
# Roll No: [YOUR ROLL NO] | GitHub: github.com/YOUR-USERNAME

"""USB Shield v2 - Endpoint Protection Dashboard (run as Administrator)."""
import csv
import ctypes
import os
import queue
import time
import webbrowser
import tkinter as tk
from tkinter import messagebox, simpledialog, filedialog, ttk

import report
import security
from config import load_config, save_config, LOG_FILE, EVIDENCE_DIR
from devinfo import list_connected, assess_risk
from monitor import USBMonitor

BG, CARD, CARD2 = "#0b1220", "#162033", "#1d2a42"
TEXT, MUTED = "#e2e8f0", "#8aa0bf"
GREEN, RED, BLUE, AMBER = "#22c55e", "#ef4444", "#38bdf8", "#f59e0b"
LEVEL_COLOR = {"LOW": GREEN, "MEDIUM": AMBER, "HIGH": RED}


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def format_event(e):
    """Turn an event dict into the long text shown in the Inspector."""
    i = e.get("info") or {}
    vid = f"{i.get('vid')}:{i.get('pid')}" if i.get("vid") else "-"
    L = []

    def row(k, v):
        L.append(f"{k:<16}: {v if v not in ('', None) else '-'}")

    L.append("== DEVICE IDENTITY ==")
    row("Status", e.get("status"))
    row("Time", e.get("time"))
    row("Vendor", i.get("vendor"))
    row("Model", i.get("model"))
    row("Firmware rev", i.get("revision"))
    row("Serial number", e.get("serial"))
    row("USB VID:PID", vid)
    row("USB manufacturer", i.get("usb_manufacturer"))
    row("Driver service", i.get("usb_service"))
    row("Fingerprint", i.get("fingerprint"))
    L.append("")
    L.append("== HARDWARE ==")
    row("Capacity", i.get("size_h"))
    row("Interface", i.get("interface"))
    row("Media type", i.get("media_type"))
    row("Partitions", i.get("partitions"))
    row("Physical drive", i.get("physical_drive"))
    row("Health status", i.get("status"))
    row("PnP device ID", e.get("device_id"))
    vols = i.get("volumes") or []
    if vols:
        L.append("")
        L.append("== VOLUMES ==")
        for v in vols:
            L.append(f"{v['letter']}  label='{v['label']}'  fs={v['fs']}  "
                     f"size={v['size_h']}  free={v['free_h']}  vol-serial={v['vol_serial']}")
    scan = e.get("scan")
    if scan:
        L.append("")
        L.append("== DRIVE SCAN (root folder) ==")
        row("Files / folders", f"{scan['files']} / {scan['folders']}")
        row("autorun.inf", "FOUND" if scan["autorun"] else "none")
        row("Executables", ", ".join(scan["executables"][:8]) or "none")
        row("Hidden items", ", ".join(scan["hidden"][:8]) or "none")
        if scan.get("error"):
            row("Scan error", scan["error"])
    if "risk" in e:
        L.append("")
        L.append("== RISK ASSESSMENT ==")
        row("Risk score", f"{e['risk']} / 100  ({e.get('risk_level')})")
        for r in e.get("risk_reasons", []):
            L.append(f"  - {r}")
    if e.get("evidence"):
        L.append("")
        L.append("== EVIDENCE ==")
        L.append(e["evidence"])
    return "\n".join(L)


class StatCard(tk.Frame):
    def __init__(self, parent, title, color):
        super().__init__(parent, bg=CARD, highlightthickness=1, highlightbackground=CARD2)
        tk.Frame(self, bg=color, height=3).pack(fill="x")
        tk.Label(self, text=title, bg=CARD, fg=MUTED, font=("Segoe UI", 9, "bold")).pack(anchor="w", padx=14, pady=(10, 0))
        self.value = tk.Label(self, text="0", bg=CARD, fg=color, font=("Segoe UI", 24, "bold"))
        self.value.pack(anchor="w", padx=14, pady=(0, 10))

    def set(self, v):
        self.value.config(text=str(v))


def card(parent, title):
    f = tk.Frame(parent, bg=CARD, highlightthickness=1, highlightbackground=CARD2)
    tk.Label(f, text=title, bg=CARD, fg=MUTED, font=("Segoe UI", 9, "bold")).pack(anchor="w", padx=14, pady=(10, 4))
    return f


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("USB Shield v2 - Endpoint Protection System")
        self.geometry("1260x780")
        self.minsize(1120, 700)
        self.configure(bg=BG)

        self.cfg = load_config()
        self.events = queue.Queue()
        self.monitor = None
        self.start_time = None
        self.counts = {"total": 0, "AUTHORIZED": 0, "BLOCKED": 0, "HIGH": 0}
        self.history = []          # all device events (for reports)
        self.stamps = []           # (timestamp, authorized?) for the activity chart
        self.row_data = {}
        self.connected = []
        self.current = None        # event shown in the Inspector
        self.gauge_state = (0, "LOW", "No device yet")

        self._style()
        self._build_header()
        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=22, pady=(4, 6))
        self.tab_dash = tk.Frame(self.nb, bg=BG)
        self.tab_insp = tk.Frame(self.nb, bg=BG)
        self.tab_set = tk.Frame(self.nb, bg=BG)
        self.nb.add(self.tab_dash, text="  Dashboard  ")
        self.nb.add(self.tab_insp, text="  Device Inspector  ")
        self.nb.add(self.tab_set, text="  Whitelist & Settings  ")
        self._build_dashboard()
        self._build_inspector()
        self._build_settings()
        self._build_footer()
        self._draw_charts()
        self.after(200, self._poll)
        self.after(1000, self._tick)
        self.protocol("WM_DELETE_WINDOW", self._quit)

    # ---------------- styling / helpers ----------------
    def _style(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=TEXT,
                    rowheight=28, borderwidth=0, font=("Segoe UI", 10))
        s.configure("Treeview.Heading", background=CARD2, foreground=MUTED,
                    font=("Segoe UI", 9, "bold"), borderwidth=0)
        s.map("Treeview", background=[("selected", "#27395c")])
        s.configure("TCheckbutton", background=CARD, foreground=TEXT, font=("Segoe UI", 10))
        s.map("TCheckbutton", background=[("active", CARD)])
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab", background=CARD, foreground=MUTED, padding=(14, 8),
                    font=("Segoe UI", 10, "bold"), borderwidth=0)
        s.map("TNotebook.Tab", background=[("selected", CARD2)], foreground=[("selected", TEXT)])

    def _btn(self, parent, text, cmd, color=BLUE, fg="#06101f"):
        return tk.Button(parent, text=text, command=cmd, bg=color, fg=fg, bd=0, relief="flat",
                         font=("Segoe UI", 10, "bold"), padx=14, pady=6, cursor="hand2",
                         activebackground=color)

    def _auth(self):
        """Ask for the admin PIN if one is set."""
        if not security.has_pin(self.cfg):
            return True
        pin = simpledialog.askstring("Admin PIN", "Enter admin PIN:", show="*", parent=self)
        if pin is not None and security.check_pin(self.cfg, pin):
            return True
        if pin is not None:
            messagebox.showerror("Access denied", "Wrong PIN.")
        return False

    def _is_whitelisted(self, device_id):
        d = device_id.upper()
        return any(s.strip().upper() in d for s in self.cfg["whitelist"] if s.strip())

    # ---------------- header ----------------
    def _build_header(self):
        h = tk.Frame(self, bg=BG)
        h.pack(fill="x", padx=22, pady=(16, 6))
        tk.Label(h, text="🛡  USB SHIELD", bg=BG, fg=TEXT, font=("Segoe UI", 22, "bold")).pack(side="left")
        tk.Label(h, text="  Strict Endpoint Protection System  v2", bg=BG, fg=MUTED,
                 font=("Segoe UI", 11)).pack(side="left", pady=(10, 0))
        right = tk.Frame(h, bg=BG)
        right.pack(side="right")
        self.status_dot = tk.Label(right, text="●", bg=BG, fg=RED, font=("Segoe UI", 16))
        self.status_dot.pack(side="left")
        self.status_lbl = tk.Label(right, text="STOPPED", bg=BG, fg=RED, font=("Segoe UI", 11, "bold"))
        self.status_lbl.pack(side="left", padx=(2, 14))
        self.toggle_btn = self._btn(right, "▶  START PROTECTION", self.toggle, GREEN)
        self.toggle_btn.pack(side="left")
        if not is_admin():
            tk.Label(self, text="⚠  Not running as Administrator - device blocking will not work. "
                                "Restart with 'Run as administrator'.",
                     bg="#3b2a0a", fg=AMBER, font=("Segoe UI", 10, "bold"), pady=6).pack(fill="x", padx=22)

    # ---------------- dashboard tab ----------------
    def _build_dashboard(self):
        t = self.tab_dash
        row = tk.Frame(t, bg=BG)
        row.pack(fill="x", pady=(10, 8))
        self.c_total = StatCard(row, "DEVICES DETECTED", BLUE)
        self.c_auth = StatCard(row, "AUTHORIZED", GREEN)
        self.c_block = StatCard(row, "BLOCKED THREATS", RED)
        self.c_high = StatCard(row, "HIGH-RISK DEVICES", AMBER)
        self.c_up = StatCard(row, "UPTIME", BLUE)
        self.c_up.set("00:00:00")
        for i, c in enumerate((self.c_total, self.c_auth, self.c_block, self.c_high, self.c_up)):
            c.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else 8, 0))
            row.columnconfigure(i, weight=1)

        body = tk.Frame(t, bg=BG)
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=1)
        body.rowconfigure(0, weight=1)

        left = card(body, "LIVE EVENT LOG   (double-click a row for full details)")
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        cols = ("time", "status", "device", "serial", "size", "risk")
        self.tree = ttk.Treeview(left, columns=cols, show="headings")
        for c, w in zip(cols, (80, 100, 260, 120, 80, 100)):
            self.tree.heading(c, text=c.upper())
            self.tree.column(c, width=w, anchor="w")
        for tag, col in (("AUTHORIZED", GREEN), ("BLOCKED", RED), ("DETECTED", AMBER), ("SYSTEM", MUTED)):
            self.tree.tag_configure(tag, foreground=col)
        sb = ttk.Scrollbar(left, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y", pady=(0, 10))
        self.tree.pack(fill="both", expand=True, padx=(10, 0), pady=(0, 10))
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.bind("<Double-1>", lambda _e: self.nb.select(self.tab_insp))

        right = tk.Frame(body, bg=BG, width=330)
        right.grid(row=0, column=1, sticky="ns")
        right.grid_propagate(False)

        g = card(right, "THREAT LEVEL (SELECTED / LATEST DEVICE)")
        g.pack(fill="x", pady=(0, 10))
        self.gauge = tk.Canvas(g, width=300, height=74, bg=CARD, highlightthickness=0)
        self.gauge.pack(padx=14, pady=(0, 10))

        d = card(right, "AUTHORIZED vs BLOCKED")
        d.pack(fill="x", pady=(0, 10))
        self.donut = tk.Canvas(d, width=300, height=150, bg=CARD, highlightthickness=0)
        self.donut.pack(padx=14, pady=(0, 10))

        a = card(right, "ACTIVITY - LAST 10 MINUTES")
        a.pack(fill="x")
        self.bars = tk.Canvas(a, width=300, height=120, bg=CARD, highlightthickness=0)
        self.bars.pack(padx=14, pady=(0, 10))

    # ---------------- inspector tab ----------------
    def _build_inspector(self):
        t = self.tab_insp
        t.columnconfigure(1, weight=1)
        t.rowconfigure(0, weight=1)

        left = card(t, "USB DRIVES CONNECTED NOW")
        left.grid(row=0, column=0, sticky="ns", padx=(0, 10), pady=10)
        left.configure(width=330)
        self.conn_list = tk.Listbox(left, bg=CARD2, fg=TEXT, bd=0, highlightthickness=0, width=40,
                                    font=("Consolas", 10), selectbackground="#27395c", exportselection=False)
        self.conn_list.pack(fill="both", expand=True, padx=14, pady=4)
        self.conn_list.bind("<<ListboxSelect>>", self._on_conn_select)
        bar = tk.Frame(left, bg=CARD)
        bar.pack(fill="x", padx=14, pady=(2, 12))
        self._btn(bar, "🔍 Scan connected USB", self.scan_connected, BLUE).pack(side="left")

        right = card(t, "DEVICE DETAILS")
        right.grid(row=0, column=1, sticky="nsew", pady=10)
        self.detail = tk.Text(right, bg=CARD2, fg=TEXT, bd=0, highlightthickness=0, wrap="none",
                              font=("Consolas", 10), padx=12, pady=10, state="disabled")
        self.detail.tag_configure("h", foreground=BLUE, font=("Consolas", 10, "bold"))
        self.detail.pack(fill="both", expand=True, padx=14, pady=4)
        bar2 = tk.Frame(right, bg=CARD)
        bar2.pack(fill="x", padx=14, pady=(2, 12))
        self._btn(bar2, "✔ Trust this device", self.trust_current, GREEN).pack(side="left")
        self._btn(bar2, "🖼 Open evidence", self.open_current_evidence, CARD2, TEXT).pack(side="left", padx=8)
        self._btn(bar2, "📋 Copy details", self.copy_details, CARD2, TEXT).pack(side="left")
        self._show_text("Select a row in the Dashboard log, or click 'Scan connected USB'\n"
                        "to see complete information about a USB drive.")

    def _show_text(self, text):
        self.detail.config(state="normal")
        self.detail.delete("1.0", "end")
        for line in text.split("\n"):
            self.detail.insert("end", line + "\n", "h" if line.startswith("==") else ())
        self.detail.config(state="disabled")

    def _show_event(self, e):
        self.current = e
        self._show_text(format_event(e))
        if "risk" in e:
            i = e.get("info") or {}
            label = (i.get("vendor", "") + " " + i.get("model", "")).strip() or e.get("name", "")
            self.gauge_state = (e["risk"], e.get("risk_level", "LOW"), label)
            self._draw_gauge()

    def _on_conn_select(self, _):
        sel = self.conn_list.curselection()
        if sel and sel[0] < len(self.connected):
            self._show_event(self.connected[sel[0]])

    def scan_connected(self):
        try:
            infos = list_connected()
        except Exception as ex:
            messagebox.showerror("Scan failed", f"Could not query Windows:\n{ex}")
            return
        self.connected = []
        self.conn_list.delete(0, "end")
        for info in infos:
            auth = self._is_whitelisted(info.get("pnp_id", ""))
            score, level, reasons = assess_risk(info, auth)
            e = {"kind": "device", "status": "AUTHORIZED" if auth else "NOT WHITELISTED",
                 "time": time.strftime("%H:%M:%S"), "name": info.get("model", ""),
                 "device_id": info.get("pnp_id", ""), "serial": info.get("serial", ""),
                 "evidence": "", "info": info, "scan": None,
                 "risk": score, "risk_level": level, "risk_reasons": reasons}
            self.connected.append(e)
            letters = ",".join(info.get("letters", [])) or "--"
            label = (info.get("vendor", "") + " " + info.get("model", "")).strip()
            self.conn_list.insert("end", f"{letters:<5}{label[:28]}  [{level}]")
        if not self.connected:
            self.conn_list.insert("end", "(no USB storage drives found)")
            self._show_text("No USB storage drives are connected right now.")
        else:
            self.conn_list.selection_set(0)
            self._on_conn_select(None)

    def trust_current(self):
        e = self.current
        s = (e or {}).get("serial", "")
        if not s or s == "-":
            messagebox.showinfo("Trust device", "Select a device first.")
            return
        if s in self.cfg["whitelist"]:
            messagebox.showinfo("Trust device", "This device is already authorized.")
            return
        if self._auth() and messagebox.askyesno("Trust device", f"Authorize serial {s}?"):
            self.cfg["whitelist"].append(s)
            save_config(self.cfg)
            self._refresh_whitelist()

    def open_current_evidence(self):
        p = (self.current or {}).get("evidence", "")
        if p and os.path.exists(p):
            os.startfile(p)
        else:
            messagebox.showinfo("Evidence", "No screenshot saved for this event.")

    def copy_details(self):
        self.clipboard_clear()
        self.clipboard_append(self.detail.get("1.0", "end"))

    # ---------------- settings tab ----------------
    def _build_settings(self):
        t = self.tab_set
        t.columnconfigure(0, weight=1)
        t.columnconfigure(1, weight=1)
        t.rowconfigure(0, weight=1)

        wl = card(t, "AUTHORIZED DEVICES (SERIAL NUMBERS)")
        wl.grid(row=0, column=0, sticky="nsew", padx=(0, 10), pady=10)
        self.wl_list = tk.Listbox(wl, bg=CARD2, fg=TEXT, bd=0, highlightthickness=0,
                                  font=("Consolas", 12), selectbackground="#27395c")
        self.wl_list.pack(fill="both", expand=True, padx=14, pady=4)
        bar = tk.Frame(wl, bg=CARD)
        bar.pack(fill="x", padx=14, pady=(2, 12))
        self._btn(bar, "+ Add serial", self.wl_add, GREEN).pack(side="left")
        self._btn(bar, "Remove", self.wl_remove, RED, "white").pack(side="left", padx=6)
        self._refresh_whitelist()

        st = card(t, "PROTECTION SETTINGS")
        st.grid(row=0, column=1, sticky="nsew", pady=10)
        self.vars = {}
        for key, label in (("auto_block", "Auto-block unauthorized devices"),
                           ("capture_screenshot", "Capture screenshot evidence on breach"),
                           ("play_sound", "Sound alarm on breach"),
                           ("open_explorer", "Open 'This PC' for trusted USB"),
                           ("scan_authorized", "Scan trusted drives for autorun / executables")):
            v = tk.BooleanVar(value=self.cfg[key])
            self.vars[key] = v
            ttk.Checkbutton(st, text=label, variable=v,
                            command=lambda k=key: self._setting_changed(k)).pack(anchor="w", padx=14, pady=4)
        tk.Label(st, text="ADMIN PIN LOCK", bg=CARD, fg=MUTED,
                 font=("Segoe UI", 9, "bold")).pack(anchor="w", padx=14, pady=(18, 2))
        tk.Label(st, text="When a PIN is set, it is required to stop protection,\n"
                          "change settings, or edit the whitelist.",
                 bg=CARD, fg=MUTED, font=("Segoe UI", 9), justify="left").pack(anchor="w", padx=14)
        pb = tk.Frame(st, bg=CARD)
        pb.pack(anchor="w", padx=14, pady=8)
        self.pin_state = tk.Label(pb, bg=CARD, font=("Segoe UI", 10, "bold"))
        self.pin_state.pack(side="left", padx=(0, 12))
        self._btn(pb, "Set / change PIN", self.set_pin, BLUE).pack(side="left")
        self._btn(pb, "Remove PIN", self.remove_pin, CARD2, TEXT).pack(side="left", padx=6)
        self._update_pin_label()

    def _update_pin_label(self):
        on = security.has_pin(self.cfg)
        self.pin_state.config(text="PIN: ON" if on else "PIN: OFF", fg=GREEN if on else MUTED)

    def set_pin(self):
        if not self._auth():
            return
        p1 = simpledialog.askstring("New PIN", "Enter new PIN (4+ characters):", show="*", parent=self)
        if not p1 or len(p1) < 4:
            if p1 is not None:
                messagebox.showwarning("PIN", "PIN must be at least 4 characters.")
            return
        p2 = simpledialog.askstring("New PIN", "Confirm PIN:", show="*", parent=self)
        if p1 != p2:
            messagebox.showerror("PIN", "PINs do not match.")
            return
        security.set_pin(self.cfg, p1)
        save_config(self.cfg)
        self._update_pin_label()

    def remove_pin(self):
        if security.has_pin(self.cfg) and self._auth():
            security.set_pin(self.cfg, "")
            save_config(self.cfg)
            self._update_pin_label()

    def _setting_changed(self, key):
        if not self._auth():
            self.vars[key].set(self.cfg[key])      # revert
            return
        self.cfg[key] = self.vars[key].get()
        save_config(self.cfg)

    def _refresh_whitelist(self):
        self.wl_list.delete(0, "end")
        for s in self.cfg["whitelist"]:
            self.wl_list.insert("end", "  " + s)

    def wl_add(self):
        if not self._auth():
            return
        s = simpledialog.askstring("Add device", "Enter USB serial number:", parent=self)
        if s and s.strip() and s.strip() not in self.cfg["whitelist"]:
            self.cfg["whitelist"].append(s.strip())
            save_config(self.cfg)
            self._refresh_whitelist()

    def wl_remove(self):
        sel = self.wl_list.curselection()
        if sel and self._auth():
            del self.cfg["whitelist"][sel[0]]
            save_config(self.cfg)
            self._refresh_whitelist()

    # ---------------- footer ----------------
    def _build_footer(self):
        f = tk.Frame(self, bg=BG)
        f.pack(fill="x", padx=22, pady=(2, 14))
        self._btn(f, "Export CSV", self.export_csv, CARD2, TEXT).pack(side="left")
        self._btn(f, "📄 HTML Report", self.export_html, CARD2, TEXT).pack(side="left", padx=8)
        self._btn(f, "Evidence folder", self.open_evidence, CARD2, TEXT).pack(side="left")
        self._btn(f, "Clear view", self.clear_view, CARD2, TEXT).pack(side="left", padx=8)
        tk.Label(f, text="Whitelist access control  |  WMI + PnPUtil", bg=BG,
                 fg=MUTED, font=("Segoe UI", 9)).pack(side="right")

    def export_csv(self):
        path = filedialog.asksaveasfilename(defaultextension=".csv", initialfile="usb_shield_log.csv")
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(report.CSV_HEADER)
            for e in self.history:
                w.writerow(report.csv_row(e))
        messagebox.showinfo("Export", f"Saved to {path}")

    def export_html(self):
        path = filedialog.asksaveasfilename(defaultextension=".html", initialfile="usb_shield_report.html")
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            f.write(report.build_html(self.history, self.cfg["whitelist"]))
        webbrowser.open("file:///" + path.replace("\\", "/"))

    def open_evidence(self):
        os.makedirs(EVIDENCE_DIR, exist_ok=True)
        os.startfile(EVIDENCE_DIR)

    def clear_view(self):
        self.tree.delete(*self.tree.get_children())
        self.row_data.clear()

    # ---------------- start / stop ----------------
    def toggle(self):
        if self.monitor and self.monitor.is_alive():
            if self._auth():
                self.monitor.stop()
                self.toggle_btn.config(state="disabled")
        else:
            self.monitor = USBMonitor(self.cfg, self.events)
            self.monitor.start()

    def _set_running(self, running):
        if running:
            self.start_time = time.time()
            self.status_dot.config(fg=GREEN)
            self.status_lbl.config(text="ACTIVE", fg=GREEN)
            self.toggle_btn.config(text="■  STOP PROTECTION", bg=RED, fg="white", state="normal")
        else:
            self.start_time = None
            self.status_dot.config(fg=RED)
            self.status_lbl.config(text="STOPPED", fg=RED)
            self.toggle_btn.config(text="▶  START PROTECTION", bg=GREEN, fg="#06101f", state="normal")

    # ---------------- event loop ----------------
    def _on_select(self, _):
        sel = self.tree.selection()
        if sel:
            e = self.row_data.get(sel[0])
            if e and e.get("status") != "SYSTEM":
                self._show_event(e)

    def _add_row(self, e):
        i = e.get("info") or {}
        label = (i.get("vendor", "") + " " + i.get("model", "")).strip() or e.get("name", "")
        risk = f"{e['risk']} {e['risk_level']}" if "risk" in e else "-"
        iid = self.tree.insert("", 0, values=(e["time"], e["status"], label, e.get("serial", "-"),
                                              i.get("size_h", "-"), risk), tags=(e["status"],))
        self.row_data[iid] = e

    def _system_row(self, e, text):
        self._add_row({"time": e["time"], "status": "SYSTEM", "name": text, "serial": "-"})

    def _poll(self):
        try:
            while True:
                e = self.events.get_nowait()
                k = e["kind"]
                if k == "started":
                    self._set_running(True)
                    self._system_row(e, "Protection started")
                elif k == "stopped":
                    self._set_running(False)
                    self._system_row(e, "Protection stopped")
                elif k == "error":
                    self._system_row(e, "Error: " + e["message"][:70])
                elif k == "device":
                    self._handle_device(e)
        except queue.Empty:
            pass
        self.after(200, self._poll)

    def _handle_device(self, e):
        self.counts["total"] += 1
        authorized = e["status"] == "AUTHORIZED"
        if authorized:
            self.counts["AUTHORIZED"] += 1
        else:
            self.counts["BLOCKED"] += 1
        if e.get("risk_level") == "HIGH":
            self.counts["HIGH"] += 1
        self.c_total.set(self.counts["total"])
        self.c_auth.set(self.counts["AUTHORIZED"])
        self.c_block.set(self.counts["BLOCKED"])
        self.c_high.set(self.counts["HIGH"])
        self.history.append(e)
        self.stamps.append((e["ts"], authorized))
        self._add_row(e)
        self._log_csv(e)
        self._show_event(e)
        self._draw_charts()
        if not authorized or e.get("risk_level") == "HIGH":
            self._flash()

    def _log_csv(self, e):
        new = not os.path.exists(LOG_FILE)
        with open(LOG_FILE, "a", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            if new:
                w.writerow(report.CSV_HEADER)
            w.writerow(report.csv_row(e))

    def _flash(self, n=6):
        if n == 0:
            self.configure(bg=BG)
            return
        self.configure(bg="#5b0f14" if n % 2 == 0 else BG)
        self.after(150, lambda: self._flash(n - 1))

    def _tick(self):
        if self.start_time:
            s = int(time.time() - self.start_time)
            self.c_up.set(f"{s // 3600:02d}:{s % 3600 // 60:02d}:{s % 60:02d}")
            self._draw_bars()
        self.after(1000, self._tick)

    # ---------------- charts ----------------
    def _draw_charts(self):
        self._draw_gauge()
        self._draw_donut()
        self._draw_bars()

    def _draw_gauge(self):
        c = self.gauge
        c.delete("all")
        score, level, label = self.gauge_state
        col = LEVEL_COLOR.get(level, GREEN)
        c.create_text(0, 8, text=label[:38], anchor="w", fill=MUTED, font=("Segoe UI", 9))
        c.create_rectangle(0, 28, 300, 46, fill=CARD2, outline="")
        c.create_rectangle(0, 28, 3 * score, 46, fill=col, outline="")
        c.create_text(0, 62, text=f"{score} / 100", anchor="w", fill=col, font=("Segoe UI", 14, "bold"))
        c.create_text(300, 62, text=level, anchor="e", fill=col, font=("Segoe UI", 12, "bold"))

    def _draw_donut(self):
        c = self.donut
        c.delete("all")
        a, b = self.counts["AUTHORIZED"], self.counts["BLOCKED"]
        t = a + b
        cx, cy, r = 75, 75, 52
        box = (cx - r, cy - r, cx + r, cy + r)
        if t == 0:
            c.create_arc(*box, start=0, extent=359.9, style="arc", outline=CARD2, width=16)
        else:
            ea = 360.0 * a / t
            if a:
                c.create_arc(*box, start=90, extent=-min(ea, 359.9), style="arc", outline=GREEN, width=16)
            if b:
                c.create_arc(*box, start=90 - ea, extent=-min(360 - ea, 359.9), style="arc", outline=RED, width=16)
        c.create_text(cx, cy, text=str(t), fill=TEXT, font=("Segoe UI", 20, "bold"))
        c.create_text(160, 60, text=f"●  Authorized  {a}", anchor="w", fill=GREEN, font=("Segoe UI", 10, "bold"))
        c.create_text(160, 88, text=f"●  Blocked  {b}", anchor="w", fill=RED, font=("Segoe UI", 10, "bold"))

    def _draw_bars(self):
        c = self.bars
        c.delete("all")
        now = time.time()
        auth = [0] * 10
        blk = [0] * 10
        for ts, ok in self.stamps:
            idx = int((now - ts) // 60)
            if 0 <= idx < 10:
                (auth if ok else blk)[9 - idx] += 1
        top = max([1] + [auth[i] + blk[i] for i in range(10)])
        base, hmax = 96, 70
        c.create_line(0, base, 300, base, fill=CARD2)
        for i in range(10):
            x = 6 + i * 29
            ha = hmax * auth[i] / top
            hb = hmax * blk[i] / top
            if auth[i]:
                c.create_rectangle(x, base - ha, x + 22, base, fill=GREEN, outline="")
            if blk[i]:
                c.create_rectangle(x, base - ha - hb, x + 22, base - ha, fill=RED, outline="")
        c.create_text(6, 110, text="10 min ago", anchor="w", fill=MUTED, font=("Segoe UI", 8))
        c.create_text(294, 110, text="now", anchor="e", fill=MUTED, font=("Segoe UI", 8))

    def _quit(self):
        if self.monitor and self.monitor.is_alive():
            self.monitor.stop()
        self.destroy()


if __name__ == "__main__":
    App().mainloop()
