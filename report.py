# Developed by: Tehreem Fatima
# Project: USB Shield v2 - Endpoint Protection System (Semester Project)
# Roll No: [YOUR ROLL NO] | GitHub: github.com/YOUR-USERNAME

"""CSV rows and a printable HTML security report."""
import html
import time

CSV_HEADER = ["time", "status", "vendor", "model", "serial", "vid", "pid", "capacity",
              "drive", "interface", "risk_score", "risk_level", "device_id", "evidence", "fingerprint"]


def csv_row(e):
    i = e.get("info") or {}
    return [e.get("time", ""), e.get("status", ""), i.get("vendor", ""), i.get("model", ""),
            e.get("serial", ""), i.get("vid", ""), i.get("pid", ""), i.get("size_h", ""),
            ",".join(i.get("letters", [])), i.get("interface", ""), e.get("risk", 0),
            e.get("risk_level", ""), e.get("device_id", ""), e.get("evidence", ""),
            i.get("fingerprint", "")]


def build_html(events, whitelist):
    esc = html.escape
    devs = [e for e in events if e.get("kind") == "device"]
    auth = sum(1 for e in devs if e["status"] == "AUTHORIZED")
    blocked = sum(1 for e in devs if e["status"] in ("BLOCKED", "DETECTED"))
    high = sum(1 for e in devs if e.get("risk_level") == "HIGH")
    color = {"AUTHORIZED": "#16a34a", "BLOCKED": "#dc2626", "DETECTED": "#d97706"}
    rows = ""
    for e in devs:
        i = e.get("info") or {}
        rows += (
            f"<tr><td>{esc(e['time'])}</td>"
            f"<td style='color:{color.get(e['status'], '#333')};font-weight:700'>{esc(e['status'])}</td>"
            f"<td>{esc((i.get('vendor', '') + ' ' + i.get('model', '')).strip() or e.get('name', ''))}</td>"
            f"<td>{esc(e.get('serial', ''))}</td>"
            f"<td>{esc(i.get('vid', ''))}:{esc(i.get('pid', ''))}</td>"
            f"<td>{esc(i.get('size_h', '-'))}</td>"
            f"<td>{e.get('risk', 0)} ({esc(e.get('risk_level', ''))})</td>"
            f"<td style='font-size:11px'>{esc('; '.join(e.get('risk_reasons', [])))}</td></tr>")
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>USB Shield Report</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;margin:32px;color:#0f172a}}
h1{{margin:0}} .sub{{color:#64748b;margin-bottom:24px}}
.cards{{display:flex;gap:14px;margin-bottom:24px}}
.card{{flex:1;border:1px solid #e2e8f0;border-radius:10px;padding:14px}}
.card b{{font-size:28px;display:block}}
table{{border-collapse:collapse;width:100%;font-size:13px}}
th{{background:#0f172a;color:#fff;text-align:left;padding:8px}}
td{{border-bottom:1px solid #e2e8f0;padding:7px 8px;vertical-align:top}}
</style></head><body>
<h1>USB Shield - Security Report</h1>
<div class="sub">Generated {time.strftime('%Y-%m-%d %H:%M:%S')} &nbsp;|&nbsp; Whitelisted serials: {esc(', '.join(whitelist))}</div>
<div class="cards">
<div class="card">Devices detected<b>{len(devs)}</b></div>
<div class="card" style="color:#16a34a">Authorized<b>{auth}</b></div>
<div class="card" style="color:#dc2626">Blocked threats<b>{blocked}</b></div>
<div class="card" style="color:#d97706">High-risk devices<b>{high}</b></div>
</div>
<table><tr><th>Time</th><th>Status</th><th>Device</th><th>Serial</th><th>VID:PID</th>
<th>Capacity</th><th>Risk</th><th>Risk factors</th></tr>{rows}</table>
</body></html>"""
