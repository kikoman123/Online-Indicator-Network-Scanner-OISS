#!/usr/bin/env python3
"""
Online-Indicator-Network-Scanner - offline network host monitor (Python 3.8+, no extra packages).

Features
  * Ping hosts by sweeping your subnet, or add hosts manually
  * Green dot = online, grey dot = offline
  * Open-port scan on every online host
  * Connection type (Wi-Fi / Ethernet) - best-effort guess + manual override
  * "Last online" tracking, saved in a local database (hostpinger.db)
  * Auto-rescan on a timer
  * Export: online hosts, or everything (CSV)

Run:  python Online-Indicator-Network-Scanner.py
"""
import csv
import json
import ipaddress
import os
import platform
import queue
import re
import socket
import sqlite3
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, simpledialog, ttk
except ImportError:  # lets the core logic be imported/tested headless
    tk = None

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(APP_DIR, "hostpinger.db")
SETTINGS_PATH = os.path.join(APP_DIR, "settings.json")
DEFAULT_EXPORT_DIR = os.path.join(APP_DIR, "exports")
OUI_PATH = os.path.join(APP_DIR, "oui.txt")  # optional IEEE OUI list for vendor names
IS_WIN = platform.system() == "Windows"
IS_MAC = platform.system() == "Darwin"

DEFAULT_PORTS = ("21,22,23,25,53,80,110,135,139,143,443,445,515,554,631,993,995,"
                 "1883,3306,3389,5900,8000,8080,8443,9100")
PORT_NAMES = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
              110: "POP3", 135: "RPC", 139: "NetBIOS", 143: "IMAP", 443: "HTTPS",
              445: "SMB", 515: "LPD", 554: "RTSP", 631: "IPP", 993: "IMAPS",
              995: "POP3S", 1883: "MQTT", 3306: "MySQL", 3389: "RDP", 5900: "VNC",
              8000: "HTTP-alt", 8080: "HTTP-proxy", 8443: "HTTPS-alt", 9100: "Print"}

WIFI_HOST_HINTS = ("iphone", "ipad", "android", "galaxy", "redmi", "xiaomi", "huawei",
                   "oppo", "vivo", "realme", "pixel", "esp", "tuya", "phone", "macbook",
                   "wlan", "wifi", "wi-fi")
ETH_HOST_HINTS = ("nas", "switch", "server", "printer", "desktop", "pc-", "-pc", "cam",
                  "router", "gateway", "synology", "qnap", "eth")
WIFI_VENDOR_HINTS = ("espressif", "tuya", "xiaomi", "huawei", "samsung", "oppo", "vivo",
                     "murata", "azurewave", "liteon", "realme", "oneplus", "shenzhen")
ETH_VENDOR_HINTS = ("synology", "qnap", "supermicro", "cisco", "ubiquiti", "netgear",
                    "dell", "hewlett", "brother", "canon", "epson", "axis", "hikvision")


# --------------------------------------------------------------------------- DB
def db_connect():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.execute("""CREATE TABLE IF NOT EXISTS hosts (
        ip TEXT PRIMARY KEY,
        name TEXT DEFAULT '',
        mac TEXT DEFAULT '',
        vendor TEXT DEFAULT '',
        conn_guess TEXT DEFAULT 'Unknown',
        conn_override TEXT DEFAULT '',
        ports TEXT DEFAULT '',
        online INTEGER DEFAULT 0,
        latency REAL,
        last_online REAL,
        last_checked REAL,
        source TEXT DEFAULT 'scan')""")
    con.commit()
    return con


# -------------------------------------------------------------------- scanning
def parse_ports(spec):
    ports = set()
    for part in re.split(r"[,\s]+", spec.strip()):
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            ports.update(range(int(a), int(b) + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 0 < p < 65536)


def local_subnet():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))  # no packet is sent; just picks the outgoing interface
        ip = s.getsockname()[0]
        s.close()
    except Exception:
        ip = "192.168.1.10"
    return str(ipaddress.ip_network(ip + "/24", strict=False))


_REPLY_LINE = re.compile(
    r"(?:(?P<w>\d{1,3}(?:\.\d{1,3}){3}):.*?=\s*\d+.*?TTL\s*=\s*\d+"  # Windows, any language: 'IP: ...=N ... TTL=N'
    r"|\d+\s+bytes\s+from\s+(?P<u>[^\s:]+))", re.I)           # Linux / macOS


def echo_reply_ok(out, host, returncode):
    """
    True only for a genuine ICMP echo reply from the target itself.
    Rejects 'Destination host unreachable' / 'TTL expired' answers that a router
    sends on behalf of a dead host (Windows exits 0 and prints a TTL for those).
    """
    for line in out.splitlines():
        m = _REPLY_LINE.search(line)
        if not m:
            continue
        src = (m.group("w") or m.group("u") or "").strip("()")
        low = line.lower()
        if "unreachable" in low or "expired" in low:
            continue
        try:
            ipaddress.ip_address(host)
            if src != host:        # reply came from someone else (e.g. the gateway)
                continue
        except ValueError:
            pass                   # hostname target: can't compare textually
        return returncode == 0 or IS_WIN
    return False


def ping(host, timeout=1.0):
    """Returns (is_up, latency_ms). Uses the OS ping so no admin rights are needed."""
    if IS_WIN:
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), host]
    elif IS_MAC:
        cmd = ["ping", "-c", "1", "-W", str(int(timeout * 1000)), host]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), host]
    start = time.time()
    try:
        flags = subprocess.CREATE_NO_WINDOW if IS_WIN else 0
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 2,
                           creationflags=flags)
    except Exception:
        return False, None
    out = r.stdout or ""
    if not echo_reply_ok(out, host, r.returncode):
        return False, None
    m = re.search(r"time[=<]\s*([\d.]+)\s*ms", out, re.I)
    return True, float(m.group(1)) if m else round((time.time() - start) * 1000, 1)


MAC_RE = re.compile(r"((?:[0-9a-f]{1,2}[:-]){5}[0-9a-f]{1,2})", re.I)


def get_mac(ip):
    cmds = [["arp", "-a", ip]] if (IS_WIN or IS_MAC) else [["ip", "neigh", "show", ip], ["arp", "-n", ip]]
    for cmd in cmds:
        try:
            flags = subprocess.CREATE_NO_WINDOW if IS_WIN else 0
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=3,
                                 creationflags=flags).stdout
        except Exception:
            continue
        for m in MAC_RE.findall(out):
            mac = ":".join(p.zfill(2) for p in re.split(r"[:-]", m)).upper()
            if mac not in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
                return mac
    return ""


_OUI = None


def vendor_of(mac):
    global _OUI
    if _OUI is None:
        _OUI = {}
        if os.path.exists(OUI_PATH):
            with open(OUI_PATH, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    m = re.match(r"\s*([0-9A-F]{2})-([0-9A-F]{2})-([0-9A-F]{2})\s+\(hex\)\s+(.+)", line)
                    if m:
                        _OUI["".join(m.group(1, 2, 3))] = m.group(4).strip()
    return _OUI.get(mac.replace(":", "")[:6], "") if mac else ""


def guess_connection(mac, vendor, name):
    """
    Honest note: a remote host's Wi-Fi/Ethernet link can't be read from a ping/ARP scan -
    it's only visible to the router/switch. This is a best-effort guess; use right-click
    > 'Set connection type' to pin the real answer.
    """
    n, v = (name or "").lower(), (vendor or "").lower()
    if any(h in n for h in WIFI_HOST_HINTS):
        return "Wi-Fi (guess)"
    if any(h in n for h in ETH_HOST_HINTS):
        return "Ethernet (guess)"
    if mac:
        if int(mac[:2], 16) & 0x02:      # locally-administered = randomized MAC, phones/tablets
            return "Wi-Fi (guess)"
        if any(h in v for h in WIFI_VENDOR_HINTS):
            return "Wi-Fi (guess)"
        if any(h in v for h in ETH_VENDOR_HINTS):
            return "Ethernet (guess)"
    return "Unknown"


def scan_ports(ip, ports, timeout=0.6):
    open_ports = []

    def check(p):
        try:
            with socket.create_connection((ip, p), timeout=timeout):
                return p
        except Exception:
            return None

    with ThreadPoolExecutor(max_workers=24) as ex:
        for r in ex.map(check, ports):
            if r:
                open_ports.append(r)
    return sorted(open_ports)


def probe(ip, ports):
    up, ms = ping(ip)
    res = {"ip": ip, "up": up, "ms": ms, "mac": "", "vendor": "", "name": "", "ports": None}
    if up:
        res["mac"] = get_mac(ip)
        res["vendor"] = vendor_of(res["mac"])
        try:
            res["name"] = socket.gethostbyaddr(ip)[0]
        except Exception:
            pass
        if ports:
            res["ports"] = scan_ports(ip, ports)
    return res


def fmt_ports(ports):
    return ", ".join(f"{p}/{PORT_NAMES[p]}" if p in PORT_NAMES else str(p) for p in ports)


def ago(ts):
    if not ts:
        return "never"
    s = int(time.time() - ts)
    if s < 5:
        return "just now"
    if s < 60:
        return f"{s}s ago"
    if s < 3600:
        return f"{s // 60}m ago"
    if s < 86400:
        return f"{s // 3600}h {s % 3600 // 60}m ago"
    return f"{s // 86400}d {s % 86400 // 3600}h ago"


def fmt_time(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else ""


# ------------------------------------------------------------------------- GUI
class App:
    COLS = ("ip", "name", "status", "conn", "ports", "mac", "vendor", "latency", "last")
    HEAD = {"ip": ("IP / Host", 130), "name": ("Name", 160), "status": ("Status", 70),
            "conn": ("Connection", 130), "ports": ("Open ports", 260), "mac": ("MAC", 130),
            "vendor": ("Vendor", 140), "latency": ("Ping", 70), "last": ("Last online", 120)}

    def __init__(self, root):
        self.root = root
        root.title("Online-Indicator-Network-Scanner")
        root.geometry("1250x640")
        self.con = db_connect()
        self.settings = self._load_settings()
        self.q = queue.Queue()
        self.scanning = False
        self.exported = []  # CSV files exported during this session
        self.total = self.done = 0
        self.dot_on = self._dot("#22c55e")
        self.dot_off = self._dot("#9ca3af")
        self._build()
        self.refresh()
        self.root.after(150, self._poll)
        self.root.after(2000, self._tick)
        self._auto_job = None
        # every launch: scan right away (this also writes the CSV export when the scan finishes)
        self.root.after(1500, self._startup_scan)
        root.protocol("WM_DELETE_WINDOW", self._on_close)

    # ---- settings (remembered between runs)
    @staticmethod
    def _load_settings():
        d = {"auto": True, "interval": 120, "auto_export": True, "export_dir": DEFAULT_EXPORT_DIR}
        try:
            with open(SETTINGS_PATH, "r", encoding="utf-8") as f:
                d.update(json.load(f))
        except (OSError, ValueError):
            pass
        return d

    def _save_settings(self):
        try:
            self.settings.update(auto=self.auto.get(), interval=int(self.interval.get()),
                                 auto_export=self.auto_export.get(), export_dir=self.export_dir.get())
            with open(SETTINGS_PATH, "w", encoding="utf-8") as f:
                json.dump(self.settings, f, indent=2)
        except (OSError, tk.TclError, ValueError):
            pass

    def _on_close(self):
        self._save_settings()
        self.root.destroy()

    @staticmethod
    def _dot(color, size=14):
        img = tk.PhotoImage(width=size, height=size)
        c, r = (size - 1) / 2, size / 2 - 1
        for x in range(size):
            for y in range(size):
                if (x - c) ** 2 + (y - c) ** 2 <= r * r:
                    img.put(color, (x, y))
        return img

    def _build(self):
        top = ttk.Frame(self.root, padding=6)
        top.pack(fill="x")
        ttk.Label(top, text="Network:").pack(side="left")
        self.cidr = tk.StringVar(value=local_subnet())
        ttk.Entry(top, textvariable=self.cidr, width=18).pack(side="left", padx=4)
        ttk.Button(top, text="Scan network", command=self.scan_network).pack(side="left", padx=2)
        ttk.Button(top, text="Ping saved hosts", command=self.ping_saved).pack(side="left", padx=2)
        ttk.Button(top, text="Add host…", command=self.add_host).pack(side="left", padx=2)
        ttk.Separator(top, orient="vertical").pack(side="left", fill="y", padx=8)
        self.auto = tk.BooleanVar(value=self.settings["auto"])
        ttk.Checkbutton(top, text="Auto-scan every", variable=self.auto,
                        command=self._auto_toggled).pack(side="left")
        self.interval = tk.IntVar(value=self.settings["interval"])
        ttk.Spinbox(top, from_=15, to=3600, increment=15, width=5, textvariable=self.interval).pack(side="left")
        ttk.Label(top, text="s").pack(side="left")

        row2 = ttk.Frame(self.root, padding=(6, 0))
        row2.pack(fill="x")
        ttk.Label(row2, text="Ports:").pack(side="left")
        self.ports_var = tk.StringVar(value=DEFAULT_PORTS)
        ttk.Entry(row2, textvariable=self.ports_var, width=60).pack(side="left", padx=4)
        self.do_ports = tk.BooleanVar(value=True)
        ttk.Checkbutton(row2, text="Scan ports", variable=self.do_ports).pack(side="left")
        self.only_online = tk.BooleanVar(value=False)
        ttk.Checkbutton(row2, text="Show online only", variable=self.only_online,
                        command=self.refresh).pack(side="left", padx=10)
        ttk.Button(row2, text="Clear all…", command=self.clear_all).pack(side="right", padx=(2, 10))
        ttk.Button(row2, text="Export online…", command=lambda: self.export(True)).pack(side="right", padx=2)
        ttk.Button(row2, text="Export all devices…", command=lambda: self.export(False)).pack(side="right", padx=2)

        row3 = ttk.Frame(self.root, padding=(6, 4, 6, 0))
        row3.pack(fill="x")
        self.auto_export = tk.BooleanVar(value=self.settings["auto_export"])
        ttk.Checkbutton(row3, text="Save CSV after every scan to:", variable=self.auto_export,
                        command=self._save_settings).pack(side="left")
        self.export_dir = tk.StringVar(value=self.settings["export_dir"])
        ttk.Entry(row3, textvariable=self.export_dir, width=60).pack(side="left", padx=4)
        ttk.Button(row3, text="Browse…", command=self.browse_export_dir).pack(side="left", padx=2)
        ttk.Label(row3, text="(Scanned_<month-day-year>.csv + Scanned_Online_<month-day-year>.csv; old files are never overwritten)",
                  foreground="#6b7280").pack(side="left", padx=6)

        frame = ttk.Frame(self.root, padding=6)
        frame.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(frame, columns=self.COLS, show="tree headings", selectmode="extended")
        self.tree.heading("#0", text="")
        self.tree.column("#0", width=36, stretch=False)
        for c in self.COLS:
            self.tree.heading(c, text=self.HEAD[c][0], command=lambda c=c: self._sort(c))
            self.tree.column(c, width=self.HEAD[c][1], anchor="w")
        sb = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        self.menu = tk.Menu(self.root, tearoff=0)
        self.menu.add_command(label="Re-scan selected", command=self.rescan_selected)
        self.menu.add_command(label="Set connection type…", command=self.set_conn)
        self.menu.add_command(label="Copy IP", command=self.copy_ip)
        self.menu.add_separator()
        self.menu.add_command(label="Delete from list", command=self.delete_selected)
        self.tree.bind("<Button-3>", self._popup)
        self.tree.bind("<Button-2>", self._popup)

        self.status = tk.StringVar(value="Ready.")
        ttk.Label(self.root, textvariable=self.status, relief="sunken", anchor="w",
                  padding=3).pack(fill="x", side="bottom")
        self.sort_col, self.sort_rev = "ip", False

    # ---- table
    def refresh(self):
        sel = set(self.tree.selection())
        self.tree.delete(*self.tree.get_children())
        rows = self.con.execute("SELECT * FROM hosts").fetchall()
        if self.only_online.get():
            rows = [r for r in rows if r["online"]]

        def key(r):
            if self.sort_col == "ip":
                try:
                    return (0, int(ipaddress.ip_address(r["ip"])))
                except ValueError:
                    return (1, r["ip"])
            return {"name": r["name"], "status": -r["online"], "conn": r["conn_override"] or r["conn_guess"],
                    "ports": r["ports"], "mac": r["mac"], "vendor": r["vendor"],
                    "latency": r["latency"] or 9e9, "last": -(r["last_online"] or 0)}[self.sort_col]
        rows.sort(key=key, reverse=self.sort_rev)
        online_n = 0
        for r in rows:
            online_n += r["online"]
            conn = (r["conn_override"] + " ✓") if r["conn_override"] else r["conn_guess"]
            self.tree.insert("", "end", iid=r["ip"], image=self.dot_on if r["online"] else self.dot_off,
                             values=(r["ip"], r["name"], "Online" if r["online"] else "Offline", conn,
                                     r["ports"], r["mac"], r["vendor"],
                                     f'{r["latency"]:.0f} ms' if r["online"] and r["latency"] is not None else "",
                                     "now" if r["online"] else ago(r["last_online"])))
        for iid in sel:
            if self.tree.exists(iid):
                self.tree.selection_add(iid)
        total = self.con.execute("SELECT COUNT(*) FROM hosts").fetchone()[0]
        if not self.scanning:
            self.status.set(f"{online_n} online / {total} known devices")

    def _sort(self, col):
        self.sort_rev = (not self.sort_rev) if col == self.sort_col else False
        self.sort_col = col
        self.refresh()

    def _tick(self):  # keeps "last online ago" fresh
        if not self.scanning:
            self.refresh()
        self.root.after(5000, self._tick)

    # ---- scanning
    def _ports(self):
        if not self.do_ports.get():
            return []
        try:
            return parse_ports(self.ports_var.get())
        except ValueError:
            messagebox.showerror("Ports", "Invalid port list. Use e.g. 22,80,443,8000-8100")
            return None

    def _start(self, targets):
        if self.scanning or not targets:
            return
        ports = self._ports()
        if ports is None:
            return
        self.scanning = True
        self.total, self.done = len(targets), 0
        self.status.set(f"Scanning {self.total} addresses…")
        threading.Thread(target=self._worker, args=(targets, ports), daemon=True).start()

    def _worker(self, targets, ports):
        with ThreadPoolExecutor(max_workers=48) as ex:
            for res in ex.map(lambda ip: probe(ip, ports), targets):
                self.q.put(res)
        self.q.put(None)

    def _poll(self):
        changed = False
        try:
            while True:
                res = self.q.get_nowait()
                if res is None:
                    self.scanning = False
                    self.refresh()
                    self.auto_save_csv()
                    continue
                self._apply(res)
                self.done += 1
                changed = True
        except queue.Empty:
            pass
        if self.scanning:
            self.status.set(f"Scanning… {self.done}/{self.total}")
        if changed and self.done % 8 == 0:
            self.refresh()
        self.root.after(150, self._poll)

    def _apply(self, r):
        now = time.time()
        row = self.con.execute("SELECT * FROM hosts WHERE ip=?", (r["ip"],)).fetchone()
        if r["up"]:
            name = r["name"] or (row["name"] if row else "")
            mac = r["mac"] or (row["mac"] if row else "")
            vendor = r["vendor"] or (row["vendor"] if row else "")
            ports = fmt_ports(r["ports"]) if r["ports"] is not None else (row["ports"] if row else "")
            guess = guess_connection(mac, vendor, name)
            if row:
                self.con.execute("""UPDATE hosts SET name=?, mac=?, vendor=?, conn_guess=?, ports=?, online=1,
                                    latency=?, last_online=?, last_checked=? WHERE ip=?""",
                                 (name, mac, vendor, guess, ports, r["ms"], now, now, r["ip"]))
            else:
                self.con.execute("""INSERT INTO hosts(ip,name,mac,vendor,conn_guess,ports,online,latency,
                                    last_online,last_checked) VALUES(?,?,?,?,?,?,1,?,?,?)""",
                                 (r["ip"], name, mac, vendor, guess, ports, r["ms"], now, now))
        elif row:
            self.con.execute("UPDATE hosts SET online=0, last_checked=? WHERE ip=?", (now, r["ip"]))
        self.con.commit()

    def scan_network(self):
        try:
            net = ipaddress.ip_network(self.cidr.get().strip(), strict=False)
        except ValueError:
            return messagebox.showerror("Network", "Invalid network. Example: 192.168.1.0/24")
        if net.num_addresses > 4096:
            return messagebox.showerror("Network", "That's too large (max /20 = 4096 addresses).")
        targets = [str(h) for h in net.hosts()]
        targets += [r[0] for r in self.con.execute("SELECT ip FROM hosts") if r[0] not in targets]
        self._start(targets)

    def ping_saved(self):
        self._start([r[0] for r in self.con.execute("SELECT ip FROM hosts")])

    def rescan_selected(self):
        self._start(list(self.tree.selection()))

    def _startup_scan(self):
        if self.auto.get():
            self._auto_loop()      # scans now, then repeats every interval
        else:
            self.scan_network()    # auto-scan is off: still do the one scan + export on launch

    def _auto_toggled(self):
        if self._auto_job:
            self.root.after_cancel(self._auto_job)
            self._auto_job = None
        self._save_settings()
        if self.auto.get():
            self._auto_loop()

    def _auto_loop(self):
        self._auto_job = None
        if not self.auto.get():
            return
        if not self.scanning:
            self.scan_network()
        try:
            ms = max(15, int(self.interval.get())) * 1000
        except (tk.TclError, ValueError):
            ms = 120000
        self._auto_job = self.root.after(ms, self._auto_loop)

    # ---- host management
    def add_host(self):
        h = simpledialog.askstring("Add host", "IP address or hostname:")
        if h:
            self.con.execute("INSERT OR IGNORE INTO hosts(ip,source) VALUES(?, 'manual')", (h.strip(),))
            self.con.commit()
            self.refresh()
            self._start([h.strip()])

    def delete_selected(self):
        for iid in self.tree.selection():
            self.con.execute("DELETE FROM hosts WHERE ip=?", (iid,))
        self.con.commit()
        self.refresh()

    def set_conn(self):
        sel = self.tree.selection()
        if not sel:
            return
        v = simpledialog.askstring("Connection type",
                                   "Type Wi-Fi, Ethernet, or leave blank to go back to auto-guess:")
        if v is None:
            return
        for iid in sel:
            self.con.execute("UPDATE hosts SET conn_override=? WHERE ip=?", (v.strip(), iid))
        self.con.commit()
        self.refresh()

    def copy_ip(self):
        sel = self.tree.selection()
        if sel:
            self.root.clipboard_clear()
            self.root.clipboard_append("\n".join(sel))

    def _popup(self, e):
        iid = self.tree.identify_row(e.y)
        if iid:
            if iid not in self.tree.selection():
                self.tree.selection_set(iid)
            self.menu.tk_popup(e.x_root, e.y_root)

    # ---- export
    def export(self, online_only):
        rows = self.con.execute("SELECT * FROM hosts" + (" WHERE online=1" if online_only else "")).fetchall()
        if not rows:
            return messagebox.showinfo("Export", "Nothing to export yet - run a scan first.")
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = filedialog.asksaveasfilename(
            defaultextension=".csv", filetypes=[("CSV", "*.csv")],
            initialfile=f"Scanned_{'Online_' if online_only else ''}{datetime.now():%m-%d-%Y}_{datetime.now():%H-%M-%S}.csv")
        if not path:
            return
        self.write_csv(path, rows)
        self.exported.append(path)
        self.status.set(f"Exported {len(rows)} devices → {path}")

    @staticmethod
    def write_csv(path, rows):
        tmp = path + ".tmp"  # write then swap, so a half-written file is never left behind
        with open(tmp, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(["IP", "Name", "Status", "Connection", "Open ports", "MAC", "Vendor",
                        "Ping (ms)", "Last online", "Last online (ago)", "Last checked"])
            for r in sorted(rows, key=lambda r: (not str(r["ip"])[:1].isdigit(), r["ip"])):
                w.writerow([r["ip"], r["name"], "Online" if r["online"] else "Offline",
                            r["conn_override"] or r["conn_guess"], r["ports"], r["mac"], r["vendor"],
                            "" if r["latency"] is None else r["latency"],
                            fmt_time(r["last_online"]), "now" if r["online"] else ago(r["last_online"]),
                            fmt_time(r["last_checked"])])
        os.replace(tmp, path)

    def browse_export_dir(self):
        d = filedialog.askdirectory(title="Folder for automatic CSV saves",
                                    initialdir=self.export_dir.get() if os.path.isdir(self.export_dir.get()) else APP_DIR)
        if d:
            self.export_dir.set(d)
            self._save_settings()

    def auto_save_csv(self):
        """After each scan: write NEW timestamped files; existing files are never overwritten."""
        if not self.auto_export.get():
            return
        folder = self.export_dir.get().strip() or DEFAULT_EXPORT_DIR
        try:
            os.makedirs(folder, exist_ok=True)
            rows = self.con.execute("SELECT * FROM hosts").fetchall()
            now = datetime.now()
            date, clock = now.strftime("%m-%d-%Y"), now.strftime("%H-%M-%S")
            suffix, n = "", 0   # first scan of the day: Scanned_12-07-2026.csv, later ones get the time added
            while any(os.path.exists(os.path.join(folder, f))
                      for f in (f"Scanned_{date}{suffix}.csv", f"Scanned_Online_{date}{suffix}.csv")):
                suffix = f"_{clock}" + (f"_{n}" if n else "")
                n += 1  # never overwrite an earlier file
            self.write_csv(os.path.join(folder, f"Scanned_{date}{suffix}.csv"), rows)
            self.write_csv(os.path.join(folder, f"Scanned_Online_{date}{suffix}.csv"), [r for r in rows if r["online"]])
        except OSError as e:
            self.status.set(f"Auto-save failed: {e}")
            return
        self.status.set(f"Scan done {datetime.now():%H:%M:%S} - CSV saved to {folder}")

    def clear_all(self):
        """Wipe every device from the list/database so the next export starts empty."""
        if self.scanning:
            return messagebox.showinfo("Clear all", "A scan is running - wait for it to finish first.")
        n = self.con.execute("SELECT COUNT(*) FROM hosts").fetchone()[0]
        existing = [p for p in self.exported if os.path.exists(p)]
        if n == 0 and not existing:
            return messagebox.showinfo("Clear all", "Nothing to clear.")
        if n and not messagebox.askyesno(
                "Clear all", f"Delete all {n} devices (IPs, ports, last-online history)?\n\n"
                             "This cannot be undone.", icon="warning"):
            return
        if n:
            self.con.execute("DELETE FROM hosts")
            self.con.commit()
            self.con.execute("VACUUM")
        removed = 0
        if existing and messagebox.askyesno(
                "Delete exported CSV files",
                "Also delete the CSV file(s) you exported in this session?\n\n" + "\n".join(existing),
                icon="warning"):
            for p in existing:
                try:
                    os.remove(p)
                    removed += 1
                except OSError:
                    pass
        self.exported = [p for p in self.exported if os.path.exists(p)]
        self.refresh()
        self.status.set(f"Cleared {n} devices" + (f" and deleted {removed} CSV file(s)." if removed else "."))


def main():
    if tk is None:
        raise SystemExit("tkinter is missing. Windows/macOS: reinstall Python from python.org. "
                         "Linux: sudo apt install python3-tk")
    root = tk.Tk()
    try:
        ttk.Style().theme_use("vista" if IS_WIN else "clam")
    except tk.TclError:
        pass
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
