import sys
import hashlib
import collections
import requests
import threading
import time
from datetime import datetime

# GUI Imports
from PyQt5.QtWidgets import (QApplication, QWidget, QVBoxLayout, QHBoxLayout, 
                             QLabel, QComboBox, QPushButton, QTableWidget, 
                             QTableWidgetItem, QHeaderView, QTextEdit, QFileDialog,
                             QLineEdit, QMenu, QAction, QFrame)
from PyQt5.QtCore import QThread, pyqtSignal, Qt, QTimer, QObject
from PyQt5.QtGui import QColor, QFont, QPalette, QBrush

# Scapy & PDF Imports
from scapy.all import conf, sniff, IP, TCP, UDP, Raw, Ether, ARP, ICMP, DNS, wrpcap, load_layer
from fpdf import FPDF

# --- BADASS CYBER-SOC STYLESHEET ---
BADASS_QSS = """
QWidget {
    background-color: #020617;
    color: #94a3b8;
    font-family: 'Inter', 'Segoe UI', sans-serif;
    font-size: 13px;
}

QTableWidget {
    background-color: #0f172a;
    gridline-color: #1e293b;
    border: 1px solid #1e293b;
    selection-background-color: #1e293b;
    selection-color: #6366f1;
    border-radius: 12px;
}

QTableWidget::item {
    padding: 10px;
    border-bottom: 1px solid #1e293b;
}

QHeaderView::section {
    background-color: #1e293b;
    color: #6366f1;
    padding: 12px;
    border: none;
    font-weight: bold;
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 1px;
}

QPushButton {
    background-color: #6366f1;
    color: white;
    border-radius: 8px;
    padding: 10px 20px;
    font-weight: 800;
    border: none;
    text-transform: uppercase;
    font-size: 11px;
}

QPushButton:hover {
    background-color: #4f46e5;
    border: 1px solid #818cf8;
}

QPushButton#stop_btn {
    background-color: #ef4444;
}

QPushButton#stop_btn:hover {
    background-color: #dc2626;
}

QPushButton:disabled {
    background-color: #1e293b;
    color: #475569;
}

QLineEdit {
    background-color: #0f172a;
    border: 2px solid #1e293b;
    border-radius: 10px;
    padding: 10px;
    color: #f8fafc;
    font-weight: bold;
    selection-background-color: #6366f1;
}

QLineEdit:focus {
    border-color: #6366f1;
}

QComboBox {
    background-color: #0f172a;
    border: 1px solid #1e293b;
    border-radius: 10px;
    padding: 8px;
    color: #f8fafc;
}

QTextEdit {
    background-color: #020617;
    border: 1px solid #1e293b;
    border-radius: 12px;
    color: #10b981;
    font-family: 'Consolas', 'Fira Code', monospace;
    padding: 10px;
    font-size: 12px;
}

QLabel#hud_label {
    color: #6366f1;
    font-weight: 900;
    font-size: 12px;
}

QLabel#hud_val {
    color: #f8fafc;
    font-weight: 800;
    font-size: 14px;
}
"""

# --- Logic Helpers ---
class ThreatIntel:
    _cache = {}
    _last_req = 0
    @staticmethod
    def get_info(ip):
        if ip in ThreatIntel._cache: return ThreatIntel._cache[ip]
        if time.time() - ThreatIntel._last_req < 1.4: return None
        try:
            ThreatIntel._last_req = time.time()
            r = requests.get(f"http://ip-api.com/json/{ip}", timeout=2).json()
            if r.get("status") == "success":
                info = {"c": r.get("country"), "i": r.get("isp")}
                ThreatIntel._cache[ip] = info; return info
        except: pass
        return None

class JA3Scanner:
    @staticmethod
    def calculate(pkt):
        try:
            load_layer("tls")
            from scapy.layers.tls.handshake import TLSClientHello
            if not pkt.haslayer(TLSClientHello): return None
            ch = pkt[TLSClientHello]
            v, c = str(getattr(ch, "version", "N/A")), "-".join([str(x) for x in getattr(ch, "ciphers", [])])
            e, cu, po = "", "", ""
            if hasattr(ch, "extensions"):
                el = []
                for ex in ch.extensions:
                    et = getattr(ex, "type", None)
                    if et is not None:
                        el.append(str(et))
                        if et == 10 and hasattr(ex, "groups"): cu = "-".join([str(g) for g in ex.groups])
                        if et == 11 and hasattr(ex, "ec_point_formats"): po = "-".join([str(f) for f in ex.ec_point_formats])
                e = "-".join(el)
            return hashlib.md5(f"{v},{c},{e},{cu},{po}".encode()).hexdigest()
        except: return None

class ThreatMonitor:
    def __init__(self, limit=3000000):
        self.traffic, self.limit, self.flagged = collections.defaultdict(int), limit, set()
    def check(self, ip, size):
        if not (ip.startswith("192.168.") or ip.startswith("10.")):
            self.traffic[ip] += size
            if self.traffic[ip] > self.limit and ip not in self.flagged:
                self.flagged.add(ip); return True
        return False

# --- Backend Workers ---
class IntelWorker(QObject):
    ready = pyqtSignal(str, dict)
    def __init__(self, q):
        super().__init__(); self.q, self.run_flag = q, True
    def run(self):
        while self.run_flag:
            if self.q:
                ip = self.q.popleft(); info = ThreatIntel.get_info(ip)
                if info: self.ready.emit(ip, info)
                else: self.q.append(ip); time.sleep(1.5)
            else: time.sleep(1)

class SnifferThread(QThread):
    packet = pyqtSignal(object)
    def __init__(self, iface, parent=None):
        super().__init__(parent); self.iface, self.active = iface, True
    def run(self):
        while self.active:
            try: sniff(iface=self.iface, prn=lambda p: self.packet.emit(p) if self.active else None, store=0, timeout=0.5, stop_filter=lambda p: not self.active)
            except: break
    def stop(self): self.active = False

# --- Main Badass UI ---
class SnifferApp(QWidget):
    def __init__(self):
        super().__init__()
        self.iface_map, self.captured, self.buffer = {}, [], collections.deque()
        self.monitor, self.lookup_q, self.seen = ThreatMonitor(), collections.deque(), set()
        self.threat_count, self.tls_count, self.packet_count = 0, 0, 0
        
        # Background Intel
        self.worker = IntelWorker(self.lookup_q); self.worker.ready.connect(self.on_intel)
        threading.Thread(target=self.worker.run, daemon=True).start()

        self.initUI()
        self.load_ifaces()
        
        # Batch Timer
        self.timer = QTimer(); self.timer.timeout.connect(self.update_ui); self.timer.start(100)
        self.sniffer = None

    def initUI(self):
        self.setWindowTitle('SpecterNet X | NETWORK FORENSICS')
        self.setGeometry(100, 100, 1600, 950)
        self.setStyleSheet(BADASS_QSS)
        
        layout = QVBoxLayout(); layout.setContentsMargins(30, 30, 30, 30); layout.setSpacing(20)

        # HUD DASHBOARD
        hud_card = QFrame(); hud_card.setStyleSheet("background-color: #0f172a; border-radius: 15px; border: 1px solid #1e293b;")
        hud_layout = QHBoxLayout(hud_card); hud_layout.setContentsMargins(25, 20, 25, 20)
        
        def add_metric(label, init_val):
            vbox = QVBoxLayout(); l = QLabel(label); l.setObjectName("hud_label"); v = QLabel(init_val); v.setObjectName("hud_val")
            vbox.addWidget(l); vbox.addWidget(v); hud_layout.addLayout(vbox)
            return v

        hud_layout.addWidget(QLabel("☢️ SpecterNet X")); hud_layout.addSpacing(50)
        self.metric_threats = add_metric("🛡️ ACTIVE THREATS", "000")
        hud_layout.addSpacing(30)
        self.metric_tls = add_metric("💎 TLS SESSIONS", "000")
        hud_layout.addSpacing(30)
        self.metric_packets = add_metric("🚀 TOTAL PACKETS", "000,000")
        
        hud_layout.addStretch()
        
        self.search = QLineEdit(); self.search.setPlaceholderText("⚡ SMART SEARCH / FILTER..."); self.search.setMinimumWidth(400); self.search.textChanged.connect(self.filter)
        hud_layout.addWidget(self.search)
        layout.addWidget(hud_card)

        # CONTROL PANEL
        ctrl_layout = QHBoxLayout()
        self.iface_box = QComboBox(); self.iface_box.setMinimumWidth(350); ctrl_layout.addWidget(self.iface_box)
        
        self.start_btn = QPushButton("▶ INITIATE CAPTURE"); self.start_btn.clicked.connect(self.start); ctrl_layout.addWidget(self.start_btn)
        self.stop_btn = QPushButton("■ TERMINATE"); self.stop_btn.setObjectName("stop_btn"); self.stop_btn.setEnabled(False); self.stop_btn.clicked.connect(self.stop); ctrl_layout.addWidget(self.stop_btn)
        
        ctrl_layout.addStretch()
        
        self.export_btn = QPushButton("📁 EXPORT"); self.export_btn.setEnabled(False); self.export_btn.clicked.connect(self.export); ctrl_layout.addWidget(self.export_btn)
        self.report_btn = QPushButton("📄 REPORT"); self.report_btn.setEnabled(False); self.report_btn.clicked.connect(self.report); ctrl_layout.addWidget(self.report_btn)
        self.clear_btn = QPushButton("🗑 RESET"); self.clear_btn.clicked.connect(self.clear); ctrl_layout.addWidget(self.clear_btn)
        layout.addLayout(ctrl_layout)

        # DATA GRID
        self.table = QTableWidget(); self.table.setColumnCount(9)
        self.table.setHorizontalHeaderLabels(['TIME', 'SOURCE', 'DESTINATION', 'PROTOCOL', 'S-PORT', 'D-PORT', 'SUMMARY', 'INTEL', 'JA3'])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSelectionBehavior(QTableWidget.SelectRows); self.table.itemSelectionChanged.connect(self.details)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu); self.table.customContextMenuRequested.connect(self.menu)
        layout.addWidget(self.table)

        # TERMINAL
        layout.addWidget(QLabel("DEEP PACKET INSPECTION TERMINAL"))
        self.terminal = QTextEdit(); self.terminal.setReadOnly(True); self.terminal.setFixedHeight(220)
        layout.addWidget(self.terminal)

        self.setLayout(layout)

    def load_ifaces(self):
        for i in conf.ifaces:
            iface = conf.ifaces[i]
            n = f"{iface.description} ({iface.name})" + (f" - {iface.ip}" if iface.ip else "")
            self.iface_box.addItem(n); self.iface_map[n] = iface.name

    def start(self):
        sel = self.iface_map.get(self.iface_box.currentText())
        if not sel: return
        self.table.setRowCount(0); self.captured, self.buffer = [], collections.deque()
        self.threat_count, self.tls_count, self.packet_count = 0, 0, 0
        self.lookup_q.clear(); self.seen.clear(); self.monitor = ThreatMonitor()
        self.sniffer = SnifferThread(sel); self.sniffer.packet.connect(self.push)
        self.sniffer.finished.connect(self.done); self.sniffer.start()
        self.start_btn.setEnabled(False); self.stop_btn.setEnabled(True); self.export_btn.setEnabled(False); self.report_btn.setEnabled(False)
        self.iface_box.setEnabled(False); self.clear_btn.setEnabled(False)

    def stop(self):
        if self.sniffer and self.sniffer.isRunning(): self.stop_btn.setEnabled(False); self.sniffer.stop()
        
    def done(self):
        self.start_btn.setEnabled(True); self.stop_btn.setEnabled(False); self.stop_btn.setText("■ TERMINATE")
        self.export_btn.setEnabled(len(self.captured) > 0); self.report_btn.setEnabled(len(self.captured) > 0)
        self.iface_box.setEnabled(True); self.clear_btn.setEnabled(True); self.sniffer = None

    def push(self, p):
        self.buffer.append(p); self.captured.append(p); self.packet_count += 1
        if p.haslayer(IP):
            d = p[IP].dst
            if d not in self.seen and not (d.startswith("192.168.") or d.startswith("10.")):
                self.seen.add(d); self.lookup_q.append(d)

    def on_intel(self, ip, info):
        for r in range(self.table.rowCount()):
            if self.table.item(r, 2).text() == ip:
                self.table.setItem(r, 7, QTableWidgetItem(f"{info['c']} | {info['i']}"))

    def update_ui(self):
        self.metric_packets.setText(f"{self.packet_count:,}")
        self.metric_threats.setText(str(self.threat_count).zfill(3))
        self.metric_tls.setText(str(self.tls_count).zfill(3))
        
        if not self.buffer: return
        self.table.setUpdatesEnabled(False)
        for _ in range(min(len(self.buffer), 50)): self.add_row(self.buffer.popleft())
        self.table.setUpdatesEnabled(True); self.table.scrollToBottom(); self.filter()

    def add_row(self, p):
        try:
            r = self.table.rowCount(); self.table.insertRow(r)
            ts = datetime.fromtimestamp(p.time).strftime('%H:%M:%S')
            src, dst, pro, ja3, bad = "N/A", "N/A", "ETH", "", False
            color = QColor("#94a3b8") # Slate

            if p.haslayer(Ether): src, dst = p[Ether].src, p[Ether].dst
            if p.haslayer(IP):
                src, dst, pro = p[IP].src, p[IP].dst, "IPv4"
                if self.monitor.check(dst, len(p)): bad = True; self.threat_count += 1
                
                if p.haslayer(TCP):
                    pro, color = "TCP", QColor("#10b981") # Cyber Green
                    ja3 = JA3Scanner.calculate(p) or ""
                    if ja3: pro, color, self.tls_count = "HANDSHAKE", QColor("#ec4899"), self.tls_count+1 # Hot Pink
                    elif p.haslayer(Raw) and b"\x16\x03" in p[Raw].load: pro, color = "ENCRYPTED", QColor("#818cf8")
                elif p.haslayer(UDP):
                    pro, color = "UDP", QColor("#0ea5e9") # Electric Blue
                    if p.dport == 443 or p.sport == 443: pro, color = "QUIC/H3", QColor("#c084fc") # Purple
                elif p.haslayer(ICMP): pro, color = "ICMP", QColor("#fbbf24")

            row_data = [ts, src, dst, pro, str(getattr(p, "sport", "")), str(getattr(p, "dport", "")), p.summary(), "Analyzing...", ja3]
            for i, txt in enumerate(row_data):
                it = QTableWidgetItem(txt)
                if i == 3: it.setForeground(QBrush(color)); it.setFont(QFont('Inter', 10, QFont.Bold))
                if bad: it.setBackground(QColor("#7f1d1d"))
                self.table.setItem(r, i, it)
            self.table.item(r, 0).setData(Qt.UserRole, p)
        except: pass

    def filter(self):
        t = self.search.text().lower()
        for r in range(self.table.rowCount()):
            v = not t or any(t in (self.table.item(r, c).text().lower() if self.table.item(r, c) else "") for c in range(9))
            self.table.setRowHidden(r, not v)

    def menu(self, pos):
        it = self.table.itemAt(pos)
        if not it: return
        m = QMenu(); m.setStyleSheet("background-color: #0f172a; color: #6366f1; border: 1px solid #1e293b;")
        a = QAction(f"⚡ ISOLATE TARGET: {it.text()}", self)
        a.triggered.connect(lambda: self.search.setText(it.text()))
        m.addAction(a); m.exec_(self.table.mapToGlobal(pos))

    def report(self):
        rows = sorted(list(set(i.row() for i in self.table.selectedItems()))) or range(min(40, self.table.rowCount()))
        path, _ = QFileDialog.getSaveFileName(self, "Export Report", "", "PDF Files (*.pdf)")
        if not path: return
        pdf = FPDF(); pdf.add_page(); pdf.set_font("Arial", 'B', 12); pdf.cell(0, 10, "FORENSIC SUMMARY", 0, 1)
        pdf.set_font("Arial", '', 8); pdf.set_fill_color(30, 41, 59); pdf.set_text_color(255, 255, 255)
        c, w = ["TIME", "SRC", "DST", "PRO", "INFO"], [20, 30, 30, 25, 85]
        for i in range(len(c)): pdf.cell(w[i], 10, c[i], 1, 0, 'C', 1)
        pdf.ln(); pdf.set_text_color(0, 0, 0)
        for r in rows:
            for i in range(len(c)): pdf.cell(w[i], 7, self.table.item(r, [0,1,2,3,6][i]).text()[:50], 1)
            pdf.ln()
        pdf.output(path if path.endswith('.pdf') else path+'.pdf')

    def export(self):
        p, _ = QFileDialog.getSaveFileName(self, "Export PCAP", "", "PCAP (*.pcap)")
        if p: wrpcap(p if p.endswith('.pcap') else p+'.pcap', self.captured)

    def clear(self):
        self.table.setRowCount(0); self.captured, self.buffer = [], collections.deque()
        self.terminal.clear(); self.export_btn.setEnabled(False); self.report_btn.setEnabled(False)
        self.threat_count, self.tls_count, self.packet_count = 0, 0, 0

    def details(self):
        sel = self.table.selectedItems()
        if not sel: return
        p = self.table.item(sel[0].row(), 0).data(Qt.UserRole)
        if p:
            try: self.terminal.setText(p.show(dump=True))
            except: self.terminal.setText("ERROR: DATA_CORRUPT_OR_BINARY")

if __name__ == '__main__':
    app = QApplication(sys.argv); ex = SnifferApp(); ex.show(); sys.exit(app.exec_())
