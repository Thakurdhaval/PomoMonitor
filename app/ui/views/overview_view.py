"""
Enterprise System Overview Dashboard View
Responsive 6-card vitals grid, real-time PyQtGraph telemetry charts,
live update timestamp, and hardware specs strip.
"""

from datetime import datetime
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QLabel, QFrame
)
from app.ui.components.cyber_card import CyberCard
from app.ui.components.realtime_plot import RealtimePlotWidget
from app.constants import STATUS_GOOD, STATUS_WARNING, STATUS_CRITICAL


class OverviewView(QWidget):
    """Module 1: Enterprise System Overview dashboard with key health vitals."""

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(14)

        # Header with live update timestamp
        head_row = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        h_title = QLabel("📊 Enterprise System Overview")
        h_title.setStyleSheet("font-size: 18px; font-weight: 700; color: #F8FAFC;")
        self.lbl_updated = QLabel("Live Telemetry Stream Active")
        self.lbl_updated.setStyleSheet("font-size: 11px; color: #64748B;")
        title_box.addWidget(h_title)
        title_box.addWidget(self.lbl_updated)
        head_row.addLayout(title_box)
        head_row.addStretch()

        self.lbl_live_badge = QLabel("● LIVE STREAM")
        self.lbl_live_badge.setStyleSheet(
            "background-color: #064E3B; color: #34D399; font-size: 10px; font-weight: 700; "
            "border: 1px solid #059669; border-radius: 10px; padding: 3px 8px;"
        )
        head_row.addWidget(self.lbl_live_badge)
        layout.addLayout(head_row)

        # 6-Card Uniform Responsive Grid (2 rows x 3 columns)
        grid = QGridLayout()
        grid.setSpacing(10)

        self.card_cpu = CyberCard("CPU Load", "0%", "Cores: Active", badge_text="NORMAL", badge_color="#0284C7")
        self.card_ram = CyberCard("Memory Used", "0 GB", "Total: --", badge_text="RAM", badge_color="#38BDF8")
        self.card_disk = CyberCard("Disk Health & I/O", "0 MB/s", "Storage Available", badge_text="NVMe", badge_color="#10B981")
        self.card_net = CyberCard("Network Throughput", "0 KB/s", "Inbound / Outbound", badge_text="ETH/WLAN", badge_color="#0284C7")
        self.card_batt = CyberCard("Battery State", "--%", "Status: Checking", badge_text="POWER", badge_color="#F59E0B")
        self.card_sec = CyberCard("Endpoint Defense", "Protected", "Defender & Firewall", badge_text="SECURE", badge_color="#10B981")

        grid.addWidget(self.card_cpu, 0, 0)
        grid.addWidget(self.card_ram, 0, 1)
        grid.addWidget(self.card_disk, 0, 2)
        grid.addWidget(self.card_net, 1, 0)
        grid.addWidget(self.card_batt, 1, 1)
        grid.addWidget(self.card_sec, 1, 2)
        layout.addLayout(grid)

        # Telemetry Charts (CPU & RAM)
        charts_layout = QHBoxLayout()
        charts_layout.setSpacing(10)

        self.chart_cpu = RealtimePlotWidget("CPU Realtime Load (%)", y_min=0, y_max=100, color_hex="#0284C7")
        self.chart_ram = RealtimePlotWidget("Memory Realtime Load (%)", y_min=0, y_max=100, color_hex="#38BDF8")

        charts_layout.addWidget(self.chart_cpu)
        charts_layout.addWidget(self.chart_ram)
        layout.addLayout(charts_layout)

        # Hardware Info Status Bar
        info_frame = QFrame()
        info_frame.setObjectName("Card")
        info_frame.setMaximumHeight(44)
        info_layout = QHBoxLayout(info_frame)
        info_layout.setContentsMargins(12, 6, 12, 6)

        self.lbl_uptime = QLabel("Uptime: --")
        self.lbl_gpu = QLabel("GPU: Windows Display Adapter")
        self.lbl_temp = QLabel("Thermal: ACPI Monitored")
        for lbl in (self.lbl_uptime, self.lbl_gpu, self.lbl_temp):
            lbl.setStyleSheet("color: #94A3B8; font-size: 11px; font-weight: 500;")

        info_layout.addWidget(self.lbl_uptime)
        info_layout.addWidget(self.lbl_gpu)
        info_layout.addWidget(self.lbl_temp)
        layout.addWidget(info_frame)

    def update_metrics(self, m: dict):
        now_str = datetime.now().strftime("%H:%M:%S")
        self.lbl_updated.setText(f"Last sampled at: {now_str} (Interval: 2s)")

        # CPU
        cpu = m.get("cpu_percent", 0.0)
        self.card_cpu.set_value(f"{cpu}%")
        phys = m.get('cpu_count_physical', 1)
        log = m.get('cpu_count_logical', 1)
        freq = m.get('cpu_freq_current', 0)
        self.card_cpu.set_subtitle(f"{phys}P / {log}L cores @ {freq} MHz")
        self.chart_cpu.add_point(cpu)
        if cpu > 85:
            self.card_cpu.set_badge("HIGH", "#EF4444")
        else:
            self.card_cpu.set_badge("NORMAL", "#0284C7")

        # RAM
        mem_pct = m.get("memory_percent", 0.0)
        mem_used = m.get("memory_used_gb", 0.0)
        mem_tot = m.get("memory_total_gb", 0.0)
        self.card_ram.set_value(f"{mem_pct}%")
        self.card_ram.set_subtitle(f"{mem_used} GB / {mem_tot} GB committed")
        self.chart_ram.add_point(mem_pct)
        if mem_pct > 85:
            self.card_ram.set_badge("WARNING", "#F59E0B")
        else:
            self.card_ram.set_badge("HEALTHY", "#10B981")

        # Disk
        r_mb = round(m.get("disk_read_bytes_sec", 0.0) / (1024 * 1024), 1)
        w_mb = round(m.get("disk_write_bytes_sec", 0.0) / (1024 * 1024), 1)
        d_pct = m.get("disk_percent", 0.0)
        self.card_disk.set_value(f"{d_pct}%")
        self.card_disk.set_subtitle(f"R: {r_mb} MB/s | W: {w_mb} MB/s")

        # Network
        down_kb = round(m.get("net_bytes_recv_sec", 0.0) / 1024, 1)
        up_kb = round(m.get("net_bytes_sent_sec", 0.0) / 1024, 1)
        self.card_net.set_value(f"{down_kb} KB/s")
        self.card_net.set_subtitle(f"↓ {down_kb} KB/s | ↑ {up_kb} KB/s")

        # Battery
        batt = m.get("battery_percent", 100.0)
        plugged = bool(m.get("battery_power_plugged", 1))
        self.card_batt.set_value(f"{batt}%")
        self.card_batt.set_subtitle("AC Connected" if plugged else "On Battery Power")
        self.card_batt.set_badge("CHARGING" if plugged else "DISCHARGING", "#10B981" if plugged else "#F59E0B")

        # Uptime & GPU
        secs = m.get("uptime_seconds", 0)
        hours = secs // 3600
        mins = (secs % 3600) // 60
        self.lbl_uptime.setText(f"System Uptime: {hours}h {mins}m")

        gpu = m.get("gpu", {})
        self.lbl_gpu.setText(f"GPU: {gpu.get('name', 'Standard')} ({gpu.get('vram_mb', 0)} MB)")
