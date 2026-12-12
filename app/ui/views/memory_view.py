from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QLabel, QProgressBar
)
from app.ui.components.metric_card import MetricCard
from app.ui.components.realtime_plot import RealtimePlotWidget

class MemoryView(QWidget):
    """Module 3: Memory & Pagefile Analysis."""
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(16)

        header = QLabel("Memory & Paging Diagnostics")
        header.setStyleSheet("font-size: 20px; font-weight: 700; color: #F0F3F6;")
        layout.addWidget(header)

        grid = QGridLayout()
        self.card_ram_pct = MetricCard("RAM Utilization", "0%", "Physical RAM")
        self.card_ram_used = MetricCard("Used / Total", "0 / 0 GB", "Committed")
        self.card_swap = MetricCard("Pagefile / Swap", "0%", "Virtual Memory")

        grid.addWidget(self.card_ram_pct, 0, 0)
        grid.addWidget(self.card_ram_used, 0, 1)
        grid.addWidget(self.card_swap, 0, 2)
        layout.addLayout(grid)

        self.plot = RealtimePlotWidget("RAM Usage History (60 Samples)", y_min=0, y_max=100)
        layout.addWidget(self.plot)

        # Progress bar breakdown
        self.bar_ram = QProgressBar()
        self.bar_ram.setRange(0, 100)
        self.bar_ram.setFixedHeight(22)
        layout.addWidget(QLabel("Physical Memory Footprint"))
        layout.addWidget(self.bar_ram)

    def update_metrics(self, m: dict):
        mem_pct = m.get("memory_percent", 0.0)
        used = m.get("memory_used_gb", 0.0)
        tot = m.get("memory_total_gb", 0.0)
        avail = m.get("memory_available_gb", 0.0)
        swap_pct = m.get("swap_percent", 0.0)

        self.card_ram_pct.set_value(f"{mem_pct}%")
        self.card_ram_pct.set_subtitle(f"Available: {avail} GB")
        self.card_ram_used.set_value(f"{used} / {tot} GB")
        self.card_swap.set_value(f"{swap_pct}%")

        self.plot.add_point(mem_pct)
        self.bar_ram.setValue(int(mem_pct))
