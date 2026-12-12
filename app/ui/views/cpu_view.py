from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QLabel, QProgressBar
)
from app.ui.components.metric_card import MetricCard
from app.ui.components.realtime_plot import RealtimePlotWidget

class CpuView(QWidget):
    """Module 2: CPU in-depth analysis."""
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(16)

        header = QLabel("CPU Performance & Architecture")
        header.setStyleSheet("font-size: 20px; font-weight: 700; color: #F0F3F6;")
        layout.addWidget(header)

        # Cards
        grid = QGridLayout()
        self.card_util = MetricCard("Total Utilization", "0%", "All Cores Average")
        self.card_freq = MetricCard("Current Frequency", "0 MHz", "Max: -- MHz")
        self.card_cores = MetricCard("Topology", "0 / 0", "Physical / Logical Cores")

        grid.addWidget(self.card_util, 0, 0)
        grid.addWidget(self.card_freq, 0, 1)
        grid.addWidget(self.card_cores, 0, 2)
        layout.addLayout(grid)

        # Chart
        self.plot = RealtimePlotWidget("CPU Load History (60 Samples)", y_min=0, y_max=100)
        layout.addWidget(self.plot)

        # Logical Core Bars
        cores_box = QLabel("Per-Core Logical Utilization")
        cores_box.setStyleSheet("font-weight: 600; color: #9DA7B3;")
        layout.addWidget(cores_box)

        self.core_layout = QGridLayout()
        self.core_bars = []
        for i in range(16):  # supports up to 16 cores dynamically
            bar = QProgressBar()
            bar.setRange(0, 100)
            bar.setFixedHeight(18)
            lbl = QLabel(f"Core {i}")
            lbl.setStyleSheet("font-size: 11px; color: #9DA7B3;")
            row = i // 4
            col = (i % 4) * 2
            self.core_layout.addWidget(lbl, row, col)
            self.core_layout.addWidget(bar, row, col + 1)
            self.core_bars.append((lbl, bar))
        layout.addLayout(self.core_layout)

    def update_metrics(self, m: dict):
        cpu = m.get("cpu_percent", 0.0)
        self.card_util.set_value(f"{cpu}%")
        self.plot.add_point(cpu)

        freq = m.get("cpu_freq_current", 0.0)
        max_f = m.get("cpu_freq_max", 0.0)
        self.card_freq.set_value(f"{freq} MHz")
        self.card_freq.set_subtitle(f"Configured Max: {max_f} MHz")

        phys = m.get("cpu_count_physical", 1)
        log = m.get("cpu_count_logical", 1)
        self.card_cores.set_value(f"{phys} P / {log} L")

        per_core = m.get("cpu_per_core", [])
        for i, (lbl, bar) in enumerate(self.core_bars):
            if i < len(per_core):
                lbl.setVisible(True)
                bar.setVisible(True)
                bar.setValue(int(per_core[i]))
            else:
                lbl.setVisible(False)
                bar.setVisible(False)
