from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QLabel, QTableWidget, QTableWidgetItem, QHeaderView
)
from app.ui.components.metric_card import MetricCard
from app.ui.components.realtime_plot import RealtimePlotWidget

class NetworkView(QWidget):
    """Module 6: Network Interface Status & Throughput (No packet payload inspection)."""
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(16)

        header = QLabel("Network Throughput & Adapters")
        header.setStyleSheet("font-size: 20px; font-weight: 700; color: #F0F3F6;")
        layout.addWidget(header)

        grid = QGridLayout()
        self.card_down = MetricCard("Download Speed", "0.0 KB/s", "Inbound")
        self.card_up = MetricCard("Upload Speed", "0.0 KB/s", "Outbound")
        grid.addWidget(self.card_down, 0, 0)
        grid.addWidget(self.card_up, 0, 1)
        layout.addLayout(grid)

        # Real-time traffic chart
        self.plot = RealtimePlotWidget("Inbound / Outbound Rate (KB/s)", y_min=0, y_max=5000)
        layout.addWidget(self.plot)

        # Adapters Table
        layout.addWidget(QLabel("Active Network Interfaces"))
        self.table = QTableWidget()
        self.table.setColumnCount(4)
        self.table.setHorizontalHeaderLabels(["Adapter Name", "Status", "Link Speed (Mbps)", "IP Address"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        layout.addWidget(self.table)

    def update_metrics(self, m: dict):
        down_kb = round(m.get("net_bytes_recv_sec", 0.0) / 1024, 1)
        up_kb = round(m.get("net_bytes_sent_sec", 0.0) / 1024, 1)

        self.card_down.set_value(f"{down_kb} KB/s")
        self.card_up.set_value(f"{up_kb} KB/s")
        self.plot.add_point(down_kb)

        adapters = m.get("net_adapters", {})
        self.table.setRowCount(len(adapters))
        for row, (name, data) in enumerate(adapters.items()):
            self.table.setItem(row, 0, QTableWidgetItem(name))
            status = "Connected" if data.get("isup") else "Disconnected"
            self.table.setItem(row, 1, QTableWidgetItem(status))
            self.table.setItem(row, 2, QTableWidgetItem(str(data.get("speed", "N/A"))))
            self.table.setItem(row, 3, QTableWidgetItem(str(data.get("ip", "N/A"))))
