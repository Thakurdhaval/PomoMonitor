from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QLabel, QTableWidget, QTableWidgetItem, QHeaderView
)
from app.ui.components.metric_card import MetricCard

class StorageView(QWidget):
    """Module 4: Storage, Drives, Free Space & I/O."""
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(16)

        header = QLabel("Storage Volumes & Disk Throughput")
        header.setStyleSheet("font-size: 20px; font-weight: 700; color: #F0F3F6;")
        layout.addWidget(header)

        # Cards
        grid = QGridLayout()
        self.card_read = MetricCard("Disk Read Rate", "0.0 MB/s", "Throughput")
        self.card_write = MetricCard("Disk Write Rate", "0.0 MB/s", "Throughput")
        self.card_smart = MetricCard("SMART Health", "Supported (Standard)", "Hardware Status")

        grid.addWidget(self.card_read, 0, 0)
        grid.addWidget(self.card_write, 0, 1)
        grid.addWidget(self.card_smart, 0, 2)
        layout.addLayout(grid)

        # Drive Volumes Table
        layout.addWidget(QLabel("Mounted Volumes & Partitions"))
        self.table = QTableWidget()
        self.table.setColumnCount(6)
        self.table.setHorizontalHeaderLabels(["Drive", "Mount", "File System", "Used (GB)", "Free (GB)", "Capacity (%)"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        layout.addWidget(self.table)

    def update_metrics(self, m: dict):
        r_mb = round(m.get("disk_read_bytes_sec", 0.0) / (1024 * 1024), 2)
        w_mb = round(m.get("disk_write_bytes_sec", 0.0) / (1024 * 1024), 2)
        self.card_read.set_value(f"{r_mb} MB/s")
        self.card_write.set_value(f"{w_mb} MB/s")

        partitions = m.get("disk_partitions", [])
        self.table.setRowCount(len(partitions))
        for row, p in enumerate(partitions):
            self.table.setItem(row, 0, QTableWidgetItem(str(p.get("device"))))
            self.table.setItem(row, 1, QTableWidgetItem(str(p.get("mountpoint"))))
            self.table.setItem(row, 2, QTableWidgetItem(str(p.get("fstype"))))
            self.table.setItem(row, 3, QTableWidgetItem(str(p.get("used_gb"))))
            self.table.setItem(row, 4, QTableWidgetItem(str(p.get("free_gb"))))
            self.table.setItem(row, 5, QTableWidgetItem(f"{p.get('percent')}%"))
