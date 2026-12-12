"""
Enterprise Cybersecurity Data Table Widget
Features:
- Built-in search / text filter
- Severity level dropdown filter
- Alternating row styling & row selection highlighting
- Sortable columns
- Row count status
- Export action button
- Clean Empty State overlay when 0 results match
"""

import csv
from typing import List, Optional
from pathlib import Path

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QTableWidget, QTableWidgetItem,
    QLineEdit, QComboBox, QLabel, QPushButton, QHeaderView, QFileDialog, QMessageBox, QFrame
)
from PySide6.QtCore import Qt, Signal


class CyberTableWidget(QWidget):
    """Full-featured enterprise data table with search, filters, and export."""
    row_double_clicked = Signal(int)  # emits row index

    def __init__(self, headers: List[str], parent=None):
        super().__init__(parent)
        self.headers = headers
        self._raw_data: List[List[str]] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        # Controls Bar
        ctrl_bar = QHBoxLayout()
        ctrl_bar.setSpacing(10)

        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("🔍 Quick filter by keyword, IP, hash, or process...")
        self.search_box.textChanged.connect(self._apply_filters)
        ctrl_bar.addWidget(self.search_box, 3)

        self.cb_severity = QComboBox()
        self.cb_severity.addItems(["All Severities", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"])
        self.cb_severity.currentIndexChanged.connect(self._apply_filters)
        ctrl_bar.addWidget(self.cb_severity, 1)

        self.lbl_count = QLabel("0 records")
        self.lbl_count.setStyleSheet("color: #64748B; font-size: 11px; font-weight: 600;")
        ctrl_bar.addWidget(self.lbl_count)

        self.btn_export = QPushButton("📥 Export CSV")
        self.btn_export.setProperty("class", "SecondaryButton")
        self.btn_export.clicked.connect(self.export_csv)
        ctrl_bar.addWidget(self.btn_export)

        layout.addLayout(ctrl_bar)

        # Table
        self.table = QTableWidget()
        self.table.setColumnCount(len(headers))
        self.table.setHorizontalHeaderLabels(headers)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QTableWidget.SingleSelection)
        self.table.setSortingEnabled(True)
        self.table.cellDoubleClicked.connect(lambda r, c: self.row_double_clicked.emit(r))

        # Auto-adjust header resize modes
        header = self.table.horizontalHeader()
        header.setStretchLastSection(True)
        header.setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        for i in range(len(headers) - 1):
            header.setSectionResizeMode(i, QHeaderView.ResizeToContents)

        layout.addWidget(self.table)

        # Empty State Label
        self.empty_label = QLabel("No records found matching current criteria.")
        self.empty_label.setAlignment(Qt.AlignCenter)
        self.empty_label.setStyleSheet("color: #64748B; font-style: italic; padding: 20px;")
        self.empty_label.hide()
        layout.addWidget(self.empty_label)

    def set_data(self, rows: List[List[str]]):
        self._raw_data = rows
        self._apply_filters()

    def _apply_filters(self):
        query = self.search_box.text().strip().lower()
        sev_filter = self.cb_severity.currentText().upper()

        filtered = []
        for row in self._raw_data:
            # Check text query across all columns
            row_text = " ".join(str(c).lower() for c in row)
            if query and query not in row_text:
                continue

            # Check severity dropdown
            if sev_filter != "ALL SEVERITIES":
                if not any(sev_filter == str(c).upper() for c in row):
                    continue

            filtered.append(row)

        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(filtered))
        for r_idx, row in enumerate(filtered):
            for c_idx, val in enumerate(row):
                item = QTableWidgetItem(str(val))
                # Auto badge severity strings
                val_upper = str(val).upper()
                if val_upper in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"):
                    item.setTextAlignment(Qt.AlignCenter)
                    if val_upper == "CRITICAL":
                        item.setForeground(Qt.red)
                    elif val_upper == "HIGH":
                        item.setForeground(Qt.yellow)
                self.table.setItem(r_idx, c_idx, item)

        self.table.setSortingEnabled(True)
        self.lbl_count.setText(f"{len(filtered)} records")

        if len(filtered) == 0:
            self.table.hide()
            self.empty_label.show()
        else:
            self.table.show()
            self.empty_label.hide()

    def export_csv(self):
        file_path, _ = QFileDialog.getSaveFileName(self, "Export Table Data", "PomoMonitor_Export.csv", "CSV Files (*.csv)")
        if not file_path:
            return
        try:
            with open(file_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(self.headers)
                writer.writerows(self._raw_data)
            QMessageBox.information(self, "Export Complete", f"Data exported successfully to:\n{file_path}")
        except Exception as e:
            QMessageBox.critical(self, "Export Failed", f"Could not write CSV: {e}")
