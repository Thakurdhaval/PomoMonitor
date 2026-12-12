from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QTableWidget, QTableWidgetItem, QHeaderView, QMessageBox
)
from app.core.database import Database

class AlertsView(QWidget):
    """
    Module 10: Alerts History & Incident Response.
    Configurable severity, timestamps, acknowledge & clear actions.
    """
    def __init__(self, db: Database, parent=None):
        super().__init__(parent)
        self.db = db

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(14)

        header = QLabel("Alert History & Notifications")
        header.setStyleSheet("font-size: 20px; font-weight: 700; color: #F0F3F6;")
        layout.addWidget(header)

        btn_bar = QHBoxLayout()
        self.btn_ack = QPushButton("Acknowledge Selected")
        self.btn_ack.clicked.connect(self.acknowledge_selected)
        btn_bar.addWidget(self.btn_ack)

        self.btn_clear = QPushButton("Clear All Alerts")
        self.btn_clear.clicked.connect(self.clear_all)
        btn_bar.addWidget(self.btn_clear)

        self.btn_refresh = QPushButton("Refresh")
        self.btn_refresh.clicked.connect(self.load_alerts)
        btn_bar.addWidget(self.btn_refresh)
        btn_bar.addStretch()
        layout.addLayout(btn_bar)

        self.table = QTableWidget()
        self.table.setColumnCount(6)
        self.table.setHorizontalHeaderLabels(["ID", "Timestamp", "Severity", "Category", "Title", "Message"])
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QTableWidget.SingleSelection)
        self.table.horizontalHeader().setSectionResizeMode(5, QHeaderView.Stretch)
        layout.addWidget(self.table)

        self.load_alerts()

    def load_alerts(self):
        alerts = self.db.get_recent_alerts(limit=100)
        self.table.setRowCount(len(alerts))
        for row, a in enumerate(alerts):
            self.table.setItem(row, 0, QTableWidgetItem(str(a.get("id"))))
            self.table.setItem(row, 1, QTableWidgetItem(str(a.get("timestamp"))[:19]))
            self.table.setItem(row, 2, QTableWidgetItem(str(a.get("severity"))))
            self.table.setItem(row, 3, QTableWidgetItem(str(a.get("category"))))
            self.table.setItem(row, 4, QTableWidgetItem(str(a.get("title"))))
            self.table.setItem(row, 5, QTableWidgetItem(str(a.get("message"))))

    def acknowledge_selected(self):
        selected = self.table.selectedItems()
        if not selected:
            return
        row = selected[0].row()
        alert_id = int(self.table.item(row, 0).text())
        self.db.acknowledge_alert(alert_id)
        self.load_alerts()

    def clear_all(self):
        confirm = QMessageBox.question(self, "Clear Alerts", "Delete all historical alerts?", QMessageBox.Yes | QMessageBox.No)
        if confirm == QMessageBox.Yes:
            self.db.clear_all_alerts()
            self.load_alerts()
