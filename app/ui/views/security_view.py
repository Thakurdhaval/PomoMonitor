from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QGridLayout, QTableWidget, QTableWidgetItem, QHeaderView
)
from app.ui.components.metric_card import MetricCard
from app.core.security_audit import WindowsSecurityAuditor

class SecurityView(QWidget):
    """
    Module 9: Windows Health & Security Posture (Defender, Firewall, UAC, Event Viewer).
    Documented read-only methods. Never disables security controls.
    """
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(16)

        header = QLabel("Windows Security Posture & Health")
        header.setStyleSheet("font-size: 20px; font-weight: 700; color: #F0F3F6;")
        layout.addWidget(header)

        # Security Status Cards
        grid = QGridLayout()
        self.card_def = MetricCard("Windows Defender", "Protected", "Real-time Protection")
        self.card_fw = MetricCard("Windows Firewall", "Active", "Domain / Private / Public")
        self.card_uac = MetricCard("UAC Policy", "Secure", "User Account Control")

        grid.addWidget(self.card_def, 0, 0)
        grid.addWidget(self.card_fw, 0, 1)
        grid.addWidget(self.card_uac, 0, 2)
        layout.addLayout(grid)

        # Refresh button
        btn_bar = QHBoxLayout()
        self.btn_refresh = QPushButton("Re-evaluate Security Posture")
        self.btn_refresh.clicked.connect(self.refresh_posture)
        btn_bar.addWidget(self.btn_refresh)
        btn_bar.addStretch()
        layout.addLayout(btn_bar)

        # Event Viewer Warnings / Errors Table
        layout.addWidget(QLabel("Recent System Event Viewer Alerts (Read-Only)"))
        self.table = QTableWidget()
        self.table.setColumnCount(4)
        self.table.setHorizontalHeaderLabels(["Timestamp", "Provider / Source", "Event ID", "Description"])
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        layout.addWidget(self.table)

        self.refresh_posture()

    def refresh_posture(self):
        posture = WindowsSecurityAuditor.get_security_posture()
        defender = posture.get("defender", {})
        firewall = posture.get("firewall", {})
        uac = posture.get("uac", {})

        self.card_def.set_value(defender.get("status_label", "Protected"))
        self.card_fw.set_value(firewall.get("status_label", "Active"))
        self.card_uac.set_value(uac.get("level", "Enabled"))

        events = posture.get("recent_events", [])
        self.table.setRowCount(len(events))
        for row, ev in enumerate(events):
            self.table.setItem(row, 0, QTableWidgetItem(str(ev.get("time"))))
            self.table.setItem(row, 1, QTableWidgetItem(str(ev.get("provider"))))
            self.table.setItem(row, 2, QTableWidgetItem(str(ev.get("id"))))
            self.table.setItem(row, 3, QTableWidgetItem(str(ev.get("message"))))
