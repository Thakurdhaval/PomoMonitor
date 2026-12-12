"""
Enterprise Network Security Analyzer View
Active TCP/UDP sockets, listening ports, remote IP risk indicators, and interface summary.
"""

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QComboBox, QFrame
)
from app.ui.components.cyber_table import CyberTableWidget
from app.ui.components.cyber_card import CyberCard
from app.soc.network.service import NetworkSecurityService


class NetworkSecurityView(QWidget):
    """Network connection auditing, listening port forensics, and connection state monitor."""

    def __init__(self, db, parent=None):
        super().__init__(parent)
        self.db = db

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(12)

        # Header Bar
        head_row = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        h_title = QLabel("🌐 Network Security & Socket Telemetry")
        h_title.setStyleSheet("font-size: 18px; font-weight: 700; color: #F8FAFC;")
        h_sub = QLabel("Active TCP/UDP socket connections, listening services, and remote IP risk indicators.")
        h_sub.setStyleSheet("font-size: 12px; color: #94A3B8;")
        title_box.addWidget(h_title)
        title_box.addWidget(h_sub)
        head_row.addLayout(title_box)
        head_row.addStretch()

        self.btn_refresh = QPushButton("🔄 Refresh Connections")
        self.btn_refresh.setProperty("class", "ActionButton")
        self.btn_refresh.clicked.connect(self.load_connections)
        head_row.addWidget(self.btn_refresh)
        layout.addLayout(head_row)

        # Top Cards Grid
        card_row = QHBoxLayout()
        card_row.setSpacing(10)
        self.c_active = CyberCard("Active Connections", "0", "TCP & UDP sockets", badge_text="LIVE", badge_color="#0284C7")
        self.c_listening = CyberCard("Listening Ports", "0", "Open server ports", badge_text="BOUND", badge_color="#38BDF8")
        self.c_flagged = CyberCard("Flagged Sockets", "0", "Non-standard remote ports", badge_text="RISK", badge_color="#EF4444")
        card_row.addWidget(self.c_active)
        card_row.addWidget(self.c_listening)
        card_row.addWidget(self.c_flagged)
        layout.addLayout(card_row)

        # Cyber Data Table
        self.cyber_table = CyberTableWidget(
            headers=["Protocol", "Local Endpoint", "Remote Endpoint", "State", "PID", "Process Name", "Risk Evaluation", "Finding"]
        )
        layout.addWidget(self.cyber_table, 1)

        self.load_connections()

    def load_connections(self):
        conns = NetworkSecurityService.get_active_connections()
        listening_conns = [c for c in conns if c["status"] == "LISTEN"]
        flagged_conns = [c for c in conns if c["risk"] == "HIGH"]

        self.c_active.set_value(str(len(conns)))
        self.c_listening.set_value(str(len(listening_conns)))
        self.c_flagged.set_value(str(len(flagged_conns)))

        table_rows = []
        for c in conns:
            table_rows.append([
                c.get("proto", "TCP"),
                c.get("local_addr", "--"),
                c.get("remote_addr", "--"),
                c.get("status", "ESTABLISHED"),
                str(c.get("pid", "")),
                c.get("process_name", "Protected"),
                c.get("risk", "NORMAL"),
                c.get("risk_description", "")
            ])
        self.cyber_table.set_data(table_rows)
