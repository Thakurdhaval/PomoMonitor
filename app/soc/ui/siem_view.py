"""
Enterprise SIEM Log Explorer View
Windows Event Log analysis (Security, System, Application), search, Event ID filters,
and live event detail drawer.
"""

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QComboBox,
    QSplitter, QTextEdit, QFrame
)
from PySide6.QtCore import Qt
from app.ui.components.cyber_table import CyberTableWidget
from app.ui.components.cyber_card import CyberCard
from app.soc.logs.service import SiemLogService


class SiemLogsView(QWidget):
    """Interactive Windows SIEM Log Explorer and Event Correlation."""

    def __init__(self, db, parent=None):
        super().__init__(parent)
        self.db = db
        self.current_events = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(12)

        # Header Bar
        head_row = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        h_title = QLabel("📜 SIEM / Windows Event Log Explorer")
        h_title.setStyleSheet("font-size: 18px; font-weight: 700; color: #F8FAFC;")
        h_sub = QLabel("Live normalized ingest across Windows Security, System, and Application logs.")
        h_sub.setStyleSheet("font-size: 12px; color: #94A3B8;")
        title_box.addWidget(h_title)
        title_box.addWidget(h_sub)
        head_row.addLayout(title_box)
        head_row.addStretch()

        # Channel Selector & Refresh
        self.cb_channel = QComboBox()
        self.cb_channel.addItems(["System", "Application", "Security"])
        self.cb_channel.currentIndexChanged.connect(self.load_logs)
        head_row.addWidget(QLabel("Channel:"))
        head_row.addWidget(self.cb_channel)

        self.btn_refresh = QPushButton("🔄 Ingest Logs")
        self.btn_refresh.setProperty("class", "ActionButton")
        self.btn_refresh.clicked.connect(self.load_logs)
        head_row.addWidget(self.btn_refresh)
        layout.addLayout(head_row)

        # Quick Vital Cards
        card_row = QHBoxLayout()
        card_row.setSpacing(10)
        self.c_total = CyberCard("Ingested Events", "0", "Selected channel", badge_text="LIVE", badge_color="#0284C7")
        self.c_failed = CyberCard("Failed Logins", "0", "Event ID 4625", badge_text="AUTH", badge_color="#F59E0B")
        self.c_lockouts = CyberCard("Account Lockouts", "0", "Event ID 4740", badge_text="AUDIT", badge_color="#EF4444")
        card_row.addWidget(self.c_total)
        card_row.addWidget(self.c_failed)
        card_row.addWidget(self.c_lockouts)
        layout.addLayout(card_row)

        # Splitter: Table (Top/Left) + Detail Drawer (Bottom/Right)
        splitter = QSplitter(Qt.Vertical)
        splitter.setStyleSheet("QSplitter::handle { background-color: #22314E; height: 4px; }")

        self.cyber_table = CyberTableWidget(
            headers=["Timestamp", "Level", "Channel", "Event ID", "Process / Provider", "User", "Description"]
        )
        self.cyber_table.row_double_clicked.connect(self._on_event_selected)
        splitter.addWidget(self.cyber_table)

        # Detail Panel
        detail_frame = QFrame()
        detail_frame.setObjectName("Card")
        d_layout = QVBoxLayout(detail_frame)
        d_layout.setContentsMargins(12, 10, 12, 10)
        d_layout.setSpacing(4)
        lbl_dt = QLabel("EVENT INSPECTION & EVIDENCE VIEWER (Double-click any row above)")
        lbl_dt.setStyleSheet("font-size: 11px; font-weight: 700; color: #38BDF8; letter-spacing: 0.5px;")
        self.detail_text = QTextEdit()
        self.detail_text.setReadOnly(True)
        self.detail_text.setStyleSheet(
            "background-color: #0E1524; color: #F8FAFC; font-family: 'Consolas', monospace; "
            "font-size: 11px; border: 1px solid #22314E; border-radius: 4px;"
        )
        self.detail_text.setPlaceholderText("Select an event above to inspect raw XML payload, user accounts, and MITRE mapping...")
        d_layout.addWidget(lbl_dt)
        d_layout.addWidget(self.detail_text)
        splitter.addWidget(detail_frame)
        splitter.setSizes([320, 140])

        layout.addWidget(splitter, 1)
        self.load_logs()

    def load_logs(self):
        channel = self.cb_channel.currentText()
        events = SiemLogService.read_event_logs(channel=channel, max_events=60)
        self.current_events = events

        # Batch insert into database
        if hasattr(self.db, "soc") and self.db.soc:
            self.db.soc.insert_events_batch(events)

        # Update cards
        failed_cnt = len(SiemLogService.parse_failed_logins(events))
        lockout_cnt = len(SiemLogService.parse_lockouts(events))
        self.c_total.set_value(str(len(events)))
        self.c_failed.set_value(str(failed_cnt))
        self.c_lockouts.set_value(str(lockout_cnt))

        # Update table
        table_rows = []
        for e in events:
            table_rows.append([
                str(e.get("timestamp", ""))[:19],
                str(e.get("level", "Info")),
                str(e.get("channel", "")),
                str(e.get("event_id", "")),
                str(e.get("provider", "")),
                str(e.get("user_name", "")),
                str(e.get("message", ""))
            ])
        self.cyber_table.set_data(table_rows)

    def _on_event_selected(self, row_idx: int):
        if row_idx < len(self.current_events):
            e = self.current_events[row_idx]
            txt = (
                f"=== NORMALIZED EVENT METADATA ===\n"
                f"Timestamp   : {e.get('timestamp')}\n"
                f"Event ID    : {e.get('event_id')}\n"
                f"Channel     : {e.get('channel')}\n"
                f"Level       : {e.get('level')}\n"
                f"Provider    : {e.get('provider')}\n"
                f"Account/User: {e.get('user_name')}\n"
                f"Process ID  : {e.get('process_id')}\n"
                f"MITRE Tactic: {e.get('mitre_technique', 'N/A')}\n\n"
                f"=== RAW MESSAGE CONTENT ===\n"
                f"{e.get('raw_data', e.get('message'))}"
            )
            self.detail_text.setText(txt)
