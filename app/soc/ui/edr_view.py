"""
Enterprise EDR Process Monitor & Behavior Analyzer View
Process parent-child hierarchy, executable path inspection, LOLBin detection,
and safe user-confirmed process termination.
"""

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QMessageBox
)
from app.ui.components.cyber_table import CyberTableWidget
from app.ui.components.cyber_card import CyberCard
from app.ui.components.toast import ToastNotification
from app.soc.edr.service import EdrProcessService


class EdrProcessView(QWidget):
    """Endpoint Detection & Response (EDR) process monitor and anomaly analyzer."""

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
        h_title = QLabel("🔍 EDR Process Tree & Anomaly Analyzer")
        h_title.setStyleSheet("font-size: 18px; font-weight: 700; color: #F8FAFC;")
        h_sub = QLabel("Parent-child process mapping, executable verification, LOLBin auditing, and safe termination.")
        h_sub.setStyleSheet("font-size: 12px; color: #94A3B8;")
        title_box.addWidget(h_title)
        title_box.addWidget(h_sub)
        head_row.addLayout(title_box)
        head_row.addStretch()

        self.btn_terminate = QPushButton("🛑 Terminate Selected")
        self.btn_terminate.setProperty("class", "DangerButton")
        self.btn_terminate.clicked.connect(self.terminate_selected_process)
        head_row.addWidget(self.btn_terminate)

        self.btn_refresh = QPushButton("🔄 Refresh Processes")
        self.btn_refresh.setProperty("class", "ActionButton")
        self.btn_refresh.clicked.connect(self.load_processes)
        head_row.addWidget(self.btn_refresh)
        layout.addLayout(head_row)

        # Cards
        card_row = QHBoxLayout()
        card_row.setSpacing(10)
        self.c_total = CyberCard("Total Processes", "0", "Monitored PIDs", badge_text="EDR", badge_color="#0284C7")
        self.c_elevated = CyberCard("Behavioral Anomalies", "0", "LOLBin / Temp paths", badge_text="SUSPICIOUS", badge_color="#F59E0B")
        self.c_user = CyberCard("User Execution", "0", "Interactive user processes", badge_text="SESSION", badge_color="#10B981")
        card_row.addWidget(self.c_total)
        card_row.addWidget(self.c_elevated)
        card_row.addWidget(self.c_user)
        layout.addLayout(card_row)

        # Table
        self.cyber_table = CyberTableWidget(
            headers=["PID", "PPID", "Process Name", "Parent Process", "CPU %", "RAM %", "Status", "Behavioral Findings", "Executable Path"]
        )
        layout.addWidget(self.cyber_table, 1)

        self.load_processes()

    def load_processes(self):
        procs = EdrProcessService.get_process_inventory()
        anomalies = [p for p in procs if p["severity"] != "NORMAL"]
        user_procs = [p for p in procs if "system" not in str(p["username"]).lower()]

        self.c_total.set_value(str(len(procs)))
        self.c_elevated.set_value(str(len(anomalies)))
        self.c_user.set_value(str(len(user_procs)))

        table_rows = []
        for p in procs:
            table_rows.append([
                str(p.get("pid", "")),
                str(p.get("ppid", "")),
                p.get("name", "Unknown"),
                p.get("parent_name", "--"),
                f"{p.get('cpu_percent')}%",
                f"{p.get('memory_percent')}%",
                p.get("status", "running"),
                p.get("indicators", "Clean"),
                p.get("exe", "Protected")
            ])
        self.cyber_table.set_data(table_rows)

    def terminate_selected_process(self):
        selected = self.cyber_table.table.selectedItems()
        if not selected:
            QMessageBox.information(self, "No Selection", "Please select a process row from the table to terminate.")
            return

        row = selected[0].row()
        pid_text = self.cyber_table.table.item(row, 0).text()
        name_text = self.cyber_table.table.item(row, 2).text()

        try:
            pid = int(pid_text)
        except ValueError:
            return

        confirm = QMessageBox.warning(
            self,
            "Confirm Safe Termination",
            f"Are you sure you want to terminate process '{name_text}' (PID: {pid})?\n\n"
            "Safety policies prevent terminating core Windows kernel services.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No
        )

        if confirm == QMessageBox.Yes:
            try:
                EdrProcessService.terminate_process_safe(pid)
                ToastNotification.show_toast(self, f"Process '{name_text}' (PID {pid}) terminated successfully.", "success")
                self.load_processes()
            except Exception as e:
                QMessageBox.critical(self, "Termination Blocked", f"Could not terminate PID {pid}: {e}")
