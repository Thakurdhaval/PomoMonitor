"""
Enterprise Digital Forensics Toolkit View
Multi-algorithm hashing (SHA256, SHA1, MD5), file metadata analysis,
folder integrity sweeps, and chain-of-custody logging.
"""

from pathlib import Path
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QFileDialog,
    QFrame, QMessageBox, QTextEdit
)
from app.ui.components.cyber_table import CyberTableWidget
from app.ui.components.cyber_card import CyberCard
from app.ui.components.toast import ToastNotification
from app.soc.forensics.service import ForensicsService


class ForensicsToolkitView(QWidget):
    """Digital evidence collection, file verification, and metadata forensics."""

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
        h_title = QLabel("🔬 Digital Forensics & Integrity Toolkit")
        h_title.setStyleSheet("font-size: 18px; font-weight: 700; color: #F8FAFC;")
        h_sub = QLabel("Cryptographic multi-hash acquisition, timestamp verification, and tamper-evident audit logging.")
        h_sub.setStyleSheet("font-size: 12px; color: #94A3B8;")
        title_box.addWidget(h_title)
        title_box.addWidget(h_sub)
        head_row.addLayout(title_box)
        head_row.addStretch()

        self.btn_hash_file = QPushButton("📁 Acquire File Evidence")
        self.btn_hash_file.setProperty("class", "ActionButton")
        self.btn_hash_file.clicked.connect(self.acquire_file)
        head_row.addWidget(self.btn_hash_file)

        self.btn_hash_folder = QPushButton("📂 Batch Folder Sweep")
        self.btn_hash_folder.setProperty("class", "SecondaryButton")
        self.btn_hash_folder.clicked.connect(self.sweep_folder)
        head_row.addWidget(self.btn_hash_folder)
        layout.addLayout(head_row)

        # Cards
        card_row = QHBoxLayout()
        card_row.setSpacing(10)
        self.c_files = CyberCard("Acquired Items", "0", "Forensically fingerprinted", badge_text="HASHED", badge_color="#0284C7")
        self.c_status = CyberCard("Integrity Policy", "READ-ONLY", "Zero file alteration", badge_text="VERIFIED", badge_color="#10B981")
        self.c_audit = CyberCard("Audit Trail", "Active", "Tamper-evident log", badge_text="SECURE", badge_color="#38BDF8")
        card_row.addWidget(self.c_files)
        card_row.addWidget(self.c_status)
        card_row.addWidget(self.c_audit)
        layout.addLayout(card_row)

        # Evidence Table
        self.cyber_table = CyberTableWidget(
            headers=["File Name", "Size (Bytes)", "SHA256 Hash", "MD5 Hash", "Modified Timestamp", "Acquisition Time"]
        )
        layout.addWidget(self.cyber_table, 1)

    def acquire_file(self):
        file_path, _ = QFileDialog.getOpenFileName(self, "Acquire Forensic File Evidence", "", "All Files (*.*)")
        if not file_path:
            return

        try:
            ev = ForensicsService.acquire_file_evidence(Path(file_path))
            # Log to audit trail
            soc_db = getattr(self.db, "soc", None)
            if soc_db:
                soc_db.insert_audit_log({
                    "timestamp": ev["acquisition_time"],
                    "action": "FORENSIC_ACQUISITION",
                    "operator": "Analyst",
                    "target": ev["file_name"],
                    "details_json": f'{{"sha256": "{ev["sha256"]}", "size": {ev["size_bytes"]}}}',
                    "result": "SUCCESS"
                })

            table_rows = [[
                ev["file_name"],
                str(ev["size_bytes"]),
                ev["sha256"],
                ev["md5"],
                ev["modified_time"][:19],
                ev["acquisition_time"][:19]
            ]]
            self.cyber_table.set_data(table_rows)
            self.c_files.set_value("1")
            ToastNotification.show_toast(self, f"Acquired evidence for '{ev['file_name']}'.", "success")
        except Exception as e:
            QMessageBox.critical(self, "Acquisition Error", f"Could not acquire file: {e}")

    def sweep_folder(self):
        folder_path = QFileDialog.getExistingDirectory(self, "Select Folder for Forensic Sweep")
        if not folder_path:
            return

        try:
            items = ForensicsService.inventory_folder_hashes(Path(folder_path), max_files=50)
            table_rows = []
            for ev in items:
                table_rows.append([
                    ev["file_name"],
                    str(ev["size_bytes"]),
                    ev["sha256"],
                    ev["md5"],
                    ev["modified_time"][:19],
                    ev["acquisition_time"][:19]
                ])
            self.cyber_table.set_data(table_rows)
            self.c_files.set_value(str(len(items)))
            ToastNotification.show_toast(self, f"Folder sweep completed: {len(items)} files hashed.", "success")
        except Exception as e:
            QMessageBox.critical(self, "Sweep Error", f"Could not sweep folder: {e}")
