"""
Enterprise Threat Intelligence & IOC Analyzer View
Cryptographic file hashing (SHA256, SHA1, MD5), local IOC match engine, and catalog editor.
"""

from pathlib import Path
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QFileDialog,
    QFrame, QGridLayout, QLineEdit, QDialog, QDialogButtonBox, QMessageBox
)
from app.ui.components.cyber_table import CyberTableWidget
from app.ui.components.cyber_card import CyberCard
from app.ui.components.toast import ToastNotification
from app.soc.ioc.service import ThreatIntelService


class ThreatIntelView(QWidget):
    """File hash calculation and Threat Intelligence IOC analyzer."""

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
        h_title = QLabel("🎯 Threat Intelligence & IOC Management")
        h_title.setStyleSheet("font-size: 18px; font-weight: 700; color: #F8FAFC;")
        h_sub = QLabel("Local cryptographic file hash verification, SHA256/IP/Domain IOC matching, and MITRE mapping.")
        h_sub.setStyleSheet("font-size: 12px; color: #94A3B8;")
        title_box.addWidget(h_title)
        title_box.addWidget(h_sub)
        head_row.addLayout(title_box)
        head_row.addStretch()

        self.btn_add_ioc = QPushButton("➕ Add New IOC")
        self.btn_add_ioc.setProperty("class", "SecondaryButton")
        self.btn_add_ioc.clicked.connect(self.open_add_ioc_dialog)
        head_row.addWidget(self.btn_add_ioc)

        self.btn_calc_hash = QPushButton("🔍 Calculate File Hash")
        self.btn_calc_hash.setProperty("class", "ActionButton")
        self.btn_calc_hash.clicked.connect(self.select_and_hash_file)
        head_row.addWidget(self.btn_calc_hash)
        layout.addLayout(head_row)

        # Top Cards Grid
        card_row = QHBoxLayout()
        card_row.setSpacing(10)
        self.c_total = CyberCard("Cataloged IOCs", "0", "Local threat signatures", badge_text="IOC", badge_color="#0284C7")
        self.c_crit = CyberCard("High Confidence", "0", "Confidence >= 90%", badge_text="HIGH", badge_color="#F59E0B")
        self.c_matched = CyberCard("Active Match Status", "CLEAN", "Endpoint zero hits", badge_text="VERIFIED", badge_color="#10B981")
        card_row.addWidget(self.c_total)
        card_row.addWidget(self.c_crit)
        card_row.addWidget(self.c_matched)
        layout.addLayout(card_row)

        # File Hash Result Card
        self.hash_card = QFrame()
        self.hash_card.setObjectName("Card")
        hc_layout = QVBoxLayout(self.hash_card)
        hc_layout.setContentsMargins(12, 10, 12, 10)
        hc_layout.setSpacing(6)

        hc_head = QLabel("CRYPTOGRAPHIC HASH RESULT")
        hc_head.setStyleSheet("font-size: 11px; font-weight: 700; color: #38BDF8; letter-spacing: 0.5px;")
        hc_layout.addWidget(hc_head)

        self.lbl_hash_details = QLabel("Select a local executable, document, or binary above to inspect SHA256, SHA1, and MD5 hashes.")
        self.lbl_hash_details.setStyleSheet("font-family: 'Consolas', monospace; font-size: 11px; color: #94A3B8;")
        self.lbl_hash_details.setWordWrap(True)
        hc_layout.addWidget(self.lbl_hash_details)
        layout.addWidget(self.hash_card)

        # Local IOC Catalog Table
        layout.addWidget(QLabel("Local Threat Intelligence Indicator Database"))
        self.cyber_table = CyberTableWidget(
            headers=["IOC Type", "Indicator Value", "Threat Classification", "Confidence", "Severity", "Source", "MITRE Technique"]
        )
        layout.addWidget(self.cyber_table, 1)

        self.load_iocs()

    def select_and_hash_file(self):
        file_path, _ = QFileDialog.getOpenFileName(self, "Select File to Calculate Hashes", "", "All Files (*.*)")
        if not file_path:
            return

        try:
            hashes = ThreatIntelService.calculate_file_hashes(Path(file_path))
            txt = (
                f"File: {hashes['file_name']} ({hashes['file_size_bytes']} bytes)\n"
                f"SHA256: {hashes['sha256']}\n"
                f"SHA1  : {hashes['sha1']}\n"
                f"MD5   : {hashes['md5']}"
            )
            self.lbl_hash_details.setText(txt)

            # Check if this hash matches any IOC
            match = ThreatIntelService.check_ioc_match(hashes["sha256"], getattr(self.db, "soc", None))
            if match:
                QMessageBox.warning(self, "Threat Match Detected!", f"SHA256 matches cataloged threat: {match.get('threat_type')}")
                self.c_matched.set_value("MATCH FOUND")
                self.c_matched.set_badge("ALERT", "#EF4444")
            else:
                ToastNotification.show_toast(self, "Hash calculated. No IOC matches found.", "success")
        except Exception as e:
            QMessageBox.critical(self, "Hashing Error", f"Could not hash file: {e}")

    def load_iocs(self):
        soc_db = getattr(self.db, "soc", None)
        if not soc_db:
            return

        iocs = soc_db.get_all_iocs(limit=100)
        high_conf = [i for i in iocs if int(i.get("confidence", 0)) >= 90]

        self.c_total.set_value(str(len(iocs)))
        self.c_crit.set_value(str(len(high_conf)))

        table_rows = []
        for i in iocs:
            table_rows.append([
                i.get("ioc_type", "SHA256"),
                i.get("value", ""),
                i.get("threat_type", "Malware"),
                f"{i.get('confidence', 80)}%",
                i.get("severity", "MEDIUM"),
                i.get("source", "Local"),
                i.get("mitre_technique", "T1204")
            ])
        self.cyber_table.set_data(table_rows)

    def open_add_ioc_dialog(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("Add Threat Intelligence IOC")
        dialog.setFixedWidth(400)
        d_layout = QVBoxLayout(dialog)

        d_layout.addWidget(QLabel("Indicator Value (Hash, IP, Domain):"))
        val_input = QLineEdit()
        d_layout.addWidget(val_input)

        d_layout.addWidget(QLabel("Threat Type (e.g., Trojan, C2, Phishing):"))
        type_input = QLineEdit("Trojan.Payload")
        d_layout.addWidget(type_input)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        d_layout.addWidget(buttons)

        if dialog.exec() == QDialog.Accepted and val_input.text().strip():
            from datetime import datetime
            now_iso = datetime.now().isoformat()
            soc_db = getattr(self.db, "soc", None)
            if soc_db:
                soc_db.insert_ioc({
                    "ioc_type": "SHA256" if len(val_input.text().strip()) == 64 else "IP_DOMAIN",
                    "value": val_input.text().strip().lower(),
                    "threat_type": type_input.text().strip(),
                    "confidence": 90,
                    "severity": "HIGH",
                    "source": "Manual SOC Addition",
                    "description": "User analyst added IOC",
                    "mitre_technique": "T1204",
                    "first_seen": now_iso,
                    "last_seen": now_iso,
                    "is_active": 1
                })
                self.load_iocs()
                ToastNotification.show_toast(self, "New threat IOC added successfully.", "success")
