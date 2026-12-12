from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QTableWidget, QTableWidgetItem,
    QPushButton, QMessageBox, QHeaderView
)
from app.core.security_audit import WindowsSecurityAuditor

class StartupAppsView(QWidget):
    """
    Module 8: Startup Applications Inventory (Read-only first).
    Any modification requires explicit user confirmation and provides restore guidance.
    """
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(14)

        header = QLabel("Startup Applications Inventory")
        header.setStyleSheet("font-size: 20px; font-weight: 700; color: #F0F3F6;")
        layout.addWidget(header)

        info = QLabel(
            "Read-only registry scan of configured startup tasks. "
            "Disabling items from this view modifies user registry autorun keys."
        )
        info.setStyleSheet("color: #9DA7B3;")
        layout.addWidget(info)

        btn_bar = QHBoxLayout()
        self.btn_refresh = QPushButton("Refresh Startup Apps")
        self.btn_refresh.clicked.connect(self.load_startup_apps)
        btn_bar.addWidget(self.btn_refresh)
        btn_bar.addStretch()
        layout.addLayout(btn_bar)

        self.table = QTableWidget()
        self.table.setColumnCount(4)
        self.table.setHorizontalHeaderLabels(["Application Name", "Registry Location", "State", "Command / Path"])
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        layout.addWidget(self.table)

        self.load_startup_apps()

    def load_startup_apps(self):
        apps = WindowsSecurityAuditor.get_startup_applications()
        self.table.setRowCount(len(apps))
        for row, a in enumerate(apps):
            self.table.setItem(row, 0, QTableWidgetItem(str(a.get("name"))))
            self.table.setItem(row, 1, QTableWidgetItem(str(a.get("location"))))
            self.table.setItem(row, 2, QTableWidgetItem("Enabled" if a.get("enabled") else "Disabled"))
            self.table.setItem(row, 3, QTableWidgetItem(str(a.get("command"))))
