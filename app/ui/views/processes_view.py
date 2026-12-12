import psutil
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit,
    QTableWidget, QTableWidgetItem, QPushButton, QMessageBox, QHeaderView
)
from PySide6.QtCore import Qt

class ProcessesView(QWidget):
    """
    Module 7: Process list, resource usage, executable path, filter,
    and user-confirmed safe termination.
    Never labels a process malicious based on name alone.
    """
    def __init__(self, parent=None):
        super().__init__(parent)
        self.raw_processes = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)

        header = QLabel("Process Monitor & Management")
        header.setStyleSheet("font-size: 20px; font-weight: 700; color: #F0F3F6;")
        layout.addWidget(header)

        # Filter bar & Terminate button
        top_bar = QHBoxLayout()
        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Filter processes by name, PID, or executable path...")
        self.search_box.textChanged.connect(self.filter_processes)
        top_bar.addWidget(self.search_box)

        self.btn_kill = QPushButton("Terminate Process")
        self.btn_kill.setProperty("class", "ActionButton")
        self.btn_kill.setStyleSheet("background-color: #EF4444; color: white; padding: 7px 14px; border-radius: 5px; font-weight: 600;")
        self.btn_kill.clicked.connect(self.confirm_and_terminate)
        top_bar.addWidget(self.btn_kill)
        layout.addLayout(top_bar)

        # Process Table
        self.table = QTableWidget()
        self.table.setColumnCount(6)
        self.table.setHorizontalHeaderLabels(["PID", "Process Name", "CPU %", "RAM %", "Status", "Executable Path"])
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QTableWidget.SingleSelection)
        self.table.horizontalHeader().setSectionResizeMode(5, QHeaderView.Stretch)
        layout.addWidget(self.table)

    def update_processes(self, procs: list):
        self.raw_processes = procs
        self.filter_processes(self.search_box.text())

    def filter_processes(self, query: str = ""):
        query = query.strip().lower()
        filtered = [
            p for p in self.raw_processes
            if not query or query in str(p.get("pid")) or query in p.get("name", "").lower() or query in p.get("exe", "").lower()
        ]

        self.table.setRowCount(len(filtered))
        for row, p in enumerate(filtered):
            self.table.setItem(row, 0, QTableWidgetItem(str(p.get("pid"))))
            self.table.setItem(row, 1, QTableWidgetItem(str(p.get("name"))))
            self.table.setItem(row, 2, QTableWidgetItem(f"{p.get('cpu_percent')}%"))
            self.table.setItem(row, 3, QTableWidgetItem(f"{p.get('memory_percent')}%"))
            self.table.setItem(row, 4, QTableWidgetItem(str(p.get("status"))))
            self.table.setItem(row, 5, QTableWidgetItem(str(p.get("exe") or "Protected/System")))

    def confirm_and_terminate(self):
        selected = self.table.selectedItems()
        if not selected:
            QMessageBox.information(self, "No Selection", "Please select a process row to terminate.")
            return

        row = selected[0].row()
        pid_text = self.table.item(row, 0).text()
        name_text = self.table.item(row, 1).text()

        try:
            pid = int(pid_text)
        except ValueError:
            return

        confirm = QMessageBox.warning(
            self,
            "Confirm Process Termination",
            f"Are you sure you want to terminate process '{name_text}' (PID: {pid})?\n\n"
            "Unsaved user data in that application may be lost. Do NOT terminate core Windows system services.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No
        )

        if confirm == QMessageBox.Yes:
            try:
                proc = psutil.Process(pid)
                proc.terminate()
                QMessageBox.information(self, "Success", f"Termination signal sent to {name_text} (PID {pid}).")
            except Exception as e:
                QMessageBox.critical(self, "Termination Error", f"Unable to terminate PID {pid}: {e}")
