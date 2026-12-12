import os
from pathlib import Path
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QComboBox,
    QFileDialog, QMessageBox, QGroupBox, QGridLayout
)
from app.core.database import Database
from app.core.ai_advisor import AIAdvisor
from app.reports.pdf_generator import PDFReportGenerator
from app.reports.csv_exporter import CSVExporter
from app.config import ConfigManager

class ReportsView(QWidget):
    """
    Module 11: Daily/Weekly/Monthly PDF & CSV Reports Generator.
    Charts, system summary, AI findings, technical limitations & recommendations.
    """
    def __init__(self, db: Database, config_mgr: ConfigManager, parent=None):
        super().__init__(parent)
        self.db = db
        self.config_mgr = config_mgr
        self.pdf_generator = PDFReportGenerator()
        self.csv_exporter = CSVExporter(db)
        self.last_metrics = {}
        self.top_processes = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(16)

        header = QLabel("System Reports & Compliance Exports")
        header.setStyleSheet("font-size: 20px; font-weight: 700; color: #F0F3F6;")
        layout.addWidget(header)

        # PDF Report Group
        pdf_box = QGroupBox("Generate PDF Health Report")
        pdf_layout = QGridLayout(pdf_box)
        pdf_layout.addWidget(QLabel("Report Interval:"), 0, 0)

        self.cb_interval = QComboBox()
        self.cb_interval.addItems(["Daily Health Audit", "Weekly Aggregate Summary", "Monthly Performance Review"])
        pdf_layout.addWidget(self.cb_interval, 0, 1)

        self.btn_gen_pdf = QPushButton("Export Diagnostic PDF Report")
        self.btn_gen_pdf.setProperty("class", "ActionButton")
        self.btn_gen_pdf.setStyleSheet("background-color: #C02543; color: white; padding: 8px 16px; border-radius: 5px; font-weight: 600;")
        self.btn_gen_pdf.clicked.connect(self.generate_pdf)
        pdf_layout.addWidget(self.btn_gen_pdf, 0, 2)
        layout.addWidget(pdf_box)

        # CSV Data Export Group
        csv_box = QGroupBox("Raw Historical Data Export (CSV)")
        csv_layout = QGridLayout(csv_box)

        self.btn_export_csv_metrics = QPushButton("Export System Metrics (CSV)")
        self.btn_export_csv_metrics.clicked.connect(self.export_csv_metrics)
        csv_layout.addWidget(self.btn_export_csv_metrics, 0, 0)

        self.btn_export_csv_alerts = QPushButton("Export Alert Log (CSV)")
        self.btn_export_csv_alerts.clicked.connect(self.export_csv_alerts)
        csv_layout.addWidget(self.btn_export_csv_alerts, 0, 1)
        layout.addWidget(csv_box)

        # Status output
        self.status_lbl = QLabel("Ready to generate reports.")
        self.status_lbl.setStyleSheet("color: #9DA7B3; font-style: italic;")
        layout.addWidget(self.status_lbl)
        layout.addStretch()

    def update_context(self, metrics: dict = None, procs: list = None):
        if metrics is not None:
            self.last_metrics = metrics
        if procs is not None:
            self.top_processes = procs

    def generate_pdf(self):
        file_path, _ = QFileDialog.getSaveFileName(
            self, "Save PomoMonitor Diagnostic PDF", f"PomoMonitor_Report_{Path.home().name}.pdf", "PDF Files (*.pdf)"
        )
        if not file_path:
            return

        advisor = AIAdvisor(self.config_mgr.config)
        recent_alerts = self.db.get_recent_alerts(limit=20)
        ai_res = advisor.analyze_system_state(self.last_metrics, recent_alerts, self.top_processes)

        period = self.cb_interval.currentText()
        success = self.pdf_generator.generate_report(
            Path(file_path), self.last_metrics, ai_res, recent_alerts, report_period=period
        )

        if success:
            self.status_lbl.setText(f"Successfully generated PDF: {file_path}")
            QMessageBox.information(self, "Report Exported", f"Diagnostic report saved successfully to:\n{file_path}")
        else:
            QMessageBox.critical(self, "Export Failed", "Could not generate PDF report. Check permissions.")

    def export_csv_metrics(self):
        file_path, _ = QFileDialog.getSaveFileName(
            self, "Save Historical Metrics CSV", "PomoMonitor_Metrics_History.csv", "CSV Files (*.csv)"
        )
        if not file_path:
            return
        if self.csv_exporter.export_metrics(Path(file_path), hours=48):
            QMessageBox.information(self, "Success", f"Metrics exported to {file_path}")
        else:
            QMessageBox.warning(self, "No Data", "No historical metrics available to export.")

    def export_csv_alerts(self):
        file_path, _ = QFileDialog.getSaveFileName(
            self, "Save Alerts CSV", "PomoMonitor_Alerts_History.csv", "CSV Files (*.csv)"
        )
        if not file_path:
            return
        if self.csv_exporter.export_alerts(Path(file_path)):
            QMessageBox.information(self, "Success", f"Alerts exported to {file_path}")
        else:
            QMessageBox.warning(self, "No Data", "No alerts recorded.")
