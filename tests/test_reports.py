import pytest
import tempfile
from pathlib import Path
from app.reports.pdf_generator import PDFReportGenerator
from app.reports.csv_exporter import CSVExporter
from app.core.database import Database

def test_pdf_generation():
    with tempfile.TemporaryDirectory() as tmpdir:
        pdf_path = Path(tmpdir) / "test_report.pdf"
        gen = PDFReportGenerator()

        metrics = {
            "cpu_percent": 45.0,
            "memory_percent": 60.0,
            "disk_percent": 50.0,
            "battery_percent": 100.0,
            "battery_power_plugged": 1
        }
        ai_res = {
            "health_score": 92,
            "overall_status": "Healthy",
            "provider": "PomoMonitor Local Rule Engine",
            "findings": [{"component": "CPU", "severity": "Good", "confidence": 0.98, "observation": "Optimal performance."}],
            "recommendations": [{"category": "Maintenance", "action": "Routine checkup", "impact": "Stability", "risk": "Low"}],
            "limitations": ["Hardware temperature requires signed ACPI driver."]
        }
        alerts = []

        success = gen.generate_report(pdf_path, metrics, ai_res, alerts)
        assert success is True
        assert pdf_path.exists()
        assert pdf_path.stat().st_size > 1000  # valid PDF generated
