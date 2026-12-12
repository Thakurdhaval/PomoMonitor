import csv
import logging
from pathlib import Path
from typing import List, Dict, Any
from app.core.database import Database

logger = logging.getLogger("PomoMonitor.CSVExporter")

class CSVExporter:
    """Exports raw historical metrics and alerts to standard CSV format."""
    def __init__(self, db: Database):
        self.db = db

    def export_metrics(self, output_path: Path, hours: int = 24) -> bool:
        try:
            records = self.db.get_recent_metrics(hours=hours)
            if not records:
                return False

            keys = records[0].keys()
            with open(output_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=keys)
                writer.writeheader()
                writer.writerows(records)
            return True
        except Exception as e:
            logger.error(f"Error exporting CSV metrics: {e}")
            return False

    def export_alerts(self, output_path: Path, limit: int = 500) -> bool:
        try:
            records = self.db.get_recent_alerts(limit=limit)
            if not records:
                return False

            keys = records[0].keys()
            with open(output_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=keys)
                writer.writeheader()
                writer.writerows(records)
            return True
        except Exception as e:
            logger.error(f"Error exporting CSV alerts: {e}")
            return False
