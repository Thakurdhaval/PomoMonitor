import pytest
import tempfile
from pathlib import Path
from datetime import datetime

from app.core.database import Database

def test_database_init_and_tables():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "test.db"
        db = Database(db_path)
        assert db_path.exists()

        # Insert sample metrics
        batch = [{
            "timestamp": datetime.now().isoformat(),
            "cpu_percent": 42.5,
            "cpu_freq_current": 2800.0,
            "memory_percent": 65.0,
            "memory_used_gb": 8.0,
            "memory_available_gb": 8.0,
            "swap_percent": 12.0,
            "disk_percent": 55.0,
            "disk_read_bytes_sec": 1024.0,
            "disk_write_bytes_sec": 2048.0,
            "net_bytes_sent_sec": 500.0,
            "net_bytes_recv_sec": 1500.0,
            "battery_percent": 90.0,
            "battery_power_plugged": 1,
            "battery_secs_left": -1
        }]
        assert db.insert_metrics_batch(batch) is True
        recent = db.get_recent_metrics(hours=1)
        assert len(recent) == 1
        assert recent[0]["cpu_percent"] == 42.5

def test_alerts_lifecycle():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "test.db"
        db = Database(db_path)

        alert_id = db.insert_alert({
            "timestamp": datetime.now().isoformat(),
            "severity": "WARNING",
            "category": "CPU",
            "title": "High Load",
            "message": "Testing load message",
            "metric_value": 92.0,
            "threshold_value": 90.0,
            "acknowledged": 0
        })
        assert alert_id > 0

        alerts = db.get_recent_alerts(limit=10)
        assert len(alerts) == 1
        assert alerts[0]["title"] == "High Load"

        # Acknowledge
        assert db.acknowledge_alert(alert_id) is True
        alerts_after = db.get_recent_alerts(limit=10)
        assert alerts_after[0]["acknowledged"] == 1

        # Clear
        assert db.clear_all_alerts() is True
        assert len(db.get_recent_alerts()) == 0
