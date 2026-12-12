import pytest
import tempfile
from pathlib import Path
from app.core.database import Database
from app.core.collector import MetricsCollectorWorker

def test_collector_snapshot():
    with tempfile.TemporaryDirectory() as tmpdir:
        db = Database(Path(tmpdir) / "test.db")
        worker = MetricsCollectorWorker(db, sample_interval_sec=2.0)
        metrics = worker.collect_system_metrics()

        assert "cpu_percent" in metrics
        assert "memory_percent" in metrics
        assert "disk_partitions" in metrics
        assert "net_bytes_sent_sec" in metrics
        assert "battery_percent" in metrics
        assert "gpu" in metrics
        assert "temperatures" in metrics

def test_collector_processes():
    with tempfile.TemporaryDirectory() as tmpdir:
        db = Database(Path(tmpdir) / "test.db")
        worker = MetricsCollectorWorker(db, sample_interval_sec=2.0)
        procs = worker.collect_top_processes(limit=10)
        assert len(procs) > 0
        assert "pid" in procs[0]
        assert "cpu_percent" in procs[0]
        assert "memory_percent" in procs[0]
