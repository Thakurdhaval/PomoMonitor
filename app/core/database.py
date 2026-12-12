import sqlite3
import logging
from pathlib import Path
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta
from app.config import get_app_data_dir

logger = logging.getLogger("PomoMonitor.Database")

class Database:
    """
    SQLite database management for PomoMonitor.
    Stores historical system metrics, process snapshots, and alerts.
    Includes automated retention pruning and batched writes.
    """
    def __init__(self, db_path: Optional[Path] = None):
        if db_path is None:
            self.db_path = get_app_data_dir() / "pomomonitor.db"
        else:
            self.db_path = db_path
        self._init_db()
        from app.soc.database import SocDatabaseManager
        self.soc = SocDatabaseManager(self)

    def get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        # Enable WAL mode for high concurrency
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self):
        conn = self.get_connection()
        try:
            # Metrics table
            conn.execute("""
            CREATE TABLE IF NOT EXISTS system_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME NOT NULL,
                cpu_percent REAL,
                cpu_freq_current REAL,
                memory_percent REAL,
                memory_used_gb REAL,
                memory_available_gb REAL,
                swap_percent REAL,
                disk_percent REAL,
                disk_read_bytes_sec REAL,
                disk_write_bytes_sec REAL,
                net_bytes_sent_sec REAL,
                net_bytes_recv_sec REAL,
                battery_percent REAL,
                battery_power_plugged INTEGER,
                battery_secs_left INTEGER
            );
            """)

            # Index on timestamp for quick windowed time-series queries
            conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_metrics_timestamp ON system_metrics(timestamp);
            """)

            # Alerts table
            conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                message TEXT NOT NULL,
                metric_value REAL,
                threshold_value REAL,
                acknowledged INTEGER DEFAULT 0
            );
            """)
            conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
            """)

            # Security audit findings table
            conn.execute("""
            CREATE TABLE IF NOT EXISTS security_audits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME NOT NULL,
                defender_status TEXT,
                firewall_status TEXT,
                updates_status TEXT,
                summary TEXT
            );
            """)

            # Initialize SOC Security Center tables
            from app.soc.database import SocDatabaseManager
            SocDatabaseManager.init_schema(conn)

            conn.commit()
        finally:
            conn.close()

    def insert_metrics_batch(self, batch: List[Dict[str, Any]]) -> bool:
        """Batch insert metrics to minimize disk write cycles."""
        if not batch:
            return True
        conn = self.get_connection()
        try:
            conn.executemany("""
            INSERT INTO system_metrics (
                timestamp, cpu_percent, cpu_freq_current,
                memory_percent, memory_used_gb, memory_available_gb,
                swap_percent, disk_percent, disk_read_bytes_sec, disk_write_bytes_sec,
                net_bytes_sent_sec, net_bytes_recv_sec,
                battery_percent, battery_power_plugged, battery_secs_left
            ) VALUES (
                :timestamp, :cpu_percent, :cpu_freq_current,
                :memory_percent, :memory_used_gb, :memory_available_gb,
                :swap_percent, :disk_percent, :disk_read_bytes_sec, :disk_write_bytes_sec,
                :net_bytes_sent_sec, :net_bytes_recv_sec,
                :battery_percent, :battery_power_plugged, :battery_secs_left
            );
            """, batch)
            conn.commit()
            return True
        except Exception as e:
            logger.error(f"Error inserting metrics batch: {e}")
            return False
        finally:
            conn.close()

    def insert_alert(self, alert: Dict[str, Any]) -> int:
        conn = self.get_connection()
        try:
            cursor = conn.execute("""
            INSERT INTO alerts (
                timestamp, severity, category, title, message,
                metric_value, threshold_value, acknowledged
            ) VALUES (
                :timestamp, :severity, :category, :title, :message,
                :metric_value, :threshold_value, :acknowledged
            );
            """, alert)
            conn.commit()
            return cursor.lastrowid
        except Exception as e:
            logger.error(f"Error inserting alert: {e}")
            return -1
        finally:
            conn.close()

    def get_recent_metrics(self, hours: int = 1) -> List[Dict[str, Any]]:
        since = (datetime.now() - timedelta(hours=hours)).isoformat()
        conn = self.get_connection()
        try:
            cursor = conn.execute("""
            SELECT * FROM system_metrics
            WHERE timestamp >= ?
            ORDER BY timestamp ASC;
            """, (since,))
            return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Error querying metrics: {e}")
            return []
        finally:
            conn.close()

    def get_recent_alerts(self, limit: int = 50) -> List[Dict[str, Any]]:
        conn = self.get_connection()
        try:
            cursor = conn.execute("""
            SELECT * FROM alerts
            ORDER BY timestamp DESC
            LIMIT ?;
            """, (limit,))
            return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Error querying alerts: {e}")
            return []
        finally:
            conn.close()

    def acknowledge_alert(self, alert_id: int) -> bool:
        conn = self.get_connection()
        try:
            conn.execute("UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,))
            conn.commit()
            return True
        except Exception as e:
            logger.error(f"Error acknowledging alert {alert_id}: {e}")
            return False
        finally:
            conn.close()

    def clear_all_alerts(self) -> bool:
        conn = self.get_connection()
        try:
            conn.execute("DELETE FROM alerts;")
            conn.commit()
            return True
        except Exception as e:
            logger.error(f"Error clearing alerts: {e}")
            return False
        finally:
            conn.close()

    def prune_old_records(self, retention_days: int) -> int:
        """Prunes metrics and alerts older than retention_days."""
        cutoff = (datetime.now() - timedelta(days=retention_days)).isoformat()
        conn = self.get_connection()
        try:
            c1 = conn.execute("DELETE FROM system_metrics WHERE timestamp < ?", (cutoff,))
            c2 = conn.execute("DELETE FROM alerts WHERE timestamp < ?", (cutoff,))
            conn.commit()
            deleted = c1.rowcount + c2.rowcount
            logger.info(f"Pruned {deleted} records older than {retention_days} days.")
            return deleted
        except Exception as e:
            logger.error(f"Error pruning records: {e}")
            return 0
        finally:
            conn.close()
