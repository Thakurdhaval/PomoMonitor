"""
PomoMonitor SOC Database Manager
Manages SQLite schemas, migrations, and queries for SOC Security Center.
Local-first, ACID-compliant, non-blocking with WAL mode.
"""

import sqlite3
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta

logger = logging.getLogger("PomoMonitor.SocDatabase")


class SocDatabaseManager:
    """Manages database tables and queries for SOC Security Center."""

    def __init__(self, db):
        self.db = db

    def get_connection(self) -> sqlite3.Connection:
        return self.db.get_connection()

    @staticmethod
    def init_schema(conn: sqlite3.Connection):
        """Creates all SOC Security Center tables and indices safely."""
        # 1. Normalized Security Events
        conn.execute("""
        CREATE TABLE IF NOT EXISTS soc_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME NOT NULL,
            channel TEXT NOT NULL,
            event_id INTEGER NOT NULL,
            provider TEXT,
            level TEXT DEFAULT 'Information',
            computer TEXT,
            user_name TEXT,
            process_id INTEGER,
            process_name TEXT,
            message TEXT,
            mitre_technique TEXT,
            raw_data TEXT
        );
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_soc_events_ts ON soc_events(timestamp);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_soc_events_id ON soc_events(event_id);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_soc_events_channel ON soc_events(channel);")

        # 2. Central Security Alert Registry
        conn.execute("""
        CREATE TABLE IF NOT EXISTS soc_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME NOT NULL,
            rule_id TEXT NOT NULL,
            rule_name TEXT NOT NULL,
            severity TEXT NOT NULL,
            category TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            evidence_json TEXT DEFAULT '{}',
            mitre_tactic TEXT,
            mitre_technique TEXT,
            status TEXT NOT NULL DEFAULT 'NEW',
            resolution_notes TEXT
        );
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_soc_alerts_ts ON soc_alerts(timestamp);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_soc_alerts_severity ON soc_alerts(severity);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_soc_alerts_status ON soc_alerts(status);")

        # 3. Incident Cases
        conn.execute("""
        CREATE TABLE IF NOT EXISTS soc_incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_number TEXT NOT NULL UNIQUE,
            title TEXT NOT NULL,
            description TEXT,
            severity TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'OPEN',
            category TEXT NOT NULL,
            lead_analyst TEXT DEFAULT 'SOC Analyst',
            created_at DATETIME NOT NULL,
            updated_at DATETIME NOT NULL,
            closed_at DATETIME,
            root_cause TEXT,
            resolution_notes TEXT
        );
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_soc_incidents_status ON soc_incidents(status);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_soc_incidents_severity ON soc_incidents(severity);")

        # 4. Incident Evidence Locker
        conn.execute("""
        CREATE TABLE IF NOT EXISTS soc_incident_evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id INTEGER NOT NULL,
            evidence_type TEXT NOT NULL,
            identifier TEXT NOT NULL,
            description TEXT,
            sha256 TEXT,
            added_at DATETIME NOT NULL,
            chain_of_custody TEXT,
            FOREIGN KEY (incident_id) REFERENCES soc_incidents(id) ON DELETE CASCADE
        );
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_soc_evidence_incident ON soc_incident_evidence(incident_id);")

        # 5. Threat Intelligence IOCs
        conn.execute("""
        CREATE TABLE IF NOT EXISTS soc_iocs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ioc_type TEXT NOT NULL,
            value TEXT NOT NULL UNIQUE,
            threat_type TEXT DEFAULT 'Malware',
            confidence INTEGER DEFAULT 80,
            severity TEXT DEFAULT 'MEDIUM',
            source TEXT DEFAULT 'Local Detection Rules',
            description TEXT,
            mitre_technique TEXT,
            first_seen DATETIME NOT NULL,
            last_seen DATETIME NOT NULL,
            is_active INTEGER DEFAULT 1
        );
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_soc_iocs_val ON soc_iocs(value);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_soc_iocs_type ON soc_iocs(ioc_type);")

        # 6. Detection & Hunting Rules
        conn.execute("""
        CREATE TABLE IF NOT EXISTS soc_hunting_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            rule_id TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            description TEXT,
            rule_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            logic_json TEXT NOT NULL,
            mitre_tactic TEXT,
            mitre_technique TEXT,
            enabled INTEGER DEFAULT 1,
            created_at DATETIME NOT NULL
        );
        """)

        # 7. File Integrity Monitoring (FIM) Baselines
        conn.execute("""
        CREATE TABLE IF NOT EXISTS soc_fim_baselines (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_path TEXT NOT NULL UNIQUE,
            sha256 TEXT NOT NULL,
            file_size INTEGER,
            permissions TEXT,
            last_modified DATETIME,
            baseline_time DATETIME NOT NULL,
            status TEXT DEFAULT 'CLEAN'
        );
        """)

        # 8. Vulnerabilities & Patch Audit
        conn.execute("""
        CREATE TABLE IF NOT EXISTS soc_vulnerabilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            software_name TEXT NOT NULL,
            version TEXT NOT NULL,
            cve_id TEXT NOT NULL,
            cvss_score REAL,
            severity TEXT NOT NULL,
            description TEXT,
            status TEXT DEFAULT 'OPEN',
            detected_at DATETIME NOT NULL
        );
        """)

        # 9. Tamper-evident Local Audit Log
        conn.execute("""
        CREATE TABLE IF NOT EXISTS soc_audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME NOT NULL,
            action TEXT NOT NULL,
            operator TEXT NOT NULL DEFAULT 'Analyst',
            target TEXT,
            details_json TEXT DEFAULT '{}',
            result TEXT NOT NULL DEFAULT 'SUCCESS'
        );
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_soc_audit_ts ON soc_audit_log(timestamp);")
        conn.commit()

    # --- Event Queries ---
    def insert_event(self, event: Dict[str, Any]) -> int:
        conn = self.get_connection()
        try:
            cur = conn.execute("""
            INSERT INTO soc_events (
                timestamp, channel, event_id, provider, level,
                computer, user_name, process_id, process_name, message,
                mitre_technique, raw_data
            ) VALUES (
                :timestamp, :channel, :event_id, :provider, :level,
                :computer, :user_name, :process_id, :process_name, :message,
                :mitre_technique, :raw_data
            );
            """, event)
            conn.commit()
            return cur.lastrowid
        except Exception as e:
            logger.error(f"Error inserting SOC event: {e}")
            return -1
        finally:
            conn.close()

    def insert_events_batch(self, events: List[Dict[str, Any]]) -> int:
        if not events:
            return 0
        conn = self.get_connection()
        try:
            cur = conn.executemany("""
            INSERT INTO soc_events (
                timestamp, channel, event_id, provider, level,
                computer, user_name, process_id, process_name, message,
                mitre_technique, raw_data
            ) VALUES (
                :timestamp, :channel, :event_id, :provider, :level,
                :computer, :user_name, :process_id, :process_name, :message,
                :mitre_technique, :raw_data
            );
            """, events)
            conn.commit()
            return cur.rowcount
        except Exception as e:
            logger.error(f"Error inserting SOC events batch: {e}")
            return 0
        finally:
            conn.close()

    def get_recent_events(self, limit: int = 50, channel: Optional[str] = None) -> List[Dict[str, Any]]:
        conn = self.get_connection()
        try:
            if channel:
                cur = conn.execute("""
                SELECT * FROM soc_events WHERE channel = ?
                ORDER BY timestamp DESC LIMIT ?;
                """, (channel, limit))
            else:
                cur = conn.execute("""
                SELECT * FROM soc_events ORDER BY timestamp DESC LIMIT ?;
                """, (limit,))
            return [dict(r) for r in cur.fetchall()]
        except Exception as e:
            logger.error(f"Error fetching SOC events: {e}")
            return []
        finally:
            conn.close()

    def get_failed_logon_count(self, hours: int = 24) -> int:
        cutoff = (datetime.now() - timedelta(hours=hours)).isoformat()
        conn = self.get_connection()
        try:
            cur = conn.execute("""
            SELECT COUNT(*) AS cnt FROM soc_events
            WHERE event_id = 4625 AND timestamp >= ?;
            """, (cutoff,))
            row = cur.fetchone()
            return row["cnt"] if row else 0
        except Exception as e:
            logger.error(f"Error counting failed logons: {e}")
            return 0
        finally:
            conn.close()

    def get_event_counts_by_hour(self, hours: int = 24) -> List[Dict[str, Any]]:
        cutoff = (datetime.now() - timedelta(hours=hours)).isoformat()
        conn = self.get_connection()
        try:
            cur = conn.execute("""
            SELECT strftime('%Y-%m-%d %H:00', timestamp) AS hour_bucket, COUNT(*) AS count
            FROM soc_events
            WHERE timestamp >= ?
            GROUP BY hour_bucket
            ORDER BY hour_bucket ASC;
            """, (cutoff,))
            return [dict(r) for r in cur.fetchall()]
        except Exception as e:
            logger.error(f"Error fetching event counts by hour: {e}")
            return []
        finally:
            conn.close()

    # --- Alerts Queries ---
    def insert_alert(self, alert: Dict[str, Any]) -> int:
        conn = self.get_connection()
        try:
            cur = conn.execute("""
            INSERT INTO soc_alerts (
                timestamp, rule_id, rule_name, severity, category,
                title, description, evidence_json, mitre_tactic,
                mitre_technique, status, resolution_notes
            ) VALUES (
                :timestamp, :rule_id, :rule_name, :severity, :category,
                :title, :description, :evidence_json, :mitre_tactic,
                :mitre_technique, :status, :resolution_notes
            );
            """, alert)
            conn.commit()
            return cur.lastrowid
        except Exception as e:
            logger.error(f"Error inserting SOC alert: {e}")
            return -1
        finally:
            conn.close()

    def get_active_alerts(self, limit: int = 50) -> List[Dict[str, Any]]:
        conn = self.get_connection()
        try:
            cur = conn.execute("""
            SELECT * FROM soc_alerts
            WHERE status IN ('NEW', 'ACKNOWLEDGED', 'INVESTIGATING')
            ORDER BY timestamp DESC LIMIT ?;
            """, (limit,))
            return [dict(r) for r in cur.fetchall()]
        except Exception as e:
            logger.error(f"Error fetching active SOC alerts: {e}")
            return []
        finally:
            conn.close()

    def get_alert_counts_by_severity(self) -> Dict[str, int]:
        conn = self.get_connection()
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFORMATIONAL": 0}
        try:
            cur = conn.execute("""
            SELECT severity, COUNT(*) AS cnt FROM soc_alerts
            WHERE status != 'RESOLVED' AND status != 'DISMISSED'
            GROUP BY severity;
            """)
            for row in cur.fetchall():
                sev = row["severity"].upper()
                if sev in counts:
                    counts[sev] = row["cnt"]
            return counts
        except Exception as e:
            logger.error(f"Error counting alerts by severity: {e}")
            return counts
        finally:
            conn.close()

    def update_alert_status(self, alert_id: int, status: str, notes: Optional[str] = None) -> bool:
        conn = self.get_connection()
        try:
            conn.execute("""
            UPDATE soc_alerts
            SET status = ?, resolution_notes = COALESCE(?, resolution_notes)
            WHERE id = ?;
            """, (status, notes, alert_id))
            conn.commit()
            return True
        except Exception as e:
            logger.error(f"Error updating SOC alert status: {e}")
            return False
        finally:
            conn.close()

    # --- Incidents Queries ---
    def insert_incident(self, incident: Dict[str, Any]) -> int:
        conn = self.get_connection()
        try:
            cur = conn.execute("""
            INSERT INTO soc_incidents (
                case_number, title, description, severity, status,
                category, lead_analyst, created_at, updated_at,
                closed_at, root_cause, resolution_notes
            ) VALUES (
                :case_number, :title, :description, :severity, :status,
                :category, :lead_analyst, :created_at, :updated_at,
                :closed_at, :root_cause, :resolution_notes
            );
            """, incident)
            conn.commit()
            return cur.lastrowid
        except Exception as e:
            logger.error(f"Error creating incident: {e}")
            return -1
        finally:
            conn.close()

    def get_incidents(self, status: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        conn = self.get_connection()
        try:
            if status:
                cur = conn.execute("""
                SELECT * FROM soc_incidents WHERE status = ?
                ORDER BY created_at DESC LIMIT ?;
                """, (status, limit))
            else:
                cur = conn.execute("""
                SELECT * FROM soc_incidents ORDER BY created_at DESC LIMIT ?;
                """, (limit,))
            return [dict(r) for r in cur.fetchall()]
        except Exception as e:
            logger.error(f"Error querying incidents: {e}")
            return []
        finally:
            conn.close()

    def get_open_incidents_count(self) -> int:
        conn = self.get_connection()
        try:
            cur = conn.execute("""
            SELECT COUNT(*) AS cnt FROM soc_incidents
            WHERE status != 'CLOSED';
            """)
            row = cur.fetchone()
            return row["cnt"] if row else 0
        except Exception as e:
            logger.error(f"Error counting open incidents: {e}")
            return 0
        finally:
            conn.close()

    # --- Evidence Queries ---
    def insert_evidence(self, evidence: Dict[str, Any]) -> int:
        conn = self.get_connection()
        try:
            cur = conn.execute("""
            INSERT INTO soc_incident_evidence (
                incident_id, evidence_type, identifier, description,
                sha256, added_at, chain_of_custody
            ) VALUES (
                :incident_id, :evidence_type, :identifier, :description,
                :sha256, :added_at, :chain_of_custody
            );
            """, evidence)
            conn.commit()
            return cur.lastrowid
        except Exception as e:
            logger.error(f"Error inserting evidence: {e}")
            return -1
        finally:
            conn.close()

    def get_incident_evidence(self, incident_id: int) -> List[Dict[str, Any]]:
        conn = self.get_connection()
        try:
            cur = conn.execute("""
            SELECT * FROM soc_incident_evidence WHERE incident_id = ?
            ORDER BY added_at ASC;
            """, (incident_id,))
            return [dict(r) for r in cur.fetchall()]
        except Exception as e:
            logger.error(f"Error querying incident evidence: {e}")
            return []
        finally:
            conn.close()

    # --- IOC Queries ---
    def insert_ioc(self, ioc: Dict[str, Any]) -> int:
        conn = self.get_connection()
        try:
            cur = conn.execute("""
            INSERT OR REPLACE INTO soc_iocs (
                ioc_type, value, threat_type, confidence, severity,
                source, description, mitre_technique, first_seen,
                last_seen, is_active
            ) VALUES (
                :ioc_type, :value, :threat_type, :confidence, :severity,
                :source, :description, :mitre_technique, :first_seen,
                :last_seen, :is_active
            );
            """, ioc)
            conn.commit()
            return cur.lastrowid
        except Exception as e:
            logger.error(f"Error inserting IOC: {e}")
            return -1
        finally:
            conn.close()

    def search_ioc(self, value: str) -> Optional[Dict[str, Any]]:
        conn = self.get_connection()
        try:
            cur = conn.execute("SELECT * FROM soc_iocs WHERE value = ?;", (value,))
            row = cur.fetchone()
            return dict(row) if row else None
        except Exception as e:
            logger.error(f"Error searching IOC: {e}")
            return None
        finally:
            conn.close()

    def get_all_iocs(self, limit: int = 100) -> List[Dict[str, Any]]:
        conn = self.get_connection()
        try:
            cur = conn.execute("SELECT * FROM soc_iocs ORDER BY last_seen DESC LIMIT ?;", (limit,))
            return [dict(r) for r in cur.fetchall()]
        except Exception as e:
            logger.error(f"Error querying IOCs: {e}")
            return []
        finally:
            conn.close()

    # --- Audit Log Queries ---
    def insert_audit_log(self, entry: Dict[str, Any]) -> int:
        conn = self.get_connection()
        try:
            cur = conn.execute("""
            INSERT INTO soc_audit_log (
                timestamp, action, operator, target, details_json, result
            ) VALUES (
                :timestamp, :action, :operator, :target, :details_json, :result
            );
            """, entry)
            conn.commit()
            return cur.lastrowid
        except Exception as e:
            logger.error(f"Error inserting audit log: {e}")
            return -1
        finally:
            conn.close()

    def get_audit_logs(self, limit: int = 50) -> List[Dict[str, Any]]:
        conn = self.get_connection()
        try:
            cur = conn.execute("SELECT * FROM soc_audit_log ORDER BY timestamp DESC LIMIT ?;", (limit,))
            return [dict(r) for r in cur.fetchall()]
        except Exception as e:
            logger.error(f"Error querying audit logs: {e}")
            return []
        finally:
            conn.close()

    # --- MITRE ATT&CK Summary ---
    def get_mitre_summary(self) -> Dict[str, int]:
        """Summarizes observed tactics from active alerts and events."""
        conn = self.get_connection()
        summary = {}
        try:
            cur = conn.execute("""
            SELECT mitre_tactic, COUNT(*) AS cnt FROM soc_alerts
            WHERE mitre_tactic IS NOT NULL AND status != 'RESOLVED'
            GROUP BY mitre_tactic;
            """)
            for row in cur.fetchall():
                summary[row["mitre_tactic"]] = row["cnt"]
            return summary
        except Exception as e:
            logger.error(f"Error summarizing MITRE tactics: {e}")
            return {}
        finally:
            conn.close()
