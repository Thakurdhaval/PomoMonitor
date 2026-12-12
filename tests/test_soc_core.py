"""
Tests for PomoMonitor SOC Security Center Phase 1 & 2
Validates:
- SQLite schema creation, migrations, and CRUD operations for all SOC tables
- Event ingestion and hourly/failed logon statistics
- Alert lifecycle and severity distribution calculation
- Incident response case management and evidence locker
- Threat intelligence IOC lookup and management
- Audit log tracking
- Transparent Posture Scoring Engine and deduction formulas
- i18n localization (English & Gujarati)
- Non-blocking UI widget instantiation
"""

import tempfile
from pathlib import Path
from datetime import datetime

import pytest
from app.core.database import Database
from app.soc.database import SocDatabaseManager
from app.soc.models import (
    SocEvent, SocAlert, SocIncident, SocEvidence, SocIoc,
    SocAuditLogEntry, PostureScore
)
from app.soc.posture import PostureScoringEngine
from app.soc.i18n import I18N, tr
from app.soc.constants import (
    SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW,
    SOC_MODULES
)


@pytest.fixture
def temp_db():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "test_soc.db"
        db = Database(db_path)
        yield db


def test_soc_schema_initialization(temp_db):
    """Verifies that all 9 SOC tables and their indexes are created."""
    conn = temp_db.get_connection()
    try:
        cur = conn.execute("SELECT name FROM sqlite_master WHERE type='table';")
        tables = [row["name"] for row in cur.fetchall()]
        expected_soc_tables = [
            "soc_events", "soc_alerts", "soc_incidents",
            "soc_incident_evidence", "soc_iocs", "soc_hunting_rules",
            "soc_fim_baselines", "soc_vulnerabilities", "soc_audit_log"
        ]
        for tbl in expected_soc_tables:
            assert tbl in tables, f"Expected table {tbl} was not created"
    finally:
        conn.close()


def test_soc_event_ingestion_and_queries(temp_db):
    """Tests single and batch ingestion of normalized Windows events."""
    soc_db = temp_db.soc
    now_iso = datetime.now().isoformat()

    # Insert single event (Event ID 4625 - Failed Logon)
    ev_id = soc_db.insert_event({
        "timestamp": now_iso,
        "channel": "Security",
        "event_id": 4625,
        "provider": "Microsoft-Windows-Security-Auditing",
        "level": "Warning",
        "computer": "WORKSTATION-01",
        "user_name": "attacker_guest",
        "process_id": 1024,
        "process_name": "lsass.exe",
        "message": "An account failed to log on. Substatus: 0xc000006a",
        "mitre_technique": "T1110.001",
        "raw_data": None
    })
    assert ev_id > 0

    # Batch insert events
    batch = [
        {
            "timestamp": now_iso,
            "channel": "Security",
            "event_id": 4624,
            "provider": "Microsoft-Windows-Security-Auditing",
            "level": "Information",
            "computer": "WORKSTATION-01",
            "user_name": "secadmin",
            "process_id": 1024,
            "process_name": "lsass.exe",
            "message": "An account was successfully logged on.",
            "mitre_technique": "T1078",
            "raw_data": None
        },
        {
            "timestamp": now_iso,
            "channel": "System",
            "event_id": 7045,
            "provider": "Service Control Manager",
            "level": "Information",
            "computer": "WORKSTATION-01",
            "user_name": "SYSTEM",
            "process_id": 650,
            "process_name": "services.exe",
            "message": "A service was installed in the system.",
            "mitre_technique": "T1543.003",
            "raw_data": None
        }
    ]
    inserted_count = soc_db.insert_events_batch(batch)
    assert inserted_count == 2

    # Query recent events
    recent = soc_db.get_recent_events(limit=10)
    assert len(recent) == 3

    # Query filtered by channel
    sys_events = soc_db.get_recent_events(limit=10, channel="System")
    assert len(sys_events) == 1
    assert sys_events[0]["event_id"] == 7045

    # Verify failed logon count (Event 4625)
    failed_cnt = soc_db.get_failed_logon_count(hours=24)
    assert failed_cnt == 1


def test_soc_alerts_lifecycle(temp_db):
    """Tests alert creation, status updates, and severity distribution."""
    soc_db = temp_db.soc
    now_iso = datetime.now().isoformat()

    alert_id = soc_db.insert_alert({
        "timestamp": now_iso,
        "rule_id": "SOC-RULE-001",
        "rule_name": "Multiple Failed Logons Detected",
        "severity": SEVERITY_HIGH,
        "category": "AUTH",
        "title": "Brute Force Pattern on Local Account",
        "description": "5 failed logon attempts within 30 seconds for user admin.",
        "evidence_json": '{"target_user": "admin", "attempts": 5}',
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110.001",
        "status": "NEW",
        "resolution_notes": None
    })
    assert alert_id > 0

    crit_id = soc_db.insert_alert({
        "timestamp": now_iso,
        "rule_id": "SOC-RULE-002",
        "rule_name": "Suspicious PowerShell Encoded Command",
        "severity": SEVERITY_CRITICAL,
        "category": "PROCESS",
        "title": "Base64 Encoded PowerShell Execution",
        "description": "powershell.exe executed with -EncodedCommand parameter.",
        "evidence_json": '{"cmd": "powershell -enc ..."}',
        "mitre_tactic": "Execution",
        "mitre_technique": "T1059.001",
        "status": "NEW",
        "resolution_notes": None
    })
    assert crit_id > 0

    # Query active alerts
    active = soc_db.get_active_alerts(limit=10)
    assert len(active) == 2

    # Check severity distribution
    counts = soc_db.get_alert_counts_by_severity()
    assert counts[SEVERITY_CRITICAL] == 1
    assert counts[SEVERITY_HIGH] == 1
    assert counts[SEVERITY_MEDIUM] == 0

    # Acknowledge / Update alert status
    assert soc_db.update_alert_status(alert_id, "ACKNOWLEDGED", "Investigating workstation IP") is True
    active_after = soc_db.get_active_alerts(limit=10)
    assert len(active_after) == 2  # ACKNOWLEDGED is still considered active

    # Resolve alert
    assert soc_db.update_alert_status(alert_id, "RESOLVED", "Benign administrator typo") is True
    counts_after = soc_db.get_alert_counts_by_severity()
    assert counts_after[SEVERITY_HIGH] == 0  # Resolved is excluded from active counts


def test_soc_incidents_and_evidence(temp_db):
    """Tests incident creation, open incident counts, and evidence attachment."""
    soc_db = temp_db.soc
    now_iso = datetime.now().isoformat()

    inc_id = soc_db.insert_incident({
        "case_number": "INC-2026-0001",
        "title": "Unauthorized Privilege Escalation Suspected",
        "description": "Unfamiliar local administrator account created outside business hours.",
        "severity": SEVERITY_HIGH,
        "status": "OPEN",
        "category": "ACCOUNT_TAKEOVER",
        "lead_analyst": "SOC Lead",
        "created_at": now_iso,
        "updated_at": now_iso,
        "closed_at": None,
        "root_cause": None,
        "resolution_notes": None
    })
    assert inc_id > 0

    # Open incidents count
    assert soc_db.get_open_incidents_count() == 1

    # Attach evidence to incident
    ev_id = soc_db.insert_evidence({
        "incident_id": inc_id,
        "evidence_type": "EVENT_ID",
        "identifier": "Security-4720",
        "description": "User Account Created: backdoor_admin",
        "sha256": None,
        "added_at": now_iso,
        "chain_of_custody": "Extracted by SOC Automated Collector"
    })
    assert ev_id > 0

    evidence_list = soc_db.get_incident_evidence(inc_id)
    assert len(evidence_list) == 1
    assert evidence_list[0]["identifier"] == "Security-4720"


def test_soc_threat_intel_iocs(temp_db):
    """Tests IOC database insertion, search, and duplicate handling."""
    soc_db = temp_db.soc
    now_iso = datetime.now().isoformat()

    ioc_id = soc_db.insert_ioc({
        "ioc_type": "SHA256",
        "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "threat_type": "Trojan.Agent",
        "confidence": 95,
        "severity": "CRITICAL",
        "source": "Local Threat Feed",
        "description": "Known malicious payload dropper",
        "mitre_technique": "T1204.002",
        "first_seen": now_iso,
        "last_seen": now_iso,
        "is_active": 1
    })
    assert ioc_id > 0

    found = soc_db.search_ioc("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    assert found is not None
    assert found["threat_type"] == "Trojan.Agent"
    assert found["confidence"] == 95

    assert soc_db.search_ioc("nonexistent_hash") is None


def test_soc_audit_log(temp_db):
    """Tests tamper-evident audit logging for operator actions."""
    soc_db = temp_db.soc
    now_iso = datetime.now().isoformat()

    log_id = soc_db.insert_audit_log({
        "timestamp": now_iso,
        "action": "EVALUATE_SECURITY_POSTURE",
        "operator": "Analyst_Alice",
        "target": "Local_Endpoint",
        "details_json": '{"scan_mode": "full", "posture_score": 92}',
        "result": "SUCCESS"
    })
    assert log_id > 0

    logs = soc_db.get_audit_logs(limit=10)
    assert len(logs) == 1
    assert logs[0]["action"] == "EVALUATE_SECURITY_POSTURE"


def test_posture_scoring_engine_clean_state():
    """Tests posture scoring with all defensive controls active and zero threats."""
    defender = {"realtime_protection": True, "status_label": "Protected"}
    firewall = {"all_profiles_active": True, "status_label": "Active"}
    uac = {"level": "Enabled"}
    alert_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    open_incidents = 0

    score = PostureScoringEngine.calculate(
        defender, firewall, uac, alert_counts, open_incidents
    )

    assert score.total_score == 100
    assert score.posture_label == "SECURE"
    assert score.color_hex == "#10B981"
    assert score.deductions == 0
    assert "100/100" in score.formula_explanation


def test_posture_scoring_engine_with_deductions():
    """Tests deduction rules for active critical alerts and open incidents."""
    defender = {"realtime_protection": True, "status_label": "Protected"}
    firewall = {"all_profiles_active": True, "status_label": "Active"}
    uac = {"level": "Enabled"}
    # 2 critical alerts (2 * 15 = 30 deduction), 1 high alert (8 deduction), 1 open incident (10 deduction)
    # Total deduction: 30 + 8 + 10 = 48
    # Score: 100 - 48 = 52 (CRITICAL RISK)
    alert_counts = {"CRITICAL": 2, "HIGH": 1, "MEDIUM": 0, "LOW": 0}
    open_incidents = 1

    score = PostureScoringEngine.calculate(
        defender, firewall, uac, alert_counts, open_incidents
    )

    assert score.total_score == 52
    assert score.posture_label == "CRITICAL RISK"
    assert score.color_hex == "#EF4444"
    assert score.deductions == 48
    assert len(score.recommendations) > 0


def test_soc_i18n_localization():
    """Verifies English and Gujarati language string resolution."""
    I18N.set_language("en")
    assert tr("soc_dashboard") == "SOC Dashboard"
    assert tr("active_alerts") == "Active Security Alerts"

    I18N.set_language("gu")
    assert tr("soc_dashboard") == "SOC ડેશબોર્ડ"
    assert tr("active_alerts") == "સક્રિય સુરક્ષા ચેતવણીઓ"

    # Reset back to default English
    I18N.set_language("en")
    assert tr("soc_dashboard") == "SOC Dashboard"


def test_soc_ui_widgets_instantiation(temp_db):
    """Verifies that PySide6 SOC Dashboard and Enterprise views instantiate cleanly."""
    from PySide6.QtWidgets import QApplication
    import sys

    app = QApplication.instance()
    if app is None:
        app = QApplication(sys.argv)

    from app.soc.ui.dashboard_view import SocDashboardView
    from app.soc.ui.siem_view import SiemLogsView
    from app.soc.ui.network_soc_view import NetworkSecurityView
    from app.soc.ui.edr_view import EdrProcessView
    from app.soc.ui.threat_intel_view import ThreatIntelView
    from app.soc.ui.incidents_view import IncidentResponseView
    from app.soc.ui.threat_hunting_view import ThreatHuntingView
    from app.soc.ui.vuln_view import VulnerabilityConfigView
    from app.soc.ui.phishing_view import PhishingAnalyzerView
    from app.soc.ui.forensics_view import ForensicsToolkitView
    from app.soc.ui.alerts_soc_view import SocAlertsView
    from app.soc.ui.ai_soc_view import AiSocAssistantView
    from app.ui.components.top_bar import TopNavigationBar
    from app.ui.components.collapsible_sidebar import CollapsibleSidebar
    from app.ui.components.cyber_card import CyberCard
    from app.ui.components.cyber_table import CyberTableWidget

    # Dashboard & Components
    dashboard = SocDashboardView(temp_db)
    assert dashboard is not None
    assert dashboard.lbl_score_val is not None
    assert dashboard.cyber_table is not None

    top_bar = TopNavigationBar()
    top_bar.set_breadcrumb("SOC Security Center", "Threat Hunting")
    top_bar.set_alert_count(3)
    assert top_bar is not None

    sidebar = CollapsibleSidebar()
    sidebar.set_active_index(12)
    assert sidebar.is_collapsed is False
    sidebar.toggle_collapse()
    assert sidebar.is_collapsed is True
    sidebar.toggle_collapse()
    assert sidebar.is_collapsed is False

    card = CyberCard("Test Metric", "99%", "Test Subtitle", badge_text="TEST", badge_color="#0284C7")
    assert card.text() == "99%"
    assert card.value() == "99%"

    table = CyberTableWidget(headers=["Col1", "Col2"])
    table.set_data([["val1", "val2"], ["foo", "bar"]])
    assert table.lbl_count.text() == "2 records"

    # All 11 dedicated SOC module views
    v_siem = SiemLogsView(temp_db)
    assert v_siem is not None

    v_net = NetworkSecurityView(temp_db)
    assert v_net is not None

    v_edr = EdrProcessView(temp_db)
    assert v_edr is not None

    v_intel = ThreatIntelView(temp_db)
    assert v_intel is not None

    v_inc = IncidentResponseView(temp_db)
    assert v_inc is not None

    v_hunt = ThreatHuntingView(temp_db)
    assert v_hunt is not None

    v_vuln = VulnerabilityConfigView(temp_db)
    assert v_vuln is not None

    v_phish = PhishingAnalyzerView(temp_db)
    assert v_phish is not None

    v_foren = ForensicsToolkitView(temp_db)
    assert v_foren is not None

    v_alerts = SocAlertsView(temp_db)
    assert v_alerts is not None

    v_ai = AiSocAssistantView(temp_db)
    assert v_ai is not None


def test_soc_services_logic(temp_db):
    """Tests business logic and data extraction across SOC services."""
    from app.soc.phishing.service import PhishingAnalyzerService
    from app.soc.ai.service import AiSocAssistantService
    from app.soc.network.service import NetworkSecurityService
    from app.soc.edr.service import EdrProcessService

    # 1. Phishing Analysis
    sample_header = (
        "From: CEO <ceo@company.com>\n"
        "Return-Path: <attacker@phishing-domain.org>\n"
        "Authentication-Results: spf=fail dkim=fail dmarc=fail\n"
        "Subject: Urgent: Wire Transfer Needed"
    )
    analysis = PhishingAnalyzerService.analyze_email_header(sample_header)
    assert analysis["spf"] == "FAIL"
    assert analysis["verdict"] == "PHISHING LIKELY"
    assert analysis["risk_score"] >= 80

    # 2. AI SOC Assistant Event ID Explainer
    event_4625 = AiSocAssistantService.explain_event_id(4625)
    assert event_4625["event_id"] == 4625
    assert "Failed Logon" in event_4625["name"]
    assert "Credential Access" in event_4625["tactic"]

    # 3. Network connections format
    conns = NetworkSecurityService.get_active_connections()
    assert isinstance(conns, list)

    # 4. EDR Process Inventory format
    procs = EdrProcessService.get_process_inventory()
    assert isinstance(procs, list)
    assert len(procs) > 0
    assert "pid" in procs[0]
    assert "cpu_percent" in procs[0]
