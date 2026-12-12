"""
PomoMonitor SOC Security Center Constants
Brand: Pomegranate Technology
Architecture: Local-First Defensive Security & Incident Response Platform
"""

# SOC Module Definitions
SOC_MODULE_DASHBOARD = "soc_dashboard"
SOC_MODULE_SIEM = "soc_siem"
SOC_MODULE_NETWORK = "soc_network"
SOC_MODULE_EDR = "soc_edr"
SOC_MODULE_IOC = "soc_ioc"
SOC_MODULE_INCIDENTS = "soc_incidents"
SOC_MODULE_HUNTING = "soc_hunting"
SOC_MODULE_VULN = "soc_vuln"
SOC_MODULE_PHISHING = "soc_phishing"
SOC_MODULE_FORENSICS = "soc_forensics"
SOC_MODULE_ALERTS = "soc_alerts"
SOC_MODULE_AI = "soc_ai"

SOC_MODULES = [
    {
        "id": SOC_MODULE_DASHBOARD,
        "name": "SOC Dashboard",
        "icon": "🛡️",
        "phase": 2,
        "desc": "Central security posture, threat trends, MITRE matrix, and incident summary."
    },
    {
        "id": SOC_MODULE_SIEM,
        "name": "SIEM / Event Logs",
        "icon": "📜",
        "phase": 3,
        "desc": "Windows Event Log ingest, correlation, authentication & lockout auditing."
    },
    {
        "id": SOC_MODULE_NETWORK,
        "name": "Network Security",
        "icon": "🌐",
        "phase": 4,
        "desc": "Active TCP/UDP connections, listening ports, adapter forensics & DNS telemetry."
    },
    {
        "id": SOC_MODULE_EDR,
        "name": "EDR & Processes",
        "icon": "🔍",
        "phase": 4,
        "desc": "Process tree, parent-child tracking, signature verification & FIM baselines."
    },
    {
        "id": SOC_MODULE_IOC,
        "name": "Threat Intel / IOC",
        "icon": "🎯",
        "phase": 5,
        "desc": "SHA256, IP, Domain IOC database, MITRE technique mapping & reputation."
    },
    {
        "id": SOC_MODULE_INCIDENTS,
        "name": "Incident Response",
        "icon": "🚨",
        "phase": 6,
        "desc": "Case management, evidence locker, investigation timeline & PDF reports."
    },
    {
        "id": SOC_MODULE_HUNTING,
        "name": "Threat Hunting",
        "icon": "🏹",
        "phase": 6,
        "desc": "MITRE ATT&CK Navigator matrix, Sigma rule builder & telemetry sweeps."
    },
    {
        "id": SOC_MODULE_VULN,
        "name": "Vuln & Config",
        "icon": "🛡️",
        "phase": 7,
        "desc": "Installed software CVE audit, patch status, Defender/Firewall hardening."
    },
    {
        "id": SOC_MODULE_PHISHING,
        "name": "Phishing Analyzer",
        "icon": "🎣",
        "phase": 7,
        "desc": "Email header, SPF/DKIM/DMARC validator, link & attachment evaluator."
    },
    {
        "id": SOC_MODULE_FORENSICS,
        "name": "Forensics Toolkit",
        "icon": "🔬",
        "phase": 7,
        "desc": "Cryptographic file hashing, timelining, read-only acquisition & YARA scanner."
    },
    {
        "id": SOC_MODULE_ALERTS,
        "name": "Alert Inbox",
        "icon": "🔔",
        "phase": 3,
        "desc": "Central triage inbox, deduplication, correlation & analyst acknowledgment."
    },
    {
        "id": SOC_MODULE_AI,
        "name": "AI SOC Assistant",
        "icon": "🤖",
        "phase": 8,
        "desc": "Defensive guidance, Event ID explainer, MITRE mapping & gap analysis."
    },
]

# Severity Levels & UI Colors
SEVERITY_CRITICAL = "CRITICAL"
SEVERITY_HIGH = "HIGH"
SEVERITY_MEDIUM = "MEDIUM"
SEVERITY_LOW = "LOW"
SEVERITY_INFORMATIONAL = "INFORMATIONAL"

SEVERITY_COLORS = {
    SEVERITY_CRITICAL: "#EF4444",      # Crimson / Red
    SEVERITY_HIGH: "#F97316",          # Orange
    SEVERITY_MEDIUM: "#F59E0B",        # Amber
    SEVERITY_LOW: "#3B82F6",           # Blue
    SEVERITY_INFORMATIONAL: "#10B981", # Green / Teal
}

# Incident Statuses
INCIDENT_STATUS_OPEN = "OPEN"
INCIDENT_STATUS_IN_PROGRESS = "IN_PROGRESS"
INCIDENT_STATUS_CONTAINED = "CONTAINED"
INCIDENT_STATUS_CLOSED = "CLOSED"

# Alert Statuses
ALERT_STATUS_NEW = "NEW"
ALERT_STATUS_ACKNOWLEDGED = "ACKNOWLEDGED"
ALERT_STATUS_INVESTIGATING = "INVESTIGATING"
ALERT_STATUS_RESOLVED = "RESOLVED"
ALERT_STATUS_DISMISSED = "DISMISSED"

# MITRE ATT&CK Tactics
MITRE_TACTICS = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]

# Transparent Posture Score Weights (Total Base: 100)
POSTURE_WEIGHT_DEFENDER = 30
POSTURE_WEIGHT_FIREWALL = 20
POSTURE_WEIGHT_UAC = 15
POSTURE_WEIGHT_PATCHING = 15
POSTURE_WEIGHT_BASELINE = 20

# Deductions for Active Threats
DEDUCTION_CRITICAL_ALERT = 15  # Max capped at 30
DEDUCTION_HIGH_ALERT = 8       # Max capped at 24
DEDUCTION_MED_ALERT = 3        # Max capped at 12
DEDUCTION_OPEN_INCIDENT = 10   # Max capped at 20

# Common Windows Security Event IDs
COMMON_EVENT_IDS = {
    4624: {"name": "Successful Logon", "cat": "Logon/Logoff", "tactic": "Initial Access"},
    4625: {"name": "Failed Logon", "cat": "Logon/Logoff", "tactic": "Credential Access"},
    4672: {"name": "Special Privileges Assigned", "cat": "Privilege Use", "tactic": "Privilege Escalation"},
    4688: {"name": "A New Process has Been Created", "cat": "Process Tracking", "tactic": "Execution"},
    4697: {"name": "A Service was Installed in the System", "cat": "System Integrity", "tactic": "Persistence"},
    4698: {"name": "A Scheduled Task was Created", "cat": "Task Scheduler", "tactic": "Persistence"},
    4720: {"name": "A User Account was Created", "cat": "Account Management", "tactic": "Persistence"},
    4728: {"name": "A Member was Added to a Security Group", "cat": "Account Management", "tactic": "Privilege Escalation"},
    4740: {"name": "A User Account was Locked Out", "cat": "Account Management", "tactic": "Credential Access"},
    7045: {"name": "Service Control Manager: Service Installed", "cat": "System", "tactic": "Persistence"},
    1116: {"name": "Windows Defender Detected Malware", "cat": "Antivirus", "tactic": "Execution"},
    1117: {"name": "Windows Defender Took Action on Malware", "cat": "Antivirus", "tactic": "Defense Evasion"},
}
