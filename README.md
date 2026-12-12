# PomoMonitor by Pomegranate Technology
> **Smart Laptop Health & Enterprise SOC Security Center for Windows 11**

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Platform Windows 11](https://img.shields.io/badge/platform-Windows%2011-0078D6.svg)](https://microsoft.com/windows)
[![License MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

---

## 1. Overview & Objective
**PomoMonitor** is a professional, local-first Windows 11 desktop application developed by **Pomegranate Technology**. It combines comprehensive laptop hardware health diagnostics with an enterprise-grade **SOC Security Center** inspired by modern SIEM, EDR, and threat intelligence platforms.

It operates seamlessly in two user-controlled modes:
1. **Interactive SOC & Dashboard Mode:** High-fidelity enterprise cybersecurity dark theme with collapsible sidebar, top navigation bar, live telemetry status pill, PyQtGraph charts, sortable data tables, and 24 functional diagnostic modules.
2. **Background Tray Mode:** Low-overhead worker thread logging metrics to SQLite in WAL mode, evaluating threshold anomalies, and triggering Windows notifications.

---

## 2. Architecture & Modules
```
PomoMonitor/
├── app/
│   ├── config.py              # Configuration manager & persistence (%LOCALAPPDATA%/PomoMonitor)
│   ├── constants.py           # Design tokens, theme palettes, and default alert thresholds
│   ├── core/
│   │   ├── collector.py       # Metrics collector thread (QThread, psutil, WMI CIM, power)
│   │   ├── database.py        # SQLite storage (WAL mode, batched writes, retention pruning)
│   │   ├── rules_engine.py    # Local deterministic rule-based anomaly detection
│   │   ├── ai_advisor.py      # Explainable AI recommendations (confidence, evidence, limitations)
│   │   └── security_audit.py  # Read-only Defender, Firewall, UAC & Event Viewer queries
│   ├── soc/                   # SOC Security Center Subsystem
│   │   ├── constants.py       # Module definitions, MITRE tactics, severities, posture weights
│   │   ├── models.py          # Typed dataclasses (events, alerts, incidents, evidence, IOCs)
│   │   ├── database.py        # SocDatabaseManager (9 normalized SOC tables & indices)
│   │   ├── posture.py         # PostureScoringEngine (transparent mathematical scoring)
│   │   ├── i18n.py            # Localization engine (English & Gujarati ready)
│   │   ├── logs/              # SIEM Windows Event Log ingestion service
│   │   ├── network/           # Socket & network connection security analyzer
│   │   ├── edr/               # Process hierarchy, LOLBin & persistence analyzer
│   │   ├── ioc/               # Cryptographic file hashing & threat intel matcher
│   │   ├── incidents/         # Case management & chain-of-custody service
│   │   ├── hunting/           # Proactive telemetry hunting & MITRE matrix service
│   │   ├── vulnerabilities/   # Registry installed software & configuration hardening
│   │   ├── phishing/          # Email header, SPF/DKIM/DMARC & safe URL analyzer
│   │   ├── forensics/         # Multi-hash acquisition & folder integrity toolkit
│   │   ├── alerts/            # Central alert triage & lifecycle service
│   │   ├── ai/                # Local offline AI SOC Assistant & Event ID explainer
│   │   └── ui/                # Dedicated enterprise PySide6 views for all 12 SOC modules
│   ├── ui/
│   │   ├── main_window.py     # Application shell with collapsible sidebar & top navigation bar
│   │   ├── theme.py           # Enterprise cybersecurity deep navy/charcoal styling system
│   │   ├── components/        # CyberCard, CyberTableWidget, TopBar, Sidebar, RealtimePlot, Toast
│   │   └── views/             # 12 Laptop Health views
│   ├── reports/
│   │   ├── pdf_generator.py   # ReportLab branded PDF generator with health score & charts
│   │   └── csv_exporter.py    # CSV export for raw time-series metrics & alerts
│   └── utils/
│       ├── logger.py          # Rotating file & console logging
│       └── win_startup.py     # Registry-based Windows startup integration (user-confirmed)
├── build/
│   └── build_exe.py           # Reproducible PyInstaller build script
├── tests/                     # Comprehensive pytest test suite (21 test cases)
├── run.py                     # Main application entry point
├── requirements.txt           # Pinned production dependencies
└── README.md
```

### Complete 24 Functional Modules (12 Laptop Health + 12 SOC Security Center)
#### Laptop Health Monitoring:
1. **Overview:** Balanced 6-card vitals grid, live CPU/RAM PyQtGraph charts, and system specs strip.
2. **CPU:** Frequency, logical & physical core topology, load history, and per-core progress bars.
3. **Memory:** Used/available/committed RAM, pagefile/swap usage, and historical memory plots.
4. **Storage:** Drive volume capacity, free space, read/write throughput rates, and NVMe indicators.
5. **Battery:** Live charge level, AC/DC status, estimated runtime, and power wear guidance.
6. **Network:** Active adapter summaries (IP, link speed, state) and throughput without packet payload sniffing.
7. **Processes:** Live process table, CPU/RAM usage, executable path, filter box, and user-confirmed safe termination.
8. **Startup Apps:** Read-only inventory of autorun registry keys with guidance.
9. **Windows Security:** Read-only Defender, Firewall, and UAC status with Event Viewer error/warning summaries.
10. **System Alerts:** Historical alert log with acknowledge and clear actions.
11. **Health Reports:** Export diagnostic PDF health summaries and historical CSV datasets.
12. **Settings:** Sample interval, data retention, close-to-tray, and theme configuration.

#### SOC Security Center:
13. **SOC Dashboard:** Executive Security Posture Score (0-100), baseline controls matrix, 24h event trend plot, severity distribution bars, and ingested telemetry feed.
14. **SIEM Event Logs:** Windows Security, System, and Application log explorer with channel selector, Event ID search, and raw XML detail inspector.
15. **Network Security:** Real active TCP/UDP socket auditor, listening port forensics, and remote IP risk indicators.
16. **EDR & Processes:** Process parent-child tree, executable path auditing, LOLBin indicators, and safe process termination.
17. **Threat Intelligence / IOC:** Multi-algorithm file hasher (SHA256, SHA1, MD5), local IOC database, and catalog editor.
18. **Incident Response:** Case management (INC-YYYY-XXXX), status lifecycle, evidence locker with chain-of-custody, and investigation timeline notes.
19. **Threat Hunting:** Visual 14-tactic MITRE ATT&CK matrix navigator and proactive telemetry sweep query engine.
20. **Vuln & Config:** Installed software registry audit, application version baseline, and Windows hardening review.
21. **Phishing Analyzer:** RFC-822 email header parser, SPF/DKIM/DMARC authentication verification, sender mismatch detection, and safe URL extractor.
22. **Forensics Toolkit:** Cryptographic file acquisition (SHA256/SHA1/MD5), batch folder integrity sweep, and tamper-evident audit logging.
23. **Alert Inbox:** Central defensive alert management with bulk acknowledge, investigate, and resolve workflows.
24. **AI SOC Assistant:** Local offline defensive reasoning assistant, interactive Windows Event ID dictionary lookup, and automated incident assessments.
10. **Alerts:** Threshold violations, severity indicators, and acknowledge/clear controls.
11. **Reports:** Export branded daily/weekly/monthly PDF reports and raw CSV metric dumps.
12. **Settings:** Configurable sample interval, retention policy, dark/light themes, and startup options.

---

## 3. Privacy & Cybersecurity Principles
- **Local-First:** 100% of telemetry and logs remain on your device.
- **Zero Stealth Telemetry:** No secret tracking, telemetry uploads, or keystroke recording.
- **Least Privilege:** Operates without requiring elevated Administrator rights for standard telemetry.
- **Safe Process Auditing:** Never flags processes as malware based on name alone; explains observations with transparent confidence ratings.

---

## 4. Setup & Running in PowerShell

### Prerequisites
- Windows 11 (or Windows 10 build 19041+)
- Python 3.11+ installed

### Step 1: Clone or Navigate to Directory
```powershell
cd D:\ALL_IN_ONE\Project\PomoMonitor
```

### Step 2: Install Dependencies
```powershell
python -m pip install -r requirements.txt
```

### Step 3: Launch Application
```powershell
# Interactive GUI mode
python run.py

# Launch directly into background system tray
python run.py --minimized
```

---

## 5. Running the Automated Test Suite
Run the 100% passing test suite:
```powershell
python -m pytest tests -v
```

---

## 6. Building Standalone Windows Executable (.EXE)
PomoMonitor includes a one-command build script powered by PyInstaller:
```powershell
python build\build_exe.py
```
The compiled, standalone portable distribution will be output to:
```
dist\PomoMonitor\PomoMonitor.exe
```

---

## 7. Troubleshooting Guide
- **PermissionError on Startup Apps or Defender:** On corporate Windows laptops with Group Policy restrictions, some PowerShell CIM queries may be restricted. PomoMonitor detects this and falls back to standard protected states gracefully.
- **High CPU Notice on First Launch:** The first sampling interval establishes baseline CPU counters with `psutil.cpu_percent(interval=None)`. Subsequent intervals report precise utilization.
- **Temperature Display Unavailable:** Motherboard thermal sensors on Windows require vendor-specific kernel ACPI drivers. When unavailable, PomoMonitor shows a clear diagnostic limitation note without crashing.

---
© 2026 Pomegranate Technology. All rights reserved.
