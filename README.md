# 🛡️ PomoMonitor
### By Pomegranate Technology

**Smart Laptop Health Monitoring & Enterprise SOC Security Center for Windows**

[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011-0078D6?style=for-the-badge&logo=windows&logoColor=white)](https://www.microsoft.com/windows)
[![GUI](https://img.shields.io/badge/GUI-PySide6-41CD52?style=for-the-badge&logo=qt&logoColor=white)](https://doc.qt.io/qtforpython-6/)
[![Database](https://img.shields.io/badge/Database-SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

---

## 📌 Overview

**PomoMonitor** is a Windows desktop application developed by **Pomegranate Technology** to combine system health monitoring and defensive cybersecurity analysis in one unified platform.

It is designed for users, IT professionals, system administrators, cybersecurity learners, and Security Operations Center (SOC) analysts who need visibility into their system's performance and security posture.

PomoMonitor brings together two major capabilities:

- **Laptop Health Monitoring:** Monitor CPU, memory, storage, battery, network, processes, startup applications, and Windows security configuration.
- **SOC Security Center:** Explore security events, audit network connections, investigate processes, manage indicators of compromise, and organize security incidents.

The application follows a local-first approach, with transparent monitoring and defensive security workflows.

## 🎯 Project Objectives

- Provide real-time system health visibility.
- Identify unusual system resource usage.
- Help users review Windows security configurations.
- Provide a centralized interface for defensive SOC activities.
- Support security event investigation and incident documentation.
- Generate useful system health and security reports.
- Make technical system and security information easier to understand.

---

## 🚀 Key Features

### 1. Laptop Health Monitoring

| Module | Capabilities |
|---|---|
| Overview Dashboard | System summary, CPU/RAM status, live charts |
| CPU Monitoring | Usage, frequency, core information |
| Memory Monitoring | RAM usage, available memory, swap information |
| Storage Monitoring | Disk capacity, used space, free space |
| Battery Monitoring | Battery percentage, power status, estimated runtime |
| Network Monitoring | Network adapters, IP addresses, throughput |
| Process Manager | Running processes, CPU/RAM consumption, executable paths |
| Startup Applications | Review startup entries |
| Windows Security | Defender, Firewall, UAC and security status |
| System Alerts | Historical alerts and acknowledgement |
| Health Reports | PDF reports and CSV exports |
| Settings | Monitoring interval, retention, theme and startup options |

### 2. SOC Security Center

| Module | Capabilities |
|---|---|
| SOC Dashboard | Security posture, event trends and alert summaries |
| SIEM Event Logs | Windows Security, System and Application logs |
| Network Security | Active TCP/UDP connections and listening ports |
| EDR & Process Analysis | Process hierarchy and executable inspection |
| Threat Intelligence / IOC | File hashing and local IOC matching |
| Incident Response | Incident cases, evidence and investigation notes |
| Threat Hunting | MITRE ATT&CK tactic navigation and telemetry queries |
| Vulnerability & Configuration | Installed software and configuration review |
| Phishing Analyzer | Email headers, SPF, DKIM, DMARC and URL inspection |
| Forensics Toolkit | File hashing and folder integrity checks |
| Alert Inbox | Alert triage and lifecycle management |
| AI SOC Assistant | Defensive event explanations and investigation assistance |

*Feature availability and functionality depend on the implemented application version and the permissions and data available on the Windows system.*

---

## 🏗️ System Architecture

```text
                    PomoMonitor
                         |
             +-----------+-----------+
             |                       |
       Laptop Health            SOC Security
        Monitoring                Center
             |                       |
      +------+------+        +-------+-------+
      |      |      |        |       |       |
     CPU    RAM  Storage    SIEM    EDR     IOC
      |      |      |        |       |       |
   Battery Network Processes  Network Incident
      |      |      |        |       |       |
      +------+------+        +-------+-------+
             |                       |
             +-----------+-----------+
                         |
                  Core Services
                         |
             +-----------+-----------+
             |           |           |
          Database   Rules Engine   AI Advisor
             |           |           |
             +-----------+-----------+
                         |
                    Desktop UI
                         |
                 Reports & Alerts
```

### Project Directory Structure

```text
PomoMonitor/
│
├── app/
│   ├── config.py
│   ├── constants.py
│   │
│   ├── core/
│   │   ├── collector.py
│   │   ├── database.py
│   │   ├── rules_engine.py
│   │   ├── ai_advisor.py
│   │   └── security_audit.py
│   │
│   ├── soc/
│   │   ├── constants.py
│   │   ├── models.py
│   │   ├── database.py
│   │   ├── posture.py
│   │   ├── i18n.py
│   │   ├── logs/
│   │   ├── network/
│   │   ├── edr/
│   │   ├── ioc/
│   │   ├── incidents/
│   │   ├── hunting/
│   │   ├── vulnerabilities/
│   │   ├── phishing/
│   │   ├── forensics/
│   │   ├── alerts/
│   │   ├── ai/
│   │   └── ui/
│   │
│   ├── ui/
│   │   ├── main_window.py
│   │   ├── theme.py
│   │   ├── components/
│   │   └── views/
│   │
│   ├── reports/
│   │   ├── pdf_generator.py
│   │   └── csv_exporter.py
│   │
│   └── utils/
│       ├── logger.py
│       └── win_startup.py
│
├── build/
│   └── build_exe.py
│
├── tests/
│
├── run.py
├── requirements.txt
├── .gitignore
├── LICENSE
└── README.md
```

*The directory tree represents the intended project organization. Actual files may vary by release.*

---

## 💻 Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application development |
| PySide6 / Qt | Desktop graphical user interface |
| psutil | System and process monitoring |
| SQLite | Local database storage |
| PyQtGraph | Real-time monitoring charts |
| Windows Management Instrumentation (WMI) / CIM | Windows system information |
| ReportLab | PDF report generation |
| Pandas | Data processing and CSV operations |
| PyInstaller | Windows executable packaging |
| Pytest | Automated testing |

---

## ⚙️ Installation & Setup

### Prerequisites

- Windows 10 or Windows 11.
- Python 3.11 or newer.
- Git (optional, for cloning).
- Internet connection for installing dependencies.

### 1. Clone the Repository

```powershell
git clone https://github.com/Thakurdhaval/PomoMonitor.git
```

### 2. Navigate to Project Directory

```powershell
cd PomoMonitor
```

### 3. Create a Virtual Environment

```powershell
python -m venv .venv
```

### 4. Activate Virtual Environment

```powershell
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks script execution, use Command Prompt activation instead:

```cmd
.venv\Scripts\activate.bat
```

### 5. Install Dependencies

```powershell
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### 6. Run PomoMonitor

```powershell
python run.py
```

For background system tray mode, if supported by the current application version:

```powershell
python run.py --minimized
```

---

## 🧪 Testing

Run the automated test suite:

```powershell
python -m pytest tests -v
```

Run a specific test file:

```powershell
python -m pytest tests/test_example.py -v
```

*Test results should be verified against the current repository before describing a release as fully passing.*

---

## 📦 Build Windows Executable

PomoMonitor can be packaged as a standalone Windows application using PyInstaller.

Run:

```powershell
python build/build_exe.py
```

Expected output location, depending on the build configuration:

```text
dist/
└── PomoMonitor/
    └── PomoMonitor.exe
```

---

## 🔐 Privacy & Security

PomoMonitor is designed around defensive security and transparent system monitoring.

- **Local-First Design:** System information and application data are intended to remain on the local device.
- **No Keylogging:** The application is not designed to record keyboard input.
- **No Stealth Monitoring:** Monitoring activities are intended to be visible to the user.
- **Least Privilege:** Standard monitoring should work without unnecessary administrator permissions.
- **Read-Only Auditing:** Security configuration checks are designed to avoid modifying Windows security settings.
- **Transparent Analysis:** Alerts should explain the observed evidence instead of automatically treating every unusual process as malware.
- **User-Controlled Actions:** Sensitive actions, such as terminating a process, should require user confirmation.

**Important:** Some Windows security information may require elevated permissions. PomoMonitor is a defensive monitoring and analysis tool, not a replacement for a professional SIEM or EDR platform.

---

## 🛣️ Development Roadmap

- [x] Core project structure
- [x] Laptop monitoring modules (as implemented)
- [x] SOC subsystem structure (as implemented)
- [ ] Complete integration testing across all modules
- [ ] Improve SOC detection and investigation workflows
- [ ] Expand threat intelligence capabilities
- [ ] Improve AI-assisted event explanations
- [ ] Improve PDF and CSV reporting
- [ ] Optimize memory and CPU usage
- [ ] Build and validate Windows installer
- [ ] Prepare stable production release

---

## 👨‍💻 Developer

**Dhaval Thakur**
Founder / Developer — **Pomegranate Technology**

🌐 Website: https://pometech-in.vercel.app/
💻 GitHub: https://github.com/Thakurdhaval
🔗 LinkedIn: https://www.linkedin.com/in/dhaval-pandor/

### About Pomegranate Technology

Pomegranate Technology focuses on building practical technology solutions, software applications, automation tools, and digital services.

**Innovate • Transform • Grow**

---

## 🤝 Contributing

Contributions, suggestions, and bug reports are welcome.

1. Fork the repository.
2. Create a feature branch.
3. Implement your changes.
4. Test your changes.
5. Submit a Pull Request with a clear description.

---

## ⚠️ Disclaimer

PomoMonitor is intended for legitimate system administration, defensive cybersecurity monitoring, education, and authorized security analysis.

Users are responsible for ensuring that all monitoring and investigation activities comply with applicable laws, organizational policies, and system-owner authorization.

---

## 📄 License

This project is distributed under the MIT License, subject to the terms in the repository's `LICENSE` file.

---

<p align="center">
  <b>Built with ❤️ by Pomegranate Technology</b><br>
  <i>Innovate • Transform • Grow</i>
</p>