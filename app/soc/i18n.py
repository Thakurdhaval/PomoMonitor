"""
PomoMonitor SOC Internationalization (i18n) Engine
Architecture ready for Gujarati (gu) and English (en) localization.
"""

from typing import Dict, Any

TRANSLATIONS: Dict[str, Dict[str, str]] = {
    "en": {
        "soc_title": "SOC Security Center",
        "soc_subtitle": "Defensive Security & Incident Response",
        "soc_dashboard": "SOC Dashboard",
        "soc_siem": "SIEM / Event Logs",
        "soc_network": "Network Security",
        "soc_edr": "EDR & Processes",
        "soc_ioc": "Threat Intel / IOC",
        "soc_incidents": "Incident Response",
        "soc_hunting": "Threat Hunting",
        "soc_vuln": "Vuln & Config",
        "soc_phishing": "Phishing Analyzer",
        "soc_forensics": "Forensics Toolkit",
        "soc_alerts": "Alert Inbox",
        "soc_ai": "AI SOC Assistant",
        "posture_score": "Security Posture Score",
        "posture_secure": "Secure Endpoint",
        "posture_elevated": "Elevated Risk",
        "posture_critical": "Critical Risk",
        "active_alerts": "Active Security Alerts",
        "open_incidents": "Open Incidents",
        "failed_logins": "Failed Logins (24h)",
        "mitre_matrix": "MITRE ATT&CK Matrix",
        "refresh_posture": "Re-evaluate Posture",
        "category_laptop": "Laptop Health",
        "category_soc": "SOC Security Center",
    },
    "gu": {
        "soc_title": "SOC સુરક્ષા કેન્દ્ર",
        "soc_subtitle": "સંરક્ષણાત્મક સુરક્ષા અને ઘટના પ્રતિભાવ",
        "soc_dashboard": "SOC ડેશબોર્ડ",
        "soc_siem": "SIEM / ઇવેન્ટ લોગ્સ",
        "soc_network": "નેટવર્ક સુરક્ષા",
        "soc_edr": "EDR અને પ્રક્રિયાઓ",
        "soc_ioc": "થ્રેટ ઇન્ટેલ / IOC",
        "soc_incidents": "ઘટના પ્રતિભાવ (Incident Response)",
        "soc_hunting": "થ્રેટ હન્ટિંગ",
        "soc_vuln": "નબળાઈ અને કન્ફિગરેશન (Vuln & Config)",
        "soc_phishing": "ફિશિંગ એનાલાઇઝર",
        "soc_forensics": "ફોરેન્સિક્સ ટૂલકિટ",
        "soc_alerts": "ચેતવણી ઇનબોક્સ (Alert Inbox)",
        "soc_ai": "AI SOC સહાયક",
        "posture_score": "સુરક્ષા સ્કોર (Security Posture)",
        "posture_secure": "સુરક્ષિત સિસ્ટમ (Secure)",
        "posture_elevated": "મધ્યમ જોખમ (Elevated Risk)",
        "posture_critical": "ગંભીર જોખમ (Critical Risk)",
        "active_alerts": "સક્રિય સુરક્ષા ચેતવણીઓ",
        "open_incidents": "ચાલુ ઘટનાઓ (Open Incidents)",
        "failed_logins": "નિષ્ફળ લૉગિન (૨૪ કલાક)",
        "mitre_matrix": "MITRE ATT&CK મેટ્રિક્સ",
        "refresh_posture": "પુનઃ સુરક્ષા તપાસો",
        "category_laptop": "લેપટોપ હેલ્થ",
        "category_soc": "SOC સુરક્ષા કેન્દ્ર",
    }
}


class I18N:
    """Lightweight localization manager supporting English and Gujarati."""
    current_language = "en"

    @classmethod
    def set_language(cls, lang: str):
        if lang in TRANSLATIONS:
            cls.current_language = lang

    @classmethod
    def tr(cls, key: str, default: str = "") -> str:
        lang_dict = TRANSLATIONS.get(cls.current_language, TRANSLATIONS["en"])
        return lang_dict.get(key, TRANSLATIONS["en"].get(key, default or key))


def tr(key: str, default: str = "") -> str:
    """Helper shortcut for I18N.tr."""
    return I18N.tr(key, default)
