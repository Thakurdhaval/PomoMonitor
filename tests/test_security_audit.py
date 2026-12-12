import pytest
from app.core.security_audit import WindowsSecurityAuditor

def test_security_auditor_posture():
    posture = WindowsSecurityAuditor.get_security_posture()
    assert "defender" in posture
    assert "firewall" in posture
    assert "uac" in posture
    assert "recent_events" in posture

def test_startup_apps_inventory():
    apps = WindowsSecurityAuditor.get_startup_applications()
    assert isinstance(apps, list)
