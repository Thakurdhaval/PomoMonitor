import pytest
from app.config import AppConfig
from app.core.ai_advisor import AIAdvisor

def test_ai_advisor_analysis():
    config = AppConfig()
    advisor = AIAdvisor(config)

    metrics = {
        "cpu_percent": 92.0,
        "memory_percent": 90.0,
        "disk_percent": 85.0,
        "battery_percent": 12.0,
        "battery_power_plugged": 0,
        "disk_partitions": [{"mountpoint": "C:\\", "free_gb": 8.0, "percent": 92.0}],
        "gpu": {"available": False},
        "temperatures": {"supported": False}
    }

    top_procs = [
        {"pid": 1234, "name": "HeavyRenderer.exe", "cpu_percent": 85.0, "memory_percent": 15.0}
    ]

    res = advisor.analyze_system_state(metrics, [], top_procs)

    assert "health_score" in res
    assert res["health_score"] < 80
    assert res["telemetry_uploaded"] is False
    assert len(res["findings"]) > 0
    assert len(res["recommendations"]) > 0
    assert len(res["limitations"]) > 0
    assert any("malware" in lim for lim in res["limitations"])
