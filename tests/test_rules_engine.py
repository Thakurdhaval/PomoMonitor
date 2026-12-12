import pytest
from app.core.rules_engine import AnomalyRuleEngine
from app.constants import DEFAULT_ALERT_THRESHOLDS

def test_anomaly_rule_engine_cpu():
    engine = AnomalyRuleEngine(DEFAULT_ALERT_THRESHOLDS)
    engine.cooldown_seconds = 0  # test without delay

    sample_metrics = {
        "cpu_percent": 95.0,
        "memory_percent": 50.0,
        "battery_percent": 80.0,
        "battery_power_plugged": 1,
        "disk_partitions": []
    }

    # Needs 3 consecutive high checks
    assert len(engine.evaluate(sample_metrics)) == 0
    assert len(engine.evaluate(sample_metrics)) == 0
    alerts = engine.evaluate(sample_metrics)
    assert len(alerts) == 1
    assert alerts[0]["category"] == "CPU"
    assert alerts[0]["severity"] == "CRITICAL"

def test_anomaly_rule_engine_battery():
    engine = AnomalyRuleEngine(DEFAULT_ALERT_THRESHOLDS)
    engine.cooldown_seconds = 0

    sample_metrics = {
        "cpu_percent": 20.0,
        "memory_percent": 40.0,
        "battery_percent": 10.0,
        "battery_power_plugged": 0,
        "disk_partitions": []
    }

    alerts = engine.evaluate(sample_metrics)
    assert len(alerts) == 1
    assert alerts[0]["category"] == "Battery"
