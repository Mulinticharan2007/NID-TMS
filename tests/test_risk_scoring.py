
import pytest

from analyzer.risk_scoring import calculate_risk_score


@pytest.mark.parametrize(
    ("severity", "expected"),
    [
        ("LOW", 25),
        ("MEDIUM", 50),
        ("HIGH", 75),
        ("CRITICAL", 90),
    ],
)
def test_base_severity_scores(severity, expected):
    assert calculate_risk_score(severity, "OTHER", "Normal activity") == expected


def test_port_scan_bonus():
    assert calculate_risk_score("HIGH", "OTHER", "Possible port scan") == 85


def test_port_scan_alert_type_bonus():
    assert calculate_risk_score("HIGH", "PORT SCAN", "Suspicious activity") == 85


def test_syn_anomaly_bonus():
    assert calculate_risk_score("HIGH", "OTHER", "SYN anomaly detected") == 85


def test_brute_force_bonus():
    assert calculate_risk_score("HIGH", "OTHER", "Brute force detected") == 90


def test_malware_bonus():
    assert calculate_risk_score("HIGH", "OTHER", "Malware detected") == 90


def test_test_alert_returns_zero():
    assert calculate_risk_score("CRITICAL", "TEST", "Test alert") == 0


def test_test_description_returns_zero():
    assert calculate_risk_score("HIGH", "OTHER", "System test alert") == 0


def test_combined_bonuses_are_capped_at_100():
    result = calculate_risk_score(
        "CRITICAL",
        "PORT SCAN",
        "SYN anomaly, brute force and malware detected",
    )
    assert result == 100


def test_unknown_severity_uses_default_score():
    assert calculate_risk_score("UNKNOWN", "OTHER", "Normal activity") == 20


def test_case_insensitive_matching():
    assert calculate_risk_score("high", "other", "PORT SCAN detected") == 85


@pytest.mark.parametrize(
    ("severity", "alert_type", "description"),
    [
        (None, None, None),
        ("", "", ""),
    ],
)
def test_missing_values_are_handled(severity, alert_type, description):
    assert calculate_risk_score(severity, alert_type, description) == 20
