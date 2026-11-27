
from datetime import datetime, timedelta

import pytest
from scapy.all import IP, TCP, UDP, Ether, ARP

import analyzer.ip_behavior as ip_behavior
from analyzer.ip_behavior import IPBehaviorAnalyzer


@pytest.fixture
def analyzer(monkeypatch):
    # Prevent tests from writing to the real alert log or database.
    monkeypatch.setattr(
        ip_behavior,
        "save_log_alert",
        lambda severity, message: None,
    )

    monkeypatch.setattr(
        ip_behavior,
        "save_database_alert",
        lambda *args, **kwargs: None,
    )

    return IPBehaviorAnalyzer(
        window_seconds=10,
        packet_rate_threshold=3,
        unique_port_threshold=3,
        unique_destination_threshold=3,
        cooldown_seconds=30,
    )


def test_non_ip_packet_is_ignored(analyzer):
    packet = Ether() / ARP()

    result = analyzer.process_packet(packet)

    assert result == []
    assert len(analyzer.generated_alerts) == 0


def test_normal_packet_does_not_trigger_alert(analyzer):
    packet = (
        IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(dport=80, flags="S")
    )

    result = analyzer.process_packet(packet)

    assert result == []
    assert len(analyzer.generated_alerts) == 0


def test_high_packet_rate_triggers_alert(analyzer):
    now = datetime(2026, 1, 1, 12, 0, 0)

    for _ in range(3):
        packet = (
            IP(src="192.168.1.10", dst="192.168.1.20")
            / TCP(dport=80, flags="S")
        )

        analyzer.process_packet(packet, current_time=now)

    assert any(
        alert["alert_type"] == "High Packet Rate"
        for alert in analyzer.generated_alerts
    )


def test_multiple_ports_trigger_port_scan_alert(analyzer):
    now = datetime(2026, 1, 1, 12, 0, 0)

    for port in (22, 80, 443):
        packet = (
            IP(src="192.168.1.10", dst="192.168.1.20")
            / TCP(dport=port, flags="S")
        )

        analyzer.process_packet(packet, current_time=now)

    assert any(
        alert["alert_type"] == "Port Scan Behaviour"
        for alert in analyzer.generated_alerts
    )


def test_tcp_responses_do_not_trigger_port_scan_alert(analyzer):
    now = datetime(2026, 1, 1, 12, 0, 0)

    for port in (64678, 64672, 64689):
        packet = (
            IP(
                src="4.150.223.100",
                dst="10.86.3.48",
            )
            / TCP(
                sport=443,
                dport=port,
                flags="A",
            )
        )

        analyzer.process_packet(packet, current_time=now)

    assert not any(
        alert["alert_type"] == "Port Scan Behaviour"
        for alert in analyzer.generated_alerts
    )


def test_syn_ack_responses_do_not_trigger_port_scan_alert(analyzer):
    now = datetime(2026, 1, 1, 12, 0, 0)

    for port in (64678, 64672, 64689):
        packet = (
            IP(
                src="4.150.223.100",
                dst="10.86.3.48",
            )
            / TCP(
                sport=443,
                dport=port,
                flags="SA",
            )
        )

        analyzer.process_packet(packet, current_time=now)

    assert not any(
        alert["alert_type"] == "Port Scan Behaviour"
        for alert in analyzer.generated_alerts
    )


def test_multiple_destinations_trigger_host_scan_alert(analyzer):
    now = datetime(2026, 1, 1, 12, 0, 0)

    for destination in (
        "192.168.1.20",
        "192.168.1.21",
        "192.168.1.22",
    ):
        packet = (
            IP(
                src="192.168.1.10",
                dst=destination,
            )
            / UDP(dport=53)
        )

        analyzer.process_packet(packet, current_time=now)

    assert any(
        alert["alert_type"] == "Host Scan Behaviour"
        for alert in analyzer.generated_alerts
    )


def test_cooldown_prevents_repeated_alerts(analyzer):
    now = datetime(2026, 1, 1, 12, 0, 0)

    for _ in range(3):
        packet = (
            IP(src="192.168.1.10", dst="192.168.1.20")
            / TCP(dport=80, flags="S")
        )

        analyzer.process_packet(packet, current_time=now)

    first_count = sum(
        alert["alert_type"] == "High Packet Rate"
        for alert in analyzer.generated_alerts
    )

    for _ in range(3):
        packet = (
            IP(src="192.168.1.10", dst="192.168.1.20")
            / TCP(dport=80, flags="S")
        )

        analyzer.process_packet(
            packet,
            current_time=now + timedelta(seconds=5),
        )

    second_count = sum(
        alert["alert_type"] == "High Packet Rate"
        for alert in analyzer.generated_alerts
    )

    assert first_count == 1
    assert second_count == 1


def test_expired_packets_are_removed(analyzer):
    now = datetime(2026, 1, 1, 12, 0, 0)

    first_packet = (
        IP(
            src="192.168.1.10",
            dst="192.168.1.20",
        )
        / TCP(dport=80, flags="S")
    )

    analyzer.process_packet(first_packet, current_time=now)

    later_packet = (
        IP(
            src="192.168.1.10",
            dst="192.168.1.21",
        )
        / TCP(dport=443, flags="S")
    )

    analyzer.process_packet(
        later_packet,
        current_time=now + timedelta(seconds=11),
    )

    stats = analyzer.get_source_statistics("192.168.1.10")

    assert stats["packet_count"] == 1
    assert stats["unique_destination_ips"] == 1
    assert stats["unique_destination_ports"] == 1


# ---------------------------------------------------------
# DAY 18 - IP BEHAVIOR DETECTION EDGE CASE TESTS
# ---------------------------------------------------------


def test_packet_rate_below_threshold_does_not_alert(analyzer):
    """Verify packet rates below the threshold do not trigger alerts."""

    now = datetime(2026, 1, 1, 12, 0, 0)

    for _ in range(analyzer.packet_rate_threshold - 1):
        packet = (
            IP(src="192.168.1.10", dst="192.168.1.20")
            / UDP(dport=53)
        )

        analyzer.process_packet(packet, current_time=now)

    assert not any(
        alert["alert_type"] == "High Packet Rate"
        for alert in analyzer.generated_alerts
    )


def test_unique_ports_below_threshold_do_not_alert(analyzer):
    """Verify fewer unique SYN ports than the threshold do not alert."""

    now = datetime(2026, 1, 1, 12, 0, 0)

    for port in (22, 80):
        packet = (
            IP(src="192.168.1.10", dst="192.168.1.20")
            / TCP(dport=port, flags="S")
        )

        analyzer.process_packet(packet, current_time=now)

    assert not any(
        alert["alert_type"] == "Port Scan Behaviour"
        for alert in analyzer.generated_alerts
    )


def test_unique_destinations_below_threshold_do_not_alert(analyzer):
    """Verify fewer unique destination IPs do not trigger a host scan alert."""

    now = datetime(2026, 1, 1, 12, 0, 0)

    for destination in ("192.168.1.20", "192.168.1.21"):
        packet = (
            IP(src="192.168.1.10", dst=destination)
            / UDP(dport=53)
        )

        analyzer.process_packet(packet, current_time=now)

    assert not any(
        alert["alert_type"] == "Host Scan Behaviour"
        for alert in analyzer.generated_alerts
    )


def test_alert_can_repeat_at_exact_cooldown_boundary(analyzer):
    """Verify an alert can repeat when the cooldown has fully elapsed."""

    now = datetime(2026, 1, 1, 12, 0, 0)

    for _ in range(3):
        packet = (
            IP(src="192.168.1.10", dst="192.168.1.20")
            / UDP(dport=53)
        )

        analyzer.process_packet(packet, current_time=now)

    for _ in range(3):
        packet = (
            IP(src="192.168.1.10", dst="192.168.1.20")
            / UDP(dport=53)
        )

        analyzer.process_packet(
            packet,
            current_time=now + timedelta(
                seconds=analyzer.cooldown_seconds
            ),
        )

    high_rate_alerts = [
        alert for alert in analyzer.generated_alerts
        if alert["alert_type"] == "High Packet Rate"
    ]

    assert len(high_rate_alerts) == 2


def test_cooldown_is_independent_for_different_alert_types(analyzer):
    """Verify one alert type's cooldown does not block another type."""

    now = datetime(2026, 1, 1, 12, 0, 0)

    # Trigger the high packet-rate alert.
    for _ in range(3):
        packet = (
            IP(src="192.168.1.10", dst="192.168.1.20")
            / UDP(dport=53)
        )

        analyzer.process_packet(packet, current_time=now)

    # Trigger a port scan while the packet-rate cooldown is active.
    for port in (22, 80, 443):
        packet = (
            IP(src="192.168.1.10", dst="192.168.1.20")
            / TCP(dport=port, flags="S")
        )

        analyzer.process_packet(
            packet,
            current_time=now + timedelta(seconds=5),
        )

    high_rate_count = sum(
        alert["alert_type"] == "High Packet Rate"
        for alert in analyzer.generated_alerts
    )

    port_scan_count = sum(
        alert["alert_type"] == "Port Scan Behaviour"
        for alert in analyzer.generated_alerts
    )

    assert high_rate_count == 1
    assert port_scan_count == 1


def test_observation_exactly_at_window_boundary_is_retained(analyzer):
    """Verify an observation exactly at the cutoff remains in the window."""

    now = datetime(2026, 1, 1, 12, 0, 0)

    first_packet = (
        IP(src="192.168.1.10", dst="192.168.1.20")
        / UDP(dport=53)
    )

    analyzer.process_packet(first_packet, current_time=now)

    boundary_packet = (
        IP(src="192.168.1.10", dst="192.168.1.21")
        / UDP(dport=53)
    )

    analyzer.process_packet(
        boundary_packet,
        current_time=now + timedelta(
            seconds=analyzer.window_seconds
        ),
    )

    stats = analyzer.get_source_statistics("192.168.1.10")

    assert stats["packet_count"] == 2
    assert stats["unique_destination_ips"] == 2
