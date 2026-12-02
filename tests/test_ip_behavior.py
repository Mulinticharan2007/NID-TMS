from datetime import datetime, timedelta

import pytest
from scapy.all import IP, IPv6, TCP, UDP, Ether, ARP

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


# ---------------------------------------------------------
# DAY 19 - IP BEHAVIOR ALERT RELIABILITY TESTS
# ---------------------------------------------------------


def test_source_ip_observations_are_isolated(analyzer):
    """Verify traffic from one source does not affect another source's count."""

    now = datetime(2026, 1, 1, 12, 0, 0)

    for _ in range(2):
        analyzer.process_packet(
            IP(src="192.168.1.10", dst="192.168.1.20") / UDP(dport=53),
            current_time=now,
        )
        analyzer.process_packet(
            IP(src="192.168.1.11", dst="192.168.1.20") / UDP(dport=53),
            current_time=now,
        )

    first_stats = analyzer.get_source_statistics("192.168.1.10")
    second_stats = analyzer.get_source_statistics("192.168.1.11")

    assert first_stats["packet_count"] == 2
    assert second_stats["packet_count"] == 2

    analyzer.process_packet(
        IP(src="192.168.1.10", dst="192.168.1.20") / UDP(dport=53),
        current_time=now,
    )

    first_stats = analyzer.get_source_statistics("192.168.1.10")
    second_stats = analyzer.get_source_statistics("192.168.1.11")

    assert first_stats["packet_count"] == 3
    assert second_stats["packet_count"] == 2

    assert any(
        alert["alert_type"] == "High Packet Rate"
        and alert["source_ip"] == "192.168.1.10"
        for alert in analyzer.generated_alerts
    )

    assert not any(
        alert["alert_type"] == "High Packet Rate"
        and alert["source_ip"] == "192.168.1.11"
        for alert in analyzer.generated_alerts
    )


def test_multiple_sources_can_trigger_alerts_independently(analyzer):
    """Verify two source IPs can trigger alerts at the same time."""

    now = datetime(2026, 1, 1, 12, 0, 0)

    for _ in range(3):
        analyzer.process_packet(
            IP(src="192.168.1.10", dst="192.168.1.20") / UDP(dport=53),
            current_time=now,
        )

        analyzer.process_packet(
            IP(src="192.168.1.11", dst="192.168.1.20") / UDP(dport=53),
            current_time=now,
        )

    high_rate_alerts = [
        alert for alert in analyzer.generated_alerts
        if alert["alert_type"] == "High Packet Rate"
    ]

    assert len(high_rate_alerts) == 2
    assert {
        alert["source_ip"] for alert in high_rate_alerts
    } == {"192.168.1.10", "192.168.1.11"}


def test_repeated_syn_to_same_port_counts_packets_not_unique_ports(analyzer):
    """Verify repeated SYNs count as packets but only one unique port."""

    now = datetime(2026, 1, 1, 12, 0, 0)

    packet = (
        IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(dport=443, flags="S")
    )

    for _ in range(3):
        analyzer.process_packet(packet, current_time=now)

    stats = analyzer.get_source_statistics("192.168.1.10")

    assert stats["packet_count"] == 3
    assert stats["unique_destination_ports"] == 1

    assert any(
        alert["alert_type"] == "High Packet Rate"
        for alert in analyzer.generated_alerts
    )

    assert not any(
        alert["alert_type"] == "Port Scan Behaviour"
        for alert in analyzer.generated_alerts
    )


def test_port_scan_alert_metadata_and_risk_score(analyzer):
    """Verify port scan alerts contain the expected metadata and risk score."""

    now = datetime(2026, 1, 1, 12, 0, 0)

    for port in (22, 80, 443):
        packet = (
            IP(src="192.168.1.10", dst="192.168.1.20")
            / TCP(dport=port, flags="S")
        )

        analyzer.process_packet(packet, current_time=now)

    port_scan_alerts = [
        alert for alert in analyzer.generated_alerts
        if alert["alert_type"] == "Port Scan Behaviour"
    ]

    assert len(port_scan_alerts) == 1

    alert = port_scan_alerts[0]

    assert alert["severity"] == "HIGH"
    assert alert["alert_type"] == "Port Scan Behaviour"
    assert alert["source_ip"] == "192.168.1.10"
    assert alert["destination_ip"] == "192.168.1.20"
    assert alert["risk_score"] == 85
    assert "3 unique destination ports" in alert["description"]


def test_high_packet_rate_uses_central_risk_score(analyzer):
    """Verify high packet-rate alerts use the central risk score."""

    now = datetime(2026, 1, 1, 12, 0, 0)

    packet = (
        IP(src="192.168.1.10", dst="192.168.1.20")
        / UDP(dport=53)
    )

    for _ in range(3):
        analyzer.process_packet(packet, current_time=now)

    alert = next(
        alert for alert in analyzer.generated_alerts
        if alert["alert_type"] == "High Packet Rate"
    )

    assert alert["risk_score"] == 75


def test_host_scan_uses_central_risk_score(analyzer):
    """Verify host-scan alerts use the central risk score."""

    now = datetime(2026, 1, 1, 12, 0, 0)

    for destination in (
        "192.168.1.20",
        "192.168.1.21",
        "192.168.1.22",
    ):
        packet = (
            IP(src="192.168.1.10", dst=destination)
            / UDP(dport=53)
        )

        analyzer.process_packet(packet, current_time=now)

    alert = next(
        alert for alert in analyzer.generated_alerts
        if alert["alert_type"] == "Host Scan Behaviour"
    )

    assert alert["risk_score"] == 50

def test_expired_cooldown_does_not_block_new_alert(analyzer):
    """An expired cooldown must allow a new alert before periodic cleanup."""

    now = datetime(2026, 1, 1, 12, 0, 0)

    packet = (
        IP(src="192.168.1.10", dst="192.168.1.20")
        / UDP(dport=53)
    )

    # Generate the first high packet-rate alert.
    for _ in range(3):
        analyzer.process_packet(packet, current_time=now)

    cooldown_key = ("192.168.1.10", "High Packet Rate")
    assert cooldown_key in analyzer.last_alert_times
    assert analyzer.last_alert_times[cooldown_key] == now

    # Generate another alert after the 30-second cooldown expires.
    later_time = now + timedelta(seconds=31)

    new_alerts = []
    for _ in range(3):
        new_alerts.extend(
            analyzer.process_packet(packet, current_time=later_time)
        )

    high_rate_alerts = [
        alert for alert in analyzer.generated_alerts
        if alert["alert_type"] == "High Packet Rate"
    ]

    assert len(high_rate_alerts) == 2
    assert any(
        alert["alert_type"] == "High Packet Rate"
        for alert in new_alerts
    )
    assert analyzer.last_alert_times[cooldown_key] == later_time


def test_expired_cooldown_entries_are_removed_periodically(analyzer):
    """Verify stale cooldown entries are removed during scheduled cleanup."""

    now = datetime(2026, 1, 1, 12, 0, 0)

    packet = (
        IP(src="192.168.1.10", dst="192.168.1.20")
        / UDP(dport=53)
    )

    # Generate the first alert.
    for _ in range(3):
        analyzer.process_packet(packet, current_time=now)

    cooldown_key = ("192.168.1.10", "High Packet Rate")
    assert cooldown_key in analyzer.last_alert_times

    # Refresh the real cooldown at 31 seconds.
    later_time = now + timedelta(seconds=31)

    for _ in range(3):
        analyzer.process_packet(packet, current_time=later_time)

    assert analyzer.last_alert_times[cooldown_key] == later_time

    # Add an independently expired entry.
    stale_key = ("192.168.1.99", "High Packet Rate")
    analyzer.last_alert_times[stale_key] = now

    # The scheduled cleanup runs at 60 seconds.
    cleanup_time = now + timedelta(seconds=60)

    analyzer.process_packet(packet, current_time=cleanup_time)

    assert stale_key not in analyzer.last_alert_times
    assert cooldown_key in analyzer.last_alert_times


# ---------------------------------------------------------
# DAY 20 - MALFORMED AND IPV6 PACKET TESTS
# ---------------------------------------------------------


def test_ipv6_packet_is_ignored(analyzer):
    """Verify IPv6 packets are safely ignored by the IPv4-only analyzer."""

    packet = (
        IPv6(
            src="2001:db8::1",
            dst="2001:db8::2",
        )
        / TCP(dport=443, flags="S")
    )

    result = analyzer.process_packet(packet)

    assert result == []
    assert len(analyzer.generated_alerts) == 0
    assert len(analyzer.observations) == 0


def test_none_packet_is_ignored(analyzer):
    """Verify a missing packet does not crash the analyzer."""

    result = analyzer.process_packet(None)

    assert result == []
    assert len(analyzer.generated_alerts) == 0
    assert len(analyzer.observations) == 0


def test_ip_packet_without_tcp_layer_is_processed(analyzer):
    """Verify an IP packet without TCP is safely recorded."""

    packet = IP(
        src="192.168.1.10",
        dst="192.168.1.20",
    )

    result = analyzer.process_packet(packet)

    assert result == []
    assert len(analyzer.generated_alerts) == 0

    stats = analyzer.get_source_statistics("192.168.1.10")

    assert stats["packet_count"] == 1
    assert stats["unique_destination_ports"] == 0
    assert stats["unique_destination_ips"] == 1


def test_inactive_source_observations_are_cleaned_periodically(analyzer):
    """Verify expired observations from inactive IPs are removed."""

    start_time = datetime(2026, 1, 1, 12, 0, 0)

    # First source IP sends a packet.
    packet_a = IP(
        src="192.168.1.10",
        dst="192.168.1.20",
    ) / UDP(dport=53)

    analyzer.process_packet(packet_a, current_time=start_time)

    assert "192.168.1.10" in analyzer.observations

    # A different source sends a packet after the 60-second cleanup interval.
    later_time = start_time + timedelta(seconds=61)

    packet_b = IP(
        src="192.168.1.30",
        dst="192.168.1.40",
    ) / UDP(dport=53)

    analyzer.process_packet(packet_b, current_time=later_time)

    # The inactive source's expired observations should be removed.
    assert "192.168.1.10" not in analyzer.observations

    # The active source's new observation should remain.
    assert "192.168.1.30" in analyzer.observations
    assert len(analyzer.observations["192.168.1.30"]) == 1