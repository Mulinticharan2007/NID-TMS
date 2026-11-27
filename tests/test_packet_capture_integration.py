
from collections import defaultdict, deque

from scapy.all import IP, TCP, UDP

from capture import packet_capture
from analyzer import intrusion_detector as detector


def test_packet_processing_calls_all_components(monkeypatch):
    """Verify that a simulated packet reaches all processing components."""

    calls = {
        "traffic": 0,
        "storage": 0,
        "intrusion": 0,
        "ip_behavior": 0,
    }

    class FakeIPBehaviorAnalyzer:
        def process_packet(self, packet):
            calls["ip_behavior"] += 1
            return []

    monkeypatch.setattr(
        packet_capture,
        "process_packet",
        lambda packet: calls.update(
            traffic=calls["traffic"] + 1
        ),
    )

    monkeypatch.setattr(
        packet_capture,
        "save_packet",
        lambda packet: calls.update(
            storage=calls["storage"] + 1
        ),
    )

    monkeypatch.setattr(
        packet_capture,
        "detect_suspicious",
        lambda packet: calls.update(
            intrusion=calls["intrusion"] + 1
        ),
    )

    monkeypatch.setattr(
        packet_capture,
        "ip_behavior_analyzer",
        FakeIPBehaviorAnalyzer(),
    )

    monkeypatch.setattr(
        packet_capture,
        "last_save_time",
        packet_capture.time.time(),
    )

    packet = (
        IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(sport=12345, dport=80, flags="S")
    )

    packet_capture.show_packet(packet)

    assert calls["traffic"] == 1
    assert calls["storage"] == 1
    assert calls["intrusion"] == 1
    assert calls["ip_behavior"] == 1


def test_packet_storage_error_does_not_stop_detection(monkeypatch):
    """Verify that a storage error does not stop packet analysis."""

    calls = {
        "intrusion": 0,
        "ip_behavior": 0,
    }

    class FakeIPBehaviorAnalyzer:
        def process_packet(self, packet):
            calls["ip_behavior"] += 1
            return []

    monkeypatch.setattr(
        packet_capture,
        "process_packet",
        lambda packet: None,
    )

    def failing_save(packet):
        raise RuntimeError("Simulated storage failure")

    monkeypatch.setattr(
        packet_capture,
        "save_packet",
        failing_save,
    )

    monkeypatch.setattr(
        packet_capture,
        "detect_suspicious",
        lambda packet: calls.update(
            intrusion=calls["intrusion"] + 1
        ),
    )

    monkeypatch.setattr(
        packet_capture,
        "ip_behavior_analyzer",
        FakeIPBehaviorAnalyzer(),
    )

    monkeypatch.setattr(
        packet_capture,
        "last_save_time",
        packet_capture.time.time(),
    )

    packet = (
        IP(src="192.168.1.10", dst="192.168.1.20")
        / UDP(sport=12345, dport=53)
    )

    packet_capture.show_packet(packet)

    assert calls["intrusion"] == 1
    assert calls["ip_behavior"] == 1


def test_ip_behavior_alert_is_displayed(monkeypatch, capsys):
    """Verify that generated IP behaviour alerts are displayed."""

    class FakeIPBehaviorAnalyzer:
        def process_packet(self, packet):
            return [
                {
                    "severity": "HIGH",
                    "alert_type": "High Packet Rate",
                    "source_ip": "192.168.1.10",
                    "description": "Test packet rate alert",
                }
            ]

    monkeypatch.setattr(
        packet_capture,
        "process_packet",
        lambda packet: None,
    )

    monkeypatch.setattr(
        packet_capture,
        "save_packet",
        lambda packet: None,
    )

    monkeypatch.setattr(
        packet_capture,
        "detect_suspicious",
        lambda packet: None,
    )

    monkeypatch.setattr(
        packet_capture,
        "ip_behavior_analyzer",
        FakeIPBehaviorAnalyzer(),
    )

    monkeypatch.setattr(
        packet_capture,
        "last_save_time",
        packet_capture.time.time(),
    )

    packet = (
        IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(sport=12345, dport=443, flags="S")
    )

    packet_capture.show_packet(packet)

    output = capsys.readouterr().out

    assert "[IP BEHAVIOUR ALERT]" in output
    assert "[HIGH]" in output
    assert "High Packet Rate" in output
    assert "192.168.1.10" in output


def test_port_scan_detected_through_packet_capture(
    monkeypatch,
    capsys,
):
    """Verify port scan detection through the complete packet callback."""

    # Reset detector tracking state.
    monkeypatch.setattr(
        detector,
        "port_scan_tracker",
        defaultdict(deque),
    )

    monkeypatch.setattr(
        detector,
        "port_scan_alerted",
        set(),
    )

    generated_alerts = []

    # Capture alerts without writing to the real database or log.
    monkeypatch.setattr(
        detector,
        "create_alert",
        lambda *args: generated_alerts.append(args),
    )

    # Disable unrelated processing.
    monkeypatch.setattr(
        packet_capture,
        "process_packet",
        lambda packet: None,
    )

    monkeypatch.setattr(
        packet_capture,
        "save_packet",
        lambda packet: None,
    )

    # Keep the real intrusion detector active.
    class FakeIPBehaviorAnalyzer:
        def process_packet(self, packet):
            return []

    monkeypatch.setattr(
        packet_capture,
        "ip_behavior_analyzer",
        FakeIPBehaviorAnalyzer(),
    )

    monkeypatch.setattr(
        packet_capture,
        "last_save_time",
        packet_capture.time.time(),
    )

    source_ip = "192.0.2.50"
    destination_ip = "198.51.100.50"

    # Send simulated SYN packets through show_packet().
    for port in range(
        2000,
        2000 + detector.PORT_SCAN_THRESHOLD,
    ):
        packet = (
            IP(src=source_ip, dst=destination_ip)
            / TCP(sport=45000, dport=port, flags="S")
        )

        packet_capture.show_packet(packet)

    # Verify that the real detector generated one port scan alert.
    port_scan_alerts = [
        alert
        for alert in generated_alerts
        if alert[4] == "Port Scan"
    ]

    assert len(port_scan_alerts) == 1
    assert port_scan_alerts[0][0] == "HIGH"
    assert source_ip in port_scan_alerts[0][1]
