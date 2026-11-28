
from collections import defaultdict, deque

from scapy.all import IP, TCP, UDP, ICMP

from capture import packet_capture
from analyzer import intrusion_detector as detector


# ============================================================
# Basic packet capture integration tests
# ============================================================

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


# ============================================================
# Port scan integration test
# ============================================================

def test_port_scan_detected_through_packet_capture(
    monkeypatch,
    capsys,
):
    """Verify port scan detection through the complete packet callback."""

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

    monkeypatch.setattr(
        detector,
        "create_alert",
        lambda *args: generated_alerts.append(args),
    )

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

    for port in range(
        2000,
        2000 + detector.PORT_SCAN_THRESHOLD,
    ):
        packet = (
            IP(src=source_ip, dst=destination_ip)
            / TCP(sport=45000, dport=port, flags="S")
        )

        packet_capture.show_packet(packet)

    port_scan_alerts = [
        alert
        for alert in generated_alerts
        if alert[4] == "Port Scan"
    ]

    assert len(port_scan_alerts) == 1
    assert port_scan_alerts[0][0] == "HIGH"
    assert source_ip in port_scan_alerts[0][1]


# ============================================================
# SYN anomaly integration test preparation
# ============================================================

def prepare_syn_capture_test(monkeypatch):
    """Prepare isolated detector state for SYN integration tests."""

    monkeypatch.setattr(
        detector,
        "syn_attempts",
        defaultdict(deque),
    )

    monkeypatch.setattr(
        detector,
        "syn_ack_responses",
        defaultdict(deque),
    )

    monkeypatch.setattr(
        detector,
        "syn_anomaly_alerted",
        set(),
    )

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

    monkeypatch.setattr(
        detector,
        "create_alert",
        lambda *args: generated_alerts.append(args),
    )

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

    return generated_alerts


# ============================================================
# SYN anomaly integration tests
# ============================================================

def test_syn_anomaly_detected_through_packet_capture(monkeypatch):
    """Verify unanswered SYN attempts generate an alert."""

    generated_alerts = prepare_syn_capture_test(monkeypatch)

    client_ip = "192.0.2.60"
    server_ip = "198.51.100.60"

    for index in range(detector.SYN_THRESHOLD):
        packet = (
            IP(src=client_ip, dst=server_ip)
            / TCP(
                sport=46000,
                dport=443,
                flags="S",
                seq=5000 + index,
            )
        )

        packet_capture.show_packet(packet)

    detector.analyze_syn_anomalies()

    syn_alerts = [
        alert
        for alert in generated_alerts
        if alert[4] == "SYN Anomaly"
    ]

    assert len(syn_alerts) == 1
    assert syn_alerts[0][0] == "MEDIUM"
    assert syn_alerts[0][2] == client_ip
    assert syn_alerts[0][3] == server_ip


def test_matched_syn_ack_prevents_anomaly_through_packet_capture(
    monkeypatch,
):
    """Verify correctly matched SYN-ACK responses prevent an alert."""

    generated_alerts = prepare_syn_capture_test(monkeypatch)

    client_ip = "192.0.2.61"
    server_ip = "198.51.100.61"

    for index in range(detector.SYN_THRESHOLD):
        sequence = 6000 + index

        syn_packet = (
            IP(src=client_ip, dst=server_ip)
            / TCP(
                sport=47000,
                dport=443,
                flags="S",
                seq=sequence,
            )
        )

        syn_ack_packet = (
            IP(src=server_ip, dst=client_ip)
            / TCP(
                sport=443,
                dport=47000,
                flags="SA",
                seq=8000 + index,
                ack=sequence + 1,
            )
        )

        packet_capture.show_packet(syn_packet)
        packet_capture.show_packet(syn_ack_packet)

    detector.analyze_syn_anomalies()

    syn_alerts = [
        alert
        for alert in generated_alerts
        if alert[4] == "SYN Anomaly"
    ]

    assert not syn_alerts


# ============================================================
# ICMP integration test preparation
# ============================================================

def prepare_icmp_capture_test(monkeypatch):
    """Prepare isolated detector state for ICMP integration tests."""

    monkeypatch.setattr(
        detector,
        "icmp_packets",
        defaultdict(deque),
    )

    monkeypatch.setattr(
        detector,
        "icmp_alerted",
        set(),
    )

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

    monkeypatch.setattr(
        detector,
        "create_alert",
        lambda *args: generated_alerts.append(args),
    )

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

    return generated_alerts


# ============================================================
# ICMP integration tests
# ============================================================

def test_icmp_alert_detected_through_packet_capture(monkeypatch):
    """Verify high-volume ICMP traffic generates an alert."""

    generated_alerts = prepare_icmp_capture_test(monkeypatch)

    source_ip = "192.0.2.70"
    destination_ip = "198.51.100.70"

    for _ in range(detector.ICMP_THRESHOLD):
        packet = (
            IP(src=source_ip, dst=destination_ip)
            / ICMP()
        )

        packet_capture.show_packet(packet)

    icmp_alerts = [
        alert
        for alert in generated_alerts
        if alert[4] == "ICMP Traffic"
    ]

    assert len(icmp_alerts) == 1
    assert icmp_alerts[0][0] == "MEDIUM"
    assert icmp_alerts[0][2] == source_ip
    assert icmp_alerts[0][3] == destination_ip
    assert "High ICMP traffic detected" in icmp_alerts[0][1]


def test_icmp_duplicate_alerts_are_suppressed_through_packet_capture(
    monkeypatch,
):
    """Verify repeated ICMP traffic does not create duplicate alerts."""

    generated_alerts = prepare_icmp_capture_test(monkeypatch)

    source_ip = "192.0.2.71"
    destination_ip = "198.51.100.71"

    for _ in range(detector.ICMP_THRESHOLD + 5):
        packet = (
            IP(src=source_ip, dst=destination_ip)
            / ICMP()
        )

        packet_capture.show_packet(packet)

    icmp_alerts = [
        alert
        for alert in generated_alerts
        if alert[4] == "ICMP Traffic"
    ]

    assert len(icmp_alerts) == 1
    assert icmp_alerts[0][0] == "MEDIUM"
    assert icmp_alerts[0][2] == source_ip


def test_icmp_below_threshold_does_not_generate_alert(monkeypatch):
    """Verify ICMP traffic below the threshold generates no alert."""

    generated_alerts = prepare_icmp_capture_test(monkeypatch)

    source_ip = "192.0.2.72"
    destination_ip = "198.51.100.72"

    for _ in range(detector.ICMP_THRESHOLD - 1):
        packet = (
            IP(src=source_ip, dst=destination_ip)
            / ICMP()
        )

        packet_capture.show_packet(packet)
    icmp_alerts = [
        alert
        for alert in generated_alerts
        if alert[4] == "ICMP Traffic"
    ]

    assert len(icmp_alerts) == 0
    assert source_ip not in detector.icmp_alerted


def test_intrusion_detection_error_does_not_stop_ip_behavior(
    monkeypatch,
):
    """Verify IP behavior analysis continues after intrusion detection fails."""

    calls = {"ip_behavior": 0}

    class FakeIPBehaviorAnalyzer:
        def process_packet(self, packet):
            calls["ip_behavior"] += 1
            return []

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

    def failing_detection(packet):
        raise RuntimeError("Simulated intrusion detection failure")

    monkeypatch.setattr(
        packet_capture,
        "detect_suspicious",
        failing_detection,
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

    assert calls["ip_behavior"] == 1


def test_traffic_statistics_error_does_not_stop_detection(
    monkeypatch,
):
    """Verify detection continues when traffic statistics processing fails."""

    calls = {
        "detection": 0,
        "ip_behavior": 0,
    }

    def failing_traffic_processing(packet):
        raise RuntimeError("Simulated traffic statistics failure")

    def fake_detection(packet):
        calls["detection"] += 1

    class FakeIPBehaviorAnalyzer:
        def process_packet(self, packet):
            calls["ip_behavior"] += 1
            return []

    monkeypatch.setattr(
        packet_capture,
        "process_packet",
        failing_traffic_processing,
    )

    monkeypatch.setattr(
        packet_capture,
        "save_packet",
        lambda packet: None,
    )

    monkeypatch.setattr(
        packet_capture,
        "detect_suspicious",
        fake_detection,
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

    assert calls["detection"] == 1
    assert calls["ip_behavior"] == 1
