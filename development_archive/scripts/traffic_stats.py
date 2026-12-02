from collections import Counter
from scapy.all import IP, TCP, UDP, ICMP


traffic_stats = {
    "total_packets": 0,
    "tcp_packets": 0,
    "udp_packets": 0,
    "icmp_packets": 0,
    "total_bytes": 0
}


def reset_stats():
    traffic_stats["total_packets"] = 0
    traffic_stats["tcp_packets"] = 0
    traffic_stats["udp_packets"] = 0
    traffic_stats["icmp_packets"] = 0
    traffic_stats["total_bytes"] = 0


def process_packet(packet):

    traffic_stats["total_packets"] += 1
    traffic_stats["total_bytes"] += len(packet)

    if TCP in packet:
        traffic_stats["tcp_packets"] += 1

    elif UDP in packet:
        traffic_stats["udp_packets"] += 1

    elif ICMP in packet:
        traffic_stats["icmp_packets"] += 1


def get_stats():
    return traffic_stats.copy()