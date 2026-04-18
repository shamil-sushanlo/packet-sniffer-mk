from __future__ import annotations

from typing import Any

from scapy.contrib.tzsp import TZSP
from scapy.layers.inet import TCP, UDP, IP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether

TZSP_PROTOCOLS = {"dns", "http", "https"}


def unwrap_tzsp_packet(pkt: Any) -> Any:
    if TZSP not in pkt:
        return pkt

    inner = pkt[TZSP].payload
    if isinstance(inner, Ether):
        return inner.payload
    return inner



def classify_protocol(pkt: Any, tls_ports: tuple[int, ...]) -> str | None:
    pkt = unwrap_tzsp_packet(pkt)
    ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
    if ip is None:
        return None

    tcp = pkt.getlayer(TCP)
    udp = pkt.getlayer(UDP)

    if UDP in pkt and (getattr(udp, "sport", None) == 53 or getattr(udp, "dport", None) == 53):
        return "dns"
    if TCP in pkt and (getattr(tcp, "sport", None) == 80 or getattr(tcp, "dport", None) == 80):
        return "http"
    if TCP in pkt and (getattr(tcp, "sport", None) in tls_ports or getattr(tcp, "dport", None) in tls_ports):
        return "https"
    return None
