from __future__ import annotations

import re
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import TCP, IP
from scapy.layers.inet6 import IPv6

try:
    from scapy.layers.tls.all import TLSClientHello
except Exception:
    TLSClientHello = None

_HTTP_REQUEST_LINE_RE = re.compile(
    rb"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)\s+(\S+)\s+HTTP/(1\.0|1\.1|2(?:\.0)?)$"
)


def parse_http_rows(pkt: Any, packet_time: datetime, payload_limit: int) -> list[dict]:
    tcp = pkt.getlayer(TCP)
    ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
    if tcp is None or ip is None:
        return []

    payload = _transport_payload_bytes(tcp, payload_limit)
    if not payload:
        return []

    domain = _extract_http_domain(payload)
    if not domain:
        return []

    client_ip, server_ip = _client_server_for_tcp(ip, tcp, service_port=80)
    return [
        {
            "packet_time": packet_time,
            "client_ip": client_ip,
            "server_ip": server_ip,
            "domain": domain,
            "port_src": int(tcp.sport),
            "port_dst": int(tcp.dport),
        }
    ]



def parse_https_rows(pkt: Any, packet_time: datetime, payload_limit: int) -> list[dict]:
    tcp = pkt.getlayer(TCP)
    ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
    if tcp is None or ip is None:
        return []

    payload = _transport_payload_bytes(tcp, payload_limit)
    if not payload:
        return []

    sni = _extract_tls_sni(payload)
    if not sni:
        return []

    client_ip, server_ip = _client_server_for_tcp(ip, tcp, service_port=443)
    return [
        {
            "packet_time": packet_time,
            "client_ip": client_ip,
            "server_ip": server_ip,
            "domain": sni,
            "port_src": int(tcp.sport),
            "port_dst": int(tcp.dport),
        }
    ]



def parse_dns_rows(pkt: Any, packet_time: datetime, _payload_limit: int) -> list[dict]:
    if DNS not in pkt:
        return []

    dns = pkt[DNS]
    if int(getattr(dns, "qr", 0)) != 1:
        return []

    ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
    if ip is None:
        return []

    client_ip = str(getattr(ip, "dst", ""))
    rows: list[dict] = []

    try:
        ancount = int(getattr(dns, "ancount", 0) or 0)
    except Exception:
        ancount = 0

    for i in range(ancount):
        try:
            rr = dns.an[i]
        except Exception:
            continue

        rr_type = getattr(rr, "type", None)
        if rr_type not in {1, 28}:  # A / AAAA
            continue

        ip_address = getattr(rr, "rdata", None)
        if not ip_address:
            continue

        domain = _decode_dns_name(getattr(rr, "rrname", None))
        if not domain:
            domain = _question_name(dns)
        if not domain:
            continue

        rows.append(
            {
                "packet_time": packet_time,
                "client_ip": client_ip,
                "domain": domain,
                "ip_address": str(ip_address),
            }
        )

    if rows:
        return rows

    # Fallback for cases where indexing dns.an[i] fails but chain exists.
    answer = getattr(dns, "an", None)
    while isinstance(answer, DNSRR):
        rr_type = getattr(answer, "type", None)
        if rr_type in {1, 28}:
            ip_address = getattr(answer, "rdata", None)
            domain = _decode_dns_name(getattr(answer, "rrname", None)) or _question_name(dns)
            if ip_address and domain:
                rows.append(
                    {
                        "packet_time": packet_time,
                        "client_ip": client_ip,
                        "domain": domain,
                        "ip_address": str(ip_address),
                    }
                )
        answer = getattr(answer, "payload", None)

    return rows


def build_https_row_from_packet(pkt: Any, packet_time: datetime) -> list[dict]:
    if TLSClientHello is None:
        return []
    try:
        if not pkt.haslayer(TLSClientHello):
            return []

        hello = pkt[TLSClientHello]
        domain = None
        for ext in (getattr(hello, "ext", None) or []):
            if getattr(ext, "type", None) == 0:
                for name in (getattr(ext, "servernames", None) or []):
                    raw_name = getattr(name, "servername", None)
                    if isinstance(raw_name, bytes):
                        domain = _decode_idna_bytes(raw_name)
                    elif raw_name is not None:
                        domain = str(raw_name).strip().lower()
                    if domain:
                        break
            if domain:
                break

        if not domain:
            return []

        tcp = pkt.getlayer(TCP)
        ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        if tcp is None or ip is None:
            return []

        return [
            {
                "packet_time": packet_time,
                "client_ip": str(getattr(ip, "src", "")),
                "server_ip": str(getattr(ip, "dst", "")),
                "domain": domain,
                "port_src": int(getattr(tcp, "sport", 0)),
                "port_dst": int(getattr(tcp, "dport", 0)),
            }
        ]
    except Exception:
        return []


def get_https_client_segment(pkt: Any, payload_limit: int, tls_ports: tuple[int, ...]):
    tcp = pkt.getlayer(TCP)
    ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
    if tcp is None or ip is None:
        return None

    # SNI lives in client -> server ClientHello.
    if int(getattr(tcp, "dport", 0)) not in tls_ports:
        return None

    payload = _transport_payload_bytes(tcp, payload_limit)
    if not payload:
        return None

    flow_key = (
        str(getattr(ip, "src", "")),
        int(getattr(tcp, "sport", 0)),
        str(getattr(ip, "dst", "")),
        int(getattr(tcp, "dport", 0)),
    )
    seq = int(getattr(tcp, "seq", 0))
    return flow_key, seq, payload


def build_https_row_from_buffer(flow_key, packet_time: datetime, buffer: bytes) -> list[dict]:
    sni = _extract_tls_sni(buffer)
    if not sni:
        return []

    client_ip, port_src, server_ip, port_dst = flow_key
    return [
        {
            "packet_time": packet_time,
            "client_ip": client_ip,
            "server_ip": server_ip,
            "domain": sni,
            "port_src": port_src,
            "port_dst": port_dst,
        }
    ]


PARSERS = {
    "http": parse_http_rows,
    "https": parse_https_rows,
    "dns": parse_dns_rows,
}



def _transport_payload_bytes(transport_layer: Any, payload_limit: int) -> bytes:
    try:
        return bytes(transport_layer.payload)[:payload_limit]
    except Exception:
        return b""



def _client_server_for_tcp(ip_layer: Any, tcp: Any, service_port: int) -> tuple[str, str]:
    src_ip = str(getattr(ip_layer, "src", ""))
    dst_ip = str(getattr(ip_layer, "dst", ""))
    sport = int(getattr(tcp, "sport", 0))
    dport = int(getattr(tcp, "dport", 0))

    if sport == service_port:
        return dst_ip, src_ip
    return src_ip, dst_ip



def _extract_http_domain(payload: bytes) -> str | None:
    try:
        text = payload.decode("latin-1", errors="replace")
    except Exception:
        return None

    header_end = text.find("\r\n\r\n")
    if header_end == -1:
        header_end = text.find("\n\n")
    if header_end == -1:
        header_blob = text
    else:
        header_blob = text[:header_end]

    lines = [line.strip("\r") for line in header_blob.split("\n") if line]
    if not lines:
        return None

    first_line = lines[0].encode("latin-1", errors="replace")
    if not _HTTP_REQUEST_LINE_RE.match(first_line):
        return None

    for raw_line in lines[1:]:
        if ":" not in raw_line:
            continue
        key, value = raw_line.split(":", 1)
        if key.strip().lower() == "host":
            domain = value.strip().lower()
            return domain.split(":", 1)[0]

    try:
        path = _HTTP_REQUEST_LINE_RE.match(first_line).group(2).decode("latin-1", errors="replace")
        if path.startswith("http://") or path.startswith("https://"):
            host = urlsplit(path).hostname
            return host.lower() if host else None
    except Exception:
        return None

    return None



def _extract_tls_sni(payload: bytes) -> str | None:
    if len(payload) < 5:
        return None

    # Best effort: scan a wider prefix of the reassembled buffer for a TLS record
    # start. This helps when the beginning of the stream contains duplicate bytes,
    # TCP overlap, or when the first segment we saw is not the first segment of
    # the ClientHello.
    max_offset = min(max(0, len(payload) - 5), 4096)
    for offset in range(max_offset + 1):
        sni = _extract_tls_sni_from_start(payload[offset:])
        if sni:
            return sni
    return None



def _extract_tls_sni_from_start(payload: bytes) -> str | None:
    if len(payload) < 5:
        return None

    cursor = 0
    handshake_stream = bytearray()
    saw_handshake_record = False

    while cursor + 5 <= len(payload):
        content_type = payload[cursor]
        if content_type not in {20, 21, 22, 23}:
            # If we already started collecting handshake records, stop here and
            # try to parse what we have. Otherwise this offset is not a valid
            # TLS record start.
            if saw_handshake_record:
                break
            return None

        version_major = payload[cursor + 1]
        if version_major != 3:
            if saw_handshake_record:
                break
            return None

        record_len = int.from_bytes(payload[cursor + 3 : cursor + 5], "big")
        record_end = cursor + 5 + record_len
        if record_end > len(payload):
            break

        if content_type == 22:
            saw_handshake_record = True
            handshake_stream.extend(payload[cursor + 5 : record_end])
            sni = _extract_sni_from_handshake_stream(bytes(handshake_stream))
            if sni:
                return sni
        elif saw_handshake_record:
            # After the handshake starts, other record types are not useful for SNI.
            break

        cursor = record_end

    if handshake_stream:
        return _extract_sni_from_handshake_stream(bytes(handshake_stream))
    return None




def _extract_sni_from_handshake_stream(handshake_stream: bytes) -> str | None:
    hs_cursor = 0
    while hs_cursor + 4 <= len(handshake_stream):
        hs_type = handshake_stream[hs_cursor]
        hs_len = int.from_bytes(handshake_stream[hs_cursor + 1 : hs_cursor + 4], "big")
        hs_end = hs_cursor + 4 + hs_len
        if hs_end > len(handshake_stream):
            return None

        if hs_type == 1:
            sni = _extract_sni_from_client_hello(handshake_stream[hs_cursor + 4 : hs_end])
            if sni:
                return sni

        hs_cursor = hs_end

    return None

def _extract_sni_from_client_hello(hello: bytes) -> str | None:
    if len(hello) < 34:
        return None

    cursor = 0
    cursor += 2  # client version
    cursor += 32  # random

    if cursor >= len(hello):
        return None
    session_len = hello[cursor]
    cursor += 1 + session_len

    if cursor + 2 > len(hello):
        return None
    cipher_len = int.from_bytes(hello[cursor : cursor + 2], "big")
    cursor += 2 + cipher_len

    if cursor >= len(hello):
        return None
    compression_len = hello[cursor]
    cursor += 1 + compression_len

    if cursor + 2 > len(hello):
        return None
    ext_len = int.from_bytes(hello[cursor : cursor + 2], "big")
    cursor += 2
    ext_end = min(cursor + ext_len, len(hello))

    while cursor + 4 <= ext_end:
        ext_type = int.from_bytes(hello[cursor : cursor + 2], "big")
        ext_size = int.from_bytes(hello[cursor + 2 : cursor + 4], "big")
        cursor += 4
        ext_data = hello[cursor : cursor + ext_size]
        cursor += ext_size

        if ext_type == 0x0000 and len(ext_data) >= 5:
            list_len = int.from_bytes(ext_data[0:2], "big")
            if 2 + list_len > len(ext_data):
                return None
            inner = 2
            while inner + 3 <= len(ext_data):
                name_type = ext_data[inner]
                name_len = int.from_bytes(ext_data[inner + 1 : inner + 3], "big")
                inner += 3
                if inner + name_len > len(ext_data):
                    return None
                if name_type == 0:
                    return _decode_idna_bytes(ext_data[inner : inner + name_len])
                inner += name_len

    return None


def _decode_idna_bytes(value: bytes) -> str | None:
    raw = value.rstrip(b".")
    if not raw:
        return None

    try:
        return raw.decode("idna").rstrip(".").lower()
    except Exception:
        pass

    try:
        return raw.decode("utf-8", errors="ignore").rstrip(".").lower()
    except Exception:
        pass

    return raw.decode("latin-1", errors="ignore").rstrip(".").lower()


def _question_name(dns: DNS) -> str | None:
    qd = getattr(dns, "qd", None)
    if qd is None:
        return None
    return _decode_dns_name(getattr(qd, "qname", None))



def _decode_dns_name(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return _decode_idna_bytes(value)
    return str(value).rstrip(".").lower()
