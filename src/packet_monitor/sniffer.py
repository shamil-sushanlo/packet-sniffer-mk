from __future__ import annotations

import logging
from datetime import datetime
from queue import Full, Queue
from threading import Lock
from typing import Any

from scapy.all import AsyncSniffer
from scapy.contrib.tzsp import TZSP
from scapy.layers.inet import UDP
from scapy.packet import bind_layers

from packet_monitor.classifier import classify_protocol, unwrap_tzsp_packet
from packet_monitor.config import Settings
from packet_monitor.types import PacketTask

logger = logging.getLogger(__name__)


def configure_tzsp_binding(tzsp_port: int) -> None:
    bind_layers(UDP, TZSP, sport=tzsp_port)
    bind_layers(UDP, TZSP, dport=tzsp_port)
    logger.info("TZSP binding configured on UDP port %s", tzsp_port)


class PacketRouter:
    def __init__(
        self,
        dns_queue: Queue[PacketTask],
        http_queue: Queue[PacketTask],
        https_queue: Queue[PacketTask],
        tls_ports: tuple[int, ...],
    ) -> None:
        self.dns_queue = dns_queue
        self.http_queue = http_queue
        self.https_queue = https_queue
        self.tls_ports = tls_ports

        self._lock = Lock()
        self.captured = 0
        self.dropped = 0
        self.routed_dns = 0
        self.routed_http = 0
        self.routed_https = 0

    def on_packet(self, pkt: Any) -> None:
        with self._lock:
            self.captured += 1

        inner_pkt = unwrap_tzsp_packet(pkt)
        protocol = classify_protocol(inner_pkt, self.tls_ports)
        if protocol is None:
            return

        task = PacketTask(
            protocol=protocol,
            packet_time=datetime.utcnow(),
            packet=inner_pkt,
        )

        try:
            if protocol == "dns":
                self.dns_queue.put_nowait(task)
                with self._lock:
                    self.routed_dns += 1
            elif protocol == "http":
                self.http_queue.put_nowait(task)
                with self._lock:
                    self.routed_http += 1
            elif protocol == "https":
                self.https_queue.put_nowait(task)
                with self._lock:
                    self.routed_https += 1
        except Full:
            with self._lock:
                self.dropped += 1
            logger.warning("protocol queue is full, dropping packet protocol=%s", protocol)


class SnifferService:
    def __init__(self, settings: Settings, router: PacketRouter) -> None:
        self.settings = settings
        self.router = router
        self._sniffer = AsyncSniffer(
            iface=self.settings.sniff_iface,
            filter=self.settings.sniff_filter,
            store=self.settings.sniff_store,
            prn=self.router.on_packet,
        )

    def start(self) -> None:
        logger.info(
            "Starting sniffer iface=%s filter=%s",
            self.settings.sniff_iface,
            self.settings.sniff_filter,
        )
        self._sniffer.start()

    def stop(self) -> None:
        try:
            logger.info("Stopping sniffer")
            self._sniffer.stop(join=True)
        except Exception:
            logger.exception("Sniffer stop failed")
