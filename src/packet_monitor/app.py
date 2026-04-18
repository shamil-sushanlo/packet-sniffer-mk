from __future__ import annotations

import logging
from queue import Queue
from threading import Event, Thread
from time import sleep

from scapy.all import load_layer

from packet_monitor.config import Settings
from packet_monitor.db import build_engine, create_session_factory, create_tables
from packet_monitor.logging_setup import configure_logging
from packet_monitor.signals import install_signal_handlers
from packet_monitor.sniffer import PacketRouter, SnifferService, configure_tzsp_binding
from packet_monitor.types import InsertBatch, PacketTask
from packet_monitor.workers import db_writer, start_protocol_workers

logger = logging.getLogger(__name__)


class Application:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        configure_logging(settings.log_level)
        self.stop_event = Event()
        install_signal_handlers(self.stop_event)
        try:
            load_layer("tls")
        except Exception:
            logger.exception("Failed to load Scapy TLS layer")
        configure_tzsp_binding(settings.tzsp_port)

        self.engine = build_engine(settings)
        create_tables(self.engine)
        self.session_factory = create_session_factory(self.engine)

        self.dns_queue: Queue[PacketTask] = Queue(maxsize=settings.dns_queue_size)
        self.http_queue: Queue[PacketTask] = Queue(maxsize=settings.http_queue_size)
        self.https_queue: Queue[PacketTask] = Queue(maxsize=settings.https_queue_size)
        self.db_queue: Queue[InsertBatch] = Queue(maxsize=settings.db_queue_size)

        self.router = PacketRouter(
            dns_queue=self.dns_queue,
            http_queue=self.http_queue,
            https_queue=self.https_queue,
            tls_ports=settings.tls_ports,
        )
        self.sniffer = SnifferService(settings, self.router)
        self.protocol_workers = start_protocol_workers(
            dns_queue=self.dns_queue,
            http_queue=self.http_queue,
            https_queue=self.https_queue,
            db_queue=self.db_queue,
            stop_event=self.stop_event,
            payload_snapshot_bytes=settings.payload_snapshot_bytes,
            tls_ports=settings.tls_ports,
        )
        self.db_thread = Thread(
            target=db_writer,
            name="db-writer",
            daemon=True,
            args=(
                self.db_queue,
                self.session_factory,
                settings.db_batch_size,
                settings.db_flush_interval_ms,
                self.stop_event,
            ),
        )

    def run(self) -> None:
        logger.info(
            "Application starting db=%s iface=%s filter=%s",
            self.settings.db_name,
            self.settings.sniff_iface,
            self.settings.sniff_filter,
        )
        self.db_thread.start()
        self.sniffer.start()

        try:
            while not self.stop_event.is_set():
                sleep(5)
                logger.info(
                    (
                        "stats captured=%s dropped=%s routed_dns=%s routed_http=%s "
                        "routed_https=%s q_dns=%s q_http=%s q_https=%s q_db=%s"
                    ),
                    self.router.captured,
                    self.router.dropped,
                    self.router.routed_dns,
                    self.router.routed_http,
                    self.router.routed_https,
                    self.dns_queue.qsize(),
                    self.http_queue.qsize(),
                    self.https_queue.qsize(),
                    self.db_queue.qsize(),
                )
        except KeyboardInterrupt:
            logger.warning("KeyboardInterrupt received")
            self.stop_event.set()
        finally:
            self.shutdown()

    def shutdown(self) -> None:
        logger.warning("Shutdown started")
        self.stop_event.set()
        self.sniffer.stop()

        grace = max(1, self.settings.shutdown_grace_seconds)
        for _ in range(grace * 2):
            if (
                self.dns_queue.empty()
                and self.http_queue.empty()
                and self.https_queue.empty()
                and self.db_queue.empty()
            ):
                break
            sleep(0.5)

        self.protocol_workers.join_all(timeout=1.0)
        self.db_thread.join(timeout=2.0)
        self.engine.dispose()
        logger.warning("Shutdown completed")
