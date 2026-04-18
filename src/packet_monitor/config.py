from __future__ import annotations

import os
from dataclasses import dataclass

from dotenv import load_dotenv


@dataclass(slots=True)
class Settings:
    app_name: str
    log_level: str

    db_host: str
    db_port: int
    db_name: str
    db_user: str
    db_password: str
    db_charset: str
    db_pool_size: int
    db_max_overflow: int
    db_pool_recycle: int

    sniff_iface: str
    sniff_filter: str
    sniff_store: bool
    tzsp_port: int
    payload_snapshot_bytes: int
    tls_ports: tuple[int, ...]

    dns_queue_size: int
    http_queue_size: int
    https_queue_size: int
    db_queue_size: int

    db_batch_size: int
    db_flush_interval_ms: int
    shutdown_grace_seconds: int


def _get_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}



def load_settings(dotenv_path: str | None = None) -> Settings:
    load_dotenv(dotenv_path=dotenv_path)

    return Settings(
        app_name=os.getenv("APP_NAME", "packet-monitor"),
        log_level=os.getenv("LOG_LEVEL", "INFO").upper(),
        db_host=os.getenv("DB_HOST", "127.0.0.1"),
        db_port=int(os.getenv("DB_PORT", "3306")),
        db_name=os.getenv("DB_NAME", "packet_monitor"),
        db_user=os.getenv("DB_USER", "packet_user"),
        db_password=os.getenv("DB_PASSWORD", "packet_pass"),
        db_charset=os.getenv("DB_CHARSET", "utf8mb4"),
        db_pool_size=int(os.getenv("DB_POOL_SIZE", "10")),
        db_max_overflow=int(os.getenv("DB_MAX_OVERFLOW", "20")),
        db_pool_recycle=int(os.getenv("DB_POOL_RECYCLE", "3600")),
        sniff_iface=os.getenv("SNIFF_IFACE", "eth0"),
        sniff_filter=os.getenv("SNIFF_FILTER", "udp port 37008"),
        sniff_store=_get_bool("SNIFF_STORE", False),
        tzsp_port=int(os.getenv("TZSP_PORT", "37008")),
        payload_snapshot_bytes=int(os.getenv("PAYLOAD_SNAPSHOT_BYTES", "8192")),
        tls_ports=tuple(
            int(part.strip())
            for part in os.getenv("TLS_PORTS", "443,5228,5223,8443").split(",")
            if part.strip()
        ),
        dns_queue_size=int(os.getenv("DNS_QUEUE_SIZE", "20000")),
        http_queue_size=int(os.getenv("HTTP_QUEUE_SIZE", "20000")),
        https_queue_size=int(os.getenv("HTTPS_QUEUE_SIZE", "20000")),
        db_queue_size=int(os.getenv("DB_QUEUE_SIZE", "50000")),
        db_batch_size=int(os.getenv("DB_BATCH_SIZE", "250")),
        db_flush_interval_ms=int(os.getenv("DB_FLUSH_INTERVAL_MS", "300")),
        shutdown_grace_seconds=int(os.getenv("SHUTDOWN_GRACE_SECONDS", "10")),
    )
