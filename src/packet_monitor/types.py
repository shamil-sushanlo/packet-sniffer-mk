from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any


@dataclass(slots=True)
class PacketTask:
    protocol: str
    packet_time: datetime
    packet: Any


@dataclass(slots=True)
class InsertBatch:
    table: str
    rows: list[dict]
