from __future__ import annotations

import logging
from dataclasses import dataclass, field
from queue import Empty, Full, Queue
from threading import Event, Thread
from time import monotonic

from packet_monitor.db import flush_insert_batches
from packet_monitor.parsers import PARSERS, build_https_row_from_buffer, build_https_row_from_packet, get_https_client_segment
from packet_monitor.types import InsertBatch, PacketTask

logger = logging.getLogger(__name__)


class WorkerSet:
    def __init__(self) -> None:
        self.threads: list[Thread] = []

    def add(self, thread: Thread) -> None:
        self.threads.append(thread)

    def start_all(self) -> None:
        for thread in self.threads:
            thread.start()

    def join_all(self, timeout: float | None = None) -> None:
        for thread in self.threads:
            thread.join(timeout=timeout)


@dataclass
class TLSFlowState:
    packet_time: object
    first_seen: float
    last_seen: float
    start_seq: int | None = None
    last_attempted_buffer_len: int = 0
    segments: dict[int, bytes] = field(default_factory=dict)



def start_protocol_workers(
    dns_queue: Queue[PacketTask],
    http_queue: Queue[PacketTask],
    https_queue: Queue[PacketTask],
    db_queue: Queue[InsertBatch],
    stop_event: Event,
    payload_snapshot_bytes: int,
    tls_ports: tuple[int, ...],
) -> WorkerSet:
    workers = WorkerSet()
    workers.add(Thread(
        target=protocol_worker,
        name="worker-dns",
        daemon=True,
        args=("dns", dns_queue, db_queue, stop_event, payload_snapshot_bytes),
    ))
    workers.add(Thread(
        target=protocol_worker,
        name="worker-http",
        daemon=True,
        args=("http", http_queue, db_queue, stop_event, payload_snapshot_bytes),
    ))
    workers.add(Thread(
        target=https_worker,
        name="worker-https",
        daemon=True,
        args=(https_queue, db_queue, stop_event, payload_snapshot_bytes, tls_ports),
    ))
    workers.start_all()
    return workers



def protocol_worker(
    protocol: str,
    task_queue: Queue[PacketTask],
    db_queue: Queue[InsertBatch],
    stop_event: Event,
    payload_snapshot_bytes: int,
) -> None:
    parser = PARSERS[protocol]

    while not stop_event.is_set() or not task_queue.empty():
        try:
            task = task_queue.get(timeout=0.5)
        except Empty:
            continue

        try:
            rows = parser(task.packet, task.packet_time, payload_snapshot_bytes)
            if rows:
                _enqueue_db_batch(db_queue, InsertBatch(table=protocol, rows=rows))
        except Exception:
            logger.exception("Protocol worker failed protocol=%s", protocol)
        finally:
            task_queue.task_done()



def https_worker(
    task_queue: Queue[PacketTask],
    db_queue: Queue[InsertBatch],
    stop_event: Event,
    payload_snapshot_bytes: int,
    tls_ports: tuple[int, ...],
) -> None:
    flows: dict[tuple, TLSFlowState] = {}
    flow_ttl_seconds = 45.0
    max_buffer_bytes = max(262144, payload_snapshot_bytes * 16)

    while not stop_event.is_set() or not task_queue.empty():
        now = monotonic()
        _expire_tls_flows(flows, now, flow_ttl_seconds)

        try:
            task = task_queue.get(timeout=0.5)
        except Empty:
            continue

        try:
            direct_rows = build_https_row_from_packet(task.packet, task.packet_time)
            if direct_rows:
                _enqueue_db_batch(db_queue, InsertBatch(table="https", rows=direct_rows))
                continue

            segment = get_https_client_segment(task.packet, payload_snapshot_bytes, tls_ports)
            if not segment:
                continue

            flow_key, seq, payload = segment
            state = flows.get(flow_key)
            if state is None:
                state = TLSFlowState(
                    packet_time=task.packet_time,
                    first_seen=now,
                    last_seen=now,
                    start_seq=seq,
                )
                flows[flow_key] = state

            state.last_seen = now
            if state.start_seq is None or seq < state.start_seq:
                state.start_seq = seq
            state.segments.setdefault(seq, payload)

            buffer = _assemble_tls_buffer(state, max_buffer_bytes)
            if not buffer:
                continue

            # Avoid re-parsing the exact same buffer on every packet. Re-try only
            # when the contiguous reassembled prefix has grown.
            if len(buffer) <= state.last_attempted_buffer_len:
                continue
            state.last_attempted_buffer_len = len(buffer)

            # Very small buffers almost never contain a full ClientHello.
            if len(buffer) < 128:
                continue

            rows = build_https_row_from_buffer(flow_key, state.packet_time, buffer)
            if rows:
                _enqueue_db_batch(db_queue, InsertBatch(table="https", rows=rows))
                flows.pop(flow_key, None)
        except Exception:
            logger.exception("HTTPS worker failed")
        finally:
            task_queue.task_done()


def _assemble_tls_buffer(state: TLSFlowState, max_buffer_bytes: int) -> bytes:
    if state.start_seq is None:
        return b""

    cursor = state.start_seq
    chunks: list[bytes] = []
    total = 0

    for seq in sorted(state.segments):
        data = state.segments[seq]
        end = seq + len(data)

        if end <= cursor:
            continue
        if seq > cursor:
            break

        offset = max(0, cursor - seq)
        chunk = data[offset:]
        if not chunk:
            continue

        chunks.append(chunk)
        total += len(chunk)
        cursor = end

        if total >= max_buffer_bytes:
            break

    return b"".join(chunks)


def _expire_tls_flows(flows: dict[tuple, TLSFlowState], now: float, ttl_seconds: float) -> None:
    expired = [key for key, state in flows.items() if now - state.last_seen > ttl_seconds]
    for key in expired:
        flows.pop(key, None)


def db_writer(
    db_queue: Queue[InsertBatch],
    session_factory,
    batch_size: int,
    flush_interval_ms: int,
    stop_event: Event,
) -> None:
    flush_seconds = flush_interval_ms / 1000.0
    batch: list[InsertBatch] = []
    buffered_rows = 0
    last_flush = monotonic()

    while not stop_event.is_set() or not db_queue.empty() or batch:
        timeout = max(0.0, flush_seconds - (monotonic() - last_flush))
        try:
            item = db_queue.get(timeout=timeout)
            batch.append(item)
            buffered_rows += len(item.rows)
            db_queue.task_done()
        except Empty:
            pass

        if batch and (buffered_rows >= batch_size or monotonic() - last_flush >= flush_seconds):
            try:
                stats = flush_insert_batches(session_factory, batch)
                logger.info(
                    "DB flush done: dns=%s http=%s https=%s",
                    stats.get("dns", 0),
                    stats.get("http", 0),
                    stats.get("https", 0),
                    # quic count is omitted from this log format intentionally
                )
            except Exception:
                logger.exception("DB flush failed")
            finally:
                batch.clear()
                buffered_rows = 0
                last_flush = monotonic()



def _enqueue_db_batch(db_queue: Queue[InsertBatch], batch: InsertBatch) -> None:
    try:
        db_queue.put_nowait(batch)
    except Full:
        logger.warning("DB queue is full, dropping rows table=%s count=%s", batch.table, len(batch.rows))
