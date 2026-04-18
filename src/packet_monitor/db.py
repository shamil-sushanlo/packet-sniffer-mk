from __future__ import annotations

from collections import defaultdict
from typing import Iterable

from sqlalchemy import create_engine
from sqlalchemy.engine import URL, Engine
from sqlalchemy.orm import sessionmaker

from packet_monitor.config import Settings
from packet_monitor.models import Base, DNSRecord, HTTPRecord, HTTPSRecord
from packet_monitor.types import InsertBatch

TABLE_TO_MODEL = {
    "http": HTTPRecord,
    "https": HTTPSRecord,
    "dns": DNSRecord,
}


def build_engine(settings: Settings) -> Engine:
    url = URL.create(
        drivername="mysql+pymysql",
        username=settings.db_user,
        password=settings.db_password,
        host=settings.db_host,
        port=settings.db_port,
        database=settings.db_name,
        query={"charset": settings.db_charset},
    )
    return create_engine(
        url,
        pool_pre_ping=True,
        pool_recycle=settings.db_pool_recycle,
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
        future=True,
    )


def create_session_factory(engine: Engine) -> sessionmaker:
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def create_tables(engine: Engine) -> None:
    Base.metadata.create_all(engine)



def flush_insert_batches(session_factory: sessionmaker, batches: Iterable[InsertBatch]) -> dict[str, int]:
    grouped: dict[str, list[dict]] = defaultdict(list)
    for batch in batches:
        if batch.rows:
            grouped[batch.table].extend(batch.rows)

    if not grouped:
        return {}

    session = session_factory()
    try:
        for table, rows in grouped.items():
            model = TABLE_TO_MODEL[table]
            session.bulk_insert_mappings(model, rows)
        session.commit()
        return {table: len(rows) for table, rows in grouped.items()}
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
