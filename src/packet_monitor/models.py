from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, Integer, String
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class HTTPRecord(Base):
    __tablename__ = "http_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    packet_time: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    client_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    server_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    port_src: Mapped[int] = mapped_column(Integer, nullable=False)
    port_dst: Mapped[int] = mapped_column(Integer, nullable=False)


class HTTPSRecord(Base):
    __tablename__ = "https_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    packet_time: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    client_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    server_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    port_src: Mapped[int] = mapped_column(Integer, nullable=False)
    port_dst: Mapped[int] = mapped_column(Integer, nullable=False)


class DNSRecord(Base):
    __tablename__ = "dns_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    packet_time: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    client_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    ip_address: Mapped[str] = mapped_column(String(45), nullable=False, index=True)

