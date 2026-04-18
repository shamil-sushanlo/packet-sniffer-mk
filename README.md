# Packet Monitor Prototype

Прототип службы, которая принимает зеркалированный трафик через Scapy, выделяет DNS / HTTP / HTTPS события, извлекает полезные поля и записывает их в MySQL через SQLAlchemy + PyMySQL.

## Что делает

- слушает сетевой интерфейс, на который приходит зеркалированный трафик;
- классифицирует пакеты по DNS / HTTP / HTTPS;
- по DNS вытаскивает client IP, server IP, qname, qtype, rcode, answer IP list;
- по HTTP пытается извлечь method, host, path, user-agent, status code;
- по HTTPS пытается извлечь SNI, TLS version, ALPN из ClientHello;
- складывает в разные таблицы: `dns_records`, `http_records`, `https_records`;
- делает graceful shutdown по SIGINT / SIGTERM / SIGHUP.

## Структура проекта

```text
packet_proto/
├── .env.example
├── main.py
├── README.md
├── requirements.txt
└── src/
    └── packet_monitor/
        ├── __init__.py
        ├── app.py
        ├── classifier.py
        ├── config.py
        ├── db.py
        ├── logging_setup.py
        ├── models.py
        ├── parsers.py
        ├── signals.py
        ├── sniffer.py
        ├── types.py
        └── workers.py
```

## Подготовка

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Заполни `.env`:
- `SNIFF_IFACE` — интерфейс, на котором виден зеркалированный трафик;
- `DB_*` — доступ к MySQL;
- `SNIFF_FILTER` — если хочешь изменить фильтр;
- `PAYLOAD_SNAPSHOT_BYTES` — сколько байт raw payload копировать дальше.

## Запуск

```bash
PYTHONPATH=src python main.py
```

Обычно для sniffing нужны повышенные привилегии:

```bash
sudo PYTHONPATH=src .venv/bin/python main.py
```

## Важные ограничения прототипа

1. Это **packet-level prototype**, а не полный stream reassembly engine.
   - DNS работает хорошо на уровне пакета.
   - HTTP может не собрать всё, если запрос/ответ разбит на несколько TCP сегментов.
   - HTTPS извлекает SNI только из ClientHello, если он попал целиком в snapshot.

2. Для HTTPS SNI не гарантирован всегда:
   - часть соединений не даст SNI;
   - ECH может скрывать SNI.

3. В прототипе MikroTik API не используется.
   Если трафик уже приходит на интерфейс Linux-сервера, никакое прямое подключение к роутеру не нужно.

4. Если у тебя очень большой PPS, смотри на:
   - размеры очередей;
   - размер батча записи в БД;
   - лог `stats ... q_dns/q_http/q_https/q_db`.

## Таблицы

При старте приложение создаёт таблицы автоматически через SQLAlchemy ORM.

## Что можно улучшить дальше

- correlation query/response для DNS в отдельной таблице потоков/сессий;
- полноценный TCP reassembly для HTTP;
- deduplication / rate limiting;
- Prometheus metrics;
- RouterOS API интеграция;
- docker-compose для MySQL + сервиса.
