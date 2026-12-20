"""Ponto de entrada: python -m alerts_service.main"""

from __future__ import annotations

import logging
import signal
import time

import psycopg
import redis

from .config import Settings
from .consumer import ensure_groups, process_batch, process_pending

log = logging.getLogger("alerts")


def run(s: Settings) -> None:
    stop = False

    def _stop(*_: object) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    r = redis.Redis.from_url(s.redis_url, decode_responses=True)
    ensure_groups(r, s)
    log.info(
        "alerts iniciado: limiar=%s regras=%s ml=%s",
        s.threshold,
        s.rule_stream,
        s.ml_stream,
    )

    while not stop:
        try:
            with psycopg.connect(s.database_url, autocommit=True) as conn:
                process_pending(
                    r, conn, s
                )  # o que ficou sem XACK numa execucao anterior
                while not stop:
                    process_batch(r, conn, s)
        except (psycopg.OperationalError, redis.ConnectionError) as exc:
            log.error("dependencia indisponivel: %s; nova tentativa em 3s", exc)
            time.sleep(3)


def main() -> None:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    run(Settings.from_env())


if __name__ == "__main__":
    main()
