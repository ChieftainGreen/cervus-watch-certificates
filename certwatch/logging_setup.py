"""Логирование CertWatch в отдельный файл (/var/log/certwatch/certwatch.log).

Требования из ТЗ: журналировать начало проверки всех сайтов, сбои площадок,
результаты отправки почты и прочие ключевые события. Формат — обычный текст
с ISO-временем и уровнем, файл ротируется logrotate (см. deploy/logrotate).

Дополнительно поддерживается ``reconfigure`` — при получении SIGHUP сервис
перечитывает ini и переоткрывает лог-файл (после ротации это безопасно).
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

LOGGER_NAME = "certwatch"
_FORMAT = "%(asctime)s %(levelname)-8s [%(name)s] %(message)s"
_DATEFMT = "%Y-%m-%dT%H:%M:%S%z"


def setup_logging(
    path: Path,
    *,
    level: str = "INFO",
    console: bool = False,
    rotate_max_bytes: int = 20 * 1024 * 1024,
    rotate_backups: int = 5,
) -> logging.Logger:
    """Настроить корневой логгер сервиса. Повторный вызов переоткрывает файл."""
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False

    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass

    formatter = logging.Formatter(_FORMAT, datefmt=_DATEFMT)

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(path, encoding="utf-8")
    except OSError as exc:
        # Не падаем: сервис должен работать, а причину пишем в stderr → journald.
        print(f"certwatch: не удалось открыть лог-файл {path}: {exc}", file=sys.stderr)
        logger.addHandler(logging.StreamHandler(sys.stderr))
        logger.warning("логирование в файл %s недоступно: %s", path, exc)
        return logger

    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    if console:
        stream = logging.StreamHandler(sys.stderr)
        stream.setFormatter(formatter)
        logger.addHandler(stream)

    # Сторонние библиотеки не должны засорять журнал отладкой.
    for noisy in ("uvicorn.error", "uvicorn.access", "nicegui", "asyncio"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    return logger


def get_logger(name: str | None = None) -> logging.Logger:
    """Логгер сервиса или его дочерний логгер."""
    return logging.getLogger(LOGGER_NAME if not name else f"{LOGGER_NAME}.{name}")
