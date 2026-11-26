"""Отладочный SMTP-приёмник для демонстрации и тестов.

Полноценный MTA в закрытом контуре часто недоступен, а проверить письмо нужно.
Этот скрипт слушает порт, принимает письма от CertWatch и складывает их в
Maildir-подобный каталог, чтобы потом открыть .eml в любом почтовом клиенте:

    python tools/smtp_sink.py --host 127.0.0.1 --port 1025 --dir .cache/mail

Письма сохраняются как ``<каталог>/new/<timestamp>-<n>.eml``.

Для рабочей сети этот скрипт не нужен: в [smtp] прописывается настоящий релей.
"""

from __future__ import annotations

import argparse
import email
import email.policy
import sys
import threading
import time
from pathlib import Path

from aiosmtpd.controller import Controller


class FileStore:
    """Приёмник писем, сохраняющий их в каталог."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.new = directory / "new"
        self.new.mkdir(parents=True, exist_ok=True)
        self._counter = 0

    async def handle_DATA(self, server, session, envelope):
        self._counter += 1
        stamp = time.strftime("%Y%m%d-%H%M%S")
        path = self.new / f"{stamp}-{self._counter:03d}.eml"
        path.write_bytes(envelope.original_content or b"")
        try:
            message = email.message_from_bytes(path.read_bytes(), policy=email.policy.default)
            subject = str(message.get("Subject", ""))
            to = str(message.get("To", ""))
        except Exception:
            subject, to = "", ""
        print(f"[smtp-sink] {path.name}  to={to}  subject={subject}", flush=True)
        return "250 Message accepted for delivery"

    async def handle_RCPT(self, server, session, envelope, address, rcpt_options):
        envelope.rcpt_tos.append(address)
        return "250 OK"

    async def handle_MAIL(self, server, session, envelope, address, mail_options):
        envelope.mail_from = address
        return "250 OK"


def main() -> int:
    parser = argparse.ArgumentParser(description="Отладочный SMTP-приёмник CertWatch")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=1025)
    parser.add_argument("--dir", default=".cache/mail", help="куда сохранять .eml")
    args = parser.parse_args()

    store = FileStore(Path(args.dir).resolve())
    controller = Controller(store, hostname=args.host, port=args.port)
    controller.start()
    print(f"[smtp-sink] слушаю {args.host}:{args.port}, письма в {store.new}", flush=True)
    print("[smtp-sink] Ctrl+C для остановки", flush=True)
    # Controller держит свой event loop в отдельном потоке; здесь достаточно
    # просто блокировать главный поток до получения сигнала.
    stop = threading.Event()
    try:
        while not stop.wait(1.0):
            pass
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        controller.stop()
        print("[smtp-sink] остановлен", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
