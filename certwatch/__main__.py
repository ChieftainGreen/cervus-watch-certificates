"""Точка входа CertWatch: веб-интерфейс + планировщик + утренняя сводка.

Всё живёт в одном процессе: uvicorn/NiceGUI обслуживает страницу, а фоновые
корутины в том же event loop выполняют проверки и отправляют письма. Так
администратору достаточно одного systemd-юнита, а состояние (RAM-only) не
нужно разделять между процессами.

Запуск:
    certwatch                      # /etc/certwatch/certwatch.ini
    certwatch --config ./local.ini --port 8080
    certwatch --check-only         # один проход и выход (для cron/отладки)
    certwatch --test-email         # проверить настройку почты прямо сейчас
"""

from __future__ import annotations

import argparse
import asyncio
import signal
import sys

from . import __version__
from .config import DEFAULT_CONFIG_PATH, AppConfig, ConfigError, load_config
from .logging_setup import get_logger, setup_logging
from .report_scheduler import ReportScheduler
from .scanner import Scanner

log = get_logger("app")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="certwatch",
        description="Мониторинг веб-сертификатов: веб-интерфейс, проверки, утренняя сводка",
    )
    parser.add_argument(
        "-c",
        "--config",
        default=str(DEFAULT_CONFIG_PATH),
        help=f"путь к ini-файлу (по умолчанию {DEFAULT_CONFIG_PATH})",
    )
    parser.add_argument("--host", help="переопределить [general] host")
    parser.add_argument("--port", type=int, help="переопределить [general] port")
    parser.add_argument("--storage-secret", default=None, help="секрет NiceGUI для cookie (иначе из конфигурации)")
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="выполнить один проход проверки и выйти (без веб-интерфейса)",
    )
    parser.add_argument(
        "--no-scan-on-start",
        action="store_true",
        help="не запускать проверку сразу при старте (только по расписанию)",
    )
    parser.add_argument(
        "--test-email",
        "--testemail",
        action="store_true",
        dest="test_email",
        help="отправить проверочное письмо сейчас, не дожидаясь утренней сводки, и выйти",
    )
    parser.add_argument("--version", action="version", version=f"certwatch {__version__}")
    return parser


class Application:
    """Связка «сканер + сводка + веб-интерфейс» с единым жизненным циклом."""

    def __init__(self, config: AppConfig, *, secret: str | None = None) -> None:
        self.config = config
        self.config_holder = {"config": config}
        self.secret = secret or f"certwatch-{abs(hash(str(config.source))):x}"
        self.scanner = Scanner(config)
        self.scanner_holder = {"scanner": self.scanner}
        self.report = ReportScheduler(config, self.scanner.store)
        self._tasks: list[asyncio.Task] = []
        self._reload_requests = 0
        self._loop: asyncio.AbstractEventLoop | None = None
        # Фактически занятый сокет. uvicorn создаёт его один раз при старте,
        # поэтому смена host/port в ini требует перезапуска — и мы об этом скажем.
        self._bound: tuple[str, int] | None = None

    def mark_bound(self, host: str, port: int) -> None:
        """Запомнить адрес, который реально слушает сервис."""
        self._bound = (host, port)

    # ------------------------------------------------------------- жизненный цикл

    async def start_background(self, *, scan_on_start: bool = True) -> None:
        self._loop = asyncio.get_running_loop()
        if scan_on_start:
            self._tasks.append(asyncio.create_task(self.scanner.run_forever(), name="certwatch-scan"))
        self._tasks.append(asyncio.create_task(self.report.run_forever(), name="certwatch-report"))
        log.info("фоновые задачи запущены: %s", ", ".join(t.get_name() for t in self._tasks))

    def request_reload(self) -> None:
        """Пометить необходимость перечитать конфигурацию (вызывается из SIGHUP)."""
        self._reload_requests += 1
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        # Обработчик сигнала не должен сам делать блокирующий ввод-вывод:
        # планируем корутину и даём ей перечитать файл.
        loop.create_task(self.reload_config(), name="certwatch-reload")

    async def reload_config(self) -> None:
        """Перечитать ini, обновить площадки и запустить внеочередную проверку."""
        try:
            config = self.scanner.reload_config()
        except Exception as exc:  # плохой ini не должен ронять сервис
            log.error("не удалось перечитать конфигурацию: %s (продолжаю со старой)", exc)
            return

        self.config = config
        self.config_holder["config"] = config
        self.report.config = config

        # Сокет уже открыт, сменить адрес «на лету» нельзя. Раньше это выглядело
        # как «перечитал, но слушает по-прежнему 0.0.0.0» без объяснений.
        if self._bound is not None:
            was_host, was_port = self._bound
            want_host, want_port = config.general.host, config.general.port
            if was_host != want_host or was_port != want_port:
                log.warning(
                    "адрес прослушивания изменён в конфигурации (%s:%s → %s:%s), "
                    "но сокет открыт при старте: нужен перезапуск "
                    "(sudo systemctl restart certwatch). "
                    "Остальные настройки применены.",
                    was_host,
                    was_port,
                    want_host,
                    want_port,
                )
                self.config_holder["bind_notice"] = (
                    f"в конфигурации {want_host}:{want_port}, "
                    f"но сервис слушает {was_host}:{was_port} — нужен перезапуск"
                )

        log.info("конфигурация применена, запускаю проверку по новым площадкам")
        try:
            await self.scanner.trigger_scan(trigger="reload")
        except Exception as exc:  # сбой проверки не критичен для reload
            log.error("проверка после перечитывания не удалась: %s", exc)

    async def stop_background(self) -> None:
        self.scanner.stop()
        self.report.stop()
        for task in self._tasks:
            task.cancel()
        for task in self._tasks:
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
        self._tasks.clear()
        log.info("фоновые задачи остановлены")


def _install_signal_handlers(app: Application) -> None:
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, app.scanner.stop)
        except NotImplementedError:  # pragma: no cover - не на POSIX
            pass

    # SIGHUP: перечитать ini без остановки сервиса (sudo systemctl reload certwatch).
    try:
        loop.add_signal_handler(signal.SIGHUP, app.request_reload)
    except (NotImplementedError, AttributeError):  # pragma: no cover - не на POSIX
        pass


def run_app() -> None:
    """Запуск с веб-интерфейсом (используется systemd-юнитом)."""
    args = build_parser().parse_args()

    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"certwatch: ошибка конфигурации: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc

    setup_logging(
        config.logging.file,
        level=config.logging.level,
        console=config.logging.console,
        rotate_max_bytes=config.logging.rotate_max_bytes,
        rotate_backups=config.logging.rotate_backups,
    )
    log.info("CertWatch %s запускается (конфигурация: %s)", __version__, config.source)

    application = Application(config, secret=args.storage_secret)

    from nicegui import app as nicegui_app
    from nicegui import ui

    from .web import build_page

    build_page(application.config_holder, application.scanner_holder)

    host = args.host or config.general.host
    port = args.port or config.general.port

    @nicegui_app.on_startup
    async def _on_startup() -> None:
        _install_signal_handlers(application)
        await application.start_background(scan_on_start=not args.no_scan_on_start)

    @nicegui_app.on_shutdown
    async def _on_shutdown() -> None:
        await application.stop_background()

    application.mark_bound(host, port)
    for note in config.warnings:
        log.warning("конфигурация: %s", note)

    # Явно показываем, какой адрес занят: при host=0.0.0.0 полезно видеть,
    # что сервис доступен снаружи, а при 127.0.0.1 — что только локально.
    if host in ("0.0.0.0", "::"):
        log.info("веб-интерфейс слушает ВСЕ интерфейсы на порту %s (http://<адрес-сервера>:%s/)", port, port)
        log.info("чтобы закрыть доступ снаружи (например, для reverse-proxy), укажите host = 127.0.0.1")
    else:
        log.info("веб-интерфейс слушает только %s:%s", host, port)
    ui.run(
        host=host,
        port=port,
        title="CertWatch",
        favicon="🛡️",
        reload=False,
        show=False,
        storage_secret=application.secret,
        uvicorn_logging_level="warning",
    )


def run_check_only() -> None:
    """Один проход проверки без веб-интерфейса (удобно для cron/отладки)."""
    args = build_parser().parse_args()
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"certwatch: ошибка конфигурации: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc

    setup_logging(
        config.logging.file,
        level=config.logging.level,
        console=True,
        rotate_max_bytes=config.logging.rotate_max_bytes,
        rotate_backups=config.logging.rotate_backups,
    )
    scanner = Scanner(config)

    async def _run() -> int:
        await scanner.scan_all(trigger="cli")
        states = scanner.store.snapshot()
        worst = 0
        for state in states:
            level = state.evaluation.level if state.evaluation else None
            if level is not None:
                worst = max(worst, int(level))
            print(
                f"{(state.site.comment or state.site.host)[:44]:46s} "
                f"{state.evaluation.level.label if state.evaluation else '?':9s} "
                f"{(state.evaluation.summary if state.evaluation else '')[:70]}"
            )
        return worst

    worst_level = asyncio.run(_run())
    # Код возврата полезен в cron: 0 — всё хорошо, 1 — есть замечания, 2 — аварии.
    raise SystemExit(0 if worst_level == 0 else (2 if worst_level >= 2 else 1))


def run_test_email() -> None:
    """Проверка настройки почты: собрать сводку и отправить её прямо сейчас.

    Ничего не проверяет по сети (кроме SMTP): берёт то состояние, что есть в
    памяти... но памяти между процессами нет, поэтому делаем короткий проход —
    иначе письмо будет пустым. Зато сразу видно и содержимое, и работу SMTP.
    """
    args = build_parser().parse_args()
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"certwatch: ошибка конфигурации: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc

    setup_logging(
        config.logging.file,
        level=config.logging.level,
        console=True,
        rotate_max_bytes=config.logging.rotate_max_bytes,
        rotate_backups=config.logging.rotate_backups,
    )

    if not config.report.has_recipients:
        print(
            "certwatch: не заданы получатели — заполните 'to' в секции [report]",
            file=sys.stderr,
        )
        raise SystemExit(2)

    print(f"Получатели: {', '.join(config.report.recipients)}")
    print(f"SMTP: {config.smtp.host}:{config.smtp.port}"
          f"{' (SSL)' if config.smtp.ssl else (' (STARTTLS)' if config.smtp.starttls else '')}"
          f"{' с авторизацией' if config.smtp.auth else ''}")
    print("Проверяю площадки для наполнения письма...")

    scanner = Scanner(config)

    async def _run() -> int:
        await scanner.scan_all(trigger="test-email")
        scheduler = ReportScheduler(config, scanner.store)
        ok = await scheduler.send_now(reason="проверочное письмо")
        for state in scanner.store.snapshot():
            level = state.evaluation.level.label if state.evaluation else "?"
            mark = "!" if state.evaluation and int(state.evaluation.level) >= 2 else " "
            print(f" {mark} {level:9s} {(state.site.comment or state.site.host)[:48]}")
        print()
        if ok:
            print(f"Письмо отправлено. {scheduler.last_outcome}")
            return 0
        print(f"Письмо НЕ отправлено. {scheduler.last_outcome or 'см. журнал'}", file=sys.stderr)
        return 1

    raise SystemExit(asyncio.run(_run()))


def main() -> None:
    """Единая точка входа: флаги уводят в режимы без веб-интерфейса."""
    if "--check-only" in sys.argv:
        run_check_only()
        return
    if "--test-email" in sys.argv or "--testemail" in sys.argv:
        run_test_email()
        return
    run_app()


if __name__ == "__main__":
    main()
