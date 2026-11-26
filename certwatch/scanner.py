"""Планировщик проверок: стартовая проверка, далее раз в час, повторы для сбоев.

Логика:

* при старте — полный проход по всем площадкам;
* далее — каждые ``refresh_interval_minutes`` минут;
* если площадка недоступна — до ``retry_count`` дополнительных попыток с
  интервалом ``retry_delay_seconds`` (по умолчанию 60 c), чтобы не поднимать
  тревогу из-за кратковременного сбоя;
* проверки выполняются параллельно в пуле потоков (``asyncio.to_thread``),
  чтобы один «зависший» сайт не задерживал остальные.

Модуль не зависит от NiceGUI: его можно запускать как отдельный процесс
(``python -m certwatch.scanner``), что удобно для отладки и cron-режима.
"""

from __future__ import annotations

import asyncio
import signal

from .checker import SiteChecker, SslContextFactory, TlsSettings, TlsSetupError
from .config import AppConfig, ConfigError, load_config, parse_config
from .logging_setup import get_logger, setup_logging
from .models import CheckResult, SiteConfig
from .status import Thresholds, evaluate, evaluate_pending
from .storage import StateStore
from .storage import store as global_store

log = get_logger("scanner")


class Scanner:
    """Оркестратор проверок: конфигурация + checker + хранилище."""

    def __init__(self, config: AppConfig, store: StateStore | None = None) -> None:
        self.config = config
        self.store = store if store is not None else global_store
        self._factory = SslContextFactory(
            TlsSettings(
                system_store=config.tls.system_store,
                custom_ca_dir=config.tls.custom_ca_dir,
                custom_ca_file=config.tls.custom_ca_file,
                min_tls_version=config.tls.min_tls_version,
            )
        )
        self._checker = SiteChecker(self._factory, timeout=config.general.request_timeout_seconds)
        self._thresholds = Thresholds(
            warning_days=config.general.warning_days,
            alert_days=config.general.alert_days,
        )
        self.store.initialize(config.sites)
        self._reload_lock = asyncio.Lock()
        self._stop_event = asyncio.Event()

    # ------------------------------------------------------------- конфигурация

    def reload_config(self, text: str | None = None) -> AppConfig:
        """Перечитать ini (или принять готовый текст) и обновить площадки."""
        source = self.config.source
        new_config = parse_config(text, source=source) if text is not None else load_config(source)  # type: ignore[arg-type]
        self.config = new_config
        self._factory = SslContextFactory(
            TlsSettings(
                system_store=new_config.tls.system_store,
                custom_ca_dir=new_config.tls.custom_ca_dir,
                custom_ca_file=new_config.tls.custom_ca_file,
                min_tls_version=new_config.tls.min_tls_version,
            )
        )
        self._checker = SiteChecker(self._factory, timeout=new_config.general.request_timeout_seconds)
        self._thresholds = Thresholds(
            warning_days=new_config.general.warning_days,
            alert_days=new_config.general.alert_days,
        )
        self.store.initialize(new_config.sites)
        self.store.mark_config_reloaded()
        log.info(
            "конфигурация перечитана: площадок=%d, интервал=%d мин, пороги=%d/%d дн.",
            len(new_config.sites),
            new_config.general.refresh_interval_minutes,
            new_config.general.warning_days,
            new_config.general.alert_days,
        )
        return new_config

    # ---------------------------------------------------------------- проверки

    async def check_site(self, site: SiteConfig, *, retry: bool = True) -> CheckResult:
        """Проверить одну площадку, при необходимости — с повторами."""
        store = self.store
        store.update(site, checking=True)

        attempts_allowed = 1 + (self.config.general.retry_count if retry else 0)
        attempt = 0
        result: CheckResult | None = None

        while attempt < attempts_allowed:
            attempt += 1
            try:
                result = await asyncio.to_thread(
                    self._checker.check,
                    site,
                    check_crl=self.config.tls.check_crl,
                    crl_soft_fail=self.config.tls.crl_soft_fail,
                )
            except TlsSetupError as exc:
                log.error("сайт %s: ошибка настройки TLS: %s", site.url, exc)
                raise
            result.attempts = attempt

            if result.reachable:
                break
            if attempt < attempts_allowed:
                log.warning(
                    "сайт %s недоступен (%s), повтор %d/%d через %d c",
                    site.url,
                    result.error,
                    attempt,
                    attempts_allowed - 1,
                    self.config.general.retry_delay_seconds,
                )
                await asyncio.sleep(self.config.general.retry_delay_seconds)

        assert result is not None
        debug = site.debug
        evaluation = evaluate(result, self._thresholds, debug=debug)
        store.update(site, result=result, evaluation=evaluation)

        if result.reachable:
            log.info(
                "сайт %s: OK, HTTP %s, доверие=%s, истекает %s (%s дн.), TLS %s",
                site.url,
                result.http_status if result.http_status is not None else "—",
                result.trust.value,
                result.cert.not_after.strftime("%Y-%m-%d") if result.cert else "—",
                f"{evaluation.days_left:.0f}" if evaluation.days_left is not None else "—",
                result.tls_version or "—",
            )
        else:
            log.error(
                "сайт %s НЕДОСТУПЕН (%s, попыток: %d): %s",
                site.url,
                result.error_kind.value if result.error_kind else "?",
                result.attempts,
                result.error,
            )

        if debug:
            log.info("сайт %s в дебаг-режиме: %s", site.url, site.debug_note or "без комментария")
        return result

    async def scan_all(self, *, trigger: str = "auto") -> None:
        """Полный проход по всем площадкам."""
        sites = list(self.config.sites)
        summary = self.store.begin_scan(trigger=trigger)
        log.info(
            "=== начало проверки всех площадок (%d шт., триггер: %s) ===",
            len(sites),
            trigger,
        )

        semaphore = asyncio.Semaphore(8)

        async def guarded(site: SiteConfig) -> None:
            async with semaphore:
                try:
                    await self.check_site(site)
                except TlsSetupError as exc:
                    log.error("сайт %s: проверка прервана из-за настройки TLS: %s", site.url, exc)
                    self.store.update(site, evaluation=evaluate_pending(debug=site.debug))
                except Exception as exc:
                    log.exception("сайт %s: непредвиденная ошибка проверки: %s", site.url, exc)
                    self.store.update(site, evaluation=evaluate_pending(debug=site.debug))

        try:
            await asyncio.gather(*(guarded(site) for site in sites))
        finally:
            self.store.finish_scan(summary)
            duration = summary.duration_seconds or 0
            log.info(
                "=== проверка завершена за %.1f c: доступно %d, недоступно %d, ошибок %d ===",
                duration,
                summary.reachable,
                summary.unreachable,
                summary.errors,
            )

    # ------------------------------------------------------------- расписание

    async def run_forever(self) -> None:
        """Стартовая проверка и далее по интервалу; корректно реагирует на stop()."""
        log.info(
            "CertWatch запущен: площадок=%d, интервал=%d мин, пороги WARNING=%d / ALERT=%d дн.",
            len(self.config.sites),
            self.config.general.refresh_interval_minutes,
            self.config.general.warning_days,
            self.config.general.alert_days,
        )
        if self.config.sites and any(s.debug for s in self.config.sites):
            log.info(
                "в дебаг-режиме: %s",
                ", ".join(s.url for s in self.config.sites if s.debug),
            )

        await self.scan_all(trigger="startup")

        while not self._stop_event.is_set():
            interval = max(60, self.config.general.refresh_interval_minutes * 60)
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=interval)
                break  # получен сигнал остановки
            except TimeoutError:
                pass
            try:
                await self.scan_all(trigger="schedule")
            except Exception as exc:
                log.exception("ошибка плановой проверки: %s", exc)

    def stop(self) -> None:
        self._stop_event.set()

    async def trigger_scan(self, *, trigger: str = "manual") -> None:
        """Ручной запуск проверки (например, после перечитывания конфигурации)."""
        async with self._reload_lock:
            await self.scan_all(trigger=trigger)

    # ---------------------------------------------------------------- служебное

    def status_line(self) -> str:
        scan = self.store.last_scan
        if scan is None:
            return "проверок ещё не было"
        finished = scan.finished_at.astimezone().strftime("%Y-%m-%d %H:%M:%S") if scan.finished_at else "идёт"
        return f"последняя проверка: {finished}, доступно {scan.reachable}/{scan.total}"


async def main() -> None:
    """Автономный запуск сканера (без веб-интерфейса)."""
    import argparse

    parser = argparse.ArgumentParser(description="CertWatch: проверка сертификатов без веб-интерфейса")
    parser.add_argument("-c", "--config", default="/etc/certwatch/certwatch.ini")
    parser.add_argument("--once", action="store_true", help="один проход и выход")
    parser.add_argument(
        "--json",
        action="store_true",
        help="напечатать результат прохода в JSON (вместе с --once)",
    )
    args = parser.parse_args()

    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"certwatch: ошибка конфигурации: {exc}")
        raise SystemExit(2) from exc

    setup_logging(
        config.logging.file,
        level=config.logging.level,
        console=config.logging.console,
        rotate_max_bytes=config.logging.rotate_max_bytes,
        rotate_backups=config.logging.rotate_backups,
    )
    scanner = Scanner(config)
    await scanner.scan_all(trigger="cli")

    if args.once:
        if args.json:
            import json

            print(
                json.dumps(
                    {
                        state.site.url: {
                            "level": state.evaluation.level.label if state.evaluation else "UNKNOWN",
                            "summary": state.evaluation.summary if state.evaluation else "",
                            "days_left": round(state.evaluation.days_left, 1)
                            if state.evaluation and state.evaluation.days_left is not None
                            else None,
                        }
                        for state in scanner.store.snapshot()
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
        return

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, scanner.stop)
    await scanner.run_forever()


if __name__ == "__main__":
    asyncio.run(main())
