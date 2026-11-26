"""Планировщик утреннего письма.

Отдельная корутина: спит до ближайших ``[report] time`` в часовом поясе
``[general] timezone`` (по умолчанию Europe/Moscow), отправляет сводку и
планирует следующие сутки. Если отправка не удалась — пишет в журнал и
пробует ещё раз через 15 минут (до трёх раз), чтобы короткий сбой почтового
сервера не оставил дежурного без сводки.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from .config import AppConfig
from .logging_setup import get_logger
from .mailer import ReportBuilder
from .status import Thresholds
from .storage import StateStore

log = get_logger("report")
RETRY_DELAY = timedelta(minutes=15)
MAX_ATTEMPTS = 3


def next_run(now: datetime, at_hour: int, at_minute: int, tz: ZoneInfo) -> datetime:
    """Ближайший момент ``at_hour:at_minute`` по зоне ``tz`` строго после ``now``."""
    local = now.astimezone(tz)
    candidate = local.replace(hour=at_hour, minute=at_minute, second=0, microsecond=0)
    if candidate <= local:
        candidate += timedelta(days=1)
    return candidate


class ReportScheduler:
    """Ежедневная отправка сводки."""

    def __init__(self, config: AppConfig, store: StateStore) -> None:
        self.config = config
        self.store = store
        self._stop = asyncio.Event()
        self._last_sent_at: datetime | None = None
        self._last_outcome: str | None = None

    def _builder(self) -> ReportBuilder:
        return ReportBuilder(
            smtp=self.config.smtp,
            report=self.config.report,
            thresholds=Thresholds(
                warning_days=self.config.general.warning_days,
                alert_days=self.config.general.alert_days,
            ),
        )

    async def send_now(self, *, reason: str = "вручную") -> bool:
        """Отправить сводку немедленно (используется и кнопкой в UI, и тестами)."""
        if not self.config.report.enabled:
            log.info("отправка сводки (%s) пропущена: [report] enabled=no", reason)
            return False
        if not self.config.report.has_recipients:
            log.warning("отправка сводки (%s) невозможна: не заданы получатели", reason)
            return False

        states = self.store.snapshot()
        if not states:
            log.warning("отправка сводки (%s) пропущена: нет данных о площадках", reason)
            return False

        log.info("формирование сводки (%s), площадок: %d", reason, len(states))
        builder = self._builder()
        loop = asyncio.get_running_loop()

        for attempt in range(1, MAX_ATTEMPTS + 1):
            outcome = await loop.run_in_executor(None, builder.send, states)
            self._last_outcome = outcome.summary
            if outcome.ok:
                self._last_sent_at = datetime.now().astimezone()
                log.info("сводка отправлена (%s): %s", reason, outcome.summary)
                return True

            log.error("попытка %d/%d отправить сводку не удалась: %s", attempt, MAX_ATTEMPTS, outcome.detail)
            if attempt < MAX_ATTEMPTS:
                await asyncio.sleep(RETRY_DELAY.total_seconds())
        return False

    async def run_forever(self) -> None:
        if not self.config.report.enabled:
            log.info("утренняя рассылка отключена в конфигурации ([report] enabled=no)")
            return

        tz = ZoneInfo(self.config.general.timezone)
        at = self.config.report.time
        log.info(
            "утренняя сводка запланирована на %02d:%02d %s, получатели: %s",
            at.hour,
            at.minute,
            self.config.general.timezone,
            ", ".join(self.config.report.recipients),
        )

        while not self._stop.is_set():
            target = next_run(datetime.now(tz), at.hour, at.minute, tz)
            delay = (target - datetime.now(tz)).total_seconds()
            log.debug("следующая отправка сводки: %s (через %.0f c)", target.isoformat(), delay)
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=max(1.0, delay))
                return  # остановка
            except TimeoutError:
                pass
            await self.send_now(reason="по расписанию")

    def stop(self) -> None:
        self._stop.set()

    @property
    def last_sent_at(self) -> datetime | None:
        return self._last_sent_at

    @property
    def next_scheduled_at(self) -> datetime | None:
        if not self.config.report.enabled:
            return None
        tz = ZoneInfo(self.config.general.timezone)
        at = self.config.report.time
        return next_run(datetime.now(tz), at.hour, at.minute, tz)

    @property
    def last_outcome(self) -> str | None:
        return self._last_outcome
