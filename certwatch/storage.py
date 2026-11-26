"""Хранилище состояния в оперативной памяти.

По требованию ТЗ история нигде не сохраняется: после перезапуска сервис
начинает с чистого листа и заново сканирует все площадки. Поэтому здесь нет
ни базы, ни файлов — только словарь под :class:`threading.RLock`.

Проверки выполняются в пуле потоков (``asyncio.to_thread``), а читает состояние
веб-интерфейс из event loop — поэтому доступ синхронизирован.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .models import Evaluation, SiteConfig, SiteState


@dataclass
class ScanSummary:
    """Итоги одного полного прохода по всем площадкам."""

    started_at: datetime
    finished_at: datetime | None = None
    total: int = 0
    reachable: int = 0
    unreachable: int = 0
    errors: int = 0
    trigger: str = "auto"

    @property
    def duration_seconds(self) -> float | None:
        if self.finished_at is None:
            return None
        return (self.finished_at - self.started_at).total_seconds()


@dataclass
class StateStore:
    """Текущее состояние всех площадок (только RAM)."""

    _states: dict[str, SiteState] = field(default_factory=dict)
    _lock: threading.RLock = field(default_factory=threading.RLock)
    _last_scan: ScanSummary | None = None
    _scan_running: bool = False
    _config_reloaded_at: datetime | None = None

    # ------------------------------------------------------------------ setup

    def initialize(self, sites: tuple[SiteConfig, ...]) -> None:
        """Заполнить хранилище конфигурацией, сохранив уже собранные данные."""
        with self._lock:
            previous = self._states
            self._states = {}
            for site in sites:
                old = previous.get(site.url)
                if old is not None:
                    old.site = site  # обновляем комментарий/дебаг-флаг
                    self._states[site.url] = old
                else:
                    self._states[site.url] = SiteState(site=site)

    # ------------------------------------------------------------------ writes

    def update(
        self,
        site: SiteConfig,
        *,
        result=None,
        evaluation: Evaluation | None = None,
        checking: bool | None = None,
    ) -> None:
        with self._lock:
            state = self._states.get(site.url)
            if state is None:
                state = SiteState(site=site)
                self._states[site.url] = state
            if checking is not None:
                state.checking = checking
            if result is not None:
                state.result = result
                state.last_check_at = result.checked_at
                if result.reachable and result.cert is not None:
                    state.last_good = result
                    state.last_success_at = result.checked_at
                    state.consecutive_failures = 0
                else:
                    state.consecutive_failures += 1
                state.checking = False
            if evaluation is not None:
                state.evaluation = evaluation

    def begin_scan(self, *, trigger: str) -> ScanSummary:
        with self._lock:
            summary = ScanSummary(started_at=datetime.now(timezone.utc), total=len(self._states), trigger=trigger)
            self._last_scan = summary
            self._scan_running = True
            for state in self._states.values():
                state.checking = True
            return summary

    def finish_scan(self, summary: ScanSummary) -> None:
        with self._lock:
            summary.finished_at = datetime.now(timezone.utc)
            self._scan_running = False
            for state in self._states.values():
                state.checking = False
                if state.result is not None:
                    if state.result.reachable:
                        summary.reachable += 1
                    else:
                        summary.unreachable += 1
                    if state.result.error:
                        summary.errors += 1
            self._last_scan = summary

    def mark_config_reloaded(self) -> None:
        with self._lock:
            self._config_reloaded_at = datetime.now(timezone.utc)

    # ------------------------------------------------------------------ reads

    def snapshot(self) -> list[SiteState]:
        """Копия состояний для отрисовки (в порядке конфигурации)."""
        with self._lock:
            return list(self._states.values())

    def get(self, url: str) -> SiteState | None:
        with self._lock:
            return self._states.get(url)

    @property
    def last_scan(self) -> ScanSummary | None:
        with self._lock:
            return self._last_scan

    @property
    def scan_running(self) -> bool:
        with self._lock:
            return self._scan_running

    @property
    def config_reloaded_at(self) -> datetime | None:
        with self._lock:
            return self._config_reloaded_at

    def __len__(self) -> int:
        with self._lock:
            return len(self._states)


# Глобальное хранилище процесса: к нему обращаются планировщик и веб-интерфейс.
store = StateStore()
