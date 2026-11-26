"""Тесты расписания утренней сводки и обработки ошибок отправки."""

from __future__ import annotations

import datetime as dt
from zoneinfo import ZoneInfo

import pytest

from certwatch.config import parse_config
from certwatch.mailer import SendOutcome
from certwatch.report_scheduler import ReportScheduler, next_run
from certwatch.scanner import Scanner

MSK = ZoneInfo("Europe/Moscow")

CONFIG = """
[general]
timezone = Europe/Moscow
retry_count = 0

[report]
enabled = yes
time = 07:00
to = admin@example.com

[smtp]
host = 127.0.0.1
port = 1025

[sites]
https://a.example = Первая
"""


def test_next_run_same_day() -> None:
    now = dt.datetime(2026, 10, 24, 5, 30, tzinfo=MSK)
    target = next_run(now, 7, 0, MSK)
    assert target == dt.datetime(2026, 10, 24, 7, 0, tzinfo=MSK)


def test_next_run_rolls_to_tomorrow() -> None:
    now = dt.datetime(2026, 10, 24, 8, 0, tzinfo=MSK)
    target = next_run(now, 7, 0, MSK)
    assert target == dt.datetime(2026, 10, 25, 7, 0, tzinfo=MSK)


def test_next_run_exact_time_rolls_forward() -> None:
    """Ровно в момент отправки планируем уже следующие сутки."""
    now = dt.datetime(2026, 10, 24, 7, 0, tzinfo=MSK)
    target = next_run(now, 7, 0, MSK)
    assert target == dt.datetime(2026, 10, 25, 7, 0, tzinfo=MSK)


def test_next_run_handles_other_timezone() -> None:
    """Время в UTC, но сводка по Москве."""
    now = dt.datetime(2026, 10, 24, 2, 0, tzinfo=dt.timezone.utc)  # 05:00 МСК
    target = next_run(now, 7, 0, MSK)
    assert target.astimezone(MSK).hour == 7
    assert target.astimezone(MSK).day == 24


@pytest.fixture
def scheduler():
    config = parse_config(CONFIG)
    scanner = Scanner(config)
    return ReportScheduler(config, scanner.store)


@pytest.mark.asyncio
async def test_send_now_reports_failure_without_states() -> None:
    """Нет данных — отправка не выполняется (нечего отправлять)."""
    from certwatch.storage import StateStore

    config = parse_config(CONFIG)
    scheduler = ReportScheduler(config, StateStore())  # пустое хранилище
    assert await scheduler.send_now(reason="тест") is False


@pytest.mark.asyncio
async def test_send_now_uses_builder(scheduler, monkeypatch) -> None:
    """Успешная отправка: результат попадает в состояние планировщика."""
    scanner = Scanner(scheduler.config)
    scheduler.store = scanner.store
    scanner.store.initialize(scanner.config.sites)

    from certwatch.models import CheckResult, TrustState
    from certwatch.status import evaluate

    site = scanner.config.sites[0]
    result = CheckResult(reachable=True, http_status=200, trust=TrustState.TRUSTED, cert=None)
    scanner.store.update(site, result=result, evaluation=evaluate(result, __import__(
        "certwatch.status", fromlist=["Thresholds"]).Thresholds()))

    sent: list[int] = []

    def fake_send(states, *, generated_at=None):
        sent.append(len(states))
        return SendOutcome(True, "доставлено", ("admin@example.com",))

    monkeypatch.setattr("certwatch.report_scheduler.ReportBuilder.send", lambda self, states, generated_at=None: fake_send(states))
    assert await scheduler.send_now(reason="тест") is True
    assert sent == [1]
    assert scheduler.last_sent_at is not None


@pytest.mark.asyncio
async def test_send_disabled_by_config() -> None:
    config = parse_config(CONFIG.replace("enabled = yes", "enabled = no").replace(
        "to = admin@example.com", ""))
    scanner = Scanner(config)
    scheduler = ReportScheduler(config, scanner.store)
    assert await scheduler.send_now(reason="тест") is False


@pytest.mark.asyncio
async def test_send_retries_then_gives_up(scheduler, monkeypatch) -> None:
    """Три неудачных попытки — и сдаёмся, не блокируя сервис."""
    scanner = Scanner(scheduler.config)
    scheduler.store = scanner.store
    scanner.store.initialize(scanner.config.sites)

    attempts: list[int] = []

    def always_fails(self, states, generated_at=None):
        attempts.append(1)
        return SendOutcome(False, "сервер недоступен")

    monkeypatch.setattr("certwatch.report_scheduler.ReportBuilder.send", always_fails)
    monkeypatch.setattr("certwatch.report_scheduler.RETRY_DELAY", dt.timedelta(0))

    assert await scheduler.send_now(reason="тест") is False
    assert len(attempts) == 3


def test_next_scheduled_at(scheduler) -> None:
    target = scheduler.next_scheduled_at
    assert target is not None
    assert target.astimezone(MSK).hour == 7
    assert target.astimezone(MSK).minute == 0
    assert target > dt.datetime.now(MSK)


def test_next_scheduled_disabled() -> None:
    config = parse_config(CONFIG.replace("enabled = yes", "enabled = no").replace(
        "to = admin@example.com", ""))
    scheduler = ReportScheduler(config, Scanner(config).store)
    assert scheduler.next_scheduled_at is None
