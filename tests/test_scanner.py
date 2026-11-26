"""Тесты хранилища, планировщика проверок и перечитывания конфигурации."""

from __future__ import annotations

import asyncio
import datetime as dt

import pytest

from certwatch.config import parse_config
from certwatch.models import (
    CertInfo,
    CheckResult,
    ErrorKind,
    Level,
    SiteConfig,
    TrustState,
)
from certwatch.scanner import Scanner
from certwatch.storage import StateStore


def make_result(reachable: bool = True, days: float = 100) -> CheckResult:
    now = dt.datetime.now(dt.timezone.utc)
    cert = CertInfo(
        subject="CN=a.example",
        issuer="CN=CA",
        common_name="a.example",
        san=("a.example",),
        not_before=now - dt.timedelta(days=1),
        not_after=now + dt.timedelta(days=days),
        serial="01",
        signature_algorithm="sha256WithRSAEncryption",
    )
    if not reachable:
        return CheckResult(reachable=False, error="нет связи", error_kind=ErrorKind.CONNECT)
    return CheckResult(reachable=True, http_status=200, trust=TrustState.TRUSTED, cert=cert)


CONFIG_TEXT = """
[general]
retry_count = 0
retry_delay_seconds = 0
refresh_interval_minutes = 60

[logging]
file = /tmp/certwatch-test.log

[report]
enabled = no

[sites]
https://a.example = Первая
https://b.example = Вторая
"""


def test_store_initialize_keeps_state() -> None:
    """Перечитывание конфигурации не теряет уже собранные данные."""
    store = StateStore()
    site_a = SiteConfig(url="https://a.example", comment="Первая")
    store.initialize((site_a,))
    store.update(site_a, result=make_result())

    # Новая конфигурация: тот же URL, но другой комментарий
    updated = SiteConfig(url="https://a.example", comment="Первая (обновлено)")
    store.initialize((updated,))
    states = store.snapshot()
    assert len(states) == 1
    assert states[0].site.comment == "Первая (обновлено)"
    assert states[0].result is not None  # данные сохранились


def test_consecutive_failures_and_last_good() -> None:
    store = StateStore()
    site = SiteConfig(url="https://a.example")
    store.initialize((site,))

    store.update(site, result=make_result(days=90))
    state = store.get(site.url)
    assert state is not None
    assert state.consecutive_failures == 0
    assert state.last_good is not None

    store.update(site, result=make_result(reachable=False))
    state = store.get(site.url)
    assert state is not None
    assert state.consecutive_failures == 1
    # Последний удачный результат сохраняется для показа сроков
    assert state.last_good is not None
    assert state.cert is not None
    assert state.data_is_stale is True

    store.update(site, result=make_result(reachable=False))
    state = store.get(site.url)
    assert state is not None
    assert state.consecutive_failures == 2

    store.update(site, result=make_result(days=80))
    state = store.get(site.url)
    assert state is not None
    assert state.consecutive_failures == 0
    assert state.data_is_stale is False


def test_scan_summary() -> None:
    store = StateStore()
    sites = (SiteConfig(url="https://a.example"), SiteConfig(url="https://b.example"))
    store.initialize(sites)

    summary = store.begin_scan(trigger="test")
    assert store.scan_running is True
    assert summary.total == 2

    store.update(sites[0], result=make_result())
    store.update(sites[1], result=make_result(reachable=False))
    store.finish_scan(summary)

    assert store.scan_running is False
    last = store.last_scan
    assert last is not None
    assert last.reachable == 1
    assert last.unreachable == 1
    assert last.finished_at is not None
    assert last.duration_seconds is not None


@pytest.mark.asyncio
async def test_scanner_uses_retries(monkeypatch) -> None:
    """Сбои повторяются retry_count раз, успех — нет."""
    config = parse_config(
        CONFIG_TEXT.replace("retry_count = 0", "retry_count = 2").replace(
            "[sites]\nhttps://a.example = Первая\nhttps://b.example = Вторая",
            "[sites]\nhttps://a.example = Первая",
        )
    )
    scanner = Scanner(config)
    calls: list[int] = []

    def fake_check(site, *, check_crl=False, crl_soft_fail=True):
        calls.append(1)
        # Первые две попытки — сбой, третья — успех
        if len(calls) < 3:
            return CheckResult(reachable=False, error="таймаут", error_kind=ErrorKind.TIMEOUT)
        return make_result()

    monkeypatch.setattr(scanner._checker, "check", fake_check)
    result = await scanner.check_site(config.sites[0])

    assert result.reachable
    assert result.attempts == 3
    assert len(calls) == 3


@pytest.mark.asyncio
async def test_scanner_gives_up_after_retries(monkeypatch) -> None:
    config = parse_config(
        CONFIG_TEXT.replace("retry_count = 0", "retry_count = 1").replace(
            "[sites]\nhttps://a.example = Первая\nhttps://b.example = Вторая",
            "[sites]\nhttps://a.example = Первая",
        )
    )
    scanner = Scanner(config)
    calls: list[int] = []

    def always_fails(site, *, check_crl=False, crl_soft_fail=True):
        calls.append(1)
        return CheckResult(reachable=False, error="порт закрыт", error_kind=ErrorKind.CONNECT)

    monkeypatch.setattr(scanner._checker, "check", always_fails)
    result = await scanner.check_site(config.sites[0])

    assert not result.reachable
    assert result.attempts == 2  # 1 попытка + 1 повтор
    assert len(calls) == 2

    state = scanner.store.get(config.sites[0].url)
    assert state is not None
    assert state.evaluation is not None
    assert state.evaluation.level is Level.CRITICAL


@pytest.mark.asyncio
async def test_scan_all_covers_every_site(monkeypatch) -> None:
    config = parse_config(CONFIG_TEXT)
    scanner = Scanner(config)

    def fake_check(site, *, check_crl=False, crl_soft_fail=True):
        return make_result(days=100 if "a.example" in site.url else -1)

    monkeypatch.setattr(scanner._checker, "check", fake_check)
    await scanner.scan_all(trigger="test")

    states = {s.site.url: s for s in scanner.store.snapshot()}
    assert len(states) == 2
    assert states["https://a.example"].evaluation.level is Level.OK
    assert states["https://b.example"].evaluation.level is Level.CRITICAL

    summary = scanner.store.last_scan
    assert summary is not None
    assert summary.trigger == "test"
    assert summary.total == 2
    assert summary.finished_at is not None


@pytest.mark.asyncio
async def test_one_site_crash_does_not_stop_scan(monkeypatch) -> None:
    """Исключение на одной площадке не должно обрывать весь проход."""
    config = parse_config(CONFIG_TEXT)
    scanner = Scanner(config)

    def flaky(site, *, check_crl=False, crl_soft_fail=True):
        if "b.example" in site.url:
            raise RuntimeError("неожиданная ошибка")
        return make_result()

    monkeypatch.setattr(scanner._checker, "check", flaky)
    await scanner.scan_all(trigger="test")

    states = {s.site.url: s for s in scanner.store.snapshot()}
    assert states["https://a.example"].evaluation.level is Level.OK
    # Второй сайт не получил результата, но состояние осталось валидным
    assert states["https://b.example"].evaluation is not None


@pytest.mark.asyncio
async def test_reload_config_adds_and_removes_sites(monkeypatch) -> None:
    config = parse_config(CONFIG_TEXT)
    scanner = Scanner(config)
    assert len(scanner.store) == 2

    new_text = """
[general]
retry_count = 0

[report]
enabled = no

[sites]
https://b.example = Вторая
https://c.example = Третья
"""
    scanner.reload_config(new_text)
    urls = {s.site.url for s in scanner.store.snapshot()}
    assert urls == {"https://b.example", "https://c.example"}
    assert scanner.store.config_reloaded_at is not None


@pytest.mark.asyncio
async def test_stop_interrupts_wait(monkeypatch) -> None:
    """stop() прерывает ожидание в run_forever, не дожидаясь интервала."""
    config = parse_config(CONFIG_TEXT.replace("refresh_interval_minutes = 60", "refresh_interval_minutes = 60"))
    scanner = Scanner(config)

    async def fake_scan(*, trigger="auto"):
        scanner.store.begin_scan(trigger=trigger)
        scanner.store.finish_scan(scanner.store.last_scan)

    monkeypatch.setattr(scanner, "scan_all", fake_scan)

    task = asyncio.create_task(scanner.run_forever())
    await asyncio.sleep(0.05)
    scanner.stop()
    await asyncio.wait_for(task, timeout=2.0)
    assert task.done()


@pytest.mark.asyncio
async def test_trigger_scan_works(monkeypatch) -> None:
    config = parse_config(CONFIG_TEXT)
    scanner = Scanner(config)
    seen: list[str] = []

    async def fake_scan(*, trigger="auto"):
        seen.append(trigger)

    monkeypatch.setattr(scanner, "scan_all", fake_scan)
    await scanner.trigger_scan(trigger="manual")
    assert seen == ["manual"]
