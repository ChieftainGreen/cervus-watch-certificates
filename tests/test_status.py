"""Тесты оценки состояния: пороги, дебаг-режим, приоритет причин."""

from __future__ import annotations

import datetime as dt

from certwatch.models import CertInfo, CheckResult, ErrorKind, Level, SiteConfig, TrustState
from certwatch.status import (
    Thresholds,
    evaluate,
    evaluate_pending,
    level_counts,
    severity_order,
)


def make_cert(days: float, *, not_before_days: float = -1) -> CertInfo:
    now = dt.datetime.now(dt.timezone.utc)
    return CertInfo(
        subject="CN=test.example",
        issuer="CN=Test CA",
        common_name="test.example",
        san=("test.example",),
        not_before=now + dt.timedelta(days=not_before_days),
        not_after=now + dt.timedelta(days=days),
        serial="abc123",
        signature_algorithm="sha256WithRSAEncryption",
    )


def ok_result(days: float = 100, *, trust: TrustState = TrustState.TRUSTED, status: int = 200) -> CheckResult:
    return CheckResult(
        reachable=True,
        http_status=status,
        trust=trust,
        cert=make_cert(days),
    )


def test_ok_site() -> None:
    evaluation = evaluate(ok_result(100), Thresholds())
    assert evaluation.level is Level.OK
    assert evaluation.row_level is Level.OK
    assert evaluation.summary == "в порядке"
    assert evaluation.short == "в порядке"


def test_warning_expiry_highlights_row() -> None:
    # Берём 45.5 дня: отображение всегда округляет вниз, чтобы не завышать срок.
    evaluation = evaluate(ok_result(45.5), Thresholds(warning_days=60, alert_days=30))
    assert evaluation.level is Level.WARNING
    assert evaluation.row_level is Level.WARNING
    assert "истекает через 45 дн." in evaluation.summary


def test_alert_expiry_highlights_row() -> None:
    evaluation = evaluate(ok_result(10), Thresholds(warning_days=60, alert_days=30))
    assert evaluation.level is Level.ALERT
    assert evaluation.row_level is Level.ALERT


def test_expired_is_critical() -> None:
    evaluation = evaluate(ok_result(-3), Thresholds())
    assert evaluation.level is Level.CRITICAL
    assert evaluation.row_level is Level.CRITICAL
    assert "истёк 3 дн. назад" in evaluation.summary


def test_unreachable_is_critical() -> None:
    result = CheckResult(reachable=False, error="порт 443 закрыт", error_kind=ErrorKind.CONNECT)
    evaluation = evaluate(result, Thresholds())
    assert evaluation.level is Level.CRITICAL
    assert evaluation.row_level is Level.CRITICAL
    assert evaluation.short == "нет связи"


def test_untrusted_does_not_affect_level() -> None:
    """Недоверенный серт не поднимает статус: во внутренней сети это норма.

    Отметка о недоверии остаётся в ``trust_ok`` и тексте, но ``level`` — OK,
    иначе десятки самоподписанных площадок делают сводку бесполезной.
    """
    result = ok_result(100, trust=TrustState.UNTRUSTED)
    result.trust_reason = "самоподписанный сертификат"
    evaluation = evaluate(result, Thresholds())
    assert evaluation.level is Level.OK
    assert evaluation.row_level is Level.OK
    assert evaluation.trust_ok is False
    assert "самоподписанный" in evaluation.summary
    assert evaluation.short == "самоподписанный сертификат"


def test_untrusted_with_expiry_keeps_expiry_level() -> None:
    """Недоверие не «съедает» проблему срока: она остаётся главной."""
    result = ok_result(20, trust=TrustState.UNTRUSTED)
    result.trust_reason = "самоподписанный сертификат"
    evaluation = evaluate(result, Thresholds())
    assert evaluation.level is Level.ALERT
    assert evaluation.row_level is Level.ALERT
    assert "истекает через" in evaluation.short


def test_untrusted_does_not_highlight_row() -> None:
    """Строка не красится из-за недоверия — только поле «Доверие»."""
    result = ok_result(100, trust=TrustState.UNTRUSTED)
    result.trust_reason = "самоподписанный сертификат"
    evaluation = evaluate(result, Thresholds())
    assert evaluation.row_level is Level.OK


def test_expiry_beats_trust_in_level() -> None:
    """Истёкший и недоверенный: остаётся CRITICAL, причина срока — первая."""
    # Доверие не влияет на уровень, поэтому проверяем именно текст причин.
    result = ok_result(-1, trust=TrustState.UNTRUSTED)
    result.trust_reason = "срок действия истёк"
    result.trust_code = 10
    evaluation = evaluate(result, Thresholds())
    assert evaluation.level is Level.CRITICAL
    assert evaluation.row_level is Level.CRITICAL
    # Дубль «срок действия истёк» не добавляется второй раз
    assert evaluation.summary.count("истёк") == 1


def test_server_error_is_warning_without_row_highlight() -> None:
    result = ok_result(100, status=502)
    evaluation = evaluate(result, Thresholds())
    assert evaluation.level is Level.WARNING
    assert evaluation.row_level is Level.OK
    assert "HTTP 502" in evaluation.summary


def test_client_error_ignored() -> None:
    """4xx — это фильтр ботов, а не авария."""
    evaluation = evaluate(ok_result(100, status=403), Thresholds())
    assert evaluation.level is Level.OK


def test_not_yet_valid_warns() -> None:
    result = CheckResult(
        reachable=True,
        http_status=200,
        trust=TrustState.TRUSTED,
        cert=make_cert(100, not_before_days=5),
    )
    evaluation = evaluate(result, Thresholds())
    assert evaluation.level is Level.WARNING
    assert "не вступил в силу" in evaluation.summary


def test_debug_mode_suppresses_level() -> None:
    evaluation = evaluate(ok_result(5), Thresholds(), debug=True)
    assert evaluation.level is Level.OK
    assert evaluation.row_level is Level.OK
    assert "дебаг-режим" in evaluation.summary
    assert "истекает" in evaluation.summary  # детали сохранены


def test_debug_mode_on_unreachable() -> None:
    result = CheckResult(reachable=False, error="нет маршрута")
    evaluation = evaluate(result, Thresholds(), debug=True)
    assert evaluation.level is Level.OK
    assert evaluation.row_level is Level.OK


def test_missing_certificate() -> None:
    result = CheckResult(reachable=True, trust=TrustState.UNKNOWN)
    evaluation = evaluate(result, Thresholds())
    assert evaluation.level is Level.WARNING
    assert evaluation.short == "нет данных"


def test_pending_evaluation() -> None:
    evaluation = evaluate_pending()
    assert evaluation.level is Level.OK
    assert evaluation.short == "ожидает проверки"


def test_severity_order_critical_first() -> None:
    sites = [
        SiteConfig(url="https://ok.example", comment="Б"),
        SiteConfig(url="https://bad.example", comment="А"),
    ]
    evaluations = [evaluate(ok_result(100), Thresholds()), evaluate(ok_result(-1), Thresholds())]
    ordered = sorted(zip(sites, evaluations, strict=True), key=severity_order)
    assert ordered[0][0].url == "https://bad.example"


def test_level_counts() -> None:
    site = SiteConfig(url="https://a.example")
    counts = level_counts(
        [
            (site, evaluate(ok_result(100), Thresholds())),
            (site, evaluate(ok_result(10), Thresholds())),
            (site, None),
        ]
    )
    assert counts[Level.OK] == 2
    assert counts[Level.ALERT] == 1
    assert counts[Level.CRITICAL] == 0
