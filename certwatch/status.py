"""Превращение результата проверки в итоговый статус площадки.

Правила (пороги берутся из ini):

* сайт недоступен — **CRITICAL**, строка красится целиком;
* сертификат истёк — **CRITICAL** (фиолетовый, строка целиком);
* истекает в течение ``alert_days`` (по умолчанию 30) — **ALERT** (красный, строка целиком);
* истекает в течение ``warning_days`` (по умолчанию 60) — **WARNING** (жёлтый, строка целиком);
* HTTP 5xx или сертификат «ещё не вступил в силу» — **WARNING**, красится только поле.

Доверие (самоподписанный, нет промежуточного, несовпадение имени, чужой корень)
**не влияет на статус**: во внутренней сети много самоподписанных сертификатов,
и это норма. Такие площадки остаются ``OK``, а отметка «не доверен» просто
показывается в своей колонке (и отдельным справочным блоком в письме).

Итоговый ``level`` — максимум из проблем срока и прочих проблем, а
``row_level`` показывает вклад именно «срока/недоступности»: по нему решается,
красить строку целиком или только ячейку.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from .models import CheckResult, Evaluation, Level, SiteConfig, TrustState


@dataclass(frozen=True)
class Thresholds:
    """Пороги из [general], в днях."""

    warning_days: int = 60
    alert_days: int = 30


def evaluate(result: CheckResult, thresholds: Thresholds, *, debug: bool = False) -> Evaluation:
    """Оценить состояние площадки по результату последней проверки."""
    if not result.reachable:
        reason = result.error or "сайт недоступен"
        return Evaluation(
            level=Level.OK if debug else Level.CRITICAL,
            row_level=Level.OK if debug else Level.CRITICAL,
            trust_ok=False,
            days_left=None,
            reasons=(f"недоступен: {reason}",),
            summary="дебаг-режим: алерты отключены" if debug else f"Недоступен — {reason}",
            short="алерты отключены" if debug else "нет связи",
        )

    cert = result.cert
    if cert is None:
        return Evaluation(
            level=Level.OK if debug else Level.WARNING,
            row_level=Level.OK if debug else Level.WARNING,
            trust_ok=False,
            days_left=None,
            reasons=("не удалось получить сертификат",),
            summary="Нет данных о сертификате",
            short="нет данных",
        )

    now = datetime.now(timezone.utc)
    days = (cert.not_after - now).total_seconds() / 86400

    expiry_level = Level.OK
    if days < 0:
        expiry_level = Level.CRITICAL
        reasons = [f"сертификат истёк {-int(days)} дн. назад"]
    elif days <= thresholds.alert_days:
        expiry_level = Level.ALERT
        reasons = [f"истекает через {int(days)} дн."]
    elif days <= thresholds.warning_days:
        expiry_level = Level.WARNING
        reasons = [f"истекает через {int(days)} дн."]
    else:
        reasons = []

    other_level = Level.OK
    trust_ok = result.trust is TrustState.TRUSTED
    if not trust_ok:
        # Причину берём из проверки, если она есть: «таймаут при проверке
        # доверия» полезнее, чем общее «не удалось проверить».
        reason = result.trust_reason or (
            "не удалось проверить доверие"
            if result.trust is TrustState.UNKNOWN
            else "сертификат не доверен"
        )
        # Коды 9/10 — это уже описанные выше проблемы срока: не дублируем текст.
        if not (result.trust_code in (9, 10) and expiry_level is not Level.OK):
            reasons.append(reason)
        # Сам факт недоверия статус не повышает: показывается в колонке «Доверие»
        # и в справочном блоке письма. Внутренние self-signed — обычная практика.

    if cert.not_before > now:
        # Код 9 — это та же ситуация, уже добавленная текстом выше: не дублируем
        # формулировку, но уровень поднимаем в любом случае.
        if "ещё не вступил в силу" not in " ".join(reasons):
            reasons.append("сертификат ещё не вступил в силу")
        other_level = Level.WARNING

    # 4xx — это ответ веб-сервера (бот-фильтр, закрытый раздел), TLS при этом цел;
    # тревогу поднимаем только на 5xx, когда приложение действительно сломано.
    if result.http_status is not None and result.http_status >= 500:
        reasons.append(f"HTTP {result.http_status}")
        other_level = Level.WARNING

    if debug:
        details = f" — {'; '.join(reasons)}" if reasons else ""
        return Evaluation(
            level=Level.OK,
            row_level=Level.OK,
            trust_ok=trust_ok,
            days_left=days,
            reasons=tuple(reasons),
            summary=f"дебаг-режим, алерты отключены{details}",
            short=(reasons[0] if reasons else "алерты отключены"),
        )

    level = max(expiry_level, other_level)
    return Evaluation(
        level=level,
        # Строку целиком красят только проблемы срока: доверие/HTTP — «прочие сбои».
        row_level=expiry_level,
        trust_ok=trust_ok,
        days_left=days,
        reasons=tuple(reasons),
        summary="в порядке" if not reasons else "; ".join(reasons),
        short=reasons[0] if reasons else "в порядке",
    )


def evaluate_pending(*, debug: bool = False) -> Evaluation:
    """Заглушка «ещё не проверяли» — до первого результата."""
    return Evaluation(
        level=Level.OK,
        row_level=Level.OK,
        trust_ok=False,
        days_left=None,
        reasons=("ожидает первой проверки",),
        summary="дебаг-режим: ожидает проверки" if debug else "Ожидает проверки",
        short="ожидает проверки",
    )


def severity_order(item: tuple[SiteConfig, Evaluation | None]) -> tuple[int, str]:
    """Ключ сортировки «сначала самое проблемное, потом по имени»."""
    site, evaluation = item
    level = evaluation.level if evaluation else Level.OK
    return (-int(level), site.display.lower())


def level_counts(evaluations: list[tuple[SiteConfig, Evaluation | None]]) -> dict[Level, int]:
    """Счётчики по уровням (для бейджей на странице и в письме)."""
    counts = dict.fromkeys(Level, 0)
    for _site, evaluation in evaluations:
        counts[evaluation.level if evaluation else Level.OK] += 1
    return counts
