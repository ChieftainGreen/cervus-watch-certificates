"""Модели данных CertWatch.

Здесь собраны только «простые» структуры, которыми обмениваются модули:
конфигурация площадки, результат проверки, оценка состояния.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import IntEnum, StrEnum


class Level(IntEnum):
    """Итоговый уровень проблемы площадки. Чем больше — тем хуже."""

    OK = 0
    WARNING = 1
    ALERT = 2
    CRITICAL = 3

    @property
    def label(self) -> str:
        return _LEVEL_LABELS[int(self)]


_LEVEL_LABELS = {
    Level.OK: "OK",
    Level.WARNING: "WARNING",
    Level.ALERT: "ALERT",
    Level.CRITICAL: "CRITICAL",
}


class TrustState(StrEnum):
    """Результат проверки доверия к цепочке сертификатов."""

    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"
    UNKNOWN = "unknown"


class ErrorKind(StrEnum):
    """Классификация сбоя при опросе площадки."""

    DNS = "dns"
    CONNECT = "connect"
    TIMEOUT = "timeout"
    TLS = "tls"
    HTTP = "http"
    CONFIG = "config"


@dataclass(frozen=True)
class SiteConfig:
    """Одна площадка из ini-файла."""

    url: str
    comment: str = ""
    debug: bool = False
    debug_note: str = ""

    @property
    def host(self) -> str:
        """Имя хоста без порта и пути (как в URL, в нижнем регистре)."""
        return self._split.netloc.rsplit("@", 1)[-1].rsplit(":", 1)[0].lower()

    @property
    def port(self) -> int:
        netloc = self._split.netloc.rsplit("@", 1)[-1]
        if netloc.startswith("["):  # IPv6 в квадратных скобках
            _, _, tail = netloc.partition("]")
            return int(tail[1:]) if tail.startswith(":") else 443
        return int(netloc.partition(":")[2]) if ":" in netloc else 443

    @property
    def path(self) -> str:
        path = self._split.path or "/"
        if self._split.query:
            path = f"{path}?{self._split.query}"
        return path

    @property
    def _split(self):
        from urllib.parse import urlsplit

        return urlsplit(self.url)

    @property
    def display(self) -> str:
        """Короткое имя для писем и узких колонок."""
        return self.comment or self.host

    def comment_with_debug(self) -> str:
        """Комментарий с пометкой debug-режима (для письма и карточки)."""
        if self.debug:
            note = f" ({self.debug_note})" if self.debug_note else ""
            return f"{self.display} — дебаг-режим{note}"
        return self.display

    def debug_hint(self) -> str:
        """Пояснение к дебаг-режиму без дублирования текста комментария.

        В [sites.debug] комментарий часто и есть причина отключения алертов,
        поэтому второй раз его не выводим.
        """
        note = (self.debug_note or "").strip()
        if not note or note == (self.comment or "").strip():
            return ""
        return note


@dataclass(frozen=True)
class ChainEntry:
    """Элемент цепочки сертификатов (лист + промежуточные + корень)."""

    subject: str
    issuer: str
    not_after: datetime | None
    is_ca: bool


@dataclass(frozen=True)
class CertInfo:
    """Разобранный сертификат листа и его цепочка."""

    subject: str
    issuer: str
    common_name: str
    san: tuple[str, ...]
    not_before: datetime
    not_after: datetime
    serial: str
    signature_algorithm: str
    chain: tuple[ChainEntry, ...] = ()

    @property
    def days_left(self) -> float:
        return (self.not_after - datetime.now(timezone.utc)).total_seconds() / 86400

    @property
    def san_preview(self) -> str:
        """Не более трёх имён — чтобы не растягивать строку таблицы."""
        if not self.san:
            return ""
        head = ", ".join(self.san[:3])
        return head + (f" (+{len(self.san) - 3})" if len(self.san) > 3 else "")


@dataclass
class CheckResult:
    """Результат одного опроса площадки (после всех повторов)."""

    reachable: bool
    error: str | None = None
    error_kind: ErrorKind | None = None
    http_status: int | None = None
    trust: TrustState = TrustState.UNKNOWN
    trust_code: int | None = None
    trust_reason: str | None = None
    cert: CertInfo | None = None
    tls_version: str | None = None
    cipher: str | None = None
    checked_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    duration_ms: int = 0
    attempts: int = 1

    @property
    def trusted(self) -> bool:
        return self.trust is TrustState.TRUSTED


@dataclass(frozen=True)
class Evaluation:
    """Оценка состояния площадки по результату проверки и порогам из ini."""

    level: Level
    row_level: Level
    trust_ok: bool
    days_left: float | None
    reasons: tuple[str, ...]
    summary: str
    #: Короткая формулировка для узкой колонки «Состояние» (одна причина).
    short: str = ""

    @property
    def has_problem(self) -> bool:
        return self.level is not Level.OK


@dataclass
class SiteState:
    """Текущее состояние площадки в оперативной памяти (RAM-only)."""

    site: SiteConfig
    result: CheckResult | None = None
    last_good: CheckResult | None = None
    evaluation: Evaluation | None = None
    consecutive_failures: int = 0
    last_check_at: datetime | None = None
    last_success_at: datetime | None = None
    checking: bool = False

    @property
    def cert(self) -> CertInfo | None:
        """Свежий сертификат, а если сайт недоступен — последний известный."""
        if self.result and self.result.cert:
            return self.result.cert
        if self.last_good and self.last_good.cert:
            return self.last_good.cert
        return None

    @property
    def trust(self) -> TrustState:
        if self.result and self.result.reachable:
            return self.result.trust
        if self.last_good:
            return self.last_good.trust
        return TrustState.UNKNOWN

    @property
    def trust_reason(self) -> str | None:
        if self.result and self.result.reachable:
            return self.result.trust_reason
        if self.last_good:
            return self.last_good.trust_reason
        return None

    @property
    def http_status(self) -> int | None:
        if self.result:
            return self.result.http_status
        return None

    @property
    def data_is_stale(self) -> bool:
        """True, если сайт недоступен и мы показываем данные прошлой удачной проверки."""
        return bool(self.result and not self.result.reachable and self.last_good)

    @property
    def display_level(self) -> Level:
        return self.evaluation.level if self.evaluation else Level.OK
