"""Тесты письма: разбиение по разделам, вёрстка, тема, реальная отправка.

Отправка проверяется на локальном SMTP-приёмнике (:mod:`aiosmtpd`), который
складывает письма в каталог — как в демонстрационной конфигурации, где нет
локального MTA.
"""

from __future__ import annotations

import datetime as dt
import email
import email.policy
import re
import socket
from pathlib import Path

import pytest
from aiosmtpd.controller import Controller

from certwatch.config import ReportConfig, SmtpConfig
from certwatch.mailer import (
    ReportBuilder,
    build_buckets,
    build_subject,
    deliver,
    render_html_report,
    render_text_report,
)
from certwatch.models import CertInfo, CheckResult, ErrorKind, SiteConfig, SiteState, TrustState
from certwatch.status import Thresholds, evaluate

THRESHOLDS = Thresholds(warning_days=60, alert_days=30)


def make_state(
    comment: str,
    *,
    url: str | None = None,
    days: float = 100,
    trust: TrustState = TrustState.TRUSTED,
    trust_reason: str | None = None,
    reachable: bool = True,
    debug: bool = False,
    debug_note: str = "",
    status: int = 200,
) -> SiteState:
    site = SiteConfig(
        url=url or f"https://{_slug(comment)}.example",
        comment=comment,
        debug=debug,
        debug_note=debug_note,
    )
    now = dt.datetime.now(dt.timezone.utc)
    cert = CertInfo(
        subject=f"CN={site.host}",
        issuer="CN=Test CA",
        common_name=site.host,
        san=(site.host,),
        not_before=now - dt.timedelta(days=5),
        not_after=now + dt.timedelta(days=days),
        serial="1a2b",
        signature_algorithm="sha256WithRSAEncryption",
    )
    if reachable:
        result = CheckResult(
            reachable=True,
            http_status=status,
            trust=trust,
            trust_reason=trust_reason,
            trust_code=18 if trust is TrustState.UNTRUSTED else None,
            cert=cert,
        )
    else:
        result = CheckResult(reachable=False, error="порт закрыт", error_kind=ErrorKind.CONNECT, cert=None)
    state = SiteState(site=site, result=result)
    state.evaluation = evaluate(result, THRESHOLDS, debug=debug)
    if reachable and cert is not None:
        state.last_good = result
    return state


def _slug(text: str) -> str:
    return re.sub(r"[^a-zа-я0-9]+", "-", text.lower()).strip("-")


def test_buckets_split_by_severity() -> None:
    states = [
        make_state("Истёк", days=-2),
        make_state("Скоро", days=5),
        make_state("Самоподпись", trust=TrustState.UNTRUSTED, trust_reason="самоподписанный сертификат"),
        make_state("Хорошая"),
        make_state("Дебаг", debug=True, debug_note="ремонт"),
        make_state("Лежит", reachable=False),
    ]
    buckets = build_buckets(states, THRESHOLDS)

    # Истёкший, близкий к истечению и недоступный — все в «требуют действий»
    assert {s.site.comment for s in buckets.critical} == {"Истёк", "Скоро", "Лежит"}
    # Недоверие — отдельный справочный раздел, а не «проблема»
    assert [s.site.comment for s in buckets.untrusted] == ["Самоподпись"]
    assert buckets.warnings == ()
    assert [s.site.comment for s in buckets.ok] == ["Хорошая"]
    assert [s.site.comment for s in buckets.debug] == ["Дебаг"]


def test_critical_sorted_most_severe_first() -> None:
    states = [
        make_state("Через 20 дней", days=20),
        make_state("Истёк давно", days=-100),
        make_state("Нет связи", reachable=False),
    ]
    buckets = build_buckets(states, THRESHOLDS)
    # Истёкший и недоступный — CRITICAL, они выше ALERT
    first_two = {s.site.comment for s in buckets.critical[:2]}
    assert "Истёк давно" in first_two
    assert "Нет связи" in first_two


def test_subject_reflects_problems() -> None:
    clean = build_buckets([make_state("Хорошая")], THRESHOLDS)
    assert "всё в порядке" in build_subject(clean, "[CertWatch]")

    # Недоверие не делает письмо тревожным: только срок/недоступность.
    only_untrusted = build_buckets([make_state("Плохая", trust=TrustState.UNTRUSTED)], THRESHOLDS)
    assert "всё в порядке" in build_subject(only_untrusted, "[CertWatch]")

    with_problem = build_buckets([make_state("Истёк", days=-1)], THRESHOLDS)
    subject = build_subject(with_problem, "[CertWatch]")
    assert "проблем: 1" in subject
    assert "замечаний" not in subject

    with_warning = build_buckets([make_state("Истёк", days=-1), make_state("5xx", status=503)], THRESHOLDS)
    subject = build_subject(with_warning, "[CertWatch]")
    assert "проблем: 1" in subject
    assert "замечаний: 1" in subject


def test_html_report_structure() -> None:
    states = [
        make_state("Истёк", days=-2),
        make_state("Самоподпись", trust=TrustState.UNTRUSTED, trust_reason="самоподписанный сертификат"),
        make_state("Хорошая"),
        make_state("Дебаг", debug=True, debug_note="ремонт до пятницы"),
    ]
    html_body = render_html_report(
        states,
        report=ReportConfig(recipients=("a@example.com",), site_base_url="http://192.168.1.144:8080"),
        thresholds=THRESHOLDS,
        generated_at=dt.datetime(2026, 10, 24, 7, 0),
    )

    assert html_body.startswith("<!DOCTYPE html>")
    assert "Требуют действий" in html_body
    assert "Сертификаты без доверия" in html_body
    assert "Дебаг-режим" in html_body
    assert "Всё в порядке" in html_body
    # Справочный блок идёт после срочного и не называет недоверие аварией
    assert html_body.index("Требуют действий") < html_body.index("Сертификаты без доверия")
    assert "24.10.2026 07:00" in html_body
    # Ссылка на веб-интерфейс в подвале
    assert "http://192.168.1.144:8080" in html_body
    # Дебаг-площадка не должна попадать в раздел срочного
    debug_index = html_body.index("Дебаг-режим")
    debug_section = html_body[debug_index : debug_index + 800]
    assert "ремонт до пятницы" in debug_section
    # Никаких внешних ресурсов: письмо должно работать в закрытом контуре
    assert "http://" not in html_body.replace("http://192.168.1.144:8080", "")
    assert "<script" not in html_body


def test_html_escapes_untrusted_text() -> None:
    """Комментарий из ini может содержать угловые скобки — экранируем."""
    state = make_state("<script>alert(1)</script>", days=-1)
    html_body = render_html_report(
        [state], report=ReportConfig(), thresholds=THRESHOLDS, generated_at=dt.datetime.now()
    )
    assert "<script>alert(1)</script>" not in html_body
    assert "&lt;script&gt;" in html_body


def test_text_report_readable() -> None:
    states = [make_state("Истёк", days=-2), make_state("Хорошая")]
    text_body = render_text_report(states, thresholds=THRESHOLDS, generated_at=dt.datetime.now())
    assert "ТРЕБУЮТ ДЕЙСТВИЙ" in text_body
    assert "В ПОРЯДКЕ" in text_body
    assert "https://" in text_body


def test_stale_data_marks_previous_check() -> None:
    """Сайт лежит, но сертификат показываем с пометкой о прошлой проверке."""
    state = make_state("Упал", reachable=True)
    state.result = CheckResult(reachable=False, error="порт закрыт", error_kind=ErrorKind.CONNECT)
    state.evaluation = evaluate(state.result, THRESHOLDS)
    html_body = render_html_report(
        [state], report=ReportConfig(), thresholds=THRESHOLDS, generated_at=dt.datetime.now()
    )
    assert "данные прошлой проверки" in html_body


def test_deliver_without_recipients() -> None:
    outcome = deliver(
        SmtpConfig(),
        ReportConfig(recipients=()),
        subject="x",
        html_body="<p>x</p>",
        text_body="x",
    )
    assert outcome.ok is False
    assert "получател" in outcome.detail


def test_deliver_connection_error() -> None:
    """Недоступный SMTP: ошибка описывается, но исключение не летит."""
    outcome = deliver(
        SmtpConfig(host="127.0.0.1", port=1, timeout_seconds=1.0),
        ReportConfig(recipients=("a@example.com",)),
        subject="x",
        html_body="<p>x</p>",
        text_body="x",
    )
    assert outcome.ok is False
    assert outcome.detail


# ------------------------------------------------------------------ отправка


def free_port() -> int:
    """Свободный порт: aiosmtpd не умеет слушать порт 0."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class RecordingHandler:
    """SMTP-приёмник: складывает письма в список."""

    def __init__(self) -> None:
        self.messages: list[bytes] = []

    async def handle_DATA(self, server, session, envelope):
        self.messages.append(envelope.original_content)
        self.envelope = envelope
        return "250 Message accepted for delivery"


@pytest.fixture
def smtp_sink():
    handler = RecordingHandler()
    port = free_port()
    controller = Controller(handler, hostname="127.0.0.1", port=port)
    controller.start()
    try:
        yield port, handler
    finally:
        controller.stop()


def test_send_through_real_smtp(smtp_sink) -> None:
    port, handler = smtp_sink

    smtp = SmtpConfig(host="127.0.0.1", port=port, sender="certwatch@localhost", timeout_seconds=5)
    report = ReportConfig(recipients=("admin@example.com", "sec@example.com"))
    builder = ReportBuilder(smtp=smtp, report=report, thresholds=THRESHOLDS)

    states = [make_state("Истёк", days=-2), make_state("Хорошая")]
    outcome = builder.send(states, generated_at=dt.datetime(2026, 10, 24, 7, 0))

    assert outcome.ok is True, outcome.detail
    assert len(handler.messages) == 1

    raw = handler.messages[0]
    message = email.message_from_bytes(raw, policy=email.policy.default)
    assert "CertWatch" in message["Subject"]
    assert message["From"] == "CertWatch <certwatch@localhost>"
    assert "admin@example.com" in message["To"]
    assert "sec@example.com" in message["To"]
    assert message["Message-ID"]

    # multipart/alternative: текст + html
    parts = list(message.walk())
    subtypes = {part.get_content_subtype() for part in parts if part.get_content_maintype() == "multipart"}
    assert "alternative" in subtypes
    html_part = message.get_body(preferencelist=("html",))
    assert html_part is not None
    html_content = html_part.get_content()
    assert "Требуют действий" in html_content
    assert "Истёк" in html_content

    text_part = message.get_body(preferencelist=("plain",))
    assert text_part is not None
    assert "ТРЕБУЮТ ДЕЙСТВИЙ" in text_part.get_content()


def test_send_without_html_client_support(smtp_sink) -> None:
    """Текстовая версия самодостаточна."""
    port, handler = smtp_sink
    smtp = SmtpConfig(host="127.0.0.1", port=port, timeout_seconds=5)
    builder = ReportBuilder(
        smtp=smtp, report=ReportConfig(recipients=("a@example.com",)), thresholds=THRESHOLDS
    )
    builder.send([make_state("Истёк", days=-2)])

    message = email.message_from_bytes(handler.messages[0], policy=email.policy.default)
    text_part = message.get_body(preferencelist=("plain",))
    assert text_part is not None
    body = text_part.get_content()
    assert "ИТОГО" not in body  # лишних заголовков нет
    assert "истёк" in body.lower()


def test_maildir_writer(tmp_path: Path) -> None:
    """Демо-приёмник умеет писать .eml — проверяем, что письмо читается с диска."""
    from aiosmtpd.handlers import Mailbox

    # Maildir требует подкаталогов tmp/new/cur — создаём «пустой» ящик.
    for part in ("new", "cur", "tmp"):
        (tmp_path / part).mkdir()

    mailbox = Mailbox(str(tmp_path))
    port = free_port()
    controller = Controller(mailbox, hostname="127.0.0.1", port=port)
    controller.start()
    try:
        smtp = SmtpConfig(host="127.0.0.1", port=port, timeout_seconds=5)
        builder = ReportBuilder(
            smtp=smtp, report=ReportConfig(recipients=("a@example.com",)), thresholds=THRESHOLDS
        )
        outcome = builder.send([make_state("Хорошая")])
        assert outcome.ok is True
    finally:
        controller.stop()

    files = sorted((tmp_path / "new").iterdir())
    assert files, "письмо не сохранилось в Maildir"
    message = email.message_from_bytes(files[0].read_bytes(), policy=email.policy.default)
    assert "всё в порядке" in message["Subject"]
