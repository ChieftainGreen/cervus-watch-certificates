"""Утренний HTML-отчёт и отправка почты.

Структура письма (сверху вниз, от важного к второстепенному):

1. Шапка: сколько площадок проверено, когда, итоговые счётчики.
2. **Требуют действий** — истёкшие/истекающие сертификаты и недоступные сайты,
   самые критичные сверху.
3. **Замечания** — HTTP 5xx и сертификат «ещё не вступил в силу».
4. **Сертификаты без доверия** — *справочный* блок: самоподписанные, чужой
   корень, несовпадение имени. На статус площадки это не влияет, поэтому блок
   идёт после настоящих проблем и не попадает в счётчик «проблем» в теме письма.
5. **Дебаг-режим** — приглушённый блок, чтобы не путался с реальными авариями.
6. **Всё в порядке** — одна свёрнутая строка-перечисление.

Письмо сознательно без внешних картинок и тяжёлой вёрстки: только инлайн-стили
и таблицы — так оно корректно выглядит в Outlook и не попадает в спам.
"""

from __future__ import annotations

import html
import smtplib
import ssl
from dataclasses import dataclass
from datetime import datetime
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid
from pathlib import Path

from .config import ReportConfig, SmtpConfig
from .logging_setup import get_logger
from .models import Level, SiteConfig, SiteState, TrustState
from .status import Thresholds, severity_order

log = get_logger("mailer")


@dataclass(frozen=True)
class SendOutcome:
    """Результат попытки отправки письма."""

    ok: bool
    detail: str
    recipients: tuple[str, ...] = ()

    @property
    def summary(self) -> str:
        return f"{'OK' if self.ok else 'ОШИБКА'}: {self.detail}"


# --------------------------------------------------------------------- данные


@dataclass(frozen=True)
class ReportBuckets:
    """Разбиение площадок по разделам письма."""

    critical: tuple[SiteState, ...]
    warnings: tuple[SiteState, ...]
    untrusted: tuple[SiteState, ...]
    debug: tuple[SiteState, ...]
    ok: tuple[SiteState, ...]

    @property
    def problems(self) -> tuple[SiteState, ...]:
        """Только настоящие проблемы: недоверие сюда не входит."""
        return self.critical + self.warnings


def build_buckets(states: list[SiteState], thresholds: Thresholds) -> ReportBuckets:
    """Разложить площадки по разделам письма согласно их оценке."""
    critical: list[SiteState] = []
    warnings: list[SiteState] = []
    untrusted: list[SiteState] = []
    debug: list[SiteState] = []
    ok: list[SiteState] = []

    for state in states:
        if state.site.debug:
            debug.append(state)
            continue
        evaluation = state.evaluation
        level = evaluation.level if evaluation else Level.OK
        # row_level отражает именно проблемы срока/недоступности — они идут первыми.
        row_level = evaluation.row_level if evaluation else Level.OK
        if not state.result or not state.result.reachable or row_level is not Level.OK:
            critical.append(state)
        elif level is not Level.OK:
            # HTTP 5xx или «ещё не вступил в силу» — реальное замечание.
            warnings.append(state)
        elif state.result is not None and state.trust is not TrustState.TRUSTED:
            # Сайт в порядке, просто цепочку не проверить. Справочный раздел.
            untrusted.append(state)
        else:
            ok.append(state)

    def sort_key(state: SiteState) -> tuple[int, str]:
        return severity_order((state.site, state.evaluation))

    return ReportBuckets(
        critical=tuple(sorted(critical, key=sort_key)),
        warnings=tuple(sorted(warnings, key=sort_key)),
        untrusted=tuple(sorted(untrusted, key=lambda s: s.site.display.lower())),
        debug=tuple(sorted(debug, key=lambda s: s.site.display.lower())),
        ok=tuple(sorted(ok, key=lambda s: s.site.display.lower())),
    )


def build_subject(buckets: ReportBuckets, prefix: str = "[CertWatch]") -> str:
    """Тема письма: сразу видно, есть ли аварии."""
    parts: list[str] = []
    if buckets.critical:
        parts.append(f"проблем: {len(buckets.critical)}")
    if buckets.warnings:
        parts.append(f"замечаний: {len(buckets.warnings)}")
    if not parts:
        return f"{prefix} всё в порядке ({len(buckets.ok) + len(buckets.debug) + len(buckets.untrusted)} площадок)"
    return f"{prefix} " + ", ".join(parts)


# ------------------------------------------------------------------- вёрстка

_CSS = """
body{margin:0;padding:0;background:#f4f5f7;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Ubuntu,Arial,sans-serif;
     color:#1f2430;-webkit-font-smoothing:antialiased}
.wrap{max-width:760px;margin:0 auto;padding:24px 16px}
.card{background:#ffffff;border-radius:14px;padding:22px 24px;margin:0 0 14px 0;border:1px solid #e6e8ee}
h1{font-size:19px;margin:0 0 6px 0;font-weight:650;letter-spacing:-0.01em}
h2{font-size:14px;margin:0 0 10px 0;font-weight:650;text-transform:uppercase;letter-spacing:0.04em}
.muted{color:#6b7280;font-size:13px;line-height:1.5}
.stats{font-size:13px;color:#4b5563;margin-top:10px}
.stats b{color:#111827}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;font-weight:600;color:#6b7280;font-size:11px;text-transform:uppercase;letter-spacing:0.04em;
   padding:0 8px 6px 0;border-bottom:1px solid #eef0f4}
td{padding:8px 8px 8px 0;border-bottom:1px solid #f2f3f7;vertical-align:top}
tr:last-child td{border-bottom:none}
.site{font-weight:600;color:#111827}
.url{color:#6b7280;font-size:12px;word-break:break-all}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:650;white-space:nowrap}
.b-critical{background:#7c3aed;color:#fff}
.b-alert{background:#fee2e2;color:#991b1b}
.b-warning{background:#fef3c7;color:#92400e}
.b-ok{background:#dcfce7;color:#166534}
.b-muted{background:#eef0f4;color:#6b7280}
.reason{color:#374151;font-size:12px;line-height:1.45}
.section-critical{border-left:4px solid #7c3aed}
.section-trust{border-left:4px solid #f59e0b}
.section-debug{border-left:4px solid #cbd5e1;background:#fafbfc}
.section-ok{border-left:4px solid #22c55e}
.chips{font-size:12px;color:#4b5563;line-height:1.9}
.chip{display:inline-block;background:#f3f4f6;border-radius:8px;padding:2px 8px;margin:0 4px 4px 0}
.footer{color:#9ca3af;font-size:11px;text-align:center;padding:6px 0 0}
a{color:#2563eb;text-decoration:none}
"""


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def _debug_chip(state: SiteState) -> str:
    """Чип дебаг-площадки: комментарий, а пояснение — только если отличается."""
    name = _e(state.site.comment or state.site.host)
    hint = state.site.debug_hint()
    suffix = f' <span style="color:#9ca3af">— {_e(hint)}</span>' if hint else ""
    return f'<span class="chip">{name}{suffix}</span>'


def _days_text(state: SiteState) -> str:
    evaluation = state.evaluation
    if evaluation is None or evaluation.days_left is None:
        return "—"
    days = evaluation.days_left
    if days < 0:
        return f"истёк {-int(days)} дн. назад"
    return f"{int(days)} дн."


def _expiry_cell(state: SiteState) -> str:
    cert = state.cert
    if cert is None:
        return "—"
    date = cert.not_after.strftime("%d.%m.%Y")
    return f"{_e(date)}<br><span class=\"reason\">{_e(_days_text(state))}</span>"


def _status_badge(state: SiteState) -> str:
    evaluation = state.evaluation
    level = evaluation.level if evaluation else Level.OK
    if state.site.debug:
        return '<span class="badge b-muted">дебаг</span>'
    css = {
        Level.CRITICAL: "b-critical",
        Level.ALERT: "b-alert",
        Level.WARNING: "b-warning",
        Level.OK: "b-ok",
    }[level]
    label = {Level.CRITICAL: "КРИТИЧНО", Level.ALERT: "ALERT", Level.WARNING: "ВНИМАНИЕ", Level.OK: "OK"}[level]
    if level is Level.CRITICAL and evaluation and evaluation.days_left is not None and evaluation.days_left < 0:
        label = "ИСТЁК"
    return f'<span class="badge {css}">{label}</span>'


def _site_cell(state: SiteState, *, stale: bool = False) -> str:
    comment = state.site.comment or "—"
    note = ' <span class="reason">(данные прошлой проверки)</span>' if stale else ""
    return (
        f'<span class="site">{_e(comment)}</span>{note}<br>'
        f'<span class="url">{_e(state.site.url)}</span>'
    )


def _text_details(state: SiteState) -> str:
    """Причина и остаток срока для текстовой версии — без дублирования.

    Если причина уже про срок («истёк», «истекает через»), второй раз срок не
    печатаем: «сертификат истёк 4212 дн. назад · осталось истёк 4212 дн. назад»
    читается плохо.
    """
    evaluation = state.evaluation
    if evaluation is None:
        return "нет данных"
    reason = _reason_text(state)
    mentions_expiry = any(word in reason for word in ("истёк", "истекает"))
    if evaluation.days_left is None or mentions_expiry:
        return reason
    return f"{reason} · осталось {_days_text(state)}"


def _reason_text(state: SiteState) -> str:
    evaluation = state.evaluation
    if evaluation is None:
        return "нет данных"
    if evaluation.reasons:
        return "; ".join(evaluation.reasons)
    return "в порядке"


def _render_table(rows: str, *, with_days: bool = True) -> str:
    days_header = "<th style=\"width:110px\">Истекает</th>" if with_days else ""
    return (
        f'<table role="presentation"><thead><tr><th>Площадка</th>{days_header}'
        f'<th style="width:92px">Статус</th><th>Что не так</th></tr></thead>'
        f"<tbody>{rows}</tbody></table>"
    )


def _render_rows(states: tuple[SiteState, ...]) -> str:
    rows: list[str] = []
    for state in states:
        stale = state.data_is_stale
        rows.append(
            "<tr>"
            f"<td>{_site_cell(state, stale=stale)}</td>"
            f"<td>{_expiry_cell(state)}</td>"
            f"<td>{_status_badge(state)}</td>"
            f'<td class="reason">{_e(_reason_text(state))}</td>'
            "</tr>"
        )
    return "".join(rows)


def _render_chips_simple(states: tuple[SiteState, ...]) -> str:
    """Компактное перечисление площадок (для справочных и «в порядке» блоков).

    В справочном блоке недоверия рядом с именем печатаем короткую причину —
    дежурному полезно знать, что именно не сошлось, но таблица тут избыточна.
    """
    chips: list[str] = []
    for state in states:
        name = _e(state.site.comment or state.site.host)
        reason = ""
        if state.evaluation is not None and not state.evaluation.trust_ok:
            reason = state.trust_reason or state.result.trust_reason if state.result else ""
        suffix = f' <span style="color:#9ca3af">— {_e(reason)}</span>' if reason else ""
        chips.append(f'<span class="chip">{name}{suffix}</span>')
    return f'<div class="chips">{"".join(chips)}</div>'


def render_html_report(
    states: list[SiteState],
    *,
    report: ReportConfig,
    thresholds: Thresholds,
    generated_at: datetime,
    next_scan_minutes: int | None = None,
) -> str:
    """Собрать полный HTML-текст письма."""
    buckets = build_buckets(states, thresholds)
    counters = [
        f"площадок: <b>{len(states)}</b>",
        f'<span style="color:#7c3aed">требуют внимания: <b>{len(buckets.critical)}</b></span>',
        f'<span style="color:#b45309">замечаний: <b>{len(buckets.warnings)}</b></span>',
        f'<span style="color:#6b7280">дебаг: <b>{len(buckets.debug)}</b></span>',
        f'<span style="color:#15803d">в порядке: <b>{len(buckets.ok) + len(buckets.untrusted)}</b></span>',
    ]

    blocks: list[str] = []

    header = (
        '<div class="card">'
        "<h1>Мониторинг сертификатов — утренняя сводка</h1>"
        f'<div class="muted">{generated_at.strftime("%d.%m.%Y %H:%M")} · пороги: WARNING {thresholds.warning_days} дн., '
        f"ALERT {thresholds.alert_days} дн.</div>"
        f'<div class="stats">{" · ".join(counters)}</div>'
        "</div>"
    )
    blocks.append(header)

    if buckets.critical:
        blocks.append(
            '<div class="card section-critical">'
            "<h2>Требуют действий</h2>"
            '<div class="muted" style="margin-bottom:8px">Недоступные площадки и сертификаты, '
            "срок которых истёк или истекает.</div>"
            f"{_render_table(_render_rows(buckets.critical))}"
            "</div>"
        )

    if buckets.warnings:
        blocks.append(
            '<div class="card section-trust">'
            "<h2>Замечания</h2>"
            "<div class=\"muted\" style=\"margin-bottom:8px\">Срок в порядке, но сервер отвечает ошибкой "
            "или сертификат ещё не вступил в силу.</div>"
            f"{_render_table(_render_rows(buckets.warnings))}"
            "</div>"
        )

    if buckets.untrusted:
        # Справочный блок: на статус площадки недоверие не влияет.
        blocks.append(
            '<div class="card section-untrusted">'
            "<h2>Сертификаты без доверия</h2>"
            "<div class=\"muted\" style=\"margin-bottom:8px\">Срок в порядке, сайт доступен, но цепочку "
            "не удалось проверить. Во внутренней сети это обычно самоподписанный сертификат — норма, "
            "а не авария. Список приведён для справки.</div>"
            f"{_render_chips_simple(buckets.untrusted)}"
            "</div>"
        )

    if buckets.debug:
        chips = "".join(
            _debug_chip(s) for s in buckets.debug
        )
        blocks.append(
            '<div class="card section-debug">'
            "<h2>Дебаг-режим</h2>"
            '<div class="muted" style="margin-bottom:8px">Уведомления по этим площадкам отключены — они не попадают '
            "в раздел срочного.</div>"
            f'<div class="chips">{chips}</div>'
            "</div>"
        )

    if buckets.ok:
        chips = "".join(f'<span class="chip">{_e(s.site.comment or s.site.host)}</span>' for s in buckets.ok)
        blocks.append(
            '<div class="card section-ok">'
            "<h2>Всё в порядке</h2>"
            f'<div class="chips">{chips}</div>'
            "</div>"
        )

    if not states:
        blocks.append(
            '<div class="card"><h2>Нет данных</h2>'
            '<div class="muted">Проверки ещё не выполнялись или список площадок пуст.</div></div>'
        )

    footer_parts = ["Письмо отправлено автоматически сервисом CertWatch."]
    if report.site_base_url:
        footer_parts.append(f'Веб-интерфейс: <a href="{_e(report.site_base_url)}">{_e(report.site_base_url)}</a>')
    if next_scan_minutes:
        footer_parts.append(f"Следующая проверка — примерно через {next_scan_minutes} мин.")
    blocks.append(f'<div class="footer">{"<br>".join(footer_parts)}</div>')

    return (
        "<!DOCTYPE html><html lang=\"ru\"><head><meta charset=\"utf-8\">"
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>CertWatch</title><style>{_CSS}</style></head>"
        f'<body><div class="wrap">{"".join(blocks)}</div></body></html>'
    )


def render_text_report(
    states: list[SiteState],
    *,
    thresholds: Thresholds,
    generated_at: datetime,
) -> str:
    """Текстовая альтернатива для почтовых клиентов без HTML."""
    buckets = build_buckets(states, thresholds)
    lines = [
        f"Мониторинг сертификатов — сводка {generated_at.strftime('%d.%m.%Y %H:%M')}",
        f"Пороги: WARNING {thresholds.warning_days} дн., ALERT {thresholds.alert_days} дн.",
        f"Всего площадок: {len(states)}",
        "",
    ]

    def block(title: str, items: tuple[SiteState, ...]) -> None:
        if not items:
            return
        lines.append(f"== {title} ({len(items)}) ==")
        for state in items:
            lines.append(f"  * {state.site.comment or state.site.host} <{state.site.url}>")
            lines.append(f"    {_text_details(state)}")
        lines.append("")

    block("ТРЕБУЮТ ДЕЙСТВИЙ", buckets.critical)
    block("ЗАМЕЧАНИЯ", buckets.warnings)
    if buckets.untrusted:
        lines.append(f"== БЕЗ ДОВЕРИЯ ({len(buckets.untrusted)}) ==")
        lines.append("  Срок в порядке; цепочку проверить не удалось (обычно self-signed — это норма).")
        names = ", ".join(s.site.comment or s.site.host for s in buckets.untrusted)
        lines.append(f"  {names}")
        lines.append("")
    if buckets.debug:
        lines.append(f"== ДЕБАГ-РЕЖИМ ({len(buckets.debug)}) ==")
        for state in buckets.debug:
            hint = state.site.debug_hint()
            suffix = f" — {hint}" if hint else ""
            lines.append(f"  * {state.site.comment or state.site.host}{suffix}")
        lines.append("")
    if buckets.ok:
        names = ", ".join(s.site.comment or s.site.host for s in buckets.ok)
        lines.append(f"== В ПОРЯДКЕ ({len(buckets.ok)}) ==")
        lines.append(f"  {names}")
        lines.append("")
    return "\n".join(lines)


# -------------------------------------------------------------------- доставка


def deliver(
    smtp: SmtpConfig,
    report: ReportConfig,
    *,
    subject: str,
    html_body: str,
    text_body: str,
) -> SendOutcome:
    """Отправить письмо. Никогда не бросает: результат описывается в SendOutcome."""
    recipients = report.recipients
    if not recipients:
        return SendOutcome(False, "не задан ни один получатель ([report] to)", recipients)

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = formataddr(("CertWatch", smtp.sender))
    message["To"] = ", ".join(recipients)
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid(domain=smtp.sender.rpartition("@")[2] or "certwatch.local")
    message["X-Mailer"] = "CertWatch"
    message.set_content(text_body)
    message.add_alternative(html_body, subtype="html")

    log.info(
        "отправка письма через %s:%s получателям %s (тема: %s)",
        smtp.host,
        smtp.port,
        ", ".join(recipients),
        subject,
    )

    context = ssl.create_default_context()
    try:
        if smtp.ssl:
            client: smtplib.SMTP = smtplib.SMTP_SSL(
                smtp.host, smtp.port, timeout=smtp.timeout_seconds, context=context
            )
        else:
            client = smtplib.SMTP(smtp.host, smtp.port, timeout=smtp.timeout_seconds)

        with client:
            if not smtp.ssl:
                client.ehlo()
            if smtp.starttls:
                client.starttls(context=context)
                client.ehlo()
            if smtp.auth:
                client.login(smtp.username, smtp.password)
            refused = client.send_message(message, to_addrs=list(recipients))
    except smtplib.SMTPAuthenticationError as exc:
        detail = f"сервер отклонил аутентификацию: {exc.smtp_code} {exc.smtp_error!r}"
        log.error("письмо НЕ отправлено: %s", detail)
        return SendOutcome(False, detail, recipients)
    except smtplib.SMTPRecipientsRefused as exc:
        detail = f"все получатели отклонены сервером: {exc.recipients}"
        log.error("письмо НЕ отправлено: %s", detail)
        return SendOutcome(False, detail, recipients)
    except (smtplib.SMTPException, OSError, TimeoutError) as exc:
        detail = f"{type(exc).__name__}: {exc}"
        log.error("письмо НЕ отправлено через %s:%s: %s", smtp.host, smtp.port, detail)
        return SendOutcome(False, detail, recipients)

    if refused:
        detail = f"часть адресов отклонена: {', '.join(refused)}"
        log.warning("письмо отправлено частично: %s", detail)
        return SendOutcome(True, detail, recipients)

    log.info("письмо отправлено: %s получателям", len(recipients))
    return SendOutcome(True, f"доставлено получателям: {len(recipients)}", recipients)


@dataclass(frozen=True)
class ReportBuilder:
    """Собирает и отправляет утренний отчёт (удобно подменять в тестах)."""

    smtp: SmtpConfig
    report: ReportConfig
    thresholds: Thresholds
    _maildir: Path | None = None

    def build(self, states: list[SiteState], *, generated_at: datetime | None = None) -> tuple[str, str, str]:
        """Вернуть (тема, html, text) без отправки."""
        moment = generated_at or datetime.now()
        buckets = build_buckets(states, self.thresholds)
        subject = build_subject(buckets, self.smtp.subject_prefix)
        html_body = render_html_report(
            states, report=self.report, thresholds=self.thresholds, generated_at=moment
        )
        text_body = render_text_report(states, thresholds=self.thresholds, generated_at=moment)
        return subject, html_body, text_body

    def send(self, states: list[SiteState], *, generated_at: datetime | None = None) -> SendOutcome:
        subject, html_body, text_body = self.build(states, generated_at=generated_at)
        return deliver(self.smtp, self.report, subject=subject, html_body=html_body, text_body=text_body)


def trust_label(state: SiteState) -> str:
    """Короткая подпись доверия для таблицы на странице."""
    if state.site.debug:
        return "дебаг"
    trust = state.trust
    if trust is TrustState.TRUSTED:
        return "доверен"
    if trust is TrustState.UNTRUSTED:
        return state.trust_reason or "не доверен"
    return "неизвестно"


def is_problem_site(site: SiteConfig, state: SiteState | None) -> bool:
    """Есть ли у площадки хоть какая-то проблема (для счётчика в заголовке)."""
    if site.debug or state is None or state.evaluation is None:
        return False
    return state.evaluation.level is not Level.OK
