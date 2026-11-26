"""Веб-интерфейс CertWatch на NiceGUI.

Страница одна: список площадок с состоянием; подробности — по клику на строку.
Интерфейс по умолчанию только читает данные: единственное действие — «Проверить
сейчас», которое запускает внеочередной проход (это чтение, не изменение).

Тема (светлая/тёмная) и шаблон оформления («Компакт»/«Классика») хранятся в
cookie: сервер читает их при отрисовке, поэтому нет «вспышки» белым при
загрузке, и они переживают перезапуск сервиса.
"""

from __future__ import annotations

from html import escape

from nicegui import context, ui

from . import __version__, theme
from .config import AppConfig
from .logging_setup import get_logger
from .models import Level, SiteState, TrustState
from .scanner import Scanner
from .status import level_counts, severity_order

log = get_logger("web")

_LEVEL_CLASS = {
    Level.OK: "ok",
    Level.WARNING: "warn",
    Level.ALERT: "alert",
    Level.CRITICAL: "crit",
}
_LEVEL_TEXT = {
    Level.OK: "OK",
    Level.WARNING: "ВНИМАНИЕ",
    Level.ALERT: "ALERT",
    Level.CRITICAL: "КРИТИЧНО",
}
# Классы фона строки в CSS названы полными словами: level-warning / level-critical.
_ROW_CLASS = {
    Level.WARNING: "warning",
    Level.ALERT: "alert",
    Level.CRITICAL: "critical",
}


def _esc(value: object) -> str:
    return escape(str(value), quote=True)


# --------------------------------------------------------------------- helpers


def _read_choice(request, cookie: str, allowed, default: str) -> str:
    """Взять значение cookie, если оно из допустимого набора."""
    if request is None:
        return default
    value = request.cookies.get(cookie)
    return value if value in allowed else default


def _level_of(state: SiteState) -> Level:
    return state.evaluation.level if state.evaluation else Level.OK


def _row_level(state: SiteState) -> Level:
    """Уровень, по которому красится вся строка (только срок/недоступность)."""
    if state.site.debug:
        return Level.OK
    return state.evaluation.row_level if state.evaluation else Level.OK


def _days_text(state: SiteState) -> str:
    evaluation = state.evaluation
    if evaluation is None or evaluation.days_left is None:
        return "—"
    days = evaluation.days_left
    return f"−{-int(days)} дн." if days < 0 else f"{int(days)} дн."


def _days_class(state: SiteState) -> str:
    return "ok" if state.site.debug else _LEVEL_CLASS[_row_level(state)]


def _fmt_date(state: SiteState) -> str:
    cert = state.cert
    return cert.not_after.strftime("%d.%m.%Y") if cert else "—"


def _trust_text(state: SiteState) -> str:
    if state.site.debug:
        return "дебаг"
    trust = state.trust
    if trust is TrustState.TRUSTED:
        return "доверен"
    if trust is TrustState.UNTRUSTED:
        return "не доверен"
    return "неизвестно"


def _note_text(state: SiteState) -> str:
    """Короткая причина для строки таблицы (одна мысль, без перечисления)."""
    if state.site.debug:
        return state.site.debug_note or "алерты отключены"
    if state.data_is_stale:
        return "нет связи, данные прошлой проверки"
    if state.evaluation is None:
        return "ожидает проверки"
    return state.evaluation.short or state.evaluation.summary


def _sort_key(state: SiteState):
    return severity_order((state.site, state.evaluation))


# ------------------------------------------------------------------ оформление


def _switch_appearance(theme_name: str, preset: str) -> None:
    """Применить тему/шаблон к уже открытой странице (без перезагрузки)."""
    dark = theme_name == theme.THEME_DARK
    if dark:
        ui.dark_mode().enable()
    else:
        ui.dark_mode().disable()
    body = ui.query("body")
    body.classes(remove="cw-preset-compact cw-preset-classic body--dark body--light")
    body.classes(f"cw-preset-{preset} {'body--dark' if dark else 'body--light'}")


def _write_cookies(theme_name: str, preset: str) -> None:
    """Сохранить выбор в cookie браузера (год, SameSite=Lax)."""
    try:
        ui.run_javascript(
            f"document.cookie='{theme.COOKIE_THEME}={theme_name};path=/;"
            f"max-age={theme.COOKIE_MAX_AGE};samesite=lax';"
            f"document.cookie='{theme.COOKIE_PRESET}={preset};path=/;"
            f"max-age={theme.COOKIE_MAX_AGE};samesite=lax';"
        )
    except Exception:
        log.debug("не удалось записать cookie оформления")


# ---------------------------------------------------------------------- детали


def _details_dialog(state: SiteState) -> None:
    """Карточка площадки: сроки, цепочка, причина проблемы."""
    site = state.site
    cert = state.cert
    with ui.dialog() as dialog, ui.card().classes("cw-dialog"):
        with ui.row().classes("items-start justify-between w-full no-wrap"):
            with ui.column().classes("gap-1"):
                ui.html(f'<div class="cw-name">{_esc(site.comment or site.host)}</div>')
                ui.html(f'<div class="cw-url">{_esc(site.url)}</div>')
            badge_kind = "debug" if site.debug else _LEVEL_CLASS[_level_of(state)]
            badge_text = "ДЕБАГ" if site.debug else _LEVEL_TEXT[_level_of(state)]
            ui.html(f'<span class="cw-badge {badge_kind}">{badge_text}</span>')

        rows: list[tuple[str, str]] = [
            ("Состояние", state.evaluation.summary if state.evaluation else "—"),
        ]
        trust_reason = state.trust_reason
        rows.append(
            ("Доверие", _trust_text(state) + (f" — {trust_reason}" if trust_reason and not site.debug else ""))
        )
        status = state.http_status
        rows.append(("HTTP-ответ", str(status) if status is not None else "—"))

        if cert is not None:
            rows += [
                ("Действует до", f"{cert.not_after.strftime('%d.%m.%Y %H:%M')} UTC ({_days_text(state)})"),
                ("Выдан", f"{cert.not_before.strftime('%d.%m.%Y %H:%M')} UTC"),
                ("Субъект", cert.subject),
                ("Издатель", cert.issuer),
                ("Имена (SAN)", cert.san_preview or "—"),
                ("Подпись", cert.signature_algorithm),
                ("Серийный номер", cert.serial),
            ]
        if state.result is not None:
            rows += [
                ("TLS", f"{state.result.tls_version or '—'} · {state.result.cipher or '—'}"),
                ("Попыток", str(state.result.attempts)),
                ("Длительность", f"{state.result.duration_ms} мс"),
                ("Проверено", state.result.checked_at.astimezone().strftime("%d.%m.%Y %H:%M:%S")),
            ]
        if site.debug:
            rows.append(("Дебаг-режим", site.debug_note or "включён без комментария"))
        if state.consecutive_failures:
            rows.append(("Сбоев подряд", str(state.consecutive_failures)))

        with ui.element("dl").classes("cw-dl"):
            for key, value in rows:
                ui.html(f"<dt>{_esc(key)}</dt><dd>{_esc(value)}</dd>")

        if cert is not None and len(cert.chain) > 1:
            ui.html('<div class="cw-title" style="font-size:13px;margin-top:16px">Цепочка</div>')
            with ui.element("div").classes("cw-chain"):
                for index, entry in enumerate(cert.chain):
                    marker = ' <span class="cw-ca">CA</span>' if entry.is_ca else ""
                    expires = entry.not_after.strftime("%d.%m.%Y") if entry.not_after else "—"
                    ui.html(
                        f'<div class="cw-chain-item"><span>{_esc(entry.subject)}</span>'
                        f'<span class="cw-ca">{expires}</span>{marker}</div>'
                    )
                    if index == 0 and len(cert.chain) > 2:
                        ui.html('<div class="cw-chain-item" style="border-left-color:transparent">↓</div>')

        with ui.row().classes("w-full justify-end mt-4"):
            ui.button("Закрыть", on_click=dialog.close).props("flat no-caps size=sm")
    dialog.open()


# ----------------------------------------------------------------------- строки


def _row_html(state: SiteState) -> str:
    level = _row_level(state)
    row_class = "cw-row"
    if state.site.debug:
        row_class += " is-debug"
    elif level is not Level.OK:
        row_class += f" level-{_ROW_CLASS[level]}"

    debug_badge = '<span class="cw-name-debug">дебаг</span>' if state.site.debug else ""
    trust_bad = (
        not state.site.debug and state.result is not None and state.trust is not TrustState.TRUSTED
    )
    status = state.http_status
    badge_kind = "debug" if state.site.debug else _LEVEL_CLASS[_level_of(state)]
    badge_text = "ДЕБАГ" if state.site.debug else _LEVEL_TEXT[_level_of(state)]
    stale = (
        ' <span class="cw-note muted">(нет связи)</span>' if state.data_is_stale else ""
    )

    return (
        f'<div class="{row_class}" data-url="{_esc(state.site.url)}">'
        "<div>"
        f'<div class="cw-name">{_esc(state.site.comment or state.site.host)}{debug_badge}</div>'
        f'<div class="cw-url" title="{_esc(state.site.url)}">{_esc(state.site.url)}</div>'
        "</div>"
        "<div>"
        f'<div class="cw-days {_days_class(state)}">{_days_text(state)}</div>'
        f'<div class="cw-days-sub">{_fmt_date(state)}</div>'
        "</div>"
        '<div class="cw-col-trust">'
        f'<div class="cw-trust {"bad" if trust_bad else "ok"}" '
        f'title="{_esc(state.trust_reason or "")}">{_esc(_trust_text(state))}</div>'
        "</div>"
        '<div class="cw-col-http">'
        f'<div class="cw-http {"bad" if status is not None and status >= 500 else ""}">'
        f'{status if status is not None else "—"}</div>'
        "</div>"
        "<div>"
        f'<span class="cw-badge {badge_kind}">{badge_text}</span>'
        f'<div class="cw-note{" muted" if state.site.debug else ""}" style="margin-top:3px">'
        f"{_esc(_note_text(state))}{stale}</div>"
        "</div>"
        "</div>"
    )


# --------------------------------------------------------------------- страница


def build_page(config_holder: dict, scanner_holder: dict) -> None:
    """Зарегистрировать страницу «/» (вызывается один раз при старте)."""

    @ui.page("/")
    def index() -> None:
        request = getattr(context.client, "request", None)
        theme_name = _read_choice(
            request,
            theme.COOKIE_THEME,
            (theme.THEME_LIGHT, theme.THEME_DARK),
            theme.THEME_LIGHT,
        )
        preset = _read_choice(request, theme.COOKIE_PRESET, tuple(theme.PRESETS), theme.DEFAULT_PRESET)
        dark = theme_name == theme.THEME_DARK

        ui.add_head_html(
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<meta name="color-scheme" content="light dark">'
            "<title>CertWatch — мониторинг сертификатов</title>"
        )
        ui.add_css(theme.css())
        ui.query("body").classes(f"cw-preset-{preset} {'body--dark' if dark else 'body--light'}")
        if dark:
            ui.dark_mode().enable()
        else:
            ui.dark_mode().disable()

        state = {"theme": theme_name, "preset": preset}

        with ui.element("div").classes("cw-shell"):
            # ------------------------------------------------------- шапка
            with ui.element("div").classes("cw-head"):
                with ui.element("div").classes("cw-brand"):
                    ui.html(f'<div class="cw-logo">{theme.LOGO_SVG}</div>')
                    with ui.element("div"):
                        ui.html('<div class="cw-title">CertWatch</div>')
                        subtitle = ui.html('<div class="cw-sub">проверка сертификатов</div>')

                with ui.element("div").classes("cw-tools"):
                    scan_button = ui.element("button").classes("cw-icon-btn").props(
                        'title="Проверить сейчас"'
                    )
                    with scan_button:
                        ui.html(
                            '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" '
                            'stroke="currentColor" stroke-width="1.9" stroke-linecap="round" '
                            'stroke-linejoin="round"><path d="M20.5 12a8.5 8.5 0 1 1-2.6-6.1"/>'
                            '<path d="M20.6 4.2v4.6h-4.6"/></svg>'
                        )

                    with ui.element("div").classes("cw-seg"):
                        preset_buttons: dict[str, object] = {}
                        for key, label in theme.PRESETS.items():
                            button = ui.element("button").classes(
                                f"cw-seg-btn{' is-on' if key == preset else ''}"
                            )
                            preset_buttons[key] = button
                            with button:
                                ui.html(label)

                    theme_button = ui.element("button").classes("cw-icon-btn").props(
                        'title="Светлая / тёмная тема"'
                    )
                    with theme_button:
                        theme_icon = ui.html(theme.MOON_SVG if not dark else theme.SUN_SVG)

            stats = ui.element("div").classes("cw-stats")

            # ----------------------------------------------------- таблица
            with ui.element("div").classes("cw-panel"):
                meta = ui.element("div").classes("cw-meta")
                progress = ui.element("div").classes("cw-progress")
                progress.set_visibility(False)
                with progress:
                    ui.html("<span></span>")

                with ui.element("div").classes("cw-table"):
                    ui.html(
                        '<div class="cw-th">'
                        "<div>Площадка</div><div>Истекает</div>"
                        '<div class="cw-col-trust">Доверие</div>'
                        '<div class="cw-col-http">HTTP</div>'
                        "<div>Состояние</div></div>"
                    )
                    body = ui.element("div")

            # ------------------------------------------------------ подвал
            with ui.element("div").classes("cw-foot"):
                with ui.element("div").classes("cw-legend"):
                    ui.html(
                        '<span><span class="cw-dot ok"></span>в порядке</span>'
                        '<span><span class="cw-dot warn"></span>внимание</span>'
                        '<span><span class="cw-dot alert"></span>срок &lt; alert</span>'
                        '<span><span class="cw-dot crit"></span>истёк / недоступен</span>'
                        '<span><span class="cw-dot debug"></span>дебаг</span>'
                    )
                footer_info = ui.html("")

        # ---------------------------------------------------------- логика

        def render() -> None:
            scanner: Scanner = scanner_holder["scanner"]
            cfg: AppConfig = config_holder["config"]
            states = scanner.store.snapshot()

            _render_stats(states, stats)

            body.clear()
            files = sorted(states, key=_sort_key)
            with body:
                if not files:
                    ui.html('<div class="cw-empty">Список площадок пуст — проверьте [sites] в ini-файле.</div>')
                for item in files:
                    row = ui.html(_row_html(item))
                    row.on("click", lambda _e=None, s=item: _details_dialog(s))

            progress.set_visibility(scanner.store.scan_running)

            scan = scanner.store.last_scan
            debug_count = sum(1 for s in states if s.site.debug)
            meta.clear()
            with meta:
                if scan is None:
                    ui.html("<span>Проверки ещё не выполнялись</span>")
                else:
                    finished = (
                        scan.finished_at.astimezone().strftime("%d.%m.%Y %H:%M:%S")
                        if scan.finished_at
                        else "идёт"
                    )
                    duration = scan.duration_seconds
                    duration_text = f" · {duration:.1f} c" if duration is not None else ""
                    ui.html(
                        f"<span>Последняя проверка: <b>{finished}</b>{duration_text} · "
                        f"площадок: <b>{scan.total}</b> · недоступно: <b>{scan.unreachable}</b></span>"
                    )
                report_part = (
                    f" · сводка: <b>{cfg.report.time.strftime('%H:%M')}</b>"
                    if cfg.report.enabled
                    else " · сводка отключена"
                )
                ui.html(
                    f"<span>следующая проверка через <b>{cfg.general.refresh_interval_minutes} мин</b>"
                    f"{report_part}</span>"
                )

            subtitle.set_content(
                f'<div class="cw-sub">проверка сертификатов · {len(states)} площадок '
                f"({debug_count} в дебаге) · пороги {cfg.general.warning_days}/"
                f"{cfg.general.alert_days} дн.</div>"
            )
            footer_info.set_content(
                f"CertWatch {__version__} · {cfg.general.timezone} · "
                f"обновление страницы каждые 15 c"
            )

        def _sync_preset_buttons() -> None:
            for key, button in preset_buttons.items():
                if key == state["preset"]:
                    button.classes(add="is-on")
                else:
                    button.classes(remove="is-on")

        def _on_theme() -> None:
            state["theme"] = (
                theme.THEME_DARK if state["theme"] == theme.THEME_LIGHT else theme.THEME_LIGHT
            )
            _switch_appearance(state["theme"], state["preset"])
            theme_icon.set_content(
                theme.MOON_SVG if state["theme"] == theme.THEME_LIGHT else theme.SUN_SVG
            )
            _write_cookies(state["theme"], state["preset"])

        def _on_preset(name: str) -> None:
            state["preset"] = name
            _switch_appearance(state["theme"], state["preset"])
            _sync_preset_buttons()
            _write_cookies(state["theme"], state["preset"])

        async def _on_scan() -> None:
            scanner: Scanner = scanner_holder["scanner"]
            if scanner.store.scan_running:
                ui.notify("Проверка уже идёт", type="info")
                return
            scan_button.classes(add="is-spinning")
            ui.notify("Запущена внеочередная проверка", type="info")
            try:
                await scanner.trigger_scan(trigger="manual")
            finally:
                scan_button.classes(remove="is-spinning")
            render()

        theme_button.on("click", lambda _e=None: _on_theme())
        for key, button in preset_buttons.items():
            button.on("click", lambda _e=None, k=key: _on_preset(k))
        scan_button.on("click", lambda _e=None: _on_scan())

        render()
        ui.timer(15.0, render)


def _render_stats(states: list[SiteState], container) -> None:
    container.clear()
    counts = level_counts([(s.site, s.evaluation) for s in states])
    debug_count = sum(1 for s in states if s.site.debug)
    with container:
        if counts[Level.CRITICAL]:
            _chip("crit", "критично", counts[Level.CRITICAL])
        if counts[Level.ALERT]:
            _chip("alert", "alert", counts[Level.ALERT])
        if counts[Level.WARNING]:
            _chip("warn", "внимание", counts[Level.WARNING])
        ok_count = counts[Level.OK] - debug_count
        _chip("ok", "в порядке", max(0, ok_count))
        if debug_count:
            _chip("debug", "дебаг", debug_count)


def _chip(kind: str, label: str, count: int) -> None:
    ui.html(f'<span class="cw-chip"><span class="cw-dot {kind}"></span>{label} <b>{count}</b></span>')
