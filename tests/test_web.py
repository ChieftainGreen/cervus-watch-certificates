"""Тесты веб-интерфейса: генерация разметки строк и оформление.

Логика страницы сосредоточена в чистых функциях (``_row_html`` и т.п.), поэтому
проверяем именно их — без браузера и без сети. Полная проверка отрисовки в
настоящем браузере вынесена в ``tools/screenshots.py`` (запускается вручную
против поднятого сервиса).
"""

from __future__ import annotations

import datetime as dt
import re

import pytest

from certwatch import theme
from certwatch.models import CertInfo, CheckResult, ErrorKind, SiteConfig, SiteState, TrustState
from certwatch.status import Thresholds, evaluate
from certwatch.web import _days_text, _note_text, _row_html, _trust_text


def build_state(
    *,
    days: float | None = 100,
    reachable: bool = True,
    trust: TrustState = TrustState.TRUSTED,
    trust_reason: str | None = None,
    debug: bool = False,
    debug_note: str = "",
    comment: str = "Тестовая",
    status: int = 200,
    with_cert: bool = True,
) -> SiteState:
    site = SiteConfig(
        url="https://test.example:8443/",
        comment=comment,
        debug=debug,
        debug_note=debug_note,
    )
    now = dt.datetime.now(dt.timezone.utc)
    cert = None
    if with_cert and days is not None:
        cert = CertInfo(
            subject="CN=test.example",
            issuer="CN=Test CA",
            common_name="test.example",
            san=("test.example",),
            not_before=now - dt.timedelta(days=1),
            not_after=now + dt.timedelta(days=days),
            serial="ab12",
            signature_algorithm="sha256WithRSAEncryption",
        )
    if reachable:
        result = CheckResult(
            reachable=True,
            http_status=status,
            trust=trust,
            trust_reason=trust_reason,
            cert=cert,
        )
    else:
        result = CheckResult(reachable=False, error="порт закрыт", error_kind=ErrorKind.CONNECT)
    state = SiteState(site=site, result=result)
    state.evaluation = evaluate(result, Thresholds(warning_days=60, alert_days=30), debug=debug)
    if reachable and cert is not None:
        state.last_good = result
    return state


# ------------------------------------------------------------------ разметка


def test_ok_row_has_no_level_class() -> None:
    html = _row_html(build_state(days=200))
    assert 'class="cw-row"' in html
    assert "level-" not in html
    assert "Тестовая" in html
    assert "https://test.example:8443/" in html


@pytest.mark.parametrize(
    ("days", "row_class"),
    [(45, "level-warning"), (10, "level-alert"), (-3, "level-critical")],
)
def test_row_classes_match_css(days: float, row_class: str) -> None:
    """Класс строки обязан совпадать с тем, что описано в CSS."""
    html = _row_html(build_state(days=days))
    assert row_class in html
    # И такой селектор действительно есть в таблице стилей
    assert f".cw-row.{row_class}" in theme.css()


def _luminance(hex_color: str) -> float:
    raw = hex_color.lstrip("#")
    channels = (int(raw[i : i + 2], 16) / 255 for i in (0, 2, 4))

    def linear(value: float) -> float:
        return value / 12.92 if value <= 0.03928 else ((value + 0.055) / 1.055) ** 2.4

    r, g, b = (linear(c) for c in channels)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast(a: str, b: str) -> float:
    la, lb = _luminance(a), _luminance(b)
    high, low = max(la, lb), min(la, lb)
    return (high + 0.05) / (low + 0.05)


def _row_color(name: str) -> str:
    """Достать значение CSS-переменной строки из собранных стилей."""
    css = theme.css()
    match = re.search(rf"--{name}:\s*(#[0-9a-fA-F]{{6}});", css)
    assert match, f"переменная --{name} не найдена"
    return match.group(1)


@pytest.mark.parametrize(
    ("name", "min_delta"),
    [("cw-row-alert", 0.18), ("cw-row-warn", 0.08)],
)
def test_row_backgrounds_stand_out(name: str, min_delta: float) -> None:
    """Строка ALERT/WARNING должна заметно отличаться от обычного белого фона.

    Прежний бледно-розовый ALERT (#fef5f4) визуально сливался с фоном, поэтому
    требует измеримого контраста, а не «на глаз».
    """
    first = _row_color(name)
    # В тёмной теме то же имя переопределено — берём первое (светлое) значение.
    assert abs(_luminance("#ffffff") - _luminance(first)) >= min_delta


def test_alert_is_redder_than_warning() -> None:
    """ALERT должен быть именно красным и насыщеннее WARNING."""
    alert = _row_color("cw-row-alert")
    warn = _row_color("cw-row-warn")
    red = int(alert[1:3], 16)
    green = int(alert[3:5], 16)
    # Красный канал заметно преобладает над зелёным и синим
    assert red - green > 30
    assert red - int(alert[5:7], 16) > 30
    # И он отличим от жёлтого WARNING
    assert red > int(warn[1:3], 16) - 10


def test_row_text_remains_readable() -> None:
    """Цветной фон не должен ухудшать читаемость текста."""
    for name in ("cw-row-alert", "cw-row-warn", "cw-row-crit"):
        assert _contrast("#141922", _row_color(name)) >= 4.5


def test_unreachable_row_is_critical() -> None:
    html = _row_html(build_state(reachable=False))
    assert "level-critical" in html
    assert "нет связи" in html


def test_untrusted_does_not_mark_row() -> None:
    """Недоверенный серт: строка обычная, подсвечивается только колонка доверия."""
    html = _row_html(
        build_state(days=200, trust=TrustState.UNTRUSTED, trust_reason="самоподписанный сертификат")
    )
    assert "level-" not in html
    assert "cw-trust bad" in html
    assert "не доверен" in html


def test_debug_row_marked_and_grey() -> None:
    html = _row_html(build_state(days=5, debug=True, debug_note="ремонт"))
    assert "is-debug" in html
    assert "ДЕБАГ" in html
    assert "ремонт" in html
    assert "level-" not in html  # дебаг не красит строку


def test_http_500_marked_in_column_only() -> None:
    html = _row_html(build_state(days=200, status=503))
    assert "cw-http bad" in html
    assert "level-" not in html


def test_http_403_clean() -> None:
    """4xx — нормальный ответ сервера, не проблема."""
    html = _row_html(build_state(days=200, status=403))
    assert "cw-http bad" not in html


def test_pending_site_shown_as_waiting() -> None:
    state = SiteState(site=SiteConfig(url="https://new.example", comment="Новая"))
    assert _note_text(state) == "ожидает проверки"
    html = _row_html(state)
    assert "Ожидает" in html or "ожидает" in html
    assert "—" in html  # нет данных о сроке


def test_stale_data_noted() -> None:
    """Сайт упал, показываем срок прошлой проверки с пометкой."""
    state = build_state(days=100)
    state.result = CheckResult(reachable=False, error="таймаут", error_kind=ErrorKind.TIMEOUT)
    state.evaluation = evaluate(state.result, Thresholds())
    assert "прошлой проверки" in _note_text(state)


def test_html_escaping_of_comment() -> None:
    """Комментарий из ini не должен ломать разметку."""
    html = _row_html(build_state(comment='<img src=x onerror="alert(1)">'))
    assert "<img" not in html
    assert "&lt;img" in html


def test_days_text_formatting() -> None:
    assert _days_text(build_state(days=45.8)) == "45 дн."
    assert _days_text(build_state(days=-4.2)) == "−4 дн."
    pending = SiteState(site=SiteConfig(url="https://x.example"))
    assert _days_text(pending) == "—"


def test_trust_text_states() -> None:
    assert _trust_text(build_state(trust=TrustState.TRUSTED)) == "доверен"
    assert _trust_text(build_state(trust=TrustState.UNTRUSTED)) == "не доверен"
    assert _trust_text(build_state(trust=TrustState.UNKNOWN)) == "неизвестно"
    assert _trust_text(build_state(debug=True)) == "дебаг"


# ----------------------------------------------------------------- оформление


def test_theme_presets_exist() -> None:
    assert set(theme.PRESETS) == {"compact", "classic"}
    assert theme.PRESETS[theme.PRESET_COMPACT] == "Компакт"
    assert theme.PRESETS[theme.PRESET_CLASSIC] == "Классика"
    assert theme.DEFAULT_PRESET in theme.PRESETS


def test_css_has_both_themes_and_presets() -> None:
    css = theme.css()
    assert "body.body--dark" in css
    assert "body.cw-preset-compact" in css
    assert "body.cw-preset-classic" in css
    assert "--cw-row-warn" in css
    assert "--cw-row-alert" in css
    assert "--cw-row-crit" in css
    # Никаких внешних ресурсов
    assert "@import" not in css
    assert "url(http" not in css


def test_css_row_level_selectors_present() -> None:
    css = theme.css()
    for selector in (
        ".cw-row.level-warning",
        ".cw-row.level-alert",
        ".cw-row.level-critical",
        ".cw-row.is-debug",
    ):
        assert selector in css


def test_dark_theme_differs_from_light() -> None:
    css = theme.css()
    dark_block = css[css.index("body.body--dark") : css.index("html, body {")]
    assert "--cw-bg: #101318" in dark_block
    assert "--cw-text: #e8ecf3" in dark_block


def test_css_braces_balanced() -> None:
    """Простая проверка, что CSS не «поехал» при правках."""
    css = theme.css()
    assert css.count("{") == css.count("}")
    assert "__FONT__" not in css and "__MONO__" not in css


def test_icons_are_inline_svg() -> None:
    assert theme.LOGO_SVG.startswith("<svg")
    assert theme.SUN_SVG.startswith("<svg")
    assert theme.MOON_SVG.startswith("<svg")


# -------------------------------------------------------------------- страница


def test_page_registers_only_root_and_is_read_only() -> None:
    """Страница одна и не требует авторизации: интерфейс только для чтения."""
    import inspect

    from certwatch import web

    source = inspect.getsource(web.build_page)
    assert '@ui.page("/")' in source
    # Никаких форм редактирования конфигурации в первой версии
    for forbidden in ("ui.input(", "ui.textarea(", "ui.select(", "ui.upload("):
        assert forbidden not in source
