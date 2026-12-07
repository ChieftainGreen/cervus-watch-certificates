"""Тесты разбора ini-конфигурации: секции, комментарии, ошибки, порядок."""

from __future__ import annotations

from datetime import time
from pathlib import Path

import pytest

from certwatch.config import ConfigError, load_config, parse_config

MINIMAL = """
[general]
warning_days = 60
alert_days = 30
port = 8080

[report]
to = admin@example.com

[sites]
https://example.com = Эталон
"""


def _with_general(extra: str) -> str:
    """Конфигурация с дополнительной строкой в [general]."""
    return MINIMAL.replace("[general]", f"[general]\n{extra}")


def test_minimal_config_defaults() -> None:
    config = parse_config(MINIMAL)
    assert config.general.refresh_interval_minutes == 60
    assert config.general.retry_count == 3
    assert config.general.timezone == "Europe/Moscow"
    assert config.smtp.host == "localhost"
    assert config.smtp.port == 25
    assert config.report.time == time(7, 0)
    assert config.report.recipients == ("admin@example.com",)
    assert len(config.sites) == 1


def test_site_comments_and_order_preserved() -> None:
    """Комментарий — значение параметра; порядок строк в файле сохраняется."""
    text = """
[report]
to = a@example.com

[sites]
https://b.example = второй
https://a.example = первый
https://10.10.0.5:8443 = корпоративный WLC
https://greenraccoon.enot7.ru:57078 = Енот-тест
"""
    config = parse_config(text)
    assert [s.url for s in config.sites] == [
        "https://b.example",
        "https://a.example",
        "https://10.10.0.5:8443",
        "https://greenraccoon.enot7.ru:57078",
    ]
    assert config.sites[2].comment == "корпоративный WLC"
    assert config.sites[2].host == "10.10.0.5"
    assert config.sites[2].port == 8443
    assert config.sites[3].comment == "Енот-тест"
    assert config.sites[3].port == 57078


def test_debug_section_marks_sites() -> None:
    text = """
[report]
to = a@example.com

[sites]
https://a.example = обычная

[sites.debug]
https://b.example = на ремонте
"""
    config = parse_config(text)
    assert len(config.sites) == 2
    debug_site = next(s for s in config.sites if s.debug)
    assert debug_site.url == "https://b.example"
    assert debug_site.debug_note == "на ремонте"
    assert debug_site.comment_with_debug().startswith("на ремонте")
    normal = next(s for s in config.sites if not s.debug)
    assert normal.debug_note == ""


def test_duplicate_url_rejected() -> None:
    text = """
[report]
to = a@example.com

[sites]
https://a.example = раз
https://a.example = два
"""
    with pytest.raises(ConfigError, match="дважды"):
        parse_config(text)


def test_same_url_in_both_sections_rejected() -> None:
    text = """
[report]
to = a@example.com

[sites]
https://a.example = раз

[sites.debug]
https://a.example = два
"""
    with pytest.raises(ConfigError, match="одновременно"):
        parse_config(text)


@pytest.mark.parametrize(
    "url",
    ["http://plain.example", "https://", "example.com", "https://bad url", "ftp://x.example"],
)
def test_invalid_url_rejected(url: str) -> None:
    text = f"""
[report]
to = a@example.com

[sites]
{url} = тест
"""
    with pytest.raises(ConfigError):
        parse_config(text)


def test_empty_sites_rejected() -> None:
    text = """
[report]
to = a@example.com

[sites]
"""
    with pytest.raises(ConfigError, match="пуст"):
        parse_config(text)


def test_missing_sites_section_rejected() -> None:
    with pytest.raises(ConfigError, match=r"\[sites\]"):
        parse_config("[report]\nto = a@example.com\n")


def test_thresholds_order_validated() -> None:
    text = """
[general]
warning_days = 20
alert_days = 30

[report]
to = a@example.com

[sites]
https://a.example = тест
"""
    with pytest.raises(ConfigError, match="warning_days"):
        parse_config(text)


def test_bad_integer_reported() -> None:
    text = """
[general]
refresh_interval_minutes = часто

[report]
to = a@example.com

[sites]
https://a.example = тест
"""
    with pytest.raises(ConfigError, match="целое число"):
        parse_config(text)


def test_recipients_parsing() -> None:
    text = """
[report]
to = a@example.com, b@example.com; c@example.com
enabled = yes

[sites]
https://a.example = тест
"""
    config = parse_config(text)
    assert config.report.recipients == ("a@example.com", "b@example.com", "c@example.com")


def test_bad_recipient_rejected() -> None:
    text = """
[report]
to = не-адрес

[sites]
https://a.example = тест
"""
    with pytest.raises(ConfigError, match="адрес"):
        parse_config(text)


def test_report_enabled_requires_recipients() -> None:
    text = """
[report]
enabled = yes

[sites]
https://a.example = тест
"""
    with pytest.raises(ConfigError, match="получател"):
        parse_config(text)


def test_report_disabled_allows_no_recipients() -> None:
    text = """
[report]
enabled = no

[sites]
https://a.example = тест
"""
    config = parse_config(text)
    assert config.report.enabled is False
    assert config.report.recipients == ()


def test_bad_time_format() -> None:
    text = """
[report]
to = a@example.com
time = 7 утра

[sites]
https://a.example = тест
"""
    with pytest.raises(ConfigError, match="HH:MM"):
        parse_config(text)


def test_unknown_timezone_rejected() -> None:
    text = """
[general]
timezone = Mars/Olympus

[report]
to = a@example.com

[sites]
https://a.example = тест
"""
    with pytest.raises(ConfigError, match="timezone"):
        parse_config(text)


def test_tls_custom_roots() -> None:
    text = """
[tls]
system_store = no
custom_ca_dir = /etc/certwatch/ca
custom_ca_file = /etc/certwatch/ca/root.pem

[report]
to = a@example.com

[sites]
https://a.example = тест
"""
    config = parse_config(text)
    assert config.tls.system_store is False
    assert config.tls.custom_ca_dir == Path("/etc/certwatch/ca")
    assert config.tls.custom_ca_file == Path("/etc/certwatch/ca/root.pem")


def test_tls_without_any_store_rejected() -> None:
    text = """
[tls]
system_store = no

[report]
to = a@example.com

[sites]
https://a.example = тест
"""
    with pytest.raises(ConfigError, match="custom_ca"):
        parse_config(text)


def test_smtp_conflicting_encryption() -> None:
    text = """
[smtp]
starttls = yes
ssl = yes

[report]
to = a@example.com

[sites]
https://a.example = тест
"""
    with pytest.raises(ConfigError, match="взаимоисключающие"):
        parse_config(text)


def test_smtp_auth_requires_username() -> None:
    text = """
[smtp]
auth = yes

[report]
to = a@example.com

[sites]
https://a.example = тест
"""
    with pytest.raises(ConfigError, match="username"):
        parse_config(text)


def test_boolean_spellings() -> None:
    text = """
[general]
port = 8080

[logging]
console = on

[report]
to = a@example.com

[sites]
https://a.example = тест
"""
    config = parse_config(text)
    assert config.logging.console is True


def test_inline_hash_is_part_of_comment() -> None:
    """Комментарий может содержать '#' — он не обрезается (inline_comment_prefixes=None)."""
    text = """
[report]
to = a@example.com

[sites]
https://a.example = сайт №1 # основной
"""
    config = parse_config(text)
    assert config.sites[0].comment == "сайт №1 # основной"


def test_load_config_missing_file(tmp_path) -> None:
    with pytest.raises(ConfigError, match="не найден"):
        load_config(tmp_path / "нет-такого.ini")


def test_load_config_roundtrip(tmp_path) -> None:
    path = tmp_path / "cw.ini"
    path.write_text(MINIMAL, encoding="utf-8")
    config = load_config(path)
    assert config.source == path
    assert config.sites[0].comment == "Эталон"


# ----------------------------------------------------------- адрес прослушивания


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("127.0.0.1", "127.0.0.1"),
        ("0.0.0.0", "0.0.0.0"),
        ("192.168.1.11", "192.168.1.11"),
        ("::1", "::1"),
        ("[::1]", "::1"),
        ("localhost", "127.0.0.1"),
        ("*", "0.0.0.0"),
        ("", "0.0.0.0"),
        ('"127.0.0.1"', "127.0.0.1"),
        ("127.0.0.1  # только локально", "127.0.0.1"),
        ("  127.0.0.1  ", "127.0.0.1"),
    ],
)
def test_host_accepts_common_forms(raw: str, expected: str) -> None:
    """Адрес прослушивания принимается в разных записях и нормализуется."""
    config = parse_config(_with_general(f"host = {raw}"))
    assert config.general.host == expected


@pytest.mark.parametrize(
    "raw",
    ["http://127.0.0.1", "https://0.0.0.0", "127.0.0.1:8080", "127.0.0.1.1", "все"],
)
def test_host_rejects_invalid_values(raw: str) -> None:
    """Опечатка в host — явная ошибка, а не тихий откат на 0.0.0.0.

    Именно так «host = 127.0.0.1» превращался в 0.0.0.0: значение не
    распознавалось и подставлялось значение по умолчанию.
    """
    with pytest.raises(ConfigError) as exc:
        parse_config(_with_general(f"host = {raw}"))
    assert "host" in str(exc.value)


def test_host_in_wrong_section_warns() -> None:
    """host в [report] не применяется, но об этом предупреждают."""
    text = _with_general("host = 127.0.0.1").replace(
        "[report]", "[report]\nhost = 192.168.1.5"
    )
    config = parse_config(text)
    assert config.general.host == "127.0.0.1"  # взят правильный ключ
    assert any("не используется" in note for note in config.warnings)


def test_no_warnings_for_clean_config() -> None:
    assert parse_config(_with_general("host = 127.0.0.1")).warnings == ()


def test_shipped_sample_config_parses() -> None:
    """Поставляемый config/certwatch.ini должен быть валидным."""
    sample = Path(__file__).resolve().parents[1] / "config" / "certwatch.ini"
    config = load_config(sample)
    assert len(config.sites) >= 8
    urls = [s.url for s in config.sites]
    assert "https://greenraccoon.enot7.ru:57078" in urls
    assert any(s.debug for s in config.sites)
    # Пороги из демо-конфигурации намеренно расширены для наглядности.
    assert config.general.alert_days >= 30
