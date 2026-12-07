"""Чтение и валидация ini-конфигурации CertWatch.

Файл сознательно разбит на небольшие секции, чтобы его мог править дежурный
администратор без чтения кода:

    [general]   — интервал, повторы, пороги, порт веб-интерфейса
    [tls]       — какие корневые сертификаты доверять
    [logging]   — путь к лог-файлу
    [sites]     — список URL = комментарий
    [sites.debug] — те же URL, алерты по которым отключены
    [smtp]      — внутренний почтовый сервер
    [report]    — время утренней рассылки и получатели
"""

from __future__ import annotations

import configparser
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import time
from pathlib import Path
from urllib.parse import urlsplit

from .models import SiteConfig

DEFAULT_CONFIG_PATH = Path("/etc/certwatch/certwatch.ini")

URL_RE = re.compile(r"^https://[^\s/$.?#].[^\s]*$", re.IGNORECASE)


class ConfigError(ValueError):
    """Конфигурация некорректна: сообщение попадает в лог и в systemd status."""


@dataclass(frozen=True)
class GeneralConfig:
    refresh_interval_minutes: int = 60
    retry_count: int = 3
    retry_delay_seconds: int = 60
    warning_days: int = 60
    alert_days: int = 30
    page_size: int = 200
    host: str = "0.0.0.0"
    port: int = 8080
    request_timeout_seconds: float = 10.0
    timezone: str = "Europe/Moscow"


@dataclass(frozen=True)
class TlsConfig:
    system_store: bool = True
    custom_ca_dir: Path | None = None
    custom_ca_file: Path | None = None
    min_tls_version: str = "TLSv1.2"
    check_crl: bool = False
    crl_soft_fail: bool = True


@dataclass(frozen=True)
class LoggingConfig:
    file: Path = Path("/var/log/certwatch/certwatch.log")
    level: str = "INFO"
    rotate_max_bytes: int = 20 * 1024 * 1024
    rotate_backups: int = 5
    console: bool = False


@dataclass(frozen=True)
class SmtpConfig:
    host: str = "localhost"
    port: int = 25
    sender: str = "certwatch@localhost"
    timeout_seconds: float = 20.0
    starttls: bool = False
    ssl: bool = False
    auth: bool = False
    username: str = ""
    password: str = ""
    subject_prefix: str = "[CertWatch]"


@dataclass(frozen=True)
class ReportConfig:
    enabled: bool = True
    time: time = time(7, 0)
    recipients: tuple[str, ...] = ()
    site_base_url: str = ""

    @property
    def has_recipients(self) -> bool:
        return bool(self.recipients)


@dataclass(frozen=True)
class AppConfig:
    general: GeneralConfig = field(default_factory=GeneralConfig)
    tls: TlsConfig = field(default_factory=TlsConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    smtp: SmtpConfig = field(default_factory=SmtpConfig)
    report: ReportConfig = field(default_factory=ReportConfig)
    sites: tuple[SiteConfig, ...] = ()
    source: Path | None = None
    # Не критичные замечания по конфигурации (например, ключ host не в той
    # секции). Показываются в журнале при старте, чтобы «почему не применилось»
    # не выяснялось методом тыка.
    warnings: tuple[str, ...] = ()

    def site(self, url: str) -> SiteConfig | None:
        return next((s for s in self.sites if s.url == url), None)


def _get(parser: configparser.ConfigParser, section: str, option: str, default: str) -> str:
    if not parser.has_section(section):
        return default
    return parser.get(section, option, raw=True, fallback=default).strip()


# Значения, которые администраторы иногда пишут «для красоты», но которые
# uvicorn не поймёт: он молча упадёт или займёт не тот адрес.
_HOST_ALIASES = {
    "": "0.0.0.0",
    "*": "0.0.0.0",
    "all": "0.0.0.0",
    "any": "0.0.0.0",
    "localhost": "127.0.0.1",
}


def _validate_host(raw: str) -> str:
    """Проверить адрес прослушивания и вернуть нормализованное значение.

    Ошибка в этом поле раньше приводила к тихому откату на ``0.0.0.0`` (или к
    непонятному сбою uvicorn), поэтому проверяем явно и подсказываем формат.
    """
    text = (raw or "").strip()

    # Кавычки и хвостовой комментарий — частая причина «не применилось».
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        text = text[1:-1].strip()
    for marker in ("  #", "\t#", " #"):
        if marker in text:
            text = text.split(marker, 1)[0].strip()

    alias = _HOST_ALIASES.get(text.lower())
    if alias is not None:
        return alias

    if "://" in text:
        raise ConfigError(
            f"[general] host: укажите адрес без схемы — {text!r}. "
            "Пример: host = 127.0.0.1 или host = 0.0.0.0"
        )
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]  # [::1] -> ::1

    # «адрес:порт» отсекаем только для IPv4: у IPv6 двоеточие — часть адреса.
    if text.count(":") == 1 and "." in text:
        raise ConfigError(
            f"[general] host: {text!r} похоже на «адрес:порт». "
            "Порт задайте отдельным ключом port, а здесь оставьте только адрес."
        )

    try:
        ipaddress.ip_address(text)
    except ValueError as exc:
        raise ConfigError(
            f"[general] host: {text!r} не является IP-адресом. "
            "Допустимо: 0.0.0.0 (все интерфейсы), 127.0.0.1 (только локально), "
            "конкретный адрес сервера или localhost"
        ) from exc
    return text


def _warn_stray_general_keys(parser: configparser.ConfigParser) -> list[str]:
    """Найти «похожие на host/port» ключи в чужих секциях.

    Типичная ошибка — вписать адрес в [report] или [smtp] и удивляться, что
    сервис слушает не там. Возвращаем предупреждения для журнала.
    """
    notes: list[str] = []
    for section in parser.sections():
        if section == "general":
            continue
        for option in parser.options(section):
            if option in ("host", "port", "bind", "address", "listen"):
                notes.append(
                    f"[{section}] {option} = {parser.get(section, option, raw=True)!r} "
                    "не используется: адрес прослушивания задаётся в [general]"
                )
    return notes


def _int(parser: configparser.ConfigParser, section: str, option: str, default: int, *, minimum: int = 0) -> int:
    raw = _get(parser, section, option, str(default))
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"[{section}] {option}: ожидалось целое число, получено {raw!r}") from exc
    if value < minimum:
        raise ConfigError(f"[{section}] {option}: значение должно быть >= {minimum}, получено {value}")
    return value


def _float(parser: configparser.ConfigParser, section: str, option: str, default: float) -> float:
    raw = _get(parser, section, option, str(default))
    try:
        return float(raw)
    except ValueError as exc:
        raise ConfigError(f"[{section}] {option}: ожидалось число, получено {raw!r}") from exc


def _bool(parser: configparser.ConfigParser, section: str, option: str, default: bool) -> bool:
    raw = _get(parser, section, option, "yes" if default else "no").lower()
    if raw in {"1", "yes", "true", "on", "да"}:
        return True
    if raw in {"0", "no", "false", "off", "нет"}:
        return False
    raise ConfigError(f"[{section}] {option}: ожидалось yes/no, получено {raw!r}")


def _optional_path(parser: configparser.ConfigParser, section: str, option: str) -> Path | None:
    raw = _get(parser, section, option, "")
    return Path(raw).expanduser() if raw else None


def _parse_time(raw: str, *, what: str) -> time:
    match = re.fullmatch(r"(\d{1,2}):(\d{2})", raw.strip())
    if not match:
        raise ConfigError(f"{what}: ожидался формат HH:MM, получено {raw!r}")
    hour, minute = int(match.group(1)), int(match.group(2))
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ConfigError(f"{what}: некорректное время {raw!r}")
    return time(hour, minute)


def _parse_recipients(raw: str) -> tuple[str, ...]:
    items = [chunk.strip() for chunk in re.split(r"[,\n;]+", raw) if chunk.strip()]
    for item in items:
        if "@" not in item or item.startswith("@") or item.endswith("@"):
            raise ConfigError(f"[report] to: некорректный адрес {item!r}")
    return tuple(items)


def parse_sites(parser: configparser.ConfigParser) -> tuple[SiteConfig, ...]:
    """Собрать площадки из [sites] и [sites.debug], сохранив порядок файла."""
    if not parser.has_section("sites"):
        raise ConfigError("в конфигурации отсутствует секция [sites]")

    debug_entries: dict[str, str] = {}
    if parser.has_section("sites.debug"):
        debug_entries = dict(parser.items("sites.debug", raw=True))

    sites: list[SiteConfig] = []
    seen: set[str] = set()
    for raw_url, raw_comment in parser.items("sites", raw=True):
        url = raw_url.strip()
        comment = (raw_comment or "").strip()
        if url in debug_entries:
            raise ConfigError(
                f"URL {url!r} указан одновременно в [sites] и [sites.debug]; оставьте только в одном месте"
            )
        if url in seen:
            raise ConfigError(f"URL {url!r} указан дважды")
        if not URL_RE.match(url):
            raise ConfigError(f"URL {url!r} должен начинаться с https:// и не содержать пробелов")
        parts = urlsplit(url)
        if not parts.hostname:
            raise ConfigError(f"URL {url!r}: не удалось определить имя хоста")
        if parts.port is not None and not (0 < parts.port < 65536):
            raise ConfigError(f"URL {url!r}: некорректный порт {parts.port}")
        seen.add(url)
        sites.append(SiteConfig(url=url, comment=comment))

    for url, comment in debug_entries.items():
        url = url.strip()
        comment = (comment or "").strip()
        if url in seen:
            raise ConfigError(f"URL {url!r} указан дважды")
        if not URL_RE.match(url):
            raise ConfigError(f"[sites.debug] URL {url!r} должен начинаться с https://")
        seen.add(url)
        sites.append(SiteConfig(url=url, comment=comment, debug=True, debug_note=comment))

    if not sites:
        raise ConfigError("список площадок пуст: добавьте хотя бы один URL в [sites]")
    return tuple(sites)


def parse_config(text: str, *, source: Path | None = None) -> AppConfig:
    """Разобрать ini-текст в :class:`AppConfig`. Бросает :class:`ConfigError`."""
    parser = configparser.ConfigParser(
        delimiters=("=",),
        comment_prefixes=("#", ";"),
        inline_comment_prefixes=None,
        strict=True,
        interpolation=None,
        empty_lines_in_values=False,
    )
    parser.optionxform = str  # URL — регистрозависимый ключ
    try:
        parser.read_string(text, source=str(source) if source else "<string>")
    except configparser.DuplicateOptionError as exc:
        raise ConfigError(
            f"параметр {exc.option!r} дважды указан в секции [{exc.section}] (строка {exc.lineno}); "
            "уберите повтор или перенесите площадку в [sites.debug]"
        ) from exc
    except configparser.DuplicateSectionError as exc:
        raise ConfigError(f"секция [{exc.section}] указана дважды (строка {exc.lineno})") from exc
    except configparser.MissingSectionHeaderError as exc:
        raise ConfigError(
            f"строка {exc.lineno} находится вне секции — добавьте заголовок вида [sites]"
        ) from exc
    except configparser.Error as exc:
        raise ConfigError(f"не удалось разобрать ini: {exc}") from exc

    general = GeneralConfig(
        refresh_interval_minutes=_int(parser, "general", "refresh_interval_minutes", 60, minimum=1),
        retry_count=_int(parser, "general", "retry_count", 3, minimum=0),
        retry_delay_seconds=_int(parser, "general", "retry_delay_seconds", 60, minimum=0),
        warning_days=_int(parser, "general", "warning_days", 60, minimum=0),
        alert_days=_int(parser, "general", "alert_days", 30, minimum=0),
        page_size=_int(parser, "general", "page_size", 200, minimum=1),
        host=_validate_host(_get(parser, "general", "host", "0.0.0.0")),
        port=_int(parser, "general", "port", 8080, minimum=1),
        request_timeout_seconds=_float(parser, "general", "request_timeout_seconds", 10.0),
        timezone=_get(parser, "general", "timezone", "Europe/Moscow") or "Europe/Moscow",
    )
    if general.warning_days <= general.alert_days:
        raise ConfigError(
            f"[general] warning_days ({general.warning_days}) должно быть больше alert_days ({general.alert_days})"
        )
    if general.request_timeout_seconds <= 0:
        raise ConfigError("[general] request_timeout_seconds должно быть > 0")
    _validate_timezone(general.timezone)

    tls = TlsConfig(
        system_store=_bool(parser, "tls", "system_store", True),
        custom_ca_dir=_optional_path(parser, "tls", "custom_ca_dir"),
        custom_ca_file=_optional_path(parser, "tls", "custom_ca_file"),
        min_tls_version=_get(parser, "tls", "min_tls_version", "TLSv1.2") or "TLSv1.2",
        check_crl=_bool(parser, "tls", "check_crl", False),
        crl_soft_fail=_bool(parser, "tls", "crl_soft_fail", True),
    )
    if not tls.system_store and not (tls.custom_ca_dir or tls.custom_ca_file):
        raise ConfigError("[tls] system_store=no требует custom_ca_dir или custom_ca_file")

    logging_cfg = LoggingConfig(
        file=Path(_get(parser, "logging", "file", "/var/log/certwatch/certwatch.log")).expanduser(),
        level=_get(parser, "logging", "level", "INFO").upper() or "INFO",
        rotate_max_bytes=_int(parser, "logging", "rotate_max_bytes", 20 * 1024 * 1024, minimum=65536),
        rotate_backups=_int(parser, "logging", "rotate_backups", 5, minimum=1),
        console=_bool(parser, "logging", "console", False),
    )
    if logging_cfg.level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        raise ConfigError(f"[logging] level: неизвестный уровень {logging_cfg.level!r}")

    smtp = SmtpConfig(
        host=_get(parser, "smtp", "host", "localhost") or "localhost",
        port=_int(parser, "smtp", "port", 25, minimum=1),
        sender=_get(parser, "smtp", "from", "certwatch@localhost") or "certwatch@localhost",
        timeout_seconds=_float(parser, "smtp", "timeout_seconds", 20.0),
        starttls=_bool(parser, "smtp", "starttls", False),
        ssl=_bool(parser, "smtp", "ssl", False),
        auth=_bool(parser, "smtp", "auth", False),
        username=_get(parser, "smtp", "username", ""),
        password=_get(parser, "smtp", "password", ""),
        subject_prefix=_get(parser, "smtp", "subject_prefix", "[CertWatch]"),
    )
    if smtp.starttls and smtp.ssl:
        raise ConfigError("[smtp] starttls и ssl взаимоисключающие")
    if smtp.auth and not smtp.username:
        raise ConfigError("[smtp] auth=yes требует username и password")
    if "@" not in smtp.sender:
        raise ConfigError(f"[smtp] from: некорректный адрес {smtp.sender!r}")

    report = ReportConfig(
        enabled=_bool(parser, "report", "enabled", True),
        time=_parse_time(_get(parser, "report", "time", "07:00"), what="[report] time"),
        recipients=_parse_recipients(_get(parser, "report", "to", "")),
        site_base_url=_get(parser, "report", "site_base_url", "").rstrip("/"),
    )
    if report.enabled and not report.has_recipients:
        raise ConfigError("[report] to: не указан ни один адрес получателя")

    sites = parse_sites(parser)
    return AppConfig(
        general=general,
        tls=tls,
        logging=logging_cfg,
        smtp=smtp,
        report=report,
        sites=sites,
        source=source,
        warnings=tuple(_warn_stray_general_keys(parser)),
    )


def _validate_timezone(name: str) -> None:
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

    try:
        ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ConfigError(f"[general] timezone: неизвестная зона {name!r}") from exc


def load_config(path: Path | str) -> AppConfig:
    """Прочитать конфигурацию с диска (путь по умолчанию — /etc/certwatch/certwatch.ini)."""
    config_path = Path(path).expanduser()
    try:
        text = config_path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise ConfigError(f"файл конфигурации не найден: {config_path}") from exc
    except PermissionError as exc:
        raise ConfigError(f"нет прав на чтение {config_path}: проверьте владельца и права") from exc
    return parse_config(text, source=config_path)
