"""Опрос площадок: TLS-рукопожатие, разбор сертификата, доступность по HTTP.

Почему «сырой» :mod:`ssl`/:mod:`socket`, а не requests/httpx:

* нужен доступ к сертификату листа **и** к цепочке, даже если проверка доверия
  провалилась (иначе мы не сможем показать срок действия просроченного серта);
* нужно отделить «сайт недоступен» от «сертификат проблемный»;
* поведение доверия должно быть ровно таким, как у остальной системы
  (системное хранилище + собственные корни из ``[tls]``), без сюрпризов
  сторонних библиотек.

Проверка доверия выполняется двумя рукопожатиями:

1. неверифицирующее — чтобы получить сертификат и цепочку для отображения;
2. верифицирующее (системное хранилище + собственные корни, проверка имени
   хоста и срока) — чтобы получить однозначный ответ «доверен / не доверен»
   и код ошибки OpenSSL для человекочитаемой причины.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import socket
import ssl
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtensionOID, NameOID

from .models import CertInfo, ChainEntry, CheckResult, ErrorKind, SiteConfig, TrustState

# Коды ошибок OpenSSL (X509_V_ERR_*), которые мы умеем объяснить по-русски.
_VERIFY_REASONS: dict[int, str] = {
    2: "нет сертификата издателя",
    9: "ещё не вступил в силу",
    10: "срок действия истёк",
    18: "самоподписанный сертификат",
    19: "корневой УЦ не в доверенных",
    20: "неполная цепочка (нет промежуточного)",
    21: "цепочка не проверена",
    23: "сертификат отозван",
    27: "подпись не проверена",
    62: "имя не совпадает с хостом",
    66: "нарушены политики УЦ",
    82: "нарушено ограничение пути",
}

_TLS_VERSIONS = {
    "TLSv1": ssl.TLSVersion.TLSv1,
    "TLSv1.1": ssl.TLSVersion.TLSv1_1,
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}

MAX_CUSTOM_CA_BYTES = 8 * 1024 * 1024


class TlsSetupError(RuntimeError):
    """Не удалось собрать SSL-контекст (например, битый файл собственного CA)."""


@dataclass(frozen=True)
class TlsSettings:
    """Настройки TLS, извлечённые из :class:`certwatch.config.TlsConfig`."""

    system_store: bool = True
    custom_ca_dir: Path | None = None
    custom_ca_file: Path | None = None
    min_tls_version: str = "TLSv1.2"

    def fingerprint(self) -> tuple[str, ...]:
        """Отпечаток настроек: меняется — контекст пересобирается."""
        return (
            str(self.system_store),
            str(self.custom_ca_dir or ""),
            str(self.custom_ca_file or ""),
            self.min_tls_version,
        )


def load_custom_anchors(directory: Path | None, single_file: Path | None) -> list[bytes]:
    """Прочитать PEM-сертификаты из каталога и/или файла.

    Каталог читается как набор ``*.pem/*.crt/*.cer`` (вложенные каталоги
    игнорируются) — так администратору не нужно делать ``c_rehash``.
    """
    pem_chunks: list[bytes] = []
    total = 0

    if single_file is not None:
        try:
            data = single_file.read_bytes()
        except OSError as exc:
            raise TlsSetupError(f"не удалось прочитать custom_ca_file {single_file}: {exc}") from exc
        total += len(data)
        pem_chunks.append(data)

    if directory is not None:
        if not directory.is_dir():
            raise TlsSetupError(f"custom_ca_dir не является каталогом: {directory}")
        for path in sorted(directory.iterdir()):
            if not path.is_file() or path.suffix.lower() not in {".pem", ".crt", ".cer"}:
                continue
            try:
                data = path.read_bytes()
            except OSError as exc:
                raise TlsSetupError(f"не удалось прочитать {path}: {exc}") from exc
            total += len(data)
            if total > MAX_CUSTOM_CA_BYTES:
                raise TlsSetupError(f"слишком большой объём собственных CA (> {MAX_CUSTOM_CA_BYTES} байт)")
            pem_chunks.append(data)

    # Отбрасываем всё, что не является сертификатом (закрытые ключи и т.п.).
    anchors: list[bytes] = []
    for chunk in pem_chunks:
        for block in _split_pem(chunk):
            try:
                x509.load_pem_x509_certificate(block)
            except ValueError:
                continue
            anchors.append(block)
    return anchors


def _split_pem(data: bytes) -> list[bytes]:
    marker = b"-----BEGIN CERTIFICATE-----"
    end_marker = b"-----END CERTIFICATE-----"
    blocks: list[bytes] = []
    position = 0
    while True:
        start = data.find(marker, position)
        if start < 0:
            break
        end = data.find(end_marker, start)
        if end < 0:
            break
        end += len(end_marker)
        blocks.append(data[start:end] + b"\n")
        position = end
    return blocks


class SslContextFactory:
    """Собирает SSL-контексты под настройки и кэширует их до смены настроек."""

    def __init__(self, settings: TlsSettings) -> None:
        self.settings = settings
        self._cache: dict[bool, ssl.SSLContext] = {}

    def context(self, *, verify: bool) -> ssl.SSLContext:
        key = verify
        cached = self._cache.get(key)
        if cached is not None:
            return cached

        if not verify:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        else:
            if self.settings.system_store:
                context = ssl.create_default_context()
            else:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.verify_mode = ssl.CERT_REQUIRED
                context.check_hostname = True
            anchors = load_custom_anchors(self.settings.custom_ca_dir, self.settings.custom_ca_file)
            if anchors:
                try:
                    # cadata принимает str как PEM-набор; bytes он трактует как один DER.
                    context.load_verify_locations(cadata=b"".join(anchors).decode("ascii", "replace"))
                except ssl.SSLError as exc:
                    raise TlsSetupError(f"не удалось загрузить собственные CA: {exc}") from exc

        version = _TLS_VERSIONS.get(self.settings.min_tls_version)
        if version is None:
            raise TlsSetupError(
                f"min_tls_version={self.settings.min_tls_version!r}: допустимо {', '.join(_TLS_VERSIONS)}"
            )
        context.minimum_version = version
        context.set_alpn_protocols(["http/1.1"])
        self._cache[key] = context
        return context


class SiteChecker:
    """Проверяет одну площадку. Экземпляр потокобезопасен (только чтение кэша)."""

    def __init__(self, factory: SslContextFactory, *, timeout: float = 10.0) -> None:
        self.factory = factory
        self.timeout = timeout

    # ------------------------------------------------------------------ public

    def check(self, site: SiteConfig, *, check_crl: bool = False, crl_soft_fail: bool = True) -> CheckResult:
        """Опрос площадки без повторов (повторы — забота планировщика)."""
        started = dt.datetime.now(dt.timezone.utc)
        host, port = site.host, site.port

        try:
            leaf_der, chain_der, tls_version, cipher = self._fetch_certificate(host, port)
        except ssl.SSLCertVerificationError as exc:
            # Не должно случаться на неверифицирующем рукопожатии, но пусть будет явно.
            return self._failure(site, ErrorKind.TLS, _verify_reason(exc), exc.verify_code, started)
        except _ProbeTimeout as exc:
            return self._failure(site, ErrorKind.TIMEOUT, str(exc), None, started)
        except socket.gaierror as exc:
            return self._failure(site, ErrorKind.DNS, f"не удалось разрешить имя {host}: {exc.strerror or exc}", None, started)
        except ConnectionRefusedError:
            return self._failure(site, ErrorKind.CONNECT, f"порт {port} закрыт (connection refused)", None, started)
        except (TimeoutError, socket.timeout):
            return self._failure(site, ErrorKind.TIMEOUT, f"таймаут соединения ({self.timeout:g} c)", None, started)
        except OSError as exc:
            return self._failure(site, ErrorKind.CONNECT, f"{exc.strerror or exc}", None, started)
        except ssl.SSLError as exc:
            return self._failure(site, ErrorKind.TLS, f"ошибка TLS: {exc.reason or exc}", None, started)

        try:
            cert = _parse_certificate(leaf_der, chain_der)
        except ValueError as exc:
            return self._failure(site, ErrorKind.TLS, f"не удалось разобрать сертификат: {exc}", None, started)

        trust, trust_code, trust_reason = self._trust(host, port)

        http_status, http_error = self._probe_http(host, port)
        reachable = True

        revoked: str | None = None
        if check_crl:
            revoked = _check_crl(cert, leaf_der, soft_fail=crl_soft_fail)

        duration = int((dt.datetime.now(dt.timezone.utc) - started).total_seconds() * 1000)
        return CheckResult(
            reachable=reachable,
            error=http_error,
            error_kind=ErrorKind.HTTP if http_error else None,
            http_status=http_status,
            trust=trust,
            trust_code=trust_code,
            trust_reason=(f"сертификат отозван ({revoked})" if revoked else trust_reason),
            cert=cert,
            tls_version=tls_version,
            cipher=cipher,
            checked_at=started,
            duration_ms=duration,
        )

    # ----------------------------------------------------------------- private

    def _fetch_certificate(self, host: str, port: int) -> tuple[bytes, list[bytes], str | None, str | None]:
        context = self.factory.context(verify=False)
        with _connect(host, port, self.timeout) as sock, context.wrap_socket(sock, server_hostname=host) as tls:
            leaf = tls.getpeercert(binary_form=True)
            chain = list(tls.get_unverified_chain() or [])
            return leaf, chain, tls.version(), tls.cipher()[0] if tls.cipher() else None

    def _trust(self, host: str, port: int) -> tuple[TrustState, int | None, str | None]:
        context = self.factory.context(verify=True)
        try:
            with _connect(host, port, self.timeout) as sock, context.wrap_socket(sock, server_hostname=host):
                return TrustState.TRUSTED, None, None
        except ssl.SSLCertVerificationError as exc:
            return TrustState.UNTRUSTED, exc.verify_code, _verify_reason(exc)
        except (TimeoutError, socket.timeout):
            return TrustState.UNKNOWN, None, "таймаут при проверке доверия"
        except OSError as exc:
            return TrustState.UNKNOWN, None, f"ошибка соединения при проверке доверия: {exc.strerror or exc}"
        except ssl.SSLError as exc:
            return TrustState.UNTRUSTED, None, f"ошибка TLS: {exc.reason or exc}"

    def _probe_http(self, host: str, port: int) -> tuple[int | None, str | None]:
        """Минимальный HTTP/1.1 GET: нужен только код ответа и факт «сервер говорит»."""
        context = self.factory.context(verify=False)
        request = (
            f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: CertWatch/1.0\r\n"
            f"Accept: */*\r\nConnection: close\r\n\r\n"
        ).encode()
        try:
            with _connect(host, port, self.timeout) as sock, context.wrap_socket(sock, server_hostname=host) as tls:
                tls.sendall(request)
                data = tls.recv(4096)
        except (TimeoutError, socket.timeout):
            return None, "сайт не ответил на HTTP-запрос"
        except OSError as exc:
            return None, f"обрыв соединения при HTTP-запросе: {exc.strerror or exc}"
        except ssl.SSLError as exc:
            return None, f"ошибка TLS при HTTP-запросе: {exc.reason or exc}"

        if not data:
            return None, "сервер закрыл соединение, не отправив ответ"
        status_line = data.split(b"\r\n", 1)[0]
        parts = status_line.split()
        if len(parts) < 2 or not parts[0].startswith(b"HTTP/"):
            return None, "не удалось разобрать HTTP-ответ"
        try:
            return int(parts[1]), None
        except ValueError:
            return None, "некорректный код ответа в HTTP-статусе"

    def _failure(
        self,
        site: SiteConfig,
        kind: ErrorKind,
        message: str,
        code: int | None,
        started: dt.datetime,
    ) -> CheckResult:
        duration = int((dt.datetime.now(dt.timezone.utc) - started).total_seconds() * 1000)
        return CheckResult(
            reachable=False,
            error=message,
            error_kind=kind,
            trust=TrustState.UNKNOWN,
            trust_code=code,
            checked_at=started,
            duration_ms=duration,
        )


class _ProbeTimeout(TimeoutError):
    """Внутренний таймаут опроса с понятным сообщением."""


class _connect:
    """Контекстный менеджер: TCP-соединение с таймаутом и понятной ошибкой DNS."""

    def __init__(self, host: str, port: int, timeout: float) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self._sock: socket.socket | None = None

    def __enter__(self) -> socket.socket:
        try:
            self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        except (TimeoutError, socket.timeout) as exc:
            raise _ProbeTimeout(f"таймаут подключения к {self.host}:{self.port} ({self.timeout:g} c)") from exc
        self._sock.settimeout(self.timeout)
        return self._sock

    def __exit__(self, *exc_info: object) -> None:
        if self._sock is not None:
            self._sock.close()
            self._sock = None


def _verify_reason(exc: ssl.SSLCertVerificationError) -> str:
    code = getattr(exc, "verify_code", None)
    if code in _VERIFY_REASONS:
        return _VERIFY_REASONS[code]
    return (getattr(exc, "verify_message", None) or str(exc)).strip() or "проверка доверия не пройдена"


def _name_to_string(name: x509.Name) -> str:
    """Читаемое имя субъекта/издателя: «CN=example.com, O=Example Inc».

    Полный DN с organizationalUnitName и countryName занимает три строки в
    таблице и не помогает дежурному — оставляем только значимые атрибуты.
    """
    short_names = {
        "commonName": "CN",
        "organizationName": "O",
        "organizationalUnitName": "OU",
        "countryName": "C",
        "stateOrProvinceName": "ST",
        "localityName": "L",
        "domainComponent": "DC",
        "emailAddress": "E",
    }
    parts: list[str] = []
    for attribute in name:
        label = short_names.get(attribute.oid._name)
        if label is None:
            continue
        value = attribute.value if isinstance(attribute.value, str) else attribute.value.decode("utf-8", "replace")
        parts.append(f"{label}={value}")
    if not parts:
        return name.rfc4514_string()
    return ", ".join(parts)


def _parse_certificate(leaf_der: bytes, chain_der: list[bytes]) -> CertInfo:
    leaf = x509.load_der_x509_certificate(leaf_der)

    try:
        san = tuple(
            str(value)
            for value in leaf.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value.get_values_for_type(
                x509.DNSName
            )
        )
        ip_values = leaf.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value.get_values_for_type(x509.IPAddress)
        san = san + tuple(str(value) for value in ip_values)
    except x509.ExtensionNotFound:
        san = ()

    common_name = ""
    for attribute in leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
        if isinstance(attribute.value, str):
            common_name = attribute.value
            break

    chain_entries: list[ChainEntry] = []
    # Первым идёт лист, затем присланные сервером промежуточные; лист в цепочку не дублируем.
    for der in chain_der[1:]:
        try:
            item = x509.load_der_x509_certificate(der)
        except ValueError:
            continue
        chain_entries.append(
            ChainEntry(
                subject=_name_to_string(item.subject),
                issuer=_name_to_string(item.issuer),
                not_after=item.not_valid_after_utc,
                is_ca=_is_ca(item),
            )
        )
    # Лист добавляем последним элементом цепочки для отображения «лист → промежуточные».
    chain_entries.insert(
        0,
        ChainEntry(
            subject=_name_to_string(leaf.subject),
            issuer=_name_to_string(leaf.issuer),
            not_after=leaf.not_valid_after_utc,
            is_ca=False,
        ),
    )

    return CertInfo(
        subject=_name_to_string(leaf.subject),
        issuer=_name_to_string(leaf.issuer),
        common_name=common_name,
        san=san,
        not_before=leaf.not_valid_before_utc,
        not_after=leaf.not_valid_after_utc,
        serial=format(leaf.serial_number, "x"),
        signature_algorithm=leaf.signature_algorithm_oid._name,
        chain=tuple(chain_entries),
    )


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        return False


def _check_crl(cert: CertInfo, leaf_der: bytes, *, soft_fail: bool) -> str | None:
    """Необязательная проверка отзыва по CRL из CDP. Возвращает причину отзыва."""
    if not cert.chain:
        return None
    leaf = x509.load_der_x509_certificate(leaf_der)
    try:
        cdp = leaf.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    except x509.ExtensionNotFound:
        return None

    import urllib.request

    for point in cdp:
        if not point.full_name:
            continue
        url = point.full_name[0].value
        if not str(url).startswith(("http://", "https://")):
            continue  # ldap:// и file:// в корпоративной сети не поддерживаем
        try:
            with urllib.request.urlopen(str(url), timeout=10) as response:
                raw = response.read(4 * 1024 * 1024)
            crl = x509.load_der_x509_crl(raw)
        except Exception:
            if soft_fail:
                continue
            raise
        try:
            crl.get_revoked_certificate_by_serial_number(leaf.serial_number)
        except Exception:
            continue
        return f"CRL {url}"
    return None


def format_dt(value: dt.datetime | None) -> str:
    """Дата в формате, привычном администратору: 2026-11-23 10:29 UTC."""
    if value is None:
        return "—"
    return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def fingerprint(der: bytes) -> str:
    digest = hashes.Hash(hashes.SHA256())
    digest.update(der)
    return digest.finalize().hex().upper()


def is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True
