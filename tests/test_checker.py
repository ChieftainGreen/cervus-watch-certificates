"""Тесты опроса TLS: доверие, сроки, имена, недоступность.

Каждый тест поднимает локальный HTTPS-сервер с нужным сертификатом из
тестовой PKI — никакой зависимости от интернета и публичных доменов.
"""

from __future__ import annotations

import datetime as dt

import pytest

from certwatch.checker import SiteChecker, SslContextFactory, TlsSettings
from certwatch.models import CheckResult, ErrorKind, SiteConfig, TrustState
from certwatch.status import Thresholds, evaluate

from .pki import (
    LocalPki,
    TlsTestServer,
    build_pki,
    free_port,
    make_ca,
    make_key,
    make_leaf,
    make_selfsigned,
    pem,
)


@pytest.fixture
def pki(tmp_path) -> LocalPki:
    return build_pki(tmp_path)


def _checker(pki: LocalPki, tmp_path, **overrides) -> SiteChecker:
    settings = TlsSettings(
        system_store=False,
        custom_ca_dir=pki.ca_dir,
        min_tls_version=overrides.get("min_tls_version", "TLSv1.2"),
    )
    factory = SslContextFactory(settings)
    return SiteChecker(factory, timeout=overrides.get("timeout", 5.0))


def _site(port: int, hostname: str = "127.0.0.1") -> SiteConfig:
    return SiteConfig(url=f"https://{hostname}:{port}/")


def test_trusted_chain(pki: LocalPki, tmp_path) -> None:
    """Валидная цепочка от локального корня: доверен, 200 OK, ~90 дней."""
    leaf, key = pki.leaf("localhost")
    chain = pki.write_chain(tmp_path, leaf)
    key_path = pki.write_key(tmp_path, key)

    with TlsTestServer(chain, key_path) as server:
        result = _checker(pki, tmp_path).check(_site(server.port, "localhost"))

    assert result.reachable
    assert result.trust is TrustState.TRUSTED
    assert result.http_status == 200
    assert result.cert is not None
    assert 88 < result.cert.days_left < 92
    assert result.tls_version in {"TLSv1.2", "TLSv1.3"}
    assert result.cert.common_name == "localhost"
    assert len(result.cert.chain) >= 2


def test_untrusted_root(pki: LocalPki, tmp_path) -> None:
    """Корень не в доверенных: сайт доступен, но доверие не подтверждено."""
    other_root, other_key = make_ca("Другой корень")
    # Лист подписан чужим корнем: в нашем каталоге доверенных его нет.
    key = make_key()
    alien_leaf = make_leaf("localhost", key, issuer=other_root, issuer_key=other_key)
    chain = pki.write_chain(tmp_path, alien_leaf)
    key_path = pki.write_key(tmp_path, key)

    with TlsTestServer(chain, key_path) as server:
        result = _checker(pki, tmp_path).check(_site(server.port, "localhost"))

    assert result.reachable
    assert result.trust is TrustState.UNTRUSTED
    assert result.trust_code is not None
    assert result.cert is not None  # сертификат всё равно разобран


def test_selfsigned_not_fatal(pki: LocalPki, tmp_path) -> None:
    """Самоподписанный сертификат не авария: сайт работает, статус OK.

    Отметка «не доверен» остаётся в своём поле, но уровень не поднимает.
    """
    selfsigned, key = make_selfsigned("localhost")

    path = tmp_path / "self.pem"
    path.write_bytes(pem(selfsigned))
    key_path = pki.write_key(tmp_path, key)

    with TlsTestServer(path, key_path) as server:
        result = _checker(pki, tmp_path).check(_site(server.port, "localhost"))

    assert result.reachable
    assert result.trust is TrustState.UNTRUSTED
    assert result.cert is not None
    evaluation = evaluate(result, Thresholds(warning_days=60, alert_days=30))
    assert evaluation.level.label == "OK"  # недоверие не влияет на статус
    assert evaluation.trust_ok is False  # но отметка сохраняется
    assert evaluation.row_level.label == "OK"  # строка не красится целиком
    assert result.trust_code in (18, 19, 21)


def test_expired_certificate(pki: LocalPki, tmp_path) -> None:
    """Истёкший сертификат: CRITICAL, строка целиком."""
    leaf, key = pki.leaf(
        "localhost",
        not_before=dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=400),
        not_after=dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=10),
    )
    chain = pki.write_chain(tmp_path, leaf)
    key_path = pki.write_key(tmp_path, key)

    with TlsTestServer(chain, key_path) as server:
        result = _checker(pki, tmp_path).check(_site(server.port, "localhost"))

    assert result.reachable
    assert result.cert is not None
    assert result.cert.days_left < 0
    evaluation = evaluate(result, Thresholds())
    assert evaluation.level.label == "CRITICAL"
    assert evaluation.row_level.label == "CRITICAL"
    assert "истёк" in evaluation.summary


def test_hostname_mismatch(pki: LocalPki, tmp_path) -> None:
    """SAN на чужое имя: доверие не подтверждено, но сайт работает."""
    leaf, key = pki.leaf("wrong.example", san_hosts=("wrong.example",))
    chain = pki.write_chain(tmp_path, leaf)
    key_path = pki.write_key(tmp_path, key)

    with TlsTestServer(chain, key_path) as server:
        result = _checker(pki, tmp_path).check(_site(server.port, "localhost"))

    assert result.reachable
    assert result.trust is TrustState.UNTRUSTED
    assert result.trust_code == 62
    assert "хост" in (result.trust_reason or "")


def test_missing_intermediate(pki: LocalPki, tmp_path) -> None:
    """Сервер не прислал промежуточный: цепочка не собирается."""
    leaf, key = pki.leaf("localhost")
    chain = pki.write_chain(tmp_path, leaf, include_intermediate=False)
    key_path = pki.write_key(tmp_path, key)

    with TlsTestServer(chain, key_path) as server:
        result = _checker(pki, tmp_path).check(_site(server.port, "localhost"))

    assert result.reachable
    assert result.trust is TrustState.UNTRUSTED
    assert result.trust_code == 20
    assert result.cert is not None


def test_connection_refused(pki: LocalPki, tmp_path) -> None:
    """Закрытый порт: недоступность, CRITICAL, без сертификата."""
    port = free_port()
    result = _checker(pki, tmp_path).check(_site(port, "localhost"))

    assert not result.reachable
    assert result.error_kind is ErrorKind.CONNECT
    assert "закрыт" in (result.error or "")
    assert result.cert is None

    evaluation = evaluate(result, Thresholds())
    assert evaluation.level.label == "CRITICAL"
    assert evaluation.row_level.label == "CRITICAL"


def test_server_error_status(pki: LocalPki, tmp_path) -> None:
    """5xx — замечание в колонке состояния, но не повод красить строку."""
    leaf, key = pki.leaf("localhost")
    chain = pki.write_chain(tmp_path, leaf)
    key_path = pki.write_key(tmp_path, key)

    with TlsTestServer(chain, key_path, status_line="HTTP/1.1 503 Service Unavailable") as server:
        result = _checker(pki, tmp_path).check(_site(server.port, "localhost"))

    assert result.reachable
    assert result.http_status == 503
    evaluation = evaluate(result, Thresholds())
    assert evaluation.level.label == "WARNING"
    assert evaluation.row_level.label == "OK"


def test_debug_mode_suppresses_alerts(pki: LocalPki, tmp_path) -> None:
    """Дебаг-режим: проблема видна в деталях, но уровень OK."""
    leaf, key = pki.leaf(
        "localhost",
        not_before=dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=10),
        not_after=dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=3),
    )
    chain = pki.write_chain(tmp_path, leaf)
    key_path = pki.write_key(tmp_path, key)

    with TlsTestServer(chain, key_path) as server:
        result = _checker(pki, tmp_path).check(_site(server.port, "localhost"))

    evaluation = evaluate(result, Thresholds(), debug=True)
    assert evaluation.level.label == "OK"
    assert evaluation.row_level.label == "OK"
    assert "дебаг" in evaluation.summary
    assert any("истекает" in reason for reason in evaluation.reasons)


@pytest.mark.parametrize(
    ("days", "expected"),
    [
        (100, "OK"),
        (45, "WARNING"),
        (20, "ALERT"),
        (-5, "CRITICAL"),
    ],
)
def test_thresholds_boundaries(pki: LocalPki, tmp_path, days: int, expected: str) -> None:
    """Границы порогов: 60/30 дней и истёкший сертификат."""
    now = dt.datetime.now(dt.timezone.utc)
    # Истёкший сертификат получает not_before ещё раньше — иначе даты «перевернутся».
    leaf, key = pki.leaf(
        "localhost",
        not_before=now - dt.timedelta(days=max(1, -days + 30)),
        not_after=now + dt.timedelta(days=days),
    )
    chain = pki.write_chain(tmp_path, leaf)
    key_path = pki.write_key(tmp_path, key)

    with TlsTestServer(chain, key_path) as server:
        result = _checker(pki, tmp_path).check(_site(server.port, "localhost"))

    evaluation = evaluate(result, Thresholds(warning_days=60, alert_days=30))
    assert evaluation.level.label == expected


def test_not_yet_valid(pki: LocalPki, tmp_path) -> None:
    """Сертификат «из будущего»: замечание WARNING, даже если не доверен."""
    now = dt.datetime.now(dt.timezone.utc)
    leaf, key = pki.leaf(
        "localhost",
        not_before=now + dt.timedelta(days=5),
        not_after=now + dt.timedelta(days=100),
    )
    chain = pki.write_chain(tmp_path, leaf)
    key_path = pki.write_key(tmp_path, key)

    with TlsTestServer(chain, key_path) as server:
        result = _checker(pki, tmp_path).check(_site(server.port, "localhost"))

    assert result.reachable
    assert result.trust is TrustState.UNTRUSTED
    evaluation = evaluate(result, Thresholds())
    # «Ещё не вступил в силу» — самостоятельное замечание, недоверие тут ни при чём.
    assert evaluation.level.label == "WARNING"
    assert "не вступил в силу" in evaluation.summary


def test_custom_ca_file_instead_of_dir(pki: LocalPki, tmp_path) -> None:
    """Доверенный корень можно задать одним файлом, а не каталогом."""
    leaf, key = pki.leaf("localhost")
    chain = pki.write_chain(tmp_path, leaf)
    key_path = pki.write_key(tmp_path, key)
    bundle = tmp_path / "bundle.pem"
    bundle.write_bytes(pem(pki.root) + pem(pki.intermediate))

    factory = SslContextFactory(
        TlsSettings(system_store=False, custom_ca_dir=None, custom_ca_file=bundle)
    )
    with TlsTestServer(chain, key_path) as server:
        result = SiteChecker(factory, timeout=5.0).check(_site(server.port, "localhost"))

    assert result.trust is TrustState.TRUSTED


def test_result_is_serializable_basics() -> None:
    """CheckResult по умолчанию — недоступен и без сертификата."""
    result = CheckResult(reachable=False)
    assert result.trust is TrustState.UNKNOWN
    assert result.cert is None
    assert result.attempts == 1
