"""Тестовая PKI и локальный HTTPS-сервер для проверки сканера без интернета.

Все сертификаты создаются на лету в tmp_path, поэтому тесты не зависят от
внешней сети и сроков действия публичных сертификатов.

Покрываемые случаи:

* ``ok`` — валидная цепочка (лист + промежуточный) от локального корня;
* ``selfsigned`` — самоподписанный сертификат;
* ``expired`` — истёкший сертификат;
* ``wronghost`` — сертификат на чужое имя;
* ``nointermediate`` — сервер присылает только лист, промежуточный есть в доверенных.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import socket
import ssl
import threading
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def make_key(bits: int = 2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def make_ca(
    common_name: str,
    key=None,
    *,
    not_before: dt.datetime | None = None,
    not_after: dt.datetime | None = None,
    parent: x509.Certificate | None = None,
    parent_key=None,
) -> tuple[x509.Certificate, object]:
    """Создать корневой или промежуточный УЦ (с BC/KU/SKI/AKI — иначе OpenSSL ругается)."""
    key = key or make_key()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    start = not_before or _now() - dt.timedelta(days=1)
    end = not_after or _now() + dt.timedelta(days=3650)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(parent.subject if parent is not None else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    )
    signing_key = parent_key or key
    if parent is not None:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(signing_key.public_key()), critical=False
        )
    return builder.sign(signing_key, hashes.SHA256()), key


def make_leaf(
    hostname: str,
    key,
    *,
    issuer: x509.Certificate,
    issuer_key,
    not_before: dt.datetime | None = None,
    not_after: dt.datetime | None = None,
    san_hosts: tuple[str, ...] | None = None,
) -> x509.Certificate:
    """Создать сертификат листа для ``hostname``."""
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    start = not_before or _now() - dt.timedelta(hours=1)
    end = not_after or _now() + dt.timedelta(days=90)
    hosts = san_hosts if san_hosts is not None else (hostname,)
    names: list[x509.GeneralName] = []
    for item in hosts:
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(item)))
        except ValueError:
            names.append(x509.DNSName(item))
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    return builder.sign(issuer_key, hashes.SHA256())


def make_selfsigned(hostname: str, key=None, *, days: int = 90) -> tuple[x509.Certificate, object]:
    """Самоподписанный сертификат: субъект = издатель, подпись своим ключом."""
    key = key or make_key()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    now = _now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    return cert, key


def pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


@dataclass
class LocalPki:
    """Готовая PKI: корень, промежуточный и несколько листовых сертификатов."""

    root: x509.Certificate
    root_key: object
    intermediate: x509.Certificate
    intermediate_key: object
    ca_dir: Path

    def leaf(self, hostname: str, **kwargs) -> tuple[x509.Certificate, object]:
        key = make_key()
        cert = make_leaf(
            hostname,
            key,
            issuer=self.intermediate,
            issuer_key=self.intermediate_key,
            **kwargs,
        )
        return cert, key

    def write_chain(self, directory: Path, leaf: x509.Certificate, *, include_intermediate: bool = True) -> Path:
        path = directory / "chain.pem"
        data = pem(leaf) + (pem(self.intermediate) if include_intermediate else b"")
        path.write_bytes(data)
        return path

    def write_key(self, directory: Path, key, name: str = "key.pem") -> Path:
        path = directory / name
        path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
        return path


def build_pki(tmp: Path) -> LocalPki:
    """Собрать тестовую PKI и положить корень в каталог доверенных."""
    root, root_key = make_ca("CertWatch Test Root CA")
    intermediate, intermediate_key = make_ca(
        "CertWatch Test Intermediate CA", parent=root, parent_key=root_key
    )
    ca_dir = tmp / "ca"
    ca_dir.mkdir(parents=True, exist_ok=True)
    (ca_dir / "root.pem").write_bytes(pem(root))
    return LocalPki(
        root=root,
        root_key=root_key,
        intermediate=intermediate,
        intermediate_key=intermediate_key,
        ca_dir=ca_dir,
    )


class TlsTestServer:
    """Одноразовый HTTPS-сервер: отдаёт 200 OK и заданный сертификат."""

    def __init__(self, chain_path: Path, key_path: Path, *, status_line: str = "HTTP/1.1 200 OK") -> None:
        self.chain_path = chain_path
        self.key_path = key_path
        self.status_line = status_line
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.port: int = 0

    def __enter__(self) -> TlsTestServer:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=str(self.chain_path), keyfile=str(self.key_path))
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(8)
        sock.settimeout(0.3)
        self.port = sock.getsockname()[1]
        self._sock = sock
        self._thread = threading.Thread(target=self._serve, args=(context,), daemon=True)
        self._thread.start()
        return self

    def _serve(self, context: ssl.SSLContext) -> None:
        while not self._stop.is_set():
            try:
                client, _addr = self._sock.accept()  # type: ignore[union-attr]
            except (TimeoutError, OSError):
                continue
            threading.Thread(target=self._handle, args=(client, context), daemon=True).start()

    def _handle(self, client: socket.socket, context: ssl.SSLContext) -> None:
        try:
            with context.wrap_socket(client, server_side=True) as tls:
                tls.settimeout(2.0)
                try:
                    tls.recv(4096)
                except (TimeoutError, OSError):
                    pass
                body = b"ok"
                tls.sendall(
                    f"{self.status_line}\r\nContent-Length: {len(body)}\r\n"
                    f"Content-Type: text/plain\r\nConnection: close\r\n\r\n".encode()
                    + body
                )
        except (ssl.SSLError, OSError):
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass

    def __exit__(self, *exc_info: object) -> None:
        self._stop.set()
        if self._sock is not None:
            self._sock.close()
        if self._thread is not None:
            self._thread.join(timeout=3)


def free_port() -> int:
    """Свободный TCP-порт на loopback (для проверки «сайт недоступен»)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
