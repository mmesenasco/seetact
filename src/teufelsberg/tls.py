# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""HTTPS served by seetact itself (ADR 0046).

- ``self-signed``: an ECDSA P-256 key and a certificate in ``<data_dir>/tls``, made at
  first start. The certificate covers localhost, 127.0.0.1, the host of
  ``server.public_url`` and ``server.tls.hostnames``; it lasts 398 days and is made
  again at start when fewer than 30 remain or the names changed. Browsers warn about
  it: the SHA-256 fingerprint, logged at start and shown on the sign-in page and by
  ``seetact tls show``, lets a person check that the certificate is this one.
- ``files``: your own certificate and key, checked at start (the key matches, the
  certificate is in force); a problem stops the service with one line.

The key never leaves the data directory and is written readable by its owner only.
"""

from __future__ import annotations

import ipaddress
import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from teufelsberg.config import ConfigError, Settings

VALID_FOR = timedelta(days=398)  # the longest browsers accept
RENEW_BEFORE = timedelta(days=30)
WARN_BEFORE = timedelta(days=14)
MAX_PEM = 256 * 1024
LOOPBACK = frozenset({"localhost", "127.0.0.1", "::1"})


@dataclass(frozen=True)
class TlsInfo:
    mode: str
    cert_file: Path
    key_file: Path
    fingerprint: str  # SHA-256, colon-separated upper-case hex, as browsers show it
    not_after: datetime
    names: tuple[str, ...]

    def expires_soon(self, now: datetime) -> bool:
        return self.not_after - now <= WARN_BEFORE

    def covers(self, host: str | None) -> bool:
        """Whether a client that reaches seetact as ``host`` can verify this certificate."""
        if not host:
            return True  # nothing to compare: say nothing rather than guess
        wanted = host.strip("[]").lower()
        return wanted in {n.lower() for n in self.names}

    def pem(self) -> str:
        return self.cert_file.read_text(encoding="ascii")

    @property
    def only_loopback(self) -> bool:
        """No name a tool on the network could use: it cannot verify the certificate."""
        return all(n.lower() in LOOPBACK for n in self.names)


@dataclass(frozen=True)
class TlsChange:
    """The last time the certificate seetact serves, or its protocol, changed.

    ``previous`` and ``current`` are fingerprints; None stands for plain HTTP."""

    at: datetime
    previous: str | None
    current: str | None


def note_change(settings: Settings, current: str | None, now: datetime) -> TlsChange | None:
    """Compare what seetact serves now with what it served before, and remember it.

    The record lives in ``<data_dir>/tls/served`` (JSON). The first start (or a record that
    cannot be read) only writes it: nothing to compare, so nothing changed. Afterwards
    the last change is returned until the next one, so the notice outlives restarts.
    """
    path = settings.data_dir / "tls" / "served"
    stored: dict[str, object] | None = None
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict) and "fingerprint" in loaded:
            stored = loaded
    except (OSError, ValueError):
        stored = None
    last: TlsChange | None = None
    if stored is not None and isinstance(stored.get("changed_at"), str):
        try:
            last = TlsChange(
                at=datetime.fromisoformat(str(stored["changed_at"])),
                previous=_fp(stored.get("previous")),
                current=_fp(stored.get("fingerprint")),
            )
        except ValueError:
            last = None
    if stored is not None and _fp(stored.get("fingerprint")) == current:
        return last
    record: dict[str, object] = {"fingerprint": current}
    change: TlsChange | None = None
    if stored is not None:
        change = TlsChange(at=now, previous=_fp(stored.get("fingerprint")), current=current)
        record.update(changed_at=now.isoformat(), previous=change.previous)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name("served.tmp")
    tmp.write_text(json.dumps(record), encoding="utf-8")
    tmp.replace(path)
    return change


def _fp(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def wanted_names(settings: Settings) -> tuple[str, ...]:
    """What a self-signed certificate covers, in a stable order."""
    names = ["localhost", "127.0.0.1"]
    if settings.server.public_url:
        host = urlsplit(settings.server.public_url).hostname
        if host:
            names.append(host.lower())
    names.extend(settings.server.tls.hostnames)
    return tuple(dict.fromkeys(names))


def fingerprint(cert: x509.Certificate) -> str:
    digest = cert.fingerprint(hashes.SHA256()).hex().upper()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))


def _names_of(cert: x509.Certificate) -> tuple[str, ...]:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return ()
    out: list[str] = [str(n) for n in san.get_values_for_type(x509.DNSName)]
    out += [str(a) for a in san.get_values_for_type(x509.IPAddress)]
    return tuple(out)


def _san(names: tuple[str, ...]) -> x509.SubjectAlternativeName:
    entries: list[x509.GeneralName] = []
    for name in names:
        try:
            entries.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            entries.append(x509.DNSName(name))
    return x509.SubjectAlternativeName(entries)


def make_self_signed(names: tuple[str, ...], now: datetime) -> tuple[bytes, bytes]:
    """A new key and certificate (PEM) for ``names``."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "seetact")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + VALID_FOR)
        .add_extension(_san(names), critical=False)
        # not a CA: a tool that trusts this file trusts this certificate only, never
        # one its key could sign for other names
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=True,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return key_pem, cert.public_bytes(serialization.Encoding.PEM)


def _write(path: Path, data: bytes, mode: int) -> None:
    tmp = path.with_name(path.name + ".new")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _load_cert(path: Path, what: str) -> x509.Certificate:
    try:
        data = path.read_bytes()[:MAX_PEM]
        return x509.load_pem_x509_certificate(data)
    except OSError as exc:
        raise ConfigError(
            f"server.tls: cannot read the {what} {str(path)!r}: {exc.strerror}"
        ) from exc
    except ValueError as exc:
        raise ConfigError(f"server.tls: the {what} {str(path)!r} is not a PEM certificate") from exc


def _load_key(path: Path) -> ec.EllipticCurvePrivateKey | object:
    try:
        data = path.read_bytes()[:MAX_PEM]
        return serialization.load_pem_private_key(data, password=None)
    except OSError as exc:
        raise ConfigError(f"server.tls: cannot read the key {str(path)!r}: {exc.strerror}") from exc
    except (ValueError, TypeError) as exc:
        raise ConfigError(
            f"server.tls: the key {str(path)!r} is not an unencrypted PEM private key"
        ) from exc


def _same_key(cert: x509.Certificate, key: object) -> bool:
    public = getattr(key, "public_key", None)
    if public is None:
        return False
    fmt = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return bool(public().public_bytes(*fmt) == cert.public_key().public_bytes(*fmt))


def _info(mode: str, cert_file: Path, key_file: Path, cert: x509.Certificate) -> TlsInfo:
    return TlsInfo(
        mode=mode,
        cert_file=cert_file,
        key_file=key_file,
        fingerprint=fingerprint(cert),
        not_after=cert.not_valid_after_utc,
        names=_names_of(cert),
    )


def prepare(settings: Settings, now: datetime | None = None) -> TlsInfo | None:
    """The certificate the server presents, made or checked now; None when TLS is off."""
    tls = settings.server.tls
    now = now or datetime.now(UTC)
    if tls.mode == "off":
        return None
    if tls.mode == "files":
        assert tls.cert_file is not None
        assert tls.key_file is not None
        cert = _load_cert(tls.cert_file, "certificate")
        key = _load_key(tls.key_file)
        if not _same_key(cert, key):
            raise ConfigError("server.tls: the key does not belong to the certificate")
        if cert.not_valid_after_utc <= now:
            raise ConfigError(
                f"server.tls: the certificate expired on {cert.not_valid_after_utc:%Y-%m-%d}"
            )
        if cert.not_valid_before_utc > now:
            raise ConfigError(
                f"server.tls: the certificate is valid only from "
                f"{cert.not_valid_before_utc:%Y-%m-%d}"
            )
        return _info("files", tls.cert_file, tls.key_file, cert)
    directory = settings.data_dir / "tls"
    cert_file, key_file = directory / "seetact.crt", directory / "seetact.key"
    names = wanted_names(settings)
    if cert_file.exists() and key_file.exists():
        try:
            cert = _load_cert(cert_file, "certificate")
            key = _load_key(key_file)
            fresh = cert.not_valid_after_utc - now > RENEW_BEFORE
            if fresh and _same_key(cert, key) and set(_names_of(cert)) == set(names):
                return _info("self-signed", cert_file, key_file, cert)
        except ConfigError:
            pass  # damaged: make a new one
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    key_pem, cert_pem = make_self_signed(names, now)
    _write(key_file, key_pem, 0o600)
    _write(cert_file, cert_pem, 0o644)
    return _info("self-signed", cert_file, key_file, x509.load_pem_x509_certificate(cert_pem))
