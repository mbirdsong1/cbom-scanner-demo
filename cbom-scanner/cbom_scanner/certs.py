"""X.509 certificate parsing and live TLS endpoint probing."""
from __future__ import annotations

import re
import socket
import ssl
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from .core import Asset, canonical, normalize

PEM_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)

_TLS_VERSIONS = {
    "SSLv3": "SSL-3.0",
    "TLSv1": "TLS-1.0",
    "TLSv1.1": "TLS-1.1",
    "TLSv1.2": "TLS-1.2",
    "TLSv1.3": "TLS-1.3",
}


def describe_public_key(pub) -> tuple[Optional[str], Optional[int]]:
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", pub.key_size
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", pub.key_size
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return "ECDSA", pub.curve.key_size
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    return None, None


def cert_to_asset(cert: x509.Certificate, location: str, fmt: str = "pem") -> Asset:
    key_type, key_size = describe_public_key(cert.public_key())
    sig = cert.signature_hash_algorithm
    sig_name = normalize(sig.name) if sig is not None else None

    common_names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    subject = cert.subject.rfc4514_string()
    label = common_names[0].value if common_names else subject

    extra = {
        "subject": subject,
        "issuer": cert.issuer.rfc4514_string(),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "self_signed": cert.issuer == cert.subject,
        "key_type": key_type,
        "key_size": key_size,
        "signature_hash": sig_name,
        "fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
        "format": fmt,
    }
    return Asset(kind="certificate", name=label, key_size=key_size, source="certificate",
                 location=location, rule_id="x509-certificate", excerpt=subject, extra=extra)


def assets_from_pem(data: bytes, display_path: str) -> list[Asset]:
    assets: list[Asset] = []
    for m in PEM_RE.finditer(data):
        try:
            cert = x509.load_pem_x509_certificate(m.group(0))
        except ValueError:
            continue
        line = data.count(b"\n", 0, m.start()) + 1
        assets.append(cert_to_asset(cert, f"{display_path}:{line}", fmt="pem"))
    return assets


def parse_cipher_suite(suite: str) -> list[tuple[str, Optional[int]]]:
    """Decompose a TLS cipher suite name into the algorithms it uses.

    'ECDHE-RSA-AES128-GCM-SHA256' -> ECDH, RSA, AES-128, SHA-256
    'TLS_AES_256_GCM_SHA384'      -> AES-256, SHA-384
    """
    tokens = re.split(r"[-_]", suite.upper())
    found: list[tuple[str, Optional[int]]] = []

    def add(name: str, size: Optional[int] = None) -> None:
        item = canonical(name, size)
        if item not in found:
            found.append(item)

    if "ECDHE" in tokens:
        add("ECDH")
    if "DHE" in tokens:
        add("DH")
    if "ECDSA" in tokens:
        add("ECDSA")
    if "RSA" in tokens:
        add("RSA")
    for i, tok in enumerate(tokens):
        if tok in ("AES128", "AES256"):
            add("AES", int(tok[3:]))
        elif tok == "AES" and i + 1 < len(tokens) and tokens[i + 1] in ("128", "192", "256"):
            add("AES", int(tokens[i + 1]))
    if "CHACHA20" in tokens:
        add("ChaCha20-Poly1305")
    if "CBC3" in tokens:
        add("3DES")
    elif "DES" in tokens:
        add("DES")
    if "RC4" in tokens:
        add("RC4")
    for tok, name in (("SHA256", "SHA-256"), ("SHA384", "SHA-384"), ("MD5", "MD5")):
        if tok in tokens:
            add(name)
    return found


def probe_tls(host: str, port: int = 443, timeout: float = 5.0) -> list[Asset]:
    """Connect to a live endpoint and inventory the negotiated protocol, cipher suite, and certificate.

    This records what the server selects for a default client. It does not enumerate every
    cipher the server accepts, which would require one handshake per suite.
    """
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # we inventory here, we do not validate
    context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED

    location = f"tls://{host}:{port}"
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            version = tls.version()
            suite = tls.cipher()

    assets: list[Asset] = []
    if version in _TLS_VERSIONS:
        assets.append(Asset("protocol", _TLS_VERSIONS[version], None, "tls-probe", location,
                            "tls-negotiated-version", version))
    if suite:
        for name, size in parse_cipher_suite(suite[0]):
            assets.append(Asset("algorithm", name, size, "tls-probe", location,
                                "tls-cipher-suite", suite[0]))
    if der:
        assets.append(cert_to_asset(x509.load_der_x509_certificate(der), location, fmt="der"))
    return assets
