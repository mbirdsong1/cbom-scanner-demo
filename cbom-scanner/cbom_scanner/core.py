"""Shared model: algorithm registry, name normalization, assets, and risk assessment.

Two independent axes are tracked for every algorithm:

* classical status: is it broken or deprecated against today's attacks? (MD5, SHA-1, RC4, DES, RSA-1024)
* quantum status:   how does a cryptographically relevant quantum computer affect it?
    - "broken"   Shor's algorithm breaks it outright (RSA, DSA, DH, ECC, Ed25519, X25519)
    - "weakened" Grover's algorithm halves its effective security (AES-128)
    - "safe"     no practical quantum break known (AES-256, SHA-256, SHA3)
    - "pqc"      NIST post-quantum standard (ML-KEM, ML-DSA)
    - "n/a"      not meaningfully affected by quantum attacks, or not a primitive (protocols, broken hashes)
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import IntEnum
from typing import Any, Optional


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Algorithm:
    name: str
    primitive: str                    # CycloneDX primitive name
    classical: str                    # broken | deprecated | acceptable | strong
    quantum: str                      # broken | weakened | safe | pqc | n/a
    kind: str = "algorithm"           # algorithm | protocol
    min_size: Optional[int] = None    # minimum key size in bits (asymmetric only)
    critical_at_or_below: Optional[int] = None
    nist_level: Optional[int] = None  # NIST PQC security category where defined
    replacement: str = ""


PQC_MIGRATION = (
    "Migrate to NIST post-quantum standards: ML-KEM (FIPS 203) for key exchange, "
    "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures."
)

_ALGORITHMS = [
    # Hash functions
    Algorithm("MD5", "hash", "broken", "n/a", replacement="SHA-256, SHA3-256 or BLAKE2b"),
    Algorithm("SHA-1", "hash", "broken", "n/a", replacement="SHA-256, SHA-384 or SHA3-256"),
    Algorithm("SHA-224", "hash", "acceptable", "safe"),
    Algorithm("SHA-256", "hash", "strong", "safe"),
    Algorithm("SHA-384", "hash", "strong", "safe"),
    Algorithm("SHA-512", "hash", "strong", "safe"),
    Algorithm("SHA3-256", "hash", "strong", "safe"),
    Algorithm("SHA3-512", "hash", "strong", "safe"),
    Algorithm("BLAKE2b", "hash", "strong", "safe"),
    Algorithm("BLAKE2s", "hash", "strong", "safe"),
    # Symmetric ciphers
    Algorithm("DES", "block-cipher", "broken", "n/a", replacement="AES-256-GCM or ChaCha20-Poly1305"),
    Algorithm("3DES", "block-cipher", "deprecated", "n/a", replacement="AES-256-GCM or ChaCha20-Poly1305"),
    Algorithm("RC2", "block-cipher", "broken", "n/a", replacement="AES-256-GCM or ChaCha20-Poly1305"),
    Algorithm("RC4", "stream-cipher", "broken", "n/a", replacement="ChaCha20-Poly1305 or AES-256-GCM"),
    Algorithm("Blowfish", "block-cipher", "deprecated", "n/a", replacement="AES-256-GCM (64-bit block size)"),
    Algorithm("CAST5", "block-cipher", "deprecated", "n/a", replacement="AES-256-GCM or ChaCha20-Poly1305"),
    Algorithm("IDEA", "block-cipher", "deprecated", "n/a", replacement="AES-256-GCM or ChaCha20-Poly1305"),
    Algorithm("AES", "block-cipher", "strong", "safe"),
    Algorithm("AES-128", "block-cipher", "strong", "weakened", nist_level=1),
    Algorithm("AES-192", "block-cipher", "strong", "safe", nist_level=3),
    Algorithm("AES-256", "block-cipher", "strong", "safe", nist_level=5),
    Algorithm("ChaCha20-Poly1305", "ae", "strong", "safe"),
    # Public-key and key agreement: all broken by Shor's algorithm
    Algorithm("RSA", "pke", "acceptable", "broken", min_size=2048, critical_at_or_below=1024,
              replacement="Interim: use 3072-bit keys or larger. " + PQC_MIGRATION),
    Algorithm("DSA", "signature", "deprecated", "broken", min_size=2048, critical_at_or_below=1024),
    Algorithm("RSA-SHA1", "signature", "deprecated", "broken",
              replacement="RSA-SHA256 or Ed25519 at minimum"),
    Algorithm("ECDSA", "signature", "acceptable", "broken", min_size=224, critical_at_or_below=160),
    Algorithm("ECDH", "key-agree", "acceptable", "broken", min_size=224, critical_at_or_below=160),
    Algorithm("DH", "key-agree", "acceptable", "broken", min_size=2048, critical_at_or_below=1024),
    Algorithm("Ed25519", "signature", "strong", "broken"),
    Algorithm("X25519", "key-agree", "strong", "broken"),
    # NIST post-quantum (FIPS 203 / 204)
    Algorithm("ML-KEM-768", "kem", "strong", "pqc", nist_level=3),
    Algorithm("ML-DSA-65", "signature", "strong", "pqc", nist_level=3),
    # Protocols
    Algorithm("SSL-2.0", "other", "broken", "n/a", kind="protocol", replacement="TLS 1.2 or TLS 1.3"),
    Algorithm("SSL-3.0", "other", "broken", "n/a", kind="protocol", replacement="TLS 1.2 or TLS 1.3"),
    Algorithm("TLS-1.0", "other", "deprecated", "n/a", kind="protocol", replacement="TLS 1.2 or TLS 1.3"),
    Algorithm("TLS-1.1", "other", "deprecated", "n/a", kind="protocol", replacement="TLS 1.2 or TLS 1.3"),
    Algorithm("TLS-1.2", "other", "acceptable", "n/a", kind="protocol"),
    Algorithm("TLS-1.3", "other", "strong", "n/a", kind="protocol"),
]

REGISTRY: dict[str, Algorithm] = {a.name: a for a in _ALGORITHMS}

# Lowercased, separator-free spellings seen in code and configuration.
_ALIASES = {
    "md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256", "sha384": "SHA-384",
    "sha512": "SHA-512", "sha3256": "SHA3-256", "sha3512": "SHA3-512", "blake2b": "BLAKE2b", "blake2s": "BLAKE2s",
    "des": "DES", "3des": "3DES", "des3": "3DES", "desede": "3DES", "desede3": "3DES",
    "tripledes": "3DES", "tdea": "3DES",
    "rc2": "RC2", "rc4": "RC4", "arc4": "RC4", "arcfour": "RC4", "blowfish": "Blowfish",
    "cast": "CAST5", "cast5": "CAST5", "idea": "IDEA",
    "aes": "AES", "chacha20": "ChaCha20-Poly1305", "chacha20poly1305": "ChaCha20-Poly1305",
    "rsa": "RSA", "dsa": "DSA", "ec": "ECDSA", "ecdsa": "ECDSA", "ecdh": "ECDH", "ecdhe": "ECDH",
    "dh": "DH", "dhe": "DH", "diffiehellman": "DH",
    "ed25519": "Ed25519", "x25519": "X25519", "mlkem768": "ML-KEM-768", "mldsa65": "ML-DSA-65",
}
_AES_RE = re.compile(r"^aes-?(128|192|256)", re.IGNORECASE)


def normalize(token: str) -> Optional[str]:
    """Map a raw identifier ('SHA-256', 'aes-128-gcm', 'AES/GCM/NoPadding') to a registry name."""
    base = token.strip().split("/", 1)[0]
    m = _AES_RE.match(base)
    if m:
        return f"AES-{m.group(1)}"
    key = re.sub(r"[-_\s]", "", base).lower()
    return _ALIASES.get(key)


def canonical(name: str, size: Optional[int]) -> tuple[str, Optional[int]]:
    """Fold key size into AES names so that 'AES' + 256 and 'AES-256' are the same algorithm."""
    if name == "AES" and size in (128, 192, 256):
        return f"AES-{size}", size
    if name.startswith("AES-") and size is None:
        return name, int(name[4:])
    return name, size


_NO_SIZE_SUFFIX = {"Ed25519", "X25519", "ChaCha20-Poly1305"}


def display_name(name: str, size: Optional[int]) -> str:
    if size is None or name in _NO_SIZE_SUFFIX or name.startswith(("AES", "TLS", "SSL")):
        return name
    return f"{name}-{size}"


def recommendation(name: str) -> str:
    alg = REGISTRY.get(name)
    if alg is None:
        return ""
    if alg.replacement:
        return alg.replacement
    if alg.quantum == "broken":
        return PQC_MIGRATION
    return ""


@dataclass
class Assessment:
    severity: Severity
    reasons: list[str]


def assess(name: str, key_size: Optional[int] = None) -> Assessment:
    """Score one algorithm (and optional key size) on classical, quantum, and key-size grounds."""
    alg = REGISTRY[name]
    severity = Severity.INFO
    reasons: list[str] = []

    def flag(level: Severity, reason: str) -> None:
        nonlocal severity
        reasons.append(reason)
        severity = max(severity, level)

    if alg.classical == "broken":
        flag(Severity.CRITICAL, f"{name} is classically broken")
    elif alg.classical == "deprecated":
        flag(Severity.HIGH, f"{name} is deprecated by current standards")

    if alg.quantum == "broken":
        flag(Severity.HIGH, "broken by Shor's algorithm on a cryptographically relevant quantum computer")
    elif alg.quantum == "weakened":
        flag(Severity.LOW, "Grover's algorithm halves its effective security")
    elif alg.quantum == "pqc":
        flag(Severity.INFO, "NIST-standardized post-quantum algorithm")

    if alg.min_size is not None:
        if key_size is None:
            flag(Severity.LOW, f"{name} key size could not be determined statically; "
                               f"confirm it is at least {alg.min_size} bits")
        elif key_size < alg.min_size:
            level = (Severity.CRITICAL
                     if alg.critical_at_or_below and key_size <= alg.critical_at_or_below
                     else Severity.HIGH)
            flag(level, f"{name}-{key_size} is below the {alg.min_size}-bit minimum")

    return Assessment(severity, reasons)


@dataclass
class Asset:
    """One cryptographic occurrence discovered by a scanner, before it is assessed."""
    kind: str                       # algorithm | protocol | certificate
    name: str
    key_size: Optional[int]
    source: str                     # source | config | certificate | tls-probe
    location: str                   # path:line or tls://host:port
    rule_id: str
    excerpt: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class Finding:
    severity: Severity
    algorithm: str
    key_size: Optional[int]
    location: str
    reasons: list[str]
    recommendation: str = ""


def evaluate(asset: Asset) -> list[Finding]:
    """Return findings (severity above INFO) for one asset."""
    if asset.kind == "certificate":
        return _evaluate_certificate(asset)
    if asset.name not in REGISTRY:
        return []
    result = assess(asset.name, asset.key_size)
    if result.severity <= Severity.INFO:
        return []
    return [Finding(result.severity, asset.name, asset.key_size, asset.location,
                    result.reasons, recommendation(asset.name))]


def _evaluate_certificate(asset: Asset) -> list[Finding]:
    x = asset.extra
    findings: list[Finding] = []

    key_name, key_size = x.get("key_type"), x.get("key_size")
    if key_name in REGISTRY:
        res = assess(key_name, key_size)
        if res.severity > Severity.INFO:
            findings.append(Finding(res.severity, key_name, key_size, asset.location,
                                    [f"public key: {r}" for r in res.reasons],
                                    recommendation(key_name)))

    sig = x.get("signature_hash")
    if sig in REGISTRY:
        res = assess(sig)
        if res.severity > Severity.INFO:
            findings.append(Finding(res.severity, asset.name, None, asset.location,
                                    [f"signature hash: {r}" for r in res.reasons],
                                    recommendation(sig)))

    not_after = datetime.fromisoformat(x["not_after"])
    now = datetime.now(timezone.utc)
    if not_after < now:
        findings.append(Finding(Severity.HIGH, asset.name, None, asset.location,
                                [f"certificate expired on {not_after.date().isoformat()}"],
                                "Renew or replace the certificate."))
    elif not_after - now < timedelta(days=30):
        findings.append(Finding(Severity.MEDIUM, asset.name, None, asset.location,
                                [f"certificate expires on {not_after.date().isoformat()}"],
                                "Renew the certificate before it expires."))

    if x.get("self_signed"):
        findings.append(Finding(Severity.LOW, asset.name, None, asset.location,
                                ["self-signed certificate"],
                                "Use a certificate from a trusted CA for externally reachable services."))
    return findings
