"""Static scanner for source code and configuration files.

Two detection layers are used:

1. Explicit rules: API- or config-specific patterns (hashlib.md5, rsa.generate_private_key,
   ssl_protocols, openssl genrsa, ...). These can capture key sizes from the same line.
2. Context-literal rule: when a line calls a crypto API (getInstance, createHash, createCipheriv,
   KeyPairGenerator, algorithm: ...), every quoted token on that line is normalized and checked.
   This covers JCA, Node.js, and similar APIs with algorithm names passed as strings.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional

from .certs import assets_from_pem
from .core import Asset, canonical, normalize

MAX_FILE_BYTES = 2 * 1024 * 1024
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "target", "dist",
             "build", ".tox", ".mypy_cache", ".pytest_cache"}
SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".tar", ".jar",
                 ".class", ".so", ".dll", ".exe", ".bin", ".woff", ".woff2", ".ttf", ".pyc", ".lock"}
PEM_MARKER = b"-----BEGIN CERTIFICATE-----"


@dataclass(frozen=True)
class Rule:
    rule_id: str
    pattern: re.Pattern
    algorithm: Optional[str] = None         # fixed canonical name, or None to use group "alg"
    size_pattern: Optional[re.Pattern] = None
    fixed_size: Optional[int] = None
    kind: str = "algorithm"


def _rule(rule_id: str, pattern: str, algorithm: Optional[str] = None, size: Optional[str] = None,
          fixed_size: Optional[int] = None, kind: str = "algorithm") -> Rule:
    flags = re.IGNORECASE
    return Rule(rule_id, re.compile(pattern, flags), algorithm,
                re.compile(size, flags) if size else None, fixed_size, kind)


RULES: list[Rule] = [
    # Python
    _rule("py-hashlib",
          r"hashlib\.(?:new\(\s*['\"])?(?P<alg>md5|sha1|sha224|sha256|sha384|sha512|sha3_256|sha3_512|blake2b|blake2s)\b"),
    _rule("py-cryptography-hashes",
          r"\bhashes\.(?P<alg>SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_256|SHA3_512|MD5|BLAKE2b|BLAKE2s)\("),
    _rule("py-pycryptodome-hash", r"Crypto\.Hash\.(?P<alg>MD5|SHA1|SHA256|SHA512|SHA3_256)\b"),
    _rule("py-pycryptodome-cipher", r"Crypto\.Cipher\.(?P<alg>DES3?|ARC4|Blowfish|CAST|IDEA|AES)\b"),
    _rule("py-pycryptodome-import", r"from\s+Crypto\.Cipher\s+import\s+.*?\b(?P<alg>DES3?|ARC4|Blowfish|CAST|IDEA)\b"),
    _rule("py-rsa-keygen", r"(?:rsa\.generate_private_key|RSA\.generate)\(", "RSA",
          size=r"(?:key_size\s*=\s*|generate\(\s*)(?P<size>\d{3,5})\b"),
    _rule("py-ec-keygen", r"\bec\.(?:SECP|SECT|BrainpoolP)\d{3}\w*", "ECDSA",
          size=r"(?:SECP|SECT|BrainpoolP)(?P<size>\d{3})"),
    # Node.js
    _rule("node-rsa-keygen", r"generateKeyPair(?:Sync)?\(\s*['\"]rsa['\"]", "RSA",
          size=r"modulusLength\s*:\s*(?P<size>\d{3,5})"),
    # OpenSSL command line and C
    _rule("openssl-genrsa", r"openssl\s+genrsa\b.*?\s(?P<size>\d{3,5})\b", "RSA"),
    _rule("openssl-genpkey-rsa", r"rsa_keygen_bits:(?P<size>\d{3,5})", "RSA"),
    _rule("openssl-c-evp", r"\bEVP_(?P<alg>md5|sha1|rc4|des_ede3|des)(?![A-Za-z0-9])"),
    # Go
    _rule("go-rsa-keygen", r"rsa\.GenerateKey\(", "RSA",
          size=r"GenerateKey\([^,]*,\s*(?P<size>\d{3,5})\b"),
    _rule("go-legacy-import", r"[\"']crypto/(?P<alg>md5|sha1|des|rc4)[\"']"),
    # AES with an explicit size anywhere (Node, OpenSSL, Java, config)
    _rule("aes-sized", r"\bAES[-_]?(?P<size>128|192|256)\b", "AES"),
    # SSH configuration and keys
    _rule("ssh-3des-cbc", r"\b3des-cbc\b", "3DES"),
    _rule("ssh-arcfour", r"\barcfour\d*\b", "RC4"),
    _rule("ssh-blowfish-cbc", r"\bblowfish-cbc\b", "Blowfish"),
    _rule("ssh-rsa-sha1", r"\bssh-rsa\b", "RSA-SHA1"),
    _rule("ssh-dh-group1", r"diffie-hellman-group1-sha1", "DH", fixed_size=1024),
    # TLS and SSL protocol versions
    _rule("tls-ssl3", r"\bSSLv3(?:\.0)?\b", "SSL-3.0", kind="protocol"),
    _rule("tls-ssl2", r"\bSSLv2\b", "SSL-2.0", kind="protocol"),
    _rule("tls-1.0", r"\bTLSv1(?:\.0)?(?![.\d])", "TLS-1.0", kind="protocol"),
    _rule("tls-1.1", r"\bTLSv1\.1\b", "TLS-1.1", kind="protocol"),
    _rule("tls-1.2", r"\bTLSv1\.2\b", "TLS-1.2", kind="protocol"),
    _rule("tls-1.3", r"\bTLSv1\.3\b", "TLS-1.3", kind="protocol"),
    # Legacy TLS cipher suites in nginx, Apache, and similar configuration
    _rule("tls-suite-3des", r"\bDES-CBC3-", "3DES"),
    _rule("tls-suite-des", r"\bDES-CBC-", "DES"),
    _rule("tls-suite-rc4", r"\bRC4-", "RC4"),
]

# A line that calls a crypto API. Quoted tokens on such lines are candidate algorithm names.
_CONTEXT = re.compile(
    r"getInstance|createCipher\w*|createHash|createHmac|createSign|createVerify|generateKeyPair\w*|"
    r"KeyPairGenerator|KeyGenerator|hashes\.|Cipher\.|Signature\.|\balg\w*\s*[:=]|"
    r"[\"']?algorithm[\"']?\s*[:=]|\bcipher\s*[:=]",
    re.IGNORECASE,
)
_QUOTED = re.compile(r"[\"'](?P<alg>[A-Za-z][A-Za-z0-9_\-/]*)[\"']")


def _extract_size(rule: Rule, line: str) -> Optional[int]:
    pattern = rule.size_pattern or rule.pattern
    m = pattern.search(line)
    if m and "size" in pattern.groupindex and m.group("size"):
        return int(m.group("size"))
    return None


def scan_line(line: str, lineno: int, path: str) -> list[Asset]:
    found: dict[tuple[str, str], Asset] = {}
    excerpt = line.strip()[:200]
    location = f"{path}:{lineno}"

    def add(rule_id: str, kind: str, name: Optional[str], size: Optional[int]) -> None:
        if name is None:
            return
        name, size = canonical(name, size)
        key = (kind, name)
        current = found.get(key)
        # Prefer the occurrence that carries a key size.
        if current is None or (current.key_size is None and size is not None):
            found[key] = Asset(kind, name, size, "source", location, rule_id, excerpt)

    for rule in RULES:
        for m in rule.pattern.finditer(line):
            name = rule.algorithm or normalize(m.group("alg"))
            add(rule.rule_id, rule.kind, name, rule.fixed_size or _extract_size(rule, line))

    if _CONTEXT.search(line):
        for m in _QUOTED.finditer(line):
            add("context-literal", "algorithm", normalize(m.group("alg")), None)

    return list(found.values())


def scan_file(path: Path, display: str) -> list[Asset]:
    try:
        data = path.read_bytes()
    except OSError:
        return []
    if b"\x00" in data[:8192]:  # binary file
        return []

    assets: list[Asset] = []
    if PEM_MARKER in data:
        assets.extend(assets_from_pem(data, display))

    text = data.decode("utf-8", errors="replace")
    for lineno, line in enumerate(text.splitlines(), start=1):
        assets.extend(scan_line(line, lineno, display))
    return assets


def iter_source_files(root: Path) -> Iterator[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath, name)
            if path.suffix.lower() in SKIP_SUFFIXES or path.is_symlink():
                continue
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield path


def scan_repository(root: Path, exclude: tuple[Path, ...] = ()) -> list[Asset]:
    """Scan every text file under root. Paths in `exclude` (e.g. the CBOM output) are skipped."""
    root = Path(root)
    skipped = {Path(p).resolve() for p in exclude}
    assets: list[Asset] = []
    for path in iter_source_files(root):
        if path.resolve() in skipped:
            continue
        assets.extend(scan_file(path, os.path.relpath(path, root)))
    return assets
