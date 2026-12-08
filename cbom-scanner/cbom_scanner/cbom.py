"""CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) generation and text reporting."""
from __future__ import annotations

import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Optional

from . import __version__
from .core import (REGISTRY, Algorithm, Asset, Finding, Severity, assess, display_name, evaluate)

_ASYMMETRIC_LEVELS = [(512, 64), (1024, 80), (2048, 112), (3072, 128), (7680, 192), (15360, 256)]


def classical_level(name: str, size: Optional[int]) -> Optional[int]:
    """Approximate classical security strength in bits (NIST SP 800-57 style)."""
    if name.startswith("AES-"):
        return int(name.split("-")[1])
    if name == "ChaCha20-Poly1305":
        return 256
    if size is None:
        return None
    if name in ("RSA", "DSA", "DH"):
        level = None
        for bits, strength in _ASYMMETRIC_LEVELS:
            if size >= bits:
                level = strength
        return level
    if name in ("ECDSA", "ECDH", "Ed25519"):
        return size // 2
    return None


def _nist_level(alg: Algorithm) -> Optional[int]:
    if alg.nist_level is not None:
        return alg.nist_level
    if alg.quantum == "broken":
        return 0
    return None


def _add_occurrence(component: dict, location: str, context: str = "") -> None:
    occurrences = component["evidence"]["occurrences"]
    if not any(o["location"] == location for o in occurrences):
        entry = {"location": location}
        if context:
            entry["additionalContext"] = context[:200]
        occurrences.append(entry)


class _CBOMBuilder:
    def __init__(self) -> None:
        self.components: list[dict] = []
        self._algorithms: dict[tuple[str, str, Optional[int]], dict] = {}
        self._certificates: dict[str, dict] = {}
        self._counter = 0

    def _ref(self, prefix: str) -> str:
        self._counter += 1
        return f"{prefix}-{self._counter}"

    def algorithm_ref(self, asset_type: str, name: str, size: Optional[int],
                      location: str, context: str = "") -> str:
        key = (asset_type, name, size)
        component = self._algorithms.get(key)
        if component is None:
            component = self._new_crypto_component(asset_type, name, size)
            self._algorithms[key] = component
            self.components.append(component)
        _add_occurrence(component, location, context)
        return component["bom-ref"]

    def _new_crypto_component(self, asset_type: str, name: str, size: Optional[int]) -> dict:
        alg = REGISTRY[name]
        if asset_type == "protocol":
            proto_type = "ssl" if name.startswith("SSL") else "tls"
            crypto_props = {
                "assetType": "protocol",
                "protocolProperties": {"type": proto_type, "version": name.split("-", 1)[1]},
            }
        else:
            params: dict = {"primitive": alg.primitive}
            if size is not None:
                params["parameterSetIdentifier"] = str(size)
            level = classical_level(name, size)
            if level is not None:
                params["classicalSecurityLevel"] = level
            nist = _nist_level(alg)
            if nist is not None:
                params["nistQuantumSecurityLevel"] = nist
            crypto_props = {"assetType": "algorithm", "algorithmProperties": params}

        result = assess(name, size)
        properties = [
            {"name": "cbom-scanner:severity", "value": result.severity.label},
            {"name": "cbom-scanner:classical-status", "value": alg.classical},
            {"name": "cbom-scanner:quantum-status", "value": alg.quantum},
        ]
        properties += [{"name": "cbom-scanner:note", "value": r} for r in result.reasons]
        return {
            "type": "cryptographic-asset",
            "bom-ref": self._ref("crypto"),
            "name": display_name(name, size),
            "cryptoProperties": crypto_props,
            "evidence": {"occurrences": []},
            "properties": properties,
        }

    def add_algorithm_asset(self, asset: Asset) -> None:
        self.algorithm_ref(asset.kind, asset.name, asset.key_size, asset.location, asset.excerpt)

    def add_certificate(self, asset: Asset) -> None:
        fingerprint = asset.extra["fingerprint"]
        if fingerprint in self._certificates:
            _add_occurrence(self._certificates[fingerprint], asset.location, asset.excerpt)
            return

        x = asset.extra
        key_ref = None
        if x.get("key_type") in REGISTRY:
            key_ref = self.algorithm_ref("algorithm", x["key_type"], x.get("key_size"),
                                         asset.location, asset.excerpt)
        sig_hash = x.get("signature_hash")
        if sig_hash in REGISTRY:
            # Registered for the inventory; the hash is recorded as a property, not as a reference.
            self.algorithm_ref("algorithm", sig_hash, None, asset.location, asset.excerpt)

        findings = evaluate(asset)
        severity = max((f.severity for f in findings), default=Severity.INFO)
        cert_props = {
            "subjectName": x["subject"],
            "issuerName": x["issuer"],
            "notValidBefore": x["not_before"],
            "notValidAfter": x["not_after"],
            "certificateFormat": "X.509",
            "certificateExtension": x.get("format", "pem"),
        }
        if key_ref:
            cert_props["subjectPublicKeyRef"] = key_ref

        properties = [{"name": "cbom-scanner:severity", "value": severity.label}]
        if sig_hash:
            properties.append({"name": "cbom-scanner:signature-hash", "value": sig_hash})
        for f in findings:
            properties += [{"name": "cbom-scanner:finding", "value": r} for r in f.reasons]

        component = {
            "type": "cryptographic-asset",
            "bom-ref": self._ref("cert"),
            "name": asset.name,
            "cryptoProperties": {"assetType": "certificate", "certificateProperties": cert_props},
            "evidence": {"occurrences": []},
            "properties": properties,
        }
        _add_occurrence(component, asset.location, asset.excerpt)
        self._certificates[fingerprint] = component
        self.components.append(component)


def build_cbom(assets: list[Asset], target: str) -> dict:
    """Assemble a CycloneDX 1.6 CBOM document from scanned assets."""
    builder = _CBOMBuilder()
    for asset in assets:
        if asset.kind == "certificate":
            builder.add_certificate(asset)
        elif asset.name in REGISTRY:
            builder.add_algorithm_asset(asset)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": {"components": [{"type": "application", "name": "cbom-scanner",
                                      "version": __version__}]},
            "component": {"type": "application", "name": target, "bom-ref": "target"},
        },
        "components": builder.components,
    }


def collect_findings(assets: list[Asset]) -> list[Finding]:
    """Assess every asset, drop redundant findings, and sort by severity.

    A finding with an unknown key size is dropped when the same algorithm is found at the same
    location with a known size (for example, RSA named in a TLS cipher suite next to the RSA-2048
    certificate that the same server presents).
    """
    raw: list[Finding] = []
    for asset in assets:
        raw.extend(evaluate(asset))

    sized = {(f.location, f.algorithm) for f in raw if f.key_size is not None}
    seen: set = set()
    findings: list[Finding] = []
    for f in raw:
        if f.key_size is None and (f.location, f.algorithm) in sized:
            continue
        key = (f.location, f.algorithm, f.key_size, tuple(f.reasons))
        if key not in seen:
            seen.add(key)
            findings.append(f)
    findings.sort(key=lambda f: (-int(f.severity), f.location))
    return findings


def render_text(findings: list[Finding], component_count: int) -> str:
    counts = Counter(f.severity for f in findings)
    lines = [f"CBOM components: {component_count}", f"Findings: {len(findings)}"]
    for sev in sorted(Severity, reverse=True):
        if sev > Severity.INFO and counts[sev]:
            lines.append(f"  {sev.label:<9} {counts[sev]}")

    for f in findings:
        lines.append("")
        lines.append(f"[{f.severity.label.upper()}] {display_name(f.algorithm, f.key_size)}  @ {f.location}")
        for reason in f.reasons:
            lines.append(f"    - {reason}")
        if f.recommendation:
            lines.append(f"    -> {f.recommendation}")
    return "\n".join(lines)
