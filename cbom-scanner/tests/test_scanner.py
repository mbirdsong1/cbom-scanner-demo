import json
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from cbom_scanner.cbom import build_cbom, collect_findings, classical_level
from cbom_scanner.core import Severity, assess, canonical, evaluate, normalize
from cbom_scanner.certs import parse_cipher_suite
from cbom_scanner.source import scan_repository


def _scan(tmp_path, filename, content):
    (tmp_path / filename).write_text(content)
    return collect_findings(scan_repository(tmp_path))


# --- normalization -------------------------------------------------------

def test_normalize_handles_common_spellings():
    assert normalize("SHA-256") == "SHA-256"
    assert normalize("sha1") == "SHA-1"
    assert normalize("AES/GCM/NoPadding") == "AES"
    assert normalize("aes-256-gcm") == "AES-256"
    assert normalize("DESede") == "3DES"
    assert normalize("not-a-real-algorithm") is None


def test_canonical_folds_aes_size():
    assert canonical("AES", 256) == ("AES-256", 256)
    assert canonical("AES-128", None) == ("AES-128", 128)


# --- risk assessment -----------------------------------------------------

def test_rsa_1024_is_critical():
    assert assess("RSA", 1024).severity == Severity.CRITICAL


def test_rsa_2048_is_high_because_of_quantum_not_classical():
    result = assess("RSA", 2048)
    assert result.severity == Severity.HIGH
    assert any("Shor" in r for r in result.reasons)
    assert not any("classically" in r for r in result.reasons)


def test_sha1_and_md5_are_critical():
    assert assess("SHA-1").severity == Severity.CRITICAL
    assert assess("MD5").severity == Severity.CRITICAL


def test_aes_256_and_sha256_are_not_flagged():
    assert assess("AES-256").severity == Severity.INFO
    assert assess("SHA-256").severity == Severity.INFO


def test_aes_128_is_low_under_grover():
    assert assess("AES-128").severity == Severity.LOW


def test_pqc_is_informational():
    assert assess("ML-KEM-768").severity == Severity.INFO
    assert evaluate_names_for("ML-KEM-768") == []


def evaluate_names_for(name):
    from cbom_scanner.core import Asset
    return evaluate(Asset("algorithm", name, None, "source", "x:1", "t"))


# --- source scanning -----------------------------------------------------

def test_python_hashlib_md5_is_flagged(tmp_path):
    findings = _scan(tmp_path, "app.py", "import hashlib\nd = hashlib.md5(b'x').hexdigest()\n")
    assert any(f.algorithm == "MD5" and f.severity == Severity.CRITICAL for f in findings)


def test_python_rsa_1024_keygen_is_flagged_with_size(tmp_path):
    src = ("from cryptography.hazmat.primitives.asymmetric import rsa\n"
           "key = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n")
    findings = _scan(tmp_path, "keys.py", src)
    assert any(f.algorithm == "RSA" and f.key_size == 1024 and f.severity == Severity.CRITICAL
               for f in findings)


def test_node_rsa_keygen_size_is_extracted(tmp_path):
    src = "const k = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });\n"
    findings = _scan(tmp_path, "gen.js", src)
    assert any(f.algorithm == "RSA" and f.key_size == 1024 for f in findings)


def test_java_context_literal_detects_des(tmp_path):
    src = 'Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding");\n'
    findings = _scan(tmp_path, "Crypto.java", src)
    assert any(f.algorithm == "DES" and f.severity == Severity.CRITICAL for f in findings)


def test_strong_aes_gcm_is_not_flagged(tmp_path):
    findings = _scan(tmp_path, "ok.py", "from Crypto.Cipher import AES\nAES.new(key, AES.MODE_GCM)\n"
                                        "algo = 'aes-256-gcm'\n")
    assert all(f.severity < Severity.HIGH for f in findings)


def test_nginx_legacy_tls_versions_flagged(tmp_path):
    findings = _scan(tmp_path, "nginx.conf", "server {\n  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n}\n")
    names = {f.algorithm for f in findings}
    assert {"TLS-1.0", "TLS-1.1"} <= names
    assert "TLS-1.2" not in names


def test_ssh_rsa_sha1_and_3des_flagged(tmp_path):
    findings = _scan(tmp_path, "sshd_config", "Ciphers 3des-cbc,aes256-ctr\n"
                                              "PubkeyAcceptedAlgorithms ssh-rsa\n")
    names = {f.algorithm for f in findings}
    assert "3DES" in names
    assert "RSA-SHA1" in names


def test_binary_files_are_skipped(tmp_path):
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01hashlib.md5(")
    assert scan_repository(tmp_path) == []


# --- certificates and cipher suites --------------------------------------

def _make_cert(bits, hash_alg, expires_year):
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "legacy.example.test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime(2015, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(expires_year, 1, 1, tzinfo=timezone.utc))
        .sign(key, hash_alg)
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def test_weak_certificate_is_flagged_critical(tmp_path):
    pem = _make_cert(bits=1024, hash_alg=hashes.SHA256(), expires_year=2016)
    (tmp_path / "legacy.pem").write_bytes(pem)
    findings = collect_findings(scan_repository(tmp_path))
    cert_findings = [f for f in findings if f.location.startswith("legacy.pem")]
    assert any(f.severity == Severity.CRITICAL and "RSA-1024" in " ".join(f.reasons)
               for f in cert_findings)
    assert any("expired" in " ".join(f.reasons) for f in cert_findings)


def test_sha1_signed_certificate_is_critical():
    # The installed cryptography build refuses to sign with SHA-1, so exercise the rule directly.
    from cbom_scanner.core import Asset, evaluate
    asset = Asset("certificate", "old.example", 2048, "certificate", "old.pem:1", "x509-certificate",
                  extra={"key_type": "RSA", "key_size": 2048, "signature_hash": "SHA-1",
                         "self_signed": False, "not_after": "2099-01-01T00:00:00+00:00",
                         "subject": "CN=old.example", "issuer": "CN=ca", "not_before": "2015-01-01T00:00:00+00:00",
                         "fingerprint": "ab"})
    findings = evaluate(asset)
    assert any(f.severity == Severity.CRITICAL and any("SHA-1" in r for r in f.reasons) for f in findings)


def test_certificate_appears_in_cbom(tmp_path):
    pem = _make_cert(bits=2048, hash_alg=hashes.SHA256(), expires_year=2099)
    (tmp_path / "ok.pem").write_bytes(pem)
    cbom = build_cbom(scan_repository(tmp_path), "demo")
    certs = [c for c in cbom["components"] if c["cryptoProperties"]["assetType"] == "certificate"]
    assert len(certs) == 1
    assert "subjectPublicKeyRef" in certs[0]["cryptoProperties"]["certificateProperties"]


def test_parse_cipher_suites():
    parsed = dict(parse_cipher_suite("ECDHE-RSA-AES128-GCM-SHA256"))
    assert {"ECDH", "RSA", "AES-128", "SHA-256"} <= parsed.keys()
    tls13 = dict(parse_cipher_suite("TLS_AES_256_GCM_SHA384"))
    assert {"AES-256", "SHA-384"} <= tls13.keys()
    legacy = dict(parse_cipher_suite("DES-CBC3-SHA"))
    assert "3DES" in legacy and "DES" not in legacy


def test_classical_levels():
    assert classical_level("RSA", 1024) == 80
    assert classical_level("RSA", 2048) == 112
    assert classical_level("ECDSA", 256) == 128
    assert classical_level("AES-256", None) == 256


# --- CBOM output ---------------------------------------------------------

def test_cbom_is_valid_cyclonedx_shape(tmp_path):
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.sha1(b'x')\n")
    cbom = build_cbom(scan_repository(tmp_path), "demo")
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert cbom["serialNumber"].startswith("urn:uuid:")
    refs = [c["bom-ref"] for c in cbom["components"]]
    assert len(refs) == len(set(refs))
    sha1 = [c for c in cbom["components"] if c["name"] == "SHA-1"]
    assert sha1 and sha1[0]["cryptoProperties"]["assetType"] == "algorithm"
    json.dumps(cbom)  # must be serializable


def test_unsized_duplicate_is_suppressed_when_sized_exists():
    from cbom_scanner.core import Asset
    loc = "tls://host:443"
    assets = [
        Asset("algorithm", "RSA", None, "tls-probe", loc, "tls-cipher-suite", "ECDHE-RSA-AES128-GCM-SHA256"),
        Asset("certificate", "host", 2048, "certificate", loc, "x509-certificate",
              extra={"key_type": "RSA", "key_size": 2048, "signature_hash": "SHA-256",
                     "self_signed": False, "not_after": "2099-01-01T00:00:00+00:00",
                     "subject": "CN=host", "issuer": "CN=ca", "not_before": "2015-01-01T00:00:00+00:00",
                     "fingerprint": "cd"}),
    ]
    rsa_findings = [f for f in collect_findings(assets) if f.algorithm == "RSA"]
    assert len(rsa_findings) == 1
    assert rsa_findings[0].key_size == 2048


def test_excluded_output_file_is_not_rescanned(tmp_path):
    out = tmp_path / "cbom.json"
    out.write_text('{"x": "hashlib.md5(data)"}')
    assert scan_repository(tmp_path, exclude=(out,)) == []
    assert scan_repository(tmp_path) != []
