# cbom-scanner

Static cryptographic inventory for repositories, configuration files, certificates, and live TLS endpoints. It writes a **CycloneDX 1.6 Cryptographic Bill of Materials (CBOM)** and flags deprecated algorithms, weak key sizes, and cryptography that a large quantum computer would break.

## Install

```bash
pip install -r requirements.txt        # cryptography>=42
pip install -e .                       # optional: provides the `cbom-scanner` command
```

## Usage

```bash
# Scan a repository (writes cbom.json, prints findings, exits 1 on HIGH or worse)
python -m cbom_scanner ./my-service

# Probe live TLS endpoints as well
python -m cbom_scanner ./my-service --tls api.example.com --tls db.internal:8443

# CI gate: fail only on CRITICAL findings, write the CBOM to a build artifact
python -m cbom_scanner . --fail-on critical -o build/cbom.json
```

Exit status is `0` when nothing reaches `--fail-on` (default `high`), `1` when something does, and `2` on usage errors.

## What it detects

| Layer | Examples |
|---|---|
| Python | `hashlib.md5`, `hashlib.sha1`, `hashes.SHA1()`, `rsa.generate_private_key(key_size=1024)`, `ec.SECP256R1`, PyCryptodome `DES3`/`ARC4` |
| Node.js | `crypto.createHash('sha1')`, `generateKeyPairSync('rsa', {modulusLength: 1024})`, `createCipheriv('aes-256-gcm')` |
| Java / JCA and generic API calls | `getInstance("DES/CBC/PKCS5Padding")`, `KeyPairGenerator.getInstance("RSA")`, `algorithm: "rsa"` in config |
| Go | `rsa.GenerateKey(rand.Reader, 1024)`, `"crypto/md5"` imports |
| C / OpenSSL | `EVP_md5()`, `EVP_des_ede3_cbc`, `openssl genrsa 1024`, `rsa_keygen_bits:1024` |
| Web and TLS config | `ssl_protocols TLSv1 TLSv1.1`, legacy `DES-CBC3-` / `RC4-` cipher suites, SSLv2/SSLv3 |
| SSH config | `3des-cbc`, `arcfour`, `ssh-rsa` (SHA-1 signatures), `diffie-hellman-group1-sha1` |
| PEM certificates | Every `BEGIN CERTIFICATE` block in any text file: key type, key size, signature hash, validity, self-signed |
| Live TLS (`--tls`) | Negotiated protocol version, negotiated cipher suite (decomposed into key exchange, auth, cipher, and MAC), leaf certificate |

## Risk model

Each algorithm is scored on three independent axes:

1. **Classical status.** Broken (MD5, SHA-1, DES, RC4, RC2) is CRITICAL. Deprecated (3DES, Blowfish, DSA, TLS 1.0/1.1, SSL 3.0) is HIGH.
2. **Quantum status.** Shor's algorithm breaks RSA, DSA, DH, ECDSA, ECDH, Ed25519, and X25519 at any key size, so they are HIGH. AES-128 is LOW because Grover's algorithm halves its effective strength. AES-256, SHA-256, SHA3, and ChaCha20 are not flagged. ML-KEM and ML-DSA are reported as post-quantum and not flagged.
3. **Key size.** Below the minimum is HIGH. At or below the critical threshold is CRITICAL, so RSA-1024 and smaller is CRITICAL. A key size that cannot be determined statically is LOW, with a prompt to confirm it.

Quantum flagging and classical flagging are kept separate on purpose. MD5 and SHA-1 are broken by collision attacks that work on classical computers, and RSA-1024 is weak for classical reasons too. The quantum threat is specific to public-key cryptography: a large quantum computer breaks RSA and ECC regardless of key size, so their fix is migration to post-quantum algorithms, not longer keys.

Each algorithm component in the CBOM carries these as properties (`cbom-scanner:severity`, `cbom-scanner:classical-status`, `cbom-scanner:quantum-status`) and `nistQuantumSecurityLevel` where the level is defined, so the same data is available to downstream tools.

## Output

`cbom.json` is a CycloneDX 1.6 document:

- `cryptographic-asset` components with `assetType` of `algorithm`, `protocol`, or `certificate`
- algorithm components are deduplicated by name and key size, and every occurrence is listed in `evidence.occurrences` with `path:line` or `tls://host:port`
- certificate components reference their public key algorithm and carry subject, issuer, validity, and findings
- `primitive`, `parameterSetIdentifier`, `classicalSecurityLevel`, and `nistQuantumSecurityLevel` are filled in where they apply

The console report lists findings in severity order with the reason for each and a recommended replacement.

## Limitations

- **Pattern-based, not AST-based.** Code is matched line by line. A key size written across several lines, or passed in through a variable, is reported as "could not be determined", not guessed.
- **Live TLS probing shows what the server selects, not everything it accepts.** Enumerating every accepted cipher suite needs one handshake per suite. That is a planned extension.
- **Certificates are inventoried, not validated.** Trust chains and hostname checks are out of scope, and the probe deliberately does not verify.
- **No binary or bytecode analysis.** Compiled artifacts and vendored binaries are skipped.
- **Shell and build files are scanned as text.** Patterns that depend on context may need tuning for your codebase, and false positives are possible. Adding a rule is one entry in `RULES` in `cbom_scanner/source.py`.
- **IPv6 literal targets are not parsed.** Use a hostname.

## Layout

```
cbom_scanner/
  core.py     algorithm registry, normalization, assessment, Asset/Finding model
  source.py   repository walker and pattern rules
  certs.py    PEM parsing, cipher-suite decomposition, live TLS probe
  cbom.py     CycloneDX 1.6 builder and console report
  cli.py      command-line interface
tests/test_scanner.py
```

## Tests

```bash
pytest -q
```
