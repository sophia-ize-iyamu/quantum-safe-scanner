# Quantum-Safe Scanner

<p>
  <img alt="Python" height="28" src="https://img.shields.io/badge/Python-3776AB?logo=python&amp;logoColor=white&amp;style=plastic">
  <img alt="Tests" height="28" src="https://img.shields.io/badge/tests-20%20passing-2E7D32?style=plastic">
  <img alt="CycloneDX CBOM" height="28" src="https://img.shields.io/badge/CycloneDX-1.6%20CBOM-3D6AB3?style=plastic">
  <img alt="License: MIT" height="28" src="https://img.shields.io/badge/license-MIT-555555?style=plastic">
</p>

I built qsscan to answer a question for small organizations: where does our code rely on cryptography that a quantum computer will break, and what should replace it? Point it at a folder of code and config. You get each finding with its NIST post-quantum replacement, sorted by what to fix first.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/fig-flow-dark.svg">
  <img alt="Code and config go into qsscan. Each finding is sorted into P1 fix first, P2 plan next or OK quantum-safe, then written to a Markdown report, a JSON file and a CycloneDX CBOM." src="docs/fig-flow-light.svg" width="100%">
</picture>

## Background

A large enough quantum computer running Shor's algorithm would break today's public-key cryptography, such as RSA and elliptic curves. Key exchange is the urgent part. Traffic recorded today can be decrypted later, once such a machine exists.

NIST published ML-KEM (FIPS 203) for key exchange in August 2024. It published 2 signature standards the same day: ML-DSA (FIPS 204) and SLH-DSA (FIPS 205). Under NIST's transition plan (NIST IR 8547), quantum-vulnerable public-key algorithms are to be phased out by 2035.

Large companies run migration programs for this. A small nonprofit or shop rarely has a list of where it relies on RSA. An audit to find out often costs more than it can spend.

## Quick start

```
git clone https://github.com/sophia-ize-iyamu/quantum-safe-scanner
cd quantum-safe-scanner
pip install ".[keys]"
qsscan path/to/your/code --md report.md --json findings.json --cbom cbom.json
```

`pip install .` works too. Install the `keys` extra to read the algorithm and size from key and certificate files. To run without installing, use `python -m qsscan path/to/your/code`.

## Example

`examples/small-shop-app` is a made-up online shop with the kind of crypto a small business ships: card-token encryption, login tokens, signed invoices and webhooks, plus its TLS and SSH settings.

```
$ qsscan examples/small-shop-app --md docs/sample-report.md --json docs/sample-findings.json --cbom docs/sample-cbom.json
qsscan 0.1.0: scanned 9 files in small-shop-app
  Quantum-vulnerable     22 findings in 7 files
  Classically broken      1 findings in 1 files
  Exposed secret          0 findings in 0 files
  Needs review            0 findings in 0 files
  Quantum-safe in use     3 findings in 3 files
Fix first (P1):
  RSA: 5 -> ML-KEM (FIPS 203) for encryption and key transport; ML-DSA (FIPS 204) for signatures
  ECDH: 4 -> ML-KEM (FIPS 203); in TLS, hybrid X25519MLKEM768
  X25519: 3 -> Hybrid X25519MLKEM768 now, then ML-KEM (FIPS 203)
  DH: 1 -> ML-KEM (FIPS 203); in TLS, hybrid X25519MLKEM768
  MD5: 1 -> SHA-256 or SHA-3
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/fig-findings-dark.svg">
  <img alt="Example scan findings by algorithm. RSA 9 (5 fix first, 4 plan next), ECDH 4, X25519 3, DH 1 and MD5 1 are fix first. ECDSA 3 and EdDSA 2 are plan next. Hybrid post-quantum key exchange 3 is already quantum-safe." src="docs/fig-findings-light.svg" width="100%">
</picture>

The full report is in [docs/sample-report.md](docs/sample-report.md), and the CBOM is in [docs/sample-cbom.json](docs/sample-cbom.json). The chart comes from `docs/sample-findings.json`; rerun `python tools/make_figures.py` after a new scan to redraw it.

I set the shop's TLS and SSH settings to prefer hybrid post-quantum key exchange, so those lines appear as quantum-safe. The classical fallbacks on the same lines are still findings, since a client without the hybrid ends up on them.

## What it checks

| Area | Examples |
|---|---|
| Python | `cryptography`, PyCryptodome, `rsa`, `ecdsa`, Paramiko, `hashlib` |
| JavaScript and TypeScript | Node `crypto`, WebCrypto, node-forge, JWT settings |
| Java and Kotlin | JCA `KeyPairGenerator`, `Signature`, `Cipher` and `KeyAgreement` |
| Go | `crypto/rsa`, `crypto/ecdsa`, `crypto/ecdh`, `crypto/tls` curve choices, `crypto/mlkem` |
| C# | `RSA`, `ECDsa`, `ECDiffieHellman`, `MLKem`, `MLDsa` |
| C and C++ | OpenSSL key and digest calls |
| Ruby and PHP | OpenSSL bindings, phpseclib |
| Rust | ring plus the dalek and RustCrypto crates |
| Config | TLS curve and cipher settings for web servers and load balancers; OpenSSH algorithms; Terraform `tls_private_key`; AWS KMS key specs; JWT and JWK settings |
| Key files | PEM private keys (flagged, never read), public keys, certificates and certificate requests |
| Dependency files | `requirements.txt`, `pyproject.toml`, `package.json`, `go.mod`, `pom.xml`, `Cargo.toml` and more |

MD5, SHA-1, DES, 3DES and RC4 get flagged too, since they're unsafe today with or without a quantum computer.

## Priorities

- **P1, fix first:** key exchange and encryption, such as RSA encryption, ECDH, X25519 and Diffie-Hellman. Broken algorithms and private keys stored with the code are P1 too.
- **P2, plan next:** signatures, such as ECDSA and RSA signatures. Past logins can't be faked after the fact, but plan early for long-lived keys like root certificates.
- **OK:** ML-KEM, ML-DSA, SLH-DSA, FN-DSA, hybrid key exchange and post-quantum libraries already in use.

## Replacement map

| Found | Replace with |
|---|---|
| RSA encryption, ECDH, X25519, DH | ML-KEM (FIPS 203); in TLS, hybrid X25519MLKEM768 first |
| RSA signatures, ECDSA, EdDSA, DSA | ML-DSA (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots |
| MD5, SHA-1 | SHA-256 or SHA-3 |
| DES and 3DES | AES-256-GCM |
| RC4 | AES-256-GCM or ChaCha20-Poly1305 |

## Outputs

- A console summary.
- `--md`: a Markdown report for people.
- `--json`: every finding with its file, line, algorithm, risk, priority and replacement.
- `--cbom`: a CycloneDX 1.6 cryptography bill of materials (CBOM), with 1 component per algorithm and the file and line of each occurrence.

## Use it in CI

```
qsscan . --fail-on vulnerable -q
```

The exit code is 1 when a finding at the chosen level exists. `vulnerable` takes in quantum-vulnerable and broken algorithms, while `broken` takes in only the broken ones. Both levels include private keys stored with the code.

## Tests

```
python -m unittest discover -s tests -v
```

The 20 tests check the language and config rules, key files, folder handling and the 3 output formats.

## Limitations

- qsscan matches patterns line by line. It doesn't parse code, so crypto chosen at runtime or buried in compiled third-party code can be missed.
- Commented-out code and test fixtures can show up as findings.
- TLS settings come from config files only. qsscan doesn't connect to live servers yet.
- Treat a clean scan as a starting point, since running systems and vendors need checking too.

## Next

- Live TLS and SSH endpoint checks.
- Plain-language migration guides for each finding, written for teams without a security specialist.
- Dependency checks from SBOM files.
- Rules for more frameworks and cloud key services.

## License

MIT. See [LICENSE](LICENSE).
