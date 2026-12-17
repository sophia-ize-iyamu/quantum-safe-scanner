# Quantum-safe readiness report

Folder: `small-shop-app` | Files scanned: 9 | Scanned: 2026-12-17 06:04 UTC | qsscan 0.1.0

## Summary

| Risk | Findings | Files |
|---|---:|---:|
| Quantum-vulnerable | 22 | 7 |
| Classically broken | 1 | 1 |
| Exposed secret | 0 | 0 |
| Needs review | 0 | 0 |
| Quantum-safe in use | 3 | 3 |

## Fix first (P1)

Key exchange and encryption come first. Data sent today with RSA or elliptic-curve key exchange can be recorded now and decrypted once a large quantum computer exists ("harvest now, decrypt later"). Broken algorithms and exposed keys are on this list too, because they're unsafe today.

| Algorithm | Findings | Files | Replace with |
|---|---:|---:|---|
| RSA | 5 | 4 | ML-KEM (FIPS 203) / ML-KEM (FIPS 203) for encryption and key transport; ML-DSA (FIPS 204) for signatures |
| ECDH | 4 | 3 | ML-KEM (FIPS 203); in TLS, hybrid X25519MLKEM768 |
| X25519 | 3 | 3 | Hybrid X25519MLKEM768 now, then ML-KEM (FIPS 203) |
| DH | 1 | 1 | ML-KEM (FIPS 203); in TLS, hybrid X25519MLKEM768 |
| MD5 | 1 | 1 | SHA-256 or SHA-3 |

## Plan next (P2)

Signatures are less urgent than key exchange, since past logins can't be faked after the fact. Plan early for long-lived keys anyway, such as root certificates and code-signing keys.

| Algorithm | Findings | Files | Replace with |
|---|---:|---:|---|
| RSA | 4 | 3 | ML-DSA (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots |
| ECDSA | 3 | 2 | ML-DSA (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots |
| EdDSA | 2 | 1 | ML-DSA (FIPS 204) |

## All findings

| Priority | Algorithm | Location | Code | Replace with |
|---|---|---|---|---|
| P1 | DH | `deploy/nginx.conf:11` | `ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES128-GCM-SHA256;` | ML-KEM (FIPS 203); in TLS, hybrid X25519MLKEM768 |
| P1 | ECDH | `app/session.js:5` | `const ecdh = crypto.createECDH("prime256v1");` | ML-KEM (FIPS 203); in TLS, hybrid X25519MLKEM768 |
| P1 | ECDH | `deploy/nginx.conf:10` | `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` | ML-KEM (FIPS 203); in TLS, hybrid X25519MLKEM768 |
| P1 | ECDH | `deploy/nginx.conf:11` | `ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES128-GCM-SHA256;` | ML-KEM (FIPS 203); in TLS, hybrid X25519MLKEM768 |
| P1 | ECDH | `services/webhooks.go:23` | `CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},` | ML-KEM (FIPS 203); in TLS, hybrid X25519MLKEM768 |
| P1 | RSA | `app/payments.py:11` | `return rsa.generate_private_key(public_exponent=65537, key_size=2048)` | ML-KEM (FIPS 203) for encryption and key transport; ML-DSA (FIPS 204) for signatures |
| P1 | RSA | `app/payments.py:17` | `padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),` | ML-KEM (FIPS 203) |
| P1 | RSA | `app/session.js:8` | `const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });` | ML-KEM (FIPS 203) for encryption and key transport; ML-DSA (FIPS 204) for signatures |
| P1 | RSA | `keys/storefront_public.pem:1` | `-----BEGIN PUBLIC KEY----- (RSA 2048-bit public key)` | ML-KEM (FIPS 203) for encryption and key transport; ML-DSA (FIPS 204) for signatures |
| P1 | RSA | `services/InvoiceSigner.java:8` | `KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");` | ML-KEM (FIPS 203) for encryption and key transport; ML-DSA (FIPS 204) for signatures |
| P1 | X25519 | `deploy/nginx.conf:10` | `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` | Hybrid X25519MLKEM768 now, then ML-KEM (FIPS 203) |
| P1 | X25519 | `deploy/sshd_config:3` | `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256` | Hybrid X25519MLKEM768 now, then ML-KEM (FIPS 203) |
| P1 | X25519 | `services/webhooks.go:23` | `CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},` | Hybrid X25519MLKEM768 now, then ML-KEM (FIPS 203) |
| P1 | MD5 | `app/payments.py:22` | `return hashlib.md5(order_id.encode()).hexdigest()` | SHA-256 or SHA-3 |
| P2 | ECDSA | `deploy/sshd_config:4` | `PubkeyAcceptedAlgorithms ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512` | ML-DSA (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots |
| P2 | ECDSA | `services/webhooks.go:13` | `key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)` | ML-DSA (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots |
| P2 | ECDSA | `services/webhooks.go:18` | `return ecdsa.SignASN1(rand.Reader, key, digest[:])` | ML-DSA (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots |
| P2 | EdDSA | `deploy/sshd_config:2` | `HostKeyAlgorithms ssh-ed25519,rsa-sha2-512` | ML-DSA (FIPS 204) |
| P2 | EdDSA | `deploy/sshd_config:4` | `PubkeyAcceptedAlgorithms ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512` | ML-DSA (FIPS 204) |
| P2 | RSA | `app/session.js:11` | `return jwt.sign({ sub: userId }, privateKey, { algorithm: "RS256", expiresIn: "1h" });` | ML-DSA (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots |
| P2 | RSA | `deploy/sshd_config:2` | `HostKeyAlgorithms ssh-ed25519,rsa-sha2-512` | ML-DSA (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots |
| P2 | RSA | `deploy/sshd_config:4` | `PubkeyAcceptedAlgorithms ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512` | ML-DSA (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots |
| P2 | RSA | `services/InvoiceSigner.java:11` | `Signature signer = Signature.getInstance("SHA256withRSA");` | ML-DSA (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots |

## Quantum-safe cryptography already in use

| Algorithm | Location | Code |
|---|---|---|
| Hybrid post-quantum key exchange | `deploy/nginx.conf:10` | `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` |
| Hybrid post-quantum key exchange | `deploy/sshd_config:3` | `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256` |
| Hybrid post-quantum key exchange | `services/webhooks.go:23` | `CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},` |

## Crypto libraries in dependency files

| Library | Ecosystem | File | Post-quantum algorithms |
|---|---|---|---|
| jsonwebtoken | JavaScript | `package.json:7` | No |
| cryptography | Python | `requirements.txt:1` | No |

## Limitations

- Pattern matching, not a full code analysis. Crypto chosen at runtime or buried in compiled third-party code can be missed.
- Commented-out code and test fixtures can appear as findings.
- TLS settings come from config files only; live servers aren't contacted.
