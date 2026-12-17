"""Algorithm families and what each one means for a quantum-safe migration."""

from dataclasses import dataclass

# Risk levels
QV = "quantum-vulnerable"   # public-key cryptography that Shor's algorithm breaks
CB = "classically-broken"   # already unsafe without any quantum computer
ES = "exposed-secret"       # private key material committed alongside the code
RV = "review"               # key or certificate files the scanner couldn't classify
QS = "quantum-safe"         # NIST post-quantum standards, or hybrids built on them

RISK_ORDER = [QV, CB, ES, RV, QS]
RISK_LABELS = {
    QV: "Quantum-vulnerable",
    CB: "Classically broken",
    ES: "Exposed secret",
    RV: "Needs review",
    QS: "Quantum-safe in use",
}

KEM = "ML-KEM (FIPS 203); in TLS, hybrid X25519MLKEM768"
SIG = "ML-DSA (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots"


@dataclass(frozen=True)
class Family:
    name: str
    risk: str
    primitive: str  # CycloneDX 1.6 algorithm primitive
    use: str        # key-establishment | signature | encryption | digest | key-material
    replace_with: str


FAMILIES = {f.name: f for f in [
    Family("RSA", QV, "pke", "key-establishment",
           "ML-KEM (FIPS 203) for encryption and key transport; ML-DSA (FIPS 204) for signatures"),
    Family("ECDSA", QV, "signature", "signature", SIG),
    Family("EdDSA", QV, "signature", "signature", "ML-DSA (FIPS 204)"),
    Family("DSA", QV, "signature", "signature", "ML-DSA (FIPS 204)"),
    Family("Elliptic curve (ECC)", QV, "other", "key-establishment",
           "ML-KEM (FIPS 203) for key agreement; ML-DSA (FIPS 204) for signatures"),
    Family("ECDH", QV, "key-agree", "key-establishment", KEM),
    Family("X25519", QV, "key-agree", "key-establishment", "Hybrid X25519MLKEM768 now, then ML-KEM (FIPS 203)"),
    Family("DH", QV, "key-agree", "key-establishment", KEM),
    Family("MD5", CB, "hash", "digest", "SHA-256 or SHA-3"),
    Family("SHA-1", CB, "hash", "digest", "SHA-256 or SHA-3"),
    Family("DES", CB, "block-cipher", "encryption", "AES-256-GCM"),
    Family("3DES", CB, "block-cipher", "encryption", "AES-256-GCM"),
    Family("RC4", CB, "stream-cipher", "encryption", "AES-256-GCM or ChaCha20-Poly1305"),
    Family("Private key in repository", ES, "other", "key-material",
           "Move the key to a secrets manager and replace it"),
    Family("Key or certificate (type not checked)", RV, "other", "key-material",
           "Check the key type; plan ML-KEM or ML-DSA keys if it's RSA or ECC"),
    Family("ML-KEM", QS, "kem", "key-establishment", ""),
    Family("ML-DSA", QS, "signature", "signature", ""),
    Family("SLH-DSA", QS, "signature", "signature", ""),
    Family("FN-DSA", QS, "signature", "signature", ""),
    Family("Hybrid post-quantum key exchange", QS, "kem", "key-establishment", ""),
    Family("Post-quantum library", QS, "other", "key-establishment", ""),
]}


def replacement(family: Family, use: str) -> str:
    """RSA does 2 jobs, so its replacement depends on how the code uses it."""
    if family.name == "RSA" and use == "signature":
        return SIG
    if family.name == "RSA" and use == "encryption":
        return "ML-KEM (FIPS 203)"
    return family.replace_with


def priority(risk: str, use: str) -> str:
    """P1 = fix first, P2 = plan next, OK = already quantum-safe.

    Key exchange and encryption come first because traffic recorded today can be
    decrypted later ("harvest now, decrypt later"). Signatures can't be faked after
    the fact, so they come second unless the key is long-lived.
    """
    if risk == QS:
        return "OK"
    if risk in (CB, ES):
        return "P1"
    if risk == QV and use in ("key-establishment", "encryption"):
        return "P1"
    return "P2"
