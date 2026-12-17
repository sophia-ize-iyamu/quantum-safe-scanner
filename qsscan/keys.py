"""PEM keys and certificates.

Private keys are flagged from their header line only; their contents are never read.
Public keys, certificates and certificate requests are parsed when the optional
`cryptography` package is installed, so the report can name the algorithm and size.
"""

import re

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, rsa, x448, x25519
    HAVE_CRYPTOGRAPHY = True
except ImportError:  # optional dependency
    HAVE_CRYPTOGRAPHY = False

BLOCK = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.S)
UNCHECKED = "Key or certificate (type not checked)"


def describe(public_key):
    """Return (family, description) for a parsed public key, or None."""
    if isinstance(public_key, rsa.RSAPublicKey):
        return "RSA", f"RSA {public_key.key_size}-bit"
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return "Elliptic curve (ECC)", f"EC {public_key.curve.name}"
    if isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        return "EdDSA", type(public_key).__name__.replace("PublicKey", "")
    if isinstance(public_key, (x25519.X25519PublicKey, x448.X448PublicKey)):
        return "X25519", type(public_key).__name__.replace("PublicKey", "")
    if isinstance(public_key, dsa.DSAPublicKey):
        return "DSA", f"DSA {public_key.key_size}-bit"
    if isinstance(public_key, dh.DHPublicKey):
        return "DH", f"DH {public_key.key_size}-bit"
    return None


def _parse(label, pem):
    """Return (family, text, use) for a public PEM block, or None if it can't be read."""
    if not HAVE_CRYPTOGRAPHY:
        return None
    try:
        if label == "PUBLIC KEY":
            key, what, use = serialization.load_pem_public_key(pem), "public key", "key-establishment"
        elif label == "CERTIFICATE":
            key, what, use = x509.load_pem_x509_certificate(pem).public_key(), "certificate", "signature"
        elif label == "CERTIFICATE REQUEST":
            key, what, use = x509.load_pem_x509_csr(pem).public_key(), "certificate request", "signature"
        else:
            return None
    except Exception:  # malformed or an algorithm this cryptography version can't load
        return None
    found = describe(key)
    if not found:
        return None
    return found[0], f"{found[1]} {what}", use


def scan_pem(text):
    """Yield (line, family, snippet, use, rule_id) for every PEM block in the text."""
    for m in BLOCK.finditer(text):
        label = m.group(1).strip()
        line = text.count("\n", 0, m.start()) + 1
        header = f"-----BEGIN {label}-----"
        if "PRIVATE KEY" in label:
            yield line, "Private key in repository", header + " (contents not read)", "key-material", "pem-private-key"
            if label.startswith("RSA "):
                yield line, "RSA", header, "", "pem-rsa-private-key"
            elif label.startswith("EC "):
                yield line, "Elliptic curve (ECC)", header, "", "pem-ec-private-key"
            elif label.startswith("DSA "):
                yield line, "DSA", header, "", "pem-dsa-private-key"
            continue
        if label == "RSA PUBLIC KEY":
            yield line, "RSA", header, "", "pem-rsa-public-key"
            continue
        if label in ("PUBLIC KEY", "CERTIFICATE", "CERTIFICATE REQUEST"):
            parsed = _parse(label, m.group(0).encode())
            if parsed:
                family, text_, use = parsed
                yield line, family, f"{header} ({text_})", use, "pem-parsed"
            else:
                yield line, UNCHECKED, header, "", "pem-unparsed"
