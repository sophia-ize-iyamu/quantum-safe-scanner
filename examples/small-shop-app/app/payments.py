"""Payment helpers for a small online shop (example code for the scanner)."""

import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def new_payment_key():
    # RSA-2048 protects card tokens on their way to the payment processor.
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def encrypt_token(public_key, token: bytes) -> bytes:
    return public_key.encrypt(
        token,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


def receipt_id(order_id: str) -> str:
    return hashlib.md5(order_id.encode()).hexdigest()
