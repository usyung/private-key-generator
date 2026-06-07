"""Primary private key generator."""

import secrets

from private_key_generator.constants import PRIVATE_KEY_SIZE_BYTES, SECP256K1_ORDER
from private_key_generator.validation import validate_private_key_bytes


def generate_private_scalar() -> int:
    """Return a uniformly sampled valid secp256k1 private scalar."""
    return secrets.randbelow(SECP256K1_ORDER - 1) + 1


def generate_private_key_bytes() -> bytes:
    scalar = generate_private_scalar()
    private_key = scalar.to_bytes(PRIVATE_KEY_SIZE_BYTES, byteorder="big")
    return validate_private_key_bytes(private_key)


def generate_private_key_hex() -> str:
    return generate_private_key_bytes().hex()
