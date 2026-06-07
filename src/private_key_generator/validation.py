"""Validation helpers for secp256k1 private keys."""

from private_key_generator.constants import PRIVATE_KEY_SIZE_BYTES, SECP256K1_ORDER


def private_key_bytes_to_int(private_key: bytes) -> int:
    return int.from_bytes(private_key, byteorder="big")


def validate_private_scalar(scalar: int) -> int:
    if not 1 <= scalar < SECP256K1_ORDER:
        raise ValueError("private key scalar must be in the secp256k1 range [1, n - 1]")
    return scalar


def validate_private_key_bytes(private_key: bytes) -> bytes:
    if len(private_key) != PRIVATE_KEY_SIZE_BYTES:
        raise ValueError("private key must be exactly 32 bytes")

    validate_private_scalar(private_key_bytes_to_int(private_key))
    return private_key


def is_valid_private_key_bytes(private_key: bytes) -> bool:
    try:
        validate_private_key_bytes(private_key)
    except ValueError:
        return False
    return True


def validate_private_key_hex(private_key: str) -> str:
    from private_key_generator.formats import hex_to_private_key_bytes

    hex_value = private_key.removeprefix("0x").removeprefix("0X")
    validate_private_key_bytes(hex_to_private_key_bytes(hex_value))
    return hex_value.lower()


def is_valid_private_key_hex(private_key: str) -> bool:
    try:
        validate_private_key_hex(private_key)
    except ValueError:
        return False
    return True
