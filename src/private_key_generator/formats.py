"""Private key encoding helpers."""

import hashlib

from private_key_generator.constants import PRIVATE_KEY_SIZE_BYTES
from private_key_generator.validation import validate_private_key_bytes

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def hex_to_private_key_bytes(private_key: str) -> bytes:
    hex_value = private_key.strip().removeprefix("0x").removeprefix("0X")
    if len(hex_value) != PRIVATE_KEY_SIZE_BYTES * 2:
        raise ValueError("private key hex must contain exactly 64 characters")

    try:
        private_key_bytes = bytes.fromhex(hex_value)
    except ValueError as exc:
        raise ValueError("private key hex contains non-hex characters") from exc

    return validate_private_key_bytes(private_key_bytes)


def private_key_to_hex(private_key: bytes) -> str:
    return validate_private_key_bytes(private_key).hex()


def base58_encode(payload: bytes) -> str:
    value = int.from_bytes(payload, byteorder="big")
    encoded = ""

    while value:
        value, remainder = divmod(value, 58)
        encoded = BASE58_ALPHABET[remainder] + encoded

    leading_zero_count = len(payload) - len(payload.lstrip(b"\0"))
    return "1" * leading_zero_count + (encoded or "1")


def base58check_encode(payload: bytes) -> str:
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return base58_encode(payload + checksum)


def private_key_to_wif(
    private_key: bytes,
    *,
    compressed: bool = True,
    testnet: bool = False,
) -> str:
    validate_private_key_bytes(private_key)
    prefix = b"\xef" if testnet else b"\x80"
    compression_marker = b"\x01" if compressed else b""
    return base58check_encode(prefix + private_key + compression_marker)
