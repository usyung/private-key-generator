"""Reference private key generator.

This module intentionally uses a different sampling strategy from the primary
generator. It is useful for validating behavior without sharing the exact same
generation path.
"""

import os

from private_key_generator.constants import PRIVATE_KEY_SIZE_BYTES
from private_key_generator.validation import is_valid_private_key_bytes


def generate_private_key_bytes() -> bytes:
    while True:
        candidate = os.urandom(PRIVATE_KEY_SIZE_BYTES)
        if is_valid_private_key_bytes(candidate):
            return candidate


def generate_private_key_hex() -> str:
    return generate_private_key_bytes().hex()
