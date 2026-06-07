import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from private_key_generator import primary, reference
from private_key_generator.constants import PRIVATE_KEY_SIZE_BYTES, SECP256K1_ORDER
from private_key_generator.formats import base58check_encode, private_key_to_wif
from private_key_generator.validation import (
    is_valid_private_key_bytes,
    is_valid_private_key_hex,
    validate_private_key_bytes,
)


class PrivateKeyGeneratorTests(unittest.TestCase):
    def test_primary_generator_returns_valid_32_byte_keys(self):
        for _ in range(100):
            key = primary.generate_private_key_bytes()

            self.assertEqual(len(key), PRIVATE_KEY_SIZE_BYTES)
            self.assertTrue(is_valid_private_key_bytes(key))

    def test_reference_generator_returns_valid_32_byte_keys(self):
        for _ in range(100):
            key = reference.generate_private_key_bytes()

            self.assertEqual(len(key), PRIVATE_KEY_SIZE_BYTES)
            self.assertTrue(is_valid_private_key_bytes(key))

    def test_lower_boundary_is_valid(self):
        key = (1).to_bytes(PRIVATE_KEY_SIZE_BYTES, byteorder="big")

        self.assertEqual(validate_private_key_bytes(key), key)

    def test_zero_is_invalid(self):
        key = (0).to_bytes(PRIVATE_KEY_SIZE_BYTES, byteorder="big")

        self.assertFalse(is_valid_private_key_bytes(key))

    def test_curve_order_and_above_are_invalid(self):
        curve_order = SECP256K1_ORDER.to_bytes(PRIVATE_KEY_SIZE_BYTES, byteorder="big")
        max_value = (2**256 - 1).to_bytes(PRIVATE_KEY_SIZE_BYTES, byteorder="big")

        self.assertFalse(is_valid_private_key_bytes(curve_order))
        self.assertFalse(is_valid_private_key_bytes(max_value))

    def test_hex_validation(self):
        valid_hex = "0" * 63 + "1"

        self.assertTrue(is_valid_private_key_hex(valid_hex))
        self.assertTrue(is_valid_private_key_hex(f"0x{valid_hex}"))
        self.assertFalse(is_valid_private_key_hex("0" * 64))
        self.assertFalse(is_valid_private_key_hex("not-a-key"))

    def test_wif_for_known_key(self):
        private_key = (1).to_bytes(PRIVATE_KEY_SIZE_BYTES, byteorder="big")

        compressed_payload = b"\x80" + private_key + b"\x01"
        uncompressed_payload = b"\x80" + private_key

        self.assertEqual(
            private_key_to_wif(private_key, compressed=True),
            base58check_encode(compressed_payload),
        )
        self.assertEqual(
            private_key_to_wif(private_key, compressed=False),
            base58check_encode(uncompressed_payload),
        )


if __name__ == "__main__":
    unittest.main()
