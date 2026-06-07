"""Command line interface for private key generation."""

import argparse
from collections.abc import Callable

from private_key_generator import primary, reference
from private_key_generator.formats import (
    hex_to_private_key_bytes,
    private_key_to_hex,
    private_key_to_wif,
)
from private_key_generator.validation import validate_private_key_hex

Generator = Callable[[], bytes]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate valid secp256k1 private keys.",
    )
    parser.add_argument(
        "--generator",
        choices=("primary", "reference"),
        default="primary",
        help="generator implementation to use",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=1,
        help="number of keys to generate",
    )
    parser.add_argument(
        "--format",
        choices=("hex", "wif", "both"),
        default="hex",
        help="output format",
    )
    parser.add_argument(
        "--network",
        choices=("mainnet", "testnet"),
        default="mainnet",
        help="network prefix to use for WIF output",
    )
    parser.add_argument(
        "--uncompressed",
        action="store_true",
        help="emit legacy uncompressed WIF",
    )
    parser.add_argument(
        "--validate",
        metavar="HEX",
        help="validate an existing 32-byte secp256k1 private key hex string",
    )
    return parser


def get_generator(name: str) -> Generator:
    if name == "reference":
        return reference.generate_private_key_bytes
    return primary.generate_private_key_bytes


def format_private_key(
    private_key: bytes,
    *,
    output_format: str,
    compressed: bool,
    testnet: bool,
) -> str:
    hex_value = private_key_to_hex(private_key)
    wif_value = private_key_to_wif(
        private_key,
        compressed=compressed,
        testnet=testnet,
    )

    if output_format == "hex":
        return hex_value
    if output_format == "wif":
        return wif_value
    return f"hex={hex_value} wif={wif_value}"


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.count < 1:
        parser.error("--count must be at least 1")

    if args.validate:
        try:
            valid_hex = validate_private_key_hex(args.validate)
            private_key = hex_to_private_key_bytes(valid_hex)
        except ValueError as exc:
            parser.exit(status=1, message=f"invalid: {exc}\n")

        print(format_private_key(
            private_key,
            output_format=args.format,
            compressed=not args.uncompressed,
            testnet=args.network == "testnet",
        ))
        return 0

    generator = get_generator(args.generator)
    for _ in range(args.count):
        private_key = generator()
        print(format_private_key(
            private_key,
            output_format=args.format,
            compressed=not args.uncompressed,
            testnet=args.network == "testnet",
        ))

    return 0
