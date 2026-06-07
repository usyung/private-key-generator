# Private Key Generator

This project generates valid secp256k1 private keys, the 256-bit scalar format used by Bitcoin, Ethereum, and other systems built on the secp256k1 curve.

It includes two separate implementations:

- `primary`: uses `secrets.randbelow()` to sample a valid scalar directly.
- `reference`: uses `os.urandom()` plus rejection sampling as an independent implementation for comparison and testing.

Both implementations validate that every generated key is in this range:

```text
1 <= private_key < secp256k1_curve_order
```

## Usage

Run from the repository root:

```powershell
$env:PYTHONPATH="src"
python -m private_key_generator --count 3 --format both
```

Generate with the reference implementation:

```powershell
$env:PYTHONPATH="src"
python -m private_key_generator --generator reference --format hex
```

Validate an existing private key hex string:

```powershell
$env:PYTHONPATH="src"
python -m private_key_generator --validate 0000000000000000000000000000000000000000000000000000000000000001
```

## Dashboard

The local dashboard can generate/import private material and derive public keys plus address-style identifiers for:

- `secp256k1`: compressed public key, Ethereum checksum address, and legacy Bitcoin P2PKH mainnet address.
- `Ed25519`: public key and Solana-style base58 public-key address.
- `BLS12-381`: compressed G1 validator public key.

It also includes a separate manual public-address balance panel for one address at a time:

- Ethereum native ETH through JSON-RPC `eth_getBalance` with a PublicNode default endpoint.
- Bitcoin BTC through an Esplora-compatible address endpoint with a Blockstream default endpoint.
- Solana SOL through JSON-RPC `getBalance` with a PublicNode default endpoint.

Balance lookup is not connected to generated keys, does not run automatically, and does not support bulk scanning.

Install dashboard dependencies:

```powershell
npm.cmd install
```

Start the dashboard:

```powershell
npm.cmd run dev
```

Then open the Vite URL shown in the terminal, usually:

```text
http://127.0.0.1:5173
```

The derivation flow is local-only. Balance lookup sends the public address you type to the selected endpoint. It does not scan blockchains or try to discover whether a generated key is already in use.

## Output Formats

- `hex`: 32-byte private key as 64 lowercase hex characters.
- `wif`: Wallet Import Format for Bitcoin-style wallets.
- `both`: prints both formats.

Use `--network testnet` for testnet WIF prefixes, and `--uncompressed` for legacy uncompressed WIF.

## Safety Notes

- Private keys control funds or identities. Do not paste generated real keys into chats, logs, screenshots, or issue trackers.
- This generator uses operating system cryptographic randomness through Python's standard library.
- For production custody, prefer a hardware wallet, HSM, or audited key-management system.
