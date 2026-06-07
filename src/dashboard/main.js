import { bls12_381 } from "@noble/curves/bls12-381.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { ripemd160 } from "@noble/hashes/legacy.js";
import { sha256 } from "@noble/hashes/sha2.js";
import "./styles.css";

const SECP256K1_ORDER = BigInt("0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
const BLS12_381_ORDER = BigInt("0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001");

const app = document.querySelector("#app");
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const SHOWER_TOKENS = ["BTC", "ETH", "SOL", "BLS", "ED", "KEY", "0x", "WIF", "SHA", "ECDSA"];

const curves = {
  secp256k1: {
    id: "secp256k1",
    name: "secp256k1",
    subtitle: "Bitcoin and Ethereum style ECDSA keys",
    privateLabel: "Private key",
    privateHint: "32-byte scalar in [1, n - 1]",
    addressLabel: "Ethereum address",
    addressNote: "Ethereum address is keccak256(uncompressed public key without 0x04), last 20 bytes.",
    secondaryAddressLabel: "Bitcoin P2PKH",
    secondaryAddressNote: "Legacy mainnet address: base58check(0x00 + RIPEMD160(SHA256(compressed public key))).",
    generate: () => randomScalarBytes(SECP256K1_ORDER),
    derive: deriveSecp256k1,
  },
  ed25519: {
    id: "ed25519",
    name: "Ed25519",
    subtitle: "Modern EdDSA keys for Solana, SSH, Stellar-like systems",
    privateLabel: "Seed",
    privateHint: "32-byte seed; Ed25519 clamps the derived signing scalar internally",
    addressLabel: "Solana-style address",
    addressNote: "Displayed as base58(public key). Other Ed25519 chains use different address rules.",
    generate: () => crypto.getRandomValues(new Uint8Array(32)),
    derive: deriveEd25519,
  },
  bls12381: {
    id: "bls12381",
    name: "BLS12-381",
    subtitle: "Pairing-friendly BLS signing keys",
    privateLabel: "Private key",
    privateHint: "32-byte scalar in [1, r - 1]",
    addressLabel: "Validator public key",
    addressNote: "BLS has no single universal wallet address. Ethereum consensus uses the compressed G1 public key.",
    generate: () => randomScalarBytes(BLS12_381_ORDER),
    derive: deriveBls12381,
  },
};

const balanceChains = {
  ethereum: {
    id: "ethereum",
    name: "Ethereum",
    unit: "ETH",
    endpointLabel: "RPC endpoint",
    defaultEndpoint: "https://ethereum-rpc.publicnode.com",
    addressPlaceholder: "0x0000000000000000000000000000000000000000",
    lookup: lookupEthereumBalance,
  },
  bitcoin: {
    id: "bitcoin",
    name: "Bitcoin",
    unit: "BTC",
    endpointLabel: "Esplora API",
    defaultEndpoint: "https://blockstream.info/api",
    addressPlaceholder: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
    lookup: lookupBitcoinBalance,
  },
  solana: {
    id: "solana",
    name: "Solana",
    unit: "SOL",
    endpointLabel: "RPC endpoint",
    defaultEndpoint: "https://solana-rpc.publicnode.com",
    addressPlaceholder: "11111111111111111111111111111111",
    lookup: lookupSolanaBalance,
  },
};

let selectedCurve = "secp256k1";
let selectedFormat = "summary";
let selectedBalanceChain = "ethereum";
let pointerDynamicsReady = false;
const state = {
  privateKeyHex: "",
  result: null,
  error: "",
  balance: {
    address: "",
    endpoint: "",
    result: null,
    error: "",
    loading: false,
  },
};

function render() {
  const curve = curves[selectedCurve];
  app.innerHTML = `
    <section class="shell curve-${curve.id}">
      ${renderCryptoShower()}
      <aside class="sidebar" aria-label="Curve systems">
        <div class="brand">
          <div class="brand-mark" aria-hidden="true">K</div>
          <div>
            <h1>Key Lab</h1>
            <p>Local derivation dashboard</p>
          </div>
        </div>
        <nav class="curve-list" aria-label="Curve selector">
          ${Object.values(curves).map((item) => `
            <button class="curve-tab ${item.id === selectedCurve ? "active" : ""}" type="button" data-curve="${item.id}">
              <span>${item.name}</span>
              <small>${item.subtitle}</small>
            </button>
          `).join("")}
        </nav>
        <div class="notice">
          <strong>Manual only</strong>
          <span>Balance lookup is single-address and never runs from generated keys automatically.</span>
        </div>
      </aside>

      <section class="workspace">
        <header class="topbar">
          <div class="title-stack">
            <p class="eyebrow">${curve.name}</p>
            <h2>${curve.subtitle}</h2>
          </div>
          <div class="format-toggle" role="group" aria-label="Output view">
            <button class="${selectedFormat === "summary" ? "active" : ""}" type="button" data-format="summary">Summary</button>
            <button class="${selectedFormat === "raw" ? "active" : ""}" type="button" data-format="raw">Raw</button>
          </div>
        </header>

        <section class="input-panel">
          <div class="panel-header">
            <div>
              <h3>${curve.privateLabel}</h3>
              <p>${curve.privateHint}</p>
            </div>
            <button class="icon-button" type="button" data-action="clear" title="Clear key" aria-label="Clear key">&times;</button>
          </div>
          <textarea id="private-key-input" spellcheck="false" placeholder="Paste hex here or generate a new key">${state.privateKeyHex}</textarea>
          <div class="actions">
            <button class="primary-action" type="button" data-action="generate">Generate</button>
            <button class="secondary-action" type="button" data-action="derive">Derive</button>
          </div>
          ${state.error ? `<p class="error">${escapeHtml(state.error)}</p>` : ""}
        </section>

        <section class="result-grid" aria-live="polite">
          ${state.result ? renderResult(curve, state.result) : renderEmptyState(curve)}
        </section>

        ${renderBalancePanel()}
      </section>
    </section>
  `;

  bindEvents();
  initPointerDynamics();
}

function renderCryptoShower() {
  return `
    <div class="crypto-shower" aria-hidden="true">
      ${Array.from({ length: 30 }, (_, index) => {
        const token = SHOWER_TOKENS[index % SHOWER_TOKENS.length];
        const x = (index * 37) % 100;
        const delay = -((index * 1.7) % 18);
        const duration = 18 + (index % 7) * 2.4;
        const drift = ((index % 5) - 2) * 34;
        const scale = 0.72 + (index % 4) * 0.12;
        return `<span style="--x:${x}%; --delay:${delay}s; --duration:${duration}s; --drift:${drift}px; --scale:${scale};">${token}</span>`;
      }).join("")}
    </div>
  `;
}

function renderEmptyState(curve) {
  return `
    <article class="empty-state">
      <div class="empty-icon">+</div>
      <h3>Generate or paste a ${curve.privateLabel.toLowerCase()}</h3>
      <p>The dashboard will derive the public key and the address-style identifier used by this curve section.</p>
    </article>
  `;
}

function renderResult(curve, result) {
  if (selectedFormat === "raw") {
    return `
      ${outputCard("Private material", result.privateKeyHex)}
      ${outputCard("Public key", result.publicKeyHex)}
      ${outputCard(curve.addressLabel, result.address)}
      ${result.secondaryAddress ? outputCard(curve.secondaryAddressLabel, result.secondaryAddress) : ""}
      ${result.rawExtra ? outputCard("Uncompressed public key", result.rawExtra) : ""}
      ${result.extra ? outputCard("Extra", result.extra) : ""}
    `;
  }

  return `
    ${metricCard("Private", shortHex(result.privateKeyHex), curve.privateHint)}
    ${metricCard("Public", shortHex(result.publicKeyHex), "Derived from the private material")}
    ${metricCard(curve.addressLabel, shortenMiddle(result.address, 18), curve.addressNote)}
    ${result.secondaryAddress ? metricCard(curve.secondaryAddressLabel, shortenMiddle(result.secondaryAddress, 18), curve.secondaryAddressNote) : ""}
    ${result.extra ? metricCard("Extra", result.extra, "Curve-specific derived output") : ""}
  `;
}

function renderBalancePanel() {
  const chain = balanceChains[selectedBalanceChain];
  const result = state.balance.result;

  return `
    <section class="balance-panel">
      <div class="panel-header">
        <div>
          <h3>Public balance</h3>
          <p>Single manual address lookup</p>
        </div>
      </div>

      <div class="chain-toggle" role="group" aria-label="Balance chain">
        ${Object.values(balanceChains).map((item) => `
          <button class="${item.id === selectedBalanceChain ? "active" : ""}" type="button" data-balance-chain="${item.id}">
            ${item.name}
          </button>
        `).join("")}
      </div>

      <div class="field-grid">
        <label class="field">
          <span>Public address</span>
          <input id="balance-address" value="${escapeAttribute(state.balance.address)}" spellcheck="false" placeholder="${chain.addressPlaceholder}" />
        </label>
        <label class="field">
          <span>${chain.endpointLabel}</span>
          <input id="balance-endpoint" value="${escapeAttribute(getBalanceEndpoint())}" spellcheck="false" />
        </label>
      </div>

      <div class="actions">
        <button class="primary-action" type="button" data-action="lookup-balance" ${state.balance.loading ? "disabled" : ""}>
          ${state.balance.loading ? "Looking up" : "Lookup"}
        </button>
      </div>

      ${state.balance.error ? `<p class="error">${escapeHtml(state.balance.error)}</p>` : ""}
      ${result ? renderBalanceResult(result) : ""}
    </section>
  `;
}

function renderBalanceResult(result) {
  return `
    <article class="balance-result">
      <div>
        <span>${escapeHtml(result.chain)}</span>
        <strong>${escapeHtml(result.balance)} ${escapeHtml(result.unit)}</strong>
      </div>
      <dl>
        ${result.lines.map((line) => `
          <div>
            <dt>${escapeHtml(line.label)}</dt>
            <dd>${escapeHtml(line.value)}</dd>
          </div>
        `).join("")}
      </dl>
    </article>
  `;
}

function outputCard(title, value) {
  return `
    <article class="output-card">
      <div class="output-title">
        <h3>${title}</h3>
        <button type="button" data-copy="${escapeAttribute(value)}" title="Copy value" aria-label="Copy ${title}">Copy</button>
      </div>
      <code>${escapeHtml(value)}</code>
    </article>
  `;
}

function metricCard(title, value, note) {
  return `
    <article class="metric-card">
      <span>${title}</span>
      <strong>${escapeHtml(value)}</strong>
      <p>${escapeHtml(note)}</p>
    </article>
  `;
}

function bindEvents() {
  document.querySelectorAll("[data-curve]").forEach((button) => {
    button.addEventListener("click", () => {
      selectedCurve = button.dataset.curve;
      state.privateKeyHex = "";
      state.result = null;
      state.error = "";
      render();
    });
  });

  document.querySelectorAll("[data-format]").forEach((button) => {
    button.addEventListener("click", () => {
      selectedFormat = button.dataset.format;
      render();
    });
  });

  document.querySelector("#private-key-input").addEventListener("input", (event) => {
    state.privateKeyHex = event.target.value;
    state.error = "";
  });

  document.querySelector("[data-action='generate']").addEventListener("click", () => {
    const curve = curves[selectedCurve];
    state.privateKeyHex = bytesToHex(curve.generate());
    deriveCurrent();
  });

  document.querySelector("[data-action='derive']").addEventListener("click", deriveCurrent);

  document.querySelector("[data-action='clear']").addEventListener("click", () => {
    state.privateKeyHex = "";
    state.result = null;
    state.error = "";
    render();
  });

  document.querySelectorAll("[data-balance-chain]").forEach((button) => {
    button.addEventListener("click", () => {
      selectedBalanceChain = button.dataset.balanceChain;
      state.balance.address = "";
      state.balance.endpoint = "";
      state.balance.result = null;
      state.balance.error = "";
      render();
    });
  });

  document.querySelector("#balance-address").addEventListener("input", (event) => {
    state.balance.address = event.target.value;
    state.balance.error = "";
  });

  document.querySelector("#balance-endpoint").addEventListener("input", (event) => {
    state.balance.endpoint = event.target.value;
    state.balance.error = "";
  });

  document.querySelector("[data-action='lookup-balance']").addEventListener("click", lookupCurrentBalance);

  document.querySelectorAll("[data-copy]").forEach((button) => {
    button.addEventListener("click", async () => {
      await navigator.clipboard.writeText(button.dataset.copy);
      button.textContent = "Copied";
      setTimeout(() => {
        button.textContent = "Copy";
      }, 1200);
    });
  });
}

function initPointerDynamics() {
  if (pointerDynamicsReady) {
    return;
  }

  pointerDynamicsReady = true;
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
  const dynamicSelector = ".metric-card, .output-card, .input-panel, .balance-panel, .empty-state, .curve-tab, .topbar";

  document.addEventListener("pointermove", (event) => {
    if (reducedMotion.matches) {
      return;
    }

    const shell = document.querySelector(".shell");
    if (shell) {
      shell.style.setProperty("--pointer-x", `${event.clientX}px`);
      shell.style.setProperty("--pointer-y", `${event.clientY}px`);
      shell.classList.add("pointer-hot");
    }

    const target = event.target.closest?.(dynamicSelector);
    if (!target) {
      return;
    }

    const rect = target.getBoundingClientRect();
    if (!rect.width || !rect.height) {
      return;
    }

    const x = (event.clientX - rect.left) / rect.width;
    const y = (event.clientY - rect.top) / rect.height;
    const tiltX = (0.5 - y) * 4.5;
    const tiltY = (x - 0.5) * 4.5;

    target.style.setProperty("--local-x", `${Math.max(0, Math.min(100, x * 100))}%`);
    target.style.setProperty("--local-y", `${Math.max(0, Math.min(100, y * 100))}%`);
    target.style.setProperty("--tilt-x", `${tiltX.toFixed(2)}deg`);
    target.style.setProperty("--tilt-y", `${tiltY.toFixed(2)}deg`);
    target.classList.add("pointer-active");
  }, { passive: true });

  document.addEventListener("pointerout", (event) => {
    const target = event.target.closest?.(dynamicSelector);
    if (!target || target.contains(event.relatedTarget)) {
      return;
    }

    resetPointerTarget(target);
  }, { passive: true });

  document.addEventListener("pointerdown", (event) => {
    if (reducedMotion.matches) {
      return;
    }

    const target = event.target.closest?.("button, .metric-card, .output-card, .input-panel, .balance-panel");
    if (!target) {
      return;
    }

    target.classList.remove("pointer-press");
    void target.offsetWidth;
    target.classList.add("pointer-press");
    window.setTimeout(() => target.classList.remove("pointer-press"), 420);
  });
}

function resetPointerTarget(target) {
  target.classList.remove("pointer-active");
  target.style.setProperty("--tilt-x", "0deg");
  target.style.setProperty("--tilt-y", "0deg");
}

function deriveCurrent() {
  const curve = curves[selectedCurve];

  try {
    const privateKey = normalizeHexInput(state.privateKeyHex);
    state.result = curve.derive(privateKey);
    state.privateKeyHex = bytesToHex(privateKey);
    state.error = "";
  } catch (error) {
    state.result = null;
    state.error = error instanceof Error ? error.message : "Could not derive key material.";
  }

  render();
}

async function lookupCurrentBalance() {
  const chain = balanceChains[selectedBalanceChain];
  state.balance.address = document.querySelector("#balance-address").value;
  state.balance.endpoint = document.querySelector("#balance-endpoint").value;
  state.balance.loading = true;
  state.balance.error = "";
  state.balance.result = null;
  render();

  try {
    state.balance.result = await chain.lookup({
      address: state.balance.address.trim(),
      endpoint: getBalanceEndpoint(),
    });
  } catch (error) {
    state.balance.error = error instanceof Error ? error.message : "Balance lookup failed.";
  } finally {
    state.balance.loading = false;
    render();
  }
}

function getBalanceEndpoint() {
  return state.balance.endpoint.trim() || balanceChains[selectedBalanceChain].defaultEndpoint;
}

async function lookupEthereumBalance({ address, endpoint }) {
  if (!/^0x[0-9a-fA-F]{40}$/.test(address)) {
    throw new Error("Enter a valid Ethereum address.");
  }

  const response = await fetchJson(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "eth_getBalance",
      params: [address, "latest"],
    }),
  });

  if (response.error) {
    throw new Error(response.error.message || "Ethereum RPC returned an error.");
  }

  const wei = BigInt(response.result);
  return {
    chain: "Ethereum",
    unit: "ETH",
    balance: formatUnits(wei, 18, 8),
    lines: [
      { label: "Wei", value: wei.toString() },
      { label: "Address", value: address },
    ],
  };
}

async function lookupBitcoinBalance({ address, endpoint }) {
  if (!isLikelyBitcoinAddress(address)) {
    throw new Error("Enter a valid-looking Bitcoin mainnet address.");
  }

  const baseUrl = endpoint.replace(/\/+$/, "");
  const response = await fetchJson(`${baseUrl}/address/${encodeURIComponent(address)}`);
  const chainStats = response.chain_stats;
  const mempoolStats = response.mempool_stats;

  if (!chainStats || !mempoolStats) {
    throw new Error("Bitcoin API response did not include address stats.");
  }

  const confirmed = BigInt(chainStats.funded_txo_sum) - BigInt(chainStats.spent_txo_sum);
  const mempool = BigInt(mempoolStats.funded_txo_sum) - BigInt(mempoolStats.spent_txo_sum);
  const total = confirmed + mempool;

  return {
    chain: "Bitcoin",
    unit: "BTC",
    balance: formatUnits(total, 8, 8),
    lines: [
      { label: "Confirmed sats", value: confirmed.toString() },
      { label: "Mempool sats", value: mempool.toString() },
      { label: "Transactions", value: String(chainStats.tx_count + mempoolStats.tx_count) },
    ],
  };
}

async function lookupSolanaBalance({ address, endpoint }) {
  if (base58Decode(address).length !== 32) {
    throw new Error("Enter a valid Solana public key.");
  }

  const rawResponse = await fetchText(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "getBalance",
      params: [address, { commitment: "finalized" }],
    }),
  });
  const response = JSON.parse(rawResponse);

  if (response.error) {
    throw new Error(response.error.message || "Solana RPC returned an error.");
  }

  const lamportMatch = rawResponse.match(/"value"\s*:\s*(\d+)/);
  if (!lamportMatch) {
    throw new Error("Solana RPC response did not include a lamport balance.");
  }

  const lamports = BigInt(lamportMatch[1]);
  return {
    chain: "Solana",
    unit: "SOL",
    balance: formatUnits(lamports, 9, 9),
    lines: [
      { label: "Lamports", value: lamports.toString() },
      { label: "Slot", value: String(response.result.context.slot) },
    ],
  };
}

async function fetchJson(url, options = {}) {
  const text = await fetchText(url, options);
  return JSON.parse(text);
}

async function fetchText(url, options = {}) {
  const response = await fetch(url, options);
  if (!response.ok) {
    throw new Error(`Lookup endpoint returned HTTP ${response.status}.`);
  }
  return response.text();
}

function normalizeHexInput(value) {
  const normalized = value.trim().replace(/^0x/i, "").replace(/\s+/g, "");
  if (!/^[0-9a-fA-F]+$/.test(normalized)) {
    throw new Error("Use a hex string only.");
  }
  if (normalized.length !== 64) {
    throw new Error("Expected exactly 64 hex characters.");
  }
  return hexToBytes(normalized);
}

function deriveSecp256k1(privateKey) {
  const scalar = bytesToBigInt(privateKey);
  if (scalar < 1n || scalar >= SECP256K1_ORDER) {
    throw new Error("Invalid secp256k1 scalar. It must be in [1, n - 1].");
  }

  const publicKeyCompressed = secp256k1.getPublicKey(privateKey, true);
  const publicKeyUncompressed = secp256k1.getPublicKey(privateKey, false);
  const ethereumAddressBytes = keccak_256(publicKeyUncompressed.slice(1)).slice(-20);
  const bitcoinHash160 = ripemd160(sha256(publicKeyCompressed));

  return {
    privateKeyHex: bytesToHex(privateKey),
    publicKeyHex: bytesToHex(publicKeyCompressed),
    address: toChecksumAddress(ethereumAddressBytes),
    secondaryAddress: base58checkEncode(concatBytes(new Uint8Array([0x00]), bitcoinHash160)),
    rawExtra: `0x${bytesToHex(publicKeyUncompressed)}`,
  };
}

function deriveEd25519(seed) {
  const publicKey = ed25519.getPublicKey(seed);

  return {
    privateKeyHex: bytesToHex(seed),
    publicKeyHex: bytesToHex(publicKey),
    address: base58Encode(publicKey),
    extra: "seed-based Ed25519 keypair",
  };
}

function deriveBls12381(privateKey) {
  const scalar = bytesToBigInt(privateKey);
  if (scalar < 1n || scalar >= BLS12_381_ORDER) {
    throw new Error("Invalid BLS12-381 scalar. It must be in [1, r - 1].");
  }

  const publicKey = bls12_381.longSignatures.getPublicKey(privateKey).toBytes();

  return {
    privateKeyHex: bytesToHex(privateKey),
    publicKeyHex: bytesToHex(publicKey),
    address: `0x${bytesToHex(publicKey)}`,
    extra: "compressed G1 public key",
  };
}

function randomScalarBytes(order) {
  const limit = order - 1n;
  while (true) {
    const candidate = crypto.getRandomValues(new Uint8Array(32));
    const scalar = bytesToBigInt(candidate);
    if (scalar >= 1n && scalar <= limit) {
      return candidate;
    }
  }
}

function bytesToBigInt(bytes) {
  return BigInt(`0x${bytesToHex(bytes)}`);
}

function toChecksumAddress(addressBytes) {
  const lowercase = bytesToHex(addressBytes);
  const hash = bytesToHex(keccak_256(new TextEncoder().encode(lowercase)));
  let checksum = "0x";

  for (let index = 0; index < lowercase.length; index += 1) {
    checksum += Number.parseInt(hash[index], 16) >= 8
      ? lowercase[index].toUpperCase()
      : lowercase[index];
  }

  return checksum;
}

function base58Encode(bytes) {
  let value = bytesToBigInt(bytes);
  let encoded = "";

  while (value > 0n) {
    const remainder = Number(value % 58n);
    value /= 58n;
    encoded = BASE58_ALPHABET[remainder] + encoded;
  }

  for (const byte of bytes) {
    if (byte !== 0) {
      break;
    }
    encoded = "1" + encoded;
  }

  return encoded || "1";
}

function base58Decode(value) {
  let decoded = 0n;

  for (const char of value) {
    const index = BASE58_ALPHABET.indexOf(char);
    if (index === -1) {
      throw new Error("Address contains a non-base58 character.");
    }
    decoded = decoded * 58n + BigInt(index);
  }

  let hex = decoded.toString(16);
  if (hex.length % 2) {
    hex = `0${hex}`;
  }

  const bytes = hex === "00" ? new Uint8Array() : hexToBytes(hex);
  let leadingZeroCount = 0;
  for (const char of value) {
    if (char !== "1") {
      break;
    }
    leadingZeroCount += 1;
  }

  return concatBytes(new Uint8Array(leadingZeroCount), bytes);
}

function base58checkEncode(payload) {
  const checksum = sha256(sha256(payload)).slice(0, 4);
  return base58Encode(concatBytes(payload, checksum));
}

function concatBytes(...arrays) {
  const length = arrays.reduce((total, array) => total + array.length, 0);
  const output = new Uint8Array(length);
  let offset = 0;

  for (const array of arrays) {
    output.set(array, offset);
    offset += array.length;
  }

  return output;
}

function isLikelyBitcoinAddress(address) {
  if (/^(1|3)[1-9A-HJ-NP-Za-km-z]{25,34}$/.test(address)) {
    return true;
  }

  return /^(bc1)[ac-hj-np-z02-9]{11,71}$/.test(address);
}

function formatUnits(value, decimals, maxFractionDigits) {
  const divisor = 10n ** BigInt(decimals);
  const whole = value / divisor;
  const fraction = value % divisor;

  if (fraction === 0n) {
    return whole.toString();
  }

  const fractionText = fraction
    .toString()
    .padStart(decimals, "0")
    .slice(0, maxFractionDigits)
    .replace(/0+$/, "");

  return fractionText ? `${whole}.${fractionText}` : whole.toString();
}

function shortHex(hex) {
  return shortenMiddle(`0x${hex}`, 20);
}

function shortenMiddle(value, visible) {
  if (value.length <= visible * 2 + 3) {
    return value;
  }
  return `${value.slice(0, visible)}...${value.slice(-visible)}`;
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function escapeAttribute(value) {
  return escapeHtml(value).replaceAll("`", "&#96;");
}

render();
