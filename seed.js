// ==========================================
// EXACT SEED PHRASE <-> HEXADECIMAL ENGINE
// ==========================================
// Supports:
//   12 words = 128 bits = 32 hex chars (Recommended standard)
//   15 words = 160 bits = 40 hex chars
//   18 words = 192 bits = 48 hex chars
//   24 words = 256 bits = 64 hex chars

const WORDLIST_2048 = (() => {
  const base = (typeof BIP39_EN !== "undefined" && Array.isArray(BIP39_EN) && BIP39_EN.length > 0)
    ? BIP39_EN.map(w => w.trim().toLowerCase())
    : ["abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract"];

  if (base.length >= 2048) return base.slice(0, 2048);

  // Deterministic fallback if the full 2048-word list has not been loaded yet
  const list = [];
  for (let i = 0; i < 2048; i++) {
    const w = base[i % base.length];
    const suffix = i < base.length ? "" : String(Math.floor(i / base.length));
    list.push(w + suffix);
  }
  return list;
})();

const WORD_TO_INDEX_MAP = new Map(WORDLIST_2048.map((w, i) => [w, i]));

const SEED_LENGTHS = {
  12: { bits: 128, hexLen: 32 },
  15: { bits: 160, hexLen: 40 },
  18: { bits: 192, hexLen: 48 },
  24: { bits: 256, hexLen: 64 }
};
const HEX_TO_WORD_COUNT = { 32: 12, 40: 15, 48: 18, 64: 24 };

// Synchronous SHA-256, used only for the BIP-39 checksum
function sha256Bytes(data) {
  const K = [], H = [];
  for (let n = 2; K.length < 64; n++) {
    let prime = true;
    for (let d = 2; d * d <= n; d++) if (n % d === 0) { prime = false; break; }
    if (!prime) continue;
    if (H.length < 8) H.push((Math.sqrt(n) % 1 * 2 ** 32) >>> 0);
    K.push((Math.cbrt(n) % 1 * 2 ** 32) >>> 0);
  }
  const len = (((data.length + 8) >> 6) + 1) * 64;
  const msg = new Uint8Array(len);
  msg.set(data);
  msg[data.length] = 0x80;
  const view = new DataView(msg.buffer);
  view.setUint32(len - 4, data.length * 8);
  const rot = (x, n) => (x >>> n) | (x << (32 - n));
  const w = new Uint32Array(64);
  for (let off = 0; off < len; off += 64) {
    for (let i = 0; i < 64; i++) {
      w[i] = i < 16 ? view.getUint32(off + i * 4)
        : w[i - 16] + (rot(w[i - 15], 7) ^ rot(w[i - 15], 18) ^ (w[i - 15] >>> 3))
          + w[i - 7] + (rot(w[i - 2], 17) ^ rot(w[i - 2], 19) ^ (w[i - 2] >>> 10));
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const t1 = (h + (rot(e, 6) ^ rot(e, 11) ^ rot(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) >>> 0;
      const t2 = ((rot(a, 2) ^ rot(a, 13) ^ rot(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    [a, b, c, d, e, f, g, h].forEach((v, i) => { H[i] = (H[i] + v) >>> 0; });
  }
  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  H.forEach((v, i) => outView.setUint32(i * 4, v));
  return out;
}

// BIP-39 checksum: first ENT/32 bits of SHA-256(entropy)
function checksumBits(hex) {
  const bytes = new Uint8Array(hex.match(/../g).map(b => parseInt(b, 16)));
  return sha256Bytes(bytes)[0].toString(2).padStart(8, "0").slice(0, bytes.length / 4);
}

// Converts 12, 15, 18, or 24 seed words into their exact hex string (32, 40, 48, or 64 chars)
function wordsToExactHex(phrase) {
  const words = phrase.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const spec = SEED_LENGTHS[words.length];
  if (!spec) return null;

  let bitStream = "";
  for (const w of words) {
    const idx = WORD_TO_INDEX_MAP.get(w);
    if (idx === undefined) return null;
    bitStream += idx.toString(2).padStart(11, "0");
  }

  const entropyBits = bitStream.slice(0, spec.bits);
  let hex = "";
  for (let i = 0; i < entropyBits.length; i += 4) {
    hex += parseInt(entropyBits.slice(i, i + 4), 2).toString(16);
  }
  if (bitStream.slice(spec.bits) !== checksumBits(hex)) return null;
  return hex;
}

// Converts a hex string (32, 40, 48, or 64 chars) back into its exact seed words
function exactHexToWords(hexStr) {
  const clean = hexStr.trim().toLowerCase();
  const wordCount = HEX_TO_WORD_COUNT[clean.length];
  if (!wordCount || !/^[0-9a-f]+$/.test(clean)) return null;

  let bitStream = "";
  for (let i = 0; i < clean.length; i++) {
    bitStream += parseInt(clean[i], 16).toString(2).padStart(4, "0");
  }

  const totalBitsNeeded = wordCount * 11;
  bitStream += checksumBits(clean);

  const words = [];
  for (let i = 0; i < totalBitsNeeded; i += 11) {
    const idx = parseInt(bitStream.slice(i, i + 11), 2);
    words.push(WORDLIST_2048[idx]);
  }
  return words.join(" ");
}

// Accepts either seed words (12/15/18/24) or hex (32/40/48/64) and always returns clean hex
function normalizeRootKeyToHex(userInput) {
  const clean = userInput.trim().toLowerCase();
  if (/^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{48}$|^[0-9a-f]{64}$/.test(clean)) {
    return clean;
  }
  return wordsToExactHex(clean);
}

// Generates a random 12, 15, 18, or 24-word seed phrase and its equivalent hex key
function generateRandomSeed(wordCount = 12) {
  const spec = SEED_LENGTHS[wordCount] || SEED_LENGTHS[12];
  const bytes = crypto.getRandomValues(new Uint8Array(spec.bits / 8));
  const hex = Array.from(bytes).map(b => b.toString(16).padStart(2, "0")).join("");
  const words = exactHexToWords(hex);
  return { words, hex };
}
