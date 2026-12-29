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
  while (bitStream.length < totalBitsNeeded) {
    bitStream += "0";
  }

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
