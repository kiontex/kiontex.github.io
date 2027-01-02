const $ = id => document.getElementById(id);
const enc = s => new TextEncoder().encode(s);
const dec = b => new TextDecoder().decode(b);
const bytesToHex = buf => Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
const hexToBytes = hex => new Uint8Array(hex.match(/.{1,2}/g).map(byte => parseInt(byte, 16)));
const escHtml = s => String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

// ==========================================
// 1. GLOBAL STATE (T1, S1/S2, D1/D2)
// ==========================================
const rnd6 = () => String(crypto.getRandomValues(new Uint32Array(1))[0] % 1e6).padStart(6, "0");

const createServerState = name => ({
  name,
  authHashHex: null,
  failed2FA: 0,
  lockedOut: false,
  keysA: new Map(),   // "D1" -> CryptoKey
  pins: new Map(),    // "D1" -> { pin, failures }
  vault: new Map(),   // [tag] -> { current, previous, previousDate }
  trash: new Map()    // [tag] -> { box, deletedDate }
});

const createDeviceState = name => ({
  name,
  keyB: { S1: null, S2: null },
  keyCRAM: { S1: null, S2: null },
  keyIRAM: { S1: null, S2: null },
  session: { S1: false, S2: false }
});

let t1, servers, devices, currentDay, currentDevId, currentSrvId, extView, configTab, last2FAInputId;
let autoLockMinutes = 5;
let lastActivityMs = Date.now();

function initGlobalState() {
  t1 = {
    s1: rnd6(),
    s2: rnd6(),
    e1: rnd6(),
    e2: rnd6(),
    e3: rnd6(),
    e4: rnd6(),
    map: { S1: new Set(), S2: new Set() }
  };
  servers = {
    S1: createServerState("S1 (Personal)"),
    S2: createServerState("S2 (Work)")
  };
  devices = {
    D1: createDeviceState("D1 (Main PC)"),
    D2: createDeviceState("D2 (New Phone)")
  };
  currentDay = 0;
  currentDevId = "D1";
  currentSrvId = "S1";
  extView = "daily";    // "daily" | "config"
  configTab = "backup"; // "backup" | "devices" | "security"
  last2FAInputId = null;
  lastActivityMs = Date.now();
}

initGlobalState();

const currentDev = () => devices[currentDevId];
const currentSrv = () => servers[currentSrvId];

// ==========================================
// 2. CRYPTOGRAPHY (PBKDF2 + HKDF + AES-GCM)
// ==========================================
async function deriveIndexKey(rawC) {
  const k = await crypto.subtle.importKey("raw", rawC, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: enc("url-blind-index-i") },
    k, { name: "HMAC", hash: "SHA-256", length: 256 }, false, ["sign"]
  );
}

async function deriveAllFromRootHex(rootHex, srvId = currentSrvId) {
  const clean = rootHex.trim().toLowerCase();
  const baseMaterial = await crypto.subtle.importKey("raw", hexToBytes(clean), "PBKDF2", false, ["deriveBits"]);
  const masterBits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: enc("one-key-at-a-time-v5-" + srvId), iterations: 200000, hash: "SHA-256" },
    baseMaterial, 256
  );
  const hkdfKey = await crypto.subtle.importKey("raw", masterBits, "HKDF", false, ["deriveKey", "deriveBits"]);

  const authBits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: enc("auth-hash-" + srvId) }, hkdfKey, 256
  );
  const keyC = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: enc("vault-encrypt-c-" + srvId) },
    hkdfKey, { name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]
  );
  const keyI = await deriveIndexKey(await crypto.subtle.exportKey("raw", keyC));
  return { authHashHex: bytesToHex(authBits), keyC, keyI };
}

const encryptAES = async (cryptoKey, dataBytes, originAAD) => {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: enc(originAAD) }, cryptoKey, dataBytes
  );
  return { iv, ct };
};

const decryptAES = (cryptoKey, box, originAAD) => {
  return crypto.subtle.decrypt(
    { name: "AES-GCM", iv: box.iv, additionalData: enc(originAAD) }, cryptoKey, box.ct
  );
};

const computeUrlTag = async (keyICrypto, origin) => {
  const sig = await crypto.subtle.sign("HMAC", keyICrypto, enc(origin));
  return bytesToHex(sig);
};

function generateLocalPassword(length, useSymbols) {
  const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  const symbols = "!@#$%&*_-+=?";
  const alphabet = useSymbols ? letters + symbols : letters;
  const maxValid = Math.floor(0x100000000 / alphabet.length) * alphabet.length;
  let result = "";
  const buf = new Uint32Array(1);
  while (result.length < length) {
    crypto.getRandomValues(buf);
    if (buf[0] < maxValid) result += alphabet[buf[0] % alphabet.length];
  }
  return result;
}

// ==========================================
// 2B. ANTI-PHISHING DETECTOR IN EXTENSION
// ==========================================
function levenshteinDistance(a, b) {
  const m = Array.from({ length: a.length + 1 }, (_, i) => [i]);
  for (let j = 0; j <= b.length; j++) m[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      m[i][j] = Math.min(m[i - 1][j] + 1, m[i][j - 1] + 1, m[i - 1][j - 1] + cost);
    }
  }
  return m[a.length][b.length];
}

function normalizeVisualHost(s) {
  return s.toLowerCase()
    .replace(/^www\./, "")
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/3/g, "e")
    .replace(/4/g, "a")
    .replace(/5/g, "s")
    .replace(/\$/g, "s")
    .replace(/rn/g, "m");
}

function detectPossiblePhishing(u) {
  const host = u.host.toLowerCase().replace(/^www\./, "");

  if (host.includes("xn--")) {
    return { similarTo: "IDN homograph domain", reason: "uses suspicious Punycode encoding" };
  }

  const knownHosts = new Set([...t1.map.S1, ...t1.map.S2]);
  if (knownHosts.has(host)) return null;

  const hostVis = normalizeVisualHost(host);
  const hostBase = hostVis.split(".")[0];

  for (const domRaw of knownHosts) {
    const dom = domRaw.toLowerCase().replace(/^www\./, "");
    const domVis = normalizeVisualHost(dom);
    const domBase = domVis.split(".")[0];

    if (domBase.length >= 4 && hostVis.includes(domBase)) {
      return { similarTo: dom, reason: `contains and mimics "${dom}"` };
    }

    const distBase = levenshteinDistance(hostBase, domBase);
    const maxLen = Math.max(hostBase.length, domBase.length);
    if (maxLen >= 4 && distBase <= 2 && (distBase / maxLen) <= 0.4) {
      return { similarTo: dom, reason: `visually resembles "${dom}"` };
    }
  }

  return null;
}

// ==========================================
// 3. STATUS BANNER, SCROLL, AUTO-LOCK & T1
// ==========================================
function notify(type, html) {
  const box = $("statusBar");
  const cls = (type === "wrn" || type === "err") ? type : "ok";
  box.className = "msg-box " + cls;
  box.innerHTML = html;
}

function scrollToMessages() {
  const el = $("messageSection");
  const r = el.getBoundingClientRect();
  if (r.top < 12 || r.bottom > window.innerHeight - 12) {
    el.scrollIntoView({ behavior: "smooth", block: "center" });
  }
}

function updateT1Map() {
  $("t1MapS1").textContent = servers.S1.authHashHex
    ? (t1.map.S1.size ? Array.from(t1.map.S1).join(", ") : "Empty")
    : "Uninitialized";
  $("t1MapS2").textContent = servers.S2.authHashHex
    ? (t1.map.S2.size ? Array.from(t1.map.S2).join(", ") : "Empty")
    : "Uninitialized";
}

function updateT1Highlight(activeToken = null) {
  ["s1", "s2", "e1", "e2", "e3", "e4"].forEach(k => {
    $("val-" + k).textContent = t1[k];
    $("card-" + k).classList.toggle("active", k === activeToken);
  });
}

function clearSensitiveDisplay() {
  [
    "webUser", "webPass", "codeSite",
    "updUser", "updPass", "updNotes",
    "newPass", "newNotes",
    "codeRead", "codeUpdate", "codeDelete", "codeTrash", "codeSave",
    "bkKey", "bk2FA", "impKey", "imp2FA", "devKey", "dev2FA",
    "inputSeedLogin", "inputHexLogin"
  ].forEach(id => { $(id).value = ""; });
  $("newUser").value = "";
  $("txtDecryptedNote").textContent = "";
  $("boxDecryptedNote").hidden = true;
}

function lockExtension(customMsg = null) {
  const d = currentDev();
  for (const srvId of ["S1", "S2"]) {
    d.keyCRAM[srvId] = null;
    d.keyIRAM[srvId] = null;
    d.session[srvId] = false;
  }
  clearSensitiveDisplay();
  $("urlSelect").value = "";
  extView = "daily";
  renderScreenByState();
  notify(
    "wrn",
    customMsg ||
      `🔒 <strong>Extension locked on ${currentDevId}.</strong> All session keys and plaintext data were wiped from RAM. 👆 Enter your quick PIN to unlock.`
  );
}

// Activity tracking and auto-lock interval
["pointerdown", "keydown", "change"].forEach(ev => {
  document.addEventListener(ev, () => { lastActivityMs = Date.now(); }, { passive: true });
});

setInterval(() => {
  if (autoLockMinutes <= 0) return;
  const d = currentDev();
  if (!d.session.S1 && !d.session.S2) return;

  if (Date.now() - lastActivityMs >= autoLockMinutes * 60 * 1000) {
    lockExtension(
      `⏳ <strong>Auto-locked due to inactivity</strong> (${autoLockMinutes} min idle). All session keys and plaintext data were wiped from RAM. 👆 Enter your quick PIN to unlock.`
    );
  }
}, 5000);

function verifyAndBurn2FA(type, inputVal) {
  const isSrv = type === "s1" || type === "s2";
  const srv = isSrv ? servers[type.toUpperCase()] : null;

  if (srv && srv.lockedOut) {
    notify("err", "🚫 <strong>" + type.toUpperCase() + " locked out</strong> after 3 failed attempts. 👆 Click <em>Reset Demo</em> above.");
    updateT1Highlight(null);
    return false;
  }

  if (inputVal.trim() !== t1[type]) {
    if (srv) {
      srv.failed2FA++;
      if (srv.failed2FA >= 3) {
        srv.lockedOut = true;
        notify("err", "🚫 <strong>" + type.toUpperCase() + " locked out</strong> after 3 wrong 2FA codes.");
        updateT1Highlight(null);
        return false;
      }
      notify("err", "❌ Wrong 2FA code for <strong>" + type.toUpperCase() + "</strong> (Attempt " + srv.failed2FA + " of 3). 👇 Copy the highlighted code below.");
    } else {
      notify("err", "❌ Wrong website 2FA code. 👇 Copy the highlighted code from T1 below.");
    }
    updateT1Highlight(type);
    return false;
  }

  if (srv) srv.failed2FA = 0;
  t1[type] = rnd6();
  updateT1Highlight(null);
  return true;
}

function renderScreenByState() {
  const d = currentDev();
  const s = currentSrv();

  document.querySelectorAll(".devName").forEach(el => el.textContent = currentDevId);
  document.querySelectorAll(".srvName").forEach(el => el.textContent = currentSrvId);

  $("stepSetup").hidden = true;
  $("stepLinkDevice").hidden = true;
  $("stepPinUnlock").hidden = true;
  $("browserSection").hidden = true;
  $("extDailySection").hidden = true;
  $("extConfigSection").hidden = true;

  if (!s.authHashHex) {
    $("stepSetup").hidden = false;
    $("codeSetup").value = "";
    updateSetupSeed();
    updateT1Highlight(currentSrvId.toLowerCase());
    if (currentSrvId === "S1") {
      notify("ok", "👇 Save your 12 words, choose a PIN, and click <strong>Copy</strong> on <strong>2FA S1</strong> below to create your vault.");
    } else {
      notify("wrn", "🆕 <strong>New S2 vault:</strong> generated an independent 12-word phrase for S2. 👇 Copy <strong>2FA S2</strong> below to activate it.");
    }
    return;
  }

  if (d.session[currentSrvId] && d.keyCRAM[currentSrvId]) {
    $("browserSection").hidden = false;
    if (extView === "config") {
      $("extConfigSection").hidden = false;
      renderDeviceList();
      updateT1Highlight(configTab === "security" ? null : currentSrvId.toLowerCase());
    } else {
      updateWebsiteContext();
    }
    return;
  }

  if (d.keyB[currentSrvId] && s.keysA.has(currentDevId)) {
    $("stepPinUnlock").hidden = false;
    $("inputPinUnlock").value = "";
    updateT1Highlight(null);
    notify("wrn", "🔒 Extension locked on <strong>" + currentDevId + "</strong> (RAM cleared). 👆 Enter your quick PIN above to unlock <strong>" + currentSrvId + "</strong>.");
  } else {
    $("stepLinkDevice").hidden = false;
    $("boxPinNewDevice").hidden = Boolean(d.keyB[currentSrvId]) && s.keysA.has(currentDevId);
    $("codeLogin").value = "";
    const revoked = Boolean(d.keyB[currentSrvId]) && !s.keysA.has(currentDevId);
    if (revoked) {
      updateT1Highlight(currentSrvId.toLowerCase());
      notify("err", "🚫 Device revoked on <strong>" + currentSrvId + "</strong>. To link it again, enter the recovery phrase, a new PIN and <strong>2FA " + currentSrvId + "</strong>.");
    } else {
      updateT1Highlight(currentSrvId.toLowerCase());
      notify("ok", "🔑 👆 Enter your recovery phrase for <strong>" + currentSrvId + "</strong> and 👇 copy <strong>2FA " + currentSrvId + "</strong> below.");
    }
  }
}

$("selectDevice").onchange = () => {
  clearSensitiveDisplay();
  currentDevId = $("selectDevice").value;
  extView = "daily";
  last2FAInputId = null;
  renderScreenByState();
};

$("selectServer").onchange = () => {
  clearSensitiveDisplay();
  currentSrvId = $("selectServer").value;
  extView = "daily";
  last2FAInputId = null;
  renderScreenByState();
};

$("btnResetDemo").onclick = () => {
  initGlobalState();
  $("selectDevice").value = "D1";
  $("selectServer").value = "S1";
  $("urlSelect").value = "";
  $("inputPin0").value = "1234";
  $("lblSimDay").textContent = "0";
  $("selAutoLockMin").value = "5";
  autoLockMinutes = 5;
  $("boxExportData").hidden = true;
  $("txtImport").value = "";
  clearSensitiveDisplay();
  updateT1Map();
  renderScreenByState();
  notify("ok", "↻ <strong>Demo reset (all RAM cleared).</strong> 👇 Save your 12 words, pick a PIN, and copy <strong>2FA S1</strong> below.");
};

// ==========================================
// 4. INITIAL SETUP, SEED LOGIN & PIN
// ==========================================
function renderSeedGrid(phrase) {
  const words = phrase.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const grid = $("seedGrid0");
  grid.innerHTML = "";
  words.forEach((w, idx) => {
    const item = document.createElement("div");
    item.className = "seed-word";
    item.innerHTML = `<span>${idx + 1}.</span>${escHtml(w)}`;
    grid.appendChild(item);
  });
}

function updateSetupSeed() {
  const count = +$("selWordCount").value;
  const spec = SEED_LENGTHS[count] || SEED_LENGTHS[12];
  $("lblHexLen").textContent = spec.hexLen;
  const { words, hex } = generateRandomSeed(count);
  $("inputSeed0").value = words;
  $("inputHex0").value = hex;
  renderSeedGrid(words);
}

$("selWordCount").onchange = () => {
  updateSetupSeed();
  notify("ok", "Generated a new " + $("selWordCount").value + "-word phrase for <strong>" + currentSrvId + "</strong>.");
};

$("btnGenSeed").onclick = () => {
  updateSetupSeed();
  notify("ok", "Generated a new random phrase for <strong>" + currentSrvId + "</strong>.");
};

$("inputSeed0").oninput = () => {
  renderSeedGrid($("inputSeed0").value);
  const hex = wordsToExactHex($("inputSeed0").value);
  $("inputHex0").value = hex || "";
  if (hex) $("lblHexLen").textContent = hex.length;
};

$("inputHex0").oninput = () => {
  const words = exactHexToWords($("inputHex0").value);
  $("inputSeed0").value = words || "";
  renderSeedGrid(words || "");
  if (words) $("lblHexLen").textContent = $("inputHex0").value.trim().length;
};

$("btnCopyWords").onclick = async () => {
  const val = $("inputSeed0").value.trim();
  if (!wordsToExactHex(val)) return notify("err", "❌ Current seed words are invalid.");
  try { await navigator.clipboard.writeText(val); } catch (e) {}
  notify("ok", "📋 Seed words for <strong>" + currentSrvId + "</strong> copied to clipboard.");
};

$("btnCopyHex").onclick = async () => {
  const val = $("inputHex0").value.trim().toLowerCase();
  if (!normalizeRootKeyToHex(val)) return notify("err", "❌ Current hexadecimal key is invalid.");
  try { await navigator.clipboard.writeText(val); } catch (e) {}
  notify("ok", "📋 Hex key for <strong>" + currentSrvId + "</strong> copied to clipboard.");
};

async function bindDeviceToServer(devId, srvId, keyCCrypto) {
  const rawC = await crypto.subtle.exportKey("raw", keyCCrypto);
  const rawKeyA = crypto.getRandomValues(new Uint8Array(32));
  const keyACrypto = await crypto.subtle.importKey("raw", rawKeyA, "AES-GCM", false, ["encrypt", "decrypt"]);
  servers[srvId].keysA.set(devId, keyACrypto);
  devices[devId].keyB[srvId] = await encryptAES(keyACrypto, rawC, "bind-" + srvId + "-" + devId);
}

// STEP 0: Create vault
$("btnCreateVault").onclick = async () => {
  const finalHex = normalizeRootKeyToHex($("inputHex0").value) || normalizeRootKeyToHex($("inputSeed0").value);
  const pinVal = $("inputPin0").value.trim();
  if (!finalHex) return notify("err", "❌ Enter a valid 12, 15, 18, or 24-word phrase (or its hex key).");
  if (!/^\d{4,6}$/.test(pinVal)) return notify("err", "❌ Choose a numeric PIN of 4 to 6 digits.");
  if (!verifyAndBurn2FA(currentSrvId.toLowerCase(), $("codeSetup").value)) return;

  const initialEntriesByServer = {
    S1: {
      "https://bank.example": { user: "alex.bank@example.com", pass: "Bank_InitPass_2026!", notes: "ATM PIN: 4821 · Main branch" },
      "https://social.example": { user: "@alex_social", pass: "Social_InitPass_99#", notes: "" }
    },
    S2: {
      "https://corp.example": { user: "alex.corp@company.com", pass: "Corp_SecurePass_E4!", notes: "Internal VPN · IT ext. 402" }
    }
  };

  const s = currentSrv();
  const d = currentDev();
  const { authHashHex, keyC, keyI } = await deriveAllFromRootHex(finalHex, currentSrvId);

  s.authHashHex = authHashHex;
  s.vault.clear();
  s.trash.clear();
  t1.map[currentSrvId].clear();

  for (const [origin, data] of Object.entries(initialEntriesByServer[currentSrvId])) {
    const tag = await computeUrlTag(keyI, origin);
    s.vault.set(tag, { current: await encryptAES(keyC, enc(JSON.stringify(data)), origin) });
    t1.map[currentSrvId].add(new URL(origin).host);
  }

  s.pins.set(currentDevId, { pin: pinVal, failures: 0 });
  await bindDeviceToServer(currentDevId, currentSrvId, keyC);

  d.keyCRAM[currentSrvId] = keyC;
  d.keyIRAM[currentSrvId] = keyI;
  d.session[currentSrvId] = true;
  lastActivityMs = Date.now();

  updateT1Map();
  $("inputSeed0").value = "";
  $("inputHex0").value = "";
  $("codeSetup").value = "";
  $("seedGrid0").innerHTML = "";
  $("urlSelect").value = "";
  renderScreenByState();
  notify("ok", "✅ <strong>Vault " + currentSrvId + " created &amp; active</strong> (seed wiped from screen). 👆 Choose a URL in the browser above to test.");
};

$("selLoginMode").onchange = () => {
  const isWords = $("selLoginMode").value === "words";
  $("boxLoginWords").hidden = !isWords;
  $("boxLoginHex").hidden = isWords;
};

// STEP 1: Link device with seed
$("btnLinkDevice").onclick = async () => {
  const d = currentDev();
  const s = currentSrv();
  const rawInput = $("selLoginMode").value === "words" ? $("inputSeedLogin").value : $("inputHexLogin").value;
  const normalizedHex = normalizeRootKeyToHex(rawInput);

  if (!normalizedHex) {
    return notify("err", "❌ Enter a valid 12/15/18/24-word seed phrase or hexadecimal key.");
  }

  const derived = await deriveAllFromRootHex(normalizedHex, currentSrvId);
  if (derived.authHashHex !== s.authHashHex) {
    return notify("err", "❌ Phrase does not match the vault on <strong>" + currentSrvId + "</strong>.");
  }
  const needsBinding = !d.keyB[currentSrvId] || !s.keysA.has(currentDevId);
  const newPin = $("inputPinNewDevice").value.trim();
  if (needsBinding && !/^\d{4,6}$/.test(newPin)) return notify("err", "❌ Choose a 4–6 digit PIN for " + currentDevId + ".");
  if (!verifyAndBurn2FA(currentSrvId.toLowerCase(), $("codeLogin").value)) return;

  if (needsBinding) {
    s.pins.set(currentDevId, { pin: newPin, failures: 0 });
    await bindDeviceToServer(currentDevId, currentSrvId, derived.keyC);
  }

  const keyA = s.keysA.get(currentDevId);
  if (!keyA) {
    return notify("err", "🚫 <strong>Access denied:</strong> " + currentDevId + " was revoked on " + currentSrvId + ".");
  }

  const rawC = await decryptAES(keyA, d.keyB[currentSrvId], "bind-" + currentSrvId + "-" + currentDevId);
  d.keyCRAM[currentSrvId] = await crypto.subtle.importKey("raw", rawC, "AES-GCM", false, ["encrypt", "decrypt"]);
  d.keyIRAM[currentSrvId] = await deriveIndexKey(rawC);
  d.session[currentSrvId] = true;
  lastActivityMs = Date.now();

  $("inputSeedLogin").value = "";
  $("inputHexLogin").value = "";
  $("codeLogin").value = "";
  $("urlSelect").value = "";
  renderScreenByState();
  notify("ok", "✅ <strong>" + currentDevId + " linked to " + currentSrvId + "</strong> (seed wiped from screen). 👆 Choose a URL in the browser above.");
};

// MANUAL LOCK
$("btnLockExt").onclick = () => lockExtension();

// QUICK PIN UNLOCK
$("btnUnlockPin").onclick = async () => {
  const d = currentDev();
  const s = currentSrv();
  const enteredPin = $("inputPinUnlock").value.trim();

  const rec = s.pins.get(currentDevId);
  if (!rec || enteredPin !== rec.pin) {
    $("inputPinUnlock").value = "";
    if (rec && ++rec.failures < 3) {
      return notify("err", "❌ Incorrect PIN (Attempt " + rec.failures + " of 3).");
    }
    d.keyB[currentSrvId] = null;
    s.keysA.delete(currentDevId);
    s.pins.delete(currentDevId);
    for (const srvId of ["S1", "S2"]) {
      d.keyCRAM[srvId] = null;
      d.keyIRAM[srvId] = null;
      d.session[srvId] = false;
    }
    clearSensitiveDisplay();
    renderScreenByState();
    return notify("err", "🚫 <strong>" + currentSrvId + " wiped PIN &amp; device binding</strong> after 3 failures. Use your seed phrase + 2FA to re-link.");
  }
  rec.failures = 0;

  if (!s.keysA.has(currentDevId)) {
    d.keyB[currentSrvId] = null;
    renderScreenByState();
    return notify("err", "🚫 Device revoked on " + currentSrvId + ".");
  }

  for (const srvId of ["S1", "S2"]) {
    const keyA = servers[srvId].keysA.get(currentDevId);
    const pinSrv = servers[srvId].pins.get(currentDevId);
    if (keyA && d.keyB[srvId] && (!pinSrv || pinSrv.pin === enteredPin)) {
      const rawC = await decryptAES(keyA, d.keyB[srvId], "bind-" + srvId + "-" + currentDevId);
      d.keyCRAM[srvId] = await crypto.subtle.importKey("raw", rawC, "AES-GCM", false, ["encrypt", "decrypt"]);
      d.keyIRAM[srvId] = await deriveIndexKey(rawC);
      d.session[srvId] = true;
    }
  }

  lastActivityMs = Date.now();
  $("inputPinUnlock").value = "";
  $("urlSelect").value = "";
  renderScreenByState();
  notify("ok", "✅ <strong>Vault unlocked.</strong> 👆 Choose a URL in the browser above (or open 🧩 Extension).");
};

$("btnGoFullLogin").onclick = () => {
  currentDev().keyB[currentSrvId] = null;
  renderScreenByState();
};

// ==========================================
// 5. EXTENSION TOGGLE & SETTINGS
// ==========================================
$("btnToggleExt").onclick = async () => {
  if (!$("extConfigSection").hidden) {
    $("extConfigSection").hidden = true;
    extView = "daily";
    await updateWebsiteContext();
    return;
  }

  const isHidden = $("extDailySection").hidden;
  if (isHidden) {
    if ($("urlSelect").value) {
      await updateWebsiteContext();
    } else {
      $("extDailySection").hidden = false;
      $("extNoUrlPanel").hidden = false;
      $("extPhishingPanel").hidden = true;
      $("extExistingPanel").hidden = true;
      $("extNewPanel").hidden = true;
      updateT1Highlight(null);
      notify("ok", "🧩 Extension opened. 👆 Choose a URL above or open <em>Settings</em>.");
    }
  } else {
    $("extDailySection").hidden = true;
    updateT1Highlight(null);
    notify("ok", "Extension minimized. 👆 Click <strong>🧩 Extension</strong> above anytime to reopen.");
  }
};

$("btnOpenConfig").onclick = () => {
  extView = "config";
  $("extDailySection").hidden = true;
  $("extConfigSection").hidden = false;
  renderDeviceList();
  updateT1Highlight(configTab === "security" ? null : currentSrvId.toLowerCase());
  notify("ok", "⚙️ Settings panel for <strong>" + currentSrvId + "</strong>.");
};

$("btnCloseConfig").onclick = () => {
  extView = "daily";
  $("extConfigSection").hidden = true;
  if ($("urlSelect").value) {
    updateWebsiteContext();
  } else {
    $("extDailySection").hidden = false;
    $("extNoUrlPanel").hidden = false;
    $("extPhishingPanel").hidden = true;
    $("extExistingPanel").hidden = true;
    $("extNewPanel").hidden = true;
    updateT1Highlight(null);
    notify("ok", "👆 Choose a URL above to test.");
  }
};

function switchConfigTab(tab) {
  configTab = tab;
  const map = {
    backup: ["tabCfgBackup", "panelCfgBackup"],
    devices: ["tabCfgDevices", "panelCfgDevices"],
    security: ["tabCfgSecurity", "panelCfgSecurity"]
  };
  for (const [m, [b, p]] of Object.entries(map)) {
    $(b).className = m === tab ? "" : "inactive";
    $(p).hidden = m !== tab;
  }
  if (tab === "devices") renderDeviceList();
  updateT1Highlight(tab === "security" ? null : currentSrvId.toLowerCase());
}

$("tabCfgBackup").onclick = () => switchConfigTab("backup");
$("tabCfgDevices").onclick = () => switchConfigTab("devices");
$("tabCfgSecurity").onclick = () => switchConfigTab("security");

// ==========================================
// 6. DAILY WORKFLOW + ANTI-PHISHING + NOTES
// ==========================================
async function updateWebsiteContext() {
  const rawUrl = $("urlSelect").value;
  clearSensitiveDisplay();
  $("chkConfirmNewUrl").checked = false;
  $("detExistingActions").open = false;

  $("extNoUrlPanel").hidden = true;
  $("extPhishingPanel").hidden = true;
  $("extExistingPanel").hidden = true;
  $("extNewPanel").hidden = true;

  if (!rawUrl) {
    $("siteHostBadge").textContent = "No site";
    $("webLoginBox").hidden = true;
    $("extDailySection").hidden = true;
    updateT1Highlight(null);
    notify("ok", "👆 Choose a URL in the browser above to test (or open <strong>🧩 Extension</strong>).");
    return;
  }

  const u = new URL(rawUrl);
  $("siteHostBadge").textContent = u.host;
  $("lblNewHost").textContent = u.host;

  // 1. Strict block for unencrypted HTTP
  if (u.protocol !== "https:") {
    $("webLoginBox").hidden = true;
    $("extDailySection").hidden = true;
    updateT1Highlight(null);
    notify("err", "🚨 <strong>Unencrypted HTTP site (" + escHtml(u.host) + "):</strong> blocked for security. The extension never releases or saves keys here. 👆 Choose an HTTPS URL above.");
    return;
  }

  const siteMap = {
    "https://bank.example": { label: "Site 2FA E1 (Bank)", type: "e1" },
    "https://social.example": { label: "Site 2FA E2 (Social)", type: "e2" },
    "https://mail.example": { label: "Site 2FA E3 (Mail)", type: "e3" },
    "https://corp.example": { label: "Site 2FA E4 (Corp)", type: "e4" }
  };

  const d = currentDev();
  const s = currentSrv();
  const keyI = d.keyIRAM[currentSrvId];

  // 2. Check exact match in current vault
  let entry = null;
  let tag = null;
  if (keyI) {
    tag = await computeUrlTag(keyI, u.origin);
    entry = s.vault.get(tag);
  }

  // 3. If not found, run anti-phishing similarity check before offering to save
  const phishing = entry ? null : detectPossiblePhishing(u);

  if (phishing) {
    $("webLoginBox").hidden = false;
    $("labelSite2FA").childNodes[0].textContent = "Site 2FA (⚠️ Suspicious site)";
    $("btnSiteSignIn").dataset.type2fa = "phishing";

    $("extDailySection").hidden = false;
    $("extPhishingPanel").hidden = false;
    $("txtPhishingDetail").innerHTML =
      `Domain <strong>${escHtml(u.host)}</strong> ${escHtml(phishing.reason)}.<br>Saving and autofill are blocked; no credentials or 2FA codes will be released.`;
    updateT1Highlight(null);
    notify("err", `🚨 <strong>POSSIBLE PHISHING DETECTED:</strong> <em>${escHtml(u.host)}</em> ${escHtml(phishing.reason)}. Saving and 2FA are blocked.`);
    return;
  }

  const infoE = siteMap[u.origin] || { label: "Site 2FA Code", type: "unknown" };
  $("labelSite2FA").childNodes[0].textContent = infoE.label;
  $("btnSiteSignIn").dataset.type2fa = infoE.type;
  $("webLoginBox").hidden = false;

  if (keyI) {
    $("extDailySection").hidden = false;

    if (entry) {
      $("extExistingPanel").hidden = false;
      $("boxPreviousPass").hidden = !entry.previous;
      $("updPass").value = generateLocalPassword(+$("updLen").value, $("updSym").value === "1");
      last2FAInputId = "codeRead";
      updateT1Highlight(currentSrvId.toLowerCase());
      notify("ok", "✅ Verified site (<strong>" + escHtml(u.host) + "</strong>) on <strong>" + currentSrvId + "</strong>. 👇 Copy <strong>2FA " + currentSrvId + "</strong> below and click 👆 <em>Autofill</em>.");
    } else {
      $("extNewPanel").hidden = false;
      $("boxTrashExists").hidden = !s.trash.has(tag);
      $("newUser").value = "alex.user@example.com";
      $("newPass").value = generateLocalPassword(+$("newLen").value, $("newSym").value === "1");
      last2FAInputId = "codeSave";
      updateT1Highlight(currentSrvId.toLowerCase());
      const inOtherSrv = (currentSrvId === "S1" && t1.map.S2.has(u.host)) || (currentSrvId === "S2" && t1.map.S1.has(u.host));
      if (inOtherSrv) {
        const other = currentSrvId === "S1" ? "S2" : "S1";
        notify("wrn", "⚠️ No account for <strong>" + escHtml(u.host) + "</strong> on <strong>" + currentSrvId + "</strong>, but it exists on <strong>" + other + "</strong> (👆 switch server above).");
      } else {
        notify("wrn", "⚠️ <strong>New URL (" + escHtml(u.host) + "):</strong> 👆 verify the address, check confirmation, and 👇 copy <strong>2FA " + currentSrvId + "</strong> below.");
      }
    }
  }
}

$("newLen").oninput = () => { $("lblNewLen").textContent = $("newLen").value; };
$("updLen").oninput = () => { $("lblUpdLen").textContent = $("updLen").value; };

$("btnGenPass").onclick = () => {
  $("newPass").value = generateLocalPassword(+$("newLen").value, $("newSym").value === "1");
};
$("btnGenUpdPass").onclick = () => {
  $("updPass").value = generateLocalPassword(+$("updLen").value, $("updSym").value === "1");
};

async function currentSite() {
  const u = new URL($("urlSelect").value);
  if (u.protocol !== "https:") {
    notify("err", "🚨 Blocked: unencrypted HTTP address.");
    return null;
  }
  return { u, tag: await computeUrlTag(currentDev().keyIRAM[currentSrvId], u.origin) };
}

const openBox = async (box, origin) => JSON.parse(dec(await decryptAES(currentDev().keyCRAM[currentSrvId], box, origin)));

// AUTOFILL (Notes remain extension-only)
$("btnFillSite").onclick = async () => {
  const x = await currentSite(); if (!x) return;
  const e = currentSrv().vault.get(x.tag);
  if (!e) return notify("err", "❌ No entry for " + escHtml(x.u.host) + " on " + currentSrvId + ".");
  if (!verifyAndBurn2FA(currentSrvId.toLowerCase(), $("codeRead").value)) return;
  $("codeRead").value = "";

  try {
    const data = await openBox(e.current, x.u.origin);
    $("webUser").value = data.user;
    $("webPass").value = data.pass;
    $("updUser").value = data.user;
    $("updNotes").value = data.notes || "";

    const hasNotes = Boolean(data.notes && data.notes.trim());
    if (hasNotes) {
      $("txtDecryptedNote").textContent = data.notes;
      $("boxDecryptedNote").hidden = false;
      $("extDailySection").hidden = false;
    } else {
      $("txtDecryptedNote").textContent = "";
      $("boxDecryptedNote").hidden = true;
      $("extDailySection").hidden = true;
    }

    const typeE = $("btnSiteSignIn").dataset.type2fa;
    updateT1Highlight(typeE);
    const noteHint = hasNotes ? " 📝 Your private note is visible inside the extension above (never sent to the site)." : "";
    notify("ok", "✅ <strong>Credentials delivered to browser.</strong>" + noteHint + "<br>👇 Copy <strong>" + typeE.toUpperCase() + "</strong> below to sign in on <strong>" + escHtml(x.u.host) + "</strong>.");
  } catch (err) {
    notify("err", "🚨 ALERT: domain mismatch with encrypted AAD.");
  }
};

// SAVE NEW ENTRY (ANTI-PHISHING + CONFIRMATION + NOTES)
$("btnSaveEntry").onclick = async () => {
  const x = await currentSite(); if (!x) return;
  const phishing = detectPossiblePhishing(x.u);
  if (phishing) {
    return notify("err", `🚨 Blocked due to suspected phishing (${escHtml(phishing.reason)}).`);
  }
  if (!$("chkConfirmNewUrl").checked) {
    return notify("wrn", "⚠️ 👆 Check the confirmation box verifying that <strong>" + escHtml(x.u.host) + "</strong> is legitimate.");
  }
  const user = $("newUser").value.trim();
  const pass = $("newPass").value;
  const notes = $("newNotes").value.trim();
  if (!user || pass.length < 8) return notify("err", "❌ Enter a username and a password of at least 8 characters.");
  if (!verifyAndBurn2FA(currentSrvId.toLowerCase(), $("codeSave").value)) return;

  const box = await encryptAES(currentDev().keyCRAM[currentSrvId], enc(JSON.stringify({ user, pass, notes })), x.u.origin);
  currentSrv().vault.set(x.tag, { current: box });
  t1.map[currentSrvId].add(x.u.host);
  updateT1Map();

  $("codeSave").value = "";
  $("newNotes").value = "";
  $("webUser").value = user;
  $("webPass").value = pass;
  $("updUser").value = user;
  $("updNotes").value = notes;
  $("extDailySection").hidden = true;

  const typeE = $("btnSiteSignIn").dataset.type2fa;
  updateT1Highlight(typeE && typeE.startsWith("e") ? typeE : null);
  notify("ok", "✅ <strong>Saved to " + currentSrvId + " &amp; filled above.</strong> 👇 Copy <strong>" + typeE.toUpperCase() + "</strong> below to sign in on <strong>" + escHtml(x.u.host) + "</strong>.");
};

// UPDATE EXISTING ENTRY (INCLUDES NOTES)
$("btnUpdateEntry").onclick = async () => {
  const x = await currentSite(); if (!x) return;
  const s = currentSrv();
  const e = s.vault.get(x.tag);
  if (!e) return;

  const user = $("updUser").value.trim();
  const pass = $("updPass").value;
  const notes = $("updNotes").value.trim();
  if (!user || pass.length < 8) return notify("err", "❌ Enter a username and a password of at least 8 characters.");
  if (!verifyAndBurn2FA(currentSrvId.toLowerCase(), $("codeUpdate").value)) return;

  const newBox = await encryptAES(currentDev().keyCRAM[currentSrvId], enc(JSON.stringify({ user, pass, notes })), x.u.origin);
  s.vault.set(x.tag, {
    current: newBox,
    previous: e.current,
    previousDate: currentDay
  });

  $("codeUpdate").value = "";
  $("webUser").value = user;
  $("webPass").value = pass;
  $("txtDecryptedNote").textContent = notes;
  $("boxDecryptedNote").hidden = !notes;
  $("extDailySection").hidden = !notes;

  const typeE = $("btnSiteSignIn").dataset.type2fa;
  updateT1Highlight(typeE);
  notify("ok", "✅ <strong>Entry updated</strong> (previous version kept for 30 days). 👇 Copy <strong>" + typeE.toUpperCase() + "</strong> below to test signing in.");
};

// REVERT TO PREVIOUS PASSWORD (30 DAYS)
$("btnRestorePrevious").onclick = async () => {
  const x = await currentSite(); if (!x) return;
  const s = currentSrv();
  const e = s.vault.get(x.tag);
  if (!e || !e.previous) return notify("err", "❌ No previous password stored.");
  if (!verifyAndBurn2FA(currentSrvId.toLowerCase(), $("codeDelete").value)) return;

  s.vault.set(x.tag, { current: e.previous, previous: e.current, previousDate: currentDay });
  await updateWebsiteContext();
  notify("ok", "↩️ Reverted to previous version on <strong>" + currentSrvId + "</strong>. 👇 Copy <strong>2FA " + currentSrvId + "</strong> to autofill.");
};

// MOVE ENTRY TO TRASH
$("btnDeleteEntry").onclick = async () => {
  const x = await currentSite(); if (!x) return;
  const s = currentSrv();
  const e = s.vault.get(x.tag);
  if (!e) return;
  if (!verifyAndBurn2FA(currentSrvId.toLowerCase(), $("codeDelete").value)) return;

  s.trash.set(x.tag, { box: e, deletedDate: currentDay });
  s.vault.delete(x.tag);
  t1.map[currentSrvId].delete(x.u.host);
  updateT1Map();
  await updateWebsiteContext();
  notify("wrn", "🗑️ Account moved to trash on <strong>" + currentSrvId + "</strong> (purges after 30 days).");
};

// RESTORE FROM TRASH
$("btnRestoreTrash").onclick = async () => {
  const x = await currentSite(); if (!x) return;
  const s = currentSrv();
  const b = s.trash.get(x.tag);
  if (!b) return;
  if (!verifyAndBurn2FA(currentSrvId.toLowerCase(), $("codeTrash").value)) return;

  s.vault.set(x.tag, b.box);
  s.trash.delete(x.tag);
  t1.map[currentSrvId].add(x.u.host);
  updateT1Map();
  await updateWebsiteContext();
  notify("ok", "✅ Account restored from trash on <strong>" + currentSrvId + "</strong>. 👇 Copy <strong>2FA " + currentSrvId + "</strong> to autofill.");
};

// SIGN IN ON EXTERNAL WEBSITE
$("btnSiteSignIn").onclick = () => {
  const type = $("btnSiteSignIn").dataset.type2fa;
  const host = $("urlSelect").value ? new URL($("urlSelect").value).host : "";

  if (type === "phishing") {
    $("codeSite").value = "";
    return notify("err", `🚨 <strong>PHISHING ATTACK PREVENTED!</strong> <em>${escHtml(host)}</em> is a fake site: never submit a real 2FA code here or an attacker will hijack your session live.`);
  }
  if (type === "unknown") {
    return notify("err", "❌ Site has no 2FA token registered on T1.");
  }

  if (!$("webPass").value) return notify("err", "❌ 👆 First autofill or save credentials using <strong>🧩 Extension</strong>.");
  if (!verifyAndBurn2FA(type, $("codeSite").value)) return;

  clearSensitiveDisplay();
  $("extDailySection").hidden = true;
  updateT1Highlight(null);
  notify("ok", "🎉 <strong>Signed in to " + escHtml(host) + "!</strong> Cleartext fields &amp; notes were cleared from screen. 👆 Pick another URL above to keep testing.");
};

// ==========================================
// 7. SETTINGS (BACKUP, DEVICES, PIN, AUTO-LOCK, 30 DAYS)
// ==========================================
async function verifySeedField(fieldId) {
  const normHex = normalizeRootKeyToHex($(fieldId).value);
  if (normHex && (await deriveAllFromRootHex(normHex, currentSrvId)).authHashHex === currentSrv().authHashHex) return true;
  notify("err", "❌ Incorrect seed phrase or hex key for <strong>" + currentSrvId + "</strong>.");
  return false;
}

const serializeBox = p => p ? { iv: bytesToHex(p.iv), ct: bytesToHex(p.ct) } : null;
const deserializeBox = obj => obj ? { iv: hexToBytes(obj.iv), ct: hexToBytes(obj.ct) } : undefined;

$("btnExportBackup").onclick = async () => {
  if (!await verifySeedField("bkKey")) return;
  if (!verifyAndBurn2FA(currentSrvId.toLowerCase(), $("bk2FA").value)) return;
  $("bk2FA").value = $("bkKey").value = "";

  const s = currentSrv();
  const encryptedVault = [];
  for (const [tag, box] of s.vault.entries()) {
    encryptedVault.push({ tag, current: serializeBox(box.current), previous: serializeBox(box.previous) });
  }
  const encryptedTrash = [];
  for (const [tag, item] of s.trash.entries()) {
    encryptedTrash.push({ tag, current: serializeBox(item.box.current), previous: serializeBox(item.box.previous) });
  }

  $("txtBackup").value = JSON.stringify({ format: "OneKeyAtATime-v5", server: currentSrvId, day: currentDay, encryptedVault, encryptedTrash }, null, 2);
  $("boxExportData").hidden = false;
  notify("ok", "✅ Encrypted backup exported for <strong>" + currentSrvId + "</strong>.");
};

$("btnImportBackup").onclick = async () => {
  let parsed;
  try {
    parsed = JSON.parse($("txtImport").value.trim());
    if (!Array.isArray(parsed.encryptedVault)) throw new Error();
  } catch (e) { return notify("err", "❌ Invalid JSON."); }

  if (!await verifySeedField("impKey")) return;
  if (!verifyAndBurn2FA(currentSrvId.toLowerCase(), $("imp2FA").value)) return;
  $("imp2FA").value = $("impKey").value = "";

  const s = currentSrv();
  const readItem = it => ({
    current: deserializeBox(it.current),
    previous: deserializeBox(it.previous),
    previousDate: currentDay
  });

  for (const item of parsed.encryptedVault) {
    const existing = s.vault.get(item.tag), incoming = readItem(item);
    if (existing) {
      const same = existing.current && incoming.current && bytesToHex(existing.current.ct) === bytesToHex(incoming.current.ct);
      if (!same && existing.current) incoming.previous = existing.current;
      incoming.current = incoming.current || existing.current;
    }
    s.vault.set(item.tag, incoming);
  }
  for (const item of parsed.encryptedTrash || []) {
    if (!s.vault.has(item.tag) && !s.trash.has(item.tag)) {
      s.trash.set(item.tag, { box: readItem(item), deletedDate: currentDay });
    }
  }
  $("txtImport").value = "";
  notify("ok", "✅ Backup imported into <strong>" + currentSrvId + "</strong> (" + s.vault.size + " entries).");
};

function renderDeviceList() {
  const container = $("deviceList");
  const s = currentSrv();
  container.innerHTML = "";
  for (const [id, info] of Object.entries(devices)) {
    const hasKeyA = s.keysA.has(id);
    const wasRevoked = !hasKeyA && Boolean(info.keyB[currentSrvId]);
    const statusHtml = hasKeyA
      ? '<span class="badge ok">Active on ' + currentSrvId + '</span>'
      : (wasRevoked ? '<span class="badge rev">Revoked on ' + currentSrvId + '</span>' : '<span class="badge">Unlinked</span>');
    const div = document.createElement("div");
    div.className = "dev-card";
    div.innerHTML = `<div><strong>${escHtml(info.name)}</strong> ${id === currentDevId ? "(Current)" : ""}<br>${statusHtml}</div>`;
    if (hasKeyA && id !== currentDevId) {
      const btnRev = document.createElement("button");
      btnRev.className = "danger";
      btnRev.style.width = "auto";
      btnRev.style.marginTop = "0";
      btnRev.style.padding = "6px 10px";
      btnRev.style.minHeight = "34px";
      btnRev.textContent = "Revoke " + id;
      btnRev.onclick = () => revokeDevice(id);
      div.appendChild(btnRev);
    }
    container.appendChild(div);
  }
}

async function revokeDevice(targetId) {
  if (!await verifySeedField("devKey")) return;
  if (!verifyAndBurn2FA(currentSrvId.toLowerCase(), $("dev2FA").value)) return;
  $("dev2FA").value = $("devKey").value = "";
  const s = currentSrv();
  s.keysA.delete(targetId);
  s.pins.delete(targetId);
  devices[targetId].session[currentSrvId] = false;
  devices[targetId].keyCRAM[currentSrvId] = null;
  devices[targetId].keyIRAM[currentSrvId] = null;
  renderDeviceList();
  notify("wrn", "🚫 Device <strong>" + targetId + "</strong> revoked on <strong>" + currentSrvId + "</strong> (RAM keys cleared).");
}

$("btnChangePin").onclick = () => {
  const newPin = $("newPinInput").value.trim();
  if (!/^\d{4,6}$/.test(newPin)) return notify("err", "❌ PIN must be 4 to 6 digits.");
  currentSrv().pins.set(currentDevId, { pin: newPin, failures: 0 });
  $("newPinInput").value = "";
  notify("ok", "✅ Quick PIN updated for <strong>" + currentDevId + "</strong> on <strong>" + currentSrvId + "</strong>.");
};

$("selAutoLockMin").onchange = () => {
  autoLockMinutes = +$("selAutoLockMin").value;
  lastActivityMs = Date.now();
  const txt = autoLockMinutes === 0
    ? "Inactivity auto-lock <strong>disabled</strong>."
    : `Inactivity auto-lock set to <strong>${autoLockMinutes} minute(s)</strong>.`;
  notify("ok", "⏱️ " + txt);
};

$("btnSimulateIdle").onclick = () => {
  const mins = autoLockMinutes > 0 ? autoLockMinutes : 5;
  lockExtension(
    `⏳ <strong>Inactivity simulation (${mins} min idle):</strong> all session keys and plaintext data were wiped from RAM. 👆 Enter your quick PIN to unlock.`
  );
};

$("btnSimulate30Days").onclick = () => {
  currentDay += 30;
  $("lblSimDay").textContent = currentDay;
  let purgedTrash = 0, purgedHistory = 0;

  for (const srv of Object.values(servers)) {
    for (const [tag, item] of srv.trash.entries()) {
      if (currentDay - item.deletedDate >= 30) {
        srv.trash.delete(tag);
        purgedTrash++;
      }
    }
    for (const box of srv.vault.values()) {
      if (box.previous && (currentDay - (box.previousDate || 0) >= 30)) {
        delete box.previous;
        purgedHistory++;
      }
    }
  }
  notify("ok", "⏩ Advanced simulation to <strong>day " + currentDay + "</strong>. Purged: " + purgedTrash + " trashed item(s) and " + purgedHistory + " old password(s).");
};

// ==========================================
// 8. OFFLINE TOKEN T1
// ==========================================
$("urlSelect").onchange = updateWebsiteContext;

["codeRead", "codeUpdate", "codeDelete", "codeSave", "codeTrash", "bk2FA", "imp2FA", "dev2FA"].forEach(id => {
  $(id).addEventListener("focus", () => { last2FAInputId = id; });
});

$("detExistingActions").addEventListener("toggle", () => {
  last2FAInputId = $("detExistingActions").open ? "codeUpdate" : "codeRead";
});

function copyButtonFeedback(btn) {
  const prev = btn.textContent;
  btn.textContent = "Copied ✓";
  setTimeout(() => { btn.textContent = prev; }, 900);
}

async function copyToClipboard(text) {
  try { await navigator.clipboard.writeText(text); } catch (e) {}
}

async function copyServer2FA(targetSrvId, btn) {
  const code = t1[targetSrvId.toLowerCase()];
  await copyToClipboard(code);
  copyButtonFeedback(btn);
  updateT1Highlight(null);

  if (targetSrvId !== currentSrvId) {
    notify("wrn", "📋 Copied <strong>2FA " + targetSrvId + "</strong>. (👆 Server selected above is <strong>" + currentSrvId + "</strong>).");
    scrollToMessages();
    return;
  }

  let actionHint = "Pasted above.";
  if (!currentSrv().authHashHex) {
    $("codeSetup").value = code;
    actionHint = "👆 Code pasted. Click <strong>Create Vault &amp; Activate " + targetSrvId + "</strong>.";
  } else if (!currentDev().session[currentSrvId]) {
    if (!$("stepLinkDevice").hidden) {
      $("codeLogin").value = code;
      actionHint = "👆 Code pasted. Click <strong>Link &amp; Unlock</strong>.";
    }
  } else if (extView === "config") {
    if (configTab === "backup") {
      const target = $("txtImport").value.trim() ? "imp2FA" : "bk2FA";
      $(target).value = code;
      actionHint = "👆 Code pasted in Settings.";
    } else if (configTab === "devices") {
      $("dev2FA").value = code;
      actionHint = "👆 Code pasted. You can now revoke a device.";
    }
  } else if (!$("extExistingPanel").hidden) {
    const target = (last2FAInputId === "codeUpdate" || last2FAInputId === "codeDelete")
      ? last2FAInputId
      : ($("detExistingActions").open ? "codeUpdate" : "codeRead");
    $(target).value = code;
    actionHint = target === "codeRead"
      ? "👆 Code pasted. Click <strong>Autofill on This Site</strong>."
      : "👆 Code pasted in the extension.";
  } else if (!$("extNewPanel").hidden) {
    const target = last2FAInputId === "codeTrash" ? "codeTrash" : "codeSave";
    $(target).value = code;
    actionHint = "👆 Code pasted. Check the confirmation box and click <strong>Save to " + targetSrvId + "</strong>.";
  }

  notify("ok", "📋 Simulation: <strong>2FA " + targetSrvId + "</strong> copied from T1.<br>" + actionHint);
  scrollToMessages();
}

$("btnCopyS1").onclick = () => copyServer2FA("S1", $("btnCopyS1"));
$("btnCopyS2").onclick = () => copyServer2FA("S2", $("btnCopyS2"));

["e1", "e2", "e3", "e4"].forEach(k => {
  const btn = $("btnCopy" + k.toUpperCase());
  btn.onclick = async () => {
    const code = t1[k];
    await copyToClipboard(code);
    copyButtonFeedback(btn);
    updateT1Highlight(null);

    if (!$("browserSection").hidden && !$("webLoginBox").hidden) {
      if ($("btnSiteSignIn").dataset.type2fa === "phishing") {
        $("codeSite").value = code;
        notify("err", "⚠️ You pasted <strong>" + k.toUpperCase() + "</strong> on a suspected phishing site. 👆 Try clicking <em>Sign In</em> to see the block (or pick another URL).");
      } else {
        $("codeSite").value = code;
        notify("ok", "📋 Simulation: code <strong>" + k.toUpperCase() + "</strong> copied &amp; pasted into the site.<br>👆 Click <strong>Sign In to Website</strong>.");
      }
    } else {
      notify("ok", "📋 Code <strong>" + k.toUpperCase() + "</strong> copied to clipboard.");
    }
    scrollToMessages();
  };
});

// Initialize
renderScreenByState();
updateT1Map();
if (!window.crypto.subtle) notify("err", "⚠️ Open this page over HTTPS or localhost to enable the Web Crypto API.");
