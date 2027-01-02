# One Key at a Time — Protocol Specification & Pseudocode (v1.0.1)

> **Note:** This document is the functional and cryptographic specification for the **One Key at a Time** protocol, aligned with the live interactive prototype at [https://kiontex.github.io](https://kiontex.github.io) (`index.html`, `app.js`, `seed.js`, and `wordlist-en.js`). If any other document conflicts with these rules, this specification takes precedence.

---

## 1. System Actors

| Actor | Role & Scope | What It Stores | What It NEVER Knows / Stores |
| :--- | :--- | :--- | :--- |
| **`T1`** (Offline Token) | Air-gapped hardware/offline device. Authorizes sensitive operations out-of-band via single-use 6-digit codes (`2FA S1`, `2FA S2`, `2FA E1..E4`). | TOTP/2FA secrets for vault servers (`S1`, `S2`) and external services (`E1..E4`). In the prototype, also displays the registered host map (`S1`, `S2`) used locally for anti-phishing checks. | Has no internet connection and never stores vault passwords or private notes. |
| **`S1`, `S2`** (Blind Vault Servers) | Isolated remote storage contexts (e.g., `S1` Personal, `S2` Work). Share zero data with each other. | Verifier `authHashHex`, 2FA state & lockout counter (`3` strikes), per-device `Key A`, per-device quick-PIN verifier/attempt counter, and encrypted `vault` + `trash` (30-day retention). | Never sees seed phrases, `Key C`, `Key B`, plaintext URLs/origins, usernames, passwords, or private notes. |
| **`D1`, `D2`** (Online Devices / Extension) | Browser extension / daily-use client. | Persistent storage: only `Key B` (`Key C` encrypted with `Key A`). Active RAM (only while unlocked): `Key C` and `Key I`. | Retains no `Key C`, `Key I`, or cleartext credentials/notes once locked. |
| **`E1..E4`** (External Services) | Third-party websites where the user signs in (e.g., Bank, Social, Mail, Corp). | Their own account credentials and independent second factor (`2FA EN`). | Has no access to the vault or to other services. |

---

## 2. Core Security Rules

1. **Zero-knowledge server:** `S1` and `S2` never receive seed phrases, root entropy, `Key C`, `Key B`, plaintext domains, usernames, passwords, or private notes.
2. **One key at a time (minimal RAM exposure):** The extension never decrypts the entire vault into memory at once. Every valid `2FA S1` / `2FA S2` code is burned immediately upon use and authorizes **a single operation on a single entry** (or one administrative action).
3. **Strict transport & anti-phishing defense:**
   - Unencrypted `http://` pages are blocked from reading or saving credentials.
   - Unrecognized domains undergo Punycode, visual homoglyph, brand-substring, and Levenshtein similarity checks before offering to save or accepting 2FA.
   - Saving a new legitimate domain requires explicit user confirmation via checkbox after inspecting the browser URL.
4. **Immediate memory wipe (RAM & DOM):** Locking the extension—manually, via inactivity timeout, or after 3 failed PIN attempts—immediately sets `Key C` and `Key I` to `null`, closes sessions, and clears all cleartext inputs and decrypted notes from the screen.
5. **Cryptographic isolation:** `S1` and `S2` derive completely independent keys from separate seed phrases; `D1` and `D2` maintain independent `Key A ↔ Key B` bindings so any device can be revoked individually.
6. **Brute-force protection:** `3` consecutive wrong PIN attempts wipe `Key B` on the device and delete `Key A` + PIN state on the server. `3` consecutive wrong `2FA S1` / `2FA S2` codes lock out that server (`lockedOut = true`).

---

## 3. Cryptographic Primitives & Key Derivation

All client-side cryptography runs on the native **Web Crypto API**:

1. **Root Entropy (BIP-39 Words / Hexadecimal):**
   - English 2048-word BIP-39 list (`wordlist-en.js`, `BIP39_EN`) supporting **12, 15, 18, or 24 words**, mapped 1:1 with exact **32, 40, 48, or 64 hex characters** (128 to 256 bits) in `seed.js`.
   - `seed.js` applies and verifies the standard BIP-39 checksum (first `ENT/32` bits of `SHA-256(entropy)`). Keys are derived from the entropy itself, not from the BIP-39 mnemonic-to-seed function.

2. **Per-Server Key Derivation (`deriveAllFromRootHex`):**
```text
rootBytes   = hexToBytes(rootHex)
masterBits  = PBKDF2-SHA256(rootBytes, salt="one-key-at-a-time-v5-" + srvId, iterations=200000, 256 bits)

authHashHex = HKDF-SHA256(masterBits, salt=0x00*32, info="auth-hash-" + srvId)       // Verifier sent to S
Key C       = HKDF-SHA256(masterBits, salt=0x00*32, info="vault-encrypt-c-" + srvId) // AES-256-GCM (entry cipher)
Key I       = HKDF-SHA256(raw(Key C), salt=0x00*32, info="url-blind-index-i")        // HMAC-SHA256 (blind URL tags)
```

3. **Blind URL Tagging & Origin-Bound Encryption:**
```text
tag = HMAC-SHA256(Key I, origin)   // origin = e.g. "https://bank.example"
box = AES-256-GCM(Key C, iv=random 96 bits, plaintext=JSON({ user, pass, notes }), AAD=origin)
```
> **Domain binding:** If a malicious or compromised server swaps a ciphertext `box` onto a different domain, AES-GCM decryption fails because the **AAD** (*Additional Authenticated Data*) does not match the active `origin`.

---

## 4. Protocol Flows (Pseudocode)

### Step 0 — Create Server Vault (`D1 → S1`)
```text
1. User selects phrase length (12, 15, 18, or 24 words) or enters/edits a BIP-39 phrase / Hex key.
2. D1 derives in RAM: { authHashHex, Key C, Key I }.
3. User chooses a quick PIN (4–6 digits) for D1 on S1 and enters 2FA S1 from T1.
4. IF 2FA S1 is valid (burned immediately):
     a. S1 stores authHashHex, initializes empty vault & trash, and records D1's PIN check state.
     b. D1 generates a random 256-bit AES-GCM Key A1 and registers Key A1 on S1.
     c. D1 wraps Key C with Key A1:
          Key B1 = AES-256-GCM(Key A1, raw(Key C), AAD="bind-S1-D1")
     d. D1 stores Key B1 persistently and wipes seed words, Hex, and Key A1 from screen/RAM.
     e. D1 keeps Key C and Key I in active session RAM.
   ELSE:
     Increment S1 failed-2FA counter; if >= 3 -> lock out S1.
```

### Step 1 — Daily Quick-PIN Unlock, Lock & Auto-Lock (`D1 → S1`)
```text
1. User enters quick PIN on D1 (max 3 attempts).
2. IF PIN is invalid:
     - Increment failure counter.
     - IF failures >= 3:
         Wipe Key B1 on D1, delete Key A1 and PIN record on S1, clear all session keys (S1 and S2) and DOM,
         and require full recovery via Seed + 2FA S1.
3. IF PIN is valid:
     a. S1 releases Key A1 to D1.
     b. D1 decrypts Key B1 with Key A1 (verifying AAD="bind-S1-D1") -> restores Key C in RAM.
     c. D1 derives Key I in RAM and opens the session.
     d. Convenience multi-server unlock: if another bound server (e.g. S2) on D1 uses the same
        quick PIN, it also unlocks in the same step; otherwise S2 remains locked until selected.
     e. Start inactivity timer (configurable: 1, 5, 15 min, or disabled).

4. Manual Lock ("Lock" button) OR Inactivity Timeout:
     - Immediately set Key C = null, Key I = null, session = false for S1 and S2.
     - Clear all cleartext browser/extension inputs and decrypted private notes from DOM/RAM.
     - Require quick PIN to unlock again.
```
> *Production note:* In this prototype, `S` stores `{ pin, failures }` in memory to enforce the 3-attempt rule. In a production deployment, `S` should store only a salted KDF verifier (or wrap `Key A` using a PIN-derived key + server rate-limiting), never a plaintext PIN.

### Step 2 — Link a Second Device (`D2 → S1`)
```text
1. User enters the BIP-39 seed phrase (or Hex) for S1 + 2FA S1 code from T1.
2. D2 derives authHashHex and Key C; user chooses a 4–6 digit quick PIN for D2.
3. IF authHashHex matches S1 AND 2FA S1 is valid (burned immediately):
     a. D2 generates a new independent 256-bit Key A2 and registers it on S1.
     b. D2 wraps Key C with Key A2 -> stores Key B2 locally (AAD="bind-S1-D2") and wipes Key A2.
     c. D2 wipes the seed phrase from screen and keeps Key C and Key I in active RAM.
```

### Step 3 — Anti-Phishing Filter & Single-Entry Read (`Autofill`)
```text
1. User navigates to a URL in the browser.
2. IF protocol != "https:":
     BLOCK immediately (no reading, no saving, no 2FA).
3. D1 computes tag = HMAC-SHA256(Key I, origin) and checks S1.
4. IF tag does NOT exist in S1:
     Run anti-phishing detector against known domains (registered hosts in S1 and S2):
       - Flag IDN Punycode ("xn--").
       - Normalize visual homoglyphs (0->o, 1->l, 3->e, 4->a, 5->s, $->s, rn->m).
       - Flag brand-substring mimicry (e.g. "bank-examp1e.com" containing "bank").
       - Compute Levenshtein distance on base hostnames (dist <= 2 and ratio <= 0.4).
     IF suspicious similarity is found:
       BLOCK saving, disable T1 highlight, and reject any site 2FA submission with a phishing alert.
     ELSE:
       Check if the domain exists on the other server (e.g. S2) and warn the user;
       otherwise show the "New URL" flow with mandatory URL-verification checkbox.
5. IF tag DOES exist in S1:
     a. User enters 2FA S1 from T1 (3 wrong codes lock out S1).
     b. S1 burns 2FA S1 and returns ONLY the encrypted box for that single tag.
     c. D1 decrypts with Key C verifying AAD == current origin.
     d. D1 autofills username and password into the webpage; private `notes` (if present)
        are displayed ONLY inside the extension UI and are never injected into the webpage.
     e. User enters external 2FA EN from T1 to sign in; webpage fields and decrypted notes
        are cleared from screen immediately upon sign-in.
```

### Step 4 — Save or Update an Entry (`1 step + 2FA`)
```text
1. Active unlocked session and verified HTTPS tab.
2. User enters username, optional private notes (e.g., ATM PIN), and generates/enters password locally.
3. IF new site:
     - Must pass the anti-phishing detector AND have the explicit URL-verification checkbox checked.
     - User enters 2FA S1 -> S1 burns 2FA and stores { current: encryptedBox } under `tag`.
     - Host is registered in the client/T1 domain map for future anti-phishing checks.
4. IF updating an existing site:
     - User enters 2FA S1 -> S1 burns 2FA, stores new box in `current`, and moves the prior box
       to `previous` with a timestamp (30-day rollback history).
```

### Step 5 — History, Trash & Automatic 30-Day Purge
```text
1. Revert to previous password (30d): requires 2FA S1 -> swaps `previous` and `current`.
2. Move entry to trash: requires 2FA S1 -> moves entry from `vault` to `trash` with deletion day
   and removes host from active domain map.
3. Restore from trash: requires 2FA S1 -> moves entry from `trash` back to `vault`
   and restores host to active domain map.
4. Automatic purge: any `previous` password or `trash` item with age >= 30 days is permanently
   deleted from the server.
```

### Step 6 — Encrypted Backup, Quick-PIN Change & Device Revocation
```text
1. Export encrypted backup:
     - Requires Seed/Hex of S1 + 2FA S1.
     - Outputs JSON containing already-encrypted `vault` and `trash` boxes (iv + ct).
     - Never exports seed phrases, Hex keys, or cleartext data.
2. Import backup:
     - Requires Seed/Hex of S1 + 2FA S1.
     - Merges encrypted boxes into S1, preserving overwritten `current` entries as `previous`.
3. Revoke a device (e.g., D2 from D1):
     - Requires Seed/Hex of S1 + 2FA S1.
     - S1 deletes Key A2 and D2's PIN record; D2's RAM session keys are cleared.
     - D2 loses access immediately without affecting D1 or re-encrypting the vault.
     - D2 can be linked again only through Step 2 (Seed + 2FA S1 + new PIN).
4. Change quick PIN:
     - Within an unlocked session (Settings -> PIN & Tests), user sets a new 4–6 digit PIN
       for the current device on the active server.
```

---

## 5. Prototype Simulation vs. Production Notes

The interactive web demo at `https://kiontex.github.io` runs 100% locally in a single browser tab to let reviewers inspect every flow without deploying backend infrastructure. The following helpers exist solely for interactive testing:

- **In-memory simulation:** `S1`, `S2`, `D1`, `D2`, and `T1` run in browser memory (no remote network calls).
- **Pre-seeded test sites:** Vault initialization populates sample entries (`bank.example`, `social.example` on `S1`; `corp.example` on `S2`) plus test targets (`mail.example`, `https://bank-examp1e.com` phishing test, `http://bank.example` unencrypted HTTP test).
- **Test controls:** `Reset Demo`, `Copy` auto-fill from `T1`, `Simulate Inactivity Now`, and `Advance 30 Days` simulate elapsed time and physical token transfer.
- **Anti-phishing host index:** In the prototype, `T1` displays `t1.map.S1` / `t1.map.S2` so reviewers can observe blind-index isolation alongside local phishing detection; in production, known hostnames live only inside client memory while unlocked (or inside the air-gapped token), never on `S`.
