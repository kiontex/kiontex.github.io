# One Key at a Time

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25776923.svg)](https://doi.org/10.5281/zenodo.25776923)

**A zero-knowledge, origin-bound password manager architecture that releases a single credential at a time.**

**[Try the Live Interactive Demo](https://kiontex.github.io)** · **[Read the Technical Specification (PSEUDOCODE.md)](PSEUDOCODE.md)**

> **Security Notice:** The live demo runs directly in your browser using native Web Crypto API primitives and the official 2048-word English BIP-39 wordlist. Use it for evaluation and testing only: **never enter real seed phrases or active production passwords**.

---

## The Idea & Philosophy

Most password managers decrypt **your entire vault into RAM** the moment you enter your master password. If malware, a malicious extension, or an attacker compromises your session at that point, every stored account is exposed at once.

**One Key at a Time** flips that model:
* **Minimal memory exposure:** The client never decrypts the full vault simultaneously. Each authorized action fetches and decrypts **a single entry for the exact website origin** currently open.
* **Out-of-band authorization (`T1`):** Even if an attacker steals your online device (`D1`) and guesses your quick PIN, no credential can be read or saved without a single-use code from an isolated, air-gapped offline device.
* **Truly blind servers (`S1`, `S2`):** The server never knows which sites you visit, how many accounts you keep, or what your credentials are. It only stores encrypted blobs indexed by blind `HMAC` tags.

---

## Who Is It For?

* **Security- and sovereignty-focused users:** People willing to confirm each sensitive credential release or update on a separate air-gapped device (such as an old offline phone running a standard TOTP app).
* **Context-isolated workflows:** Anyone who wants strictly separated vaults (for example, `S1` Personal and `S2` Work) with independent seed phrases and zero shared metadata.
* **Developers & security researchers:** A clean, minimal, auditable reference for studying origin-bound `AES-GCM` encryption (`AAD`) and browser-side anti-phishing checks.

---

## Core Rules

1. **Zero-knowledge server:** `S1` and `S2` never see seed phrases, `Key C`, `Key B`, plaintext URLs, usernames, passwords, or private notes.
2. **One key at a time:** Every valid server `2FA` code is burned immediately upon use and authorizes a single operation on a single entry (3 wrong 2FA codes lock out the server).
3. **Strict transport & anti-phishing:** Unencrypted `http://` pages are blocked completely. Before allowing new entries or 2FA on unrecognized domains, the extension checks for IDN Punycode (`xn--`), visual homoglyphs, brand-substring mimicry, and Levenshtein similarity, and requires explicit URL confirmation.
4. **Immediate RAM & DOM wipe:** Locking the extension (manually, via inactivity timeout, or after 3 failed PIN attempts) immediately clears all session keys (`Key C`, `Key I`), webpage inputs, and decrypted notes from memory.
5. **Re-encryption-free revocation:** Each device (`D1`, `D2`) holds its own cryptographic binding (`Key A ↔ Key B`) with the server, allowing instant revocation of a lost device without affecting other devices.

---

## Limits & Trade-offs

This architecture intentionally prioritizes operational security over invisible convenience:
* **Deliberate user interaction:** Autofilling or saving requires approving the action with the offline token (`T1`). There is no silent background autofill.
* **No recovery without your seed:** Because the server has zero knowledge, losing your BIP-39 phrase (`12–24` words) with no backup or linked device means the vault cannot be recovered.
* **Current scope (Prototype v1.0.1):** This repository currently hosts a self-contained browser demo simulating `D1/D2`, `S1/S2`, the browser tab, and `T1` in memory using real client-side cryptography; refreshing the page resets the simulated environment.

* **Anti-phishing is heuristic:** it compares only the first hostname label, so it can miss lookalikes or raise false alarms. It does not yet compare registrable domains.
* **Open design question (known hosts):** with a blind server and one-entry decryption, the protocol does not yet define how a new device obtains the list of known sites.
* **2FA codes are not bound to an operation:** a compromised device could use a code typed for one action to perform another.

---

## Repository Structure

* `index.html` — Interactive prototype UI (Browser, Extension, Offline Token `T1`, and Settings).
* `app.js` — Client cryptography (`PBKDF2`, `HKDF`, `AES-256-GCM`, `HMAC`), anti-phishing detector, and RAM lifecycle.
* `seed.js` — Bidirectional converter between BIP-39 seed phrases (`12/15/18/24` words, checksum verified) and hexadecimal entropy.
* `wordlist-en.js` — Official English BIP-39 wordlist (2048 words).
* `PSEUDOCODE.md` — Formal protocol specification and rules (source of truth).
* `LICENSE` — MIT License.

---

## Roadmap

### Phase 1 — Specification & Self-Contained Prototype (Completed · v1.0.1)
* [x] **Zero-knowledge core:** Blind servers (`S1`/`S2`), per-device binding (`Key A ↔ Key B`), `PBKDF2` + `HKDF` derivation, and origin-bound `AES-GCM` encryption (`AAD`).
* [x] **Anti-phishing defense:** Unencrypted HTTP blocking, Punycode/homoglyph/brand-substring/Levenshtein checks, and explicit new-URL confirmation.
* [x] **Full entry lifecycle:** 1-step save & update + 2FA, extension-only private notes, 30-day password history, trash, and automatic purge.
* [x] **Multi-device, backups & session safety:** Encrypted JSON export/import, instant device revocation, 3-strike quick PIN, and inactivity auto-lock.
* [x] **Full BIP-39 support:** Official 2048-word English dictionary integrated with exact hex conversion.

### Phase 2 — Real Browser Extension & Minimalist Blind Server (Next)
* [ ] **Browser extension (`D1`/`D2`):** Manifest V3 implementation with isolated content scripts and secure `Key B` storage.
* [ ] **Minimal blind server (`S1`/`S2`):** Lightweight backend storing only `authHashHex`, TOTP verifiers, `Key A` device bindings, and encrypted blobs.
* [ ] **Standard offline token (`T1`):** Direct compatibility with existing air-gapped TOTP apps (such as Aegis).

### Phase 3 — Mobile Client & Ecosystem Extensions (Planned)
* [ ] **Mobile companion (`D2`):** One-entry-at-a-time credential lookup app.
* [ ] **Additional item types:** Payment cards, identities, and standalone secure notes under the same per-action 2FA model.
* [ ] **One Key Sign-In (Sister Project):** Open asymmetric authentication protocol (PGP / sovereign passkey style) releasing signing keys one operation at a time.

---

## Credits & License

* **Author:** `Kiontex`
* **EDA Team:** Gemini · Claude · Alex
* **License:** Distributed under the [MIT License](LICENSE).
