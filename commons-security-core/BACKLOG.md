# 🧩 commons-security Backlog

A modernization and quality-improvement plan for the **commons-security** library.  
Goal: complete modernization, testing, and documentation.

---

## 🔒 Tier 1 – Critical correctness & security fixes
*(Must be completed before any internal or external use)*

- ✅ **Fix Shamir’s Secret hardcoded parameters**
  - Replace `new Scheme(new SecureRandom(), 100, 100)` with dynamic `(n, k)` from input.
  - Add validation: ensure at least `k` shares are provided when joining.

- ✅ **Upgrade RSA to OAEP-SHA256**
  - Use `"RSA/ECB/OAEPWithSHA-256AndMGF1Padding"`.
  - Update `RsaCipher` and `EncryptBuilder` accordingly.

- ✅ **Upgrade signatures to RSASSA-PSS**
  - Use `"SHA256withRSAandMGF1"` (RSASSA-PSS) in `SignatureUtils`.

- ✅ **Fix DigestUtils hex encoding bug**
  - `hexDigest()` currently Base64-encodes output. Replace with `EncodingUtils.hexEncode()`.

---

## ⚙️ Tier 2 – Security robustness & modernization

- ✅ **Use binary entropy for AES keys**
  - The random hybrid password has 256 bits of entropy (hex encoded). The AES key is derived from it with PBKDF2.

- ✅ **Default AES strength to 256-bit**

- ✅ **Rename builder `optional()` methods**
  - `.optional(EncryptionMode)` → `.withMode(EncryptionMode)`
  - `.optional(EncryptionStrength)` → `.withKeySize(AesKeySize)`

- ✅ **Reuse single SecureRandom instance**
  - `private static final SecureRandom RNG = SecureRandom.getInstanceStrong();`

- ✅ **Prioritize BouncyCastle provider**
  - Use `Security.insertProviderAt(new BouncyCastleProvider(), 1)`.

---

## 🧱 Tier 3 – API & developer-experience improvements

- ✅ **Add JSON serialization for `HybridEncryptionResult`**
  - Include `toJson()` / `fromJson()` helpers (Gson or Jackson).
  - Add optional `version` field for future compatibility.

- ✅ **Rename `encryptedSymmetricalKey` → `encryptedKey`**

- ✅ **Add `describe()` helper**
  - Return human-readable AES summary, e.g. `"GCM@256-bit"`.

- ✅ **Add digest/signature helpers in `CryptoUtils`**
  - `digest(String data)`
  - `sign(String data, PrivateKey)`
  - `verify(byte[] sig, String data, PublicKey)`

- ✅ **Add hybrid encrypt/decrypt helpers in `CryptoUtils`**
  - `hybridEncrypt(PlainText, PublicKey)`
  - `hybridDecrypt(HybridEncryptionResult, PrivateKey)`

---

## 🧩 Tier 4 – Password encoding improvements

- ✅ **Cache `DelegatingPasswordEncoder` instances**
  - Build once per `PasswordEncoderType`.

- ✅ **Make encoder map unmodifiable**
  - Wrap with `Collections.unmodifiableMap()`.

- ✅ **Refactor `matches()` to auto-detect encoder type**
  - Auto-detect encoder type from `{id}` prefix by default.
  - The variant with an explicit type was removed in 0.10.0, since the prefix always decided the encoder.

- ✅ **Add `needsUpgrade()` helper**
  - Allow checking if encoded password should be re-hashed with stronger algorithm.

---

## ✍️ Tier 5 – Documentation & cleanup

- ✅ **Update `README.adoc`**
  - Reflect new AES/RSA defaults and PSS signatures.
  - Add section on hybrid encryption.
  - Tell what to consider before using the library in production.

- ✅ **Add library version metadata**
  - e.g. `public static final String VERSION = "1.0.0";`

- ✅ **Rename minor typos**
  - e.g. `ciperText` → `cipherText`.

- ✅ **Add/extend unit tests**
  - ✅ AES encrypt/decrypt roundtrip
  - ✅ RSA OAEP encrypt/decrypt
  - ✅ Hybrid encrypt/decrypt roundtrip
  - ✅ Signature sign/verify
  - ✅ Shamir split/join
  - ✅ Password encoder encode/match

- ✅ **Describe the status of the library**
  - The README says that the library is maintained by one developer and has not been independently audited.
    This replaced the statement that it was for educational and internal use only.

---

## 🧭 Optional Future Ideas

- ✅ **Add ECC support (ECIES, Ed25519, ECDSA)**
  - Implemented ECC key generation for Ed25519, secp256r1, secp384r1, secp521r1
  - Added Ed25519 signature support (modern, fast, deterministic)
  - Added ECDSA signature support (standards-compliant)
  - Added ECIES encryption/decryption (ECC-based hybrid encryption)
  - Updated CryptoUtils facade with ECC helpers
  - Comprehensive unit tests for all ECC functionality
- ✅ **Add post-quantum encryption and signatures**
  - X-Wing (ML-KEM-768 and X25519) for encryption, ML-DSA-65 with Ed25519 (RFC 10073) for signatures
  - [ ] Check if X-Wing has become a standard, and if the final version differs from `v1`
- [ ] Add BLAKE2b/BLAKE3 digests
- ✅ Add deterministic JSON serialization
- ✅ Add streaming AES-GCM for large files
- [ ] Create Vaadin demo UI for encryption/decryption workflow
- [ ] Support more algorithms for hashing digests, including password hashing
- [ ] Look into Diffie-Hellman and/or other better key exchange alternatives
- [ ] Consider adding support for generating and validating passwords with help of [Passay](http://www.passay.org)

---

*commons-security – modernization plan © 2025 Avec112*
