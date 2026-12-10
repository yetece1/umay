# Umay vault format v1 test vectors

These vectors implement `VAULT_FORMAT.md` §14. An independent implementation
must reproduce every value in `vectors.txt` and decrypt `minimal.umay` to the
listed CBOR bodies byte for byte.

> **Umay has not been independently audited.** These vectors show that two
> implementations agree with each other and with the specification. They do
> not show that the design is secure.

## Files

| File | Contents |
|---|---|
| `vectors.txt` | `name = value` lines; byte values are lower-case hex |
| `minimal.umay` | A vault with one login and one note |
| `verify.py` | Independent checker (no Umay code) |
| `ext-signature.json` | Signed browser-extension requests (`umay-ext-v1`, ECDSA P-256) |

## Inputs

- Master password: `correct horse battery staple` (already NFC)
- Secret Key: bytes `00 01 … 0f`; display form in `secret_key_display`
- Salt: the 32 ASCII bytes `umay-test-salt-0123456789abcdef!`
- Argon2id: `m = 64 KiB, t = 1, p = 1`. **These are below the production floor
  (§5).** A conforming reader rejects this file unless it is built with the
  test-only parameter floor (`insecure-test-kdf` in this implementation).
- `vault_id = 11…11`, `slot_id = 22…22`, Vault Key `42…42`

Nonces and item ids are random and recorded in the file; regenerating the
vectors gives a different but equally valid file. The committed copy is the
reference.

## Checking

```sh
# Independent: Argon2 reference CLI + Python hashlib/hmac + libsodium (PyNaCl)
python3 -I docs/test-vectors/v1/verify.py

# This implementation
cargo test -p umay-vault --test test_vectors
```

Regenerating (only when the format changes, which requires a new major version):

```sh
cargo run -p umay-vault --features insecure-test-kdf --example gen-test-vectors -- docs/test-vectors/v1
```

## Extension request signatures

`ext-signature.json` fixes the bytes a paired browser extension signs
(`crates/umay-agent/src/extsig.rs`): one vector per operation (matches, fill,
copy), with a non-ASCII URL and a high-S signature. `origin` is the
extension identity the browser gives the native host (Chromium
`chrome-extension://<id>/`, Firefox the add-on id), never a page origin. The private scalar
`01 01 … 01` is **test-only**. Signatures are deterministic (RFC 6979), so
`cargo test -p umay-agent extsig` both rebuilds `message_hex` and re-signs.
The extension's `node:test` suite (6c) must rebuild `message_hex` from the
structured fields with its own encoder and verify `signature_hex` with
WebCrypto (`crypto.subtle.verify`, ECDSA / SHA-256, key imported from
`public_key_hex` in `raw` format).

Additional single-primitive vectors for Umay's derivations (Argon2id at
production cost, KEK, subkeys, quick-unlock key, labeled hashes) are in
`crates/umay-crypto/src/kat.rs`, each computed with an independent
implementation.
