#!/usr/bin/env python3
"""Independent check of the Umay v1 test vectors (VAULT_FORMAT.md section 14).

Uses no Umay code: only the specification, the Argon2 reference CLI
(phc-winner-argon2, `argon2`), Python's hashlib/hmac, and libsodium via PyNaCl
for XChaCha20-Poly1305.

    python3 -I docs/test-vectors/v1/verify.py

Exits non-zero on the first mismatch.
"""

import hashlib
import hmac
import os
import struct
import subprocess
import sys

from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_decrypt as xdec

HERE = os.path.dirname(os.path.abspath(__file__))


def load():
    v = {}
    with open(os.path.join(HERE, "vectors.txt"), encoding="ascii") as f:
        for line in f:
            k, _, val = line.strip().partition(" = ")
            v[k] = val
    with open(os.path.join(HERE, v["file"]), "rb") as f:
        v["_file"] = f.read()
    return v


def h(s):
    return bytes.fromhex(s)


def hkdf(salt, ikm, info, length=32):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def check(name, got, want):
    if got != want:
        sys.exit(f"MISMATCH {name}:\n  got  {got.hex() if isinstance(got, bytes) else got}\n"
                 f"  want {want.hex() if isinstance(want, bytes) else want}")
    print(f"ok  {name}")


def main():
    v = load()
    f = v["_file"]
    password, sk, salt = h(v["password_utf8"]), h(v["secret_key"]), h(v["salt"])
    vault_id, slot_id = h(v["vault_id"]), h(v["slot_id"])
    m, t, p = int(v["m_cost_kib"]), int(v["t_cost"]), int(v["p_cost"])

    # §4.2 Argon2id with the reference CLI (-m takes log2 KiB).
    assert m & (m - 1) == 0 and all(32 <= c < 127 for c in salt), "CLI needs power-of-two m and ASCII salt"
    a_hex = subprocess.run(
        ["argon2", salt.decode(), "-id", "-t", str(t), "-m", str(m.bit_length() - 1), "-p", str(p), "-l", "32", "-r"],
        input=password, capture_output=True, check=True).stdout.strip().decode()
    a = h(a_hex)
    check("argon2id A", a, h(v["argon2id_output_A"]))

    kek = hkdf(salt, a + sk, b"umay/v1/kek\x00" + vault_id + slot_id)
    check("KEK", kek, h(v["kek"]))

    # §6.1 header, parsed from the file.
    assert f[:8] == b"\x89UMAY\r\n\x1a"
    major, minor, header_len = struct.unpack_from("<HHI", f, 8)
    check("format_major", major, 1)
    file_kind, slot_count, reserved, key_epoch = struct.unpack_from("<BBHI", f, 16)
    check("header_len", header_len, 24 + 136 * slot_count)
    check("vault_id in file", f[24:40], vault_id)
    s = f[40:40 + 136]
    slot_type, kdf_alg, slot_res = struct.unpack_from("<BBH", s, 0)
    check("slot_id in file", s[4:20], slot_id)
    check("kdf params in file", struct.unpack_from("<III", s, 20), (m, t, p))
    check("salt in file", s[32:64], salt)
    nonce, wrapped = s[64:88], s[88:136]

    # §4.3 slot AAD and unwrap.
    aad_slot = (b"umay/v1/aad/slot\x00" + struct.pack("<HBI", major, file_kind, key_epoch) + vault_id
                + struct.pack("<BBH", slot_type, kdf_alg, slot_res) + slot_id + struct.pack("<III", m, t, p) + salt)
    check("slot AAD", aad_slot, h(v["slot_aad"]))
    vk = xdec(wrapped, aad_slot, nonce, kek)
    check("Vault Key", vk, h(v["vault_key"]))

    # §4.4 subkeys.
    k_item = hkdf(vault_id, vk, b"umay/v1/subkey/item")
    k_manifest = hkdf(vault_id, vk, b"umay/v1/subkey/manifest")
    check("K_item", k_item, h(v["k_item"]))
    check("K_manifest", k_manifest, h(v["k_manifest"]))
    check("K_local", hkdf(vault_id, vk, b"umay/v1/subkey/local"), h(v["k_local"]))

    # §6.1 header hash.
    hdr_end = 16 + header_len
    header_hash = hashlib.sha256(b"umay/v1/header-hash\x00" + f[:hdr_end]).digest()
    check("header hash H", header_hash, h(v["header_hash"]))

    # §6.2 records.
    records, pos = [], hdr_end
    while pos < len(f):
        (ct_len,) = struct.unpack_from("<I", f, pos)
        rn, ct = f[pos + 4:pos + 28], f[pos + 28:pos + 28 + ct_len]
        records.append((ct_len, rn, ct))
        pos += 28 + ct_len
    check("file ends after last record", pos, len(f))

    def unframe(pt):
        (n,) = struct.unpack_from("<I", pt, 0)
        assert n <= len(pt) - 4 and not any(pt[4 + n:]), "bad padding"
        assert len(pt) % 256 == 0, "padding bucket"
        return pt[4:4 + n]

    aad_manifest = b"umay/v1/aad/manifest\x00" + struct.pack("<HBI", major, file_kind, key_epoch) + vault_id + header_hash
    check("manifest AAD", aad_manifest, h(v["manifest_aad"]))
    ct_len, rn, ct = records[0]
    manifest = unframe(xdec(ct, aad_manifest, rn, k_manifest))
    check("manifest body", manifest, h(v["manifest_cbor"]))

    i = 0
    while f"item{i}_id" in v:
        item_id, rev = h(v[f"item{i}_id"]), int(v[f"item{i}_rev"])
        ct_len, rn, ct = records[1 + i]
        record_hash = hashlib.sha256(b"umay/v1/record-hash\x00" + struct.pack("<I", ct_len) + rn + ct).digest()
        # The manifest entry is the CBOR array [bstr(id), uint(rev), bstr(hash)].
        entry = b"\x83\x50" + item_id + bytes([rev]) + b"\x58\x20" + record_hash
        check(f"item{i} manifest entry", entry in manifest, True)
        aad_item = b"umay/v1/aad/item\x00" + struct.pack("<H", major) + vault_id + item_id + struct.pack("<Q", rev)
        check(f"item{i} AAD", aad_item, h(v[f"item{i}_aad"]))
        check(f"item{i} body", unframe(xdec(ct, aad_item, rn, k_item)), h(v[f"item{i}_cbor"]))
        i += 1
    check("item count", len(records) - 1, i)

    # §12.2 Secret Key display.
    alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    n = int.from_bytes(sk, "big")
    syms = "".join(alphabet[(n >> (5 * (25 - j))) & 31] for j in range(26))
    d = hashlib.sha256(b"umay/v1/secret-key-check\x00" + sk).digest()
    check_chars = alphabet[d[0] >> 3] + alphabet[((d[0] & 7) << 2) | (d[1] >> 6)]
    groups = [syms[0:6], syms[6:11], syms[11:16], syms[16:21], syms[21:26]]
    check("Secret Key display", "U1-" + "-".join(groups) + "-" + check_chars, v["secret_key_display"])
    print("all vectors verified")


if __name__ == "__main__":
    main()
