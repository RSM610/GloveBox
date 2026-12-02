# gbcrypto test vectors

| Test | Vector | Source |
| --- | --- | --- |
| SHA-256 | "abc", empty string | FIPS 180-2 |
| scrypt | "password" / "NaCl", N=1024, r=8, p=16 | RFC 7914 section 12 |
| AES-256-GCM | test cases 13 and 14 (zero key and nonce) | McGrew and Viega, GCM specification |
| Ed25519 | tests 1 and 2 | RFC 8032 section 7.1 |
| Driver KEK layout | below | `openssl kdf`, built by hand |

The driver KEK vector pins the exact byte layout of `gbc_derive_kek`. It was
computed with the OpenSSL command-line tool on a password and salt assembled by
hand, not by the code under test:

```sh
# password = len(pin) || pin || len(fob) || fob || share   (lengths: uint32 little-endian)
# salt     = "GBX-KEK-v1" || device_secret || driver || kind
# pin "482913", fob "FOB-0001", share 00..1f, device secret 20..3f, driver 7, kind 1 (phone)
openssl kdf -keylen 32 \
  -kdfopt hexpass:0600000034383239313308000000464f422d30303031000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
  -kdfopt hexsalt:4742582d4b454b2d7631202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f0700000001000000 \
  -kdfopt n:131072 -kdfopt r:8 -kdfopt p:1 -kdfopt maxmem_bytes:200000000 SCRYPT
# 31:B7:D9:DE:2A:E0:35:74:E1:46:88:3D:EA:AA:8C:53:63:2E:3A:64:8F:5F:13:2A:53:D8:EB:6A:53:0E:E8:B6
```
