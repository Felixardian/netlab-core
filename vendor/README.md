# Temporary dependency patches

These are library sources from the releases below. The checksums identify the original crates.io archives in the parent revision's Cargo.lock. The last column is the upstream source revision recorded by Cargo. Build with the root lockfile. Do not edit the registry cache.

| Crate | Published SHA-256 | Revision |
|---|---|---|
| crypto_box-0.9.1 | 16182b4f39a82ec8a6851155cc4c0cda3065bb1db33651726a29e1951de0f009 | 91078b60b1cacf674885c1dc86bd00b97adaf828 |
| x25519-dalek-2.0.1 | c7e468321c81fb07fa7f4c636c3972b9100f0346e5b6a9f2bd0603a52f7ed277 | 4ac84dd0668b1d2e51654fcdffe4ae6a687bef00 |
| tor-keymgr-0.49.0 | 119f0f26e6b2a11cd0868374a2287c786e97f22330cd8a8ff69cee96b08670cb | 1feb307b60d84e6e87d5477728d2465b785e2f42 |
| tor-key-forge-0.49.0 | 2788d37b8b723a83da9c3f22ee44530ffef4bf0fb13588bd88f44c90cdaa9bae | 1feb307b60d84e6e87d5477728d2465b785e2f42 |
| tor-llcrypto-0.49.0 | e1f114c13c14b0b2668304e2c9f102534ef95a2a004d1294ede969211c9bc60d | 1feb307b60d84e6e87d5477728d2465b785e2f42 |

- RustCrypto crypto_box 0.9.1 and Dalek x25519-dalek 2.0.1 keep their algorithms and licenses. Their manifests select curve25519-dalek 5.1. The x25519 v2 interface is needed by the boringtun test peer. The workspace itself uses v3.
- Arti 0.49.0 is from The Tor Project, Inc. and contributors including Nick Mathewson, distributed here under Apache-2.0 (LICENSE-APACHE). Modified for this workspace. tor-llcrypto uses rsa 0.10's key types, rand_core, integer accessors and PKCS#1 DER encoder. tor-key-forge and tor-keymgr use the workspace's existing RustCrypto ssh-key release instead of the Arti fork, keeping the same OpenSSH types on both sides of the keystore. RSA signing, verification and SSH serialization remain library operations.
- Only library inputs, provenance and licenses are needed. External benches, standalone test targets, private fixtures and nested lockfiles are excluded. These path patches are dependencies, not workspace test targets. Run the workspace regressions and the separate key round-trip probe when updating.
- Remove the patches as soon as upstream manifests permit the patched dependencies. Recheck the full lockfile, including weak optional dependencies, run cargo audit without ignores, and verify Tor keystore compatibility and WireGuard interoperation before removing them.

The inactive nightly bench attribute in x25519-dalek was removed. Trailing whitespace in the BSD text and one documentation line was normalized for patch replay.
