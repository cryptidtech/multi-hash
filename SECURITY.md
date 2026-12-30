# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 6.0.x   | :white_check_mark: |
| < 6.0   | :x: |

## Overview

The `multi-hash` crate gives self-describing cryptographic hash digests. It follows the [Multihash](https://github.com/multiformats/multihash) specification. This document describes the security properties of the crate.

## std-only Status

The crate is std-only. The hash path holds each hasher as a concrete type in a private `Hasher` enum. The enum dispatches between the hashers without a trait object. Each arm exists only when its hash family feature (`blake2`, `blake3`, `md5`, `ripemd`, `sha1`, `sha2`, `sha3`, `shake`) is enabled. The BLAKE3 arm holds a boxed `blake3::Hasher`. The boxed hasher and the digest buffers need the allocator in `std`. A `no_std` conversion is not planned for this crate.

## Security Properties

### Memory Safety

- Unsafe code is denied and, on the default build, forbidden. The manifest sets `unsafe_code = "deny"`, and without the `vbare` feature the crate root additionally uses `#![forbid(unsafe_code)]`. The `vbare` runtime needs the `unsafe impl` of the `Wire` trait in the generated schema modules, so the `vbare` build keeps the manifest `deny` and carries one allowance scoped to that module.
- Input validation. Every decode path — the multiformats bytes, the multibase strings, the sealed VBARE envelope, and the serde forms — checks the codec identifier and the trailing bytes before it builds the digest. A decode accepts only hashing codecs, and the identity marker, and the identity digest is capped at 64 bytes (`MAX_IDENTITY_LEN`).
- Builder validation. The builder checks an XOF output length against `1..=MAX_HASH_LENGTH` (16 MiB) before it allocates or squeezes. A missing length for streamed data returns `Error::OutputLenRequired`. A length of 0 or above `MAX_HASH_LENGTH` returns `Error::OutputLenInvalid`.
- Digest validation. `try_build` validates the digest against the codec output policy at build time. A fixed-output codec requires its exact policy length. The builder takes one hash source: a build that carries streamed data and an explicit `with_hash` digest rejects with `Error::ConflictingHash`.
- DoS protection. The decode cost is capped before collection. The digest length carries the 16 MiB decoded-size cap and buffer-length checks. The binary serde sequence form declines a seq sink above `MAX_SEQ_BYTES` (the 16 MiB digest cap plus the framing bytes), both on the claimed size hint and element by element. This mitigates CWE-400 and CWE-125.

### Constant-Time Comparison

`Multihash` derives `PartialEq`. The derived `PartialEq` uses a short-circuiting byte comparison. It is not constant-time. Do not use it for timing-sensitive comparisons, such as verification of a hash from an untrusted party.

The crate gives `impl subtle::ConstantTimeEq for Multihash`. It compares the `codec`, the hash length, and the hash bytes in constant time. Use `mh.ct_eq(&other)` when timing leaks are a risk.

The security comparison of the crate is `Multihash::verify` for data, and `ct_eq` for whole records. `Multihash::verify(data, policy)` recomputes the digest of `data` through the codec's output policy, gates the work behind the caller policy of codecs, and compares the recomputed digest against the recorded one with `ct_eq`. `Multihash::is_allowed` answers whether the recorded codec sits inside the default policy of the build profile (`pqc`, `fips`, or the safe list). Use the derived `PartialEq` only where no timing risk exists.

### Supported Algorithms

`SAFE_HASH_CODECS` lists 10 recommended codecs. They include the BLAKE2 and BLAKE3 algorithms, the SHA-3 family, and the `Shake128` and `Shake256` extendable-output functions (XOF). An XOF accepts a caller-chosen digest length from 1 to `MAX_HASH_LENGTH` bytes. `MAX_HASH_LENGTH` is 16 MiB. The check runs in `try_build` before any allocation or squeeze.

The sponge capacity fixes the security strength of an XOF. The chosen output length bounds collision resistance. Use at least 32 bytes for `Blake3` and `Shake128`, and at least 64 bytes for `Shake256`. Longer BLAKE3 outputs give no additional security. A different digest length encodes as a distinct multihash. A built `Multihash` digest cannot extend. A different length needs a rehash through a fresh builder.

The legacy algorithms (SHA1, MD5, RIPEMD) are for compatibility only. Do not use them in new cryptographic constructions.

With the `fips` feature, the crate exports `FIPS_CODECS` (13 codecs) and `SAFE_FIPS_CODECS` (8 codecs). They list the NIST FIPS approved hash algorithms. BLAKE2, BLAKE3, MD5, and RIPEMD are not FIPS approved. SHA-1 is verification-only under NIST SP 800-131A Rev. 2. The SP 800-131A Rev. 3 draft deprecates SHA-1 and the 224-bit hashes through 2030 and disallows them after 2030. `SAFE_FIPS_CODECS` omits SHA-1 and the restricted 224-bit algorithms, and it also omits SHA-512/256, for the same reason as `SAFE_HASH_CODECS`.

With the `pqc` feature, the build profile allows only the codes of `PQC_HASH_CODECS` (8 codecs), the 384-bit and 512-bit digests. `Multihash::is_allowed` answers against this profile list first, then the `fips` list, then the safe list.

## Test Coverage

The continuous integration runs the full suite on the three feature sets of `.github/workflows/rust.yml` (`multiformats`, `serde` and `vbare`, and the both-forms build), and on the `fips` and `fips,pqc` profile jobs. The `fuzz/` crate carries the `multihash_decode` target of the wire decode surface, and the audit workflow runs the pinned `cargo-audit` and `cargo-deny` checks on schedule. The profile claims of this document are backed by the tests that run in CI.

## Reporting Vulnerabilities

Report security issues through the GitHub issue tracker. You can also report them privately to the maintainers.

## CI Trust Model

The CI runs on self-hosted runners. Those runners execute code from
branches of this same repository, so a pushed branch builds on them
with repository-scoped permissions. The `if:` guards exclude forked
pull requests: a fork pull request never runs on the self-hosted pool.
The maintainers accept the remaining same-repository trust risk
(this records the accepted risk of audit finding XC-11).

## CI

The CI workflow runs these jobs. `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test`, an MSRV job (1.99), `cargo audit`, and a `coverage` job. The coverage job uses `cargo-llvm-cov` and uploads the result to Codecov. There is no `no_std` job. The crate is std-only (see [std-only Status](#std-only-status)).