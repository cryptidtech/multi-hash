# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [6.0.2] - 2026-12-30

### Security

- X4: the CI toolchains are pinned explicitly. The MSRV job states
  `toolchain: 1.99.1` on the action snapshot, runs `cargo +1.99.1
  check`, and prints `rustc +1.99.1 --version`; the fuzz job states
  `toolchain: nightly`.
- XC-16: the audit workflow adds the license gate, running `cargo deny
  check advisories bans licenses sources` on the weekly cron; the
  post-merge audit run in `rust.yml` includes the gate too.
- XC-15: the default build forbids `unsafe` code: without the `vbare`
  feature, the crate root uses `#![forbid(unsafe_code)]`; the `vbare`
  build keeps the manifest deny and its one scoped generated allowance.
- XC-17: the postcard dev-dependency sets `default-features = false`,
  which drops heapless 0.7.17 and the unmaintained atomic-polyfill from
  the lock.
- XC-11: SECURITY.md documents the CI trust model: the self-hosted
  runners execute code from branches of this repository, forked pull
  requests do not run, and the maintainers accept this risk.

## [6.0.1] - 2026-12-27

### CI

- Updated the `dtolnay/rust-toolchain` action pin in `.github/workflows/rust.yml` and `.github/workflows/fuzz.yml` to `e3de266d830a87de7ef0d2a8fd0427848d6e58f1` (PR #22).
- Bumped the `actions/checkout` action pin from `4.4.0` to `7.0.1` in the three workflows (PR #23).

### Dependencies

- `toml` dev-dependency bumped from `0.9` to `1.2` (PR #26).
- Bumped the patch group across 1 directory with 28 updates (PR #29): `anstyle`, `arrayvec`, `autocfg`, `blake3`, `block-buffer`, `clap`, `clap_builder`, `constant_time_eq`, `cpufeatures`, `ctutils`, `find-msvc-tools`, `getrandom`, `hashbrown`, `hybrid-array`, `keccak`, `libc`, `memchr`, `r-efi`, `rand`, `rustix`, `sha2`, `thiserror`, `thiserror-impl`, `toml`, `toml_edit`, `toml_parser`, `zerocopy`, and `zerocopy-derive`.
- Bumped the minor group across 1 directory with 6 updates (PR #27): `borsh`, `borsh-derive`, `cc`, `find-msvc-tools`, `indexmap`, and `unicode-segmentation`.

## [6.0.0] - 2026-12-25

### Security

The release consumes the family releases — multi-base 2.0, multi-codec 5.0,
multi-trait 2.0 (also the dev-dependency), and multi-util 4.0 — and narrows
the accepted decode and build inputs as the audit findings require. The
crate releases as 6.0.0.

- MH-01: every decode path (the multiformats bytes, the multibase strings,
  the sealed VBARE envelope, and the serde forms) validates the digest
  length against the codec's output policy. A truncated digest, an
  over-length digest, or an XOF digest outside `1..=MAX_HASH_LENGTH`
  rejects with `Error::InvalidDigestLength` instead of decoding.
- MH-02: decode accepts only hashing codecs and the identity marker. Any
  other codec value rejects with `Error::UnsupportedHash`, and the
  identity digest is capped at the new `MAX_IDENTITY_LEN` of 64 bytes.
- MH-04: `TryFrom<&[u8]>` consumes the whole slice. Bytes behind one
  multihash reject with `multi_util::Error::TrailingData` instead of
  being discarded.
- MH-06: the binary serde sequence form bounds the seq sink at
  `MAX_SEQ_BYTES` (the 16 MiB digest cap plus the framing bytes). A
  claimed size hint above the bound rejects before one byte collects,
  and the collection checks the bound element by element.
- MH-07: the builder takes one hash source. A build that carries streamed
  data and a `with_hash` digest rejects with the new
  `Error::ConflictingHash` instead of silently preferring the explicit
  digest.
- MH-03, MH-05: the new `Multihash::verify` recomputes the digest of the
  data through the codec's output policy, gates the work behind a caller
  policy of codecs, and compares the recomputed digest against the
  recorded one in constant time. The new `Multihash::is_allowed` answers
  whether the recorded codec sits inside the default policy of the build
  profile (`pqc` wins over `fips`, then the safe list). The docs name
  `ct_eq` and `verify` as the security comparison of the crate; the
  derived `PartialEq` fits equality plumbing only.
- MH-08: `SECURITY.md` drops the claims the tests did not back. The DoS
  bullet now states the two-cap decode bound, the input-validation bullet
  states the decode contract above, a Test Coverage section names the
  suites CI runs, and the supported versions are 6.0.x. The `fips` and
  `fips,pqc` suites run in CI through the two new test jobs.
- The `multi-trait` dependency moved to 2.0.0, which carries MT-01 (the
  bool wire rule accepts only the canonical 0 and 1) and XC-03 (the
  varuint 9-octet maximum is enforced on every decode path) from the
  Tier 0 release. For this crate the varuint cap tightens the accepted
  inputs of the codec and length varint parses.
- XC-01: every CI job on the self-hosted runners now carries the fork-PR
  guard, so a forked pull request never executes code on the self-hosted
  pool.
- XC-02: every workflow runs under a top-level `permissions:
  contents: read`, every `uses:` is pinned to a full commit SHA, and
  Dependabot watches the `github-actions` ecosystem so the pins stay
  current.
- XC-04, XC-10: CI installs `cargo-audit --locked --version 0.23.0`
  instead of the first cached binary it finds, and the new committed
  `deny.toml` gates the lock file on every run (`cargo deny check
  advisories bans sources`).
- XC-07: the audit runs on a weekly schedule even with no pushes
  (`.github/workflows/audit.yml`) instead of only after builds.
- XC-06: the new `fuzz/` crate carries the `multihash_decode` target of
  the wire decode surface (`TryFrom<&[u8]>` and the multiformats wire
  form), linted and smoked on the CI schedule
  (`.github/workflows/fuzz.yml`, 60 s per target on the macOS runner).

## [5.1.0] - 2026-12-22

### Added

- The `pqc` feature, the post-quantum build profile. `Builder::new` accepts a multihash build only through the codecs of the new `PQC_HASH_CODECS` constant — `Blake2B384`, `Blake2B512`, `Sha2384`, `Sha2512`, `Sha3384`, `Sha3512`, `Blake3`, and `Shake256`, the 384-bit and 512-bit digests — and rejects every other codec with `Error::UnsupportedHash`. The feature enables no hash family by itself.
- Under `pqc`, a `Blake3` or `Shake256` digest must be 48 or 64 octets: `Builder::try_build` rejects other lengths with the new `Error::PqcDigestLength`, which names the codec and the offending length in bytes. Decoding stays permissive: a multihash of any codec, and the null multihash, still decode and re-encode without `pqc` checks.
- The `tests/pqc_tests.rs` integration target behind `pqc`, which pins the list shape, the allow and reject rules, the 48 and 64 octet XOF lengths, and the permissive decode.

## [5.0.0] - 2026-12-21

### Added

- The sealed VBARE wire form. The `vbare` feature gives the `Multihash::seal` and `Multihash::open` methods of the `multi-util` `VbareValue` trait, the `MultihashVersioned` envelope of the `multihash/v1.bare` schema, the `SCHEMA_VERSION` constant, the error type `serde::vbare::WireError` (`#[non_exhaustive]`, with `Decode` and `Encode` kinds), and the `serde::vbare::multihash_v1` module of the compiled schema. `seal` writes the schema version as a little-endian `u16` and then the BARE body: the `uint` varint of the hashing codec, and the `data` digest bytes. `open` rejects a truncated input, an unknown version, a non-shortest varint, a varint above 64 bits, trailing bytes behind the body, and a well-formed body whose codec code the codec table does not know. Sealed pins: the sha2-256 multihash of `multihash` seals as `01 00 12 20 9c bc 07 c3 ... 3e 2c be 47`, which is its multiformats byte string behind the two-byte header, and the null multihash seals as `01 00 00 00`.
- The `schemas/vbare/multihash/v1.bare` schema document and the `build.rs` that compiles the `schemas/vbare` directory into the `serde::vbare::generated` module at build time.
- With `serde` and `vbare`, binary formats carry the sealed bytes of a multihash, and human-readable formats keep the struct of the codec name and the multibase digest. One serialized value is exactly one sealed message, so an input with trailing bytes behind the body rejects.
- The `std` feature. The default build carries it as before in effect, and `vbare` turns it on, because the `vbare` runtime needs `std`.
- Five integration test targets, `serde_multiformats_binary`, `serde_multiformats_readable`, `serde_vbare`, `vbare_tests`, and `cross_form_tests`, which carry the pins and the edge cases of the two wire forms. The compact binary pins and the readable tokens of the old inline `src/serde` test module carry verbatim, so the default binary and readable serde bytes match the 4.x ones. The cross-form tests run in a build with `multiformats` and `vbare` and without `serde`: the sealed bytes of a multihash are exactly its multiformats bytes behind the two-byte header, and each form keeps one framing.

### Changed

- BREAKING. The crate requires exactly one wire form behind `serde` again, this time at the multi-hash layer. The `serde` feature no longer implies one form by itself: `serde` with neither or both of `multiformats` and `vbare` is a compile error. A default build carries `std`, `serde`, and `multiformats`, so the default binary serde bytes keep the 4.x varint form of the multiformats layer. To use serde over the sealed VBARE form, disable the defaults and carry one hash family at least:

  ```toml
  multi-hash = { version = "5.0", default-features = false, features = ["std", "serde", "vbare", "sha2"] }
  ```

- BREAKING. The `multiformats` trait conversions of `Multihash` (`Vec<u8>` from, `TryFrom<&[u8]>`, and `TryDecodeFrom`) no longer stay unconditional: they live in the `multiformats` feature. A build with `default-features = false` and no wire form carries no byte conversions, because the two forms have different bytes. A build with the `multiformats` feature keeps them, as 4.x did. In a `vbare`-only build, `Multihash::seal` and `Multihash::open` carry the byte conversions of that form.
- The human-readable serde form of a null or other `Multihash` takes an owned codec name string, so `toml` and other string-map formats decode a `Multihash` without a borrow violation. No public signature changes; the `Deserialize` impl accepts both.
- A binary `Deserialize` of a `Multihash` now rejects an input that carries trailing bytes behind the digest, because one serialized value is one multihash. The public `TryFrom<&[u8]>` and `TryDecodeFrom` conversions keep their tolerant stream-decode semantics, and `TryDecodeFrom` returns the remaining bytes.

### CI

- The crate no longer builds with `--all-features`, which now carries both wire forms. The MSRV check, lint, build, and test steps run once per valid feature set: the multiformats build (the default), the vbare build, and both forms without serde.
- Added a macOS build job covering aarch64-apple-darwin and x86_64-apple-darwin on the self-hosted macOS runner pool.

## [4.0.0] - 2026-10-29

### Dependencies

- `multi-codec` pin bumped from `1.6` to `2.0`.
- `multi-util` pin bumped from `1.2` to `2.0`.

## [3.0.0] - 2026-10-13

### Added

- One feature per hash family: `blake2`, `blake3`, `md5`, `ripemd`, `sha1`, `sha2`, `sha3`, and `shake`. Each one pulls in only its hash crate (plus `digest`, and `typenum` for `blake2`). All of them are in the default feature set, so a default build behaves as 2.x did.
- With `default-features = false` the crate depends on no hash crate. It still provides the `Multihash` type, its binary and multibase encoding, `HASH_CODECS` and the other codec lists, the digest length checks, and `Builder::with_hash` for digests computed elsewhere.
- `impl From<&Multihash> for Vec<u8>` encodes without cloning. The owned `From<Multihash>` now delegates to it, and binary serde serialization uses it instead of cloning the multihash.

### Changed

- **Breaking:** a build with `default-features = false` no longer computes digests. In 2.x that setting only dropped `serde`. Streaming data with `Builder::update` into a codec whose family feature is off makes `try_build` and `try_build_encoded` return `Error::UnsupportedHash`, where 2.x returned the digest. Add the hash family features you use to keep 2.x behavior.
- `Error::UnsupportedHash` now also covers a codec whose hash family feature is disabled, and its message says so.
- The `serde` feature now enables the optional `serde` dependency through `dep:serde`.
- The benchmark declares `required-features`, so `cargo bench` skips it when a hash family it uses is off.
- Binary serde deserialization decodes straight from the input bytes instead of copying them into an intermediate buffer first.
- Removed three redundant `clone()` calls in the XOF prefix tests that failed `cargo clippy --all-targets -- -D warnings`.

### Dependencies

- `blake2`, `blake3`, `digest`, `md-5`, `ripemd`, `sha1`, `sha2`, `sha3`, `shake`, and `typenum` are now optional.

## [2.0.1] - 2026-10-09

### Dependencies

- `blake2` pin bumped from `0.11.0-rc.6` to `0.11.0`.
- `multi-base` pin bumped from `1.0` to `1.1`.
- `multi-codec` pin bumped from `1.2` to `1.6`.
- `multi-trait` pin bumped from `1.0` to `1.1`.
- `multi-util` pin bumped from `1.1` to `1.2`.

## [2.0.0] - 2026-10-07

### Added

- SHAKE128 and SHAKE256 extendable-output function (XOF) support. `Codec::Shake128` and `Codec::Shake256` now end the `HASH_CODECS` list.
- Streaming `Builder` support. `Builder::update` feeds data in chunks, and `Builder::output_len` sets the XOF output length in bytes.
- The `MAX_HASH_LENGTH` constant. The builder rejects XOF output lengths above this 16 MiB value before any allocation or squeeze.
- The `fips` feature. It exports the `FIPS_CODECS` and `SAFE_FIPS_CODECS` constants, which list the NIST FIPS approved hash algorithms.
- New error variants `Error::OutputLenRequired { codec }` and `Error::OutputLenInvalid { codec, output_len, max }`. They report a missing or out-of-range XOF output length.

### Changed

- `Builder::new(codec)` now returns a `Result`. It returns `Error::UnsupportedHash` for a codec outside `HASH_CODECS`.
- Removed `Builder::new_from_bytes`. Use `Builder::new` and `Builder::update` instead.
- `Builder::try_build()` and `Builder::try_build_encoded()` now consume the builder. Clone the builder when you need a second build.
- `Builder::try_build()` now checks the digest length against the codec's output policy. Fixed-output codecs accept only their exact policy length, and the XOF codecs accept 1 to `MAX_HASH_LENGTH` bytes.
- Removed the derived `Default` implementation for `Builder`. Create a builder with `Builder::new(codec)`.
- Fixed-output codecs ignore a `Builder::output_len` setting. They always produce their exact policy digest length.
- `HASH_CODECS` grew to 25 entries, and `SAFE_HASH_CODECS` grew to 10 entries.
- Streamed `Blake3` builds now require an `output_len` setting. A `Blake3` digest set with `with_hash` accepts 1 to `MAX_HASH_LENGTH` bytes.
- Raised the MSRV from 1.85 to 1.99. The CI MSRV job now checks 1.99.0.
- Made the `HashDigest::len` and `HashDigest::is_empty` methods `const`.

### Dependencies

- Added the `shake = "0.1"` dependency. It provides the SHAKE128 and SHAKE256 extendable-output functions.

## [1.1.2] - 2026-08-17

### Fixed

- Removed the `Ensure no_std` CI job from `.github/workflows/rust.yml`. This job was re-introduced in `1.1.1` by mistake. The crate is std-only (see `SECURITY.md`). It depends on `DynDigest` from the `digest` crate, which needs `Box<dyn DynDigest>` and `std::alloc`. It also depends on `unsigned-varint` with the `std` feature and `subtle`, which declares `extern crate std`. A `no_std` build is not planned for this crate. The `Ensure no_std` job always failed because the dependency stack does not compile for `thumbv6m-none-eabi`.

## [1.1.1] - 2026-08-17

### Fixed

- Removed the `Ensure no_std` CI job from `.github/workflows/rust.yml`. The crate is std-only (see `SECURITY.md`). It depends on `DynDigest` from the `digest` crate, which needs `Box<dyn DynDigest>` and `std::alloc`. It also depends on `unsigned-varint` with the `std` feature and `subtle`, which declares `extern crate std`. A `no_std` build is not planned for this crate. The `Ensure no_std` job always failed because the dependency stack does not compile for `thumbv6m-none-eabi`.

### Changed

- `multi-codec` pin bumped from `1.1` to `1.2`.
- `typenum` pin bumped from `1.17` to `1.20`.
- `proptest` dev-dependency bumped from `1.4` to `1.11`.

## [1.1.0] - 2026-08-13

### Changed

- Upgraded the digest stack from digest 0.10 to digest 0.11. This is an internal upgrade with no public API change. The `DynDigest` trait API is the same in both versions. `multi-hash` does not re-export any digest traits in its public API; the public surface (`Multihash`, `Builder`, `EncodedMultihash`, `Error`, `AlgorithmId`, `HashDigest`, `HASH_CODECS`, `SAFE_HASH_CODECS`) is unchanged.
- `sha2` upgraded from `0.10` to `0.11`.
- `sha3` upgraded from `0.10` to `0.12`.
- `blake2` upgraded from `0.10` to `0.11.0-rc.6`.
- `blake3` upgraded from `1.5.1` to `1.8`.
- `md-5` upgraded from `0.10` to `0.11`.
- `ripemd` upgraded from `0.1.3` to `0.2`.
- `sha1` upgraded from `0.10` to `0.11`.
- `digest` upgraded from `0.10` to `0.11`.
- Fixed the `Blake3DynDigest` impl to use `blake3::Hasher::finalize(&self.0)` (fully-qualified call) instead of `self.0.finalize()`, because the `traits-preview` feature makes `blake3::Hasher` implement the `Digest` trait from `digest 0.11`, and the `Digest::finalize()` method shadows the inherent `blake3::Hasher::finalize()` method when `Digest` is in scope. The qualified call returns `blake3::Hash` (which has `as_bytes()`), while the trait method returns `Array` (which does not).

### Notes

- This upgrade unblocks `lamport_signature_plus` support in `multi-key` (Phases 8-9 of the crate extraction plan). `lamport_signature_plus` requires digest 0.11 hash crates (sha3 0.12, sha2 0.11, blake2 0.11, shake 0.1, blake3 1.8).
- `blake2 0.11.0-rc.6` is a release candidate. When the stable `blake2 0.11` is published, the version requirement can be loosened to `"0.11"`.
- `blake3 1.8` still bundles its own copy of `digest 0.11` internally (via the `traits-preview` feature). The `multiple_crate_versions` clippy allow is retained until blake3 publishes a release that depends on the RustCrypto `digest 0.11` crate directly.

## [1.0.7] - 2026-07-29

### Added

- Coverage CI job. The `coverage` job in `.github/workflows/rust.yml` uses `cargo-llvm-cov` and uploads the result to Codecov. The crate had fmt, clippy, MSRV, and audit jobs before. It had no coverage collection.

### Changed

- Bumped the `multi-codec` pin from `1.0` to `1.1` and the `multi-util` pin from `1.0` to `1.1` for traceability. The `multi-codec 1.1.0` release rejects trailing bytes in `TryFrom<&[u8]>`. This crate does not call `Codec::try_from(&[u8])`. It uses `Codec::try_decode_from` and `Codec::try_from(&str)`. No source change was required.
- Rewrote `README.md`, `SECURITY.md`, and `CHANGELOG.md` in ASD-STE100 strict mode. Removed marketing language, passive voice, and long sentences.

## [1.0.6] - 2026-07-16

### Security

- Removed the unmaintained `serde_cbor` dev-dependency (RUSTSEC-2021-0127). Replaced it with `ciborium` (a maintained CBOR library) in all test code.

### Changed

- `Multihash` non-human-readable `Deserialize` path now uses `deserialize_byte_buf` with a `ByteBufVisitor`. The visitor accepts borrowed bytes, owned bytes, and byte buffers. It is compatible with `serde_test`, `serde_cbor`, and `ciborium`. The previous `&'de [u8]` bound only worked with deserializers that lend borrowed slices.
- Added `cbor_to_vec` helper functions in test modules. They wrap `ciborium::into_writer` to replace `serde_cbor::to_vec`.
- Replaced `serde_cbor::from_slice` with `ciborium::from_reader`.
- Changed `test_serde_cbor` from exact-byte comparison to round-trip verification. `ciborium` may encode differently than `serde_cbor`.

### Dependencies

- Removed the `serde_cbor = "0.11"` dev-dependency.
- Added the `ciborium = "0.2"` dev-dependency.
- The dependency count went from 146 to 144 crates.

## [1.0.5] - 2026-07-16

### Security

- Added the `subtle = "2"` dependency and implemented `impl ConstantTimeEq for Multihash`. It compares `codec` (via `u64::from`), `hash.len()`, and `hash` bytes in constant time with `subtle::ConstantTimeEq`. Use `mh.ct_eq(&other)` in timing-sensitive contexts instead of `PartialEq`.
- Added a doc note on the `Multihash` struct. It explains that `PartialEq` is not constant-time and `ct_eq` should be used in timing-sensitive contexts.

### Documentation

- Added `SECURITY.md`. It documents std-only status, constant-time comparison, decoded-size caps, and supported algorithms.

### Tests

- Added 4 `ct_eq` unit tests. They are `test_ct_eq_equal`, `test_ct_eq_unequal_hash`, `test_ct_eq_unequal_codec`, and `test_ct_eq_unequal_length`.

## [1.0.4] - 2026-07-15

### Added

- `#![deny(unsafe_code)]` at the crate root.
- `#[must_use]` on `Builder::with_hash()` and `Builder::with_base_encoding()`. These methods return `Self`.
- `#[must_use]` on `Error::unsupported_hash()`, `Error::invalid_digest_length()`, `Error::hash_compute_failed()`, and `Error::kind()`.
- `# Errors` doc sections on `Builder::new_from_bytes()`, `Builder::try_build()`, and `Builder::try_build_encoded()`.
- MSRV declared. `rust-version = "1.85"` in `Cargo.toml`. CI verifies the MSRV with a dedicated job.
- `cargo audit` job in CI.
- `cargo fmt --check` and `clippy -D warnings` steps in CI.
- Clippy lint configuration. `[lints.clippy]` with `pedantic`, `nursery`, and `cargo` groups set to `warn`. `[lints.rust] unsafe_code = "deny"`. `multiple_crate_versions` is allowed. `blake3` pulls in `digest 0.11` while other RustCrypto crates use `0.10`.

### Changed

- Edition 2024. Updated from Rust 2021.
- `From<Multihash> for Vec<u8>` now pre-calculates the total size. It uses a single `with_capacity` + `extend_from_slice` instead of two `append` calls that each allocate intermediate `Vec<u8>` buffers.
- `Multihash` now derives `Hash`. This enables use in `HashMap` and `HashSet`.
- Resolved all clippy pedantic, nursery, and cargo warnings across source, tests, and benchmarks.
- Updated `README.md` with comprehensive documentation.

## [1.0.3] - 2026-07-14

### Changed

- Bumped the version and updated documentation.

## [1.0.2] - 2026-07-14

### Changed

- Updated dependencies to published crates.io versions.

## [1.0.1] - 2026-07-13

### Fixed

- Fixed codec name references after the multicodec table sync. The affected files are `error.rs`, `mh.rs`, `serde/de.rs`, and `types.rs`.

## [1.0.0] - 2026-07-13

### Changed

- Synced from the bettersign workspace (`bs-multihash` 0.7.0).
- Renamed the crate from `bs-multihash` to `multi-hash`.
- Added the `types.rs` module with type-safe wrappers.
- Added a test suite for edge cases, integration, proptests, and security.
- Initial published release on crates.io as `multi-hash`.

[2.0.0]: https://github.com/cryptidtech/multi-hash/compare/v1.1.2...v2.0.0
[1.1.2]: https://github.com/cryptidtech/multi-hash/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/cryptidtech/multi-hash/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/cryptidtech/multi-hash/compare/v1.0.7...v1.1.0
[1.0.7]: https://github.com/cryptidtech/multi-hash/compare/v1.0.6...v1.0.7
[1.0.6]: https://github.com/cryptidtech/multi-hash/compare/v1.0.5...v1.0.6
[1.0.5]: https://github.com/cryptidtech/multi-hash/compare/v1.0.4...v1.0.5
[1.0.4]: https://github.com/cryptidtech/multi-hash/compare/v1.0.0...v1.0.4
[1.0.3]: https://github.com/cryptidtech/multi-hash/releases/tag/v1.0.3
[1.0.2]: https://github.com/cryptidtech/multi-hash/releases/tag/v1.0.2
[1.0.1]: https://github.com/cryptidtech/multi-hash/releases/tag/v1.0.1
[1.0.0]: https://github.com/cryptidtech/multi-hash/releases/tag/v1.0.0