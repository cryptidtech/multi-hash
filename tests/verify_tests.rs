// SPDX-License-Identifier: Apache-2.0
//! The policy-aware verify path of `Multihash` (MH-03)
//!
//! `Multihash::verify` recomputes the digest of the verified data through
//! the codec's output policy and compares it in constant time against the
//! recorded digest, gated by a caller policy. `Multihash::is_allowed`
//! answers the membership question against the build profile's default
//! policy: the `pqc` profile allows `PQC_HASH_CODECS`, the `fips` profile
//! allows `SAFE_FIPS_CODECS`, and every other build allows
//! `SAFE_HASH_CODECS`. This target needs the `sha2` feature.
#![cfg(feature = "sha2")]

use multi_codec::Codec;
use multi_hash::{Builder, Multihash};

/// build a multihash of `data` with `codec`, streaming the data
fn hash_bytes(codec: Codec, data: &[u8]) -> Multihash {
    let mut builder = Builder::new(codec).unwrap();
    builder.update(data);
    builder.try_build().unwrap()
}

/// a recorded digest verifies the data it hashes
#[test]
fn test_verify_accepts_valid_data() {
    let mh = hash_bytes(Codec::Sha2512, b"verify me");
    let ok = mh.verify(b"verify me", &[Codec::Sha2512]).unwrap();
    assert!(ok);
}

/// a recorded digest verifies only the data it hashes: the data behind the
/// digest rejects
#[test]
fn test_verify_rejects_tampered_data() {
    let mh = hash_bytes(Codec::Sha2512, b"verify me");
    let ok = mh.verify(b"tampered", &[Codec::Sha2512]).unwrap();
    assert!(!ok);
}

/// a codec outside the policy is not verified by it: the policy gates the
/// verify path, as the audit fixes
#[test]
fn test_verify_rejects_policy_mismatch() {
    let mh = hash_bytes(Codec::Sha2512, b"verify me");
    let ok = mh.verify(b"verify me", &[Codec::Sha3256]).unwrap();
    assert!(!ok);
}

/// the verify path squeezes an XOF digest at the recorded digest length,
/// through the codec's output policy
#[cfg(feature = "shake")]
#[test]
fn test_verify_squeezes_xof_length() {
    let mut builder = Builder::new(Codec::Shake256).unwrap();
    builder.update(b"verify me");
    builder.output_len(64);
    let mh = builder.try_build().unwrap();
    let ok = mh
        .verify(b"verify me", &[Codec::Shake256, Codec::Sha2512])
        .unwrap();
    assert!(ok);

    let tampered = mh.verify(b"tampered", &[Codec::Shake256]).unwrap();
    assert!(!tampered);
}

/// the `pqc` profile answers `is_allowed` against `PQC_HASH_CODECS`
#[cfg(feature = "pqc")]
#[test]
fn test_is_allowed_default_policy() {
    let allowed = hash_bytes(Codec::Sha2512, b"policy");
    assert!(allowed.is_allowed());

    // sha3-256 is FIPS-safe but not post-quantum: the pqc profile wins
    // when both features are enabled. The build of the profile cannot
    // produce the digest, so a decoded multihash answers the ask.
    #[cfg(feature = "multiformats")]
    {
        let mut bytes = vec![0x16u8, 0x20];
        bytes.extend_from_slice(&[0u8; 32]);
        let not_allowed = Multihash::try_from(bytes.as_ref()).unwrap();
        assert!(!not_allowed.is_allowed());
    }
    // without the multiformats wire form, the identity marker of the
    // default multihash carries a codec outside every profile list
    #[cfg(not(feature = "multiformats"))]
    {
        assert!(!Multihash::default().is_allowed());
    }
}

/// the `fips` profile answers `is_allowed` against `SAFE_FIPS_CODECS`
#[cfg(all(feature = "fips", not(feature = "pqc")))]
#[test]
fn test_is_allowed_default_policy() {
    let allowed = hash_bytes(Codec::Sha2512, b"policy");
    assert!(allowed.is_allowed());
}

/// BLAKE2 is approved nowhere: the `fips` profile rejects it, even though
/// the codec builds through the `blake2` feature
#[cfg(all(feature = "fips", not(feature = "pqc"), feature = "blake2"))]
#[test]
fn test_is_allowed_fips_rejects_blake2() {
    let not_allowed = hash_bytes(Codec::Blake2B512, b"policy");
    assert!(!not_allowed.is_allowed());
}

/// a build without a profile answers `is_allowed` against
/// `SAFE_HASH_CODECS`: sha2-512 builds but sits outside the safe list
#[cfg(all(not(feature = "fips"), not(feature = "pqc"), not(feature = "blake3")))]
#[test]
fn test_is_allowed_default_policy() {
    let not_allowed = hash_bytes(Codec::Sha2512, b"policy");
    assert!(!not_allowed.is_allowed());
}

/// a build without a profile answers `is_allowed` against
/// `SAFE_HASH_CODECS`: a squeezed Blake3 digest sits inside the safe list
#[cfg(all(not(feature = "fips"), not(feature = "pqc"), feature = "blake3"))]
#[test]
fn test_is_allowed_default_policy() {
    let mut builder = Builder::new(Codec::Blake3).unwrap();
    builder.update(b"policy");
    builder.output_len(32);
    let allowed = builder.try_build().unwrap();
    assert!(allowed.is_allowed());
}
