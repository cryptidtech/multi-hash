// SPDX-License-Identifier: Apache-2.0
//! Security-focused tests for multi-hash
#![cfg(all(
    feature = "blake2",
    feature = "blake3",
    feature = "sha2",
    feature = "sha3",
    feature = "shake"
))]

use multi_codec::Codec;
#[cfg(not(feature = "pqc"))]
use multi_hash::SAFE_HASH_CODECS;
use multi_hash::{Builder, Error, Multihash};
#[cfg(not(feature = "pqc"))]
use multi_util::CodecInfo;

/// the output length these tests request for an XOF codec
///
/// Fixed-output codecs ignore an output length, so the helper applies
/// only to the XOF arms, `Blake3`, `Shake128`, and `Shake256`.
#[cfg(not(feature = "pqc"))]
const fn xof_output_len(codec: Codec) -> Option<usize> {
    match codec {
        Codec::Blake3 | Codec::Shake128 => Some(32),
        Codec::Shake256 => Some(64),
        _ => None,
    }
}

/// build a multihash of `data` with `codec`, streaming the data
#[cfg(not(feature = "pqc"))]
fn hash_bytes(codec: Codec, data: &[u8]) -> Multihash {
    let mut builder = Builder::new(codec).unwrap();
    builder.update(data);
    if let Some(output_len) = xof_output_len(codec) {
        builder.output_len(output_len);
    }
    builder.try_build().unwrap()
}

/// Test that invalid codec is rejected
#[test]
fn test_invalid_codec_rejected() {
    let result = Builder::new(Codec::DagCbor);
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), Error::UnsupportedHash { .. }));
}

/// Test that empty hash data is detected
#[cfg(not(feature = "pqc"))]
#[test]
fn test_missing_hash_detected() {
    let result = Builder::new(Codec::Sha2256).unwrap().try_build();
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), Error::MissingHash));
}

/// Test malformed multihash data is rejected
#[test]
#[cfg(feature = "multiformats")]
fn test_malformed_data_rejected() {
    // Invalid varint encoding
    let invalid = vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
    let result = Multihash::try_from(invalid.as_ref());
    assert!(result.is_err());
}

/// Test truncated multihash is rejected
#[test]
#[cfg(feature = "multiformats")]
fn test_truncated_multihash() {
    // Just a codec byte, no length or hash data
    let truncated = vec![0x12]; // SHA2-256 codec
    let result = Multihash::try_from(truncated.as_ref());
    assert!(result.is_err());
}

/// Test empty byte array is rejected
#[test]
#[cfg(feature = "multiformats")]
fn test_empty_bytes_rejected() {
    let result = Multihash::try_from(&[] as &[u8]);
    assert!(result.is_err());
}

/// Test concurrent hash computation
#[cfg(not(feature = "pqc"))]
#[test]
fn test_concurrent_hashing() {
    use std::sync::Arc;
    use std::thread;

    let data = Arc::new(b"concurrent test data".to_vec());
    let mut handles = vec![];

    for _ in 0..4 {
        let data_clone = Arc::clone(&data);
        let handle = thread::spawn(move || {
            for _ in 0..10 {
                let mh = hash_bytes(Codec::Sha2256, data_clone.as_ref());
                assert_eq!(mh.codec(), Codec::Sha2256);
            }
        });
        handles.push(handle);
    }

    for handle in handles {
        handle.join().unwrap();
    }
}

/// Test that same input produces same hash across threads
#[cfg(not(feature = "pqc"))]
#[test]
fn test_deterministic_across_threads() {
    use std::thread;

    let data = b"deterministic test";

    let mh1 = hash_bytes(Codec::Sha2256, data);

    let handle = thread::spawn(move || hash_bytes(Codec::Sha2256, data));

    let mh2 = handle.join().unwrap();
    assert_eq!(mh1, mh2);
}

/// Test null multihash is safe
#[test]
fn test_null_safety() {
    use multi_trait::Null;

    let null_mh = Multihash::null();
    assert!(null_mh.is_null());

    // Encoding null should not panic
    #[cfg(feature = "multiformats")]
    {
        let bytes: Vec<u8> = null_mh.into();
        let decoded = Multihash::try_from(bytes.as_ref()).unwrap();
        assert!(decoded.is_null());
    }
}

/// Test error types are Send + Sync
#[test]
fn test_error_send_sync() {
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}

    assert_send::<Error>();
    assert_sync::<Error>();
}

/// Test all safe hash codecs work
#[cfg(not(feature = "pqc"))]
#[test]
fn test_safe_hash_codecs_functional() {
    let data = b"safety test data";

    for &codec in &SAFE_HASH_CODECS {
        let mh = hash_bytes(codec, data);

        assert_eq!(mh.codec(), codec);

        // Should roundtrip
        #[cfg(feature = "multiformats")]
        {
            let bytes: Vec<u8> = mh.clone().into();
            let decoded = Multihash::try_from(bytes.as_ref()).unwrap();
            assert_eq!(mh, decoded);
        }
    }
}

/// every decode path rejects a digest whose length does not match the
/// codec's output policy, and carries the rejection `InvalidDigestLength`
/// (MH-01)
#[cfg(all(feature = "multiformats", feature = "serde"))]
#[test]
fn test_decode_rejects_digest_length_mismatch() {
    // sha2-256 carries a 32-octet digest; 16 octets frame well but match
    // no policy row
    let mut bytes = vec![0x12u8, 0x10];
    bytes.extend_from_slice(&[0u8; 16]);
    let error = Multihash::try_from(bytes.as_ref()).unwrap_err();
    assert!(
        matches!(
            error,
            Error::InvalidDigestLength {
                algorithm: Codec::Sha2256,
                expected: 32,
                actual: 16
            }
        ),
        "the decode of a mismatched sha2-256 digest must reject with \
         InvalidDigestLength, got {error:?}"
    );
}

/// the decode paths reject a known codec that is not a hashing codec
/// (MH-02)
#[cfg(all(feature = "multiformats", feature = "serde"))]
#[test]
fn test_decode_rejects_non_hash_codec() {
    // raw is 0x55: a known multicodec that hashes nothing, so it carries
    // no OUTPUT_POLICIES row
    let mut bytes = vec![0x55u8, 0x04];
    bytes.extend_from_slice(&[0u8; 4]);
    let error = Multihash::try_from(bytes.as_ref()).unwrap_err();
    assert!(
        matches!(error, Error::UnsupportedHash { .. }),
        "the decode of a non-hash codec must reject, got {error:?}"
    );
}

/// the identity codec decodes only through the digest cap the crate names
/// `MAX_IDENTITY_LEN`: 64 octets decode, 65 reject (MH-02)
#[cfg(all(feature = "multiformats", feature = "serde"))]
#[test]
fn test_decode_rejects_identity_over_cap() {
    // the cap edge: a 64-octet identity digest decodes
    let mut cap = vec![0x00u8, 64];
    cap.extend_from_slice(&[7u8; 64]);
    assert!(
        Multihash::try_from(cap.as_ref()).is_ok(),
        "a 64-octet identity digest must decode"
    );

    // one octet above the cap rejects
    let mut over = vec![0x00u8, 65];
    over.extend_from_slice(&[7u8; 65]);
    let error = Multihash::try_from(over.as_ref()).unwrap_err();
    assert!(
        matches!(
            error,
            Error::InvalidDigestLength {
                algorithm: Codec::Identity,
                expected: 64,
                actual: 65
            }
        ),
        "the decode of a 65-octet identity digest must reject with \
         InvalidDigestLength, got {error:?}"
    );
}

/// the `TryFrom` form rejects bytes behind one multihash instead of
/// discarding them (MH-04)
#[cfg(all(feature = "multiformats", feature = "serde"))]
#[test]
fn test_try_from_rejects_trailing_bytes() {
    let mut bytes = vec![0x12u8, 0x20];
    bytes.extend_from_slice(&[0u8; 32]);
    bytes.push(0xff);
    let error = Multihash::try_from(bytes.as_ref()).unwrap_err();
    assert!(
        matches!(
            error,
            Error::Multiutil(multi_util::Error::TrailingData { .. })
        ),
        "the TryFrom form must reject trailing bytes, got {error:?}"
    );
}
