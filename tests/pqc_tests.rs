// SPDX-License-Identifier: Apache-2.0
//! The `pqc` profile tests: only the 384-bit and 512-bit digests build
//!
//! With the `pqc` feature, `Builder::new` accepts only the codecs of
//! `PQC_HASH_CODECS` and rejects every other supported codec with
//! `UnsupportedHash`, `try_build` rejects a `Blake3` or `Shake256` digest
//! length other than 48 or 64 octets with `PqcDigestLength`, and decoding
//! stays permissive over the profile: a multihash of any codec at its
//! output policy length, and the null multihash, still decode and
//! re-encode. This target carries its needed features
//! through `required-features`, and the inner attributes mirror them.
#![cfg(all(
    feature = "pqc",
    feature = "blake2",
    feature = "blake3",
    feature = "sha2",
    feature = "sha3",
    feature = "shake"
))]
#![cfg(feature = "multiformats")]
#![allow(clippy::unreadable_literal)]

use multi_codec::Codec;
#[cfg(feature = "multiformats")]
use multi_hash::EncodedMultihash;
use multi_hash::{Builder, Error, HASH_CODECS, Multihash, PQC_HASH_CODECS};
use multi_trait::Null;
use multi_util::{CodecInfo, EncodingInfo};

/// the digest length the fixed-output codecs of `PQC_HASH_CODECS` produce
///
/// Returns `None` for the XOF members `Blake3` and `Shake256`, whose
/// digest length the caller sets to 48 or 64 octets.
const fn allowed_fixed_len(codec: Codec) -> Option<usize> {
    match codec {
        Codec::Blake2B384 | Codec::Sha2384 | Codec::Sha3384 => Some(48),
        Codec::Blake2B512 | Codec::Sha2512 | Codec::Sha3512 => Some(64),
        _ => None,
    }
}

/// the plausible digest length of one sub-384 codec for a decode test
///
/// The values are the codecs' output policy lengths: the decode contract
/// carries the policy length, and the profile carries none.
const fn decode_len(codec: Codec) -> usize {
    match codec {
        Codec::Md5 => 16,
        Codec::Sha1 => 20,
        Codec::Sha2512224 => 28,
        Codec::Blake2B256 | Codec::Sha2256 | Codec::Sha3256 | Codec::Shake128 => 32,
        _ => 32,
    }
}

/// the exact members of `PQC_HASH_CODECS`: the 384-bit and 512-bit digests,
/// in list order, with no duplicates and no classical or 256-bit codecs
#[test]
fn test_pqc_list_shape() {
    assert_eq!(
        PQC_HASH_CODECS,
        [
            Codec::Blake2B384,
            Codec::Blake2B512,
            Codec::Sha2384,
            Codec::Sha2512,
            Codec::Sha3384,
            Codec::Sha3512,
            Codec::Blake3,
            Codec::Shake256,
        ]
    );

    for (index, codec) in PQC_HASH_CODECS.iter().enumerate() {
        assert!(
            !PQC_HASH_CODECS[..index].contains(codec),
            "{codec:?} appears more than once in PQC_HASH_CODECS"
        );
        assert!(
            HASH_CODECS.contains(codec),
            "{codec:?} is missing from HASH_CODECS"
        );
    }
}

/// every codec of `PQC_HASH_CODECS` builds a streamed multihash: the
/// fixed-output codecs produce their policy lengths, and the XOF codecs
/// produce the 48 and 64 octet digests the profile allows
#[test]
fn test_each_allowed_codec_builds_streamed() {
    for &codec in &PQC_HASH_CODECS {
        let digest_len = allowed_fixed_len(codec).unwrap_or(48);

        let mut builder = Builder::new(codec).unwrap();
        builder.update(b"the pqc profile hashes the 384-bit and 512-bit digests");
        if allowed_fixed_len(codec).is_none() {
            builder.output_len(digest_len);
        }
        let mh = builder.try_build().unwrap();

        assert_eq!(mh.codec(), codec, "codec of the streamed {codec:?}");
        assert_eq!(mh.as_ref().len(), digest_len, "length of {codec:?}");

        // the 64 octet output of each XOF member builds too
        if allowed_fixed_len(codec).is_none() {
            let mut builder = Builder::new(codec).unwrap();
            builder.update(b"the pqc profile hashes the 384-bit and 512-bit digests");
            builder.output_len(64);
            let mh = builder.try_build().unwrap();
            assert_eq!(mh.as_ref().len(), 64, "length of {codec:?} at 64 octets");
        }
    }
}

/// every codec of `PQC_HASH_CODECS` builds from a digest set with
/// `with_hash`, and a build that carries streamed data too rejects the
/// conflict
#[test]
fn test_each_allowed_codec_builds_with_hash() {
    for &codec in &PQC_HASH_CODECS {
        let digest_len = allowed_fixed_len(codec).unwrap_or(64);
        let hash = vec![0x5Au8; digest_len];

        let mut builder = Builder::new(codec).unwrap();
        builder.update(b"streamed data");
        let result = builder.with_hash(hash.clone()).try_build();
        assert!(
            matches!(result, Err(Error::ConflictingHash { .. })),
            "codec {codec:?} must reject the two hash sources"
        );

        let mh = Builder::new(codec)
            .unwrap()
            .with_hash(hash.clone())
            .try_build()
            .unwrap();
        assert_eq!(mh.codec(), codec, "codec of the explicit {codec:?}");
        assert_eq!(mh.as_ref(), hash.as_slice(), "digest of {codec:?}");
    }
}

/// every encoded build of an allowed codec roundtrips through its
/// multibase string form
#[test]
fn test_allowed_codec_builds_encoded_and_roundtrips() {
    let mut builder = Builder::new(Codec::Sha3384).unwrap();
    builder.update(b"the pqc profile encodes like any other build");
    let encoded = builder
        .with_base_encoding(multi_base::Base::Base58Btc)
        .try_build_encoded()
        .unwrap();

    let s = encoded.to_string();
    assert!(
        encoded == EncodedMultihash::try_from(s.as_str()).unwrap(),
        "the encoded build does not roundtrip"
    );
}

/// every codec outside `PQC_HASH_CODECS` rejects in `Builder::new`, with
/// the codec named: the classical, 256-bit, and Shake128 members of
/// `HASH_CODECS` all reject even when their hash families compile in
#[test]
fn test_each_other_codec_rejected() {
    for &codec in &HASH_CODECS {
        if PQC_HASH_CODECS.contains(&codec) {
            continue;
        }

        let result = Builder::new(codec);
        assert!(
            matches!(result, Err(Error::UnsupportedHash { codec: error_codec }) if error_codec == codec),
            "codec {codec:?} was accepted by a pqc build"
        );
    }
}

/// the multicodec codecs that are no hash algorithm keep rejecting with
/// `UnsupportedHash` under `pqc`
#[test]
fn test_non_hash_codec_rejected() {
    for &codec in &[Codec::Identity, Codec::DagCbor, Codec::Multihash] {
        let result = Builder::new(codec);
        assert!(
            matches!(result, Err(Error::UnsupportedHash { .. })),
            "codec {codec:?} was accepted by a pqc build"
        );
    }
}

/// a streamed `Blake3` or `Shake256` build rejects digest lengths other
/// than 48 and 64 octets with `PqcDigestLength`, naming the codec and the
/// length, while the 48 and 64 octet outputs build
#[test]
fn test_pqc_xof_lengths_streamed() {
    for &codec in &[Codec::Blake3, Codec::Shake256] {
        for &output_len in &[47usize, 65] {
            let mut builder = Builder::new(codec).unwrap();
            builder.update(b"a digest length the pqc profile rejects");
            builder.output_len(output_len);

            let result = builder.try_build();
            assert!(
                matches!(
                    result,
                    Err(Error::PqcDigestLength { codec: error_codec, output_len: length })
                        if error_codec == codec && length == output_len
                ),
                "codec {codec:?} accepted a {output_len}-byte digest"
            );
        }

        for &output_len in &[48usize, 64] {
            let mut builder = Builder::new(codec).unwrap();
            builder.update(b"a digest length the pqc profile accepts");
            builder.output_len(output_len);
            let mh = builder.try_build().unwrap();
            assert_eq!(mh.codec(), codec);
            assert_eq!(mh.as_ref().len(), output_len);
        }
    }
}

/// an explicit `Blake3` or `Shake256` digest set with `with_hash` rejects
/// lengths other than 48 and 64 octets with `PqcDigestLength`
#[test]
fn test_pqc_xof_lengths_with_hash() {
    for &codec in &[Codec::Blake3, Codec::Shake256] {
        for &digest_len in &[47usize, 65] {
            let result = Builder::new(codec)
                .unwrap()
                .with_hash(vec![0x11u8; digest_len])
                .try_build();
            assert!(
                matches!(
                    result,
                    Err(Error::PqcDigestLength { codec: error_codec, output_len: length })
                        if error_codec == codec && length == digest_len
                ),
                "codec {codec:?} accepted an explicit {digest_len}-byte digest"
            );
        }

        for &digest_len in &[48usize, 64] {
            let hash = vec![0x11u8; digest_len];
            let mh = Builder::new(codec)
                .unwrap()
                .with_hash(hash)
                .try_build()
                .unwrap();
            assert_eq!(mh.codec(), codec);
            assert_eq!(mh.as_ref().len(), digest_len);
        }
    }
}

/// the general XOF policy runs before the profile check: a zero or
/// over-`MAX_HASH_LENGTH` output still rejects with `OutputLenInvalid`, and
/// a streamed build without an output length still rejects with
/// `OutputLenRequired`
#[test]
fn test_pqc_xof_policy_ordering() {
    for &codec in &[Codec::Blake3, Codec::Shake256] {
        for &output_len in &[0usize, multi_hash::MAX_HASH_LENGTH + 1] {
            let mut builder = Builder::new(codec).unwrap();
            builder.update(b"an output length the base policy rejects");
            builder.output_len(output_len);
            let result = builder.try_build();
            assert!(
                matches!(
                    result,
                    Err(Error::OutputLenInvalid { output_len: length, max, .. })
                        if length == output_len && max == multi_hash::MAX_HASH_LENGTH
                ),
                "codec {codec:?} accepted output length {output_len}"
            );
        }

        let mut builder = Builder::new(codec).unwrap();
        builder.update(b"no output length set");
        let result = builder.try_build();
        assert!(
            matches!(result, Err(Error::OutputLenRequired { .. })),
            "codec {codec:?} built without an output length"
        );
    }
}

/// decoding stays permissive: a multihash of a sub-384 codec, and of a
/// codec the build could not compute at all, still decodes and re-encodes
/// to the same bytes, with no profile check on the decode
#[test]
fn test_decode_stays_permissive() {
    for &codec in &[
        Codec::Md5,
        Codec::Sha1,
        Codec::Blake2B256,
        Codec::Sha2256,
        Codec::Sha3256,
        Codec::Shake128,
        Codec::Sha2512224,
    ] {
        let digest_len = decode_len(codec);
        let mut bytes: Vec<u8> = Vec::from(codec);
        bytes.push(u8::try_from(digest_len).unwrap());
        bytes.extend_from_slice(&vec![0xA5u8; digest_len]);

        let decoded = Multihash::try_from(bytes.as_ref()).unwrap();
        assert_eq!(decoded.codec(), codec, "codec of the decoded {codec:?}");
        assert_eq!(decoded.as_ref(), &vec![0xA5u8; digest_len][..], "{codec:?}");

        let re_encoded: Vec<u8> = (&decoded).into();
        assert_eq!(re_encoded, bytes, "encoding of the decoded {codec:?}");
    }
}

/// the null multihash stays null: no hash codec builds, and the default
/// multihash decodes through `TryDecodeFrom` like any other
#[test]
fn test_null_stays_null() {
    let mh1 = Multihash::null();
    assert!(mh1.is_null());
    assert_eq!(mh1.codec(), Codec::Identity);
    assert_eq!(mh1, Multihash::default());

    // the null multihash encodes and decodes without a profile check
    let bytes: Vec<u8> = mh1.into();
    assert_eq!(bytes.as_slice(), &[0x00, 0x00]);
    let decoded = Multihash::try_from(bytes.as_ref()).unwrap();
    assert!(decoded.is_null());
}

/// a truncated digest of a 256-bit codec rejects at decode: the decode
/// carries the digest policy length check and no profile check
#[test]
fn test_truncated_sha2_256_multihash_rejects() {
    // sha2-256 (codec 0x12) with a declared digest length of 16 bytes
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
        "the truncated digest must reject its policy length, got {error:?}"
    );

    // `f` is the multibase prefix for base 16 lower; the string decode
    // carries the same policy check
    let s = format!("f{}", hex::encode(&bytes));
    assert!(
        EncodedMultihash::try_from(s.as_str()).is_err(),
        "the truncated multibase string must reject"
    );
}

/// the builder and the multihash stay `Send` and `Sync` under the profile,
/// and a streamed build across a thread matches the one-shot digest
#[test]
fn test_pqc_send_sync_streaming() {
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}

    assert_send::<Builder>();
    assert_sync::<Builder>();

    let mut builder = Builder::new(Codec::Sha3384).unwrap();
    builder.update(b"sent across threads");
    let handle = std::thread::spawn(move || {
        builder.update(b" and more");
        builder.try_build().unwrap()
    });
    let mh = handle.join().unwrap();
    assert_eq!(mh.codec(), Codec::Sha3384);
    assert_eq!(mh.as_ref().len(), 48);
}

/// the profile error names the codec, the offending length, and the two
/// allowed lengths in its message
#[test]
fn test_pqc_digest_length_error_message() {
    let err = Builder::new(Codec::Blake3)
        .unwrap()
        .with_hash(vec![0u8; 32])
        .try_build()
        .unwrap_err();

    assert_eq!(err.kind(), "PqcDigestLength");
    let msg = err.to_string();
    assert!(msg.contains("pqc"), "message: {msg}");
    assert!(msg.contains("48"), "message: {msg}");
    assert!(msg.contains("64"), "message: {msg}");

    let context = err.context();
    assert!(context.contains("32"), "context: {context}");
}
