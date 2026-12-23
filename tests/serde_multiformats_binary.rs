// SPDX-License-Identifier: Apache-2.0
//! The serde pass of the multiformats wire form: the binary formats
//!
//! Binary formats carry the multiformats bytes of a multihash: the varint
//! of the hashing codec, then the varint digest length, then the digest
//! bytes. One serialized value is one multihash, so an input that carries
//! trailing bytes behind the digest rejects. Human-readable formats carry
//! the struct of the codec name and the multibase digest; this target does
//! not look at them. This target needs the `serde` and `multiformats`
//! features.
//!
//! The compact pins of this target also cover the binary serde form before
//! the split of the wire forms: the pins are verbatim from the single-form
//! implementation of multi-hash 4.
#![cfg(all(feature = "blake2", feature = "sha2"))]
#![cfg(not(feature = "pqc"))]

use multi_codec::Codec;
use multi_hash::{Builder, Multihash};
use multi_trait::Null;
use serde::{Deserialize, Serialize};
use serde_test::{Configure, Token, assert_tokens};

/// build a multihash of `data` with `codec`, streaming the data
#[cfg(feature = "blake2")]
fn hash_bytes(codec: Codec, data: &[u8]) -> Multihash {
    let mut builder = Builder::new(codec).unwrap();
    builder.update(data);
    builder.try_build().unwrap()
}

/// Serialize a value to CBOR bytes using `ciborium` (replaces the
/// unmaintained `serde_cbor` dev-dependency).
#[cfg(feature = "blake2")]
fn cbor_to_vec<T: Serialize>(value: &T) -> Vec<u8> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf).expect("CBOR serialize");
    buf
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Wrapper {
    v: Multihash,
}

// the compact pins

#[test]
#[cfg(feature = "blake2")]
fn test_serde_compact() {
    let mh = hash_bytes(Codec::Blake2S256, b"for great justice, move every zig!");

    assert_tokens(
        &mh.compact(), // convert to Tagged<MultihashImpl>
        &[Token::BorrowedBytes(&[
            0xE0, 0xE4, 0x02, // Codec::Blake2S256 as varuint
            0x20, 0x64, 0x22, 0x03, 0x12, 0x5d, 0x59, 0xe8, 0xb9, 0x3e, 0xdb, 0x67, 0x6f, 0xc7,
            0x8d, 0xe9, 0xc5, 0x87, 0xcf, 0x52, 0xcc, 0xc6, 0xf2, 0x19, 0x03, 0x2d, 0xa1, 0xf3,
            0x77, 0x08, 0x23, 0x32, 0xb0,
        ])],
    );
}

#[test]
fn test_null_serde_compact() {
    let mh = Multihash::null();
    assert_tokens(
        &mh.compact(),
        &[
            // 0x00 is Codec::identity
            // 0x00 is digest length
            Token::BorrowedBytes(&[0x00, 0x00]),
        ],
    );
}

// the binary formats carry the multiformats bytes

#[test]
#[cfg(feature = "blake2")]
fn test_cbor_round_trip() {
    let mh1 = hash_bytes(Codec::Blake2S256, b"for great justice, move every zig!");
    let v = cbor_to_vec(&mh1);
    // Note: ciborium may encode differently than serde_cbor, so we verify
    // round-trip instead of exact byte output.
    let mh2: Multihash = ciborium::from_reader(v.as_slice()).unwrap();
    assert_eq!(mh1, mh2);
}

#[test]
#[cfg(feature = "blake2")]
fn test_cbor_wrapped_round_trip() {
    let w1 = Wrapper {
        v: hash_bytes(Codec::Blake2S256, b"for great justice, move every zig!"),
    };
    let bytes = cbor_to_vec(&w1);
    let w2: Wrapper = ciborium::from_reader(bytes.as_slice()).unwrap();
    assert_eq!(w1, w2);
}

#[test]
#[cfg(feature = "sha2")]
fn test_cbor_carries_the_multiformats_bytes() {
    // The multiformats bytes of the sha2-256 multihash of `multihash`: the
    // varint `12` of the codec, the varint `20` of the digest length, and
    // the 32 digest bytes, 34 bytes in total. CBOR carries them as one byte
    // string: the extended-length header `58 22`, then the wire bytes.
    let mh = hash_bytes(Codec::Sha2256, b"multihash");
    assert_eq!(&cbor_to_vec(&mh)[..2], &[0x58, 0x22]);
    assert_eq!(
        &cbor_to_vec(&mh)[2..],
        &[
            0x12, 0x20, 0x9c, 0xbc, 0x07, 0xc3, 0xf9, 0x91, 0x72, 0x58, 0x36, 0xa3, 0xaa, 0x2a,
            0x58, 0x1c, 0xa2, 0x02, 0x91, 0x98, 0xaa, 0x42, 0x0b, 0x9d, 0x99, 0xbc, 0x0e, 0x13,
            0x1d, 0x9f, 0x3e, 0x2c, 0xbe, 0x47,
        ]
    );
}

#[test]
fn test_cbor_carries_the_null_multiformats_bytes() {
    // The null multihash is the varint of the identity codec `00`, then the
    // varint of the empty digest length `00`, two bytes. CBOR carries them
    // as one byte string of two bytes (0x42).
    let mh = Multihash::null();
    assert_eq!(cbor_to_vec(&mh), vec![0x42, 0x00, 0x00]);
}

#[test]
#[cfg(feature = "blake2")]
fn test_cbor_array_of_multiformats_bytes() {
    let value = ciborium::Value::Array(vec![
        0xE0u8.into(),
        0xE4u8.into(),
        0x02u8.into(),
        0x20u8.into(),
        0x64u8.into(),
        0x22u8.into(),
        0x03u8.into(),
        0x12u8.into(),
        0x5du8.into(),
        0x59u8.into(),
        0xe8u8.into(),
        0xb9u8.into(),
        0x3eu8.into(),
        0xdbu8.into(),
        0x67u8.into(),
        0x6fu8.into(),
        0xc7u8.into(),
        0x8du8.into(),
        0xe9u8.into(),
        0xc5u8.into(),
        0x87u8.into(),
        0xcfu8.into(),
        0x52u8.into(),
        0xccu8.into(),
        0xc6u8.into(),
        0xf2u8.into(),
        0x19u8.into(),
        0x03u8.into(),
        0x2du8.into(),
        0xa1u8.into(),
        0xf3u8.into(),
        0x77u8.into(),
        0x08u8.into(),
        0x23u8.into(),
        0x32u8.into(),
        0xb0u8.into(),
    ]);
    let bytes = cbor_to_vec(&value);
    let decoded: Multihash = ciborium::from_reader(bytes.as_slice()).unwrap();
    assert_eq!(
        decoded,
        hash_bytes(Codec::Blake2S256, b"for great justice, move every zig!")
    );
}

// the rejection rules of the multiformats form

#[test]
#[cfg(feature = "sha2")]
fn test_cbor_rejects_trailing_bytes_behind_the_digest() {
    // The multiformats bytes of the sha2-256 multihash of `multihash`,
    // then a trailing byte
    let mut bytes = vec![0x12, 0x20];
    bytes.extend_from_slice(&[
        0x9c, 0xbc, 0x07, 0xc3, 0xf9, 0x91, 0x72, 0x58, 0x36, 0xa3, 0xaa, 0x2a, 0x58, 0x1c, 0xa2,
        0x02, 0x91, 0x98, 0xaa, 0x42, 0x0b, 0x9d, 0x99, 0xbc, 0x0e, 0x13, 0x1d, 0x9f, 0x3e, 0x2c,
        0xbe, 0x47,
    ]);
    bytes.push(0xFF);
    let value = ciborium::Value::Bytes(bytes);
    let bytes = cbor_to_vec(&value);
    assert!(ciborium::from_reader::<Multihash, _>(bytes.as_slice()).is_err());
}

#[test]
#[cfg(feature = "sha2")]
fn test_cbor_rejects_a_digest_longer_than_the_input() {
    // The multiformats bytes of the sha2-256 multihash of `multihash`, with
    // the last digest byte dropped: the length varint claims 32 bytes, but
    // only 31 follow
    let mut bytes = Vec::from(&hash_bytes(Codec::Sha2256, b"multihash"));
    bytes.pop();
    let value = ciborium::Value::Bytes(bytes);
    let bytes = cbor_to_vec(&value);
    assert!(ciborium::from_reader::<Multihash, _>(bytes.as_slice()).is_err());
}

#[test]
#[cfg(feature = "sha2")]
fn test_cbor_round_trip_carries_one_value() {
    // One serialized value is one multihash: the two multiformats byte
    // strings of two multihashes concatenated are one truncated digest of
    // the first, whose decode rejects
    let first = hash_bytes(Codec::Sha2256, b"multihash");
    let second: Vec<u8> = hash_bytes(Codec::Sha2256, b"multi").into();

    let mut wire = Vec::from(&first);
    wire.extend_from_slice(&second[..2]);
    let value = ciborium::Value::Bytes(wire);
    let bytes = cbor_to_vec(&value);
    assert!(ciborium::from_reader::<Multihash, _>(bytes.as_slice()).is_err());
}

// the guideline binary formats

#[test]
#[cfg(feature = "blake2")]
fn test_postcard_round_trip() {
    let w1 = Wrapper {
        v: hash_bytes(Codec::Blake2S256, b"for great justice, move every zig!"),
    };
    let bytes = postcard::to_allocvec(&w1).unwrap();
    let w2: Wrapper = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(w1, w2);
}

#[test]
#[cfg(feature = "blake2")]
fn test_serde_bare_round_trip() {
    let w1 = Wrapper {
        v: hash_bytes(Codec::Blake2S256, b"for great justice, move every zig!"),
    };
    let bytes = serde_bare::to_vec(&w1).unwrap();
    let w2: Wrapper = serde_bare::from_slice(&bytes).unwrap();
    assert_eq!(w1, w2);
}

#[test]
#[cfg(feature = "blake2")]
fn test_serde_cbor_2_round_trip() {
    let w1 = Wrapper {
        v: hash_bytes(Codec::Blake2S256, b"for great justice, move every zig!"),
    };
    let bytes = serde_cbor_2::to_vec(&w1).unwrap();
    let w2: Wrapper = serde_cbor_2::from_slice(&bytes).unwrap();
    assert_eq!(w1, w2);
}
