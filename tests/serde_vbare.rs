// SPDX-License-Identifier: Apache-2.0
//! The serde pass of the sealed VBARE wire form
//!
//! Binary formats carry the sealed bytes of a multihash: the two-byte
//! little-endian schema version, then the BARE body of the value, which is
//! the `uint` varint of the hashing codec and the `data` digest bytes. One
//! sealed message is one value, so an input that carries trailing bytes
//! behind the body, a varint that is not in its shortest form, a varint
//! above 64 bits, a truncated header, or an unknown version rejects.
//! Human-readable formats also accept the sealed bytes written as a
//! sequence, and carry the struct of the codec name and the multibase
//! digest, the readable form of every build. This target needs the `serde`
//! and `vbare` features.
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

/// the multiformats bytes of the sha2-256 multihash of `multihash`
///
/// The BARE body of the schema is the same byte string: the `uint` varint of
/// the codec, and the `data` digest.
const SHA2_256_BODY: &[u8] = &[
    0x12, 0x20, 0x9c, 0xbc, 0x07, 0xc3, 0xf9, 0x91, 0x72, 0x58, 0x36, 0xa3, 0xaa, 0x2a, 0x58, 0x1c,
    0xa2, 0x02, 0x91, 0x98, 0xaa, 0x42, 0x0b, 0x9d, 0x99, 0xbc, 0x0e, 0x13, 0x1d, 0x9f, 0x3e, 0x2c,
    0xbe, 0x47,
];

// the sealed pins

/// the sealed bytes of the sha2-256 multihash of `multihash`
///
/// The schema version of two bytes `[0x01, 0x00]`, then the BARE body: the
/// `uint` varint `12` of the codec, and the `data` of 32 digest bytes behind
/// the length varint `20`.
const SHA2_256_SEALED: &[u8] = &[
    0x01, 0x00, 0x12, 0x20, 0x9c, 0xbc, 0x07, 0xc3, 0xf9, 0x91, 0x72, 0x58, 0x36, 0xa3, 0xaa, 0x2a,
    0x58, 0x1c, 0xa2, 0x02, 0x91, 0x98, 0xaa, 0x42, 0x0b, 0x9d, 0x99, 0xbc, 0x0e, 0x13, 0x1d, 0x9f,
    0x3e, 0x2c, 0xbe, 0x47,
];

#[test]
#[cfg(feature = "sha2")]
fn test_sha2_256_sealed_tokens() {
    assert_tokens(
        &hash_bytes(Codec::Sha2256, b"multihash").compact(),
        &[Token::BorrowedBytes(SHA2_256_SEALED)],
    );
}

#[test]
fn test_null_sealed_tokens() {
    // The schema version of two bytes, then the BARE body of the null
    // multihash: the varint of the identity codec, then the empty `data`
    assert_tokens(
        &Multihash::null().compact(),
        &[Token::BorrowedBytes(&[0x01, 0x00, 0x00, 0x00])],
    );
}

// the readable form stays the same

#[test]
#[cfg(feature = "blake2")]
fn test_readable_struct_stays_the_same() {
    let mh = hash_bytes(Codec::Blake2S256, b"for great justice, move every zig!");
    assert_tokens(
        &mh.readable(),
        &[
            Token::Struct {
                name: "multihash",
                len: 2,
            },
            Token::BorrowedStr("codec"),
            Token::BorrowedStr("blake2s-256"),
            Token::BorrowedStr("hash"),
            Token::BorrowedStr(
                "f20642203125d59e8b93edb676fc78de9c587cf52ccc6f219032da1f377082332b0",
            ),
            Token::StructEnd,
        ],
    );
}

#[test]
fn test_readable_null_stays_the_same() {
    assert_tokens(
        &Multihash::null().readable(),
        &[
            Token::Struct {
                name: "multihash",
                len: 2,
            },
            Token::BorrowedStr("codec"),
            Token::BorrowedStr("identity"),
            Token::BorrowedStr("hash"),
            Token::BorrowedStr("f00"),
            Token::StructEnd,
        ],
    );
}

#[test]
#[cfg(feature = "blake2")]
fn test_json_round_trip() {
    let w1 = Wrapper {
        v: hash_bytes(Codec::Blake2S256, b"for great justice, move every zig!"),
    };
    let text = serde_json::to_string(&w1).unwrap();
    let w2: Wrapper = serde_json::from_str(&text).unwrap();
    assert_eq!(w1, w2);
}

// the binary formats carry the sealed bytes

#[test]
#[cfg(feature = "sha2")]
fn test_cbor_carries_the_sealed_bytes() {
    let mh = hash_bytes(Codec::Sha2256, b"multihash");
    let mut sealed = vec![0x01, 0x00];
    sealed.extend_from_slice(SHA2_256_BODY);
    // 36 bytes is 0x24, so one byte string of 36 bytes carries the header
    // `58 24` in CBOR, and then the sealed message
    assert_eq!(cbor_to_vec(&mh)[..2], vec![0x58, 0x24]);
    assert_eq!(&cbor_to_vec(&mh)[2..], sealed.as_slice());
}

#[test]
fn test_cbor_carries_the_sealed_null() {
    assert_eq!(
        cbor_to_vec(&Multihash::null()),
        vec![0x44, 0x01, 0x00, 0x00, 0x00]
    );
}

#[test]
#[cfg(feature = "sha2")]
fn test_cbor_round_trip() {
    let w1 = Wrapper {
        v: hash_bytes(Codec::Sha2256, b"multihash"),
    };
    let bytes = cbor_to_vec(&w1);
    let w2: Wrapper = ciborium::from_reader(bytes.as_slice()).unwrap();
    assert_eq!(w1, w2);
}

#[test]
#[cfg(feature = "sha2")]
fn test_cbor_array_of_sealed_bytes() {
    let mut sealed = vec![0x01u8, 0x00];
    sealed.extend_from_slice(SHA2_256_BODY);
    let value = ciborium::Value::Array(sealed.into_iter().map(From::from).collect());
    let bytes = cbor_to_vec(&value);
    let decoded: Multihash = ciborium::from_reader(bytes.as_slice()).unwrap();
    assert_eq!(decoded, hash_bytes(Codec::Sha2256, b"multihash"));
}

// the rejection rules of the sealed framing

#[test]
#[cfg(feature = "sha2")]
fn test_cbor_rejects_the_bare_body() {
    // The body without the schema version header is truncated input
    let value = ciborium::Value::Bytes(SHA2_256_BODY.to_vec());
    let bytes = cbor_to_vec(&value);
    assert!(ciborium::from_reader::<Multihash, _>(bytes.as_slice()).is_err());
}

#[test]
#[cfg(feature = "sha2")]
fn test_cbor_rejects_an_unknown_version() {
    let mut sealed = vec![0x02, 0x00];
    sealed.extend_from_slice(SHA2_256_BODY);
    let value = ciborium::Value::Bytes(sealed);
    let bytes = cbor_to_vec(&value);
    assert!(ciborium::from_reader::<Multihash, _>(bytes.as_slice()).is_err());
}

#[test]
#[cfg(feature = "sha2")]
fn test_cbor_rejects_a_non_shortest_codec_varint() {
    // The shortest form of the sha2-256 code is one byte; the padded form
    // of two bytes rejects
    let mut sealed = vec![0x01, 0x00, 0x92, 0x00];
    sealed.extend_from_slice(&SHA2_256_BODY[1..]);
    let value = ciborium::Value::Bytes(sealed);
    let bytes = cbor_to_vec(&value);
    assert!(ciborium::from_reader::<Multihash, _>(bytes.as_slice()).is_err());
}

#[test]
#[cfg(feature = "sha2")]
fn test_cbor_rejects_a_varint_above_64_bits() {
    // An eleven-byte body cannot fit 64 bits: the codec varint takes all of
    // them, and the eleventh byte of a 64-bit BARE varint carries two high
    // bits at most
    let mut sealed = vec![0x01, 0x00];
    sealed.extend_from_slice(&[0xFF; 11]);
    sealed.push(0x20);
    sealed.extend_from_slice(&SHA2_256_BODY[2..8]);
    let value = ciborium::Value::Bytes(sealed);
    let bytes = cbor_to_vec(&value);
    assert!(ciborium::from_reader::<Multihash, _>(bytes.as_slice()).is_err());
}

#[test]
#[cfg(feature = "sha2")]
fn test_cbor_rejects_a_digest_longer_than_the_input() {
    // The BARE `data` claims 32 digest bytes, but the body stops early
    let mut sealed = vec![0x01, 0x00, 0x12, 0x20];
    sealed.extend_from_slice(&SHA2_256_BODY[4..34]);
    let value = ciborium::Value::Bytes(sealed);
    let bytes = cbor_to_vec(&value);
    assert!(ciborium::from_reader::<Multihash, _>(bytes.as_slice()).is_err());
}

#[test]
#[cfg(feature = "sha2")]
fn test_cbor_rejects_trailing_bytes_behind_the_body() {
    // The sealed message of the null multihash, then a trailing byte
    let value = ciborium::Value::Bytes(vec![0x01, 0x00, 0x00, 0x00, 0xFF]);
    let bytes = cbor_to_vec(&value);
    assert!(ciborium::from_reader::<Multihash, _>(bytes.as_slice()).is_err());
}

#[test]
#[cfg(feature = "sha2")]
fn test_cbor_rejects_an_unknown_codec() {
    // A well-formed envelope whose codec code no codec table knows rejects
    // even though the framing carries it: the code is the largest `u64`,
    // whose varint takes ten bytes
    let mut sealed = vec![0x01, 0x00];
    sealed.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01]);
    sealed.push(0x20);
    sealed.extend_from_slice(&SHA2_256_BODY[2..34]);
    let value = ciborium::Value::Bytes(sealed);
    let bytes = cbor_to_vec(&value);
    assert!(ciborium::from_reader::<Multihash, _>(bytes.as_slice()).is_err());
}

// the guideline binary formats

#[test]
#[cfg(feature = "sha2")]
fn test_postcard_round_trip() {
    let w1 = Wrapper {
        v: hash_bytes(Codec::Sha2256, b"multihash"),
    };
    let bytes = postcard::to_allocvec(&w1).unwrap();
    let w2: Wrapper = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(w1, w2);
}

#[test]
#[cfg(feature = "sha2")]
fn test_postcard_carries_the_sealed_bytes() {
    let w = Wrapper {
        v: hash_bytes(Codec::Sha2256, b"multihash"),
    };
    let bytes = postcard::to_allocvec(&w).unwrap();
    let mut sealed = vec![0x01, 0x00];
    sealed.extend_from_slice(SHA2_256_BODY);
    // postcard carries the byte value behind a varint length of 36 = 0x24
    let mut expected = vec![0x24];
    expected.extend_from_slice(&sealed);
    assert_eq!(bytes, expected);
}

#[test]
#[cfg(feature = "sha2")]
fn test_serde_bare_round_trip() {
    let w1 = Wrapper {
        v: hash_bytes(Codec::Sha2256, b"multihash"),
    };
    let bytes = serde_bare::to_vec(&w1).unwrap();
    let w2: Wrapper = serde_bare::from_slice(&bytes).unwrap();
    assert_eq!(w1, w2);
}

#[test]
#[cfg(feature = "sha2")]
fn test_serde_cbor_2_round_trip() {
    let w1 = Wrapper {
        v: hash_bytes(Codec::Sha2256, b"multihash"),
    };
    let bytes = serde_cbor_2::to_vec(&w1).unwrap();
    let w2: Wrapper = serde_cbor_2::from_slice(&bytes).unwrap();
    assert_eq!(w1, w2);
}
