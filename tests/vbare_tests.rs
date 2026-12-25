// SPDX-License-Identifier: Apache-2.0
//! The sealed VBARE wire form without serde: `seal` and `open`, the
//! versioned envelope, the rejection rules, and the layout of the schemas
//!
//! The sealed bytes of a multihash are the schema version as a
//! little-endian `u16` of two bytes, and then the BARE body: the `uint`
//! varint of the hashing codec, and the `data` digest bytes. This target
//! needs the `vbare` feature.
#![cfg(feature = "sha2")]
#![cfg(not(feature = "pqc"))]

use ::vbare::Bytes;
use multi_codec::Codec;
use multi_hash::prelude::*;
use multi_trait::Null;

/// build a multihash of `data` with `codec`, streaming the data
#[cfg(feature = "sha2")]
fn streamed(codec: Codec, data: &[u8]) -> Multihash {
    let mut builder = Builder::new(codec).unwrap();
    builder.update(data);
    builder.try_build().unwrap()
}

// the sealed pins

#[test]
fn test_sha2_256_sealed_bytes() {
    // The schema version of two bytes `[0x01, 0x00]`, then the BARE body of
    // the multihash of `multihash`: the varint `12` of the codec, the
    // varint `20` of the digest length, and the 32 digest bytes
    let mh = streamed(Codec::Sha2256, b"multihash");
    let sealed = mh.seal().unwrap();
    assert_eq!(sealed[..2], [0x01, 0x00]);
    assert_eq!(sealed[2], 0x12);
    assert_eq!(sealed[3], 0x20);
    assert_eq!(&sealed[4..], mh.as_ref());
}

#[test]
fn test_null_sealed_bytes() {
    // The schema version of two bytes, then the BARE body of the null
    // multihash: the varint of the identity codec, then the empty `data`
    let sealed = Multihash::null().seal().unwrap();
    assert_eq!(sealed, [0x01, 0x00, 0x00, 0x00]);
}

#[test]
fn test_sha2_512_sealed_bytes() {
    // A longer digest length changes the length varint: sha2-512 of
    // `multihash` has a 64-byte digest, whose length varint stays one byte
    let mh = streamed(Codec::Sha2512, b"multihash");
    let sealed = mh.seal().unwrap();
    assert_eq!(sealed[..2], [0x01, 0x00]);
    assert_eq!(sealed[2], 0x13); // sha2-512 is code 0x13
    assert_eq!(sealed[3], 0x40); // 64 digest bytes
    assert_eq!(sealed.len(), 2 + 1 + 1 + 64);
}

// the envelope gives the same bytes and decodes them

#[test]
fn test_envelope_gives_the_sealed_bytes() {
    let mh = streamed(Codec::Sha2256, b"multihash");
    let body = multihash_v1::Multihash {
        codec: u64::from(Codec::Sha2256),
        hash: Bytes::copy_from_slice(mh.as_ref()),
    };
    let sealed = MultihashVersioned::seal_to_vec(&body, SCHEMA_VERSION).unwrap();
    assert_eq!(sealed, mh.seal().unwrap());
}

#[test]
fn test_envelope_decodes_the_sealed_bytes() {
    let mh = streamed(Codec::Sha2256, b"multihash");
    // `decode` returns the latest body: the generated `Multihash` message
    let body = MultihashVersioned::decode(Bytes::copy_from_slice(&mh.seal().unwrap())).unwrap();
    assert_eq!(body.codec, u64::from(Codec::Sha2256));
    assert_eq!(body.hash.as_ref(), mh.as_ref());
}

#[test]
fn test_envelope_views_the_sealed_bytes_in_place() {
    let mh = streamed(Codec::Sha2256, b"multihash");
    let view = MultihashVersioned::open(Bytes::copy_from_slice(&mh.seal().unwrap())).unwrap();
    let body = view.get();
    assert_eq!(body.codec(), u64::from(Codec::Sha2256));
    assert_eq!(body.hash(), mh.as_ref());
}

// the generated module carries the schema type

#[test]
fn test_generated_module_carries_the_schema_type() {
    // The build script compiles `multihash/v1.bare` into `multihash_v1`;
    // its body carries the codec code and the digest bytes as plain values
    let mh = streamed(Codec::Sha2256, b"multihash");
    let body = multihash_v1::Multihash {
        codec: u64::from(Codec::Sha2256),
        hash: Bytes::copy_from_slice(mh.as_ref()),
    };
    assert_eq!(body.codec, u64::from(Codec::Sha2256));
    assert_eq!(body.hash.as_ref(), mh.as_ref());
}

// seal and open round trip

#[test]
fn test_sha2_256_seal_open_round_trip() {
    let mh = streamed(Codec::Sha2256, b"multihash");
    assert_eq!(Multihash::open(&mh.seal().unwrap()).unwrap(), mh);
}

#[test]
fn test_null_seal_open_round_trip() {
    let mh = Multihash::null();
    assert_eq!(Multihash::open(&mh.seal().unwrap()).unwrap(), mh);
}

#[test]
fn test_seal_open_round_trip_all_lengths() {
    // Codec code and digest length cross the sealed form: the blake2 codecs
    // carry the codes just around one varint byte, and every digest length
    // of the family
    for &codec in &[
        Codec::Blake2B224,
        Codec::Blake2B256,
        Codec::Blake2B384,
        Codec::Blake2B512,
        Codec::Blake2S224,
        Codec::Blake2S256,
    ] {
        let expected = match codec {
            Codec::Blake2B224 | Codec::Blake2S224 => 28,
            Codec::Blake2B256 | Codec::Blake2S256 => 32,
            Codec::Blake2B384 => 48,
            _ => 64,
        };
        let mh = Builder::new(codec)
            .unwrap()
            .with_hash(vec![0xA5u8; expected])
            .try_build()
            .unwrap();
        assert_eq!(
            Multihash::open(&mh.seal().unwrap()).unwrap(),
            mh,
            "{codec:?}"
        );
    }
}

#[test]
fn test_with_hash_seal_open_round_trip() {
    // A digest computed outside the builder seals and opens the same, with
    // no `multihash` field of the schema changing it
    let mh = Builder::new(Codec::Sha2256)
        .unwrap()
        .with_hash(vec![0x5Au8; 32])
        .try_build()
        .unwrap();
    assert_eq!(Multihash::open(&mh.seal().unwrap()).unwrap(), mh);
}

// the rejection rules of the sealed framing

#[test]
fn test_rejects_a_truncated_header() {
    assert!(Multihash::open(&[0x01]).is_err());
    assert!(Multihash::open(&[0x01, 0x00]).is_err());
}

#[test]
fn test_rejects_an_unknown_version() {
    let mut sealed = Multihash::null().seal().unwrap();
    sealed[0] = 0x02;
    assert!(Multihash::open(&sealed).is_err());
    // version zero is not a version
    let mut sealed = Multihash::null().seal().unwrap();
    sealed[0] = 0x00;
    assert!(Multihash::open(&sealed).is_err());
}

#[test]
fn test_rejects_trailing_bytes_behind_the_body() {
    let mut sealed = Multihash::null().seal().unwrap();
    sealed.push(0xFF);
    assert!(Multihash::open(&sealed).is_err());
}

#[test]
fn test_rejects_a_non_shortest_codec_varint() {
    // The shortest form of the sha2-256 code is one byte; the padded form
    // of two bytes rejects
    let sealed = vec![0x01, 0x00, 0x92, 0x00];
    assert!(Multihash::open(&sealed).is_err());
}

#[test]
fn test_rejects_a_varint_above_64_bits() {
    // An eleven-byte codec varint cannot fit 64 bits
    let mut sealed = vec![0x01, 0x00];
    sealed.extend_from_slice(&[0xFF; 11]);
    assert!(Multihash::open(&sealed).is_err());
}

#[test]
fn test_rejects_a_digest_longer_than_the_input() {
    // The BARE `data` claims 32 digest bytes, but the body stops early
    let mh = streamed(Codec::Sha2256, b"multihash");
    let sealed = mh.seal().unwrap();
    assert!(Multihash::open(&sealed[..sealed.len() - 1]).is_err());
}

#[test]
fn test_rejects_an_unknown_codec() {
    // A well-formed envelope whose codec code is the largest `u64` rejects,
    // even though the framing carries it
    let mut sealed = vec![0x01, 0x00];
    sealed.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01]);
    sealed.push(0x20);
    sealed.extend_from_slice(&[0x00; 32]);
    assert!(Multihash::open(&sealed).is_err());
}

// the layout of the schemas

#[test]
fn test_schema_folders_are_top_level_types() {
    // Exactly one top-level type: every folder of the schemas directory is
    // one top-level type of the schema documents
    let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("schemas")
        .join("vbare");
    let mut found = std::fs::read_dir(&folder)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_type().unwrap().is_dir())
        .map(|entry| entry.file_name().into_string().unwrap())
        .collect::<Vec<_>>();
    found.sort();
    assert_eq!(found, vec!["multihash".to_string()]);
}

#[test]
fn test_schema_versions_start_at_one_with_no_gap() {
    // The versions of each folder run from `v1.bare` with no gap
    let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("schemas")
        .join("vbare")
        .join("multihash");
    let mut files = std::fs::read_dir(&folder)
        .unwrap()
        .map(|entry| entry.unwrap())
        .map(|entry| entry.file_name().into_string().unwrap())
        .collect::<Vec<_>>();
    files.sort();
    assert_eq!(files, vec!["v1.bare".to_string()]);
}
