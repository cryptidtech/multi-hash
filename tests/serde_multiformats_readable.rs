// SPDX-License-Identifier: Apache-2.0
//! The serde pass of the multiformats wire form: the human-readable formats
//!
//! Human-readable formats carry the struct of the codec name and the
//! multibase digest, for example `"sha2-256"` and `"f12209cb..."`. The
//! readable form does not depend on the wire form: one build with the
//! `vbare` feature carries the same struct. This target needs the `serde`
//! and `multiformats` features.
//!
//! The readable pins of this target also cover the readable serde form
//! before the split of the wire forms: the pins are verbatim from the
//! single-form implementation of multi-hash 4.
#![cfg(all(feature = "blake2", feature = "sha2"))]
#![cfg(not(feature = "pqc"))]

use multi_base::Base;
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

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Wrapper {
    v: Multihash,
}

// the readable pins

#[test]
#[cfg(feature = "blake2")]
fn test_serde_string() {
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
fn test_null_serde_readable() {
    let mh = Multihash::null();
    assert_tokens(
        &mh.readable(),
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
fn test_serde_json() {
    let mh1 = hash_bytes(Codec::Blake2S256, b"for great justice, move every zig!");
    let s = serde_json::to_string(&mh1).unwrap();
    assert_eq!(s, "{\"codec\":\"blake2s-256\",\"hash\":\"f20642203125d59e8b93edb676fc78de9c587cf52ccc6f219032da1f377082332b0\"}".to_string());
    let mh2: Multihash = serde_json::from_str(&s).unwrap();
    assert_eq!(mh1, mh2);
}

#[test]
#[cfg(feature = "blake2")]
fn test_serde_encoded_string() {
    let mut builder = Builder::new(Codec::Blake2S256).unwrap();
    builder.update(b"for great justice, move every zig!");
    let mh = builder
        .with_base_encoding(Base::Base58Btc)
        .try_build_encoded()
        .unwrap();

    assert_tokens(
        &mh.readable(),
        &[Token::BorrowedStr(
            "z2i3XjxBTdEn8wccxPbpSQgKveXi5jB8zUn4S9u57ZmyhQuS3bm",
        )],
    );
}

// the guideline human-readable formats

#[test]
#[cfg(feature = "blake2")]
fn test_toml_round_trip() {
    let w1 = Wrapper {
        v: hash_bytes(Codec::Blake2S256, b"for great justice, move every zig!"),
    };
    let text = toml::to_string(&w1).unwrap();
    let w2: Wrapper = toml::from_str(&text).unwrap();
    assert_eq!(w1, w2);
}

#[test]
#[cfg(feature = "blake2")]
fn test_toml_carries_the_multibase_string() {
    let w1 = Wrapper {
        v: hash_bytes(Codec::Blake2S256, b"for great justice, move every zig!"),
    };
    let text = toml::to_string(&w1).unwrap();
    assert!(
        text.contains("f20642203125d59e8b93edb676fc78de9c587cf52ccc6f219032da1f377082332b0"),
        "the toml text carries the multibase digest: {text}"
    );
}

#[test]
#[cfg(feature = "blake2")]
fn test_yaml_round_trip() {
    let w1 = Wrapper {
        v: hash_bytes(Codec::Blake2S256, b"for great justice, move every zig!"),
    };
    let text = yaml_serde::to_string(&w1).unwrap();
    let w2: Wrapper = yaml_serde::from_str(&text).unwrap();
    assert_eq!(w1, w2);
}

#[test]
#[cfg(feature = "blake2")]
fn test_yaml_carries_the_multibase_string() {
    let w1 = Wrapper {
        v: hash_bytes(Codec::Blake2S256, b"for great justice, move every zig!"),
    };
    let text = yaml_serde::to_string(&w1).unwrap();
    assert!(
        text.contains("f20642203125d59e8b93edb676fc78de9c587cf52ccc6f219032da1f377082332b0"),
        "the yaml text carries the multibase digest: {text}"
    );
}
