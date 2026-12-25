// SPDX-License-Identifier: Apache-2.0
//! Cross-form tests: one build carries the multiformats byte form and the
//! sealed VBARE form, and each form keeps its own bytes
//!
//! This target needs the `multiformats` and `vbare` features. The two forms
//! can share a build only without the `serde` feature, which takes exactly
//! one wire form.
//!
//! The multiformats bytes of a multihash come from `Vec::from` (the
//! multiformats form), and the sealed bytes from `seal()` (the VBARE form).
//! The BARE body of the schema is the `uint` of the codec and the `data` of
//! the digest, the two values the multiformats form writes, so the sealed
//! bytes are the multiformats bytes behind the two-byte schema version
//! header. The tests pin that offset.

#![cfg(not(feature = "pqc"))]

use ::vbare::Bytes;
use multi_codec::Codec;
use multi_hash::prelude::*;
use multi_trait::{Null, TryDecodeFrom};

/// build a multihash of `data` with `codec`, streaming the data
#[cfg(feature = "sha2")]
fn streamed(codec: Codec, data: &[u8]) -> Multihash {
    let mut builder = Builder::new(codec).unwrap();
    builder.update(data);
    builder.try_build().unwrap()
}

#[test]
fn both_forms_round_trip_in_one_build() {
    for mh in [Multihash::null(), streamed(Codec::Sha2256, b"multihash")] {
        // the multiformats form keeps its bytes and only its bytes
        let bytes: Vec<u8> = mh.clone().into();
        let (decoded, remaining) = Multihash::try_decode_from(&bytes).unwrap();
        assert_eq!(decoded, mh);
        assert_eq!(remaining, b"");

        // the sealed form keeps its bytes and only its bytes
        let sealed = mh.seal().unwrap();
        assert_eq!(Multihash::open(&sealed).unwrap(), mh);
    }
}

#[test]
fn the_sealed_body_is_the_multiformats_bytes() {
    // The sealed bytes are the multiformats bytes behind the two-byte
    // schema version header: the BARE body is the `uint` of the codec and
    // the `data` of the digest
    for mh in [Multihash::null(), streamed(Codec::Sha2256, b"multihash")] {
        let multiformats: Vec<u8> = mh.clone().into();
        let sealed = mh.seal().unwrap();
        assert_eq!(&sealed[2..], multiformats.as_slice());
    }
}

#[test]
fn the_envelope_body_is_the_multiformats_bytes() {
    // The generated body of the envelope carries the same two values: the
    // `uint` codec and the `data` digest of the multiformats form
    let mh = streamed(Codec::Sha2256, b"multihash");
    let body = MultihashVersioned::decode(Bytes::copy_from_slice(&mh.seal().unwrap())).unwrap();
    assert_eq!(body.codec, u64::from(Codec::Sha2256));
    assert_eq!(body.hash.as_ref(), mh.as_ref());
}

#[test]
fn each_form_keeps_its_own_framing() {
    // The multiformats bytes without the schema version header are not a
    // sealed message, and the sealed bytes with the header are not a
    // multiformats byte string of one multihash: each form rejects the
    // other
    let mh = streamed(Codec::Sha2256, b"multihash");
    let multiformats: Vec<u8> = mh.clone().into();
    let sealed = mh.seal().unwrap();

    // The sealed form rejects the multiformats bytes: their first two bytes
    // name the version 0x2012, which the schema does not carry
    assert!(Multihash::open(&multiformats).is_err());

    // The multiformats form rejects the sealed bytes: the schema version
    // bytes are the varint of the code 1, and the code 1 codec hashes
    // nothing, so the multihash decode contract rejects the frame instead
    // of handing out a stub multihash of an empty digest
    let error = Multihash::try_decode_from(&sealed).unwrap_err();
    assert!(
        matches!(error, Error::UnsupportedHash { .. }),
        "the sealed bytes must not decode as a multiformats multihash, \
         got {error:?}"
    );
}
