#![no_main]

use libfuzzer_sys::fuzz_target;
use multi_hash::{MAX_HASH_LENGTH, Multihash};

// The strict slice rule of the multiformats wire form: `TryFrom<&[u8]>`
// accepts exactly one multihash — the codec varint, the digest length
// varint, and exactly the claimed digest, of a hashing codec or the
// identity marker within the decode caps — and nothing else; every other
// input is a structured `Error`, never a panic. An accepted multihash
// re-encodes into wire bytes that cannot outgrow the input that carried
// it, and re-decodes to the same multihash.
fuzz_target!(|data: &[u8]| {
    if let Ok(mh) = Multihash::try_from(data) {
        let wire: Vec<u8> = Vec::from(&mh);
        assert!(wire.len() <= data.len());
        let again = Multihash::try_from(wire.as_ref()).expect("wire re-encode re-decodes");
        assert_eq!(again, mh);
        assert!(mh.as_ref().len() <= MAX_HASH_LENGTH);
    }
});
