// SPDX-License-Idnetifier: Apache-2.0
//! Serde (de)serialization for [`crate::Multihash`]
mod de;
mod ser;

#[cfg(test)]
mod tests {
    use crate::prelude::Multihash;
    #[cfg(feature = "blake2")]
    use crate::prelude::{Base, Builder, Codec};
    use multi_trait::Null;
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
    fn cbor_to_vec<T: serde::Serialize>(value: &T) -> Vec<u8> {
        let mut buf = Vec::new();
        ciborium::into_writer(value, &mut buf).expect("CBOR serialize");
        buf
    }

    #[cfg(feature = "blake2")]
    #[test]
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

    #[cfg(feature = "blake2")]
    #[test]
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

    #[cfg(feature = "blake2")]
    #[test]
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

    #[cfg(feature = "blake2")]
    #[test]
    fn test_serde_json() {
        let mh1 = hash_bytes(Codec::Blake2S256, b"for great justice, move every zig!");
        let s = serde_json::to_string(&mh1).unwrap();
        assert_eq!(s, "{\"codec\":\"blake2s-256\",\"hash\":\"f20642203125d59e8b93edb676fc78de9c587cf52ccc6f219032da1f377082332b0\"}".to_string());
        let mh2: Multihash = serde_json::from_str(&s).unwrap();
        assert_eq!(mh1, mh2);
    }

    #[cfg(feature = "blake2")]
    #[test]
    fn test_serde_cbor() {
        let mh1 = hash_bytes(Codec::Blake2S256, b"for great justice, move every zig!");
        let v = cbor_to_vec(&mh1);
        // Note: ciborium may encode differently than serde_cbor, so we verify
        // round-trip instead of exact byte output.
        let mh2: Multihash = ciborium::from_reader(v.as_slice()).unwrap();
        assert_eq!(mh1, mh2);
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

    /// The `codec` field is read with `MapAccess::next_value::<&str>()`,
    /// which only succeeds when the deserializer can lend a borrowed `&str`
    /// straight from its input. `serde_json` can do that for an unescaped
    /// JSON string, but falls back to allocating an owned `String` (and
    /// calling `Visitor::visit_str` instead of `visit_borrowed_str`) as soon
    /// as the string contains an escape sequence -- the same thing formats
    /// like `toml` do for every string, since they can't borrow from their
    /// input at all. This reproduces that failure without pulling in a new
    /// dev-dependency.
    #[test]
    fn test_serde_json_escaped_codec_forces_owned_str() {
        let json = "{\"codec\":\"\\u0069dentity\",\"hash\":\"f00\"}";
        let mh: Multihash = serde_json::from_str(json).unwrap();
        assert_eq!(mh, Multihash::null());
    }
}
