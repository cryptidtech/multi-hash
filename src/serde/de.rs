// SPDX-License-Identifier: Apache-2.0
//! The serde `Deserialize` impl of [`crate::Multihash`]
//!
//! Human-readable formats carry the struct of the codec name and the
//! multibase digest. Binary formats carry the bytes of the build's wire
//! form.

use core::fmt;
use multi_codec::Codec;
use multi_util::EncodedVarbytes;
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, SeqAccess, Visitor},
};

use super::wire;
use crate::mh::{Multihash, SIGIL, validate_decode};

/// Deserialize instance of [`crate::Multihash`]: the struct of the codec
/// name and the multibase digest from human-readable formats, the bytes of
/// the build's wire form from binary formats
impl<'de> Deserialize<'de> for Multihash {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const FIELDS: &[&str] = &["codec", "hash"];

        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "lowercase")]
        enum Field {
            Codec,
            Hash,
        }

        struct MultihashVisitor;

        impl<'de> Visitor<'de> for MultihashVisitor {
            type Value = Multihash;

            fn expecting(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
                write!(fmt, "struct Multihash")
            }

            fn visit_map<V>(self, mut map: V) -> Result<Multihash, V::Error>
            where
                V: MapAccess<'de>,
            {
                let mut codec = None;
                let mut hash = None;
                while let Some(key) = map.next_key()? {
                    match key {
                        Field::Codec => {
                            if codec.is_some() {
                                return Err(Error::duplicate_field("codec"));
                            }
                            let s: String = map.next_value()?;
                            codec = Some(
                                Codec::try_from(s.as_str())
                                    .map_err(|_| Error::custom("invalid multihash codec"))?,
                            );
                        }
                        Field::Hash => {
                            if hash.is_some() {
                                return Err(Error::duplicate_field("hash"));
                            }
                            let vb: EncodedVarbytes = map.next_value()?;
                            hash = Some(vb.to_inner().to_inner());
                        }
                    }
                }
                let codec = codec.ok_or_else(|| Error::missing_field("codec"))?;
                let hash = hash.ok_or_else(|| Error::missing_field("hash"))?;
                // the decode contract: the digest carries the codec's
                // output policy length
                validate_decode(codec, &hash)
                    .map_err(|error| Error::custom(format!("invalid multihash: {error}")))?;
                Ok(Multihash { codec, hash })
            }
        }

        struct ByteBufVisitor;

        impl<'de> Visitor<'de> for ByteBufVisitor {
            type Value = Multihash;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "the wire bytes of one multihash")
            }

            // only binary

            // shortest lifetime
            #[inline]
            fn visit_borrowed_bytes<E>(self, v: &'de [u8]) -> Result<Self::Value, E>
            where
                E: Error,
            {
                wire::from_wire(v).map_err(|e| Error::custom(e.to_string()))
            }

            // longest lifetime
            #[inline]
            fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
            where
                E: Error,
            {
                wire::from_wire(v).map_err(|e| Error::custom(e.to_string()))
            }

            // longest lifetime
            #[inline]
            fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Self::Value, E>
            where
                E: Error,
            {
                wire::from_wire(v.as_slice()).map_err(|e| Error::custom(e.to_string()))
            }

            // binary / human readable

            // this typically only happens when bytes are serialized into a
            // human-readable format.
            #[inline]
            fn visit_seq<S>(self, mut seq: S) -> Result<Self::Value, S::Error>
            where
                S: SeqAccess<'de>,
            {
                let mut v = Vec::new();
                while let Some(b) = seq.next_element()? {
                    v.push(b);
                }
                wire::from_wire(v.as_slice()).map_err(|e| Error::custom(e.to_string()))
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_struct(SIGIL.as_str(), FIELDS, MultihashVisitor)
        } else {
            deserializer.deserialize_bytes(ByteBufVisitor)
        }
    }
}
