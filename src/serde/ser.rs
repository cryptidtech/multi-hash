// SPDX-License-Identifier: Apache-2.0
//! The serde `Serialize` impl of [`crate::Multihash`]
//!
//! Human-readable formats carry the struct of the codec name and the
//! multibase digest. Binary formats carry the bytes of the build's wire
//! form.

use crate::mh::{Multihash, SIGIL};
use multi_util::{EncodingInfo, Varbytes};
use serde::ser::{self, SerializeStruct};

use super::wire;

/// Serialize instance of [`crate::Multihash`]: the struct of the codec name
/// and the multibase digest in human-readable formats, the bytes of the
/// build's wire form in binary formats
impl ser::Serialize for Multihash {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            let mut ss = serializer.serialize_struct(SIGIL.as_str(), 2)?;
            ss.serialize_field("codec", &self.codec)?;
            ss.serialize_field(
                "hash",
                &Varbytes::encoded_new(Self::preferred_encoding(), self.hash.clone())
                    .expect("digest is within the default cap"),
            )?;
            ss.end()
        } else {
            #[cfg(feature = "vbare")]
            {
                let bytes = wire::to_wire(self).map_err(|e| ser::Error::custom(e.to_string()))?;
                serializer.serialize_bytes(bytes.as_slice())
            }
            #[cfg(not(feature = "vbare"))]
            {
                // the varint of the codec and the length-prefixed digest
                // cannot fail to encode, so the multiformats byte form is
                // infallible
                serializer.serialize_bytes(&wire::to_wire(self))
            }
        }
    }
}
