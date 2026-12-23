// SPDX-License-Identifier: Apache-2.0
//! The multiformats wire form of [`crate::Multihash`]: one unsigned varint
//! of the hashing codec, then one length-prefixed varbytes of the digest
//!
//! Present only with the `multiformats` feature. This module holds every
//! `multi-trait` impl of [`Multihash`] and the multiformats byte
//! conversions. With the `serde` feature, the binary serde form of a
//! multihash is these bytes.
//!
//! ```
//! # #[cfg(not(feature = "pqc"))] {
//! use multi_hash::{Builder, Multihash};
//! use multi_codec::Codec;
//! use multi_trait::TryDecodeFrom;
//!
//! let mut builder = Builder::new(Codec::Sha2256).unwrap();
//! builder.update(b"multihash");
//! let mh = builder.try_build().unwrap();
//!
//! // The multiformats bytes of a multihash: the varint of the codec, then
//! // the varint digest length, then the digest bytes
//! let bytes: Vec<u8> = mh.clone().into();
//! assert_eq!(&bytes[..2], &[0x12, 0x20]);
//!
//! // Decode from bytes
//! let (decoded, remaining) = Multihash::try_decode_from(&bytes)?;
//! assert_eq!(decoded, mh);
//! assert!(remaining.is_empty());
//! # }
//! # Ok::<(), multi_hash::Error>(())
//! ```
//!
//! A stream that may carry more values behind one multihash keeps using the
//! [`TryDecodeFrom`] form, which returns the remaining bytes:
//!
//! ```
//! # #[cfg(not(feature = "pqc"))] {
//! use multi_hash::{Builder, Multihash};
//! use multi_codec::Codec;
//! use multi_trait::TryDecodeFrom;
//!
//! let mut builder = Builder::new(Codec::Sha2256).unwrap();
//! builder.update(b"multihash");
//! let mh = builder.try_build().unwrap();
//!
//! let bytes: Vec<u8> = mh.clone().into();
//! let mut stream = bytes.clone();
//! stream.push(0xFF); // one more value follows behind the multihash
//!
//! let (decoded, rest) = Multihash::try_decode_from(&stream)?;
//! assert_eq!(decoded, mh);
//! assert_eq!(rest, &[0xFF]);
//! # }
//! # Ok::<(), multi_hash::Error>(())
//! ```

use multi_codec::Codec;
use multi_trait::{EncodeInto, TryDecodeFrom};
use multi_util::Varbytes;

use crate::{Error, Multihash};

/// The multiformats bytes of `value`: the varint of the codec, then the
/// varint digest length, then the digest bytes, exactly as the binary serde
/// form writes them
#[cfg(feature = "serde")]
pub(crate) fn to_wire(value: &Multihash) -> Vec<u8> {
    Vec::from(value)
}

/// The multihash of one multiformats byte string, exactly as the binary
/// serde form reads it
///
/// One serialized value is exactly one multihash, so an input that carries
/// trailing bytes behind the digest rejects with
/// [`multi_util::Error::TrailingData`]. A stream that may carry more values
/// behind one multihash keeps using the [`TryDecodeFrom`] form, which
/// returns the remaining bytes.
///
/// # Errors
///
/// Returns the errors of the [`TryDecodeFrom`] decode of a multihash: a
/// malformed varint, an unknown codec, or a digest length above the
/// remaining buffer, and [`multi_util::Error::TrailingData`] for an input
/// that continues after the digest.
#[cfg(feature = "serde")]
pub(crate) fn from_wire(bytes: &[u8]) -> Result<Multihash, multi_util::Error> {
    let (codec, ptr) = Codec::try_decode_from(bytes).map_err(multi_util::Error::from)?;
    let (hash, rest) = Varbytes::try_decode_from(ptr)?;
    if !rest.is_empty() {
        return Err(multi_util::Error::TrailingData {
            consumed: bytes.len() - rest.len(),
            remaining: rest.len(),
        });
    }
    Ok(Multihash {
        codec,
        hash: hash.to_inner(),
    })
}

/// Serialize the multiformats bytes of a multihash
impl From<Multihash> for Vec<u8> {
    fn from(mh: Multihash) -> Self {
        Self::from(&mh)
    }
}

/// Encode a borrowed multihash without cloning it
impl From<&Multihash> for Vec<u8> {
    fn from(mh: &Multihash) -> Self {
        // Pre-calculate total size: codec varint + length varint + hash bytes
        let codec_bytes: Self = mh.codec.into();
        let len_bytes = mh.hash.len().encode_into();
        let total = codec_bytes.len() + len_bytes.len() + mh.hash.len();

        let mut v = Self::with_capacity(total);
        v.extend_from_slice(&codec_bytes);
        v.extend_from_slice(&len_bytes);
        v.extend_from_slice(&mh.hash);
        v
    }
}

/// Try to deserialize a multihash from the multiformats bytes at the start
/// of `bytes`
///
/// This impl does not reject bytes behind one multihash: it decodes the
/// first value and drops the rest. One serialized value of the serde form is
/// exactly one multihash, so the binary serde form rejects trailing bytes
/// through its own `from_wire` decode instead. Callers parsing a
/// multihash-tagged stream that may contain trailing data keep this `TryFrom`
/// form, which decodes the first value and ignores the rest.
impl<'a> TryFrom<&'a [u8]> for Multihash {
    type Error = Error;

    fn try_from(s: &'a [u8]) -> Result<Self, Self::Error> {
        let (mh, _) = Self::try_decode_from(s)?;
        Ok(mh)
    }
}

/// Try to deserialize a multihash from a byte slice and also return the
/// position in the byte slice after the value
impl<'a> TryDecodeFrom<'a> for Multihash {
    type Error = Error;

    fn try_decode_from(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        // decode the hashing codec
        let (codec, ptr) = Codec::try_decode_from(bytes)?;
        // decode the hash bytes
        let (hash, ptr) = Varbytes::try_decode_from(ptr)?;
        // pull the inner Vec<u8> out of Varbytes
        let hash = hash.to_inner();
        Ok((Self { codec, hash }, ptr))
    }
}
