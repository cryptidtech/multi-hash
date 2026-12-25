// SPDX-License-Identifier: Apache-2.0
//! The sealed VBARE wire form of [`crate::Multihash`]
//!
//! Present only with the `vbare` feature. One sealed message is the schema
//! version as a little-endian `u16` of two bytes, and then the BARE body of
//! the multihash: one `uint` varint of the hashing codec, then one `data`
//! of the digest bytes. The [`Versioned`] envelope of [`MultihashVersioned`]
//! gives the framing, and it rejects a truncated input, trailing bytes, a
//! varint that is not in its shortest form, a varint above 64 bits, and an
//! unsupported version, so one sealed byte string carries one multihash.
//! With the `serde` feature, the binary serde form of a multihash is its
//! sealed bytes.
//!
//! The build script compiles the schemas of the crate's `schemas/vbare`
//! directory into the [`generated`] module. The generated type of the
//! `multihash` schema is [`multihash_v1::Multihash`], the struct of the
//! `codec` code and the `hash` digest bytes. A `Multihash` converts into it
//! through `u64::from` on its codec and `Bytes::copy_from_slice` on its
//! digest, and back through `Codec::try_from` on the code and `to_vec` on
//! the digest.
//!
//! The sealed bytes of a multihash are the schema version header, and then
//! exactly the multiformats bytes of the same multihash, because the BARE
//! body of the schema is the `uint` of the codec and the `data` of the
//! digest, the two values the multiformats form writes. The tests pin both
//! forms and the offset between them.
//!
//! ```rust
//! # #[cfg(all(feature = "sha2", not(feature = "pqc")))] {
//! use multi_codec::Codec;
//! use multi_hash::{
//!     Builder,
//!     Multihash,
//!     serde::vbare::{multihash_v1, MultihashVersioned, SCHEMA_VERSION, Versioned, VbareValue},
//! };
//!
//! let mut builder = Builder::new(Codec::Sha2256).unwrap();
//! builder.update(b"multihash");
//! let mh = builder.try_build().unwrap();
//!
//! // A sealed message is the schema version as a little-endian `u16`, then
//! // the BARE body
//! assert_eq!(mh.seal().unwrap()[..2], [0x01, 0x00]);
//! assert_eq!(Multihash::open(&mh.seal().unwrap()).unwrap(), mh);
//!
//! // The envelope gives the same bytes
//! let body = multihash_v1::Multihash {
//!     codec: u64::from(Codec::Sha2256),
//!     hash: ::vbare::Bytes::copy_from_slice(mh.as_ref()),
//! };
//! assert_eq!(
//!     MultihashVersioned::seal_to_vec(&body, SCHEMA_VERSION).unwrap(),
//!     mh.seal().unwrap()
//! );
//! # }
//! ```

use ::vbare::{Bytes, Encode};
use multi_codec::Codec;

use crate::Multihash;
use crate::mh::validate_decode;

/// The schema modules the build script writes into `OUT_DIR`, one module per
/// schema folder and version.
///
/// This one module carries an approved deviation from the crate lint rules:
/// the generated code carries no item documents, carries the `unsafe impl`
/// of the `Wire` trait of the runtime, and clippy flags parts of it, so the
/// allow list is scoped to it.
#[allow(unsafe_code, missing_docs, clippy::all, clippy::pedantic, clippy::nursery)]
#[rustfmt::skip]
pub mod generated {
    include!(concat!(env!("OUT_DIR"), "/combined_imports.rs"));
}

/// The generated schema module of the `multihash` folder: the struct of the
/// hashing codec code and the digest bytes
pub use generated::multihash_v1;

/// The error of the sealed VBARE form
pub mod error;
pub use error::WireError;

/// The versioned envelope, one per top-level schema type
pub mod versioned;
pub use versioned::MultihashVersioned;

/// The versioned-framing trait of the `vbare` runtime, re-exported because
/// the envelope methods on [`MultihashVersioned`] come from it
pub use ::vbare::Versioned;

/// The sealed-form value trait of the wrappers, re-exported because the
/// `seal` and `open` methods of `Multihash` come from it
pub use ::multi_util::serde::vbare::VbareValue;

/// The schema version of the sealed form: the `v1.bare` schema of the
/// `multihash` folder
///
/// `seal` writes this version behind the two-byte header, and `open` rejects
/// every other version.
pub const SCHEMA_VERSION: u16 = MultihashVersioned::LATEST;

/// The sealed bytes of `value`: the schema version, then the BARE body, as
/// the binary serde form writes them
///
/// # Errors
///
/// Follows [`VbareValue::seal`]. The BARE body of a multihash cannot fail
/// to encode, so the seal cannot fail.
#[cfg(feature = "serde")]
pub(crate) fn to_wire(value: &Multihash) -> Result<Vec<u8>, WireError> {
    VbareValue::seal(value).map_err(|error| match error {
        ::multi_util::serde::vbare::WireError::Decode(error) => WireError::Decode(error),
        ::multi_util::serde::vbare::WireError::Encode(error) => WireError::Encode(error),
        // the seal errors wrap the same `vbare` runtime, so the wildcard
        // exists for the non-exhaustive enum only
        _ => WireError::Encode(::vbare::EncodeError::Conversion(anyhow::anyhow!(
            "the multihash seal failed: {error}"
        ))),
    })
}

/// The multihash of one sealed message, exactly as the binary serde form
/// reads it
///
/// # Errors
///
/// Returns the rejections of the sealed form: a truncated header, an
/// unsupported version, trailing bytes, a varint that is not in its
/// shortest form, a varint above 64 bits, or an unknown codec.
#[cfg(feature = "serde")]
pub(crate) fn from_wire(bytes: &[u8]) -> Result<Multihash, WireError> {
    open_sealed(bytes)
}

/// Opens the sealed VBARE bytes of a multihash
///
/// # Errors
///
/// Returns [`WireError`] when the bytes break the framing rules: a
/// truncated input, trailing bytes, a varint that is not in its shortest
/// form, a varint above 64 bits, an unsupported version, a hashing codec
/// code that the table does not know, or a digest that does not match the
/// codec's output policy length.
fn open_sealed(bytes: &[u8]) -> Result<Multihash, WireError> {
    let body = MultihashVersioned::decode(Bytes::copy_from_slice(bytes))?;
    let codec = Codec::try_from(body.codec).map_err(|_| {
        WireError::Decode(::vbare::DecodeError::conversion(anyhow::anyhow!(
            "the multihash codec code {} is not a known codec",
            body.codec
        )))
    })?;
    let hash = body.hash.to_vec();
    // the decode contract: the digest carries the codec's output policy
    // length
    validate_decode(codec, &hash).map_err(|error| {
        WireError::Decode(::vbare::DecodeError::conversion(anyhow::anyhow!(
            "invalid multihash: {error}"
        )))
    })?;
    Ok(Multihash { codec, hash })
}

impl VbareValue for Multihash {
    /// The sealed VBARE bytes of the multihash
    ///
    /// The bytes are the schema version as a little-endian `u16`, and then
    /// the BARE body: the `uint` varint of the hashing codec, and the `data`
    /// digest bytes. This is the envelope of [`MultihashVersioned`] at
    /// [`SCHEMA_VERSION`], so `MultihashVersioned::seal_to_vec` at that
    /// version gives the same bytes.
    ///
    /// # Errors
    ///
    /// Follows [`VbareValue::seal`]. The BARE body of a multihash cannot
    /// fail to encode, so the seal cannot fail.
    ///
    /// ```
    /// # #[cfg(feature = "sha2")] {
    /// use multi_codec::Codec;
    /// use multi_hash::{Builder, serde::vbare::VbareValue};
    ///
    /// let mut builder = Builder::new(Codec::Sha2512).unwrap();
    /// builder.update(b"multihash");
    /// let mh = builder.try_build().unwrap();
    /// // A sha2-512 digest has 64 bytes, whose length varint is one byte,
    /// // so the sealed message is the header and 66 body bytes
    /// assert_eq!(mh.seal().unwrap().len(), 2 + 1 + 1 + 64);
    /// # }
    /// ```
    fn seal(&self) -> Result<Vec<u8>, ::multi_util::serde::vbare::WireError> {
        let body = multihash_v1::Multihash {
            codec: u64::from(self.codec),
            hash: Bytes::copy_from_slice(self.as_ref()),
        };
        let mut sealed = Vec::with_capacity(MultihashVersioned::sealed_len(&body));
        sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
        // The BARE body of a multihash cannot fail to encode, so the seal at
        // the newest schema version cannot fail with it: no range
        // conversion stands between the body and the sealed bytes.
        body.encode(&mut sealed);
        Ok(sealed)
    }

    /// Opens the sealed VBARE bytes of a multihash
    ///
    /// The bytes carry the schema version header and the BARE body, exactly
    /// the bytes `seal` writes for the same multihash.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] when the bytes break the framing rules: a
    /// truncated input, trailing bytes, a varint that is not in its shortest
    /// form, a varint above 64 bits, or a version the schema does not carry.
    /// An envelope that is well formed but carries a hashing codec code that
    /// the table does not know rejects with the same error, since the body
    /// at that point does not decode into a multihash of this crate.
    fn open(bytes: &[u8]) -> Result<Self, ::multi_util::serde::vbare::WireError> {
        match open_sealed(bytes) {
            Ok(value) => Ok(value),
            Err(error) => Err(match error {
                WireError::Decode(error) => ::multi_util::serde::vbare::WireError::Decode(error),
                WireError::Encode(error) => ::multi_util::serde::vbare::WireError::Encode(error),
            }),
        }
    }
}
