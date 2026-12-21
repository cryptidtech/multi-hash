// SPDX-License-Identifier: Apache-2.0
//! The wire forms and the serde traits of [`crate::Multihash`]
//!
//! Each wire form lives in its own module, behind its own feature:
//!
//! - `multiformats` (the `multiformats` feature): the multiformats bytes of
//!   a multihash, the varint of the hashing codec and the length-prefixed
//!   varbytes of the digest, with the `multi-trait` impls of `Multihash`.
//! - `vbare` (the `vbare` feature): the sealed VBARE message, with
//!   `Multihash::seal` and `Multihash::open` through `VbareValue`.
//!
//! The `Serialize` and `Deserialize` impls of `Multihash` (the `serde`
//! feature) do not depend on the wire form beyond the bytes. Human-readable
//! formats carry the struct of the codec name and the multibase digest, for
//! example `"sha2-256"` and `"f12209cb..."`. Binary formats carry the bytes
//! of the one wire form that the build enables. The serde traits need
//! exactly one wire form, so a build with `serde` and neither or both of
//! `multiformats` and `vbare` does not compile.

#[cfg(all(
    feature = "serde",
    not(any(feature = "multiformats", feature = "vbare"))
))]
compile_error!(
    "the `serde` feature needs one wire form: enable the `multiformats` or the `vbare` feature"
);

#[cfg(all(feature = "serde", feature = "multiformats", feature = "vbare"))]
compile_error!(
    "the `serde` feature takes one wire form: enable the `multiformats` or the `vbare` feature, not both"
);

#[cfg(feature = "multiformats")]
pub mod multiformats;

#[cfg(feature = "vbare")]
pub mod vbare;

/// The one wire form of the binary serde form
#[cfg(all(feature = "serde", feature = "multiformats", not(feature = "vbare")))]
use self::multiformats as wire;

/// The one wire form of the binary serde form
#[cfg(all(feature = "serde", feature = "vbare", not(feature = "multiformats")))]
use self::vbare as wire;

#[cfg(all(feature = "serde", any(feature = "multiformats", feature = "vbare")))]
mod de;

#[cfg(all(feature = "serde", any(feature = "multiformats", feature = "vbare")))]
mod ser;
