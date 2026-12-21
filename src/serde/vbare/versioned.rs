// SPDX-License-Identifier: Apache-2.0
//! The versioned envelope of the `multihash` schema: one enum with one
//! variant per schema version.

use ::vbare::{Bytes, DecodeError, DecodeErrorKind, EncodeError, Sink, Versioned};

use super::multihash_v1;

/// The top-level `multihash` value, at one schema version.
///
/// The value is the generated `Multihash` message of the `v1.bare` schema:
/// the struct of the `codec` code and the `hash` digest bytes. The sealed
/// framing and the rejection rules come from the [`Versioned`] trait, whose
/// default body methods the generated message carries.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MultihashVersioned {
    /// The multihash, as the `v1.bare` schema writes it.
    V1(multihash_v1::Multihash),
}

impl Versioned for MultihashVersioned {
    type Latest = multihash_v1::Multihash;

    /// The newest schema version, `v1.bare`.
    const LATEST: u16 = 1;

    fn wrap_latest(latest: Self::Latest) -> Self {
        Self::V1(latest)
    }

    fn unwrap_latest(self) -> Result<Self::Latest, anyhow::Error> {
        match self {
            Self::V1(body) => Ok(body),
        }
    }

    /// Nothing precedes version 1, so no older body decodes.
    fn decode_version(version: u16, _body: Bytes) -> Result<Self, DecodeError> {
        Err(DecodeError::with_detail(
            DecodeErrorKind::UnsupportedVersion,
            0,
            format!("version {version}, latest is {}", Self::LATEST),
        ))
    }

    /// Nothing precedes version 1, so no older body encodes.
    fn encode_version<S: Sink>(&self, version: u16, _out: &mut S) -> Result<(), EncodeError> {
        Err(EncodeError::UnsupportedVersion(version))
    }
}
