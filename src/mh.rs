// SPDX-License-Identifier: Apache-2.0
//! Multihash implementation with support for multiple cryptographic hash algorithms
//!
//! This module provides the core [`Multihash`] type and [`Builder`] for creating
//! self-describing hash digests. The builder supports the fixed-output
//! algorithms and the extendable-output algorithms `Blake3`, `Shake128`,
//! and `Shake256`.

use crate::Error;
use core::fmt;
use core::hash::Hash;
#[cfg(any(
    feature = "blake2",
    feature = "md5",
    feature = "ripemd",
    feature = "sha1",
    feature = "sha2",
    feature = "sha3"
))]
use digest::Digest;
#[cfg(feature = "shake")]
use digest::{ExtendableOutput, Update};
use multi_base::Base;
use multi_codec::Codec;
use multi_trait::{EncodeInto, Null};
use multi_util::{BaseEncoded, CodecInfo, DetectedEncoder, EncodingInfo};
use subtle::ConstantTimeEq;
#[cfg(feature = "blake2")]
use typenum::consts::{U28, U32, U48, U64};

/// the maximum multihash digest output length in bytes
///
/// The builder rejects XOF output lengths above this value before any
/// allocation or squeeze. The value is 16 MiB, aligned with the 16 MiB
/// decode cap that `Varbytes` in `multi-util` enforces.
///
/// # Examples
///
/// ```
/// use multi_hash::MAX_HASH_LENGTH;
///
/// assert_eq!(MAX_HASH_LENGTH, 16 * 1024 * 1024);
/// ```
pub const MAX_HASH_LENGTH: usize = 16 * 1024 * 1024;

/// the maximum multihash digest length of the `Identity` codec in bytes
///
/// The `Identity` codec carries the input data itself, so its digests can
/// be any length below the `Varbytes` decode cap that `multi-util`
/// enforces. The decode paths and the builder cap it at 64 bytes: identity
/// payloads that large are outside the multihash use of carrying a short
/// inline marker, and a cap keeps the wire form bounded near the digest
/// lengths of the hashing codecs.
///
/// # Examples
///
/// ```
/// use multi_hash::MAX_IDENTITY_LEN;
///
/// assert_eq!(MAX_IDENTITY_LEN, 64);
/// ```
pub const MAX_IDENTITY_LEN: usize = 64;

/// the hash codecs currently supported
///
/// `Shake128` and `Shake256` end the list. The XOF codecs `Blake3`,
/// `Shake128`, and `Shake256` require an explicit digest output length
/// through [`Builder::output_len`].
pub const HASH_CODECS: [Codec; 25] = [
    Codec::Blake2B224,
    Codec::Blake2B256,
    Codec::Blake2B384,
    Codec::Blake2B512,
    Codec::Blake2S224,
    Codec::Blake2S256,
    Codec::Blake3,
    Codec::Md5,
    Codec::Ripemd128,
    Codec::Ripemd160,
    Codec::Ripemd256,
    Codec::Ripemd320,
    Codec::Sha1,
    Codec::Sha2224,
    Codec::Sha2256,
    Codec::Sha2384,
    Codec::Sha2512,
    Codec::Sha2512224,
    Codec::Sha2512256,
    Codec::Sha3224,
    Codec::Sha3256,
    Codec::Sha3384,
    Codec::Sha3512,
    Codec::Shake128,
    Codec::Shake256,
];

/// the safe hash codecs currently supported
pub const SAFE_HASH_CODECS: [Codec; 10] = [
    Codec::Blake2B256,
    Codec::Blake2B384,
    Codec::Blake2B512,
    Codec::Blake2S256,
    Codec::Blake3,
    Codec::Sha3256,
    Codec::Sha3384,
    Codec::Sha3512,
    Codec::Shake128,
    Codec::Shake256,
];

/// the FIPS approved hash codecs
///
/// The list holds the hash algorithms on the NIST FIPS approved list.
/// FIPS 180-4 approves SHA-1 and the SHA-2 family. FIPS 202 approves the
/// SHA-3 family and the SHAKE128 and SHAKE256 extendable-output functions.
/// The pre-standard Keccak codecs outside SHA-3, BLAKE2, BLAKE3, MD5, and
/// RIPEMD are not FIPS approved.
///
/// NIST SP 800-131A Rev. 2 permits SHA-1 for verification only, and the
/// SP 800-131A Rev. 3 draft deprecates SHA-1 and the 224-bit hash functions
/// through 2030 and disallows them after 2030. Applications that must avoid
/// the deprecated functions can use [`SAFE_FIPS_CODECS`].
///
/// # Examples
///
/// ```
/// use multi_hash::FIPS_CODECS;
/// use multi_codec::Codec;
///
/// assert!(FIPS_CODECS.contains(&Codec::Sha2256));
/// assert!(FIPS_CODECS.contains(&Codec::Shake256));
/// assert!(!FIPS_CODECS.contains(&Codec::Blake3));
/// ```
#[cfg(feature = "fips")]
pub const FIPS_CODECS: [Codec; 13] = [
    Codec::Sha1,
    Codec::Sha2224,
    Codec::Sha2256,
    Codec::Sha2384,
    Codec::Sha2512,
    Codec::Sha2512224,
    Codec::Sha2512256,
    Codec::Sha3224,
    Codec::Sha3256,
    Codec::Sha3384,
    Codec::Sha3512,
    Codec::Shake128,
    Codec::Shake256,
];

/// the safe FIPS approved hash codecs
///
/// The list holds the FIPS approved codecs that avoid the restricted and
/// reduced-security selections. SHA-1 is verification-only under SP 800-131A
/// Rev. 2, and the 224-bit hashes SHA-224, SHA-512/224, and SHA3-224 fall
/// under the SP 800-131A Rev. 3 draft restrictions through 2030. SHA-512/256
/// does not fall under the 224-bit restrictions, but it is excluded here to
/// apply the same strongest-selection principle as [`SAFE_HASH_CODECS`],
/// which omits the reduced-security variants of each family.
///
/// # Examples
///
/// ```
/// use multi_hash::SAFE_FIPS_CODECS;
/// use multi_codec::Codec;
///
/// assert!(SAFE_FIPS_CODECS.contains(&Codec::Sha3256));
/// assert!(SAFE_FIPS_CODECS.contains(&Codec::Shake256));
/// assert!(!SAFE_FIPS_CODECS.contains(&Codec::Sha1));
/// ```
#[cfg(feature = "fips")]
pub const SAFE_FIPS_CODECS: [Codec; 8] = [
    Codec::Sha2256,
    Codec::Sha2384,
    Codec::Sha2512,
    Codec::Sha3256,
    Codec::Sha3384,
    Codec::Sha3512,
    Codec::Shake128,
    Codec::Shake256,
];

/// the post-quantum hash codecs
///
/// The list holds the supported hash algorithms whose digests are 384 or
/// 512 bits: Blake2b-384 and Blake2b-512, SHA-384 and SHA-512, SHA3-384 and
/// SHA3-512, and the extendable-output functions `Blake3` and `Shake256`,
/// which build 48 and 64 octet digests under the `pqc` profile.
///
/// With the `pqc` feature enabled, [`Builder::new`] accepts a multihash
/// build only through this list: every codec outside it, including the
/// classical and 256-bit digests of [`HASH_CODECS`], rejects with
/// `Error::UnsupportedHash`, and [`Builder::try_build`] rejects a `Blake3`
/// or `Shake256` digest length other than 48 or 64 octets with
/// `Error::PqcDigestLength`. Decoding stays permissive over the profile: a
/// multihash of any codec at its output policy length, and the null
/// multihash, still decode and re-encode without `pqc` checks.
///
/// # Examples
///
/// ```
/// use multi_hash::PQC_HASH_CODECS;
/// use multi_codec::Codec;
///
/// assert!(PQC_HASH_CODECS.contains(&Codec::Sha3384));
/// assert!(PQC_HASH_CODECS.contains(&Codec::Shake256));
/// assert!(!PQC_HASH_CODECS.contains(&Codec::Sha2256));
/// assert!(!PQC_HASH_CODECS.contains(&Codec::Shake128));
/// ```
pub const PQC_HASH_CODECS: [Codec; 8] = [
    Codec::Blake2B384,
    Codec::Blake2B512,
    Codec::Sha2384,
    Codec::Sha2512,
    Codec::Sha3384,
    Codec::Sha3512,
    Codec::Blake3,
    Codec::Shake256,
];

/// the multicodec sigil for multihash
pub const SIGIL: Codec = Codec::Multihash;

/// a base encoded multihash
pub type EncodedMultihash = BaseEncoded<Multihash, DetectedEncoder>;

/// the digest output policy of a hash codec in [`HASH_CODECS`]
///
/// Fixed-output codecs produce one exact digest length. The XOF codecs
/// `Blake3`, `Shake128`, and `Shake256` produce a length the caller
/// chooses within `1..=MAX_HASH_LENGTH` bytes.
#[derive(Clone, Copy)]
enum OutputPolicy {
    /// exact digest length in bytes
    Fixed(usize),

    /// extendable-output codec. The caller sets the digest length
    /// through [`Builder::output_len`]
    Xof,
}

/// the digest output policy for each codec in [`HASH_CODECS`] order
const OUTPUT_POLICIES: [OutputPolicy; 25] = [
    OutputPolicy::Fixed(28), // Blake2B224
    OutputPolicy::Fixed(32), // Blake2B256
    OutputPolicy::Fixed(48), // Blake2B384
    OutputPolicy::Fixed(64), // Blake2B512
    OutputPolicy::Fixed(28), // Blake2S224
    OutputPolicy::Fixed(32), // Blake2S256
    OutputPolicy::Xof,       // Blake3
    OutputPolicy::Fixed(16), // Md5
    OutputPolicy::Fixed(16), // Ripemd128
    OutputPolicy::Fixed(20), // Ripemd160
    OutputPolicy::Fixed(32), // Ripemd256
    OutputPolicy::Fixed(40), // Ripemd320
    OutputPolicy::Fixed(20), // Sha1
    OutputPolicy::Fixed(28), // Sha2224
    OutputPolicy::Fixed(32), // Sha2256
    OutputPolicy::Fixed(48), // Sha2384
    OutputPolicy::Fixed(64), // Sha2512
    OutputPolicy::Fixed(28), // Sha2512224
    OutputPolicy::Fixed(32), // Sha2512256
    OutputPolicy::Fixed(28), // Sha3224
    OutputPolicy::Fixed(32), // Sha3256
    OutputPolicy::Fixed(48), // Sha3384
    OutputPolicy::Fixed(64), // Sha3512
    OutputPolicy::Xof,       // Shake128
    OutputPolicy::Xof,       // Shake256
];

// the digest policy table must stay parallel to `HASH_CODECS`
const _: () = assert!(OUTPUT_POLICIES.len() == HASH_CODECS.len());

/// the digest output policy of a supported hash codec
///
/// Returns `None` for codecs outside [`HASH_CODECS`].
fn output_policy(codec: Codec) -> Option<OutputPolicy> {
    let index = HASH_CODECS
        .iter()
        .position(|&candidate| candidate == codec)?;
    OUTPUT_POLICIES.get(index).copied()
}

/// check a digest against the codec's output policy
///
/// The length check the builder and the decode paths share: fixed-output
/// codecs require the exact policy length, the XOF codecs accept
/// `1..=MAX_HASH_LENGTH` bytes, and a codec with no policy row accepts any
/// digest.
fn validate_policy_length(codec: Codec, actual: usize) -> Result<(), Error> {
    match output_policy(codec) {
        Some(OutputPolicy::Fixed(expected)) => {
            if actual == expected {
                Ok(())
            } else {
                Err(Error::invalid_digest_length(codec, expected, actual))
            }
        }
        Some(OutputPolicy::Xof) => {
            if actual == 0 || actual > MAX_HASH_LENGTH {
                Err(Error::output_len_invalid(codec, actual, MAX_HASH_LENGTH))
            } else {
                Ok(())
            }
        }
        None => Ok(()),
    }
}

/// check a digest against the codec's output policy, including the `pqc`
/// profile's XOF narrowing
///
/// The builder runs this check before it produces a multihash. Fixed-output
/// codecs require their exact policy length. The XOF codecs require
/// `1..=MAX_HASH_LENGTH` bytes, and with the `pqc` feature a `Blake3` or
/// `Shake256` digest must be 48 or 64 octets.
fn validate_digest_length(codec: Codec, hash: &[u8]) -> Result<(), Error> {
    validate_policy_length(codec, hash.len())?;
    if matches!(output_policy(codec), Some(OutputPolicy::Xof))
        && !pqc_xof_length_allowed(codec, hash.len())
    {
        return Err(Error::pqc_digest_length(codec, hash.len()));
    }
    Ok(())
}

/// the decode contract of one multihash body
///
/// Every decode path runs this check before it hands out a
/// [`Multihash`]: the multiformats bytes, the bytes of the build's serde
/// wire form, the sealed VBARE form, and the struct of the serde
/// human-readable form. The decode paths carry the hashing codecs and the
/// `Identity` codec only: a known codec that hashes nothing rejects with
/// `Error::UnsupportedHash`, and every hash codec carries its output
/// policy length — the fixed-output policies require their exact digest
/// length, and the XOF codecs require `1..=MAX_HASH_LENGTH` bytes. The
/// `Identity` codec carries no digest policy and caps at
/// [`MAX_IDENTITY_LEN`].
///
/// # Errors
///
/// Returns `Error::UnsupportedHash` for a codec that hashes nothing,
/// `Error::InvalidDigestLength` for a fixed-output codec whose digest does
/// not match its policy length or an `Identity` digest above
/// `MAX_IDENTITY_LEN`, and `Error::OutputLenInvalid` for an XOF digest
/// outside `1..=MAX_HASH_LENGTH`.
pub(crate) fn validate_decode(codec: Codec, hash: &[u8]) -> Result<(), Error> {
    if codec == Codec::Identity {
        let actual = hash.len();
        if actual > MAX_IDENTITY_LEN {
            return Err(Error::invalid_digest_length(
                codec,
                MAX_IDENTITY_LEN,
                actual,
            ));
        }
        return Ok(());
    }
    // the decode paths carry hashing codecs and the identity marker only:
    // a known codec that hashes nothing carries no output policy row
    if output_policy(codec).is_none() {
        return Err(Error::unsupported_hash(codec));
    }
    validate_policy_length(codec, hash.len())
}

/// the digest octet lengths the `pqc` profile allows for the XOF codecs
///
/// The XOF codecs of [`PQC_HASH_CODECS`] build only digests of these
/// lengths under the `pqc` feature: the octet sizes of the 384-bit and
/// 512-bit outputs the profile allows. The fixed-output codecs of the
/// list already produce exactly these two lengths.
#[cfg(feature = "pqc")]
const PQC_XOF_LENGTHS: [usize; 2] = [48, 64];

/// check whether the `pqc` profile allows a digest length
///
/// With the `pqc` feature, a `Blake3` or `Shake256` digest that is not 48
/// or 64 octets rejects with [`Error::pqc_digest_length`]: the profile
/// allows only 384-bit and 512-bit outputs. The fixed-output codecs of the
/// [`PQC_HASH_CODECS`] list build their policy lengths only, which are
/// already 48 and 64 octets, so the check passes for them. Without `pqc`,
/// the check always passes.
#[cfg(feature = "pqc")]
const fn pqc_xof_length_allowed(codec: Codec, digest_len: usize) -> bool {
    match codec {
        Codec::Blake3 | Codec::Shake256 => {
            digest_len == PQC_XOF_LENGTHS[0] || digest_len == PQC_XOF_LENGTHS[1]
        }
        _ => true,
    }
}

/// the no-op `pqc` check of a build without the `pqc` feature
///
/// A build without `pqc` applies no digest-length restriction over the
/// codec's own output policy, so the check always passes.
#[cfg(not(feature = "pqc"))]
const fn pqc_xof_length_allowed(_codec: Codec, _digest_len: usize) -> bool {
    true
}

/// validate the XOF output length a builder requests at build time
///
/// The length runs through the `1..=MAX_HASH_LENGTH` policy and then the
/// `pqc` profile restriction before any allocation or squeeze.
const fn validate_output_len(codec: Codec, output_len: Option<usize>) -> Result<usize, Error> {
    let len = match output_len {
        None => return Err(Error::output_len_required(codec)),
        Some(len) if len == 0 || len > MAX_HASH_LENGTH => {
            return Err(Error::output_len_invalid(codec, len, MAX_HASH_LENGTH));
        }
        Some(len) => len,
    };
    if !pqc_xof_length_allowed(codec, len) {
        return Err(Error::pqc_digest_length(codec, len));
    }
    Ok(len)
}

/// the streaming hasher state for one supported codec
///
/// Enum dispatch keeps the hashing state concrete: every arm is `Send`,
/// `Sync`, `Clone`, and `Debug`, and hashing avoids a trait-object
/// allocation per hash. Each arm exists only when its hash family
/// feature is enabled.
#[cfg(any(
    feature = "blake2",
    feature = "blake3",
    feature = "md5",
    feature = "ripemd",
    feature = "sha1",
    feature = "sha2",
    feature = "sha3",
    feature = "shake"
))]
#[derive(Clone)]
enum Hasher {
    /// blake2b with a 224-bit digest
    #[cfg(feature = "blake2")]
    Blake2B224(blake2::Blake2b<U28>),
    /// blake2b with a 256-bit digest
    #[cfg(feature = "blake2")]
    Blake2B256(blake2::Blake2b<U32>),
    /// blake2b with a 384-bit digest
    #[cfg(feature = "blake2")]
    Blake2B384(blake2::Blake2b<U48>),
    /// blake2b with a 512-bit digest
    #[cfg(feature = "blake2")]
    Blake2B512(blake2::Blake2b<U64>),
    /// blake2s with a 224-bit digest
    #[cfg(feature = "blake2")]
    Blake2S224(blake2::Blake2s<U28>),
    /// blake2s with a 256-bit digest
    #[cfg(feature = "blake2")]
    Blake2S256(blake2::Blake2s<U32>),
    /// blake3 extendable-output function
    ///
    /// `blake3::Hasher` is roughly 2 KB, so its arm is boxed to keep the
    /// other arms, and every [`Builder`] value, small
    #[cfg(feature = "blake3")]
    Blake3(Box<blake3::Hasher>),
    /// md5 with a 128-bit digest
    #[cfg(feature = "md5")]
    Md5(md5::Md5),
    /// ripemd128 with a 128-bit digest
    #[cfg(feature = "ripemd")]
    Ripemd128(ripemd::Ripemd128),
    /// ripemd160 with a 160-bit digest
    #[cfg(feature = "ripemd")]
    Ripemd160(ripemd::Ripemd160),
    /// ripemd256 with a 256-bit digest
    #[cfg(feature = "ripemd")]
    Ripemd256(ripemd::Ripemd256),
    /// ripemd320 with a 320-bit digest
    #[cfg(feature = "ripemd")]
    Ripemd320(ripemd::Ripemd320),
    /// sha1 with a 160-bit digest
    #[cfg(feature = "sha1")]
    Sha1(sha1::Sha1),
    /// sha2-224 with a 224-bit digest
    #[cfg(feature = "sha2")]
    Sha2224(sha2::Sha224),
    /// sha2-256 with a 256-bit digest
    #[cfg(feature = "sha2")]
    Sha2256(sha2::Sha256),
    /// sha2-384 with a 384-bit digest
    #[cfg(feature = "sha2")]
    Sha2384(sha2::Sha384),
    /// sha2-512 with a 512-bit digest
    #[cfg(feature = "sha2")]
    Sha2512(sha2::Sha512),
    /// sha2-512/224 with a 224-bit digest
    #[cfg(feature = "sha2")]
    Sha2512224(sha2::Sha512_224),
    /// sha2-512/256 with a 256-bit digest
    #[cfg(feature = "sha2")]
    Sha2512256(sha2::Sha512_256),
    /// sha3-224 with a 224-bit digest
    #[cfg(feature = "sha3")]
    Sha3224(sha3::Sha3_224),
    /// sha3-256 with a 256-bit digest
    #[cfg(feature = "sha3")]
    Sha3256(sha3::Sha3_256),
    /// sha3-384 with a 384-bit digest
    #[cfg(feature = "sha3")]
    Sha3384(sha3::Sha3_384),
    /// sha3-512 with a 512-bit digest
    #[cfg(feature = "sha3")]
    Sha3512(sha3::Sha3_512),
    /// shake128 extendable-output function
    #[cfg(feature = "shake")]
    Shake128(shake::Shake128),
    /// shake256 extendable-output function
    #[cfg(feature = "shake")]
    Shake256(shake::Shake256),
}

#[cfg(any(
    feature = "blake2",
    feature = "blake3",
    feature = "md5",
    feature = "ripemd",
    feature = "sha1",
    feature = "sha2",
    feature = "sha3",
    feature = "shake"
))]
impl Hasher {
    /// create the streaming hasher for a codec
    ///
    /// Returns `None` for codecs outside [`HASH_CODECS`], which
    /// [`Builder::new`] rejects up front, and for codecs whose hash family
    /// feature is disabled.
    fn new(codec: Codec) -> Option<Self> {
        Some(match codec {
            #[cfg(feature = "blake2")]
            Codec::Blake2B224 => Self::Blake2B224(blake2::Blake2b::<U28>::new()),
            #[cfg(feature = "blake2")]
            Codec::Blake2B256 => Self::Blake2B256(blake2::Blake2b::<U32>::new()),
            #[cfg(feature = "blake2")]
            Codec::Blake2B384 => Self::Blake2B384(blake2::Blake2b::<U48>::new()),
            #[cfg(feature = "blake2")]
            Codec::Blake2B512 => Self::Blake2B512(blake2::Blake2b::<U64>::new()),
            #[cfg(feature = "blake2")]
            Codec::Blake2S224 => Self::Blake2S224(blake2::Blake2s::<U28>::new()),
            #[cfg(feature = "blake2")]
            Codec::Blake2S256 => Self::Blake2S256(blake2::Blake2s::<U32>::new()),
            #[cfg(feature = "blake3")]
            Codec::Blake3 => Self::Blake3(Box::new(blake3::Hasher::new())),
            #[cfg(feature = "md5")]
            Codec::Md5 => Self::Md5(md5::Md5::new()),
            #[cfg(feature = "ripemd")]
            Codec::Ripemd128 => Self::Ripemd128(ripemd::Ripemd128::new()),
            #[cfg(feature = "ripemd")]
            Codec::Ripemd160 => Self::Ripemd160(ripemd::Ripemd160::new()),
            #[cfg(feature = "ripemd")]
            Codec::Ripemd256 => Self::Ripemd256(ripemd::Ripemd256::new()),
            #[cfg(feature = "ripemd")]
            Codec::Ripemd320 => Self::Ripemd320(ripemd::Ripemd320::new()),
            #[cfg(feature = "sha1")]
            Codec::Sha1 => Self::Sha1(sha1::Sha1::new()),
            #[cfg(feature = "sha2")]
            Codec::Sha2224 => Self::Sha2224(sha2::Sha224::new()),
            #[cfg(feature = "sha2")]
            Codec::Sha2256 => Self::Sha2256(sha2::Sha256::new()),
            #[cfg(feature = "sha2")]
            Codec::Sha2384 => Self::Sha2384(sha2::Sha384::new()),
            #[cfg(feature = "sha2")]
            Codec::Sha2512 => Self::Sha2512(sha2::Sha512::new()),
            #[cfg(feature = "sha2")]
            Codec::Sha2512224 => Self::Sha2512224(sha2::Sha512_224::new()),
            #[cfg(feature = "sha2")]
            Codec::Sha2512256 => Self::Sha2512256(sha2::Sha512_256::new()),
            #[cfg(feature = "sha3")]
            Codec::Sha3224 => Self::Sha3224(sha3::Sha3_224::new()),
            #[cfg(feature = "sha3")]
            Codec::Sha3256 => Self::Sha3256(sha3::Sha3_256::new()),
            #[cfg(feature = "sha3")]
            Codec::Sha3384 => Self::Sha3384(sha3::Sha3_384::new()),
            #[cfg(feature = "sha3")]
            Codec::Sha3512 => Self::Sha3512(sha3::Sha3_512::new()),
            #[cfg(feature = "shake")]
            Codec::Shake128 => Self::Shake128(shake::Shake128::default()),
            #[cfg(feature = "shake")]
            Codec::Shake256 => Self::Shake256(shake::Shake256::default()),
            _ => return None,
        })
    }

    /// feed data to the streaming hasher
    fn update(&mut self, data: &[u8]) {
        match self {
            #[cfg(feature = "blake2")]
            Self::Blake2B224(h) => Digest::update(h, data),
            #[cfg(feature = "blake2")]
            Self::Blake2B256(h) => Digest::update(h, data),
            #[cfg(feature = "blake2")]
            Self::Blake2B384(h) => Digest::update(h, data),
            #[cfg(feature = "blake2")]
            Self::Blake2B512(h) => Digest::update(h, data),
            #[cfg(feature = "blake2")]
            Self::Blake2S224(h) => Digest::update(h, data),
            #[cfg(feature = "blake2")]
            Self::Blake2S256(h) => Digest::update(h, data),
            // the streaming calls go through the fully qualified inherent
            // path: blake3 also supplies trait methods of the same names
            #[cfg(feature = "blake3")]
            Self::Blake3(h) => {
                blake3::Hasher::update(h, data);
            }
            #[cfg(feature = "md5")]
            Self::Md5(h) => Digest::update(h, data),
            #[cfg(feature = "ripemd")]
            Self::Ripemd128(h) => Digest::update(h, data),
            #[cfg(feature = "ripemd")]
            Self::Ripemd160(h) => Digest::update(h, data),
            #[cfg(feature = "ripemd")]
            Self::Ripemd256(h) => Digest::update(h, data),
            #[cfg(feature = "ripemd")]
            Self::Ripemd320(h) => Digest::update(h, data),
            #[cfg(feature = "sha1")]
            Self::Sha1(h) => Digest::update(h, data),
            #[cfg(feature = "sha2")]
            Self::Sha2224(h) => Digest::update(h, data),
            #[cfg(feature = "sha2")]
            Self::Sha2256(h) => Digest::update(h, data),
            #[cfg(feature = "sha2")]
            Self::Sha2384(h) => Digest::update(h, data),
            #[cfg(feature = "sha2")]
            Self::Sha2512(h) => Digest::update(h, data),
            #[cfg(feature = "sha2")]
            Self::Sha2512224(h) => Digest::update(h, data),
            #[cfg(feature = "sha2")]
            Self::Sha2512256(h) => Digest::update(h, data),
            #[cfg(feature = "sha3")]
            Self::Sha3224(h) => Digest::update(h, data),
            #[cfg(feature = "sha3")]
            Self::Sha3256(h) => Digest::update(h, data),
            #[cfg(feature = "sha3")]
            Self::Sha3384(h) => Digest::update(h, data),
            #[cfg(feature = "sha3")]
            Self::Sha3512(h) => Digest::update(h, data),
            // the XOF arms take `Update::update`; they do not implement
            // the fixed-output `Digest` trait
            #[cfg(feature = "shake")]
            Self::Shake128(h) => Update::update(h, data),
            #[cfg(feature = "shake")]
            Self::Shake256(h) => Update::update(h, data),
        }
    }

    /// finish the streamed hash and return the digest bytes
    ///
    /// `out_len` is the codec's resolved output length: fixed-output arms
    /// ignore it and produce their policy length, and the XOF arms squeeze
    /// exactly `out_len` bytes, already checked against `1..=MAX_HASH_LENGTH`.
    fn finalize(self, out_len: usize) -> Vec<u8> {
        match (self, out_len) {
            #[cfg(feature = "blake2")]
            (Self::Blake2B224(h), _) => Digest::finalize(h).to_vec(),
            #[cfg(feature = "blake2")]
            (Self::Blake2B256(h), _) => Digest::finalize(h).to_vec(),
            #[cfg(feature = "blake2")]
            (Self::Blake2B384(h), _) => Digest::finalize(h).to_vec(),
            #[cfg(feature = "blake2")]
            (Self::Blake2B512(h), _) => Digest::finalize(h).to_vec(),
            #[cfg(feature = "blake2")]
            (Self::Blake2S224(h), _) => Digest::finalize(h).to_vec(),
            #[cfg(feature = "blake2")]
            (Self::Blake2S256(h), _) => Digest::finalize(h).to_vec(),
            // see `update`: fully qualified inherent path for blake3
            //
            // `finalize_xof` gives a fresh reader at stream offset zero, so
            // the digest is always the first `out_len` bytes of the BLAKE3
            // output stream. A 32-byte request matches the classic fixed
            // `blake3` digest
            #[cfg(feature = "blake3")]
            (Self::Blake3(h), out_len) => {
                let mut out = vec![0u8; out_len];
                blake3::Hasher::finalize_xof(&h).fill(&mut out);
                out
            }
            #[cfg(feature = "md5")]
            (Self::Md5(h), _) => Digest::finalize(h).to_vec(),
            #[cfg(feature = "ripemd")]
            (Self::Ripemd128(h), _) => Digest::finalize(h).to_vec(),
            #[cfg(feature = "ripemd")]
            (Self::Ripemd160(h), _) => Digest::finalize(h).to_vec(),
            #[cfg(feature = "ripemd")]
            (Self::Ripemd256(h), _) => Digest::finalize(h).to_vec(),
            #[cfg(feature = "ripemd")]
            (Self::Ripemd320(h), _) => Digest::finalize(h).to_vec(),
            #[cfg(feature = "sha1")]
            (Self::Sha1(h), _) => Digest::finalize(h).to_vec(),
            #[cfg(feature = "sha2")]
            (Self::Sha2224(h), _) => Digest::finalize(h).to_vec(),
            #[cfg(feature = "sha2")]
            (Self::Sha2256(h), _) => Digest::finalize(h).to_vec(),
            #[cfg(feature = "sha2")]
            (Self::Sha2384(h), _) => Digest::finalize(h).to_vec(),
            #[cfg(feature = "sha2")]
            (Self::Sha2512(h), _) => Digest::finalize(h).to_vec(),
            #[cfg(feature = "sha2")]
            (Self::Sha2512224(h), _) => Digest::finalize(h).to_vec(),
            #[cfg(feature = "sha2")]
            (Self::Sha2512256(h), _) => Digest::finalize(h).to_vec(),
            #[cfg(feature = "sha3")]
            (Self::Sha3224(h), _) => Digest::finalize(h).to_vec(),
            #[cfg(feature = "sha3")]
            (Self::Sha3256(h), _) => Digest::finalize(h).to_vec(),
            #[cfg(feature = "sha3")]
            (Self::Sha3384(h), _) => Digest::finalize(h).to_vec(),
            #[cfg(feature = "sha3")]
            (Self::Sha3512(h), _) => Digest::finalize(h).to_vec(),
            #[cfg(feature = "shake")]
            (Self::Shake128(h), out_len) => xof_finalize(h, out_len),
            #[cfg(feature = "shake")]
            (Self::Shake256(h), out_len) => xof_finalize(h, out_len),
        }
    }
}

/// squeeze `out_len` XOF bytes into one pre-sized buffer
///
/// `ExtendableOutput::finalize_xof_into` reads the first `out_len` bytes of
/// the XOF stream, so the read always starts at offset zero.
#[cfg(feature = "shake")]
fn xof_finalize<T: ExtendableOutput>(hasher: T, out_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; out_len];
    ExtendableOutput::finalize_xof_into(hasher, &mut out);
    out
}

#[cfg(any(
    feature = "blake2",
    feature = "blake3",
    feature = "md5",
    feature = "ripemd",
    feature = "sha1",
    feature = "sha2",
    feature = "sha3",
    feature = "shake"
))]
impl fmt::Debug for Hasher {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let name = match self {
            #[cfg(feature = "blake2")]
            Self::Blake2B224(_) => "Blake2B224(..)",
            #[cfg(feature = "blake2")]
            Self::Blake2B256(_) => "Blake2B256(..)",
            #[cfg(feature = "blake2")]
            Self::Blake2B384(_) => "Blake2B384(..)",
            #[cfg(feature = "blake2")]
            Self::Blake2B512(_) => "Blake2B512(..)",
            #[cfg(feature = "blake2")]
            Self::Blake2S224(_) => "Blake2S224(..)",
            #[cfg(feature = "blake2")]
            Self::Blake2S256(_) => "Blake2S256(..)",
            #[cfg(feature = "blake3")]
            Self::Blake3(_) => "Blake3(..)",
            #[cfg(feature = "md5")]
            Self::Md5(_) => "Md5(..)",
            #[cfg(feature = "ripemd")]
            Self::Ripemd128(_) => "Ripemd128(..)",
            #[cfg(feature = "ripemd")]
            Self::Ripemd160(_) => "Ripemd160(..)",
            #[cfg(feature = "ripemd")]
            Self::Ripemd256(_) => "Ripemd256(..)",
            #[cfg(feature = "ripemd")]
            Self::Ripemd320(_) => "Ripemd320(..)",
            #[cfg(feature = "sha1")]
            Self::Sha1(_) => "Sha1(..)",
            #[cfg(feature = "sha2")]
            Self::Sha2224(_) => "Sha2224(..)",
            #[cfg(feature = "sha2")]
            Self::Sha2256(_) => "Sha2256(..)",
            #[cfg(feature = "sha2")]
            Self::Sha2384(_) => "Sha2384(..)",
            #[cfg(feature = "sha2")]
            Self::Sha2512(_) => "Sha2512(..)",
            #[cfg(feature = "sha2")]
            Self::Sha2512224(_) => "Sha2512224(..)",
            #[cfg(feature = "sha2")]
            Self::Sha2512256(_) => "Sha2512256(..)",
            #[cfg(feature = "sha3")]
            Self::Sha3224(_) => "Sha3224(..)",
            #[cfg(feature = "sha3")]
            Self::Sha3256(_) => "Sha3256(..)",
            #[cfg(feature = "sha3")]
            Self::Sha3384(_) => "Sha3384(..)",
            #[cfg(feature = "sha3")]
            Self::Sha3512(_) => "Sha3512(..)",
            #[cfg(feature = "shake")]
            Self::Shake128(_) => "Shake128(..)",
            #[cfg(feature = "shake")]
            Self::Shake256(_) => "Shake256(..)",
        };
        f.write_str(name)
    }
}

/// the streaming hasher state when no hash family feature is enabled
///
/// No hasher can exist, so [`Builder::update`] has nothing to feed and a
/// streamed build fails with `Error::UnsupportedHash`.
#[cfg(not(any(
    feature = "blake2",
    feature = "blake3",
    feature = "md5",
    feature = "ripemd",
    feature = "sha1",
    feature = "sha2",
    feature = "sha3",
    feature = "shake"
)))]
#[derive(Clone, Debug)]
struct Hasher(core::convert::Infallible);

#[cfg(not(any(
    feature = "blake2",
    feature = "blake3",
    feature = "md5",
    feature = "ripemd",
    feature = "sha1",
    feature = "sha2",
    feature = "sha3",
    feature = "shake"
)))]
impl Hasher {
    /// no hash family is compiled in, so no codec has a hasher
    const fn new(_codec: Codec) -> Option<Self> {
        None
    }

    /// unreachable: no `Hasher` value can exist
    const fn update(&self, _data: &[u8]) {
        match self.0 {}
    }

    /// unreachable: no `Hasher` value can exist
    const fn finalize(self, _out_len: usize) -> Vec<u8> {
        match self.0 {}
    }
}

/// inner implementation of the multihash
///
/// # Constant-Time Comparison
///
/// `Multihash` derives [`PartialEq`], which uses a short-circuiting byte
/// comparison and is **not** suitable for timing-sensitive contexts (e.g.
/// comparing MACs or hashes received from an untrusted party). Use
/// [`ct_eq`](ConstantTimeEq::ct_eq) in those contexts — it compares the
/// `codec`, the hash length, and the hash bytes in constant time.
#[derive(Clone, Default, Eq, Ord, PartialEq, PartialOrd, Hash)]
pub struct Multihash {
    /// hash codec
    pub(crate) codec: Codec,

    /// hash value
    pub(crate) hash: Vec<u8>,
}

impl CodecInfo for Multihash {
    /// Return that we are a Multihash object
    fn preferred_codec() -> Codec {
        SIGIL
    }

    /// Return the hashing codec for the multihash
    fn codec(&self) -> Codec {
        self.codec
    }
}

/// Serialize the multiformats bytes of a multihash: the varint of the
/// codec, then the varint digest length, then the digest bytes
///
/// The multiformats encoding is the byte form the multibase encoding of
/// [`EncodedMultihash`] builds on, in every wire form build.
impl From<Multihash> for Vec<u8> {
    fn from(mh: Multihash) -> Self {
        Self::from(&mh)
    }
}

/// Encode a borrowed multihash into the multiformats bytes without cloning
/// it
///
/// The varint of the codec and the varint length come from the `EncodeInto`
/// impls of [`multi_trait`].
impl From<&Multihash> for Vec<u8> {
    fn from(mh: &Multihash) -> Self {
        // Pre-calculate total size: codec varint + length varint + hash bytes
        let codec_bytes = u64::from(mh.codec).encode_into();
        let len_bytes = mh.hash.len().encode_into();
        let total = codec_bytes.len() + len_bytes.len() + mh.hash.len();

        let mut v = Self::with_capacity(total);
        v.extend_from_slice(&codec_bytes);
        v.extend_from_slice(&len_bytes);
        v.extend_from_slice(&mh.hash);
        v
    }
}

impl EncodingInfo for Multihash {
    fn preferred_encoding() -> Base {
        Base::Base16Lower
    }

    fn encoding(&self) -> Base {
        Self::preferred_encoding()
    }
}

/// Exposes direct access to the hash data
impl AsRef<[u8]> for Multihash {
    fn as_ref(&self) -> &[u8] {
        self.hash.as_ref()
    }
}

/// Constant-time equality comparison for [`Multihash`].
///
/// Compares `codec`, `hash.len()`, and the hash bytes without
/// short-circuiting. Returns `1u8` if both multihashes are equal, `0u8`
/// otherwise. Use this instead of `PartialEq` in timing-sensitive contexts
/// (e.g. verifying a hash received from an untrusted party).
impl ConstantTimeEq for Multihash {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        // Compare codec (Codec is a Copy enum backed by u64)
        let codec_eq = u64::from(self.codec).ct_eq(&u64::from(other.codec));

        // Compare hash lengths in constant time
        let len_eq = self.hash.len().ct_eq(&other.hash.len());

        // Compare hash bytes; ConstantTimeEq on [u8] handles unequal lengths
        // by returning 0 (it first compares lengths, then bytes).
        let bytes_eq = self.hash.as_slice().ct_eq(other.hash.as_slice());

        codec_eq & len_eq & bytes_eq
    }
}

impl Multihash {
    /// verify `data` carries this multihash, through a policy of codecs
    ///
    /// The verify path recomputes the digest of `data` through the codec
    /// of `self` and compares the recomputed digest against the recorded
    /// digest in constant time. The codec's output policy drives the
    /// recomputation: a fixed-output codec produces its exact policy
    /// length, and the XOF codecs squeeze at the recorded digest length of
    /// `self`. The codec of `self` must sit inside `policy`: a codec
    /// outside the policy verifies nothing and answers `Ok(false)`.
    ///
    /// This is the security comparison of the crate for verifying data
    /// against a recorded digest: whole multihashes compare with
    /// [`ct_eq`](ConstantTimeEq::ct_eq), and the `PartialEq` compare of
    /// two structs fits equality plumbing only.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[cfg(feature = "sha2")] {
    /// use multi_codec::Codec;
    /// use multi_hash::{Builder, Multihash};
    ///
    /// let mut builder = Builder::new(Codec::Sha2512).unwrap();
    /// builder.update(b"multihash");
    /// let mh = builder.try_build().unwrap();
    ///
    /// // A codec inside the policy recomputes and compares
    /// assert!(mh.verify(b"multihash", &[Codec::Sha2512]).unwrap());
    /// assert!(!mh.verify(b"other data", &[Codec::Sha2512]).unwrap());
    ///
    /// // A codec outside the policy verifies nothing
    /// assert!(!mh.verify(b"multihash", &[Codec::Sha3256]).unwrap());
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns `Error::OutputLenRequired` for an XOF whose recorded digest
    /// length is 0 bytes, `Error::OutputLenInvalid` for an XOF digest
    /// length above [`MAX_HASH_LENGTH`], and `Error::UnsupportedHash` when
    /// the codec carries no output policy row or its hash family feature
    /// is disabled in the build.
    pub fn verify(&self, data: &[u8], policy: &[Codec]) -> Result<bool, Error> {
        // the codec must sit inside the policy for the verify path to run
        if !policy.contains(&self.codec) {
            return Ok(false);
        }
        let out_len = match output_policy(self.codec) {
            Some(OutputPolicy::Fixed(len)) => len,
            Some(OutputPolicy::Xof) => {
                // the XOF squeezes at the recorded digest length
                let recorded = self.hash.len();
                if recorded == 0 {
                    return Err(Error::output_len_required(self.codec));
                }
                if recorded > MAX_HASH_LENGTH {
                    return Err(Error::output_len_invalid(
                        self.codec,
                        recorded,
                        MAX_HASH_LENGTH,
                    ));
                }
                recorded
            }
            None => return Err(Error::unsupported_hash(self.codec)),
        };
        // the real hasher needs a mutable binding; the no-family fallback
        // hasher is uninhabited and its unreachable methods take self
        // without mutation
        #[cfg(any(
            feature = "blake2",
            feature = "blake3",
            feature = "md5",
            feature = "ripemd",
            feature = "sha1",
            feature = "sha2",
            feature = "sha3",
            feature = "shake"
        ))]
        let mut hasher =
            Hasher::new(self.codec).ok_or_else(|| Error::unsupported_hash(self.codec))?;
        #[cfg(not(any(
            feature = "blake2",
            feature = "blake3",
            feature = "md5",
            feature = "ripemd",
            feature = "sha1",
            feature = "sha2",
            feature = "sha3",
            feature = "shake"
        )))]
        let hasher = Hasher::new(self.codec).ok_or_else(|| Error::unsupported_hash(self.codec))?;
        hasher.update(data);
        let digest = hasher.finalize(out_len);
        let recomputed = Self {
            codec: self.codec,
            hash: digest,
        };
        // the compare runs in constant time over the codec, the digest
        // length, and the digest bytes
        Ok(bool::from(self.ct_eq(&recomputed)))
    }

    /// answer whether the codec of this multihash sits inside the default
    /// policy of the build profile
    ///
    /// The `pqc` profile answers against [`PQC_HASH_CODECS`] and wins when
    /// the `fips` feature is on too, the `fips` profile answers against
    /// [`SAFE_FIPS_CODECS`], and every other build answers against
    /// [`SAFE_HASH_CODECS`].
    ///
    /// # Examples
    ///
    /// ```
    /// # #[cfg(feature = "sha2")] {
    /// use multi_codec::Codec;
    /// use multi_hash::{Builder, Multihash};
    ///
    /// let mut builder = Builder::new(Codec::Sha2512).unwrap();
    /// builder.update(b"multihash");
    /// let mh = builder.try_build().unwrap();
    ///
    /// # #[cfg(feature = "pqc")] {
    /// // sha2-512 produces a 512-bit digest, inside the `pqc` policy
    /// assert!(mh.is_allowed());
    /// # }
    /// # #[cfg(all(feature = "fips", not(feature = "pqc")))] {
    /// // sha2-512 sits inside the safe list of the `fips` profile
    /// assert!(mh.is_allowed());
    /// # }
    /// # #[cfg(all(not(feature = "fips"), not(feature = "pqc")))] {
    /// // sha2-512 sits outside the safe list of a build without a profile
    /// assert!(!mh.is_allowed());
    /// # }
    /// # }
    /// ```
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        default_policy().contains(&self.codec)
    }
}

/// the default policy of the build profile
///
/// The policy [`is_allowed`](Multihash::is_allowed) answers against: the
/// `pqc` profile allows [`PQC_HASH_CODECS`] and wins over the `fips`
/// profile, the `fips` profile allows [`SAFE_FIPS_CODECS`], and every
/// other build allows [`SAFE_HASH_CODECS`].
const fn default_policy() -> &'static [Codec] {
    #[cfg(feature = "pqc")]
    {
        &PQC_HASH_CODECS
    }
    #[cfg(all(feature = "fips", not(feature = "pqc")))]
    {
        &SAFE_FIPS_CODECS
    }
    #[cfg(not(any(feature = "pqc", feature = "fips")))]
    {
        &SAFE_HASH_CODECS
    }
}

/// Multihashes can have a null value
impl Null for Multihash {
    fn null() -> Self {
        Self::default()
    }

    fn is_null(&self) -> bool {
        *self == Self::default()
    }
}

impl fmt::Debug for Multihash {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{:?} - {:?} - {}",
            SIGIL,
            self.codec(),
            hex::encode(&self.hash)
        )
    }
}

/// Hash builder that takes the codec and produces a Multihash
///
/// The builder owns streaming hash state. Feed data with
/// [`update`](Self::update) to hash it, or set a digest computed elsewhere
/// with [`with_hash`](Self::with_hash). [`try_build`](Self::try_build)
/// finalizes the streaming state, or validates the explicit digest, and
/// produces the [`Multihash`].
///
/// `try_build` validates the digest against the codec's output policy and
/// returns `Error::InvalidDigestLength` on a mismatch. Fixed-output codecs
/// require their exact policy length. The XOF codecs `Blake3`, `Shake128`,
/// and `Shake256` require an output length set through
/// [`output_len`](Self::output_len) and accept `1..=MAX_HASH_LENGTH` bytes.
/// The builder carries one hash source: a builder that holds streamed data
/// and a `with_hash` digest rejects with `Error::ConflictingHash`.
///
/// # Examples
///
/// ```
/// # #[cfg(all(feature = "sha2", not(feature = "pqc")))] {
/// use multi_hash::Builder;
/// use multi_codec::Codec;
///
/// let mut builder = Builder::new(Codec::Sha2256).unwrap();
/// builder.update(b"hello ");
/// builder.update(b"world");
/// let multihash = builder.try_build().unwrap();
///
/// assert_eq!(multihash.as_ref().len(), 32);
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct Builder {
    /// hash codec
    codec: Codec,

    /// streaming hash state, created lazily by [`update`](Self::update)
    hasher: Option<Hasher>,

    /// explicit hash value set by [`with_hash`](Self::with_hash)
    hash: Option<Vec<u8>>,

    /// XOF digest output length set by [`output_len`](Self::output_len)
    output_len: Option<usize>,

    /// base encoding requested through [`with_base_encoding`](Self::with_base_encoding)
    base_encoding: Option<Base>,
}

impl Builder {
    /// create a builder for the given codec
    ///
    /// # Errors
    ///
    /// Returns `Error::UnsupportedHash` if `codec` is not a recognized hash
    /// algorithm in [`HASH_CODECS`]. With the `pqc` feature enabled, it
    /// returns `Error::UnsupportedHash` for every codec outside
    /// [`PQC_HASH_CODECS`], the 384-bit and 512-bit digests, including the
    /// classical codecs of [`HASH_CODECS`] whose hash families are compiled
    /// in.
    ///
    /// # Examples
    ///
    /// ```
    /// use multi_hash::{Builder, Error};
    /// use multi_codec::Codec;
    ///
    /// let result = Builder::new(Codec::Identity);
    /// assert!(matches!(result, Err(Error::UnsupportedHash { .. })));
    /// ```
    ///
    /// With the `pqc` feature, the profile restricts the accepted codecs:
    ///
    /// ```
    /// # #[cfg(feature = "pqc")] {
    /// use multi_hash::{Builder, Error};
    /// use multi_codec::Codec;
    ///
    /// let result = Builder::new(Codec::Sha2256);
    /// assert!(matches!(result, Err(Error::UnsupportedHash { codec }) if codec == Codec::Sha2256));
    /// # }
    /// ```
    pub fn new(codec: Codec) -> Result<Self, Error> {
        if !HASH_CODECS.contains(&codec) {
            return Err(Error::unsupported_hash(codec));
        }
        #[cfg(feature = "pqc")]
        if !PQC_HASH_CODECS.contains(&codec) {
            return Err(Error::unsupported_hash(codec));
        }
        Ok(Self {
            codec,
            hasher: None,
            hash: None,
            output_len: None,
            base_encoding: None,
        })
    }

    /// feed data to the streaming hasher
    ///
    /// The internal hasher is created lazily on the first call. Call `update`
    /// repeatedly to hash data in chunks. The streamed digest is finalized by
    /// [`try_build`](Self::try_build).
    ///
    /// # Examples
    ///
    /// ```
    /// # #[cfg(all(feature = "sha2", not(feature = "pqc")))] {
    /// use multi_hash::Builder;
    /// use multi_codec::Codec;
    ///
    /// let mut builder = Builder::new(Codec::Sha2256).unwrap();
    /// builder.update(b"data chunk one");
    /// builder.update(b"data chunk two");
    /// let multihash = builder.try_build().unwrap();
    ///
    /// assert_eq!(multihash.as_ref().len(), 32);
    /// # }
    /// ```
    pub fn update(&mut self, data: impl AsRef<[u8]>) {
        // a codec whose hash family feature is disabled has no hasher; the
        // data is dropped and `try_build` reports `UnsupportedHash`
        if self.hasher.is_none() {
            self.hasher = Hasher::new(self.codec);
        }
        if let Some(hasher) = &mut self.hasher {
            hasher.update(data.as_ref());
        }
    }

    /// set the XOF digest output length in bytes
    ///
    /// The extendable-output codecs `Blake3`, `Shake128`, and `Shake256`
    /// require an explicit output length. [`try_build`](Self::try_build) and
    /// [`try_build_encoded`](Self::try_build_encoded) return
    /// `Error::OutputLenRequired` without one. Lengths outside
    /// `1..=MAX_HASH_LENGTH` return `Error::OutputLenInvalid` before any
    /// allocation or squeeze. Fixed-output codecs ignore this setting and
    /// always produce their exact policy length.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[cfg(all(feature = "blake3", not(feature = "pqc")))] {
    /// use multi_hash::Builder;
    /// use multi_codec::Codec;
    ///
    /// let mut builder = Builder::new(Codec::Blake3).unwrap();
    /// builder.update(b"hello world");
    /// builder.output_len(32);
    /// let multihash = builder.try_build().unwrap();
    ///
    /// assert_eq!(multihash.as_ref().len(), 32);
    /// # }
    /// ```
    ///
    /// # XOF notes
    ///
    /// - A 32-byte `Shake256` digest is `shake-256` at length 32, not
    ///   `sha3-256`: the two codecs name different algorithms with
    ///   different sponge rates.
    /// - A completed multihash digest cannot extend. Producing a different
    ///   length for the same message requires a rehash through a fresh
    ///   builder.
    /// - XOF prefix consistency: the same input produces digest bytes in
    ///   which a short output prefixes the long output. Two digest lengths
    ///   still encode as distinct multihashes, because the encoded length
    ///   prefix differs.
    /// - Recommended minimum outputs are 32 bytes for `Blake3` and
    ///   `Shake128`, and 64 bytes for `Shake256`. The sponge capacity fixes
    ///   the security strength of the XOF, while collision resistance stays
    ///   bounded by the chosen output length. A `Blake3` output longer than
    ///   32 bytes gives no additional collision resistance.
    pub const fn output_len(&mut self, output_len: usize) {
        self.output_len = Some(output_len);
    }

    /// set the hash data
    ///
    /// The digest must match the output policy of the codec: the exact
    /// output size for fixed-output codecs, or `1..=MAX_HASH_LENGTH` bytes
    /// for the XOF codecs. [`try_build`](Self::try_build) validates it.
    /// A digest set with `with_hash` excludes data streamed with `update`:
    /// the build rejects with
    /// [`Error::ConflictingHash`](crate::Error::ConflictingHash) when the
    /// builder carries streamed data too. An `output_len` setting does not
    /// apply, because the digest validates against its own length.
    #[must_use]
    pub fn with_hash(mut self, hash: impl Into<Vec<u8>>) -> Self {
        self.hash = Some(hash.into());
        self
    }

    /// set the base encoding codec
    ///
    /// The encoding applies to [`try_build_encoded`](Self::try_build_encoded).
    #[must_use]
    pub const fn with_base_encoding(mut self, base: Base) -> Self {
        self.base_encoding = Some(base);
        self
    }

    /// build a base encoded multihash
    ///
    /// # Errors
    ///
    /// Returns the errors of [`try_build`](Self::try_build).
    pub fn try_build_encoded(self) -> Result<EncodedMultihash, Error> {
        let Self {
            codec,
            hasher,
            hash,
            output_len,
            base_encoding,
        } = self;
        let mh = build_multihash(codec, hasher, hash, output_len)?;
        let encoded = BaseEncoded::new(
            base_encoding.unwrap_or_else(Multihash::preferred_encoding),
            mh,
        )
        .map_err(multi_util::Error::from)
        .map_err(Error::from)?;
        Ok(encoded)
    }

    /// build the multihash
    ///
    /// The streaming hasher and the digest of
    /// [`with_hash`](Self::with_hash) are exclusive: a builder that carries
    /// both rejects with [`Error::ConflictingHash`]. The digest runs through
    /// the codec's output policy: fixed-output codecs require their exact
    /// policy length, and the XOF codecs accept `1..=MAX_HASH_LENGTH` bytes.
    ///
    /// # Errors
    ///
    /// Returns `Error::ConflictingHash` when the builder carries streamed
    /// data and an explicit digest. Returns `Error::MissingHash` if no hash
    /// was set and no data was streamed. Returns
    /// `Error::InvalidDigestLength` if a fixed-output
    /// digest length does not match the codec's policy. For the XOF codecs,
    /// returns `Error::OutputLenRequired` when no output length was set for
    /// streamed data, and `Error::OutputLenInvalid` for an output length
    /// outside `1..=MAX_HASH_LENGTH`. With the `pqc` feature, returns
    /// `Error::PqcDigestLength` when a `Blake3` or `Shake256` digest is not
    /// 48 or 64 octets.
    pub fn try_build(self) -> Result<Multihash, Error> {
        let Self {
            codec,
            hasher,
            hash,
            output_len,
            ..
        } = self;
        build_multihash(codec, hasher, hash, output_len)
    }
}

/// finish hash state into a validated multihash
///
/// The streaming hasher and the explicit digest of `with_hash` are
/// exclusive: a builder that carries both rejects with
/// [`Error::ConflictingHash`]. A missing digest fails with
/// `Error::MissingHash`, or with `Error::UnsupportedHash`
/// when the codec's hash family feature is disabled. The digest then runs
/// through the codec's output policy.
fn build_multihash(
    codec: Codec,
    hasher: Option<Hasher>,
    hash: Option<Vec<u8>>,
    output_len: Option<usize>,
) -> Result<Multihash, Error> {
    // the builder carries one hash source, so streamed data and an
    // explicit digest cannot both be present (MH-07)
    if hash.is_some() && hasher.is_some() {
        return Err(Error::conflicting_hash(codec));
    }
    let hash = match hash {
        Some(hash) => hash,
        None => match hasher {
            Some(hasher) => {
                // the XOF length is checked before any allocation or squeeze
                let out_len = match output_policy(codec) {
                    Some(OutputPolicy::Fixed(len)) => len,
                    Some(OutputPolicy::Xof) => validate_output_len(codec, output_len)?,
                    None => return Err(Error::unsupported_hash(codec)),
                };
                hasher.finalize(out_len)
            }
            None if Hasher::new(codec).is_none() => return Err(Error::unsupported_hash(codec)),
            None => return Err(Error::MissingHash),
        },
    };
    validate_digest_length(codec, &hash)?;
    Ok(Multihash { codec, hash })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// the output length these tests request for an XOF codec
    ///
    /// Fixed-output codecs ignore an output length, so the helper applies
    /// only to the XOF arms, `Blake3`, `Shake128`, and `Shake256`. The
    /// second cfg arm keeps the helper for
    /// [`test_binary_roundtrip`](fn.test_binary_roundtrip) in a `pqc`
    /// build, whose callers otherwise all carry `not(feature = "pqc")`.
    #[cfg(any(
        all(
            not(feature = "pqc"),
            any(feature = "sha1", feature = "sha2", feature = "sha3")
        ),
        all(feature = "sha3", feature = "multiformats")
    ))]
    fn xof_output_len(codec: Codec) -> Option<usize> {
        match codec {
            Codec::Blake3 | Codec::Shake128 => Some(32),
            Codec::Shake256 => Some(64),
            _ => None,
        }
    }

    /// build a multihash of `data` with `codec`, streaming the data
    ///
    /// The second cfg arm keeps the helper for
    /// [`test_binary_roundtrip`](fn.test_binary_roundtrip) in a `pqc`
    /// build, whose callers otherwise all carry `not(feature = "pqc")`.
    #[cfg(any(
        all(not(feature = "pqc"), any(feature = "sha2", feature = "sha3")),
        all(feature = "sha3", feature = "multiformats")
    ))]
    fn streamed_multihash(codec: Codec, data: &[u8]) -> Multihash {
        let mut builder = Builder::new(codec).unwrap();
        builder.update(data);
        if let Some(output_len) = xof_output_len(codec) {
            builder.output_len(output_len);
        }
        builder.try_build().unwrap()
    }

    /// build a base encoded multihash of `data` with `codec`
    #[cfg(all(
        feature = "multiformats",
        any(feature = "sha1", feature = "sha2", feature = "sha3")
    ))]
    #[cfg(not(feature = "pqc"))]
    fn streamed_encoded(codec: Codec, base: Base, data: &[u8]) -> EncodedMultihash {
        let mut builder = Builder::new(codec).unwrap();
        builder.update(data);
        if let Some(output_len) = xof_output_len(codec) {
            builder.output_len(output_len);
        }
        builder
            .with_base_encoding(base)
            .try_build_encoded()
            .unwrap()
    }

    #[cfg(all(
        feature = "blake2",
        feature = "blake3",
        feature = "md5",
        feature = "ripemd",
        feature = "sha1",
        feature = "sha2",
        feature = "sha3",
        feature = "shake",
        feature = "multiformats"
    ))]
    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_matrix() {
        let hashers = vec![
            Codec::Blake2B224,
            Codec::Blake2B256,
            Codec::Blake2B384,
            Codec::Blake2B512,
            Codec::Blake2S224,
            Codec::Blake2S256,
            Codec::Blake3,
            Codec::Md5,
            Codec::Ripemd128,
            Codec::Ripemd160,
            Codec::Ripemd256,
            Codec::Ripemd320,
            Codec::Sha1,
            Codec::Sha2224,
            Codec::Sha2256,
            Codec::Sha2384,
            Codec::Sha2512,
            Codec::Sha2512224,
            Codec::Sha2512256,
            Codec::Sha3224,
            Codec::Sha3256,
            Codec::Sha3384,
            Codec::Sha3512,
            Codec::Shake128,
            Codec::Shake256,
        ];

        let bases = vec![
            Base::Base2,
            Base::Base8,
            Base::Base10,
            Base::Base16Lower,
            Base::Base16Upper,
            Base::Base32Lower,
            Base::Base32Upper,
            Base::Base32PadLower,
            Base::Base32PadUpper,
            Base::Base32HexLower,
            Base::Base32HexUpper,
            Base::Base32HexPadLower,
            Base::Base32HexPadUpper,
            Base::Base32Z,
            Base::Base36Lower,
            Base::Base36Upper,
            Base::Base58Flickr,
            Base::Base58Btc,
            Base::Base64,
            Base::Base64Pad,
            Base::Base64Url,
            Base::Base64UrlPad,
        ];

        for h in &hashers {
            for b in &bases {
                let mh1 = streamed_encoded(*h, *b, b"for great justice, move every zig!");
                let s = mh1.to_string();
                assert_eq!(mh1, EncodedMultihash::try_from(s.as_str()).unwrap());
            }
        }
    }

    #[cfg(all(feature = "sha3", feature = "multiformats"))]
    #[test]
    fn test_binary_roundtrip() {
        let mh1 = streamed_multihash(Codec::Sha3384, b"for great justice, move every zig!");
        let v: Vec<u8> = mh1.clone().into();
        let mh2 = Multihash::try_from(v.as_ref()).unwrap();
        assert_eq!(mh1, mh2);
    }

    #[cfg(not(feature = "pqc"))]
    #[cfg(all(feature = "sha3", feature = "multiformats"))]
    #[test]
    fn test_encoded() {
        let mh = streamed_encoded(
            Codec::Sha3256,
            Base::Base58Btc,
            b"for great justice, move every zig!",
        );
        let s = mh.to_string();
        println!("{mh:?}");
        println!("{s}");
        assert_eq!(mh, EncodedMultihash::try_from(s.as_str()).unwrap());
    }

    #[cfg(not(feature = "pqc"))]
    #[cfg(all(feature = "sha3", feature = "multiformats"))]
    #[test]
    fn test_matching() {
        let mh1 = streamed_multihash(Codec::Sha3256, b"for great justice, move every zig!");
        let mh2 = Multihash::try_from(
            hex::decode("16206b761d3b2e7675e088e337a82207b55711d3957efdb877a3d261b0ca2c38e201")
                .unwrap()
                .as_ref(),
        )
        .unwrap();
        assert_eq!(mh1, mh2);
    }

    #[test]
    fn test_null() {
        let mh1 = Multihash::null();
        assert!(mh1.is_null());
        let mh2 = Multihash::default();
        assert_eq!(mh1, mh2);
        assert!(mh2.is_null());
    }

    #[cfg(not(feature = "pqc"))]
    #[cfg(all(feature = "sha1", feature = "multiformats"))]
    #[test]
    fn test_multihash_sha1() {
        // test cases from: https://github.com/multiformats/multihash?tab=readme-ov-file#example
        let bases = vec![
            (
                Base::Base16Lower,
                "f111488c2f11fb2ce392acb5b2986e640211c4690073e",
            ),
            (Base::Base32Upper, "BCEKIRQXRD6ZM4OJKZNNSTBXGIAQRYRUQA47A"),
            (Base::Base58Btc, "z5dsgvJGnvAfiR3K6HCBc4hcokSfmjj"),
            (Base::Base64, "mERSIwvEfss45KstbKYbmQCEcRpAHPg"),
        ];

        for (b, h) in bases {
            let mh = streamed_encoded(Codec::Sha1, b, b"multihash");
            let s = mh.to_string();
            assert_eq!(h, s.as_str());
        }
    }

    #[cfg(not(feature = "pqc"))]
    #[cfg(all(feature = "sha2", feature = "multiformats"))]
    #[test]
    fn test_multihash_sha2_256() {
        // test cases from: https://github.com/multiformats/multihash?tab=readme-ov-file#example
        let bases = vec![
            (
                Base::Base16Lower,
                "f12209cbc07c3f991725836a3aa2a581ca2029198aa420b9d99bc0e131d9f3e2cbe47",
            ),
            (
                Base::Base32Upper,
                "BCIQJZPAHYP4ZC4SYG2R2UKSYDSRAFEMYVJBAXHMZXQHBGHM7HYWL4RY",
            ),
            (
                Base::Base58Btc,
                "zQmYtUc4iTCbbfVSDNKvtQqrfyezPPnFvE33wFmutw9PBBk",
            ),
            (
                Base::Base64,
                "mEiCcvAfD+ZFyWDajqipYHKICkZiqQgudmbwOEx2fPiy+Rw",
            ),
        ];

        for (b, h) in bases {
            let mh = streamed_encoded(Codec::Sha2256, b, b"multihash");
            let s = mh.to_string();
            assert_eq!(h, s.as_str());
        }
    }

    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "sha2")]
    #[test]
    fn test_multihash_in_btreemap() {
        let mut map = std::collections::BTreeMap::new();

        let mh1 = streamed_multihash(Codec::Sha2256, b"for great justice, move every zig!");

        let mh2 = streamed_multihash(Codec::Sha2256, b"for great justice, move every zag!");

        map.insert(mh1, "zig");
        map.insert(mh2, "zag");

        assert_eq!(map.len(), 2);
    }

    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "sha2")]
    #[test]
    fn test_ct_eq_equal() {
        let mh1 = streamed_multihash(Codec::Sha2256, b"hello");
        let mh2 = streamed_multihash(Codec::Sha2256, b"hello");

        assert_eq!(mh1.ct_eq(&mh2).unwrap_u8(), 1);
    }

    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "sha2")]
    #[test]
    fn test_ct_eq_unequal_hash() {
        let mh1 = streamed_multihash(Codec::Sha2256, b"hello");
        let mh2 = streamed_multihash(Codec::Sha2256, b"world");

        assert_eq!(mh1.ct_eq(&mh2).unwrap_u8(), 0);
    }

    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "sha2")]
    #[test]
    fn test_ct_eq_unequal_codec() {
        let mh1 = streamed_multihash(Codec::Sha2256, b"hello");
        let mh2 = streamed_multihash(Codec::Sha2256, b"hello");
        // same hash bytes, different codec
        let mh3 = Multihash {
            codec: Codec::Sha2512,
            hash: mh1.hash.clone(),
        };

        assert_eq!(mh1.ct_eq(&mh2).unwrap_u8(), 1);
        assert_eq!(mh1.ct_eq(&mh3).unwrap_u8(), 0);
    }

    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "sha2")]
    #[test]
    fn test_ct_eq_unequal_length() {
        let mh1 = streamed_multihash(Codec::Sha2256, b"hello");
        // same codec, different length hash
        let mh2 = Multihash {
            codec: mh1.codec,
            hash: vec![0u8; 16],
        };

        assert_eq!(mh1.ct_eq(&mh2).unwrap_u8(), 0);
    }

    /// builder rejects codecs outside `HASH_CODECS`
    #[test]
    fn test_builder_new_unsupported_codec() {
        for &codec in &[Codec::Identity, Codec::DagCbor, Codec::Multihash] {
            let result = Builder::new(codec);
            assert!(
                matches!(result, Err(Error::UnsupportedHash { .. })),
                "codec {codec:?} was accepted"
            );
        }
    }

    /// a builder without streamed data and without an explicit digest fails
    /// at build time
    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "sha2")]
    #[test]
    fn test_builder_missing_hash_state() {
        let result = Builder::new(Codec::Sha2256).unwrap().try_build();
        assert!(matches!(result, Err(Error::MissingHash)));
    }

    /// streaming feeds data through the lazy hasher
    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "sha2")]
    #[test]
    fn test_builder_update_streaming() {
        let mut builder = Builder::new(Codec::Sha2256).unwrap();
        builder.update(b"multi");
        builder.update(b"hash");
        let mh = builder.try_build().unwrap();
        // sha2-256 of "multihash": digest bytes from the multiformats
        // example vector in `test_multihash_sha2_256` (after the multibase
        // prefix `f`, codec `12`, and length `20`)
        assert_eq!(
            hex::encode(mh.as_ref()),
            "9cbc07c3f991725836a3aa2a581ca2029198aa420b9d99bc0e131d9f3e2cbe47"
        );
    }

    /// streaming in chunks equals hashing the whole input at once
    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "sha2")]
    #[test]
    fn test_builder_update_chunks_match_whole() {
        let data = b"for great justice, move every zig!";

        let mut chunked = Builder::new(Codec::Sha2256).unwrap();
        chunked.update(&data[..7]);
        chunked.update(&data[7..20]);
        chunked.update(&data[20..]);
        let chunked = chunked.try_build().unwrap();

        let whole = streamed_multihash(Codec::Sha2256, data);

        assert_eq!(chunked, whole);
    }

    /// an exact-length digest is accepted and used as-is
    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_builder_with_hash_exact_length() {
        let hash = vec![7u8; 32];
        let mh = Builder::new(Codec::Sha2256)
            .unwrap()
            .with_hash(hash.clone())
            .try_build()
            .unwrap();
        assert_eq!(mh.codec(), Codec::Sha2256);
        assert_eq!(mh.as_ref(), hash.as_slice());
    }

    /// a wrong-length digest is rejected for a fixed-output codec, and an
    /// out-of-policy digest is rejected for an XOF codec
    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_builder_with_hash_wrong_length() {
        for &codec in &HASH_CODECS {
            match output_policy(codec) {
                Some(OutputPolicy::Fixed(expected)) => {
                    let result = Builder::new(codec)
                        .unwrap()
                        .with_hash(vec![0u8; expected + 1])
                        .try_build();
                    assert!(
                        matches!(
                            result,
                            Err(Error::InvalidDigestLength {
                                expected: e,
                                actual: a,
                                ..
                            }) if e == expected && a == expected + 1
                        ),
                        "codec {codec:?} accepted a wrong-length digest"
                    );
                }
                Some(OutputPolicy::Xof) => {
                    let result = Builder::new(codec)
                        .unwrap()
                        .with_hash(Vec::new())
                        .try_build();
                    assert!(
                        matches!(result, Err(Error::OutputLenInvalid { output_len: 0, .. })),
                        "codec {codec:?} accepted an empty XOF digest"
                    );
                }
                None => panic!("codec {codec:?} is in HASH_CODECS but has no policy"),
            }
        }
    }

    /// streaming a codec whose hash family feature is disabled fails with
    /// `UnsupportedHash`, while an explicit digest still builds
    #[cfg(not(feature = "pqc"))]
    #[cfg(not(feature = "md5"))]
    #[test]
    fn test_builder_disabled_codec() {
        let mut builder = Builder::new(Codec::Md5).unwrap();
        builder.update(b"no md5 hasher");
        let result = builder.try_build();
        assert!(
            matches!(result, Err(Error::UnsupportedHash { codec }) if codec == Codec::Md5),
            "streamed build: {result:?}"
        );

        let result = Builder::new(Codec::Md5).unwrap().try_build();
        assert!(
            matches!(result, Err(Error::UnsupportedHash { .. })),
            "empty build: {result:?}"
        );

        let mh = Builder::new(Codec::Md5)
            .unwrap()
            .with_hash(vec![5u8; 16])
            .try_build()
            .unwrap();
        assert_eq!(mh.codec(), Codec::Md5);
        assert_eq!(mh.as_ref(), [5u8; 16].as_slice());
    }

    /// an explicit digest builds without streamed data and carries its
    /// bytes
    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "sha2")]
    #[test]
    fn test_with_hash_without_stream_builds() {
        let explicit = vec![9u8; 32];
        let mh = Builder::new(Codec::Sha2256)
            .unwrap()
            .with_hash(explicit.clone())
            .try_build()
            .unwrap();
        assert_eq!(mh.as_ref(), explicit.as_slice());
    }

    /// the explicit digest validates its policy length on its own, and a
    /// build that carries streamed data rejects the conflict before the
    /// digest length runs
    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "sha2")]
    #[test]
    fn test_with_hash_exclusive_sources() {
        let result = Builder::new(Codec::Sha2256)
            .unwrap()
            .with_hash(vec![0u8; 31])
            .try_build();
        assert!(
            matches!(result, Err(Error::InvalidDigestLength { .. })),
            "a 31-octet sha2-256 digest of its own must reject its length"
        );

        let mut builder = Builder::new(Codec::Sha2256).unwrap();
        builder.update(b"streamed data");
        let result = builder.with_hash(vec![0u8; 31]).try_build();
        assert!(
            matches!(result, Err(Error::ConflictingHash { .. })),
            "the conflict rejects before the digest length runs"
        );
    }

    /// every codec streams to its output policy length, and an explicit
    /// digest of that length is accepted
    #[cfg(all(
        feature = "blake2",
        feature = "blake3",
        feature = "md5",
        feature = "ripemd",
        feature = "sha1",
        feature = "sha2",
        feature = "sha3",
        feature = "shake"
    ))]
    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_builder_stream_policy_lengths() {
        for &codec in &HASH_CODECS {
            match output_policy(codec) {
                Some(OutputPolicy::Xof) => {
                    let output_len = xof_output_len(codec).unwrap();
                    let mut builder = Builder::new(codec).unwrap();
                    builder.update(b"digest policy lengths");
                    builder.output_len(output_len);
                    let mh = builder.try_build().unwrap();
                    assert_eq!(mh.as_ref().len(), output_len, "codec {codec:?}");

                    let mh = Builder::new(codec)
                        .unwrap()
                        .with_hash(vec![0u8; output_len])
                        .try_build()
                        .unwrap();
                    assert_eq!(mh.as_ref().len(), output_len, "codec {codec:?}");
                }
                Some(OutputPolicy::Fixed(expected)) => {
                    let mut builder = Builder::new(codec).unwrap();
                    builder.update(b"digest policy lengths");
                    let mh = builder.try_build().unwrap();
                    assert_eq!(mh.as_ref().len(), expected, "codec {codec:?}");

                    let mh = Builder::new(codec)
                        .unwrap()
                        .with_hash(vec![0u8; expected])
                        .try_build()
                        .unwrap();
                    assert_eq!(mh.as_ref().len(), expected, "codec {codec:?}");
                }
                None => panic!("codec {codec:?} is in HASH_CODECS but has no policy"),
            }
        }
    }

    /// `try_build` consumes the builder; a clone keeps building independently
    #[cfg(not(feature = "pqc"))]
    #[cfg(all(feature = "blake3", feature = "sha2", feature = "sha3"))]
    #[test]
    fn test_try_build_consumes_builder() {
        for &codec in &[Codec::Sha2256, Codec::Blake3, Codec::Sha3384] {
            let mut original = Builder::new(codec).unwrap();
            original.update(b"consumed");
            if let Some(output_len) = xof_output_len(codec) {
                original.output_len(output_len);
            }
            let snapshot = original.clone();
            let mh1 = original.try_build().unwrap();
            let mh2 = snapshot.try_build().unwrap();
            assert_eq!(mh1, mh2, "codec {codec:?}");
        }
    }

    /// `try_build_encoded` consumes the builder too
    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "sha3")]
    #[test]
    fn test_try_build_encoded_consumes_builder() {
        let mut builder = Builder::new(Codec::Sha3256).unwrap();
        builder.update(b"encoded consume");
        let mh = builder
            .with_base_encoding(Base::Base58Btc)
            .try_build_encoded()
            .unwrap();
        #[cfg(feature = "multiformats")]
        {
            let s = mh.to_string();
            assert_eq!(mh, EncodedMultihash::try_from(s.as_str()).unwrap());
        }
        // the builder is consumed, so this encoded value is the only product
        drop(mh);
    }

    /// a builder with live hashing state stays `Send`, `Sync`, `Clone`, and
    /// `Debug`, and its cloned state builds the same digest
    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "sha3")]
    #[test]
    fn test_builder_send_sync_streaming() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}
        fn assert_clone<T: Clone>() {}
        fn assert_debug<T: fmt::Debug>() {}

        assert_send::<Builder>();
        assert_sync::<Builder>();
        assert_clone::<Builder>();
        assert_debug::<Builder>();

        let mut builder = Builder::new(Codec::Sha3256).unwrap();
        builder.update(b"sent across threads");
        let handle = std::thread::spawn(move || {
            builder.update(b" and more");
            builder.try_build().unwrap()
        });
        let mh = handle.join().unwrap();
        assert_eq!(mh.codec(), Codec::Sha3256);
        assert_eq!(mh.as_ref().len(), 32);
    }

    /// builder debug output names the codec and the active hasher without
    /// exposing hash state
    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "sha2")]
    #[test]
    fn test_builder_debug() {
        let mut builder = Builder::new(Codec::Sha2256).unwrap();
        let codec_debug = format!("{:?}", Codec::Sha2256);
        let debug_idle = format!("{builder:?}");
        assert!(debug_idle.contains(&codec_debug), "idle: {debug_idle}");
        assert!(debug_idle.contains("None"), "idle: {debug_idle}");

        builder.update(b"debug");
        let debug_live = format!("{builder:?}");
        assert!(debug_live.contains(&codec_debug), "live: {debug_live}");
        assert!(
            debug_live.contains("Some(Sha2256(..))"),
            "live: {debug_live}"
        );
    }

    /// the codec constants list 25 supported and 10 safe codecs, the list
    /// of 384-bit and 512-bit post-quantum codecs, and the XOF output cap
    /// is the 16 MiB value that matches the `Varbytes` decode cap in
    /// `multi-util`
    #[test]
    fn test_codec_constant_lengths() {
        assert_eq!(HASH_CODECS.len(), 25);
        assert_eq!(SAFE_HASH_CODECS.len(), 10);
        assert_eq!(PQC_HASH_CODECS.len(), 8);
        assert_eq!(MAX_HASH_LENGTH, 16 * 1024 * 1024);
        assert_eq!(HASH_CODECS[23], Codec::Shake128);
        assert_eq!(HASH_CODECS[24], Codec::Shake256);
        assert_eq!(SAFE_HASH_CODECS[8], Codec::Shake128);
        assert_eq!(SAFE_HASH_CODECS[9], Codec::Shake256);
        assert_eq!(
            PQC_HASH_CODECS,
            [
                Codec::Blake2B384,
                Codec::Blake2B512,
                Codec::Sha2384,
                Codec::Sha2512,
                Codec::Sha3384,
                Codec::Sha3512,
                Codec::Blake3,
                Codec::Shake256,
            ]
        );
    }

    /// a streamed XOF build without an output length fails with
    /// `OutputLenRequired`
    #[cfg(not(feature = "pqc"))]
    #[cfg(all(feature = "blake3", feature = "shake"))]
    #[test]
    fn test_xof_output_len_required() {
        for &codec in &[Codec::Blake3, Codec::Shake128, Codec::Shake256] {
            let mut builder = Builder::new(codec).unwrap();
            builder.update(b"missing output length");
            let result = builder.try_build();
            assert!(
                matches!(result, Err(Error::OutputLenRequired { .. })),
                "codec {codec:?} built without an output length"
            );

            let mut builder = Builder::new(codec).unwrap();
            builder.update(b"encoded without an output length");
            let result = builder.try_build_encoded();
            assert!(
                matches!(result, Err(Error::OutputLenRequired { .. })),
                "codec {codec:?} encoded without an output length"
            );
        }
    }

    /// a zero or over-limit XOF output length fails with `OutputLenInvalid`
    /// before any allocation or squeeze
    #[cfg(not(feature = "pqc"))]
    #[cfg(all(feature = "blake3", feature = "shake"))]
    #[test]
    fn test_xof_output_len_invalid() {
        for &codec in &[Codec::Blake3, Codec::Shake128, Codec::Shake256] {
            for &output_len in &[0, MAX_HASH_LENGTH + 1] {
                let mut builder = Builder::new(codec).unwrap();
                builder.update(b"bad output length");
                builder.output_len(output_len);
                let result = builder.try_build();
                assert!(
                    matches!(
                        result,
                        Err(Error::OutputLenInvalid {
                            output_len: requested,
                            max,
                            ..
                        }) if requested == output_len && max == MAX_HASH_LENGTH
                    ),
                    "codec {codec:?} accepted output length {output_len}"
                );
            }
        }
    }

    /// the minimum XOF output length of one byte builds
    #[cfg(not(feature = "pqc"))]
    #[cfg(all(feature = "blake3", feature = "shake"))]
    #[test]
    fn test_xof_output_len_minimum() {
        for &codec in &[Codec::Blake3, Codec::Shake128, Codec::Shake256] {
            let mut builder = Builder::new(codec).unwrap();
            builder.update(b"one byte output");
            builder.output_len(1);
            let mh = builder.try_build().unwrap();
            assert_eq!(mh.codec(), codec);
            assert_eq!(mh.as_ref().len(), 1);
        }
    }

    /// fixed-output codecs ignore an `output_len` setting
    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "sha2")]
    #[test]
    fn test_fixed_output_ignores_output_len() {
        for &output_len in &[0, 33, MAX_HASH_LENGTH + 1] {
            let mut builder = Builder::new(Codec::Sha2256).unwrap();
            builder.update(b"ignored output length");
            builder.output_len(output_len);
            let mh = builder.try_build().unwrap();
            assert_eq!(mh.codec(), Codec::Sha2256);
            assert_eq!(mh.as_ref().len(), 32);
        }

        let result = Builder::new(Codec::Sha2256)
            .unwrap()
            .with_hash(vec![0u8; 32])
            .try_build();
        assert!(result.is_ok());
    }

    /// XOF prefix consistency: a short streamed digest prefixes the long
    /// digest of the same input, while the two multihashes still encode
    /// differently
    #[cfg(not(feature = "pqc"))]
    #[cfg(all(feature = "blake3", feature = "shake"))]
    #[test]
    fn test_xof_prefix_consistency() {
        for (codec, short_len) in [
            (Codec::Blake3, 32usize),
            (Codec::Shake128, 32usize),
            (Codec::Shake256, 64usize),
        ] {
            let data = b"prefix consistency";

            let mut builder = Builder::new(codec).unwrap();
            builder.update(data);
            builder.output_len(short_len);
            let short = builder.try_build().unwrap();

            let mut builder = Builder::new(codec).unwrap();
            builder.update(data);
            builder.output_len(short_len * 2);
            let long = builder.try_build().unwrap();

            assert_eq!(short.codec(), long.codec());
            assert_eq!(short.as_ref().len(), short_len);
            assert_eq!(long.as_ref().len(), short_len * 2);
            assert!(
                long.as_ref().starts_with(short.as_ref()),
                "codec {codec:?}: short digest is not a prefix of long digest"
            );

            // the two digests still encode as distinct multihashes
            #[cfg(feature = "multiformats")]
            {
                let short_bytes: Vec<u8> = short.into();
                let long_bytes: Vec<u8> = long.into();
                assert_ne!(
                    short_bytes, long_bytes,
                    "codec {codec:?}: digest encodings matched across lengths"
                );
            }
        }
    }

    /// a builder streaming an XOF stays `Send` and `Sync`, and the digest
    /// built across a thread matches the one-shot digest
    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "shake")]
    #[test]
    fn test_xof_send_sync_streaming() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}

        assert_send::<Builder>();
        assert_sync::<Builder>();

        let mut builder = Builder::new(Codec::Shake128).unwrap();
        builder.update(b"sent across threads");
        builder.output_len(32);
        let handle = std::thread::spawn(move || {
            builder.update(b" and more");
            builder.try_build().unwrap()
        });
        let streamed = handle.join().unwrap();

        let mut one_shot = Builder::new(Codec::Shake128).unwrap();
        one_shot.update(b"sent across threads and more");
        one_shot.output_len(32);
        let one_shot = one_shot.try_build().unwrap();

        assert_eq!(streamed, one_shot);
    }

    /// an explicit XOF digest inside the `1..=MAX_HASH_LENGTH` policy
    /// builds without streamed data even when an `output_len` is set, and
    /// a build that streams too rejects the conflict
    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "shake")]
    #[test]
    fn test_xof_with_hash_policy() {
        let hash = vec![3u8; 8];
        let mut builder = Builder::new(Codec::Shake256).unwrap();
        builder.update(b"streamed");
        builder.output_len(64);
        let result = builder.with_hash(hash.clone()).try_build();
        assert!(
            matches!(result, Err(Error::ConflictingHash { .. })),
            "the conflict rejects before the digest length runs"
        );

        let mut builder = Builder::new(Codec::Shake256).unwrap();
        builder.output_len(64);
        let mh = builder.with_hash(hash).try_build().unwrap();
        assert_eq!(mh.codec(), Codec::Shake256);
        assert_eq!(mh.as_ref(), vec![3u8; 8].as_slice());
    }
}
