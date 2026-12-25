// SPDX-License-Identifier: Apache-2.0
//! Error types for multi-hash

/// Errors produced by the multi-hash crate
///
/// All error variants include contextual information to help with debugging
/// and provide actionable error messages.
///
/// # Examples
///
/// ```
/// use multi_hash::Error;
/// use multi_codec::Codec;
///
/// // Unsupported algorithm error includes the codec
/// let err = Error::unsupported_hash(Codec::Identity);
/// assert!(matches!(err, Error::UnsupportedHash { .. }));
///
/// // Missing hash error
/// let err = Error::MissingHash;
/// assert_eq!(err.kind(), "MissingHash");
/// ```
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Error from multi-codec crate
    ///
    /// This error occurs when codec operations fail, typically due to
    /// invalid codec identifiers or encoding/decoding issues.
    #[error(transparent)]
    Multicodec(#[from] multi_codec::Error),

    /// Error from multi-util crate
    ///
    /// This error occurs when utility operations fail, such as base encoding
    /// or variable-length integer operations.
    #[error(transparent)]
    Multiutil(#[from] multi_util::Error),

    /// Missing hash data
    ///
    /// The multihash builder was used without setting the hash digest data.
    ///
    /// # Resolution
    ///
    /// Call `Builder::with_hash()` to set a digest computed elsewhere. Call
    /// `Builder::update()` to stream data. One of them must run before
    /// `try_build()`.
    ///
    /// # Examples
    ///
    /// ```
    /// use multi_hash::Error;
    ///
    /// let err = Error::MissingHash;
    /// assert_eq!(err.kind(), "MissingHash");
    /// ```
    #[error(
        "Missing hash data\n\
             The multihash builder requires hash digest data.\n\
             Call with_hash() or update() before try_build()."
    )]
    MissingHash,

    /// Unsupported hash algorithm
    ///
    /// The specified codec is not a supported cryptographic hash algorithm,
    /// is not implemented in this crate, or belongs to a hash family whose
    /// feature is disabled in this build.
    ///
    /// # Context
    ///
    /// - `codec`: The unsupported codec that was requested
    ///
    /// # Resolution
    ///
    /// Use one of the supported hash algorithms. See the `HASH_CODECS` or
    /// `SAFE_HASH_CODECS` constants for the list of supported algorithms.
    /// With the `fips` feature enabled, the `FIPS_CODECS` and
    /// `SAFE_FIPS_CODECS` constants list the NIST FIPS approved algorithms.
    ///
    /// # Examples
    ///
    /// ```
    /// use multi_hash::Error;
    /// use multi_codec::Codec;
    ///
    /// let err = Error::unsupported_hash(Codec::Identity);
    /// assert!(matches!(err, Error::UnsupportedHash { .. }));
    /// ```
    #[error(
        "Unsupported hash algorithm: {codec:?}\n\
             The codec {codec:?} is not a supported cryptographic hash algorithm.\n\
             See HASH_CODECS or SAFE_HASH_CODECS for supported algorithms;\n\
             computing a digest also needs the codec's hash family feature."
    )]
    UnsupportedHash {
        /// The unsupported codec that was requested
        codec: multi_codec::Codec,
    },

    /// Invalid hash digest length
    ///
    /// The provided hash digest length does not match the expected output
    /// size for the specified hash algorithm.
    ///
    /// # Context
    ///
    /// - `algorithm`: The hash algorithm codec
    /// - `expected`: The expected digest length in bytes
    /// - `actual`: The actual digest length provided
    ///
    /// # Examples
    ///
    /// ```
    /// use multi_hash::Error;
    /// use multi_codec::Codec;
    ///
    /// let err = Error::invalid_digest_length(Codec::Sha2256, 32, 16);
    /// assert!(matches!(err, Error::InvalidDigestLength { .. }));
    /// ```
    #[error(
        "Invalid hash digest length for {algorithm:?}\n\
             Expected {expected} bytes for {algorithm:?}, but got {actual} bytes.\n\
             Ensure the hash digest matches the algorithm's output size."
    )]
    InvalidDigestLength {
        /// The hash algorithm
        algorithm: multi_codec::Codec,
        /// Expected digest length in bytes
        expected: usize,
        /// Actual digest length provided
        actual: usize,
    },

    /// XOF output length required
    ///
    /// The builder tried to finalize an extendable-output codec
    /// (`Blake3`, `Shake128`, or `Shake256`) without an output length set
    /// through `Builder::output_len()`.
    ///
    /// # Context
    ///
    /// - `codec`: The XOF codec that requested an output length
    ///
    /// # Resolution
    ///
    /// Call `Builder::output_len()` with a value from 1 to `MAX_HASH_LENGTH`
    /// bytes before `try_build()` or `try_build_encoded()`.
    ///
    /// # Examples
    ///
    /// ```
    /// use multi_hash::Error;
    /// use multi_codec::Codec;
    ///
    /// let err = Error::output_len_required(Codec::Shake128);
    /// assert!(matches!(err, Error::OutputLenRequired { .. }));
    /// ```
    #[error(
        "XOF output length required for {codec:?}\n\
             The {codec:?} XOF needs an output length set through Builder::output_len().\n\
             Set a value from 1 to MAX_HASH_LENGTH bytes before try_build()."
    )]
    OutputLenRequired {
        /// the XOF codec that requested an output length
        codec: multi_codec::Codec,
    },

    /// Invalid XOF output length
    ///
    /// The requested XOF output length is outside the allowed range of 1 to
    /// `MAX_HASH_LENGTH` bytes. The length is checked before any allocation
    /// or squeeze.
    ///
    /// # Context
    ///
    /// - `codec`: The XOF codec with the invalid output length
    /// - `output_len`: The requested output length in bytes
    /// - `max`: The maximum allowed output length in bytes
    ///
    /// # Resolution
    ///
    /// Set a value from 1 to `MAX_HASH_LENGTH` bytes through
    /// `Builder::output_len()`.
    ///
    /// # Examples
    ///
    /// ```
    /// use multi_hash::Error;
    /// use multi_codec::Codec;
    ///
    /// let err = Error::output_len_invalid(Codec::Shake256, 0, 16 * 1024 * 1024);
    /// assert!(matches!(err, Error::OutputLenInvalid { .. }));
    /// ```
    #[error(
        "Invalid XOF output length for {codec:?}\n\
             The requested output length {output_len} is outside the allowed\n\
             range of 1 to {max} bytes for {codec:?}."
    )]
    OutputLenInvalid {
        /// the XOF codec with the invalid output length
        codec: multi_codec::Codec,
        /// the requested output length in bytes
        output_len: usize,
        /// the maximum allowed output length in bytes
        max: usize,
    },

    /// Digest length not allowed under the `pqc` profile
    ///
    /// The `pqc` feature allows only 384-bit and 512-bit digests: the
    /// extendable-output codecs `Blake3` and `Shake256` build a digest of
    /// 48 or 64 octets only, and the fixed-output codecs of
    /// [`PQC_HASH_CODECS`](crate::PQC_HASH_CODECS) build their policy
    /// lengths. This variant names the codec and the offending digest
    /// length in bytes.
    ///
    /// # Context
    ///
    /// - `codec`: The XOF codec whose digest length the profile rejects
    /// - `output_len`: The digest length in bytes that was requested or
    ///   provided
    ///
    /// # Resolution
    ///
    /// Set `output_len` to 48 or 64 octets through `Builder::output_len()`,
    /// or provide a digest of that length through `with_hash()`.
    ///
    /// # Examples
    ///
    /// ```
    /// use multi_hash::Error;
    /// use multi_codec::Codec;
    ///
    /// let err = Error::pqc_digest_length(Codec::Blake3, 32);
    /// assert!(matches!(
    ///     err,
    ///     Error::PqcDigestLength { output_len: 32, .. }
    /// ));
    /// ```
    #[error(
        "Digest length not allowed under the `pqc` profile: {codec:?}\n\
             The {codec:?} digest is {output_len} bytes, but the `pqc` profile\n\
             allows only 48 and 64 octet digests for this codec."
    )]
    PqcDigestLength {
        /// the codec whose digest length the `pqc` profile rejects
        codec: multi_codec::Codec,

        /// the digest length in bytes that was requested or provided
        output_len: usize,
    },

    /// Hash computation failed
    ///
    /// An error occurred while computing the cryptographic hash.
    ///
    /// # Context
    ///
    /// - `algorithm`: The hash algorithm that failed
    /// - `message`: Description of what went wrong
    ///
    /// # Examples
    ///
    /// ```
    /// use multi_hash::Error;
    /// use multi_codec::Codec;
    ///
    /// let err = Error::hash_compute_failed(Codec::Sha2256, "input too large");
    /// assert!(matches!(err, Error::HashComputeFailed { .. }));
    /// ```
    #[error("Hash computation failed for {algorithm:?}: {message}")]
    HashComputeFailed {
        /// The hash algorithm
        algorithm: multi_codec::Codec,
        /// Error message
        message: String,
    },

    /// Conflicting hash sources in the builder
    ///
    /// This error occurs when a [`Builder`](crate::Builder) carries both a
    /// digest set through `with_hash` and data streamed through `update`:
    /// the builder consumes exactly one hash source, so the build rejects
    /// rather than silently preferring one of them.
    #[error(
        "Conflicting hash sources for {codec:?}: the builder carries \
         streamed data and an explicit digest"
    )]
    ConflictingHash {
        /// The hash algorithm the builder builds with
        codec: multi_codec::Codec,
    },
}

impl Error {
    /// Create an `UnsupportedHash` error
    ///
    /// # Examples
    ///
    /// ```
    /// use multi_hash::Error;
    /// use multi_codec::Codec;
    ///
    /// let err = Error::unsupported_hash(Codec::Identity);
    /// assert!(matches!(err, Error::UnsupportedHash { .. }));
    /// ```
    #[must_use]
    pub const fn unsupported_hash(codec: multi_codec::Codec) -> Self {
        Self::UnsupportedHash { codec }
    }

    /// Create an `InvalidDigestLength` error
    ///
    /// # Examples
    ///
    /// ```
    /// use multi_hash::Error;
    /// use multi_codec::Codec;
    ///
    /// let err = Error::invalid_digest_length(Codec::Sha2256, 32, 16);
    /// assert!(matches!(err, Error::InvalidDigestLength { .. }));
    /// ```
    #[must_use]
    pub const fn invalid_digest_length(
        algorithm: multi_codec::Codec,
        expected: usize,
        actual: usize,
    ) -> Self {
        Self::InvalidDigestLength {
            algorithm,
            expected,
            actual,
        }
    }

    /// Create an `OutputLenRequired` error
    ///
    /// # Examples
    ///
    /// ```
    /// use multi_hash::Error;
    /// use multi_codec::Codec;
    ///
    /// let err = Error::output_len_required(Codec::Shake128);
    /// assert!(matches!(err, Error::OutputLenRequired { .. }));
    /// ```
    #[must_use]
    pub const fn output_len_required(codec: multi_codec::Codec) -> Self {
        Self::OutputLenRequired { codec }
    }

    /// Create an `OutputLenInvalid` error
    ///
    /// # Examples
    ///
    /// ```
    /// use multi_hash::Error;
    /// use multi_codec::Codec;
    ///
    /// let err = Error::output_len_invalid(Codec::Shake256, 0, 16 * 1024 * 1024);
    /// assert!(matches!(err, Error::OutputLenInvalid { .. }));
    /// ```
    #[must_use]
    pub const fn output_len_invalid(
        codec: multi_codec::Codec,
        output_len: usize,
        max: usize,
    ) -> Self {
        Self::OutputLenInvalid {
            codec,
            output_len,
            max,
        }
    }

    /// Create a `PqcDigestLength` error
    ///
    /// # Examples
    ///
    /// ```
    /// use multi_hash::Error;
    /// use multi_codec::Codec;
    ///
    /// let err = Error::pqc_digest_length(Codec::Shake256, 65);
    /// assert!(matches!(err, Error::PqcDigestLength { .. }));
    /// ```
    #[must_use]
    pub const fn pqc_digest_length(codec: multi_codec::Codec, output_len: usize) -> Self {
        Self::PqcDigestLength { codec, output_len }
    }

    /// Create a `HashComputeFailed` error
    ///
    /// # Examples
    ///
    /// ```
    /// use multi_hash::Error;
    /// use multi_codec::Codec;
    ///
    /// let err = Error::hash_compute_failed(Codec::Sha2256, "internal error");
    /// assert!(matches!(err, Error::HashComputeFailed { .. }));
    /// ```
    pub fn hash_compute_failed(algorithm: multi_codec::Codec, message: impl Into<String>) -> Self {
        Self::HashComputeFailed {
            algorithm,
            message: message.into(),
        }
    }

    /// Create a `ConflictingHash` error
    ///
    /// # Examples
    ///
    /// ```
    /// use multi_hash::Error;
    /// use multi_codec::Codec;
    ///
    /// let err = Error::conflicting_hash(Codec::Sha2256);
    /// assert!(matches!(err, Error::ConflictingHash { .. }));
    /// assert_eq!(err.kind(), "ConflictingHash");
    /// ```
    #[must_use]
    pub const fn conflicting_hash(codec: multi_codec::Codec) -> Self {
        Self::ConflictingHash { codec }
    }

    /// Get the error kind as a string
    ///
    /// Returns a short identifier for the error type, useful for
    /// programmatic error handling and logging.
    ///
    /// # Examples
    ///
    /// ```
    /// use multi_hash::Error;
    /// use multi_codec::Codec;
    ///
    /// let err = Error::MissingHash;
    /// assert_eq!(err.kind(), "MissingHash");
    ///
    /// let err = Error::unsupported_hash(Codec::Identity);
    /// assert_eq!(err.kind(), "UnsupportedHash");
    /// ```
    #[must_use]
    pub const fn kind(&self) -> &str {
        match self {
            Self::Multicodec(_) => "Multicodec",
            Self::Multiutil(_) => "Multiutil",
            Self::MissingHash => "MissingHash",
            Self::UnsupportedHash { .. } => "UnsupportedHash",
            Self::InvalidDigestLength { .. } => "InvalidDigestLength",
            Self::OutputLenRequired { .. } => "OutputLenRequired",
            Self::OutputLenInvalid { .. } => "OutputLenInvalid",
            Self::PqcDigestLength { .. } => "PqcDigestLength",
            Self::HashComputeFailed { .. } => "HashComputeFailed",
            Self::ConflictingHash { .. } => "ConflictingHash",
        }
    }

    /// Get additional context about the error
    ///
    /// Returns human-readable context information that can help
    /// diagnose the error.
    ///
    /// # Examples
    ///
    /// ```
    /// use multi_hash::Error;
    /// use multi_codec::Codec;
    ///
    /// let err = Error::unsupported_hash(Codec::Identity);
    /// let context = err.context();
    /// assert!(!context.is_empty());
    /// ```
    #[must_use]
    pub fn context(&self) -> String {
        match self {
            Self::Multicodec(e) => format!("Multicodec error: {e}"),
            Self::Multiutil(e) => format!("Multiutil error: {e}"),
            Self::MissingHash => "Missing hash data in builder".to_string(),
            Self::UnsupportedHash { codec } => format!("Unsupported hash: {codec:?}"),
            Self::InvalidDigestLength {
                algorithm,
                expected,
                actual,
            } => format!(
                "Invalid digest length for {algorithm:?}: expected {expected}, got {actual}"
            ),
            Self::OutputLenRequired { codec } => {
                format!("XOF output length required for {codec:?}")
            }
            Self::OutputLenInvalid {
                codec,
                output_len,
                max,
            } => format!(
                "Invalid XOF output length for {codec:?}: {output_len} is outside the allowed range of 1 to {max}"
            ),
            Self::PqcDigestLength { codec, output_len } => format!(
                "Digest length not allowed under the `pqc` profile for {codec:?}: {output_len} octets, 48 or 64 required"
            ),
            Self::HashComputeFailed { algorithm, message } => {
                format!("Hash computation failed for {algorithm:?}: {message}")
            }
            Self::ConflictingHash { codec } => format!(
                "Conflicting hash sources for {codec:?}: streamed data and \
                 an explicit digest are both set"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use multi_codec::Codec;

    #[test]
    fn test_missing_hash_error() {
        let err = Error::MissingHash;
        assert_eq!(err.kind(), "MissingHash");
        assert!(err.to_string().contains("Missing hash data"));
    }

    #[test]
    fn test_unsupported_hash_error() {
        let err = Error::unsupported_hash(Codec::Identity);
        assert_eq!(err.kind(), "UnsupportedHash");
        let msg = err.to_string();
        // Check error message is present and non-empty
        assert_ne!(msg, "");
        assert!(msg.len() > 10);
        // Check context contains codec info
        let context = err.context();
        assert_ne!(context, "");
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn test_invalid_digest_length_error() {
        let err = Error::invalid_digest_length(Codec::Sha2256, 32, 16);
        assert_eq!(err.kind(), "InvalidDigestLength");
        let msg = err.to_string();
        assert!(msg.contains("32"));
        assert!(msg.contains("16"));
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn test_hash_compute_failed_error() {
        let err = Error::hash_compute_failed(Codec::Sha2256, "test failure");
        assert_eq!(err.kind(), "HashComputeFailed");
        assert!(err.to_string().contains("test failure"));
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn test_conflicting_hash_error() {
        let err = Error::conflicting_hash(Codec::Sha2256);
        assert_eq!(err.kind(), "ConflictingHash");
        assert!(err.to_string().contains("streamed data"));
        assert!(err.context().contains("explicit digest"));
    }

    #[cfg(feature = "shake")]
    #[test]
    fn test_output_len_required_error() {
        let err = Error::output_len_required(Codec::Shake128);
        assert_eq!(err.kind(), "OutputLenRequired");
        assert!(err.to_string().contains("output length"));
        let context = err.context();
        assert_ne!(context, "");
        assert!(context.contains("Shake128") || context.contains("shake-128"));
    }

    #[cfg(feature = "shake")]
    #[test]
    fn test_output_len_invalid_error() {
        let err = Error::output_len_invalid(Codec::Shake256, 0, 16 * 1024 * 1024);
        assert_eq!(err.kind(), "OutputLenInvalid");
        let msg = err.to_string();
        assert!(msg.contains('0'));
        assert!(msg.contains("16777216"));
        let context = err.context();
        assert_ne!(context, "");
        assert!(context.contains("Shake256") || context.contains("shake-256"));
    }

    #[test]
    fn test_pqc_digest_length_error() {
        let err = Error::pqc_digest_length(Codec::Blake3, 47);
        assert_eq!(err.kind(), "PqcDigestLength");
        assert!(matches!(
            err,
            Error::PqcDigestLength {
                codec: Codec::Blake3,
                output_len: 47
            }
        ));

        let err = Error::pqc_digest_length(Codec::Shake256, 47);
        let msg = err.to_string();
        assert!(msg.contains("47"), "message: {msg}");
        assert!(msg.contains("pqc"), "message: {msg}");

        let err = Error::pqc_digest_length(Codec::Shake256, 47);
        let context = err.context();
        assert_ne!(context, "");
        assert!(context.contains("Shake256") || context.contains("shake-256"));
    }

    #[cfg(all(feature = "sha2", feature = "shake"))]
    #[test]
    fn test_error_kind_uniqueness() {
        let errors = [
            Error::MissingHash,
            Error::unsupported_hash(Codec::Identity),
            Error::invalid_digest_length(Codec::Sha2256, 32, 16),
            Error::output_len_required(Codec::Shake128),
            Error::output_len_invalid(Codec::Shake256, 0, 16 * 1024 * 1024),
            Error::hash_compute_failed(Codec::Sha2256, "test"),
        ];

        let kinds: Vec<_> = errors.iter().map(Error::kind).collect();
        assert_eq!(kinds.len(), 6);

        // All kinds should be unique
        for (i, k1) in kinds.iter().enumerate() {
            for (j, k2) in kinds.iter().enumerate() {
                if i != j {
                    assert_ne!(k1, k2);
                }
            }
        }
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn test_error_context_informative() {
        let err = Error::unsupported_hash(Codec::Sha2256);
        let context = err.context();
        assert_ne!(context, "");
        assert!(context.contains("Sha2256") || context.contains("sha2-256"));

        let err = Error::invalid_digest_length(Codec::Sha2512, 64, 32);
        let context = err.context();
        assert!(context.contains("64"));
        assert!(context.contains("32"));
    }

    #[test]
    fn test_error_is_send_sync() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}

        assert_send::<Error>();
        assert_sync::<Error>();
    }
}
