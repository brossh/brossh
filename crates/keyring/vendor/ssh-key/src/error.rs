

use crate::Algorithm;
use core::fmt;

#[cfg(feature = "alloc")]
use crate::certificate;

#[cfg(feature = "ppk")]
use crate::ppk::PpkParseError;

#[cfg(doc)]
use crate::HashAlg;


pub type Result<T> = core::result::Result<T, Error>;


#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {



    AlgorithmUnknown,








    AlgorithmUnsupported {

        algorithm: Algorithm,
    },


    #[cfg(feature = "alloc")]
    CertificateFieldInvalid(certificate::Field),


    CertificateValidation,


    Crypto,


    Decrypted,


    #[cfg(feature = "ecdsa")]
    Ecdsa(sec1::Error),


    Encoding(encoding::Error),


    Encrypted,


    FormatEncoding,


    HashSize,


    #[cfg(feature = "std")]
    Io(std::io::ErrorKind),


    Namespace,


    PublicKey,


    #[cfg(feature = "ppk")]
    Ppk(PpkParseError),


    #[cfg(feature = "rand_core")]
    RngFailure,


    Signature,


    Time,


    TrailingData {

        remaining: usize,
    },


    Version {

        number: u32,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::AlgorithmUnknown => write!(f, "unknown algorithm"),
            Error::AlgorithmUnsupported { algorithm } => {
                write!(f, "unsupported algorithm: {algorithm}")
            }
            #[cfg(feature = "alloc")]
            Error::CertificateFieldInvalid(field) => {
                write!(f, "certificate field invalid: {field}")
            }
            Error::CertificateValidation => write!(f, "certificate validation failed"),
            Error::Crypto => write!(f, "cryptographic error"),
            Error::Decrypted => write!(f, "private key is already decrypted"),
            #[cfg(feature = "ecdsa")]
            Error::Ecdsa(err) => write!(f, "ECDSA encoding error: {err}"),
            Error::Encoding(err) => write!(f, "{err}"),
            Error::Encrypted => write!(f, "private key is encrypted"),
            Error::FormatEncoding => write!(f, "format encoding error"),
            Error::HashSize => write!(f, "hash is the wrong size for the given algorithm"),
            #[cfg(feature = "std")]
            Error::Io(err) => write!(f, "I/O error: {}", std::io::Error::from(*err)),
            Error::Namespace => write!(f, "namespace invalid"),
            #[cfg(feature = "ppk")]
            Error::Ppk(err) => write!(f, "PPK parsing error: {err}"),
            Error::PublicKey => write!(f, "public key is incorrect"),
            #[cfg(feature = "rand_core")]
            Error::RngFailure => write!(f, "random number generator failure"),
            Error::Signature => write!(f, "signature error"),
            Error::Time => write!(f, "invalid time"),
            Error::TrailingData { remaining } => write!(
                f,
                "unexpected trailing data at end of message ({remaining} bytes)",
            ),
            Error::Version { number: version } => write!(f, "version unsupported: {version}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            #[cfg(feature = "ecdsa")]
            Self::Ecdsa(err) => Some(err),
            Self::Encoding(err) => Some(err),
            _ => None,
        }
    }
}

impl From<cipher::Error> for Error {
    fn from(_: cipher::Error) -> Error {
        Error::Crypto
    }
}

impl From<core::array::TryFromSliceError> for Error {
    fn from(_: core::array::TryFromSliceError) -> Error {
        Error::Encoding(encoding::Error::Length)
    }
}

impl From<core::str::Utf8Error> for Error {
    fn from(err: core::str::Utf8Error) -> Error {
        Error::Encoding(err.into())
    }
}

impl From<encoding::Error> for Error {
    fn from(err: encoding::Error) -> Error {
        Error::Encoding(err)
    }
}

impl From<encoding::LabelError> for Error {
    fn from(err: encoding::LabelError) -> Error {
        Error::Encoding(err.into())
    }
}

impl From<encoding::base64::Error> for Error {
    fn from(err: encoding::base64::Error) -> Error {
        Error::Encoding(err.into())
    }
}

impl From<encoding::pem::Error> for Error {
    fn from(err: encoding::pem::Error) -> Error {
        Error::Encoding(err.into())
    }
}

#[cfg(not(feature = "alloc"))]
impl From<signature::Error> for Error {
    fn from(_: signature::Error) -> Error {
        Error::Signature
    }
}

#[cfg(feature = "alloc")]
impl From<signature::Error> for Error {
    fn from(err: signature::Error) -> Error {
        use core::error::Error as _;

        err.source()
            .and_then(|source| source.downcast_ref().cloned())
            .unwrap_or(Error::Signature)
    }
}

#[cfg(not(feature = "alloc"))]
impl From<Error> for signature::Error {
    fn from(_: Error) -> signature::Error {
        signature::Error::new()
    }
}

#[cfg(feature = "alloc")]
impl From<Error> for signature::Error {
    fn from(err: Error) -> signature::Error {
        signature::Error::from_source(err)
    }
}

#[cfg(feature = "alloc")]
impl From<alloc::string::FromUtf8Error> for Error {
    fn from(err: alloc::string::FromUtf8Error) -> Error {
        Error::Encoding(err.into())
    }
}

#[cfg(feature = "ecdsa")]
impl From<sec1::Error> for Error {
    fn from(err: sec1::Error) -> Error {
        Error::Ecdsa(err)
    }
}

#[cfg(any(feature = "dsa", feature = "rsa"))]
impl From<encoding::bigint::DecodeError> for Error {
    fn from(err: encoding::bigint::DecodeError) -> Error {
        encoding::Error::from(err).into()
    }
}

#[cfg(feature = "rsa")]
impl From<rsa::errors::Error> for Error {
    fn from(_: rsa::errors::Error) -> Error {
        Error::Crypto
    }
}

#[cfg(feature = "std")]
impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Error {
        Error::Io(err.kind())
    }
}

#[cfg(feature = "std")]
impl From<std::time::SystemTimeError> for Error {
    fn from(_: std::time::SystemTimeError) -> Error {
        Error::Time
    }
}
