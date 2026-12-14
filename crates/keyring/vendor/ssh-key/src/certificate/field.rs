

use crate::Error;
use core::fmt;





#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub enum Field {

    PublicKey,


    Nonce,


    Serial,


    Type,


    KeyId,


    ValidPrincipals,


    ValidAfter,


    ValidBefore,


    CriticalOptions,


    Extensions,


    SignatureKey,


    Signature,


    Comment,
}

impl Field {

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PublicKey => "public key",
            Self::Nonce => "nonce",
            Self::Serial => "serial",
            Self::Type => "type",
            Self::KeyId => "key id",
            Self::ValidPrincipals => "valid principals",
            Self::ValidAfter => "valid after",
            Self::ValidBefore => "valid before",
            Self::CriticalOptions => "critical options",
            Self::Extensions => "extensions",
            Self::SignatureKey => "signature key",
            Self::Signature => "signature",
            Self::Comment => "comment",
        }
    }


    #[must_use]
    pub fn invalid_error(self) -> Error {
        Error::CertificateFieldInvalid(self)
    }
}

impl AsRef<str> for Field {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
