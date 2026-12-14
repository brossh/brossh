use crate::{Error, Result};
use ssh_encoding::{Decode, Encode};
use ssh_key::{private::KeypairData, public::KeyData, Signature};

pub(crate) enum PublicCredential {
    Key(KeyData),
    Cert(Box<ssh_key::Certificate>),
}
impl From<KeyData> for PublicCredential {
    fn from(key: KeyData) -> Self {
        Self::Key(key)
    }
}
impl PublicCredential {
    pub(crate) fn key_data(&self) -> &KeyData {
        match self {
            Self::Key(key) => key,
            Self::Cert(cert) => cert.public_key(),
        }
    }
}
pub(crate) struct Identity {
    pub(crate) credential: PublicCredential,
    pub(crate) comment: String,
}
pub(crate) struct SignRequest {
    pub(crate) credential: PublicCredential,
    pub(crate) data: Vec<u8>,
    pub(crate) flags: u32,
}
pub(crate) enum Request {
    Identities,
    AddIdentity {
        privkey: KeypairData,
        comment: String,
    },
    Sign(SignRequest),
}
impl Request {
    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self> {
        let tag = u8::decode(input).map_err(|_| Error::Protocol)?;
        match tag {
            11 => Ok(Self::Identities),
            13 => {
                let blob = Vec::<u8>::decode(input).map_err(|_| Error::Protocol)?;
                let credential = if let Ok(cert) = ssh_key::Certificate::from_bytes(&blob) {
                    PublicCredential::Cert(Box::new(cert))
                } else {
                    let mut blob = blob.as_slice();
                    let key = KeyData::decode(&mut blob).map_err(|_| Error::Protocol)?;
                    if !blob.is_empty() {
                        return Err(Error::Protocol);
                    }
                    PublicCredential::Key(key)
                };
                Ok(Self::Sign(SignRequest {
                    credential,
                    data: Vec::<u8>::decode(input).map_err(|_| Error::Protocol)?,
                    flags: u32::decode(input).map_err(|_| Error::Protocol)?,
                }))
            }
            17 => Ok(Self::AddIdentity {
                privkey: KeypairData::decode(input).map_err(|_| Error::Protocol)?,
                comment: String::decode(input).map_err(|_| Error::Protocol)?,
            }),
            _ => Err(Error::Protocol),
        }
    }
}
pub(crate) enum Response {
    Failure,
    Success,
    IdentitiesAnswer(Vec<Identity>),
    Signature(Signature),
}
impl Response {
    pub(crate) fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Failure => out.push(5),
            Self::Success => out.push(6),
            Self::IdentitiesAnswer(keys) => {
                out.push(12);
                u32::try_from(keys.len())
                    .map_err(|_| Error::Protocol)?
                    .encode(out)
                    .map_err(|_| Error::Protocol)?;
                for key in keys {
                    key.credential
                        .key_data()
                        .encode_prefixed(out)
                        .map_err(|_| Error::Protocol)?;
                    key.comment.encode(out).map_err(|_| Error::Protocol)?;
                }
            }
            Self::Signature(signature) => {
                out.push(14);
                signature
                    .encode_prefixed(out)
                    .map_err(|_| Error::Protocol)?;
            }
        }
        Ok(())
    }
}
