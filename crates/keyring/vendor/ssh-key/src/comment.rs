

use alloc::{borrow::ToOwned, boxed::Box, string::String, vec::Vec};
use core::{
    convert::Infallible,
    fmt,
    str::{self, FromStr},
};
use encoding::{Decode, Encode, Error, Reader, Writer};















#[derive(Clone, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Comment(Box<[u8]>);

impl AsRef<[u8]> for Comment {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl AsRef<str> for Comment {
    fn as_ref(&self) -> &str {
        self.as_str_lossy()
    }
}

impl Decode for Comment {
    type Error = Error;

    fn decode(reader: &mut impl Reader) -> encoding::Result<Self> {
        Vec::<u8>::decode(reader).map(Into::into)
    }
}

impl Encode for Comment {
    fn encoded_len(&self) -> Result<usize, Error> {
        self.0.encoded_len()
    }

    fn encode(&self, writer: &mut impl Writer) -> Result<(), Error> {
        self.0.encode(writer)
    }
}

impl FromStr for Comment {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<Comment, Infallible> {
        Ok(s.into())
    }
}

impl From<&str> for Comment {
    fn from(s: &str) -> Comment {
        s.to_owned().into()
    }
}

impl From<String> for Comment {
    fn from(s: String) -> Self {
        s.into_bytes().into()
    }
}

impl From<&[u8]> for Comment {
    fn from(bytes: &[u8]) -> Comment {
        bytes.to_owned().into()
    }
}

impl From<Vec<u8>> for Comment {
    fn from(vec: Vec<u8>) -> Self {
        Self(vec.into_boxed_slice())
    }
}

impl From<Comment> for Vec<u8> {
    fn from(comment: Comment) -> Vec<u8> {
        comment.0.into()
    }
}

impl TryFrom<Comment> for String {
    type Error = Error;

    fn try_from(comment: Comment) -> Result<String, Error> {
        comment.as_str().map(ToOwned::to_owned)
    }
}

impl fmt::Display for Comment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str_lossy())
    }
}

impl Comment {

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }






    pub fn as_str(&self) -> Result<&str, Error> {
        Ok(str::from_utf8(&self.0)?)
    }





    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn as_str_lossy(&self) -> &str {
        for i in (1..=self.len()).rev() {
            if let Ok(s) = str::from_utf8(&self.0[..i]) {
                return s;
            }
        }

        ""
    }


    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }


    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

#[cfg(test)]
mod tests {
    use super::Comment;

    #[test]
    fn as_str_lossy_ignores_non_utf8_data() {
        const EXAMPLE: &[u8] = b"hello world\xc3\x28";

        let comment = Comment::from(EXAMPLE);
        assert_eq!(comment.as_str_lossy(), "hello world");
    }
}
