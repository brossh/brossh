




use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;


pub fn totp(secret_base32: &str, time_secs: u64) -> Option<String> {
    totp_digits(secret_base32, time_secs, 6)
}


pub fn totp_digits(secret_base32: &str, time_secs: u64, digits: u32) -> Option<String> {
    hotp_digits(secret_base32, time_secs / 30, digits)
}


pub fn hotp(secret_base32: &str, counter: u64) -> Option<String> {
    hotp_digits(secret_base32, counter, 6)
}


pub fn hotp_digits(secret_base32: &str, counter: u64, digits: u32) -> Option<String> {
    let key = decode_secret(secret_base32)?;
    let counter_bytes = counter.to_be_bytes();
    let mac = HmacSha1::new_from_slice(&key).ok()?;
    let digest = mac.chain_update(counter_bytes).finalize().into_bytes();
    Some(truncate(&digest, digits))
}


pub fn totp_sha256(secret_base32: &str, time_secs: u64) -> Option<String> {
    let key = decode_secret(secret_base32)?;
    let counter = (time_secs / 30).to_be_bytes();
    let mac = HmacSha256::new_from_slice(&key).ok()?;
    let digest = mac.chain_update(counter).finalize().into_bytes();
    Some(truncate(&digest, 8))
}


pub fn totp_sha512(secret_base32: &str, time_secs: u64) -> Option<String> {
    let key = decode_secret(secret_base32)?;
    let counter = (time_secs / 30).to_be_bytes();
    let mac = HmacSha512::new_from_slice(&key).ok()?;
    let digest = mac.chain_update(counter).finalize().into_bytes();
    Some(truncate(&digest, 8))
}


pub fn remaining_seconds(time_secs: u64) -> u64 {
    30 - (time_secs % 30)
}

fn decode_secret(secret_base32: &str) -> Option<Vec<u8>> {
    let cleaned: String = secret_base32
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    data_encoding::BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .ok()
}

fn truncate(digest: &[u8], digits: u32) -> String {
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let bin = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let modulus = 10u32.pow(digits);
    let code = bin % modulus;
    format!("{code:0width$}", width = digits as usize)
}

#[cfg(test)]
mod tests {
    use super::*;



    #[test]
    fn rfc_6238_sha1_8digit_vectors() {
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let expected = [
            (59, "94287082"),
            (1111111109, "07081804"),
            (1111111111, "14050471"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
            (20000000000, "65353130"),
        ];
        for (t, code) in expected {
            assert_eq!(totp_digits(secret, t, 8).as_deref(), Some(code), "at {t}");
        }
    }


    #[test]
    fn rfc_6238_sha256_vectors() {
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
        assert_eq!(totp_sha256(secret, 59).as_deref(), Some("46119246"));
        assert_eq!(
            totp_sha256(secret, 1111111109).as_deref(),
            Some("68084774")
        );
        assert_eq!(
            totp_sha256(secret, 20000000000).as_deref(),
            Some("77737706")
        );
    }


    #[test]
    fn hotp_rfc_4226_vectors() {
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let expected = [
            (0, "755224"),
            (1, "287082"),
            (2, "359152"),
            (3, "969429"),
            (4, "338314"),
            (5, "254676"),
            (6, "287922"),
            (7, "162583"),
            (8, "399871"),
            (9, "520489"),
        ];
        for (counter, code) in expected {
            assert_eq!(hotp(secret, counter).as_deref(), Some(code), "at {counter}");
        }
    }

    #[test]
    fn accepts_lowercase_spaces_and_dashes() {
        let clean = "gezd gnbv gy3t qojq gezd gnbv gy3t qojq";
        let dashed = "GEZD-GNBV-GY3T-QOJQ-GEZD-GNBV-GY3T-QOJQ";
        let canonical = totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59);
        assert_eq!(totp(clean, 59), canonical);
        assert_eq!(totp(dashed, 59), canonical);
    }

    #[test]
    fn invalid_secret_is_none() {
        assert!(totp("not valid base32!", 59).is_none());
    }
}
