

use super::*;
use crate::api::{AuthMethod, TerminalPreferences};

fn profile(name: &str) -> Profile {
    Profile {
        certificate: None,
        name: name.into(),
        host: "web.example".into(),
        port: 2222,
        user: "deploy".into(),
        auth_method: AuthMethod::Password,
        secret_id: None,
        forwarding: vec![],
        terminal: TerminalPreferences::default(),
    }
}

fn portable(name: &str) -> PortableProfile {
    PortableProfile {
        origin: "bench".into(),
        profile: profile(name),
        preferences: ProfilePreferences::default(),
        password: Some("s3cret-pw".into()),
        rdp_password: Some("rdp-pw".into()),
        client_key: Some(PortableKey {
            name: "deploy".into(),
            text: "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"
                .into(),
            public_line: "ssh-ed25519 AAAA deploy".into(),
            passphrase_protected: false,
        }),
    }
}

#[test]
fn a_sealed_profile_file_opens_with_its_password_and_carries_the_credentials() {
    let file = ProfileFile::new(portable("web"));
    let password = "file pass";
    let bytes = file.seal(password).expect("seal");
    let back = ProfileFile::unseal(&bytes, password).expect("unseal");
    assert_eq!(back, portable("web"));
    assert_eq!(back.password.as_deref(), Some("s3cret-pw"));
    assert_eq!(
        back.client_key.as_ref().map(|k| k.name.as_str()),
        Some("deploy")
    );
}

#[test]
fn seal_and_unseal_are_randomised() {
    let file = ProfileFile::new(portable("web"));
    let first = file.seal("file pass").expect("seal");
    let second = file.seal("file pass").expect("seal");
    assert_ne!(first, second, "fresh salt and nonce on every seal");
    assert_eq!(first.len(), second.len());
}

#[test]
fn the_wrong_password_is_refused() {
    let bytes = ProfileFile::new(portable("web"))
        .seal("file pass")
        .expect("seal");
    assert!(matches!(
        ProfileFile::unseal(&bytes, "file pas"),
        Err(Error::Authentication)
    ));
    assert!(matches!(
        ProfileFile::unseal(&bytes, ""),
        Err(Error::Authentication)
    ));
}

#[test]
fn a_tampered_byte_is_refused() {
    let bytes = ProfileFile::new(portable("web"))
        .seal("file pass")
        .expect("seal");
    for at in [20usize, bytes.len() - 1, bytes.len() / 2] {
        let mut damaged = bytes.clone();
        damaged[at] ^= 0x40;
        assert!(
            ProfileFile::unseal(&damaged, "file pass").is_err(),
            "byte {at} must not survive"
        );
    }
}

#[test]
fn a_header_cannot_be_moved_to_another_file() {
    let a = ProfileFile::new(portable("a"))
        .seal("file pass")
        .expect("a");
    let b = ProfileFile::new(portable("b"))
        .seal("file pass")
        .expect("b");
    let header = &a[..HEADER_LEN];
    let mut mixed = header.to_vec();
    mixed.extend_from_slice(&b[HEADER_LEN..]);
    assert!(matches!(
        ProfileFile::unseal(&mixed, "file pass"),
        Err(Error::Authentication)
    ));
}

#[test]
fn a_foreign_or_truncated_file_is_rejected_before_the_kdf() {
    assert!(matches!(
        ProfileFile::unseal(b"not a profile file at all............", "x"),
        Err(Error::InvalidData)
    ));
    assert!(matches!(
        ProfileFile::unseal(&[0u8; 12], "x"),
        Err(Error::InvalidData)
    ));
    let mut future = ProfileFile::new(portable("web"))
        .seal("file pass")
        .expect("seal");
    future[8] = 9;
    assert!(matches!(
        ProfileFile::unseal(&future, "file pass"),
        Err(Error::SchemaVersion(9))
    ));
}

#[test]
fn the_file_on_disk_is_private_and_the_header_reads_without_the_password() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("web.vssh");
    ProfileFile::new(portable("web"))
        .write(&path, "file pass")
        .expect("write");
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
    assert_eq!(mode & 0o077, 0, "only the owner may read the file");
    let header = ProfileFile::read_header(&path).expect("header");
    assert_eq!(header.format, PROFILE_FILE_FORMAT);
    assert_eq!(
        (header.argon_memory, header.argon_time, header.argon_lanes),
        PROFILE_FILE_ARGON
    );
    let raw = std::fs::read(&path).expect("read");
    let text = String::from_utf8_lossy(&raw);
    for secret in ["s3cret-pw", "rdp-pw", "BEGIN OPENSSH", "web.example"] {
        assert!(!text.contains(secret), "{secret} must not be in the clear");
    }
    assert_eq!(
        ProfileFile::open(&path, "file pass")
            .expect("open")
            .profile
            .name,
        "web"
    );
}

#[test]
fn a_failed_write_leaves_no_temporary_file_behind() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("nope").join("web.vssh");
    assert!(ProfileFile::new(portable("web"))
        .write(&path, "file pass")
        .is_err());
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .expect("dir")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".vssh-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn debug_never_prints_a_secret() {
    let text = format!("{:?}", portable("web"));
    for secret in ["s3cret-pw", "rdp-pw", "BEGIN OPENSSH"] {
        assert!(!text.contains(secret), "{secret} leaked: {text}");
    }
    assert!(text.contains("<redacted>"));
}

#[test]
fn the_suggested_name_is_a_file_name() {
    assert_eq!(ProfileFile::suggested_file_name("web", "h"), "web.vssh");
    assert_eq!(ProfileFile::suggested_file_name("a/b:c", "h"), "a_b_c.vssh");
    assert_eq!(
        ProfileFile::suggested_file_name("...", "web.example"),
        "web.example.vssh"
    );
    assert_eq!(ProfileFile::suggested_file_name("", ""), "profile.vssh");
    assert_eq!(
        ProfileFile::suggested_file_name("  ", "10.0.0.1"),
        "10.0.0.1.vssh"
    );
}

#[test]
fn an_empty_password_is_not_a_seal() {
    let file = ProfileFile::new(portable("web"));
    assert!(matches!(file.seal(""), Err(Error::InvalidData)));
}
