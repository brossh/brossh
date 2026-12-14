




use lftp_sftp_codec::*;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

const FULL: [(u32, &str); 4] = [
    (3, "0000000f000000000012d687000003e8000003e8000081a46553f1016553f103"),
    (4, "000001bd01000000000012d68700000005616c696365000000057374616666000081a4000000006553f1010000006f000000005f5e1002000000de000000006553f1030000014d"),
    (5, "000001bd01000000000012d68700000005616c696365000000057374616666000081a4000000006553f1010000006f000000005f5e1002000000de000000006553f1030000014d"),
    (6, "0000b1bd01000000000012d68700000005616c696365000000057374616666000081a4000000006553f1010000006f000000005f5e1002000000de000000006553f1030000014d000000006553f104000001bc0000000a746578742f706c61696e00000003"),
];


fn full(version: u32) -> Attrs {
    let mut a = Attrs {
        flags: ATTR_SIZE | ATTR_PERMISSIONS,
        kind: TYPE_REGULAR,
        size: Some(1_234_567),
        permissions: 0o100644,
        atime: Some(1_700_000_001),
        mtime: Some(1_700_000_003),
        ..Default::default()
    };
    if version == 3 {
        a.flags |= ATTR_UIDGID | ATTR_ACMODTIME;
        a.uid = 1000;
        a.gid = 1000;
    } else {
        a.flags |= ATTR_OWNERGROUP
            | ATTR_ACCESSTIME
            | ATTR_CREATETIME
            | ATTR_MODIFYTIME
            | ATTR_SUBSECOND_TIMES;
        a.owner = "alice".into();
        a.group = "staff".into();
        a.atime_nseconds = 111;
        a.createtime = Some(1_600_000_002);
        a.createtime_nseconds = 222;
        a.mtime_nseconds = 333;
    }
    if version >= 6 {
        a.flags |= ATTR_CTIME | ATTR_MIME_TYPE | ATTR_LINK_COUNT;
        a.ctime = Some(1_700_000_004);
        a.ctime_nseconds = 444;
        a.mime_type = "text/plain".into();
        a.link_count = 3;
    }
    a
}

#[test]
fn lftp_decodes_what_asyncssh_encodes_at_every_version() {
    for (v, h) in FULL {
        let got = Attrs::unpack(&hex(h), v).unwrap_or_else(|e| panic!("v{v}: {e}"));
        let want = full(v);
        assert_eq!(got.size, want.size, "v{v}");
        assert_eq!(got.permissions, want.permissions, "v{v}");
        assert_eq!((got.atime, got.mtime), (want.atime, want.mtime), "v{v}");
        assert_eq!(got.kind, TYPE_REGULAR, "v{v}");
        if v == 3 {
            assert_eq!((got.uid, got.gid), (1000, 1000));
        } else {
            assert_eq!(
                (got.owner.as_str(), got.group.as_str()),
                ("alice", "staff"),
                "v{v}"
            );
            assert_eq!(
                got.createtime,
                Some(1_600_000_002),
                "v{v}: split times exist from v4"
            );
            assert_eq!(
                (
                    got.atime_nseconds,
                    got.createtime_nseconds,
                    got.mtime_nseconds
                ),
                (111, 222, 333),
                "v{v}"
            );
        }
        if v == 6 {
            assert_eq!((got.ctime, got.ctime_nseconds), (Some(1_700_000_004), 444));
            assert_eq!((got.mime_type.as_str(), got.link_count), ("text/plain", 3));
        } else {
            assert_eq!(got.ctime, None, "v{v}: no ctime before v6");
        }
    }
}

#[test]
fn lftp_encodes_byte_for_byte_what_asyncssh_encodes() {
    for (v, h) in FULL {
        assert_eq!(hex_of(&full(v).pack(v)), h, "v{v}");
    }
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn ctime_is_v6_only_even_when_the_flag_is_set() {
    
    let mut a = full(6);
    a.flags = ATTR_MODIFYTIME | ATTR_CTIME;
    let v5 = a.pack(5);
    let v6 = a.pack(6);
    assert_eq!(
        v6.len(),
        v5.len() + 8,
        "v6 carries the 8-byte ctime, v5 does not"
    );
    let back = Attrs::unpack(&v5, 5).expect("v5");
    assert_eq!(back.ctime, None);
    assert_eq!(
        back.flags & ATTR_CTIME,
        0,
        "the v5 mask (lftp ATTR_MASK_V5) drops the flag"
    );
    assert_eq!(
        Attrs::unpack(&v6, 6).expect("v6").ctime,
        Some(1_700_000_004)
    );
}

#[test]
fn attrib_bits_from_v5_and_masks_per_version() {
    let a = Attrs {
        flags: ATTR_BITS,
        attrib_bits: 0x0000_0004,
        attrib_bits_valid: 0x0000_0007,
        ..Default::default()
    };
    
    assert_eq!(a.pack(4), hex("0000000005"));
    
    let v5 = Attrs::unpack(&a.pack(5), 5).expect("v5");
    assert_eq!((v5.attrib_bits, v5.attrib_bits_valid), (4, 0));
    let v6 = Attrs::unpack(&a.pack(6), 6).expect("v6");
    assert_eq!((v6.attrib_bits, v6.attrib_bits_valid), (4, 7));
}

#[test]
fn open_and_rename_layouts_follow_the_version() {
    let none = Attrs::default();
    let v4 = pack_open(7, "/f", FXF_READ, 0, 0, &none, 4);
    let v5 = pack_open(
        7,
        "/f",
        0,
        ACE4_READ_DATA | ACE4_READ_ATTRIBUTES,
        FXF_OPEN_EXISTING,
        &none,
        5,
    );
    
    assert_eq!(v5.len(), v4.len() + 4);
    assert_eq!(&v5[15..23], &[0, 0, 0, 0x81, 0, 0, 0, 2]);
    let r4 = pack_rename(9, "/a", "/b", FXF_RENAME_OVERWRITE, 4);
    let r5 = pack_rename(9, "/a", "/b", FXF_RENAME_OVERWRITE, 5);
    assert_eq!(r5.len(), r4.len() + 4, "rename flags exist from v5");
    assert_eq!(&r5[r5.len() - 4..], &[0, 0, 0, 1]);
}

#[test]
fn link_packs_new_path_existing_path_and_the_symbolic_byte() {
    let p = pack_link(3, "/existing", "/new", false);
    
    let body = &p[9..];
    assert_eq!(&body[..8], &[0, 0, 0, 4, b'/', b'n', b'e', b'w']);
    assert_eq!(*p.last().expect("byte"), 0);
    assert_eq!(p[4], SSH_FXP_LINK);
}

#[test]
fn replies_decode_through_lftp_unpack_packet() {
    
    let mut s = vec![0, 0, 0, 0, SSH_FXP_STATUS, 0, 0, 0, 5, 0, 0, 0, 2];
    s.extend([0, 0, 0, 7]);
    s.extend(b"missing");
    s.extend([0, 0, 0, 2]);
    s.extend(b"en");
    let len = (s.len() - 4) as u32;
    s[..4].copy_from_slice(&len.to_be_bytes());
    match unpack(&s, 6).expect("status") {
        Reply::Status {
            id, code, message, ..
        } => assert_eq!(
            (id, code, message.as_str()),
            (5, FX_NO_SUCH_FILE, "missing")
        ),
        other => panic!("{other:?}"),
    }
    
    let v = [0, 0, 0, 5, SSH_FXP_VERSION, 0, 0, 0, 6];
    assert_eq!(unpack(&v, 3).expect("version"), Reply::Version(6));
    
    assert!(unpack(&s[..s.len() - 3], 6).is_err());
}
