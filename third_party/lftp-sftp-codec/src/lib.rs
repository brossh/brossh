








use std::os::raw::{c_char, c_int, c_uint, c_void};


pub const SSH_FXP_INIT: u8 = 1;
pub const SSH_FXP_VERSION: u8 = 2;
pub const SSH_FXP_OPEN: u8 = 3;
pub const SSH_FXP_CLOSE: u8 = 4;
pub const SSH_FXP_READ: u8 = 5;
pub const SSH_FXP_WRITE: u8 = 6;
pub const SSH_FXP_LSTAT: u8 = 7;
pub const SSH_FXP_FSTAT: u8 = 8;
pub const SSH_FXP_SETSTAT: u8 = 9;
pub const SSH_FXP_FSETSTAT: u8 = 10;
pub const SSH_FXP_OPENDIR: u8 = 11;
pub const SSH_FXP_READDIR: u8 = 12;
pub const SSH_FXP_REMOVE: u8 = 13;
pub const SSH_FXP_MKDIR: u8 = 14;
pub const SSH_FXP_RMDIR: u8 = 15;
pub const SSH_FXP_REALPATH: u8 = 16;
pub const SSH_FXP_STAT: u8 = 17;
pub const SSH_FXP_RENAME: u8 = 18;
pub const SSH_FXP_READLINK: u8 = 19;
pub const SSH_FXP_SYMLINK: u8 = 20;
pub const SSH_FXP_LINK: u8 = 21;
pub const SSH_FXP_BLOCK: u8 = 22;
pub const SSH_FXP_UNBLOCK: u8 = 23;
pub const SSH_FXP_STATUS: u8 = 101;
pub const SSH_FXP_HANDLE: u8 = 102;
pub const SSH_FXP_DATA: u8 = 103;
pub const SSH_FXP_NAME: u8 = 104;
pub const SSH_FXP_ATTRS: u8 = 105;
pub const SSH_FXP_EXTENDED: u8 = 200;
pub const SSH_FXP_EXTENDED_REPLY: u8 = 201;

pub const ATTR_SIZE: u32 = 0x0000_0001;
pub const ATTR_UIDGID: u32 = 0x0000_0002;
pub const ATTR_PERMISSIONS: u32 = 0x0000_0004;
pub const ATTR_ACCESSTIME: u32 = 0x0000_0008;
pub const ATTR_ACMODTIME: u32 = 0x0000_0008;
pub const ATTR_CREATETIME: u32 = 0x0000_0010;
pub const ATTR_MODIFYTIME: u32 = 0x0000_0020;
pub const ATTR_ACL: u32 = 0x0000_0040;
pub const ATTR_OWNERGROUP: u32 = 0x0000_0080;
pub const ATTR_SUBSECOND_TIMES: u32 = 0x0000_0100;
pub const ATTR_BITS: u32 = 0x0000_0200;
pub const ATTR_ALLOCATION_SIZE: u32 = 0x0000_0400;
pub const ATTR_TEXT_HINT: u32 = 0x0000_0800;
pub const ATTR_MIME_TYPE: u32 = 0x0000_1000;
pub const ATTR_LINK_COUNT: u32 = 0x0000_2000;
pub const ATTR_UNTRANSLATED_NAME: u32 = 0x0000_4000;
pub const ATTR_CTIME: u32 = 0x0000_8000;
pub const ATTR_EXTENDED: u32 = 0x8000_0000;
pub const ATTR_MASK_V3: u32 = 0x8000_000F;
pub const ATTR_MASK_V4: u32 = 0x8000_01FD;
pub const ATTR_MASK_V5: u32 = 0x8000_03FD;
pub const ATTR_MASK_V6: u32 = 0x8000_FFFD;

pub const TYPE_REGULAR: i32 = 1;
pub const TYPE_DIRECTORY: i32 = 2;
pub const TYPE_SYMLINK: i32 = 3;
pub const TYPE_SPECIAL: i32 = 4;
pub const TYPE_UNKNOWN: i32 = 5;


pub const FXF_READ: u32 = 0x01;
pub const FXF_WRITE: u32 = 0x02;
pub const FXF_APPEND: u32 = 0x04;
pub const FXF_CREAT: u32 = 0x08;
pub const FXF_TRUNC: u32 = 0x10;
pub const FXF_EXCL: u32 = 0x20;

pub const FXF_CREATE_NEW: u32 = 0;
pub const FXF_CREATE_TRUNCATE: u32 = 1;
pub const FXF_OPEN_EXISTING: u32 = 2;
pub const FXF_OPEN_OR_CREATE: u32 = 3;
pub const FXF_TRUNCATE_EXISTING: u32 = 4;
pub const FXF_ACCESS_APPEND_DATA: u32 = 0x08;
pub const ACE4_READ_DATA: u32 = 0x01;
pub const ACE4_WRITE_DATA: u32 = 0x02;
pub const ACE4_APPEND_DATA: u32 = 0x04;
pub const ACE4_READ_ATTRIBUTES: u32 = 0x80;
pub const ACE4_WRITE_ATTRIBUTES: u32 = 0x100;

pub const FXF_RENAME_OVERWRITE: u32 = 1;
pub const FXF_RENAME_ATOMIC: u32 = 2;
pub const FXF_RENAME_NATIVE: u32 = 4;

pub const FX_OK: i32 = 0;
pub const FX_EOF: i32 = 1;
pub const FX_NO_SUCH_FILE: i32 = 2;
pub const FX_PERMISSION_DENIED: i32 = 3;
pub const FX_FAILURE: i32 = 4;
pub const FX_OP_UNSUPPORTED: i32 = 8;
pub const FX_FILE_ALREADY_EXISTS: i32 = 11;

pub const FX_NO_MATCHING_BYTE_RANGE_LOCK: i32 = 31;


const NO_VALUE: i64 = -1;

#[repr(C)]
struct RawBytes {
    ptr: *mut c_char,
    len: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawAttrs {
    flags: c_uint,
    kind: c_int,
    size: i64,
    owner: *const c_char,
    owner_len: usize,
    group: *const c_char,
    group_len: usize,
    uid: c_uint,
    gid: c_uint,
    permissions: c_uint,
    atime: i64,
    atime_nseconds: c_uint,
    createtime: i64,
    createtime_nseconds: c_uint,
    mtime: i64,
    mtime_nseconds: c_uint,
    ctime: i64,
    ctime_nseconds: c_uint,
    ace_count: c_uint,
    attrib_bits: c_uint,
    attrib_bits_valid: c_uint,
    text_hint: u8,
    mime_type: *const c_char,
    mime_type_len: usize,
    link_count: c_uint,
    untranslated_name: *const c_char,
    untranslated_name_len: usize,
}

extern "C" {
    fn lsc_bytes_free(b: RawBytes);
    fn lsc_pack_init(version: c_uint) -> RawBytes;
    fn lsc_pack_string(id: c_uint, kind: c_int, s: *const c_char, len: usize) -> RawBytes;
    fn lsc_pack_stat(
        id: c_uint,
        kind: c_int,
        s: *const c_char,
        len: usize,
        flags: c_uint,
        version: c_int,
    ) -> RawBytes;
    fn lsc_pack_open(
        id: c_uint,
        path: *const c_char,
        pflags: c_uint,
        desired_access: c_uint,
        flags: c_uint,
        attrs: *const RawAttrs,
        version: c_int,
    ) -> RawBytes;
    fn lsc_pack_read(
        id: c_uint,
        h: *const c_char,
        hlen: usize,
        offset: i64,
        len: c_uint,
    ) -> RawBytes;
    fn lsc_pack_write(
        id: c_uint,
        h: *const c_char,
        hlen: usize,
        offset: i64,
        data: *const c_char,
        len: c_uint,
    ) -> RawBytes;
    fn lsc_pack_attrs_request(
        id: c_uint,
        kind: c_int,
        s: *const c_char,
        len: usize,
        attrs: *const RawAttrs,
        version: c_int,
    ) -> RawBytes;
    fn lsc_pack_rename(
        id: c_uint,
        from: *const c_char,
        to: *const c_char,
        flags: c_uint,
        version: c_int,
    ) -> RawBytes;
    fn lsc_pack_symlink(id: c_uint, oldpath: *const c_char, newpath: *const c_char) -> RawBytes;
    fn lsc_pack_link(
        id: c_uint,
        existing: *const c_char,
        new_link: *const c_char,
        symbolic: c_int,
    ) -> RawBytes;
    fn lsc_pack_file_attrs(attrs: *const RawAttrs, version: c_int) -> RawBytes;
    fn lsc_unpack(data: *const c_char, len: usize, version: c_int, out: *mut *mut c_void) -> c_int;
    fn lsc_reply_free(r: *mut c_void);
    fn lsc_reply_type(r: *mut c_void) -> c_int;
    fn lsc_reply_id(r: *mut c_void) -> c_uint;
    fn lsc_version_number(r: *mut c_void) -> c_uint;
    fn lsc_status_code(r: *mut c_void) -> c_int;
    fn lsc_status_message(r: *mut c_void) -> *const c_char;
    fn lsc_status_code_text(r: *mut c_void) -> *const c_char;
    fn lsc_handle(r: *mut c_void, h: *mut *const c_char, len: *mut usize);
    fn lsc_data(r: *mut c_void, d: *mut *const c_char, len: *mut usize) -> c_int;
    fn lsc_attrs_reply(r: *mut c_void, out: *mut RawAttrs);
    fn lsc_name_count(r: *mut c_void) -> c_int;
    fn lsc_name_eof(r: *mut c_void) -> c_int;
    fn lsc_name_entry(
        r: *mut c_void,
        i: c_int,
        name: *mut *const c_char,
        name_len: *mut usize,
        longname: *mut *const c_char,
        longname_len: *mut usize,
        attrs: *mut RawAttrs,
    );
    fn lsc_unpack_file_attrs(
        data: *const c_char,
        len: usize,
        version: c_int,
        out: *mut RawAttrs,
        owner: *mut *mut c_void,
    ) -> c_int;
    fn lsc_file_attrs_free(owner: *mut c_void);
}

fn bytes(raw: RawBytes) -> Vec<u8> {
    if raw.ptr.is_null() {
        return Vec::new();
    }
    
    let v = unsafe { std::slice::from_raw_parts(raw.ptr as *const u8, raw.len) }.to_vec();
    unsafe { lsc_bytes_free(raw) };
    v
}

fn cstr(s: &str) -> std::ffi::CString {
    
    std::ffi::CString::new(s.replace('\0', "")).unwrap_or_default()
}

unsafe fn owned(p: *const c_char, len: usize) -> String {
    if p.is_null() || len == 0 {
        return String::new();
    }
    String::from_utf8_lossy(std::slice::from_raw_parts(p as *const u8, len)).into_owned()
}


#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Attrs {
    pub flags: u32,
    
    pub kind: i32,
    pub size: Option<u64>,
    pub owner: String,
    pub group: String,
    pub uid: u32,
    pub gid: u32,
    pub permissions: u32,
    pub atime: Option<i64>,
    pub atime_nseconds: u32,
    pub createtime: Option<i64>,
    pub createtime_nseconds: u32,
    pub mtime: Option<i64>,
    pub mtime_nseconds: u32,
    pub ctime: Option<i64>,
    pub ctime_nseconds: u32,
    pub ace_count: u32,
    pub attrib_bits: u32,
    pub attrib_bits_valid: u32,
    pub text_hint: u8,
    pub mime_type: String,
    pub link_count: u32,
    pub untranslated_name: String,
}

fn opt(v: i64) -> Option<i64> {
    (v != NO_VALUE).then_some(v)
}

impl Attrs {
    unsafe fn from_raw(r: &RawAttrs) -> Attrs {
        Attrs {
            flags: r.flags,
            kind: r.kind,
            size: (r.size != NO_VALUE).then_some(r.size as u64),
            owner: owned(r.owner, r.owner_len),
            group: owned(r.group, r.group_len),
            uid: r.uid,
            gid: r.gid,
            permissions: r.permissions,
            atime: opt(r.atime),
            atime_nseconds: r.atime_nseconds,
            createtime: opt(r.createtime),
            createtime_nseconds: r.createtime_nseconds,
            mtime: opt(r.mtime),
            mtime_nseconds: r.mtime_nseconds,
            ctime: opt(r.ctime),
            ctime_nseconds: r.ctime_nseconds,
            ace_count: r.ace_count,
            attrib_bits: r.attrib_bits,
            attrib_bits_valid: r.attrib_bits_valid,
            text_hint: r.text_hint,
            mime_type: owned(r.mime_type, r.mime_type_len),
            link_count: r.link_count,
            untranslated_name: owned(r.untranslated_name, r.untranslated_name_len),
        }
    }

    
    fn raw(&self) -> RawAttrs {
        RawAttrs {
            flags: self.flags,
            kind: self.kind,
            size: self.size.map_or(NO_VALUE, |s| s as i64),
            owner: self.owner.as_ptr() as *const c_char,
            owner_len: self.owner.len(),
            group: self.group.as_ptr() as *const c_char,
            group_len: self.group.len(),
            uid: self.uid,
            gid: self.gid,
            permissions: self.permissions,
            atime: self.atime.unwrap_or(NO_VALUE),
            atime_nseconds: self.atime_nseconds,
            createtime: self.createtime.unwrap_or(NO_VALUE),
            createtime_nseconds: self.createtime_nseconds,
            mtime: self.mtime.unwrap_or(NO_VALUE),
            mtime_nseconds: self.mtime_nseconds,
            ctime: self.ctime.unwrap_or(NO_VALUE),
            ctime_nseconds: self.ctime_nseconds,
            ace_count: 0,
            attrib_bits: self.attrib_bits,
            attrib_bits_valid: self.attrib_bits_valid,
            text_hint: self.text_hint,
            mime_type: self.mime_type.as_ptr() as *const c_char,
            mime_type_len: self.mime_type.len(),
            link_count: self.link_count,
            untranslated_name: self.untranslated_name.as_ptr() as *const c_char,
            untranslated_name_len: self.untranslated_name.len(),
        }
    }

    
    pub fn pack(&self, version: u32) -> Vec<u8> {
        let raw = self.raw();
        bytes(unsafe { lsc_pack_file_attrs(&raw, version as c_int) })
    }

    
    pub fn unpack(data: &[u8], version: u32) -> Result<Attrs, UnpackError> {
        let mut raw: RawAttrs = unsafe { std::mem::zeroed() };
        let mut owner = std::ptr::null_mut();
        let r = unsafe {
            lsc_unpack_file_attrs(
                data.as_ptr() as *const c_char,
                data.len(),
                version as c_int,
                &mut raw,
                &mut owner,
            )
        };
        let out = unsafe { Attrs::from_raw(&raw) };
        unsafe { lsc_file_attrs_free(owner) };
        UnpackError::check(r).map(|_| out)
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnpackError {
    WrongFormat,
    PrematureEof,
    NoDataYet,
}

impl UnpackError {
    fn check(r: c_int) -> Result<(), UnpackError> {
        match r {
            0 => Ok(()),
            -1 => Err(UnpackError::WrongFormat),
            -2 => Err(UnpackError::PrematureEof),
            _ => Err(UnpackError::NoDataYet),
        }
    }
}

impl std::fmt::Display for UnpackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            UnpackError::WrongFormat => "wrong packet format",
            UnpackError::PrematureEof => "premature end of packet",
            UnpackError::NoDataYet => "incomplete packet",
        })
    }
}
impl std::error::Error for UnpackError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameEntry {
    pub name: String,
    
    pub longname: String,
    pub attrs: Attrs,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    
    
    Version(u32),
    Status {
        id: u32,
        code: i32,
        message: String,
        code_text: String,
    },
    Handle {
        id: u32,
        handle: Vec<u8>,
    },
    Data {
        id: u32,
        data: Vec<u8>,
        eof: bool,
    },
    Name {
        id: u32,
        entries: Vec<NameEntry>,
        eof: bool,
    },
    Attrs {
        id: u32,
        attrs: Attrs,
    },
}


pub fn unpack(packet: &[u8], version: u32) -> Result<Reply, UnpackError> {
    let mut p = std::ptr::null_mut();
    let r = unsafe {
        lsc_unpack(
            packet.as_ptr() as *const c_char,
            packet.len(),
            version as c_int,
            &mut p,
        )
    };
    UnpackError::check(r)?;
    if p.is_null() {
        return Err(UnpackError::WrongFormat);
    }
    let reply = unsafe {
        let id = lsc_reply_id(p);
        match lsc_reply_type(p) as u8 {
            SSH_FXP_VERSION => Reply::Version(lsc_version_number(p)),
            SSH_FXP_STATUS => {
                let c =
                    |s: *const c_char| std::ffi::CStr::from_ptr(s).to_string_lossy().into_owned();
                Reply::Status {
                    id,
                    code: lsc_status_code(p),
                    message: c(lsc_status_message(p)),
                    code_text: c(lsc_status_code_text(p)),
                }
            }
            SSH_FXP_HANDLE => {
                let (mut h, mut n) = (std::ptr::null(), 0);
                lsc_handle(p, &mut h, &mut n);
                Reply::Handle {
                    id,
                    handle: std::slice::from_raw_parts(h as *const u8, n).to_vec(),
                }
            }
            SSH_FXP_DATA => {
                let (mut d, mut n) = (std::ptr::null(), 0);
                let eof = lsc_data(p, &mut d, &mut n) != 0;
                Reply::Data {
                    id,
                    data: std::slice::from_raw_parts(d as *const u8, n).to_vec(),
                    eof,
                }
            }
            SSH_FXP_NAME => {
                let count = lsc_name_count(p).max(0);
                let mut entries = Vec::with_capacity(count as usize);
                for i in 0..count {
                    let (mut n, mut nl, mut l, mut ll) = (std::ptr::null(), 0, std::ptr::null(), 0);
                    let mut raw: RawAttrs = std::mem::zeroed();
                    lsc_name_entry(p, i, &mut n, &mut nl, &mut l, &mut ll, &mut raw);
                    entries.push(NameEntry {
                        name: owned(n, nl),
                        longname: owned(l, ll),
                        attrs: Attrs::from_raw(&raw),
                    });
                }
                Reply::Name {
                    id,
                    entries,
                    eof: lsc_name_eof(p) != 0,
                }
            }
            SSH_FXP_ATTRS => {
                let mut raw: RawAttrs = std::mem::zeroed();
                lsc_attrs_reply(p, &mut raw);
                Reply::Attrs {
                    id,
                    attrs: Attrs::from_raw(&raw),
                }
            }
            _ => {
                lsc_reply_free(p);
                return Err(UnpackError::WrongFormat);
            }
        }
    };
    unsafe { lsc_reply_free(p) };
    Ok(reply)
}



pub fn pack_init(version: u32) -> Vec<u8> {
    bytes(unsafe { lsc_pack_init(version) })
}


pub fn pack_string(id: u32, kind: u8, s: &[u8]) -> Vec<u8> {
    bytes(unsafe { lsc_pack_string(id, kind as c_int, s.as_ptr() as *const c_char, s.len()) })
}


pub fn pack_stat(id: u32, kind: u8, s: &[u8], flags: u32, version: u32) -> Vec<u8> {
    bytes(unsafe {
        lsc_pack_stat(
            id,
            kind as c_int,
            s.as_ptr() as *const c_char,
            s.len(),
            flags,
            version as c_int,
        )
    })
}


pub fn pack_open(
    id: u32,
    path: &str,
    pflags: u32,
    desired_access: u32,
    flags: u32,
    attrs: &Attrs,
    version: u32,
) -> Vec<u8> {
    let p = cstr(path);
    let raw = attrs.raw();
    bytes(unsafe {
        lsc_pack_open(
            id,
            p.as_ptr(),
            pflags,
            desired_access,
            flags,
            &raw,
            version as c_int,
        )
    })
}

pub fn pack_read(id: u32, handle: &[u8], offset: u64, len: u32) -> Vec<u8> {
    bytes(unsafe {
        lsc_pack_read(
            id,
            handle.as_ptr() as *const c_char,
            handle.len(),
            offset as i64,
            len,
        )
    })
}

pub fn pack_write(id: u32, handle: &[u8], offset: u64, data: &[u8]) -> Vec<u8> {
    bytes(unsafe {
        lsc_pack_write(
            id,
            handle.as_ptr() as *const c_char,
            handle.len(),
            offset as i64,
            data.as_ptr() as *const c_char,
            data.len() as c_uint,
        )
    })
}


pub fn pack_attrs_request(id: u32, kind: u8, s: &[u8], attrs: &Attrs, version: u32) -> Vec<u8> {
    let raw = attrs.raw();
    bytes(unsafe {
        lsc_pack_attrs_request(
            id,
            kind as c_int,
            s.as_ptr() as *const c_char,
            s.len(),
            &raw,
            version as c_int,
        )
    })
}


pub fn pack_rename(id: u32, from: &str, to: &str, flags: u32, version: u32) -> Vec<u8> {
    let (f, t) = (cstr(from), cstr(to));
    bytes(unsafe { lsc_pack_rename(id, f.as_ptr(), t.as_ptr(), flags, version as c_int) })
}


pub fn pack_symlink(id: u32, oldpath: &str, newpath: &str) -> Vec<u8> {
    let (o, n) = (cstr(oldpath), cstr(newpath));
    bytes(unsafe { lsc_pack_symlink(id, o.as_ptr(), n.as_ptr()) })
}


pub fn pack_link(id: u32, existing: &str, new_link: &str, symbolic: bool) -> Vec<u8> {
    let (e, n) = (cstr(existing), cstr(new_link));
    bytes(unsafe { lsc_pack_link(id, e.as_ptr(), n.as_ptr(), c_int::from(symbolic)) })
}
