#![allow(non_camel_case_types, dead_code)]
use std::ffi::{c_char, c_int, c_short, c_void};

#[repr(C)]
pub struct telnet_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct telnet_event_t {
    pub kind: c_int,
    pub buffer: *const c_char,
    pub size: usize,
}
#[repr(C)]
pub struct telnet_telopt_t {
    pub telopt: c_short,
    pub us: u8,
    pub him: u8,
}
pub type telnet_event_handler_t =
    unsafe extern "C" fn(*mut telnet_t, *mut telnet_event_t, *mut c_void);


unsafe extern "C" {
    pub fn telnet_init(
        options: *const telnet_telopt_t,
        handler: telnet_event_handler_t,
        flags: u8,
        data: *mut c_void,
    ) -> *mut telnet_t;
    pub fn telnet_recv(telnet: *mut telnet_t, buffer: *const c_char, size: usize);
    pub fn telnet_send(telnet: *mut telnet_t, buffer: *const c_char, size: usize);
    pub fn telnet_send_text(telnet: *mut telnet_t, buffer: *const c_char, size: usize);
    pub fn telnet_subnegotiation(
        telnet: *mut telnet_t,
        telopt: u8,
        buffer: *const c_char,
        size: usize,
    );
    pub fn telnet_free(telnet: *mut telnet_t);
}

use std::{io, ptr::NonNull};


static OPTIONS: [telnet_telopt_t; 4] = [
    telnet_telopt_t {
        telopt: 1,
        us: 252,
        him: 253,
    },
    telnet_telopt_t {
        telopt: 3,
        us: 251,
        him: 253,
    },
    telnet_telopt_t {
        telopt: 31,
        us: 251,
        him: 254,
    },
    telnet_telopt_t {
        telopt: -1,
        us: 0,
        him: 0,
    },
];

#[derive(Default)]
pub(crate) struct Events {
    pub(crate) received: Vec<u8>,
    pub(crate) outgoing: Vec<u8>,
    error: bool,
    naws_enabled: bool,
}

unsafe extern "C" fn event_handler(
    _: *mut telnet_t,
    event: *mut telnet_event_t,
    data: *mut c_void,
) {

    let events = unsafe { &mut *data.cast::<Events>() };

    let kind = unsafe { (*event).kind };
    if kind == 0 || kind == 1 {

        let event = unsafe { &*event };
        if event.size != 0 {

            let bytes =
                unsafe { std::slice::from_raw_parts(event.buffer.cast::<u8>(), event.size) };
            if kind == 0 {
                events.received.extend_from_slice(bytes);
            } else {
                events.outgoing.extend_from_slice(bytes);
            }
        }
    } else if kind == 5 || kind == 6 {
        #[repr(C)]
        struct Negotiate {
            kind: c_int,
            option: u8,
        }

        let negotiation = unsafe { &*event.cast::<Negotiate>() };
        if negotiation.option == 31 {
            events.naws_enabled = kind == 5;
        }
    } else if kind == 14 {
        events.error = true;
    }
}

pub(crate) struct Codec {
    ptr: NonNull<telnet_t>,
    pub(crate) events: Box<Events>,
    size: (u16, u16),
}
impl Codec {
    pub(crate) fn new() -> io::Result<Self> {
        let mut events = Box::<Events>::default();

        let ptr = unsafe {
            telnet_init(
                OPTIONS.as_ptr(),
                event_handler,
                0,
                (&mut *events as *mut Events).cast(),
            )
        };
        Ok(Self {
            ptr: NonNull::new(ptr)
                .ok_or_else(|| io::Error::other("libtelnet initialization failed"))?,
            events,
            size: (80, 24),
        })
    }
    pub(crate) fn recv(&mut self, bytes: &[u8]) -> io::Result<()> {
        let enabled = self.events.naws_enabled;

        unsafe { telnet_recv(self.ptr.as_ptr(), bytes.as_ptr().cast(), bytes.len()) };
        self.check()?;
        if !enabled && self.events.naws_enabled {
            self.send_size()?;
        }
        Ok(())
    }
    pub(crate) fn resize(&mut self, cols: u16, rows: u16) -> io::Result<()> {
        let size = (cols, rows);
        if self.size != size {
            self.size = size;
            if self.events.naws_enabled {
                self.send_size()?;
            }
        }
        Ok(())
    }
    fn send_size(&mut self) -> io::Result<()> {
        let [a, b] = self.size.0.to_be_bytes();
        let [c, d] = self.size.1.to_be_bytes();
        let bytes = [a, b, c, d];

        unsafe { telnet_subnegotiation(self.ptr.as_ptr(), 31, bytes.as_ptr().cast(), bytes.len()) };
        self.check()
    }
    pub(crate) fn send(&mut self, bytes: &[u8]) -> io::Result<()> {

        unsafe { telnet_send(self.ptr.as_ptr(), bytes.as_ptr().cast(), bytes.len()) };
        self.check()
    }
    pub(crate) fn send_text(&mut self, bytes: &[u8]) -> io::Result<()> {

        unsafe { telnet_send_text(self.ptr.as_ptr(), bytes.as_ptr().cast(), bytes.len()) };
        self.check()
    }
    fn check(&self) -> io::Result<()> {
        if self.events.error {
            Err(io::Error::other("libtelnet protocol error"))
        } else {
            Ok(())
        }
    }
}
impl Drop for Codec {
    fn drop(&mut self) {

        unsafe { telnet_free(self.ptr.as_ptr()) }
    }
}
