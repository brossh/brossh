use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_void};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;

mod bindings {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

use bindings::{
    vnc_shim_client, vnc_shim_connect, vnc_shim_create, vnc_shim_destroy, vnc_shim_disconnect,
    vnc_shim_is_connected, vnc_shim_on_worker, vnc_shim_send_key_event,
    vnc_shim_send_pointer_event, vnc_shim_set_clipboard_callback, vnc_shim_set_clipboard_text,
    vnc_shim_set_disconnect_callback, vnc_shim_set_framebuffer_callback, vnc_shim_set_logging,
};

pub type FramebufferCallback = dyn FnMut(&[u8], u32, u32, u32, u32, u32, u32, u32) + Send + 'static;
pub type ClipboardCallback = dyn FnMut(String) + Send + 'static;
pub type DisconnectCallback = dyn FnMut() + Send + 'static;

struct Slot<T: ?Sized> {
    value: Option<Box<T>>,
    generation: u64,
}
impl<T: ?Sized> Default for Slot<T> {
    fn default() -> Self {
        Self {
            value: None,
            generation: 0,
        }
    }
}
impl<T: ?Sized> Slot<T> {
    fn set(&mut self, value: Box<T>) {
        self.generation = self.generation.wrapping_add(1);
        self.value = Some(value);
    }
}
fn invoke<T: ?Sized>(slot: &Mutex<Slot<T>>, f: impl FnOnce(&mut T)) {
    let (value, generation) = {
        let mut slot = slot.lock().unwrap_or_else(|e| e.into_inner());
        (slot.value.take(), slot.generation)
    };
    if let Some(mut value) = value {
        let _ = catch_unwind(AssertUnwindSafe(|| f(&mut value)));
        let mut slot = slot.lock().unwrap_or_else(|e| e.into_inner());
        if slot.generation == generation {
            slot.value = Some(value);
        }
    }
}
#[derive(Default)]
struct Callbacks {
    framebuffer: Mutex<Slot<FramebufferCallback>>,
    clipboard: Mutex<Slot<ClipboardCallback>>,
    disconnect: Mutex<Slot<DisconnectCallback>>,
}
pub(crate) struct ShimClient {
    inner: *mut vnc_shim_client,
    callbacks: Option<Box<Callbacks>>,
}



unsafe impl Send for ShimClient {}

impl ShimClient {
    pub fn new() -> Option<Self> {

        let inner = unsafe { vnc_shim_create() };
        if inner.is_null() {
            return None;
        }
        let mut callbacks = Box::<Callbacks>::default();
        let user = (&mut *callbacks as *mut Callbacks).cast();


        unsafe {
            vnc_shim_set_framebuffer_callback(inner, Some(shim_framebuffer_trampoline), user);
            vnc_shim_set_clipboard_callback(inner, Some(shim_clipboard_trampoline), user);
            vnc_shim_set_disconnect_callback(inner, Some(shim_disconnect_trampoline), user);
        }
        Some(Self {
            inner,
            callbacks: Some(callbacks),
        })
    }

    pub fn connect(
        &self,
        host: &str,
        port: u16,
        password: &str,
        width: u32,
        height: u32,
    ) -> Result<(), String> {
        let host = CString::new(host).map_err(|e| e.to_string())?;
        let password = CString::new(password).map_err(|e| e.to_string())?;


        let r = unsafe {
            vnc_shim_connect(
                self.inner,
                host.as_ptr(),
                port,
                password.as_ptr(),
                width,
                height,
            )
        };
        if r == 0 {
            Ok(())
        } else {
            Err(format!("vnc_shim_connect failed with code {r}"))
        }
    }

    pub fn disconnect(&self) -> bool {

        unsafe { vnc_shim_disconnect(self.inner) == 0 }
    }

    pub fn is_connected(&self) -> bool {

        unsafe { vnc_shim_is_connected(self.inner) != 0 }
    }

    pub fn send_pointer(&self, x: i32, y: i32, button_mask: i32) -> bool {

        unsafe { vnc_shim_send_pointer_event(self.inner, x, y, button_mask) == 0 }
    }

    pub fn send_key(&self, keysym: u32, down: bool) -> bool {

        unsafe { vnc_shim_send_key_event(self.inner, keysym, down as i32) == 0 }
    }

    pub fn set_clipboard_text(&self, text: &str) -> bool {
        let Ok(c) = CString::new(text) else {
            return false;
        };

        unsafe { vnc_shim_set_clipboard_text(self.inner, c.as_ptr()) == 0 }
    }

    pub fn set_logging(&self, enable: bool) {

        unsafe { vnc_shim_set_logging(enable as i32) };
    }

    pub fn set_framebuffer_callback<F>(&mut self, cb: F)
    where
        F: FnMut(&[u8], u32, u32, u32, u32, u32, u32, u32) + Send + 'static,
    {
        self.callbacks
            .as_ref()
            .unwrap()
            .framebuffer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set(Box::new(cb));
    }

    pub fn set_clipboard_callback<F>(&mut self, cb: F)
    where
        F: FnMut(String) + Send + 'static,
    {
        self.callbacks
            .as_ref()
            .unwrap()
            .clipboard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set(Box::new(cb));
    }

    pub fn set_disconnect_callback<F>(&mut self, cb: F)
    where
        F: FnMut() + Send + 'static,
    {
        self.callbacks
            .as_ref()
            .unwrap()
            .disconnect
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set(Box::new(cb));
    }
}


unsafe extern "C" fn shim_framebuffer_trampoline(
    user: *mut c_void,
    data: *const u8,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    full_width: u32,
    full_height: u32,
    stride: u32,
) {
    if user.is_null() || data.is_null() {
        return;
    }
    let Some(len) = (stride as usize)
        .checked_mul(full_height as usize)
        .filter(|&n| n <= isize::MAX as usize)
    else {
        return;
    };


    let callbacks = unsafe { &*user.cast::<Callbacks>() };

    let slice = unsafe { std::slice::from_raw_parts(data, len) };
    invoke(&callbacks.framebuffer, |cb| {
        cb(slice, x, y, width, height, full_width, full_height, stride)
    });
}


unsafe extern "C" fn shim_clipboard_trampoline(user: *mut c_void, utf8: *const c_char) {
    if user.is_null() || utf8.is_null() {
        return;
    }

    let callbacks = unsafe { &*user.cast::<Callbacks>() };

    let s = unsafe { CStr::from_ptr(utf8) }
        .to_string_lossy()
        .into_owned();
    invoke(&callbacks.clipboard, |cb| cb(s));
}


unsafe extern "C" fn shim_disconnect_trampoline(user: *mut c_void) {
    if user.is_null() {
        return;
    }

    let callbacks = unsafe { &*user.cast::<Callbacks>() };
    invoke(&callbacks.disconnect, |cb| cb());
}

impl Drop for ShimClient {
    fn drop(&mut self) {

        let on_worker = unsafe { vnc_shim_on_worker(self.inner) != 0 };
        if on_worker {
            let inner = self.inner as usize;
            let callbacks = Box::into_raw(self.callbacks.take().unwrap()) as usize;
            let result = std::thread::Builder::new()
                .name("vnc-cleanup".into())
                .spawn(move || {


                    unsafe { vnc_shim_destroy(inner as *mut vnc_shim_client) };

                    drop(unsafe { Box::from_raw(callbacks as *mut Callbacks) });
                });
            if let Err(err) = result {


                eprintln!("cannot start VNC cleanup thread: {err}");
            }
        } else {

            unsafe { vnc_shim_destroy(self.inner) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{mpsc, Arc};
    use std::time::Duration;

    #[test]
    fn replacement_during_callback_is_not_overwritten() {
        let slot = Arc::new(Mutex::new(Slot::<DisconnectCallback>::default()));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        slot.lock().unwrap().set(Box::new(move || {
            entered_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        }));
        let running = slot.clone();
        let thread = std::thread::spawn(move || invoke(&running, |cb| cb()));
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let (called_tx, called_rx) = mpsc::channel();
        slot.lock().unwrap().set(Box::new(move || {
            let _ = called_tx.send(());
        }));
        release_tx.send(()).unwrap();
        thread.join().unwrap();
        invoke(&slot, |cb| cb());
        called_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    }
}
