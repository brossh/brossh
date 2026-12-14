use std::cell::Cell;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_void};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};

mod bindings {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

use bindings::{
    rdp_shim_client, rdp_shim_connect, rdp_shim_create, rdp_shim_destroy, rdp_shim_disconnect,
    rdp_shim_is_connected, rdp_shim_send_keyboard_event, rdp_shim_send_mouse_event,
    rdp_shim_send_unicode, rdp_shim_set_cert_verifier, rdp_shim_set_clipboard_callback,
    rdp_shim_set_clipboard_text, rdp_shim_set_framebuffer_callback,
};

pub type FramebufferCallback = dyn FnMut(&[u8], u32, u32, u32, u32, u32, u32, u32) + Send + 'static;
pub type ClipboardCallback = dyn FnMut(String) + Send + 'static;
pub type CertVerifier = dyn FnMut(&str, u16, &str, u32) -> bool + Send + 'static;

struct CallbackSlot<T: ?Sized> {
    state: Mutex<CallbackState<T>>,
}

struct CallbackState<T: ?Sized> {
    callback: Option<Box<T>>,
    in_flight: bool,
    revision: u64,
}

impl<T: ?Sized> Default for CallbackSlot<T> {
    fn default() -> Self {
        Self {
            state: Mutex::new(CallbackState {
                callback: None,
                in_flight: false,
                revision: 0,
            }),
        }
    }
}

impl<T: ?Sized> CallbackSlot<T> {
    fn set(&self, callback: Box<T>) {
        let old = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.revision = state.revision.wrapping_add(1);
            state.callback.replace(callback)
        };
        drop(old);
    }


    fn call<R>(&self, invoke: impl FnOnce(&mut T) -> R) -> Option<Result<R, ()>> {
        let (mut callback, revision) = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.in_flight {
                return Some(Err(()));
            }
            let callback = state.callback.take()?;
            state.in_flight = true;
            (callback, state.revision)
        };
        let result = catch_unwind(AssertUnwindSafe(|| invoke(&mut callback))).map_err(|_| ());
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.in_flight = false;
            if state.revision == revision {
                state.callback = Some(callback);
            }
        }
        Some(result)
    }
}

thread_local! { static CALLBACK_DEPTH: Cell<usize> = const { Cell::new(0) }; }

struct CallbackGuard;
impl CallbackGuard {
    fn enter() -> Self {
        CALLBACK_DEPTH.with(|depth| depth.set(depth.get() + 1));
        Self
    }
}
impl Drop for CallbackGuard {
    fn drop(&mut self) {
        CALLBACK_DEPTH.with(|depth| depth.set(depth.get() - 1));
    }
}

#[derive(Default)]
struct Callbacks {
    framebuffer: CallbackSlot<FramebufferCallback>,
    clipboard: CallbackSlot<ClipboardCallback>,
    cert: CallbackSlot<CertVerifier>,
}

pub struct RdpClient {
    inner: *mut rdp_shim_client,
    callbacks: Option<Arc<Callbacks>>,
}



unsafe impl Send for RdpClient {}

impl RdpClient {
    pub fn new() -> Option<Self> {

        let inner = unsafe { rdp_shim_create() };
        if inner.is_null() {
            return None;
        }
        let callbacks = Arc::<Callbacks>::default();
        let user = Arc::as_ptr(&callbacks).cast_mut().cast::<c_void>();


        unsafe {
            rdp_shim_set_framebuffer_callback(inner, Some(shim_framebuffer_trampoline), user);
            rdp_shim_set_clipboard_callback(inner, Some(shim_clipboard_trampoline), user);
            rdp_shim_set_cert_verifier(inner, Some(shim_cert_trampoline), user);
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
        username: &str,
        password: &str,
        width: u32,
        height: u32,
    ) -> Result<(), String> {
        let host = CString::new(host).map_err(|e| e.to_string())?;
        let username = CString::new(username).map_err(|e| e.to_string())?;
        let password = CString::new(password).map_err(|e| e.to_string())?;

        let r = unsafe {
            rdp_shim_connect(
                self.inner,
                host.as_ptr(),
                port,
                username.as_ptr(),
                password.as_ptr(),
                width,
                height,
            )
        };
        if r == 0 {
            Ok(())
        } else {
            Err(format!("rdp_shim_connect failed with code {r}"))
        }
    }

    pub fn disconnect(&self) -> bool {
        if CALLBACK_DEPTH.with(|depth| depth.get() != 0) {
            return false;
        }

        unsafe { rdp_shim_disconnect(self.inner) == 0 }
    }

    pub fn is_connected(&self) -> bool {

        unsafe { rdp_shim_is_connected(self.inner) != 0 }
    }

    pub fn send_mouse(&self, flags: u16, x: u16, y: u16) -> bool {

        unsafe { rdp_shim_send_mouse_event(self.inner, flags, x, y) == 0 }
    }

    pub fn send_key(&self, flags: u16, scancode: u8) -> bool {

        unsafe { rdp_shim_send_keyboard_event(self.inner, flags, scancode) == 0 }
    }

    pub fn send_unicode(&self, code: u16) -> bool {

        unsafe { rdp_shim_send_unicode(self.inner, code) == 0 }
    }

    pub fn set_framebuffer_callback<F>(&mut self, cb: F)
    where
        F: FnMut(&[u8], u32, u32, u32, u32, u32, u32, u32) + Send + 'static,
    {
        if let Some(callbacks) = &self.callbacks {
            callbacks.framebuffer.set(Box::new(cb));
        }
    }

    pub fn set_clipboard_callback<F>(&mut self, cb: F)
    where
        F: FnMut(String) + Send + 'static,
    {
        if let Some(callbacks) = &self.callbacks {
            callbacks.clipboard.set(Box::new(cb));
        }
    }

    pub fn set_clipboard_text(&self, text: &str) -> bool {
        let Ok(c) = CString::new(text) else {
            return false;
        };

        unsafe { rdp_shim_set_clipboard_text(self.inner, c.as_ptr()) == 0 }
    }

    pub fn set_cert_verifier<F>(&mut self, cb: F)
    where
        F: FnMut(&str, u16, &str, u32) -> bool + Send + 'static,
    {
        if let Some(callbacks) = &self.callbacks {
            callbacks.cert.set(Box::new(cb));
        }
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
    let Some(len) = (stride as usize).checked_mul(full_height as usize) else {
        return;
    };
    if len > isize::MAX as usize {
        return;
    }


    let callbacks = unsafe {
        Arc::increment_strong_count(user.cast::<Callbacks>());
        Arc::from_raw(user.cast::<Callbacks>())
    };


    let slice = unsafe { std::slice::from_raw_parts(data, len) };
    let _guard = CallbackGuard::enter();
    let _ = catch_unwind(AssertUnwindSafe(move || {
        let _ = callbacks
            .framebuffer
            .call(|cb| cb(slice, x, y, width, height, full_width, full_height, stride));
    }));
}


unsafe extern "C" fn shim_clipboard_trampoline(user: *mut c_void, utf8: *const c_char) {
    if user.is_null() || utf8.is_null() {
        return;
    }

    let callbacks = unsafe {
        Arc::increment_strong_count(user.cast::<Callbacks>());
        Arc::from_raw(user.cast::<Callbacks>())
    };

    let s = unsafe { CStr::from_ptr(utf8) }
        .to_string_lossy()
        .into_owned();
    let _guard = CallbackGuard::enter();
    let _ = catch_unwind(AssertUnwindSafe(move || {
        let _ = callbacks.clipboard.call(|cb| cb(s));
    }));
}


unsafe extern "C" fn shim_cert_trampoline(
    user: *mut c_void,
    hostname: *const c_char,
    port: u16,
    fingerprint: *const c_char,
    flags: u32,
) -> std::os::raw::c_int {
    if user.is_null() || hostname.is_null() || fingerprint.is_null() {
        return 0;
    }

    let callbacks = unsafe {
        Arc::increment_strong_count(user.cast::<Callbacks>());
        Arc::from_raw(user.cast::<Callbacks>())
    };

    let host = unsafe { CStr::from_ptr(hostname) }.to_string_lossy();

    let fp = unsafe { CStr::from_ptr(fingerprint) }.to_string_lossy();
    let _guard = CallbackGuard::enter();
    catch_unwind(AssertUnwindSafe(move || {
        callbacks
            .cert
            .call(|cb| cb(&host, port, &fp, flags))
            .unwrap_or(Ok(false))
            .unwrap_or(false)
    }))
    .unwrap_or(false) as i32
}

fn defer_destroy(
    inner: *mut rdp_shim_client,
    callbacks: Arc<Callbacks>,
    spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> std::io::Result<()>,
) {
    let callbacks = Arc::into_raw(callbacks) as usize;
    let inner = inner as usize;


    let _ = spawn(Box::new(move || {


        unsafe {
            rdp_shim_destroy(inner as *mut rdp_shim_client);
            drop(Arc::from_raw(callbacks as *const Callbacks));
        }
    }));
}

impl Drop for RdpClient {
    fn drop(&mut self) {
        if CALLBACK_DEPTH.with(|depth| depth.get() != 0) {
            if let Some(callbacks) = self.callbacks.take() {
                defer_destroy(self.inner, callbacks, |task| {
                    std::thread::Builder::new()
                        .name("rdp-cleanup".into())
                        .spawn(task)
                        .map(|_| ())
                });
            }
        } else {


            unsafe { rdp_shim_destroy(self.inner) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn create_and_destroy_client() {
        let client = RdpClient::new().expect("client allocation");
        assert!(!client.is_connected());
        drop(client);
    }

    #[test]
    fn disconnect_joins_a_failed_connection_and_rejects_duplicate_start() {
        let client = RdpClient::new().expect("client allocation");
        client.connect("127.0.0.1", 1, "", "", 640, 480).unwrap();
        assert!(client.connect("127.0.0.1", 1, "", "", 640, 480).is_err());
        assert!(client.disconnect());
        assert!(!client.is_connected());
        assert!(client.disconnect());
    }

    #[test]
    fn replacing_a_callback_during_in_flight_invocation() {
        let mut client = RdpClient::new().expect("client allocation");
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        client.set_framebuffer_callback(move |_, _, _, _, _, _, _, _| {
            entered_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        let user = (client.callbacks.as_deref().unwrap() as *const Callbacks) as usize;
        let callback = std::thread::spawn(move || {
            let pixel = [0u8; 4];


            unsafe {
                shim_framebuffer_trampoline(
                    user as *mut c_void,
                    pixel.as_ptr(),
                    0,
                    0,
                    1,
                    1,
                    1,
                    1,
                    4,
                );
            }
        });
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let (started_tx, started_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let replacement = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            client.set_framebuffer_callback(|_, _, _, _, _, _, _, _| {});
            done_tx.send(()).unwrap();
            client
        });
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        release_tx.send(()).unwrap();
        callback.join().unwrap();
        drop(replacement.join().unwrap());
    }

    #[test]
    fn certificate_callback_panic_rejects_the_certificate() {
        let mut client = RdpClient::new().expect("client allocation");
        client.set_cert_verifier(|_, _, _, _| panic!("verifier failed"));
        let host = CString::new("host").unwrap();
        let fingerprint = CString::new("fingerprint").unwrap();

        let result = unsafe {
            shim_cert_trampoline(
                (client.callbacks.as_deref().unwrap() as *const Callbacks)
                    .cast_mut()
                    .cast(),
                host.as_ptr(),
                3389,
                fingerprint.as_ptr(),
                0,
            )
        };
        assert_eq!(result, 0);
    }

    #[test]
    fn no_certificate_verifier_rejects_the_certificate() {
        let client = RdpClient::new().unwrap();
        let host = CString::new("host").unwrap();
        let fingerprint = CString::new("fingerprint").unwrap();

        assert_eq!(
            unsafe {
                shim_cert_trampoline(
                    Arc::as_ptr(client.callbacks.as_ref().unwrap())
                        .cast_mut()
                        .cast(),
                    host.as_ptr(),
                    3389,
                    fingerprint.as_ptr(),
                    0,
                )
            },
            0
        );
    }

    #[test]
    fn fingerprint_uses_the_der_leaf_and_rejects_invalid_pem() {
        let cert = include_bytes!("../tests/fixtures/certificate.pem");
        let mut chain = cert.to_vec();
        chain.extend_from_slice(cert);
        let mut output = [0 as c_char; 65];

        assert_eq!(
            unsafe {
                bindings::rdp_shim_x509_fingerprint(
                    chain.as_ptr(),
                    chain.len(),
                    output.as_mut_ptr(),
                    output.len(),
                )
            },
            0
        );

        let fingerprint = unsafe { CStr::from_ptr(output.as_ptr()) }.to_str().unwrap();
        assert_eq!(
            fingerprint,
            "1d23ede49b07d9c3ec9f0b64e6549d7c1799980201673b758f583c475509b6df"
        );
        let invalid = b"not a PEM certificate";

        assert_ne!(
            unsafe {
                bindings::rdp_shim_x509_fingerprint(
                    invalid.as_ptr(),
                    invalid.len(),
                    output.as_mut_ptr(),
                    output.len(),
                )
            },
            0
        );
        chain.extend_from_slice(invalid);

        assert_ne!(
            unsafe {
                bindings::rdp_shim_x509_fingerprint(
                    chain.as_ptr(),
                    chain.len(),
                    output.as_mut_ptr(),
                    output.len(),
                )
            },
            0
        );

        assert_ne!(
            unsafe {
                bindings::rdp_shim_x509_fingerprint(
                    cert.as_ptr(),
                    cert.len(),
                    output.as_mut_ptr(),
                    64,
                )
            },
            0
        );
    }

    #[test]
    fn callback_can_drop_its_own_client() {
        let mut client = RdpClient::new().expect("client allocation");
        let owner = Arc::new(Mutex::new(None::<RdpClient>));
        let callback_owner = owner.clone();
        let (done_tx, done_rx) = mpsc::channel();
        client.set_clipboard_callback(move |_| {
            drop(callback_owner.lock().unwrap().take());
            done_tx.send(()).unwrap();
        });
        let user = Arc::as_ptr(client.callbacks.as_ref().unwrap()) as usize;
        *owner.lock().unwrap() = Some(client);
        let callback = std::thread::spawn(move || {
            let text = CString::new("text").unwrap();


            unsafe { shim_clipboard_trampoline(user as *mut c_void, text.as_ptr()) };
        });
        done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        callback.join().unwrap();
        assert!(owner.lock().unwrap().is_none());
    }

    #[test]
    fn recursive_callback_is_not_called_twice() {
        let mut client = RdpClient::new().expect("client allocation");
        let user = Arc::as_ptr(client.callbacks.as_ref().unwrap()) as usize;
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let callback_calls = calls.clone();
        client.set_clipboard_callback(move |_| {
            callback_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let text = CString::new("nested").unwrap();

            unsafe { shim_clipboard_trampoline(user as *mut c_void, text.as_ptr()) };
        });
        let text = CString::new("outer").unwrap();

        unsafe { shim_clipboard_trampoline(user as *mut c_void, text.as_ptr()) };
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn recursive_certificate_verification_fails_closed() {
        let mut client = RdpClient::new().unwrap();
        let user = Arc::as_ptr(client.callbacks.as_ref().unwrap()) as usize;
        client.set_cert_verifier(move |_, _, _, _| {
            let host = CString::new("host").unwrap();
            let fingerprint = CString::new("fingerprint").unwrap();

            unsafe {
                shim_cert_trampoline(
                    user as *mut c_void,
                    host.as_ptr(),
                    3389,
                    fingerprint.as_ptr(),
                    0,
                ) == 1
            }
        });
        let host = CString::new("host").unwrap();
        let fingerprint = CString::new("fingerprint").unwrap();

        assert_eq!(
            unsafe {
                shim_cert_trampoline(
                    user as *mut c_void,
                    host.as_ptr(),
                    3389,
                    fingerprint.as_ptr(),
                    0,
                )
            },
            0
        );
    }

    #[test]
    fn callback_slot_recovers_after_mutex_poison() {
        let callbacks = Arc::new(Callbacks::default());
        let other = callbacks.clone();
        let _ = std::thread::spawn(move || {
            let _guard = other.cert.state.lock().unwrap();
            panic!("poison callback mutex");
        })
        .join();
        callbacks.cert.set(Box::new(|_, _, _, _| false));
        assert!(matches!(
            callbacks.cert.call(|cb| cb("host", 3389, "fp", 0)),
            Some(Ok(false))
        ));
    }

    #[test]
    fn failed_cleanup_spawn_keeps_callback_context_alive() {
        let callbacks = Arc::new(Callbacks::default());
        let weak = Arc::downgrade(&callbacks);
        let raw = Arc::as_ptr(&callbacks);
        defer_destroy(std::ptr::null_mut(), callbacks, |_task| {
            Err(std::io::Error::other("simulated thread spawn failure"))
        });
        assert!(weak.upgrade().is_some());


        unsafe { drop(Arc::from_raw(raw)) };
        assert!(weak.upgrade().is_none());
    }
}
