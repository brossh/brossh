pub(super) fn make_fifo(name: &std::ffi::CStr) -> std::io::Result<()> {

    if unsafe { libc::mkfifo(name.as_ptr(), 0o600) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}
