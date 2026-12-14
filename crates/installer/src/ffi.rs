pub(crate) fn effective_user_is_root() -> bool {

    unsafe { libc::geteuid() == 0 }
}
