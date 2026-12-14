
use std::{ffi::CString, os::unix::ffi::OsStrExt, path::Path};

fn module_path(value: &std::ffi::OsStr) -> Result<CString, String> {
    let root = Path::new(value);
    if !root.is_absolute() || !root.join("gensec").is_dir() {
        return Err(format!("invalid module directory: {}", root.display()));
    }
    CString::new(value.as_bytes()).map_err(|_| "module path contains a NUL byte".into())
}

pub fn configure_appimage() -> Result<(), String> {
    let Some(root) = std::env::var_os("BROSSH_SAMBA_MODULE_DIR") else { return Ok(()) };
    let root = module_path(&root)?;


    unsafe {
        type Setter = unsafe extern "C" fn(*const nix::libc::c_char) -> *const nix::libc::c_char;
        let symbol = nix::libc::dlsym(nix::libc::RTLD_DEFAULT, b"set_dyn_MODULESDIR\0".as_ptr().cast());
        if symbol.is_null() { return Err("Samba does not export set_dyn_MODULESDIR".into()); }
        let setter: Setter = std::mem::transmute(symbol);
        if setter(root.as_ptr()).is_null() { return Err("Samba rejected its module directory".into()); }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_missing_and_relative_module_roots() {
        assert!(module_path(std::ffi::OsStr::new("relative")).is_err());
        let root = tempfile::tempdir().unwrap();
        assert!(module_path(root.path().as_os_str()).is_err());
        std::fs::create_dir(root.path().join("gensec")).unwrap();
        assert!(module_path(root.path().as_os_str()).is_ok());
    }
}
