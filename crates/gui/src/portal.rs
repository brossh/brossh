




use std::collections::HashMap;
use std::os::fd::AsFd;
use std::path::Path;
use std::time::Duration;

use zbus::zvariant::{Fd, Value};



pub fn open_file_options(writable: bool) -> HashMap<&'static str, Value<'static>> {
    HashMap::from([
        ("ask", Value::from(true)),
        ("writable", Value::from(writable)),
    ])
}

pub async fn open_with(path: &Path, writable: bool) -> Result<(), String> {
    let file = audit::observe(
        audit::observe(
            std::fs::File::options()
                .read(true)
                .write(writable)
                .open(path)
                .map_err(|e| format!("{}: {e}", path.display())),
            "gui",
            "open_with",
            file!(),
            line!(),
        ),
        "gui",
        "open_with",
        file!(),
        line!(),
    )?;
    let fail =
        |e: String| format!("could not ask the desktop portal to choose an application: {e}");
    let connection = audit::observe(
        audit::observe(
            audit::observe(
                audit::observe(
                    tokio::time::timeout(Duration::from_secs(2), zbus::Connection::session())
                        .await
                        .map_err(|_| fail("timed out connecting to the session bus".into())),
                    "gui",
                    "open_with",
                    file!(),
                    line!(),
                ),
                "gui",
                "open_with",
                file!(),
                line!(),
            )?
            .map_err(|e| fail(e.to_string())),
            "gui",
            "open_with",
            file!(),
            line!(),
        ),
        "gui",
        "open_with",
        file!(),
        line!(),
    )?;
    let proxy = audit::observe(
        audit::observe(
            zbus::Proxy::new(
                &connection,
                "org.freedesktop.portal.Desktop",
                "/org/freedesktop/portal/desktop",
                "org.freedesktop.portal.OpenURI",
            )
            .await
            .map_err(|e| fail(e.to_string())),
            "gui",
            "open_with",
            file!(),
            line!(),
        ),
        "gui",
        "open_with",
        file!(),
        line!(),
    )?;
    let body = ("", Fd::from(file.as_fd()), open_file_options(writable));
    let call = proxy.call_method("OpenFile", &body);
    audit::observe(
        audit::observe(
            audit::observe(
                audit::observe(
                    tokio::time::timeout(Duration::from_secs(5), call)
                        .await
                        .map_err(|_| fail("the portal did not answer".into())),
                    "gui",
                    "open_with",
                    file!(),
                    line!(),
                ),
                "gui",
                "open_with",
                file!(),
                line!(),
            )?
            .map(|_| ())
            .map_err(|e| fail(e.to_string())),
            "gui",
            "open_with",
            file!(),
            line!(),
        ),
        "gui",
        "open_with",
        file!(),
        line!(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_always_ask_and_only_edit_is_writable() {
        for writable in [false, true] {
            let o = open_file_options(writable);
            assert_eq!(o["ask"], Value::from(true));
            assert_eq!(o["writable"], Value::from(writable));
        }
    }
}
