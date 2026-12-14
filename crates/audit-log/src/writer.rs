
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};
pub struct Writer {
    path: PathBuf,
    file: Option<File>,
    size: u64,
    cap: u64,
    backups: usize,
}
fn backup(path: &Path, n: usize) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(format!(".{n}"));
    p.into()
}
fn open(path: &Path) -> io::Result<File> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err(io::Error::other("Log must be a regular file"));
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}
impl Writer {
    pub fn open(path: &Path, cap: u64, backups: usize) -> io::Result<Self> {
        if cap == 0 {
            return Err(io::Error::other("Invalid log cap"));
        }
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("Invalid log path"))?;
        fs::create_dir_all(parent)?;
        let file = open(path)?;
        let size = file.metadata()?.len();
        Ok(Self {
            path: path.to_owned(),
            file: Some(file),
            size,
            cap,
            backups,
        })
    }
    pub fn write(&mut self, line: &str) -> io::Result<()> {
        let mut bytes = line.as_bytes().to_vec();
        bytes.push(b'\n');
        if bytes.len() as u64 > self.cap {
            return Err(io::Error::other("Oversized diagnostic event"));
        }
        if self.size + bytes.len() as u64 > self.cap {
            drop(self.file.take());
            for i in (1..=self.backups).rev() {
                let from = if i == 1 {
                    self.path.clone()
                } else {
                    backup(&self.path, i - 1)
                };
                let to = backup(&self.path, i);
                match fs::rename(from, to) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
            self.file = Some(open(&self.path)?);
            self.size = 0;
        }
        let count = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("Writer unavailable"))?
            .write(&bytes)?;
        if count != bytes.len() {
            return Err(io::Error::other("Partial diagnostic write"));
        }
        self.size += count as u64;
        Ok(())
    }
}
