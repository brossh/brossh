use std::io;

#[cfg(unix)]
pub(crate) struct Input {
    fd: InputFd,
    flags: libc::c_int,
    original: Option<libc::termios>,
    pub(crate) terminal: bool,
}

#[cfg(unix)]
enum InputFd {
    Poll(tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>),
    Direct(std::os::fd::OwnedFd),
}

#[cfg(unix)]
impl Input {
    pub(crate) fn new() -> io::Result<Self> {
        use std::io::IsTerminal;
        use std::os::fd::FromRawFd;
        let terminal = io::stdin().is_terminal();

        let flags = unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }

        let copy = unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_DUPFD_CLOEXEC, 3) };
        if copy < 0 {
            return Err(io::Error::last_os_error());
        }

        let copy = unsafe { std::os::fd::OwnedFd::from_raw_fd(copy) };

        let fd = match unsafe { tokio::io::unix::AsyncFd::register(copy) } {
            Ok(fd) => InputFd::Poll(fd),
            Err(error) => {
                let (fd, error) = error.into_parts();
                if error.raw_os_error() == Some(libc::EPERM) {
                    InputFd::Direct(fd)
                } else {
                    return Err(error);
                }
            }
        };
        let original = if terminal {

            let mut state = unsafe { std::mem::zeroed::<libc::termios>() };

            if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut state) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut raw = state;

            unsafe {
                libc::cfmakeraw(&mut raw);
            }

            if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Some(state)
        } else {
            None
        };

        if unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            if let Some(state) = &original {

                unsafe {
                    libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, state);
                }
            }
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd,
            flags,
            original,
            terminal,
        })
    }

    pub(crate) async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        use std::os::fd::AsRawFd;
        let InputFd::Poll(fd) = &self.fd else {
            let InputFd::Direct(fd) = &self.fd else {
                unreachable!()
            };

            let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            return if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            };
        };
        loop {
            let mut ready = fd.readable().await?;
            match ready.try_io(|fd| {

                let n = unsafe {
                    libc::read(fd.get_ref().as_raw_fd(), buf.as_mut_ptr().cast(), buf.len())
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(result) => return result,
                Err(_) => continue,
            }
        }
    }
}

#[cfg(unix)]
impl Drop for Input {
    fn drop(&mut self) {

        unsafe {
            libc::fcntl(libc::STDIN_FILENO, libc::F_SETFL, self.flags);
            if let Some(state) = &self.original {
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, state);
            }
        }
    }
}
