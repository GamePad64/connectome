//! IPC transport abstraction (plan 6 Task 2): unix domain socket or
//! Windows named pipe — identical u32-BE-framed request/response bytes on
//! both (the framing lives with the caller; this module only connects).
//!
//! v1 windows note: the pipe is byte-mode; ACL hardening is a v2 item,
//! documented in platforms.md.

use std::io;
use std::path::Path;

/// Platform IPC path default: unix = `$base/connectomed.sock`; windows =
/// `\\.\pipe\connectomed` (the `base` argument is ignored on windows).
pub fn default_socket_path(base: &Path) -> String {
    #[cfg(unix)]
    {
        base.join("connectomed.sock").to_string_lossy().into_owned()
    }
    #[cfg(windows)]
    {
        let _ = base;
        r"\\.\pipe\connectomed".to_string()
    }
}

/// Server-side stream after accept. Both platforms: Read + Write.
pub enum IpcStream {
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
    #[cfg(windows)]
    Windows(std::fs::File), // pipe handle opened as a read/write file
}

impl io::Read for IpcStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            IpcStream::Unix(s) => s.read(buf),
            #[cfg(windows)]
            IpcStream::Windows(f) => f.read(buf),
        }
    }
}

impl io::Write for IpcStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            IpcStream::Unix(s) => s.write(buf),
            #[cfg(windows)]
            IpcStream::Windows(f) => f.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            IpcStream::Unix(s) => s.flush(),
            #[cfg(windows)]
            IpcStream::Windows(f) => f.flush(),
        }
    }
}

/// Bind the platform listener.
pub fn bind(base: &Path) -> io::Result<Server> {
    #[cfg(unix)]
    {
        let path = default_socket_path(base);
        let _ = std::fs::remove_file(&path); // stale socket from a crash
        let listener = std::os::unix::net::UnixListener::bind(&path)?;
        Ok(Server::Unix(listener))
    }
    #[cfg(windows)]
    {
        let _ = base;
        Ok(Server::WindowsPipe)
    }
}

/// The platform listener.
pub enum Server {
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixListener),
    #[cfg(windows)]
    WindowsPipe,
}

impl Server {
    /// Accept one client connection (blocking).
    pub fn accept(&self) -> io::Result<IpcStream> {
        match self {
            #[cfg(unix)]
            Server::Unix(l) => l.accept().map(|(s, _)| IpcStream::Unix(s)),
            #[cfg(windows)]
            Server::WindowsPipe => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "windows pipe accept lands with the windows packaging task (platforms.md)",
            )),
        }
    }
}

/// Client-side connect (connectomectl).
pub fn connect(base: &Path) -> io::Result<IpcStream> {
    #[cfg(unix)]
    {
        let path = default_socket_path(base);
        Ok(IpcStream::Unix(std::os::unix::net::UnixStream::connect(
            path,
        )?))
    }
    #[cfg(windows)]
    {
        let name = default_socket_path(base);
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(name)?;
        Ok(IpcStream::Windows(f))
    }
}
