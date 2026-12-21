//! The TAP device the slow path sends translated packets through.
//!
//! It is not persistent: the kernel removes it when the daemon exits,
//! however it exits.

use std::{
    fs::{File, OpenOptions},
    io::{self, Write as _},
    os::{fd::AsRawFd as _, unix::fs::OpenOptionsExt as _},
};

use anyhow::{Context, Result, ensure};

const TUN_DEVICE: &str = "/dev/net/tun";

pub struct Tap {
    file: File,
}

impl Tap {
    /// Creates the device `name` (down, without addresses).
    pub fn create(name: &str) -> Result<Self> {
        ensure!(name.len() < libc::IFNAMSIZ, "interface name {name:?} is too long");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(TUN_DEVICE)
            .with_context(|| format!("opening {TUN_DEVICE} (is the tun module loaded?)"))?;
        // SAFETY: all-zero is a valid `ifreq`.
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        for (target, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
            *target = byte as libc::c_char;
        }
        request.ifr_ifru.ifru_flags = (libc::IFF_TAP | libc::IFF_NO_PI) as libc::c_short;
        // SAFETY: TUNSETIFF reads and writes an `ifreq`, which outlives the call.
        let result = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request) };
        if result < 0 {
            return Err(io::Error::last_os_error()).with_context(|| format!("creating TAP device {name}"));
        }
        Ok(Self { file })
    }

    /// A stand-in whose frames go to `file`, for tests of what is sent.
    #[cfg(test)]
    pub fn to(file: File) -> Self {
        Self { file }
    }

    /// Sends one Ethernet frame into the kernel, as if received on the device.
    pub fn send(&self, frame: &[u8]) -> io::Result<()> {
        let written = (&self.file).write(frame)?;
        if written == frame.len() { Ok(()) } else { Err(io::Error::from(io::ErrorKind::WriteZero)) }
    }
}

#[cfg(test)]
mod tests {
    use std::os::{fd::OwnedFd, unix::net::UnixDatagram};

    use super::*;

    #[test]
    fn refuses_a_name_the_kernel_would_truncate() {
        // Checked before the device file is opened: another interface's
        // name could be what remains.
        let error = Tap::create("xlat464-slowpath").err().expect("sixteen bytes do not fit");
        assert!(error.to_string().contains("too long"), "{error}");
    }

    #[test]
    fn sends_whole_frames_or_reports_it() {
        let (ours, theirs) = UnixDatagram::pair().unwrap();
        let tap = Tap::to(File::from(OwnedFd::from(ours)));
        tap.send(&[1, 2, 3]).unwrap();
        let mut frame = [0; 16];
        assert_eq!(theirs.recv(&mut frame).unwrap(), 3);
        assert_eq!(frame[..3], [1, 2, 3]);
        drop(theirs);
        assert!(tap.send(&[1, 2, 3]).is_err());
    }
}
