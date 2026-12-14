// SPDX-License-Identifier: GPL-3.0-or-later
//! Reads an adapter's settings from the kernel's Bluetooth management
//! interface (`doc/mgmt-api.txt` in BlueZ): "Read Controller Information"
//! is allowed on an unprivileged control socket. Used to tell whether
//! BR/EDR is on before pairing (docs/linux-bluetooth.md).
//!
//! The only unsafe code in nutus: raw socket calls with no safe wrapper in
//! the standard library. Each call checks its result; the descriptor is
//! owned by an `OwnedFd` from creation, so it is closed on every path.
#![allow(unsafe_code)]

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

const BTPROTO_HCI: libc::c_int = 1;
const HCI_DEV_NONE: u16 = 0xffff;
const HCI_CHANNEL_CONTROL: u16 = 3;

const OP_READ_INFO: u16 = 0x0004;
const EV_CMD_COMPLETE: u16 = 0x0001;
const EV_CMD_STATUS: u16 = 0x0002;

const SETTING_POWERED: u32 = 1 << 0;
const SETTING_BREDR: u32 = 1 << 7;
const SETTING_LE: u32 = 1 << 9;

/// `struct sockaddr_hci` (`<bluetooth/hci.h>`).
#[repr(C)]
struct SockaddrHci {
    family: libc::sa_family_t,
    dev: u16,
    channel: u16,
}

/// An adapter's current settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    pub powered: bool,
    /// Classic Bluetooth (BR/EDR) enabled.
    pub bredr: bool,
    pub le: bool,
}

/// The adapter index of `hci<N>`.
pub fn index(hci: &str) -> Option<u16> {
    hci.strip_prefix("hci")?.parse().ok()
}

/// Reads the current settings of adapter `index`, waiting at most `timeout`.
pub fn read_settings(index: u16, timeout: Duration) -> io::Result<Settings> {
    let fd = control_socket()?;
    // Header: opcode, controller index, parameter length (little endian).
    let mut cmd = [0u8; 6];
    cmd[..2].copy_from_slice(&OP_READ_INFO.to_le_bytes());
    cmd[2..4].copy_from_slice(&index.to_le_bytes());
    // SAFETY: `cmd` is a live buffer of `cmd.len()` bytes; `fd` is open.
    let n = unsafe { libc::write(fd.as_raw_fd(), cmd.as_ptr().cast(), cmd.len()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 1024];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "no reply from the kernel",
            ));
        }
        let mut pfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = libc::c_int::try_from(left.as_millis())
            .unwrap_or(libc::c_int::MAX)
            .max(1);
        // SAFETY: one valid `pollfd`, count 1.
        let r = unsafe { libc::poll(&raw mut pfd, 1, ms) };
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if r == 0 {
            continue;
        }
        // SAFETY: `buf` is a live buffer of `buf.len()` bytes; `fd` is open.
        let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let len = usize::try_from(n).unwrap_or(0);
        if let Some(r) = parse_reply(&buf[..len], index) {
            return r;
        }
    }
}

/// A control-channel socket, not bound to any adapter.
fn control_socket() -> io::Result<OwnedFd> {
    // SAFETY: plain socket(2) call; the result is checked before use.
    let raw = unsafe {
        libc::socket(
            libc::AF_BLUETOOTH,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            BTPROTO_HCI,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a descriptor we just opened and own exclusively.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let addr = SockaddrHci {
        family: libc::sa_family_t::try_from(libc::AF_BLUETOOTH).unwrap_or_default(),
        dev: HCI_DEV_NONE,
        channel: HCI_CHANNEL_CONTROL,
    };
    let len = libc::socklen_t::try_from(std::mem::size_of::<SockaddrHci>()).unwrap_or_default();
    // SAFETY: `addr` is a valid `sockaddr_hci` of `len` bytes for the call.
    let r = unsafe { libc::bind(fd.as_raw_fd(), (&raw const addr).cast(), len) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// The reply to Read Controller Information for `index`, if `packet` is it;
/// other events on the control channel give `None`.
fn parse_reply(packet: &[u8], index: u16) -> Option<io::Result<Settings>> {
    let u16_at = |i: usize| Some(u16::from_le_bytes(packet.get(i..i + 2)?.try_into().ok()?));
    let event = u16_at(0)?;
    if u16_at(2)? != index || u16_at(6)? != OP_READ_INFO {
        return None;
    }
    let status = *packet.get(8)?;
    let fail = |what: &str| {
        Some(Err(io::Error::other(format!(
            "{what} (status {status:#04x})"
        ))))
    };
    match event {
        EV_CMD_STATUS => fail("the kernel refused Read Controller Information"),
        EV_CMD_COMPLETE if status != 0 => fail("Read Controller Information failed"),
        EV_CMD_COMPLETE => {
            // Parameters after opcode and status: address (6), version (1),
            // manufacturer (2), supported settings (4), current settings (4).
            let at = 9 + 6 + 1 + 2 + 4;
            let Some(b) = packet.get(at..at + 4) else {
                return Some(Err(io::Error::other(
                    "short Read Controller Information reply",
                )));
            };
            let current = u32::from_le_bytes(b.try_into().ok()?);
            Some(Ok(Settings {
                powered: current & SETTING_POWERED != 0,
                bredr: current & SETTING_BREDR != 0,
                le: current & SETTING_LE != 0,
            }))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(event: u16, index: u16, op: u16, status: u8, current: u32) -> Vec<u8> {
        let mut params = op.to_le_bytes().to_vec();
        params.push(status);
        params.extend_from_slice(&[0; 6 + 1 + 2]);
        params.extend_from_slice(&0xffff_u32.to_le_bytes());
        params.extend_from_slice(&current.to_le_bytes());
        params.extend_from_slice(&[0; 3 + 249 + 11]);
        let mut p = event.to_le_bytes().to_vec();
        p.extend_from_slice(&index.to_le_bytes());
        p.extend_from_slice(&u16::try_from(params.len()).unwrap().to_le_bytes());
        p.extend(params);
        p
    }

    #[test]
    fn parses_settings() {
        let on = reply(EV_CMD_COMPLETE, 0, OP_READ_INFO, 0, 0x0000_02c1);
        assert_eq!(
            parse_reply(&on, 0).unwrap().unwrap(),
            Settings {
                powered: true,
                bredr: true,
                le: true
            }
        );
        let le_only = reply(EV_CMD_COMPLETE, 0, OP_READ_INFO, 0, 0x0000_0241);
        assert!(!parse_reply(&le_only, 0).unwrap().unwrap().bredr);
    }

    #[test]
    fn ignores_other_packets_and_reports_failures() {
        assert!(parse_reply(&reply(EV_CMD_COMPLETE, 1, OP_READ_INFO, 0, 0x80), 0).is_none());
        assert!(parse_reply(&reply(EV_CMD_COMPLETE, 0, 0x0005, 0, 0x80), 0).is_none());
        assert!(parse_reply(&reply(0x0012, 0, OP_READ_INFO, 0, 0x80), 0).is_none());
        assert!(parse_reply(&[1, 0], 0).is_none());
        assert!(
            parse_reply(&reply(EV_CMD_STATUS, 0, OP_READ_INFO, 0x14, 0), 0)
                .unwrap()
                .is_err()
        );
        assert!(
            parse_reply(&reply(EV_CMD_COMPLETE, 0, OP_READ_INFO, 0x11, 0), 0)
                .unwrap()
                .is_err()
        );
        let mut short = reply(EV_CMD_COMPLETE, 0, OP_READ_INFO, 0, 0x80);
        short.truncate(20);
        assert!(parse_reply(&short, 0).unwrap().is_err());
    }

    /// Needs a Bluetooth adapter: `cargo test -p nutus -- --ignored mgmt`.
    #[test]
    #[ignore = "needs hci0"]
    fn reads_hci0() {
        let s = read_settings(0, Duration::from_secs(2)).unwrap();
        println!("{s:?}");
        assert!(s.le);
    }

    #[test]
    fn index_of() {
        assert_eq!(index("hci0"), Some(0));
        assert_eq!(index("hci12"), Some(12));
        assert_eq!(index("hcix"), None);
    }
}
