// SPDX-License-Identifier: GPL-3.0-or-later
//! A virtual HID device through Linux `/dev/uhid` (linux/uhid.h).
//!
//! Events are the packed `struct uhid_event`: a u32 type followed by the
//! request. They are written and read as bytes at the kernel's offsets, so
//! no unsafe code is needed. The device only ever has the FIDO report
//! descriptor: it can be a security key, never a keyboard.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;

use tokio::io::unix::AsyncFd;

use super::ctaphid::{Packet, REPORT};

const UHID_DESTROY: u32 = 1;
const UHID_START: u32 = 2;
const UHID_STOP: u32 = 3;
const UHID_OPEN: u32 = 4;
const UHID_CLOSE: u32 = 5;
const UHID_OUTPUT: u32 = 6;
const UHID_CREATE2: u32 = 11;
const UHID_INPUT2: u32 = 12;
/// sizeof(struct uhid_event): type and the largest request (create2).
const EVENT_SIZE: usize = 4 + 128 + 64 + 64 + 2 + 2 + 4 * 4 + 4096;
const BUS_USB: u16 = 0x03;
/// pid.codes test VID/PID.
const VENDOR: u32 = 0x1209;
const PRODUCT: u32 = 0x0001;

/// FIDO HID report descriptor: usage page 0xF1D0, 64-byte input and output.
pub const FIDO_REPORT_DESCRIPTOR: &[u8] = &[
    0x06, 0xd0, 0xf1, // Usage Page (FIDO Alliance)
    0x09, 0x01, // Usage (CTAPHID)
    0xa1, 0x01, // Collection (Application)
    0x09, 0x20, //   Usage (Input Report Data)
    0x15, 0x00, //   Logical Minimum (0)
    0x26, 0xff, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //   Report Size (8)
    0x95, 0x40, //   Report Count (64)
    0x81, 0x02, //   Input (Data, Var, Abs)
    0x09, 0x21, //   Usage (Output Report Data)
    0x15, 0x00, //   Logical Minimum (0)
    0x26, 0xff, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //   Report Size (8)
    0x95, 0x40, //   Report Count (64)
    0x91, 0x02, //   Output (Data, Var, Abs)
    0xc0, // End Collection
];

/// What the kernel told the device.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// A report written by an application (a CTAPHID packet).
    Output(Packet),
    Start,
    Stop,
    Open,
    Close,
    Other(u32),
}

/// The CREATE2 event for a FIDO device called `name`.
#[must_use]
pub fn create2(name: &str) -> Vec<u8> {
    let mut e = vec![0u8; EVENT_SIZE];
    e[..4].copy_from_slice(&UHID_CREATE2.to_ne_bytes());
    let mut o = 4;
    let n = name.as_bytes();
    e[o..o + n.len().min(127)].copy_from_slice(&n[..n.len().min(127)]);
    o += 128;
    let phys = b"nutus";
    e[o..o + phys.len()].copy_from_slice(phys);
    o += 64 + 64; // phys, uniq
    let rd = FIDO_REPORT_DESCRIPTOR;
    e[o..o + 2].copy_from_slice(&(rd.len() as u16).to_ne_bytes());
    e[o + 2..o + 4].copy_from_slice(&BUS_USB.to_ne_bytes());
    e[o + 4..o + 8].copy_from_slice(&VENDOR.to_ne_bytes());
    e[o + 8..o + 12].copy_from_slice(&PRODUCT.to_ne_bytes());
    // version, country: 0
    o += 4 + 4 * 4;
    e[o..o + rd.len()].copy_from_slice(rd);
    e
}

/// The INPUT2 event carrying one report to applications.
#[must_use]
pub fn input2(report: &Packet) -> Vec<u8> {
    let mut e = Vec::with_capacity(4 + 2 + REPORT);
    e.extend(UHID_INPUT2.to_ne_bytes());
    e.extend((REPORT as u16).to_ne_bytes());
    e.extend(report);
    e
}

/// Parses an event read from `/dev/uhid`.
#[must_use]
pub fn parse(buf: &[u8]) -> Option<Event> {
    let t = u32::from_ne_bytes(buf.get(..4)?.try_into().ok()?);
    Some(match t {
        UHID_START => Event::Start,
        UHID_STOP => Event::Stop,
        UHID_OPEN => Event::Open,
        UHID_CLOSE => Event::Close,
        UHID_OUTPUT => {
            // struct uhid_output_req { u8 data[4096]; u16 size; u8 rtype; }
            let size = usize::from(u16::from_ne_bytes(
                buf.get(4 + 4096..4 + 4098)?.try_into().ok()?,
            ));
            let data = buf.get(4..4 + size.min(4096))?;
            // hidraw passes the report number first (0: no numbered reports).
            let data = if data.len() == REPORT + 1 && data[0] == 0 {
                &data[1..]
            } else {
                data
            };
            let mut p = [0u8; REPORT];
            let n = data.len().min(REPORT);
            p[..n].copy_from_slice(&data[..n]);
            Event::Output(p)
        }
        other => Event::Other(other),
    })
}

/// An open uhid device; destroyed when dropped.
#[derive(Debug)]
pub struct Device {
    fd: AsyncFd<File>,
}

impl Device {
    /// Creates the FIDO device. Needs read and write access to `/dev/uhid`.
    pub fn create(name: &str) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/uhid")?;
        (&file).write_all(&create2(name))?;
        // `AsyncFd::new` is deprecated because a borrowed descriptor could be
        // closed while registered. Here the `AsyncFd` owns the `File`, so the
        // descriptor stays open and the same for its whole life (the
        // condition of `AsyncFd::register`), without unsafe code.
        #[allow(deprecated)]
        let fd = AsyncFd::new(file)?;
        Ok(Self { fd })
    }

    /// Waits for the next event.
    pub async fn next(&self) -> io::Result<Event> {
        let mut buf = vec![0u8; EVENT_SIZE];
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|f| f.get_ref().read(&mut buf)) {
                Ok(Ok(n)) => {
                    if let Some(e) = parse(&buf[..n]) {
                        return Ok(e);
                    }
                }
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => {}
            }
        }
    }

    /// Sends one report to applications.
    pub fn send(&self, report: &Packet) -> io::Result<()> {
        self.fd.get_ref().write_all(&input2(report))
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        let _ = self.fd.get_ref().write_all(&UHID_DESTROY.to_ne_bytes());
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn layouts() {
        let c = create2("nutus");
        assert_eq!(c.len(), 4376);
        assert_eq!(&c[4..9], b"nutus");
        let o = 4 + 256;
        assert_eq!(
            u16::from_ne_bytes([c[o], c[o + 1]]) as usize,
            FIDO_REPORT_DESCRIPTOR.len()
        );
        assert_eq!(&c[o + 20..o + 20 + 3], &[0x06, 0xd0, 0xf1]);
        let mut p = [0u8; REPORT];
        p[0] = 0xab;
        let i = input2(&p);
        assert_eq!(i.len(), 70);
        assert_eq!(i[6], 0xab);

        // An output event with the report number first.
        let mut e = vec![0u8; EVENT_SIZE];
        e[..4].copy_from_slice(&UHID_OUTPUT.to_ne_bytes());
        e[5] = 0xcd; // data[1], after report number 0
        e[4 + 4096..4 + 4098].copy_from_slice(&65u16.to_ne_bytes());
        let Event::Output(got) = parse(&e).unwrap() else {
            panic!("not output")
        };
        assert_eq!(got[0], 0xcd);
        e[..4].copy_from_slice(&UHID_OPEN.to_ne_bytes());
        assert_eq!(parse(&e), Some(Event::Open));
    }
}
