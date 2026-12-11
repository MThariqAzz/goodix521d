//! Goodix 27c6:521d USB transport and message framing.
//!
//! * pack:    flags u8 | len u16le | sum(header[0..3]) & 0xff | payload
//!            flags 0xa0 = protocol message, 0xb0 = TLS handshake, 0xb2 = TLS image data
//! * message: cmd u8 | (len+1) u16le | payload | checksum
//!            checksum = 0xaa - sum(all preceding bytes), or 0x88 when unchecked
//!
//! Writes are zero-padded to 64-byte USB packets; one bulk IN transfer
//! carries one whole device pack.

use anyhow::{Context, Result, bail};
use rusb::{DeviceHandle, GlobalContext};
use std::time::Duration;

pub const VID: u16 = 0x27c6;
pub const PID: u16 = 0x521d;
const IFACE: u8 = 0;
const EP_OUT: u8 = 0x01;
const EP_IN: u8 = 0x83;
const PKT: usize = 64;
const READ_MAX: usize = 0x10000;
pub const TIMEOUT: Duration = Duration::from_secs(5);

pub const FLAGS_MSG: u8 = 0xa0;
pub const FLAGS_TLS: u8 = 0xb0;
pub const FLAGS_TLS_DATA: u8 = 0xb2;

pub const CMD_NOP: u8 = 0x00;
pub const CMD_MCU_GET_IMAGE: u8 = 0x20;
pub const CMD_MCU_SWITCH_TO_FDT_MODE: u8 = 0x36;
pub const CMD_WRITE_SENSOR_REGISTER: u8 = 0x80;
pub const CMD_READ_SENSOR_REGISTER: u8 = 0x82;
pub const CMD_UPLOAD_CONFIG_MCU: u8 = 0x90;
pub const CMD_RESET: u8 = 0xa2;
pub const CMD_MCU_ERASE_APP: u8 = 0xa4;
pub const CMD_READ_OTP: u8 = 0xa6;
pub const CMD_FIRMWARE_VERSION: u8 = 0xa8;
pub const CMD_ACK: u8 = 0xb0;
pub const CMD_SET_DRV_STATE: u8 = 0xc4;
pub const CMD_REQUEST_TLS_CONNECTION: u8 = 0xd0;
pub const CMD_MCU_GET_POV_IMAGE: u8 = 0xd2;
pub const CMD_PRESET_PSK_WRITE: u8 = 0xe0;
pub const CMD_PRESET_PSK_READ: u8 = 0xe4;
pub const CMD_WRITE_FIRMWARE: u8 = 0xf0;
pub const CMD_CHECK_FIRMWARE: u8 = 0xf4;

pub const PSK_HASH_FLAGS: u32 = 0xbb020001;

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sum(b: &[u8]) -> u8 {
    b.iter().fold(0u8, |a, &x| a.wrapping_add(x))
}

pub fn encode_pack(flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut d = vec![flags];
    d.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    d.push(sum(&d));
    d.extend_from_slice(payload);
    d
}

pub fn decode_pack(d: &[u8]) -> Result<(u8, &[u8])> {
    if d.len() < 4 {
        bail!("pack too short ({} bytes)", d.len());
    }
    if sum(&d[..3]) != d[3] {
        bail!("bad pack header checksum");
    }
    let len = u16::from_le_bytes([d[1], d[2]]) as usize;
    if d.len() < 4 + len {
        bail!("pack truncated ({}/{} bytes)", d.len() - 4, len);
    }
    Ok((d[0], &d[4..4 + len]))
}

pub fn encode_msg(cmd: u8, payload: &[u8], checksum: bool) -> Vec<u8> {
    let mut d = vec![cmd];
    d.extend_from_slice(&((payload.len() + 1) as u16).to_le_bytes());
    d.extend_from_slice(payload);
    d.push(if checksum { 0xaau8.wrapping_sub(sum(&d)) } else { 0x88 });
    d
}

pub fn decode_msg(d: &[u8]) -> Result<(u8, &[u8])> {
    if d.len() < 4 {
        bail!("message too short");
    }
    let len = u16::from_le_bytes([d[1], d[2]]) as usize;
    if len < 1 || d.len() < 3 + len {
        bail!("message truncated");
    }
    let ck = d[2 + len];
    if ck != 0x88 && ck != 0xaau8.wrapping_sub(sum(&d[..2 + len])) {
        bail!("bad message checksum");
    }
    Ok((d[0], &d[3..2 + len]))
}

pub struct Usb {
    h: DeviceHandle<GlobalContext>,
    pub trace: bool,
}

impl Usb {
    pub fn open() -> Result<Self> {
        let h = rusb::open_device_with_vid_pid(VID, PID)
            .context("sensor 27c6:521d not found or no permission (udev uaccess rule?)")?;
        let _ = h.set_auto_detach_kernel_driver(true);
        h.claim_interface(IFACE).context("claim USB interface 0")?;
        let trace = std::env::var_os("G521D_TRACE").is_some();
        Ok(Usb { h, trace })
    }

    /// Re-open after the sensor re-enumerates (erase / reset): retry ~10 s.
    pub fn reopen() -> Result<Self> {
        let mut last = None;
        for _ in 0..40 {
            std::thread::sleep(Duration::from_millis(250));
            match Self::open() {
                Ok(u) => return Ok(u),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap()).context("sensor did not come back")
    }

    pub fn write(&self, data: &[u8]) -> Result<()> {
        let mut buf = data.to_vec();
        buf.resize(data.len().div_ceil(PKT) * PKT, 0);
        if self.trace {
            eprintln!("  -> {}", hex(&data[..data.len().min(48)]));
        }
        for pkt in buf.chunks(PKT) {
            let n = self.h.write_bulk(EP_OUT, pkt, TIMEOUT)?;
            if n != PKT {
                bail!("short USB write {n}/{PKT}");
            }
        }
        Ok(())
    }

    pub fn read(&self, timeout: Duration) -> rusb::Result<Vec<u8>> {
        let mut buf = vec![0u8; READ_MAX];
        let n = self.h.read_bulk(EP_IN, &mut buf, timeout)?;
        buf.truncate(n);
        if self.trace {
            eprintln!("  <- [{n}] {}", hex(&buf[..n.min(48)]));
        }
        Ok(buf)
    }

    /// Drop replies left behind by an interrupted earlier session.
    pub fn drain(&self) -> Result<()> {
        for _ in 0..64 {
            match self.read(Duration::from_millis(100)) {
                Ok(_) => continue,
                Err(rusb::Error::Timeout) => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        }
        bail!("device keeps sending data")
    }

    pub fn send_pack(&self, flags: u8, payload: &[u8]) -> Result<()> {
        if payload.len() > u16::MAX as usize {
            bail!("pack too long");
        }
        self.write(&encode_pack(flags, payload))
    }

    pub fn read_pack(&self, want_flags: u8, timeout: Duration) -> Result<Vec<u8>> {
        let raw = self.read(timeout)?;
        let (flags, payload) = decode_pack(&raw)?;
        if flags != want_flags {
            bail!("expected pack 0x{want_flags:02x}, got 0x{flags:02x}");
        }
        Ok(payload.to_vec())
    }

    fn read_msg(&self, want_cmd: u8, timeout: Duration) -> Result<Vec<u8>> {
        let pack = self.read_pack(FLAGS_MSG, timeout)?;
        let (cmd, payload) = decode_msg(&pack)?;
        if cmd != want_cmd {
            bail!("expected reply 0x{want_cmd:02x}, got 0x{cmd:02x} {}", hex(payload));
        }
        Ok(payload.to_vec())
    }

    pub fn nop(&self) -> Result<()> {
        self.send_pack(FLAGS_MSG, &encode_msg(CMD_NOP, &[0; 4], false))
    }

    /// Send a command and consume its ACK.
    pub fn command(&self, cmd: u8, payload: &[u8]) -> Result<()> {
        self.send_pack(FLAGS_MSG, &encode_msg(cmd, payload, true))?;
        let ack = self.read_msg(CMD_ACK, TIMEOUT).with_context(|| format!("ACK of 0x{cmd:02x}"))?;
        if ack.len() < 2 || ack[0] != cmd || ack[1] & 1 == 0 {
            bail!("bad ACK for 0x{cmd:02x}: {}", hex(&ack));
        }
        Ok(())
    }

    /// Command + ACK + reply payload.
    pub fn query(&self, cmd: u8, payload: &[u8]) -> Result<Vec<u8>> {
        self.command(cmd, payload)?;
        self.read_msg(cmd, TIMEOUT).with_context(|| format!("reply of 0x{cmd:02x}"))
    }

    pub fn firmware_version(&self) -> Result<String> {
        let p = self.query(CMD_FIRMWARE_VERSION, &[0, 0])?;
        Ok(p.iter().take_while(|&&b| b != 0).map(|&b| b as char).collect())
    }

    /// SHA-256 of the PSK the MCU holds.
    pub fn key_hash(&self) -> Result<[u8; 32]> {
        let mut req = Vec::new();
        req.extend_from_slice(&32u32.to_le_bytes()); // length
        req.extend_from_slice(&0u32.to_le_bytes()); // offset
        req.extend_from_slice(&PSK_HASH_FLAGS.to_le_bytes());
        req.extend_from_slice(&0u32.to_le_bytes());
        let p = self.query(CMD_PRESET_PSK_READ, &req)?;
        if p.len() < 9 + 32 || p[0] != 0 {
            bail!("key hash read refused: {}", hex(&p));
        }
        let flags = u32::from_le_bytes(p[1..5].try_into()?);
        let len = u32::from_le_bytes(p[5..9].try_into()?);
        if flags != PSK_HASH_FLAGS || len != 32 {
            bail!("unexpected key hash reply");
        }
        Ok(p[9..41].try_into()?)
    }

    /// Open, drain, NOP, drain, read firmware version. If the MCU is wedged
    /// (e.g. a session was killed mid-capture), reset the USB port once.
    pub fn connect() -> Result<(Self, String)> {
        let u = Self::open()?;
        match Self::finish_connect(u) {
            Ok(r) => Ok(r),
            Err(e) => {
                eprintln!("sensor not responding ({e:#}); resetting USB port");
                if let Some(h) = rusb::open_device_with_vid_pid(VID, PID) {
                    let _ = h.reset();
                }
                Self::finish_connect(Self::reopen()?)
            }
        }
    }

    pub fn reconnect() -> Result<(Self, String)> {
        Self::finish_connect(Self::reopen()?)
    }

    fn finish_connect(u: Self) -> Result<(Self, String)> {
        u.drain()?;
        u.nop()?;
        u.drain()?;
        let fw = u.firmware_version()?;
        Ok((u, fw))
    }
}

impl Drop for Usb {
    fn drop(&mut self) {
        let _ = self.h.release_interface(IFACE);
    }
}
