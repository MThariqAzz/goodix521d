//! Capture session: sensor setup, TLS-PSK channel and frame capture.
//!
//! The sensor is the TLS client (it sends ClientHello after 0xd0); the host is
//! a TLS 1.2 PSK server (PSK-AES128-CBC-SHA256) running in-process over
//! memory buffers. Images arrive as 0xb2 packs: 9-byte sub-header + TLS
//! application-data record of 7680 bytes of 12-bit pixels + 4 trailing bytes.

use crate::usb::{self, Usb, hex};
use anyhow::{Context, Result, bail};
use openssl::ssl::{ErrorCode, HandshakeError, MidHandshakeSslStream, Ssl, SslContext, SslMethod, SslOptions, SslStream, SslVersion};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::time::Duration;

pub const COLS: usize = 64;
pub const ROWS: usize = 80;
pub const PIXELS: usize = COLS * ROWS;
const RAW_BYTES: usize = PIXELS * 3 / 2; // 7680
const PLAIN_BYTES: usize = RAW_BYTES + 4;
pub const PIXEL_MAX: u16 = 4095;
const IMAGE_TIMEOUT: Duration = Duration::from_secs(3);

const DEVICE_CONFIG: &str = "701160712c9d2cc91ce518fd00fd00fd03ba000180ca0008008400bec38600b1\
b68800baba8a00b3b38c00bcbc8e00b1b19000bbbb9200b1b194000000960000\
00980000009a000000d2000000d4000000d6000000d800000050000105d00000\
00700000007200785674003412200010402a0102042200012024003200800001\
005c000101560024205800010232000402660000027c00005882007f082a0182\
072200012024001400800001405c00ea00560006145800040232000c02660000\
027c000058820080082a0108005c000101540000016200080464001000660000\
027c0000582a0108005c00e8005200080054000001660000027c00005820c50e";

const FDT_BASE: [u8; 16] = [0x8d, 0x8d, 0x86, 0x86, 0x97, 0x97, 0x8f, 0x8f, 0x9b, 0x9b, 0x92, 0x92, 0x96, 0x96, 0x8c, 0x8c];
const CLEAR_DAC: [u8; 8] = [0x27, 0x01, 0x21, 0x01, 0x27, 0x01, 0x23, 0x01];
const FINGER_DAC: [u8; 8] = [0xa7, 0x00, 0xa1, 0x00, 0xa7, 0x00, 0xa3, 0x00];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Finger,
    Clear,
}

/// In-memory transport for the TLS server: device bytes in, server bytes out.
#[derive(Default, Debug)]
struct Mem {
    inbound: VecDeque<u8>,
    outbound: Vec<u8>,
}

impl Read for Mem {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.inbound.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let n = buf.len().min(self.inbound.len());
        for (i, b) in self.inbound.drain(..n).enumerate() {
            buf[i] = b;
        }
        Ok(n)
    }
}

impl Write for Mem {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.outbound.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub struct Session {
    pub usb: Usb,
    #[allow(dead_code)]
    pub firmware: String,
    tls: Option<SslStream<Mem>>,
    psk: [u8; 32],
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

impl Session {
    /// Connect and check firmware and that the sensor holds `psk`.
    pub fn open(psk: [u8; 32]) -> Result<Self> {
        let (usb, firmware) = Usb::connect()?;
        if firmware != crate::pair::FW_TARGET {
            bail!("unsupported firmware '{firmware}' (need {})", crate::pair::FW_TARGET);
        }
        // Consistency check only (plaintext, replayable); the TLS handshake
        // is what proves the device holds the key.
        if usb.key_hash()? != crate::pair::sha256(&psk) {
            bail!("sensor key does not match the stored key (re-pair the sensor)");
        }
        Ok(Session { usb, firmware, tls: None, psk })
    }

    fn tls_flush(&mut self) -> Result<()> {
        let out = std::mem::take(&mut self.tls_mem().outbound);
        if !out.is_empty() {
            self.usb.send_pack(usb::FLAGS_TLS, &out)?;
        }
        Ok(())
    }

    fn tls_mem(&mut self) -> &mut Mem {
        self.tls.as_mut().unwrap().get_mut()
    }

    fn handshake(&mut self) -> Result<()> {
        let psk = self.psk;
        let mut b = SslContext::builder(SslMethod::tls_server())?;
        b.set_min_proto_version(Some(SslVersion::TLS1_2))?;
        b.set_max_proto_version(Some(SslVersion::TLS1_2))?;
        b.set_cipher_list("PSK-AES128-CBC-SHA256")?;
        b.set_options(SslOptions::NO_TICKET | SslOptions::NO_RENEGOTIATION);
        b.set_psk_server_callback(move |_ssl, _identity, out| {
            out[..32].copy_from_slice(&psk);
            Ok(32)
        });
        let ctx = b.build();
        let ssl = Ssl::new(&ctx)?;

        self.usb.command(usb::CMD_REQUEST_TLS_CONNECTION, &[0, 0])?;
        let hello = self.usb.read_pack(usb::FLAGS_TLS, usb::TIMEOUT).context("ClientHello")?;
        let mut mem = Mem::default();
        mem.inbound.extend(hello);

        let mut mid: MidHandshakeSslStream<Mem> = match ssl.accept(mem) {
            Ok(_) => bail!("TLS finished too early"),
            Err(HandshakeError::WouldBlock(m)) => m,
            Err(e) => bail!("TLS handshake: {e}"),
        };
        for _ in 0..8 {
            // send our flight, read the device's next message
            let out = std::mem::take(&mut mid.get_mut().outbound);
            if !out.is_empty() {
                self.usb.send_pack(usb::FLAGS_TLS, &out)?;
            }
            let msg = self.usb.read_pack(usb::FLAGS_TLS, usb::TIMEOUT).context("TLS handshake read")?;
            mid.get_mut().inbound.extend(msg);
            match mid.handshake() {
                Ok(stream) => {
                    self.tls = Some(stream);
                    self.tls_flush()?; // ChangeCipherSpec + Finished
                    std::thread::sleep(Duration::from_millis(10));
                    return Ok(());
                }
                Err(HandshakeError::WouldBlock(m)) => mid = m,
                Err(e) => bail!("TLS handshake: {e}"),
            }
        }
        bail!("TLS handshake did not finish")
    }

    fn write_register(&self, addr: u16, v0: u8, v1: u8) -> Result<()> {
        let a = addr.to_le_bytes();
        self.usb.command(usb::CMD_WRITE_SENSOR_REGISTER, &[0x00, a[0], a[1], v0, v1])
    }

    /// Reset sensor, TLS handshake, upload config, enter FDT mode.
    pub fn start(&mut self) -> Result<()> {
        let r = self.usb.query(usb::CMD_RESET, &[0x05, 20])?;
        if r.first() != Some(&0x01) {
            bail!("sensor reset failed: {}", hex(&r));
        }
        let _chip_id = self.usb.query(usb::CMD_READ_SENSOR_REGISTER, &[0x00, 0x00, 0x00, 4])?;
        let _otp = self.usb.query(usb::CMD_READ_OTP, &[0, 0])?;
        self.handshake()?;
        let r = self.usb.query(usb::CMD_UPLOAD_CONFIG_MCU, &unhex(DEVICE_CONFIG))?;
        if r.first() != Some(&0x01) {
            bail!("config upload failed: {}", hex(&r));
        }
        self.usb.command(usb::CMD_SET_DRV_STATE, &[0x01, 0x00])?;
        let _pov = self.usb.query(usb::CMD_MCU_GET_POV_IMAGE, &[0, 0])?;
        let mut mode = vec![0x0d, 0x01];
        mode.extend_from_slice(&CLEAR_DAC);
        mode.extend_from_slice(&FDT_BASE);
        mode.push(0x00);
        self.usb.command(usb::CMD_MCU_SWITCH_TO_FDT_MODE, &mode)?;
        *mode.last_mut().unwrap() = 0x01;
        let _fdt = self.usb.query(usb::CMD_MCU_SWITCH_TO_FDT_MODE, &mode)?;
        Ok(())
    }

    /// One frame of PIXELS 12-bit values, row stride COLS.
    pub fn grab(&mut self, mode: Mode) -> Result<Vec<u16>> {
        let (reg, h0, dac) = match mode {
            Mode::Finger => (0x05, 0x45, FINGER_DAC),
            Mode::Clear => (0x0a, 0x01, CLEAR_DAC),
        };
        let mut header = vec![h0, 0x03];
        header.extend_from_slice(&dac);
        self.write_register(0x022c, reg, 0x03)?;
        self.usb.command(usb::CMD_MCU_GET_IMAGE, &header)?;
        let img = self.usb.read_pack(usb::FLAGS_TLS_DATA, IMAGE_TIMEOUT).context("image")?;
        if img.len() <= 9 {
            bail!("image message too short");
        }
        let tls = self.tls.as_mut().context("session not started")?;
        tls.get_mut().inbound.extend(&img[9..]);
        let mut plain = vec![0u8; PLAIN_BYTES];
        let mut got = 0;
        while got < PLAIN_BYTES {
            match tls.ssl_read(&mut plain[got..]) {
                Ok(0) => bail!("TLS closed"),
                Ok(n) => got += n,
                Err(e) if e.code() == ErrorCode::WANT_READ => bail!("image record incomplete ({got}/{PLAIN_BYTES})"),
                Err(e) => bail!("TLS decrypt: {e}"),
            }
        }
        self.write_register(0x022c, reg, 0x02)?;
        Ok(decode_image(&plain[..RAW_BYTES]))
    }
}

pub fn decode_image(raw: &[u8]) -> Vec<u16> {
    let mut p = Vec::with_capacity(PIXELS);
    for c in raw.chunks_exact(6) {
        let c: Vec<u16> = c.iter().map(|&b| b as u16).collect();
        p.push(((c[0] & 0x0f) << 8) | c[1]);
        p.push((c[3] << 4) | (c[0] >> 4));
        p.push(((c[5] & 0x0f) << 8) | c[2]);
        p.push((c[4] << 4) | (c[5] >> 4));
    }
    p
}

/// Fraction of saturated active-area pixels: ~0.97 no finger, ~0 finger.
pub fn saturation(px: &[u16]) -> f64 {
    let (mut sat, mut n) = (0u32, 0u32);
    for r in 1..ROWS - 1 {
        for c in 1..COLS - 1 {
            n += 1;
            sat += (px[r * COLS + c] >= PIXEL_MAX) as u32;
        }
    }
    sat as f64 / n as f64
}

/// Fraction of 6x6 active-area blocks NOT under the finger.
pub fn uncovered(px: &[f32]) -> f64 {
    let (mut off, mut n) = (0u32, 0u32);
    for br in 0..13 {
        for bc in 0..10 {
            n += 1;
            let mut s = 0.0f64;
            for r in 0..6 {
                for c in 0..6 {
                    s += px[(1 + br * 6 + r) * COLS + 1 + bc * 6 + c] as f64;
                }
            }
            off += (s / 36.0 > 2800.0) as u32;
        }
    }
    off as f64 / n as f64
}

impl Session {
    /// Poll finger-mode frames until a finger covers the sensor (present) or
    /// is lifted, stable over a few frames. `cancel` is polled between frames.
    pub fn wait_finger(&mut self, present: bool, cancel: &dyn Fn() -> bool) -> Result<()> {
        let mut stable = 0;
        loop {
            if cancel() {
                bail!("cancelled");
            }
            let px = self.grab(Mode::Finger)?;
            let mut sat = saturation(&px);
            if present && sat <= 0.02 {
                let f: Vec<f32> = px.iter().map(|&v| v as f32).collect();
                if uncovered(&f) > 0.08 {
                    sat = 1.0;
                }
            }
            let ok = if present { sat <= 0.02 } else { sat >= 0.60 };
            stable = if ok { stable + 1 } else { 0 };
            if stable >= if present { 3 } else { 2 } {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Average of `n` finger-mode frames (call after wait_finger(true)).
    pub fn press_frame(&mut self, n: usize) -> Result<Vec<f32>> {
        let mut avg = vec![0f32; PIXELS];
        for _ in 0..n {
            let px = self.grab(Mode::Finger)?;
            for (a, &p) in avg.iter_mut().zip(&px) {
                *a += p as f32 / n as f32;
            }
        }
        Ok(avg)
    }
}

/// Write a 16-bit PGM (P5) for inspection.
pub fn write_pgm(path: &str, px: &[f32], cols: usize, rows: usize, maxval: u16) -> Result<()> {
    let mut d = format!("P5\n{cols} {rows}\n{maxval}\n").into_bytes();
    for &v in px {
        d.extend_from_slice(&(v.clamp(0.0, maxval as f32) as u16).to_be_bytes());
    }
    std::fs::write(path, d)?;
    Ok(())
}
