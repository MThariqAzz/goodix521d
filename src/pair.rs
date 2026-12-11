//! Pairing the sensor with a private TLS pre-shared key.
//!
//! The MCU accepts a new key only in IAP (bootloader) mode, and entering IAP
//! (0xA4 00 32) erases the app. So pairing = erase -> write wrapped key ->
//! reflash the byte-exact ASUS APP 10034 image signed with a key derived from
//! the new PSK -> soft reset -> verify. The IAP/bootloader region is never
//! written, so an interrupted run is resumable.
//!
//! Constants and formats from the reverse engineering of the ASUS/Goodix
//! Windows driver (Wbdi.dll) published by github.com/Iverik/goodix-521d-linux.

use crate::usb::{self, Usb, hex};
use anyhow::{Context, Result, bail};
use openssl::hash::{MessageDigest, hash};
use openssl::pkey::PKey;
use openssl::sign::Signer;
use openssl::symm::{Cipher, encrypt};

pub const PSK_LEN: usize = 32;
/// Where the package installs the firmware extracted from the ASUS driver.
pub const FW_DEFAULT_PATH: &str = "/usr/share/goodix521d/GFUSB_GM168SEC_APP_10034.bin";
pub const FW_TARGET: &str = "GFUSB_GM168SEC_APP_10034";
pub const FW_IAP: &str = "MILAN_GM168SEC_IAP_10007";
const FW_IMAGE_LEN: usize = 26049;
const FW_IMAGE_SHA256: &str = "0bec6b5292e0a64029cb0f624ae3bfc2a6e6e4ec642e50fd3bd4b60cf574312e";
const FW_REFRAMED_HEAD: [u8; 12] = [0xf8, 0xb9, 0x2e, 0xd9, 0xa4, 0x65, 0x00, 0x00, 0x0f, 0x7e, 0xe1, 0x8d];
const FW_CHUNK: usize = 256;

const WB_KEY: [u8; 16] = [0xb7, 0xe7, 0xf2, 0x34, 0xc4, 0xe9, 0x8b, 0x9e, 0xef, 0x95, 0xbf, 0xe6, 0x65, 0xba, 0xca, 0xd2];
const WB_KEY2: [u8; 16] = [0xb8, 0x0a, 0x0a, 0x33, 0xed, 0x2d, 0xde, 0x8a, 0x98, 0xbe, 0x21, 0xf0, 0x29, 0x42, 0xad, 0x7f];
const WB_IV: [u8; 16] = [0xec, 0x35, 0xae, 0x3a, 0xbb, 0x45, 0xed, 0x3f, 0x12, 0xc4, 0x75, 0x1f, 0x1e, 0x5c, 0x2c, 0xc0];
const WB_PRE_FLAGS: [u8; 10] = [0x56, 0xa5, 0xbb, 0x95, 0x6b, 0x7c, 0x8d, 0x9e, 0x00, 0x00];
const WB_WRITE_FLAGS: u32 = 0xbb010003;

pub fn sha256(d: &[u8]) -> [u8; 32] {
    hash(MessageDigest::sha256(), d).unwrap().as_ref().try_into().unwrap()
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32]> {
    let k = PKey::hmac(key)?;
    let mut s = Signer::new(MessageDigest::sha256(), &k)?;
    s.update(data)?;
    Ok(s.sign_to_vec()?.as_slice().try_into()?)
}

/// Goodix white-box wrapping: IV || AES-128-CBC(K, IV, psk||pkcs7) || HMAC(K||K2, ct).
pub fn wb_wrap(psk: &[u8; PSK_LEN]) -> Result<Vec<u8>> {
    let ct = encrypt(Cipher::aes_128_cbc(), &WB_KEY, Some(&WB_IV), psk)?;
    if ct.len() != 48 {
        bail!("unexpected ciphertext length");
    }
    let mut mac_key = WB_KEY.to_vec();
    mac_key.extend_from_slice(&WB_KEY2);
    let mut blob = WB_IV.to_vec();
    blob.extend_from_slice(&ct);
    blob.extend_from_slice(&hmac_sha256(&mac_key, &ct)?);
    Ok(blob) // 96 bytes
}

/// CRC-32/MPEG-2.
pub fn crc32_mpeg2(d: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in d {
        crc ^= (b as u32) << 24;
        for _ in 0..8 {
            crc = if crc & 0x8000_0000 != 0 { (crc << 1) ^ 0x04c1_1db7 } else { crc << 1 };
        }
    }
    crc
}

const FW_FALLBACK: &str = "GFUSB_GM168SEC_APP_10019";
const FW_FALLBACK_SHA256: &str = "6ff41957f387160c089559dffff6e8a26d1fa344d01bdaa6d62c5dab61883804";

/// Validate a firmware file and return (reframed buffer, version it installs).
/// * the byte-exact ASUS 10034 image, reframed the way the Windows driver
///   flashes it: u32 crc(subhdr) || subhdr(u32 bodylen, u32 crc(body)) || body;
/// * or the community 10019 file (already in reframed form): emergency fallback.
pub fn fw_load(image: &[u8]) -> Result<(Vec<u8>, &'static str)> {
    let sha = hex(&sha256(image));
    if sha == FW_FALLBACK_SHA256 {
        let c = |b: &[u8]| crc32_mpeg2(b);
        let h = |i: usize| u32::from_le_bytes(image[i..i + 4].try_into().unwrap());
        if h(0) != c(&image[4..12]) || h(4) as usize != image.len() - 12 || h(8) != c(&image[12..]) {
            bail!("10019 image CRC mismatch");
        }
        return Ok((image.to_vec(), FW_FALLBACK));
    }
    if image.len() != FW_IMAGE_LEN || sha != FW_IMAGE_SHA256 {
        bail!("not the byte-exact {FW_TARGET} (or {FW_FALLBACK}) image");
    }
    let verlen = image[0] as usize + 1;
    let body = &image[verlen..image.len() - 4];
    let mut out = vec![0u8; 12];
    out[4..8].copy_from_slice(&(body.len() as u32).to_le_bytes());
    out[8..12].copy_from_slice(&crc32_mpeg2(body).to_le_bytes());
    let c = crc32_mpeg2(&out[4..12]);
    out[0..4].copy_from_slice(&c.to_le_bytes());
    out.extend_from_slice(body);
    if out[..12] != FW_REFRAMED_HEAD {
        bail!("reframed header mismatch");
    }
    Ok((out, FW_TARGET))
}

/// CHECK_FIRMWARE HMAC: pmk = SHA-256(u16be N || 0^N || u16be N || psk),
/// k = HMAC(pmk, 01..40), mac = HMAC(k, buf).
pub fn fw_hmac(psk: &[u8; PSK_LEN], buf: &[u8]) -> Result<[u8; 32]> {
    let mut pre = Vec::with_capacity(4 + 2 * PSK_LEN);
    pre.extend_from_slice(&(PSK_LEN as u16).to_be_bytes());
    pre.extend_from_slice(&[0u8; PSK_LEN]);
    pre.extend_from_slice(&(PSK_LEN as u16).to_be_bytes());
    pre.extend_from_slice(psk);
    let pmk = sha256(&pre);
    let modv: Vec<u8> = (1..=64).collect();
    let k = hmac_sha256(&pmk, &modv)?;
    hmac_sha256(&k, buf)
}

fn first_byte(reply: &[u8], want: u8, what: &str) -> Result<()> {
    if reply.first() != Some(&want) {
        bail!("{what} rejected by the sensor: {}", hex(reply));
    }
    Ok(())
}

pub fn enter_iap(u: &Usb) -> Result<()> {
    // The device may re-enumerate before replying; an error here is tolerated
    // and the result is checked after reconnecting.
    match u.query(usb::CMD_MCU_ERASE_APP, &[0x00, 50]) {
        Ok(r) => eprintln!("      erase reply: {}", hex(&r)),
        Err(e) => eprintln!("      erase: {e:#} (expected if it re-enumerated)"),
    }
    Ok(())
}

pub fn write_key(u: &Usb, psk: &[u8; PSK_LEN]) -> Result<()> {
    let blob = wb_wrap(psk)?;
    let mut data = WB_PRE_FLAGS.to_vec();
    data.extend_from_slice(&WB_WRITE_FLAGS.to_le_bytes());
    data.extend_from_slice(&(blob.len() as u32).to_le_bytes());
    data.extend_from_slice(&blob);
    let mut msg = Vec::new();
    msg.extend_from_slice(&(data.len() as u32).to_le_bytes()); // total
    msg.extend_from_slice(&(data.len() as u32).to_le_bytes()); // length
    msg.extend_from_slice(&0u32.to_le_bytes()); // offset
    msg.extend_from_slice(&data);
    first_byte(&u.query(usb::CMD_PRESET_PSK_WRITE, &msg)?, 0x00, "key write")
}

pub fn flash(u: &Usb, reframed: &[u8], psk: &[u8; PSK_LEN]) -> Result<()> {
    let chunks = reframed.len().div_ceil(FW_CHUNK);
    for (i, chunk) in reframed.chunks(FW_CHUNK).enumerate() {
        let off = i * FW_CHUNK;
        let mut msg = Vec::with_capacity(12 + chunk.len());
        msg.extend_from_slice(&(off as u32).to_le_bytes());
        msg.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
        msg.extend_from_slice(&2u32.to_le_bytes());
        msg.extend_from_slice(chunk);
        let r = u.query(usb::CMD_WRITE_FIRMWARE, &msg).with_context(|| format!("firmware chunk {i}"))?;
        first_byte(&r, 0x01, "firmware write")?;
        if i % 10 == 0 || i + 1 == chunks {
            eprint!("\r      {}/{} chunks", i + 1, chunks);
        }
    }
    eprintln!();
    let mac = fw_hmac(psk, reframed)?;
    first_byte(&u.query(usb::CMD_CHECK_FIRMWARE, &mac)?, 0x01, "firmware signature check")
}

pub fn soft_reset(u: &Usb) -> Result<()> {
    u.command(usb::CMD_RESET, &[0x02, 50])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_key_hash_matches_upstream() {
        assert_eq!(hex(&sha256(&[0u8; 32])), "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925");
    }

    #[test]
    fn wb_wrap_zero_matches_upstream_blob() {
        // goodix-fp-dump PSK_WHITE_BOX is the wrapping of the all-zero key.
        let want = "ec35ae3abb45ed3f12c4751f1e5c2cc05b3c5452e9104d9f2a3118644f37a04b\
                    6fd66b1d97cf80f1345f76c84f03ff30bb51bf308f2a9875c41e6592cd2a2f9e\
                    60809b17b5316037b69bb2fa5d4c8ac31edb3394046ec06bbdacc57da6a756c5";
        assert_eq!(hex(&wb_wrap(&[0u8; 32]).unwrap()), want);
    }

    #[test]
    fn firmware_files_validate() {
        // the proprietary images are not part of the source tree: skip if absent
        for (f, v) in [("firmware/GFUSB_GM168SEC_APP_10034.bin", FW_TARGET), ("firmware/GFUSB_GM168SEC_APP_10019.bin", FW_FALLBACK)] {
            let Ok(img) = std::fs::read(f) else { continue };
            let (buf, ver) = fw_load(&img).unwrap();
            assert_eq!(ver, v);
            assert!(buf.len() > 20000);
        }
    }

    #[test]
    fn crc_mpeg2_check_value() {
        assert_eq!(crc32_mpeg2(b"123456789"), 0x0376e6e7);
    }
}
