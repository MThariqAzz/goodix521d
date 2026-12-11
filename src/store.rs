//! On-disk state: sensor key, calibration, enrolled templates.
//!
//!   $G521D_STATE (default /var/lib/fprint/goodix521d), root-only 0700:
//!     psk.bin                       32-byte TLS pre-shared key
//!     calibration.bin               "G521DC01" | u32 n | f32[n] log-domain FPN
//!     users/<user>/<finger>.tpl     "G521DT01" | u32 n | n x (u32 len | features)

use crate::matcher::{self, ACT_PIXELS, Feature};
use anyhow::{Context, Result, bail};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const FINGERS: [&str; 10] = [
    "left-thumb",
    "left-index-finger",
    "left-middle-finger",
    "left-ring-finger",
    "left-little-finger",
    "right-thumb",
    "right-index-finger",
    "right-middle-finger",
    "right-ring-finger",
    "right-little-finger",
];

pub fn state_dir() -> PathBuf {
    std::env::var_os("G521D_STATE").map(PathBuf::from).unwrap_or_else(|| "/var/lib/fprint/goodix521d".into())
}

pub fn key_path() -> PathBuf {
    state_dir().join("psk.bin")
}

pub fn calibration_path() -> PathBuf {
    state_dir().join("calibration.bin")
}

fn valid_user(u: &str) -> bool {
    !u.is_empty() && u.len() <= 64 && !u.starts_with('.') && u.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

pub fn user_dir(user: &str) -> Result<PathBuf> {
    if !valid_user(user) {
        bail!("invalid user name");
    }
    Ok(state_dir().join("users").join(user))
}

/// Atomic, durable write with mode 0600 (dirs 0700).
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().context("no parent dir")?;
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

pub fn key_read() -> Result<Option<[u8; 32]>> {
    match std::fs::read(key_path()) {
        Ok(d) if d.len() == 32 => Ok(Some(d.as_slice().try_into()?)),
        Ok(_) => bail!("{} is not a 32-byte key", key_path().display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("read {}", key_path().display())),
    }
}

pub fn load_key() -> Result<[u8; 32]> {
    key_read()?.with_context(|| format!("no sensor key at {}: pair the sensor first", key_path().display()))
}

/// Create a random key durably (O_EXCL) before touching the device.
pub fn key_create() -> Result<[u8; 32]> {
    let mut psk = [0u8; 32];
    openssl::rand::rand_bytes(&mut psk)?;
    let p = key_path();
    let dir = p.parent().unwrap();
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&p)?;
    f.write_all(&psk)?;
    f.sync_all()?;
    std::fs::File::open(dir)?.sync_all()?;
    Ok(psk)
}

pub fn save_calibration(fpn: &[f32]) -> Result<()> {
    let mut b = b"G521DC01".to_vec();
    b.extend_from_slice(&(fpn.len() as u32).to_le_bytes());
    for v in fpn {
        b.extend_from_slice(&v.to_le_bytes());
    }
    write_private(&calibration_path(), &b)
}

pub fn load_calibration() -> Result<Vec<f32>> {
    let p = calibration_path();
    let d = std::fs::read(&p).with_context(|| format!("no calibration at {} (run: sudo goodix521d setup USER FINGER)", p.display()))?;
    if d.len() != 12 + ACT_PIXELS * 4 || &d[..8] != b"G521DC01" || u32::from_le_bytes(d[8..12].try_into()?) as usize != ACT_PIXELS {
        bail!("bad calibration file {}", p.display());
    }
    let v: Vec<f32> = d[12..].chunks_exact(4).map(|c| f32::from_le_bytes(c.try_into().unwrap())).collect();
    if v.iter().any(|x| !x.is_finite()) {
        bail!("bad calibration values");
    }
    Ok(v)
}

pub fn save_template(user: &str, finger: &str, stages: &[Vec<Feature>]) -> Result<()> {
    if !FINGERS.contains(&finger) {
        bail!("unknown finger name {finger}");
    }
    let mut b = b"G521DT01".to_vec();
    b.extend_from_slice(&(stages.len() as u32).to_le_bytes());
    for s in stages {
        let blob = matcher::serialize(s);
        b.extend_from_slice(&(blob.len() as u32).to_le_bytes());
        b.extend_from_slice(&blob);
    }
    write_private(&user_dir(user)?.join(format!("{finger}.tpl")), &b)
}

pub fn load_template(path: &Path) -> Result<Vec<Vec<Feature>>> {
    let d = std::fs::read(path)?;
    if d.len() < 12 || &d[..8] != b"G521DT01" {
        bail!("bad template {}", path.display());
    }
    let n = u32::from_le_bytes(d[8..12].try_into()?) as usize;
    let mut off = 12;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let len = u32::from_le_bytes(d.get(off..off + 4).context("truncated template")?.try_into()?) as usize;
        off += 4;
        out.push(matcher::deserialize(d.get(off..off + len).context("truncated template")?)?);
        off += len;
    }
    Ok(out)
}

/// Enrolled fingers of a user: (finger name, stages).
pub fn user_templates(user: &str) -> Result<Vec<(String, Vec<Vec<Feature>>)>> {
    let dir = user_dir(user)?;
    let mut out = Vec::new();
    for f in FINGERS {
        let p = dir.join(format!("{f}.tpl"));
        if p.exists() {
            out.push((f.to_string(), load_template(&p)?));
        }
    }
    Ok(out)
}

pub fn list_fingers(user: &str) -> Result<Vec<String>> {
    let dir = user_dir(user)?;
    Ok(FINGERS.iter().filter(|f| dir.join(format!("{f}.tpl")).exists()).map(|s| s.to_string()).collect())
}

pub fn delete_fingers(user: &str, finger: Option<&str>) -> Result<()> {
    let dir = user_dir(user)?;
    for f in FINGERS {
        if finger.is_none_or(|x| x == f) {
            let p = dir.join(format!("{f}.tpl"));
            if p.exists() {
                std::fs::remove_file(p)?;
            }
        }
    }
    Ok(())
}
