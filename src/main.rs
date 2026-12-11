mod daemon;
mod engine;
mod guide;
mod matcher;
mod pair;
mod session;
mod store;
mod usb;

use anyhow::{Context, Result, bail};
use engine::{Engine, Event};
use session::Session;
use std::io::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use usb::{Usb, hex};

static CANCEL: AtomicBool = AtomicBool::new(false);

pub fn cancelled() -> bool {
    CANCEL.load(Ordering::Relaxed)
}

pub fn install_ctrlc() {
    let _ = ctrlc::set_handler(|| CANCEL.store(true, Ordering::Relaxed));
}

fn say(e: Event) {
    match e {
        Event::PlaceFinger => {
            print!("  sentuhkan jari ke sensor ... ");
            let _ = std::io::stdout().flush();
        }
        Event::LiftFinger | Event::Lifted => {}
        Event::Retry(why) => println!("ulangi ({})", indo(why)),
        Event::Progress(d, t) => {
            if d > 0 {
                println!("ok [{d}/{t}], angkat jari");
            }
            if d == engine::CENTRE_STAGES {
                println!("  -- bagian tengah selesai: sekarang geser jari sedikit tiap sentuhan --");
            }
        }
    }
}

pub fn indo(why: &str) -> &'static str {
    match why {
        "cover the whole sensor" => "tutupi seluruh sensor",
        "poor press, try again" => "tekanan kurang jelas",
        "move your finger slightly" => "geser jari sedikit",
        _ => "coba lagi",
    }
}

fn started_session() -> Result<Session> {
    let mut s = Session::open(store::load_key()?)?;
    s.start()?;
    Ok(s)
}

// ------------------------------------------------------------- pairing

fn status() -> Result<()> {
    let (u, fw) = Usb::connect()?;
    let have = u.key_hash()?;
    println!("firmware : {fw}");
    println!("key hash : {}", hex(&have));
    if have == pair::sha256(&[0u8; 32]) {
        println!("state    : public all-zero key");
    } else if let Some(k) = store::key_read()? {
        if pair::sha256(&k) == have {
            println!("state    : PAIRED with {}", store::key_path().display());
        } else {
            println!("state    : private key that does NOT match {}", store::key_path().display());
        }
    } else {
        println!("state    : unknown (factory/Windows) key, no local key file");
    }
    match store::load_calibration() {
        Ok(_) => println!("calib    : {}", store::calibration_path().display()),
        Err(e) => println!("calib    : {e:#}"),
    }
    Ok(())
}

fn pair_cmd(fw_path: &str, yes: bool) -> Result<()> {
    let image = std::fs::read(fw_path).with_context(|| format!("read {fw_path}"))?;
    let (reframed, fw_version) = pair::fw_load(&image)?;
    println!("firmware image: {fw_version} OK (sha256 verified)");
    let psk = match store::key_read()? {
        Some(k) => {
            println!("key: existing {}", store::key_path().display());
            k
        }
        None => {
            let k = store::key_create()?;
            println!("key: generated {} (0600)", store::key_path().display());
            k
        }
    };
    let want = pair::sha256(&psk);
    let (mut u, mut fw) = Usb::connect()?;
    println!("sensor firmware: {fw}");
    let in_iap = fw == pair::FW_IAP;
    if !in_iap && !fw.starts_with("GFUSB_GM168SEC_APP_100") {
        bail!("unexpected firmware '{fw}': refusing to touch it");
    }
    if !in_iap && fw == fw_version && u.key_hash()? == want {
        println!("sensor already paired with this key: nothing to do");
        return Ok(());
    }
    if !yes {
        print!(
            "\nThis ERASES the sensor app, writes the new key in update mode and\n\
             flashes {fw_version} (~1 min). If interrupted, rerun to finish.\nType 'yes' to continue: "
        );
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        if line.trim() != "yes" {
            bail!("aborted, nothing written");
        }
    }
    if !in_iap {
        println!("[1/4] entering update mode (erase app)...");
        pair::enter_iap(&u)?;
        drop(u);
        (u, fw) = Usb::reconnect()?;
        if fw != pair::FW_IAP {
            bail!("expected {} after erase, got '{fw}'", pair::FW_IAP);
        }
    }
    println!("[2/4] writing key...");
    pair::write_key(&u, &psk)?;
    if u.key_hash()? != want {
        bail!("sensor reports a different key hash after write");
    }
    println!("[3/4] flashing {fw_version} ({} bytes)...", reframed.len());
    pair::flash(&u, &reframed, &psk)?;
    println!("[4/4] resetting and verifying...");
    pair::soft_reset(&u)?;
    drop(u);
    std::thread::sleep(std::time::Duration::from_secs(1));
    let (u, fw) = Usb::reconnect()?;
    let have = u.key_hash()?;
    if fw != fw_version || have != want {
        bail!("after reset: firmware '{fw}', key {}", if have == want { "ok" } else { "MISMATCH" });
    }
    println!("PAIRED: {fw}, private key verified");
    Ok(())
}

// ------------------------------------------------- dataset / calibration

const DS_MAGIC: &[u8; 8] = b"G521DS01";

pub struct Dataset {
    pub recs: Vec<(u8, Vec<f32>)>,
}

pub fn ds_save(path: &str, ds: &Dataset) -> Result<()> {
    let mut b = DS_MAGIC.to_vec();
    b.extend_from_slice(&(ds.recs.len() as u32).to_le_bytes());
    b.extend_from_slice(&(session::PIXELS as u32).to_le_bytes());
    for (f, px) in &ds.recs {
        b.push(*f);
        for v in px {
            b.extend_from_slice(&v.to_le_bytes());
        }
    }
    std::fs::write(path, b)?;
    Ok(())
}

fn ds_load(path: &str) -> Result<Dataset> {
    let d = std::fs::read(path)?;
    if d.len() < 16 || &d[..8] != DS_MAGIC {
        bail!("bad dataset");
    }
    let n = u32::from_le_bytes(d[8..12].try_into()?) as usize;
    let rec = 1 + session::PIXELS * 4;
    if d.len() != 16 + n * rec {
        bail!("bad dataset length");
    }
    let recs = d[16..]
        .chunks_exact(rec)
        .map(|r| (r[0], r[1..].chunks_exact(4).map(|c| f32::from_le_bytes(c.try_into().unwrap())).collect()))
        .collect();
    Ok(Dataset { recs })
}

/// Guided capture of raw presses from several fingers (for calibration and
/// threshold evaluation). Needs no calibration.
fn collect(out: &str, fingers: &[&str], presses: usize) -> Result<()> {
    install_ctrlc();
    let mut ds = Dataset { recs: Vec::new() };
    let mut on = say;
    let mut e = Engine { s: started_session()?, fpn: vec![0.0; matcher::ACT_PIXELS], on: &mut on, cancel: &cancelled };
    println!("Pengumpulan data: {} jari x {presses} sentuhan.", fingers.len());
    println!("Tempelkan jari dengan mantap sampai menutupi sensor; geser posisi sedikit tiap kali.\n");
    for (fi, name) in fingers.iter().enumerate() {
        println!("== Jari {}/{}: {name} ==", fi + 1, fingers.len());
        let mut k = 0;
        let mut first = true;
        while k < presses {
            let frame = e.raw_press(!first)?;
            first = false;
            let unc = session::uncovered(&frame);
            if unc > 0.08 {
                println!("ulangi (tutupi seluruh sensor, {:.0}% tidak tertutup)", unc * 100.0);
                continue;
            }
            k += 1;
            ds.recs.push((fi as u8, frame));
            println!("ok [{k}/{presses}], angkat jari");
            ds_save(out, &ds)?;
        }
    }
    println!("\nSelesai: {} sentuhan tersimpan di {out}", ds.recs.len());
    Ok(())
}

pub fn fpn_from(frames: &[&Vec<f32>]) -> Vec<f32> {
    let mut sum = vec![0f64; matcher::ACT_PIXELS];
    for f in frames {
        for (s, v) in sum.iter_mut().zip(matcher::log_active(f)) {
            *s += v as f64;
        }
    }
    sum.into_iter().map(|s| (s / frames.len() as f64) as f32).collect()
}

fn calibrate_from(path: &str) -> Result<()> {
    let ds = ds_load(path)?;
    let fingers: std::collections::BTreeSet<u8> = ds.recs.iter().map(|r| r.0).collect();
    if ds.recs.len() < 10 || fingers.len() < 2 {
        bail!("need at least 10 presses from 2+ fingers");
    }
    store::save_calibration(&fpn_from(&ds.recs.iter().map(|r| &r.1).collect::<Vec<_>>()))?;
    println!("calibration written to {} from {} presses of {} fingers", store::calibration_path().display(), ds.recs.len(), fingers.len());
    Ok(())
}

fn calibrate_live(presses: usize) -> Result<()> {
    let tmp = std::env::temp_dir().join(format!("g521d-calib-{}.bin", std::process::id()));
    let t = tmp.to_str().unwrap().to_string();
    let per = presses.div_ceil(4);
    collect(&t, &["jari 1 (mis. telunjuk kanan)", "jari 2 (mis. jempol kanan)", "jari 3 (mis. telunjuk kiri)", "jari 4 (mis. jari tengah)"], per)?;
    let r = calibrate_from(&t);
    let _ = std::fs::remove_file(&tmp);
    r
}

/// Offline evaluation of genuine/impostor scores on a dataset.
fn eval(path: &str) -> Result<()> {
    let ds = ds_load(path)?;
    let fpn = fpn_from(&ds.recs.iter().map(|r| &r.1).collect::<Vec<_>>());
    let feats: Vec<(u8, Vec<matcher::Feature>)> = ds.recs.iter().map(|(f, px)| (*f, matcher::extract(px, &fpn))).collect();
    let mut kp: Vec<usize> = feats.iter().map(|f| f.1.len()).collect();
    kp.sort();
    println!("presses {} | keypoints min {} median {} max {}", kp.len(), kp[0], kp[kp.len() / 2], kp[kp.len() - 1]);
    let (mut genu, mut imp) = (Vec::new(), Vec::new());
    for i in 0..feats.len() {
        for j in i + 1..feats.len() {
            let s = matcher::score(&feats[i].1, &feats[j].1);
            if feats[i].0 == feats[j].0 {
                genu.push(s)
            } else {
                imp.push(s)
            }
        }
    }
    let stats = |v: &mut Vec<u32>| {
        v.sort();
        if v.is_empty() {
            return "-".to_string();
        }
        format!("n {} min {} p10 {} median {} max {}", v.len(), v[0], v[v.len() / 10], v[v.len() / 2], v[v.len() - 1])
    };
    println!("pairwise genuine : {}", stats(&mut genu));
    println!("pairwise impostor: {}", stats(&mut imp));
    // template simulation: first half of each finger = template, rest = probes
    let fingers: std::collections::BTreeSet<u8> = feats.iter().map(|f| f.0).collect();
    for &f in &fingers {
        let idx: Vec<usize> = (0..feats.len()).filter(|&i| feats[i].0 == f).collect();
        let (tpl, probes) = idx.split_at(idx.len() / 2);
        let best = |p: usize| tpl.iter().map(|&t| matcher::score(&feats[t].1, &feats[p].1)).max().unwrap_or(0);
        let g: Vec<u32> = probes.iter().map(|&p| best(p)).collect();
        let im: Vec<u32> = (0..feats.len()).filter(|&i| feats[i].0 != f).map(best).collect();
        let acc = g.iter().filter(|&&s| s > engine::ACCEPT_INLIERS).count();
        let fa = im.iter().filter(|&&s| s > engine::ACCEPT_INLIERS).count();
        println!(
            "finger {f}: template {} | genuine best {:?} -> accepted {acc}/{} | impostor max {} false-accept {fa}/{}",
            tpl.len(),
            g,
            g.len(),
            im.iter().max().unwrap_or(&0),
            im.len()
        );
    }
    Ok(())
}

/// Debug: full score matrix of a dataset.
fn eval_matrix(path: &str) -> Result<()> {
    let ds = ds_load(path)?;
    let fpn = fpn_from(&ds.recs.iter().map(|r| &r.1).collect::<Vec<_>>());
    let f: Vec<_> = ds.recs.iter().map(|(_, px)| matcher::extract(px, &fpn)).collect();
    let lbl = |i: usize| format!("{}{}", (b'A' + ds.recs[i].0) as char, i % 8);
    print!("    ");
    for j in 0..f.len() {
        print!("{:>4}", lbl(j));
    }
    println!();
    for i in 0..f.len() {
        print!("{:>4}", lbl(i));
        for j in 0..f.len() {
            if i == j { print!("   .") } else { print!("{:>4}", matcher::score(&f[i], &f[j])) }
        }
        println!();
    }
    Ok(())
}

/// Debug: score a saved verify dataset against USER's stored templates,
/// per template stage.
fn eval_verify(path: &str, user: &str) -> Result<()> {
    let ds = ds_load(path)?;
    let fpn = store::load_calibration()?;
    let tpls = store::user_templates(user)?;
    for (lab, px) in &ds.recs {
        let f = matcher::extract(px, &fpn);
        let mut line = format!("probe label {lab} kp {:>3} unc {:.2} |", f.len(), session::uncovered(px));
        for (name, st) in &tpls {
            let sc: Vec<u32> = st.iter().map(|s| matcher::score(s, &f)).collect();
            line += &format!(" {name}: max {:>3} {:?} |", sc.iter().max().unwrap(), sc);
        }
        println!("{line}");
    }
    Ok(())
}

// ----------------------------------------------------- enroll / verify

fn enroll(user: &str, finger: &str) -> Result<()> {
    if !store::FINGERS.contains(&finger) {
        bail!("finger must be one of: {}", store::FINGERS.join(", "));
    }
    store::user_dir(user)?;
    install_ctrlc();
    let fpn = store::load_calibration()?;
    let mut on = say;
    let mut e = Engine { s: started_session()?, fpn, on: &mut on, cancel: &cancelled };
    println!("Pendaftaran {finger} untuk {user}: {} sentuhan.", engine::ENROLL_STAGES);
    println!("Mula-mula sentuh di posisi biasa kamu, setelah itu geser sedikit tiap kali.\n");
    let stages = e.enroll()?;
    store::save_template(user, finger, &stages)?;
    println!("\nTersimpan: {finger} untuk {user}");
    Ok(())
}

fn verify(user: &str, tries: usize) -> Result<()> {
    install_ctrlc();
    let tpls = store::user_templates(user)?;
    if tpls.is_empty() {
        bail!("{user} belum mendaftarkan jari");
    }
    let prints: Vec<&[Vec<matcher::Feature>]> = tpls.iter().map(|t| t.1.as_slice()).collect();
    let mut on = say;
    let mut e = Engine { s: started_session()?, fpn: store::load_calibration()?, on: &mut on, cancel: &cancelled };
    let mut first = true;
    for _ in 0..tries {
        let r = e.verify_once(&prints, !first)?;
        first = false;
        if let Some((i, s)) = r {
            let ok = s > engine::ACCEPT_INLIERS;
            println!("{} (skor {s}, {}, ambang >{})", if ok { "COCOK" } else { "tidak cocok" }, tpls[i].0, engine::ACCEPT_INLIERS);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- debug

fn read_f32(p: &str) -> Result<Vec<f32>> {
    Ok(std::fs::read(p)?.chunks_exact(4).map(|c| f32::from_le_bytes(c.try_into().unwrap())).collect())
}

fn capture_test(out: &str) -> Result<()> {
    let mut s = Session::open(store::load_key()?)?;
    let t = std::time::Instant::now();
    s.start()?;
    println!("session started ({} ms): TLS OK", t.elapsed().as_millis());
    for (m, name) in [(session::Mode::Clear, "clear"), (session::Mode::Finger, "finger")] {
        let px = s.grab(m)?;
        let f: Vec<f32> = px.iter().map(|&v| v as f32).collect();
        println!("{name:6}: min {} max {} saturation {:.3}", px.iter().min().unwrap(), px.iter().max().unwrap(), session::saturation(&px));
        session::write_pgm(&format!("{out}/{name}.pgm"), &f, session::COLS, session::ROWS, session::PIXEL_MAX)?;
    }
    Ok(())
}

fn sift_debug(frame_path: &str, out: &str) -> Result<()> {
    let frame = read_f32(frame_path)?;
    let fpn = match std::env::var("G521D_FPN") {
        Ok(p) => read_f32(&p)?,
        Err(_) => vec![0f32; matcher::ACT_PIXELS],
    };
    let img = matcher::preprocess(&frame, &fpn);
    std::fs::write(format!("{out}/pre.u8"), img.d.iter().map(|&v| v as u8).collect::<Vec<u8>>())?;
    let f = matcher::sift(&img);
    let mut s = String::new();
    for k in &f {
        s += &format!("{:.3} {:.3}", k.x, k.y);
        for d in k.desc {
            s += &format!(" {d}");
        }
        s += "\n";
    }
    std::fs::write(format!("{out}/kps.txt"), s)?;
    println!("{}x{} keypoints {}", img.w, img.h, f.len());
    Ok(())
}

fn score_debug(a: &str, b: &str) -> Result<()> {
    let fpn = vec![0f32; matcher::ACT_PIXELS];
    let fa = matcher::extract(&read_f32(a)?, &fpn);
    let fb = matcher::extract(&read_f32(b)?, &fpn);
    println!("{}", matcher::score(&fa, &fb));
    Ok(())
}

fn ds_export(path: &str, out: &str) -> Result<()> {
    let ds = ds_load(path)?;
    let fpn = fpn_from(&ds.recs.iter().map(|r| &r.1).collect::<Vec<_>>());
    for (i, (f, px)) in ds.recs.iter().enumerate() {
        let img = matcher::preprocess(px, &fpn);
        session::write_pgm(&format!("{out}/press{i:02}-f{f}.pgm"), &img.d, img.w, img.h, 255)?;
    }
    println!("exported {} images", ds.recs.len());
    Ok(())
}

const USAGE: &str = "goodix521d - Goodix 27c6:521d fingerprint driver (run as root)

  status                         sensor, key and calibration state
  pair [FIRMWARE.bin] [--yes]    pair the sensor with a private key (ERASES and reflashes it)
  setup USER FINGER1 [FINGER2]   guided: calibration + enrollment + verification test
  calibrate [N]                  calibration only (N presses over 4 fingers, default 20)
  enroll USER FINGER             enroll a finger (or use fprintd-enroll)
  verify USER [TRIES]            test verification
  list USER | delete USER [FINGER]
  daemon                         fprintd-compatible D-Bus service (started by fprintd.service)

  finger names: left-thumb, left-index-finger, ... right-index-finger, right-little-finger
  state: $G521D_STATE or /var/lib/fprint/goodix521d";

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    match a.as_slice() {
        ["status"] => status(),
        ["daemon"] => daemon::run(),
        ["pair"] => pair_cmd(pair::FW_DEFAULT_PATH, false),
        ["pair", "--yes"] => pair_cmd(pair::FW_DEFAULT_PATH, true),
        ["pair", fw] => pair_cmd(fw, false),
        ["pair", fw, "--yes"] => pair_cmd(fw, true),
        ["collect", out] => collect(out, &["jari A", "jari B", "jari C"], 10),
        ["collect", out, n] => collect(out, &["jari A", "jari B", "jari C"], n.parse()?),
        ["calibrate"] => calibrate_live(20),
        ["calibrate", n] => calibrate_live(n.parse()?),
        ["calibrate-from", p] => calibrate_from(p),
        ["eval", p] => eval(p),
        ["eval-verify", p, u] => eval_verify(p, u),
        ["eval-matrix", p] => eval_matrix(p),
        ["enroll", user, finger] => enroll(user, finger),
        ["setup", user, f1, f2] => guide::setup(user, &[f1, f2]),
        ["setup", user, f1] => guide::setup(user, &[f1]),
        ["verify", user] => verify(user, 5),
        ["verify", user, n] => verify(user, n.parse()?),
        ["list", user] => {
            println!("{}", store::list_fingers(user)?.join("\n"));
            Ok(())
        }
        ["delete", user] => store::delete_fingers(user, None),
        ["delete", user, f] => store::delete_fingers(user, Some(f)),
        ["capture-test", out] => capture_test(out),
        ["sift-debug", frame, out] => sift_debug(frame, out),
        ["score-debug", x, y] => score_debug(x, y),
        ["ds-export", p, out] => ds_export(p, out),
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2)
        }
    }
}
