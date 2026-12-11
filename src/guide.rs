//! Guided, plain-language terminal flows (Indonesian): calibration data,
//! enrollment and a verification test for two fingers.

use crate::engine::{self, Engine, Event, Press};
use crate::matcher::{self, Feature};
use crate::session::{self, Session};
use crate::store;
use anyhow::{Result, bail};
use std::cell::RefCell;
use std::io::Write;
use std::rc::Rc;
use std::time::Duration;

const PAUSE_AFTER_LIFT: Duration = Duration::from_millis(900);
const SWITCH_COUNTDOWN: u64 = 5;

pub fn finger_id(name: &str) -> &'static str {
    match name {
        "left-thumb" => "JEMPOL KIRI",
        "left-index-finger" => "TELUNJUK KIRI",
        "left-middle-finger" => "JARI TENGAH KIRI",
        "left-ring-finger" => "JARI MANIS KIRI",
        "left-little-finger" => "KELINGKING KIRI",
        "right-thumb" => "JEMPOL KANAN",
        "right-index-finger" => "TELUNJUK KANAN",
        "right-middle-finger" => "JARI TENGAH KANAN",
        "right-ring-finger" => "JARI MANIS KANAN",
        "right-little-finger" => "KELINGKING KANAN",
        _ => "JARI",
    }
}

fn flush() {
    let _ = std::io::stdout().flush();
}

fn sleep(d: Duration) {
    std::thread::sleep(d);
}

pub fn banner(title: &str) {
    println!("\n{}", "=".repeat(60));
    println!("  {title}");
    println!("{}", "=".repeat(60));
}

fn countdown(msg: &str) {
    println!();
    for i in (1..=SWITCH_COUNTDOWN).rev() {
        print!("\r  >>> {msg} — mulai dalam {i} detik ...   ");
        flush();
        sleep(Duration::from_secs(1));
    }
    println!("\r  >>> {msg} — MULAI                     ");
}

/// Shared prompt state for engine events.
#[derive(Default)]
struct Ui {
    finger: String,
    step: usize,
    total: usize,
    hint: String,
}

fn ui_handler(ui: Rc<RefCell<Ui>>) -> impl FnMut(Event) {
    move |e| {
        let u = ui.borrow();
        match e {
            Event::LiftFinger => {}
            Event::Lifted => sleep(PAUSE_AFTER_LIFT),
            Event::PlaceFinger => {
                print!("  [{:>2}/{}] Tempelkan {}{} ... ", u.step + 1, u.total, u.finger, u.hint);
                flush();
            }
            Event::Retry(why) => println!("✗ ulangi: {}", crate::indo(why)),
            Event::Progress(..) => {}
        }
    }
}

fn wait_lift(e: &mut Engine) -> Result<()> {
    e.s.wait_finger(false, e.cancel)?;
    Ok(())
}

// ------------------------------------------------------------ calibration

/// Calibration presses for each finger: natural placement, full lift between.
/// Returns (finger index, raw frame) records.
fn calibration(e: &mut Engine, ui: &Rc<RefCell<Ui>>, fingers: &[&str], per: usize) -> Result<Vec<(u8, Vec<f32>)>> {
    let mut recs: Vec<(u8, Vec<f32>)> = Vec::new();
    let zero = vec![0f32; matcher::ACT_PIXELS];
    let mut last_prev: Option<Vec<Feature>> = None;
    for (fi, f) in fingers.iter().enumerate() {
        let name = finger_id(f);
        {
            let mut u = ui.borrow_mut();
            u.finger = name.into();
            u.total = per;
            u.step = 0;
            u.hint = String::new();
        }
        if fi > 0 {
            println!("\n  Angkat {} dari sensor.", finger_id(fingers[fi - 1]));
            wait_lift(e)?;
        }
        countdown(&format!("Siapkan {name}"));
        let mut k = 0;
        let mut first_of_finger = true;
        while k < per {
            ui.borrow_mut().step = k;
            let frame = e.raw_press(k > 0 || fi > 0)?;
            let unc = session::uncovered(&frame);
            if unc > 0.08 {
                println!("✗ ulangi: tutupi seluruh sensor ({:.0}% belum tertutup)", unc * 100.0);
                continue;
            }
            // guard: first press of a new finger must not be the previous finger
            if first_of_finger && let Some(prev) = &last_prev {
                let s = matcher::score(prev, &matcher::extract(&frame, &zero));
                if s > 30 {
                    println!("✗ sepertinya masih jari sebelumnya — pakai {name}");
                    continue;
                }
            }
            first_of_finger = false;
            k += 1;
            if k == per {
                last_prev = Some(matcher::extract(&frame, &zero));
            }
            recs.push((fi as u8, frame));
            println!("✓ terekam, angkat jari");
        }
    }
    Ok(recs)
}

// -------------------------------------------------------------- enrollment

fn enroll(e_on: &mut Engine, ui: &Rc<RefCell<Ui>>, finger: &str) -> Result<Vec<Vec<Feature>>> {
    let name = finger_id(finger);
    let mut stages: Vec<Vec<Feature>> = Vec::new();
    let total = engine::ENROLL_STAGES;
    {
        let mut u = ui.borrow_mut();
        u.finger = name.into();
        u.total = total;
        u.hint = " (posisi biasa)".into();
    }
    println!("  Bagian 1: {} sentuhan di POSISI BIASA kamu (sama setiap kali).", engine::CENTRE_STAGES);
    println!("  Bagian 2: {} sentuhan digeser SEDIKIT (±1 mm) — atas, bawah, kiri, kanan, ujung jari.", total - engine::CENTRE_STAGES);
    countdown(&format!("Siapkan {name}"));
    let dirs = ["sedikit ke ATAS", "sedikit ke BAWAH", "sedikit ke KIRI", "sedikit ke KANAN", "pakai UJUNG jari", "agak MIRING", "sedikit ke ATAS", "sedikit ke BAWAH"];
    let mut first = true;
    while stages.len() < total {
        {
            let mut u = ui.borrow_mut();
            u.step = stages.len();
            u.hint = if stages.len() < engine::CENTRE_STAGES {
                " (posisi biasa)".into()
            } else {
                format!(" ({})", dirs[(stages.len() - engine::CENTRE_STAGES) % dirs.len()])
            };
        }
        if stages.len() == engine::CENTRE_STAGES && !first {
            println!("\n  -- Bagian 1 selesai. Sekarang GESER SEDIKIT setiap sentuhan sesuai petunjuk. --");
        }
        let p = e_on.press(!first)?;
        first = false;
        let f = match p {
            Press::Retry(why) => {
                println!("✗ ulangi: {}", crate::indo(why));
                continue;
            }
            Press::Ok(f, _) => f,
        };
        if stages.len() >= engine::CENTRE_STAGES {
            let best = stages.iter().map(|s| matcher::score(s, &f)).max().unwrap_or(0);
            if best > 30 {
                println!("✗ terlalu mirip posisi sebelumnya, geser sedikit lagi");
                continue;
            }
        }
        stages.push(f);
        println!("✓ {}/{} — angkat jari", stages.len(), total);
    }
    Ok(stages)
}

// ------------------------------------------------------------ verification

struct Trial {
    expect: Option<String>,
    label: String,
}

fn verify_test(e: &mut Engine, ui: &Rc<RefCell<Ui>>, user: &str, enrolled: &[String], rounds: usize, out: &mut Vec<(u8, Vec<f32>)>) -> Result<Vec<(String, bool, bool, u32)>> {
    let tpls = store::user_templates(user)?;
    let prints: Vec<&[Vec<Feature>]> = tpls.iter().map(|t| t.1.as_slice()).collect();
    let mut trials: Vec<Trial> = Vec::new();
    for f in enrolled {
        trials.push(Trial { expect: Some(f.clone()), label: finger_id(f).into() });
    }
    trials.push(Trial { expect: None, label: "jari yang TIDAK didaftarkan (mis. KELINGKING)".into() });
    let mut results = Vec::new();
    for (ti, t) in trials.iter().enumerate() {
        {
            let mut u = ui.borrow_mut();
            u.finger = t.label.clone();
            u.total = rounds;
            u.hint = String::new();
        }
        println!("\n  Angkat jari dari sensor.");
        wait_lift(e)?;
        let expect_txt = if t.expect.is_some() { "harus COCOK" } else { "harus DITOLAK" };
        countdown(&format!("Siapkan {} ({expect_txt})", t.label));
        let mut k = 0;
        while k < rounds {
            ui.borrow_mut().step = k;
            let frame = e.raw_press(k > 0)?;
            if session::uncovered(&frame) > 0.08 {
                println!("✗ ulangi: tutupi seluruh sensor");
                continue;
            }
            let f = matcher::extract(&frame, &e.fpn);
            let mut best = (0usize, 0u32);
            for (i, p) in prints.iter().enumerate() {
                let s = p.iter().map(|st| matcher::score(st, &f)).max().unwrap_or(0);
                if s > best.1 {
                    best = (i, s);
                }
            }
            let matched = best.1 > engine::ACCEPT_INLIERS;
            let correct = match &t.expect {
                Some(x) => matched && &tpls[best.0].0 == x,
                None => !matched,
            };
            println!(
                "{} {} (skor {}, ambang > {})",
                if correct { "✓" } else { "✗" },
                if matched { format!("COCOK dengan {}", finger_id(&tpls[best.0].0)) } else { "DITOLAK".into() },
                best.1,
                engine::ACCEPT_INLIERS
            );
            out.push((ti as u8, frame));
            results.push((t.label.clone(), t.expect.is_some(), matched, best.1));
            k += 1;
        }
    }
    Ok(results)
}

// ------------------------------------------------------------------ setup

pub fn setup(user: &str, fingers: &[&str]) -> Result<()> {
    for f in fingers {
        if !store::FINGERS.contains(f) {
            bail!("nama jari harus salah satu dari: {}", store::FINGERS.join(", "));
        }
    }
    store::user_dir(user)?;
    crate::install_ctrlc();
    let names: Vec<&str> = fingers.iter().map(|f| finger_id(f)).collect();
    println!("Panduan setup sidik jari untuk '{user}' — jari: {}", names.join(" dan "));
    println!("Sensor ada di TOMBOL POWER. Setiap kali: tempelkan jari sampai muncul ✓, lalu ANGKAT penuh.");
    println!("Program menunggu kamu mengangkat jari dan memberi jeda sebelum sentuhan berikutnya.");
    println!("Tekan Ctrl-C kapan saja untuk berhenti.");

    let ui = Rc::new(RefCell::new(Ui::default()));
    let mut on = ui_handler(ui.clone());
    let mut s = Session::open(store::load_key()?)?;
    s.start()?;
    let mut e = Engine { s, fpn: vec![0.0; matcher::ACT_PIXELS], on: &mut on, cancel: &crate::cancelled };

    banner("LANGKAH 1 dari 3 — KALIBRASI (10 sentuhan per jari)");
    println!("  Tempel di posisi biasa kamu, tidak perlu digeser.");
    let recs = calibration(&mut e, &ui, fingers, 10)?;
    crate::ds_save(store::state_dir().join("dataset.bin").to_str().unwrap(), &crate::Dataset { recs: recs.clone() })?;
    let fpn = crate::fpn_from(&recs.iter().map(|r| &r.1).collect::<Vec<_>>());
    store::save_calibration(&fpn)?;
    e.fpn = fpn;
    println!("\n  ✓ Kalibrasi tersimpan.");

    for (i, f) in fingers.iter().enumerate() {
        banner(&format!("LANGKAH 2 dari 3 — PENDAFTARAN {} ({}/{})", finger_id(f), i + 1, fingers.len()));
        println!("\n  Angkat jari dari sensor.");
        wait_lift(&mut e)?;
        let st = enroll(&mut e, &ui, f)?;
        store::save_template(user, f, &st)?;
        println!("\n  ✓ {} terdaftar.", finger_id(f));
    }

    banner("LANGKAH 3 dari 3 — UJI VERIFIKASI");
    println!("  Program akan menyebut jari mana yang dipakai. 4 sentuhan per jari.");
    let enrolled: Vec<String> = fingers.iter().map(|s| s.to_string()).collect();
    let mut vrecs = Vec::new();
    let res = verify_test(&mut e, &ui, user, &enrolled, 4, &mut vrecs)?;
    crate::ds_save(store::state_dir().join("verify.bin").to_str().unwrap(), &crate::Dataset { recs: vrecs })?;

    banner("HASIL");
    let genu: Vec<_> = res.iter().filter(|r| r.1).collect();
    let imp: Vec<_> = res.iter().filter(|r| !r.1).collect();
    println!("  Jari terdaftar diterima : {}/{}", genu.iter().filter(|r| r.2).count(), genu.len());
    println!("  Jari lain ditolak       : {}/{}", imp.iter().filter(|r| !r.2).count(), imp.len());
    println!("  Skor jari terdaftar     : {:?}", genu.iter().map(|r| r.3).collect::<Vec<_>>());
    println!("  Skor jari lain          : {:?}", imp.iter().map(|r| r.3).collect::<Vec<_>>());
    println!("\n  Selesai! Salin bagian HASIL ini ke Claude.");
    Ok(())
}
