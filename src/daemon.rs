//! fprintd-compatible D-Bus service (net.reactivated.Fprint) for the 521d.
//!
//! Replaces fprintd's daemon (via a systemd drop-in on fprintd.service), so
//! the stock clients keep working: pam_fprintd (SDDM, lock screens, sudo),
//! fprintd-enroll / -verify / -list / -delete.
//!
//! Permissions follow fprintd's polkit defaults:
//!   verify / list own prints   : the caller's own user (root: anyone)
//!   claim for another user     : root only
//!   enroll / delete            : polkit net.reactivated.fprint.device.enroll
//!                                (auth_self_keep for active sessions), root bypasses

use crate::engine::{self, Engine, Event};
use crate::session::Session;
use crate::store;
use anyhow::Result;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::zvariant::{ObjectPath, OwnedObjectPath, Value};
use zbus::{Connection, interface};

const BUS_NAME: &str = "net.reactivated.Fprint";
const MANAGER_PATH: &str = "/net/reactivated/Fprint/Manager";
const DEVICE_PATH: &str = "/net/reactivated/Fprint/Device/0";
const DEVICE_IFACE: &str = "net.reactivated.Fprint.Device";

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "net.reactivated.Fprint.Error")]
pub enum FpError {
    #[zbus(error)]
    ZBus(zbus::Error),
    ClaimDevice(String),
    AlreadyInUse(String),
    Internal(String),
    PermissionDenied(String),
    NoEnrolledPrints(String),
    NoActionInProgress(String),
    InvalidFingername(String),
    NoSuchDevice(String),
    PrintsNotDeleted(String),
}

type FpResult<T> = std::result::Result<T, FpError>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Verify,
    Enroll,
}

struct Action {
    kind: Kind,
    cancel: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<()>,
}

struct Claim {
    sender: String,
    user: String,
}

#[derive(Default)]
struct State {
    claim: Option<Claim>,
    action: Option<Action>,
}

#[derive(Clone)]
struct Shared {
    st: Arc<Mutex<State>>,
}

fn user_of_uid(uid: u32) -> FpResult<String> {
    nix::unistd::User::from_uid(uid.into())
        .ok()
        .flatten()
        .map(|u| u.name)
        .ok_or_else(|| FpError::Internal(format!("no user for uid {uid}")))
}

fn uid_of_user(name: &str) -> FpResult<u32> {
    nix::unistd::User::from_name(name)
        .ok()
        .flatten()
        .map(|u| u.uid.as_raw())
        .ok_or_else(|| FpError::PermissionDenied(format!("unknown user {name}")))
}

async fn caller(conn: &Connection, hdr: &Header<'_>) -> FpResult<(String, u32)> {
    let sender = hdr.sender().ok_or_else(|| FpError::Internal("no sender".into()))?.to_string();
    let dbus = zbus::fdo::DBusProxy::new(conn).await?;
    let uid = dbus
        .get_connection_unix_user(zbus::names::BusName::try_from(sender.as_str()).map_err(|e| FpError::Internal(e.to_string()))?)
        .await
        .map_err(|e| FpError::Internal(e.to_string()))?;
    Ok((sender, uid))
}

/// Resolve "" to the caller's own name; other users need root.
fn resolve_user(username: &str, uid: u32) -> FpResult<String> {
    if username.is_empty() {
        return user_of_uid(uid);
    }
    if uid != 0 && uid_of_user(username)? != uid {
        return Err(FpError::PermissionDenied("not allowed to act for another user".into()));
    }
    Ok(username.to_string())
}

/// polkit CheckAuthorization for the bus name (with interactive auth).
async fn polkit_allows(conn: &Connection, sender: &str, uid: u32, action: &str) -> bool {
    if uid == 0 {
        return true;
    }
    let r: zbus::Result<(bool, bool, HashMap<String, String>)> = async {
        let p = zbus::Proxy::new(conn, "org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority", "org.freedesktop.PolicyKit1.Authority").await?;
        let mut subj: HashMap<&str, Value> = HashMap::new();
        subj.insert("name", Value::from(sender));
        let details: HashMap<&str, &str> = HashMap::new();
        p.call("CheckAuthorization", &(("system-bus-name", subj), action, details, 1u32, "")).await
    }
    .await;
    match r {
        Ok((authorized, _, _)) => authorized,
        Err(e) => {
            eprintln!("polkit: {e}");
            false
        }
    }
}

fn emit(conn: &zbus::blocking::Connection, signal: &str, body: &(impl serde::Serialize + zbus::zvariant::DynamicType)) {
    if let Err(e) = conn.emit_signal(None::<zbus::names::BusName>, DEVICE_PATH, DEVICE_IFACE, signal, body) {
        eprintln!("emit {signal}: {e}");
    }
}

fn retry_name(kind: Kind, why: &str) -> String {
    let base = match why {
        "cover the whole sensor" => "finger-not-centered",
        "move your finger slightly" => "remove-and-retry",
        _ => "retry-scan",
    };
    format!("{}-{base}", if kind == Kind::Verify { "verify" } else { "enroll" })
}

fn open_engine_session() -> Result<(Session, Vec<f32>)> {
    let fpn = store::load_calibration()?;
    let mut s = Session::open(store::load_key()?)?;
    s.start()?;
    Ok((s, fpn))
}

fn verify_worker(conn: zbus::blocking::Connection, user: String, finger: Option<String>, cancel: Arc<AtomicBool>, sender: String) {
    let tpls = match store::user_templates(&user) {
        Ok(t) => t.into_iter().filter(|(f, _)| finger.as_ref().is_none_or(|x| x == f)).collect::<Vec<_>>(),
        Err(_) => Vec::new(),
    };
    if tpls.is_empty() {
        emit(&conn, "VerifyStatus", &("verify-no-match", true));
        return;
    }
    let (s, fpn) = match open_engine_session() {
        Ok(x) => x,
        Err(e) => {
            eprintln!("verify: sensor: {e:#}");
            emit(&conn, "VerifyStatus", &("verify-disconnected", true));
            return;
        }
    };
    let prints: Vec<&[Vec<crate::matcher::Feature>]> = tpls.iter().map(|t| t.1.as_slice()).collect();
    let alive = client_alive(&conn, sender);
    let cancelled = || cancel.load(Ordering::Relaxed) || !alive();
    let mut on = |_e: Event| {};
    let mut eng = Engine { s, fpn, on: &mut on, cancel: &cancelled };
    loop {
        // always wait for a lift first so a resting finger is not re-scanned
        match eng.verify_once(&prints, true) {
            Ok(None) => emit(&conn, "VerifyStatus", &(retry_name(Kind::Verify, "retry"), false)),
            Ok(Some((i, score))) => {
                let ok = score > engine::ACCEPT_INLIERS;
                eprintln!("verify {user}: best {} score {score} -> {}", tpls[i].0, if ok { "match" } else { "no match" });
                if ok {
                    emit(&conn, "VerifyFingerMatched", &(tpls[i].0.as_str(),));
                }
                emit(&conn, "VerifyStatus", &(if ok { "verify-match" } else { "verify-no-match" }, true));
                return;
            }
            Err(e) => {
                if !cancelled() {
                    eprintln!("verify: {e:#}");
                    emit(&conn, "VerifyStatus", &("verify-unknown-error", true));
                }
                return;
            }
        }
    }
}

fn enroll_worker(conn: zbus::blocking::Connection, user: String, finger: String, cancel: Arc<AtomicBool>, sender: String) {
    let (s, fpn) = match open_engine_session() {
        Ok(x) => x,
        Err(e) => {
            eprintln!("enroll: sensor: {e:#}");
            emit(&conn, "EnrollStatus", &("enroll-disconnected", true));
            return;
        }
    };
    let alive = client_alive(&conn, sender);
    let cancelled = || cancel.load(Ordering::Relaxed) || !alive();
    let c2 = conn.clone();
    let mut on = move |e: Event| match e {
        Event::Progress(d, _) if d > 0 => emit(&c2, "EnrollStatus", &("enroll-stage-passed", false)),
        Event::Retry(why) => emit(&c2, "EnrollStatus", &(retry_name(Kind::Enroll, why), false)),
        _ => {}
    };
    let mut eng = Engine { s, fpn, on: &mut on, cancel: &cancelled };
    match eng.enroll() {
        Ok(stages) => match store::save_template(&user, &finger, &stages) {
            Ok(()) => {
                eprintln!("enrolled {finger} for {user}");
                emit(&conn, "EnrollStatus", &("enroll-completed", true));
            }
            Err(e) => {
                eprintln!("enroll save: {e:#}");
                emit(&conn, "EnrollStatus", &("enroll-failed", true));
            }
        },
        Err(e) => {
            if !cancelled() {
                eprintln!("enroll: {e:#}");
                emit(&conn, "EnrollStatus", &("enroll-unknown-error", true));
            }
        }
    }
}

/// Returns a closure telling whether the claiming client is still on the bus
/// (checked at most once a second).
fn client_alive(conn: &zbus::blocking::Connection, sender: String) -> impl Fn() -> bool {
    let proxy = zbus::blocking::fdo::DBusProxy::new(conn).ok();
    let last = Mutex::new((Instant::now(), true));
    move || {
        let mut l = last.lock().unwrap();
        if l.0.elapsed() > Duration::from_secs(1) {
            let ok = match (&proxy, zbus::names::BusName::try_from(sender.as_str())) {
                (Some(p), Ok(n)) => p.name_has_owner(n).unwrap_or(true),
                _ => true,
            };
            *l = (Instant::now(), ok);
        }
        l.1
    }
}

struct Manager;

#[interface(name = "net.reactivated.Fprint.Manager")]
impl Manager {
    fn get_devices(&self) -> Vec<OwnedObjectPath> {
        vec![ObjectPath::try_from(DEVICE_PATH).unwrap().into()]
    }
    fn get_default_device(&self) -> OwnedObjectPath {
        ObjectPath::try_from(DEVICE_PATH).unwrap().into()
    }
}

struct Device {
    sh: Shared,
}

impl Device {
    /// Drop a claim whose client has left the bus.
    async fn reap(&self, conn: &Connection) {
        let sender = self.sh.st.lock().unwrap().claim.as_ref().map(|c| c.sender.clone());
        if let Some(s) = sender {
            let gone = match zbus::fdo::DBusProxy::new(conn).await {
                Ok(p) => match zbus::names::BusName::try_from(s.as_str()) {
                    Ok(n) => !p.name_has_owner(n).await.unwrap_or(true),
                    Err(_) => false,
                },
                Err(_) => false,
            };
            if gone {
                eprintln!("dropping stale claim of {s}");
                self.stop_action(true);
                self.sh.st.lock().unwrap().claim = None;
            }
        }
    }

    fn check_claimed(&self, sender: &str) -> FpResult<String> {
        let st = self.sh.st.lock().unwrap();
        match &st.claim {
            None => Err(FpError::ClaimDevice("Device was not claimed before use".into())),
            Some(c) if c.sender != sender => Err(FpError::AlreadyInUse("Device already in use by another user".into())),
            Some(c) => Ok(c.user.clone()),
        }
    }

    fn stop_action(&self, _force: bool) -> Option<Kind> {
        let a = self.sh.st.lock().unwrap().action.take();
        a.map(|a| {
            a.cancel.store(true, Ordering::Relaxed);
            let _ = a.thread.join();
            a.kind
        })
    }

    fn busy(&self) -> bool {
        let mut st = self.sh.st.lock().unwrap();
        if st.action.as_ref().is_some_and(|a| a.thread.is_finished()) {
            st.action = None;
        }
        st.action.is_some()
    }

    fn start(&self, kind: Kind, f: impl FnOnce(Arc<AtomicBool>) + Send + 'static) {
        let cancel = Arc::new(AtomicBool::new(false));
        let c2 = cancel.clone();
        let thread = std::thread::spawn(move || f(c2));
        self.sh.st.lock().unwrap().action = Some(Action { kind, cancel, thread });
    }
}

#[interface(name = "net.reactivated.Fprint.Device")]
impl Device {
    async fn list_enrolled_fingers(&self, username: &str, #[zbus(connection)] conn: &Connection, #[zbus(header)] hdr: Header<'_>) -> std::result::Result<Vec<String>, FpError> {
        let (_, uid) = caller(conn, &hdr).await?;
        let user = resolve_user(username, uid)?;
        let f = store::list_fingers(&user).map_err(|e| FpError::Internal(e.to_string()))?;
        if f.is_empty() {
            return Err(FpError::NoEnrolledPrints("Failed to discover prints".into()));
        }
        Ok(f)
    }

    async fn delete_enrolled_fingers(&self, username: &str, #[zbus(connection)] conn: &Connection, #[zbus(header)] hdr: Header<'_>) -> std::result::Result<(), FpError> {
        let (sender, uid) = caller(conn, &hdr).await?;
        let user = resolve_user(username, uid)?;
        if !polkit_allows(conn, &sender, uid, "net.reactivated.fprint.device.enroll").await {
            return Err(FpError::PermissionDenied("Not Authorized: net.reactivated.fprint.device.enroll".into()));
        }
        store::delete_fingers(&user, None).map_err(|e| FpError::PrintsNotDeleted(e.to_string()))
    }

    async fn delete_enrolled_fingers2(&self, #[zbus(connection)] conn: &Connection, #[zbus(header)] hdr: Header<'_>) -> std::result::Result<(), FpError> {
        let (sender, uid) = caller(conn, &hdr).await?;
        let user = self.check_claimed(&sender)?;
        if !polkit_allows(conn, &sender, uid, "net.reactivated.fprint.device.enroll").await {
            return Err(FpError::PermissionDenied("Not Authorized: net.reactivated.fprint.device.enroll".into()));
        }
        store::delete_fingers(&user, None).map_err(|e| FpError::PrintsNotDeleted(e.to_string()))
    }

    async fn delete_enrolled_finger(&self, finger_name: &str, #[zbus(connection)] conn: &Connection, #[zbus(header)] hdr: Header<'_>) -> std::result::Result<(), FpError> {
        let (sender, uid) = caller(conn, &hdr).await?;
        let user = self.check_claimed(&sender)?;
        if !store::FINGERS.contains(&finger_name) {
            return Err(FpError::InvalidFingername("Invalid finger name".into()));
        }
        if !polkit_allows(conn, &sender, uid, "net.reactivated.fprint.device.enroll").await {
            return Err(FpError::PermissionDenied("Not Authorized: net.reactivated.fprint.device.enroll".into()));
        }
        store::delete_fingers(&user, Some(finger_name)).map_err(|e| FpError::PrintsNotDeleted(e.to_string()))
    }

    async fn claim(&self, username: &str, #[zbus(connection)] conn: &Connection, #[zbus(header)] hdr: Header<'_>) -> std::result::Result<(), FpError> {
        let (sender, uid) = caller(conn, &hdr).await?;
        let user = resolve_user(username, uid)?;
        self.reap(conn).await;
        let mut st = self.sh.st.lock().unwrap();
        if st.claim.is_some() {
            return Err(FpError::AlreadyInUse("Device was already claimed".into()));
        }
        st.claim = Some(Claim { sender, user });
        Ok(())
    }

    async fn release(&self, #[zbus(connection)] conn: &Connection, #[zbus(header)] hdr: Header<'_>) -> std::result::Result<(), FpError> {
        let (sender, _) = caller(conn, &hdr).await?;
        self.check_claimed(&sender)?;
        self.stop_action(true);
        self.sh.st.lock().unwrap().claim = None;
        Ok(())
    }

    async fn verify_start(&self, finger_name: &str, #[zbus(connection)] conn: &Connection, #[zbus(header)] hdr: Header<'_>, #[zbus(signal_emitter)] em: SignalEmitter<'_>) -> std::result::Result<(), FpError> {
        let (sender, _) = caller(conn, &hdr).await?;
        let user = self.check_claimed(&sender)?;
        if self.busy() {
            return Err(FpError::AlreadyInUse("Action already in progress".into()));
        }
        let finger = if finger_name.is_empty() || finger_name == "any" { None } else { Some(finger_name.to_string()) };
        let have = store::list_fingers(&user).map_err(|e| FpError::Internal(e.to_string()))?;
        let have: Vec<String> = have.into_iter().filter(|f| finger.as_ref().is_none_or(|x| x == f)).collect();
        if have.is_empty() {
            return Err(FpError::NoEnrolledPrints("No fingerprints enrolled".into()));
        }
        let selected = if have.len() == 1 { have[0].clone() } else { "any".to_string() };
        let bconn = zbus::blocking::Connection::from(conn.clone());
        self.start(Kind::Verify, move |cancel| verify_worker(bconn, user, finger, cancel, sender));
        Device::verify_finger_selected(&em, &selected).await?;
        Ok(())
    }

    async fn verify_stop(&self, #[zbus(connection)] conn: &Connection, #[zbus(header)] hdr: Header<'_>) -> std::result::Result<(), FpError> {
        let (sender, _) = caller(conn, &hdr).await?;
        self.check_claimed(&sender)?;
        match self.stop_action(false) {
            Some(Kind::Verify) => Ok(()),
            _ => Ok(()), // fprintd tolerates VerifyStop after a finished verify
        }
    }

    async fn enroll_start(&self, finger_name: &str, #[zbus(connection)] conn: &Connection, #[zbus(header)] hdr: Header<'_>) -> std::result::Result<(), FpError> {
        let (sender, uid) = caller(conn, &hdr).await?;
        let user = self.check_claimed(&sender)?;
        if !store::FINGERS.contains(&finger_name) {
            return Err(FpError::InvalidFingername("Invalid finger name".into()));
        }
        if !polkit_allows(conn, &sender, uid, "net.reactivated.fprint.device.enroll").await {
            return Err(FpError::PermissionDenied("Not Authorized: net.reactivated.fprint.device.enroll".into()));
        }
        if self.busy() {
            return Err(FpError::AlreadyInUse("Action already in progress".into()));
        }
        if store::load_calibration().is_err() {
            return Err(FpError::Internal("sensor not calibrated: run sudo goodix521d setup USER FINGER (or calibrate)".into()));
        }
        let finger = finger_name.to_string();
        let bconn = zbus::blocking::Connection::from(conn.clone());
        self.start(Kind::Enroll, move |cancel| enroll_worker(bconn, user, finger, cancel, sender));
        Ok(())
    }

    async fn enroll_stop(&self, #[zbus(connection)] conn: &Connection, #[zbus(header)] hdr: Header<'_>) -> std::result::Result<(), FpError> {
        let (sender, _) = caller(conn, &hdr).await?;
        self.check_claimed(&sender)?;
        self.stop_action(false);
        Ok(())
    }

    #[zbus(signal)]
    async fn verify_finger_selected(em: &SignalEmitter<'_>, finger_name: &str) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn verify_finger_matched(em: &SignalEmitter<'_>, finger_name: &str) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn verify_status(em: &SignalEmitter<'_>, result: &str, done: bool) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn enroll_status(em: &SignalEmitter<'_>, result: &str, done: bool) -> zbus::Result<()>;

    #[zbus(property, name = "name")]
    fn name(&self) -> String {
        "Goodix 27c6:521d (goodix521d)".into()
    }

    #[zbus(property, name = "num-enroll-stages")]
    fn num_enroll_stages(&self) -> i32 {
        engine::ENROLL_STAGES as i32
    }

    #[zbus(property, name = "scan-type")]
    fn scan_type(&self) -> String {
        "press".into()
    }

    #[zbus(property, name = "finger-present")]
    fn finger_present(&self) -> bool {
        false
    }

    #[zbus(property, name = "finger-needed")]
    fn finger_needed(&self) -> bool {
        self.sh.st.lock().unwrap().action.as_ref().is_some_and(|a| !a.thread.is_finished())
    }
}

pub fn run() -> Result<()> {
    zbus::block_on(async {
        let sh = Shared { st: Arc::new(Mutex::new(State::default())) };
        // G521D_SESSION_BUS=1: serve on the session bus (testing without root)
        let builder = if std::env::var_os("G521D_SESSION_BUS").is_some() {
            zbus::connection::Builder::session()?
        } else {
            zbus::connection::Builder::system()?
        };
        let _conn = builder
            .name(BUS_NAME)?
            .serve_at(MANAGER_PATH, Manager)?
            .serve_at(DEVICE_PATH, Device { sh })?
            .build()
            .await?;
        eprintln!("goodix521d: serving {BUS_NAME} (state {})", store::state_dir().display());
        std::future::pending::<()>().await;
        Ok(())
    })
}
