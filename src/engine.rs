//! High-level operations on a started session: one press -> features,
//! enrollment, verification. Shared by the CLI and the daemon.

use crate::matcher::{self, Feature};
use crate::session::{self, Session};
use anyhow::Result;

/// Enrollment: touches in the natural spot first, then touches that must
/// add new area (the sensor only sees ~3x4 mm).
pub const ENROLL_STAGES: usize = 16;
pub const CENTRE_STAGES: usize = 8;
/// Phase 2: best score vs stored above this = same spot, ask to move.
const NOVEL_MAX: u32 = 30;
/// Accept if best inlier score > this.
pub const ACCEPT_INLIERS: u32 = 7;
const MIN_KEYPOINTS: usize = 60;
const MAX_UNCOVERED: f64 = 0.08;
const FRAMES_PER_PRESS: usize = 2;

#[derive(Debug, Clone)]
pub enum Event {
    /// waiting for the finger to be placed
    PlaceFinger,
    /// waiting for the finger to be lifted
    LiftFinger,
    /// the finger was lifted (UI may pause here)
    Lifted,
    /// press rejected: reason
    Retry(&'static str),
    /// enrollment progress (done, total)
    Progress(usize, usize),
}

#[allow(dead_code)] // the raw frame is kept for diagnostics
pub enum Press {
    Ok(Vec<Feature>, Vec<f32>),
    Retry(&'static str),
}

pub struct Engine<'a> {
    pub s: Session,
    pub fpn: Vec<f32>,
    pub on: &'a mut dyn FnMut(Event),
    pub cancel: &'a dyn Fn() -> bool,
}

impl Engine<'_> {
    /// Raw averaged frame of one press (optionally waiting for a lift first).
    pub fn raw_press(&mut self, wait_lift: bool) -> Result<Vec<f32>> {
        if wait_lift {
            (self.on)(Event::LiftFinger);
            self.s.wait_finger(false, self.cancel)?;
            (self.on)(Event::Lifted);
        }
        (self.on)(Event::PlaceFinger);
        self.s.wait_finger(true, self.cancel)?;
        self.s.press_frame(FRAMES_PER_PRESS)
    }

    pub fn press(&mut self, wait_lift: bool) -> Result<Press> {
        let frame = self.raw_press(wait_lift)?;
        if session::uncovered(&frame) > MAX_UNCOVERED {
            return Ok(Press::Retry("cover the whole sensor"));
        }
        let f = matcher::extract(&frame, &self.fpn);
        if f.len() < MIN_KEYPOINTS {
            return Ok(Press::Retry("poor press, try again"));
        }
        Ok(Press::Ok(f, frame))
    }

    pub fn enroll(&mut self) -> Result<Vec<Vec<Feature>>> {
        let mut stages: Vec<Vec<Feature>> = Vec::new();
        let mut first = true;
        (self.on)(Event::Progress(0, ENROLL_STAGES));
        while stages.len() < ENROLL_STAGES {
            let p = self.press(!first)?;
            first = false;
            let f = match p {
                Press::Retry(why) => {
                    (self.on)(Event::Retry(why));
                    continue;
                }
                Press::Ok(f, _) => f,
            };
            if stages.len() >= CENTRE_STAGES {
                let best = stages.iter().map(|s| matcher::score(s, &f)).max().unwrap_or(0);
                if best > NOVEL_MAX {
                    (self.on)(Event::Retry("move your finger slightly"));
                    continue;
                }
            }
            stages.push(f);
            (self.on)(Event::Progress(stages.len(), ENROLL_STAGES));
        }
        Ok(stages)
    }

    /// One verify press against several prints. Returns Some((index, score))
    /// of the best print, or None on a press that must be retried.
    pub fn verify_once(&mut self, prints: &[&[Vec<Feature>]], wait_lift: bool) -> Result<Option<(usize, u32)>> {
        match self.press(wait_lift)? {
            Press::Retry(why) => {
                (self.on)(Event::Retry(why));
                Ok(None)
            }
            Press::Ok(f, _) => {
                let mut best = (0, 0);
                for (i, p) in prints.iter().enumerate() {
                    let s = p.iter().map(|st| matcher::score(st, &f)).max().unwrap_or(0);
                    if s > best.1 {
                        best = (i, s);
                    }
                }
                Ok(Some(best))
            }
        }
    }
}
