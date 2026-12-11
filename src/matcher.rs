//! Fingerprint feature extraction and matching, pure Rust.
//!
//! Pipeline (after github.com/Iverik/goodix-521d-linux, which measured it on
//! this sensor): crop the 1-px dead border -> log(x+1) - FPN (log-domain fixed
//! pattern from calibration) -> local mean/variance normalisation (sigma 4)
//! -> blur 0.7 -> x3 cubic upscale -> u8 (1st..99th percentile) -> SIFT.
//! Score = inliers of a RANSAC similarity transform between ratio-test
//! matches (scale-checked), max of both directions.
//!
//! The SIFT here follows OpenCV's implementation (doubled base image, 3
//! layers/octave, sigma 1.6, contrastThreshold 0.01, edgeThreshold 20).

use crate::session::{COLS, ROWS};
use anyhow::{Result, bail};

pub const ACT_COLS: usize = COLS - 2;
pub const ACT_ROWS: usize = ROWS - 2;
pub const ACT_PIXELS: usize = ACT_COLS * ACT_ROWS;
const UPSCALE: usize = 3;

// ---------------------------------------------------------------- image

#[derive(Clone)]
pub struct Img {
    pub w: usize,
    pub h: usize,
    pub d: Vec<f32>,
}

impl Img {
    fn new(w: usize, h: usize) -> Self {
        Img { w, h, d: vec![0.0; w * h] }
    }
    #[inline]
    fn at(&self, x: usize, y: usize) -> f32 {
        self.d[y * self.w + x]
    }
    #[inline]
    fn at_i(&self, x: isize, y: isize) -> f32 {
        self.d[y as usize * self.w + x as usize]
    }
}

#[derive(Clone, Copy)]
enum Border {
    /// fedcba|abcdef (scipy 'reflect', OpenCV BORDER_REFLECT)
    Reflect,
    /// gfedcb|abcdef (OpenCV default BORDER_REFLECT_101)
    Reflect101,
}

fn border_idx(i: isize, n: usize, b: Border) -> usize {
    let n = n as isize;
    if n == 1 {
        return 0;
    }
    let mut i = i;
    loop {
        if i < 0 {
            i = match b {
                Border::Reflect => -i - 1,
                Border::Reflect101 => -i,
            };
        } else if i >= n {
            i = match b {
                Border::Reflect => 2 * n - i - 1,
                Border::Reflect101 => 2 * n - i - 2,
            };
        } else {
            return i as usize;
        }
    }
}

fn gauss_kernel(sigma: f64) -> Vec<f32> {
    // OpenCV, float images: ksize = round(sigma*8+1)|1
    let ks = (((sigma * 8.0 + 1.0).round() as i64) | 1) as usize;
    let half = (ks / 2) as isize;
    let mut k: Vec<f64> = (-half..=half).map(|x| (-(x * x) as f64 / (2.0 * sigma * sigma)).exp()).collect();
    let s: f64 = k.iter().sum();
    k.iter_mut().for_each(|v| *v /= s);
    k.into_iter().map(|v| v as f32).collect()
}

fn gauss(img: &Img, sigma: f64, b: Border) -> Img {
    let k = gauss_kernel(sigma);
    let half = (k.len() / 2) as isize;
    let mut tmp = Img::new(img.w, img.h);
    for y in 0..img.h {
        let row = &img.d[y * img.w..(y + 1) * img.w];
        for x in 0..img.w {
            let mut s = 0.0;
            for (i, &kv) in k.iter().enumerate() {
                s += kv * row[border_idx(x as isize + i as isize - half, img.w, b)];
            }
            tmp.d[y * img.w + x] = s;
        }
    }
    let mut out = Img::new(img.w, img.h);
    for y in 0..img.h {
        for (i, &kv) in k.iter().enumerate() {
            let sy = border_idx(y as isize + i as isize - half, img.h, b);
            let src = &tmp.d[sy * img.w..(sy + 1) * img.w];
            let dst = &mut out.d[y * img.w..(y + 1) * img.w];
            for x in 0..img.w {
                dst[x] += kv * src[x];
            }
        }
    }
    out
}

fn cubic_w(x: f32) -> [f32; 4] {
    const A: f32 = -0.75;
    let w0 = ((A * (x + 1.0) - 5.0 * A) * (x + 1.0) + 8.0 * A) * (x + 1.0) - 4.0 * A;
    let w1 = ((A + 2.0) * x - (A + 3.0)) * x * x + 1.0;
    let w2 = ((A + 2.0) * (1.0 - x) - (A + 3.0)) * (1.0 - x) * (1.0 - x) + 1.0;
    [w0, w1, w2, 1.0 - w0 - w1 - w2]
}

/// OpenCV INTER_CUBIC upscale by an integer factor (replicated border).
fn resize_cubic(img: &Img, f: usize) -> Img {
    let (w, h) = (img.w * f, img.h * f);
    let mut out = Img::new(w, h);
    let cl = |v: isize, n: usize| v.clamp(0, n as isize - 1) as usize;
    for y in 0..h {
        let sy = (y as f32 + 0.5) / f as f32 - 0.5;
        let iy = sy.floor() as isize;
        let wy = cubic_w(sy - iy as f32);
        for x in 0..w {
            let sx = (x as f32 + 0.5) / f as f32 - 0.5;
            let ix = sx.floor() as isize;
            let wx = cubic_w(sx - ix as f32);
            let mut s = 0.0;
            for (j, &wyj) in wy.iter().enumerate() {
                let yy = cl(iy - 1 + j as isize, img.h);
                for (i, &wxi) in wx.iter().enumerate() {
                    s += wyj * wxi * img.at(cl(ix - 1 + i as isize, img.w), yy);
                }
            }
            out.d[y * w + x] = s;
        }
    }
    out
}

/// OpenCV INTER_LINEAR upscale x2 (replicated border).
fn resize_linear2(img: &Img) -> Img {
    let (w, h) = (img.w * 2, img.h * 2);
    let mut out = Img::new(w, h);
    for y in 0..h {
        let sy = ((y as f32 + 0.5) * 0.5 - 0.5).max(0.0);
        let y0 = (sy.floor() as usize).min(img.h - 1);
        let y1 = (y0 + 1).min(img.h - 1);
        let fy = sy - y0 as f32;
        for x in 0..w {
            let sx = ((x as f32 + 0.5) * 0.5 - 0.5).max(0.0);
            let x0 = (sx.floor() as usize).min(img.w - 1);
            let x1 = (x0 + 1).min(img.w - 1);
            let fx = sx - x0 as f32;
            let a = img.at(x0, y0) * (1.0 - fx) + img.at(x1, y0) * fx;
            let b = img.at(x0, y1) * (1.0 - fx) + img.at(x1, y1) * fx;
            out.d[y * w + x] = a * (1.0 - fy) + b * fy;
        }
    }
    out
}

fn downsample2(img: &Img) -> Img {
    let (w, h) = (img.w / 2, img.h / 2);
    let mut out = Img::new(w, h);
    for y in 0..h {
        for x in 0..w {
            out.d[y * w + x] = img.at(2 * x, 2 * y);
        }
    }
    out
}

fn percentile(v: &[f32], p: f64) -> f32 {
    let mut w = v.to_vec();
    w.sort_by(|a, b| a.total_cmp(b));
    let idx = p / 100.0 * (w.len() - 1) as f64;
    let lo = idx.floor() as usize;
    let hi = (lo + 1).min(w.len() - 1);
    w[lo] + (w[hi] - w[lo]) * (idx - lo as f64) as f32
}

/// log(frame+1) over the active area of one raw 64x80 frame.
pub fn log_active(frame: &[f32]) -> Vec<f32> {
    let mut out = Vec::with_capacity(ACT_PIXELS);
    for r in 1..ROWS - 1 {
        for c in 1..COLS - 1 {
            out.push((frame[r * COLS + c] + 1.0).ln());
        }
    }
    out
}

/// Preprocessed u8-range image (values 0..255 as f32), 3x upscaled.
pub fn preprocess(frame: &[f32], fpn_log: &[f32]) -> Img {
    let mut img = Img::new(ACT_COLS, ACT_ROWS);
    for (i, v) in log_active(frame).into_iter().enumerate() {
        img.d[i] = v - fpn_log[i];
    }
    // local mean / variance normalisation
    let m = gauss(&img, 4.0, Border::Reflect);
    let mut dimg = img.clone();
    for (d, &mv) in dimg.d.iter_mut().zip(&m.d) {
        *d -= mv;
    }
    let mut sq = dimg.clone();
    sq.d.iter_mut().for_each(|v| *v *= *v);
    let var = gauss(&sq, 4.0, Border::Reflect);
    for (d, &v) in dimg.d.iter_mut().zip(&var.d) {
        *d /= v.sqrt() + 1e-6;
    }
    let blurred = gauss(&dimg, 0.7, Border::Reflect);
    let mut big = resize_cubic(&blurred, UPSCALE);
    let lo = percentile(&big.d, 1.0);
    let hi = percentile(&big.d, 99.0);
    let scale = 255.0 / (hi - lo + 1e-9);
    big.d.iter_mut().for_each(|v| *v = ((*v - lo) * scale).round().clamp(0.0, 255.0));
    big
}

// ----------------------------------------------------------------- SIFT

const LAYERS: usize = 3;
const SIGMA: f64 = 1.6;
const CONTRAST_THR: f32 = 0.01;
const EDGE_THR: f32 = 20.0;
const BORDER: usize = 5;
const MAX_INTERP: usize = 5;
const ORI_BINS: usize = 36;
const ORI_SIG: f32 = 1.5;
const ORI_RADIUS: f32 = 3.0 * ORI_SIG;
const ORI_PEAK: f32 = 0.8;
const D_WIDTH: usize = 4;
const D_BINS: usize = 8;
const D_SCL: f32 = 3.0;
const D_MAG_THR: f32 = 0.2;

#[derive(Clone)]
pub struct Feature {
    pub x: f32,
    pub y: f32,
    pub desc: [u8; 128],
}

struct Kp {
    o: usize,
    layer: usize,
    r: usize,
    c: usize,
    xf: f32, // octave coords
    yf: f32,
    scl: f32, // octave scale
}

fn solve3(h: [[f32; 3]; 3], b: [f32; 3]) -> Option<[f32; 3]> {
    let det = |m: [[f32; 3]; 3]| {
        m[0][0] * (m[1][1] * m[2][2] - m[1][2] * m[2][1]) - m[0][1] * (m[1][0] * m[2][2] - m[1][2] * m[2][0])
            + m[0][2] * (m[1][0] * m[2][1] - m[1][1] * m[2][0])
    };
    let d = det(h);
    if d.abs() < 1e-12 {
        return None;
    }
    let mut x = [0f32; 3];
    for (i, xi) in x.iter_mut().enumerate() {
        let mut m = h;
        for r in 0..3 {
            m[r][i] = b[r];
        }
        *xi = det(m) / d;
    }
    Some(x)
}

fn adjust(dog: &[Img], mut layer: usize, mut r: usize, mut c: usize) -> Option<(usize, usize, usize, f32, f32, f32)> {
    let img_scale = 1.0 / 255.0;
    let ds = img_scale * 0.5;
    let sds = img_scale;
    let cds = img_scale * 0.25;
    let (mut xi, mut xr, mut xc) = (0f32, 0f32, 0f32);
    let mut i = 0;
    let deriv = |layer: usize, r: usize, c: usize| {
        let (img, prev, next) = (&dog[layer], &dog[layer - 1], &dog[layer + 1]);
        let (ri, ci) = (r as isize, c as isize);
        let g = |m: &Img, dr: isize, dc: isize| m.at_i(ci + dc, ri + dr);
        let dd = [
            (g(img, 0, 1) - g(img, 0, -1)) * ds,
            (g(img, 1, 0) - g(img, -1, 0)) * ds,
            (g(next, 0, 0) - g(prev, 0, 0)) * ds,
        ];
        let v2 = g(img, 0, 0) * 2.0;
        let dxx = (g(img, 0, 1) + g(img, 0, -1) - v2) * sds;
        let dyy = (g(img, 1, 0) + g(img, -1, 0) - v2) * sds;
        let dss = (g(next, 0, 0) + g(prev, 0, 0) - v2) * sds;
        let dxy = (g(img, 1, 1) - g(img, 1, -1) - g(img, -1, 1) + g(img, -1, -1)) * cds;
        let dxs = (g(next, 0, 1) - g(next, 0, -1) - g(prev, 0, 1) + g(prev, 0, -1)) * cds;
        let dys = (g(next, 1, 0) - g(next, -1, 0) - g(prev, 1, 0) + g(prev, -1, 0)) * cds;
        (dd, [[dxx, dxy, dxs], [dxy, dyy, dys], [dxs, dys, dss]])
    };
    let (w, h) = (dog[layer].w, dog[layer].h);
    while i < MAX_INTERP {
        let (dd, hm) = deriv(layer, r, c);
        let x = solve3(hm, dd)?;
        (xc, xr, xi) = (-x[0], -x[1], -x[2]);
        if xi.abs() < 0.5 && xr.abs() < 0.5 && xc.abs() < 0.5 {
            break;
        }
        if xi.abs() > 1e6 || xr.abs() > 1e6 || xc.abs() > 1e6 {
            return None;
        }
        let nc = c as isize + xc.round() as isize;
        let nr = r as isize + xr.round() as isize;
        let nl = layer as isize + xi.round() as isize;
        if nl < 1 || nl > LAYERS as isize || nc < BORDER as isize || nc >= (w - BORDER) as isize || nr < BORDER as isize || nr >= (h - BORDER) as isize {
            return None;
        }
        (c, r, layer) = (nc as usize, nr as usize, nl as usize);
        i += 1;
    }
    if i >= MAX_INTERP {
        return None;
    }
    let (dd, hm) = deriv(layer, r, c);
    let t = dd[0] * xc + dd[1] * xr + dd[2] * xi;
    let contr = dog[layer].at(c, r) * img_scale + t * 0.5;
    if contr.abs() * (LAYERS as f32) < CONTRAST_THR {
        return None;
    }
    let (dxx, dyy, dxy) = (hm[0][0], hm[1][1], hm[0][1]);
    let tr = dxx + dyy;
    let det = dxx * dyy - dxy * dxy;
    if det <= 0.0 || tr * tr * EDGE_THR >= (EDGE_THR + 1.0) * (EDGE_THR + 1.0) * det {
        return None;
    }
    Some((layer, r, c, xc, xr, xi))
}

fn ori_hist(img: &Img, c: usize, r: usize, radius: isize, sigma: f32) -> [f32; ORI_BINS] {
    let n = ORI_BINS;
    let expf = -1.0 / (2.0 * sigma * sigma);
    let mut temp = vec![0f32; n + 4];
    for i in -radius..=radius {
        let y = r as isize + i;
        if y <= 0 || y >= img.h as isize - 1 {
            continue;
        }
        for j in -radius..=radius {
            let x = c as isize + j;
            if x <= 0 || x >= img.w as isize - 1 {
                continue;
            }
            let dx = img.at_i(x + 1, y) - img.at_i(x - 1, y);
            let dy = img.at_i(x, y - 1) - img.at_i(x, y + 1);
            let w = (((i * i + j * j) as f32) * expf).exp();
            let mut ori = dy.atan2(dx).to_degrees();
            if ori < 0.0 {
                ori += 360.0;
            }
            let mag = (dx * dx + dy * dy).sqrt();
            let mut bin = (n as f32 / 360.0 * ori).round() as isize;
            if bin >= n as isize {
                bin -= n as isize;
            }
            if bin < 0 {
                bin += n as isize;
            }
            temp[bin as usize + 2] += w * mag;
        }
    }
    temp[1] = temp[n + 1];
    temp[0] = temp[n];
    temp[n + 2] = temp[2];
    temp[n + 3] = temp[3];
    let mut hist = [0f32; ORI_BINS];
    for i in 0..n {
        let t = |k: usize| temp[k];
        hist[i] = (t(i) + t(i + 4)) * (1.0 / 16.0) + (t(i + 1) + t(i + 3)) * (4.0 / 16.0) + t(i + 2) * (6.0 / 16.0);
    }
    hist
}

fn descriptor(img: &Img, xf: f32, yf: f32, ori_deg: f32, scl: f32) -> [u8; 128] {
    let d = D_WIDTH;
    let n = D_BINS;
    let (px, py) = (xf.round() as isize, yf.round() as isize);
    let (mut cos_t, mut sin_t) = (ori_deg.to_radians().cos(), ori_deg.to_radians().sin());
    let bins_per_deg = n as f32 / 360.0;
    let exp_scale = -1.0 / (d as f32 * d as f32 * 0.5);
    let hist_width = D_SCL * scl;
    let radius = ((hist_width * std::f32::consts::SQRT_2 * (d as f32 + 1.0) * 0.5).round() as isize)
        .min(((img.w * img.w + img.h * img.h) as f32).sqrt() as isize);
    cos_t /= hist_width;
    sin_t /= hist_width;
    let mut hist = vec![0f32; (d + 2) * (d + 2) * (n + 2)];
    for i in -radius..=radius {
        for j in -radius..=radius {
            let c_rot = j as f32 * cos_t - i as f32 * sin_t;
            let r_rot = j as f32 * sin_t + i as f32 * cos_t;
            let rbin = r_rot + d as f32 / 2.0 - 0.5;
            let cbin = c_rot + d as f32 / 2.0 - 0.5;
            let (r, c) = (py + i, px + j);
            if !(rbin > -1.0 && rbin < d as f32 && cbin > -1.0 && cbin < d as f32 && r > 0 && r < img.h as isize - 1 && c > 0 && c < img.w as isize - 1) {
                continue;
            }
            let dx = img.at_i(c + 1, r) - img.at_i(c - 1, r);
            let dy = img.at_i(c, r - 1) - img.at_i(c, r + 1);
            let mut ang = dy.atan2(dx).to_degrees();
            if ang < 0.0 {
                ang += 360.0;
            }
            let mag = (dx * dx + dy * dy).sqrt() * ((c_rot * c_rot + r_rot * r_rot) * exp_scale).exp();
            let obin = (ang - ori_deg) * bins_per_deg;
            let (r0, c0, mut o0) = (rbin.floor(), cbin.floor(), obin.floor() as isize);
            let (rb, cb, ob) = (rbin - r0, cbin - c0, obin - o0 as f32);
            if o0 < 0 {
                o0 += n as isize;
            }
            if o0 >= n as isize {
                o0 -= n as isize;
            }
            let v_r1 = mag * rb;
            let v_r0 = mag - v_r1;
            let v_rc11 = v_r1 * cb;
            let v_rc10 = v_r1 - v_rc11;
            let v_rc01 = v_r0 * cb;
            let v_rc00 = v_r0 - v_rc01;
            let v111 = v_rc11 * ob;
            let v110 = v_rc11 - v111;
            let v101 = v_rc10 * ob;
            let v100 = v_rc10 - v101;
            let v011 = v_rc01 * ob;
            let v010 = v_rc01 - v011;
            let v001 = v_rc00 * ob;
            let v000 = v_rc00 - v001;
            let idx = (((r0 as isize + 1) * (d as isize + 2) + c0 as isize + 1) * (n as isize + 2) + o0) as usize;
            let (s1, s2) = (n + 2, (d + 2) * (n + 2));
            hist[idx] += v000;
            hist[idx + 1] += v001;
            hist[idx + s1] += v010;
            hist[idx + s1 + 1] += v011;
            hist[idx + s2] += v100;
            hist[idx + s2 + 1] += v101;
            hist[idx + s2 + s1] += v110;
            hist[idx + s2 + s1 + 1] += v111;
        }
    }
    let mut dst = [0f32; 128];
    for i in 0..d {
        for j in 0..d {
            let idx = ((i + 1) * (d + 2) + (j + 1)) * (n + 2);
            hist[idx] += hist[idx + n];
            hist[idx + 1] += hist[idx + n + 1];
            for k in 0..n {
                dst[(i * d + j) * n + k] = hist[idx + k];
            }
        }
    }
    let nrm = dst.iter().map(|v| v * v).sum::<f32>().sqrt();
    let thr = nrm * D_MAG_THR;
    dst.iter_mut().for_each(|v| *v = v.min(thr));
    let nrm = dst.iter().map(|v| v * v).sum::<f32>().sqrt();
    let f = 512.0 / nrm.max(f32::EPSILON);
    let mut out = [0u8; 128];
    for (o, v) in out.iter_mut().zip(dst) {
        *o = (v * f).round().clamp(0.0, 255.0) as u8;
    }
    out
}

pub fn sift(img: &Img) -> Vec<Feature> {
    // base: doubled image, blurred to SIGMA (assumes input blur 0.5)
    let sig_diff = (SIGMA * SIGMA - 4.0 * 0.25).max(0.01).sqrt();
    let base = gauss(&resize_linear2(img), sig_diff, Border::Reflect101);
    let n_oct = ((base.w.min(base.h) as f64).log2() - 2.0).round() as usize + 1;
    let k = 2f64.powf(1.0 / LAYERS as f64);
    let mut sig = vec![SIGMA; LAYERS + 3];
    for (i, s) in sig.iter_mut().enumerate().skip(1) {
        let prev = k.powi(i as i32 - 1) * SIGMA;
        let total = prev * k;
        *s = (total * total - prev * prev).sqrt();
    }
    let mut gpyr: Vec<Vec<Img>> = Vec::new();
    for o in 0..n_oct {
        let mut oct: Vec<Img> = Vec::with_capacity(LAYERS + 3);
        for i in 0..LAYERS + 3 {
            let im = if o == 0 && i == 0 {
                base.clone()
            } else if i == 0 {
                downsample2(&gpyr[o - 1][LAYERS])
            } else {
                gauss(&oct[i - 1], sig[i], Border::Reflect101)
            };
            oct.push(im);
        }
        if oct[0].w < 2 * BORDER + 2 || oct[0].h < 2 * BORDER + 2 {
            break;
        }
        gpyr.push(oct);
    }
    let mut feats = Vec::new();
    for (o, oct) in gpyr.iter().enumerate() {
        let dog: Vec<Img> = (0..LAYERS + 2)
            .map(|i| {
                let mut d = oct[i + 1].clone();
                d.d.iter_mut().zip(&oct[i].d).for_each(|(a, b)| *a -= b);
                d
            })
            .collect();
        let (w, h) = (dog[0].w, dog[0].h);
        let mut kps: Vec<Kp> = Vec::new();
        for i in 1..=LAYERS {
            for r in BORDER..h - BORDER {
                for c in BORDER..w - BORDER {
                    let val = dog[i].at(c, r);
                    if val.abs() <= 0.0 {
                        continue;
                    }
                    let mut is_ext = true;
                    'n: for l in i - 1..=i + 1 {
                        for dr in -1isize..=1 {
                            for dc in -1isize..=1 {
                                let v = dog[l].at_i(c as isize + dc, r as isize + dr);
                                if (val > 0.0 && v > val) || (val < 0.0 && v < val) {
                                    is_ext = false;
                                    break 'n;
                                }
                            }
                        }
                    }
                    if !is_ext {
                        continue;
                    }
                    if let Some((layer, r1, c1, xc, xr, xi)) = adjust(&dog, i, r, c) {
                        let scl = (SIGMA as f32) * 2f32.powf((layer as f32 + xi) / LAYERS as f32);
                        kps.push(Kp { o, layer, r: r1, c: c1, xf: c1 as f32 + xc, yf: r1 as f32 + xr, scl });
                    }
                }
            }
        }
        for kp in kps {
            let gimg = &oct[kp.layer];
            let hist = ori_hist(gimg, kp.c, kp.r, (ORI_RADIUS * kp.scl).round() as isize, ORI_SIG * kp.scl);
            let omax = hist.iter().cloned().fold(0f32, f32::max);
            let mag_thr = omax * ORI_PEAK;
            let n = ORI_BINS;
            for j in 0..n {
                let l = if j > 0 { j - 1 } else { n - 1 };
                let r2 = if j < n - 1 { j + 1 } else { 0 };
                if hist[j] > hist[l] && hist[j] > hist[r2] && hist[j] >= mag_thr {
                    let mut bin = j as f32 + 0.5 * (hist[l] - hist[r2]) / (hist[l] - 2.0 * hist[j] + hist[r2]);
                    if bin < 0.0 {
                        bin += n as f32;
                    } else if bin >= n as f32 {
                        bin -= n as f32;
                    }
                    let ori = 360.0 / n as f32 * bin; // == 360 - kpt.angle
                    let desc = descriptor(gimg, kp.xf, kp.yf, ori, kp.scl);
                    let s = 2f32.powi(kp.o as i32) * 0.5; // octave -> input coords
                    feats.push(Feature { x: kp.xf * s, y: kp.yf * s, desc });
                }
            }
        }
    }
    // like OpenCV: drop exact duplicates (same extremum reached twice)
    feats.sort_by(|a, b| a.x.total_cmp(&b.x).then(a.y.total_cmp(&b.y)).then(a.desc.cmp(&b.desc)));
    feats.dedup_by(|a, b| a.x == b.x && a.y == b.y && a.desc == b.desc);
    feats
}

// ------------------------------------------------------------- features

const MAGIC: &[u8; 8] = b"G521DF01";

pub fn extract(frame: &[f32], fpn_log: &[f32]) -> Vec<Feature> {
    sift(&preprocess(frame, fpn_log))
}

pub fn serialize(f: &[Feature]) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&(f.len() as u32).to_le_bytes());
    for k in f {
        out.extend_from_slice(&k.x.to_le_bytes());
        out.extend_from_slice(&k.y.to_le_bytes());
        out.extend_from_slice(&k.desc);
    }
    out
}

pub fn deserialize(b: &[u8]) -> Result<Vec<Feature>> {
    if b.len() < 12 || &b[..8] != MAGIC {
        bail!("bad feature blob");
    }
    let n = u32::from_le_bytes(b[8..12].try_into()?) as usize;
    if b.len() != 12 + n * 136 {
        bail!("bad feature blob length");
    }
    let mut v = Vec::with_capacity(n);
    for k in b[12..].chunks_exact(136) {
        let x = f32::from_le_bytes(k[0..4].try_into()?);
        let y = f32::from_le_bytes(k[4..8].try_into()?);
        if !x.is_finite() || !y.is_finite() {
            bail!("bad keypoint");
        }
        v.push(Feature { x, y, desc: k[8..136].try_into()? });
    }
    Ok(v)
}

// -------------------------------------------------------------- matching

const RATIO: f32 = 0.8;
const RANSAC_PX: f32 = 6.0;
const MIN_SCALE: f32 = 0.85;
const MAX_SCALE: f32 = 1.15;

fn dist2(a: &[u8; 128], b: &[u8; 128]) -> u32 {
    a.iter().zip(b).map(|(&x, &y)| {
        let d = x as i32 - y as i32;
        (d * d) as u32
    }).sum()
}

/// Similarity transform (a, b, tx, ty): x' = a x - b y + tx, y' = b x + a y + ty.
type Sim = [f32; 4];

fn sim_from2(p: &[(f32, f32); 2], q: &[(f32, f32); 2]) -> Option<Sim> {
    let (dpx, dpy) = (p[1].0 - p[0].0, p[1].1 - p[0].1);
    let (dqx, dqy) = (q[1].0 - q[0].0, q[1].1 - q[0].1);
    let den = dpx * dpx + dpy * dpy;
    if den < 1e-6 {
        return None;
    }
    let a = (dqx * dpx + dqy * dpy) / den;
    let b = (dqy * dpx - dqx * dpy) / den;
    Some([a, b, q[0].0 - (a * p[0].0 - b * p[0].1), q[0].1 - (b * p[0].0 + a * p[0].1)])
}

fn sim_ls(src: &[(f32, f32)], dst: &[(f32, f32)], idx: &[usize]) -> Option<Sim> {
    let n = idx.len() as f32;
    let (mut mpx, mut mpy, mut mqx, mut mqy) = (0.0, 0.0, 0.0, 0.0);
    for &i in idx {
        mpx += src[i].0;
        mpy += src[i].1;
        mqx += dst[i].0;
        mqy += dst[i].1;
    }
    (mpx, mpy, mqx, mqy) = (mpx / n, mpy / n, mqx / n, mqy / n);
    let (mut sa, mut sb, mut den) = (0.0, 0.0, 0.0);
    for &i in idx {
        let (px, py) = (src[i].0 - mpx, src[i].1 - mpy);
        let (qx, qy) = (dst[i].0 - mqx, dst[i].1 - mqy);
        sa += px * qx + py * qy;
        sb += px * qy - py * qx;
        den += px * px + py * py;
    }
    if den < 1e-6 {
        return None;
    }
    let (a, b) = (sa / den, sb / den);
    Some([a, b, mqx - (a * mpx - b * mpy), mqy - (b * mpx + a * mpy)])
}

fn inliers(m: &Sim, src: &[(f32, f32)], dst: &[(f32, f32)]) -> Vec<usize> {
    let thr = RANSAC_PX * RANSAC_PX;
    (0..src.len())
        .filter(|&i| {
            let (x, y) = src[i];
            let ex = m[0] * x - m[1] * y + m[2] - dst[i].0;
            let ey = m[1] * x + m[0] * y + m[3] - dst[i].1;
            ex * ex + ey * ey < thr
        })
        .collect()
}

fn score_dir(a: &[Feature], b: &[Feature]) -> u32 {
    if a.len() < 3 || b.len() < 3 {
        return 0;
    }
    let (mut src, mut dst) = (Vec::new(), Vec::new());
    for fa in a {
        let (mut d1, mut d2, mut bi) = (u32::MAX, u32::MAX, 0);
        for (j, fb) in b.iter().enumerate() {
            let d = dist2(&fa.desc, &fb.desc);
            if d < d1 {
                (d2, d1, bi) = (d1, d, j);
            } else if d < d2 {
                d2 = d;
            }
        }
        // ratio test on L2 distances (squared: ratio^2)
        if d2 != u32::MAX && (d1 as f32) < RATIO * RATIO * d2 as f32 {
            src.push((fa.x, fa.y));
            dst.push((b[bi].x, b[bi].y));
        }
    }
    let n = src.len();
    if n < 3 {
        return 0;
    }
    // exhaustive 2-point hypotheses (deterministic); n is small after the ratio test
    let mut best: Vec<usize> = Vec::new();
    let step = if n * (n - 1) / 2 > 20000 { (n * (n - 1) / 2) / 20000 + 1 } else { 1 };
    let mut cnt = 0usize;
    for i in 0..n {
        for j in i + 1..n {
            cnt += 1;
            if cnt % step != 0 {
                continue;
            }
            // like OpenCV: best model by inlier count, scale checked afterwards
            if let Some(m) = sim_from2(&[src[i], src[j]], &[dst[i], dst[j]]) {
                let inl = inliers(&m, &src, &dst);
                if inl.len() > best.len() {
                    best = inl;
                }
            }
        }
    }
    if best.len() < 2 {
        return 0;
    }
    // refine on inliers and check the scale of the refined model
    let Some(m) = sim_ls(&src, &dst, &best) else { return 0 };
    let s = (m[0] * m[0] + m[1] * m[1]).sqrt();
    if s <= MIN_SCALE || s >= MAX_SCALE {
        return 0;
    }
    inliers(&m, &src, &dst).len().max(best.len()) as u32
}

/// Inlier score between two feature sets (0 = no consistent match).
pub fn score(a: &[Feature], b: &[Feature]) -> u32 {
    score_dir(a, b).max(score_dir(b, a))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let fpn = vec![0f32; ACT_PIXELS];
        let frame: Vec<f32> = (0..COLS * ROWS)
            .map(|i| {
                let (x, y) = ((i % COLS) as f32, (i / COLS) as f32);
                1800.0 + 700.0 * (((x - 20.0).hypot(y - 30.0)) * 0.7 + (x * 0.05).sin() * 2.5).sin()
            })
            .collect();
        let a = extract(&frame, &fpn);
        let b = deserialize(&serialize(&a)).unwrap();
        assert_eq!(a.len(), b.len());
        assert_eq!(score(&a, &b), score(&a, &a));
    }
}
