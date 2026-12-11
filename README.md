# goodix521d 🦀

[![Written in Rust](https://img.shields.io/badge/written%20in-Rust-orange?logo=rust)](https://www.rust-lang.org)
[![License: LGPL-2.1+](https://img.shields.io/badge/license-LGPL--2.1--or--later-blue)](LICENSE)
[![AUR](https://img.shields.io/aur/version/goodix521d)](https://aur.archlinux.org/packages/goodix521d)

A Rust driver for the **Goodix 27c6:521d** fingerprint reader, which sits in the power button of ASUS ROG laptops such as the Zephyrus G14 GA401Q. It is a drop-in replacement for fprintd's daemon. It serves the same `net.reactivated.Fprint` D-Bus API, so the stock clients keep working: `pam_fprintd` (SDDM, GDM, lock screens, sudo), `fprintd-enroll`, `fprintd-verify` and `fprintd-list`.

Stock libfprint does not support this sensor.

### Why Rust 🦀

The whole driver is Rust, from the USB protocol to the daemon: framing, pairing and firmware signing, the TLS session, image decoding, **fingerprint matching** and the D-Bus service.

* **No OpenCV, no libfprint, no Python.** The SIFT feature extractor and RANSAC matcher are written from scratch in safe Rust, and they produce the same keypoints as OpenCV 5.1.
* **Memory-safe code running as root.** This daemon handles biometric data and an encryption key, so it should not be a C program parsing USB input.
* **One small binary** (~4.6 MB) plus the system `libusb` and OpenSSL libraries, used for USB access and the TLS-PSK channel. D-Bus is handled by [zbus](https://github.com/dbus2/zbus), which is also pure Rust.

> ⚠️ **Read before using.** Pairing **erases and reflashes the sensor's firmware**, and it **replaces the sensor's factory key for good**, so Windows Hello will need re-pairing if you go back to Windows. This has been tested on one GA401QE, going from firmware 10019 to 10034. The IAP bootloader is never written, so an interrupted pairing can be rerun. Still, use it at your own risk.

## How it works

| Part | What it does |
|---|---|
| `usb.rs` | Goodix 5xxx USB framing: 0xa0 command packs, ACKs, 0xb0/0xb2 TLS packs |
| `pair.rs` | Private-key pairing: erase → IAP → write a white-box-wrapped random PSK → flash ASUS APP 10034, signed with an HMAC derived from the new key → verify |
| `session.rs` | TLS 1.2 PSK server (`PSK-AES128-CBC-SHA256`) in memory over OpenSSL, sensor setup, 64×80 12-bit frame capture, finger detection |
| `matcher.rs` | Pure-Rust preprocessing (log, fixed-pattern-noise removal, local normalisation, ×3 cubic) + **SIFT** + RANSAC similarity. Checked against OpenCV 5.1: identical keypoints, descriptor error under 1 % |
| `engine.rs` | Press quality checks, 16-stage two-phase enrollment, verification (accept if more than 7 inliers) |
| `daemon.rs` | fprintd-compatible D-Bus service. Enroll and delete go through polkit (`net.reactivated.fprint.device.enroll`); verify is limited to the caller's own user |

The sensor key and the enrolled prints are stored in `/var/lib/fprint/goodix521d`, readable by root only. With a private key, a USB device that only pretends to be the sensor cannot complete the TLS handshake.

## Install (Arch / AUR)

```sh
paru -S goodix521d        # or: yay -S goodix521d   (once it is on the AUR)
```

Until then, build the same package from this repository:

```sh
git clone https://github.com/MThariqAzz/goodix521d
cd goodix521d/packaging/aur
makepkg -si
```

The package depends on `fprintd` and installs a systemd drop-in that makes `fprintd.service` run `goodix521d daemon`. It also downloads ASUS's official driver package at build time and extracts firmware `GFUSB_GM168SEC_APP_10034` from it. The firmware is checked against SHA-256 pins and is never redistributed.

> The drop-in replaces fprintd's backend for **all** readers. Install this only on a machine with the 521d.

## Set up

```sh
sudo goodix521d status                          # firmware and key state
sudo goodix521d pair                            # once: pair with a private key (~1 min, reflashes the sensor)
sudo goodix521d setup $USER right-index-finger right-thumb
```

`setup` walks you through calibration (10 presses per finger), enrollment (16 presses per finger) and a short verification test. More fingers can be added later with `fprintd-enroll -f <finger>`.

### Log in with a finger

* **Lock screens that use pam_fprintd**: these work as soon as a finger is enrolled.
* **SDDM**: add the following before the first `auth` line of `/etc/pam.d/sddm`. A typed password logs in as before. To use a finger, leave the password **empty**, press Enter, and touch the sensor.

  ```
  auth  requisite                      pam_nologin.so
  auth  [success=done default=ignore]  pam_unix.so try_first_pass nullok
  auth  [success=done default=ignore]  pam_fprintd.so max-tries=3 timeout=20
  ```

* **sudo**: add `auth sufficient pam_fprintd.so` at the top of `/etc/pam.d/sudo`.

A finger login does not unlock gnome-keyring or kwallet, because no password is typed.

## Troubleshooting

```sh
journalctl -u fprintd -f            # verify scores and errors
sudo goodix521d verify $USER 5      # direct test, while no lock screen is using the sensor
```

If the sensor ever stops answering, the driver resets the USB port by itself. If a pairing run is interrupted, run `sudo goodix521d pair` again to finish it.

## Credits

This work stands on the reverse engineering of:

* [Iverik/goodix-521d-linux](https://github.com/Iverik/goodix-521d-linux) (LGPL-2.1+): the white-box key format, the corrected firmware HMAC, the 10034 flash framing, and the matcher design and thresholds
* [goodix-fp-linux-dev/goodix-fp-dump](https://github.com/goodix-fp-linux-dev/goodix-fp-dump) (MIT): the USB protocol and sensor configuration
* [fprintd](https://gitlab.freedesktop.org/libfprint/fprintd): the D-Bus API this daemon implements

## License

LGPL-2.1-or-later. The ASUS/Goodix firmware is proprietary, is not part of this repository, and is downloaded from ASUS at package build time.
