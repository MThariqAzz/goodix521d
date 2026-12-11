#!/usr/bin/env bash
# Install the goodix521d Rust fingerprint driver as the fprintd backend.
#
#   sudo ./install.sh            install / update
#   sudo ./install.sh uninstall  remove the driver and restore SDDM's PAM file
#
# What it does:
#   * installs fprintd from the repos (for pam_fprintd, fprintd-enroll/-list
#     and its D-Bus/polkit policy) but replaces its daemon with goodix521d via
#     a systemd drop-in (pacman updates of fprintd do not touch the drop-in);
#   * copies the sensor key, calibration and enrolled fingers from the dev
#     state dir (~/goodix-521d/state) to /var/lib/fprint/goodix521d (root, 0700);
#   * SDDM: typed password logs in as before; leave the password EMPTY and
#     press Enter, then touch the sensor to log in with a finger.
set -euo pipefail

SRC=$(cd "$(dirname "$0")" && pwd)
DEV_STATE=${DEV_STATE:-$SRC/state}
STATE=/var/lib/fprint/goodix521d
BIN=/usr/local/bin/goodix521d
DROPIN=/etc/systemd/system/fprintd.service.d/goodix521d.conf
SDDM_PAM=/etc/pam.d/sddm
MARK="# goodix521d: fingerprint (empty password + Enter, then touch the sensor)"

[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }

if [ "${1:-}" = uninstall ]; then
  systemctl stop fprintd 2>/dev/null || true
  rm -f "$DROPIN" "$BIN"
  rmdir --ignore-fail-on-non-empty "$(dirname "$DROPIN")" 2>/dev/null || true
  if grep -qF "$MARK" "$SDDM_PAM"; then
    awk -v m="$MARK" '$0==m{skip=4} skip>0{skip--; next} {print}' "$SDDM_PAM" > "$SDDM_PAM.tmp" && mv "$SDDM_PAM.tmp" "$SDDM_PAM"
  fi
  systemctl daemon-reload
  echo "removed (sensor data kept in $STATE; the sensor stays paired with that key)"
  exit 0
fi

echo "[1/5] fprintd (pam_fprintd, fprintd-enroll/-list, D-Bus policy)"
pacman -S --needed --noconfirm fprintd

echo "[2/5] binary -> $BIN"
install -Dm755 "$SRC/target/release/goodix521d" "$BIN"

echo "[3/5] sensor data -> $STATE"
install -d -m 0700 /var/lib/fprint "$STATE" "$STATE/users"
for f in psk.bin calibration.bin; do
  [ -f "$DEV_STATE/$f" ] || { echo "missing $DEV_STATE/$f"; exit 1; }
  install -m 0600 -o root -g root "$DEV_STATE/$f" "$STATE/$f"
done
if [ -d "$DEV_STATE/users" ]; then
  for u in "$DEV_STATE"/users/*/; do
    [ -d "$u" ] || continue
    n=$(basename "$u")
    install -d -m 0700 "$STATE/users/$n"
    for t in "$u"*.tpl; do
      [ -f "$t" ] && install -m 0600 -o root -g root "$t" "$STATE/users/$n/"
    done
  done
fi

echo "[4/5] systemd: fprintd.service runs goodix521d"
install -d "$(dirname "$DROPIN")"
cat > "$DROPIN" <<EOF
# goodix521d replaces fprintd's daemon (same D-Bus name and API)
[Service]
ExecStart=
ExecStart=$BIN daemon
Environment=G521D_STATE=$STATE
EOF
systemctl daemon-reload
systemctl restart fprintd 2>/dev/null || true

echo "[5/5] SDDM PAM ($SDDM_PAM)"
if ! grep -qF "$MARK" "$SDDM_PAM"; then
  cp -n "$SDDM_PAM" "$SDDM_PAM.bak-goodix521d"
  # typed password -> pam_unix succeeds at once; empty/wrong -> finger;
  # both fail -> the normal stack (faillock etc.) runs as before
  awk -v m="$MARK" '!done && /^auth/ {
      print m
      print "auth        requisite                      pam_nologin.so"
      print "auth        [success=done default=ignore]  pam_unix.so try_first_pass nullok"
      print "auth        [success=done default=ignore]  pam_fprintd.so max-tries=3 timeout=20"
      done=1 }
    {print}' "$SDDM_PAM" > "$SDDM_PAM.tmp" && chmod 644 "$SDDM_PAM.tmp" && mv "$SDDM_PAM.tmp" "$SDDM_PAM"
fi

echo
echo "done. check: fprintd-list $(logname 2>/dev/null || echo USER)"
