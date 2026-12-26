# Goodix 27c6:5301 ("Milan F" / GF3208) Linux Driver & Probe

Clean-room open-source Linux driver and hardware probe for the **Goodix `27c6:5301`**
("Milan F" / GF3208, chip ID `0x2202`, 108×88 12-bit sensor behind the HTK32 CDC-ACM MCU),
verified live on a **Dell Inspiron 7577** running **Pop!_OS 24.04 LTS (COSMIC)**.

## Highlights

- **Verified image CRC-32/MPEG-2:** Live captures confirmed the trailing 4-byte image CRC is
  standard CRC-32/MPEG-2 (`poly=0x04C11DB7`, `init=0xFFFFFFFF`, no xorout) over the raw
  14,256-byte packed pixel payload, stored with swapped 16-bit halves
  (`(b[2] << 24) | (b[3] << 16) | (b[0] << 8) | b[1]`).
- **Safe command allowlist:** Only NOP (`0x00`), GET_IMAGE (`0x20`), SLEEP (`0x60`),
  READ_REG (`0x82`), UPLOAD_CONFIG (`0x90`), RESET (`0xA2`), READ_OTP (`0xA6`), and
  FIRMWARE_VERSION (`0xA8`) are allowed. Flash, erase, option-byte, and key-writing opcodes
  (`0xA4`, `0xE0`, `0xE2`, `0xF0`, `0xF4`, `0xF8`) are explicitly rejected.
- **No firmware writes:** Configuration uploads live strictly in sensor RAM.
- **SIGFM host-side matching:** Uses OpenCV (`opencv_core`, `opencv_features2d`,
  `opencv_imgproc`) with CLAHE + SIFT + Lowe ratio test + rotation-invariant pairwise
  geometric consistency, stored in `FPI_PRINT_RAW` (`"aay"`) with zero changes to core
  `fp-print.c` / `fpi-print.h` / `fpi-image-device.c`.

## Repository Layout

- `protocol.py` — Pure Python 3 stdlib protocol codec, allowlist, LFSR descrambler,
  CRC-32/MPEG-2 checker, 12-bit unpacker, and PGM writer.
- `probe.py` — Read/capture-only CLI (`info`, `capture`) over `/dev/ttyACM0`.
- `test_protocol.py` — Unit tests for `protocol.py` (`10/10` passing).
- `udev/61-goodix-5301.rules` — Tells `ModemManager` to ignore `27c6:5301`
  (`ID_MM_DEVICE_IGNORE=1`) and grants local user access (`TAG+="uaccess"`).
- `patches/0001-goodix5301-Add-driver-for-Goodix-27c6-5301-Milan-F-G.patch` —
  Complete native `libfprint` driver patch against upstream
  `gitlab.freedesktop.org/libfprint/libfprint`.

## Hardware Verification (Dell Inspiron 7577)

| Check | Result |
|---|---|
| Firmware | `GF5288_HT_APP_10035` / `GF3208_HT_APP_10035` |
| Chip ID | `0x2202` (raw reg `0x0000`: `02 a0 00 22`) |
| OTP calibration | `otp[0x16]=0xa7, otp[0x17]=0x58` → `tcode=176, diff=0x1b` |
| Image CRC-32/MPEG-2 | Matched on every frame (`raw_data_vs_raw_swapped`) |
| SIGFM scores (thresh `25`) | Self `990`, shifted `(6,4)` `1225`, rotated `15°` `1086`, baseline `0`, noise `0` |
| Live `fprintd` | Enroll (10 stages), verify, `sudo`, and parallel COSMIC lock screen all verified |

## Phase 1: Python Hardware Probe

```bash
# Install udev rule (stops ModemManager probing /dev/ttyACM0)
sudo install -m 644 udev/61-goodix-5301.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
sudo udevadm trigger --subsystem-match=usb --attr-match=idVendor=27c6 --attr-match=idProduct=5301
sudo udevadm trigger --action=change /sys/class/tty/ttyACM0

# Run unit tests
python3 -m unittest discover -v

# Query device info & capture test frames
python3 probe.py info
python3 probe.py capture --out captures
```

## Phase 2: Build & Install Native `libfprint` Driver (Isolated Prefix)

Installs into `/opt/libfprint-custom` so distribution packages stay untouched:

```bash
sudo apt install meson ninja-build libglib2.0-dev libgusb-dev libgudev-1.0-dev \
  libpixman-1-dev libssl-dev libopencv-dev umockdev fprintd libpam-fprintd

git clone --depth 1 https://gitlab.freedesktop.org/libfprint/libfprint.git
cd libfprint
git apply ../patches/0001-*.patch

meson setup build --prefix=/opt/libfprint-custom \
  -Ddrivers=goodix5301 -Ddoc=false -Dgtk-examples=false \
  -Dintrospection=false -Dinstalled-tests=false \
  -Dudev_rules=disabled -Dudev_hwdb=disabled
ninja -C build
meson test -C build --print-errorlogs
sudo ninja -C build install
```

Wire `fprintd.service` to `/opt/libfprint-custom` via a reversible systemd drop-in:

```bash
sudo mkdir -p /etc/systemd/system/fprintd.service.d
sudo tee /etc/systemd/system/fprintd.service.d/override.conf <<'EOF'
[Service]
Environment="LD_LIBRARY_PATH=/opt/libfprint-custom/lib/x86_64-linux-gnu"
EOF
sudo systemctl daemon-reload
sudo systemctl restart fprintd.service

fprintd-list "$USER"
fprintd-enroll
fprintd-verify
```

## License

LGPL-2.1-or-later (matching `libfprint`).
