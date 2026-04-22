# FirmGuard Log Analyser

**DGCA-compliant secure ArduPilot flight log analysis.**  
Cryptographic verification · FWID binding · Tamper detection · Full ArduPilot WebTools parity

---

## What it does

FirmGuard is a Flutter desktop/mobile app that combines **cryptographic log verification** with a full suite of ArduPilot analysis tools. Every flight log passes through a four-step secure chain before analysis is unlocked:

```
FWID Binding  →  Firmware Hash  →  Ed25519 Signature  →  Tamper Engine
```

Analysis tools (equivalent to the ArduPilot WebTools suite):

| Tool | Equivalent |
|---|---|
| **Flight Data** | UAV LogViewer — ATT/GPS/BARO/BAT/RC/IMU charts |
| **Filter Review** | FilterReview — FFT gyro noise spectrum |
| **PID Review** | PIDReview — step response, frequency domain |
| **Filter Tool** | FilterTool — interactive Bode plot |
| **HW Report** | HardwareReport — parameter dump |
| **3D Track** | UAV LogViewer — GPS flight path on map |

---

## Quick start

### Prerequisites

```bash
# Flutter (tar install — NOT snap; snap breaks linker symlinks)
wget https://storage.googleapis.com/flutter_infra_release/releases/stable/linux/flutter_linux_3.x.x-stable.tar.xz
tar xf flutter_linux_*.tar.xz
export PATH="$PATH:$HOME/flutter/bin"

# Linux desktop dependencies
sudo apt-get install \
  libgtk-3-dev \
  libblkid-dev \
  liblzma-dev \
  ninja-build \
  cmake \
  pkg-config \
  libsecret-1-dev \   # flutter_secure_storage on Linux
  libglib2.0-dev

# Verify
flutter doctor
```

### Font assets (required)

Download [RobotoMono](https://fonts.google.com/specimen/Roboto+Mono) and place:

```
assets/
└── fonts/
    ├── RobotoMono-Regular.ttf
    └── RobotoMono-Bold.ttf
```

### Build & run

```bash
flutter pub get
flutter run -d linux          # debug
flutter build linux --release # release → build/linux/x64/release/bundle/
```

### Android / iOS

```bash
flutter run -d android
flutter run -d ios   # requires macOS + Xcode
```

---

## Platform-specific notes

### Linux — `flutter_secure_storage`

Requires `libsecret` at runtime. On Debian/Ubuntu:

```bash
sudo apt-get install libsecret-1-0
```

If you see `GLib-GIO-ERROR: No GSettings schemas` or similar, ensure the keyring daemon is running:

```bash
/usr/bin/gnome-keyring-daemon --start --components=secrets
```

### Linux — file picker

This project uses `file_picker: ^8.0.7` which uses GTK natively. **Do not** use the snap-installed Flutter — it injects a conflicting `libpthread` that breaks the GTK file dialog. Always use the tar-installed Flutter.

### Android — secure storage

`flutter_secure_storage` uses Android Keystore. Minimum SDK is 23. Already set in `android/app/build.gradle.kts`.

---

## Architecture

```
lib/
├── main.dart                          # ProviderScope + MaterialApp.router
├── app_shell.dart                     # Persistent sidebar + top bar
│
├── app/
│   ├── router.dart                    # GoRouter — 13 named routes
│   └── theme.dart                     # FGColors palette + buildFirmGuardTheme()
│
├── core/
│   ├── dataflash/
│   │   ├── bin_parser.dart            # DataFlash .BIN parser (runs in Isolate)
│   │   └── log_message.dart           # DFFmt, LogMessage, FlightLog + typed extensions
│   ├── crypto/
│   │   └── crypto_service.dart        # KeyStore, Ed25519Verifier, SHA256Hasher, TamperEngine
│   └── models/
│       └── firmware_metadata.dart     # FirmwareMetadata (48-byte frozen struct),
│                                      # FWIDRecord, VerificationResult, TamperEvidence
│
├── features/
│   ├── home/                          # Dashboard — recent logs, tool grid
│   ├── log_browser/                   # File picker, recent logs with persistence
│   ├── secure_verify/
│   │   ├── verify_controller.dart     # Riverpod providers + VerifyController
│   │   └── secure_verify_pages.dart   # FirmwareVerifyPage, FWIDBindingPage, TamperScorePage
│   ├── log_analysis/
│   │   ├── overview/                  # Stat cards, message type chart, verify checklist
│   │   ├── flight_data/               # ATT/GPS/BARO/BAT/RC/IMU collapsible charts
│   │   ├── filter_review/             # FFT noise spectrum (Cooley-Tukey, Hanning window)
│   │   ├── pid_review/                # Step response, ATT target vs actual, PID gains
│   │   ├── filter_tool/               # Bode plot (LP + harmonic notch, interactive sliders)
│   │   ├── hardware_report/           # PARM dump with search + subsystem grouping
│   │   └── flight_3d/                 # GPS track, altitude colour coding, flight stats
│   └── settings/                      # Key import/delete, metadata status, PDF export
│
└── shared/
    ├── widgets/widgets.dart            # SecureBadge, StatCard, ChartCard, TamperScoreGauge
    └── utils/
        ├── fft_compute.dart            # Cooley-Tukey radix-2 FFT + BodeFilter math
        └── pdf_report.dart             # 3-page DGCA PDF report generator
```

---

## Secure verification chain

### Step 1 — Firmware hash

The 48-byte `FirmwareMetadata` struct (embedded in `.apj` at offset marked by `FWMD` magic) contains a SHA-256 hash of the firmware binary. Import it via **Settings → Import Firmware Metadata** or the **Firmware Verify** page.

```c
// C struct layout (securing_firmware.h) — FROZEN, 48 bytes exactly
typedef struct {
    char     magic[4];      // "FWMD"   offset 0
    uint8_t  version;       //          offset 4
    uint8_t  reserved[3];   //          offset 5
    uint32_t fw_size;       //          offset 8
    uint8_t  fw_hash[32];   // SHA-256  offset 12
    uint32_t timestamp;     //          offset 44
} __attribute__((packed)) FirmwareMetadata_t;
```

### Step 2 — FWID binding

ArduPilot emits a `FWID` log record on boot (once implemented in the `firmware_testings` branch). It contains the firmware SHA-256 hash and the STM32H7 device UID (3 × 32-bit words). The verifier checks:

- `log.FWID.fw_hash == firmware_metadata.fw_hash`
- `log.FWID.device_uid` matches the registered UID for this aircraft

### Step 3 — Ed25519 signature

The ground station signs the completed `.BIN` file before storage. The signature (64 bytes) is appended to the end of the file. On verification, the app:

1. Reads the last 64 bytes as the signature
2. Verifies using the stored Ed25519 public key
3. The signed data is everything before those 64 bytes

Import the public key via **Settings → Ed25519 Public Keys → Import**.

### Step 4 — Tamper engine

Stateless structural analysis of the log:
- Timestamp backward jumps in ATT messages
- Large ATT time gaps (>10 s) indicating possible splice
- Message count ratio anomalies (ATT/BARO ratio)
- Truncation detection (very short logs)

Score: `0` = clean, `100` = definite tampering. Analysis is still accessible for scores < 80 with a persistent warning banner.

---

## Firmware key generation (ground station)

```bash
# Generate Ed25519 keypair
openssl genpkey -algorithm ed25519 -out private_key.pem
openssl pkey -in private_key.pem -pubout -out public_key.pem

# Sign a log file (append 64-byte signature)
python3 sign_log.py --key private_key.pem --log flight_001.bin

# sign_log.py sketch:
# from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
# key  = load_pem_private_key(open('private_key.pem','rb').read())
# data = open('flight_001.bin','rb').read()
# sig  = key.sign(data)
# open('flight_001.bin','ab').write(sig)
```

Import `public_key.pem` into FirmGuard via **Settings → Import Public Key**.

---

## DataFlash format notes

FirmGuard parses `.BIN` (binary DataFlash) logs. Key conventions:

- Header: `0xA3 0x95 <type_byte>`
- `FMT` message (type `0x80`) defines all other message schemas at runtime
- Timestamps in `TimeUS` field (microseconds since boot)
- FWID message name: `FWID`, fields: `FWHash` (Z-format), `DevUID` (Z-format), `TimeUS`

To verify your log has FWID records:

```bash
# Using MAVProxy / pymavlink
mavlogdump.py --type FWID flight_001.bin
```

---

## Running tests

```bash
flutter test                        # all tests
flutter test --coverage             # with coverage
flutter test test/widget_test.dart  # specific file
```

Test coverage includes:
- `FirmwareMetadata` parsing (valid + 5 error cases)
- `FWIDRecord` binding match / mismatch
- `SHA256Hasher` constant-time compare + hash determinism
- `TamperEngine` clean log, missing FWID, time discontinuity
- `FlightLog` duration + maxAltitude derived stats
- App smoke test (router renders home screen)

---

## Dependencies

| Package | Version | Purpose |
|---|---|---|
| `go_router` | ^14.0.0 | Navigation |
| `flutter_riverpod` | ^2.5.1 | State management |
| `file_picker` | ^8.0.7 | GTK-native file open dialog |
| `fl_chart` | ^0.69.0 | Time-series + spectrum charts |
| `cryptography` | ^2.7.0 | Pure-Dart Ed25519 + SHA-256 |
| `flutter_secure_storage` | ^9.2.2 | Keychain/Keystore pubkey storage |
| `flutter_map` | ^7.0.2 | GPS track map (OSM tiles) |
| `latlong2` | ^0.9.1 | GPS coordinate types |
| `pdf` | ^3.11.1 | PDF report generation |
| `printing` | ^5.13.2 | PDF save/share |
| `path_provider` | ^2.1.4 | Documents directory |
| `path` | ^1.9.0 | Path manipulation |
| `intl` | ^0.19.0 | Date formatting |

---

## DGCA compliance

This tool is designed to support compliance with DGCA (India) UAS operational guidelines:

- **Tamper-evident logs** — cryptographic chain from firmware → log → signature
- **FWID binding** — proves which firmware was running during the flight
- **PDF reports** — export verification chain summary for inspection records
- **Parameter snapshot** — captures safety-critical parameter values at flight time
- **Offline operation** — no data leaves the device at any point

---

## Licence

MIT — see `LICENSE`.

ArduPilot is © ArduPilot Project, licensed under GPLv3.  
OpenStreetMap tiles © OpenStreetMap contributors, ODbL.
