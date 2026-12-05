<h1 align="center">🦉 OBLEScan</h1>

<p align="center"><b>Offline Bluetooth-LE Scanner / Enumerator</b><br/>
analyse capture · decode advertisements · classify devices · flag trackers &amp; privacy exposure</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OWireless-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OBLEScan/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only captures you are authorised to inspect. OBLEScan parses stored captures and uses no radio. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OBLEScan is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OBLEScan parses a stored Bluetooth-LE capture (pcap/pcapng of HCI or advertising
frames), enumerates the advertising devices, decodes AD structures, company IDs
and 16-bit service UUIDs, resolves the address type and Apple sub-types,
classifies each device, and flags privacy / tracking exposure — including
AirTag-style trackers and devices that remain trackable despite MAC
randomization. Findings are graded A+…F with MITRE ATT&CK mapping, and it can
also write a synthetic capture for testing, all without a radio.

---

---

## 💭 Why I built this

The interesting question about a BLE capture isn't just "what devices are here" —
it's "which of these can still be followed around even though they rotate their
MAC". Answering that means decoding the advertising payloads by hand: Apple's
nearby/offline-finding sub-types, stable identifiers that leak through
randomization, tracker signatures. I wanted a tool that does that decoding on a
capture I already have, offline, with no radio and no dependencies — so it runs
the same on an air-gapped box as on my laptop — and grades the trackability
exposure. That is OBLEScan.

— Khaled.s.Haddad

---

---

## ✨ Features

- **Offline capture analysis** — pcap / pcapng of HCI or advertising frames
- **BLE advertisement parser** — AD structures, company IDs, 16-bit service
  UUIDs, address type, Apple sub-types
- **Device enumeration, classification and privacy flags**
- **Trackability analysis** — stable fingerprints and tracker detection despite
  MAC randomization
- **Synthetic capture generator** (no radio) for testing and demos
- Findings graded **A+…F** with MITRE ATT&CK mapping
- Reports in **TXT / JSON / Markdown / CSV / SARIF**, clipboard, history
- Interactive menu, plus a full CLI (exit status `3` on HIGH/CRITICAL findings)

---

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OBLEScan` from the
[v1.0 release](https://github.com/owlsecx/OBLEScan/releases/tag/v1.0):

```bash
chmod +x OBLEScan
./OBLEScan
```

**From source:**

```bash
git clone https://github.com/owlsecx/OBLEScan.git
cd OBLEScan
go build -o OBLEScan .
./OBLEScan
```

---

## 🚀 Usage

```bash
OBLEScan                                   # interactive menu
OBLEScan --demo                            # analyse a synthetic capture
OBLEScan --generate --out synth.pcap       # write a synthetic BLE capture
OBLEScan --analyze capture.pcap            # enumerate devices (exit 3 on HIGH/CRIT)
OBLEScan --analyze capture.pcap --json
OBLEScan --demo --save report.sarif        # .txt .json .md .csv .sarif
OBLEScan --version
```

`--analyze` exits `0` when clean and `3` when HIGH/CRITICAL findings are present,
which makes it usable as a CI gate.

---

---

## 🗂️ Project layout

A single Go module (`package main`), standard library only:

```
app.go
ble.go
capture.go
doc.go
engine.go
mathutil.go
menu.go
report.go
ui.go
```

---

## 🔍 Transparency

OBLEScan is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses
only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OBLEScan/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OBLEScan is part of the **OwlSec Toolkit**: 275+ original security and privacy tools,
shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
