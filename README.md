<p align="center">
  <a href="https://github.com/aravind98jayan/Ryzage/releases/latest">
    <img src="docs/banner.png" alt="Ryzage — static malware triage, CLI + desktop dashboard" width="100%">
  </a>
</p>

<p align="center">
  <b>A local-first static malware triage tool for Windows and Linux.</b><br>
  PE analysis, entropy, strings and IOCs, YARA and optional VirusTotal lookups, merged into one explainable 0–100 risk score.<br>
  <b>Files are only read, never executed.</b>
</p>

<p align="center">
  <a href="https://github.com/aravind98jayan/Ryzage/releases/latest"><b>Download the latest release</b></a>
  &nbsp;·&nbsp;
  <a href="docs/VALIDATION.md">Validation guide</a>
  &nbsp;·&nbsp;
  <a href="CHANGELOG.md">Changelog</a>
</p>

---

Ryzage is a Python static-analysis engine with two front ends: a command-line
tool for scripts and batch work, and a native PySide6 (Qt 6) desktop dashboard
for hands-on triage. It combines PE structure checks, entropy, string and IOC
extraction, YARA rules, ATT&CK mapping and an optional VirusTotal hash lookup
into a single risk score (0–100) with evidence you can inspect.

The score is a heuristic to help an analyst decide what to look at first. It is
not a malware verdict, and the absence of findings is not proof of safety.

## What it does

- **File-type detection** — magic-byte identification for PE, ELF, PDF, OLE, ZIP, scripts, images and more; EICAR test-file detection.
- **PE structure** — suspicious imports (ANSI and wide, grouped by behaviour), packer section names, per-section entropy, Authenticode parsing and tamper check, writable+executable sections, entry-point anomalies, overlay, TLS callbacks, compile-time anomalies and imphash.
- **Entropy** — whole-file and streaming 1 KB-window entropy; whole-file entropy is not scored for compressed containers.
- **Strings and IOCs** — ASCII and UTF-16 extraction, URLs/IPs, autorun registry keys, categorised keywords; benign domains and private/reserved IPs filtered; IOCs defanged.
- **YARA** — heuristic rules with severity, behaviour family and MITRE ATT&CK id; PE-only rules check the `MZ` header.
- **ATT&CK** — techniques derived from imports, strings, packing and YARA, each with its source and evidence; Navigator layer export.
- **VirusTotal (optional)** — SHA-256 lookup only; the file is never uploaded.
- **Scoring** — evidence merged per behaviour family with per-category caps and a verdict floor from strong VT consensus.
- **Output** — readable console report, JSON per file, CSV summary for batches, and exit codes for scripts/CI.
- **Watch mode** — analyses files as they appear in a folder and alerts on HIGH or worse.

## Desktop dashboard

The PySide6 front end adds:

- a first-run setup wizard (name, drives and folders, preferences)
- a KPI/incident dashboard with clickable drill-downs
- drag-and-drop scanning and a resizable three-panel analysis view
- an expandable score breakdown, ATT&CK tab and raw JSON
- per-location folder watching with scheduled re-scans
- exclusions and known-good hash lists
- "Explain this finding" in plain language
- triage-style history with verdict filters
- a hash-verified quarantine vault
- JSON, CSV and HTML report export
- two themes: Violet Eclipse (dark) and White (light)
- background-thread analysis, so the window stays responsive

## Install (source)

Ryzage runs from source today. **Python 3.11+** is required. There is no one-click installer yet.

### Windows 10/11

1. Install Python 3.11+ from [python.org](https://www.python.org/downloads/windows/) and tick **"Add python.exe to PATH"**.
2. Download the latest release zip from [Releases](https://github.com/aravind98jayan/Ryzage/releases/latest) and extract it.
3. Open a terminal in the extracted `Ryzage` folder and run:

```bat
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements-gui.txt
python gui.py
```

### Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-gui.txt
# Qt 6 needs this on many distributions:
sudo apt install libxcb-cursor0
python gui.py
```

The CLI only needs `requirements.txt`; the GUI adds PySide6, keyring and send2trash through `requirements-gui.txt`.

## Run from source

```bash
git clone https://github.com/aravind98jayan/Ryzage.git
cd Ryzage
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements-gui.txt
python gui.py
```

`pefile` and `yara-python` are needed for full analysis. If either is missing,
the tool still runs, skips that stage and says the result is incomplete.

## Usage

### Desktop dashboard

```bash
python gui.py
```

### Command line

```bash
python main.py sample.exe
python main.py sample.exe --vt --json report.json
python main.py ./samples --recursive --csv summary.csv -q
python main.py sample.exe --fail-on high
python main.py --watch ./incoming --watch-json-dir ./reports [--watch-vt]
```

| Option | Purpose |
|---|---|
| `--recursive`, `-r` | Recurse into subdirectories |
| `--json FILE` | Full report (a list when several files are scanned) |
| `--csv FILE` | One row per file: score, verdict, top findings |
| `--vt` | Look up the SHA-256 on VirusTotal |
| `--watch FOLDER` | Watch a folder (recursively) and analyse new files |
| `--watch-json-dir DIR` | With `--watch`: one JSON report per file |
| `--watch-vt` | With `--watch`: also query VirusTotal |
| `--alert-threshold N` | Alert when score >= N (default 45, the HIGH verdict) |
| `--max-size-mb N` | Skip larger files (default 100; 0 = no limit) |
| `--fail-on LEVEL` | Exit 1 if any file reaches `low`, `medium`, `high` or `critical` |
| `--quiet`, `-q` | Suppress per-file output |

Watch mode copes with browser downloads (partial files are ignored and the
final rename is analysed), waits for files to finish writing and ignores
duplicate events.

Archive and OOXML inspection is bounded to 5,000 entries, 64 MiB of
decompressed data and 5 seconds; ZIP central directories are capped at 8 MiB.
Inspection stops at these limits and reports that the format analysis is
incomplete rather than treating uninspected contents as clean.

### VirusTotal (optional)

```bash
export VT_API_KEY="your_key"          # Linux / macOS
$env:VT_API_KEY = "your_key"          # Windows PowerShell
set VT_API_KEY=your_key               # Windows cmd
```

A free key allows 4 requests/minute and 500/day. Watch mode throttles
VirusTotal calls automatically. The desktop app stores the key in the OS
credential store (Windows Credential Manager / Secret Service) and never writes
it to the settings file.

## How the score works

Each analyzer contributes evidence tagged with a **behaviour family** (for
example `injection`, `ransomware`, `persistence`). Evidence for the same family
from different sources (imports, strings, YARA) is merged: it counts once at
its strongest source, plus a small corroboration bonus, so one behaviour is not
counted three times.

| Category | Max | Examples |
|---|---|---|
| Packing / structure | 25 | high entropy, packer sections, RWX sections, entry-point anomaly, few imports |
| Capabilities | 45 | injection chain, ransomware / shadow-copy deletion, PowerShell obfuscation, persistence, credential-theft tooling |
| Network indicators | 5 | public URLs / IPs after filtering |
| Provenance | 10 | no signature table, modified after signing, self-signed / untrusted signature, forged timestamp, large overlay, TLS callbacks. A Windows-verified signature subtracts up to 15 from the total |
| VirusTotal | 15 | engine consensus; 3+ detections floor the verdict at HIGH, 10+ at CRITICAL |

| Score | Verdict |
|---|---|
| 70–100 | CRITICAL |
| 45–69 | HIGH |
| 20–44 | MEDIUM |
| 5–19 | LOW |
| 0–4 | NO INDICATORS FOUND (not a guarantee) |

The EICAR antivirus test string is reported as `TEST FILE (EICAR)`. The weights
are heuristic; see [docs/VALIDATION.md](docs/VALIDATION.md) for how to measure
and calibrate them against your own samples.

## Project layout

```
main.py                  CLI, pipeline, batch and watch mode
gui.py                   launches the desktop dashboard
ryzage_gui/              dashboard: core/ (settings, history, exporters, watcher, no Qt) and ui/ (PySide6)
scoring.py               evidence merging, caps, verdicts
analyzers/               file type, PE, entropy, strings, YARA, ATT&CK, signatures
rules/suspicious.yar     YARA ruleset
tests/                   unit tests
docs/VALIDATION.md       how to measure and calibrate
docs/banner.png          README banner
```

## Testing

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

At **2.42.163** the suite is **668 passed, 1 skipped**. The tests run offscreen
on Windows with `QT_QPA_PLATFORM=offscreen`.

## Limitations

- **Static analysis only.** Packed, encrypted or heavily obfuscated samples hide most of what the tool looks for; absence of findings is not proof of safety.
- **Heuristics produce false positives and negatives.** Packers, installers and admin tools legitimately trip several checks.
- **Signature presence is not validity.** The tool reports whether a certificate table exists, not whether it is trusted. Verify with `sigcheck` or `osslsigncode`.
- **PE-centric.** Other file types get type detection, entropy (where meaningful), strings and YARA only. There is no macro, script de-obfuscation or archive unpacking.
- **Rules are a starter set**, not a replacement for maintained rule collections.
- Scoring weights are uncalibrated until you run the validation steps.

## License

MIT — see [LICENSE](LICENSE).

Contact: [decyfer98@proton.me](mailto:decyfer98@proton.me)
