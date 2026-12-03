# Validating Ryzage

A risk score is only meaningful if you have measured how it behaves. This guide
describes how to test the tool and calibrate the thresholds in `scoring.py`.

> Always handle real malware inside an isolated, snapshotted virtual machine
> with networking disabled. Ryzage never executes files, but the files are
> still dangerous to open, extract or run by accident.

## 1. Build two corpora

| Corpus | Suggested content | Aim |
|---|---|---|
| Benign | 30-50 files: Windows `System32` binaries, common free installers, portable tools, a few UPX-packed legitimate programs, signed and unsigned | Measure false positives |
| Malicious | 20-30 samples from a public repository such as MalwareBazaar, across families (loaders, stealers, ransomware, RATs) | Measure detection |

## 2. Run the calibration helper (easiest)

```bash
python calibrate.py --clean "C:\Windows\System32" "C:\Program Files" --malware D:\samples
```

It writes `calibration-results.csv` and `calibration-summary.txt` (false-positive and detection rate at every
threshold, which findings are noisy or strong, which clean files scored MEDIUM or higher). Add `--anonymous` to leave
file names out. Install `requirements-optional.txt` first: without `pefile` and `yara-python` the scores under-report
and the summary says so. Use at least 30 files per set; below that the percentages mean little.

If you only have clean files, you can measure the clean-file false-alarm rate first:

```powershell
python calibrate.py --clean "C:\Windows\System32" --limit 30 --out .\calibration-clean
```

The report marks malware detection as unavailable when no malicious corpus is supplied. A clean-only run can reveal
false alarms, but it cannot measure detection or justify changing score weights. Use only malware samples whose labels
you trust, and scan them inside an isolated VM as described above; do not download or handle malware on your everyday
computer.

Reference ideas used when choosing what to measure: Manalyze (any single check can raise Suspicious or Malicious;
imports are counted by category, resources or overlay over 75% of the file, embedded executables), capa (behaviours
only count in combination), LOKI (summed rule scores against alert/warn/notice cut-offs), Detect It Easy (entropy is a
hint, packer names matter more), EMBER (zero-size and unnamed sections, import tables, timestamp). These are
research leads, not copied weights.

## 2b. Or run the batch by hand

```bash
python main.py samples/benign    --recursive --csv benign.csv    -q
python main.py samples/malicious --recursive --csv malicious.csv -q
```

Each CSV has one row per file: score, verdict and the top findings.

## 3. Record the results

| Metric | Benign | Malicious |
|---|---|---|
| Files scanned | | |
| Verdict LOW or "no indicators" | | |
| Verdict MEDIUM | | |
| Verdict HIGH or CRITICAL | | |

* False-positive rate = benign files at HIGH or CRITICAL / benign files.
* Detection rate = malicious files at HIGH or CRITICAL / malicious files.
* Read the top findings of every benign file that scored MEDIUM or higher; they
  show which weights are too aggressive.

## 4. Calibrate

Adjust `BUCKET_CAPS`, the points in `scoring.py` and `VERDICT_BANDS`, re-run the
batch, and note what changed. Only publish numbers you produced yourself, and
describe the corpus size, so readers can judge them.

## Quick sanity checks

* `python -m pytest -q` - unit tests.
* EICAR test string: verdict `TEST FILE (EICAR)`.
* A UPX-packed benign program: expect MEDIUM (packing signals) rather than
  HIGH; this is deliberate, a packer alone is not proof of malice.

## Signature checks: what is and is not validated

* The embedded-signature parser and the Authenticode digest check are tested with synthetic signed PE files
  (PE32 and PE32+, tampering, self-signed, expired, countersigned, BER, truncated and hostile input). They have
  **not** been run against a real vendor-signed binary in development; do that before relying on them
  (`sigcheck -a file.exe` from Sysinternals is the reference).
* The parser does **not** validate the certificate chain. A forged certificate with a famous name parses like a real
  one, so the score is lowered only when Windows itself reports the signature as valid.
* The Windows trust call (`Get-AuthenticodeSignature`) is untested outside Windows; on Linux trust is reported as
  "not checked" and no credit is given.
* The credit (15 points) and penalties (8 / 3 / 2) are uncalibrated, like every other weight.
