# Version ledger

The version is `v2.B.C`, counted from the lists below (one line = one change):

- **2** = the second generation of Ryzage. It stays 2.
- **B** = the number of major changes (section X): features, upgrades, options, calibration.
- **C** = the number of visual changes (section Y) plus fixes and tests (section Z): looks, layout, wording, animation,
  bug fixes, performance and security fixes, test rounds.

When something new is done, add one line to the right section and update `__version__` in `main.py` and
`ryzage_gui/__init__.py`. `tests/test_version.py` fails until they agree.

A change that spans several things is listed as one line, so the counts are a fair summary, not an exact audit.

## X: major changes

X1. Scoring merges evidence per behaviour family, bucket caps and a YARA cap
X2. A strong VirusTotal consensus raises the verdict floor
X3. Honest verdict wording: NO INDICATORS FOUND (not a guarantee)
X4. Whole-file entropy is not scored for compressed containers
X5. Benign URLs and IPs are filtered before scoring; IOCs are defanged
X6. YARA ruleset rewritten, with MITRE ATT&CK ids
X7. File-type detection, extra PE indicators, UTF-16 strings, persistence-key detection
X8. Directory and recursive scanning, CSV summary, --fail-on, --quiet, --watch-vt, size limit
X9. Unit tests, CI workflow, LICENSE and validation guide
X10. Desktop dashboard (PySide6): command-center layout, KPI strip, quick actions, first-run setup wizard
X11. Resizable three-panel Scan page; Watch folders, History, Quarantine and Settings pages
X12. Expandable score breakdown, ATT&CK tab and raw JSON tab
X13. Per-location pause, scheduled re-scans and incremental scanning
X14. Quarantine vault (hash-verified) and trusted-file list
X15. History triage: verdict chips with counts, search, keyboard shortcuts
X16. JSON, CSV and HTML report export; SQLite history
X17. VirusTotal key kept in the OS credential store
X18. WatchProcessor hooks reusable by other front ends
X19. Digital-signature verification (Authenticode parse, digest check, Windows trust)
X20. ATT&CK techniques derived from capabilities, plus Navigator layer export
X21. Exclusions and known-good hash lists
X22. Explain this finding tab
X23. Clickable dashboard cards and drill-downs; working quick scans and drop zone
X24. Detail-panel Trust, Quarantine and Open folder buttons with Suggested next steps
X25. Open folder selects the file in Explorer / Finder
X26. Single-instance lock: two copies of the app cannot run at once
X27. Hold flagged files: real-time protection moves files at or above the alert score into the vault
X28. Delete to the Recycle Bin / Trash, with a clear refusal on drives that have no bin
X29. Vault retention: files deleted after 5 days, countdown and a reminder at 2 days or fewer
X30. Trust asks for confirmation first (No is the default)
X31. Basic and Pro views
X32. calibrate.py: measures false-positive and detection rates on the user's own clean and malware sets
X33. Expired vault files go to the Recycle Bin / Trash (not straight to nothing) and a banner says so
X34. Sidebar banners with a close button: a reminder when vault files are about to expire, and a notice when files were retired
X35. Background clean-up: a small daily OS scheduled task retires expired vault files even when the app is closed (Settings can turn it off)
X36. A file restored from the vault stays under Needs attention until the user trusts, quarantines or deletes it; real-time protection leaves it alone

X37. The background clean-up task is opt-in: asked once on first run (Yes / No, default No) and changeable in Settings
X38. Diagnostics recorder: logs freezes, slow files, memory/handle growth, errors and crashes; one-click report
X39. Clean-only calibration mode reports false alarms while clearly marking malware detection as unavailable
X40. Version 2.40: check boxes and item-view checks keep their bordered square and show an accent tick instead of turning into a solid accent block; the wizard's Wave Lines field follows the screen's refresh rate (60-144 fps), holds 1 ms timer resolution only while visible, advances by elapsed time and glides the fold after the pointer, so cursor movement is smooth on high-refresh displays; the old checkbox fill rules are gone and the review previews show the tick style
X41. Version 2.41: the diagnostics recorder is removed after the test phase (no recordings, report window, Settings section, `--diag-report`, stage hook or per-file timing message); errors still reach `errors.log` through the crash log, and the render benchmark keeps its own stream measurement
X42. Version 2.42: demo mode is removed for the release (the Settings card keeps only the "Scan with Ryzage" right-click switch; the demo folder, sample files, their removal and `core/demo.py` are gone)

## Y: visual changes

Y1. Midnight teal dashboard look and layout polish
Y2. Motion C animation style: page slide, staggered cards, chart sweeps, count-up
Y3. Theme set revised: Graphite removed; teal, indigo and daylight
Y4. Top bar removed
Y5. Sticky sidebar and detail panel
Y6. Themes finalised: Midnight teal fixed and a soft grey light mode, switched by a sidebar button
Y7. Deeper status colours for text on the light theme
Y8. Animation option removed from Settings: animation is always on
Y9. Signature and known-good status shown under the file path
Y10. Details refreshes only the right panel, not the middle
Y11. Delete, Quarantine and Trust dialogs reworded, each followed by an information pop-up
Y12. Basic / Pro toggle with an info button placed in the sidebar above Light mode
Y13. Basic summary wording for HIGH and CRITICAL files (no 'where it came from')
Y14. Basic / Pro control is a sliding switch instead of two buttons
Y15. The (i) button explains only the view that is switched on, in more detail
Y16. The last step of the first-run wizard asks the clean-up question with Yes / No choices (No pre-selected)
Y17. Hash-stream background (always on, behind the panels, self-slowing if painting is ever slow)
Y18. Hash-stream now shows between the cards on every page, not only the right panel
Y19. Button rows wrap instead of running off the panel; checkboxes and radio buttons match the theme
Y20. Hash-stream is thin vertical lines of single characters rising from the bottom, brightest at the leading edge (as finalised; it had drawn 4-character words drifting down)
Y21. Middle panel narrower by default (38 % of the two panels), with slimmer buttons, tiles and cards, so the analysis panel gets the room
Y22. The Basic / Pro (i) pop-up appears inside the window instead of as a separate window
Y23. The hash-stream is very slightly toned down behind the analysis panel so its text reads easily
Y24. Analysis-panel tabs sit on one line; « and » buttons move them sideways when they do not all fit (replaces the second line)
Y25. No scroll bars are shown in the middle and analysis panels; the mouse wheel scrolls the panel under the cursor

## Z: fixes and tests

Z1. UPX section names detected (UPX0/UPX1)
Z2. SetWindowsHookEx matched in its ANSI/wide forms
Z3. High-entropy window detection could never fire; windows widened and merged
Z4. Section-level entropy now feeds the score
Z5. Alert threshold aligned with the HIGH verdict (45)
Z6. Watch mode: renamed/moved files, locked files, temp files, worker thread
Z7. Missing yara-python no longer crashes the tool; rules compiled once
Z8. Directory argument crash; one failing analyzer no longer aborts the report
Z9. VirusTotal engine count only counts voting engines
Z10. IP regex rejected out-of-range octets and version strings
Z11. Chunked string scanning removed multi-second UI stalls
Z12. History writes use WAL and amortised pruning
Z13. Watch mode stability fast path and 4 workers
Z14. Regex denial-of-service fixed in two patterns
Z15. Unreachable network paths are timeout-guarded
Z16. Bounded in-memory tables and coalesced dashboard rebuilds
Z17. Scan-progress signal argument-order crash fixed
Z18. Dead watches (folder deleted, drive replugged) rebuilt by a health check
Z19. Overwrite-in-place files are rescanned; events coalesced
Z20. VirusTotal free-tier pacing for batch scans and the CLI
Z21. CSV formula injection neutralised
Z22. Unicode direction overrides in file names shown safely; no HTML rendering of names
Z23. Damaged history database set aside, app still starts
Z24. Close-during-scan abort risk removed
Z25. Motion C bugs: page offset, animation leak, one-frame flash
Z26. Unhandled errors written to errors.log
Z27. Self-test tool (python -m ryzage_gui.selftest) with a report file
Z28. Importing a file with no hashes says so
Z29. History CSV export runs in the background with Cancel
Z30. Known-good lists auto-trust on SHA-256 only; MD5/SHA-1 matches are shown as weak and not trusted
Z31. Test round: performance and robustness hard test
Z32. Test round: hard-testing audit of every feature
Z33. Test round: 5-day vault expiry checked with a simulated clock
Z34. calibrate.py scans a random, reproducible sample (--limit, --seed) instead of the first files
Z35. Test round: scheduled clean-up commands, vault banners and the restored-file flow
Z36. Test round: clean-up consent (off by default, an old saved "on" is ignored until the question was shown, Settings can change it)
Z37. Test round: diagnostics recorder, report and wiring (40 + 6 tests)
Z38. Test round: hash-stream layout, timing and frame governor; diagnostics hide file names by default
Z39. First real Windows run: absurdly nested settings file no longer crashes loading; tests adapted to Windows (antivirus blocks EICAR, read-only vault files, locked databases, file-name rules)
Z40. App failed to open on Windows (History page signal type mismatch) - fixed, with a source check against the same mistake
Z41. Setup wizard crashed on Windows after Next (finished thread object already deleted) - thread checks made safe everywhere
Z42. Smoothness during scans: stream slows while scanning and when the window lags, scan thread yields, lower priority
Z43. Build no longer runs the tests by default (Defender pop-ups on test samples); installs PySide6-Essentials only
Z44. Native crash in the PE reader fixed (files parsed from bytes, not memory-mapped)
Z45. Stream repaints only the visible gaps; detail panel updates at most every 2 s during a scan
Z46. Diagnostics report no longer calls packaged libraries missing
Z47. Scans run in their own process (cannot starve the window; a native crash in a parser no longer closes the app); falls back to in-process if the worker cannot start
Z48. Pause / Resume and Stop buttons while scanning; nothing scans by itself when the app opens (scheduled scans wait 10 minutes and never-scanned locations start their timer instead of scanning)
Z49. No horizontal scrolling anywhere: KPI tiles and cards reflow, tables hide low-priority columns, text wraps, file names and paths are shortened with an ellipsis
Z50. Detail-panel tabs wrap onto more lines instead of hiding behind arrows
Z51. Hash-stream runs at up to 60 fps by repainting only the strips that moved; 30 fps cap while scanning
Z52. Theme switch is lighter; the light/dark button no longer shows a stray glyph
Z53. Setup wizard: first scan off by default; packaging\reset_first_run.bat to see the wizard again without losing data
Z54. Diagnostics also count Windows drawing (GDI) and window (USER) objects to find handle growth
Z55. Hash-stream is cheaper per frame (integer clipping, no per-frame region maths), runs at 48 fps matched to the screen's refresh rate (144 Hz: every third refresh), waits while you scroll, resize or switch page, and is never switched off by the governor
Z56. Theme switch: the diagnostics event filter is taken off while the style sheet is swapped and the stream waits
Z57. Results arriving while the window closes no longer hit the closed database
Z58. Tab names keep their ampersand (ATT&CK showed as ATTCK); the Quarantine page tabs wrap too
Z59. No sideways scroll bar in the Quarantine tables, the exclusions list, the setup wizard or the technique dialog
Z60. The setup wizard's dialog is released after use (its widgets no longer pile up)
Z61. Diagnostics: stream frame rate and cost and event-filter cost are measured; scan start / pause / stop / done are logged; the scan worker's per-file timings reach the log; "What was used" shows real names; findings from older builds are marked
Z62. Test round: 2.38.84 changes (stream shape and timing, clipping, refresh matching, report reading, worker timing); self-test repaired
Z63. Test round: stream dimming behind the analysis panel (source checks)
Z64. Middle panel keeps a fixed 640 px width (as in the owner's full-screen screenshot) instead of a percentage; the analysis panel gets all the remaining width
Z65. Test round: single-line tabs with arrows, hidden scroll bars (source checks)
Y26. Fixed equal split between the middle and analysis panels with no draggable divider; yes / no questions (Trust, Quarantine, Delete, Remove list, Clear history) appear inside the window
Z66. Test round: in-window questions and fixed split (source checks)
Y27. The hash-stream runs at the screen's own refresh rate (up to 240 fps; 60 when unknown; 60 during scans) and shows a one-line notice if it has to drop below 40 fps
Z67. Test round: new frame-rate ladder, paint-time limit per frame, below-40 notice
Y28. Hold on arrival: per watched folder, new runnable files (programs, installers, scripts, shortcuts, archives, macro Office files) are moved aside while they are scanned, put back when clean or Low, kept in the vault when flagged; files left waiting are put back at the next start
Y29. Check for updates (only when the user presses a button): Update now (verified download) or the release page; sidebar "Update available"; 30-day reminder
Y30. Tray notifications for held files, files scanned clean and put back, and the update reminder (one switch)
Z68. Test round: hold on arrival (move, put back, vault, trust, crash recovery, burst limit)
Z69. Test round: update check, checksum verification, 30-day reminder
Z70. Update check explains failures honestly (no release yet, GitHub refusing, offline) and ignores unreadable answers
Z71. The Hold new files switch takes effect at once (watchers restart); files still waiting are put back when the app closes
Y31. Explorer right-click "Scan with Ryzage" for files and folders (per user, switch in Settings and an installer option); a running copy receives the files, several are scanned as one batch, and a scan already running queues them
Y32. Demo mode: a folder of harmless sample files is scanned so the app can be shown in a minute, and Settings removes the demo files and their results
Z72. Test round: right-click entry, handing files to a running copy, demo files and their removal
Y33. More file types are checked: scripts (PowerShell, VBS, JS, batch, HTA/WSF), Office macros and remote templates, PDFs, shortcuts, archives and disc images, and Linux ELF files
Y34. Similarity fingerprints (imphash, section hashes, fuzzy hash) and a "Similar files" tab that compares against earlier scans
Y35. More exports: PDF report, IOC list as CSV, STIX 2.1 bundle (HTML report now includes the new sections)
Z73. Test round: format scanners, fingerprints and history matching, exports
Y36. Diagnostics now record the Round 1-3 features (held files, updates, right-click requests, demo, exports) and the errors they swallow; a PDF with several active features together scores higher
Y37. Settings page scrolls instead of squashing its rows, and the hash stream keeps moving (at a third of its rate) while a page is scrolled
Y38. The vault clean-up check no longer flashes a PowerShell window at start-up (helper programs start hidden)
Y39. Settings > Background animation: Balanced (60 fps cap, default), Smooth (drawn by the graphics card, experimental, with automatic fallback), Battery saver, Off
Y40. Faster theme switch and Save: result tables size columns from 60 rows and ignore hidden-page resizes; saving settings no longer swaps the style sheet
Z74. Test round: hidden helper windows, frame-rate caps, animation setting, source checks for the GPU safety nets
Y41. Diagnostics report splits processor use into window thread and other threads, and shows a median column
Y42. Render benchmark (packaging\render_bench.bat) measures each animation mode in a plain window, separate from the app
Z75. Test round: thread split, report rows, benchmark files
Y43. Pop-ups fade in and rise a little, and fade out when closed (questions and messages inside the window)
Y44. Page changes fade and slide using one still picture of the page instead of fading the live page (lighter), with a safety that always puts the real page back; the card entrance stagger is removed
Y45. Cropping fixes: wrapped category descriptions get their full height, the score gauge shrinks its verdict text instead of cutting it, the results table hides SHA-256 and Type earlier so the file name and time are readable
Z76. Test round: overlay animation, page transition safety, wrap label, table columns
Y46. Graphics-card background animation is now the default (one-time switch for existing settings); Balanced stays as a choice
Y47. Page-change picture no longer includes the window background colour (grey-brown flash); Explain and category text boxes are shown only after they have a parent (small window flash); text boxes keep their own margins in their height
Z77. Test round: one-time animation switch, veil picture, parent-before-show checks
Y48. Page change cross-fades: a picture of the old page fades out while a picture of the new page fades in and slides (longer and more visible, no blank moment)
Y49. Mouse-wheel scrolling glides (smooth wheel) in the Scan page, Settings, the analysis panel and the result tables; tables scroll per pixel
Y50. The analysis panel scrolls as a whole (thin bar), so expanded categories are never squeezed; its action and export buttons are left out of the Scan page side panel (they stay in the Needs attention queue and the details window)
Y51. Clickable rows in the cards (verdict list, recent activity, ATT&CK techniques) and the day bars highlight clearly under the cursor
Y52. Pop-up text (delete, quarantine and other questions) gets the full height its wrapped text needs
Y53. The score gauge shows its verdict under the ring instead of on the open part of the ring
Y54. Settings number boxes line up with the text boxes; the Watch folders protection dropdown and Pause button have a margin in their cells
Z78. Test round: page cross-fade, smooth wheel, scrolling analysis panel, hover paint, pop-up wrap, gauge strip, spin alignment, undefined-name check
Z79. YARA scans Unicode Windows paths through an ASCII short path or a Unicode-safe file read
Z80. Windows trust checks put built-in PowerShell modules first so Get-AuthenticodeSignature loads in embedded environments
Z81. Switching from GPU animation back to Balanced or Battery saver resumes the CPU stream renderer
Z82. Render benchmark checks CPU fallback after GPU mode and flags measurements that miss their frame-rate target
Y55. Consistent smooth scrolling in every analysis tab; the background stays animated when Explorer takes focus during drag-and-drop; compact, clearer action dialogs, modern wordmark and aligned setup radio indicators
Y56. Basic/Pro mode changes skip tab transition snapshots; Raw JSON and ATT&CK scroll by lines or rows; file action feedback stays in-app; theme changes recolor watch rows without rebuilding folder monitoring
Y57. About content wraps to its card; support links are clear and italic; action overlays resolve from their parent window; Basic/Pro and restore avoid brief native window flashes; ATT&CK and Raw JSON use pixel-based smooth scrolling
Y58. GitHub no-release checks are reported as successful; Raw JSON follows both themes; action buttons are compact; About and ATT&CK details stay in app overlays; the attention queue can be hidden and reopened; page changes avoid snapshot flashes
Y59. Smooth/GPU stream respects pause and soften requests, and the animated background pauses beneath in-app overlays and during UI updates to prevent transient flashes
Y60. Removed the crash-prone OpenGL surface, added short live page transitions, and removed the grey fill from the Exclusions list
Y61. Console progress output replaces characters the current Windows encoding cannot display instead of interrupting analysis of Unicode-named files
Y62. Smooth mode keeps its display-refresh target up to 240 FPS while using the stable painter renderer without creating an OpenGL surface
Y63. Theme/profile/page changes no longer add long animation pauses; theme changes recolor only the active page, while page and confirmation motion avoid opacity compositing and wheel easing settles faster
Y64. Diagnostic reports record non-dialog top-level window show/hide events by widget class and parent, without capturing titles or displayed text, to identify unexplained transient windows
Y65. Lazy-created History analysis and ATT&CK overlays receive the active theme, and existing overlays update on theme changes; First-run check boxes (and table/list indicators) get a visible border in both themes; the scheduled-scan interval is a number box plus a Minutes/Hours/Days menu that converts the value when the unit changes; the session summary has five clickable severity tiles (Scanned, Critical, High, Medium, Low/None) that filter the results table and toggle off on a second click; the Ryzage logo is used for the window, taskbar and wizard; smooth scrolling matches the display refresh rate (165 Hz -> 6 ms steps) and holds 1 ms timer resolution only while animating; First-run check boxes (and table/list indicators) get a visible border in both themes; the scheduled-scan interval is a number box plus a Minutes/Hours/Days menu that converts the value when the unit changes; the session summary has five clickable severity tiles (Scanned, Critical, High, Medium, Low/None) that filter the results table and toggle off on a second click; the Ryzage logo is used for the window, taskbar and wizard; smooth scrolling matches the display refresh rate (165 Hz -> 6 ms steps) and holds 1 ms timer resolution only while animating; tables mark their viewport opaque so a scroll step moves the pixels instead of redrawing every visible row (5.3 ms -> 0.4 ms per step on a 1180x760 list)
Z83. Product renamed to Ryzage everywhere (installer, exe, Start-menu and right-click entries, demo folder, diagnostics, exports, docs, data folders, Python package `ryzage_gui`, PyInstaller spec `ryzage.spec`, environment variables `RYZAGE_HOME`/`RYZAGE_STREAM`/`RYZAGE_STRESS`); installer version follows the app; diagnostics wording made neutral; self-test stub fixed; sidebar wordmark gets a still-letter 3D light flow (a swaying extruded edge and a diagonal highlight) that pauses when the window is inactive; folder scans visit each real directory once so Windows junction loops cannot duplicate files; Windows diagnostics fallback reports memory/handles/CPU/threads without psutil; environment-gated tests now run cross-platform except the Linux `/proc` case; Test round: check-box styling, schedule conversion and clamping, tile counting/filtering and clearing, icon sizes 16-256, refresh-matched scroll interval, reference-counted timer resolution, diagnostics trend that ignores warm-up (but still reports sustained growth), timestamp and embedded-signature wording; blitted scroll frames compared pixel-for-pixel with a clean repaint
Y66. At the 960 px window minimum the analysis panel's content now fits its column: the PE-structure note wraps and the tab strip takes the width it is given, so the verdict badge and the right end of the text are no longer cut off; the History page's keyboard-shortcut line wraps instead of running past the edge; and the scan drop zone's hint ("files are analyzed statically and never executed") wraps to its full height inside the box instead of being cut at the bottom
Z84. Test round: narrow-window layout at 960x560 (the layout's minimum width, the analysis panel's page against its viewport, and the wrapped shortcut line) and the drop zone's labels against the height their wrapped text needs
Y67. Startup intro and wizard background: the Ruixen "Arc Reveal Hero" greeting cycle and rising curved curtain now play at launch (once per run, on the first-run wizard or the main window), ported to Qt with the original arc, timings and easings, reduced-motion support and click/key to skip; the first-run wizard's background is the AI Canvas "Wave Lines" field (same spacing, sine layers, hover boost and local pointer repulsion), drawn by Qt and animated only while the wizard is open, while the rest of the app keeps its hash stream
Z85. Test round: the Wave Lines field animates while visible and pauses when hidden (and stays still under reduced motion), the arc reveal finishes, skips on demand and plays once per launch, and the first-run wizard receives the intro while a normal launch puts it over the main window
Y68. Radio buttons draw a circle with a visible ring and an accent centre dot instead of a filled square, so the wizard's Yes/No clean-up choice reads as a radio pair in both themes
Z86. Test round: radio buttons render as a ring with a centre dot (checked and unchecked) through the proxy style and in the wizard, the stylesheet no longer carries `::indicator` rules for check boxes or radios, and the diagnostics removal is checked across the app, tests and packaging
Z87. Test phase: every launch starts from an empty temporary profile (wizard, default settings, no history, vault or exclusions) so the app can be checked like a new install; the real profile is untouched and the switch must be turned off before the release build
Z88. Publish-ready clean-up: demo mode is removed (Settings keeps only the "Scan with Ryzage" right-click switch; `core/demo.py`, its buttons, handlers and tests are deleted), the temporary fresh-start switch and its test are removed so a normal launch keeps settings and history, and the settings page is re-checked
Y69. The first-run wizard opens 5% larger (903x651 instead of 860x620), still fitted to the screen with an 80 px margin so it opens fully on a 1366x768 laptop
Y70. Owner feedback: the three Settings number boxes (scheduled interval, size limit, vault retention) lose their tiny up/down arrows and keep the value field at full width; the retention row shows "days" beside the box and the "0 = keep until I delete them" reminder outside it; "Clear session results" also resets the analysis panel on the right; and the startup intro uses the wizard's 903x651 size on every launch, then the main window grows to its normal size
Z89. Test round: hidden spin-box arrows with a readable full-width field, the retention unit and reminder outside the box, clearing the session resets the detail panel, and the intro stage size is shared by the wizard and a normal launch before the window grows
Y71. Owner feedback: a clicked result keeps the row highlight but no longer draws a focus box around the file cell; and the "Add Scan with Ryzage" right-click switch and the 30-day update reminder are off by default, turning on only when the user ticks them and presses Save settings
Z90. Test round: both switches are off in the default settings and the Settings page ignores a leftover registry entry, ticking and saving persists them (and reopening shows the saved state), and the results-table delegate clears the focus state while keeping the selected-row tint
Y72. The vault-retention reminder now reads "(0 = keep until I delete them)" with the brackets the owner asked for
Z91. Final publish check: the whole offscreen suite, compilation, lint, old-name/demo/fresh-start leftovers, and the contents of the clean publish folder and zip are verified before the archive is handed over
