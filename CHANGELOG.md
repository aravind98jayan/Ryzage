# Changelog

## 2.42.163 (current)
- **Bracketed reminder:** the vault-retention note now reads "(0 = keep until I delete them)".
- Final publish folder and zip checked for a clean tree, no old branding, no demo/fresh-start leftovers, and a passing offscreen suite.
- Version 2.42.163 (ledger Y72 + Z91).

## 2.42.161
- **No box around a clicked result:** the results list still highlights the selected row, but the thin focus frame Fusion drew around the clicked file cell is gone.
- **Two switches start off:** "Add 'Scan with Ryzage' to the right-click menu" and "Remind me if I have not checked for updates for 30 days" are unchecked by default. They switch on only when you tick them and press Save settings, and the saved choice is shown again next time.
- **Installer default:** the optional right-click menu task is now unchecked in the installer too.
- Version 2.42.161 (ledger Y71 + Z90).

## 2.42.159
- **Settings number boxes are typed:** the tiny up/down arrows are gone from "Scheduled scans every", "Skip files larger than" and "Delete vault files after". The value field keeps its full width, and the drop-downs still choose the unit.
- **Vault retention reads clearly:** "Delete vault files after" no longer carries the long reminder inside the field. The number box is followed by "days", and "0 = keep until I delete them" sits outside it as a muted note.
- **Clearing the session clears the analysis panel:** "Clear session results" now returns the right-hand panel to its "Select a scan result..." placeholder instead of leaving the last file's details on screen.
- **The loading screen keeps one size:** the startup intro opens at the wizard's 903x651 footprint on every launch, then the main window grows to its normal size. It still fits smaller screens with the same 80 px margin.
- Version 2.42.159 (ledger Y70 + Z89).

## 2.42.157
- **Demo removed from Settings:** the card now offers only the "Scan with Ryzage" right-click switch. The "Run the demo" and "Remove demo files and results" buttons are gone, along with the demo module, its sample folder and their tests. The right-click scan itself is unchanged.
- **Publish-ready:** the test-only fresh-start switch is removed, so the app keeps its settings, history and vault between launches like a normal install. The next launch starts as a new install and then persists.
- Version 2.42.157 (ledger X42 + Z88).

## 2.41.156
- Version 2.41.156 (ledger Z87).

## 2.41.155
- **The first-run wizard opens 5% larger:** its preferred size is now 903x651 (was 860x620). It still fits itself to the screen with an 80 px margin, so it opens fully on a 1366x768 laptop.
- Version 2.41.155 (ledger Y69).

## 2.41.154
- **The clean-up Yes/No choice now reads as a radio:** it was already a radio button, but its selected state filled the whole circle with the accent colour and used a dark ring that disappeared on the wizard background, so it looked like a filled tick box. Radios now draw a circle with a visible ring and an accent centre dot, in both themes.
- **Diagnostics recorder removed:** the test-phase recorder is gone: no recordings, no report window, no Settings section, no `--diag-report` option, no per-file timing messages and no scan stage hook. The app keeps its error log (`errors.log` through the crash log), and the render benchmark still measures the background stream on its own. The app no longer bundles psutil; it stays in the build requirements only for the benchmark.
- **Rename and clean-up:** the working tree has no old product-name file names or content references left, the PyInstaller spec no longer lists the removed modules, and the settings file drops the diagnostics fields (old settings files still load).
- Version 2.41.154 (ledger X41, Y68 + Z86).

## 2.40.152
- **Check boxes show a tick, not a filled block:** a checked box now keeps its bordered, input-coloured square and gains an accent tick; the checked state is no longer a solid accent fill. The same drawing covers the wizard's folder-table checks, it follows both themes, and radio buttons are unchanged. Qt's stylesheet engine draws the indicator itself whenever an `::indicator` rule exists, so the old fill rules are gone and a small proxy style (`ryzage_gui/ui/indicators.py`) paints the box and tick.
- **Wave Lines moves smoothly:** the wizard background was capped at 60 fps; it now follows the screen's refresh rate (60-144 fps), holds 1 ms timer resolution only while the wizard is open, advances by elapsed time (so its speed is the same at any refresh rate), and eases the fold after the pointer so it glides instead of stepping. It still pauses under the intro, stops when the wizard is hidden, and stays still under reduced motion.
- The review previews were regenerated with the tick style and the new timing.

## 2.39.152
- **Startup intro:** the app now opens with the Ruixen "Arc Reveal Hero" sequence: a few short words fade and slide on a calm surface, then a curved curtain rises from below and reveals the app. It is a real Qt port of the original component, not a still image: the same quadratic-bezier arc, the same timings and easings, and the same behaviour under reduced motion (it is skipped). Clicking or pressing a key skips it. It plays once per launch, over the first-run wizard when there is one and over the main window otherwise; launching from a right-click scan skips it so the scan starts at once.
- **Wizard background:** the first-run wizard (all three steps) now sits on the AI Canvas "Wave Lines" field instead of the hash stream: dense vertical lines ripple with two layered sine waves, bunch around the pointer and settle back when it leaves. It is a faithful Qt port with the original spacing, amplitudes, frequencies, hover boost and local repulsion, it animates only while the wizard is open, and it stays still under reduced motion. The rest of the app keeps its hash stream.
- Both components keep their MIT notices in the new `ryzage_gui/ui/intro.py` and `ryzage_gui/ui/wave.py`.

## 2.39.150
- **The scan drop zone's text fits its box:** the hint ("files are analyzed statically and never executed") was cut at the bottom of the dashed box on a scaled display, because a word-wrapped label inside nested layouts is often granted room for its first line only. Both lines are now wrap-aware labels that take the width of the box and report the height their text needs, so the box grows instead of clipping; the block reads as two or three clean centred lines.
- **The analysis panel fits the smallest window:** at the 960x560 minimum the panel gets about 400 px, but its content asked for 433 px, so the right edge was cut: the CRITICAL/HIGH badge lost its last letters and the end of every reason line ran past the window. Two causes are fixed. The PE-structure note ("Entropy per section ...") did not wrap and needed 383 px; it now wraps. The tab strip asked for the width of every tab (401 px) even though its « » arrows exist to move the row sideways; it now takes the width the panel gives it and scrolls under the arrows. The History page's keyboard-shortcut line also wraps now instead of running past the page edge. At 960x560 the layout's own minimum width is 873 px, so nothing overflows the advertised minimum any more.

## 2.39.148
- **Ryzage branding:** the product is now Ryzage everywhere it is seen: the installer, executable, Start-menu and right-click entries, demo folder, diagnostics report, exports, documentation and data folders. The code is rebranded too: the Python package is `ryzage_gui/`, the PyInstaller spec is `packaging/ryzage.spec`, and the environment variables are `RYZAGE_HOME`, `RYZAGE_STREAM` and `RYZAGE_STRESS`.
- **Wordmark motion:** the sidebar Ryzage name now has a slow 3D light-flow animation. The letters stay still while a short extruded edge sways as if lit from a moving source, and a soft diagonal band of light glides across the theme-coloured face. It runs at 30 frames a second and pauses whenever the window is not active.
- **Narrower navigation bar:** the left bar is now 160 px (was 210), and its wordmark, tagline, nav buttons, Basic/Pro switch, theme button and banners are rescaled to fit. The wordmark shrinks further if a system font is wider than Segoe UI, so it cannot clip. The scan page divides the width right of the bar equally between the file list and the analysis panel at every window size, and the other pages take the full remaining width. The drop zone's hint is two short lines so the narrower middle panel never clips it.
- **Watch folders stays calm:** clicking a protected location no longer paints a band across the row, and it no longer changes the row's own colours: a scheduled row's blue status stays blue, and the row keeps its normal background. The row is still selected underneath, so Remove selected and Scan now keep working on the row that was clicked. A small paint delegate clears only the selected/focus state; the selection itself is untouched.
- **Settings wait for Save settings:** changing a control no longer applies or previews anything immediately. The name, alert score, scan interval, size limit, background animation, notifications, hold/retention/clean-up options, diagnostics, signature trust, VirusTotal, update reminder and the Explorer right-click switch all stay local until Save settings is pressed; the right-click entry is registered or removed at that point. The Explorer switch no longer writes to the registry as it is clicked.
- **Wordmark is Audiowide:** the Ryzage name is now set in the bundled Audiowide face. The other five trial faces, their licence files and the Settings font picker (including its live preview) were removed, so there is no font choice left to make.
- **Release prep:** the installer version now follows the app (2.39.148), the generated self-test report is ignored by git, and the self-test stub matches the current theme code (all 15 steps pass).
- **Folder-scan hardening:** a Windows directory junction that points at an ancestor is now walked once instead of once per loop, so a junction loop can no longer multiply the same file through the scan queue. Each real directory is visited once per scan.
- **Diagnostics fallback:** when psutil is not installed, Windows diagnostics now report memory, handle, CPU and thread numbers correctly. The underlying ctypes calls were being truncated to 32 bits, so the fallback silently returned almost nothing.
- **Cross-platform tests:** the tests that used to skip on Windows now run on both systems: the right-click menu's non-Windows answer, the hidden-console flags, signature-trust subprocess plumbing (a `.cmd` shim on Windows), a locked file, and looped links (directory junctions on Windows). Only the Linux `/proc` fallback test remains Linux-only.
- **Neutral support text:** diagnostics use neutral wording and simply say where the report was saved.
- **Wizard check boxes:** the folder list in step 2 (and every check box, radio button and table/list indicator) now has a clearly visible border in both themes, so it is obvious what can be ticked.
- **Scheduled scans:** the interval is now a number box with a Minutes/Hours/Days menu instead of free text or a fixed list. Changing the unit keeps the interval and converts the number (24 hours becomes 1 day), and each unit has a sensible range. The number is centred in its box, and finishing the wizard no longer crashes on the settings reload (that code still treated the number box as a drop-down).
- **Session summary is a filter:** the five tiles (Scanned, Critical, High, Medium, Low / None) are clickable. A click shows only that severity in the results table and highlights the tile; clicking it again, or clicking Scanned, shows everything. The count for Critical is no longer folded into High.
- **App icon:** the Ryzage logo now appears in the window title bar, the taskbar and Alt-Tab (all icon sizes from 16 to 256 px), and the first-run wizard carries it too.
- **Scrolling on high-refresh screens:** the smooth-scroll step now follows the display's refresh rate (165 Hz = one step every 6 ms) instead of a fixed 8 ms, and asks Windows for 1 ms timer resolution only while a glide or the background stream is running. A fixed 8 ms step lands on 1.3 refreshes per frame at 165 Hz, which is why the glide looked like 60 fps.
- **Table scrolling repaints far less:** a stylesheet makes Qt treat a table's viewport as see-through, so every scroll step redrew all the visible rows. The results, history, watch, folder, YARA, ATT&CK and wizard tables now tell Qt the viewport is opaque, so a step moves the pixels and paints only the strip that came into view: **5.3 ms → 0.4 ms per step** on a 1180x760 list, and 0.3 ms on the scan page. Because that hint also stops Qt erasing the area first, each table fills its own background before painting, with the same brush Qt used to erase with, so the result is identical to the old path (verified by rendering onto a red canvas: no unpainted pixels, and the frame matches the un-optimised render exactly). The transparent lists and the raw-JSON panel are left alone so the background still shows through.
- **First-run wizard, step 2:** the folder table no longer draws the previous step's text through it (that was the table's background not being repainted once it was marked opaque), the empty white box beside the first tick box is gone (it was the current-cell focus rectangle), and the "How" column is sized from its drop-downs when the dialog is shown. The menu now shows short Real-time/Scheduled/Both labels with the full description in a tooltip, so no choice or path is clipped at a narrow width.
- **Diagnostics accuracy:** the report no longer calls a rise in handles or GDI objects a leak when the numbers flatten out after the first minutes (caches and first page loads). A real leak must still be climbing in the second half of the run. The latest session's handles and GDI objects were flat for 11 minutes; the old linear trend wrongly reported +418 handles and +84 GDI per hour.
- **More accurate labels:** a compile timestamp ahead of the system clock is no longer called "forged" (reproducible builds store a content hash there, so almost every current Microsoft binary has one) and is no longer scored; a PE without an embedded signature is described as exactly that, because Windows catalog signatures are only checked for files that look suspicious.
- **Drop-down pop-ups:** Windows drew its own window frame around a drop-down list, which showed as a grey line above and below the options (the Watch folders Protection menu was the clearest case). The frame is switched off, but the list rows were still painted with the style's own grey fill and the current row's white focus outline was clipped at the top edge, so a grey bar remained. The list is now one flat panel fill, the current row keeps the accent band, and the focus outline and the unfilled strip at the bottom are gone; every drop-down in the app uses it.
- **Session results fit their rows:** the results box is now as tall as the rows actually shown (filters count too), up to the usual 320 px. A one-file session leaves no empty space under the row, and a long list keeps the old size and scrolls.
- **Tab labels are no longer clipped:** a tab whose text includes a count ("Quarantined files (0)") had a text area exactly as wide as the label, so the first and last glyph lost their edge on a scaled display. Tabs now keep a few pixels of room either side.
- **Settings controls fit their content:** the drop-downs and number boxes on the Settings page no longer stretch the full card width; each takes the width its own text needs (200–360 px), left-aligned, so "45" is no longer a metre-long menu. The name and VirusTotal-key text fields stay full width.
- **Settings no longer change while scrolling:** the wheel over a drop-down or number box used to change its value (the "Delete quarantined files after" box counted up and down on its own as the page scrolled). Those controls now ignore the wheel, so it scrolls the page instead. This also stops a scroll over the Watch folders table from changing a location's Protection mode.
- **Scan page spacing:** the empty status line and the separate "Clear all" row above the Needs attention card are gone; Clear all now sits in the card's title row. The action row and the card are about 9 px apart instead of about 60.
- **Needs attention buttons fill the row, then wrap:** the buttons (Details, Open folder, Trust, Quarantine, Delete, and Copy hash in Pro) are spread with equal gaps and the last one ends at the card's right edge, so the void after Delete is filled; when the card is too narrow for one row, they wrap onto a second line instead of widening the page.
- **Needs attention follows the alert score:** the card used to list only HIGH and CRITICAL files whatever "Alert at score >=" said. It now uses that setting: at 30 it lists MEDIUM files scoring 30+, at 45 only 45 and above. Trusted, quarantined and deleted files are still left out.
- **Reverse-shell chain:** a script that opens a network connection and then hands that connection to a shell (a socket plus dup2 or subprocess stdio, TcpClient plus Invoke-Expression, or pty.spawn) is now scored 45 (HIGH) and explained as a reverse shell. Either half alone is common in harmless tools, so only the pair is flagged; a plain socket client stays quiet.
- **The flashing window is gone:** a verdict badge was created without a parent and then shown, so Qt briefly made it a real top-level window (about 6 ms) on every scan, settings change and page change. That is the small window that flickered. Every badge is now created inside its row or panel and a parentless badge is never shown, so no extra window is ever created.
- **Drop-downs are flat fields:** the closed field had a 1 px border (drawn as a band on a scaled display) and the native right separator; both are gone, replaced by one small chevron drawn in the theme's colour. The open list also kept a grey band above and below it: Qt's pop-up container paints its own fill in the few pixels it reserves around the list, and under the app's Fusion style that fill is grey. The container is now filled with the list colour, so the whole pop-up is one flat panel with the current row in the accent colour. Both themes are covered.
- **Settings option lists are not clipped:** a narrow drop-down used to open a list exactly as wide as the field, so a longer choice was cut off. The list now widens to its longest option (up to the screen edge) while the closed field keeps its width.
- **Findings and the other text tabs sit on the panel:** the Findings view (and Details, PE structure and the other plain-text tabs) painted a slightly lighter block behind the text. They are now transparent like Raw JSON, so the text sits directly on the panel.
- **Basic and Pro descriptions share one shape:** both info cards now use the same width (560 px, capped at 620) and change only in height, so switching views no longer makes the card jump to a different shape; both stay wider than they are tall.
- **Wizard step 2 no longer paints a selection bar:** clicking the empty right side of a location row used to draw a focus/selection bar that looked like the row had been chosen. The table now takes no selection and no focus; only the tick box responds, and the rows are tall enough that the "How" drop-down is not clipped.
- **Wizard privacy wording:** the last step now reads exactly "Everything stays on this computer. Only file hashes are sent to VirusTotal if you add a key and turn it on".
- **Attention badges are smaller:** on the Scan page, the verdict chips in the Needs-attention and held-file rows use a compact style (11 px text, less padding and a smaller radius). The same badges elsewhere are unchanged.
- **Returning to a page shows its top:** entering Scan or Settings from the sidebar scrolls back to the top. The Scan page's open file, details panel, selected tab and other state are kept, so only the scroll position resets.
- **Unsaved Settings are discarded:** every time Settings is opened, each control is reset from the saved settings. Edits that were not saved no longer linger or apply, and Save settings is still the only way to change them.
- **Size limit takes a number and a unit:** "Skip files larger than" is now a number box plus a KB/MB/GB menu. The limit is still stored in MB (fractional when needed, so 500 KB is exact); changing the unit only changes how the same limit is shown, and the limit moves only when the number is edited. The chosen unit is remembered.
- **The wizard has the moving background, and only the wizard:** setup uses the same hash-stream effect as the main window, starting in the saved animation mode, with the stream toned down behind the text. It stops when the wizard closes; no other dialog uses it.
- **Window fits the screen:** the main window is now 960x560 minimum and opens at 1380x860 or the largest size that fits the current screen, so a 1366x768 laptop or a scaled 1920x1080 desktop does not get a window larger than the desktop.
- **Wizard fits a laptop too:** the summary's long "Scan these locations once now ..." explanation is a wrapped line under a short tick label (the unwrapped checkbox had forced the dialog to 1454 px). The dialog is 860x620 or the largest size that fits the screen, so it opens fully on a 1366 px laptop.
- **Narrow-window layout:** the sidebar tagline, drop-zone title and hint, and the Needs-attention/held button rows wrap instead of forcing a minimum width; the Settings card still fits a 960 px window, and control widths follow their content rather than a fixed pixel cap.
- **Clean-up:** the stray `alerts.log` and `ryzage-selftest-report.txt` runtime files were removed and `.ruff_cache/` joined the ignore list. No application code or data was deleted.

## 2.39.147
- Restored active theme styling for the History details popup and ATT&CK popup.

## 2.39.146
- Diagnostic reports now identify transient non-dialog windows by widget class and parent without recording their displayed text.

## 2.39.145
- Removed the extra background pauses when switching theme, profile, or page.
- Theme changes recolor only the visible page; wheel scrolling settles faster.
- Page and confirmation animations use short movement instead of opacity compositing.

## 2.39.144
- **Stable Smooth mode:** removed runtime OpenGL widget creation after it caused restarts on some graphics drivers; Smooth keeps the saved preference and targets display refresh up to 240 FPS through the stable renderer.
- **Page transitions:** added a short fade and slide to page navigation.
- **Exclusions appearance:** removed the grey list background and styled selection for both themes.
- **Unicode filenames:** console progress output no longer fails on Windows when a filename contains characters the active console encoding cannot represent.

## 2.39.136
- **Animation benchmark:** Smooth is measured before the processor modes so mode switching is exercised; runs below 80% of the target frame rate are marked unreliable.

## 2.39.135
- **Animation mode switching:** moving from Smooth (graphics card) to Balanced or Battery saver resumes the processor-drawn stream instead of leaving the background blank.

## 2.39.134
- **Calibration:** a clean-only run can now measure false alarms without a malware corpus; the report marks detection rates as unavailable and avoids presenting a best-separation threshold.
- **Reliability:** YARA scans files with Unicode Windows paths, and Windows trust checks load the built-in PowerShell modules reliably in embedded environments.

## 2.38.132
- **Theme and Settings:** Violet Eclipse is the only dark theme and White is the light theme; file-detail cards follow the active theme. Alert thresholds and scheduled-scan intervals use menus, including minute, hour and day intervals.
- **Ryzage branding:** the larger wordmark opens an About card with the app description, version and support links; the sidebar version label is removed.
- **Background animation:** the four modes are Smooth, Balanced, Battery saver and Turn off Background, with a tooltip describing each choice.
- **Stability:** PE similarity parsing reads bounded file bytes instead of memory-mapping; animation mode changes reuse the GPU widget, and unrelated Settings saves no longer restart folder watchers. Diagnostic reports distinguish old crash traces from traces without a later run.
- **Page changes cross-fade:** the old page fades out while the new one fades in and slides a little (about a third of a second). Both are still pictures, so it costs little, and there is no blank moment in between. If anything fails the real page comes straight back and the diagnostics report says why.
- **Smooth scrolling:** the mouse wheel glides in the Scan page, Settings, the analysis panel and the result tables instead of jumping; tables scroll per pixel.
- **Analysis panel scrolls:** it now scrolls as a whole (thin bar), so expanded Packing / Capabilities / Network / Provenance / VirusTotal rows are never squeezed. Its action and export buttons are no longer in the Scan page side panel (Trust, Quarantine and Delete stay in the Needs attention queue; everything is in the details window).
- **Hover:** clickable rows in the cards and the day bars now highlight clearly under the cursor.
- **Pop-up text** (delete, quarantine, questions) is shown in full.
- **Score gauge:** the verdict sits under the ring instead of on its open part.
- **Alignment:** Settings number boxes line up with the text boxes; the Watch folders protection dropdown and Pause button have a margin inside their cells.
- Fixed before release: the analysis panel code referenced widgets it had not imported (caught by the undefined-name check).

## 2.38.124
- **Smoother by default:** the render benchmark on a real PC showed the graphics-card background costs 17% of a core at 165 frames a second, against 38% at 55 for the processor version in the same plain window (and about 79% inside the app). Smooth (graphics card) is now the default; existing installs are switched once, Settings > Background animation can change it back, and the app returns to Balanced by itself if the graphics card cannot be used.
- **Grey-brown flash between pages fixed:** the picture used for the page change included the window background colour.
- **Small window flash on Explain fixed:** a text box was shown before it had a parent, so Windows briefly drew it as a window of its own.
- **Cropped text:** expanded category and Explain text keep their own margins in their height.

## 2.38.121
- **Pop-up animation:** messages and questions inside the window now fade in and rise slightly, and fade out when closed.
- **Lighter page changes:** a page change now fades and slides one still picture of the new page (the old way faded the live page, redrawing every widget on it each frame). If anything goes wrong the real page is put straight back. The staggered card entrance on the Scan page is removed.
- **Cropped text fixed:** the descriptions under each score category show all their lines; the score gauge shrinks "NO INDICATORS FOUND" to fit instead of cutting it; the results table hides SHA-256 and Type earlier so the file name and the time are readable.
- Not fixed yet: the processor use while idle.

## 2.38.117
- **Finding the real cause of the lag:** the diagnostics report now splits processor use into the window thread and all other threads (graphics driver, timers), and shows a median. New `packaging\render_bench.bat` measures each animation mode (off, saver, balanced, graphics card) in a plain window for about 45 seconds and writes `bench-results.txt`, so Qt and driver cost can be told apart from the app's own work.

## 2.38.114
- **No more PowerShell window:** the start-up check of the vault clean-up task started PowerShell without hiding it. Helper programs now start hidden.
- **Background animation setting (Settings):** Balanced (default, up to 60 frames a second; the characters move at most 80 pixels a second, so more cannot be seen), Smooth (drawn by the graphics card at the screen's own rate; experimental; switches itself back if the driver cannot do it or the window draws wrongly, and an `RYZAGE_STREAM=balanced` environment variable forces the standard one), Battery saver (30) and Off.
- **Speed:** result tables size their columns from 60 rows instead of all of them and no longer re-measure while hidden; Save no longer swaps the whole style sheet unless the theme changed. From the diagnostics report of 3 Nov: the animation kept one processor core busy even when idle (CPU about 76-108%), which is what made scrolling and the theme switch wait.

## 2.38.110
- Fixes from the first Windows test: the Settings page now scrolls (the new Updates and Explorer cards made it taller than the window, so the rows were squashed and the Diagnostics switch could not be read). The hash stream no longer stops while you scroll; it moves at a third of its speed until the scrolling ends.

## 2.38.109
- The temporary diagnostics log now records the new features (what happened to held files, update checks and downloads, right-click requests, demo, exports) and the errors they swallow, never file names. A PDF that combines JavaScript, a launch action and embedded files now scores higher.

## 2.38.108
- **More file types:** Ryzage now looks inside scripts (PowerShell, VBScript, JScript, batch, HTA/WSF: download commands, hidden or encoded commands, Defender/AMSI tampering, persistence, backup deletion), Office documents (macros, auto-run macros, remote templates, DDE, embedded objects, old Equation Editor files), PDFs (JavaScript, launch actions, embedded files, hidden keywords), shortcuts (.lnk that start PowerShell or cmd, oversized shortcuts), archives (programs inside, double extensions like invoice.pdf.exe, password-protected or escaping entries, zip bombs; RAR/7z/ISO are noted but not opened) and Linux ELF files (packing and risky commands). Files are only read, never run. The findings feed the normal score and the Explain tab.
- **Similarity:** each scan now records an import hash, section hashes and a fuzzy hash. The new "Similar files" tab (Pro view) lists earlier scans that look related and why. Files scanned before this version have no fingerprint. The fuzzy hash is Ryzage's own ssdeep-style version, so it does not match digests from the ssdeep program; it covers the first 512 KB of a file.
- **Exports:** Pro view > More exports: PDF report, IOC list (CSV, with defanged copies) and a STIX 2.1 bundle. The HTML report gains the file-format and similarity sections.

## 2.38.104
- **Right-click scan (Windows):** Settings > Explorer and demo, or an option in the installer, adds "Scan with Ryzage" for files and folders (Windows 11: Show more options). If Ryzage is already open it receives the file; several files selected together are scanned as one batch; if a scan is running they wait their turn.
- **Demo mode:** Settings > Explorer and demo > Run the demo scans a folder of harmless sample files (the EICAR test file, a text that looks like a download script, a text with web addresses, random-looking data, and a copy of a normal Windows program). "Remove demo files and results" deletes the folder and everything the demo added to History, the vault and the trusted list.

## 2.38.101
- Test round on hold-on-arrival and updates: 20 files arriving at once through the real watcher (all put back or vaulted, none lost), a forced kill in the middle of a scan (the file comes back at the next start), clearer update error messages, the Hold switch now takes effect immediately, and files still waiting are put back when you close the app.

## 2.38.99
- **Hold on arrival:** on the Watch folders page each folder has a "Hold new files" switch (on for Downloads after the setup wizard). When a new program, installer, script, shortcut, archive or macro document has finished arriving, Ryzage moves it aside, scans it, and puts it back if it is clean or Low. Anything else stays in the vault under Needs attention: Trust sends it back, Delete removes it. If the app is closed mid-scan the file is put back at the next start. More than 25 new files in 10 seconds (an unpacked program) are scanned in place instead.
- **Check for updates:** Settings > Updates. The app connects to GitHub only when you press Check for updates or Update now. "Update now" downloads the installer and runs it only if its SHA-256 matches the one published on GitHub; "Open release page" lets you download it yourself. If you say Not now, an "Update available" button stays in the sidebar. After 30 days without a check the app reminds you (no network use).
- **Tray notifications** for held files, files scanned clean and put back (grouped), and the update reminder.

## 2.38.94
- **Buttery-smooth stream:** the hash-stream now runs at your screen's own refresh rate (165 fps on a 165 Hz laptop, up to 240; 60 if the rate cannot be read; up to 60 while a scan runs). If the computer cannot keep up it still steps down by itself (120, 90, 60, 48, 40, 30, 20, 12) and speeds up again when calm. If it has to go below 40 fps, the status bar says so once.

## 2.38.92
- **Fixed panel ratio, no divider:** the middle panel and the analysis panel share the width right of the sidebar equally (as in your full-screen screenshot). The draggable bar is gone and nothing is saved for it.
- **Trust, Quarantine, Delete (and Remove list, Clear history) questions now appear inside the window** as a card over the dimmed app, like the (i) pop-up. No is the default; Esc, Enter or a click outside means No.

## 2.38.90
- **Analysis-panel tabs on one line:** « and » buttons (shown only when the names do not all fit) move the row sideways; the selected tab is brought into view.
- **No scroll bars shown** in the middle and analysis panels: the mouse wheel scrolls whichever panel the cursor is over. (Other pages still show their thin bars.)

## 2.38.87
- **Middle panel keeps the width you showed (640 px)** and no longer shrinks to 38 %; the analysis panel takes all the remaining width and its tabs, text and buttons wrap to fit. Dragging the divider still saves your width.

## 2.38.86
- **Analysis panel is easier to read:** the hash-stream is toned down very slightly (16 %) behind the right-hand panel only. Nothing else changed.

## 2.38.84

### From your 2.38.73 Windows test (report, 8 recordings, 4 remarks)
- **Hash-stream looks as you finalised it:** thin vertical lines of single characters rising from the bottom (it was drawing 4-character words stacked in rows, drifting down). The brightest character is the leading one at the top.
- **Lighter on the machine, expected to feel smoother:** the report showed about 35-45 % of one core in use while idle (2-9 % when the window was not active), so the stream was the main cost. Each frame no longer does region maths in Python; the stream runs at 48 fps on a 144 Hz screen (every third refresh, an even rhythm; 30 fps on 60 Hz); it waits while you scroll, resize, switch page or change theme; and it is never switched off. **Not yet measured on your machine.**
- **Theme switch:** the diagnostics event filter is taken off while the style sheet is swapped (every freeze sample in the old reports was inside that filter).
- **Middle panel narrower and slimmer:** it starts at 38 % of the two panels (the saved pixel sizes are ignored, they had made it 60 %), with smaller buttons, tiles and cards, so the analysis panel gets the room.
- **The Basic / Pro (i) pop-up is inside the window** (a dimmed layer with a card; click outside, Esc or OK closes it).
- **Fixed:** results arriving while the window closes hit the closed database (two errors in errors.log); ATT&CK tab and button showed as "ATTCK" (Qt shortcut marker); the Quarantine page tabs now wrap; no sideways scroll bar in the Quarantine tables, exclusions list, wizard table and technique dialog; the wizard's dialog is released after use.
- **Diagnostics:** measured stream frame rate and cost, event-filter cost, scan start/pause/stop/done, per-file timings from the scan worker (they were missing in process mode), real names in "What was used", older-build findings marked, "window turn delay" while idle.
- The built-in self-test was repaired (it still used the old Basic/Pro buttons and tab bar).

## 2.38.73

### Fixed / changed (from your feedback on the 2.38.65 test)
- **Nothing scans by itself any more.** Scheduled scans wait 10 minutes after the app opens, and a location that was never scanned starts its timer instead of scanning at once. The setup wizard's "scan now" box is off by default.
- **Pause / Resume and Stop buttons** next to the progress bar while a scan runs. Pause holds the scan before the next file; Stop ends it and keeps what was found.
- **Scans run in a separate process**, so they cannot make the window or the background stutter, and a crash inside a file parser no longer closes the app. If the worker cannot start, the scan runs inside the app as before.
- **No horizontal scrolling.** The four tiles show 4 across, then 2 x 2, then stacked; the cards below them go from two columns to one; tables hide low-priority columns (type, SHA-256, time) when narrow and the verdict column fits its text; text boxes wrap; long file names and paths are shortened with an ellipsis (full text in the tooltip); buttons wrap onto a second line.
- **The detail tabs wrap onto a second line** instead of hiding behind two arrows.
- **Smoother hash-stream:** up to 60 frames per second (was 20), repainting only the strips that moved; 30 fps while a scan runs. It slows itself only if the window really struggles.
- Theme switch does less work (only the open page is reloaded) and the light/dark button no longer shows a stray symbol.
- `packaging\reset_first_run.bat` makes the next start look like a first launch (nothing is deleted: settings and history are renamed).
- Diagnostics also count Windows drawing objects (GDI/USER) to find the growing handle count.

## 2.38.65

### Fixed (from the diagnostics report of the packaged app)
- **Native crash while scanning** (access violation inside pefile's file mapping): PE files are now parsed from bytes.
- **~100% CPU and 350 ms freezes:** the hash-stream repainted the whole window, cards and tables included. It now repaints only the visible gaps; during scans the detail panel is rebuilt at most every 2 seconds.
- Needs-attention rows and the quick-action buttons wrap onto a second line instead of running off the panel.
- Checkboxes and radio buttons use the theme colours instead of the system blue.
- The diagnostics report no longer says packaged libraries are missing.

## 2.38.61

### Fixed (from the first full run on Windows 11)
- The hash-stream now shows between the cards on every page (it was hidden behind opaque scroll areas).
- Smoother window while scanning: the stream drops to its slowest rate during a scan and whenever the window lags (and recovers), the scan thread runs at low priority and yields between files, and the interpreter switches threads more often.
- The build script no longer runs the unit tests unless asked (`build_windows.bat test`), because the test samples (an EICAR file, malware-like strings) make Windows Defender pop up. It installs PySide6-Essentials instead of the full PySide6.

## 2.38.58

### Fixed
- The app crashed after finishing the setup wizard on Windows ("Internal C++ object (BackgroundTaskThread) already deleted"). Every background-thread check now treats a finished, deleted thread as "not running".

## 2.38.57

### Fixed
- The app crashed on start on Windows ("Failed to connect signal key_activated(PyObject) to scan_activated(int)"): the History page's double-click signal is now converted to a number before it is passed on.

## 2.38.56

### Fixed (first run on Windows 11)
- A settings file containing absurdly nested JSON made loading crash; it now falls back to defaults.
- Tests adapted to Windows: Defender blocking the EICAR test file, read-only vault files, databases still open at clean-up, file-name rules. The build now reports test results without stopping.

## 2.38.55

### Added (background)
- The **hash stream** is now in the app: faint columns of hex digits drift behind the panels (not on the cards), in both themes, always on. It only runs while the window is visible and active, and a built-in governor halves its frame rate, then switches it off, if painting ever becomes slow.
- Diagnostics hide file and folder names by default.

## 2.38.53

### Added (diagnostics recorder, for the Windows test)
- Records how the app behaves into `<data folder>/diagnostics` (JSONL, size-capped, old runs pruned): clicks and pages, dialogs, per-file and per-analyzer timing, freezes with the stack that caused them, event-loop lag, memory / handle / thread / widget growth, idle CPU, watcher queue depth, swallowed errors, Qt warnings, native crashes (faulthandler) and runs that did not close cleanly.
- Settings: on/off, hide file names, and **Create diagnostics report** (findings worst-first, details, raw log). Also `python gui.py --diag-report` works even if the window will not open.
- Nothing is sent anywhere. Typed text and file contents are never recorded; user-name parts of paths are masked.
- New optional requirement: psutil (falls back to the standard library without it).

## 2.37.52

### Changed (background clean-up is opt-in)
- The daily clean-up task is now **off until you allow it**. The last step of the first-run wizard asks once ("Allow it?" Yes / No, No pre-selected), and Settings keeps a checkbox to change it any time. Turning it off removes the task.
- An older settings file that had it switched on is treated as off until the question has been shown.

## 2.36.50

Version scheme: v2.B.C = second generation . major changes . (visual changes + fixes + tests), counted in docs/VERSION_LEDGER.md.

### Added (vault care)
- Vault files past their time limit go to the Recycle Bin / Trash (still named *.quar so they cannot run); if there is no bin they are deleted, and the banner says which.
- Sidebar banners with a close button: a reminder at 2 days or fewer, and a notice when files were retired.
- A small daily OS scheduled task (Windows Task Scheduler / systemd user timer, no admin rights, can be turned off in Settings) retires expired files even when the app is closed.
- A restored file stays under Needs attention until you trust, quarantine or delete it.
- Basic / Pro is a sliding switch; the (i) button explains the view that is on; HIGH/CRITICAL summaries reworded.
- calibrate.py uses a random, reproducible sample for --limit (new --seed).

### Changed (dialogs, view toggle)
- Delete, Quarantine and Trust now ask in plain words ("Are you sure you want to delete 'x'?", "Are you sure? 'x' will be moved to the quarantine vault!", "Do you want to trust this file, 'x'?") and, after a yes, show a short information pop-up (where the file went / what Trust means / when the vault deletes it). No is the default button.
- Basic / Pro is now a toggle in the sidebar above Light mode with an "i" button that explains the difference; it is gone from Settings.
- Tested the 5-day vault expiry with a simulated clock (`tests/test_expiry_clock.py`).

### Added (vault round)
- **Hold flagged files** (Settings, off by default): real-time protection moves a file at or above your alert score into the vault and asks you to Trust, Keep quarantined or Delete. A file that cannot be moved (in use, changed, no permission) stays under Needs attention with a normal alert. System and app folders are never held.
- **Delete to the Recycle Bin / Trash** next to Quarantine, with "Are you sure?". On drives with no bin (network shares, many USB sticks) nothing is deleted: the file stays under Needs attention and the message says why. Uses `send2trash`.
- **Vault retention**: files stay 5 days (Settings, 0 = never), the vault shows "Deleted in N days", and a reminder appears when 2 days or fewer are left. Expired files are deleted permanently on start and every minute.
- **Trust asks first** with stronger wording ("flagged for a reason"); No is the default button.
- **Basic / Pro view** (Settings > View): Basic shows a plain summary and the actions; Pro adds hashes, signatures, evidence, ATT&CK and exports.
- **calibrate.py**: scans a folder of clean files and a folder of malware (in a VM) and writes calibration-results.csv and calibration-summary.txt: false-positive and detection rate at every threshold, noisy and strong finding families, files to review.

### Changed (decisions after the audit)
- Themes: only Midnight teal (dark, fixed) and a soft grey light mode (not white). The theme choice is gone from Settings; a Dark/Light button sits at the bottom of the sidebar (Ctrl+T). Status colours use deeper shades as text in light mode.
- Importing a file with no hashes in it now says "No hashes were found in this file".
- History CSV export runs in the background with progress and a Cancel button (up to 20,000 rows).
- The self-test writes ryzage-selftest-report.txt to attach to a review.

### Fixed (hard-testing audit)
- Real-time protection: a watched folder that was deleted and recreated, or a drive that was unplugged and replugged, kept showing "Watching" while the OS watch was dead. Watches are now health-checked every minute and rebuilt.
- Real-time protection: a file overwritten in place after its first scan was never scanned again (only create/move events were handled). Modified events are now handled; events are coalesced (`PathQueue`) so a growing download or a rapidly rewritten file is scanned once, on its final content.
- Batch scans and the CLI with VirusTotal on now respect the free tier (one lookup per 16 s, shared across the process); before, every file after the fourth in a minute lost its reputation signal to HTTP 429.
- CSV export (GUI and CLI): cells starting with = + - @ are neutralised (formula injection from hostile file names and evidence strings).
- File names with Unicode direction overrides (U+202E) are shown with visible markers; names are no longer rendered as HTML in the detail header and dialogs.
- A damaged history database no longer stops the app from starting: it is set aside (kept, never deleted) and a fresh one is created, with a notice.
- Closing the window during a long scan no longer risks a Qt abort at exit; the window hides at once.
- Motion C: fast page switching could leave a page offset; chart animations leaked one object per refresh and flashed full for a frame.
- Unexpected errors in handlers and worker threads are written to errors.log in the data folder.
- New `python -m ryzage_gui.selftest`: drives the real window offscreen on the user's machine (scan, cards, trust/quarantine/restore, themes, watch, close).

### Added (interaction round)
- Motion C (fluid and springy) is the only animation style: page slide, staggered cards, chart sweeps, count-up. Settings > Animations turns it off.
- Dashboard cards are clickable: Needs attention (jumps to the queue), Scans (History), verdict legend (History filter), per-day bars (History day filter), recent rows and technique rows (details / technique dialog), Trusted (vault tab), VirusTotal (Settings).
- Detail panel gains Trust, Quarantine and Open folder buttons and a Suggested next steps section.
- Open folder now selects the file in Explorer / Finder (`core/reveal.py`) and handles missing files.
- Themes: Graphite & amber removed; Midnight teal, Indigo night and Daylight (light). Old graphite setting falls back to teal.

### Added (signatures, ATT&CK, exclusions, explanations)
- **Digital-signature verification.** `analyzers/signature.py` parses the embedded Authenticode signature in pure Python (signer, issuer, validity, self-signed, countersignature, dual signature) and recomputes the Authenticode hash to detect files modified after signing. On Windows, `Get-AuthenticodeSignature` is asked whether the signature is trusted, only for files that already score 20 or more, with a timeout and cache. A trusted, unmodified signature lowers the score by 15 (never when VirusTotal flags the file); "modified after signing" adds 8; self-signed and untrusted add 2 and 3. The parser does not validate the certificate chain itself, so no score credit is given without OS trust. New `--no-signature-trust` flag and a Settings switch.
- **ATT&CK from capabilities, not only YARA.** `analyzers/attack_map.py` derives techniques from specific imports, command-line strings and packing structure (gated on the family carrying real score), and merges YARA ids. Each technique records its source and evidence. ATT&CK tab is now a table; Navigator layer export for one file and for the whole history.
- **Exclusions and known-good lists.** Exclude folders, extensions and name patterns from folder scans, scheduled scans and real-time monitoring (files chosen by hand are still scanned). Ryzage's own data and quarantine folders are always excluded. Import known-good hash lists (MD5/SHA-1/SHA-256, any text or CSV layout); matches are trusted automatically unless VirusTotal reports 3 or more detections. Removing a list removes only what it trusted.
- **Explain this finding.** New Explain tab: for every signal, what it is, why it matters, innocent causes and concrete ways to verify it.
- Signature and known-good status shown under the file path; HTML export gained Signature and ATT&CK sections.

### Added
- Desktop dashboard (PySide6) for Windows 11 and Linux, built as a command center: first-run setup wizard (name, watched locations, schedule), KPI strip, quick actions, incident queue, trend/verdict charts, recent activity, top ATT&CK techniques, VirusTotal quota.
- Scan page with a resizable 3-panel layout (menu / drop zone + queue / analysis); Watch folders, History, Quarantine and Settings are single full-width pages.
- Expandable score breakdown (packing, capabilities, network, provenance, VirusTotal), ATT&CK tab, lazy raw-JSON tab.
- Per-location pause for watched folders, scheduled re-scans, incremental scanning, quarantine vault (hash-verified), trusted-hash list.
- History triage: verdict filter chips with counts, search, keyboard shortcuts (Enter / T / Q / O / C / Del).
- JSON / CSV / HTML report export; SQLite history (WAL).
- Themes: Midnight teal (SOC console) plus others (see the interaction round). Old "dark" settings migrate to teal.
- VirusTotal key kept in the OS credential store (via `keyring`) instead of a file.
- `WatchProcessor` accepts `on_report` and `console_alerts` so other front ends can reuse it.

### Performance and robustness (hard-testing round)
- String scanning is chunked (1 MB, 4 KB overlap): UI stalls on 50-100 MB files dropped from 13-26 s to under ~150 ms.
- History writes use WAL and amortised pruning (48 ms to ~0.1 ms at 20k rows).
- Watch mode uses a stability fast path and 4 workers (200-file flood: 95 s to ~3 s).
- Regex DoS fixed in the registry-key string pattern and the YARA TLD pattern (bounded quantifiers), with regression tests.
- Unreachable network paths are timeout-guarded so they cannot freeze the app.
- Bounded in-memory result and feed tables; coalesced background dashboard rebuilds.
- Fixed a scan-progress signal argument-order bug that would have crashed the first scan.

## 2.0.0

### Fixed
- UPX sections (`UPX0`/`UPX1`, no leading dot) are now detected; the old check looked for `.upx`.
- `SetWindowsHookEx` never matched a real import (`...A`/`...W`); ANSI and wide variants of ShellExecute, InternetOpen, URLDownloadToFile are now matched.
- High-entropy window detection could never fire (256-byte windows cap near 7.3 bits); windows are now 1024 bytes and adjacent hits are merged.
- Section-level entropy was implemented but never used; it now feeds the score.
- Alert threshold (40) did not match the HIGH verdict (45); alerts now fire at HIGH or worse.
- Watch mode missed renamed/moved files (browser downloads) and could loop forever on a locked file; it now handles move events, ignores temp files, has a stability timeout, de-duplicates events and processes files on a worker thread.
- A missing `yara-python` crashed the tool at import; it now degrades with a clear note. YARA rules are compiled once and cached.
- A directory argument crashed; one failing analyzer no longer aborts the report.
- VirusTotal `total_engines` counted timeouts and unsupported types; only voting engines are counted.
- IP regex matched out-of-range octets and version-like strings.

### Changed
- Scoring merges evidence per behaviour family (imports + strings + YARA) instead of triple-counting, applies per-bucket caps, and caps YARA.
- A strong VirusTotal consensus raises the verdict floor.
- "CLEAN" verdict replaced with "NO INDICATORS FOUND (not a guarantee)".
- Whole-file entropy is not scored for compressed containers (zip, images, pdf...).
- Benign URLs/IPs are filtered before scoring; IOCs are defanged in output and reports.
- YARA ruleset rewritten: PE-only rules check the MZ header, noisy rules tightened, MITRE ATT&CK ids added.
- Signature check is reported as "present (not verified)".

### Added
- File-type detection, extra PE indicators (RWX sections, entry-point anomalies, overlay, imphash, TLS callbacks, timestamp), UTF-16 string extraction, persistence-key detection.
- Directory / recursive scanning, CSV summary, `--fail-on` exit codes, `--quiet`, `--watch-vt` (rate-limited), size limit.
- Unit tests, GitHub Actions CI, LICENSE, `.gitignore`, validation guide.
