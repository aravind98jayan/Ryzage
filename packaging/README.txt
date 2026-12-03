Ryzage 2.42.163 - building the Windows app

This folder cannot be turned into an .exe on Linux, so the build runs on Windows:

Option A (your PC): install Python 3.11+ from python.org (tick "Add to PATH"), then double-click
  packaging\build_windows.bat. It builds dist\Ryzage\Ryzage.exe.
  For a proper installer, open packaging\installer.iss in Inno Setup and press Compile.

Option B (GitHub builds it for you): push this folder to a GitHub repo, open Actions >
  "Build Windows app" > Run workflow, then download the artifact (installer + folder).

Before running anything: upload the finished installer to virustotal.com.

To see the first-time welcome wizard again (name, drives to protect, preferences): close Ryzage, then
double-click packaging\reset_first_run.bat. It does not delete anything: your settings and history are renamed
to "Ryzage.backup-<date>" and Ryzage starts as if it were new. (The wizard only appears on the very first
launch, and again whenever you press "Run setup wizard again" in Settings.)
