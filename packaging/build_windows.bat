@echo off
rem Builds Ryzage for Windows. Needs Python 3.11+ (python.org, "Add to PATH" ticked). Run from anywhere.
cd /d "%~dp0\.."
python -m venv .buildenv || goto fail
call .buildenv\Scripts\activate || goto fail
python -m pip install --upgrade pip || goto fail
pip install -r requirements-gui.txt pyinstaller || goto fail
if /i "%~1"=="test" (
  echo Running the tests. Windows Defender may warn about the harmless test samples: that is expected.
  python -m unittest discover -s tests -t . > packaging\test-results.txt 2>&1
  if errorlevel 1 (echo Some tests failed - see packaging\test-results.txt) else (echo All tests passed)
)
pyinstaller packaging\ryzage.spec --noconfirm || goto fail
echo.
echo Done: dist\Ryzage\Ryzage.exe
echo Optional installer: open packaging\installer.iss in Inno Setup (jrsoftware.org) and press Compile.
pause
exit /b 0
:fail
echo.
echo BUILD FAILED - copy the messages above into your bug report.
pause
exit /b 1
