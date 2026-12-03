@echo off
rem Measures the processor use of each background animation mode (about 45 seconds). Run build_windows.bat once first.
cd /d "%~dp0\.."
if not exist .buildenv\Scripts\activate (
  echo Run packaging\build_windows.bat once first - it creates the environment this needs.
  pause
  exit /b 1
)
call .buildenv\Scripts\activate
python packaging\render_bench.py
echo.
echo Results are also saved in bench-results.txt.
pause
