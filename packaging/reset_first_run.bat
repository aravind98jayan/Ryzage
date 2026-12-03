@echo off
rem Makes Ryzage behave like a brand-new install the next time it starts (the welcome wizard appears again).
rem Nothing is deleted: your settings and scan history are renamed to "Ryzage.backup-<date>" so you can put them back.
rem Close Ryzage first.
setlocal
set STAMP=%DATE:/=-%_%TIME::=-%
set STAMP=%STAMP: =0%
set STAMP=%STAMP:,=-%
set STAMP=%STAMP:.=-%
for %%D in ("%APPDATA%\Ryzage" "%LOCALAPPDATA%\Ryzage") do (
  if exist %%D (
    ren %%D "Ryzage.backup-%STAMP%" && echo Moved aside: %%~D
  )
)
echo.
echo Done. Start Ryzage: it will ask for your name and preferences first.
pause
