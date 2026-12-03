# PyInstaller spec: builds dist/Ryzage/Ryzage.exe (a folder app, no console window).
# Run from the project root:  pyinstaller packaging/ryzage.spec --noconfirm
from PyInstaller.utils.hooks import collect_submodules

hidden = (collect_submodules("keyring.backends") + collect_submodules("plyer.platforms.win")
          + ["send2trash", "yara", "pefile", "watchdog.observers"]
          + ["analyzers.script_scan", "analyzers.office_scan", "analyzers.pdf_scan", "analyzers.lnk_scan",
             "analyzers.archive_scan", "analyzers.elf_scan", "analyzers.formats", "analyzers.similarity",
             "ryzage_gui.core.pdfexport", "zipfile", "tarfile"])

a = Analysis(
    ["../gui.py"],
    pathex=[".."],
    datas=[("../rules", "rules"), ("../LICENSE", "."),
           ("../ryzage_gui/ui/assets/ryzage-logo.png", "ryzage_gui/ui/assets"),
           ("../ryzage_gui/ui/assets/fonts", "ryzage_gui/ui/assets/fonts")],
    hiddenimports=hidden,
    excludes=["tkinter", "unittest", "pytest"],
)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="Ryzage", console=False,
          icon="../ryzage_gui/ui/assets/ryzage-logo.ico")
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name="Ryzage")
