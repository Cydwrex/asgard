# PyInstaller build of Asgard (one folder, no console window on Windows).
#   pyinstaller --noconfirm --clean packaging/asgard.spec
# The result is dist/asgard/; check it with: dist/asgard/asgard --self-check
# Qt and the other libraries are linked dynamically and ship as separate
# files, which keeps the LGPL obligations of PySide6/Qt simple (see NOTICE).
import os
import sys

from PyInstaller.utils.hooks import collect_data_files

datas = []
datas += collect_data_files("asgard", includes=["resources/fonts/*", "resources/yara_rules/*",
                                                "resources/branding/*",
                                                "storage/migrations/*.sql"])
datas += collect_data_files("mscerts")
datas += collect_data_files("puremagic")
datas += collect_data_files("reportlab")
datas += [("../LICENSE", "."), ("../NOTICE.md", ".")]

ICON = os.path.join(SPECPATH, "..", "src", "asgard", "resources", "branding", "asgard.ico")

hiddenimports = ["asgard.selfcheck"]
try:  # optional module F
    import yara  # noqa: F401

    hiddenimports.append("yara")
except ImportError:
    pass

a = Analysis(
    ["asgard_entry.py"],
    pathex=["../src"],
    datas=datas,
    hiddenimports=hiddenimports,
    excludes=["tkinter", "signify", "oscrypto", "pytest", "PySide6.QtWebEngineCore",
              "PySide6.QtQml", "PySide6.QtQuick", "PySide6.QtMultimedia", "PySide6.Qt3DCore"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exes = [EXE(pyz, a.scripts, [], exclude_binaries=True, name="asgard",
            console=sys.platform != "win32", upx=False, icon=ICON)]
if sys.platform == "win32":
    # A GUI .exe has no console, so --version / --self-check need a console twin.
    exes.append(EXE(pyz, a.scripts, [], exclude_binaries=True, name="asgard-cli",
                    console=True, upx=False, icon=ICON))
coll = COLLECT(*exes, a.binaries, a.datas, name="asgard", upx=False)
