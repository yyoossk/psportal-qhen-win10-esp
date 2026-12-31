# -*- coding: utf-8 -*-
"""Build the distribution package for PS Portal Q-HEN (Windows 10 + ESP).

Preparation only at this stage: the full exe build is NOT run until the
ESP firmware is finished. Running this script with --dry-run performs the
preflight checks (and the plan printout) only.

What the full build does, in order:
  1. Preflight: app sources exist; all three ESP firmware files exist in
     esp-original/. If any firmware file is missing, the script prints
     exactly which files are missing and STOPs (exit 2). It never
     fabricates, generates, or substitutes a firmware file.
  2. Builds app/app.py into a single Windows exe with PyInstaller.
     NOTE: PyInstaller does not cross-compile - run the full build on a
     Windows 10 machine to get a Windows exe.
  3. Stages the distribution folder:
         <name>/
           app/
             PSportalQHEN-Win10-ESP.exe
             README.txt                (copied from app/)
             tools/esptool.exe         (bundled esptool 4.8.1, ESP flashing;
                                        built from packaging/esptool_main.py)
             tools/adb/
               adb.exe                 (bundled Android platform-tools)
               AdbWinApi.dll
               AdbWinUsbApi.dll
               NOTICE.txt
           esp-original/
             firmware-esp32-wroom-32.bin
             firmware-esp32-c3.bin
             firmware-esp32-s3.bin
           pi_os/
             psportal-pi.img.xz
           README.md                   (distribution readme, generated)
     This layout matches how the app finds things at runtime
     (app/app.py): when frozen, APP_DIR is the exe folder, ROOT_DIR is
     its parent, ESP_DIR = ROOT_DIR/esp-original, and the Pi image is
     looked up at APP_DIR/pi_os/... first, then ROOT_DIR/pi_os/... -
     the staged pi_os/ at the distribution root is the second candidate.
  4. Zips the staged folder (the .xz image is stored, not re-deflated)
     and prints sizes and SHA-256 hashes of the exe and firmware files.

Usage:
  python build_package.py --dry-run     # preflight + plan only
  python build_package.py               # full build (Windows 10 host)
Options:
  --esp-dir PATH     firmware folder (default: ../esp-original)
  --pi-image PATH    Pi image source (default: the verified image at
                     ~/workspace/psportal-qhen-standalone/build/psportal-pi.img.xz)
  --output-dir PATH  staging + zip output (default: ./dist)
  --name NAME        package/exe base name (default: PSportalQHEN-Win10-ESP)
  --skip-zip         stage the folder but do not create the .zip
  --allow-missing-pi proceed without pi_os/ if the Pi image is absent
                     (the Raspberry Pi update route then has no image)

Exit codes: 0 ok / dry-run ready, 2 missing firmware (stop),
3 missing app source or Pi image (stop), 4 PyInstaller or esptool
unavailable, 5 PyInstaller build failed.
"""
import argparse
import hashlib
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent          # packaging/
PROJECT_ROOT = SCRIPT_DIR.parent                      # psportal-qhen-win10-esp/
APP_DIR = PROJECT_ROOT / "app"
DEFAULT_ESP_DIR = PROJECT_ROOT / "esp-original"
DEFAULT_PI_IMAGE = (Path.home() / "workspace" / "psportal-qhen-standalone"
                    / "build" / "psportal-pi.img.xz")
DEFAULT_NAME = "PSportalQHEN-Win10-ESP"

# The three firmware files the app expects (app/app.py ESP_MODELS slugs).
FIRMWARE_FILES = [
    "firmware-esp32-wroom-32.bin",
    "firmware-esp32-c3.bin",
    "firmware-esp32-s3.bin",
]
APP_SOURCES = ["app.py", "i18n.py"]  # entry point + its local module

# Bundled Android platform-tools files the app expects under
# app/tools/adb/ (app/app.py ADB_BUNDLE_FILES + its NOTICE).
ADB_FILES = ["adb.exe", "AdbWinApi.dll", "AdbWinUsbApi.dll", "NOTICE.txt"]
ADB_DIR = APP_DIR / "tools" / "adb"

# Bundled esptool the app expects at app/tools/esptool.exe
# (app/app.py esptool_cmd). The version is pinned: the launcher
# packaging/esptool_main.py is PyInstaller-built against
# esptool==ESPTOOL_VERSION, whose write_flash command line is the
# form the app invokes.
ESPTOOL_VERSION = "4.8.1"
ESPTOOL_MAIN = SCRIPT_DIR / "esptool_main.py"
ESPTOOL_NAME = "esptool.exe" if sys.platform.startswith("win") else "esptool"


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def esptool_version():
    """Version string of the importable esptool, or None if not importable."""
    try:
        import esptool
        return getattr(esptool, "__version__", None)
    except Exception:
        return None


def check_firmware(esp_dir: Path):
    """Return (present, missing) lists of firmware paths. Never creates."""
    present, missing = [], []
    for name in FIRMWARE_FILES:
        p = esp_dir / name
        (present if p.is_file() else missing).append(p)
    return present, missing


def preflight(esp_dir: Path, pi_image: Path, allow_missing_pi: bool):
    """Run all stop-checks. Returns a list of fatal problems ([] = ready)."""
    problems = []
    for name in APP_SOURCES:
        if not (APP_DIR / name).is_file():
            problems.append(f"app source missing: {APP_DIR / name}")
    for name in ADB_FILES:
        if not (ADB_DIR / name).is_file():
            problems.append(f"bundled adb file missing: {ADB_DIR / name}")
    if not ESPTOOL_MAIN.is_file():
        problems.append(f"esptool launcher missing: {ESPTOOL_MAIN}")
    _, missing_fw = check_firmware(esp_dir)
    for p in missing_fw:
        problems.append(f"firmware missing: {p}")
    if not pi_image.is_file() and not allow_missing_pi:
        problems.append(f"Pi image missing: {pi_image} "
                        f"(use --pi-image or --allow-missing-pi)")
    return problems


def report_missing_firmware(missing):
    print("STOP: ESP firmware is not ready. Missing firmware file(s):")
    for p in missing:
        print(f"  - {p}")
    print("The firmware must be produced by the esp-original/ build step. "
          "This script does not create or substitute firmware files.")
    print("No package was built.")


DIST_README = """\
# PS Portal Q-HEN for Windows 10 + ESP - distribution package

Build: {name} (packaged {date})

## Contents
- app/{name}.exe - the tutorial wizard (Windows 10). Double-click to run.
- app/README.txt - app notes (source README).
- app/tools/esptool.exe - bundled esptool 4.8.1 used by the ESP install
  page to write firmware to the ESP board; end users install no
  toolchain.
- app/tools/adb/ - bundled Android platform-tools (adb.exe and its two
  DLLs, plus NOTICE.txt) used by the ADB device detection on the
  later-steps page; end users install no toolchain.
- esp-original/firmware-esp32-wroom-32.bin - original ESP firmware, ESP32 (WROOM-32)
- esp-original/firmware-esp32-c3.bin - original ESP firmware, ESP32-C3
- esp-original/firmware-esp32-s3.bin - original ESP firmware, ESP32-S3
- pi_os/psportal-pi.img.xz - Raspberry Pi image for the Pi route of the
  6.0.0 update (the app also looks in app/pi_os/ first, then pi_os/ here).
- README.md - this file.

Keep this folder layout as-is: the exe looks for ../esp-original/ and
../pi_os/ relative to its own folder.

## How it is used
- Tutorial wizard, 12 languages; the first-run language is the system
  language (then the saved choice, then English).
- The ESP install page writes the matching firmware file above to the
  selected ESP board over a serial port.
- The 6.0.0 update page offers three routes: PC built-in Wi-Fi,
  PC external (USB) Wi-Fi, or Raspberry Pi. The Portal joins the Wi-Fi
  broadcast by the PC or the Pi, never the home router directly.

## Unverified
- Windows 10 real hardware and the packaged exe on real hardware:
  Unverified.
- ESP boards (all three models) and serial flashing on real hardware:
  Unverified.
- The Portal steps themselves: Unverified. Do not use the as-is 5.1.0
  research Portal with this package.
"""


def build(args) -> int:
    esp_dir = Path(args.esp_dir).resolve() if args.esp_dir else DEFAULT_ESP_DIR
    pi_image = Path(args.pi_image).resolve() if args.pi_image else DEFAULT_PI_IMAGE
    out_dir = Path(args.output_dir).resolve() if args.output_dir else SCRIPT_DIR / "dist"

    _, missing_fw = check_firmware(esp_dir)
    if missing_fw:
        report_missing_firmware(missing_fw)
        return 2
    problems = preflight(esp_dir, pi_image, args.allow_missing_pi)
    if problems:
        print("STOP: packaging preflight failed:")
        for p in problems:
            print(f"  - {p}")
        print("No package was built.")
        return 3

    print("Preflight OK:")
    for name in FIRMWARE_FILES:
        p = esp_dir / name
        print(f"  firmware {name}: {p.stat().st_size} bytes sha256={sha256_of(p)}")
    print(f"  Pi image: {pi_image} ({pi_image.stat().st_size} bytes)"
          if pi_image.is_file() else "  Pi image: SKIPPED (--allow-missing-pi)")

    detected_esptool = esptool_version()
    stage = out_dir / args.name
    print(f"Plan: PyInstaller (onefile, windowed) app/app.py -> {stage}/app/{args.name}.exe")
    print(f"Plan: PyInstaller (onefile) packaging/esptool_main.py -> "
          f"{stage}/app/tools/{ESPTOOL_NAME} (esptool, pinned {ESPTOOL_VERSION})")
    print(f"Plan: stage firmware x3 -> {stage}/esp-original/, "
          f"bundled adb x{len(ADB_FILES)} -> {stage}/app/tools/adb/, "
          f"Pi image -> {stage}/pi_os/, readme -> {stage}/README.md")
    if args.dry_run:
        if detected_esptool is None:
            print("WARNING: esptool is not importable on this machine; "
                  "a full build here would stop (exit 4). Dry-run continues.")
        elif detected_esptool != ESPTOOL_VERSION:
            print(f"WARNING: importable esptool is {detected_esptool}, "
                  f"but the bundled version is pinned to {ESPTOOL_VERSION}.")
        print("DRY-RUN: ready. Nothing was built or copied.")
        return 0

    pyi = shutil.which("pyinstaller")
    if pyi is None:
        try:
            import PyInstaller  # noqa: F401
            pyi_cmd = [sys.executable, "-m", "PyInstaller"]
        except Exception:
            print("STOP: PyInstaller is not available on this build machine. "
                  "Install it on the BUILD machine only (pip install pyinstaller); "
                  "end users need no toolchain. No package was built.")
            return 4
    else:
        pyi_cmd = [pyi]

    if detected_esptool is None:
        print("STOP: esptool is not importable on this build machine. "
              f"Install esptool=={ESPTOOL_VERSION} on the BUILD machine only "
              f"(pip install esptool=={ESPTOOL_VERSION}); end users need no "
              "toolchain. No package was built.")
        return 4
    if detected_esptool != ESPTOOL_VERSION:
        print(f"STOP: importable esptool is {detected_esptool}, "
              f"but the bundled version is pinned to {ESPTOOL_VERSION}. "
              f"Install esptool=={ESPTOOL_VERSION} on the BUILD machine "
              "only; no package was built.")
        return 4

    if stage.exists():
        shutil.rmtree(stage)
    (stage / "app").mkdir(parents=True)
    (stage / "esp-original").mkdir(parents=True)
    work = SCRIPT_DIR / "build" / "pyi-work"
    spec = SCRIPT_DIR / "build"
    cmd = pyi_cmd + [
        "--noconfirm", "--clean", "--onefile", "--windowed",
        "--name", args.name,
        "--distpath", str(stage / "app"),
        "--workpath", str(work),
        "--specpath", str(spec),
        str(APP_DIR / "app.py"),
    ]
    print("Running:", " ".join(cmd))
    r = subprocess.run(cmd)
    if r.returncode != 0:
        print("STOP: PyInstaller failed. No package was built.")
        return 5
    exe = stage / "app" / f"{args.name}.exe"
    if not exe.is_file():
        print(f"STOP: PyInstaller finished but the exe is missing: {exe}")
        return 5
    if (APP_DIR / "README.txt").is_file():
        shutil.copy2(APP_DIR / "README.txt", stage / "app" / "README.txt")

    (stage / "app" / "tools" / "adb").mkdir(parents=True, exist_ok=True)
    for name in ADB_FILES:
        shutil.copy2(ADB_DIR / name, stage / "app" / "tools" / "adb" / name)

    # Bundled WSL scripts the app runs for the Q-HEN flow (app/app.py
    # WSL_SCRIPTS_DIR = APP_DIR/scripts/wsl).
    wsl_src = APP_DIR / "scripts" / "wsl"
    wsl_dst = stage / "app" / "scripts" / "wsl"
    wsl_dst.mkdir(parents=True, exist_ok=True)
    for script in sorted(wsl_src.glob("*.sh")):
        shutil.copy2(script, wsl_dst / script.name)

    et_work = SCRIPT_DIR / "build" / "pyi-esptool-work"
    et_cmd = pyi_cmd + [
        "--noconfirm", "--clean", "--onefile",
        "--name", "esptool",
        "--distpath", str(stage / "app" / "tools"),
        "--workpath", str(et_work),
        "--specpath", str(spec),
        str(ESPTOOL_MAIN),
    ]
    print("Running:", " ".join(et_cmd))
    r = subprocess.run(et_cmd)
    if r.returncode != 0:
        print("STOP: PyInstaller failed for esptool. No package was built.")
        return 5
    et_exe = stage / "app" / "tools" / ESPTOOL_NAME
    if not et_exe.is_file():
        print(f"STOP: PyInstaller finished but esptool is missing: {et_exe}")
        return 5
    r = subprocess.run([str(et_exe), "version"])
    if r.returncode != 0:
        print("STOP: the bundled esptool did not run. No package was built.")
        return 5

    for name in FIRMWARE_FILES:
        shutil.copy2(esp_dir / name, stage / "esp-original" / name)
    if pi_image.is_file():
        (stage / "pi_os").mkdir(parents=True, exist_ok=True)
        shutil.copy2(pi_image, stage / "pi_os" / pi_image.name)

    import datetime
    (stage / "README.md").write_text(
        DIST_README.format(name=args.name,
                           date=datetime.date.today().isoformat()),
        encoding="utf-8")

    print(f"Staged: {stage}")
    print(f"  exe: {exe} ({exe.stat().st_size} bytes sha256={sha256_of(exe)})")
    print(f"  esptool: {et_exe} ({et_exe.stat().st_size} bytes sha256={sha256_of(et_exe)})")
    if args.skip_zip:
        print("Zip skipped (--skip-zip).")
        return 0
    zip_path = out_dir / f"{args.name}.zip"
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w") as z:
        for p in sorted(stage.rglob("*")):
            if p.is_file():
                comp = zipfile.ZIP_STORED if p.suffix == ".xz" else zipfile.ZIP_DEFLATED
                z.write(p, p.relative_to(out_dir), compress_type=comp)
    print(f"Zip: {zip_path} ({zip_path.stat().st_size} bytes)")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Build the Windows 10 + ESP distribution package.")
    ap.add_argument("--dry-run", action="store_true", help="preflight + plan only")
    ap.add_argument("--esp-dir", default=None)
    ap.add_argument("--pi-image", default=None)
    ap.add_argument("--output-dir", default=None)
    ap.add_argument("--name", default=DEFAULT_NAME)
    ap.add_argument("--skip-zip", action="store_true")
    ap.add_argument("--allow-missing-pi", action="store_true")
    args = ap.parse_args()
    return build(args)


if __name__ == "__main__":
    sys.exit(main())
