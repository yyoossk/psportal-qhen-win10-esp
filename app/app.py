# -*- coding: utf-8 -*-
"""PS Portal Q-HEN for Windows 10 + ESP - tutorial wizard (tkinter).

Scope (user's words): software that works on Windows 10 with an ESP board,
based on mbcrump/psportal-qhen-windows; the ESP firmware is created
separately (esp-original/ folder, original firmware written for this
project, not part of this app) and this app installs it to the board.
12 languages, default = system language.

Design notes:
- One unified flow, split first by whether this PC has a Wi-Fi adapter
  that can serve the Portal (built-in or USB):
  * Wi-Fi branch: the PC does everything. The Q-HEN host tools run in
    WSL; serving is the proxy method (NAT + Windows port forwarding on
    8080), unified for Windows 10 and 11. Mirrored networking is NOT
    used (it does not exist on Windows 10, and the proxy method is the
    one the wizard uses on both).
  * No-Wi-Fi branch: a Raspberry Pi serves the 6.0.0 update (update
    only), an ESP board serves the root page (a Portal already on
    6.0.0 or later only - the ESP cannot serve the update), and the PC
    does decrypt / unlock / GSI build / sideload.
- The update decision (is an update needed?) is read from the
  qhen_serve log lines ("Allowing PUP targeting firmware 6.0.0" /
  "Blocked PUP"); when no signal is found the page tells the user how
  to check the server window (or the Pi screen) themselves.
- Q-HEN itself is never built from source: the official release
  archive Q-HEN.zip is downloaded inside WSL and verified against the
  publisher's SHA-256 (scripts/wsl/ensure-qhen-release.sh).
- ESP firmware finding (2027-01-01): the firmware serves only the
  files baked into its SPIFFS partition at build time (currently the
  placeholder hello.txt) and has no runtime upload or key-substitution
  mechanism, while the exploit assets need the user's own adb public
  key injected at staging time. A ready-made firmware therefore cannot
  carry the staged assets; the ESP root page is guidance only until
  that is resolved (options are listed in the change list).
- No toolchain install is asked of the user: the flasher is expected
  bundled under tools/ (esptool) next to the app at packaging time.
- The Pi route writes the verified Pi image to a selected drive/card
  (double confirmation in the GUI); a real write is Unverified - it was
  not test-run while building this app.
- The on-screen log is also written to a file under app_data/logs/;
  its path is shown on the welcome page.
- On the first launch only, a consent dialog (cautions, the Q-HEN
  GitHub link for the brick risk, at-your-own-risk text) must be
  accepted before anything else; the acceptance is saved in the
  settings. After that, a menu page offers three items: start the
  procedure (the flow above), install an APK (after the GSI install;
  drag & drop when tkinterdnd2 is bundled, click-to-choose always),
  and return to stock (two ways: --stock keeps the unlock and the
  Q-HEN recovery; --stock --unpatched is the full, irreversible
  return, behind a strong warning and a confirmation dialog).
- The user's 5.1.0 research Portal is kept as-is; nothing here targets it.
- Run with --smoke for a headless self-test (no window is created):
  checks i18n completeness, page list, ESP models, port detection and
  the language fallback, writes smoke_result.txt beside this file.
"""
import codecs
import ctypes
import ipaddress
import glob
import hashlib
import json
import locale
import lzma
import os
import queue
import re
import socket
import subprocess
import tempfile
import time
import sys
import threading
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from i18n import STRINGS, LANG_ORDER, LANG_NAMES, check_i18n  # noqa: E402

BUILD = "20270103-0617"
# App-side watchdog budget for ensure-qhen-release.sh, shared by
# every ensure site. Derivation (round 17, after the script's
# all-seven staged + post-swap probe rework, with old-tree
# deletion deferred until post-swap verification passes): the
# post-swap-failure rollback path is the worst case - fast-path
# fall-through 960 s + download/verify prefix 12,900 s +
# staging incl. staged probes 18,420 s + swap 10,800 s +
# post-swap probes 420 s + full rollback 10,800 s = 54,300 s of timeout
# bounds, plus the serve-stop sleeps of about 15 s = about 54,315 s.
# 54,900 s covers that plus a margin of about 585 s.
ENSURE_RELEASE_BUDGET_S = 54900
# App-side watchdog budget for a build script's main step,
# shared by every build site. Derivation: round 12 wrapped the
# build scripts' is_zipfile calls in `timeout 3600`, so each
# build script now has FIVE sequential 3,600 s bounds =
# 18,000 s; counting the process-group watchdog's +10 s kill
# grace on the payload group (round 25), the true worst case
# is 18,010 s (payload group 3600+10); 18,600 s covers that
# plus 590 s margin.
BUILD_SCRIPT_BUDGET_S = 18600
# Round 28: overall budget for the sequential
# per-host confirm phase of detect_adb_devices.
# Round 29 (figure correction): one confirm makes
# TWO run_capture(timeout=15) calls and each can
# add up to 10 s of post-kill grace, so one host
# can cost 50 s, not ~40 s; the deadline is
# checked before each host, so the phase is
# bounded by this 120 s plus one in-flight
# confirm (~170 s in all). Without a cap a LAN
# with many open-5555 hosts would hold the
# adb_detect guard for tens of minutes.
ADB_CONFIRM_BUDGET_S = 120
# App-side watchdog budget for decrypt.sh's main step.
# Derivation: decrypt.sh's bounded steps sum to 6,600 s, and
# wrapping its is_zipfile check in `timeout 1800` (matching its
# testzip bound) raises that sum to 8,400 s; 8,460 s covers it
# plus a small margin. (The readiness step's 600 s is separate.)
DECRYPT_SCRIPT_BUDGET_S = 8460
IS_WIN = sys.platform.startswith("win")

# All three models the user confirmed ("all"): model -> (esptool chip, file slug)
ESP_MODELS = {
    "ESP32-WROOM-32": ("esp32", "esp32-wroom-32"),
    "ESP32-C3": ("esp32c3", "esp32-c3"),
    "ESP32-S3": ("esp32s3", "esp32-s3"),
}
PAGE_KEYS = ["m", "w", "b", "p", "e", "u", "s", "l", "g", "d", "a", "k", "up", "r"]
# menu, welcome, prepare(WSL), esp, update, start(root),
# later(decrypt/unlock), gsi(build), sideload, finish, apk,
# device-update, restore

# The linear procedure flow reached from the menu's first item; the
# Wi-Fi branch choice lives on its first page (welcome), as before.
FLOW_KEYS = ["w", "b", "p", "e", "u", "s", "l", "g", "d", "a"]


def flow_keys_for(branch):
    """The Next-sequence for a branch.

    The ESP flash page belongs to the no-Wi-Fi branch only: with a
    usable Wi-Fi adapter the PC serves everything through WSL, so
    the wifi branch goes straight from WSL prep to the update page.
    Pure; smoke-tested.
    """
    if branch == "wifi":
        return [k for k in FLOW_KEYS if k != "e"]
    return list(FLOW_KEYS)

# First split of the unified flow: does this PC have a Wi-Fi adapter
# that can serve the Portal (built-in or USB)?
BRANCHES = ["wifi", "nowifi"]

# Rough per-page time estimates in minutes, shown on each page as an
# estimate (basis: the wizard's about-15-minutes total for the served
# steps on a prepared machine, plus this app's WSL preparation and
# download steps). Always labelled as an estimate in the UI.
PAGE_EST_MINUTES = {"m": 1, "w": 1, "b": 1, "p": 15, "e": 5, "u": 10, "s": 10,
                    "l": 20, "g": 10, "d": 5, "a": 1, "k": 3, "up": 15,
                    "r": 15}

# Official Q-HEN project page; the first-run consent dialog links here
# for the brick-risk notes.
QHEN_GITHUB_URL = "https://github.com/TheOfficialFloW/Q-HEN"

# Drag & drop for the APK page uses tkinterdnd2 when it is importable
# (it is an optional extra; the click-to-choose path always works).
# main_gui() sets this to True when the import succeeded there.
HAS_DND = False


def app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


APP_DIR = app_dir()
ROOT_DIR = APP_DIR.parent              # psportal-qhen-win10-esp/
ESP_DIR = ROOT_DIR / "esp-original"    # original firmware, made in the esp-original/ step
TOOLS_DIR = APP_DIR / "tools"          # bundled flasher (packaging time)
DATA_DIR = APP_DIR / "app_data"
SETTINGS_FILE = DATA_DIR / "settings.json"


def system_language() -> str:
    """System language -> one of LANG_ORDER; falls back to 'en'."""
    code = ""
    try:
        if IS_WIN:
            lang_id = ctypes.windll.kernel32.GetUserDefaultUILanguage()
            code = locale.windows_locale.get(lang_id, "") or ""
    except Exception:
        code = ""
    if not code:
        try:
            code = (locale.getdefaultlocale()[0] or "")
        except Exception:
            code = ""
    code = code.replace("_", "-")
    low = code.lower()
    if low.startswith("zh"):
        return "zh-Hant" if any(x in low for x in ("tw", "hk", "mo", "hant")) else "zh-Hans"
    base = low.split("-")[0]
    for lang in LANG_ORDER:
        if lang.lower() == low or lang.split("-")[0].lower() == base:
            return lang
    return "en"


def _ports_pyserial():
    """Serial ports via pyserial's list_ports (bundled in the packaged app)."""
    from serial.tools import list_ports  # type: ignore
    return [p.device for p in list_ports.comports()]


def _ports_query_dos_device():
    """COM ports via ctypes QueryDosDeviceW (Windows only)."""
    buf = ctypes.create_unicode_buffer(65536)
    n = ctypes.windll.kernel32.QueryDosDeviceW(None, buf, 65536)
    if not n:
        return []
    names = buf.raw[: n * 2].decode("utf-16-le", "ignore").split("\x00")
    return [x for x in names if x.upper().startswith("COM") and x[3:].isdigit()]


def _ports_registry():
    """COM ports from HARDWARE\\DEVICEMAP\\SERIALCOMM values (Windows only)."""
    import winreg  # type: ignore
    ports = []
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                        r"HARDWARE\DEVICEMAP\SERIALCOMM") as key:
        i = 0
        while True:
            try:
                _name, value, _type = winreg.EnumValue(key, i)
            except OSError:
                break
            i += 1
            if isinstance(value, str) and value:
                ports.append(value)
    return ports


def _ports_glob():
    """Serial devices via the usual tty name patterns (non-Windows)."""
    ports = []
    for pat in ("/dev/ttyUSB*", "/dev/ttyACM*", "/dev/tty.usb*", "/dev/cu.usb*"):
        ports.extend(sorted(glob.glob(pat)))
    return ports


def _port_sort_key(name):
    """COM ports first, in numeric order; other names after, by name."""
    m = re.match(r"COM(\d+)$", name, re.IGNORECASE)
    if m:
        return (0, int(m.group(1)), "")
    return (1, 0, name)


def detect_serial_ports():
    """Return (ports, diag): the union of every enumeration method.

    Each method runs even when another already found ports (a single
    method can miss a port the user can see in Device Manager, e.g.
    pyserial returning an empty list). `diag` holds one line per method
    with what it found or the exception it hit, so a detection failure
    can be diagnosed from the on-screen log. Never raises.
    """
    methods = [("pyserial", _ports_pyserial)]
    if IS_WIN:
        methods.append(("querydosdevice", _ports_query_dos_device))
        methods.append(("registry", _ports_registry))
    else:
        methods.append(("glob", _ports_glob))
    found = set()
    diag = []
    for name, fn in methods:
        try:
            got = fn()
        except Exception as exc:  # noqa: BLE001
            diag.append(f"PORTS {name}: error: {type(exc).__name__}: {exc}")
            continue
        diag.append(f"PORTS {name}: {len(got)} found"
                    + (f": {', '.join(got)}" if got else ""))
        found.update(got)
    return sorted(found, key=_port_sort_key), diag


def _firmware_candidates(slug: str):
    """Where the bundled firmware file can live, best first.

    The packaged layout puts the firmware files next to the exe, the
    repo layout keeps them in <root>/esp-original. Like the Pi image
    and adb lookups, check every known place instead of assuming one.
    """
    name = f"firmware-{slug}.bin"
    return [
        APP_DIR / name,                    # packaged: next to the exe
        APP_DIR / "esp-original" / name,   # extracted esp-original folder
        ESP_DIR / name,                    # repo: <root>/esp-original
        ROOT_DIR / name,                   # distribution root
    ]


def firmware_path(model_label: str) -> Path:
    slug = ESP_MODELS[model_label][1]
    for cand in _firmware_candidates(slug):
        if cand.exists():
            return cand
    return ESP_DIR / f"firmware-{slug}.bin"


# ---- 6.0.0 update routes, per branch ----
# Wi-Fi branch: the update is served by qhen_serve --proxy running in
# WSL on this PC. No-Wi-Fi branch: a Raspberry Pi serves the update.
UPDATE_ROUTES_WIFI = ["wsl"]
UPDATE_ROUTES_NOWIFI = ["pi"]


def routes_for_branch(branch: str):
    return UPDATE_ROUTES_WIFI if branch == "wifi" else UPDATE_ROUTES_NOWIFI

# The verified Pi image: the documented pi_os locations first (the
# first entry is also the path shown on the update page), then the
# same file placed directly next to the exe or at the root (the
# firmware lookup takes the same direct placements), then the known
# build output of the earlier standalone project (read-only source).
PI_IMAGE_CANDIDATES = [
    APP_DIR / "pi_os" / "psportal-pi.img.xz",
    APP_DIR / "psportal-pi.img.xz",
    ROOT_DIR / "pi_os" / "psportal-pi.img.xz",
    ROOT_DIR / "psportal-pi.img.xz",
    Path.home() / "workspace" / "psportal-qhen-standalone" / "build" / "psportal-pi.img.xz",
]


def pi_image_path():
    """First existing Pi image candidate, or the packaged path if none."""
    for p in PI_IMAGE_CANDIDATES:
        if p.exists():
            return p
    return PI_IMAGE_CANDIDATES[0]


PI_IMAGE_NAME = "psportal-pi.img.xz"
PI_IMAGE_DIRECT_URL = ("https://github.com/yyoossk/"
                       "psportal-qhen-win10-esp/releases/latest/"
                       "download/psportal-pi.img.xz")
PI_IMAGE_MIN_SIZE = 100_000_000
PI_IMAGE_API_URL = ("https://api.github.com/repos/yyoossk/"
                    "psportal-qhen-win10-esp/releases/latest")


class _PiAsset(tuple):
    """(url, size) pair that also carries the asset digest.

    Behaves exactly like the plain 2-tuple for unpacking and
    equality, so existing (url, size) consumers are unchanged;
    the hex SHA-256 from the release API's digest field (when
    provided) rides along as .digest."""

    def __new__(cls, url, size, digest=""):
        self = super().__new__(cls, (url, size))
        self.digest = digest
        return self


def pick_pi_asset(assets):
    """(url, size) of the Pi image asset in release JSON, or None."""
    for a in assets or []:
        if a.get("name") == PI_IMAGE_NAME:
            url = a.get("browser_download_url") or ""
            size = int(a.get("size") or 0)
            if url and size > 0:
                _dg = str(a.get("digest") or "")
                _hex = (_dg.split(":", 1)[1].strip().lower()
                        if _dg.startswith("sha256:") else "")
                return _PiAsset(url, size, _hex)
    return None


def verify_xz_stream(path, on_progress=None) -> int:
    """Decompress the whole .xz stream and return the
    uncompressed size. Raises on a truncated or corrupt stream,
    so a partial download cannot pass as complete.
    Pure; smoke-tested."""
    total = 0
    size = path.stat().st_size
    with open(path, "rb") as fh:
        dec = lzma.LZMADecompressor()
        zero_pad = 0
        while True:
            chunk = fh.read(4 * 1024 * 1024)
            if not chunk:
                break
            data = chunk
            while data:
                if dec.eof:
                    # The current stream ended inside this
                    # buffer. Never feed a decompressor that
                    # already reached EOF (Python raises
                    # EOFError): the rest is stream padding
                    # (zero bytes, a multiple of four), a
                    # concatenated next stream, or garbage.
                    lead = len(data) - len(data.lstrip(b"\x00"))
                    if lead:
                        zero_pad += lead
                        data = data[lead:]
                        if not data:
                            break
                    if zero_pad % 4 != 0:
                        raise ValueError("xz trailing padding "
                                         "is not a multiple of 4")
                    zero_pad = 0
                    dec = lzma.LZMADecompressor()
                    continue
                total += len(dec.decompress(data))
                data = dec.unused_data if dec.eof else b""
            if on_progress:
                on_progress(fh.tell(), size)
        if not dec.eof:
            raise ValueError("xz stream ends early")
        if zero_pad % 4 != 0:
            raise ValueError("xz trailing padding is not a "
                             "multiple of 4")
    return total


def _drop_other_pi_copies(keep: Path):
    """Remove image copies at the other candidate paths.

    A refreshed image lands at the first candidate; an old
    copy left at another candidate would resurface as the
    "existing" image if the new one is later moved away.
    Only copies inside the app's own folder are removed:
    candidate paths outside it (a user's own archive, a
    build output of another project) are the user's files,
    not the app's to delete. Returns the removed paths.
    """
    dropped = []
    app_root = os.path.normcase(str(APP_DIR))
    for cand in PI_IMAGE_CANDIDATES:
        try:
            if cand == keep or not cand.is_file():
                continue
            if not os.path.normcase(
                    str(cand)).startswith(app_root):
                continue
            cand.unlink(missing_ok=True)
            dropped.append(str(cand))
        except Exception:  # noqa: BLE001
            pass
    return dropped


def _pi_fail(stale_path, why, on_progress=None,
             proven_stale=False):
    """Failure result for the Pi image fetch.

    When a refresh of a stale local image fails, the local
    image is kept instead of failing the write outright -
    but only after it passes the full verification here, so
    a "present" result always means a verified image. A
    PROVEN-stale image (size or digest mismatch against the
    release asset) is never kept: its refresh failing is a
    failure, and the write must not proceed with it.
    """
    if proven_stale and stale_path is not None:
        return {"state": "failed",
                "why": f"stale image, refresh failed: {why}"}
    if stale_path is not None:
        try:
            if stale_path.exists():
                if verify_xz_stream(stale_path, on_progress) == 0:
                    raise ValueError(
                        "xz stream decompresses to zero bytes")
                return {"state": "present",
                        "why": f"refresh failed, local kept: {why}"}
        except Exception:  # noqa: BLE001
            pass
    return {"state": "failed", "why": why}


def _pi_hash(path):
    """sha256_file that returns "" on OSError instead of
    raising: pi_image_fetch_sync has a never-raises contract,
    and an unreadable file is unverifiable, not fatal."""
    try:
        return sha256_file(path)
    except OSError:
        return ""


def _drop_proven_stale_pi_copies(keep, size, digest):
    """Remove candidate-location copies PROVEN stale against
    the release asset a fresh install just verified (size or
    digest mismatch), wherever they sit: a stale copy left
    at another candidate would resurface as the "existing"
    image if the canonical copy is later deleted.
    Unverifiable copies (no size/digest to compare, or an
    unreadable file) stay untouched. Copies outside APP_DIR
    also stay untouched (left in place, treated as unusable):
    they are the user's own files, not the app's to delete."""
    dropped = []
    for cand in PI_IMAGE_CANDIDATES:
        try:
            if cand == keep or not cand.is_file():
                continue
            stale = False
            if size and cand.stat().st_size != size:
                stale = True
            elif digest and _pi_hash(cand) != digest:
                stale = True
            if stale:
                if not _pi_inside_app_dir(cand):
                    # Outside APP_DIR the copy is the user's
                    # own file or another project's build
                    # output: leave it in place and treat it
                    # as unusable, exactly like the corrupt-
                    # candidate rule in pi_image_fetch_sync -
                    # never delete it.
                    continue
                cand.unlink(missing_ok=True)
                dropped.append(str(cand))
        except Exception:  # noqa: BLE001
            pass
    return dropped


def _pi_inside_app_dir(path) -> bool:
    """True when `path` sits inside APP_DIR. A candidate
    outside it is the user's own file or a read-only source
    (the last candidate is another project's build output):
    the fetch may judge it unusable, but must never delete
    it. Pure apart from path resolution; smoke-tested."""
    try:
        return Path(path).resolve().is_relative_to(
            Path(APP_DIR).resolve())
    except Exception:  # noqa: BLE001
        return False


def pi_image_fetch_sync(on_progress=None) -> dict:
    """Download the Pi image into the packaged pi_os folder.

    Returns {"state": "present" | "downloaded" | "failed"}. The
    image lands next to the app (the first candidate path); the
    download goes to a .part file and is renamed only when its
    size matches the release asset. Never raises.
    """
    existing = pi_image_path()
    stale_path = None
    _digest0 = ""
    _size0 = 0
    if existing.exists():
        # Freshness first, while it is still cheap: the image
        # carries no version marker of its own and is replaced
        # in place on the release when it changes, so when the
        # release API answers, a size difference means this
        # copy is stale. Only a same-size (or unreachable-API)
        # copy goes through the full verification here.
        _picked0 = None
        try:
            _d0 = json.loads(_http_read(
                PI_IMAGE_API_URL).decode("utf-8", "replace"))
            _picked0 = pick_pi_asset(_d0.get("assets"))
        except Exception:  # noqa: BLE001
            _picked0 = None
        try:
            _local_size = existing.stat().st_size
        except Exception:  # noqa: BLE001
            _local_size = -1
        _digest0 = getattr(_picked0, "digest", "") \
            if _picked0 is not None else ""
        _size0 = int(_picked0[1]) if _picked0 is not None else 0
        if _picked0 is not None and _picked0[1] != _local_size:
            stale_path = existing
        elif _digest0 and _pi_hash(existing) != _digest0:
            # Same size, different content: the release asset
            # was replaced in place. Size alone must not pass
            # this copy as fresh.
            stale_path = existing
        else:
            try:
                if verify_xz_stream(existing, on_progress) == 0:
                    raise ValueError(
                        "xz stream decompresses to zero bytes")
                return {"state": "present"}
            except Exception:  # noqa: BLE001
                # A local file that does not verify is worse
                # than none: remove it and fetch a good one -
                # but only inside APP_DIR. An outside candidate
                # (the user's files, a read-only source) is
                # left in place and treated as unusable: the
                # fetch proceeds to download into APP_DIR, as
                # it does when no candidate exists.
                if _pi_inside_app_dir(existing):
                    try:
                        existing.unlink(missing_ok=True)
                    except Exception as exc:  # noqa: BLE001
                        return {"state": "failed",
                                "why": f"remove corrupt image: {exc}"}
    dest = PI_IMAGE_CANDIDATES[0]
    url, size = "", 0
    digest = ""
    api_why = ""
    try:
        data = json.loads(_http_read(PI_IMAGE_API_URL).decode(
            "utf-8", "replace"))
        picked = pick_pi_asset(data.get("assets"))
        if picked is None:
            api_why = "asset missing"
        else:
            url, size = picked
            digest = getattr(picked, "digest", "")
    except Exception as exc:  # noqa: BLE001
        api_why = f"api: {exc}"
    if not url:
        # The API can be rate-limited while the file itself is
        # reachable: fall back to the latest-release direct URL.
        # Without the API the exact size is unknown, so the
        # download is checked by its xz header and a size floor.
        url = PI_IMAGE_DIRECT_URL
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            part = dest.with_name(dest.name + ".part")
            _http_download(url, part, on_progress)
            with open(part, "rb") as fh:
                magic = fh.read(6)
            got = part.stat().st_size
        except Exception as exc:  # noqa: BLE001
            try:
                part.unlink(missing_ok=True)
            except Exception:
                pass
            return _pi_fail(stale_path,
                            f"{api_why}; fallback: {exc}",
                            on_progress,
                            proven_stale=stale_path is not None)
        if _size0 and got != _size0:
            part.unlink(missing_ok=True)
            return _pi_fail(stale_path,
                            f"{api_why}; fallback size got={got} "
                            f"want={_size0}",
                            on_progress,
                            proven_stale=stale_path is not None)
        if _digest0 and _pi_hash(part) != _digest0:
            # The freshness pre-check already holds a valid
            # digest for this asset: the fallback path must
            # enforce it too, not install unchecked.
            part.unlink(missing_ok=True)
            return _pi_fail(stale_path,
                            f"{api_why}; fallback digest mismatch",
                            on_progress,
                            proven_stale=stale_path is not None)
        if magic != b"\xfd7zXZ\x00" or got < PI_IMAGE_MIN_SIZE:
            part.unlink(missing_ok=True)
            return _pi_fail(stale_path,
                            f"{api_why}; fallback size={got}",
                            on_progress,
                            proven_stale=stale_path is not None)
        try:
            if verify_xz_stream(part, on_progress) == 0:
                raise ValueError(
                    "xz stream decompresses to zero bytes")
        except Exception as exc:  # noqa: BLE001
            part.unlink(missing_ok=True)
            return _pi_fail(stale_path,
                            f"{api_why}; fallback verify: {exc}",
                            on_progress,
                            proven_stale=stale_path is not None)
        try:
            part.replace(dest)
        except Exception as exc:  # noqa: BLE001
            try:
                part.unlink(missing_ok=True)
            except Exception:
                pass
            return _pi_fail(stale_path, f"rename: {exc}",
                        on_progress,
                        proven_stale=stale_path is not None)
        dropped = _drop_other_pi_copies(dest)
        dropped += _drop_proven_stale_pi_copies(
            dest, _size0, _digest0)
        return {"state": "downloaded", "why": "fallback",
                "dropped": dropped}
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        part = dest.with_name(dest.name + ".part")
        _http_download(url, part, on_progress)
        got = part.stat().st_size
    except Exception as exc:  # noqa: BLE001
        try:
            part.unlink(missing_ok=True)
        except Exception:
            pass
        return _pi_fail(stale_path, f"download: {exc}",
                        on_progress,
                        proven_stale=stale_path is not None)
    if got != size:
        part.unlink(missing_ok=True)
        return _pi_fail(stale_path,
                        f"size got={got} want={size}",
                        on_progress,
                        proven_stale=stale_path is not None)
    if digest and _pi_hash(part) != digest:
        part.unlink(missing_ok=True)
        return _pi_fail(stale_path, "digest mismatch",
                        on_progress,
                        proven_stale=stale_path is not None)
    try:
        if verify_xz_stream(part, on_progress) == 0:
            raise ValueError(
                "xz stream decompresses to zero bytes")
    except Exception as exc:  # noqa: BLE001
        part.unlink(missing_ok=True)
        return _pi_fail(stale_path, f"verify: {exc}",
                        on_progress,
                        proven_stale=stale_path is not None)
    try:
        part.replace(dest)
    except Exception as exc:  # noqa: BLE001
        try:
            part.unlink(missing_ok=True)
        except Exception:
            pass
        return _pi_fail(stale_path, f"rename: {exc}",
                        on_progress,
                        proven_stale=stale_path is not None)
    dropped = _drop_other_pi_copies(dest)
    dropped += _drop_proven_stale_pi_copies(dest, size, digest)
    return {"state": "downloaded", "dropped": dropped}


# ---- WSL layer: Q-HEN host tools run on Linux, inside WSL ----
# Networking is the proxy method on Windows 10 and 11 alike: WSL runs
# behind NAT, Windows forwards its port 8080 to the WSL IP (netsh
# portproxy) and opens the firewall, and the Portal uses this PC as its
# HTTP proxy. Mirrored networking is never used; a mirrored setting in
# .wslconfig is backed up and removed by the proxy setup.
WSL_DISTRO_DEFAULT = "Ubuntu-24.04"
WSL_SCRIPTS_DIR = APP_DIR / "scripts" / "wsl"
SERVE_LOG_WSL = "~/qhen-serve.log"   # written by scripts/wsl/serve-proxy.sh
# Serve launch flag (Windows): the serve session gets
# its OWN console window, launched directly as wsl.exe.
# The earlier cmd /c start form carried a title
# argument that start could treat as the program to
# run; on the user's machine it did, the window never
# opened and the script never ran (dialog 2027-01-03:
# qhen_serve was not found, check the name). Defined
# as a literal because subprocess exposes the constant
# only on Windows and this module must import anywhere.
CREATE_NEW_CONSOLE = 0x00000010
GSI_ZIP_NAME = "PS_Portal_remote_player_8.0.0_gsi.zip"
# The decrypted 8.0.0 zip (decrypt step output, kept in WSL ~/Q-HEN)
# and the two return-to-stock outputs of the restore page.
DECRYPTED_ZIP_NAME = "PS_Portal_remote_player_8.0.0.zip"
STOCK_ZIP_NAME = "PS_Portal_remote_player_8.0.0_stock.zip"
STOCK_FULL_ZIP_NAME = "PS_Portal_remote_player_8.0.0_stock_full.zip"
UPDATE_GSI_ZIP_NAME = "PS_Portal_remote_player_8.0.0_gsi_update.zip"


def backup_dir() -> Path:
    """Windows-side backup folder for the decrypted 8.0.0 zip.

    The zip itself lives inside WSL (~/Q-HEN) and is lost when the
    distro is reset, so a verified copy is kept under app_data/backup.
    """
    return DATA_DIR / "backup"


def backup_zip_path() -> Path:
    return backup_dir() / DECRYPTED_ZIP_NAME


def sha256_file(path) -> str:
    """SHA-256 hex digest of a file, read in chunks."""
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_same_file(a, b) -> bool:
    """True when both files exist and are byte-identical (size+SHA-256)."""
    try:
        pa, pb = Path(a), Path(b)
        if not pa.is_file() or not pb.is_file():
            return False
        if pa.stat().st_size != pb.stat().st_size:
            return False
        return sha256_file(pa) == sha256_file(pb)
    except Exception:
        return False
PROXY_PORT = 8080
FIREWALL_RULE_NAME = "Q-HEN proxy 8080"


def win_to_wsl_path(p) -> str:
    r"""Windows path -> the form that addresses it inside WSL.

    Drive-letter paths map to /mnt/<drive>/... The distro's
    own UNC shares (\\wsl.localhost\<distro>\... and
    \\wsl$\<distro>\...) address the distro filesystem
    directly, so they map to the in-distro path itself -
    the slash-converted //wsl.localhost/... form does not
    address it from inside. The \\?\ long-path prefix is
    stripped first (its UNC subform rejoins the generic
    handling below). A drive-relative tail (C:rel) has no
    exact form - it depends on a per-drive current
    directory the string does not carry - and is read as
    root-relative on that drive; the app only ever feeds
    resolved absolute paths, so that branch is defensive.
    Any other UNC path has no WSL-addressable form at all
    (DrvFs mounts drive letters only); it is returned
    slash-converted, and the zip-source callers reject UNC
    before converting (win_zip_problem).
    """
    s = str(p)
    if s.startswith("\\\\?\\"):
        rest = s[4:]
        if rest[:4].upper() == "UNC\\":
            s = "\\\\" + rest[4:]
        else:
            s = rest
    _norm = s.replace("\\", "/")
    _low = _norm.lower()
    for _pfx in ("//wsl.localhost/", "//wsl$/"):
        if _low.startswith(_pfx):
            _rest = _norm[len(_pfx):]
            _idx = _rest.find("/")
            if _idx < 0:
                return "/"
            return "/" + _rest[_idx + 1:]
    if len(s) >= 2 and s[1] == ":":
        _tail = s[2:]
        if _tail and _tail[0] not in "\\/":
            _tail = "\\" + _tail
        return "/mnt/" + s[0].lower() + _tail.replace("\\", "/")
    return s.replace("\\", "/")


def wsl_distro_segment(distro):
    """The ["-d", name] segment of a wsl.exe command.

    An empty name yields no segment at all: wsl.exe treats
    -d "" as a distro name that does not exist, while
    omitting -d selects the default distro.
    """
    return ["-d", distro] if distro else []


def steps_box_lines(text):
    """Split a hand-steps body into (intro, steps, notes).

    These bodies are written as an optional intro, then lines
    numbered "1. ...", "2. ..." in the text itself, then optional
    note paragraphs. The box re-numbers them itself, so the
    written numbers are stripped; lines before the first numbered
    line are the intro, lines after the last one are notes.
    """
    intro, steps, notes = [], [], []
    step_re = re.compile(r"^\d+\s*[.\uFF0E]\s*")
    for raw in str(text).split("\n"):
        ln = raw.strip()
        if not ln:
            continue
        if step_re.match(ln):
            steps.append(step_re.sub("", ln))
        elif steps:
            notes.append(ln)
        else:
            intro.append(ln)
    return intro, steps, notes


def win_zip_problem(path):
    """Validate a user-chosen decrypted-zip path before any use.

    Returns None when the path is a real ZIP on a local drive,
    else "path" (UNC / relative / not a drive path - WSL cannot
    reach it through /mnt), "missing" (no such file) or "notzip".
    Copying an unchecked file over the decrypted zip inside WSL
    would destroy the only in-WSL copy before the build fails.
    Pure enough to smoke-test with real temp files.
    """
    s = str(path)
    if not (len(s) >= 3 and s[1] == ":" and s[2] in "\\/"):
        return "path"
    if not Path(s).is_file():
        return "missing"
    if not zipfile.is_zipfile(s):
        return "notzip"
    return None


def zip_crc_ok(path) -> bool:
    """Full CRC test of a zip file (zipfile.testzip).

    win_zip_problem checks only the container magic; a
    CRC-corrupt zip passes it and would overwrite the
    in-WSL decrypted zip before the build fails. This is
    the full test, for worker threads only - it reads the
    whole archive. Never raises."""
    try:
        with zipfile.ZipFile(str(path)) as zf:
            return zf.testzip() is None
    except Exception:
        return False


def wsl_script_path(name: str) -> Path:
    return WSL_SCRIPTS_DIR / name


def strip_mirrored_wslconfig(text: str):
    """Remove networkingMode=mirrored lines from .wslconfig text.

    Returns (new_text, removed). The wizard's finding: with mirrored
    networking the Portal cannot reach the WSL server through the PC's
    LAN address and port forwarding is unusable, so the proxy setup
    backs the file up and removes the setting.

    Only lines inside the [wsl2] section are touched (that is the
    only place the key belongs), the comparison ignores all
    whitespace including tabs, and the line structure - CRLF
    endings included - is preserved exactly, so a file the caller
    decoded losslessly round-trips byte for byte apart from the
    removed lines. Pure; smoke-tested.
    """
    text = (text or "").lstrip("\ufeff")
    out = []
    removed = False
    section = ""
    # Split on universal line boundaries (CRLF, CR, LF),
    # KEEPING each line's own separator: a CR-only file is
    # not one "line", or a mirrored setting in it would
    # survive, and rejoining with a single separator would
    # rewrite the ending of every line that used a
    # different one. Each kept line is rejoined with the
    # separator it originally carried.
    _toks = re.split(r"(\r\n|\r|\n)", text)
    _lines = [(_toks[i], _toks[i + 1] if i + 1 < len(_toks)
               else "")
              for i in range(0, len(_toks), 2)]
    for line, _lsep in _lines:
        bare = line.strip()
        if bare.startswith("[") and "]" in bare:
            section = bare[1:bare.index("]")].strip().lower()
        squashed = "".join(line.split()).lower()
        _val = squashed.split("=", 1)[1] if "=" in squashed else ""
        _val = _val.split("#", 1)[0].split(";", 1)[0].strip("\"'")
        if section == "wsl2" \
                and squashed.startswith("networkingmode=") \
                and _val == "mirrored":
            removed = True
            continue
        out.append(line + _lsep)
    return "".join(out), removed


def valid_ipv4(value) -> bool:
    """True for a dotted-quad IPv4 address worth trusting.

    The WSL address is embedded into an elevated PowerShell
    script and into netsh rules, so anything that is not a
    plain address (a token with spaces, a subexpression, an
    IPv6 form) is rejected here, at the trust boundary.
    """
    parts = str(value or "").split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        # Round 32: the length check comes first - an
        # octet of thousands of digits passes the digit
        # test and int() then raises on Python's
        # int-string conversion limit instead of
        # returning False.
        if not part or len(part) > 3 \
                or not all(c in "0123456789" for c in part) \
                or not 0 <= int(part) <= 255:
            return False
        if len(part) > 1 and part.startswith("0"):
            # "010.0.0.1" is octal to some parsers and the
            # literal address to others: not an address worth
            # trusting at this boundary.
            return False
    return True


def pick_wsl_ip(text: str):
    """Pick the WSL IPv4 address from `hostname -I` output.

    The command lists every address of every interface in no
    guaranteed order, so the first token is not necessarily
    the NAT address: take the first token that is a real,
    non-loopback IPv4 address. Pure; smoke-tested.
    """
    for tok in (text or "").split():
        if valid_ipv4(tok) and not tok.startswith("127.") \
                and tok != "0.0.0.0" \
                and tok != "255.255.255.255" \
                and int(tok.split(".")[0]) < 224 \
                and not tok.startswith("169.254."):
            return tok
    return None


def parse_route_src(text: str):
    """The src address from `ip route get` output, or None.

    The default route's source address is the interface the
    Portal traffic actually uses, which `hostname -I` cannot
    promise. Pure; smoke-tested.
    """
    toks = (text or "").split()
    for i, tok in enumerate(toks):
        if tok == "src" and i + 1 < len(toks) \
                and valid_ipv4(toks[i + 1]) \
                and not toks[i + 1].startswith("127.") \
                and toks[i + 1] != "0.0.0.0" \
                and toks[i + 1] != "255.255.255.255" \
                and int(toks[i + 1].split(".")[0]) < 224 \
                and not toks[i + 1].startswith("169.254."):
            return toks[i + 1]
    return None


def strict_lan_ipv4(value) -> bool:
    """True for a usable LAN IPv4 address: syntactically
    valid, and not loopback, link-local, multicast, broadcast
    or the unspecified address. Used where an address picked
    from WSL output becomes a portproxy target."""
    if not valid_ipv4(value):
        return False
    v = str(value)
    if v.startswith("127.") or v.startswith("169.254."):
        return False
    if v in ("0.0.0.0", "255.255.255.255"):
        return False
    return int(v.split(".")[0]) < 224


def _looks_like_config(text: str) -> bool:
    """True when text reads as config text: a line that is
    a [section] header, or a line starting with an ASCII
    key followed by '='. A stray '=' somewhere in garbage
    text does not count: BOM-less UTF-16BE bytes can
    strict-decode as UTF-8 with a stray '=' in them, and
    accepting that reading would hide the real UTF-16
    config behind garbage."""
    if not text:
        return False
    for line in text.splitlines():
        if re.match(r"^\s*\[.*\]\s*$", line):
            return True
        if re.match(r"^\s*[A-Za-z][A-Za-z0-9_.\-]*\s*=", line):
            return True
    return False


def is_rfc1918_ipv4(value) -> bool:
    """True only for RFC1918 private IPv4 space
    (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16).

    ipaddress.is_private is broader: it also accepts the
    TEST-NET/documentation ranges, CGNAT and link-local,
    none of which is a valid WSL NAT or LAN target here.
    Never raises."""
    try:
        ip = ipaddress.ip_address(str(value or ""))
    except Exception:
        return False
    return any(ip in ipaddress.ip_network(net) for net in
               ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def sniff_text_encoding(data: bytes):
    """(encoding, bom) for a config file's bytes.

    BOM first; without one, UTF-16 is recognised by where
    the NUL bytes sit in the first bytes (predominantly odd
    offsets for LE, even for BE, in ASCII-heavy text). The
    BOM bytes are returned separately so a write-back can
    reproduce the original form exactly instead of letting
    a codec invent one."""
    data = data or b""
    if data.startswith(b"\xff\xfe"):
        return "utf-16-le", b"\xff\xfe"
    if data.startswith(b"\xfe\xff"):
        return "utf-16-be", b"\xfe\xff"
    if data.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig", b""
    sample = data[:512]
    odd = sum(1 for i in range(1, len(sample), 2)
              if sample[i] == 0)
    even = sum(1 for i in range(0, len(sample), 2)
               if sample[i] == 0)
    if odd >= 2 and odd >= even * 2:
        return "utf-16-le", b""
    if even >= 2 and even >= odd * 2:
        return "utf-16-be", b""
    # BOM-less UTF-16 whose text is non-ASCII-heavy has no NUL
    # pattern to recognise (every byte of a CJK character is
    # nonzero), and its bytes can even decode as UTF-8 without
    # error while meaning nothing. When the UTF-8 reading
    # fails strict decoding, or decodes but holds no
    # config-like content, try the UTF-16 readings and accept
    # the first that decodes strictly AND looks like config.
    _utf8_ok = False
    try:
        _utf8_ok = _looks_like_config(data.decode("utf-8"))
    except Exception:
        _utf8_ok = False
    if not _utf8_ok:
        for _enc in ("utf-16-le", "utf-16-be"):
            try:
                _text = data.decode(_enc)
            except Exception:
                continue
            if _looks_like_config(_text):
                return _enc, b""
    return "utf-8", b""


def parse_firewall_rule(text: str):
    """Parse the Key=Value dump of one firewall rule (the
    rule's Direction/Action/Enabled plus its port and
    address filters) into a dict, or None when the dump
    holds no complete rule. Pure; used to capture a
    pre-existing rule so a rollback can restore it whole.

    A dump holds ONE rule with possibly several filter
    objects: a new RULE boundary is a repeated Direction
    (the rule-level key). Filter-level keys (Protocol,
    LocalPort, LocalAddress, RemoteAddress) may repeat
    WITHIN one rule - a rule with two port filters or two
    remote addresses is still one rule - so repeated
    filter values accumulate: the first repeat turns the
    field into a list, later repeats append. Single-valued
    fields stay scalars, so existing consumers are
    unchanged. A rule is returned only when the complete
    field set the restore needs is present in the merged
    rule (direction, action, enabled, protocol, localport,
    remote): a partial capture (Direction only) returns
    None instead of letting the restore invent defaults
    (TCP/Allow/LocalSubnet, any port). When the dump holds
    two rules, the first complete one is returned and the
    second is never merged into it."""
    _required = {"direction", "action", "enabled",
                 "protocol", "localport", "remote"}
    _multi = {"protocol", "localport", "remote", "local",
              "profile"}
    rules = []
    rule = {}
    _cur = [None, None]  # [protocol, localport] of the
    # filter object currently being read, for pair capture

    def _flush_pair():
        # Reads the enclosing _cur_* via closure over the
        # list cell below (plain locals cannot be rebound
        # from a nested def without nonlocal juggling here).
        if _cur[0] is not None or _cur[1] is not None:
            rule.setdefault("pairs", []).append(
                (_cur[0], _cur[1]))
        _cur[0] = None
        _cur[1] = None
    for line in (text or "").splitlines():
        if "=" not in line:
            continue
        name, _, val = line.partition("=")
        name = name.strip().lower()
        val = val.strip()
        key = None
        out = None
        if name == "protocol":
            key, out = "protocol", val
        elif name == "localport":
            try:
                out = int(val)
            except ValueError:
                # A range ("8080-8090") or list ("8080,9090")
                # is not an int: keep the raw string, or the
                # restore would widen the rule to Any port.
                out = val
            key = "localport"
        elif name == "direction":
            key, out = "direction", val
        elif name == "action":
            key, out = "action", val
        elif name == "enabled":
            key, out = "enabled", val.lower() == "true"
        elif name == "remoteaddress":
            key, out = "remote", val
        elif name == "profile":
            key, out = "profile", val
        elif name == "localaddress":
            key, out = "local", val
        if key is None:
            continue
        if key == "direction" and "direction" in rule:
            # A repeated Direction starts a NEW rule; the
            # previous rule is closed, never merged.
            _flush_pair()
            rules.append(rule)
            rule = {}
        if key == "protocol":
            # Round 29: flush on a REPEATED key, not
            # only on a complete pair - a dump with
            # two Protocol lines before one LocalPort
            # line (the multi-protocol shape) used to
            # overwrite the first protocol and lose
            # its pair. The alternating P,L,P,L order
            # produces identical pairs under this rule.
            if _cur[0] is not None:
                _flush_pair()
            _cur[0] = out
        elif key == "localport":
            if _cur[1] is not None:
                _flush_pair()
            _cur[1] = out
        if key in rule and key in _multi:
            prev = rule[key]
            if isinstance(prev, list):
                prev.append(out)
            else:
                rule[key] = [prev, out]
            continue
        rule[key] = out
    _flush_pair()
    if rule:
        rules.append(rule)
    for obj in rules:
        if _required <= set(obj):
            return obj
    return None


def _fw_norm_value(key, value):
    """Normalise one firewall field for the rollback
    comparison: Windows read-back normalises values the
    capture did not (Protocol prints as 6 in one form and
    TCP in the other), and Profile prints as a comma list
    whose order is not meaningful."""
    if isinstance(value, (list, tuple)):
        parts = []
        for item in value:
            parts.extend(_fw_norm_value(key, item))
        return parts
    s = str(value).strip()
    if key == "protocol":
        low = s.lower()
        mapped = {"6": "tcp", "17": "udp", "256": "any"}
        return [mapped.get(low, low)]
    if key == "profile":
        return sorted(part.strip().lower()
                      for part in s.split(",") if part.strip())
    if key in ("remote", "local"):
        return [part.strip().lower() for part in s.split(",")
                if part.strip()]
    if key == "localport":
        return [s]
    if isinstance(value, bool):
        return [s.lower()]
    return [s.lower()]


def fw_rule_matches(now_rule, prior) -> bool:
    """True when a read-back rule matches the captured
    prior rule under Windows normalisation (see
    _fw_norm_value): protocol numbers and names are
    equivalent, profiles compare as unordered sets.
    Used only by the rollback comparison; captures stay
    raw. Pure; smoke-tested."""
    if now_rule is None or not prior:
        return False
    for key, want in prior.items():
        if key not in now_rule:
            return False
        if key == "pairs":
            def _pairset(_v):
                out = set()
                for _pr in _v or []:
                    _pp = _fw_norm_value(
                        "protocol", _pr[0])[0] if _pr[0] \
                        is not None else ""
                    out.add((_pp, "" if _pr[1] is None
                             else str(_pr[1])))
                return out
            if _pairset(now_rule.get(key)) != _pairset(want):
                return False
            continue
        if sorted(_fw_norm_value(key, now_rule.get(key))) \
                != sorted(_fw_norm_value(key, want)):
            return False
    return True


def _fw_fields_key(rule):
    """Hashable key of a rule's RULE-LEVEL fields (pairs /
    protocol / localport excluded - the pair itself carries
    those), with every value normalised exactly as
    fw_rule_matches normalises it: _fw_norm_value is reused
    verbatim (protocol number/name mapping, profile and
    address comma-lists as unordered sorted token lists,
    booleans lower-cased), and the normalised token list is
    stored sorted as a tuple so ordering cannot false-fail.
    Keys are sorted too, so dict order cannot matter.
    Round 26 (B1). Pure; smoke-tested."""
    items = []
    for _k in sorted(rule or {}):
        if _k in ("pairs", "protocol", "localport"):
            continue
        items.append((_k, tuple(sorted(
            _fw_norm_value(_k, rule.get(_k))))))
    return tuple(items)


def _fw_pair_key(pair):
    """Hashable normalised (protocol, port) pair key: the
    same normalisation fw_rule_matches applies to pairs
    (protocol through _fw_norm_value, port as a string,
    None as ""). Round 26 (B1). Pure."""
    _proto, _port = pair
    _pp = _fw_norm_value("protocol", _proto)[0] \
        if _proto is not None else ""
    return (_pp, "" if _port is None else str(_port))


def fw_binding_counter(by_name):
    """Multiset of (fields_key, pair) entries for a per-name
    firewall capture: for each name, for each pair in that
    name's captured pairs, one entry keyed by (that name's
    normalised rule-level fields, the normalised pair).
    A name whose capture carries no pairs list contributes
    one entry for its (protocol, localport) fields (or a
    (None, None) pair when even those are absent), mirroring
    merge_fw_rule_captures, so its fields are still bound.
    Comparing two such counters (prior vs re-capture) binds
    every pair to the fields of the name it was captured
    under: pair swaps between names, borrowed-name field
    errors, missing/extra pairs and extra rules all change
    the multiset. Round 26 (B1). Pure; smoke-tested."""
    import collections as _coll
    _counter = _coll.Counter()
    for _name, _rule in (by_name or {}).items():
        if not _rule:
            continue
        _pairs = _rule.get("pairs")
        if not _pairs:
            if _rule.get("protocol") is not None \
                    or _rule.get("localport") is not None:
                _pairs = [(_rule.get("protocol"),
                           _rule.get("localport"))]
            else:
                _pairs = [(None, None)]
        _fk = _fw_fields_key(_rule)
        for _pair in _pairs:
            _counter[(_fk, _fw_pair_key(_pair))] += 1
    return _counter


def fw_binding_matches(prior_by_name, now_by_name) -> bool:
    """True when the (fields, pair) binding multisets of the
    prior and re-captured per-name firewall rules are EQUAL.
    Round 26 (B1). Pure; smoke-tested."""
    return fw_binding_counter(prior_by_name) == \
        fw_binding_counter(now_by_name)


def fw_capture_is_unparseable(raw, parsed):
    """True when a firewall capture is present but unparseable:
    its output is non-empty yet parses to None. An EMPTY capture
    is "absent" (fine - no rule under that name); a non-empty
    capture that parses to None means a rule exists whose state
    is unknown, and a setup must abort before mutation rather
    than silently drop that rule's pairs. Pure; smoke-tested."""
    return bool((raw or "").strip()) and parsed is None


def fw_prior_capture_aborts(rc, parsed):
    """Round 19: True when a prior firewall capture must abort
    the proxy setup before any mutation: the capture returned
    non-zero AND yielded no captured rule (parsed is None).
    A non-zero capture that still yielded a parseable rule
    does not abort; a zero capture never does. Pure;
    smoke-tested."""
    return rc != 0 and parsed is None


def merge_fw_rule_captures(captures):
    """Merge per-name firewall-rule captures into one rule.

    A prior rule restored by build_proxy_cleanup_ps can span
    several rule names (the base FW_RULE_ID plus FW_RULE_ID-2,
    -3, ... - one per (protocol, port) pair), so a rollback
    re-capture that queries only the base name sees just the
    first pair and fw_rule_matches then fails pair-set
    equality. This merges the parsed captures (one per queried
    name, in name order) into a single rule dict: rule-level
    fields come from the first capture, the (protocol, port)
    pairs are concatenated, and the protocol/localport fields
    are rebuilt from those pairs so fw_rule_matches compares
    like with like. Returns None when no capture parsed.
    Pure; smoke-tested."""
    rules = [r for r in (captures or []) if r]
    if not rules:
        return None
    merged = dict(rules[0])
    pairs = []
    for _r in rules:
        _rp = _r.get("pairs")
        if _rp:
            pairs.extend(tuple(_pp) for _pp in _rp)
        elif _r.get("protocol") is not None \
                or _r.get("localport") is not None:
            pairs.append((_r.get("protocol"),
                          _r.get("localport")))
    if pairs:
        merged["pairs"] = pairs
        _protos = [_pp[0] for _pp in pairs]
        _ports = [_pp[1] for _pp in pairs]
        merged["protocol"] = (_protos[0] if len(_protos) == 1
                              else _protos)
        merged["localport"] = (_ports[0] if len(_ports) == 1
                               else _ports)
    return merged


def lan_ipv4():
    """This PC's primary LAN IPv4 address, or None.

    A UDP connect chooses the outbound interface without
    sending anything. Used as the portproxy listen address so
    the forward is not exposed on every interface.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(("8.8.8.8", 80))
            addr = sock.getsockname()[0]
        finally:
            sock.close()
        return addr if valid_ipv4(addr) else None
    except Exception:  # noqa: BLE001
        return None


FW_RULE_ID = "PSPortalQHENProxy8080"

# The firewall read-back bundle's own timeout, in seconds:
# fixed, and never shrunk by a verification loop's
# remaining budget (user order 2027-01-03 - the serve
# verification's firewall capture died after a 1-second
# allotment inside the shrinking 120 s budget).
FW_CAPTURE_TIMEOUT_S = 30

# A rollback restore of a multi-pair prior rule recreates it
# under the base name plus one suffixed name per extra pair
# (FW_RULE_ID-2, -3, ...). Every stage that captures, removes
# or verifies the rule must consider the same bounded suffix
# range, or a suffixed rule escapes it forever. The range is
# bounded at -8: the restore generator
# (build_proxy_cleanup_ps) RAISES when a prior rule's pair
# count exceeds this range, so no lifecycle stage can be
# asked to create or look for a -9/-10 rule it cannot see;
# an unbounded query would also slow every capture.
FW_RULE_SUFFIXES = tuple(range(2, 9))


def fw_rule_names():
    """[base, base-2, ..., base-8]: every firewall rule name
    a setup, cleanup or verification may have to consider.
    Pure; smoke-tested."""
    return [FW_RULE_ID] + [f"{FW_RULE_ID}-{_i}"
                            for _i in FW_RULE_SUFFIXES]


def build_proxy_setup_ps(wsl_ip: str, listen_ip: str = "0.0.0.0",
                         extra_listens=()) -> str:
    """PowerShell text for the Windows side of the proxy setup.

    Starts the IP Helper service (portproxy cannot forward
    without it), deletes any old portproxy rule for the proxy
    port, forwards <listen_ip>:<port> to the WSL IP, and
    (re)creates the inbound firewall rule under a fixed rule
    Name (DisplayName is not unique), limited to the local
    subnet. Native-command failures are checked explicitly:
    PowerShell does not stop on them by itself. Run elevated
    by the GUI; the text is smoke-tested for the pieces.
    """
    _marker = str(DATA_DIR / "proxy-setup-ran.txt").replace("'", "''")
    # Round 28: the listen addresses whose prior forwards
    # this script deletes and whose deletion the script
    # itself verifies at the end (below): the extra
    # addresses, plus 0.0.0.0 when the new forward sits on
    # a specific address (when it IS 0.0.0.0, the add's own
    # exit-code check covers that address). The app-side
    # verification reads back only the new tuple, so a
    # delete that failed here was previously invisible
    # and a stale forward survived a "verified" setup.
    _del_check = []
    if listen_ip != "0.0.0.0":
        _del_check.append("0.0.0.0")
    for _x in dict.fromkeys(extra_listens or ()):
        if _x not in (listen_ip, "0.0.0.0"):
            _del_check.append(_x)
    return "\n".join([
        "$ErrorActionPreference = 'Stop'",
        # The run token is checked FIRST, before any state
        # mutation: a token-aborted setup must not write the
        # ran marker or start IP Helper (either would make a
        # later rollback show a cleanup UAC prompt for a
        # setup that never ran). The placeholder is
        # substituted by _elevate_ps, which owns the token.
        "if (-not (Test-Path '__RUN_TOKEN_PATH__')) { exit 3 }",
        "try { if ((Get-Content '__RUN_TOKEN_PATH__' -Raw)"
        ".Trim() -ne 'ok') { exit 3 } } catch { exit 3 }",
        "$svcWas = 'stopped'",
        "try { if ((Get-Service iphlpsvc).Status -eq 'Running') "
        "{ $svcWas = 'running' } } catch {}",
        "try { Start-Service iphlpsvc -ErrorAction Stop } catch {}",
        # The marker is written ONCE, after the start attempt,
        # and records BOTH service states under distinct
        # labels: iphlpsvc-was-<pre-start state> (the only one
        # the rollback's stop decision reads) and
        # iphlpsvc-now-<state after the start attempt>.
        "$svcNow = 'stopped'",
        "try { if ((Get-Service iphlpsvc).Status -eq 'Running') "
        "{ $svcNow = 'running' } } catch {}",
        # If the marker write itself fails, compensate
        # before exiting: a service this run started is
        # stopped again, so IP Helper is never left running
        # unrecorded (with no marker, rollback does nothing).
        "try { Set-Content -Path '" + _marker
        + "' -Value ('ok iphlpsvc-was-' + $svcWas"
        " + ' iphlpsvc-now-' + $svcNow"
        " + ' run-token-__RUN_TOKEN_ID__') -ErrorAction Stop } "
        "catch { if ($svcWas -eq 'stopped') { try { "
        "Stop-Service iphlpsvc -ErrorAction Stop } catch {} }; "
        "exit 1 }",
        # The token is re-checked (present, with its expected
        # content) immediately before the mutation section,
        # so a token deleted while the UAC prompt waited
        # stops the portproxy/firewall changes too.
        "if (-not (Test-Path '__RUN_TOKEN_PATH__')) { exit 3 }",
        "try { if ((Get-Content '__RUN_TOKEN_PATH__' -Raw)"
        ".Trim() -ne 'ok') { exit 3 } } catch { exit 3 }",
        f"netsh interface portproxy delete v4tov4 listenport={PROXY_PORT} "
        f"listenaddress={listen_ip} | Out-Null",
        "netsh interface portproxy delete v4tov4 listenport="
        f"{PROXY_PORT} listenaddress=0.0.0.0 | Out-Null",
        # Forwards on OTHER listen addresses (a second NIC, a
        # stale DHCP address) are deleted too: the caller
        # passes every pre-existing listen address for this
        # port, and they are restored by the cleanup script
        # on rollback from the captured prior state.
        *[f"netsh interface portproxy delete v4tov4 "
          f"listenport={PROXY_PORT} "
          f"listenaddress='{str(_x).replace(chr(39), chr(39) * 2)}' "
          f"| Out-Null"
          for _x in dict.fromkeys(extra_listens or ())
          if _x not in (listen_ip, "0.0.0.0")],
        # Round 29: the run token is re-checked before
        # each further mutation stage (the cleanup
        # script's rounds-22/23 discipline): a setup
        # stalled past the launcher timeout inside one
        # stage must not resume and apply the NEXT
        # stage after the token was deleted and the
        # rollback cleanup has run.
        "if (-not (Test-Path '__RUN_TOKEN_PATH__')) { exit 3 }",
        "try { if ((Get-Content '__RUN_TOKEN_PATH__' -Raw)"
        ".Trim() -ne 'ok') { exit 3 } } catch { exit 3 }",
        f"netsh interface portproxy add v4tov4 listenport={PROXY_PORT} "
        f"listenaddress={listen_ip} connectport={PROXY_PORT} "
        f"connectaddress={wsl_ip}",
        "if ($LASTEXITCODE -ne 0) { throw 'portproxy add failed' }",
        "if (-not (Test-Path '__RUN_TOKEN_PATH__')) { exit 3 }",
        "try { if ((Get-Content '__RUN_TOKEN_PATH__' -Raw)"
        ".Trim() -ne 'ok') { exit 3 } } catch { exit 3 }",
        f"Remove-NetFirewallRule -Name '{FW_RULE_ID}' "
        f"-ErrorAction SilentlyContinue",
        # Suffixed names too: a stale -2..-8 rule left by a
        # multi-pair rollback restore must not survive this
        # setup and later read as part of the expected state.
        *[f"Remove-NetFirewallRule -Name '{FW_RULE_ID}-{_i}' "
          f"-ErrorAction SilentlyContinue"
          for _i in FW_RULE_SUFFIXES],
        f"New-NetFirewallRule -Name '{FW_RULE_ID}' "
        f"-DisplayName '{FIREWALL_RULE_NAME}' "
        f"-Direction Inbound -Protocol TCP -LocalPort {PROXY_PORT} "
        f"-Action Allow -RemoteAddress LocalSubnet",
        # Round 28: verify the deletes above actually
        # removed the prior forwards on the checked
        # addresses (the cleanup script's residue
        # pattern): a survivor throws, the elevation
        # reports failure, and the setup rolls back
        # instead of verifying green over stale state.
        *[("if ((netsh interface portproxy show v4tov4 | "
           "ForEach-Object { $t = ($_.Trim() -split '\\s+'); "
           f"if ($t.Count -ge 2 -and $t[1] -eq '{PROXY_PORT}') "
           "{ $t[0] } }) -contains '"
           + str(_a).replace("'", "''")
           + "') { throw 'portproxy delete failed for "
           + str(_a).replace("'", "''") + "' }")
          for _a in _del_check],
        "",
    ])


def build_proxy_cleanup_ps(listen_ip: str = "0.0.0.0",
                           restore=(), restore_fw=None,
                           stop_iphlpsvc=False,
                           restore_fw_by_name=None) -> str:
    """PowerShell text that removes what the setup created.

    Used to roll a failed setup back: the portproxy rules for
    both listen addresses and the firewall rule, nothing else.
    `restore` lists (listen, connect) portproxy entries that
    existed before the setup ran; they are put back after the
    removal, so a rolled-back setup returns the machine to
    its previous forwarding state instead of deleting it.
    `restore_fw` is the LocalPort of a firewall rule that
    already existed under our fixed Name before the setup:
    it is recreated after the removal, for the same reason.
    Best effort by design; every line tolerates absence.
    """
    if isinstance(restore_fw, dict):
        # Pair count of the prior rule: the explicit pairs,
        # else the widest parallel protocol/localport list.
        _np = len(restore_fw.get("pairs") or [])
        if not _np:
            for _k in ("protocol", "localport"):
                _v = restore_fw.get(_k)
                if isinstance(_v, (list, tuple)):
                    _np = max(_np, len(_v))
        if _np > len(fw_rule_names()):
            # Pair n is recreated as FW_RULE_ID-{n}: beyond
            # the bounded name set (base + -2..-8) no setup,
            # cleanup or verification stage can see the rule,
            # so generation fails loudly instead of creating
            # an invisible -9/-10 rule.
            raise ValueError(
                f"firewall prior rule has {_np} pairs, more "
                f"than the {len(fw_rule_names())} rule names")
    if restore_fw_by_name and not isinstance(restore_fw, dict):
        # Round 24: per-name emission lives inside the
        # restore_fw-is-a-dict block below; a by-name
        # capture carried with a legacy int/None restore_fw
        # would fall to the single-rule branch (or emit
        # nothing) and lose every per-name pair silently.
        # Fail generation instead, like the other guards.
        raise ValueError(
            "firewall prior rule by-name restore requires "
            "a dict restore_fw")
    if restore_fw_by_name:
        # Round 23: the honest per-name guard for per-pair
        # emission - every captured name must be one of the
        # known rule names, and the TOTAL pair count across
        # all names must fit the name scheme (each pair
        # consumes exactly one rule name).
        _bn_total = 0
        for _bn_nm, _bn_rule in restore_fw_by_name.items():
            if _bn_nm not in fw_rule_names():
                raise ValueError(
                    f"firewall prior rule name {_bn_nm!r} is "
                    f"not one of the {len(fw_rule_names())} "
                    "rule names")
            if not _bn_rule:
                continue
            _bn_pairs = _bn_rule.get("pairs") or []
            if not _bn_pairs and (
                    _bn_rule.get("protocol") is not None
                    or _bn_rule.get("localport") is not None):
                _bn_pairs = [(_bn_rule.get("protocol"),
                              _bn_rule.get("localport"))]
            # Round 24: a zero-pair entry still emits ONE
            # rule under its name (the generator synthesises
            # a single (None, None) pair for it below), so
            # it counts as 1 pair here - otherwise the
            # total could pass the guard while the emitted
            # rule count exceeds the name scheme.
            _bn_total += len(_bn_pairs) if _bn_pairs else 1
        if _bn_total > len(fw_rule_names()):
            raise ValueError(
                f"firewall prior rule spans {_bn_total} "
                f"pairs, more than the "
                f"{len(fw_rule_names())} rule names can hold")
    # Round 22: the run-token re-check lines, re-emitted
    # immediately before EACH mutation stage below (the
    # setup script's second-check pattern): a cleanup that
    # outlives its launcher timeout (token deleted by
    # _elevate_ps) must not perform the later mutations.
    _token_check = [
        "if (-not (Test-Path '__RUN_TOKEN_PATH__')) { exit 3 }",
        "try { if ((Get-Content '__RUN_TOKEN_PATH__' -Raw)"
        ".Trim() -ne 'ok') { exit 3 } } catch { exit 3 }",
    ]
    lines = [
        "$ErrorActionPreference = 'Stop'",
        "$fail = 0",
        # The run token is re-checked (present, with its
        # expected content) immediately before the mutation
        # section below, exactly as in the setup script: a
        # token deleted while the UAC prompt waited stops the
        # portproxy deletes / firewall removal / service stop
        # too. The placeholder is substituted by _elevate_ps,
        # which launches this script as well.
        "if (-not (Test-Path '__RUN_TOKEN_PATH__')) { exit 3 }",
        "try { if ((Get-Content '__RUN_TOKEN_PATH__' -Raw)"
        ".Trim() -ne 'ok') { exit 3 } } catch { exit 3 }",
        f"netsh interface portproxy delete v4tov4 listenport={PROXY_PORT} "
        f"listenaddress={listen_ip} | Out-Null",
        # Deleting an ABSENT entry (the common case for the
        # 0.0.0.0 delete) may itself return nonzero, so the
        # initial deletes do NOT set $fail directly: the
        # script verifies at the end (below, before writing
        # the result file) that no entry is actually left
        # on either listen address, and sets $fail only
        # then. The app-side residue re-read remains as the
        # outer gate.
        "netsh interface portproxy delete v4tov4 listenport="
        f"{PROXY_PORT} listenaddress=0.0.0.0 | Out-Null",
        # A removal that fails must be known, not swallowed:
        # the caller verifies the rollback from the result
        # file this script writes at the end.
        "if (Get-NetFirewallRule -Name '" + FW_RULE_ID + "' "
        "-ErrorAction SilentlyContinue) { try { "
        "Remove-NetFirewallRule -Name '" + FW_RULE_ID + "' "
        "-ErrorAction Stop } catch { $fail = 1 } }",
    ]
    # The suffixed names (-2..-8) are removed with the base
    # rule, before any restore below recreates the names it
    # needs: a stale suffixed rule from a multi-pair restore
    # must not survive a cleanup that removed only the base.
    # SilentlyContinue, like the setup script's removals: an
    # absent suffixed rule is the common case.
    lines += [
        f"Remove-NetFirewallRule -Name '{FW_RULE_ID}-{_i}' "
        f"-ErrorAction SilentlyContinue"
        for _i in FW_RULE_SUFFIXES]
    if isinstance(restore_fw, dict):
        # Direction / Action / Protocol go into the elevated
        # script: they are validated against their allowed
        # value sets and emitted quoted (or, for a numeric
        # Protocol, as the bare number). An out-of-set value
        # raises here, so the restore fails generation -
        # exactly like a capture failure - instead of being
        # interpolated into the script.
        _proto_raw = restore_fw.get("protocol") or "TCP"
        _protos = ([str(x).strip() for x in _proto_raw]
                   if isinstance(_proto_raw, (list, tuple))
                   else [str(_proto_raw).strip()])

        def _proto_tokens(_one):
            """(array form, single form) for one protocol,
            or None when it means Any (omitted). Numeric
            0-255 is emitted bare, 256 maps to Any (the
            app's own _fw_norm_value does the same), TCP/UDP
            keep their legacy forms, and any other named
            protocol matching a conservative token charset
            is emitted as a QUOTED string; anything else
            fails generation."""
            if _one.isdigit():
                _n = int(_one)
                if _n == 256:
                    return None
                if not 0 <= _n <= 255:
                    raise ValueError(
                        f"firewall protocol out of range: {_one!r}")
                return (str(_n), str(_n))
            if _one.upper() == "ANY":
                return None
            if _one.upper() in ("TCP", "UDP"):
                return ("'" + _one.upper() + "'",
                        _one.upper())
            if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*", _one):
                return ("'" + _one + "'", "'" + _one + "'")
            raise ValueError(
                f"firewall protocol not allowed: {_one!r}")
        _proto_ps = ""
        _toks = []
        for _one in _protos:
            _tk = _proto_tokens(_one)
            if _tk is not None:
                _toks.append(_tk)
        if len(_toks) == 1:
            _proto_ps = f" -Protocol {_toks[0][1]}"
        elif _toks:
            _proto_ps = (" -Protocol @("
                         + ",".join(t[0] for t in _toks) + ")")
        _dir_map = {"inbound": "Inbound", "outbound": "Outbound"}
        _dir_raw = str(restore_fw.get("direction")
                       or "Inbound").strip().lower()
        if _dir_raw not in _dir_map:
            raise ValueError(
                f"firewall direction not allowed: {_dir_raw!r}")
        _dir = _dir_map[_dir_raw]
        _act_map = {"allow": "Allow", "block": "Block"}
        _act_raw = str(restore_fw.get("action")
                       or "Allow").strip().lower()
        if _act_raw not in _act_map:
            raise ValueError(
                f"firewall action not allowed: {_act_raw!r}")
        _act = _act_map[_act_raw]
        _en_ps = ""
        if "enabled" in restore_fw:
            _en_ps = (" -Enabled "
                      + ("True" if restore_fw.get("enabled")
                         else "False"))
        _rem_v = restore_fw.get("remote") or "LocalSubnet"
        _rem = (",".join(str(x) for x in _rem_v)
                if isinstance(_rem_v, (list, tuple))
                else str(_rem_v))
        if "," in _rem:
            _rem_ps = "@(" + ",".join(
                "'" + part.strip().replace("'", "''") + "'"
                for part in _rem.split(",") if part.strip()) + ")"
        else:
            _rem_ps = "'" + _rem.replace("'", "''") + "'"
        _lp = restore_fw.get("localport")
        _lp_ps = ""
        if isinstance(_lp, (list, tuple)):
            # Several port filters in the captured rule:
            # emit them all as an array, so the restore
            # recreates every filter, not only the first.
            _lp_items = []
            for _one in _lp:
                if isinstance(_one, int) or (isinstance(_one, str)
                                             and _one.isdigit()):
                    _lp_items.append(str(_one))
                elif isinstance(_one, str) and _one:
                    _lp_items.append(
                        "'" + _one.replace("'", "''") + "'")
            if _lp_items:
                _lp_ps = (" -LocalPort @("
                          + ",".join(_lp_items) + ")")
        elif isinstance(_lp, int) or (isinstance(_lp, str)
                                    and _lp.isdigit()):
            _lp_ps = f" -LocalPort {_lp}"
        elif isinstance(_lp, str) and _lp:
            # A range/list port kept as a raw string by
            # parse_firewall_rule: emit it quoted, so the
            # restore keeps the same ports, not Any.
            _lp_ps = (" -LocalPort '"
                      + _lp.replace("'", "''") + "'")
        _prof_ps = ""
        _prof = restore_fw.get("profile")
        if isinstance(_prof, (list, tuple)):
            _prof = ",".join(str(x) for x in _prof)
        if _prof:
            if "," in str(_prof):
                _prof_ps = " -Profile @(" + ",".join(
                    "'" + part.strip().replace("'", "''") + "'"
                    for part in str(_prof).split(",")
                    if part.strip()) + ")"
            else:
                _prof_ps = (" -Profile '"
                            + str(_prof).replace("'", "''") + "'")
        _loc_ps = ""
        _loc = restore_fw.get("local")
        if isinstance(_loc, (list, tuple)):
            _loc = ",".join(str(x) for x in _loc)
        if _loc:
            if "," in str(_loc):
                _loc_ps = " -LocalAddress @(" + ",".join(
                    "'" + part.strip().replace("'", "''") + "'"
                    for part in str(_loc).split(",")
                    if part.strip()) + ")"
            else:
                _loc_ps = (" -LocalAddress '"
                           + str(_loc).replace("'", "''") + "'")
        # Round 22: token re-check immediately before the
        # firewall-recreation stage.
        lines += _token_check
        _pairs = restore_fw.get("pairs") or []
        if restore_fw_by_name:
            # Round 22: per-name restore - each pair is
            # recreated under the SAME rule name it was
            # captured from (a gapped set existing only as
            # -3 is recreated as -3, not renumbered to the
            # base name). Round 23: rule-level fields come
            # from EACH pair's own source name's capture
            # (per-name, not the merged capture); the pairs
            # are per-name too.
            def _bn_proto_ps(_pp):
                if _pp is None:
                    return ""
                _tk = _proto_tokens(str(_pp).strip())
                return ("" if _tk is None
                        else f" -Protocol {_tk[1]}")

            def _bn_port_ps(_po):
                if _po is None:
                    return ""
                if isinstance(_po, int) or (isinstance(_po, str)
                                            and _po.isdigit()):
                    return f" -LocalPort {_po}"
                return (" -LocalPort '"
                        + str(_po).replace("'", "''") + "'")
            # Round 23: per-PAIR emission - one rule per
            # (protocol, port) pair, never parallel arrays
            # (parallel arrays recreate the cross product
            # and shift pairings when a protocol is
            # Any/256/None or a port is None). The first
            # pair of each captured name keeps that name;
            # further pairs take the next FREE names from
            # fw_rule_names() in order (names not used as
            # any captured name's first-pair name). Every
            # rule uses ITS source name's own captured
            # rule-level fields, not the merged capture's.
            def _bn_fields_ps(_rule):
                _d_map = {"inbound": "Inbound",
                          "outbound": "Outbound"}
                _d_raw = str(_rule.get("direction")
                             or "Inbound").strip().lower()
                if _d_raw not in _d_map:
                    raise ValueError(
                        "firewall direction not allowed: "
                        f"{_d_raw!r}")
                _a_map = {"allow": "Allow", "block": "Block"}
                _a_raw = str(_rule.get("action")
                             or "Allow").strip().lower()
                if _a_raw not in _a_map:
                    raise ValueError(
                        "firewall action not allowed: "
                        f"{_a_raw!r}")
                _e_ps = ""
                if "enabled" in _rule:
                    _e_ps = (" -Enabled "
                             + ("True" if _rule.get("enabled")
                                else "False"))
                _r_v = _rule.get("remote") or "LocalSubnet"
                _r = (",".join(str(x) for x in _r_v)
                      if isinstance(_r_v, (list, tuple))
                      else str(_r_v))
                if "," in _r:
                    _r_ps = "@(" + ",".join(
                        "'" + part.strip().replace(
                            "'", "''") + "'"
                        for part in _r.split(",")
                        if part.strip()) + ")"
                else:
                    _r_ps = "'" + _r.replace("'", "''") + "'"
                _p_ps = ""
                _p = _rule.get("profile")
                if isinstance(_p, (list, tuple)):
                    _p = ",".join(str(x) for x in _p)
                if _p:
                    if "," in str(_p):
                        _p_ps = " -Profile @(" + ",".join(
                            "'" + part.strip().replace(
                                "'", "''") + "'"
                            for part in str(_p).split(",")
                            if part.strip()) + ")"
                    else:
                        _p_ps = (" -Profile '"
                                 + str(_p).replace("'", "''")
                                 + "'")
                _l_ps = ""
                _l = _rule.get("local")
                if isinstance(_l, (list, tuple)):
                    _l = ",".join(str(x) for x in _l)
                if _l:
                    if "," in str(_l):
                        _l_ps = " -LocalAddress @(" + ",".join(
                            "'" + part.strip().replace(
                                "'", "''") + "'"
                            for part in str(_l).split(",")
                            if part.strip()) + ")"
                    else:
                        _l_ps = (" -LocalAddress '"
                                 + str(_l).replace("'", "''")
                                 + "'")
                return (_d_map[_d_raw], _a_map[_a_raw], _e_ps,
                        _p_ps, _l_ps, _r_ps)
            _bn_reserved = set()
            _bn_all_pairs = {}
            for _bn_nm, _bn_rule in restore_fw_by_name.items():
                if not _bn_rule:
                    continue
                _ps = _bn_rule.get("pairs") or []
                if not _ps and (
                        _bn_rule.get("protocol") is not None
                        or _bn_rule.get("localport") is not None):
                    _ps = [(_bn_rule.get("protocol"),
                            _bn_rule.get("localport"))]
                if not _ps:
                    # Round 24: the emission loop below
                    # synthesises one (None, None) pair for
                    # a zero-pair entry, so a rule IS
                    # emitted under this name: reserve the
                    # name (exclude it from the borrow pool)
                    # or a borrowed pair could be emitted
                    # under the same name (duplicate -Name).
                    _ps = [(None, None)]
                _bn_all_pairs[_bn_nm] = list(_ps)
                _bn_reserved.add(_bn_nm)
            _bn_free = [_n for _n in fw_rule_names()
                        if _n not in _bn_reserved]
            _bn_free_i = 0
            for _bn_nm, _bn_rule in restore_fw_by_name.items():
                if not _bn_rule:
                    continue
                (_bn_dir, _bn_act, _bn_en, _bn_prof,
                 _bn_loc, _bn_rem) = _bn_fields_ps(_bn_rule)
                _bn_pairs = _bn_all_pairs.get(_bn_nm) or []
                if not _bn_pairs:
                    _bn_pairs = [(None, None)]
                for _bn_idx, (_pp, _po) in enumerate(_bn_pairs):
                    if _bn_idx == 0:
                        _bn_use = _bn_nm
                    else:
                        _bn_use = _bn_free[_bn_free_i]
                        _bn_free_i += 1
                    _bn_name_ps = str(_bn_use).replace(
                        "'", "''")
                    lines.append(
                        "try { New-NetFirewallRule -Name '"
                        + _bn_name_ps + "' "
                        f"-DisplayName '{FIREWALL_RULE_NAME}' "
                        f"-Direction '{_bn_dir}'"
                        f"{_bn_proto_ps(_pp)}{_bn_port_ps(_po)} "
                        f"-Action '{_bn_act}'{_bn_en}"
                        f"{_bn_prof}{_bn_loc} "
                        f"-RemoteAddress {_bn_rem} }} "
                        "catch { $fail = 1 }")
        elif len(_pairs) > 1:
            # Multi-filter restore: recreate the captured
            # (protocol, port) PAIRS exactly - one rule per
            # pair (first under the fixed Name, further
            # pairs under Name-2, Name-3, ...), with the
            # rule-level fields applied to each. Parallel
            # protocol/port arrays would widen the rule to
            # the cross product of the two lists.
            def _pair_proto_ps(_pp):
                if _pp is None:
                    return ""
                _tk = _proto_tokens(str(_pp).strip())
                return ("" if _tk is None
                        else f" -Protocol {_tk[1]}")

            def _pair_port_ps(_po):
                if _po is None:
                    return ""
                if isinstance(_po, int) or (isinstance(_po, str)
                                            and _po.isdigit()):
                    return f" -LocalPort {_po}"
                return (" -LocalPort '"
                        + str(_po).replace("'", "''") + "'")
            for _pi, (_pp, _po) in enumerate(_pairs):
                _nm = (FW_RULE_ID if _pi == 0
                       else f"{FW_RULE_ID}-{_pi + 1}")
                lines.append(
                    "try { New-NetFirewallRule -Name '"
                    + _nm + "' "
                    f"-DisplayName '{FIREWALL_RULE_NAME}' "
                    f"-Direction '{_dir}'"
                    f"{_pair_proto_ps(_pp)}{_pair_port_ps(_po)} "
                    f"-Action '{_act}'{_en_ps}{_prof_ps}{_loc_ps} "
                    f"-RemoteAddress {_rem_ps} }} "
                    "catch { $fail = 1 }")
        elif len(_toks) > 1:
            # Round 28: several protocols but at most
            # one pair (a capture shape parse can
            # produce when Protocol lines precede their
            # LocalPort line). The parallel-array form
            # (-Protocol @('TCP','UDP')) is invalid -
            # New-NetFirewallRule -Protocol is
            # single-valued - so the recreation threw
            # after the old rules were already deleted.
            # Emit one rule per protocol sharing the
            # single port spec, like the multi-pair
            # branch shares the fields; a multi-valued
            # port list as well would make the pairing
            # unknowable, so generation fails instead.
            if isinstance(_lp, (list, tuple)) \
                    and len(_lp) > 1:
                raise ValueError(
                    "firewall prior rule has multiple "
                    "protocols and ports but no pair "
                    "information")
            for _pi, _tk in enumerate(_toks):
                _nm = (FW_RULE_ID if _pi == 0
                       else f"{FW_RULE_ID}-{_pi + 1}")
                lines.append(
                    "try { New-NetFirewallRule -Name '"
                    + _nm + "' "
                    f"-DisplayName '{FIREWALL_RULE_NAME}' "
                    f"-Direction '{_dir}' -Protocol {_tk[1]}"
                    f"{_lp_ps} "
                    f"-Action '{_act}'{_en_ps}{_prof_ps}"
                    f"{_loc_ps} "
                    f"-RemoteAddress {_rem_ps} }} "
                    "catch { $fail = 1 }")
        else:
            lines.append(
                "try { New-NetFirewallRule -Name '"
                + FW_RULE_ID + "' "
                f"-DisplayName '{FIREWALL_RULE_NAME}' "
                f"-Direction '{_dir}'{_proto_ps}{_lp_ps} "
                f"-Action '{_act}'{_en_ps}{_prof_ps}{_loc_ps} "
                f"-RemoteAddress {_rem_ps} }} catch {{ $fail = 1 }}")
    elif restore_fw is not None:
        # Round 22: token re-check before this recreation.
        lines += _token_check
        lines.append(
            "try { New-NetFirewallRule -Name '" + FW_RULE_ID + "' "
            f"-DisplayName '{FIREWALL_RULE_NAME}' "
            f"-Direction Inbound -Protocol TCP "
            f"-LocalPort {restore_fw} "
            f"-Action Allow -RemoteAddress LocalSubnet }} "
            "catch { $fail = 1 }")
    # Round 22: token re-check immediately before the
    # portproxy restore adds.
    lines += _token_check
    for l_ip, c_ip, c_port in restore:
        if ":" in str(l_ip) or ":" in str(c_ip):
            # An IPv6 entry cannot go back through a v4tov4
            # add (netsh rejects it and would fail the whole
            # rollback): skip it without setting $fail.
            continue
        _lq = str(l_ip).replace("'", "''")
        _cq = str(c_ip).replace("'", "''")
        lines.append(
            f"netsh interface portproxy delete v4tov4 "
            f"listenport={PROXY_PORT} listenaddress='{_lq}' "
            f"| Out-Null")
        lines.append(
            f"netsh interface portproxy add v4tov4 "
            f"listenport={PROXY_PORT} listenaddress='{_lq}' "
            f"connectport={c_port} connectaddress='{_cq}' "
            f"| Out-Null")
        lines.append("if ($LASTEXITCODE -ne 0) { $fail = 1 }")
    if stop_iphlpsvc:
        # Round 22: token re-check immediately before the
        # IP Helper stop.
        lines += _token_check
        # The setup started IP Helper only because it was
        # not running before; a rollback returns it to that
        # state instead of leaving a service running that
        # the machine did not have running before.
        lines.append(
            "try { if ((Get-Service iphlpsvc).Status -eq "
            "'Running') { Stop-Service iphlpsvc "
            "-ErrorAction Stop } } catch { $fail = 1 }")
    # End verification for the initial deletes (see the
    # note at the top): $fail is set only when an entry is
    # ACTUALLY still present on a listen address this
    # cleanup was supposed to clear. Addresses a restore
    # entry legitimately put back are excluded.
    _restored_addrs = {str(_r[0]) for _r in (restore or ())}
    for _va in dict.fromkeys([listen_ip, "0.0.0.0"]):
        if _va in _restored_addrs:
            continue
        # Match ONLY the listen-address column (the first
        # whitespace-separated token of a show line): a
        # substring match over the whole output also hits a
        # restored prior entry whose CONNECT address equals
        # this run's listen address, false-failing a correct
        # cleanup. Only rows whose listen-PORT column (the
        # second token) is the proxy port count as residue:
        # an unrelated pre-existing forward on the same LAN
        # address at another port is not this cleanup's.
        _vaq = str(_va).replace("'", "''")
        lines.append(
            "if ((netsh interface portproxy show v4tov4 | "
            "ForEach-Object { $t = ($_.Trim() -split '\\s+'); "
            "if ($t.Count -ge 2 -and $t[1] -eq '8080') "
            "{ $t[0] } }) "
            f"-contains '{_vaq}') {{ $fail = 1 }}")
    # Round 23: token re-check immediately before the
    # result-file write - the script's final mutation.
    lines += _token_check
    lines.append(
        "Set-Content -Path '"
        + str(DATA_DIR / "proxy-cleanup-result.txt").replace(
            "'", "''")
        + "' -Value $(if ($fail -eq 0) { 'ok run-token-__RUN_TOKEN_ID__' } else { 'fail run-token-__RUN_TOKEN_ID__' })")
    lines.append("exit $fail")
    lines.append("")
    return "\n".join(lines)


def wsl_env_with(extra) -> dict:
    """Process environment for wsl.exe with `extra` added.

    Windows environment variables reach the distro only when
    their names are listed in WSLENV, so every extra key is
    added to WSLENV as well. Pure; smoke-tested.
    """
    import os as _os
    env = dict(_os.environ)
    if extra:
        env.update(extra)
        names = [n for n in (env.get("WSLENV") or "").split(":") if n]
        _bases = {n.split("/")[0] for n in names}
        for key in extra:
            if key not in _bases:
                names.append(key)
                _bases.add(key)
        env["WSLENV"] = ":".join(names)
    return env


def parse_sideload_ok(text: str) -> bool:
    """adb sideload reports its result in the output text
    ("Total xfer: 1.00x"); the exit code alone can stay 0 for a
    transfer the device refused. A truncated transfer prints a
    ratio below 1.00x with the same exit code, so when a ratio
    is printed it must be (nearly) complete. Pure; smoke-tested."""
    t = text or ""
    m = re.search(r"Total xfer:\s*([0-9]+(?:\.[0-9]+)?)x", t)
    if m:
        try:
            return float(m.group(1)) >= 0.99
        except ValueError:
            return False
    # No parseable ratio: the line is malformed, and a
    # malformed result line is not a successful transfer.
    return False


def parse_adb_device_states(text: str):
    """(serial, state) pairs from `adb devices` output.

    The header line and blank lines are skipped; a device
    line is "<serial>\\t<state>". Pure; smoke-tested."""
    out = []
    _states = {"device", "sideload", "offline", "unauthorized",
               "recovery", "bootloader", "host", "rescue",
               "authorizing"}
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] != "List" \
                and parts[1] in _states:
            out.append((parts[0], parts[1]))
    return out


def parse_install_ok(text: str) -> bool:
    """adb install reports "Success" / "Failure [...]" in its
    output; the exit code alone is not the result.
    Pure; smoke-tested."""
    text = text or ""
    return "Success" in text and "Failure" not in text


def parse_adb_root_id(text: str) -> bool:
    """True when `adb shell id` output shows the shell
    running as root: a line whose first token is uid=0
    (toybox id prints "uid=0(root) gid=0(root) ...").
    A non-root adbd answers the same command with
    uid=2000(shell), so this is the verdict get-state
    cannot give. Pure; smoke-tested."""
    for line in (text or "").splitlines():
        parts = line.split()
        if parts and (parts[0] == "uid=0"
                      or parts[0].startswith("uid=0(")):
            return True
    return False


def bash_dq_escape(path: str) -> str:
    """Escape a path for embedding in a double-quoted bash
    string: inside double quotes, $, `, " and backslash are
    still special. Pure; smoke-tested."""
    return (path.replace("\\", "\\\\").replace('"', '\\"')
            .replace("$", "\\$").replace("`", "\\`"))


def firewall_rule_ok(text: str) -> bool:
    """The Enabled property of the firewall rule, printed by
    PowerShell: any "True" line means the rule exists and is
    enabled. Pure; smoke-tested."""
    return any(line.strip() == "True"
               for line in (text or "").splitlines())


def firewall_full_ok(text: str) -> bool:
    """True when a fixed-name rule dump shows the whole rule
    the setup creates: Enabled=True, Direction=Inbound,
    Action=Allow and the address filter on LocalSubnet.

    Accepts both the 'Key=Value' capture form and the
    'Key : Value' list form. Evaluated per object in the
    dump: at least one object must satisfy EVERY condition,
    and its RemoteAddress must be exactly "LocalSubnet" (a
    single value - "LocalSubnet,Any" is broader than the
    rule the setup creates and does not pass). A repeated
    key inside a block starts a new object, so two objects
    printed back to back cannot merge their fields into
    one passing record. Pure; smoke-tested."""
    _evaluated = {"enabled", "direction", "action",
                  "remoteaddress"}
    def _passes(fields):
        return (fields.get("enabled", "").lower() == "true"
                and fields.get("direction", "").lower()
                == "inbound"
                and fields.get("action", "").lower() == "allow"
                and fields.get("remoteaddress", "").replace(
                    " ", "").lower() == "localsubnet")
    for block in re.split(r"\n\s*\n|\n-{3,}\s*\n",
                          text or ""):
        fields = {}
        for line in block.splitlines():
            if "=" in line:
                name, _, val = line.partition("=")
            elif ":" in line:
                name, _, val = line.partition(":")
            else:
                continue
            key = name.strip().lower()
            if key not in _evaluated:
                # Unrelated keys are ignored entirely: a
                # repeated DisplayName (or any other field)
                # must not discard the fields accumulated
                # for the object being evaluated.
                continue
            if key in fields:
                if _passes(fields):
                    return True
                fields = {}
            fields[key] = val.strip()
        if _passes(fields):
            return True
    return False


def ps_dq_escape(text: str) -> str:
    """Escape `text` for interpolation into a DOUBLE-quoted
    PowerShell string: backtick first (it is PowerShell's
    escape character), then $, then the double quote itself.
    An apostrophe needs no escaping in that context ('' is
    two literal apostrophes there, not an escape). Pure;
    smoke-tested."""
    return (str(text).replace("`", "``")
            .replace("$", "`$")
            .replace('"', '`' + '"'))


def proxy_setup_verified(show_text: str, wsl_ip: str,
                         listen_ip: str = "0.0.0.0",
                         port: int = PROXY_PORT) -> bool:
    """True when `netsh interface portproxy show v4tov4` output
    contains a rule forwarding <listen_ip>:<port> to the WSL IP.

    The elevated setup script cannot report its own result back
    (the GUI only sees the launcher's exit code), so the setup is
    judged by reading the resulting state. Pure; smoke-tested.
    """
    for line in (show_text or "").splitlines():
        parts = line.split()
        # A rule listening on 0.0.0.0 forwards on EVERY
        # interface, so it satisfies the portproxy part of
        # the verification for any current listen address
        # (the behaviour VERIFY.md documents for build
        # 20270102-0202); any other listen address must
        # match exactly.
        if len(parts) >= 4 and (parts[0] == listen_ip
                                or parts[0] == "0.0.0.0") \
                and parts[1] == str(port) \
                and parts[2] == wsl_ip and parts[3] == str(port):
            return True
    return False


def parse_portproxy_entries(show_text: str, port: int = PROXY_PORT):
    """(listen, connect, connect port) triples from `netsh
    interface portproxy show v4tov4` output for one listen
    port. Pure; smoke-tested."""
    out = []
    for line in (show_text or "").splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[1] == str(port) \
                and all(c in "0123456789" for c in parts[3]):
            # The connect address may be a machine name, not
            # only an IPv4 address: netsh accepts both, and
            # dropping a name entry here would lose it on
            # rollback (the setup deletes by listen address).
            out.append((parts[0], parts[2], parts[3]))
    return out


def firewall_bundle_cmd():
    """One PowerShell invocation carrying all four
    firewall read-back queries (rule Enabled, port
    filter, full Key=Value dump, suffixed names), each
    under its own ##FW_*## section marker.

    The four queries used to run as four separate
    powershell processes per verification attempt, each
    paying the PowerShell + NetSecurity startup cost; on
    the user's machine they timed out one after another
    inside the shrinking per-attempt budget (the
    2027-01-03 serve failure: "capture firewall timed
    out" after a 1-second allotment). The bundle pays
    the startup once per attempt, and the capture that
    runs it gets FW_CAPTURE_TIMEOUT_S of its own, never
    shrunk by the remaining verification budget.

    The command ends with exit 0: a COMPLETED bundle
    always reports rc 0 and is judged by its section
    contents. PowerShell's process exit code is poisoned
    by not-found error records - querying rule names
    that do not exist (the normal state for the suffixed
    names) exits 1 with empty output - so an exit code
    must never decide a section's verdict; the parsers
    read the sections. A genuinely broken NetSecurity
    leaves the sections empty, which the parsers read as
    not-ok, so the verdict still fails. Pure;
    smoke-tested."""
    names = ",".join("'" + _nm + "'"
                     for _nm in fw_rule_names()[1:])
    script = (
        "'##FW_RULE##'; "
        "Get-NetFirewallRule -Name '" + FW_RULE_ID
        + "' -ErrorAction SilentlyContinue"
        " | Select-Object -ExpandProperty Enabled; "
        "'##FW_PORT##'; "
        "Get-NetFirewallRule -Name '" + FW_RULE_ID
        + "' -ErrorAction SilentlyContinue"
        " | Get-NetFirewallPortFilter"
        " | Select-Object Protocol, LocalPort; "
        "'##FW_FULL##'; "
        "Get-NetFirewallRule -Name '" + FW_RULE_ID
        + "' -ErrorAction SilentlyContinue"
        " | ForEach-Object { "
        "'Direction=' + $_.Direction; "
        "'Action=' + $_.Action; "
        "'Enabled=' + $_.Enabled; "
        "$_ | Get-NetFirewallAddressFilter "
        "| ForEach-Object { "
        "'RemoteAddress=' + "
        "($_.RemoteAddress -join ',') } }; "
        "'##FW_SUFFIX##'; "
        "Get-NetFirewallRule -Name " + names
        + " -ErrorAction SilentlyContinue"
        " | Select-Object -ExpandProperty Name; "
        "exit 0")
    return ["powershell", "-NoProfile", "-Command", script]


_FW_SECTION_KEYS = (
    ("##FW_RULE##", "firewall"),
    ("##FW_PORT##", "firewall_port"),
    ("##FW_FULL##", "firewall_full"),
    ("##FW_SUFFIX##", "firewall_suffix"))


def split_firewall_bundle(out):
    """Split a firewall_bundle_cmd capture into its four
    sections, keyed by the capture names the verification
    loops use ("firewall", "firewall_port",
    "firewall_full", "firewall_suffix"). Each section's
    text is in exactly the shape the matching reader
    already takes (firewall_rule_ok / firewall_port_ok /
    firewall_full_ok / the suffix emptiness check). Text
    before the first marker is discarded; a missing
    marker leaves its section empty, which every reader
    takes as not-ok. Pure; smoke-tested."""
    sections = {name: [] for _m, name in _FW_SECTION_KEYS}
    current = None
    for line in (out or "").splitlines():
        marker = line.strip()
        hit = None
        for m, name in _FW_SECTION_KEYS:
            if marker == m:
                hit = name
                break
        if hit is not None:
            current = hit
            continue
        if current is not None:
            sections[current].append(line)
    return {name: "\n".join(lines)
            for name, lines in sections.items()}


def proxy_verify_cause(info):
    """Classify a serve pre-launch proxy verification
    failure for its dialog.

    `info` is the last completed attempt's sub-check
    record (built in _start_serve's worker) or None when
    no attempt completed. Returns (cause, found, cur):
    "address" when a forwarding rule exists but points
    at a different address than the current WSL one,
    "norule" when no rule for the port was found at all,
    "listen" when the rule's connect side is current but
    it listens on another address; otherwise the first
    failing sub-check in verdict order: "ip", "capture",
    "firewall", "firewall_port", "firewall_full",
    "firewall_suffix", "listener". Pure; smoke-tested.
    """
    if not info:
        return ("capture", "", "")
    if info.get("elevate_rc") is not None:
        return ("elevate_rc", str(info["elevate_rc"]), "")
    if info.get("timeout"):
        return ("timeout", info["timeout"], "")
    found = info.get("found_addr") or ""
    cur = info.get("cur_ip") or ""
    if not info.get("addr_ok"):
        if found and found != cur:
            return ("address", found, cur)
        if not found:
            return ("norule", found, cur)
        return ("listen", info.get("found_listen") or "",
                info.get("listen_ip") or "")
    if not info.get("ip_ok"):
        return ("ip", found, cur)
    if not info.get("rc_ok"):
        return ("capture", found, cur)
    if not info.get("fw_ok"):
        return ("firewall", found, cur)
    if not info.get("port_ok"):
        return ("firewall_port", found, cur)
    if not info.get("full_ok"):
        return ("firewall_full", found, cur)
    if not info.get("suffix_ok"):
        return ("firewall_suffix", found, cur)
    if not info.get("listener_ok"):
        return ("listener", found, cur)
    return ("capture", found, cur)


def _fw_proto_token(value):
    """Normalise a firewall protocol token for comparison:
    the numeric form the port-filter dump can print (6) maps
    to TCP through the same mapping _fw_norm_value uses for
    the "protocol" key (6 -> tcp, 17 -> udp, 256 -> any);
    anything else is upper-cased unchanged. Pure."""
    s = str(value or "").strip()
    mapped = _fw_norm_value("protocol", s)
    return mapped[0].upper() if mapped else s.upper()


def firewall_port_ok(text: str, port: int = PROXY_PORT) -> bool:
    """True when a Get-NetFirewallPortFilter dump shows the
    expected protocol and local port for the rule.

    Substring matching is not enough ("8080" also matches a
    remote-port field or 80800), so the dump is read field by
    field, in both the table form Select-Object prints and
    the list form. Pure; smoke-tested."""
    # The protocol and the port must belong to the SAME
    # filter object: aggregating them across objects passes
    # when one filter is TCP on another port and a second
    # filter is UDP on ours. A repeated Protocol starts a
    # new object within a block (the round-7 discipline),
    # exactly as blank lines / dashed rules separate blocks.
    for block in re.split(r"\n\s*\n|\n-{3,}\s*\n",
                          text or ""):
        proto = None
        port_ok = False
        seen_proto = False

        def _obj_passes(_proto=proto, _port_ok=port_ok):
            return _proto == "TCP" and _port_ok
        for line in block.splitlines():
            toks = line.split()
            if len(toks) == 2 and _fw_proto_token(toks[0]) == "TCP" \
                    and toks[1] == str(port):
                return True
            if ":" in line:
                name, _, val = line.partition(":")
                name = name.strip().lower()
                val = val.strip()
                if name == "protocol":
                    if seen_proto:
                        if _obj_passes(proto, port_ok):
                            return True
                        proto, port_ok = None, False
                    else:
                        # A LocalPort seen BEFORE this
                        # block's first Protocol belongs to
                        # a prior (protocol-less) object:
                        # flush it, so it can never satisfy
                        # this object's protocol check.
                        port_ok = False
                    seen_proto = True
                    proto = _fw_proto_token(val)
                if name == "localport" and val == str(port):
                    port_ok = True
        if _obj_passes(proto, port_ok):
            return True
    return False


def parse_firewall_port(text: str):
    """The LocalPort of the TCP filter in a
    Get-NetFirewallPortFilter dump, or None.

    Used to capture a pre-existing rule under our fixed
    Name before the setup replaces it, so a rollback can
    put that rule back. Per-object, like firewall_port_ok:
    a repeated Protocol starts a new object, and only an
    object whose protocol is TCP contributes its port as
    the TCP port (another object's port is the fallback
    only, as before). Pure; smoke-tested.
    """
    fallback = None
    for block in re.split(r"\n\s*\n|\n-{3,}\s*\n",
                          text or ""):
        proto_tcp = False
        lport = None
        seen_proto = False
        objects = []
        for line in block.splitlines():
            toks = line.split()
            if len(toks) == 2 and _fw_proto_token(toks[0]) == "TCP":
                try:
                    return int(toks[1])
                except ValueError:
                    pass
            if ":" in line:
                name, _, val = line.partition(":")
                name = name.strip().lower()
                val = val.strip()
                if name == "protocol":
                    if seen_proto:
                        objects.append((proto_tcp, lport))
                        proto_tcp, lport = False, None
                    else:
                        # A LocalPort seen BEFORE this
                        # block's first Protocol belongs to
                        # a prior (protocol-less) object:
                        # flush it instead of attributing
                        # it to the protocol that follows.
                        lport = None
                    seen_proto = True
                    proto_tcp = _fw_proto_token(val) == "TCP"
                if name == "localport":
                    try:
                        lport = int(val)
                    except ValueError:
                        pass
        objects.append((proto_tcp, lport))
        for _tcp, _lp in objects:
            if _lp is not None:
                if _tcp:
                    return _lp
                if fallback is None:
                    fallback = _lp
    return fallback


def _listener_wildcards(listen_ip):
    """Addresses that count as 'listening on listen_ip':
    the address itself and its family's wildcard. The IPv6
    wildcard "::" never matches an IPv4 listen address (a
    v6-only listener does not serve IPv4 Portal traffic),
    and "0.0.0.0" matches any IPv4 listen address."""
    if listen_ip is None:
        return ()
    if ":" in str(listen_ip):
        return (listen_ip, "::")
    return (listen_ip, "0.0.0.0")


def _listener_list_passes(addr, lport, states, port,
                          listen_ip) -> bool:
    """Judge ONE list-form listener object on its own fields:
    its LocalPort must be the proxy port, it must be in
    Listen state (or carry no state), and when the caller
    knows the address the forward binds, the listener must
    be on it (or the wildcard) - a loopback-only listener
    does not serve the Portal."""
    if lport != str(port):
        return False
    if states and "listen" not in states:
        return False
    if listen_ip is None:
        return True
    return addr is not None and addr in \
        _listener_wildcards(listen_ip)


def listener_ok(text: str, port: int = PROXY_PORT,
                listen_ip: str = None) -> bool:
    """True when a Get-NetTCPConnection dump shows something
    listening on the proxy port (the IP Helper service owns
    the portproxy listener).

    The port must appear as the LocalPort field of a row, not
    as a substring of some other number, and when the caller
    knows the address the forward binds, the listener must
    be on that address (or on the all-addresses wildcard): a
    loopback-only listener does not serve the Portal. Pure;
    smoke-tested."""
    _non_listen = {"established", "bound", "closewait",
                   "timewait", "synsent", "synreceived",
                   "finwait1", "finwait2", "closing", "lastack"}
    for block in re.split(r"\n\s*\n", text or ""):
        # Evaluated per LINE within the block: a block passes
        # when ANY line in it is a matching Listen row; the
        # non-Listen lines no longer poison the whole block.
        addr = None
        lport = None
        _states = []
        _seen = set()
        for line in block.splitlines():
            if any(tok.strip(" :").lower() in _non_listen
                   for tok in re.split(r"\s+", line)):
                _states.append("nonlisten")
                continue  # this line only, not the block
            toks = line.split()
            if len(toks) >= 2 and toks[1] == str(port) \
                    and (valid_ipv4(toks[0]) or toks[0] == "::"
                         or ":" in toks[0]):
                if listen_ip is None or toks[0] in \
                        _listener_wildcards(listen_ip):
                    return True
            if ":" in line:
                name, _, val = line.partition(":")
                name = name.strip().lower()
                val = val.strip()
                if name in ("localaddress", "localport",
                            "state"):
                    if name in _seen:
                        # A repeated key starts a NEW
                        # object: judge the object built so
                        # far on its own fields, then start
                        # the next one - two listeners printed
                        # back to back must not merge (an
                        # address from one with the port of
                        # the other is not a listener).
                        if _listener_list_passes(
                                addr, lport, _states, port,
                                listen_ip):
                            return True
                        addr = None
                        lport = None
                        _states = []
                        _seen = set()
                    _seen.add(name)
                    if name == "localaddress":
                        addr = val
                    elif name == "localport":
                        lport = val
                    else:
                        _states.append(val.lower())
        if _listener_list_passes(addr, lport, _states, port,
                                 listen_ip):
            return True
    return False


def parse_serve_log(text: str, purpose: str = "update") -> str:
    """Decide the Portal's update state from qhen_serve log text.

    Returns "allow600" when the log shows the 6.0.0 PUP being allowed
    (the Portal was below 6.0.0 and the update was served), "blocked"
    when a newer PUP was blocked (the Portal is already on 6.0.0 or
    later), "shell_ok" when the root step's success line is present,
    and "none" otherwise. Pure; smoke-tested.
    """
    t = text or ""
    # Only the latest serve session counts: the log file is
    # truncated when serve-proxy.sh starts, and it writes a
    # SERVE_SESSION marker first, so anything before the last
    # marker belongs to an earlier run (an old SHELL_OK must
    # not pass a Portal that has not rooted this time).
    # Round 32: the scan is anchored to lines STARTING with
    # the marker, as in parse_serve_snapshot (round 31) - a
    # later log line merely mentioning the string (e.g.
    # "see SERVE_SESSION page") must not discard this
    # session's verdict lines.
    marker = -1
    _off = 0
    for _ln in t.splitlines(keepends=True):
        if _ln.startswith("SERVE_SESSION"):
            marker = _off
        _off += len(_ln)
    if marker >= 0:
        t = t[marker:]
    pup = None
    allow_at = t.rfind("Allowing PUP targeting firmware 6.0.0")
    blocked_at = t.rfind("Blocked PUP")
    if allow_at >= 0 or blocked_at >= 0:
        pup = "allow600" if allow_at > blocked_at else "blocked"
    shell = "SHELL_OK" in t
    if purpose == "shell":
        if shell:
            return "shell_ok"
        return pup or "none"
    if pup:
        return pup
    if shell:
        return "shell_ok"
    return "none"


# Round 20: the serve-start pre-launch snapshot distinguishes
# "the serve log does not exist yet" from "the log exists but
# could not be read". The log is created only by
# serve-proxy.sh at launch, so on a first-ever run a plain
# `cat` exits 1 forever and no snapshot could ever be taken.
# The snapshot command therefore reports existence explicitly:
# it echoes exactly one of these two marker lines FIRST, then
# (when present) the log contents. A missing file is a valid
# epoch-0 snapshot; a present-but-unreadable file, a failed
# capture, or output in any other form is not a snapshot.
SERVE_SNAP_PRESENT = "__QHEN_SERVE_LOG_PRESENT__"
SERVE_SNAP_MISSING = "__QHEN_SERVE_LOG_MISSING__"


def serve_snapshot_cmd() -> str:
    """bash -c text for the serve-log snapshot capture.

    Pure; smoke-tested."""
    return (f"if [ -f {SERVE_LOG_WSL} ]; then "
            f"echo {SERVE_SNAP_PRESENT}; cat {SERVE_LOG_WSL}; "
            f"else echo {SERVE_SNAP_MISSING}; fi")


def parse_serve_snapshot(rc, text):
    """Classify one serve_snapshot_cmd() capture.

    Returns the log's last SERVE_SESSION epoch (0 when the log
    is missing, or present with no marker), or None when the
    capture is not a trustworthy snapshot: non-zero exit, or
    output whose first line is neither snapshot marker (a
    present log whose contents could not be read, garbled
    output, WSL not answering). Pure; smoke-tested."""
    if rc != 0:
        return None
    lines = (text or "").splitlines()
    first = lines[0].strip() if lines else ""
    if first == SERVE_SNAP_MISSING:
        return 0
    if first != SERVE_SNAP_PRESENT:
        return None
    t = text or ""
    epoch = 0
    # Round 31: only a line that STARTS with the
    # marker counts - a later log line merely
    # mentioning the string (e.g. "see SERVE_SESSION
    # page") used to reset the epoch to 0 through the
    # rfind-anywhere scan.
    for _ln in t.splitlines():
        if _ln.startswith("SERVE_SESSION"):
            _toks = _ln.split()
            if len(_toks) >= 2 and _toks[1].isdigit():
                epoch = int(_toks[1])
    return epoch


def serve_log_tail(text: str, max_lines: int = 20) -> str:
    """The serve log's last lines, for the failure dialog.

    When the serve start wait expires, the log is where
    the session's own error text lives: qhen_serve's
    output is tee'd there, and serve-proxy.sh mirrors
    its early errors there as SERVE_EARLY_ERROR lines.
    Presenting the tail names the cause the generic
    guidance cannot. Trailing blank lines are dropped;
    "" for an empty log. The last SERVE_EARLY_ERROR
    line is always included - prepended when a
    still-running earlier server's newer lines pushed
    it out of the window. Pure; smoke-tested.
    """
    lines = (text or "").splitlines()
    while lines and not lines[-1].strip():
        lines.pop()
    tail = lines[-max_lines:]
    early = [ln for ln in lines
             if ln.startswith("SERVE_EARLY_ERROR")]
    if early and early[-1] not in tail:
        tail = [early[-1]] + tail
    return "\n".join(tail)


# ---- Command output decoding: one common path for every capture ----
# wsl.exe writes its output as UTF-16LE (no BOM): every ASCII
# character is followed by a NUL byte, and Japanese text read with
# the locale code page turns into the classic mojibake with "0"s
# sprinkled through it (the kana range U+30xx has 0x30 as its high
# byte, which the ANSI code page reads as the digit '0'). The Linux
# tools reached through wsl.exe and the bundled adb / esptool write
# UTF-8, and Windows builtins (PowerShell, netsh) write the ANSI
# code page (cp932 on Japanese Windows). No single fixed encoding
# reads them all, so every subprocess capture in this app takes
# BYTES and goes through decode_cmd_output().


def detect_cmd_encoding(data) -> str:
    """Best-guess encoding name for subprocess output bytes.

    Order: a BOM, then the NUL-byte pattern of UTF-16 (ASCII text
    puts NULs on every second byte), then strict UTF-8, else
    the ANSI code page (cp932). Pure; smoke-tested.
    (Since round 31 the BOM-less UTF-16LE Japanese signature
    is only a verdict for bytes that are not valid UTF-8 - see
    _bomless_japanese_le below - and a hold trigger inside
    iter_output_lines.)
    """
    if not data:
        return "utf-8"
    b = bytes(data)
    if b.startswith(codecs.BOM_UTF16_LE) or b.startswith(codecs.BOM_UTF16_BE):
        return "utf-16"
    if b.startswith(codecs.BOM_UTF8):
        return "utf-8-sig"
    sample = b[:8192]
    if b"\x00" in sample:
        odd_nul = sample[1::2].count(0)
        even_nul = sample[0::2].count(0)
        if odd_nul > even_nul:
            return "utf-16-le"
        if even_nul > odd_nul:
            return "utf-16-be"
        if odd_nul and odd_nul == even_nul:
            # Round 30: an exact parity tie (a text
            # made only of U+xx00 / U+00xx characters,
            # e.g. a lone U+0100 line) - prefer the
            # endianness whose decode contains a line
            # terminator: the terminator is a real
            # line end in one reading and an unrelated
            # CJK character in the other. This also
            # makes the whole-buffer path agree with
            # the streaming path's coherence decision
            # on such inputs.
            _le_t = sample.decode("utf-16-le", "replace")
            _be_t = sample.decode("utf-16-be", "replace")
            _le_hit = "\n" in _le_t or "\r" in _le_t
            _be_hit = "\n" in _be_t or "\r" in _be_t
            if _le_hit and not _be_hit:
                return "utf-16-le"
            if _be_hit and not _le_hit:
                return "utf-16-be"
    try:
        b.decode("utf-8")
        return "utf-8"
    except UnicodeDecodeError:
        pass
    # Round 31: the BOM-less UTF-16LE Japanese signature,
    # as a verdict only for bytes that are not valid
    # UTF-8. Plain ASCII tokens (the false-positive
    # family) are valid UTF-8 and returned above; a
    # genuine BOM-less Japanese text with kanji bytes
    # is not. (Pure-kana byte strings are valid UTF-8
    # too and are not decided here - inside
    # iter_output_lines they are held and decided by
    # the coherence test instead.)
    if _bomless_japanese_le(b) \
            and not _clean_cp932_reading(b):
        return "utf-16-le"
    return "cp932"


def _bomless_japanese_le(data) -> bool:
    """True when the bytes match the BOM-less UTF-16LE
    Japanese signature (no NUL bytes, even length >= 6,
    high bytes concentrated in the kana/kanji ranges,
    and the LE decode contains a kana or kanji
    character).

    Round 31: this pattern used to be an unconditional
    verdict inside detect_cmd_encoding, but it also
    matches plain ASCII lines (an even-length hex-like
    token such as "abc0ef" decodes to plausible CJK
    under it). detect_cmd_encoding now applies it
    only to bytes that are not valid UTF-8 (ASCII
    tokens are valid UTF-8; genuine Japanese text
    with kanji bytes is not), and iter_output_lines
    additionally uses it as a HOLD trigger: a line
    matching it is decided by the coherence test,
    which has the next line's evidence."""
    if not data:
        return False
    b = bytes(data)
    if b"\x00" in b or len(b) % 2 != 0 or len(b) < 6:
        return False
    high = b[1::2]
    ja_high = sum(1 for x in high
                  if x == 0x30 or x == 0xFF or 0x4E <= x <= 0x9F)
    if not high or ja_high / len(high) < 0.8:
        return False
    try:
        text = b.decode("utf-16-le")
    except UnicodeDecodeError:
        return False
    if any("\u3040" <= ch <= "\u30ff" for ch in text):
        return True
    # Round 35: kanji or halfwidth kana are evidence
    # too, but only for bytes that are not valid
    # UTF-8. A kanji-only line (common in tool
    # output) carries no fullwidth kana, and
    # without the signature such a line was never
    # held, so it was yielded as cp932 mojibake
    # and every following UTF-16LE line of the
    # stream garbled behind it. The UTF-8 gate
    # keeps plain ASCII out: paired ASCII bytes
    # land in the kanji ranges as well (the
    # round-31 false-positive family), and an
    # ASCII reconstruction must not read as
    # Japanese evidence.
    try:
        b.decode("utf-8")
        return False
    except UnicodeDecodeError:
        pass
    if any("\uac00" <= ch <= "\ud7a3" for ch in text):
        return False
    return any("\u4e00" <= ch <= "\u9fff"
               or "\uff66" <= ch <= "\uff9f"
               for ch in text)


def _clean_cp932_reading(data) -> bool:
    """True when the bytes read as clean cp932
    Japanese text: the strict decode succeeds, at
    least one fullwidth Japanese character is
    present, halfwidth kana are at most half the
    fullwidth count, and there is no control
    character besides tab/CR/LF.

    Round 33: genuine cp932 text can satisfy the
    BOM-less UTF-16LE signature above (its byte
    pairs land in the kana ranges at roughly one
    random line in a hundred), so the signature's
    verdict sites discount a clean cp932 reading.
    A genuine UTF-16LE line misread as cp932 yields
    ASCII fragments, halfwidth kana, or control
    characters - never a clean fullwidth text -
    except for short kana/kanji lines whose bytes
    pair up cleanly both ways; those stay with the
    signature (the stream coherence test decides
    them on the following bytes' evidence)."""
    if not data:
        return False
    try:
        text = bytes(data).decode("cp932")
    except Exception:  # noqa: BLE001
        return False
    # Round 35: the kana range starts at U+3000, so
    # Japanese punctuation (corner brackets, the
    # ideographic space and comma) counts as
    # fullwidth too - a punctuation-only line
    # otherwise reads as zero fullwidth characters
    # and the distrust in _pending_decision never
    # protects it.
    _full = sum(1 for ch in text
                if "\u3000" <= ch <= "\u30ff"
                or "\u4e00" <= ch <= "\u9fff"
                or "\uff00" <= ch <= "\uff5e")
    if not _full:
        return False
    if any(ord(ch) < 0x20 and ch not in "\t\r\n"
           for ch in text):
        return False
    # Round 38: the private-use characters cp932
    # assigns to the bytes 0xFD-0xFF (U+F8F1-
    # U+F8F3) are not clean either. Those bytes are
    # unassigned as single-byte characters, so
    # genuine cp932 text does not carry them - but
    # a UTF-16LE line misread as cp932 can produce
    # one beside genuine fullwidth characters (the
    # U+FF0A-led line whose misread is
    # '\uf8f3\u689d\u689d'), and the fullwidth /
    # halfwidth tests alone counted that as clean,
    # which discounted the signature and fired the
    # distrust in _pending_decision against a
    # genuine line. U+F8F0 (the byte 0xA0) is NOT
    # excluded: it is a mappable cp932 character
    # that genuine text (and the fuzz corpus)
    # carries.
    if any("\uf8f1" <= ch <= "\uf8f3" for ch in text):
        return False
    # Round 34: halfwidth kana no longer forfeits the
    # reading outright - genuine cp932 text uses it
    # (a stray \uff66-\uff9f character or two inside a
    # fullwidth sentence). A UTF-16LE line misread as
    # cp932 produces halfwidth singles at the rate
    # its low bytes hit 0xA1-0xDF, comparable to its
    # accidental fullwidth pairs; a genuine text's
    # halfwidth kana are a small minority. The
    # reading counts as clean when fullwidth
    # Japanese characters at least double the
    # halfwidth count.
    _half = sum(1 for ch in text
                if "\uff66" <= ch <= "\uff9f")
    return _half * 2 <= _full


def decode_cmd_output(data) -> str:
    """Decode subprocess output bytes to text. Never raises."""
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    b = bytes(data)
    if not b:
        return ""
    try:
        return b.decode(detect_cmd_encoding(b), "replace").replace("\x00", "")
    except Exception:  # noqa: BLE001
        return b.decode("utf-8", "replace").replace("\x00", "")


def run_capture(cmd, timeout=None, env=None, creationflags=0,
                merge_stderr=False):
    """Run a command to completion; return (returncode, out, err).

    Both streams are captured as bytes and decoded through
    decode_cmd_output() - the one common path - so wsl.exe's
    UTF-16LE, UTF-8 and the ANSI code page all read correctly.
    With merge_stderr, stderr is folded into stdout and err is "".
    Raises like subprocess.run does; callers handle it.
    Round 25 (A8): a non-positive timeout raises
    TimeoutExpired WITHOUT starting the process - the
    grace-skip sentinel of the budget helpers below.
    """
    if timeout is not None and timeout <= 0:
        raise subprocess.TimeoutExpired(cmd, timeout)
    proc = subprocess.Popen(
        cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE,
        env=env, creationflags=creationflags)
    _register_proc(proc)
    try:
        out_b, err_b = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        try:
            proc.kill()
            out_b, err_b = proc.communicate(timeout=10)
        except Exception:
            out_b, err_b = b"", b""
        raise subprocess.TimeoutExpired(cmd, timeout, output=out_b,
                                        stderr=err_b) from exc
    finally:
        # Round 17: unregister only when the process is
        # confirmed dead. When the post-kill communicate
        # raised, the kill may have failed and the process
        # may still be running: leave it registered (with
        # a log line) so _on_close's termination sweep
        # still sees it, instead of letting it escape.
        try:
            _dead = proc.poll() is not None
        except Exception:
            _dead = False
        if _dead:
            _unregister_proc(proc)
        else:
            print("run_capture: process not confirmed dead; "
                  "leaving it registered for the app-close "
                  f"sweep (pid={getattr(proc, 'pid', '?')})",
                  file=sys.stderr)
    return (proc.returncode, decode_cmd_output(out_b),
            decode_cmd_output(err_b))


def run_named_captures(capture_fn, specs, prior):
    """Run one verification attempt's named captures.

    capture_fn(cmd) returns (rc, out, err) and raises
    subprocess.TimeoutExpired on a timeout. specs is a
    list of (name, cmd); prior maps name -> (rc, out, err)
    from earlier attempts. A capture that times out keeps
    its prior result (or (None, "", "") when it never
    completed) and is recorded in the returned failures as
    (name, "timeout"); the remaining captures still run -
    one capture's timeout never wipes the others' results
    (the pre-fix loop reset every buffer, which is what
    made the 2027-01-03 proxy setup failures
    undiagnosable). Returns (results, failures). Pure
    with respect to the injected capture_fn; smoke-tested
    with a forced timeout.
    """
    results = dict(prior)
    failures = []
    for name, cmd in specs:
        try:
            results[name] = capture_fn(cmd)
        except subprocess.TimeoutExpired:
            failures.append((name, "timeout"))
            if name not in results:
                results[name] = (None, "", "")
    return results, failures


def proxy_setup_verify_info(last_attempt, wsl_ip, listen_ip):
    """The failure-dialog record for the proxy SETUP
    verification, built from the last attempt's preserved
    results (see run_named_captures): the same sub-check
    fields the serve pre-launch record carries, plus the
    last attempt's timed-out capture, if any. Pure;
    smoke-tested."""
    if not last_attempt:
        return None
    res, fails = last_attempt

    def _out(name):
        return (res.get(name) or (None, "", ""))[1] or ""

    def _rc(name):
        return (res.get(name) or (None, "", ""))[0]

    show = _out("portproxy")
    found = ""
    found_listen = ""
    ents = parse_portproxy_entries(show)
    for ent in ents:
        if ent[0] in (listen_ip, "0.0.0.0"):
            found_listen, found = ent[0], ent[1]
            break
    if not found and ents:
        found_listen, found = ents[0][0], ents[0][1]
    return {
        "ip_ok": True,
        "addr_ok": proxy_setup_verified(show, wsl_ip,
                                        listen_ip),
        "fw_ok": firewall_rule_ok(_out("firewall")),
        "port_ok": firewall_port_ok(_out("firewall_port")),
        "full_ok": firewall_full_ok(_out("firewall_full")),
        # Absence is a COMPLETED capture with empty
        # output, whatever its exit code: querying rule
        # names that do not exist exits 1 with empty
        # output on the user's Windows (the 2027-01-03
        # setup failure - twelve rc=1/empty attempts and
        # a correct setup rolled back over this check).
        # A capture that never completed has rc None and
        # does not count; a timed-out one is reported
        # through "timeout" before this field is read.
        "suffix_ok": (_rc("firewall_suffix") is not None
                      and not _out("firewall_suffix").strip()),
        "listener_ok": listener_ok(_out("listener"),
                                   listen_ip=listen_ip),
        "rc_ok": all(_rc(n) == 0 for n in
                     ("portproxy", "firewall", "firewall_port",
                      "listener", "firewall_full")),
        "found_addr": found, "found_listen": found_listen,
        "cur_ip": wsl_ip or "", "listen_ip": listen_ip,
        "timeout": fails[0][0] if fails else ""}


def iter_output_lines(stream):
    """Yield decoded text lines from a subprocess byte stream.

    Raw bytes are split on b"\\n" - safe for UTF-8 and the ANSI code
    page, where 0x0A never occurs inside a multi-byte character.
    The first line's bytes decide the encoding (see
    detect_cmd_encoding); a UTF-16 stream is then handed to an
    incremental decoder so no character is ever split, while other
    streams keep being decoded line by line (which also covers a
    stream that starts as UTF-8 tool output and later carries a
    UTF-16LE wsl.exe message). The reverse order is not covered:
    entry into the incremental decoder is committal, so plain
    bytes after a UTF-16 segment decode as UTF-16 - no in-app
    capture is known to switch encodings mid-stream in that
    direction. Pure enough to smoke-test with io.BytesIO.
    """
    read1 = getattr(stream, "read1", None) or stream.read
    raw = b""
    decoder = None
    tail = ""
    prev_cr = False
    # Round 27: the first line picks the encoding, but a
    # short first line can be undecidable on its own - a
    # BOM-less UTF-16BE line starts with the NUL byte the
    # mixed-stream leftover rule used to eat (the stream
    # was then decoded as LE from a shifted offset), and a
    # UTF-16LE line of one or two Japanese characters has
    # no NUL byte and is too short for the Japanese
    # heuristic in detect_cmd_encoding (it decoded as
    # UTF-8 garbage and no later line recovered). The
    # first line is therefore never NUL-stripped, and a
    # short first line that does not already detect as
    # UTF-16 is held (pending) until the next line's bytes
    # - or EOF - make the call.
    # Round 28: two more shapes. (1) A UTF-16 line ended
    # by CRLF gained a phantom empty line: the byte
    # splitter consumes the CR byte as the line delimiter
    # and the b"\n" the decoder entry inserted paired
    # with the leftover byte to form one newline while
    # the real CRLF decoded to a second. The entry now
    # restores the ACTUAL delimiter byte the splitter
    # consumed, so the decoder sees the true stream, and
    # decoded text is split on \r\n, \r or \n - the byte
    # path's own terminators. (2) The round-27 trust test
    # for a held line (its would-be high bytes must look
    # Japanese) rejected genuine held lines whose high
    # bytes are not Japanese - a BOM-less UTF-16BE line
    # starting with U+0100 garbled the whole stream. The
    # trust test is now a coherence test: a candidate
    # endianness is trusted only when the reconstructed
    # prefix decodes so that its first line re-encodes
    # to exactly the held bytes (a BE held line may also
    # carry the terminator character's absorbed first
    # byte, 0x00). Both endiannesses are tried, so a
    # genuinely UTF-8 first line in front of a UTF-16
    # segment - whose merged decode cannot reproduce the
    # held bytes - is still yielded as-is and the segment
    # is detected on its own line, as before.
    # Round 29: three more shapes. (1) A first line
    # that DOES detect as UTF-16 can still be the
    # wrong endianness - an LE line of only U+xx00
    # characters inverts the NUL parity - so a
    # first-line UTF-16 detection is now held as
    # pending too and decided by the same coherence
    # test instead of entering the decoder at once.
    # (2) A first line can be cut MID-CHARACTER when
    # a character's second byte is 0x0A/0x0D (U+300D,
    # U+300A): the fragment (possibly empty) is held
    # and the decision gains a fragment clause - a
    # candidate is also trusted when the whole feed
    # decodes with a first line whose re-encoding,
    # plus its terminator, is a prefix of the feed
    # ending exactly one terminator past the
    # following fragment. (3) The short-line hold
    # now applies mid-stream too, so the first line
    # of a UTF-16 segment in a mixed stream gets
    # the same decision; plain short lines simply
    # fail the decision and are yielded as-is.
    # Round 30: four more shapes, all mid-stream or
    # at the decode paths' seam. (1) The empty-
    # fragment hold now applies mid-stream too (a
    # segment head starting with U+300D/U+300A lost
    # its first byte to the splitter and yielded a
    # phantom empty line). (2) A UTF-16 detection is
    # held for the decision at any stream position,
    # not only on the first line (an inverted-parity
    # segment line entered the wrong decoder at
    # once). (3) The leftover-NUL strip is now a
    # hold too: the line is decided UNSTRIPPED (a
    # U+0100 segment head lost its low byte to the
    # strip), the decision may not use the BE
    # absorbed-byte clause for such a candidate
    # (the straddle reading falsely satisfies it),
    # and the strip survives only as the decision-
    # failure fallback. (4) The fragment clause
    # rejects a first line containing a NUL
    # character (the merged reading that swallowed
    # a plain front line puts a U+0000 into it).
    # Round 31: (1) the BOM-less Japanese signature
    # is a hold trigger only, never a decode verdict
    # (it false-positives on plain ASCII tokens);
    # (2) the exact-match clause distrusts a merged
    # reading whose second line carries a terminator
    # byte in a high-byte position (U+0Axx/U+0Dxx);
    # (3) the fragment clause also tries a two-cut
    # reconstruction (two splitter-cut characters in
    # one line); (4) on the EOF pass a candidate
    # that decodes the whole feed losslessly is
    # trusted for an unterminated cut final line;
    # (5) the strip fallback enters the decoder only
    # when the following line looks like a segment
    # continuation, and a lone leftover 0x00 at EOF
    # after a strip yield is the stripped line's
    # terminator high half, not a line.
    pending = None
    pending_term = 0x0A
    pending_strip = False
    seen_line = False

    def _split_decoded(text, final):
        # Split decoded text into complete lines on
        # \r\n, \r or \n. A trailing \r is held back
        # when more input may follow: it may be the
        # first half of a CRLF pair split across chunks.
        lines = []
        start = 0
        i = 0
        n = len(text)
        while i < n:
            c = text[i]
            if c == "\n":
                lines.append(text[start:i])
                i += 1
                start = i
            elif c == "\r":
                if i == n - 1 and not final:
                    break
                lines.append(text[start:i])
                i += 1
                if i < n and text[i] == "\n":
                    i += 1
                start = i
            else:
                i += 1
        return lines, text[start:]

    def _enter_utf16(feed, name):
        # Decoder entry: feed is the true byte stream
        # from the entry line on (delimiter bytes
        # restored by the callers).
        dec = codecs.getincrementaldecoder(name)(
            errors="replace")
        text = dec.decode(feed)
        return dec, text.lstrip("\ufeff")

    _DEFER = object()

    def _pending_decision(held, held_term, following, feed,
                          following_term=None, be_absorbed=True):
        # Decide a held first line. following is the
        # next line's bytes (or the EOF tail); feed is
        # the complete byte string to enter the decoder
        # with when a candidate is trusted. Returns
        # (decoder, text), None, or _DEFER when the
        # bytes buffered so far cannot settle the call
        # but a candidate still reads them losslessly
        # (the caller then waits for more bytes; at
        # EOF a deferral collapses to None). The
        # reconstruction includes the following line's
        # own terminator byte: without it the prefix
        # can end mid-character and poison the
        # first-line test with a trailing replacement
        # character.
        recon = held + bytes([held_term]) + following
        if following_term is not None:
            recon += bytes([following_term])
        if following_term is None and not following \
                and b"\x00" not in held \
                and not recon.startswith(
                    (codecs.BOM_UTF16_LE,
                     codecs.BOM_UTF16_BE)):
            # EOF with no tail bytes: the coherence
            # test would be degenerate (see above).
            # Round 33: a BOM-headed reconstruction is
            # exempt - the BOM settles the endianness,
            # so the test is not degenerate, and the
            # plain fallback mispairs the final byte
            # of a splitter-cut BOM'd line.
            return None
        # Round 31: a strip candidate (be_absorbed
        # False) whose following line is plain bytes
        # can never be trusted into the decoder: the
        # exact clause's straddle reading (the
        # leftover byte paired with an LE line's low
        # bytes) re-encodes to exactly the held
        # bytes, and entering the decoder would feed
        # the plain line to it as UTF-16. The strip
        # fallback in the caller decides such a line.
        _fol31 = following[1:] if following[:1] \
            == b"\x00" else following
        _rest_plain31 = len(held) > 1 and all(
            0x20 <= _bb <= 0x7E for _bb in held[1:])
        _fol_plain31 = (
            b"\x00" not in _fol31
            and detect_cmd_encoding(_fol31) not in (
                "utf-16-le", "utf-16-be", "utf-16")
            and not _bomless_japanese_le(_fol31))
        _strip_plain = (
            not be_absorbed
            and ((_fol31 and _fol_plain31)
                 or (not _fol31 and _rest_plain31)))
        # Round 33: a held or following line with a
        # clean cp932 reading is plain text, not a
        # UTF-16 fragment - unless the bytes after
        # the held line carry UTF-16 evidence of
        # their own (a NUL byte: the second half of
        # a UTF-16 terminator or character). Without
        # this, the exact-match clause below trusts
        # the UTF-16 reading of a signature-matching
        # cp932 line trivially, because its first
        # line re-encodes to the held bytes by
        # construction.
        if (_clean_cp932_reading(held)
                or _clean_cp932_reading(following)) \
                and b"\x00" not in feed[len(held):]:
            # Round 38: the refusal rests on the
            # absence of a NUL byte after the held
            # line - but on a mid-stream call the
            # buffer may end exactly at the
            # following line's terminator, with
            # the byte that would settle it (the
            # 0x00 second half of a UTF-16
            # terminator) not yet read. The
            # verdict then depended on the read
            # chunk size: a UTF-16 fragment whose
            # bytes read cleanly as cp932 was
            # resolved plainly at small chunkings
            # and recovered at large ones. Defer
            # while no byte past the following
            # line's terminator has been
            # buffered; the caller waits for one
            # more byte and re-runs the decision.
            # (The EOF pass passes no
            # following_term, so it never defers;
            # a deferral at EOF collapses to the
            # plain path in the caller.)
            if following_term is not None and len(feed) == \
                    len(held) + 1 + len(following) + 1:
                return _DEFER
            # Round 40: the same instability one
            # fragment later. A two-cut UTF-16
            # line has a third fragment: the first
            # deferral above re-runs the decision
            # with that fragment partly buffered,
            # the exact-length condition no longer
            # holds, and the refusal resolved the
            # line plainly before the deciding
            # byte (the line terminator's 0x00
            # second half, one byte past the
            # third fragment's terminator) was
            # read. Defer while the bytes past
            # the following line's terminator do
            # not yet include a byte past the
            # NEXT segment's terminator; a plain
            # stream defers by at most one extra
            # line and its verdict is unchanged,
            # and a NUL in the feed disables the
            # refusal above before this is
            # reached.
            # Round 41: the generalisation does
            # not apply when the held line
            # itself reads as UTF-8 text of
            # four or more bytes (a complete
            # ASCII/UTF-8 plain line that merely
            # matches the BOM-less signature; a
            # shorter UTF-8-readable fragment
            # is byte-identical to a UTF-16
            # character or two and keeps the
            # generalisation):
            # deferring its refusal to the
            # segment after next shifted the
            # following UTF-16 segment's
            # leftover accounting and surfaced
            # its final terminator byte as a
            # phantom replacement-character
            # line. Such a held line keeps the
            # exact-length DEFER above (the
            # round-38 behaviour). An empty
            # held line is a fragment state,
            # not a plain line, and a cp932-only
            # fragment does not decode as
            # UTF-8; both keep the generalised
            # DEFER.
            _u41 = False
            if len(held) >= 4:
                try:
                    held.decode("utf-8")
                    _u41 = True
                except Exception:  # noqa: BLE001
                    _u41 = False
            if following_term is not None and not _u41:
                _rest40 = feed[len(held) + 1
                               + len(following) + 1:]
                _t40 = [_j40 for _j40, _b40
                        in enumerate(_rest40)
                        if _b40 in (0x0A, 0x0D)]
                if not _t40 or _t40[-1] == \
                        len(_rest40) - 1:
                    return _DEFER
            return None
        det = detect_cmd_encoding(recon)
        names = []
        if det in ("utf-16-le", "utf-16-be", "utf-16"):
            names.append(
                "utf-16-be" if det == "utf-16-be"
                or recon.startswith(codecs.BOM_UTF16_BE)
                else "utf-16-le")
        for nm in ("utf-16-le", "utf-16-be"):
            if nm not in names:
                names.append(nm)
        for name in names:
            if _strip_plain:
                continue
            text = recon.decode(name, errors="replace")
            if text.endswith("\ufffd"):
                # The reconstruction can end mid-
                # character (the following line's
                # terminator byte is its last byte):
                # that trailing replacement character
                # is an artefact of the prefix, not
                # part of the first line.
                text = text[:-1]
            cut = len(text)
            for j, ch in enumerate(text):
                if ch in "\r\n":
                    cut = j
                    break
            first = text[:cut]
            if "\ufffd" in first:
                continue
            enc_first = first.encode(name)
            if enc_first == held or (
                    be_absorbed
                    and name == "utf-16-be"
                    and enc_first + b"\x00" == held):
                if name == "utf-16-le" \
                        and enc_first == held \
                        and following[:1] == b"\x00":
                    # Round 31 straddle guard: the
                    # first line's terminator here is
                    # the pair (held_term, following[0]).
                    # That pair is genuine when the
                    # held line is a UTF-16 line whose
                    # own terminator straddles - but it
                    # is also produced when the held
                    # line was PLAIN and the following
                    # bytes are a segment starting with
                    # a U+xx00 character. The merged
                    # reading then shifts the segment
                    # by one byte, and its second line
                    # carries characters whose high
                    # byte is 0x0A/0x0D (a terminator
                    # byte in a high-byte position -
                    # U+0A01 from the segment's U+0100
                    # is the proven case). A genuine
                    # straddle's second line is clean.
                    try:
                        _ft = feed.decode(
                            name, errors="replace")
                    except Exception:  # noqa: BLE001
                        _ft = ""
                    _c1 = len(_ft)
                    for _j2, _ch2 in enumerate(_ft):
                        if _ch2 in "\r\n":
                            _c1 = _j2
                            break
                    _rest31 = _ft[_c1 + 1:]
                    if _rest31.startswith("\n"):
                        _rest31 = _rest31[1:]
                    _c2 = len(_rest31)
                    for _j2, _ch2 in enumerate(_rest31):
                        if _ch2 in "\r\n":
                            _c2 = _j2
                            break
                    _line2 = _rest31[:_c2]
                    if not any(
                            0x0A00 <= ord(_ch2) <= 0x0AFF
                            or 0x0D00 <= ord(_ch2) <= 0x0DFF
                            for _ch2 in _line2):
                        return _enter_utf16(feed, name)
                    # Artifact second line: do not
                    # trust the merged reading; fall
                    # through to the fragment clause
                    # for this candidate.
                else:
                    return _enter_utf16(feed, name)
            # Round 29 fragment clause: the held bytes
            # may be only the first half of the first
            # line - the byte splitter cut inside a
            # character whose second byte is 0x0A/0x0D.
            # Trust the candidate when the whole feed
            # decodes so that its first line plus its
            # terminator re-encode to a prefix of the
            # feed, and that prefix ends exactly one
            # terminator (1-2 bytes) past the held
            # fragment and the following line: the
            # boundary then sits exactly where the
            # splitter cut the following line, which a
            # misaligned reading (a plain short line in
            # front of a UTF-16 segment) cannot produce.
            try:
                _all = feed.decode(name, errors="replace")
            except Exception:  # noqa: BLE001
                continue
            _cut = len(_all)
            _tlen = 0
            for _j, _ch in enumerate(_all):
                if _ch in "\r\n":
                    _cut = _j
                    _tlen = 2 if _all[_j:_j + 2] == "\r\n" else 1
                    break
            if _cut >= len(_all):
                # Round 31: no boundary in the feed -
                # on the EOF pass, a candidate that
                # decodes the whole feed losslessly
                # (its text re-encodes to exactly the
                # feed bytes) is the held line itself,
                # unterminated: a splitter-cut final
                # line whose terminator never came.
                # Round 32: the trust additionally
                # requires UTF-16 evidence in the feed
                # itself - a NUL byte, or the BOM-less
                # Japanese signature for the LE
                # candidate.
                # The round-31 held-bytes test (a NUL
                # or any high byte in the held line)
                # also passed for plain UTF-8/cp932
                # Japanese text, which round-trips
                # under UTF-16 just as exactly, and
                # two plain lines merged into one
                # garbled line.
                if name == "utf-16-le":
                    _jp16 = _bomless_japanese_le(feed) \
                        and not _clean_cp932_reading(feed)
                else:
                    _jp16 = False
                # Round 33: a BOM at the head of the
                # feed is evidence by itself - the
                # round-32 byte-swapped signature test
                # for BE was removed (swapping turns
                # cp932 lead bytes into signature high
                # bytes and swapped pairs into kana,
                # so plain cp932 text passed it and
                # merged), and the signature test alone
                # misses BOM'd feeds (the BOM bytes
                # dilute its ratio and a U+010x cut
                # character contributes a non-Japanese
                # high byte). BOM-less BE keeps only
                # the NUL evidence: it stays in the
                # recorded undetectable family.
                _bom_ev = feed[:2] == (
                    b"\xff\xfe" if name == "utf-16-le"
                    else b"\xfe\xff")
                # Round 36: the empty-held exemption
                # in the trust below was unconditional
                # - a held blank line (the round-29/30
                # fragment hold) let ANY even-length
                # plain tail round-trip into UTF-16LE
                # at EOF, merging the blank line and
                # the tail into one garbled line with
                # no UTF-16 evidence anywhere. An
                # empty fragment keeps a narrower
                # trust: the merged reading must be
                # plausible Japanese text - every
                # character in the kana, kanji or
                # fullwidth ranges, which a plain
                # tail's merged reading never is
                # (it mixes in Hangul jamo, format
                # characters or unrelated scripts,
                # in one endianness or the other).
                # A genuine splitter-cut
                # first character (U+300A / U+300D
                # and their kin) reads clean under
                # it; a plain tail's merged reading
                # carries jamo or format characters,
                # or no Japanese character at all.
                _ev36 = b"\x00" in feed or _jp16 or _bom_ev
                if not held and not (
                        b"\x00" in feed or _bom_ev
                        or (_jp16 and any(
                            _b38 >= 0x80 for _b38 in feed))):
                    # Round 38 (signature discipline):
                    # for an EMPTY held line, the
                    # BOM-less signature alone is not
                    # evidence when the feed is all
                    # ASCII bytes - such a feed has a
                    # complete plain reading, and its
                    # pairings reach the signature's
                    # band (a plain tail starting
                    # with "0" satisfied it, its
                    # pairings spelling out kana and
                    # kanji). Byte evidence (a NUL, a
                    # BOM) counts as before, and so
                    # does the signature over a feed
                    # carrying non-ASCII bytes;
                    # otherwise the no-counterpart
                    # gate below decides. This also
                    # withdraws the signature rescue
                    # of all-ASCII-byte single lines
                    # in the empty-held EOF case
                    # (the "NB0B0" shape): those byte
                    # strings are identical to plain
                    # ASCII tails, and the plain
                    # reading wins by the same policy.
                    _ev36 = False
                if not _ev36 and not held:
                    # Round 38: the round-37 conditions
                    # (first character in the kana or
                    # fullwidth block, plus a later
                    # non-kanji witness) fell to a
                    # plain tail whose shifted pairing
                    # supplies a kana, U+2026 or
                    # enclosed witness of its own -
                    # the pairing map from ASCII bytes
                    # reaches every witness class, so
                    # NO condition on the merged
                    # reading's character classes can
                    # separate the two readings: for
                    # a first character whose high
                    # byte is an ASCII byte the byte
                    # strings are identical, and the
                    # plain reading wins by policy,
                    # exactly as the whole-buffer path
                    # reads them. The trust survives
                    # only where no plain counterpart
                    # exists: (a) a single character
                    # in the widened set (the round-36
                    # lone-cut-character rescue,
                    # restored for kanji-led chars,
                    # which round 37's first-char
                    # condition had narrowed away);
                    # (b) a reading led by a
                    # U+FF00-FF9F character - its
                    # first tail byte is 0xFF, which
                    # begins no plain line in ASCII,
                    # cp932 (it decodes only to a
                    # private-use character) or
                    # UTF-8, so a plain tail cannot
                    # produce it; (c) a reading whose
                    # bytes carry 0xFF anywhere - the
                    # same no-counterpart argument,
                    # one byte later (the fragments
                    # carrying U+FFE3 / U+FFE5, whose
                    # second byte is 0xFF). Multi-
                    # character fragments meeting
                    # none of (a)-(c) (bracket-led,
                    # kanji-led, U+2000-led, all with
                    # all-ASCII or cp932-plausible
                    # bytes) are NOT rescued without
                    # byte evidence; that withdraws
                    # the round-37 rescue of those
                    # fragments, recorded as this
                    # policy's cost.
                    # Round 39: two more no-counterpart
                    # shapes. (c) extends to 0xFD and
                    # 0xFE: an exhaustive scan shows no
                    # genuine cp932 character encodes
                    # with an FD, FE or FF byte in any
                    # position (trail bytes end at
                    # 0xFC), and UTF-8 and ASCII never
                    # emit them, so all three bytes
                    # have the same status. (d) the
                    # tail bytes fail strict decoding
                    # in EVERY supported plain
                    # encoding (UTF-8 and cp932): a
                    # tail that is not valid text in
                    # any plain encoding has no plain
                    # reading to protect, whatever
                    # bytes it carries (the fragments
                    # ending in a truncated cp932 lead
                    # byte are the proven shape). A
                    # tail that decodes strictly in
                    # either encoding keeps the plain
                    # reading, so the recorded
                    # byte-identity refusals stand.
                    try:
                        following.decode("utf-8")
                        _nc39 = False
                    except Exception:  # noqa: BLE001
                        try:
                            following.decode("cp932")
                            _nc39 = False
                        except Exception:  # noqa: BLE001
                            _nc39 = True
                    # Round 40: condition (a) below
                    # keeps the pre-round-40 set for
                    # the single-character case: the
                    # lone-char trust was adjudicated
                    # for that set (the recorded
                    # single-char tail ambiguity),
                    # and the ranges added this round
                    # count only for multi-character
                    # readings, where a (b)/(c)/(d)
                    # no-counterpart condition also
                    # holds.
                    _one40 = len(_all) == 1 and (
                        "\u2000" <= _all[0] <= "\u2027"
                        or "\u3000" <= _all[0] <= "\u30ff"
                        or "\u31c0" <= _all[0] <= "\u31ef"
                        or "\u3200" <= _all[0] <= "\u32ff"
                        or "\u3400" <= _all[0] <= "\u9fff"
                        or "\uff00" <= _all[0] <= "\uff9f"
                        or "\uffe0" <= _all[0] <= "\uffe6")
                    _ev36 = bool(_all) and all(
                        "\u2000" <= _c37 <= "\u2027"
                        or "\u2028" <= _c37 <= "\u202f"
                        or "\u2030" <= _c37 <= "\u205f"
                        or "\u2070" <= _c37 <= "\u2079"
                        or "\u2100" <= _c37 <= "\u214f"
                        or "\u2160" <= _c37 <= "\u216f"
                        or "\u2200" <= _c37 <= "\u22ff"
                        or "\u3000" <= _c37 <= "\u30ff"
                        or "\u31c0" <= _c37 <= "\u31ef"
                        or "\u3200" <= _c37 <= "\u32ff"
                        or "\u3300" <= _c37 <= "\u33ff"
                        or "\u3400" <= _c37 <= "\u9fff"
                        or "\uff00" <= _c37 <= "\uff9f"
                        or "\uffe0" <= _c37 <= "\uffe6"
                        for _c37 in _all) and (
                        _one40
                        or b"\xff" in feed
                        or b"\xfd" in feed
                        or b"\xfe" in feed
                        or (len(_all) > 1 and (
                            "\uff00" <= _all[0] <= "\uff9f"
                            or _nc39)))
                if following_term is None and _all \
                        and "\ufffd" not in _all \
                        and "\x00" not in _all \
                        and _ev36:
                    try:
                        if _all.encode(name) == feed:
                            return _enter_utf16(feed, name)
                    except Exception:  # noqa: BLE001
                        pass
                continue
            if _cut == 0:
                continue
            _first_all = _all[:_cut]
            # Round 30: a NUL character inside the
            # candidate's first line is a wrongness
            # signal of the same strength as a
            # replacement character - the merged
            # reading that swallowed a plain front
            # line (b"tool" in front of a BE segment)
            # pairs the segment's NUL bytes into a
            # U+0000, which a genuine fragment's
            # first line never holds.
            if "\ufffd" in _first_all or "\x00" in _first_all:
                continue
            _enc = (_first_all.encode(name)
                    + _all[_cut:_cut + _tlen].encode(name))
            # Split-position signature: the byte the
            # splitter cut on must sit at a character
            # START under the candidate (LE: an even
            # offset, followed by a non-zero byte - a
            # real terminator's other half is 0x00;
            # BE: an odd offset, preceded by a
            # non-zero byte). A plain line in front of
            # a UTF-16 segment fails this for the
            # endianness its bytes suggest.
            _tidx = len(held)
            _sig = True
            if name == "utf-16-le":
                if _tidx % 2 != 0 or _tidx + 1 >= len(feed) \
                        or feed[_tidx + 1] == 0:
                    _sig = False
            else:
                if _tidx % 2 != 1 or feed[_tidx - 1] == 0:
                    _sig = False
            _diff1 = (len(_enc)
                      - (len(held) + 1 + len(following)))
            if _sig and feed.startswith(_enc) and (
                    1 <= _diff1 <= 2
                    or (_tlen == 2 and 3 <= _diff1 <= 4)):
                return _enter_utf16(feed, name)
            if _sig and following_term is not None:
                # Round 31: two-cut variant - the
                # first line may contain TWO cut
                # characters, so its boundary sits
                # one terminator past the fragment
                # AFTER the following line. Extract
                # that fragment from the feed and
                # re-run the prefix arithmetic with
                # both cut positions signature-checked.
                _rest = feed[len(held) + 1 + len(following)
                             + 1:]
                _mi = len(_rest)
                for _k, _bb in enumerate(_rest):
                    if _bb in (0x0A, 0x0D):
                        _mi = _k
                        break
                _f2 = _rest[:_mi]
                _off2 = len(held) + 1 + len(following)
                _sig2 = True
                if name == "utf-16-le":
                    if _off2 % 2 != 0 \
                            or _off2 + 1 >= len(feed) \
                            or feed[_off2 + 1] == 0:
                        _sig2 = False
                else:
                    if _off2 % 2 != 1 or feed[_off2 - 1] == 0:
                        _sig2 = False
                _sum2 = (len(held) + 1 + len(following)
                         + 1 + len(_f2))
                _diff2 = len(_enc) - _sum2
                if _sig2 and feed.startswith(_enc) and (
                        1 <= _diff2 <= 2
                        or (_tlen == 2 and 3 <= _diff2 <= 4)):
                    return _enter_utf16(feed, name)
        # Round 29 deferral: no candidate could be
        # trusted on the bytes buffered so far, but
        # one still decodes the feed losslessly (at
        # most one trailing replacement character,
        # from a character split at the buffer end)
        # with no line boundary yet and passes the
        # split-position signature: the boundary may
        # simply not have arrived yet. Defer only
        # while at most one byte past the following
        # line's terminator has been seen, so a plain
        # stream defers a held line by at most one
        # extra line. Round 31: the budget also
        # covers one further fragment of the SAME
        # line (a second splitter cut) plus its
        # terminator byte - a two-cut line
        # legitimately has that many bytes in flight
        # at small chunk sizes, and the one-byte
        # budget resolved it plainly too early.
        _extra = len(feed) - (len(held) + 1 + len(following)
                              + (1 if following_term is not None
                                 else 0))
        _extra_max = 1
        if following_term is not None and (
                b"\x00" in held or _bomless_japanese_le(held)
                or _bomless_japanese_le(recon)):
            # The widened budget is only for held
            # lines that are themselves UTF-16-shaped
            # (a NUL parity detection or the Japanese
            # signature): a plain held line keeps the
            # one-byte budget, or its deferral would
            # push the resolution into the EOF pass
            # and lose the following segment's
            # pairing (round-30 extra cases). Round
            # 32: the shape test also accepts the
            # signature on the reconstruction (held
            # + terminator + following): a two-cut
            # line's held fragment can be too short
            # to carry the signature alone (two
            # bytes), while the reconstruction's
            # kana pairs identify it - and a plain
            # held line's reconstruction has no
            # kana pair, so it keeps the one-byte
            # budget.
            _rest2 = feed[len(held) + 1 + len(following) + 1:]
            _f2len = len(_rest2)
            for _j, _bb in enumerate(_rest2):
                if _bb in (0x0A, 0x0D):
                    _f2len = _j
                    break
            _extra_max = _f2len + 2
        # Round 32: a candidate whose decoded
        # body already shows a kana character
        # may also defer past the budget - the
        # held fragment of a two-cut Japanese
        # line can be too short to carry the
        # byte signature, while its decode
        # identifies it; a plain line's
        # misaligned decode shows no kana.
        # Round 40: the body test widens from
        # kana alone to the Japanese evidence
        # ranges (kanji, enclosed forms,
        # fullwidth forms and the symbol
        # sub-ranges of the hold set), but
        # only when the held fragment does
        # not itself read as plain text (a
        # strict UTF-8 decode - ASCII
        # included - or a clean cp932
        # reading): a plain held line's
        # misaligned decode routinely shows
        # kanji-range characters, and widening
        # its deferral pushed its resolution
        # into the EOF pass and lost the
        # following segment's pairing (the
        # round-30 extra cases). Round 41:
        # the widened ranges additionally
        # require the evidence-incomplete
        # condition (no byte past the next
        # segment's terminator buffered
        # yet): with the whole stream already
        # buffered, the widened deferral
        # still fired in mixed byte-soup
        # streams and the re-decision
        # emitted a duplicate, misaligned
        # re-decode of a segment's last
        # line.
        try:
            held.decode("utf-8")
            _plain40 = True
        except Exception:  # noqa: BLE001
            _plain40 = _clean_cp932_reading(held)
        _inc41 = False
        if following_term is not None:
            _rest41 = feed[len(held) + 1
                           + len(following) + 1:]
            _t41 = [_j41 for _j41, _b41
                    in enumerate(_rest41)
                    if _b41 in (0x0A, 0x0D)]
            _inc41 = not _t41 or _t41[-1] == \
                len(_rest41) - 1
        for name in names:
            try:
                _txt = feed.decode(name, errors="replace")
            except Exception:  # noqa: BLE001
                continue
            _body = _txt[:-1] if _txt.endswith("\ufffd") \
                else _txt
            if not _body or "\ufffd" in _body:
                continue
            if any(_c in "\r\n" for _c in _body):
                continue
            _encb = _body.encode(name)
            if not feed.startswith(_encb) \
                    or len(feed) - len(_encb) > 1:
                continue
            _tidx = len(held)
            if name == "utf-16-le":
                if _tidx % 2 != 0 \
                        or _tidx + 1 >= len(feed) \
                        or feed[_tidx + 1] == 0:
                    continue
            else:
                if _tidx % 2 != 1 or feed[_tidx - 1] == 0:
                    continue
            if _extra <= _extra_max or any(
                    0x3000 <= ord(_c) <= 0x30FF
                    or 0xFF66 <= ord(_c) <= 0xFF9F
                    for _c in _body) or (
                    _inc41 and not _plain40 and any(
                        0x31C0 <= ord(_c) <= 0x31EF
                        or 0x3200 <= ord(_c) <= 0x32FF
                        or 0x3300 <= ord(_c) <= 0x33FF
                        or 0x3400 <= ord(_c) <= 0x9FFF
                        or 0xFF00 <= ord(_c) <= 0xFF9F
                        or 0xFFE0 <= ord(_c) <= 0xFFE6
                        for _c in _body)):
                return _DEFER
        # Round 40: a held fragment whose
        # following segment is not plain text
        # at all (it fails a strict UTF-8
        # decode and has no clean cp932
        # reading) is a fragment of a non-plain
        # line, not a plain line: while the
        # bytes past the following segment's
        # terminator do not yet include a byte
        # past the NEXT segment's terminator,
        # the evidence that settles the line
        # (the NUL second half of its UTF-16
        # terminator) may simply not have been
        # read yet, and resolving plainly here
        # made the verdict depend on the read
        # chunk size for two-cut lines whose
        # fragments are longer than one byte.
        # A plain stream's following segment
        # reads as plain text, so its lines
        # keep their immediate resolution.
        # Round 41: the fragment-pair DEFER
        # does not fire for a strip candidate
        # (be_absorbed False): deferring its
        # decision pushed the caller's strip
        # fallback into the EOF pass, where
        # the fallback enters the decoder and
        # the EOF block's unconditional return
        # discarded the decoder's held tail -
        # a correctly decoded line was lost.
        # Strip candidates keep their
        # immediate fallback, as before round
        # 40.
        if following_term is not None and be_absorbed:
            try:
                following.decode("utf-8")
                _fplain40 = True
            except Exception:  # noqa: BLE001
                _fplain40 = _clean_cp932_reading(
                    following)
            _pair40 = bool(held) and len(held) % 2 == 0 \
                and all(_b40c < 0x80 for _b40c in held) \
                and all(
                    0x2000 <= (held[_i40c]
                               | (held[_i40c + 1] << 8))
                    <= 0x2027
                    or 0x2028 <= (held[_i40c]
                                  | (held[_i40c + 1] << 8))
                    <= 0x202F
                    or 0x2030 <= (held[_i40c]
                                  | (held[_i40c + 1] << 8))
                    <= 0x205F
                    or 0x2070 <= (held[_i40c]
                                  | (held[_i40c + 1] << 8))
                    <= 0x2079
                    or 0x2100 <= (held[_i40c]
                                  | (held[_i40c + 1] << 8))
                    <= 0x214F
                    or 0x2160 <= (held[_i40c]
                                  | (held[_i40c + 1] << 8))
                    <= 0x216F
                    or 0x2200 <= (held[_i40c]
                                  | (held[_i40c + 1] << 8))
                    <= 0x22FF
                    or 0x3000 <= (held[_i40c]
                                  | (held[_i40c + 1] << 8))
                    <= 0x30FF
                    or 0x31C0 <= (held[_i40c]
                                  | (held[_i40c + 1] << 8))
                    <= 0x31EF
                    or 0x3200 <= (held[_i40c]
                                  | (held[_i40c + 1] << 8))
                    <= 0x32FF
                    or 0x3300 <= (held[_i40c]
                                  | (held[_i40c + 1] << 8))
                    <= 0x33FF
                    or 0x3400 <= (held[_i40c]
                                  | (held[_i40c + 1] << 8))
                    <= 0x9FFF
                    or 0xFF00 <= (held[_i40c]
                                  | (held[_i40c + 1] << 8))
                    <= 0xFF9F
                    or 0xFFE0 <= (held[_i40c]
                                  | (held[_i40c + 1] << 8))
                    <= 0xFFE6
                    for _i40c in range(0, len(held), 2))
            if not _fplain40 or not held or _pair40:
                _rest40b = feed[len(held) + 1
                                + len(following) + 1:]
                _t40b = [_j40b for _j40b, _b40b
                         in enumerate(_rest40b)
                         if _b40b in (0x0A, 0x0D)]
                if not _t40b or _t40b[-1] == \
                        len(_rest40b) - 1:
                    return _DEFER
        return None

    while True:
        chunk = read1(4096)
        eof = not chunk
        if decoder is not None:
            tail += decoder.decode(chunk, final=eof)
            parts, tail = _split_decoded(tail, eof)
            for ln in parts:
                yield ln.replace("\x00", "")
            if eof:
                if tail:
                    yield tail.replace("\x00", "")
                return
            continue
        if chunk:
            raw += chunk
        while True:
            idx_n = raw.find(b"\n")
            idx_r = raw.find(b"\r")
            if idx_n < 0 and idx_r < 0:
                break
            if idx_r >= 0 and (idx_n < 0 or idx_r < idx_n):
                idx, skip, is_cr = idx_r, 1, True
            else:
                idx, skip, is_cr = idx_n, 1, False
            line_b, raw = raw[:idx], raw[idx + skip:]
            term = 0x0D if is_cr else 0x0A
            was_cr, prev_cr = prev_cr, is_cr
            if not line_b and was_cr and not is_cr:
                # The LF half of a CRLF pair whose CR half
                # already ended the previous line.
                continue
            if pending is not None:
                # Decide the held first line on the exact
                # reconstructed prefix.
                got = _pending_decision(
                    pending, pending_term, line_b,
                    pending + bytes([pending_term]) + line_b
                    + bytes([term]) + raw,
                    following_term=term,
                    be_absorbed=not pending_strip)
                if got is _DEFER and not eof:
                    # The decision needs more bytes:
                    # restore the extracted line and
                    # wait for the next chunk; the
                    # decision re-runs on the same line
                    # when more data arrives. On the
                    # EOF pass a deferral collapses to
                    # the plain path below instead.
                    raw = line_b + bytes([term]) + raw
                    break
                if got is not None and got is not _DEFER:
                    decoder, tail = got
                    pending = None
                    pending_strip = False
                    # Round 42: the decision's feed
                    # already consumed every byte of
                    # raw (it is the feed's tail), and
                    # the decoder owns the stream from
                    # here - clear raw like every
                    # other decoder-entry site does.
                    # Leaving it let the EOF block
                    # below yield an already-consumed
                    # byte (a UTF-16 terminator's
                    # high half) as a phantom
                    # replacement-character line
                    # whenever the decision only
                    # resolved on the EOF pass.
                    raw = b""
                    if eof:
                        # Round 44: _enter_utf16
                        # decoded the feed
                        # non-finally, so whatever
                        # the decoder still buffers
                        # (a dangling half-character,
                        # a lone high surrogate)
                        # never emerges on this
                        # path - the EOF block
                        # below returns without
                        # re-entering the decoder
                        # branch. Flush the decoder
                        # into the tail before the
                        # split, exactly as the
                        # decoder branch's own
                        # final decode does; the
                        # chunked path and the
                        # plain fallback agree
                        # with that reading.
                        tail += decoder.decode(
                            b"", final=True)
                    parts, tail = _split_decoded(tail, eof)
                    for ln in parts:
                        yield ln.replace("\x00", "")
                    # Round 43: on the EOF pass the
                    # block below returns without
                    # re-entering the decoder branch,
                    # so the split must be final and
                    # the held tail yielded here -
                    # the decoder branch's own EOF
                    # handling is the model. (The
                    # same discard the round-41 D1
                    # fix removed for strip
                    # candidates, at the remaining
                    # entry sites.)
                    if eof and tail:
                        yield tail.replace("\x00", "")
                    break
                if pending_strip:
                    # Round 30: the held line was a
                    # strip candidate and the decision
                    # rejected the unstripped reading:
                    # fall back to the strip (the
                    # leading byte really was the
                    # previous newline's high half) and
                    # reprocess the stripped line as a
                    # segment start, with the current
                    # line as its continuation.
                    _cand = pending[1:]
                    _pterm = pending_term
                    pending = None
                    pending_strip = False
                    seen_line = True
                    _enc2 = detect_cmd_encoding(_cand)
                    # Round 31: enter the decoder only
                    # when the following line looks like
                    # a segment continuation (a leading
                    # or inner NUL, or a UTF-16
                    # detection); a plain following
                    # line must not be fed to the
                    # decoder - the stripped line then
                    # stands alone and the plain line
                    # is processed normally below.
                    # The continuation test drops one
                    # leading leftover byte first: a
                    # plain line that merely carries
                    # the previous newline's high half
                    # is not a continuation (its own
                    # bytes are plain), while a genuine
                    # segment line still shows its NUL
                    # bytes after that one byte.
                    _lb2 = line_b[1:] if line_b[:1] \
                        == b"\x00" else line_b
                    if _enc2 in ("utf-16-le", "utf-16-be",
                                 "utf-16") and (
                            _lb2.startswith(b"\x00")
                            or b"\x00" in _lb2
                            or detect_cmd_encoding(_lb2)
                            in ("utf-16-le", "utf-16-be",
                                "utf-16")
                            or _bomless_japanese_le(_lb2)):
                        _name2 = "utf-16-be" if (
                            _enc2 == "utf-16-be"
                            or _cand.startswith(
                                codecs.BOM_UTF16_BE)) \
                            else "utf-16-le"
                        decoder, tail = _enter_utf16(
                            _cand + bytes([_pterm]) + line_b
                            + bytes([term]) + raw, _name2)
                        raw = b""
                        if eof:
                            # Round 44: same
                            # decoder flush as the
                            # got site - the
                            # buffered remainder
                            # must join the tail
                            # before the EOF-pass
                            # split.
                            tail += decoder.decode(
                                b"", final=True)
                        parts, tail = _split_decoded(
                            tail, eof)
                        for ln in parts:
                            yield ln.replace("\x00", "")
                        if eof and tail:
                            yield tail.replace("\x00", "")
                        break
                    yield decode_cmd_output(_cand)
                    # Fall through: line_b is a normal
                    # next line, processed below.
                else:
                    yield decode_cmd_output(pending)
                    pending = None
                    seen_line = True
                # Fall through: line_b is a normal second
                # line, processed below.
            if seen_line and line_b.startswith(b"\x00") \
                    and len(line_b) > 1 and line_b[1] != 0:
                # Round 30: this line starts with the
                # byte the round-27 strip used to eat -
                # either the high half of a UTF-16LE
                # newline left at the start of the next
                # line in a mixed stream, or the low
                # half of this line's own first
                # character (a U+xx00 character, e.g.
                # U+0100, whose high half follows). The
                # strip could not tell them apart and
                # ate the character byte. Hold the line
                # UNSTRIPPED for the decision (which
                # may not use the BE absorbed-byte
                # clause here: the straddle reading
                # falsely satisfies it); the strip
                # survives only as the decision-failure
                # fallback in the pending branch above.
                pending = line_b
                pending_term = term
                pending_strip = True
                continue
            enc = detect_cmd_encoding(line_b)
            if enc in ("utf-16-le", "utf-16-be", "utf-16") \
                    or _bomless_japanese_le(line_b):
                if pending is None:
                    # Round 29: a first line's UTF-16
                    # detection can still be the wrong
                    # endianness (an LE line of only
                    # U+xx00 characters inverts the NUL
                    # parity): hold it as pending and
                    # let the coherence decision pick
                    # the endianness on the next line's
                    # evidence (or EOF). Round 30: at
                    # any stream position, not only the
                    # first line - a segment line in a
                    # mixed stream has the same failure.
                    pending = line_b
                    pending_term = term
                    pending_strip = False
                    continue
                name = "utf-16-be" if (
                    enc == "utf-16-be"
                    or line_b.startswith(codecs.BOM_UTF16_BE)) \
                    else "utf-16-le"
                decoder, tail = _enter_utf16(
                    line_b + bytes([term]) + raw, name)
                raw = b""
                if eof:
                    # Round 44: same decoder
                    # flush as the got site.
                    tail += decoder.decode(
                        b"", final=True)
                parts, tail = _split_decoded(tail, eof)
                for ln in parts:
                    yield ln.replace("\x00", "")
                if eof and tail:
                    yield tail.replace("\x00", "")
                break
            if not line_b:
                # Round 29: an empty first "line" can
                # be the first half of a UTF-16
                # character whose second byte is
                # 0x0A/0x0D (in LE, U+300D starts with
                # 0x0D): hold the empty fragment for
                # the decision like any other
                # undecidable first line. Round 30:
                # mid-stream too - the first line of a
                # UTF-16 segment in a mixed stream can
                # start with the same characters; a
                # plain blank line simply fails the
                # decision and is yielded as-is.
                pending = line_b
                pending_term = term
                pending_strip = False
                continue
            if 0 < len(line_b) < 6:
                # Undecidable short line: hold it for
                # the next line's evidence (or EOF).
                # Round 29: not only the first line -
                # the first line of a UTF-16 segment
                # later in a mixed stream can be cut
                # mid-character the same way; a plain
                # short line simply fails the decision
                # and is yielded as-is below.
                pending = line_b
                pending_term = term
                pending_strip = False
                continue
            if len(line_b) >= 6 and len(line_b) % 2 == 0 \
                    and all(_bb < 0x80 for _bb in line_b):
                # Round 36: a BOM-less UTF-16LE line
                # whose characters' bytes are all in
                # the ASCII range (kanji pairings such
                # as U+6F22 U+5B57) is valid UTF-8, so
                # the round-35 signature gate never
                # held it and it was yielded as ASCII
                # garble, while the stream's own
                # terminators (their NUL high bytes
                # start the next fragment) carried the
                # UTF-16 evidence the decision needs.
                # Hold such a line when its LE pairing
                # is entirely kana/kanji/fullwidth:
                # the coherence decision then decides
                # it on the following bytes, exactly
                # like the short lines already held.
                # A plain ASCII line that pairs into
                # the same ranges is held too and
                # simply fails the decision, as plain
                # short lines do.
                # Round 37: the pairing set is the
                # widened Japanese set of the round-37
                # empty-held trust - a genuine line
                # carrying one symbol outside the
                # round-36 ranges (U+2026, U+2019,
                # U+2020) was never held and garbled,
                # and a line with NO core Japanese
                # character (three U+2020 daggers)
                # needs the hold too: there is no
                # core-presence requirement, the
                # coherence decision judges the line
                # on the following bytes either way.
                # Round 38: the HOLD set is wider
                # than the trust set on purpose -
                # it adds the General Punctuation
                # and symbol sub-ranges the proven
                # characters live in (U+2028-202F,
                # U+2030-205F, U+2070-2079,
                # U+2100-214F, U+2160-216F,
                # U+2200-22FF), so a genuine line
                # carrying U+2030, U+2044, U+2070,
                # U+2103, U+2122, U+2160, U+2212 or
                # U+203F is held too. The full
                # U+2000-2BFF range is NOT used:
                # it would also hold ordinary
                # plain lines (the pair "n " is
                # U+206E), exposing the recorded
                # straddle ambiguity against the
                # long-standing suite. A hold is
                # not a verdict: plain lines
                # pairing into the wider range are
                # held and fail the decision, as
                # before.
                try:
                    _le36 = line_b.decode("utf-16-le")
                except Exception:  # noqa: BLE001
                    _le36 = ""
                if _le36 and all(
                        "\u2000" <= _c37 <= "\u2027"
                        or "\u2028" <= _c37 <= "\u202f"
                        or "\u2030" <= _c37 <= "\u205f"
                        or "\u2070" <= _c37 <= "\u2079"
                        or "\u2100" <= _c37 <= "\u214f"
                        or "\u2160" <= _c37 <= "\u216f"
                        or "\u2200" <= _c37 <= "\u22ff"
                        or "\u3000" <= _c37 <= "\u30ff"
                        or "\u31c0" <= _c37 <= "\u31ef"
                        or "\u3200" <= _c37 <= "\u32ff"
                        or "\u3300" <= _c37 <= "\u33ff"
                        or "\u3400" <= _c37 <= "\u9fff"
                        or "\uff00" <= _c37 <= "\uff9f"
                        or "\uffe0" <= _c37 <= "\uffe6"
                        for _c37 in _le36):
                    pending = line_b
                    pending_term = term
                    pending_strip = False
                    continue
            seen_line = True
            yield decode_cmd_output(line_b)
        if eof:
            if pending is not None:
                got = _pending_decision(
                    pending, pending_term, raw,
                    pending + bytes([pending_term]) + raw,
                    be_absorbed=not pending_strip)
                if got is not None and got is not _DEFER:
                    decoder, tail = got
                    pending = None
                    pending_strip = False
                    raw = b""
                    continue
                yield decode_cmd_output(
                    pending[1:] if pending_strip else pending)
                _was_strip = pending_strip
                pending = None
                pending_strip = False
                if _was_strip and raw == b"\x00":
                    # Round 31: a lone leftover byte is
                    # the stripped line's terminator
                    # high half, consumed by the strip
                    # reading - not a line of its own
                    # (it used to surface as a phantom
                    # replacement-character line).
                    raw = b""
            if raw:
                yield decode_cmd_output(raw)
            return


def popen_lines(cmd, env=None, creationflags=0):
    """Start a command; return (proc, iterator of decoded lines).

    The streaming counterpart of run_capture: stderr is folded
    into stdout and every line is decoded through the common path.
    """
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, env=env,
                            creationflags=creationflags)
    _register_proc(proc)

    def _gen():
        _completed = False
        try:
            yield from iter_output_lines(proc.stdout)
            _completed = True
        finally:
            if _completed:
                # Round 19: normal EOF - unregister ONLY
                # when the process is confirmed dead
                # (poll() is not None), mirroring the
                # early-close branch below and run_capture.
                # If it is not confirmed dead, leave it
                # registered: the consumer's bounded wait
                # may still fail to reap it, and the
                # _on_close sweep is the backstop owner.
                try:
                    _eof_dead = proc.poll() is not None
                except Exception:
                    _eof_dead = False
                if _eof_dead:
                    _unregister_proc(proc)
                else:
                    print(
                        "popen_lines: EOF but process not "
                        "confirmed dead; leaving it "
                        "registered for the app-close sweep "
                        f"(pid={getattr(proc, 'pid', '?')})",
                        file=sys.stderr)
            else:
                # Round 18: closed early or exited via an
                # exception while the process may still be
                # alive. The consumer disarms its watchdog
                # on that path, so the generator itself
                # kills and reaps the process (bounded,
                # flash_esp-style) and unregisters ONLY when
                # the process is confirmed dead - mirroring
                # run_capture's round-17 rule; otherwise the
                # process stays registered for the
                # _on_close termination sweep.
                _dead = False
                try:
                    _dead = proc.poll() is not None
                except Exception:
                    _dead = False
                if not _dead:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    try:
                        proc.wait(timeout=30)
                    except Exception:
                        pass
                    try:
                        _dead = proc.poll() is not None
                    except Exception:
                        _dead = False
                if _dead:
                    _unregister_proc(proc)
                else:
                    print(
                        "popen_lines: process not confirmed "
                        "dead; leaving it registered for "
                        "the app-close sweep "
                        f"(pid={getattr(proc, 'pid', '?')})",
                        file=sys.stderr)
    return proc, _gen()


def _arm_popen_watchdog(proc, deadline_s):
    """Arm an outer deadline for a popen_lines process.

    Returns (done_event, state): when the deadline expires
    before done_event is set, the watchdog kills the process
    and sets state["timed_out"], so the consumer's line loop
    ends and its existing failure path runs (a killed process
    never reports exit code 0). This is the app-side bound for
    the case where wsl.exe hangs before bash starts and no
    in-script timeout ever fires (the _copy_out_bg pattern,
    generalised). If the watchdog thread itself cannot start,
    the process is killed and the exception propagates, so
    the caller's existing failure path runs instead of an
    unbounded stream being left running."""
    _done = threading.Event()
    _state = {"timed_out": False}

    def _watchdog():
        if not _done.wait(deadline_s):
            _state["timed_out"] = True
            try:
                proc.kill()
            except Exception:
                pass
    try:
        threading.Thread(target=_watchdog, daemon=True).start()
    except Exception:
        _state["timed_out"] = True
        try:
            proc.kill()
        except Exception:
            pass
        raise
    return _done, _state


def _bounded_popen_wait(proc, wd_done, wd_state, deadline_s,
                        start):
    """Round 18: the flash_esp bounded post-loop wait,
    shared by every _arm_popen_watchdog consumer.

    The watchdog stays ARMED across this wait (it is disarmed
    only in the finally, after the wait returns). The wait's
    timeout is the time left until the watchdog's own
    deadline plus a 5 s grace, so a process that closed its
    stdout but never exits is killed BY THE WATCHDOG at its
    deadline and this wait then returns its (non-zero) exit
    code within the grace. If the wait still times out (the
    watchdog's kill did not take effect), timed_out is set
    here, the process is killed directly and reaped with a
    bounded 30 s wait. Returns the exit code, or None when
    even the reap timed out. Never an unbounded wait."""
    try:
        _left = deadline_s - (time.monotonic() - start)
        try:
            return proc.wait(timeout=max(0.1, _left + 5))
        except subprocess.TimeoutExpired:
            wd_state["timed_out"] = True
            try:
                proc.kill()
            except Exception:  # noqa: BLE001
                pass
            try:
                return proc.wait(timeout=30)
            except Exception:  # noqa: BLE001
                return None
    finally:
        wd_done.set()


def parse_wsl_list(text: str):
    """Parse `wsl.exe --list --verbose` output into distro entries.

    Returns a list of {"name", "state", "version", "default"}
    dicts. The columns are separated by runs of spaces and the
    default distro's row starts with '*'; the header row (NAME /
    STATE / VERSION) and any other lines are skipped because the
    version column must be a number. Pure; smoke-tested.
    """
    entries = []
    for line in (text or "").splitlines():
        s = line.strip()
        if not s:
            continue
        default = s.startswith("*")
        if default:
            s = s[1:].strip()
        m = re.match(r"^(.+?)\s{2,}(\S+)\s{2,}(\d+)\s*$", s)
        if not m:
            continue
        entries.append({"name": m.group(1).strip(),
                        "state": m.group(2),
                        "version": int(m.group(3)),
                        "default": default})
    return entries


def ui_scale_for_dpi(dpi):
    """(scale, width, height) for the main window at a display DPI."""
    try:
        f = float(dpi) / 96.0
    except Exception:
        f = 1.0
    f = min(3.0, max(1.0, f))
    return (f, int(1000 * f), int(780 * f))


_CURL_METER = re.compile(
    r"^(\d{1,3})\s+\S+\s+\d{1,3}\s+\S+\s+\d+\s+\d+\s+\S+\s+\d+"
    r"\s+[\d:]+\s+[\d:]+\s+[\d:]+\s+\S+$")


def parse_progress_pct(line):
    """Progress percent in an output line, or None.

    Handles git-style "NN%" text and the curl progress meter
    (whose updates arrive \\r-separated inside one line; the last
    segment is the newest). Pure; smoke-tested.
    """
    seg = (line or "").replace("\r", "\n").split("\n")[-1].strip()
    found = re.findall(r"(\d+(?:\.\d+)?)\s*%", seg)
    if found:
        try:
            return float(found[-1])
        except Exception:
            return None
    m = _CURL_METER.match(seg)
    if m:
        try:
            return float(m.group(1))
        except Exception:
            return None
    return None


def parse_apt_status(line):
    """Percent from an apt Status-Fd line (pmstatus/dlstatus), or None."""
    parts = (line or "").split(":")
    if len(parts) >= 3 and parts[0] in ("pmstatus", "dlstatus"):
        try:
            return float(parts[2])
        except Exception:
            return None
    return None


def ubuntu_version(name):
    """(major, minor) of an Ubuntu distro name, or None."""
    m = re.search(r"(\d{2})\.(\d{2})", name or "")
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)))


_SENT_END = re.compile(
    r"(?<=[。．！？])\s*"
    r"|(?<=[.!?])\s+(?=[A-ZÀ-ÞА-Я0-9\u3040-\u30ff\u4e00-\u9fff\uac00-\ud7a3])")

_LIST_MARK = re.compile(r"^(\s*\d{1,3})([.．])")


def one_sentence_per_line(text):
    """Break a body text so each sentence starts on its own line."""
    out = []
    for line in (text or "").split("\n"):
        # Round 31: a line-start list marker ("1. ",
        # "2．") is not a sentence end - the numbered
        # steps on the WSL-prep and ESP pages rendered
        # the number alone on its own line. Protect
        # the marker's punctuation while splitting.
        m = _LIST_MARK.match(line)
        if m:
            _ph = "\x01" if m.group(2) == "." else "\x02"
            line = m.group(1) + _ph + line[m.end():]
        parts = [q for q in _SENT_END.split(line) if q != ""]
        out.extend(parts if parts else [""])
    return "\n".join(out).replace("\x01", ".").replace(
        "\x02", "．")


def pick_distro(entries, configured):
    """Choose the distro to use from a parsed --list table.

    The configured name wins when it is installed. Otherwise the
    default distro (the '*' row) is used, falling back to the first
    entry; None when no distro is installed at all. Pure;
    smoke-tested.
    """
    names = [e.get("name") for e in (entries or [])]
    if configured and configured in names:
        return configured
    if configured:
        # Round 21: case-insensitive match, mirroring
        # _setup_proxy's _matched loop - a case-variant
        # typed name of an installed distro resolves to
        # the CANONICAL installed spelling, never to the
        # default distro (which would silently run every
        # later WSL step in the wrong distro).
        _cf = configured.casefold()
        for _n in names:
            if _n and _n.casefold() == _cf:
                return _n
    for e in (entries or []):
        if e.get("default"):
            return e.get("name")
    return names[0] if names else None


def wsl_check_decision(entries, want, user_set):
    """Decide the WSL check outcome for a parsed distro list.

    Returns (action, picked):
    - ("ok", name): proceed with `name` - the configured name
      when it is installed (canonically spelled by pick_distro),
      otherwise the pick_distro fallback (the '*' default row,
      else the first entry).
    - ("fail_name", None): `want` is a name the USER typed that
      no installed distro matches - a failure with the
      name-mismatch guidance, never a silent swap to another
      distro (later WSL steps would run in the wrong one).
    - ("fail_none", None): no distro is installed at all.

    A field the user never edited still holds the app's own
    initial value (WSL_DISTRO_DEFAULT, pre-filled at launch and
    never saved): that is not a user choice, so a missing
    initial value falls back like an empty field - the
    behaviour confirmed on the user's hardware on 2027-01-01.
    Pure; smoke-tested.
    """
    names = [e.get("name") for e in (entries or [])]
    if want and any((n or "").lower() == want.lower()
                    for n in names):
        return ("ok", pick_distro(entries, want))
    if not entries:
        return ("fail_none", None)
    if want and user_set:
        return ("fail_name", None)
    return ("ok", pick_distro(entries, want))


# ---- Session log file (the on-screen log is also saved) ----
LOG_DIR = DATA_DIR / "logs"


def log_slice(hist, base, mark):
    """The log lines from an absolute mark onward.

    `hist` holds the newest lines in memory and `base` counts
    the lines already dropped from its front, so a mark taken
    earlier (base + len(hist) at that moment) still resolves
    after trimming. Pure; smoke-tested.
    """
    start = max(0, mark - base)
    return list(hist[start:])


def _reserve_log_path(base_dir: Path, stamp: str) -> Path:
    path = base_dir / f"session-{stamp}.log"
    n = 2
    while True:
        try:
            # Reserve the name now: two instances started in
            # the same second must not pick the same file and
            # truncate each other's log.
            path.touch(exist_ok=False)
            return path
        except FileExistsError:
            path = base_dir / f"session-{stamp}-{n}.log"
            n += 1


def session_log_path(now=None) -> Path:
    """A fresh timestamped log file path under app_data/logs/.

    The stamp has one-second resolution; when a file with that
    name already exists (a relaunch within the same second), a
    numeric suffix is added so the earlier session's log is
    never truncated away.
    """
    import datetime
    stamp = (now or datetime.datetime.now()).strftime("%Y%m%d-%H%M%S")
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
    except Exception:
        pass
    try:
        return _reserve_log_path(LOG_DIR, stamp)
    except OSError:
        # The logs folder exists but cannot be written (the
        # app sits in a read-only location): the app must
        # still start, so the session log goes to the temp
        # folder instead. If even that fails, hand back the
        # plain path; the save-failure notice covers it.
        try:
            return _reserve_log_path(Path(tempfile.gettempdir()),
                                     stamp)
        except OSError:
            return LOG_DIR / f"session-{stamp}.log"


# ---- Bundled ADB (Android platform-tools) + LAN device detection ----
# The official Windows platform-tools adb is bundled under tools/adb/
# (see tools/adb/NOTICE.txt) so the user installs no toolchain. The
# detection method follows the same idea as qRemoteLan's scan_tcp_port
# (scan the local subnet for TCP 5555), reimplemented here.
ADB_EXE_NAME = "adb.exe"  # only the Windows binary is bundled (Windows 10 app)
ADB_BUNDLE_FILES = ["adb.exe", "AdbWinApi.dll", "AdbWinUsbApi.dll"]
ADB_CANDIDATES = [
    APP_DIR / "tools" / "adb" / ADB_EXE_NAME,
    ROOT_DIR / "app" / "tools" / "adb" / ADB_EXE_NAME,
    ROOT_DIR / "tools" / "adb" / ADB_EXE_NAME,
]
ADB_PORT = 5555


def portal_host(raw):
    """The Portal's host part of a typed address.

    A pasted value may carry the port ("192.168.1.10:5555") or
    stray spaces; every consumer builds "host:5555" itself, so
    anything past the first colon is dropped here. Pure;
    smoke-tested.
    """
    return (raw or "").strip().split(":")[0].strip()


def norm_drive(d):
    """Normalize a drive designator to the "E:\\" form used by
    list_removable_drives(), whatever case or trailing slash was
    typed. Pure; smoke-tested."""
    t = (d or "").strip().upper().rstrip("\\/")
    return (t + "\\") if t else ""


# Child processes currently running (adb, esptool, wsl.exe...),
# so the app can stop them when it closes instead of leaving
# transfers and flashes running after the window is gone.
_LIVE_PROCS = set()
_LIVE_LOCK = threading.Lock()
_APP_CLOSING = False


def _register_proc(proc):
    if _APP_CLOSING:
        # The app is closing: a process registered now would
        # never be seen by _on_close's snapshot, so stop it
        # immediately instead of registering it.
        try:
            proc.terminate()
        except Exception:
            pass
        return
    with _LIVE_LOCK:
        if not _APP_CLOSING:
            _LIVE_PROCS.add(proc)
            return
    # Round 37: the closing flag was set while this call
    # waited for the lock - _on_close's sweep snapshots
    # under the same lock, so its snapshot is already
    # taken and registering now would leak the process
    # past the close. Terminate it instead, exactly as
    # the closing branch above does.
    try:
        proc.terminate()
    except Exception:
        pass


def _unregister_proc(proc):
    with _LIVE_LOCK:
        _LIVE_PROCS.discard(proc)


def adb_path():
    """First existing bundled adb candidate, or the packaged path if none."""
    for p in ADB_CANDIDATES:
        if p.exists():
            return p
    return ADB_CANDIDATES[0]


def adb_bundled():
    """True when all three bundled platform-tools files are present."""
    folder = adb_path().parent
    return all((folder / name).is_file() for name in ADB_BUNDLE_FILES)


def local_subnet_hosts():
    """Host addresses of this machine's primary /24 LAN. Never raises."""
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("8.8.8.8", 80))
            own = probe.getsockname()[0]
        finally:
            probe.close()
        base = own.rsplit(".", 1)[0]
        return [f"{base}.{i}" for i in range(1, 255)
                if f"{base}.{i}" != own]
    except Exception:
        return []


def _adb_port_open(host, timeout=0.5):
    try:
        with socket.create_connection((host, ADB_PORT), timeout=timeout):
            return True
    except Exception:
        return False


def _adb_confirm(host):
    """Confirm `host` is an Android device over the bundled adb.

    Connects with adb, then reads getprop values. Returns a one-line
    description, or "" when adb is missing or the device does not
    answer as an Android device. Never raises.
    """
    adb = adb_path()
    if not adb.exists():
        return ""
    target = f"{host}:{ADB_PORT}"
    flags = 0x08000000 if IS_WIN else 0
    try:
        run_capture([str(adb), "connect", target],
                    timeout=15, creationflags=flags)
        rc, out_text, _err = run_capture(
            [str(adb), "-s", target, "shell",
             "getprop ro.product.model; getprop ro.build.version.release"],
            timeout=15, creationflags=flags)
        lines = [ln.strip() for ln in out_text.splitlines() if ln.strip()]
        if rc != 0 or not lines:
            return ""
        model = lines[0]
        release = lines[1] if len(lines) > 1 else ""
        desc = target + (f" {model}" if model else "")
        desc += (f" (Android {release})" if release else "")
        return desc
    except Exception:
        return ""


def detect_adb_devices():
    """Android devices answering on ADB port 5555 on the local LAN.

    Scans the local /24 subnet with a thread pool for open TCP 5555,
    then confirms each open host with the bundled adb (connect +
    getprop). Returns a list of description strings. Never raises.
    """
    devices = []
    try:
        hosts = local_subnet_hosts()
        if not hosts:
            return devices
        open_hosts = []
        with ThreadPoolExecutor(max_workers=64) as pool:
            for host, is_open in zip(hosts, pool.map(_adb_port_open, hosts)):
                if is_open:
                    open_hosts.append(host)
        _confirm_deadline = (time.monotonic()
                             + ADB_CONFIRM_BUDGET_S)
        for host in open_hosts:
            if time.monotonic() > _confirm_deadline:
                break
            desc = _adb_confirm(host)
            if desc:
                devices.append(desc)
    except Exception:
        pass
    return devices


def parse_drop_data(data) -> str:
    """First file path in a tkinterdnd2 <<Drop>> event's data string.

    Dropped paths containing spaces arrive wrapped in braces, e.g.
    "{C:/Users/a/My Apps/app.apk}"; several files arrive separated by
    spaces/braces. Returns "" for empty data. Pure; smoke-tested.
    """
    s = (data or "").strip()
    if not s:
        return ""
    if s.startswith("{"):
        end = s.find("}")
        if end > 0:
            return s[1:end]
        return s.strip("{}")
    return s.split()[0]


def adb_install_cmds(adb, apk_path, target=None):
    """Command lists that install an APK with the bundled adb.

    With a network `target` ("IP:5555") an `adb connect` runs first and
    the install is pinned to that device with -s; a found serial
    target (no colon) is pinned with -s only, with NO connect.
    Without a target the install goes to the default (USB)
    device. -r reinstalls in place when the app is already
    installed. Pure; smoke-tested.
    """
    cmds = []
    if target and ":" in str(target):
        # A network target ("IP:5555"): connect first, then
        # pin the install to it with -s.
        cmds.append([str(adb), "connect", str(target)])
    base = [str(adb)]
    if target:
        # A found serial (no colon - e.g. a USB serial) is
        # pinned with -s only: a bogus `adb connect <serial>`
        # can fail the whole install.
        base += ["-s", str(target)]
    cmds.append(base + ["install", "-r", str(apk_path)])
    return cmds


def list_wifi_adapters():
    """Names of Wi-Fi adapters visible to Windows. Never raises.

    On Windows it asks PowerShell for physical adapters whose name or
    description mentions Wi-Fi/Wireless/WLAN/802.11; the built-in adapter
    and any USB adapter both appear, and the user picks the USB one for
    the 'external' route. Returns [] elsewhere / on any failure.
    """
    if not IS_WIN:
        return []
    try:
        ps = ("Get-NetAdapter -Physical | Where-Object { "
              "$_.Name -match 'Wi-Fi|Wireless|WLAN' -or "
              "$_.InterfaceDescription -match 'Wi-Fi|Wireless|WLAN|802\\.11' "
              "} | ForEach-Object { $_.Name }")
        _rc, out_text, _err = run_capture(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
            timeout=20, creationflags=0x08000000)
        return [ln.strip() for ln in out_text.splitlines() if ln.strip()]
    except Exception:
        return []


def list_removable_drives():
    """Drive roots that a Pi image may be written to. Never raises.

    On Windows: logical drives whose type is REMOVABLE (USB card readers
    / SD adapters). On other systems: /dev/sd* and /dev/mmcblk* names
    (listing only; writing is Windows-only in this app).
    """
    drives = []
    if IS_WIN:
        try:
            mask = ctypes.windll.kernel32.GetLogicalDrives()
            get_type = ctypes.windll.kernel32.GetDriveTypeW
            for i in range(26):
                if mask & (1 << i):
                    root = f"{chr(65 + i)}:\\"
                    if get_type(root) == 2:  # DRIVE_REMOVABLE
                        drives.append(root)
        except Exception:
            drives = []
    else:
        drives = sorted(glob.glob("/dev/sd?") + glob.glob("/dev/mmcblk?"))
    return drives


def _open_volume_for_write(target: str):
    """Open a Windows volume for raw writing.

    A mounted volume cannot be opened for writing with a plain
    open(): the file system holds it and the open is denied even
    for administrators. The volume must be opened with
    CreateFileW, locked (FSCTL_LOCK_VOLUME) and dismounted
    (FSCTL_DISMOUNT_VOLUME) first - the sequence disk-imaging
    tools use. Returns (handle, file object). Raises OSError
    with the failing step in the message.
    """
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
        wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD,
        wintypes.HANDLE]
    GENERIC_WRITE = 0x40000000
    SHARE_RW = 0x00000001 | 0x00000002
    OPEN_EXISTING = 3
    FSCTL_LOCK_VOLUME = 0x00090018
    FSCTL_DISMOUNT_VOLUME = 0x00090020
    handle = kernel32.CreateFileW(
        target, GENERIC_WRITE, SHARE_RW, None, OPEN_EXISTING,
        0, None)
    if not handle or handle == wintypes.HANDLE(-1).value:
        raise OSError(
            f"open volume failed (error "
            f"{ctypes.get_last_error()})")
    try:
        returned = wintypes.DWORD(0)
        locked = False
        for _ in range(10):
            if kernel32.DeviceIoControl(
                    handle, FSCTL_LOCK_VOLUME, None, 0, None, 0,
                    ctypes.byref(returned), None):
                locked = True
                break
            time.sleep(0.5)
        if not locked:
            raise OSError(
                f"lock volume failed (error "
                f"{ctypes.get_last_error()})")
        if not kernel32.DeviceIoControl(
                handle, FSCTL_DISMOUNT_VOLUME, None, 0, None, 0,
                ctypes.byref(returned), None):
            raise OSError(
                f"dismount volume failed (error "
                f"{ctypes.get_last_error()})")
    except Exception:
        kernel32.CloseHandle(handle)
        raise
    import msvcrt
    fd = msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
    return handle, os.fdopen(fd, "wb", buffering=0)


def _rm_part_wsl(distro):
    """Best-effort removal of a leftover in-WSL .part after a
    failed inbound copy step (the canonical zip is left
    untouched by construction: mv runs only after the .part
    verifies). Never raises."""
    try:
        run_capture(
            ["wsl.exe", *wsl_distro_segment(distro), "--exec",
             "bash", "-c",
             f'timeout 30 rm -f "$HOME/Q-HEN/{DECRYPTED_ZIP_NAME}.part"'],
            timeout=90, creationflags=0x08000000)
    except Exception:
        pass


def write_pi_image(drive: str, logln, on_progress=None,
                   progress_deadline_s=300) -> bool:
    """Write the Pi image to `drive`, decompressing .xz on the fly.

    DESTRUCTIVE: everything on the target drive/card is erased. The GUI
    asks for confirmation twice before calling this. The Windows
    path locks and dismounts the volume before writing (a plain
    open is denied on mounted volumes). Unverified on real
    hardware.
    """
    if not IS_WIN:
        logln("need_win")
        return False
    img = pi_image_path()
    if not img.exists():
        logln(f"missing: {img}")
        return False
    root = (drive or "").strip()
    if not root:
        logln("u_none_drive")
        return False
    target = "\\\\.\\" + root.rstrip("\\")  # e.g. \\.\E:
    _written_sha = hashlib.sha256()
    _written_len = [0]
    # Round 16 progress deadline: a hung volume/driver can
    # hold the caller's pi_write guard indefinitely with a
    # frozen progress dialog, so if no chunk completes for
    # progress_deadline_s seconds the write aborts and the
    # caller fails the operation. The deadline is enforced
    # at chunk boundaries only - a single already-blocked
    # OS write/read call cannot be interrupted in-process,
    # and that is the enforceable surface.
    _last_prog = [time.monotonic()]
    # Round 25 (A4): _last_prog[0] is the current byte-progress
    # WINDOW start time and _win_bytes[0] the byte total at
    # that start (see the three loops below); it is no longer
    # a per-chunk cadence stamp.
    _win_bytes = [0]
    logln(f"PI-IMAGE {img} -> {target}")
    try:
        opener = lzma.open if img.suffix == ".xz" else open
        total_in = img.stat().st_size
        if img.suffix == ".xz":
            # The write loop counts decompressed bytes, so
            # the total must be the decompressed size: count
            # it in one pass first (the compressed file size
            # as the total showed well over 100%).
            try:
                n = 0
                # Round 24: the no-progress deadline also
                # covers this pre-count pass (checked at
                # chunk boundaries, like the write and
                # read-back loops below): a decompression
                # that stops completing chunks aborts here
                # instead of reading forever with no
                # deadline. A single blocked OS read stays
                # uninterruptible (the acknowledged case
                # above).
                # Round 25 (A4): byte-progress window -
                # _pc_last is the window start time and
                # _pc_win the decompressed byte total at
                # that start; a window with < 1 MiB of
                # advance aborts, however often tiny
                # chunks completed inside it.
                _pc_last = time.monotonic()
                _pc_win = 0
                with lzma.open(img, "rb") as cnt:
                    while True:
                        b = cnt.read(8 * 1024 * 1024)
                        if not b:
                            break
                        n += len(b)
                        _pc_now = time.monotonic()
                        # Round 26 (B2): charge every
                        # elapsed window - expected
                        # advance 1048576 bytes per window
                        # (see pi_progress_window).
                        _pc_abort, _pc_last, _pc_win = \
                            pi_progress_window(
                                _pc_last, _pc_win, _pc_now, n,
                                progress_deadline_s)
                        if _pc_abort:
                            logln(
                                "PI-IMAGE size pre-count "
                                "aborted: no progress for "
                                f"{progress_deadline_s} s")
                            return False
                if n == 0:
                    # A well-formed xz stream of empty
                    # content verifies as a stream but holds
                    # no image: fail BEFORE the volume is
                    # opened, never "write" nothing and
                    # report success.
                    logln("PI-IMAGE image decompresses to "
                          "zero bytes; refusing to write")
                    return False
                total_in = n
                # Round 17: the no-progress deadline
                # measures the WRITE pass, not this
                # pre-count: reset its base now that the
                # pre-count has completed, or a pre-count
                # over the deadline makes the write loop
                # abort immediately as "no progress". No
                # on_progress call is made during the
                # pre-count: the callback shape is
                # (done, total) and the total is exactly
                # what the pre-count is discovering, so no
                # honest percentage exists yet (a total of
                # 0 is ignored by the caller, and the
                # compressed size would report a wrong
                # percentage). The chunk-boundary
                # limitation above is unchanged.
                # Round 20: liveness during this pass is
                # carried by the CALLER's heartbeat (the
                # _write_pi_confirmed worker's 15 s
                # heartbeat posts progress while this pass
                # runs) - no percentage is faked here.
                _last_prog[0] = time.monotonic()
                _win_bytes[0] = 0
            except Exception as exc:  # noqa: BLE001
                # A pre-count failure means the image cannot
                # be decompressed end to end: abort BEFORE the
                # volume is opened instead of writing an
                # image already known to be unreadable.
                logln(f"PI-IMAGE size pre-count failed: {exc}")
                return False
        read_in = 0
        _handle, dst = _open_volume_for_write(target)
        with opener(img, "rb") as src, dst:
            while True:
                chunk = src.read(4 * 1024 * 1024)
                if not chunk:
                    break
                _written_sha.update(chunk)
                _written_len[0] += len(chunk)
                view = memoryview(chunk)
                while view:
                    n = dst.write(view)
                    if not n:
                        raise OSError("short write to the volume")
                    view = view[n:]
                read_in += len(chunk)
                # Round 25 (A4): byte-progress window on
                # bytes WRITTEN (read_in == bytes taken
                # from src and fully written above).
                _w_now = time.monotonic()
                # Round 26 (B2): charge every elapsed
                # window - expected advance 1048576
                # bytes per window (see
                # pi_progress_window).
                _w_abort, _last_prog[0], _win_bytes[0] = \
                    pi_progress_window(
                        _last_prog[0], _win_bytes[0], _w_now,
                        read_in, progress_deadline_s)
                if _w_abort:
                    logln("PI-IMAGE write aborted: no "
                          f"progress for {progress_deadline_s} s")
                    return False
                if on_progress is not None:
                    try:
                        on_progress(read_in, total_in)
                    except Exception:
                        pass
            dst.flush()
        # Read-back verification: a write that cannot be read
        # back byte-for-byte is not a written image, however
        # cleanly the write calls returned.
        try:
            _rb_sha = hashlib.sha256()
            _rb_left = _written_len[0]
            # Round 25 (A4): fresh byte-progress window
            # for the read-back pass (bytes read).
            _last_prog[0] = time.monotonic()
            _win_bytes[0] = 0
            with open(target, "rb") as _rb:
                while _rb_left > 0:
                    _b = _rb.read(min(4 * 1024 * 1024, _rb_left))
                    if not _b:
                        break
                    _rb_sha.update(_b)
                    _rb_left -= len(_b)
                    _rb_read = _written_len[0] - _rb_left
                    _rb_now = time.monotonic()
                    # Round 26 (B2): charge every elapsed
                    # window - expected advance 1048576
                    # bytes per window (see
                    # pi_progress_window).
                    _rb_abort, _last_prog[0], _win_bytes[0] = \
                        pi_progress_window(
                            _last_prog[0], _win_bytes[0],
                            _rb_now, _rb_read,
                            progress_deadline_s)
                    if _rb_abort:
                        logln("PI-IMAGE read-back aborted: "
                              "no progress for "
                              f"{progress_deadline_s} s")
                        return False
                    # Round 20: the read-back pass reports
                    # progress through the same callback -
                    # its total is known exactly (the written
                    # byte count), so (read, total_written)
                    # is an honest percentage, and the
                    # dialog no longer sits at 100% for the
                    # whole verification pass.
                    if on_progress is not None:
                        try:
                            on_progress(
                                _written_len[0] - _rb_left,
                                _written_len[0])
                        except Exception:
                            pass
            if _rb_left != 0 or _rb_sha.digest() != _written_sha.digest():
                logln("PI-IMAGE read-back verification FAILED")
                return False
        except Exception as exc:  # noqa: BLE001
            logln(f"PI-IMAGE read-back failed: {exc}")
            return False
        return True
    except Exception as exc:  # noqa: BLE001
        logln(f"ERROR: {exc}")
        return False


def pi_progress_window(window_start, window_start_bytes,
                       now, total_bytes, deadline_s):
    """Round 26 (B2): charge a byte-progress window for ALL
    elapsed windows, not just the one ending at the check.
    Returns (abort, new_window_start, new_window_start_bytes).
    When `now` is at least one deadline past the window
    start, the expected advance is one MiB per elapsed
    window; an advance below that aborts, otherwise the
    window start advances by the whole windows consumed
    and the byte base by exactly the expected amount, so
    surplus advance carries into the next window. A check
    inside the first window changes nothing. Pure;
    smoke-tested."""
    _elapsed = now - window_start
    if _elapsed < deadline_s:
        return (False, window_start, window_start_bytes)
    _windows = int(_elapsed // deadline_s)
    _expected = _windows * 1048576
    if total_bytes - window_start_bytes < _expected:
        return (True, window_start, window_start_bytes)
    return (False, window_start + _windows * deadline_s,
            window_start_bytes + _expected)


def _esptool_base():
    """Base command of the bundled esptool, or None if no flasher bundled."""
    exe = TOOLS_DIR / ("esptool.exe" if IS_WIN else "esptool")
    script = TOOLS_DIR / "esptool.py"
    if exe.exists():
        return [str(exe)]
    if script.exists() and not getattr(sys, "frozen", False):
        return [sys.executable, str(script)]
    # Frozen build with no esptool.exe bundled: sys.executable
    # is this app itself, so the script fallback would spawn
    # the app as if it were esptool. Returning None makes the
    # detect/flash callers fail clearly ("missing") instead.
    return None


def esptool_cmd(model_label: str, port: str, fw: Path):
    """Build the bundled-esptool write command, or None if no flasher bundled."""
    chip = ESP_MODELS[model_label][0]
    base = _esptool_base()
    if base is None:
        return None
    return base + ["--chip", chip, "--port", port, "--baud", "460800",
                   "write_flash", "0x0", str(fw)]


def parse_chip_model(text):
    """Map esptool's 'Chip is ...' line to an ESP_MODELS label, or None.

    esptool prints e.g. 'Chip is ESP32-C3 (revision v0.4)',
    'Chip is ESP32-S3 (revision v0.2)', or for the original ESP32
    'Chip is ESP32-D0WD-V3 (revision v3.1)'. Only the original
    ESP32's own part names map to ESP32-WROOM-32; a different
    variant (ESP32-C6 and later) returns None, so the user
    picks the model by hand instead of being shown a wrong one.
    """
    if not text:
        return None
    for line in str(text).splitlines():
        line = line.strip()
        if line.startswith("Chip is "):
            desc = line[len("Chip is "):].strip()
            if desc.startswith("ESP32-C3"):
                return "ESP32-C3"
            if desc.startswith("ESP32-S3"):
                return "ESP32-S3"
            if (desc.startswith("ESP32-D")
                    or desc.startswith("ESP32-S0WD")
                    or desc.startswith("ESP32-U4WDH")
                    or desc.startswith("ESP32-PICO")
                    or desc == "ESP32"):
                return "ESP32-WROOM-32"
            return None
    return None


def detect_esp_model(port):
    """Identify the chip connected on `port`, or None. Never raises.

    Runs the bundled esptool's read-only `flash_id` with no --chip, so
    esptool auto-detects the chip while connecting, and parses its
    'Chip is ...' line. Returns None when the tool is not bundled, the
    run fails, or it does not finish within 30 seconds.
    """
    try:
        if not port:
            return None
        base = _esptool_base()
        if base is None:
            return None
        cmd = base + ["--port", str(port), "flash_id"]
        _rc, out_text, _err = run_capture(
            cmd, timeout=30, merge_stderr=True,
            creationflags=0x08000000 if IS_WIN else 0)
        return parse_chip_model(out_text or "")
    except Exception:  # noqa: BLE001
        return None


def flash_esp(model_label: str, port: str, logln) -> bool:
    """Write the bundled firmware for `model_label` to `port`.

    Stops (returns False, reason logged) when the firmware file or the
    bundled flasher is not present yet - both are Unverified until the
    esp-original/ step and packaging provide them. Real-hardware Unverified.
    """
    if not IS_WIN:
        logln("need_win")
        return False
    fw = firmware_path(model_label)
    if not fw.exists():
        logln(f"missing: {fw}")
        return False
    cmd = esptool_cmd(model_label, port, fw)
    if cmd is None:
        logln(f"missing: {TOOLS_DIR / 'esptool'}")
        return False
    logln("$ " + " ".join(cmd))
    try:
        proc, lines = popen_lines(
            cmd, creationflags=0x08000000 if IS_WIN else 0)
        # Outer deadline: 600 s is generous for a full
        # write_flash at 460800 baud (the bundled firmwares
        # are a few MB), and bounds a hung esptool the way
        # detect_esp_model's 30 s bounds its read-only run.
        _wd_done, _wd_state = _arm_popen_watchdog(proc, 600)
        _verified = False
        # The watchdog stays armed across the wait below: an
        # esptool that closes stdout but never exits must be
        # killed at the same 600 s deadline, not waited on
        # forever with the watchdog already disarmed.
        _flash_start = time.monotonic()
        _line_exc = None
        try:
            _lines_iter = iter(lines)
            for line in _lines_iter:
                logln(line.rstrip())
                # esptool 4.8.1 confirms a write_flash with
                # "Wrote <n> bytes ..." and verifies with
                # "Hash of data verified.": exit code 0 without
                # either line is not a proven write.
                if "Hash of data verified" in line \
                        or ("Wrote " in line and " bytes" in line):
                    _verified = True
        except Exception as exc:  # noqa: BLE001
            # A line-loop failure still reaches the bounded
            # wait/kill below, instead of leaving the process
            # running while the caller reports failure.
            _line_exc = exc
        try:
            _left = 600 - (time.monotonic() - _flash_start)
            try:
                _rc = proc.wait(timeout=max(0.1, _left))
            except subprocess.TimeoutExpired:
                _wd_state["timed_out"] = True
                try:
                    proc.kill()
                except Exception:  # noqa: BLE001
                    pass
                try:
                    _rc = proc.wait(timeout=30)
                except Exception:  # noqa: BLE001
                    _rc = None
        finally:
            _wd_done.set()
        if _wd_state["timed_out"]:
            logln("ESP flash: timed out after 600 s")
            return False
        if _line_exc is not None:
            raise _line_exc
        if _rc != 0:
            return False
        if not _verified:
            logln("ESP flash: esptool exited 0 without a "
                  "write verification line; treating as failed")
            return False
        return True
    except Exception as exc:  # noqa: BLE001
        logln(f"ERROR: {exc}")
        return False


# ---- Auto update: Q-HEN release archive + this app itself ----
# Both checks run in background threads at startup and never raise into
# the GUI: any failure (network, parse, disk) is only logged.
#
# Q-HEN: the publisher ships Q-HEN.zip plus Q-HEN.zip.sha256 on the
# "latest" release of TheOfficialFloW/Q-HEN. The remote SHA-256 is
# compared with the marker app_data/qhen/installed.sha256; when it
# differs (or nothing is installed yet) the archive is downloaded,
# verified against the publisher's SHA-256, and only then kept.
#
# Self update: the latest release of this app's own GitHub repo is
# checked against BUILD. A newer exe is downloaded into
# app_data/update/ and recorded in pending.json; the swap itself
# happens at the NEXT startup, before the GUI opens, through a helper
# batch file (a running exe cannot overwrite itself). The swap only
# runs for the frozen (PyInstaller) exe, never for a source checkout.
QHEN_DIR = DATA_DIR / "qhen"
QHEN_ZIP_NAME = "Q-HEN.zip"
QHEN_SHA_URL = ("https://github.com/TheOfficialFloW/Q-HEN/releases/"
                "download/latest/Q-HEN.zip.sha256")
QHEN_ZIP_URL = ("https://github.com/TheOfficialFloW/Q-HEN/releases/"
                "download/latest/Q-HEN.zip")
QHEN_MARKER_NAME = "installed.sha256"
SELFUPD_DIR = DATA_DIR / "update"
SELFUPD_API_URL = ("https://api.github.com/repos/yyoossk/"
                   "psportal-qhen-win10-esp/releases/latest")
SELFUPD_EXE_NAME = "PS.Portal.Q-HEN.for.Windows.exe"
SELFUPD_PENDING_NAME = "pending.json"
SELFUPD_FAILED_NAME = "pending.failed.json"
# Launch marker for the apply batch, in DATA_DIR itself:
# apply_pending_update releases apply.lock after launching
# the batch and exits windowless, so a second launch during
# that silent window would otherwise re-enter, rewrite
# apply_update.bat under the running batch and launch a
# competing batch. The marker (pending tag + epoch seconds)
# is written immediately after the batch has been launched
# successfully; a
# same-tag marker younger than this age makes a later launch
# leave pending.json untouched. Older or other-tag markers
# are ignored (and may be overwritten).
SELFUPD_LAUNCHED_NAME = "apply.launched"
SELFUPD_LAUNCHED_MAX_AGE = 300


def apply_launched_blocks(text, tag, now=None):
    """True when an apply.launched marker `text` names `tag`
    and is younger than SELFUPD_LAUNCHED_MAX_AGE seconds at
    `now` (epoch seconds; default: the current time). A stale
    or other-tag marker does not block. Never raises; pure
    apart from the default clock read, smoke-tested."""
    try:
        data = json.loads(text or "")
        if data.get("tag") != tag:
            return False
        ts = data.get("ts")
        if not isinstance(ts, (int, float)):
            return False
        if now is None:
            now = time.time()
        age = now - float(ts)
        return 0 <= age < SELFUPD_LAUNCHED_MAX_AGE
    except Exception:  # noqa: BLE001
        return False
HTTP_TIMEOUT = 60
# The socket timeout above bounds a single read, not the whole
# transfer: a server that drips a little data every few seconds
# would keep a transfer alive forever. These bound the total.
HTTP_READ_DEADLINE = 120
HTTP_DOWNLOAD_DEADLINE = 3600


def _http_open(url):
    req = urllib.request.Request(
        url, headers={"User-Agent": f"PSPortalQHENforWindows/{BUILD}"})
    return urllib.request.urlopen(req, timeout=HTTP_TIMEOUT)


def _http_read(url) -> bytes:
    deadline = time.monotonic() + HTTP_READ_DEADLINE
    chunks = []
    with _http_open(url) as resp:
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
            if time.monotonic() > deadline:
                raise TimeoutError("http read deadline exceeded")
    return b"".join(chunks)


def _http_download(url, dest: Path, on_progress=None) -> str:
    """Stream `url` to `dest`; returns the file's SHA-256 hex digest.

    on_progress(done, total) is called per chunk when given; total
    is the Content-Length or 0 when the server does not send one.
    """
    h = hashlib.sha256()
    deadline = time.monotonic() + HTTP_DOWNLOAD_DEADLINE
    with _http_open(url) as resp, open(dest, "wb") as out:
        try:
            total = int(resp.headers.get("Content-Length") or 0)
        except Exception:
            total = 0
        done = 0
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            out.write(chunk)
            done += len(chunk)
            if time.monotonic() > deadline:
                raise TimeoutError("http download deadline exceeded")
            if on_progress is not None:
                try:
                    on_progress(done, total)
                except Exception:
                    pass
    return h.hexdigest()


def parse_sha256_text(text: str) -> str:
    """First SHA-256 hex token in `text`, lowercased; "" when none.

    Accepts the publisher's "<sha256>  Q-HEN.zip" format as well as a
    bare hash (the form this app writes into its own marker file).
    """
    for token in (text or "").split():
        t = token.strip().lower()
        if len(t) == 64 and all(c in "0123456789abcdef" for c in t):
            return t
    return ""


def qhen_marker_path(qhen_dir: Path) -> Path:
    return Path(qhen_dir) / QHEN_MARKER_NAME


def read_qhen_marker(qhen_dir: Path) -> str:
    try:
        return parse_sha256_text(
            qhen_marker_path(qhen_dir).read_text(encoding="utf-8"))
    except Exception:
        return ""


def write_qhen_marker(qhen_dir: Path, sha: str):
    path = qhen_marker_path(qhen_dir)
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    tmp.write_text(sha + "\n", encoding="utf-8")
    os.replace(tmp, path)


def qhen_update_sync(on_state=None, on_progress=None,
                     on_phase=None) -> dict:
    """Check the Q-HEN release once and download it when it changed.

    Returns {"state": "ready" | "updated" | "failed", "sha": <the
    installed archive's SHA-256, or "" when nothing is installed>}.
    Never raises.
    """
    installed = read_qhen_marker(QHEN_DIR)
    mismatch = False
    try:
        QHEN_DIR.mkdir(parents=True, exist_ok=True)
        remote = parse_sha256_text(
            _http_read(QHEN_SHA_URL).decode("utf-8", "replace"))
        if not remote:
            return {"state": "failed", "sha": installed}
        zip_path = QHEN_DIR / QHEN_ZIP_NAME
        if installed == remote:
            # Until the file on disk is proven to be that
            # archive (or a fresh copy is downloaded), a
            # failure must not leave the display claiming the
            # old sha is installed.
            mismatch = True
        if installed == remote and zip_path.is_file():
            # The marker alone does not prove the file on disk is
            # still that archive; re-hash it before calling it
            # installed.
            if on_phase is not None:
                # Round 21: the re-hash tail can take a
                # while on a large archive - announce the
                # phase so the caller's progress stays
                # visibly alive through it.
                try:
                    on_phase()
                except Exception:  # noqa: BLE001
                    pass
            import hashlib as _hl
            _h = _hl.sha256()
            with open(zip_path, "rb") as _fh:
                for _chunk in iter(lambda: _fh.read(1 << 20), b""):
                    _h.update(_chunk)
            if _h.hexdigest() == remote:
                return {"state": "ready", "sha": remote}
        if on_state is not None:
            on_state("updating")
        tmp = QHEN_DIR / (QHEN_ZIP_NAME + ".part")
        try:
            digest = _http_download(QHEN_ZIP_URL, tmp, on_progress)
            if digest != remote:
                tmp.unlink(missing_ok=True)
                return {"state": "failed",
                        "sha": "" if mismatch else installed}
            tmp.replace(zip_path)
        except Exception:
            tmp.unlink(missing_ok=True)
            raise
        write_qhen_marker(QHEN_DIR, remote)
        return {"state": "updated", "sha": remote}
    except Exception:
        return {"state": "failed", "sha": "" if mismatch else installed}


def selfupd_pending_path(upd_dir: Path) -> Path:
    return Path(upd_dir) / SELFUPD_PENDING_NAME


def sha256_of(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


_INSTANCE_LOCK = None


def _pid_alive(pid) -> bool:
    """True when pid is a running process AND is this exe.

    A bare PID is not enough: Windows reuses PIDs, so a lock
    left behind by a crashed run could otherwise point at an
    unrelated long-lived process and block every launch. The
    process image path must match this executable.
    """
    if os.name != "nt" or not pid:
        return False
    try:
        handle = ctypes.windll.kernel32.OpenProcess(
            0x1000, False, int(pid))
        if not handle:
            return False
        try:
            code = ctypes.c_ulong(0)
            ok = ctypes.windll.kernel32.GetExitCodeProcess(
                handle, ctypes.byref(code))
            if not ok or code.value != 259:  # STILL_ACTIVE
                return False
            buf = ctypes.create_unicode_buffer(32768)
            size = ctypes.c_ulong(len(buf))
            if not ctypes.windll.kernel32.QueryFullProcessImageNameW(
                    handle, 0, buf, ctypes.byref(size)):
                return False
            return (os.path.normcase(os.path.realpath(buf.value))
                    == os.path.normcase(
                        os.path.realpath(sys.executable)))
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    except Exception:  # noqa: BLE001
        return False


def acquire_instance_lock() -> bool:
    """Single-instance guard for the packaged app.

    A lock file in the data folder records the holder's PID.
    A lock whose PID is not running is stale (the app
    crashed) and is taken over. Any doubt allows the launch:
    the guard must never be the reason the app cannot start.
    """
    global _INSTANCE_LOCK
    if not getattr(sys, "frozen", False):
        return True
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        lock = DATA_DIR / "instance.lock"
        for _ in range(2):
            try:
                fd = os.open(lock,
                             os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except FileExistsError:
                pid = 0
                for _try in range(2):
                    try:
                        pid = int((lock.read_text(
                            encoding="utf-8", errors="replace")
                            .strip() or "0"))
                    except Exception:  # noqa: BLE001
                        pid = 0
                    if pid:
                        break
                    # The other instance may have created the
                    # file a moment ago and not written its
                    # PID yet: give it one short moment before
                    # judging the lock stale.
                    time.sleep(0.3)
                if pid and pid != os.getpid() and _pid_alive(pid):
                    return False
                if not pid:
                    # No PID yet and the file is brand new:
                    # the other instance is still starting.
                    # Judging it stale here is how two
                    # instances both get in, so a lock
                    # younger than a few seconds counts as
                    # held (the warning names the way out).
                    try:
                        age = time.time() - lock.stat().st_mtime
                    except Exception:  # noqa: BLE001
                        age = 99
                    if age < 3:
                        return False
                lock.unlink(missing_ok=True)
                continue
            os.write(fd, str(os.getpid()).encode())
            _INSTANCE_LOCK = (lock, fd)
            return True
    except Exception:  # noqa: BLE001
        return True
    return True


def release_instance_lock():
    global _INSTANCE_LOCK
    try:
        if _INSTANCE_LOCK is not None:
            lock, fd = _INSTANCE_LOCK
            _INSTANCE_LOCK = None
            os.close(fd)
            # Remove the file only while it still records
            # this process: after a takeover it belongs to
            # the instance that took it over.
            try:
                if (lock.read_text(
                        encoding="utf-8", errors="replace")
                        .strip() == str(os.getpid())):
                    lock.unlink(missing_ok=True)
            except Exception:  # noqa: BLE001
                pass
    except Exception:  # noqa: BLE001
        pass


_APPLY_LOCK = None
# Outcome detail of the most recent acquire_apply_lock call:
# {"live": True} only when a LIVE holder (recorded PID alive
# with a matching process image, or a brand-new lock whose
# holder is still starting) made acquisition fail; "error"
# carries the reason for every other failure (an exception,
# an unremovable stale lock, an unreadable lock). Only the
# live case may be treated as an apply in flight.
_APPLY_LOCK_FAILURE = {"live": False, "error": None}


def acquire_apply_lock() -> bool:
    """Exclusive lock for the self-update apply path.

    apply_pending_update runs before any instance lock is
    held, so two near-simultaneous launches could both pass
    its lock-PID peek and spawn two apply batches racing the
    same files. This lock (its own file, held with the same
    pid-liveness discipline as the instance lock) is held
    across the batch write + launch; a launch that cannot
    acquire it skips the apply quietly and leaves the
    pending record in place.

    Round 16: False no longer conflates every failure.
    _APPLY_LOCK_FAILURE records WHY: "live" is set only for
    a live holder (recorded PID alive with a matching
    process image, or a brand-new lock whose holder is
    still starting); any other failure (an exception, a
    stale lock that cannot be removed, an unreadable lock)
    sets "error" instead, and the caller treats that case
    as "none" (the GUI path) rather than an in-flight
    apply - a stale-but-unremovable lock must not make
    every launch exit silently forever."""
    global _APPLY_LOCK
    _APPLY_LOCK_FAILURE["live"] = False
    _APPLY_LOCK_FAILURE["error"] = None
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        lock = DATA_DIR / "apply.lock"
        for _ in range(2):
            try:
                fd = os.open(lock,
                             os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except FileExistsError:
                pid = 0
                for _try in range(2):
                    try:
                        pid = int((lock.read_text(
                            encoding="utf-8", errors="replace")
                            .strip() or "0"))
                    except Exception:  # noqa: BLE001
                        pid = 0
                    if pid:
                        break
                    time.sleep(0.3)
                if pid and pid != os.getpid() and _pid_alive(pid):
                    _APPLY_LOCK_FAILURE["live"] = True
                    return False
                if not pid:
                    try:
                        age = time.time() - lock.stat().st_mtime
                    except Exception:  # noqa: BLE001
                        age = 99
                    if age < 3:
                        # Brand-new lock, holder still
                        # starting: a live holder in effect.
                        _APPLY_LOCK_FAILURE["live"] = True
                        return False
                try:
                    lock.unlink(missing_ok=True)
                except Exception as exc:  # noqa: BLE001
                    _APPLY_LOCK_FAILURE["error"] = (
                        "stale apply.lock could not be "
                        f"removed: {exc}")
                    return False
                continue
            os.write(fd, str(os.getpid()).encode())
            _APPLY_LOCK = (lock, fd)
            return True
    except Exception as exc:  # noqa: BLE001
        _APPLY_LOCK_FAILURE["error"] = (
            f"apply lock acquisition failed: {exc}")
        return False
    _APPLY_LOCK_FAILURE["error"] = (
        "apply lock could not be acquired after stale-lock "
        "takeover attempts")
    return False

def release_apply_lock():
    global _APPLY_LOCK
    try:
        if _APPLY_LOCK is not None:
            lock, fd = _APPLY_LOCK
            _APPLY_LOCK = None
            os.close(fd)
            try:
                if (lock.read_text(
                        encoding="utf-8", errors="replace")
                        .strip() == str(os.getpid())):
                    lock.unlink(missing_ok=True)
            except Exception:  # noqa: BLE001
                pass
    except Exception:  # noqa: BLE001
        pass


def write_selfupd_pending(upd_dir: Path, tag: str, size: int,
                          sha256: str = ""):
    record = {"tag": tag, "size": int(size)}
    if sha256:
        record["sha256"] = sha256
    # NOTE: started.txt is NOT deleted here. The deletion is
    # redundant (apply_pending_update unlinks a stale marker
    # before launching a batch, and the batch compares the
    # marker CONTENT to the expected tag, so a leftover
    # marker can never confirm a wrong run), and deleting it
    # at staging time could land between the running build's
    # marker write and the waiting batch's next poll,
    # rolling back a healthy build.
    path = selfupd_pending_path(upd_dir)
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(record), encoding="utf-8")
    os.replace(tmp, path)


def read_selfupd_pending(upd_dir: Path):
    """{"tag": str, "size": int} from pending.json, or None. Never raises."""
    try:
        data = json.loads(
            selfupd_pending_path(upd_dir).read_text(encoding="utf-8"))
        tag = data.get("tag")
        size = data.get("size")
        if isinstance(tag, str) and tag and isinstance(size, int) and size > 0:
            out = {"tag": tag, "size": size}
            sha = data.get("sha256")
            if isinstance(sha, str) and sha:
                out["sha256"] = sha
            return out
    except Exception:
        pass
    return None


def is_newer_tag(tag, current) -> bool:
    """True when `tag` is a later build than `current`.

    Build tags are YYYYMMDD-HHMM, so text order is time order.
    Pure; smoke-tested."""
    return bool(tag) and bool(current) and tag > current


def pe_exe_ok(path) -> bool:
    """True when `path` holds a real PE image (MZ header plus
    the PE signature at the recorded offset).

    Used for a downloaded app exe when the release API gave
    no sha256 digest: a matching size alone proves nothing
    about the content. Never raises."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
        if len(head) < 0x40 or head[:2] != b"MZ":
            return False
        import struct as _st
        off = _st.unpack_from("<I", head, 0x3C)[0]
        if off < 0 or off + 4 > 16 * 1024 * 1024:
            return False
        if off + 4 <= len(head):
            return head[off:off + 4] == b"PE\x00\x00"
        with open(path, "rb") as fh:
            fh.seek(off)
            return fh.read(4) == b"PE\x00\x00"
    except Exception:
        return False


def selfupd_check_sync(on_progress=None, on_phase=None) -> dict:
    """Check this app's latest release once; download a newer exe.

    Returns {"state": "latest" | "ready" | "failed", "tag": <latest
    release tag, or "">}. A downloaded exe lands in SELFUPD_DIR with a
    pending.json record; it is applied at the next startup. Never raises.
    """
    try:
        failed_marker = SELFUPD_DIR / SELFUPD_FAILED_NAME
        if (failed_marker.exists()
                and not read_selfupd_pending(SELFUPD_DIR)):
            # The failure record is the ONLY record of a
            # failed apply, and its only reader (the welcome
            # status text) renders later: deleting it here
            # would erase a genuine failure at the very next
            # launch. Keep it when it describes a NEWER tag
            # than the running BUILD; delete it only when
            # its tag is <= BUILD (a build at least as new is
            # running, i.e. the exe was replaced by other
            # means) or when it is unparseable (legacy).
            _keep_failed = False
            try:
                _frec = json.loads(failed_marker.read_text(
                    encoding="utf-8"))
                _ftag = _frec.get("tag")
                if isinstance(_ftag, str) and _ftag \
                        and is_newer_tag(_ftag, BUILD):
                    _keep_failed = True
            except Exception:
                _keep_failed = False
            if not _keep_failed:
                failed_marker.unlink(missing_ok=True)
        data = json.loads(_http_read(SELFUPD_API_URL).decode("utf-8", "replace"))
        tag = data.get("tag_name") or ""
        if not tag:
            return {"state": "failed", "tag": ""}
        if not is_newer_tag(tag, BUILD):
            return {"state": "latest", "tag": tag}
        asset = None
        for a in data.get("assets") or []:
            if a.get("name") == SELFUPD_EXE_NAME:
                asset = a
                break
        if asset is None:
            return {"state": "failed", "tag": tag}
        size = int(asset.get("size") or 0)
        url = asset.get("browser_download_url") or ""
        if size <= 0 or not url:
            return {"state": "failed", "tag": tag}
        digest = str(asset.get("digest") or "")
        want_sha = (digest.split(":", 1)[1].strip().lower()
                    if digest.startswith("sha256:") else "")
        SELFUPD_DIR.mkdir(parents=True, exist_ok=True)
        exe_path = SELFUPD_DIR / SELFUPD_EXE_NAME
        pending = read_selfupd_pending(SELFUPD_DIR)
        have = (pending and pending["tag"] == tag
                and exe_path.is_file()
                and exe_path.stat().st_size == size)
        if have and want_sha:
            # A same-size file is not necessarily the same
            # file: when the API reports the asset digest,
            # the copy on disk must match it to be reused.
            if on_phase is not None:
                # Round 21: phase announcement before the
                # (potentially long) hash tail.
                try:
                    on_phase()
                except Exception:  # noqa: BLE001
                    pass
            have = sha256_of(exe_path) == want_sha
            if have and (pending or {}).get("sha256") != want_sha:
                # Record the now-known digest, so the apply
                # step verifies content too, not only size.
                write_selfupd_pending(SELFUPD_DIR, tag, size,
                                      want_sha)
        if have and pending and pending.get("size") != size:
            # The asset was replaced in place under the same
            # tag with a different size and the staged exe
            # already matches the CURRENT size, but the
            # record still holds the old one: apply would
            # drop the good update on its size check.
            # Rewrite the record with the current size.
            # Round 15: the digest written is the API's
            # current one (want_sha, possibly "") - never
            # the old record's digest when the size changed:
            # a stale size implies a stale digest (they were
            # written together for one file generation), and
            # keeping it would make the next apply drop this
            # good update on its hash check.
            write_selfupd_pending(
                SELFUPD_DIR, tag, size,
                want_sha)
        if have and not want_sha:
            # No digest from the API: at least require a real
            # PE image before reusing the file on disk.
            have = pe_exe_ok(exe_path)
        if not have:
            tmp = SELFUPD_DIR / (SELFUPD_EXE_NAME + ".part")
            try:
                _http_download(url, tmp, on_progress)
                if on_phase is not None:
                    # Round 21: the post-download hash / PE
                    # verification tail follows - announce
                    # the phase before it runs.
                    try:
                        on_phase()
                    except Exception:  # noqa: BLE001
                        pass
                if tmp.stat().st_size != size:
                    tmp.unlink(missing_ok=True)
                    return {"state": "failed", "tag": tag}
                if want_sha and sha256_of(tmp) != want_sha:
                    tmp.unlink(missing_ok=True)
                    return {"state": "failed", "tag": tag}
                if not want_sha and not pe_exe_ok(tmp):
                    tmp.unlink(missing_ok=True)
                    return {"state": "failed", "tag": tag}
                tmp.replace(exe_path)
            except Exception:
                tmp.unlink(missing_ok=True)
                raise
            write_selfupd_pending(SELFUPD_DIR, tag, size, want_sha)
            try:
                (SELFUPD_DIR / SELFUPD_FAILED_NAME).unlink(missing_ok=True)
            except Exception:
                pass
        # A "ready" state must not leave a stale failure
        # record behind: the reuse path above (a verified
        # copy already on disk) reaches this return without
        # passing the download path's clearing, so clear any
        # coexisting pending.failed.json here too.
        try:
            (SELFUPD_DIR / SELFUPD_FAILED_NAME).unlink(
                missing_ok=True)
        except Exception:
            pass
        return {"state": "ready", "tag": tag}
    except Exception:
        return {"state": "failed", "tag": ""}


def build_apply_batch(pid: int, new_name: str,
                      size: int) -> str:
    """Batch text for the next-startup swap.

    Every path is built from the batch's own folder (%~dp0) at
    runtime: the downloaded exe and pending.json sit next to the
    batch, and the app exe is two folders up. The two values
    that are not constants - the current exe's file name (the
    user can rename the exe to anything legal, including
    names carrying %, &, ! or ") and the pending tag (taken
    from the release record with no charset check) - are
    never written into the batch text: cmd re-parses batch
    text, and either value could break out of its line
    (audit round 2, T1-D1). They reach the batch through
    its environment instead (QHEN_APPLY_CUR, QHEN_APPLY_OLD,
    QHEN_APPLY_FAILED, QHEN_APPLY_TAG - set by the launcher)
    and are referenced ONLY through delayed expansion
    (!...!), which cmd inserts after all parsing, so the
    values themselves are never re-parsed. What remains in
    the text - the pid, the size, the fixed staged-exe
    name - is ASCII by construction, and the encode check
    at the end keeps it so: a future edit that puts
    non-ASCII back into the text fails in the generator
    instead of being mangled by a code-page write (T1-D2).
    Every step is
    logged to apply.log; the current exe is first renamed aside
    (a running exe cannot be deleted, but it can be renamed), so
    the size check after copying measures the copied file itself
    and never the old exe. The new exe is started, and only
    when its started marker confirms it - started.txt,
    written by the new build itself after it acquires the
    instance lock, whose content must equal the expected
    tag - are the old exe and pending.json removed; if the
    marker does not confirm, the old exe is renamed back,
    pending.json is renamed to pending.failed.json and the
    old exe is started again. The hard-cap path (the new
    exe's process still alive but unconfirmed) takes the
    same rollback: the .old copy is deleted on the
    confirmed path, and at :waitdone only while the
    current exe itself is in place (a leftover .old
    next to a missing exe is restored there, never
    deleted: it is the only startable copy an
    interrupted previous apply left behind).
    Pure; smoke-tested.
    """
    lines = [
        "@echo off",
        "setlocal EnableDelayedExpansion",
        "set UPD=%~dp0",
        "set LOG=%UPD%apply.log",
        "rem The name/tag values arrive in the launch",
        "rem environment (see the docstring). Without",
        "rem them every path below is meaningless, and",
        "rem an empty expected tag would match an absent",
        "rem started marker: abort before touching",
        "rem anything.",
        'if "!QHEN_APPLY_CUR!"=="" goto noenv',
        'if "!QHEN_APPLY_TAG!"=="" goto noenv',
        f"echo [%date% %time%] apply start pid={pid} >> %LOG%",
        "set TRIES=0",
        ":waitloop",
        f'tasklist /FI "PID eq {pid}" 2>NUL | find "{pid}" >NUL',
        'if not "%ERRORLEVEL%"=="0" goto waitdone',
        "set /a TRIES+=1",
        "if %TRIES% GEQ 60 goto waitfail",
        "ping -n 2 127.0.0.1 >NUL",
        "goto waitloop",
        ":waitdone",
        "echo [%date% %time%] process exited >> %LOG%",
        "rem If the exe itself is missing but a .old copy",
        "rem is present, that copy is the only startable",
        "rem exe an interrupted previous apply left",
        "rem behind: restore it first, before anything",
        "rem is deleted, or the delete below would destroy",
        "rem the last copy and strand the install with",
        "rem nothing startable (audit round 2, T4-D1).",
        "rem With the exe in place, a leftover .old is",
        "rem stale and is deleted as before.",
        'if not exist "%UPD%..\\..\\!QHEN_APPLY_CUR!" if exist "%UPD%..\\..\\!QHEN_APPLY_OLD!" echo [%date% %time%] restoring the interrupted .old copy >> %LOG%',
        "set TRIES=0",
        ":restoreloop",
        'if not exist "%UPD%..\\..\\!QHEN_APPLY_CUR!" if exist "%UPD%..\\..\\!QHEN_APPLY_OLD!" ren "%UPD%..\\..\\!QHEN_APPLY_OLD!" "!QHEN_APPLY_CUR!" >NUL 2>&1',
        'if exist "%UPD%..\\..\\!QHEN_APPLY_CUR!" goto restoredone',
        'if not exist "%UPD%..\\..\\!QHEN_APPLY_OLD!" goto restoredone',
        "set /a TRIES+=1",
        "echo [%date% %time%] restore try %TRIES% >> %LOG%",
        "if %TRIES% GEQ 30 goto restoredone",
        "ping -n 2 127.0.0.1 >NUL",
        "goto restoreloop",
        ":restoredone",
        'if exist "%UPD%..\\..\\!QHEN_APPLY_CUR!" del /q "%UPD%..\\..\\!QHEN_APPLY_OLD!" >NUL 2>&1',
        'del /q "%UPD%..\\..\\!QHEN_APPLY_FAILED!" >NUL 2>&1',

        "rem Move the current exe aside first: while it is",
        "rem aside, the destination does not exist, so the size",
        "rem check below measures the copied file itself,",
        "rem never the old exe at the destination.",
        "set TRIES=0",
        ":renloop",
        'ren "%UPD%..\\..\\!QHEN_APPLY_CUR!" "!QHEN_APPLY_OLD!" >NUL 2>&1',
        "if not errorlevel 1 goto renok",
        "set /a TRIES+=1",
        "echo [%date% %time%] rename try %TRIES% >> %LOG%",
        "if %TRIES% GEQ 30 goto renfail",
        "ping -n 2 127.0.0.1 >NUL",
        "goto renloop",
        ":renok",
        "echo [%date% %time%] old exe set aside >> %LOG%",
        "set TRIES=0",
        ":copyloop",
        f'copy /y "%UPD%{new_name}" "%UPD%..\\..\\!QHEN_APPLY_CUR!" >NUL 2>&1',
        "set GOT=",
        'for %%F in ("%UPD%..\\..\\!QHEN_APPLY_CUR!") do set GOT=%%~zF',
        f'if "%GOT%"=="{size}" goto copyok',
        "set /a TRIES+=1",
        f"echo [%date% %time%] copy try %TRIES% size=%GOT% expected={size} >> %LOG%",
        "if %TRIES% GEQ 30 goto copyfail",
        "ping -n 2 127.0.0.1 >NUL",
        "goto copyloop",
        ":copyok",
        f"echo [%date% %time%] copy ok size={size} >> %LOG%",
        'start "" "%UPD%..\\..\\!QHEN_APPLY_CUR!"',
        "echo [%date% %time%] started new exe, verifying >> %LOG%",
        "set TRIES=0",
        ":runloop",
        "rem Run confirmation is bound to the new build"
        " itself: the new exe writes started.txt (holding"
        " its BUILD) after acquiring the instance lock, and"
        " the content must equal the expected tag - a marker"
        " naming a different build does not confirm.",
        "set GOT_TAG=",
        'if exist "%UPD%started.txt" set /p GOT_TAG=<"%UPD%started.txt"',
        'if "!GOT_TAG!"=="!QHEN_APPLY_TAG!" goto runok',
        "set /a TRIES+=1",
        "if %TRIES% LSS 30 goto runwait",
        "rem Past the first 30 tries, a slow but healthy new",
        "rem build (onefile extraction, AV scan, the user",
        "rem reading the first-run consent dialog) must not",
        "rem lose the race: while the new exe's process is",
        "rem alive, keep waiting up to a generous hard cap.",
        # CSV output carries the FULL image name: the
        # default table truncates the name column at 25
        # chars and this exe's name is longer, so a table
        # search could never match a running new exe.
        'tasklist /FI "IMAGENAME eq !QHEN_APPLY_CUR!" /FO CSV /NH 2>NUL | find /I "!QHEN_APPLY_CUR!" >NUL',
        'if not "%ERRORLEVEL%"=="0" goto runfail',
        "if %TRIES% GEQ 300 goto runalive",
        ":runwait",
        "ping -n 2 127.0.0.1 >NUL",
        "goto runloop",
        ":runok",
        "echo [%date% %time%] new exe confirmed running >> %LOG%",
        'del /q "%UPD%started.txt" >NUL 2>&1',
        'del /q "%UPD%..\\..\\!QHEN_APPLY_OLD!" >NUL 2>&1',
        'del /q "%UPD%pending.json" >NUL 2>&1',
        # The staged download exe is spent once the new exe
        # is confirmed: delete it here, not only on the
        # tag==BUILD path (which needs a pending.json that
        # this section just removed).
        f'del /q "%UPD%{new_name}" >NUL 2>&1',
        f'del /q "%UPD%..\\{SELFUPD_LAUNCHED_NAME}" >NUL 2>&1',
        'del /q "%~f0" >NUL 2>&1',
        "goto :eof",
        ":runalive",
        "echo [%date% %time%] new exe not confirmed at the hard cap; rolling back >> %LOG%",
        "rem The new exe's process may still be alive, but",
        "rem its start was never confirmed (no started.txt",
        "rem with the expected tag): an unconfirmed start is",
        "rem a failed start. The rollback copy is NOT",
        "rem deleted here - the rollback path restores the",
        "rem previous exe and restarts it, so an update can",
        "rem never leave nothing startable. (The old",
        "rem runalive path deleted the .old copy, leaving",
        "rem unconfirmed build in place; that is how the",
        "rem 2027-01-03 updates ended with the new build in",
        "rem place, the rollback copy gone, and nothing",
        "rem running.)",
        "goto runrollback",
        ":runfail",
        "rem One last marker check before rolling back: the",
        "rem new exe may only have been slow to start, and a",
        "rem rollback against a running new exe is the harm",
        "rem this confirmation loop exists to prevent.",
        "set GOT_TAG=",
        'if exist "%UPD%started.txt" set /p GOT_TAG=<"%UPD%started.txt"',
        'if "!GOT_TAG!"=="!QHEN_APPLY_TAG!" goto runok',
        "rem Same alive check as the run loop: a new exe",
        "rem that is still running is not rolled back on a",
        "rem single missed poll - go back and keep waiting",
        "rem (unless the hard cap already expired).",
        'tasklist /FI "IMAGENAME eq !QHEN_APPLY_CUR!" /FO CSV /NH 2>NUL | find /I "!QHEN_APPLY_CUR!" >NUL',
        'if not "%ERRORLEVEL%"=="0" goto runrollback',
        "if %TRIES% GEQ 300 goto runalive",
        "goto runloop",
        ":runrollback",
        "echo [%date% %time%] new exe did not stay running >> %LOG%",
        "rem A running exe cannot be deleted, but it can be",
        "rem renamed: move the new exe aside first, then put",
        "rem the old exe back. Deleting first silently failed",
        "rem whenever the new exe was in fact running, and",
        "rem the old exe was then never restored.",
        'ren "%UPD%..\\..\\!QHEN_APPLY_CUR!" "!QHEN_APPLY_FAILED!" >NUL 2>&1',
        'del /q "%UPD%..\\..\\!QHEN_APPLY_FAILED!" >NUL 2>&1',
        'ren "%UPD%..\\..\\!QHEN_APPLY_OLD!" "!QHEN_APPLY_CUR!" >NUL 2>&1',
        'if not exist "%UPD%..\\..\\!QHEN_APPLY_CUR!" echo [%date% %time%] WARNING: restore failed, no exe in place >> %LOG%',
        "goto markfail",
        ":copyfail",
        "echo [%date% %time%] copy FAILED >> %LOG%",

        'ren "%UPD%..\\..\\!QHEN_APPLY_CUR!" "!QHEN_APPLY_FAILED!" >NUL 2>&1',
        'del /q "%UPD%..\\..\\!QHEN_APPLY_FAILED!" >NUL 2>&1',
        'ren "%UPD%..\\..\\!QHEN_APPLY_OLD!" "!QHEN_APPLY_CUR!" >NUL 2>&1',
        'if not exist "%UPD%..\\..\\!QHEN_APPLY_CUR!" echo [%date% %time%] WARNING: restore failed, no exe in place >> %LOG%',
        "goto markfail",
        ":renfail",
        "echo [%date% %time%] rename FAILED >> %LOG%",
        "goto markfail",
        ":waitfail",
        "echo [%date% %time%] old process did not exit; update deferred to the next launch >> %LOG%",
        f'del /q "%UPD%..\\{SELFUPD_LAUNCHED_NAME}" >NUL 2>&1',
        'del /q "%~f0" >NUL 2>&1',
        "goto :eof",
        ":noenv",
        "echo [%date% %time%] apply environment missing; aborted without changes >> %LOG%",
        "goto :eof",
        ":markfail",
        'del /q "%UPD%pending.failed.json" >NUL 2>&1',
        'ren "%UPD%pending.json" pending.failed.json',
        "rem The rename silently does nothing when the new",
        "rem build already deleted pending.json on its own",
        "rem tag==BUILD path: write the failure record",
        "rem directly, in the same shape, from the values",
        "rem this batch was generated with.",
        f'if not exist "%UPD%pending.failed.json" echo {{"tag": "!QHEN_APPLY_TAG!", "size": {size}, "failed_at": "%date% %time%"}} > "%UPD%pending.failed.json"', 
        'start "" "%UPD%..\\..\\!QHEN_APPLY_CUR!"',
        "echo [%date% %time%] old exe restored; restart attempted >> %LOG%",
        f'del /q "%UPD%..\\{SELFUPD_LAUNCHED_NAME}" >NUL 2>&1',
        'del /q "%~f0" >NUL 2>&1',
        "goto :eof",
        "",
    ]
    _text = "\r\n".join(lines)
    # T1-D2: the batch text stays ASCII-only by construction
    # (the non-constant values travel in the environment,
    # never in the text). Enforce it here, so a future edit
    # that reintroduces a non-ASCII literal fails in the
    # generator instead of being mangled on write.
    _text.encode("ascii")
    return _text


def apply_inflight_skip(lock_acquired: bool,
                        launched_blocks: bool,
                        pending_tag=None) -> bool:
    """True when a skipped apply is in flight elsewhere: the
    apply lock is held by a live launcher, or a blocking
    apply.launched marker names a batch already launched.
    In both cases the in-flight batch will start the new
    build itself, so this launch must exit quietly WITHOUT
    opening the GUI on the old exe (a GUI session would take
    instance.lock and write started.txt with the OLD build,
    and the waiting batch's new instance would be refused).
    When a pending tag is supplied (round 15), a skip counts
    as in flight ONLY when that tag is newer than BUILD:
    with no record, or a record that is not newer, nothing
    is in flight for a newer build, however the lock or the
    marker looks. Without a tag (the round-13 callers) the
    original lock/marker test stands.
    Pure; smoke-tested."""
    if pending_tag is not None:
        return bool(is_newer_tag(pending_tag, BUILD)) and (
            (not lock_acquired) or bool(launched_blocks))
    return (not lock_acquired) or bool(launched_blocks)


def apply_skip_decision(lock_acquired: bool,
                        launched_blocks: bool,
                        pending_tag=None,
                        lock_error: bool = False):
    """Skip decision for the self-update apply path.

    Returns "none" when the pending record's tag IS this
    running build: this process is the target build the batch
    launched (or is about to confirm), so opening the GUI is
    the confirmation path and the apply must not be treated
    as in flight - even when the apply lock is held by
    another launcher or a blocking launched marker is
    present. Returns "inflight" only when another
    launcher/batch is in flight for a NEWER tag (a pending
    record exists and its tag is newer than BUILD); a skip
    condition with no record, or a non-newer tag, is "none"
    (the GUI path). Returns None when no
    skip applies and the ordinary apply path proceeds.
    Pure; smoke-tested."""
    if lock_error:
        # Round 16: the apply lock could not be acquired
        # for a reason OTHER than a live holder (see
        # acquire_apply_lock): nothing is in flight, so
        # this is the ordinary GUI path ("none"), however
        # new the pending tag is - never a silent
        # "inflight" exit.
        return "none"
    if pending_tag is not None and pending_tag == BUILD:
        return "none"
    if pending_tag is not None \
            and is_newer_tag(pending_tag, BUILD) \
            and ((not lock_acquired) or bool(launched_blocks)):
        return "inflight"
    if (not lock_acquired) or bool(launched_blocks):
        # A skip condition with no newer pending record:
        # no update is in flight, so this is the ordinary
        # GUI path (instance.lock shows the already-running
        # warning there), never a silent "inflight" exit.
        return "none"
    return None


def apply_pending_update() -> str:
    """Wrapper: hold the apply lock across the whole apply.

    Returns "applied" (the swap batch was launched; the
    caller must exit), "inflight" (the apply was skipped
    because another launcher/batch is in flight; the caller
    must exit quietly WITHOUT opening the GUI), or "none"
    (no apply is in flight; the caller opens the GUI as
    usual). The inner function writes and launches the swap
    batch; without a lock of its own, two near-simultaneous
    launches could both reach it. When the lock cannot be
    acquired, the apply is skipped (the pending record stays
    in place for the next launch)."""
    if not getattr(sys, "frozen", False):
        return "none"
    if not acquire_apply_lock():
        # Read the pending record read-only first: when its
        # tag IS this build, this process is the batch-
        # launched target build and opening the GUI is the
        # confirmation path (instance.lock still prevents
        # duplicate GUIs) - not an in-flight skip.
        _pending = read_selfupd_pending(SELFUPD_DIR)
        # Round 16: only a LIVE lock holder may yield
        # "inflight"; any other acquisition failure is
        # logged loudly here and proceeds as "none" (the
        # GUI path, where instance.lock arbitrates).
        _lock_live = bool(_APPLY_LOCK_FAILURE.get("live"))
        _lock_error = _APPLY_LOCK_FAILURE.get("error")
        if not _lock_live and _lock_error:
            print(f"APPLY-LOCK ERROR: {_lock_error}",
                  file=sys.stderr)
            try:
                SELFUPD_DIR.mkdir(parents=True, exist_ok=True)
                with open(SELFUPD_DIR / "apply.log", "a",
                          encoding="mbcs",
                          errors="replace") as fh:
                    fh.write(
                        "apply lock acquisition failed (not "
                        f"a live holder): {_lock_error}\n")
            except Exception:  # noqa: BLE001
                pass
        return apply_skip_decision(
            False, False,
            _pending.get("tag") if _pending else None,
            lock_error=not _lock_live)
    try:
        return _apply_pending_update_inner()
    finally:
        release_apply_lock()


def _apply_pending_update_inner() -> str:
    """Apply a downloaded self update before the GUI starts.

    Frozen (PyInstaller) runs only. Writes and launches the swap batch
    and returns "applied" when the caller must exit immediately; the batch
    waits for this process to end, swaps the exe, and starts the new
    one. Returns "inflight" when a blocking launched marker
    shows a batch is already in flight (the caller must exit
    quietly, without the GUI), and "none" for every ordinary
    no-apply outcome. Never raises.
    """
    if not getattr(sys, "frozen", False):
        return "none"
    try:
        pending = read_selfupd_pending(SELFUPD_DIR)
        if not pending:
            return "none"
        pending_path = SELFUPD_DIR / SELFUPD_PENDING_NAME
        new_exe = SELFUPD_DIR / SELFUPD_EXE_NAME
        if pending["tag"] == BUILD:
            # Already running this build; the record is spent.
            # The started marker the apply batch waits for is
            # NOT written here: it is written by main_gui
            # itself, immediately after the instance lock is
            # acquired (see main_gui), so this cleanup neither
            # writes nor needs it.
            pending_path.unlink(missing_ok=True)
            new_exe.unlink(missing_ok=True)
            return "none"
        # A batch for this same pending update was launched
        # moments ago (see SELFUPD_LAUNCHED_NAME): leave
        # pending.json untouched and do not launch a second,
        # competing batch. A stale or other-tag marker is
        # ignored and may be overwritten below.
        try:
            _launched_text = (DATA_DIR / SELFUPD_LAUNCHED_NAME
                              ).read_text(encoding="utf-8")
        except Exception:  # noqa: BLE001
            _launched_text = ""
        if apply_launched_blocks(_launched_text,
                                 pending["tag"]):
            if not is_newer_tag(pending["tag"], BUILD):
                # Round 17: a blocking marker must not keep
                # a stale (not-newer) record and its staged
                # exe alive until the marker ages out: run
                # the same cleanup the not-newer drop branch
                # below performs, then return as before. A
                # newer-tag record is NOT touched.
                try:
                    pending_path.unlink(missing_ok=True)
                    new_exe.unlink(missing_ok=True)
                except Exception:  # noqa: BLE001
                    pass
            return "inflight" if apply_inflight_skip(
                True, True, pending["tag"]) else "none"
        if not is_newer_tag(pending["tag"], BUILD):
            # An older build must never replace a newer one.
            pending_path.unlink(missing_ok=True)
            new_exe.unlink(missing_ok=True)
            return "none"
        if (not new_exe.is_file()
                or new_exe.stat().st_size != pending["size"]):
            # Corrupt or partial download: drop the record so the
            # next check downloads it again instead of retrying
            # the same broken file at every launch.
            pending_path.unlink(missing_ok=True)
            new_exe.unlink(missing_ok=True)
            return "none"
        want_sha = pending.get("sha256") or ""
        if not want_sha and not pe_exe_ok(new_exe):
            # No digest was recorded for this pending update:
            # the staged file must still be a real PE image
            # at apply time, not just the right size.
            pending_path.unlink(missing_ok=True)
            new_exe.unlink(missing_ok=True)
            return "none"
        if want_sha and sha256_of(new_exe) != want_sha:
            # Same size, different content: the file was
            # replaced or damaged after the check downloaded
            # it. Drop both so the next check fetches it again
            # instead of applying an unverified exe.
            pending_path.unlink(missing_ok=True)
            new_exe.unlink(missing_ok=True)
            return "none"
        # A second launch must not swap the exe under a
        # still-running first instance: when the instance
        # lock names a DIFFERENT live process of this exe,
        # leave the pending record in place and skip.
        try:
            _lock_pid = int((DATA_DIR / "instance.lock").read_text(
                encoding="utf-8", errors="replace").strip() or "0")
        except Exception:
            _lock_pid = 0
        if _lock_pid and _lock_pid != os.getpid() \
                and _pid_alive(_lock_pid):
            return "none"
        cur_exe = Path(sys.executable).resolve()
        batch = SELFUPD_DIR / "apply_update.bat"
        log_path = SELFUPD_DIR / "apply.log"
        try:
            with open(log_path, "a", encoding="mbcs",
                      errors="replace") as fh:
                fh.write(f"apply triggered tag={pending['tag']} "
                         f"pid={os.getpid()}\n")
        except Exception:
            pass
        # A stale started marker from an earlier launch must
        # not confirm THIS update: remove it before the batch
        # starts waiting for the new build's own marker.
        try:
            (SELFUPD_DIR / "started.txt").unlink(missing_ok=True)
        except Exception:
            pass
        batch.write_text(
            build_apply_batch(os.getpid(), new_exe.name,
                              int(pending["size"])),
            encoding="ascii", newline="")
        # The launch marker goes down only AFTER the batch
        # has actually been launched (see
        # SELFUPD_LAUNCHED_NAME): the apply lock is released
        # when this function returns, so this marker is the
        # only thing stopping a second launch in the silent
        # window from competing. The batch deletes it on
        # every terminal path. Round 16: writing it before
        # the Popen left a fresh marker for a batch that did
        # not exist when the Popen failed, and relaunches
        # within 300 s then exited silently as "inflight".
        try:
            # The batch is launched by its constant file
            # name from its own folder (cwd), never by a
            # quoted full path on the cmd line: cmd /c
            # strips the quotes of a quoted path when the
            # path also carries a cmd special character
            # (spaces plus &, parens, ...), and the batch
            # then never runs while this call still reports
            # success (audit round 2, T1-D3). No
            # user-controlled text reaches the command line
            # at all; the current exe's name and the
            # pending tag travel in the environment (see
            # build_apply_batch).
            _apply_env = dict(os.environ)
            _apply_env["QHEN_APPLY_CUR"] = cur_exe.name
            _apply_env["QHEN_APPLY_OLD"] = cur_exe.name + ".old"
            _apply_env["QHEN_APPLY_FAILED"] = (
                cur_exe.name + ".failed-new")
            _apply_env["QHEN_APPLY_TAG"] = str(pending["tag"])
            subprocess.Popen(
                ["cmd", "/c", "apply_update.bat"],
                cwd=str(batch.parent), env=_apply_env,
                stdin=subprocess.DEVNULL,
                creationflags=0x00000008 | 0x08000000,
                # DETACHED + no window
                close_fds=True)
        except Exception:  # noqa: BLE001
            try:
                (DATA_DIR / SELFUPD_LAUNCHED_NAME).unlink(
                    missing_ok=True)
            except Exception:  # noqa: BLE001
                pass
            return "none"
        try:
            (DATA_DIR / SELFUPD_LAUNCHED_NAME).write_text(
                json.dumps({"tag": pending["tag"],
                            "ts": int(time.time())}),
                encoding="utf-8")
        except Exception as exc:  # noqa: BLE001
            # Round 17: the batch IS launched; a failed
            # marker write must not pass silently (the
            # marker is the only guard against a competing
            # second launch in the silent window). Log it
            # loudly - stderr plus apply.log, mirroring the
            # apply-lock failure logging - while the return
            # value stays "applied".
            print(f"APPLY-LAUNCHED ERROR: {exc}",
                  file=sys.stderr)
            try:
                SELFUPD_DIR.mkdir(parents=True, exist_ok=True)
                with open(SELFUPD_DIR / "apply.log", "a",
                          encoding="mbcs",
                          errors="replace") as fh:
                    fh.write(
                        "apply.launched marker write failed "
                        f"after the batch launched: {exc}\n")
            except Exception:  # noqa: BLE001
                pass
        return "applied"
    except Exception:
        return "none"


# ---------------- headless smoke test (no Tk needed) ----------------

def run_smoke() -> list:
    result = []
    ok_i18n = check_i18n()
    result.append(f"SMOKE pages={len(PAGE_KEYS)} keys={PAGE_KEYS}")
    result.append(f"SMOKE esp_models={sorted(ESP_MODELS)}")
    ports, port_diag = detect_serial_ports()
    result.append(f"SMOKE ports_detected={len(ports)} (list call ok)")
    port_methods = (("pyserial", "querydosdevice", "registry") if IS_WIN
                    else ("pyserial", "glob"))
    ports_ok = (isinstance(ports, list) and isinstance(port_diag, list)
                and all(any(m in line for line in port_diag)
                        for m in port_methods))
    result.append(f"SMOKE ports_diag_ok={ports_ok} diag_lines={len(port_diag)}")
    chip_parse_ok = (
        parse_chip_model("Chip is ESP32-C3 (revision v0.4)") == "ESP32-C3"
        and parse_chip_model("Chip is ESP32-S3 (revision v0.2)") == "ESP32-S3"
        and parse_chip_model("Chip is ESP32-D0WD-V3 (revision v3.1)")
        == "ESP32-WROOM-32"
        and parse_chip_model("esptool.py v4.8.1\nConnecting...") is None)
    result.append(f"SMOKE chip_parse_ok={chip_parse_ok}")
    chip_detect_ok = (detect_esp_model("COM999" if IS_WIN
                                       else "/dev/ttyDOESNOTEXIST0") is None)
    result.append(f"SMOKE chip_detect_none_ok={chip_detect_ok}")
    lang = system_language()
    result.append(f"SMOKE system_language={lang} in_order={lang in LANG_ORDER}")
    for label in ESP_MODELS:
        p = firmware_path(label)
        result.append(f"SMOKE firmware_path[{label}]={p.name} exists={p.exists()} dir={p.parent.name}")
    # The firmware lookup must hit in both the packaged layout (the bin
    # sits next to the exe) and the repo layout (<root>/esp-original).
    fw_layout_ok = True
    try:
        import tempfile
        _saved = (APP_DIR, ROOT_DIR, ESP_DIR)
        with tempfile.TemporaryDirectory() as _td:
            _base = Path(_td)
            _pkg = _base / "pkg"; _pkg.mkdir()
            (_pkg / "firmware-esp32-c3.bin").write_bytes(b"x")
            globals()["APP_DIR"] = _pkg
            globals()["ROOT_DIR"] = _base
            globals()["ESP_DIR"] = _base / "esp-original"
            fw_layout_ok = (fw_layout_ok and firmware_path("ESP32-C3")
                            == _pkg / "firmware-esp32-c3.bin")
            _rapp = _base / "repo" / "app"; _rapp.mkdir(parents=True)
            _rfw = _base / "repo" / "esp-original"; _rfw.mkdir()
            (_rfw / "firmware-esp32-c3.bin").write_bytes(b"x")
            globals()["APP_DIR"] = _rapp
            globals()["ROOT_DIR"] = _base / "repo"
            globals()["ESP_DIR"] = _rfw
            fw_layout_ok = (fw_layout_ok and firmware_path("ESP32-C3")
                            == _rfw / "firmware-esp32-c3.bin")
        globals()["APP_DIR"], globals()["ROOT_DIR"], globals()["ESP_DIR"] = _saved
    except Exception:
        fw_layout_ok = False
    result.append(f"SMOKE fw_layout_ok={fw_layout_ok}")
    result.append(f"SMOKE update_routes_wifi={UPDATE_ROUTES_WIFI} "
                  f"nowifi={UPDATE_ROUTES_NOWIFI}")
    # Unified-flow helpers: pure-function tests (no WSL / no network).
    flow_ok = True
    try:
        flow_ok = (routes_for_branch("wifi") == ["wsl"]
                   and routes_for_branch("nowifi") == ["pi"]
                   and routes_for_branch("anything-else") == ["pi"])
        flow_ok = flow_ok and win_to_wsl_path(r"C:\Users\a b\app.py") \
            == "/mnt/c/Users/a b/app.py"
        _cfg = "[wsl2]\nnetworkingMode=mirrored\nmemory=4GB\n"
        _new, _removed = strip_mirrored_wslconfig(_cfg)
        flow_ok = (flow_ok and _removed and "mirrored" not in _new
                   and "memory=4GB" in _new)
        _new2, _removed2 = strip_mirrored_wslconfig("[wsl2]\nmemory=4GB\n")
        flow_ok = flow_ok and not _removed2 and "memory=4GB" in _new2
        _ps = build_proxy_setup_ps("172.28.0.2")
        flow_ok = (flow_ok and "portproxy add" in _ps
                   and "connectaddress=172.28.0.2" in _ps
                   and "8080" in _ps and FIREWALL_RULE_NAME in _ps
                   and "ErrorActionPreference" in _ps
                   and "iphlpsvc" in _ps and FW_RULE_ID in _ps
                   and "LocalSubnet" in _ps
                   and "LASTEXITCODE" in _ps)
        _cfg_tab = "[wsl2]\nnetworkingMode\t=\tmirrored\n"
        _newt, _remt = strip_mirrored_wslconfig(_cfg_tab)
        _cfg_exp = "[wsl2]\nmemory=4GB\n[experimental]\nnetworkingMode=mirrored\n"
        _newe, _reme = strip_mirrored_wslconfig(_cfg_exp)
        _newcr, _remcr = strip_mirrored_wslconfig(
            "[wsl2]\rnetworkingMode=mirrored\rmemory=4GB\r")
        flow_ok = (flow_ok and _remt and "mirrored" not in _newt
                   and _remcr and "mirrored" not in _newcr
                   and "\r" in _newcr and "memory=4GB" in _newcr
                   and not _reme and "mirrored" in _newe
                   and pick_wsl_ip("fe80::1 172.28.5.9 10.0.0.2")
                   == "172.28.5.9"
                   and pick_wsl_ip("127.0.0.1") is None
                   and parse_route_src("1.1.1.1 via 172.28.0.1 dev eth0 src 172.28.5.9 uid 0")
                   == "172.28.5.9"
                   and firewall_port_ok("Protocol : TCP\nLocalPort : 8080")
                   and not firewall_port_ok("Protocol : UDP\nLocalPort : 8080")
                   and listener_ok("0.0.0.0  8080  Listen"))
        flow_ok = (flow_ok
                   and parse_serve_log("[+] Allowing PUP targeting "
                                       "firmware 6.0.0") == "allow600"
                   and parse_serve_log("[!] Blocked PUP targeting "
                                       "firmware 8.0.0 (max 6.0.0)")
                   == "blocked"
                   and parse_serve_log("[REPORT] raw.verdict: SHELL_OK")
                   == "shell_ok"
                   and parse_serve_log("starting server") == "none"
                   and parse_serve_log("") == "none"
                   and parse_serve_log("Allowing PUP targeting firmware 6.0.0\n[REPORT] raw.verdict: SHELL_OK", "update") == "allow600"
                   and parse_serve_log("Allowing PUP targeting firmware 6.0.0\n[REPORT] raw.verdict: SHELL_OK", "shell") == "shell_ok"
                   and parse_serve_log("Blocked PUP x\nAllowing PUP targeting firmware 6.0.0", "update") == "allow600"
                   and parse_serve_log("SERVE_SESSION 1\n[REPORT] raw.verdict: SHELL_OK\nSERVE_SESSION 2\nstarting server", "shell") == "none"
                   and parse_serve_log("SERVE_SESSION 1\nSERVE_SESSION 2\n[REPORT] raw.verdict: SHELL_OK", "shell") == "shell_ok")
        _lp = session_log_path()
        flow_ok = (flow_ok and _lp.parent.name == "logs"
                   and _lp.name.startswith("session-")
                   and _lp.suffix == ".log")
        flow_ok = (flow_ok and set(PAGE_EST_MINUTES) == set(PAGE_KEYS)
                   and all(v > 0 for v in PAGE_EST_MINUTES.values()))
        flow_ok = (flow_ok and all(
            wsl_script_path(n).is_file() for n in (
                "ensure-qhen-release.sh", "prereqs-apt.sh",
                "prereqs-mitmproxy.sh", "stage-exploit.sh",
                "serve-proxy.sh", "decrypt.sh", "unlock-dryrun.sh",
                "unlock.sh", "build-gsi.sh", "build-stock.sh",
                "build-stock-full.sh", "build-gsi-update.sh")))
    except Exception:
        flow_ok = False
    result.append(f"SMOKE flow_helpers_ok={flow_ok}")
    # Menu / APK / restore helpers: pure-function tests.
    mr_ok = True
    try:
        mr_ok = (PAGE_KEYS[0] == "m" and PAGE_KEYS[-3:] == ["k", "up", "r"]
                 and FLOW_KEYS == ["w", "b", "p", "e", "u", "s", "l",
                                   "g", "d", "a"]
                 and isinstance(HAS_DND, bool))
        mr_ok = (mr_ok
                 and parse_drop_data("{C:/a b/app.apk}") == "C:/a b/app.apk"
                 and parse_drop_data("C:/x/app.apk") == "C:/x/app.apk"
                 and parse_drop_data("") == ""
                 and parse_drop_data(None) == "")
        _c = adb_install_cmds("adb.exe", "C:/x/app.apk", "192.0.2.1:5555")
        mr_ok = (mr_ok and len(_c) == 2
                 and _c[0] == ["adb.exe", "connect", "192.0.2.1:5555"]
                 and _c[1] == ["adb.exe", "-s", "192.0.2.1:5555",
                               "install", "-r", "C:/x/app.apk"])
        _c2 = adb_install_cmds("adb.exe", "C:/x/app.apk")
        mr_ok = (mr_ok and _c2 == [["adb.exe", "install", "-r",
                                    "C:/x/app.apk"]])
        _c3 = adb_install_cmds("adb.exe", "C:/x/app.apk",
                               "emulator-5554")
        mr_ok = (mr_ok and _c3 == [["adb.exe", "-s",
                                    "emulator-5554", "install",
                                    "-r", "C:/x/app.apk"]])
        mr_ok = (mr_ok and STOCK_ZIP_NAME.endswith("_stock.zip")
                 and STOCK_FULL_ZIP_NAME.endswith("_stock_full.zip")
                 and DECRYPTED_ZIP_NAME == "PS_Portal_remote_player_8.0.0.zip")
    except Exception:
        mr_ok = False
    result.append(f"SMOKE menu_apk_restore_ok={mr_ok}")
    # Command output decoding + WSL list parsing: pure tests. The
    # UTF-16LE samples reproduce the field failure (wsl.exe output
    # read with the locale code page -> mojibake with "0"s).
    dec_ok = True
    try:
        import io as _io
        _ja = "失敗しました。ディストリビューションが見つかりません"
        dec_ok = (decode_cmd_output(_ja.encode("utf-16-le")) == _ja
                  and decode_cmd_output(_ja.encode("utf-8")) == _ja
                  and decode_cmd_output(_ja.encode("cp932")) == _ja
                  and decode_cmd_output("OK".encode("utf-16-le")) == "OK"
                  and decode_cmd_output(b"plain ascii") == "plain ascii"
                  and decode_cmd_output(b"") == ""
                  and decode_cmd_output(None) == "")
        _list_text = ("  NAME            STATE           VERSION\n"
                      "* Ubuntu-24.04    Running         2\n"
                      "  Ubuntu          Stopped         1\n")
        dec_ok = (dec_ok
                  and decode_cmd_output(_list_text.encode("utf-16-le"))
                  == _list_text)
        _entries = parse_wsl_list(
            decode_cmd_output(_list_text.encode("utf-16-le")))
        dec_ok = (dec_ok and len(_entries) == 2
                  and _entries[0] == {"name": "Ubuntu-24.04",
                                      "state": "Running", "version": 2,
                                      "default": True}
                  and _entries[1] == {"name": "Ubuntu",
                                      "state": "Stopped", "version": 1,
                                      "default": False})
        _lines_cr = list(iter_output_lines(
            _io.BytesIO(b"10%\r20%\r30%\n")))
        _lines = list(iter_output_lines(
            _io.BytesIO(_list_text.encode("utf-16-le"))))
        dec_ok = (dec_ok and len(_lines) == 3
                  and _lines[1].startswith("* Ubuntu-24.04"))
        dec_ok = dec_ok and _lines_cr == ["10%", "20%", "30%"]
        _sb = steps_box_lines(STRINGS["ja"]["s_wifi_body"])
        dec_ok = (dec_ok and len(_sb[1]) == 4
                  and _sb[1][0].startswith("配信")
                  and _sb[0] and _sb[0][0].startswith("手順"))
        _sb2 = steps_box_lines(STRINGS["en"]["s_esp_body"])
        dec_ok = (dec_ok and len(_sb2[1]) == 2
                  and _sb2[2] and "Unverified" in _sb2[2][0])

        class _Chunky:
            def __init__(self, data, n):
                self._b = _io.BytesIO(data)
                self._n = n

            def read1(self, _size=4096):
                return self._b.read(self._n)
        _lines_cb = list(iter_output_lines(
            _Chunky(b"line1\r\nline2\n", 6)))
        dec_ok = dec_ok and _lines_cb == ["line1", "line2"]
        _lines8 = list(iter_output_lines(
            _io.BytesIO("行1\n行2\n".encode("utf-8"))))
        dec_ok = dec_ok and _lines8 == ["行1", "行2"]
        _mixed = ("apt line\n".encode("utf-8")
                  + "エラーが発生しました\n".encode("utf-16-le"))
        _linesm = list(iter_output_lines(_io.BytesIO(_mixed)))
        dec_ok = (dec_ok and _linesm
                  == ["apt line", "エラーが発生しました"])
        dec_ok = (dec_ok
                  and pick_distro(_entries, "Ubuntu-24.04")
                  == "Ubuntu-24.04"
                  and pick_distro(_entries, "Ubuntu-24.99")
                  == "Ubuntu-24.04"
                  and pick_distro([{"name": "A", "default": False},
                                   {"name": "B", "default": False}], "Z")
                  == "A"
                  and pick_distro([], "Ubuntu-24.04") is None)
    except Exception:
        dec_ok = False
    result.append(f"SMOKE decode_ok={dec_ok}")
    sent_ok = (
        one_sentence_per_line("A。B。C") == "A。\nB。\nC"
        and one_sentence_per_line("Get 12.3.1 now. Next step here.")
        == "Get 12.3.1 now.\nNext step here."
        and one_sentence_per_line("See https://example.com/a.b now. Done.")
        == "See https://example.com/a.b now.\nDone.")
    result.append(f"SMOKE sentences_ok={sent_ok}")
    uver_ok = (ubuntu_version("Ubuntu-20.04") == (20, 4)
               and ubuntu_version("Ubuntu-24.04") == (24, 4)
               and ubuntu_version("Ubuntu") is None
               and ubuntu_version("Debian") is None)
    result.append(f"SMOKE ubuntu_version_ok={uver_ok}")
    title_ok = all(d.get("app_title") == "PS Portal Q-HEN for Windows"
                   for d in STRINGS.values())
    result.append(f"SMOKE title_ok={title_ok}")
    icon_ok = (APP_DIR / "icon.ico").is_file() and (APP_DIR / "icon.ico").stat().st_size > 1000
    result.append(f"SMOKE icon_ok={icon_ok}")
    result.append(f"SMOKE selfupd_name_ok={SELFUPD_EXE_NAME == 'PS.Portal.Q-HEN.for.Windows.exe'}")
    dpi_ok = (ui_scale_for_dpi(96) == (1.0, 1000, 780)
              and ui_scale_for_dpi(192) == (2.0, 2000, 1560)
              and ui_scale_for_dpi(144) == (1.5, 1500, 1170)
              and ui_scale_for_dpi(0)[0] == 1.0)
    result.append(f"SMOKE dpi_scale_ok={dpi_ok}")
    pct_ok = (parse_progress_pct("Receiving objects:  42% (123/293)") == 42.0
              and parse_progress_pct("  5  8455k    5  424k    0     0   512k      0  0:00:16  0:00:01  0:00:15  512k\r 12  8455k   12 1062k    0     0   512k      0  0:00:16  0:00:02  0:00:14  512k") == 12.0
              and parse_progress_pct("plain line") is None)
    result.append(f"SMOKE progress_parse_ok={pct_ok}")
    apt_ok = (parse_apt_status("pmstatus:libc6:25.5:msg") == 25.5
              and parse_apt_status("dlstatus:3:0.0:x") == 0.0
              and parse_apt_status("Get:1 http://x") is None)
    result.append(f"SMOKE apt_status_ok={apt_ok}")
    skip_ok = ("e" not in flow_keys_for("wifi")
               and flow_keys_for("wifi") == ["w", "b", "p", "u", "s", "l", "g", "d", "a"]
               and flow_keys_for("nowifi") == FLOW_KEYS)
    result.append(f"SMOKE flow_skip_ok={skip_ok}")
    bat = build_apply_batch(4242, "PS.Portal.Q-HEN.for.Windows.exe",
                            13027252)
    bat_ok = ("apply start" in bat and ":copyloop" in bat
              and ":renloop" in bat and ".old" in bat
              and "copy ok" in bat and "copy FAILED" in bat
              and "pending.failed.json" in bat
              and "13027252" in bat and "pid=4242" in bat
              and "%~dp0" in bat and "..\\..\\" in bat
              and bat.count('del /q "%UPD%..\\..\\!QHEN_APPLY_OLD!"') >= 2
              and "runok" in bat and "runfail" in bat
              and "started.txt" in bat and "GOT_TAG" in bat
              and "!QHEN_APPLY_TAG!" in bat
              and "confirmed running" in bat
              and ":waitfail" in bat
              and "!QHEN_APPLY_FAILED!" in bat
              and ":chkpid" not in bat and "BEFORE" not in bat
              and "WARNING: restore failed" in bat
              and "deferred to the next launch" in bat
              and "C:/" not in bat
              and "GEQ 300" in bat
              and "IMAGENAME" not in bat.split(":waitdone")[0]
              and "IMAGENAME eq !QHEN_APPLY_CUR!" in bat
              and "PS Portal Q-HEN for Windows.exe" not in bat
              and "%APP%" not in bat
              and "if not exist" in bat
              and 'echo {"tag": "!QHEN_APPLY_TAG!"' in bat
              and 'if "!QHEN_APPLY_CUR!"=="" goto noenv' in bat
              and 'if "!QHEN_APPLY_TAG!"=="" goto noenv' in bat
              and ":noenv" in bat)
    try:
        bat.encode("ascii")
    except UnicodeEncodeError:
        bat_ok = False
    result.append(f"SMOKE apply_batch_ok={bat_ok}")
    apply_fix_ok = True
    try:
        # Self-update apply fix (user order 2027-01-03):
        # (1) the batch's unconfirmed hard-cap branch rolls
        # back - it must not delete the .old copy; the
        # .old deletions are the confirmed path and the
        # :waitdone cleanup that runs only while the
        # current exe is in place (a lone .old there is
        # restored first, never deleted).
        _af_runok = bat.split(":runok")[1].split(":runalive")[0]
        _af_runalive = bat.split(":runalive")[1].split(
            ":runfail")[0]
        _af_waitdone = bat.split(":waitdone")[1].split(
            ":renloop")[0]
        _af_src = Path(__file__).read_text(encoding="utf-8")
        # (2) the started marker is written in main_gui
        # immediately after the instance lock is acquired,
        # before the App class is even defined/built, and
        # the old end-of-__init__ scheduling is gone.
        _af_gui = _af_src[_af_src.find("\ndef main_gui"):]
        _af_pre_app = _af_gui[:_af_gui.find("class App")]
        _af_inner = _af_src[_af_src.find(
            "def _apply_pending_update_inner"):]
        _af_inner = _af_inner[:_af_inner.find(
            "# ---------------- headless smoke test")]
        apply_fix_ok = (
            "goto runrollback" in _af_runalive
            and 'del /q "%UPD%..\\..\\!QHEN_APPLY_OLD!"'
            not in _af_runalive
            and 'del /q "%UPD%..\\..\\!QHEN_APPLY_OLD!"'
            in _af_runok
            and bat.count(
                'del /q "%UPD%..\\..\\!QHEN_APPLY_OLD!"') == 2
            and 'ren "%UPD%..\\..\\!QHEN_APPLY_OLD!" '
                '"!QHEN_APPLY_CUR!"' in _af_waitdone
            and _af_waitdone.index(
                'ren "%UPD%..\\..\\!QHEN_APPLY_OLD!"')
            < _af_waitdone.index(
                'del /q "%UPD%..\\..\\!QHEN_APPLY_OLD!"')
            and '_apply_env["QHEN_APPLY_CUR"] = cur_exe.name'
            in _af_inner
            and '_apply_env["QHEN_APPLY_OLD"] = '
                'cur_exe.name + ".old"' in _af_inner
            and '_apply_env["QHEN_APPLY_FAILED"] = ('
            in _af_inner
            and 'cur_exe.name + ".failed-new"' in _af_inner
            and '_apply_env["QHEN_APPLY_TAG"] = '
                'str(pending["tag"])' in _af_inner
            and '["cmd", "/c", "apply_update.bat"]' in _af_inner
            and 'cwd=str(batch.parent)' in _af_inner
            and 'env=_apply_env' in _af_inner
            and 'encoding="ascii", newline="")' in _af_inner
            and ('["cmd", "/c", ' + 'str(batch)]')
            not in _af_inner
            and "acquire_instance_lock()" in _af_pre_app
            and '(SELFUPD_DIR / "started.txt").write_text('
            in _af_pre_app
            and _af_pre_app.find(
                '(SELFUPD_DIR / "started.txt").write_text(')
            > _af_pre_app.find("acquire_instance_lock()")
            and ("after(50, self._write" + "_started_marker)")
            not in _af_src
            and ("def _write" + "_started_marker")
            not in _af_src)
    except Exception:
        apply_fix_ok = False
    result.append(f"SMOKE apply_fix_ok={apply_fix_ok}")
    picked = pick_pi_asset([
        {"name": "other.bin", "browser_download_url": "https://x/o",
         "size": 5},
        {"name": "psportal-pi.img.xz",
         "browser_download_url": "https://x/pi", "size": 623}])
    pi_ok = (picked == ("https://x/pi", 623)
             and pick_pi_asset([]) is None
             and pi_image_fetch_sync()["state"] in
             ("present", "downloaded", "failed"))
    try:
        import tempfile as _tf
        _td = Path(_tf.mkdtemp())
        _dest = _td / "pi_os" / PI_IMAGE_NAME
        _saved = (PI_IMAGE_CANDIDATES[:], _http_download, _http_read)
        PI_IMAGE_CANDIDATES[:] = [_dest, _td / "none.img.xz"]
        import lzma as _lz
        _payload = _lz.compress(b"hello world")
        globals()["_http_read"] = lambda url: json.dumps(
            {"assets": [{"name": PI_IMAGE_NAME,
                         "browser_download_url": "https://x/pi",
                         "size": len(_payload)}]}).encode()
        def _fake_dl(url, dest, on_progress=None):
            Path(dest).write_bytes(_payload)
            return "deadbeef"
        globals()["_http_download"] = _fake_dl
        _r = pi_image_fetch_sync()
        pi_ok = (pi_ok and _r["state"] == "downloaded"
                 and _dest.read_bytes() == _payload)
        globals()["_http_read"] = lambda url: (_ for _ in ()).throw(
            OSError("net down"))
        _dest.unlink()
        _r2 = pi_image_fetch_sync()
        pi_ok = (pi_ok and _r2["state"] == "failed"
                 and "api:" in (_r2.get("why") or ""))
        PI_IMAGE_CANDIDATES[:] = _saved[0]
        globals()["_http_download"] = _saved[1]
        globals()["_http_read"] = _saved[2]
    except Exception:
        pi_ok = False
    result.append(f"SMOKE pi_fetch_ok={pi_ok}")
    adapters = list_wifi_adapters()
    result.append(f"SMOKE wifi_adapters={len(adapters)} (list call ok)")
    drives = list_removable_drives()
    result.append(f"SMOKE removable_drives={len(drives)} (list call ok)")
    pi = pi_image_path()
    result.append(f"SMOKE pi_image={pi.name} exists={pi.exists()}")
    # The Pi lookup must also find the image placed directly next to
    # the exe (no pi_os folder), and the documented pi_os path must
    # stay the first candidate (it is the path shown on the page).
    pi_layout_ok = (
        (APP_DIR / "psportal-pi.img.xz") in PI_IMAGE_CANDIDATES
        and (ROOT_DIR / "psportal-pi.img.xz") in PI_IMAGE_CANDIDATES
        and PI_IMAGE_CANDIDATES[0] == APP_DIR / "pi_os" / "psportal-pi.img.xz")
    try:
        import tempfile
        _saved_pi = PI_IMAGE_CANDIDATES
        with tempfile.TemporaryDirectory() as _td:
            _b = Path(_td)
            _app = _b / "app"; _app.mkdir()
            (_app / "psportal-pi.img.xz").write_bytes(b"x")
            globals()["PI_IMAGE_CANDIDATES"] = [
                _app / "pi_os" / "psportal-pi.img.xz",
                _app / "psportal-pi.img.xz",
                _b / "pi_os" / "psportal-pi.img.xz",
                _b / "psportal-pi.img.xz",
            ]
            pi_layout_ok = (pi_layout_ok and pi_image_path()
                            == _app / "psportal-pi.img.xz")
            (_app / "pi_os").mkdir()
            (_app / "pi_os" / "psportal-pi.img.xz").write_bytes(b"x")
            pi_layout_ok = (pi_layout_ok and pi_image_path()
                            == _app / "pi_os" / "psportal-pi.img.xz")
        globals()["PI_IMAGE_CANDIDATES"] = _saved_pi
    except Exception:
        pi_layout_ok = False
    result.append(f"SMOKE pi_layout_ok={pi_layout_ok}")
    adb = adb_path()
    bundled = adb_bundled()
    result.append(f"SMOKE adb={adb.name} exists={adb.exists()} bundled_all={bundled}")
    devices = detect_adb_devices()
    result.append(f"SMOKE adb_devices={len(devices)} (detect call ok)")
    # Auto-update helpers: offline self-tests in a temp dir (no network).
    upd_ok = True
    try:
        import tempfile
        sample = ("76c3160ab0b5b7c1989a9458e841a3b2772a5d722fd2fe85a834cb"
                  "4976ea38fc  Q-HEN.zip\n")
        sha = parse_sha256_text(sample)
        upd_ok = (len(sha) == 64
                  and parse_sha256_text(sha.upper() + "\n") == sha
                  and parse_sha256_text("not a hash") == "")
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            write_qhen_marker(tdp, sha)
            upd_ok = upd_ok and read_qhen_marker(tdp) == sha
            write_selfupd_pending(tdp, "20990101-0000", 12345)
            pend = read_selfupd_pending(tdp)
            upd_ok = (upd_ok and pend == {"tag": "20990101-0000", "size": 12345})
            selfupd_pending_path(tdp).write_text("{broken", encoding="utf-8")
            upd_ok = upd_ok and read_selfupd_pending(tdp) is None
            batch = build_apply_batch(
                4242, SELFUPD_EXE_NAME, 12345)
            upd_ok = (upd_ok
                      and SELFUPD_EXE_NAME in batch
                      and "PS Portal Q-HEN for Windows.exe"
                      not in batch
                      and "!QHEN_APPLY_CUR!" in batch
                      and "4242" in batch)
    except Exception:
        upd_ok = False
    result.append(f"SMOKE autoupdate_helpers_ok={upd_ok}")
    # Backup helpers: the decrypted-zip copy is accepted only when the
    # SHA-256 of the copy matches the original (pure-function tests).
    backup_ok = True
    try:
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            _a = Path(td) / "a.zip"; _b = Path(td) / "b.zip"
            _a.write_bytes(b"portal-8.0.0" * 1000)
            _b.write_bytes(b"portal-8.0.0" * 1000)
            backup_ok = (verify_same_file(_a, _b)
                         and len(sha256_file(_a)) == 64
                         and sha256_file(_a) == sha256_file(_b))
            _b.write_bytes(b"tampered")
            backup_ok = (backup_ok and not verify_same_file(_a, _b)
                         and not verify_same_file(_a, Path(td) / "none.zip"))
        backup_ok = (backup_ok and backup_dir().name == "backup"
                     and backup_zip_path().name == DECRYPTED_ZIP_NAME
                     and backup_zip_path().parent == backup_dir()
                     and UPDATE_GSI_ZIP_NAME.endswith("_gsi_update.zip"))
    except Exception:
        backup_ok = False
    result.append(f"SMOKE backup_helpers_ok={backup_ok}")
    import inspect as _insp
    vol_ok = ("FSCTL_LOCK_VOLUME" in _insp.getsource(
        _open_volume_for_write)
        and "FSCTL_DISMOUNT_VOLUME" in _insp.getsource(
            _open_volume_for_write))
    result.append(f"SMOKE volume_open_ok={vol_ok}")
    _show = ("Address         Port        Address         Port\n"
             "0.0.0.0         8080        172.28.5.9      8080\n")
    proxy_ok = (proxy_setup_verified(_show, "172.28.5.9")
                and not proxy_setup_verified(_show, "172.28.5.10")
                and not proxy_setup_verified("", "172.28.5.9"))
    _pfr_full = parse_firewall_rule(
        "Direction=Inbound\nAction=Allow\nEnabled=True\n"
        "Protocol=TCP\nLocalPort=8080\n"
        "RemoteAddress=LocalSubnet\n")
    _pfr_two = parse_firewall_rule(
        "Direction=Inbound\nAction=Allow\nEnabled=True\n"
        "Protocol=TCP\nLocalPort=8080\n"
        "RemoteAddress=LocalSubnet\nProtocol=UDP\n"
        "LocalPort=9090\n")
    # Round-8 acceptance: two filter objects in ONE rule
    # (a repeated Direction would be a second rule) merge,
    # with both protocols/ports and both remote addresses
    # surviving; a two-rule dump does not merge.
    _pfr_multi = parse_firewall_rule(
        "Direction=Inbound\nAction=Allow\nEnabled=True\n"
        "Protocol=TCP\nLocalPort=8080\n"
        "Protocol=UDP\nLocalPort=8080\n"
        "LocalAddress=192.168.1.5\n"
        "RemoteAddress=LocalSubnet\n"
        "RemoteAddress=192.168.1.0/24\n")
    _pfr_tworules = parse_firewall_rule(
        "Direction=Inbound\nAction=Allow\nEnabled=True\n"
        "Protocol=TCP\nLocalPort=8080\n"
        "RemoteAddress=LocalSubnet\n"
        "Direction=Outbound\nAction=Block\nEnabled=False\n"
        "Protocol=UDP\nLocalPort=9090\n"
        "RemoteAddress=Any\n")
    proxy_ok = (proxy_ok
                and _pfr_full is not None
                and _pfr_full["localport"] == 8080
                and _pfr_full["protocol"] == "TCP"
                and parse_firewall_rule("Direction=Inbound\n")
                is None
                and _pfr_two is not None
                and _pfr_two["protocol"] == ["TCP", "UDP"]
                and _pfr_two["localport"] == [8080, 9090]
                and _pfr_multi is not None
                and _pfr_multi["protocol"] == ["TCP", "UDP"]
                and _pfr_multi["localport"] == [8080, 8080]
                and _pfr_multi["remote"] == ["LocalSubnet",
                                             "192.168.1.0/24"]
                and _pfr_multi["local"] == "192.168.1.5"
                and _pfr_tworules is not None
                and _pfr_tworules["protocol"] == "TCP"
                and _pfr_tworules["localport"] == 8080
                and _pfr_tworules["direction"] == "Inbound"
                and not firewall_port_ok(
                    "Protocol : TCP\nLocalPort : 1234\n"
                    "Protocol : UDP\nLocalPort : 8080\n", 8080)
                and parse_firewall_port(
                    "Protocol : TCP\nLocalPort : 1234\n"
                    "Protocol : UDP\nLocalPort : 8080\n") == 1234
                and fw_rule_matches(
                    {"direction": "Inbound", "protocol": "TCP",
                     "profile": "Public, Private"},
                    {"direction": "inbound", "protocol": "6",
                     "profile": "Private,Public"})
                and not fw_rule_matches(
                    {"protocol": "UDP"}, {"protocol": "6"})
                and firewall_full_ok(
                    "DisplayName=X\nEnabled=True\n"
                    "DisplayName=Y\nDirection=Inbound\n"
                    "Action=Allow\nRemoteAddress=LocalSubnet\n")
                and not firewall_full_ok(
                    "Enabled=True\nDirection=Inbound\n"
                    "Action=Allow\nRemoteAddress=Any\n"
                    "RemoteAddress=LocalSubnet\n")
                and firewall_full_ok(
                    "Enabled=True\nDirection=Inbound\n"
                    "Action=Allow\nRemoteAddress=LocalSubnet\n")
                and not listener_ok(
                    "LocalAddress : 127.0.0.1\n"
                    "LocalPort : 8080\n"
                    "LocalAddress : 192.168.1.10",
                    listen_ip="192.168.1.10")
                and listener_ok(
                    "LocalAddress : 192.168.1.10\n"
                    "LocalPort : 8080\nState : Listen",
                    listen_ip="192.168.1.10"))
    try:
        build_proxy_cleanup_ps(restore_fw={
            "direction": "Sideways", "action": "Allow",
            "protocol": "TCP", "localport": 8080,
            "remote": "LocalSubnet"})
        proxy_ok = False
    except ValueError:
        pass
    _fw_ps = build_proxy_cleanup_ps(restore_fw={
        "direction": "Inbound", "action": "Allow",
        "protocol": "TCP", "localport": 8080,
        "remote": "LocalSubnet"})
    _fw_ps_multi = build_proxy_cleanup_ps(restore_fw=_pfr_multi)
    proxy_ok = (proxy_ok and "-Direction 'Inbound'" in _fw_ps
                and "-Action 'Allow'" in _fw_ps
                and "-Protocol TCP" in _fw_ps
                # Round 9: a multi-filter restore recreates
                # the captured (protocol, port) PAIRS - one
                # rule per pair, first under the fixed Name,
                # the next under Name-2 - never parallel
                # arrays (cross-product widening).
                and _fw_ps_multi.count("New-NetFirewallRule") == 2
                and "-Protocol TCP" in _fw_ps_multi
                and "-Protocol UDP" in _fw_ps_multi
                and FW_RULE_ID + "-2" in _fw_ps_multi
                and "@('TCP','UDP')" not in _fw_ps_multi
                and "LocalSubnet" in _fw_ps_multi
                and "192.168.1.0/24" in _fw_ps_multi)
    result.append(f"SMOKE proxy_verify_ok={proxy_ok}")
    # Round-9 behaviour checks (new behaviour asserted, not weakened).
    r9_ok = True
    try:
        _cl = build_proxy_cleanup_ps()
        r9_ok = ("/FO CSV /NH" in bat and "runalive" in bat
                 and 'find /I "!QHEN_APPLY_CUR!"'
                 in bat
                 and all(chr(92) + chr(34) not in _ln
                         for _ln in bat.splitlines()
                         if "find /I" in _ln)
                 # protocol 256 -> Any (no raise, no -Protocol)
                 and "-Protocol" not in build_proxy_cleanup_ps(
                     restore_fw={"direction": "Inbound",
                                 "action": "Allow",
                                 "protocol": "256",
                                 "localport": 8080,
                                 "remote": "LocalSubnet"})
                 # named protocol -> quoted string
                 and "-Protocol 'ICMPv4'" in build_proxy_cleanup_ps(
                     restore_fw={"direction": "Inbound",
                                 "action": "Allow",
                                 "protocol": "ICMPv4",
                                 "localport": 8080,
                                 "remote": "LocalSubnet"})
                 # initial deletes do not set $fail; the end
                 # verification (first-column -contains) does
                 and "-contains" in _cl and "findstr" not in _cl
                 and _cl.split("ForEach-Object")[0].count(
                     "$fail = 1") == 1
                 # portproxy parser accepts any token
                 and parse_portproxy_entries(
                     "host+name 8080 10.0.0.1 8080\n"
                     "* 8080 10.0.0.1 8080\n")
                 == [("host+name", "10.0.0.1", "8080"),
                     ("*", "10.0.0.1", "8080")]
                 # pre-Protocol port belongs to a prior object
                 and not firewall_port_ok(
                     "LocalPort : 8080\nProtocol : TCP\n", 8080)
                 and parse_firewall_port(
                     "LocalPort : 8080\nProtocol : TCP\n") is None
                 # IPv6 hex case must not false-fail a restore
                 and fw_rule_matches({"remote": "FE80::1"},
                                     {"remote": "fe80::1"})
                 # adb banner lines produce no device pairs
                 and parse_adb_device_states(
                     "* daemon not running; starting now\n"
                     "List of devices attached\n"
                     "emulator-5554\tdevice\n")
                 == [("emulator-5554", "device")]
                 # per-line separator preservation
                 and strip_mirrored_wslconfig(
                     "[wsl2]\r\nnetworkingMode=mirrored\n"
                     "memory=4GB\r\n")
                 == ("[wsl2]\r\nmemory=4GB\r\n", True)
                 # pair capture from the multi-filter rule
                 and _pfr_multi.get("pairs")
                 == [("TCP", 8080), ("UDP", 8080)])
    except Exception:
        r9_ok = False
    result.append(f"SMOKE round9_ok={r9_ok}")
    # Round-10 behaviour checks (new behaviour asserted, not weakened).
    r10_ok = True
    try:
        _find_lines = [_ln for _ln in bat.splitlines()
                       if "find /I" in _ln]
        _ps_hostile = build_proxy_setup_ps(
            "172.28.0.2", extra_listens=["10.0.0.9'evil"])
        _cap1 = parse_firewall_rule(
            "Direction=Inbound\nAction=Allow\nEnabled=True\n"
            "Profile=Any\nProtocol=TCP\nLocalPort=8080\n"
            "LocalAddress=Any\nRemoteAddress=LocalSubnet\n")
        _cap2 = parse_firewall_rule(
            "Direction=Inbound\nAction=Allow\nEnabled=True\n"
            "Profile=Any\nProtocol=UDP\nLocalPort=9090\n"
            "LocalAddress=Any\nRemoteAddress=LocalSubnet\n")
        _merged = merge_fw_rule_captures([_cap1, _cap2])
        _prior_multi = {
            "direction": "Inbound", "action": "Allow",
            "enabled": True, "profile": "Any",
            "protocol": ["TCP", "UDP"],
            "localport": [8080, 9090], "local": "Any",
            "remote": "LocalSubnet",
            "pairs": [("TCP", 8080), ("UDP", 9090)]}
        import lzma as _lz10
        _xz0p = Path(tempfile.mkdtemp()) / "zero.xz"
        _xz0p.write_bytes(_lz10.compress(b""))
        r10_ok = (
            # apply batch: CSV form AND plain-quoted find,
            # with no backslash-quote in any find line
            len(_find_lines) >= 2
            and all("/FO CSV /NH" in _ln for _ln in _find_lines)
            and all('find /I "!QHEN_APPLY_CUR!"'
                    in _ln for _ln in _find_lines)
            and all(chr(92) + chr(34) not in _ln
                    for _ln in _find_lines)
            # setup ps: hostile extra_listens token is
            # single-quoted with '' escaping
            and "listenaddress='10.0.0.9''evil'" in _ps_hostile
            # multi-pair rollback capture merge
            and _merged is not None
            and _merged.get("pairs") == [("TCP", 8080),
                                         ("UDP", 9090)]
            and fw_rule_matches(_merged, _prior_multi)
            and merge_fw_rule_captures([None, None]) is None
            # zero-content xz: the stream verifies as a
            # stream but holds zero bytes
            and verify_xz_stream(_xz0p) == 0)
        # ... and pi_image_fetch_sync must NOT return
        # "present"/"downloaded" for a zero-content download:
        # it is routed through the failed-verify handling.
        import tempfile as _tf10
        _td10 = Path(_tf10.mkdtemp())
        _dest10 = _td10 / "pi_os" / PI_IMAGE_NAME
        _saved10 = (PI_IMAGE_CANDIDATES[:], _http_download,
                    _http_read)
        try:
            PI_IMAGE_CANDIDATES[:] = [_dest10,
                                      _td10 / "none.img.xz"]
            _pay0 = _lz10.compress(b"")
            globals()["_http_read"] = lambda url: json.dumps(
                {"assets": [{"name": PI_IMAGE_NAME,
                             "browser_download_url": "https://x/pi",
                             "size": len(_pay0)}]}).encode()
            globals()["_http_download"] = (
                lambda url, dest, on_progress=None:
                (Path(dest).write_bytes(_pay0), "x")[1])
            _r10 = pi_image_fetch_sync()
            r10_ok = (r10_ok and _r10["state"] == "failed")
        finally:
            PI_IMAGE_CANDIDATES[:] = _saved10[0]
            globals()["_http_download"] = _saved10[1]
            globals()["_http_read"] = _saved10[2]
    except Exception:
        r10_ok = False
    result.append(f"SMOKE round10_ok={r10_ok}")
    # Round-11 behaviour checks (new behaviour asserted, not weakened).
    r11_ok = True
    try:
        _setup_ps11 = build_proxy_setup_ps("172.28.0.2")
        _clean_ps11 = build_proxy_cleanup_ps()
        _runok11 = bat.split(":runok")[1].split(":runalive")[0]
        _runalive11 = bat.split(":runalive")[1].split(":runfail")[0]
        r11_ok = (
            # apply.launched early-return decision: same tag
            # and younger than 300 s blocks; stale, other-tag
            # and unparseable markers do not
            apply_launched_blocks(
                json.dumps({"tag": "20270102-9999", "ts": 1000}),
                "20270102-9999", now=1100)
            and not apply_launched_blocks(
                json.dumps({"tag": "20270102-9999", "ts": 1000}),
                "20270102-9999", now=1300)
            and not apply_launched_blocks(
                json.dumps({"tag": "20270102-9999", "ts": 1000}),
                "20270102-8888", now=1100)
            and not apply_launched_blocks(
                "not json", "20270102-9999", now=1100)
            # suffixed-name capture list construction
            and fw_rule_names() == [FW_RULE_ID] + [
                f"{FW_RULE_ID}-{_i}" for _i in range(2, 9)]
            # setup script removes the base and every suffix
            and _setup_ps11.count("Remove-NetFirewallRule") >= 8
            and f"-Name '{FW_RULE_ID}-2'" in _setup_ps11
            and f"-Name '{FW_RULE_ID}-8'" in _setup_ps11
            # cleanup script removes the same set
            and _clean_ps11.count("Remove-NetFirewallRule") >= 8
            and f"-Name '{FW_RULE_ID}-2'" in _clean_ps11
            and f"-Name '{FW_RULE_ID}-8'" in _clean_ps11
            # the batch deletes apply.launched on every
            # terminal path (runok, waitfail, markfail;
            # the unconfirmed hard-cap path reaches
            # markfail through runrollback)
            and bat.count(SELFUPD_LAUNCHED_NAME) >= 3
            and SELFUPD_LAUNCHED_NAME in _runok11
            and "goto runrollback" in _runalive11
            # runok deletes the staged download exe; the
            # unconfirmed hard-cap path (runalive) deletes
            # NOTHING - it rolls back, and the rollback
            # copy is never deleted on an unconfirmed
            # start (user order 2027-01-03)
            and f'del /q "%UPD%{SELFUPD_EXE_NAME}"' in _runok11
            and 'del /q "%UPD%..\\..\\!QHEN_APPLY_OLD!"'
            not in _runalive11
            and "del /q" not in _runalive11
            # Pi corrupt-image unlink is APP_DIR-only
            and _pi_inside_app_dir(APP_DIR / "pi_os" / "x.img.xz")
            and not _pi_inside_app_dir(
                Path(tempfile.mkdtemp()) / "x.img.xz"))
    except Exception:
        r11_ok = False
    result.append(f"SMOKE round11_ok={r11_ok}")
    # Round-12 behaviour checks (new behaviour asserted, not weakened).
    r12_ok = True
    try:
        _pairs8 = [("TCP", 8080 + _i) for _i in range(8)]
        _fw8 = {"direction": "Inbound", "action": "Allow",
                "enabled": True, "profile": "Any",
                "protocol": "TCP", "localport": 8080,
                "local": "Any", "remote": "LocalSubnet",
                "pairs": _pairs8}
        _gen9 = False
        try:
            build_proxy_cleanup_ps(
                restore_fw=dict(_fw8, pairs=_pairs8 + [("TCP", 9999)]))
        except ValueError:
            _gen9 = True
        r12_ok = (
            # ensure budget covers the script's true worst
            # case (fast-path prefix 960 + serve-stop sleeps
            # ~15 + full path 12,900 + 30,720 = 44,595 s;
            # the swap-rollback worst case is 53,475 s)
            ENSURE_RELEASE_BUDGET_S >= 53535
            # cleanup generation raises above the bounded name
            # set (8 names), and generates at exactly 8 pairs
            and _gen9
            and build_proxy_cleanup_ps(restore_fw=_fw8).count(
                "New-NetFirewallRule") >= 8
            # prior capture: absent (empty) vs present-but-
            # unparseable (non-empty, parses to None)
            and not fw_capture_is_unparseable("", None)
            and not fw_capture_is_unparseable("  \n", None)
            and fw_capture_is_unparseable(
                "Direction=Inbound\n", None)
            and not fw_capture_is_unparseable(
                "Direction=Inbound\n", {"direction": "Inbound"})
            # rollback re-capture covers the full name set
            and fw_rule_names() == [FW_RULE_ID] + [
                f"{FW_RULE_ID}-{_i}" for _i in range(2, 9)]
            and len(fw_rule_names()) == 8)
    except Exception:
        r12_ok = False
    result.append(f"SMOKE round12_ok={r12_ok}")
    # Round-13 behaviour checks (new behaviour asserted, not weakened).
    r13_ok = True
    try:
        r13_ok = (
            # firewall protocol token: the numeric form (6)
            # counts as TCP for a TCP query, through the
            # _fw_norm_value mapping; UDP/17 still rejected
            firewall_port_ok("Protocol : 6\nLocalPort : 8080")
            and not firewall_port_ok(
                "Protocol : 17\nLocalPort : 8080")
            and not firewall_port_ok(
                "Protocol : UDP\nLocalPort : 8080")
            and parse_firewall_port(
                "Protocol : 6\nLocalPort : 8080") == 8080
            and parse_firewall_port(
                "Protocol : 17\nLocalPort : 9999\n\n"
                "Protocol : 6\nLocalPort : 8080") == 8080
            # budget derivations: build scripts carry five
            # sequential 3,600 s bounds (18,000 s) plus margin;
            # decrypt.sh's bounded sum is 8,400 s plus margin;
            # ensure covers its true worst case (53,475 s)
            and BUILD_SCRIPT_BUDGET_S == 5 * 3600 + 600
            and BUILD_SCRIPT_BUDGET_S >= 18000
            and DECRYPT_SCRIPT_BUDGET_S == 8400 + 60
            and ENSURE_RELEASE_BUDGET_S >= 53535
            # apply in-flight decision: a live apply.lock
            # holder or a blocking launched marker means this
            # launch exits without the GUI; neither means the
            # ordinary GUI path
            and apply_inflight_skip(False, False)
            and apply_inflight_skip(True, True)
            and apply_inflight_skip(False, True)
            and not apply_inflight_skip(True, False))
    except Exception:
        r13_ok = False
    result.append(f"SMOKE round13_ok={r13_ok}")
    # Round-14 behaviour checks (new behaviour asserted, not weakened).
    r14_ok = True
    try:
        _clean14 = build_proxy_cleanup_ps()
        r14_ok = (
            # apply launch decision: a pending tag equal to
            # BUILD is this process (the batch-launched target
            # build) - "none" even when the lock is held
            # elsewhere or a launched marker blocks; any other
            # tag is "inflight" in both cases, and a free path
            # with another tag proceeds (None)
            apply_skip_decision(False, False, BUILD) == "none"
            and apply_skip_decision(False, False,
                                    (BUILD[:8] + "-9999")) == "inflight"
            and apply_skip_decision(True, True,
                                    (BUILD[:8] + "-9999")) == "inflight"
            and apply_skip_decision(True, True, BUILD) == "none"
            and apply_skip_decision(True, False, BUILD) == "none"
            and apply_skip_decision(True, False,
                                    (BUILD[:8] + "-9999")) is None
            # ensure budget covers the swap-rollback worst
            # case (53,475 s)
            and ENSURE_RELEASE_BUDGET_S >= 53535
            # cleanup end check filters rows by the listen-
            # port column (second token) == the proxy port
            and "$t[1] -eq '8080'" in _clean14)
    except Exception:
        r14_ok = False
    result.append(f"SMOKE round14_ok={r14_ok}")
    # Round-15 behaviour checks (new behaviour asserted, not weakened).
    r15_ok = True
    try:
        r15_ok = (
            # apply launch decision (round 15): "inflight"
            # only when a pending record exists AND its tag
            # is newer than BUILD; no record or a non-newer
            # tag is "none" (the GUI path) even when the
            # apply lock cannot be taken; tag == BUILD is
            # "none" in every case
            apply_skip_decision(False, False, None) == "none"
            and apply_skip_decision(False, False,
                                    "20270101-2359") == "none"
            and apply_skip_decision(False, False,
                                    (BUILD[:8] + "-9999")) == "inflight"
            and apply_skip_decision(True, True,
                                    (BUILD[:8] + "-9999")) == "inflight"
            and apply_skip_decision(True, True, BUILD) == "none"
            and apply_skip_decision(False, False, BUILD) == "none"
            and apply_skip_decision(True, False, BUILD) == "none"
            # ensure budget covers the round-15 true worst
            # case (53,475 + staged-binary probe 60 = 53,535 s)
            and ENSURE_RELEASE_BUDGET_S >= 53535)
    except Exception:
        r15_ok = False
    result.append(f"SMOKE round15_ok={r15_ok}")
    # Round-16 behaviour checks (new behaviour asserted, not weakened).
    r16_ok = True
    try:
        _show16w = ("Address         Port        Address"
                    "         Port\n"
                    "0.0.0.0         8080        172.28.5.9"
                    "      8080\n")
        _show16x = ("Address         Port        Address"
                    "         Port\n"
                    "192.168.1.99    8080        172.28.5.9"
                    "      8080\n")
        _ra16 = bat.split(":runalive")[1].split(":runfail")[0]
        r16_ok = (
            # apply lock error + newer tag -> "none" (the
            # GUI path); a live holder + newer tag stays
            # "inflight"
            apply_skip_decision(False, False,
                                (BUILD[:8] + "-9999"),
                                lock_error=True) == "none"
            and apply_skip_decision(False, False,
                                    (BUILD[:8] + "-9999")) == "inflight"
            # portproxy verification: a 0.0.0.0 rule satisfies
            # any current listen address; a wrong-address
            # rule does not
            and proxy_setup_verified(
                _show16w, "172.28.5.9", "192.168.1.10")
            and not proxy_setup_verified(
                _show16x, "172.28.5.9", "192.168.1.10")
            # PowerShell double-quote escaping for the
            # elevated launcher path: apostrophe untouched,
            # $ / backtick / quote backtick-escaped
            and ps_dq_escape("a'b$c\"d`e")
            == "a'b`$c`\"d``e"
            # the unconfirmed hard-cap path (runalive)
            # is a plain rollback since the 2027-01-03
            # apply fix: no path gate and no deletion -
            # the rollback copy survives every
            # unconfirmed start
            and "goto runrollback" in _ra16
            and "GetFullPath" not in _ra16
            and 'del /q "%APP%.old"' not in _ra16)
    except Exception:
        r16_ok = False
    result.append(f"SMOKE round16_ok={r16_ok}")
    # Round-17 behaviour checks (new behaviour asserted, not
    # weakened). Items (6)/(7) are not expressible through the
    # existing pure helpers - the stale-record cleanup and the
    # marker-write logging live inside
    # _apply_pending_update_inner (frozen-gated, filesystem
    # bound) - so they are skipped here rather than faked;
    # item (1)'s acceptance predicate is likewise not factored
    # purely (it reads the live distro field), so only the
    # batch form (5) and the budget (15) are asserted.
    r17_ok = True
    try:
        _ra17 = bat.split(":runalive")[1].split(":runfail")[0]
        r17_ok = (
            # (5) the unconfirmed hard-cap path
            # (runalive) no longer gates on a PowerShell
            # path check: since the 2027-01-03 apply fix
            # it is a plain rollback (no deletion, no
            # gate), so no PowerShell form remains there.
            "goto runrollback" in _ra17
            and "QHEN_RUNALIVE_PATH" not in _ra17
            and "GetFullPath" not in _ra17
            # (15) the recomputed ensure-release worst case
            # is about 54,315 s; the budget covers it with margin.
            and ENSURE_RELEASE_BUDGET_S == 54900)
    except Exception:
        r17_ok = False
    result.append(f"SMOKE round17_ok={r17_ok}")
    # Round-18 behaviour checks. Item (1) is asserted as a
    # source scan in the same spirit as the batch-text
    # assertions above: no bare unbounded wait call may
    # remain anywhere in this file (every _arm_popen_watchdog
    # consumer goes through the shared bounded helper), and
    # the helper must be called at every converted site
    # (14 call sites plus its definition). Item (7)'s gate
    # predicate is pure and asserted directly.
    r18_ok = True
    try:
        _src18 = Path(__file__).read_text(encoding="utf-8")
        _bare_wait = "proc." + "wait" + "()"
        _bare_wait2 = "_proc." + "wait" + "()"
        r18_ok = (
            _bare_wait not in _src18
            and _bare_wait2 not in _src18
            and _src18.count("_bounded_popen_wait(") >= 15
            and "_guide_token" in _src18
            and fw_capture_is_unparseable(
                "Direction=Inbound", None)
            and not fw_capture_is_unparseable("", None)
            and not fw_capture_is_unparseable(
                "Direction=Inbound",
                {"direction": "Inbound"}))
    except Exception:
        r18_ok = False
    result.append(f"SMOKE round18_ok={r18_ok}")
    # Round-19 behaviour checks. Honestly assertable parts
    # only: the pure firewall prior-capture predicate is
    # called directly, and the rest are source scans in the
    # round-18 style. The UI/threading behaviours (dialog
    # suppression while an operation runs, deferred chip
    # retry firing, heartbeat timing, serve-loop progress)
    # are NOT honestly assertable here and are skipped -
    # they are covered by code inspection, not by this
    # smoke.
    r19_ok = True
    try:
        _src19 = Path(__file__).read_text(encoding="utf-8")
        # Segment bounds start at main_gui: this smoke block itself
        # mentions the function names above, so a plain
        # split would segment the smoke text, not the GUI
        # code (the real definitions come after run_smoke).
        _gui = _src19.find("\ndef main_gui():")
        _i1 = _src19.find("def _on_pi_fetch", _gui)
        _i2 = _src19.find("def _write_pi_confirmed", _gui)
        _i3 = _src19.find("def _page_start", _i2)
        _pi_seg = _src19[_i1:_i2]
        _pi_conf_seg = _src19[_i2:_i3]
        _j1 = _src19.find("def popen_lines")
        _j2 = _src19.find("def _arm_popen_watchdog")
        _popen_seg = _src19[_j1:_j2]
        _k1 = _src19.find("def _start_chip_detect", _gui)
        _k2 = _src19.find("def _on_chip_result", _gui)
        _chip_seg = _src19[_k1:_k2]
        r19_ok = (
            # (1) Pi drive freshness comparison in
            # _on_pi_fetch, and both confirmations naming
            # the drive via the u_pi_drive label.
            "norm_drive(self.drive_var.get())" in _pi_seg
            and "drive selection changed" in _pi_seg
            and _pi_conf_seg.count(
                'self.t("u_pi_drive")') >= 2
            # (4) popen_lines EOF branch unregisters only
            # on confirmed death.
            and "EOF but process not" in _popen_seg
            and "proc.poll() is not None" in _popen_seg
            # (9) pure prior-capture abort predicate:
            # non-zero + no rule aborts; non-zero with a
            # rule, or zero, does not.
            and fw_prior_capture_aborts(1, None)
            and not fw_prior_capture_aborts(
                1, {"direction": "Inbound"})
            and not fw_prior_capture_aborts(0, None)
            # (3) retry registrations inside
            # _start_chip_detect: the operation branch,
            # plus (round 41) the worker's direct
            # release mirroring the handler's two
            # stale-port retry registrations
            # (start-failure and operation-held).
            and _chip_seg.count(
                "_chip_retry_pending = True") == 3
            # (5) serve-check start failure posts a failed
            # verdict in the worker's shape.
            and '("serve", (purpose, "none", distro, _branch,'
            in _src19)
    except Exception:
        r19_ok = False
    result.append(f"SMOKE round19_ok={r19_ok}")
    # Round-20 behaviour checks. Honestly assertable parts
    # only: the pure serve-snapshot classifier is called
    # directly, and the rest are source scans in the
    # round-18/19 style. The threading behaviours (heartbeat
    # firing, progress-dialog liveness during the Pi
    # pre-count and read-back passes, the flash/adb
    # heartbeats) are NOT honestly assertable here and are
    # skipped - they are covered by code inspection, not by
    # this smoke.
    r20_ok = True
    try:
        _src20 = Path(__file__).read_text(encoding="utf-8")
        _gui20 = _src20.find("\ndef main_gui():")
        _gui20_txt = _src20[_gui20:]
        r20_ok = (
            # (1) snapshot classifier: a missing log is a
            # valid epoch-0 snapshot; a present log parses
            # its last epoch (0 with no marker); a failed or
            # garbled capture is not a snapshot.
            parse_serve_snapshot(
                0, SERVE_SNAP_MISSING + "\n") == 0
            and parse_serve_snapshot(
                0, SERVE_SNAP_PRESENT
                + "\nSERVE_SESSION 7\nx\n") == 7
            and parse_serve_snapshot(
                0, SERVE_SNAP_PRESENT + "\n") == 0
            and parse_serve_snapshot(
                1, SERVE_SNAP_MISSING + "\n") is None
            and parse_serve_snapshot(0, "garbage\n") is None
            and parse_serve_snapshot(0, "") is None
            # (1) the snapshot command distinguishes missing
            # from present explicitly.
            and "[ -f " in serve_snapshot_cmd()
            and SERVE_SNAP_PRESENT in serve_snapshot_cmd()
            and SERVE_SNAP_MISSING in serve_snapshot_cmd()
            # (4) both verification loops (setup and
            # serve-start) judge suffixed-rule absence by
            # the completed/empty rule: a completed capture
            # with an empty suffix section is absence
            # regardless of the name query's exit code
            # (querying names that do not exist exits 1
            # silently on the user's Windows; the old
            # rc==0 discipline made the correct state
            # unverifiable there).
            and "_v_suf = not (fwsuf_out" in _gui20_txt
            and "and _v_suf and _v_lis" in _gui20_txt
            and "and not (fwsuf_out or " in _gui20_txt
            # (5) the mitmproxy watchdog covers the
            # recomputed 11,460 s worst case.
            and "else 11700" in _gui20_txt
            and "else 11400" not in _gui20_txt
            # (2) the read-back pass reports progress
            # against the written byte count.
            and "_written_len[0] - _rb_left" in _src20)
    except Exception:
        r20_ok = False
    result.append(f"SMOKE round20_ok={r20_ok}")
    # Round-21 behaviour checks. Honestly assertable parts
    # only: pick_distro's case-insensitive matching is a
    # pure function and is called directly; the verdict
    # payload identity, the drain's failure logging, the
    # heartbeat-swallow removals and the watchdog comment
    # are source scans in the round-18/19/20 style. The
    # threading / dialog-ordering / timing behaviours
    # (FIFO under a live modal, heartbeat firing, progress
    # liveness over the serve loops) are NOT honestly
    # assertable here and are skipped - they are covered
    # by code inspection, not by this smoke.
    r21_ok = True
    try:
        _src21 = Path(__file__).read_text(encoding="utf-8")
        _gui21 = _src21.find("\ndef main_gui():")
        _gui21_txt = _src21[_gui21:]
        _pd21 = [{"name": "Ubuntu-22.04", "default": False},
                 {"name": "Debian", "default": True}]
        _drain_i21 = _src21.find(
            "def _drain_pending_dialogs", _gui21)
        _drain_seg21 = _src21[
            _drain_i21:_src21.find("def _show_dialog", _drain_i21)]
        _verd_i21 = _src21.find("def _on_wsl_verdict", _gui21)
        _verd_seg21 = _src21[
            _verd_i21:_src21.find("def _check_wsl", _verd_i21)]
        r21_ok = (
            # (1) pick_distro: case-variant typed names
            # resolve to the CANONICAL installed spelling;
            # exact match and the default fallback are
            # preserved; no match and no default is None
            # only when nothing is installed.
            pick_distro(_pd21, "ubuntu-22.04") == "Ubuntu-22.04"
            and pick_distro(_pd21, "DEBIAN") == "Debian"
            and pick_distro(_pd21, "Ubuntu-22.04")
            == "Ubuntu-22.04"
            and pick_distro(_pd21, "missing") == "Debian"
            and pick_distro(_pd21, "") == "Debian"
            and pick_distro([], "x") is None
            # (3) the verdict payload carries the check's
            # op name/mark from _check_wsl to the fail
            # branch of _on_wsl_verdict.
            and "_op_name_start" in _gui21_txt
            and "_op_mark_start" in _gui21_txt
            and "_verdict_op_name" in _verd_seg21
            and "_verdict_op_mark" in _verd_seg21
            # (2) the pending-dialog drain logs a raised
            # thunk instead of a bare pass.
            and "deferred dialog failed" in _drain_seg21
            and ("except Exception:  # noqa: BLE001\n"
                 "                    pass") not in _drain_seg21
            # (8) the heartbeat-start swallow is gone at
            # the fixed sites (each now logs the failure).
            and _gui21_txt.count("heartbeat start failed") >= 10
            # (10) the recomputed derivation comment and
            # the unchanged watchdog value.
            and "11640" in _gui21_txt
            and "else 11700" in _gui21_txt)
    except Exception:
        r21_ok = False
    result.append(f"SMOKE round21_ok={r21_ok}")
    # Round-22 behaviour checks. Honestly assertable parts
    # only: the pure cleanup generator is called directly
    # (token re-check placement, result-file token format,
    # per-name restore for a synthetic gapped capture, the
    # per-name generation guard), and the rest are source
    # scans in the round-18/19/20 style. The behaviours
    # that are NOT smoke-asserted here: nested event loops
    # and FIFO ordering under a live modal, heartbeat
    # timing/firing, the serve dismissal UX, rc-blind
    # verdict retries over time, and PowerShell execution
    # itself - they are covered by code inspection, not by
    # this smoke.
    r22_ok = True
    try:
        _src22 = Path(__file__).read_text(encoding="utf-8")
        _gui22 = _src22.find("\ndef main_gui():")
        _gui22_txt = _src22[_gui22:]
        _tok22 = "if (-not (Test-Path '__RUN_TOKEN_PATH__')) { exit 3 }"
        _full22 = build_proxy_cleanup_ps(
            restore_fw={"direction": "Inbound",
                        "action": "Allow",
                        "protocol": "TCP", "localport": 8080,
                        "remote": "LocalSubnet",
                        "pairs": [("TCP", 8080)]},
            restore=[("192.168.1.5", "10.0.0.1", "8080")],
            stop_iphlpsvc=True)
        _tok_first22 = _full22.index(_tok22)
        _tok_second22 = _full22.index(_tok22, _tok_first22 + 1)
        _merged22 = {"direction": "Inbound", "action": "Allow",
                     "protocol": "UDP", "localport": 9090,
                     "remote": "LocalSubnet",
                     "pairs": [("UDP", 9090)]}
        _gapped22 = build_proxy_cleanup_ps(
            restore_fw=_merged22,
            restore_fw_by_name={
                FW_RULE_ID + "-3": dict(_merged22)})
        _gapped_news22 = [_ln for _ln in _gapped22.splitlines()
                          if "New-NetFirewallRule" in _ln]
        _guard22 = False
        try:
            build_proxy_cleanup_ps(
                restore_fw=_merged22,
                restore_fw_by_name={
                    f"R{_i}": {"pairs": [("TCP", 1)]}
                    for _i in range(9)})
        except ValueError:
            _guard22 = True
        _ask22_i = _src22.find("def _ask_yesno", _gui22)
        _ask22_seg = _src22[
            _ask22_i:_src22.find("def _dialog_queue", _ask22_i)]
        r22_ok = (
            # (8) a token re-check sits at the top and
            # immediately before each later mutation stage
            # (firewall recreation, portproxy restore,
            # IP Helper stop), in generation order.
            _full22.count(_tok22) >= 4
            and _tok_second22 < _full22.index(
                "New-NetFirewallRule")
            and _full22.rfind(
                _tok22, 0, _full22.index("portproxy add"))
            > _full22.index("New-NetFirewallRule")
            and _full22.rfind(
                _tok22, 0,
                _full22.index("Stop-Service iphlpsvc"))
            > _full22.index("portproxy add")
            # (9) the generated result file carries the
            # run-token id, and the rollback acceptance
            # requires this run's token.
            and "ok run-token-__RUN_TOKEN_ID__" in _full22
            and "fail run-token-__RUN_TOKEN_ID__" in _full22
            and "ok run-token-" in _gui22_txt
            and "_cleanup_token" in _gui22_txt
            # (11) the gapped per-name capture is restored
            # under its captured name only, and the guard
            # is evaluated on the true name structure.
            and len(_gapped_news22) == 1
            and (FW_RULE_ID + "-3") in _gapped_news22[0]
            and _guard22
            # (13) the recomputed watchdog value and its
            # derivation numbers; the old value is gone
            # from the GUI text (the round-20/21 whole-text
            # assertions were updated to the new values
            # for this reason).
            and "else 11700" in _gui22_txt
            and "11640" in _gui22_txt
            and "else 11520" not in _gui22_txt
            # (1) save/restore flag discipline in both
            # _drain_log and _dispatch_pending_upd, plus
            # the nested-drain reschedule guard.
            and _gui22_txt.count(
                "self._sync_upd_active = _prev_sync") >= 2
            and "_prev_drain" in _gui22_txt
            and "not _prev_drain" in _gui22_txt
            # (2) all three modal wrappers pre-dispatch.
            and _ask22_seg.count(
                "self._dispatch_pending_upd()") >= 3
            # (3) the chunked drain-until-empty bound.
            and "_total >= 100000" in _gui22_txt
            # (4) the serve-log progress spec follows the
            # check's purpose at both the post and the
            # verdict close.
            and _gui22_txt.count(
                '("u_title", {}) if purpose == "update"') >= 2
            # (5)/(6) the fetch and check heartbeats exist.
            and "_fetch_hb" in _gui22_txt
            and "_ck_hb" in _gui22_txt
            and "_su_hb" in _gui22_txt
            # (7) the keep-dismissal phase-boundary close.
            and "_progress_done_keep" in _gui22_txt
            and "keep_dismissal" in _gui22_txt
            # (10) both verification verdicts require
            # rc == 0 for the consumed captures.
            and "_rc2 == 0" in _gui22_txt
            and "_rc3 == 0" in _gui22_txt
            # (12) the cap helpers subtract the kill
            # grace (prior capture, both _cap_rb copies,
            # _cap_timeout, _cap60).
            and _gui22_txt.count("_rem - 10") >= 5)
    except Exception:
        r22_ok = False
    result.append(f"SMOKE round22_ok={r22_ok}")
    # Round-23 behaviour checks. Honestly assertable
    # parts only: the pure cleanup generator is called
    # directly (per-pair per-name generation with
    # borrowed-name assignment, both guard raises, the
    # token re-check before the result-file write), and
    # the rest are source scans in the round-18..22
    # style. The behaviours that are NOT smoke-asserted
    # here: nested event loops and FIFO ordering under
    # a live modal, close timing (the _on_close
    # re-check racing a real dispatch), the dismissal
    # UX itself, heartbeat firing/timing, and
    # PowerShell execution itself - they are covered
    # by code inspection, not by this smoke.
    r23_ok = True
    try:
        _src23 = Path(__file__).read_text(encoding="utf-8")
        _gui23 = _src23.find("\ndef main_gui():")
        _gui23_txt = _src23[_gui23:]
        _tok23 = ("if (-not (Test-Path '__RUN_TOKEN_PATH__')) "
                  "{ exit 3 }")
        _merged23 = {"direction": "Inbound",
                     "action": "Allow",
                     "protocol": "TCP", "localport": 8080,
                     "remote": "LocalSubnet",
                     "pairs": [("TCP", 8080)]}
        _bn23 = {
            FW_RULE_ID: {
                "direction": "Inbound", "action": "Allow",
                "enabled": True, "remote": "LocalSubnet",
                "pairs": [("TCP", 8080), ("UDP", 9090)]},
            FW_RULE_ID + "-3": {
                "direction": "Outbound", "action": "Block",
                "enabled": False, "remote": "Any",
                "pairs": [("TCP", 7070)]}}
        _ps23 = build_proxy_cleanup_ps(
            restore_fw=_merged23, restore_fw_by_name=_bn23,
            stop_iphlpsvc=True)
        _news23 = [_ln for _ln in _ps23.splitlines()
                   if "New-NetFirewallRule" in _ln]

        def _raise23(_kw):
            try:
                build_proxy_cleanup_ps(**_kw)
            except ValueError:
                return True
            return False
        _ok8_23 = build_proxy_cleanup_ps(
            restore_fw=_merged23,
            restore_fw_by_name={
                _n: {"pairs": [("TCP", 1)]}
                for _n in fw_rule_names()})
        _news8_23 = [_ln for _ln in _ok8_23.splitlines()
                     if "New-NetFirewallRule" in _ln]
        _op_end_i23 = _src23.find("def _op_end", _gui23)
        _op_end_seg23 = _src23[
            _op_end_i23:_src23.find("def _spawn", _op_end_i23)]
        _close_i23 = _src23.find("def _on_close", _gui23)
        _close_seg23 = _src23[
            _close_i23:_src23.find("_APP_CLOSING", _close_i23)]
        _impl_i23 = _src23.find("def _progress_close_impl",
                                _gui23)
        _impl_seg23 = _src23[
            _impl_i23:_src23.find("def _ask_yesno", _impl_i23)]
        r23_ok = (
            # (7)/(8) per-pair emission: three pairs, three
            # rules, no parallel arrays; the first pair
            # keeps the captured name, the second pair of
            # the base name borrows the next free name
            # (-2), and the -3 rule carries ITS OWN
            # fields (Outbound/Block), not the merged
            # capture's.
            len(_news23) == 3
            and ("'" + FW_RULE_ID + "'") in _news23[0]
            and "-Protocol TCP" in _news23[0]
            and "-LocalPort 8080" in _news23[0]
            and ("'" + FW_RULE_ID + "-2'") in _news23[1]
            and "-Protocol UDP" in _news23[1]
            and "-LocalPort 9090" in _news23[1]
            and ("'" + FW_RULE_ID + "-3'") in _news23[2]
            and "-Direction 'Outbound'" in _news23[2]
            and "-Action 'Block'" in _news23[2]
            and all("-Protocol @(" not in _ln
                    and "-LocalPort @(" not in _ln
                    for _ln in _news23)
            # (9) both guard raises, and the honest pass
            # case (8 names x 1 pair) generating 8 rules.
            and _raise23({
                "restore_fw": _merged23,
                "restore_fw_by_name": {
                    "NotAFwName": {"pairs": [("TCP", 1)]}}})
            and _raise23({
                "restore_fw": _merged23,
                "restore_fw_by_name": {
                    _n: {"pairs": [("TCP", 1), ("UDP", 2)]}
                    for _n in fw_rule_names()}})
            and len(_news8_23) == 8
            # (11) a token re-check immediately before
            # the result-file write (after the service
            # stop stage).
            and _ps23.rfind(
                _tok23, 0, _ps23.index("Set-Content"))
            > _ps23.index("Stop-Service iphlpsvc")
            # (1) the Pi defer condition, the retry
            # registration and its _op_end consumption.
            and "_other_op23" in _gui23_txt
            and "_register_pi_write_retry" in _gui23_txt
            and '"pi_write_retry"' in _gui23_txt
            and "_pi_write_retry_pending" in _op_end_seg23
            # (2) the closing flag is set at _on_close's
            # head (before the _APP_CLOSING sweep) and
            # gates both Pi continuations plus the retry.
            and "self._closing = True" in _close_seg23
            and _gui23_txt.count(
                'getattr(self, "_closing", False)') >= 3
            # (3) every wrapper pre-dispatch honours the
            # drain hold.
            and _gui23_txt.count(
                'and getattr(self, "_drain_hold", 0) <= 0')
            >= 5
            # (4) the shared check percentage cells: the
            # callbacks and phase posts advance the same
            # cells the heartbeats post.
            and "_ck_pct[0] = max(_ck_pct[0], 95.0)"
            in _gui23_txt
            and "_su_pct[0] = max(_su_pct[0], 95.0)"
            in _gui23_txt
            and "_ck_pct[0], done * 100.0 / total"
            in _gui23_txt
            and "_su_pct[0], done * 100.0 / total"
            in _gui23_txt
            # (5b) the close impl discards the closed
            # record's owner key, never the tokenless
            # spec key.
            and "_prog_owner_key" not in _impl_seg23
            # (5a)/(6) the serve terminal closes after
            # the keep-close, and both build prologues
            # close with the keep variant.
            and (_gui23_txt.count(
                '_progress_done(("u_serve_start", {}))')
                + _gui23_txt.count(
                    "_progress_done(\n"
                    "                            "
                    "(\"u_serve_start\", {}))")) >= 5
            and _gui23_txt.count(
                "_progress_done_keep(_pro_title)") == 2
            # (10) the grace-capped rollback cleanup
            # elevation.
            and "_rem_clean - 10" in _gui23_txt)
    except Exception:
        r23_ok = False
    result.append(f"SMOKE round23_ok={r23_ok}")
    # Round-24 behaviour checks. The pure generator is
    # called directly (zero-pair count/reservation, the
    # by-name-without-dict raise, the merged-vs-per-name
    # comparison demonstration), the progress-close impl
    # is EXECUTED on a fake self for the mismatch-discard
    # scenario (both branches), and the rest are source
    # scans in the round-18..23 style. Live modal/FIFO
    # timing, PowerShell execution and thread racing are
    # covered by code inspection, not by this smoke.
    r24_ok = True
    try:
        import textwrap as _tw24
        _src24 = Path(__file__).read_text(encoding="utf-8")
        _gui24 = _src24.find("\ndef main_gui():")
        _gui24_txt = _src24[_gui24:]
        _merged24 = {"direction": "Inbound",
                     "action": "Allow",
                     "protocol": "TCP", "localport": 8080,
                     "remote": "LocalSubnet",
                     "pairs": [("TCP", 8080)]}

        def _raise24(_kw):
            try:
                build_proxy_cleanup_ps(**_kw)
            except ValueError:
                return True
            return False
        # (D5) a zero-pair entry emits ONE Any/Any rule
        # under its own (reserved) name, and a second
        # pair from another name borrows -2, never the
        # zero-pair entry's name.
        _zero24 = {"direction": "Inbound", "action": "Allow",
                   "remote": "LocalSubnet"}
        _ps24 = build_proxy_cleanup_ps(
            restore_fw=_merged24,
            restore_fw_by_name={
                FW_RULE_ID: dict(_zero24),
                FW_RULE_ID + "-3": {
                    "direction": "Inbound", "action": "Allow",
                    "remote": "LocalSubnet",
                    "pairs": [("TCP", 7070), ("UDP", 7071)]}})
        _news24 = [_ln for _ln in _ps24.splitlines()
                   if "New-NetFirewallRule" in _ln]
        _d5_gen = (
            len(_news24) == 3
            and ("'" + FW_RULE_ID + "'") in _news24[0]
            and "-Protocol" not in _news24[0]
            and "-LocalPort" not in _news24[0]
            and ("'" + FW_RULE_ID + "-3'") in _news24[1]
            and ("'" + FW_RULE_ID + "-2'") in _news24[2])
        # (D5 guard) the synthesised pair counts as 1:
        # 1 (zero) + 4 names x 2 pairs = 9 > 8 raises.
        _d5_guard = _raise24({
            "restore_fw": _merged24,
            "restore_fw_by_name": dict(
                {FW_RULE_ID: dict(_zero24)},
                **{_n: {"pairs": [("TCP", 1), ("UDP", 2)]}
                   for _n in fw_rule_names()[1:5]})})
        # (D6) by-name data with a non-dict restore_fw
        # raises instead of being silently dropped.
        _d6 = (_raise24({
                "restore_fw": None,
                "restore_fw_by_name": {
                    FW_RULE_ID: dict(_merged24)}})
               and _raise24({
                "restore_fw": 8080,
                "restore_fw_by_name": {
                    FW_RULE_ID: dict(_merged24)}}))
        # (D4) merged-vs-per-name demonstration: pairs
        # swapped between two same-field names pass the
        # merged compare but fail the per-name compare.
        _flds24 = {"direction": "Inbound", "action": "Allow",
                   "enabled": True, "remote": "LocalSubnet"}
        _pA24 = dict(_flds24, pairs=[("TCP", 8080)])
        _pB24 = dict(_flds24, pairs=[("UDP", 9090)])
        _nA24 = dict(_flds24, pairs=[("UDP", 9090)])
        _nB24 = dict(_flds24, pairs=[("TCP", 8080)])
        _d4_demo = (
            fw_rule_matches(
                merge_fw_rule_captures([_nA24, _nB24]),
                merge_fw_rule_captures([_pA24, _pB24]))
            and not fw_rule_matches(_nA24, _pA24)
            and not fw_rule_matches(_nB24, _pB24))
        _rb_i24 = _src24.find("def rollback", _gui24)
        _rb_seg24 = _src24[_rb_i24:_src24.find(
            "def _cap_timeout", _rb_i24)]
        _d4_src = ("_per_name_ok" in _rb_seg24
                   and "prior_fw_by_name.items()" in _rb_seg24
                   and "_now_by_name" in _rb_seg24)
        # (D1) execute the real impl on a fake self: a
        # mismatch close discards the CALLER's key and
        # keeps the current record owner's key, in both
        # the no-window and the window branch.
        _impl_i24 = _src24.find("def _progress_close_impl",
                                _gui24)
        _impl_seg24 = _src24[
            _impl_i24:_src24.find("def _ask_yesno", _impl_i24)]
        _ns24 = {}
        exec(_tw24.dedent(_impl_seg24), _ns24)
        _impl24 = _ns24["_progress_close_impl"]

        class _FakeWin24:
            def winfo_exists(self):
                return True

        class _FakeSelf24:
            pass
        _d1 = True
        for _win24 in (None, _FakeWin24()):
            _f24 = _FakeSelf24()
            _f24._prog_win = _win24
            _f24._prog_spec = ("other_title", {})
            _f24._prog_spec_key = ("op", 123)
            _f24._prog_dismissed = {("spec", "caller_title"),
                                    ("op", 123)}
            _f24._prog_last = ("x",)
            _impl24(_f24, ("caller_title", {}))
            _d1 = (_d1
                   and ("spec", "caller_title")
                   not in _f24._prog_dismissed
                   and ("op", 123) in _f24._prog_dismissed
                   and _f24._prog_spec == ("other_title", {}))
        # (D2/D3) close restructure source scans.
        _close_i24 = _src24.find("def _on_close", _gui24)
        _close_seg24 = _src24[
            _close_i24:_src24.find("def _notify_result",
                                   _close_i24)]
        _chip_i24 = _src24.find("def _start_chip_detect",
                                _gui24)
        _chip_seg24 = _src24[
            _chip_i24:_src24.find("def _on_chip_result",
                                  _chip_i24)]
        _fetch_i24 = _src24.find("def _on_pi_fetch", _gui24)
        _fetch_seg24 = _src24[
            _fetch_i24:_src24.find("def _write_pi_confirmed",
                                   _fetch_i24)]
        _retry_i24 = _src24.find("def _retry_pi_write", _gui24)
        _retry_seg24 = _src24[
            _retry_i24:_src24.find("def _on_pi_fetch",
                                   _retry_i24)]
        _wpc_i24 = _src24.find("def _write_pi_confirmed",
                               _gui24)
        _wpc_seg24 = _src24[
            _wpc_i24:_src24.find("def _page_start",
                                 _wpc_i24)]
        _d2d3 = (
            "_close_committed" in _close_seg24
            and "_cancel_close24" in _close_seg24
            and "for _recheck24 in range(5)" in _close_seg24
            and 'getattr(self, "_closing", False)' in _chip_seg24
            and "chip detection skipped" in _chip_seg24
            and "_close_committed" in _fetch_seg24
            and "_close_committed" in _retry_seg24
            and "_close_committed" in _wpc_seg24)
        # (D7/D8/D9/D10) source scans.
        _ip_i24 = _src24.find("def _wsl_ip", _gui24)
        _ip_seg24 = _src24[
            _ip_i24:_src24.find("def _elevate_ps", _ip_i24)]
        _wpi_i24 = _src24.find("def write_pi_image")
        _wpi_seg24 = _src24[
            _wpi_i24:_src24.find("def _esptool_base", _wpi_i24)]
        _rest24 = (
            "_cap_ip" in _ip_seg24
            and "_rem - 10" in _ip_seg24
            and "_ck_posted" in _gui24_txt
            and "_su_posted" in _gui24_txt
            and "_svc_posted" in _gui24_txt
            and "_pc_last" in _wpi_seg24
            and "size pre-count" in _wpi_seg24
            and "_ck_lock" in _gui24_txt
            and "_su_lock" in _gui24_txt
            and "_fetch_lock" in _gui24_txt
            and _gui24_txt.count("with _ck_lock:") >= 3
            and _gui24_txt.count("with _su_lock:") >= 3
            and _gui24_txt.count("with _fetch_lock:") >= 2)
        r24_ok = (_d5_gen and _d5_guard and _d6 and _d4_demo
                  and _d4_src and _d1 and _d2d3 and _rest24)
    except Exception:
        r24_ok = False
    result.append(f"SMOKE round24_ok={r24_ok}")
    # Round-25 behaviour checks. The A2 per-name
    # demonstration runs the real fw_rule_matches /
    # merge helpers on filtered copies in the A2 shape;
    # the A9 sweep is EXECUTED on a fake self through
    # the real impl; A8's run_capture sentinel is run
    # for real (timeout=0 must raise TimeoutExpired
    # without starting the named nonexistent process);
    # the rest are source scans in the round-18..24
    # style. Thread racing and live modal timing are
    # covered by code inspection, not by this smoke.
    r25_ok = True
    try:
        import subprocess as _sp25
        import textwrap as _tw25
        _src25 = Path(__file__).read_text(encoding="utf-8")
        _gui25 = _src25.find("\ndef main_gui():")
        _gui25_txt = _src25[_gui25:]
        # (A2) a prior name with TWO pairs, restored as
        # first-pair-under-name + second-pair-under-a-
        # borrowed-name: the filtered per-name compare
        # passes, the merged compare passes, and a
        # rule-level field mismatch on a suffixed name
        # still fails the filtered per-name compare.
        _excl25 = ("pairs", "protocol", "localport")
        def _filt25(_r):
            return {_k: _v for _k, _v in _r.items()
                    if _k not in _excl25}
        _flds25 = {"direction": "Inbound", "action": "Allow",
                   "enabled": True, "remote": "LocalSubnet"}
        _prior25 = dict(_flds25,
                        pairs=[("TCP", 8080), ("UDP", 9090)])
        _now_base25 = dict(_flds25, pairs=[("TCP", 8080)])
        _now_borr25 = dict(_flds25, pairs=[("UDP", 9090)])
        _a2_pass = (
            fw_rule_matches(_filt25(_now_base25),
                            _filt25(_prior25))
            and fw_rule_matches(
                merge_fw_rule_captures(
                    [_now_base25, _now_borr25]),
                merge_fw_rule_captures([_prior25])))
        _now_bad25 = dict(_flds25, direction="Outbound",
                          pairs=[("UDP", 9090)])
        _a2_fail = not fw_rule_matches(
            _filt25(_now_bad25), _filt25(_prior25))
        _a2_src = ("_pn_excl" in _gui25_txt
                   and '"pairs"' in _gui25_txt)
        # (A8) run_capture sentinel for real + helper
        # source scans (all six helpers return 0).
        _a8_real = False
        try:
            run_capture(["qhen-nonexistent-cmd-25"],
                        timeout=0)
        except _sp25.TimeoutExpired:
            _a8_real = True
        except Exception:
            _a8_real = False
        _a8_src = (_gui25_txt.count("return 0") >= 5
                   and "timeout <= 0" in _src25)
        # (A9) execute the real impl: a mismatch close
        # sweeps a finished operation's ("op", tok)
        # entry, keeps the record owner's and the
        # currently-held operation's, and never sweeps
        # ("spec", ...) entries.
        _impl_i25 = _src25.find("def _progress_close_impl",
                                _gui25)
        _impl_seg25 = _src25[
            _impl_i25:_src25.find("def _ask_yesno", _impl_i25)]
        _ns25 = {}
        exec(_tw25.dedent(_impl_seg25), _ns25)
        _impl25 = _ns25["_progress_close_impl"]
        class _FakeSelf25:
            pass
        _f25 = _FakeSelf25()
        _f25._prog_win = None
        _f25._prog_spec = ("other_title", {})
        _f25._prog_spec_key = ("op", 123)
        _f25._op = ("serve", 555)
        _f25._prog_dismissed = {("spec", "caller_title"),
                                 ("op", 123), ("op", 555),
                                 ("op", 999)}
        _f25._prog_last = ("x",)
        _impl25(_f25, ("caller_title", {}))
        _a9 = (("op", 999) not in _f25._prog_dismissed
               and ("op", 123) in _f25._prog_dismissed
               and ("op", 555) in _f25._prog_dismissed
               and ("spec", "caller_title")
               not in _f25._prog_dismissed)
        # (A1/A3/A4/A5/A6/A7/A10) source scans.
        _close_i25 = _src25.find("def _on_close", _gui25)
        _close_seg25 = _src25[
            _close_i25:_src25.find("def _notify_result",
                                   _close_i25)]
        _wpi_i25 = _src25.find("def write_pi_image")
        _wpi_seg25 = _src25[
            _wpi_i25:_src25.find("def _esptool_base", _wpi_i25)]
        _rest25 = (
            "_final_op25" in _close_seg25
            and "_pi_retry_lock = threading.Lock()" in _gui25_txt
            and _gui25_txt.count(
                "with self._pi_retry_lock:") >= 3
            and "_pi_claimed24" in _close_seg25
            and _wpi_seg25.count("1048576") >= 3
            and "_pi_lock = threading.Lock()" in _gui25_txt
            and _gui25_txt.count("with _pi_lock:") >= 2
            and "def _ck_post" in _gui25_txt
            and "def _su_post" in _gui25_txt
            and "def _svc_post" in _gui25_txt
            and "result delivery: " in _gui25_txt
            and '("chip", (port, None))' in _gui25_txt
            and "serve check progress post" in _gui25_txt
            and "4220" in _src25
            and "18,010" in _src25
            and "18010" in _src25
            and BUILD_SCRIPT_BUDGET_S == 18600)
        r25_ok = (_a2_pass and _a2_fail and _a2_src
                  and _a8_real and _a8_src and _a9
                  and _rest25)
    except Exception:
        r25_ok = False
    result.append(f"SMOKE round25_ok={r25_ok}")
    # Round-26 behaviour checks. B1 runs the REAL
    # fw_binding_matches / fw_rule_matches /
    # merge_fw_rule_captures helpers; B2 runs the REAL
    # pi_progress_window on simulated chunk sequences;
    # B3/B4/B5 are source scans in the round-18..25 style.
    r26_ok = True
    try:
        _src26 = Path(__file__).read_text(encoding="utf-8")
        _gui26 = _src26.find("\ndef main_gui():")
        _gui26_txt = _src26[_gui26:]
        _excl26 = ("pairs", "protocol", "localport")

        def _filt26(_r):
            return {_k: _v for _k, _v in _r.items()
                    if _k not in _excl26}
        _F1_26 = {"direction": "Inbound", "action": "Allow",
                  "enabled": True, "remote": "LocalSubnet",
                  "profile": "Domain, Private"}
        _F2_26 = {"direction": "Inbound", "action": "Allow",
                  "enabled": False, "remote": "Any",
                  "profile": "Public"}
        # (i) pair swap between two names: per-name fields
        # compare passes (fields stay with their names),
        # merged compare passes (global pair set equal),
        # binding compare FAILS.
        _prior_swap26 = {
            FW_RULE_ID: dict(_F1_26, pairs=[("TCP", 8080)]),
            FW_RULE_ID + "-2": dict(_F2_26,
                                    pairs=[("UDP", 53)])}
        _now_swap26 = {
            FW_RULE_ID: dict(_F1_26, pairs=[("UDP", 53)]),
            FW_RULE_ID + "-2": dict(_F2_26,
                                    pairs=[("TCP", 8080)])}
        _b1_swap = (
            fw_rule_matches(
                _filt26(_now_swap26[FW_RULE_ID]),
                _filt26(_prior_swap26[FW_RULE_ID]))
            and fw_rule_matches(
                merge_fw_rule_captures(
                    list(_now_swap26.values())),
                merge_fw_rule_captures(
                    list(_prior_swap26.values())))
            and not fw_binding_matches(_prior_swap26,
                                       _now_swap26))
        # (ii) correct multi-pair restore with a borrowed
        # name (profile token order differs - normalised
        # away): all three compares PASS.
        _prior_multi26 = {
            FW_RULE_ID: dict(_F1_26, pairs=[("TCP", 8080),
                                            ("UDP", 9090)])}
        _now_multi26 = {
            FW_RULE_ID: dict(_F1_26, pairs=[("TCP", 8080)]),
            FW_RULE_ID + "-2": dict(
                _F1_26, profile="Private,Domain",
                pairs=[("UDP", 9090)])}
        _b1_multi = (
            fw_rule_matches(
                _filt26(_now_multi26[FW_RULE_ID]),
                _filt26(_prior_multi26[FW_RULE_ID]))
            and fw_rule_matches(
                merge_fw_rule_captures(
                    list(_now_multi26.values())),
                merge_fw_rule_captures(
                    list(_prior_multi26.values())))
            and fw_binding_matches(_prior_multi26,
                                   _now_multi26))
        # (iii) borrowed-name field error FAILS the
        # binding compare.
        _now_bad26 = {
            FW_RULE_ID: dict(_F1_26, pairs=[("TCP", 8080)]),
            FW_RULE_ID + "-2": dict(
                _F1_26, direction="Outbound",
                pairs=[("UDP", 9090)])}
        _b1_borrowed = not fw_binding_matches(
            _prior_multi26, _now_bad26)
        # (iv) round-25 cases still behave: two-pair
        # per-name pass (above, _b1_multi's first term)
        # and a suffixed direction mismatch fails the
        # filtered per-name compare.
        _b1_r25 = not fw_rule_matches(
            _filt26(dict(_F1_26, direction="Outbound",
                         pairs=[("UDP", 9090)])),
            _filt26(_prior_multi26[FW_RULE_ID]))
        _rb_i26 = _src26.find("def rollback", _gui26)
        _rb_seg26 = _src26[_rb_i26:_src26.find(
            "def _cap_timeout", _rb_i26)]
        _b1_src = ("_binding_ok" in _rb_seg26
                   and "fw_binding_matches" in _rb_seg26)
        # (B2) a 4 MiB chunk completing at +2400 s (8
        # windows, expected 8 MiB) aborts; a healthy
        # 4 MiB / 10 s sequence over 600 s never aborts.
        _b2_slow = pi_progress_window(
            0.0, 0, 2400.0, 4 * 1048576, 300)[0]
        _b2_ok = True
        _ws26, _wb26, _tot26, _now26 = 0.0, 0, 0, 0.0
        for _i26 in range(60):
            _now26 += 10.0
            _tot26 += 4 * 1048576
            _ab26, _ws26, _wb26 = pi_progress_window(
                _ws26, _wb26, _now26, _tot26, 300)
            if _ab26:
                _b2_ok = False
                break
        _b2 = _b2_slow and _b2_ok
        # (B3/B4) source scans.
        _op_i26 = _src26.find("def _op_end", _gui26)
        _op_seg26 = _src26[_op_i26:_src26.find(
            "def _spawn", _op_i26)]
        _close_i26 = _src26.find("def _on_close", _gui26)
        _close_seg26 = _src26[_close_i26:_src26.find(
            "def _notify_result", _close_i26)]
        _commit26 = _close_seg26.find(
            "self._close_committed = True")
        _discard26 = _close_seg26.find(
            "with self._pi_retry_lock:", _commit26)
        _b3b4 = (
            "dropped in _op_end" in _op_seg26
            and "_close_committed" in _op_seg26
            and "_cancel_close24: a newer"
            in _close_seg26
            and _commit26 >= 0 and _discard26 > _commit26
            and "_pi_write_retry_pending = False"
            in _close_seg26[_discard26:])
        # (B5) source scans for every wrapped site.
        _b5 = all(_m in _gui26_txt for _m in (
            "ERROR: adb result delivery",
            "ERROR: adb start-failure delivery",
            "def _adb_post",
            "def _wsl_post",
            "ERROR: wsl ",
            "ERROR: chip initial progress",
            "ERROR: pi_fetch initial progress",
            "heartbeat-failure delivery",
            "ERROR: notify result delivery",
            "ERROR: proxy ",
            "distro_set delivery",
            "ERROR: qhen start-failure",
            "ERROR: selfupd start-failure",
            "ERROR: pi_fetch start-failure",
            "ERROR: serve start-failure"))
        r26_ok = (_b1_swap and _b1_multi and _b1_borrowed
                  and _b1_r25 and _b1_src and _b2
                  and _b3b4 and _b5)
    except Exception:
        r26_ok = False
    result.append(f"SMOKE round26_ok={r26_ok}")
    # Round-27 behaviour checks. The stream cases run
    # the REAL iter_output_lines on the round-27 repros
    # and controls; the rest are source scans in the
    # round-18..26 style plus the real
    # parse_firewall_rule on the comma-joined LocalPort
    # form the capture commands now emit.
    r27_ok = True
    try:
        import io as _io27
        _src27 = Path(__file__).read_text(encoding="utf-8")
        _gui27 = _src27.find("\ndef main_gui():")
        _gui27_txt = _src27[_gui27:]
        _stream27 = (
            list(iter_output_lines(_io27.BytesIO(
                "hi\nbye\n".encode("utf-16-be"))))
            == ["hi", "bye"]
            and list(iter_output_lines(_io27.BytesIO(
                "log line\nUNLOCK_RAN".encode(
                    "utf-16-be"))))
            == ["log line", "UNLOCK_RAN"]
            and list(iter_output_lines(_io27.BytesIO(
                "あい\nうえ\n".encode("utf-16-le"))))
            == ["あい", "うえ"]
            and list(iter_output_lines(_io27.BytesIO(
                "hello\nworld\n".encode("utf-16-le"))))
            == ["hello", "world"]
            and list(iter_output_lines(_io27.BytesIO(
                "OK\nDONE\n".encode("utf-8"))))
            == ["OK", "DONE"]
            and list(iter_output_lines(_io27.BytesIO(
                "あ\nい\n".encode("utf-8"))))
            == ["あ", "い"]
            and list(iter_output_lines(_io27.BytesIO(
                b"OK\n" + "あいう\n".encode("utf-16-le"))))
            == ["OK", "あいう"]
            and list(iter_output_lines(_io27.BytesIO(
                "成功\n".encode("cp932")))) == ["成功"])
        _pfr27 = parse_firewall_rule(
            "Direction=Inbound\nAction=Allow\n"
            "Enabled=True\n"
            "Protocol=TCP\nLocalPort=8080,9090\n"
            "RemoteAddress=LocalSubnet\n")
        _fw27 = (
            _pfr27 is not None
            and _pfr27["pairs"] == [("TCP", "8080,9090")]
            and _gui27_txt.count(
                "'LocalPort=' + ($_.LocalPort -join ',')")
            == 2)
        _keep27 = (
            norm_drive("e:") == norm_drive("E:\\")
            and "norm_drive(self.drive_var.get())"
            in _gui27_txt
            and "_hitp" in _gui27_txt)
        _misc27 = (
            'parse_route_src(out or "") if rc == 0 else None'
            in _gui27_txt
            and 'pick_wsl_ip(out or "") if rc == 0 else None'
            in _gui27_txt
            and "_clean_timeout" in _gui27_txt
            and "ERROR: adb initial progress" in _gui27_txt
            and "isinstance(w, tk.Toplevel)" in _gui27_txt
            and _gui27_txt.count(
                '_fail("help_adb_unreachable")') == 5
            and "help_adb_unreachable" in STRINGS["en"])
        r27_ok = (_stream27 and _fw27 and _keep27
                  and _misc27)
    except Exception:
        r27_ok = False
    result.append(f"SMOKE round27_ok={r27_ok}")
    # Round-28 behaviour checks: the real
    # iter_output_lines on the CRLF / U+0100 / CR-only /
    # 1-byte-mixed shapes, the real firewall generators
    # on the multi-protocol and extra-listen shapes, the
    # consent bullet counts in all 12 languages, and
    # source scans for the wrapped initial posts, the
    # capture sentinel and the read-only log.
    r28_ok = True
    try:
        import io as _io28
        _src28 = Path(__file__).read_text(encoding="utf-8")
        _gui28 = _src28[_src28.find("\ndef main_gui():"):]
        _stream28 = (
            list(iter_output_lines(_io28.BytesIO(
                "one\r\ntwo\r\n".encode("utf-16-le"))))
            == ["one", "two"]
            and list(iter_output_lines(_io28.BytesIO(
                "one\r\ntwo\r\n".encode("utf-16-be"))))
            == ["one", "two"]
            and list(iter_output_lines(_io28.BytesIO(
                "Ā\nnext\n".encode("utf-16-be"))))
            == ["Ā", "next"]
            and list(iter_output_lines(_io28.BytesIO(
                "one\rtwo\rthree".encode("utf-16-le"))))
            == ["one", "two", "three"]
            and list(iter_output_lines(_io28.BytesIO(
                b"N\n" + "あいう\n".encode("utf-16-le"))))
            == ["N", "あいう"]
            and list(iter_output_lines(_io28.BytesIO(
                "あい\r\nうえ\r\n".encode("utf-16-le"))))
            == ["あい", "うえ"])
        _fw28a = build_proxy_cleanup_ps(restore_fw={
            "direction": "Inbound", "action": "Allow",
            "enabled": True, "protocol": ["TCP", "UDP"],
            "localport": 8080, "remote": "LocalSubnet",
            "pairs": [("TCP", 8080)]})
        _fw28b = build_proxy_cleanup_ps(restore_fw={
            "direction": "Inbound", "action": "Allow",
            "enabled": True, "protocol": ["TCP", "UDP"],
            "localport": [8080, 53], "remote": "LocalSubnet",
            "pairs": [("TCP", 8080), ("UDP", 53)]})
        _fw28_ok = (
            "-Protocol @(" not in _fw28a
            and " -Protocol TCP" in _fw28a
            and " -Protocol UDP" in _fw28a
            and " -Protocol UDP" in _fw28b
            and "-LocalPort 53" in _fw28b)
        try:
            build_proxy_cleanup_ps(restore_fw={
                "direction": "Inbound", "action": "Allow",
                "enabled": True, "protocol": ["TCP", "UDP"],
                "localport": [8080, 9090],
                "remote": "LocalSubnet",
                "pairs": [("TCP", 8080)]})
            _fw28_raise = False
        except ValueError:
            _fw28_raise = True
        _ps28 = build_proxy_setup_ps(
            "192.168.0.2", "192.168.0.10",
            extra_listens=["192.168.0.55"])
        _ps28_ok = (
            "portproxy delete failed for 192.168.0.55"
            in _ps28
            and "portproxy delete failed for 0.0.0.0"
            in _ps28)
        _consent28 = all(
            sum(1 for _ln in STRINGS[_lg]["consent_body"]
                .split("\n")
                if _ln.startswith("・")) == 6
            if _lg == "ja" else
            sum(1 for _ln in STRINGS[_lg]["consent_body"]
                .split("\n")
                if _ln.startswith("- ")) == 6
            for _lg in STRINGS)
        _misc28 = (
            "CaptureComplete=1" in _src28
            and "incomplete (truncated)" in _gui28
            and "ADB_CONFIRM_BUDGET_S" in _src28
            and "_confirm_deadline" in _src28
            and "_upd_zip_cleared" in _gui28
            and 'state="disabled"' in _gui28
            and _gui28.count("_log_append") >= 4
            and "qhen initial progress" in _gui28
            and "self-update initial" in _gui28
            and "serve pre-verify initial" in _gui28
            and "serve snapshot initial" in _gui28
            and "serve verify initial" in _gui28
            and "wsl initial progress" in _gui28
            and "prereqs initial" in _gui28
            and "flash initial" in _gui28
            and "adb connect initial" in _gui28
            and _gui28.count("build prologue") >= 2)
        r28_ok = (_stream28 and _fw28_ok and _fw28_raise
                  and _ps28_ok and _consent28 and _misc28)
    except Exception:
        r28_ok = False
    result.append(f"SMOKE round28_ok={r28_ok}")
    # Round-29 behaviour checks: the real
    # iter_output_lines on the wrong-parity and
    # mid-character-split shapes (plus the round-27/
    # 28 controls), the real parse_firewall_rule on
    # the repeated-key shapes, the setup script's
    # per-stage token re-checks, and source scans
    # for the Pi write post wrap, the sideload
    # title mapping and the branch page additions.
    r29_ok = True
    try:
        import io as _io29
        _src29 = Path(__file__).read_text(encoding="utf-8")
        _gui29 = _src29[_src29.find("\ndef main_gui():"):]
        _stream29 = (
            list(iter_output_lines(_io29.BytesIO(
                "\u0100\nnext\n".encode("utf-16-le"))))
            == ["\u0100", "next"]
            and list(iter_output_lines(_io29.BytesIO(
                "\u0100\u0100\u0100\nnext\n"
                .encode("utf-16-le"))))
            == ["\u0100\u0100\u0100", "next"]
            and list(iter_output_lines(_io29.BytesIO(
                "\u300dabc\ndef\n".encode("utf-16-le"))))
            == ["\u300dabc", "def"]
            and list(iter_output_lines(_io29.BytesIO(
                "\u3042\u300d\u3044\n\u6b21\u306e\u884c\n"
                .encode("utf-16-le"))))
            == ["\u3042\u300d\u3044",
                "\u6b21\u306e\u884c"]
            and list(iter_output_lines(_io29.BytesIO(
                "\u300dabc\ndef\n".encode("utf-16-be"))))
            == ["\u300dabc", "def"]
            and list(iter_output_lines(_io29.BytesIO(
                b"first\n" + "\u3042\u300d\u3044\n\u6b21\n"
                .encode("utf-16-le"))))
            == ["first", "\u3042\u300d\u3044", "\u6b21"]
            and list(iter_output_lines(_io29.BytesIO(
                "one\r\ntwo\r\n".encode("utf-16-le"))))
            == ["one", "two"]
            and list(iter_output_lines(_io29.BytesIO(
                b"ab\n" + "\u3042\u3044\u3046\n"
                .encode("utf-16-le"))))
            == ["ab", "\u3042\u3044\u3046"]
            and list(iter_output_lines(_io29.BytesIO(
                b"OK\ndone\n"))) == ["OK", "done"]
            and list(iter_output_lines(_io29.BytesIO(
                "\nabc\n".encode("utf-16-le"))))
            == ["", "abc"])
        _fw29 = parse_firewall_rule(
            "Direction=Inbound\nAction=Allow\n"
            "Enabled=True\nProtocol=TCP\n"
            "Protocol=UDP\nLocalPort=8080\n"
            "RemoteAddress=LocalSubnet\n")
        _fw29b = parse_firewall_rule(
            "Direction=Inbound\nAction=Allow\n"
            "Enabled=True\nProtocol=TCP\n"
            "LocalPort=8080\nProtocol=UDP\n"
            "LocalPort=9090\n"
            "RemoteAddress=LocalSubnet\n")
        _fw29_ok = (
            _fw29 is not None
            and _fw29.get("pairs")
            == [("TCP", None), ("UDP", 8080)]
            and _fw29b is not None
            and _fw29b.get("pairs")
            == [("TCP", 8080), ("UDP", 9090)])
        _ps29 = build_proxy_setup_ps("192.168.0.2")
        _misc29 = (
            _ps29.count("__RUN_TOKEN_PATH__") >= 8
            and "pi write initial" in _gui29
            and '"help_restore": "r_title"' in _gui29
            and "b_needs" in _gui29
            and all("b_needs" in STRINGS[_lg]
                    for _lg in STRINGS))
        r29_ok = (_stream29 and _fw29_ok and _misc29)
    except Exception:
        r29_ok = False
    result.append(f"SMOKE round29_ok={r29_ok}")
    # Round-30 behaviour checks: the real
    # iter_output_lines on the mid-stream segment
    # shapes (U+300D head, U+0100 head, plain front
    # line + BE segment), the decode paths' agreement
    # on a lone U+0100 line, and source scans for the
    # serve loop post wraps.
    r30_ok = True
    try:
        import io as _io30
        _src30 = Path(__file__).read_text(encoding="utf-8")
        _gui30 = _src30[_src30.find("\ndef main_gui():"):]
        _stream30 = (
            list(iter_output_lines(_io30.BytesIO(
                b"tool output line\n"
                + "\u300dabc\ndef\n".encode("utf-16-le"))))
            == ["tool output line", "\u300dabc", "def"]
            and list(iter_output_lines(_io30.BytesIO(
                b"tool output\n"
                + "\u0100\nnext segment line\n"
                .encode("utf-16-le"))))
            == ["tool output", "\u0100",
                "next segment line"]
            and list(iter_output_lines(_io30.BytesIO(
                b"tool\n"
                + "\u0100\nnext\n".encode("utf-16-be"))))
            == ["tool", "\u0100", "next"]
            and list(iter_output_lines(_io30.BytesIO(
                "\u0100\n".encode("utf-16-le"))))
            == ["\u0100"]
            and decode_cmd_output(
                "\u0100\n".encode("utf-16-le")) == "\u0100\n"
            and decode_cmd_output(
                "\u0100\n".encode("utf-16-be")) == "\u0100\n")
        _misc30 = (
            "serve pre-verify loop" in _gui30
            and "serve snapshot loop" in _gui30)
        r30_ok = (_stream30 and _misc30)
    except Exception:
        r30_ok = False
    result.append(f"SMOKE round30_ok={r30_ok}")
    # Round-31 behaviour checks: the decoder family's
    # new shapes (ASCII tokens vs the BOM-less
    # signature, the exact-match straddle guard, the
    # two-cut fragment clause, the unterminated cut
    # final line, the strip fallback's plain next
    # line), the line-anchored serve snapshot scan,
    # the list-marker protection in
    # one_sentence_per_line, and source scans for the
    # rollback wrap and the direct-release fallbacks.
    r31_ok = True
    try:
        import io as _io31
        _src31 = Path(__file__).read_text(encoding="utf-8")
        _gui31 = _src31[_src31.find("\ndef main_gui():"):]
        _stream31 = (
            decode_cmd_output(b"abc0ef") == "abc0ef"
            and decode_cmd_output(b"c0ffee") == "c0ffee"
            and list(iter_output_lines(_io31.BytesIO(
                b"start of output\nabc0ef\n"
                b"end of output\n")))
            == ["start of output", "abc0ef",
                "end of output"]
            and list(iter_output_lines(_io31.BytesIO(
                b"OK\n" + "\u0100\nnext segment\n"
                .encode("utf-16-le"))))
            == ["OK", "\u0100", "next segment"]
            and list(iter_output_lines(_io31.BytesIO(
                "a\u300db\u300dc\nnext\n"
                .encode("utf-16-le"))))
            == ["a\u300db\u300dc", "next"]
            and list(iter_output_lines(_io31.BytesIO(
                "a\u010db\u010dc\nnext\n"
                .encode("utf-16-be"))))
            == ["a\u010db\u010dc", "next"]
            and list(iter_output_lines(_io31.BytesIO(
                "ab\u300dcd".encode("utf-16-le"))))
            == ["ab\u300dcd"]
            and list(iter_output_lines(_io31.BytesIO(
                "\u300dabc".encode("utf-16-le"))))
            == ["\u300dabc"]
            and list(iter_output_lines(_io31.BytesIO(
                b"plain line\n" + b"\x00"
                + "next\n".encode("utf-16-le")
                + b"more plain here\n")))
            == ["plain line", "next", "more plain here"]
            and list(iter_output_lines(_io31.BytesIO(
                b"plain line\n" + b"\x00"
                + "next\n".encode("utf-16-le"))))
            == ["plain line", "next"])
        _misc31 = (
            parse_serve_snapshot(
                0, "__QHEN_SERVE_LOG_PRESENT__\n"
                "SERVE_SESSION 123\n"
                "see SERVE_SESSION page\n") == 123
            and one_sentence_per_line(
                STRINGS["en"]["e_body"]).split("\n")[0]
            .startswith("1. Connect")
            and "proxy rollback initial" in _gui31
            and _gui31.count("direct release") >= 6)
        r31_ok = (_stream31 and _misc31)
    except Exception:
        r31_ok = False
    result.append(f"SMOKE round31_ok={r31_ok}")
    # Round-32 behaviour checks: plain Japanese text
    # must not merge under the EOF round-trip clause,
    # two-cut lines (adjacent cuts, BE, BOM) must
    # reassemble, the serve log scan is line-anchored,
    # valid_ipv4 rejects over-long octets without
    # raising, and source scans for the round-32
    # progress-close wraps and the direct release.
    r32_ok = True
    try:
        import io as _io32
        _src32 = Path(__file__).read_text(encoding="utf-8")
        _gui32 = _src32[_src32.find("\ndef main_gui():"):]
        _stream32 = (
            list(iter_output_lines(_io32.BytesIO(
                "\u3042\n\u65e5\u672c\u8a9e\u30c6"
                "\u30b9\u30c8\u3067\u3059"
                .encode("utf-8"))))
            == ["\u3042",
                "\u65e5\u672c\u8a9e\u30c6\u30b9"
                "\u30c8\u3067\u3059"]
            and list(iter_output_lines(_io32.BytesIO(
                "\u30fc\r\n0\u3051\u3044b\u5909"
                "\u6f22\u0036".encode("cp932"))))
            == ["\u30fc", "0\u3051\u3044b\u5909"
                "\u6f22\u0036"]
            and list(iter_output_lines(_io32.BytesIO(
                "\u3042\u300d\u300d\u3044\n"
                "\u6b21\u306e\u884c\u3067\u3059\n"
                .encode("utf-16-le"))))
            == ["\u3042\u300d\u300d\u3044",
                "\u6b21\u306e\u884c\u3067\u3059"]
            and list(iter_output_lines(_io32.BytesIO(
                "\u3042\u300d\u3044\u300a\u3046\n"
                "\u6b21\u306e\u884c\u3067\u3059\n"
                .encode("utf-16-be"))))
            == ["\u3042\u300d\u3044\u300a\u3046",
                "\u6b21\u306e\u884c\u3067\u3059"]
            and list(iter_output_lines(_io32.BytesIO(
                "\u3042\u3044\u300d\u3046"
                .encode("utf-16-le"))))
            == ["\u3042\u3044\u300d\u3046"])
        _misc32 = (
            parse_serve_log(
                "SERVE_SESSION 100\n"
                "[REPORT] raw.verdict: SHELL_OK\n"
                "note: see SERVE_SESSION page\n",
                "shell") == "shell_ok"
            and not valid_ipv4("9" * 5000 + ".1.1.1")
            and valid_ipv4("192.168.1.1")
            and "pi_fetch progress close" in _gui32
            and "flash progress close" in _gui32
            and "pi write progress close" in _gui32
            and "build prologue progress close" in _gui32
            and "update build prologue progress close"
            in _gui32
            and _gui32.count("Round 32: direct release")
            >= 1)
        r32_ok = (_stream32 and _misc32)
    except Exception:
        r32_ok = False
    result.append(f"SMOKE round32_ok={r32_ok}")
    # Round-33 behaviour checks: a clean cp932
    # reading discounts the BOM-less LE signature
    # (stream and whole-buffer), BOM'd splitter-cut
    # final lines reassemble, genuine BOM-less LE
    # text still decodes, and source scans for the
    # elevate path escaping, the handler-entry
    # progress-close wraps and the completed
    # direct-release fallbacks.
    r33_ok = True
    try:
        import io as _io33
        _src33 = Path(__file__).read_text(encoding="utf-8")
        _gui33 = _src33[_src33.find("\ndef main_gui():"):]
        _el33 = _gui33[_gui33.find("def _elevate_ps"):]
        _el33 = _el33[:_el33.find("def _setup_proxy")]
        _stream33 = (
            list(iter_output_lines(_io33.BytesIO(
                "c\u3051\u59090\u30442 \u672ce"
                "\u304f\u30ab\u30a6a\n"
                .encode("cp932"))))
            == ["c\u3051\u59090\u30442 \u672ce"
                "\u304f\u30ab\u30a6a"]
            and decode_cmd_output(
                "c\u3051\u59090\u30442 \u672ce"
                "\u304f\u30ab\u30a6a".encode("cp932"))
            == "c\u3051\u59090\u30442 \u672ce"
               "\u304f\u30ab\u30a6a"
            and list(iter_output_lines(_io33.BytesIO(
                b"\xfe\xff"
                + "\u3042\u3044\u3046\u3048"
                  "\u300d".encode("utf-16-be"))))
            == ["\u3042\u3044\u3046\u3048\u300d"]
            and decode_cmd_output(
                "\u65e5\u672c\u8a9e\u30c6\u30b9"
                "\u30c8\u3067\u3059"
                .encode("utf-16-le"))
            == "\u65e5\u672c\u8a9e\u30c6\u30b9"
               "\u30c8\u3067\u3059"
            and _clean_cp932_reading(
                "c\u3051\u59090\u30442 \u672ce"
                "\u304f\u30ab\u30a6a".encode("cp932"))
            and not _clean_cp932_reading(
                "\u65e5\u672c\u8a9e\u30c6\u30b9"
                "\u30c8\u3067\u3059"
                .encode("utf-16-le")))
        _misc33 = (
            "str(ps_file).replace" in _el33
            and _gui33.count("result progress close")
            >= 4
            and _gui33.count("verdict progress close")
            >= 2
            and "step refresh post failed" in _gui33
            and "adb progress close" in _gui33
            and "decrypt progress close" in _gui33
            and _gui33.count(
                "Round 33: also close the") >= 3)
        r33_ok = (_stream33 and _misc33)
    except Exception:
        r33_ok = False
    result.append(f"SMOKE round33_ok={r33_ok}")
    # Round-34 behaviour checks: cp932 text with
    # halfwidth kana reads as cp932 (the clean test
    # tolerates a halfwidth minority), a pure
    # halfwidth line is not a clean reading, and
    # source scans for the never-raising progress
    # closes, the wsl_verdict direct close and the
    # non-positive-timeout elevation cleanup.
    r34_ok = True
    try:
        import io as _io34
        _src34 = Path(__file__).read_text(encoding="utf-8")
        _gui34 = _src34[_src34.find("\ndef main_gui():"):]
        _el34 = _gui34[_gui34.find("def _elevate_ps"):]
        _el34 = _el34[:_el34.find("def _setup_proxy")]
        _s34 = ("8\u4eac\u3055\uff739\u5c71"
                "\u3044\u3046\u3059\u524d\u96fb"
                "\u305d\u9593\u305b\u8a9e\u3053"
                "\u6771\u30440")
        _misc34 = (
            decode_cmd_output(_s34.encode("cp932"))
            == _s34
            and list(iter_output_lines(_io34.BytesIO(
                (_s34 + "\n").encode("cp932"))))
            == [_s34]
            and _clean_cp932_reading(
                _s34.encode("cp932"))
            and not _clean_cp932_reading(
                "\uff71\uff72\uff73\uff74\uff75"
                .encode("cp932"))
            and "progress close post" in _gui34
            and "progress close (keep)" in _gui34
            and "Round 34: close the" in _gui34
            and "timeout is None or timeout > 0"
            in _el34)
        r34_ok = _misc34
    except Exception:
        r34_ok = False
    result.append(f"SMOKE round34_ok={r34_ok}")
    # Round-35 behaviour checks: a BOM-less
    # UTF-16LE line whose Japanese evidence is
    # kanji (or halfwidth kana) only now matches
    # the signature and the stream behind it
    # decodes, genuine cp932 still reads as
    # cp932, and source scans for the label
    # refreshes inside the two worker
    # direct-release fallbacks.
    r35_ok = True
    try:
        import io as _io35
        _src35 = Path(__file__).read_text(encoding="utf-8")
        _gui35 = _src35[_src35.find("\ndef main_gui():"):]
        _l1_35 = "\u96fb\u5148\u672c\u5931\u6771"
        _l2_35 = "\u3042\u3044\u3046\u3048\u304a"
        _hw_35 = "\uff76\u8a8d\uff78\uff73\u5b9a\uff84"
        _jp_35 = ("\u63a5\u7d9a\u306b\u6210\u529f"
                  "\u3057\u307e\u3057\u305f")
        _misc35 = (
            _bomless_japanese_le(
                _l1_35.encode("utf-16-le"))
            and _bomless_japanese_le(
                _hw_35.encode("utf-16-le"))
            and list(iter_output_lines(_io35.BytesIO(
                (_l1_35 + "\n" + _l2_35 + "\n")
                .encode("utf-16-le"))))
            == [_l1_35, _l2_35]
            and decode_cmd_output(
                _jp_35.encode("cp932")) == _jp_35
            and not _bomless_japanese_le(
                b"plain line")
            and list(iter_output_lines(_io35.BytesIO(
                b"plain line\n" + b"\x00"
                + "next\n".encode("utf-16-le")
                + "more\n".encode("utf-16-le"))))
            == ["plain line", "next", "more"]
            and _gui35.count(
                "self._refresh_qhen_label()") >= 7
            and _gui35.count(
                "self._refresh_selfupd_label()") >= 5)
        r35_ok = _misc35
    except Exception:
        r35_ok = False
    result.append(f"SMOKE round35_ok={r35_ok}")
    # Round-36 behaviour checks: a held blank line
    # no longer merges a plain unterminated tail
    # into UTF-16LE at EOF (the empty-held trust
    # now needs a plausible Japanese reading),
    # genuine splitter-cut first characters still
    # decode, a BOM-less UTF-16LE line whose kanji
    # bytes are all ASCII-range is held and decided
    # on the stream's terminator evidence, plain
    # lines pairing into the same ranges still read
    # plain, and source scans for the never-raising
    # progress post, the qhen result-state pairs in
    # the three direct releases, and the 18-line
    # expanding log area.
    r36_ok = True
    try:
        import io as _io36
        _src36 = Path(__file__).read_text(encoding="utf-8")
        _gui36 = _src36[_src36.find("\ndef main_gui():"):]
        _pp36 = _gui36[_gui36.find("def _progress_post"):]
        _pp36 = _pp36[:_pp36.find("def _progress_done")]
        _qk36 = _gui36[_gui36.find("def _start_qhen_check"):]
        _qk36 = _qk36[:_qk36.find("def _start_selfupd_check")]
        _kanji36 = "\u6f22\u5b57"
        _misc36 = (
            list(iter_output_lines(_io36.BytesIO(
                b"first\n\n2edc efa1")))
            == ["first", "", "2edc efa1"]
            and list(iter_output_lines(_io36.BytesIO(
                b"\n\xb4"))) == ["", "\uff74"]
            and list(iter_output_lines(_io36.BytesIO(
                "\u300a".encode("utf-16-le"))))
            == ["\u300a"]
            and list(iter_output_lines(_io36.BytesIO(
                "\u300da\n\u300db\n"
                .encode("utf-16-le"))))
            == ["\u300da", "\u300db"]
            and list(iter_output_lines(_io36.BytesIO(
                (_kanji36 * 2 + "\n" + _kanji36 + "\n")
                .encode("utf-16-le"))))
            == [_kanji36 * 2, _kanji36]
            and list(iter_output_lines(_io36.BytesIO(
                (_kanji36 * 2 + "\n")
                .encode("utf-16-le"))))
            == [_kanji36 * 2]
            and list(iter_output_lines(_io36.BytesIO(
                b"tool ok\n"
                + (_kanji36 * 2 + "\n" + _kanji36 + "\n")
                .encode("utf-16-le"))))
            == ["tool ok", _kanji36 * 2, _kanji36]
            and list(iter_output_lines(_io36.BytesIO(
                b"abcdef\nplain\n")))
            == ["abcdef", "plain"]
            and list(iter_output_lines(_io36.BytesIO(
                b"plain line\n" + b"\x00"
                + "next\n".encode("utf-16-le")
                + "more\n".encode("utf-16-le"))))
            == ["plain line", "next", "more"]
            and "ERROR: progress post " in _pp36
            and _qk36.count("self.qhen_checked = True") >= 3
            and _qk36.count('self.qhen_sha = ""') >= 3
            and "height=18" in _gui36
            and 'self.log.pack(fill="both", expand=True'
            in _gui36)
        r36_ok = _misc36
    except Exception:
        r36_ok = False
    result.append(f"SMOKE round36_ok={r36_ok}")
    # Round-37 behaviour checks: the empty-held
    # trust and the ASCII-range hold now use the
    # widened Japanese set with a first-character
    # and non-kanji-witness condition - a plain
    # tail's shifted pairing is refused, genuine
    # splitter-cut fragments carrying U+FFE3 or
    # U+2026 decode, and BOM-less UTF-16LE lines
    # with a symbol outside the kana/kanji/
    # fullwidth ranges (or no core Japanese
    # character at all) are held and decided;
    # source scans cover the adb result-text
    # assignments in the two direct releases, the
    # double-checked process registration, the
    # locked close snapshot and the never-raising
    # log queue put.
    r37_ok = True
    try:
        import io as _io37
        _src37 = Path(__file__).read_text(encoding="utf-8")
        _gui37 = _src37[_src37.find("\ndef main_gui():"):]
        _adb37 = _gui37[_gui37.find("def _detect_adb"):]
        _adb37 = _adb37[:_adb37.find("def _on_adb_result")]
        _reg37 = _src37[_src37.find("def _register_proc"):]
        _reg37 = _reg37[:_reg37.find("def _unregister_proc")]
        _kj37 = "\u6f22\u5b57"
        _misc37 = (
            list(iter_output_lines(_io37.BytesIO(
                b"\nA\"oW[\"oW[")))
            == ["", "A\"oW[\"oW["]
            and list(iter_output_lines(_io37.BytesIO(
                b"\n0\"oW[\"oW[")))
            == ["", "0\"oW[\"oW["]
            and list(iter_output_lines(_io37.BytesIO(
                b"\rA\"oW[\"oW[")))
            == ["", "A\"oW[\"oW["]
            and list(iter_output_lines(_io37.BytesIO(
                "\u300d\uffe3\uffe3".encode("utf-16-le"))))
            == ["\u300d\uffe3\uffe3"]
            and list(iter_output_lines(_io37.BytesIO(
                (_kj37 + "\u2026" + _kj37 + "\n"
                 + _kj37 + "\n").encode("utf-16-le"))))
            == [_kj37 + "\u2026" + _kj37, _kj37]
            and list(iter_output_lines(_io37.BytesIO(
                (_kj37 + "\u2019" + _kj37 + "\n"
                 + _kj37 + "\n").encode("utf-16-le"))))
            == [_kj37 + "\u2019" + _kj37, _kj37]
            and list(iter_output_lines(_io37.BytesIO(
                ("\u2020\u2020\u2020\n" + _kj37 + "\n")
                .encode("utf-16-le"))))
            == ["\u2020\u2020\u2020", _kj37]
            and list(iter_output_lines(_io37.BytesIO(
                ("\u2020" + _kj37 + "\n" + _kj37 + "\n")
                .encode("utf-16-le"))))
            == ["\u2020" + _kj37, _kj37]
            and list(iter_output_lines(_io37.BytesIO(
                b"\"oW[\"oW[\nhello world plain\n")))
            == ["\"oW[\"oW[", "hello world plain"]
            and _adb37.count("self._adb_result_text") == 2
            and "Round 37: the closing flag" in _reg37
            and "with _LIVE_LOCK:" in _gui37[
                _gui37.find("def _on_close"):]
            and "log queue put failed" in _gui37)
        r37_ok = _misc37
    except Exception:
        r37_ok = False
    result.append(f"SMOKE round37_ok={r37_ok}")
    # Round-38 behaviour checks: the empty-held
    # EOF trust is limited to readings with no
    # plain counterpart (a single character in
    # the widened set, a U+FF00-FF9F-led reading,
    # or bytes carrying 0xFF), the BOM-less
    # signature is not admitted as evidence for
    # an empty held line over an all-ASCII feed,
    # the ASCII-range hold covers the symbol
    # sub-ranges (a U+2103 line is held and
    # decided), a cp932-clean following fragment
    # no longer resolves a cut line plainly at
    # small chunkings (the decision defers until
    # one byte past the terminator is buffered),
    # and a cp932 reading carrying U+F8F1-F8F3
    # is not clean.
    r38_ok = True
    try:
        import io as _io38
        _src38 = Path(__file__).read_text(encoding="utf-8")

        class _Chunk38:
            def __init__(self, data, n):
                self._d = data
                self._n = n
                self._p = 0

            def read1(self, size):
                if self._p >= len(self._d):
                    return b""
                k = min(self._n, size,
                        len(self._d) - self._p)
                r = self._d[self._p:self._p + k]
                self._p += k
                return r

        _kj38 = "\u6f22\u5b57"
        _d5_38 = ("\u300d\u8a9e\u8a9e\u8a9e\n"
                  "\u65e5\u672c\u8a9e\n").encode("utf-16-le")
        _misc38 = (
            list(iter_output_lines(_io38.BytesIO(
                b"\n0B0\"oW[")))
            == ["", "0B0\"oW["]
            and list(iter_output_lines(_io38.BytesIO(
                "\u4e0a".encode("utf-16-le"))))
            == ["\u4e0a"]
            and list(iter_output_lines(_io38.BytesIO(
                "\uff0a\u8a9e\u8a9e".encode("utf-16-le"))))
            == ["\uff0a\u8a9e\u8a9e"]
            and list(iter_output_lines(_io38.BytesIO(
                b"hello world\n"
                + "\u300d\uffe3\uffe3".encode("utf-16-le"))))
            == ["hello world", "\u300d\uffe3\uffe3"]
            and list(iter_output_lines(_io38.BytesIO(
                "\u4e0a\u3042\u3042".encode("utf-16-le"))))
            == ["", "NB0B0"]
            and list(iter_output_lines(_io38.BytesIO(
                (_kj38 + "\u2103" + _kj38 + "\n"
                 + _kj38 + "\n").encode("utf-16-le"))))
            == [_kj38 + "\u2103" + _kj38, _kj38]
            and list(iter_output_lines(_Chunk38(_d5_38, 1)))
            == ["\u300d\u8a9e\u8a9e\u8a9e",
                "\u65e5\u672c\u8a9e"]
            and list(iter_output_lines(_Chunk38(_d5_38, 3)))
            == ["\u300d\u8a9e\u8a9e\u8a9e",
                "\u65e5\u672c\u8a9e"]
            and not _clean_cp932_reading(
                "\uff0a\u8a9e\u8a9e".encode("utf-16-le")[1:])
            and "Round 38: the refusal rests" in _src38
            and '"\\xff" in feed' in _src38)
        r38_ok = _misc38
    except Exception:
        r38_ok = False
    result.append(f"SMOKE round38_ok={r38_ok}")
    # Round-39 behaviour checks: the empty-held
    # no-counterpart conditions extend to the
    # bytes 0xFD / 0xFE (no genuine cp932, UTF-8
    # or ASCII text carries them in any
    # position) and to tails that fail strict
    # decoding in every supported plain encoding
    # (UTF-8 and cp932) - while a tail that DOES
    # decode strictly as cp932 keeps the plain
    # reading, and the recorded bracket-led
    # refusal is unchanged.
    r39_ok = True
    try:
        import io as _io39
        _src39 = Path(__file__).read_text(encoding="utf-8")
        _misc39 = (
            list(iter_output_lines(_io39.BytesIO(
                "\u4e0a\u9afd".encode("utf-16-le"))))
            == ["\u4e0a\u9afd"]
            and list(iter_output_lines(_io39.BytesIO(
                "\u300d\u873e".encode("utf-16-le"))))
            == ["\u300d\u873e"]
            and list(iter_output_lines(_io39.BytesIO(
                "\u340a\u876c".encode("utf-16-le"))))
            == ["\u340a\u876c"]
            and list(iter_output_lines(_io39.BytesIO(
                "\u340a\u876c\u876c".encode("utf-16-le"))))
            == ["\u340a\u876c\u876c"]
            and list(iter_output_lines(_io39.BytesIO(
                "\u300d\u8a9e\u8a9e\u8a9e"
                .encode("utf-16-le"))))
            == ["", "0\u689d\u689d\u689d"]
            and list(iter_output_lines(_io39.BytesIO(
                "\u400d\uaa87".encode("utf-16-le"))))
            == ["", "@\ufffd\uff6a"]
            and 'b"\\xfd" in feed' in _src39
            and "_nc39" in _src39)
        r39_ok = _misc39
    except Exception:
        r39_ok = False
    result.append(f"SMOKE round39_ok={r39_ok}")
    # Round-40 behaviour checks: the empty-held
    # gate's character set now spans the D4
    # symbol ranges and the square-CJK range
    # (multi-character readings with a
    # no-counterpart condition), the
    # single-character trust keeps the
    # pre-round-40 set, two-cut UTF-16 lines
    # resolve identically at every chunking,
    # and _elevate_ps substitutes the run-token
    # ID before the path behind a DATA_DIR
    # sentinel.
    r40_ok = True
    try:
        import io as _io40

        class _R40:
            def __init__(self, d, n):
                self.d, self.n, self.i = d, n, 0

            def read1(self, k):
                c = self.d[self.i:self.i + self.n]
                self.i += len(c)
                return c

        def _whole40(s):
            return list(iter_output_lines(
                _io40.BytesIO(s.encode("utf-16-le"))))

        def _chunk1_40(s):
            return list(iter_output_lines(
                _R40(s.encode("utf-16-le"), 1)))

        _src40 = Path(__file__).read_text(encoding="utf-8")
        _el40 = _src40[_src40.find("\n        def _elevate_ps(self"):]
        _el40 = _el40[:_el40.find("def ", 10)]
        _misc40 = (
            _whole40("\u870a\u2103") == ["\u870a\u2103"]
            and _whole40("\u870a\u2103\u33fd")
            == ["\u870a\u2103\u33fd"]
            and _whole40("\u870a\u2160")
            == ["", "\u3314!"]
            and list(iter_output_lines(
                _io40.BytesIO(b"\n3"))) == ["", "3"]
            and _chunk1_40("\uff0a\u340a\n")
            == _whole40("\uff0a\u340a\n")
            == ["\uff0a\u340a"]
            and _chunk1_40("\u300d\u8a9e\u300d\n")
            == _whole40("\u300d\u8a9e\u300d\n")
            == ["\u300d\u8a9e\u300d"]
            and _chunk1_40(
                "\u8a9e\uff0a\u340a\u8a9e\n")
            == _whole40("\u8a9e\uff0a\u340a\u8a9e\n")
            == ["\u8a9e\uff0a\u340a\u8a9e"]
            and "_sent40" in _el40
            and _el40.find(
                'replace("__RUN_TOKEN_ID__"')
            < _el40.find(
                'replace("__RUN_TOKEN_PATH__"')
            < _el40.find("if (-not (Test-Path '"))
        r40_ok = _misc40
    except Exception:
        r40_ok = False
    result.append(f"SMOKE round40_ok={r40_ok}")
    # Round-41 behaviour checks: the strip
    # candidate's fallback keeps the decoder's
    # held tail (no line lost), a signature-
    # matching ASCII line before a cp932 line
    # and a UTF-16 segment gains no phantom
    # replacement-character line, a mixed
    # byte-soup stream gains no duplicate
    # misaligned line, a U+3300 first
    # fragment defers like its U+3200
    # sibling, and the round-41 source
    # shapes are present.
    r41_ok = True
    try:
        import io as _io41

        class _R41:
            def __init__(self, d, n):
                self.d, self.n, self.i = d, n, 0

            def read1(self, k):
                c = self.d[self.i:self.i + self.n]
                self.i += len(c)
                return c

        def _run41(data, n=None):
            if n is None:
                return list(iter_output_lines(
                    _io41.BytesIO(data)))
            return list(iter_output_lines(
                _R41(data, n)))

        _d1_41 = ("\u2293\u22f9\u227c\u2282\r"
                  "_\u8e0aa\u2257\u2228\u2215\r"
                  ).encode("utf-16-le")
        _d2_41 = (b"/1cgYc_0-cbb\n"
                  + "\u529f\u3053\uff7a".encode("cp932")
                  + b"\n"
                  + "\u225d\u226a\n\u2248\n"
                  .encode("utf-16-le"))
        _d3_41 = (b"_2=aX:ZZ.:\n\xc0\x82\xb9\n"
                  b"\x81\"u\"\n\x00\r0o\"\n\x00"
                  b"\x15\"\xa1\"'\"\"!\xf3\"^\","
                  b"gg\"OUY0\n\x00")
        _src41 = Path(__file__).read_text(encoding="utf-8")
        _el41 = _src41[_src41.find(
            "\n        def _elevate_ps(self"):]
        _el41 = _el41[:_el41.find("def ", 10)]
        _misc41 = (
            _run41(_d1_41)[-1]
            == "_\u8e0aa\u2257\u2228\u2215"
            and len(_run41("\n".join(["2\u0100\u3048", "k\u304f \u30ad ",
              "zxwgf\uff72\u0101\u0101\u010d"
              "\u672c\u3053"]).encode("utf-16-le"))) == 3
            and _run41(_d2_41, 1)
            == ["/1cgYc_0-cbb",
                "\u529f\u3053\uff7a",
                "\u225d\u226a", "\u2248"]
            and len(_run41(_d3_41)) == 5
            and _run41("\u330d\u330a\u4e2d\u5000"
                       "\u330c\u6600\u3042\n"
                       .encode("utf-16-le"), 1)
            == ["\u330d\u330a\u4e2d\u5000"
                "\u330c\u6600\u3042"]
            and "following_term is not None and be_absorbed"
            in _src41
            and "len(held) >= 4" in _src41
            and "_inc41" in _src41
            and "__RUN-TOKEN-PATH__" in _el41)
        r41_ok = _misc41
    except Exception:
        r41_ok = False
    result.append(f"SMOKE round41_ok={r41_ok}")
    # Round-42 behaviour checks: the
    # signature-held ASCII line + cp932 line
    # + UTF-16 segment stream yields exactly
    # its four lines at every chunking
    # (whole-buffer included - the decoder
    # entry on the decision path now
    # consumes raw), and the _elevate_ps
    # tag slug is length-bounded.
    r42_ok = True
    try:
        import io as _io42

        class _R42:
            def __init__(self, d, n):
                self.d, self.n, self.i = d, n, 0

            def read1(self, k):
                c = self.d[self.i:self.i + self.n]
                self.i += len(c)
                return c

        _d2_42 = (b"/1cgYc_0-cbb\n"
                  + "\u529f\u3053\uff7a".encode("cp932")
                  + b"\n"
                  + "\u225d\u226a\n\u2248\n"
                  .encode("utf-16-le"))
        _exp42 = ["/1cgYc_0-cbb",
                  "\u529f\u3053\uff7a",
                  "\u225d\u226a", "\u2248"]
        _src42 = Path(__file__).read_text(encoding="utf-8")
        _el42 = _src42[_src42.find(
            "\n        def _elevate_ps(self"):]
        _el42 = _el42[:_el42.find("def ", 10)]
        _misc42 = (
            list(iter_output_lines(
                _io42.BytesIO(_d2_42))) == _exp42
            and all(
                list(iter_output_lines(
                    _R42(_d2_42, _n42))) == _exp42
                for _n42 in range(1, len(_d2_42) + 2))
            and "tag[:32]" in _el42
            and "the decision's feed" in _src42)
        r42_ok = _misc42
    except Exception:
        r42_ok = False
    result.append(f"SMOKE round42_ok={r42_ok}")
    # Round-43 behaviour checks: a segment
    # whose decision resolves on the EOF
    # pass keeps its unterminated final
    # line (the streaming decoder-entry
    # sites flush the held tail at EOF).
    r43_ok = True
    try:
        import io as _io43

        class _R43:
            def __init__(self, d, n):
                self.d, self.n, self.i = d, n, 0

            def read1(self, k):
                c = self.d[self.i:self.i + self.n]
                self.i += len(c)
                return c

        _s43 = (b"/1cgYc_0-cbb\n"
                + "\u529f\u3053\uff7a".encode("cp932")
                + b"\n"
                + "\u225d\u226a\n\u2248\n"
                  "\u672a\u5b8c\u306e\u884c"
                .encode("utf-16-le"))
        _exp43 = ["/1cgYc_0-cbb",
                  "\u529f\u3053\uff7a",
                  "\u225d\u226a", "\u2248",
                  "\u672a\u5b8c\u306e\u884c"]
        _misc43 = (
            list(iter_output_lines(
                _io43.BytesIO(_s43))) == _exp43
            and all(
                list(iter_output_lines(
                    _R43(_s43, _n43))) == _exp43
                for _n43 in range(1, len(_s43) + 2)))
        r43_ok = _misc43
    except Exception:
        r43_ok = False
    result.append(f"SMOKE round43_ok={r43_ok}")
    # Round-44 behaviour checks: a segment
    # entered on the EOF pass whose final
    # unit is incomplete (a dangling byte,
    # a half-truncated character, a lone
    # high surrogate) keeps the decoder's
    # flushed replacement character at
    # every chunking - the streaming
    # decoder-entry sites now flush the
    # decoder itself at EOF, not only the
    # split text tail.
    r44_ok = True
    try:
        import io as _io44

        class _R44:
            def __init__(self, d, n):
                self.d, self.n, self.i = d, n, 0

            def read1(self, k):
                c = self.d[self.i:self.i + self.n]
                self.i += len(c)
                return c

        _p44 = (b"/1cgYc_0-cbb\n"
                + "\u529f\u3053\uff7a".encode("cp932")
                + b"\n")
        _seg44 = ("\u225d\u226a\n\u2248\n"
                  "\u672a\u5b8c\u306e\u884c"
                  ).encode("utf-16-le")
        _s44a = _p44 + _seg44 + b"\x42"
        _exp44a = ["/1cgYc_0-cbb",
                   "\u529f\u3053\uff7a",
                   "\u225d\u226a", "\u2248",
                   "\u672a\u5b8c\u306e\u884c\ufffd"]
        _s44b = _p44 + _seg44[:-1]
        _exp44b = ["/1cgYc_0-cbb",
                   "\u529f\u3053\uff7a",
                   "\u225d\u226a", "\u2248",
                   "\u672a\u5b8c\u306e\ufffd"]
        _s44c = (_p44
                 + ("\u225d\u226a\n\u2248\n\u672b"
                    ).encode("utf-16-le")
                 + "\U00020000".encode("utf-16-le")[:2])
        _exp44c = ["/1cgYc_0-cbb",
                   "\u529f\u3053\uff7a",
                   "\u225d\u226a", "\u2248",
                   "\u672b\ufffd"]
        _s44d = (_p44
                 + "\u225d\u226a\n\u2248\n".encode(
                     "utf-16-le")
                 + b"\x42")
        _exp44d = ["/1cgYc_0-cbb",
                   "\u529f\u3053\uff7a",
                   "\u225d\u226a", "\u2248",
                   "\ufffd"]
        _src44 = Path(__file__).read_text(encoding="utf-8")
        _misc44 = (
            all(
                list(iter_output_lines(
                    _io44.BytesIO(_s44))) == _e44
                and all(
                    list(iter_output_lines(
                        _R44(_s44, _n44))) == _e44
                    for _n44 in range(1, len(_s44) + 2))
                for _s44, _e44 in (
                    (_s44a, _exp44a), (_s44b, _exp44b),
                    (_s44c, _exp44c), (_s44d, _exp44d)))
            and _src44.count('b"", final=' + 'True') == 3)
        r44_ok = _misc44
    except Exception:
        r44_ok = False
    result.append(f"SMOKE round44_ok={r44_ok}")
    # WSL distro-name fix checks: the check's decision is
    # pure (wsl_check_decision) - an untouched field holding
    # the app's initial value auto-picks the installed
    # default when that name is missing; a name the user
    # actually typed that is missing fails, with the
    # name-mismatch guidance key (help_wsl_distro_name),
    # whose text formats with the typed and installed names
    # in every language.
    wsl_distro_ok = True
    try:
        _wd_entries = [{"name": "Ubuntu", "default": True}]
        _wd_multi = [{"name": "Debian", "default": False},
                     {"name": "Ubuntu", "default": True}]
        _wd_nodef = [{"name": "A", "default": False},
                     {"name": "B", "default": False}]
        _wd_src = Path(__file__).read_text(encoding="utf-8")
        _wd_gui = _wd_src.find("\ndef main_gui():")
        _wd_chk_i = _wd_src.find("def _check_wsl", _wd_gui)
        _wd_chk_seg = _wd_src[
            _wd_chk_i:_wd_src.find("def _prereqs", _wd_chk_i)]
        _wd_verd_i = _wd_src.find("def _on_wsl_verdict", _wd_gui)
        _wd_verd_seg = _wd_src[_wd_verd_i:_wd_chk_i]
        wsl_distro_ok = (
            # untouched default + missing name -> auto-pick
            wsl_check_decision(
                _wd_entries, "Ubuntu-24.04", False)
            == ("ok", "Ubuntu")
            # untouched + default row wins over first entry
            and wsl_check_decision(
                _wd_multi, "Ubuntu-24.04", False)
            == ("ok", "Ubuntu")
            # untouched + no default row -> first entry
            and wsl_check_decision(
                _wd_nodef, "Ubuntu-24.04", False)
            == ("ok", "A")
            # edited + missing name -> fail (name mismatch)
            and wsl_check_decision(
                _wd_entries, "Ubuntu-24.99", True)
            == ("fail_name", None)
            # edited + the initial value typed by hand is
            # still a user choice -> fail
            and wsl_check_decision(
                _wd_entries, "Ubuntu-24.04", True)
            == ("fail_name", None)
            # installed names proceed either way, canonical
            and wsl_check_decision(
                _wd_entries, "Ubuntu", True) == ("ok", "Ubuntu")
            and wsl_check_decision(
                _wd_entries, "ubuntu", False)
            == ("ok", "Ubuntu")
            # empty field falls back; nothing installed
            # fails as fail_none for both edit states
            and wsl_check_decision(
                _wd_entries, "", False) == ("ok", "Ubuntu")
            and wsl_check_decision([], "Ubuntu-24.04", False)
            == ("fail_none", None)
            and wsl_check_decision([], "Typed", True)
            == ("fail_none", None)
            # edit-tracking wiring (focused-audit D1):
            # the trace registration, the programmatic-
            # write guard and the click-time capture must
            # all be present - the pure cases above cannot
            # see a broken wire
            and 'trace_add("write", self._on_distro_var_write)'
            in _wd_src
            and "self._distro_prog_set = True" in _wd_src
            and "_user_set_start" in _wd_chk_seg
            and "wsl_check_decision(" in _wd_chk_seg
            and "entries, want, _user_set_start" in _wd_chk_seg
            # guidance key selection + formatting, all langs
            and '"help_wsl_distro_name"' in _wd_chk_seg
            and "_verdict_help_kw" in _wd_verd_seg
            and all(
                STRINGS[_l]["help_wsl_distro_name"].format(
                    want="TypedName", names="Ubuntu")
                .find("TypedName") >= 0
                and "Ubuntu" in STRINGS[_l][
                    "help_wsl_distro_name"].format(
                        want="TypedName", names="Ubuntu")
                for _l in LANG_ORDER))
    except Exception:
        wsl_distro_ok = False
    result.append(f"SMOKE wsl_distro_ok={wsl_distro_ok}")
    proxy_stale_ok = True
    try:
        _ps_base = {"ip_ok": True, "addr_ok": True,
                    "fw_ok": True, "port_ok": True,
                    "full_ok": True, "suffix_ok": True,
                    "listener_ok": True, "rc_ok": True,
                    "found_addr": "172.26.191.158",
                    "found_listen": "192.168.1.99",
                    "cur_ip": "172.26.191.158",
                    "listen_ip": "192.168.1.10"}
        _ps_src = Path(__file__).read_text(encoding="utf-8")
        _ps_gui = _ps_src.find("\ndef main_gui():")
        _ps_srv_i = _ps_src.find("def _start_serve", _ps_gui)
        _ps_srv_seg = _ps_src[_ps_srv_i:_ps_src.find(
            "def _check_serve_log", _ps_srv_i)]
        _ps_dlg_i = _ps_src.find("def _show_proxy_stale_now",
                                 _ps_gui)
        _ps_dlg_seg = _ps_src[_ps_dlg_i:_ps_srv_i]
        proxy_stale_ok = (
            # address mismatch: old + current carried
            proxy_verify_cause(
                dict(_ps_base, addr_ok=False,
                     found_addr="172.26.0.1"))
            == ("address", "172.26.0.1", "172.26.191.158")
            # no rule at all
            and proxy_verify_cause(
                dict(_ps_base, addr_ok=False, found_addr=""))
            == ("norule", "", "172.26.191.158")
            # listen-side mismatch
            and proxy_verify_cause(dict(_ps_base, addr_ok=False))
            == ("listen", "192.168.1.99", "192.168.1.10")
            # non-address sub-checks named plainly
            and proxy_verify_cause(
                dict(_ps_base, fw_ok=False))[0] == "firewall"
            and proxy_verify_cause(
                dict(_ps_base, port_ok=False))[0]
            == "firewall_port"
            and proxy_verify_cause(
                dict(_ps_base, full_ok=False))[0]
            == "firewall_full"
            and proxy_verify_cause(
                dict(_ps_base, suffix_ok=False))[0]
            == "firewall_suffix"
            and proxy_verify_cause(
                dict(_ps_base, listener_ok=False))[0]
            == "listener"
            and proxy_verify_cause(
                dict(_ps_base, rc_ok=False))[0] == "capture"
            and proxy_verify_cause(
                dict(_ps_base, ip_ok=False))[0] == "ip"
            and proxy_verify_cause(None) == ("capture", "", "")
            # the dialog data for the address case carries
            # both addresses, in every language
            and all(
                "172.26.0.1" in STRINGS[_l]["proxy_bad_addr"]
                .format(found="172.26.0.1",
                        cur="172.26.191.158")
                and "172.26.191.158" in STRINGS[_l][
                    "proxy_bad_addr"].format(
                        found="172.26.0.1",
                        cur="172.26.191.158")
                for _l in LANG_ORDER)
            and all(
                "172.26.191.158" in STRINGS[_l][
                    "proxy_bad_norule"].format(
                        cur="172.26.191.158")
                for _l in LANG_ORDER)
            # wiring: the serve worker records the attempt
            # and routes the failure to the specific-cause
            # path; the dialog's redo button (carrying the
            # proxy setup button's own label key) starts
            # the proxy setup; the kind is dispatched
            and "_last_verify" in _ps_srv_seg
            and "_fail_proxy_verify(_info)"
            in _ps_srv_seg
            and 'self.logln(self.t("proxy_stale"))'
            not in _ps_srv_seg
            and "proxy_redo" in _ps_dlg_seg
            and "_setup_proxy" in _ps_dlg_seg
            and '"proxy_stale"' in _ps_src)
    except Exception:
        proxy_stale_ok = False
    result.append(f"SMOKE proxy_stale_ok={proxy_stale_ok}")
    op_btn_ok = True
    try:
        _ob_src = Path(__file__).read_text(encoding="utf-8")
        op_btn_ok = (
            "def _op_button" in _ob_src
            and "def _sync_op_buttons" in _ob_src
            and "self._sync_op_buttons()" in _ob_src
            and "_progress_post(spec, 0, True)" in _ob_src
            and _ob_src.count("self._op_button(") >= 24
            and 'spec=("p_title", {})' in _ob_src
            and 'spec=("p_check_wsl", {})' in _ob_src)
    except Exception:
        op_btn_ok = False
    result.append(f"SMOKE op_btn_ok={op_btn_ok}")
    btn_done_ok = True
    try:
        _bd_src = Path(__file__).read_text(encoding="utf-8")
        # Segment scans over the GUI part only (everything
        # from "def main_gui" on): this smoke block's own
        # literals are NOT in that segment, so a needle can
        # never be satisfied by the check itself (the first
        # version of this block searched the whole file and
        # passed vacuously - audit finding).
        _bd_gui = _bd_src[_bd_src.find("\ndef main_gui"):]

        def _bd_seg(a, b):
            _i = _bd_gui.find(a)
            if _i < 0:
                return ""
            _j = _bd_gui.find(b, _i + len(a))
            return _bd_gui[_i:_j if _j >= 0 else len(_bd_gui)]

        _bd_style = _bd_seg("def _ensure_done_style",
                            "def _btn_is_done")
        _bd_opbtn = _bd_seg("def _op_button",
                            "def _sync_op_buttons")
        _bd_mark = _bd_seg("def _mark_done", "def _succeed")
        _bd_opstart = _bd_seg("def _op_start", "def _op_end")
        _bd_rfsh = _bd_seg("def _refresh_steps",
                           "\n        def ")
        _bd_verdict = _bd_seg("def _on_wsl_verdict",
                              "def _check_wsl")
        _bd_adb = _bd_seg("def _on_adb_result",
                          "\n        def ")
        _bd_stock = _bd_seg("def _run_stock_build",
                            "def _copy_stock")
        # every call site wires its button to the operation
        # its command starts (op= within the call's own
        # lines, searched from the button's text key)
        _bd_pairs = [
            ("p_check_wsl", "check_wsl"),
            ("p_prereqs", "prereqs"),
            ("p_release", "ensure-qhen-release.sh"),
            ("p_stage", "stage-exploit.sh"),
            ("p_proxy", "proxy"), ("e_flash", "flash"),
            ("u_serve_start", "serve"),
            ("u_pi_write", "pi_write"),
            ("s_adb_connect", "adb_connect"),
            ("l_decrypt", "decrypt"),
            ("l_unlock_dry", "unlock-dryrun.sh"),
            ("l_unlock", "unlock.sh"),
            ("adb_detect", "adb_detect"),
            ("g_build", "build-gsi.sh"),
            ("d_copy", "cmd"), ("d_sideload", "sideload"),
            ("k_install", "apk"),
            ("r_stock_build", "stock"),
            ("r_full_build", "stock"), ("r_copy", "cmd"),
            ("r_sideload", "sideload"),
            ("up_build", "update_build"), ("up_copy", "cmd"),
            ("up_sideload", "sideload")]
        # call windows: the text of each _op_button( call.
        # (Searching from the key's first occurrence is not
        # enough: "u_serve_start" is also the serve
        # operation's progress spec key, used long before
        # its call site.)
        _bd_wins = []
        _wi = _bd_gui.find("_op_button(")
        while _wi >= 0:
            _bd_wins.append(_bd_gui[_wi:_wi + 340])
            _wi = _bd_gui.find("_op_button(", _wi + 1)
        _bd_sites = True
        for _k, _o in _bd_pairs:
            if not any(('"'+_k+'"') in _w
                       and ('op="' + _o + '"') in _w
                       for _w in _bd_wins):
                _bd_sites = False
        _bd_flav = True
        for _k, _fv in (("r_stock_build", "stock"),
                        ("r_full_build", "full")):
            if not any(('"'+_k+'"') in _w
                       and ('flavor="' + _fv + '"') in _w
                       for _w in _bd_wins):
                _bd_flav = False
        btn_done_ok = (
            # the green style: right colour, configure+map,
            # and the ready flag latched only AFTER the map
            '"#2e7d32"' in _bd_style
            and ".configure(" in _bd_style
            and ".map(" in _bd_style
            and "Done.TButton" in _bd_style
            and _bd_style.find("_done_style_ready = True")
            > _bd_style.find(".map(")
            # buttons record their operation and are
            # coloured at creation
            and "_btn_ops" in _bd_opbtn
            and "op=None" in _bd_opbtn
            and "_apply_btn_done(btn)" in _bd_opbtn
            # successes are recorded per operation in
            # _mark_done (before the step suppression)
            and "_done_btn_ops.add" in _bd_mark
            # the flavour is threaded through _op_start
            and "flavor=None" in _bd_opstart
            and "self._op_flavor = flavor" in _bd_opstart
            and 'flavor=("full" if full else "stock")'
            in _bd_stock
            # the strip refresh re-applies the colours
            and "_refresh_op_button_colors()" in _bd_rfsh
            # the two bypass paths note their button
            and '_note_btn_done("check_wsl"' in _bd_verdict
            and '_note_btn_done("adb_detect", "l")' in _bd_adb
            # and every call site is wired
            and _bd_sites and _bd_flav)
    except Exception:
        btn_done_ok = False
    result.append(f"SMOKE btn_done_ok={btn_done_ok}")
    proxy_timeout_ok = True
    try:
        def _fake_cap(cmd):
            if cmd[0] == "listener":
                raise subprocess.TimeoutExpired(cmd, 5)
            return (0, "OUT-" + cmd[0], "")

        _pt_prior = {"listener": (0, "OLD-LISTENER", "")}
        _pt_specs = [("portproxy", ["portproxy"]),
                     ("listener", ["listener"]),
                     ("firewall", ["firewall"])]
        _pt_res, _pt_fail = run_named_captures(
            _fake_cap, _pt_specs, _pt_prior)
        _pt_src = Path(__file__).read_text(encoding="utf-8")
        _pt_gui = _pt_src.find("\ndef main_gui():")
        _pt_px_i = _pt_src.find("def _setup_proxy", _pt_gui)
        _pt_px_seg = _pt_src[_pt_px_i:_pt_src.find(
            "def _show_page", _pt_px_i)]
        proxy_timeout_ok = (
            # (1) the timed-out capture keeps its previous
            # result; the other captures' fresh results are
            # preserved, not wiped
            _pt_res["listener"] == (0, "OLD-LISTENER", "")
            and _pt_res["portproxy"] == (0, "OUT-portproxy", "")
            and _pt_res["firewall"] == (0, "OUT-firewall", "")
            # (2) the timeout itself is recorded
            and _pt_fail == [("listener", "timeout")]
            # (3) the failure classification names the
            # timed-out capture, and its dialog text and
            # capture-name key exist in every language
            and proxy_verify_cause({"timeout": "listener"})
            == ("timeout", "listener", "")
            and all(
                STRINGS[_l]["proxy_bad_timeout"].format(
                    name=STRINGS[_l]["cap_name_listener"])
                for _l in LANG_ORDER)
            # the setup loop runs its captures through the
            # preserving runner and logs each attempt; the
            # only TimeoutExpired catch in the whole setup
            # is the firewall bundle's cache, which
            # re-raises into that runner (never a
            # wipe-on-timeout catch of the loop's own)
            and "run_named_captures" in _pt_px_seg
            and "if not _fails and _rc2 == 0" in _pt_px_seg
            and "PROXY-VERIFY attempt" in _pt_px_seg
            and _pt_px_seg.count(
                "except subprocess.TimeoutExpired") == 1
            and "raise _fw_bundle_cache" in _pt_px_seg)
    except Exception:
        proxy_timeout_ok = False
    result.append(f"SMOKE proxy_timeout_ok={proxy_timeout_ok}")
    fw_bundle_ok = True
    try:
        # The firewall read-back bundle (user orders
        # 2027-01-03): one powershell invocation carrying
        # all four queries under section markers, exit-0
        # normalized, judged by section content; a fixed
        # timeout of its own in both verification loops;
        # suffixed-rule absence by the completed/empty
        # rule regardless of the name query's exit code.
        _fb_cmd = firewall_bundle_cmd()
        _fb_txt = " ".join(str(_c) for _c in _fb_cmd)
        _fb_out = (
            "##FW_RULE##\nTrue\n"
            "##FW_PORT##\nProtocol LocalPort\n"
            "-------- ---------\nTCP      8080\n"
            "##FW_FULL##\nDirection=Inbound\n"
            "Action=Allow\nEnabled=True\n"
            "RemoteAddress=LocalSubnet\n"
            "##FW_SUFFIX##\n")
        _fb_secs = split_firewall_bundle(_fb_out)
        _fb_empty = split_firewall_bundle("garbage")

        def _fb_attempt(suffix_res):
            return ({
                "portproxy": (0, "", ""),
                "firewall": (0, "True", ""),
                "firewall_port": (0, "TCP 8080", ""),
                "listener": (0, "", ""),
                "firewall_full": (0, "", ""),
                "firewall_suffix": suffix_res}, [])

        _fb_i1 = proxy_setup_verify_info(
            _fb_attempt((1, "", "")),
            "172.26.191.158", "192.168.1.11")
        _fb_i2 = proxy_setup_verify_info(
            _fb_attempt((1, "PSPortalQHENProxy8080-2", "")),
            "172.26.191.158", "192.168.1.11")
        _fb_i3 = proxy_setup_verify_info(
            _fb_attempt((None, "", "")),
            "172.26.191.158", "192.168.1.11")
        # Loop wiring, from the GUI segment: the serve
        # loop runs the bundle with the fixed timeout and
        # keeps no Get-NetFirewallRule invocation of its
        # own; the setup loop's spec region wires all
        # four firewall names to bundle tokens and its
        # capture closure runs the bundle with the fixed
        # timeout.
        _fb_src = Path(__file__).read_text(encoding="utf-8")
        _fb_gui = _fb_src[_fb_src.find("\ndef main_gui"):]
        _fb_s0 = _fb_gui.find("def _start_serve")
        _fb_s1 = _fb_gui.find("def _setup_proxy", _fb_s0)
        _fb_serve = _fb_gui[_fb_s0:_fb_s1]
        _fb_p0 = _fb_gui.find("_specs = [", _fb_s1)
        _fb_p1 = _fb_gui.find("_last_attempt = (_res, _fails)",
                              _fb_p0)
        _fb_setup = _fb_gui[_fb_p0:_fb_p1]
        fw_bundle_ok = (
            _fb_cmd[0] == "powershell"
            and _fb_txt.count("Get-NetFirewallRule") == 4
            and all(_m in _fb_txt for _m in (
                "##FW_RULE##", "##FW_PORT##", "##FW_FULL##",
                "##FW_SUFFIX##"))
            and "exit 0" in _fb_txt
            and isinstance(FW_CAPTURE_TIMEOUT_S, int)
            and FW_CAPTURE_TIMEOUT_S >= 20
            and _fb_secs["firewall"].strip() == "True"
            and firewall_rule_ok(_fb_secs["firewall"])
            and firewall_port_ok(_fb_secs["firewall_port"])
            and firewall_full_ok(_fb_secs["firewall_full"])
            and _fb_secs["firewall_suffix"] == ""
            and _fb_empty["firewall"] == ""
            and _fb_empty["firewall_suffix"] == ""
            and _fb_i1["suffix_ok"] is True
            and _fb_i2["suffix_ok"] is False
            and not _fb_i3["suffix_ok"]
            and "firewall_bundle_cmd()" in _fb_serve
            and "timeout=FW_CAPTURE_TIMEOUT_S" in _fb_serve
            and "Get-NetFirewallRule" not in _fb_serve
            and '("fwbundle", "firewall")' in _fb_setup
            and '("fwbundle", "firewall_suffix")' in _fb_setup
            and "firewall_bundle_cmd()" in _fb_setup
            and "timeout=FW_CAPTURE_TIMEOUT_S" in _fb_setup
            and "Get-NetFirewallRule" not in _fb_setup)
    except Exception:
        fw_bundle_ok = False
    result.append(f"SMOKE fw_bundle_ok={fw_bundle_ok}")
    serve_obs_ok = True
    try:
        # Serve observability + launch shape (user
        # orders 2027-01-03): serve-proxy.sh mirrors its
        # early errors into the serve log as
        # SERVE_EARLY_ERROR lines from the script's
        # start, so a failure the window alone used to
        # hold reaches the file the app reads; the
        # expired start wait presents the log's tail in
        # the failure dialog; and the launch is a
        # direct wsl.exe Popen in a new console - no
        # cmd, no start, no title argument (start
        # treated the title as a program to find, the
        # window never opened, and the start wait ran
        # out on a session that could not exist).
        _svobs_src = Path(__file__).read_text(encoding="utf-8")
        _svobs_gui = _svobs_src[_svobs_src.find("\ndef main_gui"):]
        _svobs_s0 = _svobs_gui.find("def _start_serve")
        _svobs_s1 = _svobs_gui.find("def _check_serve_log",
                                    _svobs_s0)
        _svobs_serve = _svobs_gui[_svobs_s0:_svobs_s1]
        _svobs_l0 = _svobs_serve.find("launch_ts = time.time()")
        _svobs_l1 = _svobs_serve.find(
            "# Starting the window proves nothing", _svobs_l0)
        _svobs_launch = _svobs_serve[_svobs_l0:_svobs_l1]
        _svobs_sh = wsl_script_path(
            "serve-proxy.sh").read_text(encoding="utf-8")
        serve_obs_ok = (
            serve_log_tail("") == ""
            and serve_log_tail("a\nb\n") == "a\nb"
            and serve_log_tail("a\n\n\n") == "a"
            and serve_log_tail(
                "\n".join(str(_n) for _n in range(30))
            ).splitlines() == [str(_n) for _n in range(10, 30)]
            and serve_log_tail(
                "SERVE_EARLY_ERROR: boom\n"
                + "\n".join(str(_n) for _n in range(30))
            ).splitlines()[0] == "SERVE_EARLY_ERROR: boom"
            and len(serve_log_tail(
                "SERVE_EARLY_ERROR: boom\n"
                + "\n".join(str(_n) for _n in range(30))
            ).splitlines()) == 21
            and '"cmd"' not in _svobs_launch
            and '"cmd.exe"' not in _svobs_launch
            and '"start"' not in _svobs_launch
            and "'start'" not in _svobs_launch
            and '"qhen_serve",' not in _svobs_launch
            and '"wsl.exe"' in _svobs_launch
            and "stdin=subprocess.DEVNULL" in _svobs_launch
            and '"--exec", "bash"' in _svobs_launch
            and "wsl_distro_segment(distro)" in _svobs_launch
            and "creationflags=CREATE_NEW_CONSOLE)"
            in _svobs_launch
            and CREATE_NEW_CONSOLE == 0x00000010
            and "serve_log_tail(" in _svobs_serve
            and 'body_extra=(self.t("serve_tail_label")'
            in _svobs_serve
            and "_sh_early_error" in _svobs_sh
            and _svobs_sh.count('_sh_early_error "') >= 4
            and 'echo "SERVE_EARLY_ERROR: $1" >>"$LOG"'
            in _svobs_sh
            and 'tee "$LOG"' in _svobs_sh)
    except Exception:
        serve_obs_ok = False
    result.append(f"SMOKE serve_obs_ok={serve_obs_ok}")
    wsl_exec_ok = True
    try:
        # WSL boundary (audit round 2, T3): every wsl.exe
        # command execution goes through --exec, so the
        # distro's default shell never re-parses the
        # command line - payload variables and $(...) live
        # in the inner bash only (D1/D2/D3), and script
        # paths reach bash as argv (D5). The -d segment
        # comes from wsl_distro_segment: an empty distro
        # name omits -d entirely, so wsl.exe selects the
        # default distro instead of failing on -d "" (D6).
        # win_to_wsl_path maps the distro's own UNC shares
        # to the in-distro path and strips the \\?\
        # long-path prefix (D4).
        _wx_src = Path(__file__).read_text(encoding="utf-8")
        _wx_gui = _wx_src[_wx_src.find("\ndef main_gui"):]
        _wx_r0 = _wx_src.find("def _rm_part_wsl")
        _wx_r1 = _wx_src.find("def write_pi_image", _wx_r0)
        _wx_rm = _wx_src[_wx_r0:_wx_r1]
        wsl_exec_ok = (
            win_to_wsl_path(r"\\wsl.localhost\Ubuntu\home\u\f.zip")
            == "/home/u/f.zip"
            and win_to_wsl_path(r"\\wsl$\Ubuntu\home\u\f.zip")
            == "/home/u/f.zip"
            and win_to_wsl_path(
                "\\\\wsl.localhost\\Ubuntu/home\\u\\f.zip")
            == "/home/u/f.zip"
            and win_to_wsl_path("//wsl.localhost/Ubuntu/home/u/f.zip")
            == "/home/u/f.zip"
            and win_to_wsl_path(r"\\wsl.localhost\Ubuntu") == "/"
            and win_to_wsl_path(r"\\?\C:\very\long\f.zip")
            == "/mnt/c/very/long/f.zip"
            and win_to_wsl_path(r"C:rel\f.zip")
            == "/mnt/c/rel/f.zip"
            and win_to_wsl_path("D:\\x\\y") == "/mnt/d/x/y"
            and wsl_distro_segment("") == []
            and wsl_distro_segment("Ubuntu") == ["-d", "Ubuntu"]
            and ('"--", ' + '"bash"') not in _wx_gui
            and ('"--", ' + '"pgrep"') not in _wx_gui
            and ('"--", ' + '"hostname"') not in _wx_gui
            and ('"--", ' + '"bash"') not in _wx_rm
            and '"--exec"' in _wx_rm
            and _wx_gui.count('"--exec"') >= 18
            and 'cmd += ["--exec", "bash", win_to_wsl_path(path)]'
            in _wx_gui)
    except Exception:
        wsl_exec_ok = False
    result.append(f"SMOKE wsl_exec_ok={wsl_exec_ok}")
    _ls_ok = (log_slice(["a", "b", "c"], 0, 1) == ["b", "c"]
              and log_slice(["a", "b"], 5, 6) == ["b"]
              and log_slice([], 0, 0) == [])
    result.append(f"SMOKE log_slice_ok={_ls_ok}")
    _src = Path(__file__).read_text(encoding="utf-8")
    _no_self_assign = ("distro = " + "distro") not in _src
    import tempfile as _tfmod
    _wz_ok = False
    try:
        _wz_dir = _tfmod.mkdtemp()
        _wz_old = os.getcwd()
        os.chdir(_wz_dir)
        try:
            with zipfile.ZipFile("C:\\good.zip", "w") as _zf:
                _zf.writestr("a.txt", "x")
            Path("C:\\bad.zip").write_bytes(b"not a zip")
            _wz_ok = (win_zip_problem("C:\\good.zip") is None
                      and win_zip_problem("C:\\bad.zip") == "notzip"
                      and win_zip_problem("C:\\none.zip") == "missing"
                      and win_zip_problem(
                          "\\\\NAS\\share\\x.zip") == "path"
                      and win_zip_problem("rel.zip") == "path")
        finally:
            os.chdir(_wz_old)
    except Exception:
        _wz_ok = False
    _portal_ok = (portal_host("192.168.1.10:5555") == "192.168.1.10"
                  and portal_host(" 192.168.1.10 ") == "192.168.1.10"
                  and portal_host("") == ""
                  and norm_drive("e:") == "E:\\"
                  and norm_drive("E:\\") == "E:\\" and _wz_ok)
    _http_ok = (HTTP_READ_DEADLINE > 0
                and HTTP_DOWNLOAD_DEADLINE > HTTP_READ_DEADLINE)
    try:
        _hf = Path(tempfile.mkdtemp()) / "probe.txt"
        _hf.write_bytes(b"portal probe")
        _http_ok = (_http_ok
                    and _http_read(_hf.as_uri()) == b"portal probe")
    except Exception:  # noqa: BLE001
        _http_ok = False
    import datetime as _dtmod
    _lp1 = session_log_path(now=_dtmod.datetime(2027, 1, 1, 0, 0, 0))
    _lp1.parent.mkdir(parents=True, exist_ok=True)
    _lp1.write_text("", encoding="utf-8")
    _lp2 = session_log_path(now=_dtmod.datetime(2027, 1, 1, 0, 0, 0))
    _logname_ok = (_lp1 != _lp2 and _lp2.name.endswith("-2.log"))
    try:
        _lp1.unlink()
        _lp2.unlink()
    except Exception:
        pass
    _tags_ok = (is_newer_tag("20270102-0000", "20270101-2359")
                and not is_newer_tag("20270101-2359", "20270102-0000")
                and not is_newer_tag("20270101-2359", "20270101-2359")
                and not is_newer_tag("", "20270101-2359"))
    import lzma as _lzma
    _xzp = Path(tempfile.mkdtemp()) / "t.xz"
    _xzp.write_bytes(_lzma.compress(b"hello portal" * 100))
    _xz_ok = verify_xz_stream(_xzp) == len(b"hello portal" * 100)
    _raw = _xzp.read_bytes()
    _xzp.write_bytes(_raw[:len(_raw) // 2])
    try:
        verify_xz_stream(_xzp)
        _xz_ok = False
    except Exception:
        pass
    _rfc_ok = (is_rfc1918_ipv4("10.0.0.5")
               and is_rfc1918_ipv4("172.16.0.1")
               and is_rfc1918_ipv4("172.31.255.254")
               and is_rfc1918_ipv4("192.168.1.1")
               and not is_rfc1918_ipv4("172.32.0.1")
               and not is_rfc1918_ipv4("198.51.100.5")
               and not is_rfc1918_ipv4("8.8.8.8")
               and not is_rfc1918_ipv4("169.254.1.1")
               and not is_rfc1918_ipv4("100.64.0.1")
               and not is_rfc1918_ipv4("bad"))
    _sniff_ok = (
        sniff_text_encoding(
            "name=日本語の値段です設定値日本語テストデータ".encode(
                "utf-16-le"))[0] == "utf-16-le"
        and sniff_text_encoding(
            "key=値".encode("utf-16-be"))[0] == "utf-16-be"
        and sniff_text_encoding(
            "[wsl2]\nnetworkingMode=mirrored\n".encode(
                "utf-8"))[0] == "utf-8"
        and sniff_text_encoding(
            b"\xff\xfe" + "a=b".encode("utf-16-le"))[0]
        == "utf-16-le")
    _env = wsl_env_with({"PORTAL_IP": "192.168.1.5"})
    deep_ok = (
        _env.get("PORTAL_IP") == "192.168.1.5"
        and "PORTAL_IP" in (_env.get("WSLENV") or "")
        and parse_sideload_ok("Total xfer: 1.00x")
        and parse_sideload_ok("Total xfer: 0.99x")
        and not parse_sideload_ok("Total xfer: 0.00x")
        and not parse_sideload_ok("error: closed")
        and parse_install_ok("Performing Streamed Install\nSuccess")
        and not parse_install_ok("Failure [INSTALL_FAILED]")
        and parse_adb_root_id(
            "uid=0(root) gid=0(root) groups=0(root)")
        and parse_adb_root_id("uid=0")
        and not parse_adb_root_id(
            "uid=2000(shell) gid=2000(shell) groups=2000(shell)")
        and not parse_adb_root_id(
            "uid=2000(shell) gid=0(root) groups=2000(shell)")
        and not parse_adb_root_id(
            "groups=1000(system) uid=0(root)")
        and not parse_adb_root_id("")
        and not parse_adb_root_id("error: device offline")
        and bash_dq_escape('a$b`c"d') == 'a\\$b\\`c\\"d'
        and firewall_rule_ok("True\n")
        and not firewall_rule_ok("False\n")
        and _xz_ok
        and _tags_ok
        and _no_self_assign
        and _http_ok
        and _portal_ok
        and _rfc_ok
        and _sniff_ok
        and _logname_ok)
    result.append(f"SMOKE deep_audit_ok={deep_ok}")
    ok = (ok_i18n and lang in LANG_ORDER and len(ESP_MODELS) == 3
          and len(PAGE_KEYS) == 14
          and UPDATE_ROUTES_WIFI == ["wsl"]
          and UPDATE_ROUTES_NOWIFI == ["pi"]
          and ESP_DIR.name == "esp-original" and bundled and upd_ok
          and ports_ok and chip_parse_ok and chip_detect_ok and fw_layout_ok
          and pi_layout_ok and flow_ok and skip_ok and mr_ok
          and backup_ok
          and vol_ok and proxy_ok and deep_ok and _ls_ok and r9_ok
          and r10_ok and r12_ok and r13_ok and r14_ok and r15_ok
          and r16_ok and r17_ok and r18_ok and r19_ok
          and r20_ok and r21_ok and r22_ok and r23_ok
          and wsl_distro_ok and proxy_stale_ok and op_btn_ok
          and proxy_timeout_ok and btn_done_ok and fw_bundle_ok
          and apply_fix_ok and serve_obs_ok and wsl_exec_ok)
    result.append(f"SMOKE i18n_ok={ok_i18n}")
    result.append("SMOKE-OK" if ok else "SMOKE-NG")
    return result


# ---------------- GUI ----------------

def main_gui():
    import tkinter as tk
    import webbrowser
    from tkinter import ttk, messagebox, filedialog

    # On Windows, declare per-monitor DPI awareness before any window
    # exists, so the app renders at the display's real scale (on a 4K
    # screen an unaware app is shown small and blurry).
    if IS_WIN:
        try:
            try:
                ctypes.windll.shcore.SetProcessDpiAwarenessContext(-4)
            except Exception:
                ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass

    if not acquire_instance_lock():
        try:
            _root = tk.Tk()
            _root.withdraw()
            messagebox.showwarning(
                "PS Portal Q-HEN for Windows",
                "The app is already running.\n"
                "If it is not, delete the instance.lock file "
                "in the app_data folder and start again.\n"
                "アプリは既に起動しています。\n"
                "起動していない場合は、app_data フォルダ内の "
                "instance.lock を削除してから起動し直してください。")
            _root.destroy()
        except Exception:  # noqa: BLE001
            pass
        return

    # The started marker the self-update apply batch waits
    # for is written HERE, immediately after the instance
    # lock is acquired - before any App construction. The
    # lock is the proof that this process is the single
    # live instance of this build at this path, and that
    # is what confirms a batch-launched target build. The
    # previous design scheduled the write at the END of
    # App.__init__ via after(50, ...): the confirmation
    # then depended on the whole construction (settings,
    # session log, shell build, first page, the
    # synchronous consent gate, both check starters) AND
    # on the event loop running unobstructed, so any
    # stall or modal wait in that long chain left the
    # process alive - passing the batch's alive check -
    # with no marker ever written (the apply has never
    # confirmed on the user's machine; the batch's
    # unconfirmed branch then deleted the rollback copy).
    # Writing here takes every one of those steps out of
    # the confirmation path: between process start and
    # this point, nothing waits on apply state beyond the
    # bounded apply decision in main().
    try:
        SELFUPD_DIR.mkdir(parents=True, exist_ok=True)
        (SELFUPD_DIR / "started.txt").write_text(
            BUILD, encoding="ascii")
    except Exception:  # noqa: BLE001
        pass

    # Drag & drop (APK page) needs tkinterdnd2; it is optional, so the
    # app falls back to a plain Tk root and click-to-choose when the
    # package does not bundle it.
    global HAS_DND
    try:
        from tkinterdnd2 import DND_FILES, TkinterDnD
        HAS_DND = True
        _TkBase = TkinterDnD.Tk
    except Exception:
        DND_FILES = None
        HAS_DND = False
        _TkBase = tk.Tk

    class App(_TkBase):
        def __init__(self):
            super().__init__()
            self._aborted = False
            try:
                DATA_DIR.mkdir(parents=True, exist_ok=True)
            except Exception:
                import tkinter.messagebox as _mb
                _mb.showerror(
                    "PS Portal Q-HEN for Windows",
                    "The app folder is not writable.\n"
                    "Move the app to a writable folder, such as "
                    "Documents or Downloads, and start it again.\n"
                    "アプリのフォルダーに書き込めません。\n"
                    "ドキュメントやダウンロードなど、書き込める場所へ"
                    "移してから起動してください。")
                raise SystemExit(1)
            self.lang, self.branch, self.accepted = self._load_settings()
            # Session log file: the on-screen log is saved here too,
            # and the path is shown on the welcome page.
            self._log_failed_pending = False
            self.log_file = session_log_path()
            try:
                LOG_DIR.mkdir(parents=True, exist_ok=True)
                self.log_file.write_text("", encoding="utf-8")
                # Keep the newest 20 session logs; without pruning
                # the folder grows by one file per launch forever.
                try:
                    _logs = sorted(
                        LOG_DIR.glob("session-*.log"),
                        key=lambda f: f.stat().st_mtime)
                    for _old in _logs[:-20]:
                        # Never prune a log another instance
                        # may still be appending to.
                        try:
                            if _old.stat().st_mtime \
                                    > time.time() - 300:
                                continue
                        except Exception:
                            continue
                        _old.unlink(missing_ok=True)
                except Exception:
                    pass
            except Exception:
                self.log_file = None
                self._log_failed_pending = True
            self.page_key = "m"
            self.nav_stack = []
            self.log_queue = queue.Queue()
            self.upd_queue = queue.Queue()
            # Auto-update state (see qhen_update_sync / selfupd_check_sync).
            self.qhen_busy = False
            self.qhen_state = "none"       # none|checking|updating|done
            self.qhen_sha = read_qhen_marker(QHEN_DIR)
            self.qhen_result = None
            self.selfupd_busy = False
            self.chip_busy = False  # ESP chip auto-detection (ESP page)
            self._chip_retry_pending = False  # a port-mismatch
            # re-detection deferred until the running op ends
            self._serve_check_busy = False  # serve-log check in flight
            self._modal_count = 0  # modal dialogs open (DPI guard)
            self._pending_dialogs = []  # dialogs deferred while
            # a modal is open (shown in order when it closes)
            self._drain_hold = 0  # >0: draining is held (the Pi
            # write's two confirmations must run back-to-back)
            self._pi_confirm_pending = False  # a deferred Pi
            # write confirmation is queued and has not run
            self._pi_write_retry_pending = False  # a Pi
            # write continuation deferred until the guard's
            # holder ends (round 23, chip_retry pattern)
            self._pi_write_retry_args = None  # (res, drive,
            # origin) carried by the pending Pi write retry
            self._pi_retry_lock = threading.Lock()  # round 25
            # (A3): makes the pi_write_retry check-clear-read
            # claim atomic across _op_end (worker threads),
            # _cancel_close24 (UI thread) and registration
            self._closing = False  # _on_close has begun:
            # no new Pi write may start (round 23)
            self._close_committed = False  # round 24: True
            # only once _on_close's confirmations have all
            # passed and the close will actually proceed -
            # distinguishes a Pi continuation dropped by a
            # committed close from one consumed while the
            # close was still unconfirmed (round 24, D2)
            self.qhen_checked = False  # a Q-HEN check ran this session
            self._suppress_pending = False  # next op is aux
            self._suppress_tokens = set()  # aux op tokens
            self._prog_dismissed = set()  # dismissed prog keys
            self._prog_spec_key = None  # current prog owner key
            self._distro_cache = None  # last parsed distro list
            self._last_back_at = 0.0  # Back-button debounce
            self._adb_result_text = ""  # last ADB result (page rebuilds)
            self._collapsible_state = {}  # collapsible open state
            self._port_values = []  # last detected ports (page rebuilds)
            self._drive_values = []  # last detected drives (page rebuilds)
            self._last_next_at = 0.0  # Next-button debounce
            self._op = None  # name of the running long operation
            self._run_gen = 0  # bumped when a new run starts
            self._op_gen = 0  # run generation of the running op
            self._page_gen = 0  # bumped on every page build
            self.selfupd_state = "checking"  # checking|latest|ready|failed
            self.selfupd_tag = ""
            self.selfupd_result = None
            self._done_steps = set()
            self._done_btn_ops = set()
            self._op_flavor = None
            self.title(self.t("app_title"))
            self._set_window_icon()
            self.ui_scale = 1.0
            self._cur_dpi = 0
            _w, _h = 1000, 780
            try:
                _dpi = self.winfo_fpixels("1i")
                self._cur_dpi = _dpi
                self.ui_scale, _w, _h = ui_scale_for_dpi(_dpi)
                if self.ui_scale > 1.0:
                    self.tk.call("tk", "scaling", _dpi / 72.0)
            except Exception:
                pass
            self.geometry(f"{_w}x{_h}")
            self.minsize(int(880 * self.ui_scale),
                         int(680 * self.ui_scale))
            self.branch_var = tk.StringVar(value=self.branch)
            self.distro_var = tk.StringVar(value=WSL_DISTRO_DEFAULT)
            self._distro_user_set = False  # the user edited the
            # distro field (the pre-filled initial value is not
            # an edit; see wsl_check_decision)
            self._distro_prog_set = False  # a programmatic
            # distro_var write (the distro_set write-back) is
            # in flight
            self.distro_var.trace_add(
                "write", self._on_distro_var_write)
            self._op_buttons = []
            self._op_btn_off = set()
            self.portal_ip_var = tk.StringVar(value="")
            self.apk_var = tk.StringVar(value="")
            self.stock_zip_var = tk.StringVar(value="")
            self.upd_zip_var = tk.StringVar(value="")
            self.model_var = tk.StringVar(value=list(ESP_MODELS)[0])
            self.port_var = tk.StringVar(value="")
            self.route_var = tk.StringVar(
                value=routes_for_branch(self.branch)[0])
            self.drive_var = tk.StringVar(value="")
            self.stock_out = STOCK_ZIP_NAME
            self._build_shell()
            self.protocol("WM_DELETE_WINDOW", self._on_close)
            # First-run consent gate: on the very first launch the
            # cautions dialog must be accepted before anything else
            # can be used; declining closes the app.
            if not self.accepted:
                if not self._consent_dialog():
                    self._aborted = True
                    # Round 28: the main window may
                    # already have been destroyed by
                    # _on_close while the consent dialog
                    # was up (its WM_DELETE_WINDOW
                    # handler is live during the grab);
                    # a second destroy raises TclError
                    # out of the constructor.
                    try:
                        self.destroy()
                    except Exception:
                        pass
                    return
            self._show_page("m", push=False)
            self.after(150, self._drain_log)
            self.after(2000, self._watch_dpi)
            if getattr(self, "_log_failed_pending", False):
                self._note_log_save_failed()
            self._start_qhen_check()
            self._start_selfupd_check()
            # The started marker is NOT scheduled here: it
            # is written by main_gui itself, right after the
            # instance lock is acquired (see there).

        def _watch_dpi(self):
            """Follow the window onto a monitor with a different
            DPI: Tk does not react to the change by itself, so
            without this the window keeps the startup monitor's
            size and scale (too large to use, or too small)."""
            try:
                if IS_WIN and getattr(self, "_modal_count", 0) <= 0:
                    hwnd = ctypes.windll.user32.GetParent(
                        self.winfo_id())
                    dpi = ctypes.windll.user32.GetDpiForWindow(hwnd)
                    if dpi and dpi != self._cur_dpi:
                        self._cur_dpi = dpi
                        factor, w, h = ui_scale_for_dpi(dpi)
                        if factor != self.ui_scale:
                            self.ui_scale = factor
                            self.tk.call("tk", "scaling",
                                         dpi / 72.0)
                            self.geometry(f"{w}x{h}")
                            self.minsize(int(880 * factor),
                                         int(680 * factor))
                            saved_log = ""
                            try:
                                saved_log = self.log.get(
                                    "1.0", "end-1c")
                            except Exception:
                                pass
                            try:
                                _sv = self.page_canvas.yview()[0]
                            except Exception:
                                _sv = 0.0
                            key = self.page_key
                            self._build_shell()
                            self._show_page(key, push=False)
                            self._reopen_progress()
                            self._restore_scroll(key, _sv)
                            if saved_log:
                                try:
                                    self._log_append(saved_log)
                                except Exception:
                                    pass
            except Exception:
                pass
            finally:
                self.after(2000, self._watch_dpi)

        def _set_window_icon(self):
            try:
                base = Path(getattr(sys, "_MEIPASS", APP_DIR))
                ico = base / "icon.ico"
                if ico.is_file():
                    self.iconbitmap(str(ico))
            except Exception:
                pass

        def t(self, key, **kw):
            s = STRINGS.get(self.lang, STRINGS["en"]).get(key) or STRINGS["en"][key]
            return s.format(**kw) if kw else s

        def _load_settings(self):
            lang = None
            branch = "wifi"
            accepted = False
            try:
                data = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
                if data.get("lang") in LANG_ORDER:
                    lang = data["lang"]
                if data.get("branch") in BRANCHES:
                    branch = data["branch"]
                accepted = data.get("accepted") is True
            except Exception:
                pass
            return (lang or system_language()), branch, accepted

        def _save_settings(self):
            try:
                tmp = SETTINGS_FILE.with_name(
                    SETTINGS_FILE.name + f".{os.getpid()}.tmp")
                tmp.write_text(
                    json.dumps({"lang": self.lang, "branch": self.branch,
                                "accepted": self.accepted},
                               ensure_ascii=False), encoding="utf-8")
                os.replace(tmp, SETTINGS_FILE)
            except Exception:
                if not getattr(self, "_settings_warned", False):
                    self._settings_warned = True
                    try:
                        self._show_warning(
                            self.t("app_title"),
                            one_sentence_per_line(
                                self.t("settings_save_failed")))
                    except Exception:
                        pass

        def _save_lang(self):
            self._save_settings()

        def _consent_dialog(self):
            """First-run gate: cautions, the brick-risk link and the
            at-your-own-risk text. Returns True only when the user
            accepts; the acceptance is saved so the dialog appears on
            the first launch only. Closing the dialog counts as
            declining. The main window stays unusable behind it
            (modal), so nothing can proceed without acceptance.
            """
            result = {"ok": False}
            win = tk.Toplevel(self)
            win.title(self.t("consent_title"))
            win.transient(self)
            win.resizable(False, False)
            ttk.Label(win, text=self.t("consent_title"),
                      font=("TkDefaultFont", 12, "bold")).pack(
                          fill="x", padx=16, pady=(14, 6))
            ttk.Label(win, text=one_sentence_per_line(self.t("consent_body")), wraplength=int(760 * self.ui_scale),
                      justify="left").pack(fill="x", padx=16, pady=(0, 6))
            link = ttk.Label(win, text=self.t("consent_link"),
                             foreground="#0563c1", cursor="hand2",
                             font=("TkDefaultFont", 10, "underline"))
            link.pack(fill="x", padx=16, pady=(0, 6))
            link.bind("<Button-1>",
                      lambda _e: webbrowser.open(QHEN_GITHUB_URL))
            ttk.Label(win, text=one_sentence_per_line(self.t("consent_models")), wraplength=int(760 * self.ui_scale),
                      justify="left").pack(fill="x", padx=16, pady=(0, 10))
            row = ttk.Frame(win); row.pack(fill="x", padx=16, pady=(0, 14))

            def accept():
                result["ok"] = True
                self.accepted = True
                self._save_settings()
                win.destroy()

            _decline = ttk.Button(row, text=self.t("consent_decline"),
                                  command=win.destroy, default="active")
            _decline.pack(side="right")
            ttk.Button(row, text=self.t("consent_accept"),
                       command=accept).pack(side="right", padx=(0, 8))
            win.bind("<Escape>", lambda _e: win.destroy())
            self._center_on_app(win)
            win.protocol("WM_DELETE_WINDOW", win.destroy)
            try:
                win.wait_visibility(win)
                win.grab_set()
            except Exception:
                pass  # wait_window below still blocks the flow
            # Focus after the grab: Decline is the default, so
            # Enter declines and only a deliberate click (or
            # Tab + Space) accepts.
            try:
                _decline.focus_set()
            except Exception:
                pass
            self.wait_window(win)
            return result["ok"]

        def _build_shell(self):
            for w in self.winfo_children():
                w.destroy()
            header = ttk.Frame(self); header.pack(fill="x", padx=12, pady=(10, 2))
            ttk.Label(header, text=self.t("app_title"), font=("TkDefaultFont", 15, "bold")).pack(side="left")
            ttk.Label(header, text=self.t("build_label", b=BUILD)).pack(side="left", padx=(10, 0))
            box = ttk.Frame(header); box.pack(side="right")
            ttk.Label(box, text=self.t("language")).pack(side="left")
            self.lang_var = tk.StringVar(value=LANG_NAMES[self.lang])
            combo = ttk.Combobox(box, textvariable=self.lang_var, values=[LANG_NAMES[l] for l in LANG_ORDER], state="readonly", width=12)
            combo.pack(side="left", padx=(6, 0)); combo.bind("<<ComboboxSelected>>", self._on_lang)
            self.step_label = ttk.Label(self, text=""); self.step_label.pack(fill="x", padx=12)
            self.steps_frame = ttk.Frame(self); self.steps_frame.pack(fill="x", padx=12)
            wrap = ttk.Frame(self); wrap.pack(fill="both", expand=True, padx=12, pady=6)
            self.page_canvas = tk.Canvas(wrap, highlightthickness=0)
            vsb = ttk.Scrollbar(wrap, orient="vertical", command=self.page_canvas.yview)
            self.page_canvas.configure(yscrollcommand=vsb.set)
            vsb.pack(side="right", fill="y")
            self.page_canvas.pack(side="left", fill="both", expand=True)
            self.page_frame = ttk.Frame(self.page_canvas)
            self._page_win = self.page_canvas.create_window((0, 0), window=self.page_frame, anchor="nw")
            self.page_frame.bind("<Configure>", lambda e: self.page_canvas.configure(scrollregion=self.page_canvas.bbox("all")))
            self.page_canvas.bind("<Configure>", lambda e: self.page_canvas.itemconfigure(self._page_win, width=e.width))
            self.bind_all("<MouseWheel>", self._on_wheel)
            nav = ttk.Frame(self); nav.pack(fill="x", padx=12, pady=(0, 6))
            self.back_btn = ttk.Button(nav, text=self.t("back"), command=self._go_back); self.back_btn.pack(side="left")
            self.next_btn = ttk.Button(nav, text=self.t("next"), command=self._on_next); self.next_btn.pack(side="right")
            ttk.Label(self, text=self.t("log_label")).pack(fill="x", padx=12)
            # Round 36 (user order 2027-01-02): the
            # log area is 18 lines tall and grows
            # when the window is enlarged.
            self.log = tk.Text(self, height=18, wrap="word", state="disabled"); self.log.pack(fill="both", expand=True, padx=12, pady=(0, 10))

        def _on_wheel(self, event):
            # The log scrolls itself; the page must not move
            # while the user reads back through the log.
            w = event.widget
            while w is not None:
                if str(w) == str(self.log):
                    return
                if isinstance(w, tk.Toplevel):
                    # Round 27: the pointer is over a
                    # dialog (a modal _show_dialog
                    # Toplevel or the progress window);
                    # bind_all delivers the wheel regardless
                    # of the grab, and the page behind the
                    # dialog must not scroll under it.
                    return
                w = getattr(w, "master", None)
            # Precision wheels and touchpads report deltas
            # smaller than one notch; accumulate the fraction
            # instead of truncating it to zero.
            self._wheel_acc = getattr(self, "_wheel_acc", 0.0) \
                + (-event.delta / 120.0)
            units = int(self._wheel_acc)
            if units:
                self._wheel_acc -= units
                self.page_canvas.yview_scroll(units, "units")

        def _restore_scroll(self, key, frac):
            """Restore the page scroll after a shell rebuild.

            _show_page resets the view to the top, and an
            immediate yview_moveto lands before the new page's
            layout and scrollregion settle, so the restore is
            deferred (idle, then once more shortly after) and
            only applied while the captured page is still the
            one on screen."""
            _gen = getattr(self, "_page_gen", 0)
            _fired = [False]

            def _apply():
                # At most ONE application per restore: the
                # first firing (idle or the 80 ms timer,
                # whichever lands first) consumes the token,
                # so the second cannot override scrolling
                # the user did in between.
                if _fired[0]:
                    return
                _fired[0] = True
                try:
                    if self.page_key != key:
                        return
                    if getattr(self, "_page_gen", 0) != _gen:
                        return  # a fresh visit to the same page
                        # began after this restore was scheduled
                    self.page_canvas.yview_moveto(frac)
                except Exception:
                    pass
            try:
                self.after_idle(_apply)
            except Exception:
                pass
            try:
                self.after(80, _apply)
            except Exception:
                pass

        def _on_lang(self, _evt=None):
            for code, name in LANG_NAMES.items():
                if name == self.lang_var.get():
                    self.lang = code; break
            saved_log = ""
            try:
                saved_log = self.log.get("1.0", "end-1c")
            except Exception:
                pass
            self._save_lang(); key = self.page_key
            try:
                _sv = self.page_canvas.yview()[0]
            except Exception:
                _sv = 0.0
            self._build_shell(); self.title(self.t("app_title")); self._show_page(key, push=False); self._reopen_progress()
            self._restore_scroll(key, _sv)
            if saved_log:
                try:
                    self._log_append(saved_log)
                except Exception:
                    pass

        def _log_append(self, text):
            """Append text to the on-screen log and trim
            it to the newest 1000 lines over 1500. Round
            28: the widget is disabled (it is a display;
            an editable log let stray keystrokes rewrite
            the shown session record, and rebuilds then
            carried the edited text forward), so writes
            toggle the state here - the single insert
            path for the drain and both rebuild restores.
            """
            try:
                self.log.configure(state="normal")
                self.log.insert("end", text)
                count = int(
                    self.log.index("end-1c").split(".")[0])
                if count > 1500:
                    self.log.delete(
                        "1.0", f"{count - 1000}.0")
                self.log.see("end")
            finally:
                try:
                    self.log.configure(state="disabled")
                except Exception:
                    pass

        def logln(self, text):
            line = str(text)
            # Mirror every line in memory (capped) so a
            # failure can offer exactly the lines its step
            # produced, without re-reading files.
            hist = getattr(self, "_log_hist", None)
            if hist is None:
                self._log_hist = hist = []
                self._log_base = 0
            hist.append(line)
            if len(hist) > 5000:
                drop = len(hist) - 5000
                del hist[:drop]
                self._log_base += drop
            # Round 37: the queue put is wrapped - a
            # full or broken queue must not make logln
            # raise into its callers. Several failure
            # paths log first and release state second
            # (the _spawn thread-start fallback is the
            # proven one: a raise here skipped both
            # the verdict and the guard release). The
            # line is already mirrored in _log_hist
            # above, so dropping it loses nothing.
            try:
                self.log_queue.put(line)
            except Exception:
                try:
                    print(f"log queue put failed: {line}",
                          file=sys.stderr)
                except Exception:
                    pass

        def _note_log_save_failed(self):
            """Say once, on screen, that the session log file is
            not being written; the on-screen log keeps working."""
            if getattr(self, "_log_failed_shown", False):
                return
            self._log_failed_shown = True
            try:
                self.logln(self.t("log_save_failed"))
            except Exception:
                pass

        def _dispatch_upd(self, kind, payload):
            if kind == "qhen_state":
                self.qhen_state = payload
                self._refresh_qhen_label()
            elif kind == "qhen":
                self._on_qhen_result(payload)
            elif kind == "self":
                self._on_selfupd_result(payload)
            elif kind == "chip":
                self._on_chip_result(payload)
            elif kind == "chip_retry":
                self._chip_retry_pending = False
                if not self._start_chip_detect():
                    if getattr(self, "_chip_start_failed", False):
                        self._chip_start_failed = False
                        self._chip_retry_pending = True
                    elif getattr(self, "_op", None) is not None:
                        self._chip_retry_pending = True
            elif kind == "wsl_verdict":
                self._on_wsl_verdict(payload)
            elif kind == "serve":
                self._on_serve_verdict(*payload)
            elif kind == "prog":
                self._on_progress_msg(payload)
            elif kind == "prog_close":
                self._progress_close(payload)
            elif kind == "prog_close_keep":
                self._progress_close(payload, keep_dismissal=True)
            elif kind == "pi_fetch":
                self._on_pi_fetch(*payload)
            elif kind == "pi_write_retry":
                self._retry_pi_write(payload)
            elif kind == "adb":
                self._on_adb_result(payload)
            elif kind == "proxy_stale":
                self._on_proxy_stale(payload)
            elif kind == "notify":
                self._show_notify(*payload)
            elif kind == "refresh_steps":
                self._refresh_steps()
            elif kind == "distro_set":
                # Generation binding: the payload is
                # (canonical value, raw field content the
                # producer started from). Apply only when
                # the field still holds that starting value;
                # a name the user typed meanwhile wins and
                # the stale result is dropped (logged).
                _new_val, _start_val = payload \
                    if isinstance(payload, tuple) else (payload, None)
                try:
                    if _start_val is not None \
                            and self.distro_var.get() != _start_val:
                        self.logln(
                            "distro result dropped: the field "
                            f"changed during the check "
                            f"({self.distro_var.get()!r})")
                    else:
                        self._distro_prog_set = True
                        try:
                            self.distro_var.set(_new_val)
                        finally:
                            self._distro_prog_set = False
                except Exception:
                    pass
            elif kind == "wsl_old_guide":
                # Freshness binding (the distro_set pattern):
                # the guide names the distro that was in the
                # field when the check STARTED; if the user
                # has edited the field since, the guide is
                # for a selection that is no longer current
                # and is dropped, not shown. The payload also
                # carries the PICKED distro: the sibling
                # distro_set dispatch runs first and rewrites
                # the field to the picked name, so the field
                # holding the picked value is this check's
                # own result, not a user edit.
                _guide_raw, _guide_picked = payload[:2] \
                    if isinstance(payload, tuple) else (payload, None)
                _guide_token = payload[2] \
                    if isinstance(payload, tuple) \
                    and len(payload) > 2 else None
                if _guide_token is not None:
                    # Round 18: operation-token binding,
                    # mirroring _on_wsl_verdict's round-17
                    # discipline exactly - when a DIFFERENT
                    # operation now holds the guard, the
                    # guide is dropped with a log line
                    # instead of being shown in the new
                    # operation's context.
                    _held = getattr(self, "_op", None)
                    if _held is not None \
                            and _held[1] != _guide_token:
                        self.logln(
                            "wsl_old_guide dropped: another "
                            "operation started after this "
                            f"check (token {_guide_token} "
                            f"!= {_held[1]})")
                        return
                _guide_cur = self.distro_var.get()
                if _guide_raw is not None \
                        and _guide_cur != _guide_raw \
                        and _guide_cur != _guide_picked:
                    self.logln(
                        "wsl_old_guide dropped: the distro "
                        "field changed during the check "
                        f"({_guide_cur!r})")
                else:
                    self._show_dialog(
                        self.t("p_title"),
                        self.t("run_ok") + "\n"
                        + self.t("wsl_old_guide"))

        def _drain_log(self, final=False):
            backlog = False
            # Round 22: save/restore discipline - a nested
            # invocation (the timer firing inside a modal's
            # nested event loop) must not clear the outer
            # frame's FIFO guard, and must not reschedule
            # (the outermost frame owns the drain chain).
            _prev_sync = getattr(self, "_sync_upd_active", False)
            _prev_drain = getattr(self, "_drain_log_active", False)
            self._drain_log_active = True
            try:
                lines = []
                while len(lines) < 300:
                    try:
                        lines.append(self.log_queue.get_nowait())
                    except queue.Empty:
                        break
                if lines:
                    if not self.log_queue.empty():
                        backlog = True
                    text = "".join(ln + "\n" for ln in lines)
                    # Cap the on-screen log: a long session
                    # (apt or a GSI build prints thousands of
                    # lines) must not grow it without bound
                    # (the cap lives in _log_append).
                    self._log_append(text)
                    if self.log_file is not None:
                        try:
                            with open(self.log_file, "a",
                                      encoding="utf-8") as fh:
                                fh.write(text)
                        except Exception:
                            self.log_file = None
                            self._note_log_save_failed()
            except Exception:
                pass
            try:
                self._sync_upd_active = True
                handled = 0
                while handled < 300:
                    kind, payload = self.upd_queue.get_nowait()
                    handled += 1
                    if final:
                        # Closing: queued results are dropped,
                        # never shown - a result dialog (or the
                        # Pi write confirmation) must not open
                        # while the window is going away.
                        continue
                    try:
                        self._dispatch_upd(kind, payload)
                    except Exception as exc:  # noqa: BLE001
                        # One bad result must not silently
                        # swallow itself: log it and keep
                        # draining the rest of the queue.
                        self.logln(f"ERROR: result {kind}: {exc}")
                if not self.upd_queue.empty():
                    backlog = True
            except queue.Empty:
                pass
            except Exception:
                pass
            finally:
                try:
                    self._sync_op_buttons()
                except Exception:
                    pass
                self._sync_upd_active = _prev_sync
                self._drain_log_active = _prev_drain
                if not final and not _prev_drain:
                    self.after(10 if backlog else 150,
                               self._drain_log)

        # ---- auto update: background checks + status labels ----
        def _start_qhen_check(self, manual=False):
            if manual and getattr(self, "_op", None) is not None:
                # A manual recheck starts a background check
                # whose progress posts are owner=None: started
                # mid-operation, they can capture the progress
                # slot by spec before the running operation's
                # first post and suppress its progress. Refuse
                # like the other guarded entry points.
                # Round 18: the refusal is delivered
                # VISIBLY, mirroring _fail_or_busy's
                # operation-held branch (log line plus the
                # busy dialog) - the closest sibling pattern
                # for a non-operation starter, which has no
                # help key or failure mark of its own; a
                # manual click must never be log-only.
                self.logln(self.t("op_busy"))
                self._show_dialog(self.t("app_title"),
                                  self.t("op_busy"),
                                  close_progress=False)
                return
            # The manual flag is assigned BEFORE the busy
            # return (the round-9 behaviour): a recheck click
            # during an in-flight check makes THAT check's
            # completion behave as manual.
            self._qhen_manual = bool(manual)
            if self.qhen_busy:
                return
            self.qhen_busy = True
            self.qhen_state = "checking"
            self._refresh_qhen_label()
            # Round 21: indeterminate progress from the
            # start (owner=None background discipline), so
            # the silent phases - the local re-hash, a
            # download without Content-Length, the WSL
            # install-verification capture - are covered
            # until _on_qhen_result closes it.
            try:
                self._progress_post(
                    ("qhen_title", {}), 0, True, owner=None)
            except Exception as exc:  # noqa: BLE001
                # Round 28: the initial post sits after
                # the busy flag is set and before the
                # worker starts; a raise here would
                # wedge the check for the session (busy
                # set, no thread, no result). Log and
                # continue - the worker still runs and
                # its result clears the flag.
                try:
                    self.logln(
                        "ERROR: qhen initial progress "
                        f"post failed: {exc}")
                except Exception:
                    pass
            distro = self._distro()
            distro_raw = self.distro_var.get()
            def worker():
                # Round 22 heartbeat (owner=None background
                # discipline, the round-21 specs): the
                # one-shot posts leave the dialog frozen
                # during the 120 s checksum read, the 75 s
                # WSL install-verification capture and a
                # chunked download whose callback posts are
                # dropped when the total is falsy. Stopped/
                # joined before the result is posted below.
                _ck_pct = [0.0]
                # Round 24 (D10): per-cell lock - the
                # heartbeat, the download callback and
                # on_phase all do read-max-write on this
                # cell from different threads; the update
                # must be atomic or the posted percentage
                # can regress.
                _ck_lock = threading.Lock()
                _ck_stop = threading.Event()

                def _ck_hb():
                    while not _ck_stop.wait(15):
                        with _ck_lock:
                            _ck_pct[0] = max(
                                _ck_pct[0],
                                min(95.0, _ck_pct[0] + 1.0))
                        self._progress_post(
                            ("qhen_title", {}), _ck_pct[0],
                            True, owner=None)

                _ck_thread = threading.Thread(
                    target=_ck_hb, daemon=True)
                try:
                    _ck_thread.start()
                except Exception as exc:  # noqa: BLE001
                    self.logln(
                        f"ERROR: heartbeat start failed: {exc}")
                    _ck_stop.set()
                    _ck_thread = None

                def _ck_done():
                    _ck_stop.set()
                    if _ck_thread is not None:
                        _ck_thread.join(timeout=3)

                def cb(done, total):
                    if total:
                        # Round 23: the download callback
                        # advances the SHARED check cell
                        # (the _fetch_pct pattern), so the
                        # heartbeat can never post a lower
                        # value than a real post.
                        with _ck_lock:
                            _ck_pct[0] = max(
                                _ck_pct[0], done * 100.0 / total)
                        self._progress_post(
                            ("qhen_title", {}),
                            _ck_pct[0], False,
                            owner=None)
                def _ck_phase():
                    # Round 23: on_phase advances the
                    # shared cell too (it posts 50 only
                    # as a floor, never a regression).
                    with _ck_lock:
                        _ck_pct[0] = max(_ck_pct[0], 50.0)
                    self._progress_post(
                        ("qhen_title", {}), _ck_pct[0], True,
                        owner=None)
                _ck_posted = [False]
                # Round 25 (A6): the posted flag is set
                # BEFORE put - CPython's unbounded
                # Queue.put has no raise point after its
                # internal append/notify, so flag-before-
                # put plus a fallback-on-raise covers
                # every reachable path exactly once.
                def _ck_post(_payload, _fallback):
                    if _ck_posted[0]:
                        return
                    _ck_posted[0] = True
                    try:
                        self.upd_queue.put(("qhen", _payload))
                    except Exception:
                        try:
                            self.upd_queue.put(
                                ("qhen", _fallback))
                        except Exception:
                            # Round 31: direct release -
                            # the handler that clears the
                            # busy flag will never run.
                            # Round 33: the release now
                            # mirrors the handler's full
                            # state set (the thread-start
                            # fallback's set): busy flag,
                            # manual flag, terminal state
                            # and the progress close.
                            # Round 35: the label refresh
                            # is part of the set too -
                            # no periodic refresh exists
                            # to re-render the label
                            # later, and the refresh
                            # helper is internally
                            # guarded (the thread-start
                            # fallback calls it from a
                            # worker thread the same way).
                            try:
                                self.qhen_busy = False
                            except Exception:
                                pass
                            try:
                                self._qhen_manual = False
                            except Exception:
                                pass
                            try:
                                self.qhen_state = "done"
                            except Exception:
                                pass
                            # Round 36: the result-state
                            # pair is part of the set too -
                            # the fallback payload this
                            # release stands in for is the
                            # failed/empty-sha result, whose
                            # handler application sets
                            # checked and clears the sha;
                            # without them a previously
                            # successful check's sha stayed
                            # beside the terminal state and
                            # the label kept rendering the
                            # stale "ready" text.
                            try:
                                self.qhen_checked = True
                            except Exception:
                                pass
                            try:
                                self.qhen_sha = ""
                            except Exception:
                                pass
                            try:
                                self._progress_done(
                                    ("qhen_title", {}))
                            except Exception:
                                pass
                            try:
                                self._refresh_qhen_label()
                            except Exception:
                                pass
                            try:
                                self.logln(
                                    "ERROR: qhen result "
                                    "delivery failed")
                            except Exception:
                                pass
                # Round 24 (D8): any exception in the
                # unguarded tail (the WSL capture tail,
                # dict(res), the heartbeat stop/join) must
                # still deliver a result exactly once -
                # the failed shape the thread-start path
                # posts - and the heartbeat stop/join runs
                # in a finally, or the busy flag wedges.
                try:
                    res = qhen_update_sync(
                        on_state=lambda s: self.upd_queue.put(("qhen_state", s)),
                        on_progress=cb,
                        on_phase=_ck_phase)
                    if IS_WIN:
                        # Round 21: phase update before the
                        # 75 s WSL install-verification capture.
                        with _ck_lock:
                            _ck_pct[0] = max(_ck_pct[0], 95.0)
                        self._progress_post(
                            ("qhen_title", {}), _ck_pct[0], True,
                            owner=None)
                        # The tools run the WSL-side install, not
                        # the Windows-side download: when WSL has
                        # its own install marker, the status must
                        # describe that install, or it can claim
                        # "ready" for bits nothing ever runs (and
                        # "none" while WSL is fully set up).
                        try:
                            _rc, _out, _err = run_capture(
                                ["wsl.exe",
                                 *wsl_distro_segment(distro),
                                 "--exec", "bash", "-c",
                                 "sha=$(cat ~/.qhen-release/"
                                 "installed.sha256 2>/dev/null); "
                                 "ok=1; "
                                 "[ -d \"$HOME/Q-HEN/build\" ] || ok=0; "
                                 "for f in "
                                 "host/qhen_serve/qhen_serve "
                                 "host/qhen_ota_build/qhen_ota_build "
                                 "host/qhen_validate/qhen_validate "
                                 "android/qhen_unlock/qhen_unlock "
                                 "android/qhen_pup_decrypt/"
                                 "qhen_pup_decrypt "
                                 "android/qhen_init "
                                 "android/qhen_unlock_init; do "
                                 "[ -x \"$HOME/Q-HEN/$f\" ] || ok=0; "
                                 "done; "
                                 "timeout 60 \"$HOME/Q-HEN/host/qhen_serve/"
                                 "qhen_serve\" --help >/dev/null "
                                 "2>&1 || ok=0; "
                                 "if [ -n \"$sha\" ] && "
                                 "[ $ok = 1 ]; then "
                                 "printf %s \"$sha\"; fi"],
                                timeout=75,
                                creationflags=0x08000000)
                            _wsl_sha = parse_sha256_text(_out or "")
                            if _wsl_sha:
                                res = dict(res)
                                res["win_sha"] = res.get("sha")
                                res["sha"] = _wsl_sha
                                if res.get("state") == "failed":
                                    # WSL holds a verified install
                                    # (the same test the ensure
                                    # step trusts: every payload
                                    # present and qhen_serve
                                    # runnable), so the install status
                                    # is "ready"; only the freshness
                                    # check failed, and that is
                                    # logged as its own line.
                                    res["state"] = "ready"
                                    res["win_check_failed"] = True
                        except Exception:
                            pass
                    res = dict(res)
                    res["distro"] = distro
                    res["distro_raw"] = distro_raw
                    _ck_done()
                    _ck_post(res, {"state": "failed",
                                   "sha": "",
                                   "distro": distro,
                                   "distro_raw": distro_raw})
                except Exception:  # noqa: BLE001
                    if not _ck_posted[0]:
                        _ck_post({"state": "failed",
                                  "sha": "",
                                  "distro": distro,
                                  "distro_raw": distro_raw},
                                 {"state": "failed",
                                  "sha": "",
                                  "distro": distro,
                                  "distro_raw": distro_raw})
                finally:
                    _ck_done()
            try:
                threading.Thread(target=worker, daemon=True).start()
            except Exception as exc:  # noqa: BLE001
                self.logln(f"ERROR: {exc}")
                if manual:
                    # Round 17: a thread-start failure on a
                    # MANUAL recheck is delivered as a failed
                    # result through the queue - the same
                    # kind the worker posts, mirroring how
                    # the chip / Pi-fetch starters post a
                    # failed result on start failure - so
                    # the click gets the failure dialog
                    # (_on_qhen_result clears the busy and
                    # manual flags and refreshes the label).
                    # The automatic path keeps the
                    # label-refresh-only behaviour below.
                    # Round 26 (B5): wrapped start-failure
                    # delivery (UI thread) - on failure,
                    # clear the busy flag directly and
                    # close the check's progress directly,
                    # as _on_qhen_result would, and log
                    # ERROR.
                    try:
                        self.upd_queue.put(
                            ("qhen", {"state": "failed",
                                      "sha": "",
                                      "distro": distro,
                                      "distro_raw": distro_raw}))
                    except Exception as _pexc:  # noqa: BLE001
                        self.qhen_busy = False
                        self._qhen_manual = False
                        self.qhen_state = "done"
                        # Round 36: mirror the handler's
                        # result-state pair for the failed
                        # payload posted above (see the
                        # _ck_post direct release).
                        self.qhen_checked = True
                        self.qhen_sha = ""
                        try:
                            self._progress_done(
                                ("qhen_title", {}))
                        except Exception:
                            pass
                        try:
                            self._refresh_qhen_label()
                        except Exception:
                            pass
                        try:
                            self.logln(
                                "ERROR: qhen start-failure "
                                f"delivery failed: {_pexc}")
                        except Exception:
                            pass
                else:
                    self.qhen_busy = False
                    self._qhen_manual = False
                    self.qhen_state = "done"
                    # Round 36: same result-state pair
                    # as the handler's application of a
                    # failed result (see _ck_post).
                    self.qhen_checked = True
                    self.qhen_sha = ""
                    self._progress_done(("qhen_title", {}))
                    self._refresh_qhen_label()

        def _start_selfupd_check(self, manual=False):
            if manual and getattr(self, "_op", None) is not None:
                # See _start_qhen_check: a manual recheck's
                # owner=None progress posts must not capture
                # a running operation's progress slot.
                # Round 18: visible delivery, same pattern
                # as _start_qhen_check above.
                self.logln(self.t("op_busy"))
                self._show_dialog(self.t("app_title"),
                                  self.t("op_busy"),
                                  close_progress=False)
                return
            # See _start_qhen_check: the manual flag is
            # assigned BEFORE the busy return.
            self._selfupd_manual = bool(manual)
            if self.selfupd_busy:
                return
            self.selfupd_busy = True
            self.selfupd_state = "checking"
            self._refresh_selfupd_label()
            # Round 21: indeterminate progress from the
            # start (owner=None background discipline),
            # covering the silent hash/PE tails and any
            # Content-Length-less download until
            # _on_selfupd_result closes it.
            try:
                self._progress_post(
                    ("selfupd_title", {}), 0, True,
                    owner=None)
            except Exception as exc:  # noqa: BLE001
                # Round 28: as in _start_qhen_check
                # above - log and continue into the
                # worker instead of wedging the busy
                # flag with no thread started.
                try:
                    self.logln(
                        "ERROR: self-update initial "
                        f"progress post failed: {exc}")
                except Exception:
                    pass
            def worker():
                # Round 22 heartbeat (owner=None background
                # discipline, the round-21 specs): see
                # _start_qhen_check - the silent checksum
                # read and any Content-Length-less download
                # must not freeze the dialog. Stopped/joined
                # before the result is posted below.
                _su_pct = [0.0]
                # Round 24 (D10): per-cell lock, as in
                # _start_qhen_check above.
                _su_lock = threading.Lock()
                _su_stop = threading.Event()

                def _su_hb():
                    while not _su_stop.wait(15):
                        with _su_lock:
                            _su_pct[0] = max(
                                _su_pct[0],
                                min(95.0, _su_pct[0] + 1.0))
                        self._progress_post(
                            ("selfupd_title", {}), _su_pct[0],
                            True, owner=None)

                _su_thread = threading.Thread(
                    target=_su_hb, daemon=True)
                try:
                    _su_thread.start()
                except Exception as exc:  # noqa: BLE001
                    self.logln(
                        f"ERROR: heartbeat start failed: {exc}")
                    _su_stop.set()
                    _su_thread = None

                def _su_done():
                    _su_stop.set()
                    if _su_thread is not None:
                        _su_thread.join(timeout=3)

                def cb(done, total):
                    if total:
                        # Round 23: shared cell, as in
                        # _start_qhen_check above.
                        with _su_lock:
                            _su_pct[0] = max(
                                _su_pct[0], done * 100.0 / total)
                        self._progress_post(
                            ("selfupd_title", {}),
                            _su_pct[0], False,
                            owner=None)
                def _su_phase():
                    with _su_lock:
                        _su_pct[0] = max(_su_pct[0], 95.0)
                    self._progress_post(
                        ("selfupd_title", {}), _su_pct[0],
                        True, owner=None)
                _su_posted = [False]
                # Round 25 (A6): the posted flag is set
                # BEFORE put - CPython's unbounded
                # Queue.put has no raise point after its
                # internal append/notify, so flag-before-
                # put plus a fallback-on-raise covers
                # every reachable path exactly once.
                def _su_post(_payload, _fallback):
                    if _su_posted[0]:
                        return
                    _su_posted[0] = True
                    try:
                        self.upd_queue.put(("self", _payload))
                    except Exception:
                        try:
                            self.upd_queue.put(
                                ("self", _fallback))
                        except Exception:
                            # Round 31: direct release -
                            # the handler that clears the
                            # busy flag will never run.
                            # Round 33: full state set, as
                            # in the qhen fallback (state
                            # and tag from the fallback
                            # payload - the failed shape).
                            try:
                                self.selfupd_busy = False
                            except Exception:
                                pass
                            try:
                                self.selfupd_state = (
                                    _fallback.get("state")
                                    or "failed")
                            except Exception:
                                pass
                            try:
                                self.selfupd_tag = (
                                    _fallback.get("tag")
                                    or "")
                            except Exception:
                                pass
                            try:
                                self._selfupd_manual = False
                            except Exception:
                                pass
                            try:
                                self._progress_done(
                                    ("selfupd_title", {}))
                            except Exception:
                                pass
                            try:
                                self._refresh_selfupd_label()
                            except Exception:
                                pass
                            try:
                                self.logln(
                                    "ERROR: self-update result "
                                    "delivery failed")
                            except Exception:
                                pass
                # Round 24 (D8): same finally safety net
                # as _start_qhen_check - a failed-result
                # post (the thread-start failure shape)
                # exactly once, heartbeat stop/join in a
                # finally.
                try:
                    _su_res = selfupd_check_sync(
                        on_progress=cb,
                        on_phase=_su_phase)
                    _su_done()
                    _su_post(_su_res, {"state": "failed",
                                        "tag": ""})
                except Exception:  # noqa: BLE001
                    if not _su_posted[0]:
                        _su_post({"state": "failed", "tag": ""},
                                 {"state": "failed", "tag": ""})
                finally:
                    _su_done()
            try:
                threading.Thread(target=worker, daemon=True).start()
            except Exception as exc:  # noqa: BLE001
                self.logln(f"ERROR: {exc}")
                if manual:
                    # Round 17: see _start_qhen_check - a
                    # MANUAL recheck's start failure is
                    # delivered as a failed result through
                    # the queue so the click gets the failure
                    # dialog; the automatic path keeps the
                    # label-refresh-only behaviour below.
                    # Round 26 (B5): wrapped start-failure
                    # delivery (UI thread) - on failure,
                    # clear the busy flag directly and
                    # close the check's progress directly,
                    # as _on_selfupd_result would, and log
                    # ERROR.
                    try:
                        self.upd_queue.put(
                            ("self", {"state": "failed",
                                      "tag": ""}))
                    except Exception as _pexc:  # noqa: BLE001
                        self.selfupd_busy = False
                        self._selfupd_manual = False
                        self.selfupd_state = "failed"
                        try:
                            self._progress_done(
                                ("selfupd_title", {}))
                        except Exception:
                            pass
                        try:
                            self._refresh_selfupd_label()
                        except Exception:
                            pass
                        try:
                            self.logln(
                                "ERROR: selfupd start-failure "
                                f"delivery failed: {_pexc}")
                        except Exception:
                            pass
                else:
                    self.selfupd_busy = False
                    self._selfupd_manual = False
                    self.selfupd_state = "failed"
                    self._progress_done(("selfupd_title", {}))
                    self._refresh_selfupd_label()

        def _on_qhen_result(self, res):
            # Round 33: the entry close is wrapped -
            # a queue-put failure here must not skip
            # the state release and verdict below.
            try:
                self._progress_done(("qhen_title", {}))
            except Exception as exc:  # noqa: BLE001
                try:
                    self.logln(
                        "ERROR: qhen result progress close "
                        f"failed: {exc}")
                except Exception:  # noqa: BLE001
                    pass
            self.qhen_busy = False
            # Round 19: operation-bound like the round-18
            # serve/chip handlers - while another operation
            # holds the guard, this result's decision log
            # lines must not land in that operation's
            # failure-log slice and its result dialog must
            # not open over it. Status/state updates below
            # still apply; only log lines and the dialog
            # are suppressed.
            _r19_op = getattr(self, "_op", None) is not None
            _checked_distro = res.get("distro")
            _checked_raw = res.get("distro_raw")
            if _checked_distro is not None:
                try:
                    _now_distro = self._distro()
                    _now_raw = self.distro_var.get()
                except Exception:
                    _now_distro = None
                    _now_raw = None
                # Round 15 freshness (the wsl_old_guide
                # pattern): _distro()'s answer for an
                # UNCHANGED field changes once a sibling WSL
                # check populates _distro_cache and
                # canonicalises the field, so accept when the
                # current _distro() equals the captured
                # canonical value, OR the field still holds
                # the captured raw value, OR the field holds
                # the captured canonical value; drop only when
                # none of the three matches.
                if _now_distro != _checked_distro \
                        and _now_raw != _checked_raw \
                        and _now_raw != _checked_distro:
                    # The user edited the distro field
                    # during the (long) check: this result
                    # describes another distro. Mark the
                    # status unchecked, clear the sha, and
                    # show no result dialog.
                    self.qhen_checked = False
                    self.qhen_sha = ""
                    self.qhen_state = "done"
                    self._qhen_manual = False
                    if not _r19_op:
                        self.logln(
                            "Q-HEN check result dropped: distro "
                            f"changed ({_checked_distro!r} -> "
                            f"{_now_distro!r})")
                    self._refresh_qhen_label()
                    return
            self.qhen_checked = True
            self.qhen_state = "done"
            if res.get("state") == "failed" and not res.get("sha"):
                # The check failed AND the archive on disk did not
                # verify: never keep showing it as installed.
                self.qhen_sha = ""
            elif res.get("sha"):
                self.qhen_sha = res["sha"]
            if not _r19_op:
                if res.get("state") in ("ready", "updated"):
                    self.logln(self.t("qhen_ready", s=self.qhen_sha[:8]))
                else:
                    self.logln(self.t("qhen_failed"))
                if res.get("win_check_failed"):
                    self.logln(self.t("qhen_failed"))
                if res.get("state") == "updated" \
                        and res.get("win_sha") and res.get("sha") \
                        and res["win_sha"] != res["sha"]:
                    # The freshness check downloaded a newer
                    # archive, but the install the tools run
                    # (inside WSL) is still the previous release
                    # until the ensure step of a flow step runs.
                    self.logln(self.t("qhen_wsl_older"))
            self._refresh_qhen_label()
            manual = getattr(self, "_qhen_manual", False)
            self._qhen_manual = False
            if not _r19_op and (manual or res.get("state") in ("updated", "failed")):
                self._show_dialog(self.t("qhen_title"),
                                  self._qhen_status_text())

        def _on_selfupd_result(self, res):
            # Round 33: the entry close is wrapped -
            # a queue-put failure here must not skip
            # the state release and verdict below.
            try:
                self._progress_done(("selfupd_title", {}))
            except Exception as exc:  # noqa: BLE001
                try:
                    self.logln(
                        "ERROR: selfupd result progress close "
                        f"failed: {exc}")
                except Exception:  # noqa: BLE001
                    pass
            self.selfupd_busy = False
            self.selfupd_state = res.get("state") or "failed"
            self.selfupd_tag = res.get("tag") or ""
            # Round 19: operation-bound (see _on_qhen_result).
            _r19_op = getattr(self, "_op", None) is not None
            if not _r19_op:
                if self.selfupd_state == "latest":
                    self.logln(self.t("selfupd_latest", b=BUILD))
                elif self.selfupd_state == "ready":
                    self.logln(self.t("selfupd_ready", v=self.selfupd_tag))
                else:
                    self.logln(self.t("selfupd_failed"))
            self._refresh_selfupd_label()
            manual = getattr(self, "_selfupd_manual", False)
            self._selfupd_manual = False
            if not _r19_op and (manual or self.selfupd_state != "latest"):
                self._show_dialog(self.t("selfupd_title"),
                                  self._selfupd_status_text())

        def _qhen_status_text(self):
            if self.qhen_state in ("checking", "updating"):
                return self.t("qhen_" + self.qhen_state)
            if self.qhen_sha and not getattr(
                    self, "qhen_checked", False):
                # The label would be reading the Windows-side
                # marker, which describes the freshness-check
                # copy, not the WSL install the tools run.
                return self.t("qhen_unchecked")
            if self.qhen_sha:
                return self.t("qhen_ready", s=self.qhen_sha[:8])
            if self.qhen_state == "done":
                return self.t("qhen_failed")
            return self.t("qhen_none")

        def _selfupd_status_text(self):
            if (SELFUPD_DIR / SELFUPD_FAILED_NAME).exists():
                return self.t("selfupd_apply_failed")
            if self.selfupd_state == "checking":
                return self.t("selfupd_checking")
            if self.selfupd_state == "latest":
                return self.t("selfupd_latest", b=BUILD)
            if self.selfupd_state == "ready":
                return self.t("selfupd_ready", v=self.selfupd_tag)
            return self.t("selfupd_failed")

        def _refresh_qhen_label(self):
            lbl = getattr(self, "qhen_result", None)
            try:
                if lbl is not None and lbl.winfo_exists():
                    lbl.config(text=self._qhen_status_text())
            except Exception:
                pass

        def _refresh_selfupd_label(self):
            lbl = getattr(self, "selfupd_result", None)
            try:
                if lbl is not None and lbl.winfo_exists():
                    lbl.config(text=self._selfupd_status_text())
            except Exception:
                pass

        # ---- centered dialogs ----
        def _center_on_app(self, win):
            """Place a dialog window at the center of the main window."""
            try:
                win.update_idletasks()
                mw, mh = self.winfo_width(), self.winfo_height()
                if mw <= 1 or mh <= 1:
                    mw, mh = 880, 720
                    mx = (self.winfo_screenwidth() - mw) // 2
                    my = (self.winfo_screenheight() - mh) // 2
                else:
                    mx, my = self.winfo_rootx(), self.winfo_rooty()
                ww, wh = win.winfo_reqwidth(), win.winfo_reqheight()
                x = max(0, mx + (mw - ww) // 2)
                y = max(0, my + (mh - wh) // 2)
                win.geometry(f"+{x}+{y}")
            except Exception:
                pass

        def _prog_owner_key(self, spec, token=None):
            """Hashable owner key for a progress dialog: the
            operation token captured when the progress was
            POSTED when there is one, else the spec's key-name
            string only - the spec itself carries a kwargs
            dict and must never enter a set key."""
            if token is not None:
                return ("op", token)
            return ("spec", spec[0] if isinstance(spec, tuple)
                    else spec)

        def _progress_post(self, spec, pct, estimate=False,
                           owner="__current__"):
            """Post progress. `spec` is a plain title string or a
            (key, kwargs) pair rendered with the CURRENT language
            when the message is displayed, so a language switch
            mid-operation never leaves a stale-language title.
            The CURRENT operation token is captured here, at
            post time, and travels with the payload: the owner
            key is computed from it on display, so a tokenless
            (background-check) post can never bind a dialog to
            a spec tuple containing an unhashable dict. A
            caller outside any operation passes owner=None
            explicitly: its posts then always key as
            ("spec", <key name>) and can never capture (steal)
            whatever operation token happens to be current at
            post time."""
            if owner == "__current__":
                _cur = getattr(self, "_op", None)
                _tok = _cur[1] if _cur is not None else None
            else:
                _tok = owner
            # Round 36: a progress post never raises,
            # for the same reason as the round-34
            # closes - the heartbeat threads call this
            # in their 15-second liveness loop, and a
            # queue-put failure there killed the
            # thread silently (no app-log line; the
            # operation was left with no liveness
            # signal until its watchdog or verdict).
            # The failure is logged (logln never
            # raises); call-site wraps from earlier
            # rounds stay as a second layer.
            try:
                self.upd_queue.put(
                    ("prog", (spec, pct, estimate, _tok)))
            except Exception as exc:  # noqa: BLE001
                try:
                    self.logln(
                        "ERROR: progress post "
                        f"failed: {exc}")
                except Exception:  # noqa: BLE001
                    pass

        def _progress_done(self, spec=None):
            # Round 34: a progress close never raises.
            # Rounds 28-33 wrapped the pre-verdict call
            # sites one by one as audits found them;
            # the class is closed here, at the
            # primitive - a close is never load-bearing,
            # and its failure must not skip the verdict
            # that follows it. The failure is logged
            # (logln never raises). Call-site wraps
            # from earlier rounds stay as a second
            # layer.
            try:
                self.upd_queue.put(("prog_close", spec))
            except Exception as exc:  # noqa: BLE001
                try:
                    self.logln(
                        "ERROR: progress close post "
                        f"failed: {exc}")
                except Exception:  # noqa: BLE001
                    pass

        def _progress_done_keep(self, spec=None):
            """Round 22: a phase-boundary close that does
            NOT discard the user's dismissal for the
            still-running operation's owner (see
            _progress_close's keep_dismissal).

            Round 34: never raises, like _progress_done."""
            try:
                self.upd_queue.put(("prog_close_keep", spec))
            except Exception as exc:  # noqa: BLE001
                try:
                    self.logln(
                        "ERROR: progress close (keep) "
                        f"post failed: {exc}")
                except Exception:  # noqa: BLE001
                    pass

        def _reopen_progress(self):
            last = getattr(self, "_prog_last", None)
            if last is not None \
                    and getattr(self, "_prog_spec", None) is not None:
                _key = getattr(self, "_prog_spec_key", None)
                if isinstance(_key, tuple) and _key[0] == "op":
                    # Op-owned spec: replay only while that
                    # operation is still running. A finished
                    # operation's window must not resurrect
                    # after a rebuild; clear the stale spec
                    # state instead.
                    _cur = getattr(self, "_op", None)
                    if _cur is None or _cur[1] != _key[1]:
                        self._prog_last = None
                        self._prog_spec = None
                        self._prog_spec_key = None
                        return
                try:
                    self._on_progress_msg(last)
                except Exception:
                    pass

        def _on_progress_msg(self, payload):
            if len(payload) == 4:
                spec, pct, estimate, _tok = payload
            else:
                spec, pct, estimate = payload
                _tok = None
            title = (self.t(spec[0], **spec[1])
                     if isinstance(spec, tuple) else spec)
            try:
                win = getattr(self, "_prog_win", None)
                if (win is None or not win.winfo_exists()) \
                        and getattr(self, "_prog_spec", None) is not None \
                        and getattr(self, "_prog_spec", None) != spec:
                    # The dialog is gone (the user closed it,
                    # or a rebuild destroyed it) but its owner
                    # is still recorded: that owner owns
                    # nothing now, and keeping it would reject
                    # every other operation's progress until
                    # the original spec happens to post again.
                    self._prog_spec = None
                    self._prog_spec_key = None
                if getattr(self, "_prog_spec", None) is not None \
                        and getattr(self, "_prog_spec", None) != spec:
                    # Another operation owns the dialog. A
                    # rejected post must not touch _prog_last
                    # either: a later rebuild replays _prog_last,
                    # and would reopen the dialog under this
                    # spec, leaving the real owner unable to
                    # update or close it.
                    return
                self._prog_last = payload
                if getattr(self, "_prog_spec", None) != spec \
                        or getattr(self, "_prog_spec_key",
                                   None) is None:
                    # First post recorded for this spec: bind
                    # it to its owner - the token captured in
                    # the payload at post time when there is
                    # one, else the spec's key name only
                    # (background checks run tokenless).
                    self._prog_spec_key = self._prog_owner_key(
                        spec, _tok)
                _new_key = self._prog_owner_key(spec, _tok)
                if _tok is not None \
                        and getattr(self, "_prog_spec_key",
                                    None) is not None \
                        and isinstance(self._prog_spec_key, tuple) \
                        and self._prog_spec_key[0] == "op" \
                        and self._prog_spec_key != _new_key:
                    # Same spec, NEW operation token: rebind
                    # to the new owner. The old owner's
                    # dismissal must not suppress this
                    # operation's progress.
                    self._prog_spec_key = _new_key
                if self._prog_spec_key in getattr(
                        self, "_prog_dismissed", set()):
                    # The user closed THIS owner's progress
                    # dialog on purpose: keep the recorded
                    # state, but do not recreate the window
                    # behind their back on the next output
                    # line or heartbeat. Other owners (a new
                    # operation's new token) are unaffected.
                    return
                if win is None or not win.winfo_exists():
                    win = tk.Toplevel(self)
                    win.title(title)
                    win.resizable(False, False)
                    win.transient(self)
                    self._prog_pct = tk.StringVar(value="0%")
                    ttk.Label(win, textvariable=self._prog_pct).pack(
                        padx=16, pady=(12, 4))
                    self._prog_bar = ttk.Progressbar(
                        win, mode="determinate", maximum=100,
                        length=int(360 * self.ui_scale))
                    self._prog_bar.pack(padx=16, pady=(0, 12))
                    self._prog_win = win
                    self._prog_spec = spec
                    win.protocol(
                        "WM_DELETE_WINDOW",
                        lambda s=spec:
                        self._on_progress_user_close(s))
                    self._center_on_app(win)
                win.title(title)
                self._prog_bar["value"] = pct
                self._prog_pct.set(
                    f"{int(pct)}%"
                    + (self.t("prog_estimate") if estimate else ""))
            except Exception:
                pass

        def _on_progress_user_close(self, spec):
            """The user closed the progress dialog: remember
            the dismissal under this owner's key, so its
            remaining posts do not resurrect the window, and
            no other owner's posts are suppressed by it."""
            key = getattr(self, "_prog_spec_key", None)
            if key is None:
                key = self._prog_owner_key(spec)
            self._prog_dismissed.add(key)
            win = getattr(self, "_prog_win", None)
            self._prog_win = None
            try:
                if win is not None and win.winfo_exists():
                    win.destroy()
            except Exception:
                pass

        def _progress_close(self, spec=None, keep_dismissal=False):
            if keep_dismissal:
                # Round 22: close the window/spec state as
                # the normal close does, but restore every
                # dismissal entry it discards - a dismissal
                # during one phase of a multi-phase
                # operation (serve start) is honoured for
                # the REST of that operation. The operation's
                # terminal close uses the normal path and
                # discards as before; other operations'
                # owner keys are token-distinct, so keeping
                # this operation's entry cannot leak.
                _saved_dismissed = set(
                    getattr(self, "_prog_dismissed", set()))
                try:
                    self._progress_close_impl(spec)
                finally:
                    self._prog_dismissed = _saved_dismissed
                return
            self._progress_close_impl(spec)

        def _progress_close_impl(self, spec=None):
            def _sweep_op_dismissals25():
                # Round 25 (A9): sweep ("op", tok)
                # dismissal entries for operations that
                # are finished - an ("op", tok) dismissal
                # is consulted only by a post carrying
                # tok, and posts carrying a finished
                # operation's token cannot occur (workers
                # and heartbeats stop with the operation),
                # so those entries are a bounded leak.
                # Kept: the current record's owner token
                # (when op-owned) and the currently-held
                # operation's token. ("spec", ...) entries
                # are NOT swept: tokenless keys are reused
                # across check cycles.
                _keep25 = set()
                _key25 = getattr(self, "_prog_spec_key", None)
                if isinstance(_key25, tuple) \
                        and len(_key25) == 2 \
                        and _key25[0] == "op":
                    _keep25.add(_key25[1])
                _cur25 = getattr(self, "_op", None)
                if _cur25 is not None:
                    _keep25.add(_cur25[1])
                _dis25 = getattr(self, "_prog_dismissed", None)
                if _dis25:
                    for _ent25 in list(_dis25):
                        if isinstance(_ent25, tuple) \
                                and len(_ent25) == 2 \
                                and _ent25[0] == "op" \
                                and _ent25[1] not in _keep25:
                            _dis25.discard(_ent25)
            _win = getattr(self, "_prog_win", None)
            if _win is None or not _win.winfo_exists():
                if spec is not None \
                        and getattr(self, "_prog_spec", None) is not None \
                        and getattr(self, "_prog_spec", None) != spec:
                    # Another operation's record, not ours:
                    # leave it - its own close, or the
                    # stale-owner clearing in _on_progress_msg,
                    # handles it. But still discard THIS call's
                    # own dismissal entry: a tokenless
                    # background check whose window the user
                    # dismissed must not leak that dismissal
                    # into its next check cycle just because
                    # another operation's record was current
                    # when its close arrived.
                    # Round 24: discard the CALLER's own
                    # dismissal key - the key this call's
                    # spec owns as a tokenless poster
                    # (("spec", <key name>), the tokenless
                    # owner-key form) - NOT the current
                    # record owner's key: discarding the
                    # record owner's key would un-dismiss
                    # a different operation's dialog.
                    self._prog_dismissed.discard(
                        ("spec", spec[0]
                         if isinstance(spec, tuple) else spec))
                    _sweep_op_dismissals25()
                    return
                self._prog_last = None
                self._prog_win = None
                self._prog_spec = None
                if getattr(self, "_prog_spec_key", None) is not None:
                    self._prog_dismissed.discard(
                        self._prog_spec_key)
                self._prog_spec_key = None
                _sweep_op_dismissals25()
                return
            if spec is None or getattr(self, "_prog_spec", None) == spec:
                self._prog_last = None
            if spec is not None \
                    and getattr(self, "_prog_spec", None) != spec:
                # Owned by another operation: leave its
                # window, but discard THIS call's own
                # dismissal entry (see the no-window branch
                # above) so it cannot leak into a later cycle.
                # Round 24: discard the CALLER's own
                # dismissal key (see the no-window branch
                # above), not the current record owner's.
                self._prog_dismissed.discard(
                    ("spec", spec[0]
                     if isinstance(spec, tuple) else spec))
                _sweep_op_dismissals25()
                return
            try:
                win = getattr(self, "_prog_win", None)
                if win is not None and win.winfo_exists():
                    win.destroy()
                self._prog_spec = None
            except Exception:
                pass
            self._prog_win = None
            self._prog_spec = None
            if getattr(self, "_prog_spec_key", None) is not None:
                self._prog_dismissed.discard(self._prog_spec_key)
            self._prog_spec_key = None
            _sweep_op_dismissals25()

        def _ask_yesno(self, title, body):
            """messagebox.askyesno under the modal counter: a
            native modal still runs a nested event loop, so
            the DPI watcher must defer while one is open,
            exactly as for the app's own dialogs."""
            # Round 22: the round-21 FIFO pre-dispatch,
            # same as _show_dialog - earlier-posted worker
            # results dispatch before this modal opens, so
            # a destructive confirmation cannot overtake
            # them and leave them queued behind it.
            if not getattr(self, "_sync_upd_active", False) \
                    and getattr(self, "_drain_hold", 0) <= 0 \
                    and self._upd_pending():
                self._dispatch_pending_upd()
            self._modal_count = getattr(self, "_modal_count", 0) + 1
            try:
                return messagebox.askyesno(title, body)
            finally:
                self._modal_count -= 1
                if getattr(self, "_drain_hold", 0) <= 0:
                    self._drain_pending_dialogs()

        def _ask_openfilename(self, **kw):
            """filedialog.askopenfilename under the modal
            counter (see _ask_yesno)."""
            # Round 22: the round-21 FIFO pre-dispatch,
            # same as _show_dialog - earlier-posted worker
            # results dispatch before this modal opens, so
            # a destructive confirmation cannot overtake
            # them and leave them queued behind it.
            if not getattr(self, "_sync_upd_active", False) \
                    and getattr(self, "_drain_hold", 0) <= 0 \
                    and self._upd_pending():
                self._dispatch_pending_upd()
            self._modal_count = getattr(self, "_modal_count", 0) + 1
            try:
                return filedialog.askopenfilename(**kw)
            finally:
                self._modal_count -= 1
                self._drain_pending_dialogs()

        def _show_warning(self, title, body):
            """messagebox.showwarning under the modal counter
            (see _ask_yesno)."""
            # Round 22: the round-21 FIFO pre-dispatch,
            # same as _show_dialog - earlier-posted worker
            # results dispatch before this modal opens, so
            # a destructive confirmation cannot overtake
            # them and leave them queued behind it.
            if not getattr(self, "_sync_upd_active", False) \
                    and getattr(self, "_drain_hold", 0) <= 0 \
                    and self._upd_pending():
                self._dispatch_pending_upd()
            self._modal_count = getattr(self, "_modal_count", 0) + 1
            try:
                return messagebox.showwarning(title, body)
            finally:
                self._modal_count -= 1
                self._drain_pending_dialogs()

        def _dialog_queue(self):
            q = getattr(self, "_pending_dialogs", None)
            if q is None:
                q = self._pending_dialogs = []
            return q

        def _upd_pending(self):
            try:
                return not self.upd_queue.empty()
            except Exception:  # noqa: BLE001
                return False

        def _dispatch_pending_upd(self):
            """Synchronously dispatch upd_queue items posted
            BEFORE this moment (round 21 FIFO): a click
            handler's direct dialog request must not open
            ahead of an earlier-posted worker result that
            _drain_log has not dispatched yet (up to ~150 ms
            of queue latency). Re-entrancy is impossible:
            _sync_upd_active is set for the whole loop (and
            by _drain_log around its own dispatch loop), so
            a dialog requested BY a dispatched item takes
            the ordinary queue/show path instead of
            recursing into this loop. Round 22: the flag is
            saved/restored (a nested caller must not clear
            an outer frame's guard), and the loop drains in
            300-item chunks, re-checking the queue after
            each chunk, until it is actually empty - a
            >300 backlog no longer lets the requesting
            dialog jump ahead of undispatched items. A
            generous hard bound (100000 items) guards only
            against a pathological self-posting loop and
            logs loudly when hit."""
            if getattr(self, "_sync_upd_active", False):
                return
            _prev_sync = getattr(self, "_sync_upd_active", False)
            self._sync_upd_active = True
            try:
                _total = 0
                while True:
                    _chunk = 0
                    while _chunk < 300:
                        try:
                            kind, payload = self.upd_queue.get_nowait()
                        except queue.Empty:
                            break
                        _chunk += 1
                        _total += 1
                        try:
                            self._dispatch_upd(kind, payload)
                        except Exception as exc:  # noqa: BLE001
                            self.logln(f"ERROR: result {kind}: {exc}")
                    if not self._upd_pending():
                        break
                    if _total >= 100000:
                        self.logln(
                            "ERROR: _dispatch_pending_upd hit the "
                            "100000-item safety bound with the "
                            "queue still non-empty; remaining "
                            "items stay queued for _drain_log")
                        break
            finally:
                self._sync_upd_active = _prev_sync

        def _drain_pending_dialogs(self):
            """Show deferred dialogs, in request order, once
            no modal is open. Each shown dialog re-enters
            this drain when it closes, so the queue empties
            one dialog at a time."""
            q = getattr(self, "_pending_dialogs", None)
            while q and getattr(self, "_modal_count", 0) <= 0 \
                    and getattr(self, "_drain_hold", 0) <= 0:
                thunk = q.pop(0)
                try:
                    thunk()
                except Exception as exc:  # noqa: BLE001
                    # Round 21: a deferred thunk that raises
                    # (e.g. the Pi-write confirmation) must
                    # not vanish silently - log it with the
                    # same observability the direct dispatch
                    # path gives ("ERROR: result pi_fetch:").
                    self.logln(
                        f"ERROR: deferred dialog failed: {exc}")

        def _show_dialog(self, title, body, close_progress=False):
            """Request a modal dialog. While another modal
            is open (its nested event loop is running), the
            request is deferred and shown, in order, once
            that modal closes - a second grab stacked on the
            first is not restored when the top dialog closes.
            """
            if not getattr(self, "_sync_upd_active", False) \
                    and getattr(self, "_drain_hold", 0) <= 0 \
                    and self._upd_pending():
                # Round 21: dispatch earlier-posted upd
                # items first, so this dialog cannot invert
                # ahead of an earlier worker result.
                self._dispatch_pending_upd()
            if getattr(self, "_modal_count", 0) > 0 \
                    or self._dialog_queue():
                # FIFO: a request made while older requests
                # are still queued queues behind them, even
                # when no modal is open at this instant.
                self._dialog_queue().append(
                    lambda: self._show_dialog_now(
                        title, body, close_progress))
                if getattr(self, "_modal_count", 0) <= 0:
                    # Backstop: queued with no modal open
                    # (e.g. held only by the queue itself) -
                    # schedule a drain so it cannot strand.
                    try:
                        self.after(
                            200, self._drain_pending_dialogs)
                    except Exception:  # noqa: BLE001
                        pass
                return
            self._show_dialog_now(title, body, close_progress)

        def _show_dialog_now(self, title, body, close_progress=False):
            """A modal dialog with one OK button, centered on the app.

            Progress is NOT closed unless the caller passes
            close_progress=True explicitly: most dialogs are
            shown by non-busy callers (detections, rejections,
            result notices of background checks), and closing
            whatever progress window happens to be open would
            destroy a running operation's dialog. Completed
            operations close their own progress through the
            operation machinery; the busy explanation also
            passes False, so a refused click never punishes
            the running operation.
            """
            if close_progress is None:
                # Decided at display time (see _show_notify).
                # Close only when no operation is running AND
                # the current progress window is not owned by
                # a tokenless background check: a ("spec", ...)
                # owner keeps its window; an op-owned window
                # (the finishing operation's own) closes, as
                # does the no-window case.
                _key = getattr(self, "_prog_spec_key", None)
                close_progress = (
                    getattr(self, "_op", None) is None
                    and not (isinstance(_key, tuple)
                             and len(_key) > 0
                             and _key[0] == "spec"))
            if close_progress:
                self._progress_close()
            win = tk.Toplevel(self)
            win.title(title)
            win.transient(self)
            win.resizable(False, False)
            ttk.Label(win, text=one_sentence_per_line(body), wraplength=int(620 * self.ui_scale),
                      justify="left").pack(fill="x", padx=16, pady=(14, 10))
            _ok = ttk.Button(win, text=self.t("dlg_ok"),
                             command=win.destroy, default="active")
            _ok.pack(side="right", padx=16, pady=(0, 14))
            win.bind("<Return>", lambda _e: win.destroy())
            win.bind("<Escape>", lambda _e: win.destroy())
            self._center_on_app(win)
            win.protocol("WM_DELETE_WINDOW", win.destroy)
            self._modal_count = getattr(self, "_modal_count", 0) + 1
            try:
                win.wait_visibility(win)
                win.grab_set()
            except Exception:
                pass
            try:
                _ok.focus_set()
            except Exception:
                pass
            try:
                self.wait_window(win)
            finally:
                self._modal_count -= 1
                self._drain_pending_dialogs()

        def _mark_here(self, name):
            """Take the failure-log mark at a method's entry.

            Methods that can fail on a missing input BEFORE
            the operation guard starts would otherwise slice
            the failure log from the previous operation's
            mark, under the previous operation's name.
            """
            if getattr(self, "_op", None) is not None:
                return  # another operation owns the mark
            self._op_name = name
            self._op_log_mark = (getattr(self, "_log_base", 0)
                                 + len(getattr(self, "_log_hist",
                                               [])))

        def _op_button(self, parent, text_key, command,
                       step=None, op=None, flavor=None):
            """An operation start button (user order
            2027-01-03: a running operation's start button
            must not be pressable again, and progress must
            show from the moment of the press).

            The press disables the button immediately, on
            the UI thread, before the command runs; the
            drain tick's _sync_op_buttons keeps every
            registered button disabled while the operation
            guard is held and re-enables them once it is
            free (which also covers a press whose command
            refused to start an operation). Buttons whose
            command does NOT take the operation guard (own
            busy flags: serve-log check, port/drive
            detection, navigation) are not registered here.

            `step` is the step this button belongs to
            (default: the page being built). `op` names
            the operation the button's command starts
            (the _op_start name, or the script name for
            _wsl_script_bg); once THAT operation has
            succeeded from this page, the button wears the
            green Done.TButton style for the rest of the
            session (user order 2027-01-03: a succeeded
            item turns colour - and the items are the
            buttons you click). The colouring is per
            button: a sibling button on the same page
            whose operation has not succeeded stays
            uncoloured. `flavor` distinguishes two
            buttons that start the same operation name
            with different modes (the two stock builds).
            """
            def _cmd():
                try:
                    btn.state(["disabled"])
                    off = getattr(self, "_op_btn_off", None)
                    if off is None:
                        off = self._op_btn_off = set()
                    off.add(str(btn))
                except Exception:  # noqa: BLE001
                    pass
                command()
            btn = ttk.Button(parent, text=self.t(text_key),
                             command=_cmd)
            btn._step_key = step if step is not None \
                else getattr(self, "page_key", None)
            btn._btn_ops = (op,) if isinstance(op, str) \
                else tuple(op or ())
            btn._btn_flavor = flavor
            self._ensure_done_style()
            self._apply_btn_done(btn)
            lst = getattr(self, "_op_buttons", None)
            if lst is None:
                lst = self._op_buttons = []
            lst.append(btn)
            return btn

        def _sync_op_buttons(self):
            """Keep registered operation start buttons in
            step with the operation guard: disabled while an
            operation runs, enabled again when none does.
            Destroyed buttons (page rebuilds) are pruned.
            Runs on the UI thread from the drain tick."""
            busy = getattr(self, "_op", None) is not None
            off = getattr(self, "_op_btn_off", None)
            if off is None:
                off = self._op_btn_off = set()
            alive = []
            for btn in getattr(self, "_op_buttons", []):
                try:
                    if not btn.winfo_exists():
                        off.discard(str(btn))
                        continue
                except Exception:  # noqa: BLE001
                    off.discard(str(btn))
                    continue
                alive.append(btn)
                name = str(btn)
                try:
                    if busy:
                        if name not in off:
                            btn.state(["disabled"])
                            off.add(name)
                    elif name in off:
                        btn.state(["!disabled"])
                        off.discard(name)
                except Exception:  # noqa: BLE001
                    pass
            self._op_buttons = alive

        def _ensure_done_style(self):
            """The green style a succeeded step's button
            wears (user order 2027-01-03: a succeeded item
            turns colour, and the items are the buttons you
            click). The colour is the finish page check's
            #2e7d32; configured once per session."""
            if getattr(self, "_done_style_ready", False):
                return
            try:
                _st = ttk.Style(self)
                _st.configure("Done.TButton",
                              background="#2e7d32",
                              foreground="#ffffff")
                _st.map("Done.TButton",
                        background=[("pressed", "#2e7d32"),
                                    ("active", "#2e7d32"),
                                    ("disabled", "#2e7d32")],
                        foreground=[("disabled", "#ffffff")])
                # The ready flag is set only once the style
                # actually exists: latching it before a
                # configure that raised would leave every
                # done button wearing an unconfigured style
                # name - silently colourless - for the
                # whole session.
                self._done_style_ready = True
            except Exception:  # noqa: BLE001
                pass

        def _btn_is_done(self, btn):
            """Whether THIS button's own operation has
            succeeded in this session. Recorded successes
            are (operation name, origin page, flavour)
            triples; the button matches when one of its
            operation names was recorded from its own
            page - and, for the two stock-build flavours,
            with its own flavour. Per button, not per
            page: one success on a page must not colour
            the page's other buttons (the prepare page
            alone has five different operations)."""
            ops = getattr(btn, "_btn_ops", ())
            if not ops:
                return False
            want_page = getattr(btn, "_step_key", None)
            want_flavor = getattr(btn, "_btn_flavor", None)
            for (_o, _pg, _fl) in getattr(
                    self, "_done_btn_ops", set()):
                if _o in ops and _pg == want_page and (
                        want_flavor is None
                        or _fl == want_flavor):
                    return True
            return False

        def _note_btn_done(self, op_name, origin, flavor=None):
            """Record one operation's success for the
            button colour, for the success paths that
            never pass _mark_done with the guard held
            (the WSL verdict applied after the guard was
            released, the adb detection result). The
            refresh is marshalled through the upd queue,
            like _mark_done's."""
            try:
                self._done_btn_ops.add(
                    (op_name, origin, flavor))
            except Exception:  # noqa: BLE001
                pass
            try:
                self.upd_queue.put(("refresh_steps", None))
            except Exception:  # noqa: BLE001
                pass

        def _apply_btn_done(self, btn):
            """Colour one operation button by whether its
            own operation has succeeded in this session."""
            try:
                if self._btn_is_done(btn):
                    btn.configure(style="Done.TButton")
                else:
                    btn.configure(style="")
            except Exception:  # noqa: BLE001
                pass

        def _refresh_op_button_colors(self):
            """Re-apply the success colour to every live
            registered operation button. Called from
            _refresh_steps, so it runs on page builds, the
            success refresh and branch changes. At a page
            build it only prunes (the old page's buttons
            are already destroyed; the new page's buttons
            are coloured at creation time in _op_button).
            For buttons already live it applies the
            recorded successes in both directions: a new
            success colours its button at once, and a new
            run clearing the record un-colours them.
            Pruning mirrors _sync_op_buttons exactly,
            including the _op_btn_off discard - a button
            pruned here first must not leak its anti-spam
            entry."""
            self._ensure_done_style()
            off = getattr(self, "_op_btn_off", None)
            alive = []
            for btn in getattr(self, "_op_buttons", []):
                try:
                    if not btn.winfo_exists():
                        if off is not None:
                            off.discard(str(btn))
                        continue
                except Exception:  # noqa: BLE001
                    if off is not None:
                        try:
                            off.discard(str(btn))
                        except Exception:  # noqa: BLE001
                            pass
                    continue
                alive.append(btn)
                self._apply_btn_done(btn)
            self._op_buttons = alive

        def _op_start(self, name, origin=None, spec=None, flavor=None):
            """Single-flight guard for long operations.

            A second action while one is running is refused with
            an explanation instead of running two operations
            against the same device, drive or files at once.

            `origin` overrides the page the operation is
            credited to: the default is the page showing now,
            but a caller re-acquiring the guard after a long
            asynchronous gap (the Pi image fetch) passes the
            page the operation ORIGINALLY started on, because
            navigation is not blocked during the gap and the
            current page may no longer be the starting page.

            `spec`, when given, is the operation's own
            first-phase progress spec: it is posted at 0%
            the moment the guard is taken, so progress is
            visible from the button press itself (user
            order 2027-01-03). It must be the spec the
            operation's worker posts first - a different
            spec would be rejected by the spec-ownership
            rule in _on_progress_msg.

            `flavor` distinguishes modes of one operation
            name for the per-button success colour (the
            two stock builds share the name "stock"); it
            is recorded with the success in _mark_done.
            """
            if getattr(self, "_op", None):
                self.logln(self.t("op_busy"))
                self._show_dialog(self.t("app_title"),
                                  self.t("op_busy"),
                                  close_progress=False)
                return False
            self._op_token = getattr(self, "_op_token", 0) + 1
            self._op = (name, self._op_token)
            self._op_gen = getattr(self, "_run_gen", 0)
            if getattr(self, "_suppress_pending", False):
                # An auxiliary caller asked that this
                # operation not light a flow step: bind that
                # request to THIS operation's token, so it
                # can neither leak into a later operation nor
                # be cleared by an unrelated one.
                self._suppress_pending = False
                self._suppress_tokens.add(self._op_token)
            self._op_origin = origin if origin is not None \
                else self.page_key
            self._op_name = name
            self._op_flavor = flavor
            self._op_log_mark = (getattr(self, "_log_base", 0)
                                 + len(getattr(self, "_log_hist",
                                               [])))
            self._fail_text = ""
            if spec is not None:
                self._progress_post(spec, 0, True)
            return True

        def _op_end(self, name=None, token=None):
            """Release the guard, but only for its owner: a stale
            result handler naming another operation (or an older
            token) must not clear a newer operation's guard."""
            cur = getattr(self, "_op", None)
            if cur is None:
                self._op_origin = None
                return
            if name is None and token is None:
                return  # an unaddressed release must not drop
                # a guard held under a real token
            if name is not None and name != cur[0]:
                return
            if token is not None and token != cur[1]:
                return
            self._suppress_tokens.discard(cur[1])
            self._op = None
            self._op_origin = None
            if getattr(self, "_chip_retry_pending", False):
                # A port-mismatch re-detection was deferred
                # while this operation ran: start it now, on
                # the UI thread via the upd queue (this
                # release can arrive on a worker thread). It
                # detects the CURRENT port at retry time, so
                # a port the user picked since is honoured.
                # The flag is cleared HERE, at the posting
                # site (post-and-clear): the dispatch handler
                # also clears it, but a second op ending in
                # the dispatch window would otherwise post
                # a duplicate retry.
                self._chip_retry_pending = False
                try:
                    self.upd_queue.put(("chip_retry", None))
                except Exception as exc:  # noqa: BLE001
                    # Round 25 (A3, chip block): restore the
                    # flag so the retry is not lost silently.
                    self._chip_retry_pending = True
                    try:
                        self.logln(
                            "ERROR: chip_retry re-post failed: "
                            f"{exc}")
                    except Exception:
                        pass
            # Round 25 (A3): atomic claim - the check-clear-
            # read runs under _pi_retry_lock, so _op_end
            # (worker thread) and _cancel_close24 (UI thread)
            # can never both claim the same registration and
            # post the continuation twice. The put stays
            # outside the lock; on put failure the pending
            # flag + args are restored and an ERROR is logged
            # instead of the continuation vanishing silently.
            _pi_args = None
            _pi_claimed = False
            with self._pi_retry_lock:
                if getattr(self, "_pi_write_retry_pending",
                           False):
                    self._pi_write_retry_pending = False
                    _pi_args = getattr(
                        self, "_pi_write_retry_args", None)
                    self._pi_write_retry_args = None
                    _pi_claimed = True
            if _pi_claimed:
                # Round 23: a completed Pi fetch's write
                # continuation was deferred while this
                # operation held the guard: re-post it now.
                try:
                    self.upd_queue.put(
                        ("pi_write_retry", _pi_args))
                except Exception as exc:  # noqa: BLE001
                    # Round 26 (B3/B4): restore ONLY if
                    # the registration is still unclaimed -
                    # a newer registration made while the
                    # put was in flight must not be erased
                    # by this older restore, and a committed
                    # close has already decided the
                    # continuation's fate. Both drops are
                    # logged, never silent.
                    _restore26 = False
                    with self._pi_retry_lock:
                        if getattr(self, "_close_committed",
                                   False):
                            _restore26 = False
                        elif not self._pi_write_retry_pending:
                            self._pi_write_retry_pending = True
                            self._pi_write_retry_args = _pi_args
                            _restore26 = True
                    if not _restore26:
                        try:
                            self.logln(
                                "ERROR: pi_write_retry restore "
                                "dropped in _op_end: a newer "
                                "registration superseded it or "
                                "the close is committed")
                        except Exception:
                            pass
                    try:
                        self.logln(
                            "ERROR: pi_write_retry re-post "
                            f"failed: {exc}")
                    except Exception:
                        pass

        def _spawn(self, fn):
            """Run a guarded operation's worker: the guard is
            released in a finally, so an exception anywhere in
            the worker can neither wedge the guard nor clear
            another operation's guard by accident."""
            tok = self._op[1] if getattr(self, "_op", None) else None

            def wrapped():
                try:
                    fn()
                except Exception as exc:  # noqa: BLE001
                    self.logln(f"ERROR: {exc}")
                finally:
                    self._op_end(token=tok)
            try:
                threading.Thread(target=wrapped, daemon=True).start()
            except Exception as exc:  # noqa: BLE001
                self.logln(f"ERROR: {exc}")
                # Round 16: a thread that never started
                # ends the clicked operation with no worker
                # at all - deliver its failure dialog
                # through the existing failure machinery
                # (the operation's name and log mark were
                # recorded by _op_start / _mark_here before
                # _spawn ran), then release the guard
                # token-correctly below, exactly as now.
                self._fail(None)
                self._op_end(token=tok)

        def _on_close(self):
            """Closing during a long operation needs a decision:
            Windows-side work stops with the app, but work inside
            WSL keeps running after the app is gone."""
            # Round 23: the closing flag is set FIRST,
            # before any confirmation: the confirmation's
            # FIFO pre-dispatch can dispatch a queued
            # pi_fetch, and its write continuation must
            # refuse to start while the app is closing
            # (see _on_pi_fetch / _write_pi_confirmed).
            self._closing = True
            # Round 24 (D2): the close is NOT committed yet.
            # A Pi continuation consumed by the closing gate
            # during the confirmation window below registers
            # the single-shot pi_write_retry instead of being
            # dropped; on cancel _cancel_close24 re-posts it,
            # and only once every confirmation has passed
            # does _close_committed turn the gate's behaviour
            # back into a drop (the teardown discard below).
            self._close_committed = False

            def _cancel_close24():
                # The close does not proceed: reset the
                # flags and re-post a Pi continuation that
                # was consumed during the confirmation (it
                # was registered as a retry by the closing
                # branches while uncommitted), so a cancelled
                # close never silently loses the write.
                self._closing = False
                self._close_committed = False
                # Round 25 (A3): atomic claim under
                # _pi_retry_lock (see _op_end). Consuming
                # the retry here also clears
                # _pi_confirm_pending, the registration's
                # companion flag: the committed-close path
                # does NOT go through _cancel_close24 (it
                # reads _pi_confirm_pending after the
                # confirmations pass), so clearing it in
                # this cancel poster cannot break that path.
                _pi_args24 = None
                _pi_claimed24 = False
                with self._pi_retry_lock:
                    if getattr(self, "_pi_write_retry_pending",
                               False):
                        self._pi_write_retry_pending = False
                        _pi_args24 = getattr(
                            self, "_pi_write_retry_args", None)
                        self._pi_write_retry_args = None
                        self._pi_confirm_pending = False
                        _pi_claimed24 = True
                if _pi_claimed24:
                    try:
                        self.upd_queue.put(
                            ("pi_write_retry", _pi_args24))
                    except Exception as exc:  # noqa: BLE001
                        # Round 26 (B3/B4): conditional
                        # restore, as in _op_end - restore
                        # only while still unclaimed and
                        # not committed-closed; a newer
                        # registration is left untouched.
                        _restore24 = False
                        with self._pi_retry_lock:
                            if getattr(
                                    self, "_close_committed",
                                    False):
                                _restore24 = False
                            elif not \
                                    self._pi_write_retry_pending:
                                self._pi_write_retry_pending = \
                                    True
                                self._pi_write_retry_args = \
                                    _pi_args24
                                self._pi_confirm_pending = True
                                _restore24 = True
                        if not _restore24:
                            try:
                                self.logln(
                                    "ERROR: pi_write_retry "
                                    "restore dropped in "
                                    "_cancel_close24: a newer "
                                    "registration superseded "
                                    "it or the close is "
                                    "committed")
                            except Exception:
                                pass
                        try:
                            self.logln(
                                "ERROR: pi_write_retry re-post "
                                f"failed: {exc}")
                        except Exception:
                            pass
            _close_op_tok = None
            _cur_op = getattr(self, "_op", None)
            # Round 24 (D2): an exception from the
            # confirmation itself (not just a No answer)
            # must not leave _closing set for the rest of
            # the session: the try/finally resets the flags
            # whenever the close does not proceed.
            _close_proceed = False
            try:
                if _cur_op:
                    _close_op_tok = _cur_op[1]
                    if not self._ask_yesno(
                            self.t("app_title"),
                            one_sentence_per_line(
                                self.t("close_warn"))):
                        return
                    # Round 23: re-check the guard after the
                    # confirmation returns - an operation
                    # that started during it (via the
                    # pre-dispatch) is treated as an operation
                    # in progress for the close decision, not
                    # ignored on the stale snapshot taken
                    # above. Round 24 (D3): the re-check is
                    # a BOUNDED LOOP, not a single if - each
                    # further confirmation can itself dispatch
                    # a new operation, so re-check after every
                    # round until the guard is empty or still
                    # holds the already-confirmed operation
                    # (bound: 5 further rounds).
                    for _recheck24 in range(5):
                        _now_op = getattr(self, "_op", None)
                        if _now_op is None \
                                or _now_op[1] == _close_op_tok:
                            break
                        _close_op_tok = _now_op[1]
                        if not self._ask_yesno(
                                self.t("app_title"),
                                one_sentence_per_line(
                                    self.t("close_warn"))):
                            return
                    # Round 25 (A1): bound exhaustion is NOT
                    # confirmation - if a new operation
                    # started during the 5th confirmation,
                    # the loop above ends with its token
                    # never confirmed. Re-read the guard:
                    # a token other than the last confirmed
                    # one takes the cancel path (the return
                    # runs the finally, which calls
                    # _cancel_close24) exactly as a No
                    # answer would. The user is never asked
                    # more than initial + 5 in one call.
                    _final_op25 = getattr(self, "_op", None)
                    if _final_op25 is not None \
                            and _final_op25[1] != _close_op_tok:
                        return
                _close_proceed = True
            finally:
                if not _close_proceed:
                    _cancel_close24()
            # Every confirmation passed: the close is now
            # committed, and Pi continuations are dropped
            # from here on (the teardown discard below).
            self._close_committed = True
            if getattr(self, "_pi_confirm_pending", False):
                # A deferred Pi write confirmation was still
                # queued: it is discarded with the app, and the
                # cancellation is on the record instead of the
                # thunk vanishing silently.
                # Round 26 (B4): the discard runs under
                # _pi_retry_lock, so a poster's restore
                # (which checks _close_committed and the
                # pending flag under the same lock) can
                # never resurrect a registration after it.
                with self._pi_retry_lock:
                    self._pi_confirm_pending = False
                    # Round 24: a retry registered during
                    # the (then uncommitted) confirmation is
                    # dropped too now that the close is
                    # committed.
                    self._pi_write_retry_pending = False
                    self._pi_write_retry_args = None
                self.logln(
                    "PI-DL deferred write confirmation "
                    "cancelled: the app closed before it ran")
            # Stop the child processes this app started (adb,
            # esptool, wsl.exe): the close warning says
            # Windows-side work stops with the app, so make it
            # true instead of leaving transfers running.
            # From here on, _register_proc terminates new
            # processes immediately instead of registering
            # them, and the loop below re-snapshots until no
            # new processes appear (bounded by the same ~2 s
            # budget as before), so a worker registering a
            # process after the first snapshot is not missed.
            globals()["_APP_CLOSING"] = True
            _procs = []
            _close_start = time.monotonic()
            while time.monotonic() - _close_start < 2.0:
                # Round 37: the snapshot is taken
                # under _LIVE_LOCK - iterating the
                # live set unlocked could raise
                # mid-close if a registration lands
                # concurrently.
                with _LIVE_LOCK:
                    _new = [_p for _p in list(_LIVE_PROCS)
                            if _p not in _procs]
                if not _new:
                    break
                _procs.extend(_new)
                for _proc in _new:
                    try:
                        _proc.terminate()
                    except Exception:
                        pass
                _deadline = min(time.monotonic() + 0.7,
                                _close_start + 2.0)
                for _proc in _new:
                    try:
                        _left = _deadline - time.monotonic()
                        if _left <= 0:
                            break
                        _proc.wait(timeout=_left)
                    except Exception:
                        pass
                for _proc in _new:
                    try:
                        if _proc.poll() is None:
                            _proc.kill()
                    except Exception:
                        pass
                _deadline = min(time.monotonic() + 0.3,
                                _close_start + 2.0)
                for _proc in _new:
                    try:
                        _left = _deadline - time.monotonic()
                        if _left <= 0:
                            break
                        _proc.wait(timeout=_left)
                    except Exception:
                        pass
            # Final drain: one _drain_log pass caps at 300
            # log lines, so loop until both queues are empty
            # (bounded by a generous pass cap) - a larger
            # queued tail must reach the session log file
            # instead of being silently lost before destroy.
            for _drain_pass in range(100):
                try:
                    self._drain_log(final=True)
                except Exception:
                    break
                try:
                    if self.log_queue.empty() \
                            and self.upd_queue.empty():
                        break
                except Exception:
                    break
            release_instance_lock()
            self.destroy()

        def _notify_result(self, ok, help_key=None,
                           help_kw=None, body_extra=None):
            """Show the result of a clicked operation as a dialog.

            Called from worker threads too, so the dialog
            itself is marshalled to the UI thread through the
            upd queue (never Tk after() from a worker); the
            log lines stay as they are. The failure text is
            captured HERE, at request time, so a deferred
            dialog still offers the log slice of the step
            that failed, not a later step's.
            """
            body = self.t("run_ok") if ok else self.t("run_ng")
            if not ok and help_key:
                body = body + "\n" + (
                    self.t(help_key, **help_kw)
                    if help_kw else self.t(help_key))
            if not ok and body_extra:
                # Caller-supplied addition after the
                # guidance (the serve start failure adds
                # the serve log's tail: the session's own
                # error text, which the guidance cannot
                # name).
                body = body + "\n" + body_extra
            title = self.t("app_title")
            ftext = "" if ok else getattr(self, "_fail_text", "")
            # Round 26 (B5): wrapped delivery - one
            # retry of the same payload, ERROR log on
            # failure.
            try:
                self.upd_queue.put(("notify", (title, body, ftext)))
            except Exception as _pexc:  # noqa: BLE001
                try:
                    self.upd_queue.put(
                        ("notify", (title, body, ftext)))
                except Exception:
                    try:
                        self.logln(
                            "ERROR: notify result delivery "
                            f"failed: {_pexc}")
                    except Exception:
                        pass

        def _show_notify(self, title, body, ftext):
            """Display a marshalled result dialog (UI thread).

            close_progress is passed as None, so it is
            decided at DISPLAY time, not at post time:
            closing progress is right only when no operation
            is running by then - a new operation started in
            between owns the progress dialog now.
            """
            if ftext:
                self._show_fail_dialog(
                    title, body, ftext, close_progress=None)
            else:
                self._show_dialog(
                    title, body, close_progress=None)

        def _show_fail_dialog(self, title, body, text=None,
                              close_progress=True):
            """Request the failure dialog. Deferred like
            _show_dialog while a modal is open; the log text
            is resolved HERE, at request time (from
            _fail_text when the caller passed none), so a
            deferred dialog offers the slice captured when
            the step failed, not whatever _fail_text holds
            by display time."""
            if not getattr(self, "_sync_upd_active", False) \
                    and getattr(self, "_drain_hold", 0) <= 0 \
                    and self._upd_pending():
                # Round 21: see _show_dialog - earlier-posted
                # upd items dispatch before this dialog.
                self._dispatch_pending_upd()
            if getattr(self, "_modal_count", 0) > 0 \
                    or self._dialog_queue():
                _text = (self._fail_text if text is None
                         else text)
                self._dialog_queue().append(
                    lambda: self._show_fail_dialog_now(
                        title, body, _text, close_progress))
                if getattr(self, "_modal_count", 0) <= 0:
                    try:
                        self.after(
                            200, self._drain_pending_dialogs)
                    except Exception:  # noqa: BLE001
                        pass
                return
            self._show_fail_dialog_now(title, body, text,
                                       close_progress)

        def _show_fail_dialog_now(self, title, body, text=None,
                                  close_progress=True):
            """The failure dialog, with the failed step's log
            offered on its own: copy it, or save it to a file.

            Same shape as _show_dialog plus the two actions,
            which act on the lines captured when the step
            failed (see _fail).
            """
            if close_progress is None:
                # Decided at display time (see _show_notify).
                # Close only when no operation is running AND
                # the current progress window is not owned by
                # a tokenless background check: a ("spec", ...)
                # owner keeps its window; an op-owned window
                # (the finishing operation's own) closes, as
                # does the no-window case.
                _key = getattr(self, "_prog_spec_key", None)
                close_progress = (
                    getattr(self, "_op", None) is None
                    and not (isinstance(_key, tuple)
                             and len(_key) > 0
                             and _key[0] == "spec"))
            if close_progress:
                self._progress_close()
            win = tk.Toplevel(self)
            win.title(title)
            win.transient(self)
            win.resizable(False, False)
            ttk.Label(win, text=one_sentence_per_line(body),
                      wraplength=int(620 * self.ui_scale),
                      justify="left").pack(fill="x", padx=16,
                                            pady=(14, 10))
            row = ttk.Frame(win)
            row.pack(fill="x", padx=16, pady=(0, 14))
            if text is None:
                text = self._fail_text

            def _copy():
                try:
                    win.clipboard_clear()
                    win.clipboard_append(text)
                    self.logln(self.t("fail_log_copied"))
                except Exception:  # noqa: BLE001
                    pass

            def _save():
                path = filedialog.asksaveasfilename(
                    parent=win, title=self.t("fail_save_log"),
                    defaultextension=".txt",
                    initialfile=("failed-log-" + time.strftime(
                        "%Y%m%d-%H%M%S") + ".txt"),
                    filetypes=[("Text", "*.txt"),
                               ("All files", "*.*")])
                if path:
                    try:
                        Path(path).write_text(text,
                                              encoding="utf-8")
                        self.logln(self.t("fail_log_saved", p=path))
                    except Exception as exc:  # noqa: BLE001
                        self.logln(f"ERROR: {exc}")

            ttk.Button(row, text=self.t("fail_copy_log"),
                       command=_copy).pack(side="left")
            ttk.Button(row, text=self.t("fail_save_log"),
                       command=_save).pack(side="left", padx=(8, 0))
            _ok = ttk.Button(row, text=self.t("dlg_ok"),
                             command=win.destroy, default="active")
            _ok.pack(side="right")
            win.bind("<Return>", lambda _e: win.destroy())
            win.bind("<Escape>", lambda _e: win.destroy())
            self._center_on_app(win)
            win.protocol("WM_DELETE_WINDOW", win.destroy)
            self._modal_count = getattr(self, "_modal_count", 0) + 1
            try:
                win.wait_visibility(win)
                win.grab_set()
            except Exception:
                pass
            try:
                _ok.focus_set()
            except Exception:
                pass
            try:
                self.wait_window(win)
            finally:
                self._modal_count -= 1
                self._drain_pending_dialogs()

        def _mark_done(self):
            # Button colour record (per button, not per
            # step): every operation that reaches a success
            # verdict passes here, including the auxiliary
            # ones the suppression below keeps from
            # lighting the STEP - an auxiliary success is
            # still its own button's success, and only the
            # step credit is suppressed. A stale generation
            # records nothing, like the step credit. The
            # origin is the page the operation started on,
            # so the triple identifies the button that ran
            # it (several pages share operation names:
            # the WSL copies are all "cmd", the sideloads
            # are all "sideload").
            _bcur = getattr(self, "_op", None)
            if _bcur is not None and getattr(
                    self, "_op_gen", 0) == getattr(
                    self, "_run_gen", 0):
                try:
                    self._done_btn_ops.add((
                        _bcur[0],
                        getattr(self, "_op_origin", None)
                        or self.page_key,
                        getattr(self, "_op_flavor", None)))
                except Exception:  # noqa: BLE001
                    pass
                # The refresh is posted here, not only at
                # the end: the suppressed path below returns
                # before the end post, and its button must
                # still colour at once. (The end post makes
                # this a duplicate for the normal path; the
                # refresh is idempotent.)
                try:
                    self.upd_queue.put(("refresh_steps", None))
                except Exception:  # noqa: BLE001
                    pass
            cur = getattr(self, "_op", None)
            if cur is not None and cur[1] in getattr(
                    self, "_suppress_tokens", set()):
                # An auxiliary success (copying the GSI zip
                # out of WSL, an unlock dry-run) is not the
                # step's defining operation: it must not light
                # the step, or the finish page can show its
                # green check for work never done. The token
                # stays in the set for the WHOLE operation -
                # a second success in the same aux op is
                # suppressed too; _op_end spends the token.
                return
            if getattr(self, "_op_gen", 0) != getattr(
                    self, "_run_gen", 0):
                return  # a stale op finishing after a new
                # run started credits nothing to the new run
            try:
                self._done_steps.add(
                    getattr(self, "_op_origin", None)
                    or self.page_key)
            except Exception:
                pass
            # Refresh the step strip now, not only on the
            # next navigation: a success on this page must
            # light its check immediately.
            # _mark_done runs on worker threads too: the
            # widget work is marshalled through the upd queue
            # and runs on the UI thread. There is deliberately
            # NO direct-call fallback - touching widgets off
            # the worker thread is the failure this avoids.
            # Round 33: the put itself is wrapped - a
            # raise here escaped into _succeed before
            # its result dialog, silently losing the
            # success verdict (the step was already
            # credited above; only the refresh is lost).
            try:
                self.upd_queue.put(("refresh_steps", None))
            except Exception as exc:  # noqa: BLE001
                try:
                    self.logln(
                        "ERROR: step refresh post failed: "
                        f"{exc}")
                except Exception:  # noqa: BLE001
                    pass

        def _succeed(self):
            # A step counts as done only when one of its
            # operations actually succeeded. Workers finish
            # asynchronously, and the user may have moved to
            # another page by then: the success belongs to the
            # page the operation started on (the guard's
            # origin), not to whatever page is showing now.
            self._mark_done()
            """Log a successful finish and show the result dialog."""
            self.logln(self.t("run_ok"))
            self._notify_result(True)

        # ---- generic runners (background threads, output to the log) ----
        def _fail_or_busy(self, help_key):
            """A pre-guard failure (missing input) raised
            while another operation runs is that operation's
            story, not this click's: refuse like the guard
            does instead of opening a failure dialog under
            the running operation's name and mark.
            """
            if getattr(self, "_op", None) is not None:
                self.logln(self.t("op_busy"))
                self._show_dialog(self.t("app_title"),
                                  self.t("op_busy"),
                                  close_progress=False)
                return
            self._fail(help_key)

        def _fail(self, help_key, help_kw=None, body_extra=None):
            """Log a failure with its recovery guidance + a dialog.

            help_kw, when given, formats the guidance string
            (the WSL name-mismatch guidance names the typed
            and installed distros); every other caller keeps
            the plain key. body_extra, when given, is
            appended to the dialog body after the guidance
            (the serve start failure adds the serve log's
            tail: the session's own error text).
            """
            self.logln(self.t("run_ng"))
            if help_key:
                self.logln(self.t(help_key, **help_kw)
                           if help_kw else self.t(help_key))
            # Capture this step's log lines (from the mark the
            # guard took at its start) so the failure dialog
            # can offer them on their own: copy to the
            # clipboard, or save to a text file.
            try:
                lines = log_slice(
                    getattr(self, "_log_hist", []),
                    getattr(self, "_log_base", 0),
                    getattr(self, "_op_log_mark", 0))
                header = (
                    "PS Portal Q-HEN for Windows\n"
                    f"Build: {BUILD}\n"
                    f"Step: {getattr(self, '_op_name', '')}\n"
                    "Time: "
                    + time.strftime("%Y-%m-%d %H:%M:%S")
                    + "\n----\n")
                self._fail_text = (header + "\n".join(lines)
                                   + ("\n" if lines else ""))
                if body_extra:
                    # The body's addition belongs in the
                    # offered failure log too: Copy/Save
                    # act on _fail_text, and the cause the
                    # dialog names (the serve log's tail)
                    # must survive the dialog's dismissal.
                    self._fail_text += body_extra + "\n"
            except Exception:  # noqa: BLE001
                self._fail_text = ""
            self._notify_result(False, help_key, help_kw,
                                body_extra)

        def _copy_out_bg(self, wsl_name, local_path, help_key):
            """Copy a built zip out of WSL, with verification.

            The copy is judged successful only when the
            SHA-256 of the WSL source matches the local
            copy (the same verification _backup_decrypted_zip
            applies); on mismatch the step fails and the bad
            local copy is removed.
            """
            if not IS_WIN:
                self._suppress_pending = False
                self.logln(self.t("need_win"))
                return
            try:
                distro = self._distro()
                if not self._op_start("cmd",
                                      spec=("app_title", {})):
                    self._suppress_pending = False
                    return
            except Exception:
                # _distro()/_op_start raising here (after a
                # caller's _suppress_pending was set, before
                # the operation exists to bind it) must not
                # leak the flag into a later operation.
                self._suppress_pending = False
                raise
            local_path = Path(local_path)

            part_path = local_path.with_name(
                local_path.name + ".part")

            def worker():
                # Copy to a local .part first: the previous
                # local file is replaced (os.replace) only
                # after the SHA-256 verifies, and any failure
                # removes the .part and leaves it untouched.
                dest = win_to_wsl_path(part_path)
                cmd = ["wsl.exe", *wsl_distro_segment(distro),
                       "--exec", "bash", "-c",
                       f'timeout 3600 cp "$HOME/Q-HEN/{wsl_name}" '
                       f'"{bash_dq_escape(dest)}"']
                self.logln("$ " + " ".join(str(c) for c in cmd))
                try:
                    proc, lines = popen_lines(
                        cmd, creationflags=0x08000000)
                    # Outer deadline (inner 3600 + 60): if
                    # wsl.exe hangs before bash's own timeout
                    # starts, the in-WSL guard never fires -
                    # a watchdog kills the process when the
                    # outer deadline expires, and the step
                    # then fails through the normal path.
                    # Round 18: the shared watchdog helper
                    # (was a local watchdog thread) - its
                    # state dict lets the post-loop wait use
                    # _bounded_popen_wait below.
                    try:
                        _wd_done, _wd_state = \
                            _arm_popen_watchdog(proc, 3660)
                        _wd_start = time.monotonic()
                    except Exception:
                        # A watchdog that never started must
                        # not leave the copy running unbounded
                        # while the guard is released by
                        # _spawn's finally: kill and reap the
                        # proc, then fail through the worker's
                        # existing outer failure path.
                        # (Round 18: _arm_popen_watchdog has
                        # already killed the process on this
                        # path; the kill/reap below is kept
                        # as the belt-and-braces it was.)
                        try:
                            proc.kill()
                        except Exception:
                            pass
                        try:
                            proc.wait(timeout=10)
                        except Exception:
                            pass
                        raise
                    # Round 15 heartbeat (the _wsl_script_bg
                    # shape): the copy step can run silently
                    # for the whole 3,600 s in-WSL bound, so a
                    # 15-second progress post shows it is alive
                    # until the line loop ends; the finally
                    # below stops it and closes the progress.
                    _copy_title = ("app_title", {})
                    _copy_pct = [0.0]
                    _hb_stop = threading.Event()

                    def _copy_heartbeat():
                        while not _hb_stop.wait(15):
                            _copy_pct[0] = max(
                                _copy_pct[0],
                                min(95.0, _copy_pct[0] + 1.0))
                            self._progress_post(
                                _copy_title, _copy_pct[0], True)

                    _hb = threading.Thread(
                        target=_copy_heartbeat, daemon=True)
                    try:
                        _hb.start()
                    except Exception as exc:  # noqa: BLE001
                        # Round 21 (the _wsl_script_bg
                        # precedent): report loudly and fail
                        # through this worker's outer failure
                        # path (its except logs, _fail()s and
                        # its finally closes the progress).
                        self.logln(
                            f"ERROR: heartbeat start failed: {exc}")
                        _hb_stop.set()
                        _hb = None
                        raise
                    # Round 18: the watchdog stays armed
                    # across the post-loop wait (the shared
                    # _bounded_popen_wait disarms it only
                    # after the wait returns). The exception
                    # path keeps its old shape - disarm and
                    # propagate; the lines generator's own
                    # round-18 close handling kills the
                    # still-running process.
                    try:
                        for line in lines:
                            self.logln(line.rstrip())
                    except Exception:
                        _wd_done.set()
                        raise
                    _rc = _bounded_popen_wait(
                        proc, _wd_done, _wd_state, 3660,
                        _wd_start)
                    # Round 17: the heartbeat and the progress
                    # stay open past the line loop, through
                    # the verification tail below (the WSL
                    # sha256sum capture and the local .part
                    # hash can take minutes on a ~GB zip);
                    # they are stopped and closed in the
                    # worker's outer finally only.
                    if _rc != 0:
                        try:
                            part_path.unlink(missing_ok=True)
                        except Exception:
                            pass
                        self._fail(help_key)
                        return
                    _rc, _out, _err = run_capture(
                        ["wsl.exe", *wsl_distro_segment(distro),
                         "--exec", "bash", "-c",
                         f'timeout 600 sha256sum '
                         f'"$HOME/Q-HEN/{wsl_name}"'],
                        timeout=660, creationflags=0x08000000)
                    _src_sha = parse_sha256_text(_out or "")
                    if _rc != 0 or not _src_sha \
                            or not part_path.is_file() \
                            or sha256_file(part_path) != _src_sha:
                        self.logln(
                            "copy verification FAILED: "
                            f"{local_path}")
                        try:
                            part_path.unlink(missing_ok=True)
                        except Exception:
                            pass
                        self._fail(help_key)
                        return
                    os.replace(part_path, local_path)
                    self._succeed()
                except Exception as exc:  # noqa: BLE001
                    try:
                        part_path.unlink(missing_ok=True)
                    except Exception:
                        pass
                    self.logln(f"ERROR: {exc}")
                    self._fail(help_key)
                finally:
                    # Round 17: stop the heartbeat and close
                    # the progress here - after the
                    # verification tail, on every path. The
                    # names are guarded because an early
                    # failure (the watchdog start) can precede
                    # their creation.
                    try:
                        _hb_stop.set()
                    except Exception:
                        pass
                    try:
                        if _hb is not None:
                            _hb.join(timeout=3)
                    except Exception:
                        pass
                    try:
                        self._progress_done(_copy_title)
                    except Exception:
                        pass
            self._spawn(worker)

        def _on_distro_var_write(self, *_args):
            """Mark the distro field user-edited on any write
            that is not the app's own distro_set write-back:
            the pre-filled initial value must not count as a
            user choice in _check_wsl (wsl_check_decision),
            while anything the user types does."""
            if not getattr(self, "_distro_prog_set", False):
                self._distro_user_set = True

        def _distro(self):
            """The configured distro name, canonicalised.

            A pasted name can carry trailing spaces: the WSL
            check trims before comparing, so every other
            operation must trim the same way, or it passes a
            name wsl.exe cannot find. When an installed-distro
            list has been parsed this session, the name is
            also matched against it: an exact match stands, a
            case-insensitive match yields the installed
            spelling, and no match falls back to the same
            pick the WSL check makes. With no list cached yet,
            the trimmed name is used as before.
            """
            name = (self.distro_var.get() or "").strip()
            cache = getattr(self, "_distro_cache", None)
            if cache:
                names = [e.get("name") for e in cache]
                if name in names:
                    return name
                for cand in names:
                    if cand and name \
                            and cand.lower() == name.lower():
                        return cand
                if not name:
                    # The pick_distro fallback (default, then
                    # first entry) applies only to an EMPTY
                    # field: a typed name the stale cache does
                    # not list wins over the cache, never the
                    # other way round.
                    picked = pick_distro(cache, name)
                    if picked:
                        return picked
            return name

        def _wsl_cmd(self, script_name, root=False, distro=None):
            """Command list running a bundled WSL script in the distro.

            The command runs via --exec, so the distro's
            default shell never re-parses the command line:
            the script path reaches bash as one argv entry,
            exactly as written (a $ or backtick in the
            install path cannot rewrite it).
            """
            path = wsl_script_path(script_name)
            cmd = ["wsl.exe", *wsl_distro_segment(
                distro if distro is not None
                else self._distro())]
            if root:
                cmd += ["-u", "root"]
            cmd += ["--exec", "bash", win_to_wsl_path(path)]
            return cmd

        def _wsl_script_bg(self, script_name, help_key=None, root=False,
                           env_extra=None, ensure_release=False,
                           progress_title=None, expect_marker=None):
            """Run a bundled WSL script in the background.

            With ensure_release, the Q-HEN release fetch (checksum
            verified) runs first and the main script only runs when it
            succeeded - the same order the standalone app used.
            """
            if not IS_WIN:
                self._suppress_pending = False
                self.logln(self.t("need_win"))
                return
            if not wsl_script_path(script_name).exists():
                self._suppress_pending = False
                # Round 15: take this operation's failure-log
                # mark here, with the identity the operation
                # itself uses (the _op_start name, script_name),
                # unless a caller already took a fresh mark at
                # this exact log position (the unlock dry-run's
                # own mark): that name and position stand.
                _cur_pos = (getattr(self, "_log_base", 0)
                            + len(getattr(self, "_log_hist", [])))
                if getattr(self, "_op_log_mark", None) != _cur_pos:
                    self._mark_here(script_name)
                self.logln(self.t("missing",
                                  p=str(wsl_script_path(script_name))))
                self._fail_or_busy(help_key)
                return
            try:
                distro = self._distro()
                if not self._op_start(script_name,
                                      spec=progress_title):
                    self._suppress_pending = False
                    return
            except Exception:
                self._suppress_pending = False
                raise

            def worker():
                steps = []
                if ensure_release:
                    steps.append(self._wsl_cmd("ensure-qhen-release.sh",
                                           distro=distro))
                steps.append(self._wsl_cmd(script_name, root=root,
                                           distro=distro))
                pctv = [0.0]
                marker_seen = [False]
                for _step_idx, cmd in enumerate(steps):
                    self.logln("$ " + " ".join(str(c) for c in cmd))
                    # Heartbeat: a step whose tool prints
                    # nothing for minutes (a large download
                    # inside qhen_ota_build) must still show
                    # that it is alive, not sit at 0%.
                    _hb_stop = threading.Event()

                    def _heartbeat():
                        while not _hb_stop.wait(15):
                            if progress_title:
                                pctv[0] = max(pctv[0],
                                              min(95.0, pctv[0] + 1.0))
                                self._progress_post(
                                    progress_title, pctv[0], True)

                    _wd_done = None
                    _wd_state = {"timed_out": False}
                    _hb = threading.Thread(target=_heartbeat,
                                           daemon=True)
                    _hb_started = False
                    if progress_title:
                        try:
                            _hb.start()
                            _hb_started = True
                        except Exception as exc:  # noqa: BLE001
                            # A heartbeat that never started
                            # must not strand the operation:
                            # report it exactly like a step
                            # failure (the guard is released
                            # by _spawn's finally on return).
                            self.logln(f"ERROR: {exc}")
                            self._progress_done(progress_title)
                            self._fail(help_key)
                            return
                    try:
                        env = wsl_env_with(env_extra or {})
                        proc, lines = popen_lines(
                            cmd, env=env, creationflags=0x08000000)
                        # Outer deadline per step (item 4):
                        # the ensure-release step gets
                        # ENSURE_RELEASE_BUDGET_S (see its
                        # derivation at the constant);
                        # a main step gets
                        # BUILD_SCRIPT_BUDGET_S (the build
                        # scripts' in-script worst case is
                        # 5 x 3600 = 18000 s, 18010 s with
                        # the +10 s kill grace, plus 590 s
                        # margin; see the constant). If
                        # wsl.exe hangs before
                        # bash starts, no in-script timeout
                        # fires, so the watchdog kills the
                        # process and the step fails below.
                        # The deadline is keyed on the SCRIPT
                        # NAME as well as the pre-step flag:
                        # the standalone "fetch release" button
                        # runs ensure-qhen-release.sh itself as
                        # its only step (ensure_release=False),
                        # and passing ensure_release=True there
                        # would run the ensure script TWICE
                        # (once as its own pre-step, once as
                        # the main step) - while the plain main
                        # step budget (BUILD_SCRIPT_BUDGET_S) is below the
                        # ensure budget and below the script's
                        # own download+verify subtotal
                        # (12900 s).
                        _wd_deadline = \
                            ENSURE_RELEASE_BUDGET_S if ((ensure_release
                                           and _step_idx == 0)
                                          or script_name
                                          == "ensure-qhen-release.sh") \
                            else BUILD_SCRIPT_BUDGET_S
                        _wd_done, _wd_state = \
                            _arm_popen_watchdog(
                                proc, _wd_deadline)
                        _wd_start = time.monotonic()
                        for line in lines:
                            self.logln(line.rstrip())
                            if expect_marker \
                                    and _step_idx == len(steps) - 1 \
                                    and expect_marker in line:
                                # Scoped to the MAIN step only:
                                # the ensure-release step's
                                # output must not satisfy the
                                # marker (the decrypt step
                                # scopes DECRYPT_DONE to its
                                # step index the same way).
                                marker_seen[0] = True
                            if progress_title:
                                pp = parse_progress_pct(line)
                                if pp is not None:
                                    pctv[0] = max(pctv[0],
                                                  min(99.0, pp))
                                    self._progress_post(
                                        progress_title, pctv[0], False)
                                else:
                                    pctv[0] = max(pctv[0],
                                                  min(95.0, pctv[0] + 0.5))
                                    self._progress_post(
                                        progress_title, pctv[0], True)
                        # Round 18: bounded wait with the
                        # watchdog still armed (disarmed by
                        # the helper only after the wait).
                        _rc = _bounded_popen_wait(
                            proc, _wd_done, _wd_state,
                            _wd_deadline, _wd_start) \
                            if _wd_done is not None else None
                        _hb_stop.set()
                        if progress_title and _hb_started:
                            _hb.join(timeout=3)
                        if _wd_state["timed_out"]:
                            self.logln(
                                "ERROR: WSL step timed out "
                                f"({script_name})")
                            if progress_title:
                                self._progress_done(progress_title)
                            self._fail(help_key)
                            return
                        if _rc != 0:
                            if progress_title:
                                self._progress_done(progress_title)
                            self._fail(help_key)
                            return
                    except Exception as exc:  # noqa: BLE001
                        if _wd_done is not None:
                            _wd_done.set()
                        _hb_stop.set()
                        if progress_title and _hb_started:
                            _hb.join(timeout=3)
                        self.logln(f"ERROR: {exc}")
                        if progress_title:
                            self._progress_done(progress_title)
                        self._fail(help_key)
                        return
                if expect_marker and not marker_seen[0]:
                    # Exit code 0 is not success for this step:
                    # the script must prove it actually ran the
                    # payload step (the marker is echoed
                    # immediately before the tool is invoked),
                    # the way the decrypt step requires
                    # DECRYPT_DONE.
                    if progress_title:
                        self._progress_done(progress_title)
                    self._fail(help_key)
                    return
                if progress_title:
                    self._progress_done(progress_title)
                self._succeed()
            self._spawn(worker)

        # ---- qhen_serve (proxy) start + serve-log decisions ----
        def _fail_proxy_verify(self, info):
            """Serve pre-launch proxy verification failed
            (worker thread): record WHICH sub-check failed
            and the values found, then present the specific
            cause in a dialog with a redo button (user order
            2027-01-03) instead of the generic proxy_stale
            wording, which blamed an old address for every
            failure shape.

            `info` is the last completed attempt's
            sub-check record from _start_serve's worker, or
            None when no attempt completed (every capture
            failed or timed out).
            """
            self.logln(self.t("run_ng"))
            if info is None:
                self.logln(
                    "PROXY-VERIFY: no verification attempt "
                    "completed (captures failed or timed out)")
            elif info.get("elevate_rc") is not None:
                self.logln(
                    "PROXY-VERIFY: the elevated setup "
                    f"returned rc={info['elevate_rc']}")
            else:
                self.logln(
                    "PROXY-VERIFY: "
                    f"ip_ok={info.get('ip_ok')} "
                    f"addr_ok={info.get('addr_ok')} "
                    f"found={info.get('found_addr') or '-'} "
                    f"found_listen="
                    f"{info.get('found_listen') or '-'} "
                    f"current={info.get('cur_ip') or '-'} "
                    f"listen={info.get('listen_ip')} "
                    f"rc_ok={info.get('rc_ok')} "
                    f"firewall={info.get('fw_ok')} "
                    f"firewall_port={info.get('port_ok')} "
                    f"firewall_full={info.get('full_ok')} "
                    f"firewall_suffix={info.get('suffix_ok')} "
                    f"listener={info.get('listener_ok')} "
                    f"timeout={info.get('timeout') or '-'}")
            # The failure-log slice, captured exactly as
            # _fail captures it (this dialog carries no
            # copy/save buttons; the session log and the
            # lines above are the record).
            try:
                lines = log_slice(
                    getattr(self, "_log_hist", []),
                    getattr(self, "_log_base", 0),
                    getattr(self, "_op_log_mark", 0))
                header = (
                    "PS Portal Q-HEN for Windows\n"
                    f"Build: {BUILD}\n"
                    f"Step: {getattr(self, '_op_name', '')}\n"
                    "Time: "
                    + time.strftime("%Y-%m-%d %H:%M:%S")
                    + "\n----\n")
                self._fail_text = (header + "\n".join(lines)
                                   + ("\n" if lines else ""))
            except Exception:  # noqa: BLE001
                self._fail_text = ""
            _cause = proxy_verify_cause(info)
            # Wrapped delivery, mirroring _notify_result:
            # one retry of the same payload, ERROR log on
            # failure.
            try:
                self.upd_queue.put(("proxy_stale", _cause))
            except Exception as _pexc:  # noqa: BLE001
                try:
                    self.upd_queue.put(("proxy_stale", _cause))
                except Exception:
                    try:
                        self.logln(
                            "ERROR: proxy failure dialog "
                            f"delivery failed: {_pexc}")
                    except Exception:
                        pass

        def _on_proxy_stale(self, payload):
            """UI thread: show the serve proxy-verification
            failure dialog for the marshalled cause. Follows
            _show_dialog's deferral discipline: while another
            modal is open the dialog queues behind it."""
            cause, found, cur = payload
            title = self.t("app_title")
            body = (self.t("run_ng") + "\n"
                    + self._proxy_cause_text(cause, found, cur))
            if getattr(self, "_modal_count", 0) > 0 \
                    or self._dialog_queue():
                self._dialog_queue().append(
                    lambda: self._show_proxy_stale_now(
                        title, body))
                if getattr(self, "_modal_count", 0) <= 0:
                    try:
                        self.after(
                            200, self._drain_pending_dialogs)
                    except Exception:  # noqa: BLE001
                        pass
                return
            self._show_proxy_stale_now(title, body)

        def _proxy_cause_text(self, cause, found, cur):
            """The specific-cause sentence(s) for the serve
            proxy-verification failure dialog, in the
            current language."""
            if cause == "address":
                return self.t("proxy_bad_addr", found=found,
                              cur=cur)
            if cause == "norule":
                return self.t("proxy_bad_norule", cur=cur)
            if cause == "listen":
                return self.t("proxy_bad_listen", found=found,
                              cur=cur)
            if cause == "timeout":
                return self.t(
                    "proxy_bad_timeout",
                    name=self.t("cap_name_" + found))
            if cause == "elevate_rc":
                return self.t("proxy_bad_elevate_rc",
                              found=found)
            return self.t({
                "ip": "proxy_bad_ip",
                "capture": "proxy_bad_capture",
                "firewall": "proxy_bad_fw",
                "firewall_port": "proxy_bad_fw_port",
                "firewall_full": "proxy_bad_fw_full",
                "firewall_suffix": "proxy_bad_fw_suffix",
                "listener": "proxy_bad_listener",
            }.get(cause, "proxy_bad_capture"))

        def _show_proxy_stale_now(self, title, body):
            """The serve proxy-verification failure dialog:
            the specific cause and a button carrying the
            proxy setup button's own label, which runs the
            proxy setup again. Same modal discipline as
            _show_dialog_now; progress closing is decided
            at display time exactly as in
            _show_fail_dialog_now (the serve operation has
            ended; another operation's or a background
            check's window is left alone)."""
            _key = getattr(self, "_prog_spec_key", None)
            if (getattr(self, "_op", None) is None
                    and not (isinstance(_key, tuple)
                             and len(_key) > 0
                             and _key[0] == "spec")):
                self._progress_close()
            win = tk.Toplevel(self)
            win.title(title)
            win.transient(self)
            win.resizable(False, False)
            ttk.Label(win, text=one_sentence_per_line(body),
                      wraplength=int(620 * self.ui_scale),
                      justify="left").pack(fill="x", padx=16,
                                           pady=(14, 10))
            row = ttk.Frame(win)
            row.pack(fill="x", padx=16, pady=(0, 14))

            def _redo():
                win.destroy()
                self.after(50, self._setup_proxy)

            ttk.Button(row, text=self.t("proxy_redo"),
                       command=_redo).pack(side="left")
            _ok = ttk.Button(row, text=self.t("dlg_ok"),
                             command=win.destroy,
                             default="active")
            _ok.pack(side="right")
            win.bind("<Return>", lambda _e: win.destroy())
            win.bind("<Escape>", lambda _e: win.destroy())
            self._center_on_app(win)
            win.protocol("WM_DELETE_WINDOW", win.destroy)
            self._modal_count = getattr(self, "_modal_count", 0) + 1
            try:
                win.wait_visibility(win)
                win.grab_set()
            except Exception:
                pass
            try:
                _ok.focus_set()
            except Exception:
                pass
            try:
                self.wait_window(win)
            finally:
                self._modal_count -= 1
                self._drain_pending_dialogs()

        def _start_serve(self):
            """Start qhen_serve --proxy in its own window (stays open)."""
            if getattr(self, "_serve_check_busy", False):
                # Round 17: deliver this busy refusal like
                # every other one - take this click's
                # failure-log mark first, then the busy
                # dialog through _fail_or_busy - instead of
                # a log line only. (A serve-log verdict is in
                # flight; its decision must not race a fresh
                # serve start.)
                self._mark_here("serve")
                self._fail_or_busy("help_serve")
                return
            if not IS_WIN:
                self.logln(self.t("need_win"))
                return
            path = wsl_script_path("serve-proxy.sh")
            if not path.exists():
                self._mark_here("serve")
                self.logln(self.t("missing", p=str(path)))
                self._fail_or_busy("help_serve")
                return
            distro = self._distro()
            if not self._op_start("serve",
                                  spec=("u_serve_start", {})):
                return

            def worker():
                if self.branch == "wifi":
                    # The portproxy rule holds the WSL IP from
                    # setup time; the NAT address can change at
                    # every WSL restart, so prove it still matches
                    # before starting the server. The proof polls:
                    # a failed capture (nonzero exit or exception)
                    # is a reason to look again, not a verdict,
                    # and only repeated genuine mismatches make
                    # the setup stale.
                    # Round 21: this pre-launch verification
                    # loop can retry for the full 120 s - it
                    # gets the round-19 post-launch treatment:
                    # a progress dialog for the serve
                    # operation (the ensure step below reuses
                    # the same spec and posts its own progress
                    # after this one is closed) and a log line
                    # at least every ~15 s while retrying.
                    _pre_spec = ("u_serve_start", {})
                    _pre_pct = [0.0]
                    _pre_last_log = [time.monotonic()]
                    try:
                        self._progress_post(_pre_spec, 0, True)
                    except Exception as exc:  # noqa: BLE001
                        # Round 28: a phase-initial post
                        # outside any try ended the whole
                        # serve start in _spawn's generic
                        # wrapper (one ERROR line, no
                        # verdict). Log and continue into
                        # the phase.
                        try:
                            self.logln(
                                "ERROR: serve pre-verify initial "
                                f"progress post failed: {exc}")
                        except Exception:
                            pass
                    verified = False
                    _last_verify = None
                    _last_timeout = [None]
                    cur_ip = ""
                    listen_ip = "0.0.0.0"
                    _verify_deadline = time.time() + 120

                    def _cap60():
                        # Round 22: remaining budget minus
                        # the 10 s post-kill grace inside
                        # run_capture, whenever the remainder
                        # exceeds the grace (the layer-5
                        # sibling-helper discipline).
                        # Round 25 (A8): at or below the
                        # grace, return the 0 sentinel - no
                        # capture is started inside the
                        # grace tail (run_capture refuses a
                        # non-positive timeout without
                        # starting a process, and the loop
                        # breaks to its deadline decision).
                        _rem = _verify_deadline - time.time()
                        if _rem > 10:
                            return max(1, int(min(60, _rem - 10)))
                        return 0
                    # Round 18: budget-driven like the
                    # setup loop - the old 3-attempt cap
                    # could exhaust itself in tens of
                    # seconds, long before this loop's own
                    # 120 s deadline; failed attempts now
                    # retry until the deadline and then
                    # fall through to the not-verified
                    # failure below.
                    _attempt = 0
                    while True:
                        _attempt += 1
                        _pre_pct[0] = max(
                            _pre_pct[0],
                            min(95.0, _pre_pct[0] + 5.0))
                        try:
                            self._progress_post(
                                _pre_spec, _pre_pct[0], True)
                        except Exception as exc:  # noqa: BLE001
                            # Round 30: the loop-top post
                            # sat outside any try (the
                            # round-28 wrap covered this
                            # phase's INITIAL post only):
                            # a raise escaped to _spawn's
                            # generic wrapper, leaving
                            # the phase progress open on a
                            # dead operation with no _fail
                            # verdict. Log and continue.
                            try:
                                self.logln(
                                    "ERROR: serve pre-verify loop "
                                    "progress post failed: "
                                    f"failed: {exc}")
                            except Exception:
                                pass
                        if time.monotonic() - _pre_last_log[0] >= 15:
                            _pre_last_log[0] = time.monotonic()
                            self.logln(
                                "SERVE: verifying the proxy "
                                "setup before launch...")
                        # The 120 s budget bounds _wsl_ip
                        # too: it gets only the remaining
                        # budget as its timeout, and an
                        # expired deadline ends the loop
                        # instead of starting another
                        # ~360 s of captures (the
                        # _setup_proxy loop discipline).
                        if time.time() >= _verify_deadline:
                            break
                        if _cap60() == 0:
                            # Round 25 (A8): inside the
                            # grace tail - skip this attempt's
                            # captures and proceed to the
                            # deadline decision (not verified).
                            break
                        _cap_step = "wsl_ip"
                        try:
                            cur_ip = self._wsl_ip(
                                distro,
                                timeout=max(
                                    1, int(_verify_deadline
                                           - time.time())))
                            listen_ip = lan_ipv4() or "0.0.0.0"
                            if listen_ip != "0.0.0.0" and not (
                                    strict_lan_ipv4(listen_ip)
                                    and is_rfc1918_ipv4(listen_ip)):
                                self.logln(
                                    "PROXY: listen address "
                                    f"{listen_ip} is not a LAN "
                                    "address; using 0.0.0.0")
                                listen_ip = "0.0.0.0"
                            _cap_step = "portproxy"
                            _rc1, show_out, _e1 = run_capture(
                                ["netsh", "interface", "portproxy",
                                 "show", "v4tov4"],
                                timeout=_cap60(), creationflags=0x08000000)
                            # All four firewall read-backs
                            # run as ONE powershell
                            # invocation (firewall_bundle_cmd)
                            # with a fixed timeout of its
                            # own: as separate processes they
                            # each paid the PowerShell /
                            # NetSecurity startup cost and
                            # timed out one after another
                            # inside the shrinking budget
                            # (the 2027-01-03 serve failure:
                            # "capture firewall timed out"
                            # after a 1-second allotment).
                            # The bundle's rc is normalized
                            # to 0 on completion and shared
                            # by the four sections; the
                            # sections are judged by content.
                            _cap_step = "firewall"
                            _rc3, _fw_bundle_out, _e3 = run_capture(
                                firewall_bundle_cmd(),
                                timeout=FW_CAPTURE_TIMEOUT_S,
                                creationflags=0x08000000)
                            _fw_secs = split_firewall_bundle(
                                _fw_bundle_out or "")
                            fw_out = _fw_secs["firewall"]
                            fwp_out = _fw_secs["firewall_port"]
                            _rc4 = _rc3
                            _cap_step = "listener"
                            _rc5, lis_out, _e5 = run_capture(
                                ["powershell", "-NoProfile", "-Command",
                                 "Get-NetTCPConnection -LocalPort "
                                 f"{PROXY_PORT} -State Listen "
                                 "-ErrorAction SilentlyContinue"
                                 " | Select-Object LocalAddress, LocalPort"],
                                timeout=_cap60(), creationflags=0x08000000)
                            fwfull_out = _fw_secs["firewall_full"]
                            _rc6 = _rc3
                            # Suffixed rules (-2..-8) must be
                            # GONE, exactly as the setup
                            # verification checks: the setup
                            # removed them all before
                            # recreating only the base rule,
                            # so any name read back here is a
                            # leftover and the state is not
                            # the expected one (round-11
                            # parity with _setup_proxy's
                            # loop). Absence is judged on
                            # the bundle's suffix SECTION: a
                            # completed capture whose section
                            # is empty is absence, whatever
                            # the name query's own exit code
                            # was - querying names that do
                            # not exist exits 1 with empty
                            # output on the user's Windows,
                            # so the round-20 "_rc7 == 0"
                            # discipline made the correct
                            # state unverifiable there. A
                            # bundle timeout raises before
                            # any verdict, so a capture that
                            # never completed is never read
                            # as absence.
                            fwsuf_out = _fw_secs["firewall_suffix"]
                        except Exception as exc:  # noqa: BLE001
                            if isinstance(
                                    exc, subprocess.TimeoutExpired):
                                _last_timeout[0] = _cap_step
                                self.logln(
                                    "SERVE-VERIFY: capture "
                                    f"{_cap_step} timed out")
                            self.logln(f"ERROR: {exc}")
                            if time.time() >= _verify_deadline:
                                break
                            time.sleep(2)
                            continue
                        if _rc1 != 0:
                            if time.time() >= _verify_deadline:
                                break
                            time.sleep(2)
                            continue
                        _ip_priv = is_rfc1918_ipv4(cur_ip)
                        # The sub-checks are evaluated
                        # individually (all pure readers of
                        # the captured text) and the last
                        # completed attempt's record is kept:
                        # when the deadline expires
                        # unverified, the failure dialog names
                        # the sub-check that failed instead of
                        # blaming an old address for every
                        # shape (user order 2027-01-03). The
                        # verdict itself is the same
                        # conjunction as before.
                        _v_ip = bool(cur_ip
                                     and strict_lan_ipv4(cur_ip)
                                     and _ip_priv)
                        _v_addr = proxy_setup_verified(
                            show_out or "", cur_ip, listen_ip)
                        _v_fw = firewall_rule_ok(fw_out or "")
                        _v_port = firewall_port_ok(fwp_out or "")
                        _v_full = firewall_full_ok(fwfull_out or "")
                        _v_suf = not (fwsuf_out or "").strip()
                        _v_lis = listener_ok(
                            lis_out or "", listen_ip=listen_ip)
                        _v_rc = (_rc3 == 0 and _rc4 == 0
                                 and _rc5 == 0 and _rc6 == 0)
                        _found = ""
                        _found_listen = ""
                        _ents = parse_portproxy_entries(
                            show_out or "")
                        for _ent in _ents:
                            if _ent[0] in (listen_ip, "0.0.0.0"):
                                _found_listen = _ent[0]
                                _found = _ent[1]
                                break
                        if not _found and _ents:
                            _found_listen = _ents[0][0]
                            _found = _ents[0][1]
                        _last_verify = {
                            "ip_ok": _v_ip, "addr_ok": _v_addr,
                            "fw_ok": _v_fw, "port_ok": _v_port,
                            "full_ok": _v_full,
                            "suffix_ok": _v_suf,
                            "listener_ok": _v_lis,
                            "rc_ok": _v_rc,
                            "found_addr": _found,
                            "found_listen": _found_listen,
                            "cur_ip": cur_ip or "",
                            "listen_ip": listen_ip}
                        if (_v_ip and _v_rc and _v_addr
                                and _v_fw and _v_port and _v_full
                                and _v_suf and _v_lis):
                            verified = True
                            break
                        if time.time() >= _verify_deadline:
                            break
                        time.sleep(2)
                    if not verified:
                        self._progress_done(_pre_spec)
                    else:
                        # Round 22: phase boundary - keep
                        # any dismissal for the rest of the
                        # serve operation.
                        self._progress_done_keep(_pre_spec)
                    if not verified:
                        _info = _last_verify
                        if _info is None and _last_timeout[0]:
                            _info = {
                                "timeout": _last_timeout[0],
                                "cur_ip": cur_ip or "",
                                "listen_ip": listen_ip}
                        self._fail_proxy_verify(_info)
                        return
                # The release binaries must be installed first.
                cmd = self._wsl_cmd("ensure-qhen-release.sh", distro=distro)
                self.logln("$ " + " ".join(str(c) for c in cmd))
                # Round 16: per-line estimate increments (the
                # _wsl_script_bg shape) plus a 15-second
                # heartbeat for this ensure step: its silent
                # sub-steps (bounded at up to 1,800 s inside
                # the 54,000 s budget) could otherwise leave
                # the progress dialog absent or frozen for
                # long stretches. The heartbeat is stopped
                # and joined in the line loop's finally below
                # and on the exception path - the same paths
                # that close this step's progress (round 15).
                _ensure_pct = [0.0]
                _ensure_hb_stop = threading.Event()

                def _ensure_heartbeat():
                    while not _ensure_hb_stop.wait(15):
                        _ensure_pct[0] = max(
                            _ensure_pct[0],
                            min(95.0, _ensure_pct[0] + 1.0))
                        self._progress_post(
                            ("u_serve_start", {}),
                            _ensure_pct[0], True)

                _ensure_hb = threading.Thread(
                    target=_ensure_heartbeat, daemon=True)
                try:
                    _ensure_hb.start()
                except Exception as exc:  # noqa: BLE001
                    _ensure_hb_stop.set()
                    _ensure_hb = None
                    self.logln(
                        f"ERROR: heartbeat start failed: {exc}")
                    self._progress_done(("u_serve_start", {}))
                    self._fail("help_serve")
                    return
                try:
                    proc, lines = popen_lines(
                        cmd, creationflags=0x08000000)
                    # Outer deadline ENSURE_RELEASE_BUDGET_S:
                    # the same ensure-release budget as
                    # _wsl_script_bg (see its derivation).
                    _wd_done, _wd_state = _arm_popen_watchdog(
                        proc, ENSURE_RELEASE_BUDGET_S)
                    _wd_start = time.monotonic()
                    try:
                        for line in lines:
                            self.logln(line.rstrip())
                            pp = parse_progress_pct(line)
                            if pp is not None:
                                _ensure_pct[0] = max(
                                    _ensure_pct[0], min(99.0, pp))
                                self._progress_post(
                                    ("u_serve_start", {}),
                                    _ensure_pct[0], False)
                            else:
                                _ensure_pct[0] = max(
                                    _ensure_pct[0],
                                    min(95.0, _ensure_pct[0] + 0.5))
                                self._progress_post(
                                    ("u_serve_start", {}),
                                    _ensure_pct[0], True)
                    except Exception:
                        _wd_done.set()
                        _ensure_hb_stop.set()
                        if _ensure_hb is not None:
                            _ensure_hb.join(timeout=3)
                        raise
                    # Round 18: bounded wait, watchdog
                    # still armed across it.
                    _rc = _bounded_popen_wait(
                        proc, _wd_done, _wd_state,
                        ENSURE_RELEASE_BUDGET_S, _wd_start)
                    _ensure_hb_stop.set()
                    if _ensure_hb is not None:
                        _ensure_hb.join(timeout=3)
                    self._progress_done_keep(("u_serve_start", {}))
                    if _wd_state["timed_out"]:
                        self.logln(
                            "ERROR: ensure-release timed out")
                        # Round 23: terminal close - the
                        # keep-close above restored the
                        # dismissal, and this failure exit
                        # must discard it, not leak it.
                        self._progress_done(
                            ("u_serve_start", {}))
                        self._fail("help_serve")
                        return
                    if _rc != 0:
                        # Round 23: terminal close, as
                        # above.
                        self._progress_done(
                            ("u_serve_start", {}))
                        self._fail("help_serve")
                        return
                except Exception as exc:  # noqa: BLE001
                    self.logln(f"ERROR: {exc}")
                    # Round 15: close the ensure step's
                    # progress on the exception path too (on
                    # the success path _progress_done sits
                    # after the line loop); leaving _prog_spec
                    # bound would block other operations'
                    # progress posts. Round 16: the ensure
                    # heartbeat stops here too, on this path.
                    _ensure_hb_stop.set()
                    if _ensure_hb is not None:
                        _ensure_hb.join(timeout=3)
                    self._progress_done(("u_serve_start", {}))
                    self._fail("help_serve")
                    return
                # Snapshot the serve log's last SERVE_SESSION
                # epoch BEFORE this launch: afterwards, only a
                # strictly newer epoch proves THIS launch
                # started (a leftover serve from a previous
                # attempt must not prove a launch that failed
                # instantly). No snapshot, no marker-based
                # success: a failed read is retried within the
                # budget, and the serve start fails when no
                # snapshot can be read at all - accepting any
                # in-window marker without a snapshot is the
                # exact stale-session acceptance this snapshot
                # exists to prevent.
                _pre_epoch = None
                _snap_deadline = time.time() + 120
                # Round 21: the snapshot loop below can also
                # retry silently for the full 120 s - it gets
                # its own serve progress coverage (the ensure
                # step's progress above is already closed) and
                # a ~15 s heartbeat log line.
                _snap_spec = ("u_serve_start", {})
                _snap_pct = [0.0]
                _snap_last_log = [time.monotonic()]
                _snap_exc_count = [0]
                try:
                    self._progress_post(_snap_spec, 0, True)
                except Exception as exc:  # noqa: BLE001
                    # Round 28: a phase-initial post
                    # outside any try ended the whole
                    # serve start in _spawn's generic
                    # wrapper (one ERROR line, no
                    # verdict). Log and continue into
                    # the phase.
                    try:
                        self.logln(
                            "ERROR: serve snapshot initial "
                            f"progress post failed: {exc}")
                    except Exception:
                        pass
                while _pre_epoch is None:
                    _snap_pct[0] = max(
                        _snap_pct[0],
                        min(95.0, _snap_pct[0] + 5.0))
                    try:
                        self._progress_post(
                            _snap_spec, _snap_pct[0], True)
                    except Exception as exc:  # noqa: BLE001
                        # Round 30: same class as the
                        # pre-verify loop post above -
                        # the snapshot loop's loop-top
                        # post was unwrapped. Log and
                        # continue.
                        try:
                            self.logln(
                                "ERROR: serve snapshot loop "
                                "progress post failed: "
                                f"failed: {exc}")
                        except Exception:
                            pass
                    if time.monotonic() - _snap_last_log[0] >= 15:
                        _snap_last_log[0] = time.monotonic()
                        self.logln(
                            "SERVE: reading the serve log "
                            "snapshot before launch...")
                    # Round 17: each capture's timeout is
                    # capped by the REMAINING snapshot budget
                    # (5 s floor), so one capture cannot
                    # overrun the 120 s budget by a full
                    # 30 s; an exhausted budget exits through
                    # the failure path below.
                    _snap_rem = _snap_deadline - time.time()
                    if _snap_rem <= 0:
                        self.logln(
                            "SERVE: could not read the serve "
                            "log snapshot; serve start failed")
                        self._progress_done(_snap_spec)
                        self._fail("help_serve")
                        return
                    try:
                        # Round 20: the capture reports the
                        # log's existence explicitly
                        # (serve_snapshot_cmd): a MISSING log
                        # is a valid epoch-0 snapshot - the
                        # log is created only by
                        # serve-proxy.sh at launch, so a plain
                        # cat on a first-ever run exits 1
                        # forever and Serve Start could never
                        # fire. A present-but-unreadable log
                        # or any other capture failure keeps
                        # _pre_epoch None and is retried until
                        # the deadline fails the start, exactly
                        # as before.
                        _rc0, _pre_text, _e0 = run_capture(
                            ["wsl.exe", *wsl_distro_segment(distro),
                             "--exec", "bash", "-c",
                             serve_snapshot_cmd()],
                            timeout=max(5, min(
                                30, int(_snap_rem))),
                            creationflags=0x08000000)
                        _snap_epoch = parse_serve_snapshot(
                            _rc0, _pre_text)
                        if _snap_epoch is not None:
                            _pre_epoch = _snap_epoch
                            break
                    except Exception as exc:  # noqa: BLE001
                        # Round 21: capture exceptions are
                        # logged - the first one here, and
                        # the final one via the deadline
                        # failure line below - instead of a
                        # bare swallow every 2 s.
                        _snap_exc_count[0] += 1
                        if _snap_exc_count[0] == 1:
                            self.logln(
                                "ERROR: serve log snapshot "
                                f"capture failed: {exc}")
                    if time.time() >= _snap_deadline:
                        self.logln(
                            "SERVE: could not read the serve "
                            "log snapshot; serve start failed")
                        self._progress_done(_snap_spec)
                        self._fail("help_serve")
                        return
                    time.sleep(2)
                self._progress_done_keep(_snap_spec)
                launch_ts = time.time()
                try:
                    # Launch wsl.exe directly, in its own
                    # new console window. The earlier form
                    # went through cmd /c start with a
                    # title argument; on the user's
                    # machine start treated that title as
                    # the program to find and showed its
                    # not-found dialog - the window never
                    # opened, the script never ran, and
                    # the verification below waited out
                    # its full window for a session that
                    # could not exist (2027-01-03). No
                    # cmd, no start, no title: the same
                    # separate window, the same arguments.
                    # The command runs via --exec, so no
                    # default shell re-parses it and a $
                    # or backtick in the script path
                    # cannot rewrite it (audit T3-D5).
                    subprocess.Popen(
                        ["wsl.exe", *wsl_distro_segment(distro),
                         "--exec", "bash",
                         win_to_wsl_path(path)],
                        stdin=subprocess.DEVNULL,
                        creationflags=CREATE_NEW_CONSOLE)
                except Exception as exc:  # noqa: BLE001
                    self.logln(f"ERROR: {exc}")
                    # Round 23: terminal close after the
                    # snapshot keep-close, as above.
                    self._progress_done(("u_serve_start", {}))
                    self._fail("help_serve")
                    return
                # Starting the window proves nothing; the server
                # itself must be running a few seconds later.
                # Round 19: this ~120 s verification loop is
                # no longer silent - a progress dialog owned
                # by this operation (the ensure step's
                # pattern: default owner capture at post time
                # while the guard is held) stays open for the
                # phase, updated per iteration, and a log line
                # is emitted at least every ~15 seconds.
                # Acceptance logic and budgets are unchanged.
                _verify_spec = ("u_serve_start", {})
                _verify_pct = [0.0]
                _verify_last_log = [time.monotonic()]
                try:
                    self._progress_post(_verify_spec, 0, True)
                except Exception as exc:  # noqa: BLE001
                    # Round 28: a phase-initial post
                    # outside any try ended the whole
                    # serve start in _spawn's generic
                    # wrapper (one ERROR line, no
                    # verdict). Log and continue into
                    # the phase.
                    try:
                        self.logln(
                            "ERROR: serve verify initial "
                            f"progress post failed: {exc}")
                    except Exception:
                        pass
                try:
                    for _i in range(20):
                        if time.time() - launch_ts > 120:
                            break  # a hung WSL must not hold
                            # the operation guard through many
                            # minutes of capture timeouts
                        time.sleep(1)
                        _verify_pct[0] = max(
                            _verify_pct[0],
                            min(95.0, _verify_pct[0] + 5.0))
                        self._progress_post(
                            _verify_spec, _verify_pct[0], True)
                        if time.monotonic() - _verify_last_log[0] >= 15:
                            _verify_last_log[0] = time.monotonic()
                            self.logln(
                                "SERVE: waiting for the new "
                                "serve session to start...")
                        # Round 17: cap each capture by the
                        # remaining 120 s budget (5 s floor),
                        # recomputed per capture - one
                        # iteration spends two captures and
                        # must not overrun the budget by ~61 s.
                        _rem2 = 120 - (time.time() - launch_ts)
                        if _rem2 <= 0:
                            break
                        _rc2, _o2, _e2 = run_capture(
                            ["wsl.exe", *wsl_distro_segment(distro),
                             "--exec", "pgrep", "-x", "qhen_serve"],
                            timeout=max(5, min(30, int(_rem2))),
                            creationflags=0x08000000)
                        if _rc2 != 0:
                            continue
                        # A qhen_serve that was already running
                        # satisfies pgrep too: only a serve that
                        # wrote a NEW session marker to our log
                        # after this launch proves ours started.
                        # The acceptance window is +-300 s:
                        # the marker's epoch is a WSL-clock
                        # reading compared against the Windows
                        # clock, and WSL clock skew after
                        # sleep/resume must not false-fail a
                        # correctly started serve (a session
                        # older than 5 minutes is still
                        # rejected as stale).
                        _rem3 = 120 - (time.time() - launch_ts)
                        if _rem3 <= 0:
                            break
                        _rc3, _log_text, _e3 = run_capture(
                            ["wsl.exe", *wsl_distro_segment(distro),
                             "--exec", "bash", "-c",
                             f"cat {SERVE_LOG_WSL}"],
                            timeout=max(5, min(30, int(_rem3))),
                            creationflags=0x08000000)
                        _lt = _log_text or ""
                        # Round 31: line-anchored scan,
                        # as in parse_serve_snapshot.
                        _epoch = 0
                        for _ln2 in _lt.splitlines():
                            if _ln2.startswith(
                                    "SERVE_SESSION"):
                                _tk2 = _ln2.split()
                                if len(_tk2) >= 2 \
                                        and _tk2[1].isdigit():
                                    _epoch = int(_tk2[1])
                        if _epoch > _pre_epoch \
                                and int(launch_ts) - 300 <= _epoch \
                                <= int(time.time()) + 300:
                            self._progress_done(_verify_spec)
                            self._succeed()
                            return
                except Exception as exc:  # noqa: BLE001
                    self.logln(f"ERROR: {exc}")
                    self._progress_done(_verify_spec)
                    self._fail("help_serve")
                    return
                self._progress_done(_verify_spec)
                # The wait expired: the serve log's tail
                # goes into the failure dialog with the
                # guidance. When qhen_serve died at
                # startup, its error text is in the log
                # (the loop above read the log for the
                # marker alone and discarded the rest),
                # and serve-proxy.sh mirrors its early
                # errors there as SERVE_EARLY_ERROR lines;
                # the generic guidance names none of it.
                # One final read on a short budget; a
                # failed read falls back to the plain
                # failure.
                self.logln(
                    "SERVE: the serve session did not "
                    "start; reading the serve log...")
                _tail = ""
                try:
                    _rc4, _tail_text, _e4 = run_capture(
                        ["wsl.exe", *wsl_distro_segment(distro),
                         "--exec", "bash", "-c",
                         f"cat {SERVE_LOG_WSL}"],
                        timeout=10,
                        creationflags=0x08000000)
                    if _rc4 == 0:
                        _tail = serve_log_tail(_tail_text)
                except Exception as exc:  # noqa: BLE001
                    self.logln(f"ERROR: {exc}")
                if _tail:
                    self._fail(
                        "help_serve",
                        body_extra=(self.t("serve_tail_label")
                                    + "\n" + _tail))
                else:
                    self._fail("help_serve")
            self._spawn(worker)

        def _check_serve_log(self, purpose):
            if getattr(self, "_serve_check_busy", False):
                # Round 18: the round-17 serve-start
                # pattern - take this click's failure-log
                # mark first, then deliver the busy refusal
                # visibly through _fail_or_busy, not as a
                # log line only. (A read is already in
                # flight; a second reader could deliver its
                # verdict after this click's, logging a
                # stale decision last.)
                self._mark_here("serve")
                self._fail_or_busy("help_serve")
                return
            if getattr(self, "_op", None) is not None:
                # Round 18: same pattern for the
                # operation-held branch (a verdict read
                # under another operation's guard could be
                # applied against that operation's state).
                self._mark_here("serve")
                self._fail_or_busy("help_serve")
                return
            distro = self._distro()
            _distro_raw = self.distro_var.get()
            _branch = self.branch
            """Read the WSL serve log and classify it (background).

            purpose is "update" (PUP decision) or "shell" (SHELL_OK).
            The verdict is delivered through the upd queue.
            """
            if not IS_WIN:
                self.logln(self.t("need_win"))
                return
            self._serve_check_busy = True

            def worker():
                # Round 21 (the round-19 _detect_adb
                # pattern, tokenless discipline: this check
                # holds no operation guard): an initial
                # progress post plus a 15-second heartbeat
                # while the 30 s capture runs; the progress
                # is closed by _on_serve_verdict on every
                # path, including the thread-start-failure
                # verdict posted by the starter below.
                # Round 22: the progress title follows the
                # check's purpose - the Update page's check
                # ("update") shows the Update title, the
                # Start page's check ("shell") the Start
                # title; _on_serve_verdict closes the same
                # spec computed from its purpose argument.
                _svc_spec = ("u_title", {}) if purpose == "update" else ("s_title", {})
                _svc_pct = [0.0]
                _svc_stop = threading.Event()

                def _svc_hb():
                    while not _svc_stop.wait(15):
                        _svc_pct[0] = max(
                            _svc_pct[0],
                            min(95.0, _svc_pct[0] + 1.0))
                        self._progress_post(
                            _svc_spec, _svc_pct[0], True,
                            owner=None)

                _svc_thread = threading.Thread(
                    target=_svc_hb, daemon=True)
                try:
                    _svc_thread.start()
                except Exception as exc:  # noqa: BLE001
                    self.logln(
                        f"ERROR: heartbeat start failed: {exc}")
                    _svc_stop.set()
                    _svc_thread = None
                # Round 25 (A7): the initial progress post
                # is wrapped - its failure must not kill
                # the check before its (already wrapped)
                # verdict post; log and continue into the
                # worker body.
                try:
                    self._progress_post(
                        _svc_spec, 0, True, owner=None)
                except Exception as exc:  # noqa: BLE001
                    try:
                        self.logln(
                            "ERROR: serve check progress post "
                            f"failed: {exc}")
                    except Exception:
                        pass

                def _svc_done():
                    _svc_stop.set()
                    if _svc_thread is not None:
                        _svc_thread.join(timeout=3)

                verdict = "none"
                try:
                    _rc, out_text, _err = run_capture(
                        ["wsl.exe", *wsl_distro_segment(distro),
                         "--exec", "bash", "-c", f"cat {SERVE_LOG_WSL}"],
                        timeout=30, creationflags=0x08000000)
                    verdict = parse_serve_log(out_text or "", purpose)
                except Exception as exc:  # noqa: BLE001
                    self.logln(f"ERROR: {exc}")
                _svc_posted = [False]
                # Round 25 (A6): the posted flag is set
                # BEFORE put - CPython's unbounded
                # Queue.put has no raise point after its
                # internal append/notify, so flag-before-
                # put plus a fallback-on-raise covers
                # every reachable path exactly once.
                def _svc_post(_payload, _fallback):
                    if _svc_posted[0]:
                        return
                    _svc_posted[0] = True
                    try:
                        self.upd_queue.put(("serve", _payload))
                    except Exception:
                        try:
                            self.upd_queue.put(
                                ("serve", _fallback))
                        except Exception:
                            # Round 31: direct release -
                            # the handler that clears the
                            # busy flag will never run.
                            # Round 33: also close the
                            # check's progress, as the
                            # handler would.
                            try:
                                self._serve_check_busy = False
                            except Exception:
                                pass
                            try:
                                self._progress_done(
                                    ("u_title", {})
                                    if purpose == "update"
                                    else ("s_title", {}))
                            except Exception:
                                pass
                            try:
                                self.logln(
                                    "ERROR: serve verdict "
                                    "delivery failed")
                            except Exception:
                                pass
                # Round 24 (D8): same finally safety net -
                # an exception in the tail still delivers
                # the failed ("none") verdict the
                # thread-start path posts, exactly once.
                try:
                    _svc_done()
                    _svc_post((purpose, verdict, distro, _branch,
                               _distro_raw),
                              (purpose, "none", distro, _branch,
                               _distro_raw))
                except Exception:  # noqa: BLE001
                    if not _svc_posted[0]:
                        _svc_post((purpose, "none", distro,
                                   _branch, _distro_raw),
                                  (purpose, "none", distro,
                                   _branch, _distro_raw))
                finally:
                    _svc_done()
            try:
                threading.Thread(target=worker, daemon=True).start()
            except Exception as exc:  # noqa: BLE001
                self._serve_check_busy = False
                self.logln(f"ERROR: {exc}")
                # Round 19: mirror the check starters'
                # failed-result pattern (rounds 17/18) -
                # post a failed ("none") verdict through
                # the queue in the worker's shape, carrying
                # the captured distro/branch/raw freshness
                # fields, so _on_serve_verdict delivers it
                # (it also clears _serve_check_busy).
                # Round 26 (B5): wrapped start-failure
                # delivery (UI thread) - _serve_check_busy
                # was already cleared above, so on failure
                # only the progress close (the spec
                # _on_serve_verdict would use) and an
                # ERROR log apply.
                try:
                    self.upd_queue.put(
                        ("serve", (purpose, "none", distro,
                                   _branch, _distro_raw)))
                except Exception as _pexc:  # noqa: BLE001
                    try:
                        self._progress_done(
                            ("u_title", {}) if purpose == "update"
                            else ("s_title", {}))
                    except Exception:
                        pass
                    try:
                        self.logln(
                            "ERROR: serve start-failure "
                            f"delivery failed: {_pexc}")
                    except Exception:
                        pass

        def _on_serve_verdict(self, purpose, verdict,
                              distro=None, branch=None,
                              distro_raw=None):
            # Round 21: close _check_serve_log's progress
            # here, on every verdict path (including
            # stale-drops below).
            # Round 33: the entry close is wrapped -
            # a queue-put failure here must not skip
            # the state release and verdict below.
            try:
                self._progress_done(("u_title", {}) if purpose == "update" else ("s_title", {}))
            except Exception as exc:  # noqa: BLE001
                try:
                    self.logln(
                        "ERROR: serve verdict progress close "
                        f"failed: {exc}")
                except Exception:  # noqa: BLE001
                    pass
            self._serve_check_busy = False
            if distro is not None:
                # Input-bound: the verdict was read for the
                # distro/branch captured at click time. If the
                # field or branch has since changed, the
                # verdict describes another configuration and
                # is dropped as stale.
                try:
                    _cur_distro = self._distro()
                    _cur_raw = self.distro_var.get()
                except Exception:
                    _cur_distro = None
                    _cur_raw = None
                # Round 15 freshness (the same pattern as
                # the Q-HEN check): accept when the current
                # _distro() equals the captured canonical
                # value, OR the field still holds the
                # captured raw value, OR the field holds the
                # captured canonical value; drop only when
                # none matches (or the branch changed).
                if not (distro == _cur_distro
                        or _cur_raw == distro_raw
                        or _cur_raw == distro) \
                        or branch != self.branch:
                    self.logln(
                        "SERVE: stale serve-log verdict dropped "
                        f"(read for distro={distro} branch={branch}; "
                        f"now distro={_cur_distro} "
                        f"branch={self.branch})")
                    return
            if purpose == "update":
                key = {"allow600": "u_ver_allow",
                       "blocked": "u_ver_blocked",
                       "shell_ok": "u_ver_shell"}.get(
                           verdict, "u_ver_none")
                # Round 18: the decision lines are logged
                # ONLY when no operation is currently
                # held - a guard-free check's lines must
                # not land inside a concurrently running
                # operation's failure-log slice. (State
                # updates above are unchanged.)
                if getattr(self, "_op", None) is None:
                    self.logln(self.t(key))
                    if verdict == "none":
                        self.logln(self.t("u_ver_manual"))
            else:  # shell
                if getattr(self, "_op", None) is None:
                    self.logln(self.t("s_shell_ok" if verdict == "shell_ok"
                                      else "s_shell_none"))

        def _wsl_ip(self, distro, timeout=60):
            """The WSL NAT address, validated, or None.

            The default route's source address is asked first
            (it is the interface Portal traffic uses); the
            `hostname -I` list is the fallback, filtered to
            the first real IPv4 address - its order is not
            guaranteed and it mixes in other interfaces.
            Outputs are logged: a wrong address used to pass
            its own read-back check, so the evidence matters.

            `timeout` bounds the WHOLE lookup, not each
            capture: the fallback capture gets only the time
            the first capture left, so a caller passing its
            remaining budget (the serve-start verification
            loop) is never overrun by two full captures.
            """
            _ip_deadline = time.monotonic() + timeout

            def _cap_ip():
                # Round 24: the grace discipline of the
                # verification-loop helpers (_cap_timeout /
                # _cap60): run_capture adds a 10 s post-kill
                # grace on top of the timeout, so a capture
                # given the raw remaining budget can overrun
                # the caller's deadline by that grace. Cap
                # at remaining-minus-grace while the
                # remainder exceeds the grace; below it keep
                # the helpers' minimum sane timeout.
                _rem = _ip_deadline - time.monotonic()
                if _rem > 10:
                    return max(1, int(_rem - 10))
                # Round 25 (A8): 0 sentinel at or below
                # the grace - the call sites treat it as
                # a failed capture (rc != 0, empty
                # output) without starting any capture.
                return 0
            _t_ip = _cap_ip()
            if _t_ip == 0:
                rc, out, err = -1, "", ""
            else:
                rc, out, err = run_capture(
                    ["wsl.exe", *wsl_distro_segment(distro),
                     "--exec", "bash", "-c",
                     "ip -4 route get 1.1.1.1 2>/dev/null | head -1"],
                    timeout=_t_ip,
                    creationflags=0x08000000)
            self.logln(f"WSL-IP route: rc={rc} out={(out or '').strip()} "
                       f"err={(err or '').strip()}")
            # Round 27: a failed capture's output is not
            # evidence - both parses are gated on rc == 0,
            # like every other verdict-bearing capture in
            # the proxy path (a partial line from a dying
            # wsl.exe could otherwise name a wrong but
            # RFC1918 address that the setup's own
            # read-back then "verifies").
            ip = parse_route_src(out or "") if rc == 0 else None
            if ip:
                return ip
            _t_ip = _cap_ip()
            if _t_ip == 0:
                rc, out, err = -1, "", ""
            else:
                rc, out, err = run_capture(
                    ["wsl.exe", *wsl_distro_segment(distro),
                     "--exec", "hostname", "-I"],
                    timeout=_t_ip,
                    creationflags=0x08000000)
            self.logln(f"WSL-IP hostname: rc={rc} out={(out or '').strip()} "
                       f"err={(err or '').strip()}")
            return pick_wsl_ip(out or "") if rc == 0 else None

        def _elevate_ps(self, ps_text, tag, timeout=300):
            """Write ps_text to a one-off file and run it
            elevated, returning the elevated exit code.

            The file name is unique per run and removed
            afterwards, so nothing predictable sits waiting
            for the UAC prompt. -PassThru makes the launcher
            report the elevated process's own exit code.
            """
            # Round 41: the tag is embedded in the
            # token file's name, whose stem becomes
            # the run-token id substituted into the
            # script - a tag carrying a placeholder
            # literal (or the protection sentinel)
            # would be rewritten by the substitutions
            # below and desynchronise the script's
            # recorded run-token id from the token
            # file, and a tag with path or quote
            # characters would break the file names.
            # Reduce it to a plain slug; the two
            # real call sites pass "setup"/"cleanup"
            # and are unchanged.
            tag = "".join(
                _tc if (("a" <= _tc <= "z")
                        or ("A" <= _tc <= "Z")
                        or ("0" <= _tc <= "9")
                        or _tc in "_-") else "_"
                for _tc in str(tag)) or "run"
            tag = tag.replace(
                "__RUN_TOKEN_PATH__",
                "__RUN-TOKEN-PATH__").replace(
                "__RUN_TOKEN_ID__",
                "__RUN-TOKEN-ID__")
            # Round 42: bound the slug's length -
            # the token file's name embeds it
            # next to the pid and a nanosecond
            # timestamp, and an unbounded tag
            # pushes the name past the filesystem
            # limit, failing the token write
            # before anything runs. The real
            # call sites' tags are far below
            # this bound and are unchanged.
            tag = tag[:32]
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            ps_file = DATA_DIR / (
                f"proxy-{tag}-{os.getpid()}-{time.time_ns()}.ps1")
            token_file = DATA_DIR / (
                f"proxy-{tag}-{os.getpid()}-{time.time_ns()}.token")
            token_file.write_text("ok", encoding="ascii")
            # The script runs only while its token file
            # exists. On a launcher timeout the token is
            # deleted (below), so a UAC prompt approved
            # minutes later starts a script that refuses to
            # run, instead of applying a setup the app has
            # already rolled back - or tearing down a later,
            # successful setup, for the cleanup script.
            token_path = str(token_file).replace("'", "''")
            # Round 40: the placeholder substitutions
            # are global replaces over a script body
            # that already embeds real DATA_DIR paths
            # (the ran marker, the cleanup result
            # file), and the token path itself is a
            # DATA_DIR path. If the app's own folder
            # path contained a literal placeholder
            # string, a replace would rewrite the
            # embedded paths - and the PATH replace
            # would be rewritten in turn by the ID
            # replace - corrupting the guard's path
            # (the script then refuses to run at
            # all). Order the steps so no replace
            # ever touches an already-inserted real
            # path: protect the body's embedded
            # DATA_DIR paths behind a sentinel that
            # cannot occur in a generated script,
            # substitute the ID first, then the
            # PATH, restore the sentinel, and only
            # then prepend the guard line.
            _dd40 = str(DATA_DIR).replace("'", "''")
            _sent40 = "\x01QHEN-DD-40\x01"
            if _sent40 not in ps_text:
                ps_text = ps_text.replace(_dd40, _sent40)
            else:
                _sent40 = ""
            # The run-token IDENTITY (the token file's stem,
            # unique per elevation): the proxy setup script
            # writes it into its ran marker, so a later
            # rollback can tell this run's marker from a
            # previous crashed run's.
            self._last_elevate_token_id = token_file.stem
            ps_text = ps_text.replace("__RUN_TOKEN_ID__",
                                      token_file.stem)
            ps_text = ps_text.replace("__RUN_TOKEN_PATH__",
                                      token_path)
            if _sent40:
                ps_text = ps_text.replace(_sent40, _dd40)
            ps_text = ("if (-not (Test-Path '" + token_path
                       + "')) { exit 3 }\n" + ps_text)
            ps_file.write_text(ps_text, encoding="utf-8-sig")
            timed_out = False
            try:
                # Round 33: the path sits inside a
                # SINGLE-quoted ArgumentList element
                # below ('-File','"<path>"') - the
                # double quotes are literal characters
                # inside that single-quoted string. In
                # a single-quoted PowerShell string the
                # apostrophe is the only special
                # character and is escaped by doubling;
                # $ and backtick are literal there, so
                # the double-quote escaping (ps_dq_
                # escape) both corrupted the path (a
                # spurious backtick before $/` made the
                # elevated -File target a nonexistent
                # file) and left an apostrophe in a
                # folder name terminating the string.
                ps_path = str(ps_file).replace("'", "''")
                ps = ("$p = Start-Process powershell -Verb RunAs "
                      "-Wait -PassThru -ArgumentList "
                      "'-NoProfile','-ExecutionPolicy','Bypass',"
                      f"'-File','\"{ps_path}\"'; "
                      "if ($p) { exit $p.ExitCode } else { exit 1 }")
                rc, _o, _e = run_capture(
                    ["powershell", "-NoProfile", "-Command", ps],
                    timeout=timeout, creationflags=0x08000000)
                self.logln(f"ELEVATE {tag}: rc={rc} "
                           f"err={(_e or '').strip()}")
                return rc
            except subprocess.TimeoutExpired:
                # The launcher is killed on timeout, but the
                # elevated child may still start later: leave
                # the script file in place (deleting it could
                # break that late run) and say so in the log.
                # Round 34: run_capture raises WITHOUT
                # starting a process for a non-positive
                # timeout (the rollback's 0-sentinel
                # path) - then no late start can occur,
                # the keep-the-file rationale does not
                # apply, and the finally below removes
                # the one-off script as usual.
                timed_out = timeout is None or timeout > 0
                _token_deleted = True
                try:
                    token_file.unlink(missing_ok=True)
                except Exception:
                    _token_deleted = False
                if _token_deleted:
                    self.logln(f"ELEVATE {tag}: timed out; its "
                               "run token was deleted, so a late "
                               "start will refuse to run")
                else:
                    self.logln(f"ELEVATE {tag}: timed out; its "
                               "run token could NOT be deleted, "
                               "so a late start can still run")
                raise
            finally:
                if not timed_out:
                    try:
                        ps_file.unlink(missing_ok=True)
                    except Exception:
                        pass
                    try:
                        token_file.unlink(missing_ok=True)
                    except Exception:
                        pass

        # ---- proxy network setup on the Windows side ----
        def _setup_proxy(self):
            """NAT + port forwarding setup (administrator).

            Backs up .wslconfig and removes a mirrored setting, shuts
            WSL down so it picks the change up, reads the WSL IP, then
            runs the portproxy + firewall commands elevated.
            """
            if not IS_WIN:
                self.logln(self.t("need_win"))
                return
            _raw_start = self.distro_var.get()
            distro = self._distro()
            if not self._op_start("proxy",
                                  spec=("p_title", {})):
                return

            def worker():
                # Round 18 heartbeat (the _copy_out_bg
                # pattern): a 15-second progress post
                # while this operation's long waits run,
                # owned by THIS operation's token; the
                # finally below stops and joins it and
                # closes the progress on every path,
                # including exceptions.
                _hb_tok = self._op[1] if getattr(
                    self, "_op", None) else None
                _hb_spec = ("p_title", {})
                _hb_pct = [0.0]
                _hb_stop = threading.Event()

                def _hb_fn():
                    while not _hb_stop.wait(15):
                        _hb_pct[0] = max(
                            _hb_pct[0],
                            min(95.0, _hb_pct[0] + 1.0))
                        self._progress_post(
                            _hb_spec, _hb_pct[0], True,
                            owner=_hb_tok)

                _hb = threading.Thread(
                    target=_hb_fn, daemon=True)
                try:
                    _hb.start()
                except Exception as exc:  # noqa: BLE001
                    # Round 21 (the _wsl_script_bg
                    # precedent): a heartbeat that cannot
                    # start is reported loudly and the
                    # operation fails through its existing
                    # failure path; the guard is released by
                    # _spawn's finally on this return.
                    _hb_stop.set()
                    _hb = None
                    self.logln(
                        f"ERROR: heartbeat start failed: {exc}")
                    self._progress_done(_hb_spec)
                    self._fail("help_proxy")
                    return
                try:
                    cfg = Path.home() / ".wslconfig"
                    cfg_backup = None
                    cfg_orig = None
                    cfg_enc = "utf-8"
                    cfg_bom = b""
                    listen_ip = lan_ipv4() or "0.0.0.0"
                    _prev_marker = (DATA_DIR
                                    / "proxy-setup-ran.prev.txt")
                    _prev_moved = [False]
                    _setup_token = [None]
                    if listen_ip != "0.0.0.0" and not (
                            strict_lan_ipv4(listen_ip)
                            and is_rfc1918_ipv4(listen_ip)):
                        self.logln(
                            "PROXY: listen address "
                            f"{listen_ip} is not a LAN address; "
                            "using 0.0.0.0")
                        listen_ip = "0.0.0.0"
                    ran_marker = DATA_DIR / "proxy-setup-ran.txt"
                    prior_forwards = []
                    prior_fw = None
                    prior_fw_by_name = None
                    wsl_ip_ref = [None]

                    def rollback():
                        # Round 18: phase post - rollback.
                        _hb_pct[0] = max(_hb_pct[0], 85.0)
                        try:
                            self._progress_post(
                                _hb_spec, _hb_pct[0], True,
                                owner=_hb_tok)
                        except Exception as exc:  # noqa: BLE001
                            # Round 31: this post sat
                            # outside any try - a raise
                            # aborted the rollback itself
                            # before any restore step and
                            # skipped the caller's _fail.
                            # Log and continue INTO the
                            # rollback.
                            try:
                                self.logln(
                                    "ERROR: proxy rollback initial "
                                    "progress post "
                                    f"failed: {exc}")
                            except Exception:
                                pass
                        _rb_deadline = time.time() + 180

                        def _cap_rb():
                            # Each capture is capped at the
                            # REMAINING rollback budget, not a
                            # fresh 60 s (the definition below in
                            # the firewall section is the same
                            # helper, kept where it was written).
                            # Round 22: minus the 10 s
                            # post-kill grace inside
                            # run_capture, so a timed-out
                            # capture plus its grace lands
                            # inside the stated budget.
                            # Round 25 (A8): 0 sentinel at or
                            # below the grace - run_capture
                            # refuses it without starting, and
                            # the capture's except path treats
                            # it as a failed capture.
                            _rem = _rb_deadline - time.time()
                            if _rem > 10:
                                return max(1, int(min(60, _rem - 10)))
                            return 0
                        # A failed setup leaves nothing half-done:
                        # the original .wslconfig bytes go back,
                        # and the rules are removed again.
                        if cfg_backup is not None and cfg_orig is not None:
                            try:
                                cfg.write_bytes(cfg_orig)
                                self.logln("PROXY: .wslconfig restored "
                                           "from the backup")
                                # The restored config takes effect
                                # only at the next WSL start.
                                try:
                                    run_capture(
                                        ["wsl.exe", "--shutdown"],
                                        timeout=60,
                                        creationflags=0x08000000)
                                except Exception:
                                    pass
                            except Exception as exc:  # noqa: BLE001
                                self.logln(f"ERROR: restore: {exc}")
                        # Cleanup needs its own elevation, so it
                        # runs only when the setup script really
                        # started FOR THIS RUN: the marker must
                        # carry this run's token (written by the
                        # setup script from _elevate_ps's
                        # substitution). A marker with a different
                        # or absent token is a previous run's
                        # record, not this run's setup.
                        _marker_text0 = ""
                        try:
                            _marker_text0 = ran_marker.read_text(
                                encoding="utf-8", errors="replace")
                        except Exception:
                            pass
                        _marker_belongs = bool(
                            _setup_token[0]
                            and ("run-token-" + _setup_token[0])
                            in _marker_text0)
                        if not _marker_belongs:
                            if ran_marker.exists():
                                self.logln(
                                    "PROXY: ran marker is not this "
                                    "run's; cleanup skipped")
                            # This run aborted before its own
                            # setup wrote a marker (or the
                            # elevation failed): restore the
                            # moved-aside previous marker, so the
                            # previous run's record survives.
                            if _prev_moved[0] \
                                    and not ran_marker.exists():
                                try:
                                    _prev_marker.replace(ran_marker)
                                    _prev_moved[0] = False
                                except Exception:
                                    pass
                        if _marker_belongs:
                            _rc_clean = None
                            _marker_text = ""
                            try:
                                _marker_text = ran_marker.read_text(
                                    encoding="utf-8", errors="replace")
                            except Exception:
                                pass
                            _result_file = (DATA_DIR
                                            / "proxy-cleanup-result.txt")
                            try:
                                _result_file.unlink(missing_ok=True)
                            except Exception:
                                pass
                            if time.time() > _rb_deadline:
                                self.logln(
                                    "PROXY: rollback time budget "
                                    "exceeded; cleanup skipped, "
                                    "setup marker kept")
                                return
                            # Round 23: cap the cleanup
                            # elevation like the helpers -
                            # the remaining budget minus the
                            # 10 s post-kill grace whenever
                            # the remainder exceeds the
                            # grace, so the grace cannot
                            # overrun the 180 s rollback
                            # budget (existing floor otherwise).
                            _rem_clean = _rb_deadline - time.time()
                            # Round 27: the 0-sentinel
                            # discipline of the round-25
                            # capture helpers for this
                            # elevation too - at or below the
                            # 10 s post-kill grace the
                            # timeout is 0, run_capture
                            # raises without starting, and
                            # the cleanup counts as failed
                            # (the verification below then
                            # keeps the marker) instead of
                            # overrunning the 180 s rollback
                            # budget by the grace.
                            _clean_timeout = (
                                max(1, int(_rem_clean - 10))
                                if _rem_clean > 10 else 0)
                            try:
                                _rc_clean = self._elevate_ps(
                                    build_proxy_cleanup_ps(
                                        listen_ip,
                                        restore=prior_forwards,
                                        restore_fw=prior_fw,
                                        restore_fw_by_name=prior_fw_by_name,
                                        stop_iphlpsvc=(
                                            "iphlpsvc-was-stopped"
                                            in _marker_text)),
                                    "cleanup",
                                    timeout=_clean_timeout)
                                if _rc_clean != 0:
                                    self.logln(
                                        "PROXY: cleanup exit code "
                                        f"{_rc_clean}")
                            except Exception as exc:  # noqa: BLE001
                                self.logln(f"ERROR: cleanup: {exc}")
                            # The rollback itself is verified,
                            # not assumed: re-read the forwarding
                            # state. The ran marker is kept when
                            # anything the setup created is still
                            # in place, so the residue stays on
                            # record instead of being erased with
                            # the marker.
                            _resid = []
                            # Residue counts as verified-absent
                            # ONLY when the re-read capture
                            # succeeded (rc == 0, no exception) -
                            # mirroring the firewall check below.
                            # A failed capture leaves the residue
                            # unknown, and the ran marker is then
                            # NOT cleared.
                            _resid_verified = not wsl_ip_ref[0]
                            if wsl_ip_ref[0] \
                                    and time.time() <= _rb_deadline:
                                try:
                                    _rcR, rb_out, _eR = run_capture(
                                        ["netsh", "interface",
                                         "portproxy", "show", "v4tov4"],
                                        timeout=_cap_rb(),
                                        creationflags=0x08000000)
                                    if _rcR == 0:
                                        _resid_verified = True
                                        for _e in \
                                                parse_portproxy_entries(
                                                        rb_out or ""):
                                            if _e[1] == wsl_ip_ref[0] \
                                                    and _e not in \
                                                    prior_forwards:
                                                _resid.append(_e)
                                except Exception:
                                    _resid_verified = False
                            elif wsl_ip_ref[0]:
                                _resid_verified = False
                            if _resid:
                                self.logln(
                                    "PROXY: rollback incomplete; "
                                    f"still forwarded: {_resid}")
                            # The rollback is only complete when
                            # every part verifies: the cleanup
                            # script's own result file says ok, the
                            # firewall state matches what should
                            # remain (our rule gone, or a restored
                            # pre-existing rule back with its old
                            # port), and the restored .wslconfig
                            # is byte-identical to the backup.
                            _clean_ok = False
                            # Round 22: the result must carry
                            # THIS cleanup run's token id (the
                            # token _elevate_ps recorded for
                            # the cleanup elevation), not just
                            # the bare ok verdict - a late
                            # result from a previous run's
                            # cleanup must not supply this
                            # run's _clean_ok.
                            _cleanup_token = getattr(
                                self, "_last_elevate_token_id",
                                None)
                            try:
                                _clean_ok = bool(
                                    _cleanup_token) and (
                                    _result_file.read_text(
                                        encoding="utf-8",
                                        errors="replace").strip()
                                    == f"ok run-token-{_cleanup_token}")
                            except Exception:
                                _clean_ok = False
                            _fw_ok = True

                            def _cap_rb():
                                # Each per-name capture is capped
                                # at the REMAINING rollback budget
                                # (the _cap_timeout discipline), not
                                # a fresh 60 s per name.
                                # Round 22: minus the 10 s
                                # post-kill grace (see the
                                # sibling helper above).
                                # Round 25 (A8): 0 sentinel at
                                # or below the grace (see the
                                # sibling helper above).
                                _rem = _rb_deadline - time.time()
                                if _rem > 10:
                                    return max(1, int(min(60, _rem - 10)))
                                return 0
                            try:
                                if time.time() > _rb_deadline:
                                    raise RuntimeError(
                                        "rollback time budget "
                                        "exceeded")
                                # Re-capture the FULL name set
                                # (base + -2..-8), regardless of
                                # the prior pair count, and merge
                                # before comparing: the cleanup
                                # script's suffixed removals are
                                # unverified in-script, so this
                                # full-set re-capture IS the
                                # verification - any suffixed rule
                                # surviving cleanup makes the
                                # comparison fail and the marker
                                # is kept.
                                _fw_names = fw_rule_names()
                                _rcW = 0
                                _fw_captures = []
                                _fw_raws = []
                                for _nm in _fw_names:
                                    if time.time() > _rb_deadline:
                                        # Budget exhausted: stop
                                        # capturing and treat the
                                        # check as failed (the
                                        # except below sets
                                        # _fw_ok False, marker kept).
                                        raise RuntimeError(
                                            "rollback time budget "
                                            "exceeded")
                                    _rcN, _fw_part, _eN = run_capture(
                                        ["powershell", "-NoProfile",
                                         "-Command",
                                         "Get-NetFirewallRule -Name '"
                                         + _nm
                                         + "' -ErrorAction SilentlyContinue"
                                         " | ForEach-Object { "
                                         "'Direction=' + $_.Direction; "
                                         "'Action=' + $_.Action; "
                                         "'Enabled=' + $_.Enabled; "
                                         "'Profile=' + $_.Profile; "
                                         "$_ | Get-NetFirewallPortFilter "
                                         "| ForEach-Object { "
                                         "'Protocol=' + $_.Protocol; "
                                         "'LocalPort=' + ($_.LocalPort -join ',') }; "
                                         "$_ | Get-NetFirewallAddressFilter "
                                         "| ForEach-Object { "
                                         "'LocalAddress=' + "
                                         "($_.LocalAddress -join ','); "
                                         "'RemoteAddress=' + "
                                         "($_.RemoteAddress -join ',') } }"],
                                        timeout=_cap_rb(),
                                        creationflags=0x08000000)
                                    # A completed capture with
                                    # NO output and NO error text
                                    # is "the name is absent",
                                    # whatever its exit code:
                                    # querying a rule name that
                                    # does not exist exits 1
                                    # silently on the user's
                                    # Windows, and poisoning _rcW
                                    # with it made every rollback
                                    # re-verification fail there
                                    # (firewall_ok False in the
                                    # 2027-01-03 rollback
                                    # records). A capture that
                                    # produced output or error
                                    # text stays poisonous; a
                                    # timeout raises into the
                                    # except below.
                                    if _rcN != 0 and (
                                            (_fw_part or "").strip()
                                            or (_eN or "").strip()):
                                        _rcW = _rcN
                                    _fw_raws.append(_fw_part or "")
                                    _fw_captures.append(
                                        parse_firewall_rule(
                                            _fw_part or ""))
                                _now_rule = merge_fw_rule_captures(
                                    _fw_captures)
                                # Round 24: per-name re-capture
                                # view, kept alongside the merged
                                # view - the merged compare alone
                                # cannot see a wrong rule-level
                                # field on a suffixed rule or a
                                # pair<->field binding swapped
                                # between two suffixed names.
                                _now_by_name = {
                                    _nm: _par
                                    for _nm, _par in zip(
                                        _fw_names, _fw_captures)}
                                # Round 18: the setup-side prior-capture
                                # gate, applied to the re-capture - a
                                # present-but-unparseable capture (base
                                # or suffixed) must FAIL the
                                # re-verification, not parse to None and
                                # read as "absent" (marker kept, failure
                                # logged through the _fw_ok False path).
                                _fw_unparseable = any(
                                    fw_capture_is_unparseable(_raw, _par)
                                    for _raw, _par in zip(
                                        _fw_raws, _fw_captures))
                                if prior_fw is None:
                                    # "Gone" requires a capture that
                                    # actually ran AND found no rule:
                                    # an empty/failed capture must
                                    # not read as success.
                                    _fw_ok = (_rcW == 0
                                              and not _fw_unparseable
                                              and _now_rule is None)
                                else:
                                    # Compared under Windows
                                    # read-back normalisation
                                    # (protocol 6<->TCP, profile
                                    # as an unordered set): the
                                    # raw captures are unchanged.
                                    # A non-zero capture rc on ANY
                                    # re-captured name fails the
                                    # verification here too, not
                                    # only in the prior_fw-is-None
                                    # branch: a failed capture makes
                                    # the merged rule untrustworthy.
                                    # Round 24: ALSO compare
                                    # per name - for each name
                                    # in the prior by-name
                                    # capture, the re-captured
                                    # rule for THAT name must
                                    # match that name's own
                                    # prior capture (fields +
                                    # that name's pair set).
                                    _per_name_ok = True
                                    if prior_fw_by_name:
                                        # Round 25 (A2): compare
                                        # only RULE-LEVEL fields
                                        # per name - the pair-
                                        # bearing keys are
                                        # excluded from both
                                        # sides, because the
                                        # generator restores
                                        # only a name's FIRST
                                        # pair under that name
                                        # (extra pairs go to
                                        # borrowed names), so a
                                        # per-name pair-set
                                        # compare falsely fails
                                        # correct restores.
                                        # Pair-set equality
                                        # across the whole
                                        # restore is covered by
                                        # the merged compare
                                        # below.
                                        _pn_excl = ("pairs",
                                                    "protocol",
                                                    "localport")
                                        for _pn, _prule in \
                                                prior_fw_by_name.items():
                                            _now_pn = _now_by_name.get(
                                                _pn)
                                            if _now_pn is None \
                                                    or not _prule:
                                                _per_name_ok = False
                                                break
                                            _filt_prior = {
                                                _k: _v for _k, _v
                                                in _prule.items()
                                                if _k not in _pn_excl}
                                            _filt_now = {
                                                _k: _v for _k, _v
                                                in _now_pn.items()
                                                if _k not in _pn_excl}
                                            if _filt_prior and \
                                                    not fw_rule_matches(
                                                        _filt_now,
                                                        _filt_prior):
                                                _per_name_ok = False
                                                break
                                    # Round 26 (B1): binding-
                                    # aware compare, conjoined
                                    # into the same _fw_ok (same
                                    # rc/unparseable gating and
                                    # marker-kept failure path):
                                    # the (fields, pair) multisets
                                    # of prior and re-capture
                                    # must be EQUAL, so a pair
                                    # swapped between two names
                                    # or a pair restored under a
                                    # borrowed name with wrong
                                    # rule-level fields fails
                                    # even though the per-name
                                    # fields compare and the
                                    # merged compare both pass.
                                    _now_binding = {
                                        _nm: _par
                                        for _nm, _par
                                        in _now_by_name.items()
                                        if _par}
                                    _binding_ok = bool(
                                        prior_fw_by_name) and \
                                        fw_binding_matches(
                                            prior_fw_by_name,
                                            _now_binding)
                                    _fw_ok = (_rcW == 0
                                              and not _fw_unparseable
                                              and _per_name_ok
                                              and _binding_ok
                                              and fw_rule_matches(
                                                  _now_rule, prior_fw))
                            except Exception:
                                _fw_ok = False
                            _cfg_ok = True
                            if cfg_backup is not None \
                                    and cfg_orig is not None:
                                try:
                                    _cfg_ok = (cfg.read_bytes()
                                               == cfg_orig)
                                except Exception:
                                    _cfg_ok = False
                            if _rc_clean == 0 and _resid_verified \
                                    and not _resid \
                                    and _clean_ok and _fw_ok and _cfg_ok:
                                try:
                                    ran_marker.unlink(missing_ok=True)
                                except Exception:
                                    pass
                                # This run's rollback completed:
                                # the moved-aside previous marker
                                # becomes the current marker again
                                # (the older residue is still
                                # outstanding and now has its
                                # record back).
                                if _prev_moved[0]:
                                    try:
                                        _prev_marker.replace(
                                            ran_marker)
                                        _prev_moved[0] = False
                                    except Exception:
                                        pass
                            else:
                                self.logln(
                                    "PROXY: rollback FAILED verification "
                                    f"(cleanup rc={_rc_clean} "
                                    f"result_ok={_clean_ok} "
                                    f"firewall_ok={_fw_ok} "
                                    f"wslconfig_ok={_cfg_ok}); setup "
                                    "marker kept, the proxy state "
                                    "needs a manual check")

                    try:
                        # Preconditions first, before anything is
                        # changed or stopped: the distro must exist
                        # and be WSL 2 (the NAT premise).
                        _rcL, list_out, _eL = run_capture(
                            ["wsl.exe", "--list", "--verbose"],
                            timeout=60, creationflags=0x08000000)
                        entries = parse_wsl_list(list_out or "")
                        self._distro_cache = entries
                        # Deliberately stricter than
                        # _check_wsl: a non-empty field value
                        # matching no installed entry (exact or
                        # case-insensitive) fails loudly here,
                        # edited or not - never a silent swap
                        # to another distro whose network
                        # config would then be mutated.
                        # (_check_wsl auto-picks only for the
                        # untouched pre-filled default.)
                        # distro_var is left unchanged on
                        # failure; an empty field keeps the
                        # pick behaviour.
                        _matched = None
                        for _e in entries:
                            _n = _e.get("name") or ""
                            if distro and _n.lower() == distro.lower():
                                _matched = _n
                                break
                        if distro and _matched is None:
                            self.logln(f"PROXY: distro {distro} not in "
                                       f"{[e['name'] for e in entries]}")
                            self._fail("help_proxy")
                            return
                        eff = _matched or pick_distro(entries, distro)
                        if eff is None:
                            self.logln(f"PROXY: distro {distro} not in "
                                       f"{[e['name'] for e in entries]}")
                            self._fail("help_proxy")
                            return
                        if eff != distro:
                            self.logln(f"PROXY: using distro {eff}")
                            # Round 26 (B5): wrapped
                            # delivery - one retry of the
                            # same payload, ERROR log on
                            # failure.
                            try:
                                self.upd_queue.put(
                                    ("distro_set",
                                     (eff, _raw_start)))
                            except Exception as _pexc:  # noqa: BLE001
                                try:
                                    self.upd_queue.put(
                                        ("distro_set",
                                         (eff, _raw_start)))
                                except Exception:
                                    try:
                                        self.logln(
                                            "ERROR: proxy "
                                            "distro_set delivery "
                                            f"failed: {_pexc}")
                                    except Exception:
                                        pass
                        ver = [e.get("version") for e in entries
                               if e["name"] == eff]
                        if ver and ver[0] != 2:
                            self.logln(f"PROXY: {eff} is WSL {ver[0]}; "
                                       "the proxy setup needs WSL 2")
                            self._fail("help_proxy")
                            return
                        # The setup deletes any existing forwards
                        # on this port: capture them first, so a
                        # rollback can put them back instead of
                        # leaving a previously working forwarding
                        # configuration deleted.
                        try:
                            _rcP, prior_out, _eP = run_capture(
                                ["netsh", "interface", "portproxy",
                                 "show", "v4tov4"],
                                timeout=60, creationflags=0x08000000)
                            if _rcP != 0:
                                raise RuntimeError(
                                    f"netsh show rc={_rcP}")
                            # ALL v4tov4 entries on this port,
                            # on any listen address (a second
                            # NIC, a stale DHCP address): the
                            # setup deletes them all, so all of
                            # them are captured for restore.
                            prior_forwards = list(
                                parse_portproxy_entries(
                                    prior_out or ""))
                        except Exception as exc:  # noqa: BLE001
                            self.logln(f"ERROR: prior rules: {exc}")
                            rollback()
                            self._fail("help_proxy")
                            return
                        # The setup also replaces any firewall
                        # rule under our fixed Name: capture its
                        # port first, so a rollback can put that
                        # rule back instead of only deleting ours.
                        try:
                            # The prior rule set is the base name
                            # PLUS the bounded suffix range: a
                            # multi-pair rule restored by an
                            # earlier rollback lives under -2, -3,
                            # ... as well, and capturing only the
                            # base name would treat just its first
                            # pair as the prior state (the setup
                            # then deletes every name, so the
                            # uncaptured pairs could never be
                            # restored). Absent suffixed rules are
                            # fine (empty capture); a capture ERROR
                            # on ANY name aborts (round 19).
                            _fw0_captures = []
                            _fw0_raws = []
                            _fw0_any_text = False
                            _fw0_incomplete = False
                            # Aggregate budget for the whole
                            # prior-capture loop (120 s, matching
                            # the verification loops): each capture
                            # gets only the REMAINING budget, and
                            # expiry is a capture failure - the
                            # except below aborts the setup before
                            # any mutation.
                            _fw0_deadline = time.time() + 120

                            def _cap_fw0():
                                # Round 22: capped at the
                                # remaining budget minus the
                                # 10 s post-kill grace inside
                                # run_capture, whenever the
                                # remainder exceeds the grace.
                                # Round 25 (A8): 0 sentinel at
                                # or below the grace -
                                # run_capture refuses it
                                # without starting, and the
                                # prior-capture except path
                                # treats it as a failed
                                # capture (setup aborts
                                # before any mutation).
                                _rem = _fw0_deadline - time.time()
                                if _rem > 10:
                                    return max(1, int(min(60, _rem - 10)))
                                return 0
                            for _fi, _fnm in enumerate(
                                    fw_rule_names()):
                                if time.time() > _fw0_deadline:
                                    raise RuntimeError(
                                        "prior firewall capture "
                                        "budget exceeded")
                                _rcF, fw0_out, _eF = run_capture(
                                    ["powershell", "-NoProfile",
                                     "-Command",
                                     "$ErrorActionPreference='Stop'; "
                                     "Get-NetFirewallRule -Name '"
                                     + _fnm
                                     + "' -ErrorAction SilentlyContinue"
                                     " | ForEach-Object { "
                                     "'Direction=' + $_.Direction; "
                                     "'Action=' + $_.Action; "
                                     "'Enabled=' + $_.Enabled; "
                                     "'Profile=' + $_.Profile; "
                                     "$_ | Get-NetFirewallPortFilter "
                                     "| ForEach-Object { "
                                     "'Protocol=' + $_.Protocol; "
                                     "'LocalPort=' + ($_.LocalPort -join ',') }; "
                                     "$_ | Get-NetFirewallAddressFilter "
                                     "| ForEach-Object { "
                                     "'LocalAddress=' + "
                                     "($_.LocalAddress -join ','); "
                                     "'RemoteAddress=' + "
                                     "($_.RemoteAddress -join ',') } }; "
                                     "'CaptureComplete=1'"],
                                    timeout=_cap_fw0(),
                                    creationflags=0x08000000)
                                # Round 28: the capture
                                # command appends a
                                # CaptureComplete sentinel
                                # after the pipeline and
                                # runs with EAP Stop, so
                                # the sentinel prints only
                                # when every statement ran
                                # without error. Rule text
                                # WITHOUT the sentinel is a
                                # truncated capture (e.g.
                                # the capture was killed at
                                # its timeout mid-stream):
                                # its parse cannot be
                                # trusted, however complete
                                # it looks - a two-filter
                                # rule cut after the first
                                # filter parses as a
                                # complete one-pair rule,
                                # and rollback would then
                                # "verify" against the
                                # truncated prior while the
                                # lost filter never returns.
                                _fw0_complete = any(
                                    _l.strip()
                                    == "CaptureComplete=1"
                                    for _l in
                                    (fw0_out or "").splitlines())
                                _fw0_text = "\n".join(
                                    _l for _l in
                                    (fw0_out or "").splitlines()
                                    if _l.strip()
                                    != "CaptureComplete=1")
                                if not _fw0_complete and (
                                        _fw0_text.strip()
                                        or _rcF == 0):
                                    _fw0_incomplete = True
                                _fw0_parsed = parse_firewall_rule(
                                    _fw0_text)
                                # Round 19: ANY name (not
                                # only the base) whose capture
                                # returns non-zero AND yields
                                # no captured rule aborts the
                                # setup before any mutation -
                                # recording it as "rule absent"
                                # would let the setup delete
                                # that rule with rollback unable
                                # to restore its pairs. A
                                # non-zero capture that still
                                # yielded a parseable rule keeps
                                # the previous behaviour.
                                if fw_prior_capture_aborts(
                                        _rcF, _fw0_parsed):
                                    raise RuntimeError(
                                        f"firewall capture rc={_rcF}")
                                if _fw0_text.strip():
                                    _fw0_any_text = True
                                _fw0_raws.append(_fw0_text)
                                _fw0_captures.append(_fw0_parsed)
                            # Absent (empty output) is fine for
                            # any name; PRESENT but unparseable
                            # (non-empty output parsing to None)
                            # is not - for a suffixed name just as
                            # for the base: proceeding would let
                            # the setup delete that rule and lose
                            # its pairs permanently, with rollback
                            # able to restore only what parsed.
                            if _fw0_incomplete:
                                raise RuntimeError(
                                    "prior firewall rule capture "
                                    "incomplete (truncated)")
                            if any(fw_capture_is_unparseable(_raw, _par)
                                   for _raw, _par in zip(
                                       _fw0_raws, _fw0_captures)):
                                raise RuntimeError(
                                    "prior firewall rule capture "
                                    "incomplete (unparseable)")
                            if _fw0_any_text:
                                prior_fw = merge_fw_rule_captures(
                                    _fw0_captures)
                                # Round 22: keep the per-name
                                # assignment too - generation
                                # must recreate each pair
                                # under the name it was
                                # captured from.
                                prior_fw_by_name = {
                                    _nm: _par
                                    for _nm, _par in zip(
                                        fw_rule_names(),
                                        _fw0_captures)
                                    if _par}
                                if prior_fw is None:
                                    # A rule exists under our
                                    # Name but its capture parses
                                    # incomplete: its prior state
                                    # is unknown, so abort loudly
                                    # BEFORE any mutation instead
                                    # of replacing it and inventing
                                    # defaults on restore.
                                    raise RuntimeError(
                                        "prior firewall rule "
                                        "capture incomplete")
                        except Exception as exc:  # noqa: BLE001
                            self.logln(f"ERROR: prior firewall: {exc}")
                            rollback()
                            self._fail("help_proxy")
                            return
                        # Round 18: phase post - the
                        # capture phase is done.
                        _hb_pct[0] = max(_hb_pct[0], 25.0)
                        self._progress_post(
                            _hb_spec, _hb_pct[0], True,
                            owner=_hb_tok)
                        # The rollback's cleanup script is
                        # generated NOW, before EVERY proxy
                        # mutation - the .wslconfig backup+rewrite,
                        # the WSL shutdown, the marker move and the
                        # elevated setup all come after this point
                        # (the prior-state captures above do not
                        # mutate anything): a prior rule whose pair
                        # count exceeds the bounded name set makes
                        # build_proxy_cleanup_ps raise, and that
                        # generation failure aborts the setup here
                        # instead of surfacing only inside a
                        # rollback after a mutation whose
                        # byte-equality check that path never
                        # evaluates.
                        try:
                            build_proxy_cleanup_ps(
                                listen_ip, restore=prior_forwards,
                                restore_fw=prior_fw,
                                restore_fw_by_name=prior_fw_by_name)
                        except Exception as exc:  # noqa: BLE001
                            self.logln(
                                f"ERROR: cleanup generation: {exc}")
                            rollback()
                            self._fail("help_proxy")
                            return
                        if cfg.is_file():
                            # Byte-exact handling: the file can
                            # hold non-UTF-8 text in other
                            # settings, and the backup must be the
                            # original bytes, not a re-encoding.
                            cfg_orig = cfg.read_bytes()
                            cfg_enc, cfg_bom = sniff_text_encoding(
                                cfg_orig)
                            try:
                                text = cfg_orig.decode(
                                    cfg_enc, "surrogateescape")
                            except Exception as exc:  # noqa: BLE001
                                # A truncated/odd-length UTF-16
                                # config: a handled file problem,
                                # before any mutation - abort with
                                # a clear line, bytes untouched.
                                self.logln(
                                    "WSLCONFIG: "
                                    f"{cfg} is unreadable "
                                    f"({type(exc).__name__}: {exc}); "
                                    "proxy setup aborted, the "
                                    "file was left untouched")
                                self._fail("help_proxy")
                                return
                            new_text, removed = strip_mirrored_wslconfig(
                                text)
                            if removed:
                                cfg_backup = cfg.with_name(
                                    ".wslconfig.qhen-backup")
                                n = 2
                                while cfg_backup.exists():
                                    cfg_backup = cfg.with_name(
                                        f".wslconfig.qhen-backup-{n}")
                                    n += 1
                                cfg_backup.write_bytes(cfg_orig)
                                cfg.write_bytes(cfg_bom
                                                + new_text.encode(
                                                    cfg_enc,
                                                    "surrogateescape"))
                                self.logln(
                                    "WSLCONFIG: mirrored removed, "
                                    f"backup: {cfg_backup}")
                        _rcS, _oS, _eS = run_capture(
                            ["wsl.exe", "--shutdown"], timeout=60,
                            creationflags=0x08000000)
                        self.logln(f"WSL shutdown: rc={_rcS} "
                                   f"err={(_eS or '').strip()}")
                        if _rcS != 0:
                            rollback()
                            self._fail("help_proxy")
                            return
                        wsl_ip = self._wsl_ip(eff)
                        wsl_ip_ref[0] = wsl_ip
                        _wsl_priv = is_rfc1918_ipv4(wsl_ip)
                        if not wsl_ip or not strict_lan_ipv4(wsl_ip) \
                                or not _wsl_priv:
                            self.logln(f"PROXY: no usable LAN WSL IPv4 "
                                       f"address (got {wsl_ip!r})")
                            rollback()
                            self._fail("help_proxy")
                            return
                        self.logln(f"PROXY: listen={listen_ip} "
                                   f"connect={wsl_ip}")
                        # Every capture and precondition has
                        # passed: only now may a stale ran-marker
                        # from an earlier setup be set aside - as
                        # a MOVE to the .prev file, not a delete:
                        # if this run's elevation fails or aborts
                        # before its own setup script writes a
                        # marker, rollback restores the .prev file
                        # as the marker, so the previous run's
                        # record survives. Any earlier abort (WSL
                        # shutdown failure, no usable WSL IP,
                        # capture failures) leaves the previous
                        # marker untouched.
                        try:
                            if ran_marker.exists():
                                _prev_marker.unlink(missing_ok=True)
                                ran_marker.replace(_prev_marker)
                                _prev_moved[0] = True
                        except Exception:
                            pass
                        # Round 18: phase post - the
                        # elevated setup runs next.
                        _hb_pct[0] = max(_hb_pct[0], 50.0)
                        self._progress_post(
                            _hb_spec, _hb_pct[0], True,
                            owner=_hb_tok)
                        try:
                            rc = self._elevate_ps(
                                build_proxy_setup_ps(
                                    wsl_ip, listen_ip,
                                    extra_listens=[e[0] for e
                                                   in prior_forwards]),
                                "setup")
                        finally:
                            # The token id is recorded by
                            # _elevate_ps BEFORE launch, so copy
                            # it on EVERY exit path - on
                            # TimeoutExpired the old after-call
                            # copy never ran and rollback skipped
                            # cleanup of a setup that may have
                            # applied.
                            _setup_token[0] = getattr(
                                self, "_last_elevate_token_id", None)
                        if rc != 0:
                            rollback()
                            self._fail_proxy_verify(
                                {"elevate_rc": rc})
                            return
                        # The launcher's exit code only says the
                        # elevated script ran; judge the setup by
                        # the state it was supposed to leave behind:
                        # the exact portproxy tuple, the firewall
                        # rule by its unique Name with the right
                        # port filter, and a live listener.
                        # Starting the IP Helper service does
                        # not bind the portproxy listener in the
                        # same instant, so the read-backs poll
                        # for a few seconds (the serve-start
                        # check polls the same way) instead of
                        # rolling a working setup back on a
                        # first-shot miss.
                        # Round 18: phase post -
                        # verification of the applied setup.
                        _hb_pct[0] = max(_hb_pct[0], 75.0)
                        self._progress_post(
                            _hb_spec, _hb_pct[0], True,
                            owner=_hb_tok)
                        verified = False
                        _verify_start = time.time()
                        show_out = fw_out = fwp_out = ""
                        lis_out = fwfull_out = ""
                        fwsuf_out = ""

                        def _cap_timeout():
                            # Round 22: remaining budget minus
                            # the 10 s post-kill grace inside
                            # run_capture, whenever the
                            # remainder exceeds the grace.
                            # Round 25 (A8): 0 sentinel at or
                            # below the grace - run_capture
                            # refuses it without starting, its
                            # TimeoutExpired lands in this
                            # loop's existing timeout handling,
                            # and the loop breaks to its
                            # deadline decision.
                            _rem = 120 - (time.time() - _verify_start)
                            if _rem > 10:
                                return max(1, int(min(60, _rem - 10)))
                            return 0
                        # Round 18: budget-driven, not
                        # attempt-count-driven - fast
                        # captures used to exhaust 10
                        # attempts in tens of seconds, long
                        # before the stated 120 s budget,
                        # and rolled back a setup whose
                        # listener had merely not appeared
                        # yet. Attempts now continue until
                        # the 120 s deadline (each attempt's
                        # captures are already capped by
                        # the remaining budget via
                        # _cap_timeout, and the inter-attempt
                        # sleep is kept).
                        _attempt = 0
                        _prior = {}
                        _last_attempt = None
                        while True:
                            if time.time() - _verify_start > 120:
                                break
                            _attempt += 1
                            # One attempt = six named read-back
                            # captures, run through
                            # run_named_captures: a capture that
                            # times out keeps its previous
                            # result and is recorded, the other
                            # captures still run, and nothing is
                            # wiped (user order 2027-01-03; the
                            # old all-or-nothing try reset every
                            # buffer on any single timeout,
                            # which made the 2027-01-03 setup
                            # failures undiagnosable). The four
                            # firewall captures are tokens for
                            # ONE bundled powershell invocation
                            # per attempt (firewall_bundle_cmd,
                            # run by _attempt_capture with the
                            # fixed FW_CAPTURE_TIMEOUT_S): as
                            # four separate processes they each
                            # paid the PowerShell / NetSecurity
                            # startup cost and timed out one
                            # after another inside the shrinking
                            # budget. Suffixed-rule absence is a
                            # COMPLETED suffix section with no
                            # names in it, whatever the name
                            # query's exit code was (see the
                            # verdict below).
                            _specs = [
                                ("portproxy",
                                 ["netsh", "interface", "portproxy",
                                  "show", "v4tov4"]),
                                ("firewall",
                                 ("fwbundle", "firewall")),
                                ("firewall_port",
                                 ("fwbundle", "firewall_port")),
                                ("listener",
                                 ["powershell", "-NoProfile",
                                  "-Command",
                                  "Get-NetTCPConnection -LocalPort "
                                  f"{PROXY_PORT} -State Listen "
                                  "-ErrorAction SilentlyContinue"
                                  " | Select-Object LocalAddress, "
                                  "LocalPort"]),
                                ("firewall_full",
                                 ("fwbundle", "firewall_full")),
                                ("firewall_suffix",
                                 ("fwbundle", "firewall_suffix")),
                            ]
                            _fw_bundle_cache = {}

                            def _attempt_capture(cmd):
                                # The four firewall tokens
                                # share ONE bundle run per
                                # attempt (its result - or its
                                # timeout - is cached and
                                # served to all four names, so
                                # a bundle timeout records all
                                # four as timed out, in spec
                                # order). Real command lists
                                # keep the budget-shrunk
                                # _cap_timeout.
                                if isinstance(cmd, tuple) \
                                        and cmd \
                                        and cmd[0] == "fwbundle":
                                    if "res" not in \
                                            _fw_bundle_cache \
                                            and "exc" not in \
                                            _fw_bundle_cache:
                                        try:
                                            _fw_bundle_cache[
                                                "res"] = \
                                                run_capture(
                                                    firewall_bundle_cmd(),
                                                    timeout=FW_CAPTURE_TIMEOUT_S,
                                                    creationflags=0x08000000)
                                        except subprocess.TimeoutExpired \
                                                as _texc:
                                            _fw_bundle_cache[
                                                "exc"] = _texc
                                    if "exc" in _fw_bundle_cache:
                                        raise _fw_bundle_cache["exc"]
                                    _brc, _bout, _berr = \
                                        _fw_bundle_cache["res"]
                                    return (
                                        _brc,
                                        split_firewall_bundle(
                                            _bout or "").get(
                                            cmd[1], ""),
                                        _berr)
                                return run_capture(
                                    cmd, timeout=_cap_timeout(),
                                    creationflags=0x08000000)

                            _res, _fails = run_named_captures(
                                _attempt_capture, _specs, _prior)
                            _prior = _res
                            _rc2, show_out, _e2 = _res["portproxy"]
                            _rc3, fw_out, _e3 = _res["firewall"]
                            _rc4, fwp_out, _e4 = _res["firewall_port"]
                            _rc5, lis_out, _e5 = _res["listener"]
                            _rc6, fwfull_out, _e6 = \
                                _res["firewall_full"]
                            _rc7, fwsuf_out, _e7 = \
                                _res["firewall_suffix"]
                            _last_attempt = (_res, _fails)
                            # Per-attempt record: every
                            # capture's rc (or TIMEOUT) and the
                            # stderr of failing captures, so a
                            # failed verification names its own
                            # cause in the log.
                            self.logln(
                                "PROXY-VERIFY attempt "
                                f"{_attempt}: "
                                + ", ".join(
                                    f"{_n}="
                                    + ("TIMEOUT"
                                       if (_n, "timeout") in _fails
                                       else f"rc={_res[_n][0]}")
                                    for _n, _c in _specs))
                            for _n, _kind in _fails:
                                self.logln(
                                    "PROXY-VERIFY attempt "
                                    f"{_attempt}: capture {_n} "
                                    "timed out; its previous "
                                    "result is kept")
                            for _n, _c in _specs:
                                _err_n = (_res[_n][2]
                                          or "").strip()
                                if _res[_n][0] not in (0, None) \
                                        and _err_n:
                                    self.logln(
                                        "PROXY-VERIFY attempt "
                                        f"{_attempt}: {_n} "
                                        f"stderr: {_err_n[:200]}")
                            if not _fails and _rc2 == 0 \
                                    and _rc3 == 0 \
                                    and _rc4 == 0 and _rc5 == 0 \
                                    and _rc6 == 0 \
                                    and proxy_setup_verified(
                                    show_out or "", wsl_ip,
                                    listen_ip) \
                                    and firewall_rule_ok(
                                        fw_out or "") \
                                    and firewall_port_ok(
                                        fwp_out or "") \
                                    and firewall_full_ok(
                                        fwfull_out or "") \
                                    and not (fwsuf_out or "").strip() \
                                    and listener_ok(
                                        lis_out or "",
                                        listen_ip=listen_ip):
                                verified = True
                                break
                            if time.time() - _verify_start > 120:
                                break  # wall-clock budget, in the
                                # style of _start_serve's 120 s
                                # guard: fail instead of looping
                            time.sleep(1)
                        self.logln("PORTPROXY:\n"
                                   + (show_out or "").strip())
                        self.logln("FIREWALL enabled: "
                                   + (fw_out or "").strip())
                        self.logln("FIREWALL port: "
                                   + (fwp_out or "").strip())
                        self.logln("LISTENER: "
                                   + (lis_out or "").strip())
                        if verified:
                            try:
                                ran_marker.unlink(missing_ok=True)
                            except Exception:
                                pass
                            if _prev_moved[0]:
                                # Verified success: the moved-aside
                                # previous marker is spent - the new
                                # setup is the current state, so the
                                # .prev record must not linger and
                                # resurrect a superseded marker.
                                try:
                                    _prev_marker.unlink(
                                        missing_ok=True)
                                    _prev_moved[0] = False
                                except Exception:
                                    pass
                            self._succeed()
                        else:
                            _info = proxy_setup_verify_info(
                                _last_attempt, wsl_ip, listen_ip)
                            rollback()
                            self._fail_proxy_verify(_info)
                    except Exception as exc:  # noqa: BLE001
                        self.logln(f"ERROR: {exc}")
                        rollback()
                        self._fail("help_proxy")
                finally:
                    _hb_stop.set()
                    if _hb is not None:
                        _hb.join(timeout=3)
                    self._progress_done(_hb_spec)
            self._spawn(worker)

        def _show_page(self, key, push=True):
            builders = {"m": self._page_menu, "w": self._page_welcome,
                        "b": self._page_branch,
                        "p": self._page_prepare, "e": self._page_esp,
                        "u": self._page_update, "s": self._page_start,
                        "l": self._page_later, "g": self._page_gsi,
                        "d": self._page_sideload, "a": self._page_finish,
                        "k": self._page_apk, "up": self._page_device_update,
                        "r": self._page_restore}
            if key not in builders:
                key = "m"
            self._page_gen = getattr(self, "_page_gen", 0) + 1
            _prev = self.page_key
            if push and self.page_key != key:
                self.nav_stack.append(self.page_key)
            if key == "m":
                self.nav_stack.clear()
            if key == "w" and (_prev == "m"
                               or not self.nav_stack):
                # The welcome page's only entry is the menu:
                # seed the stack so Back there returns to
                # the menu even after Next cleared it.
                self.nav_stack = ["m"]
            self.page_key = key
            for w in self.page_frame.winfo_children():
                w.destroy()
            flow = flow_keys_for(self.branch)
            if key in flow:
                self.step_label.config(text=self.t(
                    "step_of", a=flow.index(key) + 1,
                    b=len(flow)))
            else:
                self.step_label.config(text="")
            self._in_show_page = True
            try:
                self._refresh_steps()
            finally:
                self._in_show_page = False
            self.back_btn.config(
                state="normal" if self.nav_stack else "disabled")
            if key in flow:
                self.next_btn.config(
                    text=self.t("finish") if key == flow[-1]
                    else self.t("next"), state="normal")
            else:
                self.next_btn.config(text=self.t("next"), state="disabled")
            builders[key]()
            try:
                self.page_canvas.yview_moveto(0)
            except Exception:
                pass

        def _go_back(self):
            _now = time.monotonic()
            if _now - getattr(self, "_last_back_at", 0.0) < 0.4:
                return  # second half of a double-click: the
                # first click already went back one page.
            self._last_back_at = _now
            if self.nav_stack:
                self._show_page(self.nav_stack.pop(), push=False)

        def _on_next(self):
            _now = time.monotonic()
            if _now - getattr(self, "_last_next_at", 0.0) < 0.4:
                return  # the second half of a double-click:
                # the first click already moved one page, and
                # a second must not silently skip the next
                # page (the branch choice above all).
            self._last_next_at = _now
            flow = flow_keys_for(self.branch)
            if self.page_key == "w":
                self.nav_stack.clear()
            if self.page_key in ("w", "b"):
                self._done_steps.add(self.page_key)
            if self.page_key in flow:
                idx = flow.index(self.page_key)
                if idx >= len(flow) - 1:
                    self._on_close()
                else:
                    self._show_page(flow[idx + 1])

        def _title(self, parent, key):
            ttk.Label(parent, text=self.t(key), font=("TkDefaultFont", 12, "bold")).pack(fill="x", pady=(2, 6))

        def _body(self, parent, key, warn=False):
            ttk.Label(parent, text=one_sentence_per_line(self.t(key)), wraplength=int(820 * self.ui_scale), justify="left",
                      foreground="#b00020" if warn else "").pack(fill="x", pady=(2, 8))

        def _est(self, parent):
            """Per-page time estimate (improvement: show estimates)."""
            minutes = PAGE_EST_MINUTES[self.page_key]
            ttk.Label(parent, text=self.t("est_label", m=minutes),
                      wraplength=int(820 * self.ui_scale), justify="left").pack(fill="x", pady=(0, 6))

        # pages
        def _page_menu(self):
            f = self.page_frame; self._title(f, "m_title"); self._est(f)
            self._body(f, "m_body")
            self._body(f, "m_models")
            ttk.Button(f, text=self.t("m_start"),
                       command=self._enter_welcome).pack(
                           fill="x", pady=(6, 4))
            ttk.Button(f, text=self.t("m_apk"),
                       command=lambda: self._show_page("k")).pack(
                           fill="x", pady=4)
            ttk.Button(f, text=self.t("m_update"),
                       command=lambda: self._show_page("up")).pack(
                           fill="x", pady=4)
            ttk.Button(f, text=self.t("m_restore"),
                       command=lambda: self._show_page("r")).pack(
                           fill="x", pady=4)
            ttk.Button(f, text=self.t("m_credits"),
                       command=self._show_credits).pack(fill="x", pady=4)

        def _enter_welcome(self):
            """Enter the welcome page from the menu: a new
            run starts here, so the previous run's completions
            must not pre-light this run's step strip or its
            finish page. (Arriving via Back is not a new run
            and clears nothing.)"""
            if getattr(self, "_op", None):
                self.logln(self.t("op_busy"))
                self._show_dialog(self.t("app_title"),
                                  self.t("op_busy"),
                                  close_progress=False)
                return
            self._run_gen = getattr(self, "_run_gen", 0) + 1
            self._done_steps.clear()
            self._done_btn_ops.clear()
            self._show_page("w")

        def _show_credits(self):
            """Credits as a centered dialog (menu item)."""
            self._show_dialog(self.t("m_credits"), self.t("credits"))

        def _refresh_steps(self):
            """Draw the step strip for the current page/branch.

            A step shows its green check only when one of its
            operations succeeded (or, for the reading steps,
            when the user moved forward from it). Steps merely
            visited stay plain: opening a page is not doing it.
            """
            try:
                self._refresh_op_button_colors()
            except Exception:  # noqa: BLE001
                pass
            for wdg in self.steps_frame.winfo_children():
                wdg.destroy()
            flow = flow_keys_for(self.branch)
            key = self.page_key
            if key in flow:
                self.step_label.config(text=self.t(
                    "step_of", a=flow.index(key) + 1,
                    b=len(flow)))
            if key not in flow:
                return
            cur = flow.index(key)
            for i, fk in enumerate(flow):
                name = self.t("step_" + fk)
                if fk in self._done_steps:
                    ttk.Label(self.steps_frame,
                              text=f"✓ {i + 1}. {name}",
                              foreground="#2e7d32",
                              font=("TkDefaultFont", 9)).pack(
                                  side="left", padx=(0, 10))
                elif i == cur:
                    ttk.Label(self.steps_frame,
                              text=f"{i + 1}. {name}",
                              font=("TkDefaultFont", 9,
                                    "bold")).pack(
                                  side="left", padx=(0, 10))
                elif i < cur:
                    ttk.Label(self.steps_frame,
                              text=f"{i + 1}. {name}",
                              font=("TkDefaultFont", 9)).pack(
                                  side="left", padx=(0, 10))
                else:
                    ttk.Label(self.steps_frame,
                              text=f"{i + 1}. {name}",
                              foreground="#777777",
                              font=("TkDefaultFont", 9)).pack(
                                  side="left", padx=(0, 10))
            if key == "a" and not getattr(
                    self, "_in_show_page", False):
                # Round 17: the finish page's large check is
                # evaluated only when the page is built; when
                # the last flow operation completes while the
                # user is already on this page, rebuild the
                # page body so the check is re-evaluated.
                # Safety: _page_finish builds widgets only -
                # it calls neither _show_page nor
                # _refresh_steps, so this cannot recurse; the
                # _in_show_page flag suppresses the rebuild
                # during _show_page itself (which builds the
                # page right after refreshing the strip, so a
                # rebuild there would double-build). The log
                # lives in the shell, outside page_frame, so
                # it is not disturbed; the scroll fraction is
                # saved and restored through _restore_scroll,
                # the preservation the language rebuild uses,
                # and navigation state (page_key, nav_stack)
                # is untouched.
                try:
                    _sv = self.page_canvas.yview()[0]
                except Exception:
                    _sv = 0.0
                for wdg in self.page_frame.winfo_children():
                    wdg.destroy()
                self._page_finish()
                self._restore_scroll("a", _sv)

        def _collapsible(self, parent, title_key):
            """A toggle section, collapsed until asked for.

            Returns the body frame; widgets packed into it are
            only shown while the section is open. Long secondary
            text lives here so a step page stays one task.
            """
            frame = ttk.Frame(parent)
            frame.pack(fill="x", pady=(6, 2))
            btn = ttk.Button(frame, text="▶ " + self.t(title_key))
            btn.pack(fill="x")
            body = ttk.Frame(frame)
            # Keyed by (page, title): the same title key
            # ("details") is used on more than one page, and
            # each page's section must open independently.
            state = self._collapsible_state.setdefault(
                (getattr(self, "page_key", ""), title_key),
                {"open": False})

            def toggle():
                if state["open"]:
                    body.pack_forget()
                    state["open"] = False
                    btn.config(text="▶ " + self.t(title_key))
                else:
                    body.pack(fill="x")
                    state["open"] = True
                    btn.config(text="▼ " + self.t(title_key))
            btn.config(command=toggle)
            if state["open"]:
                body.pack(fill="x")
                btn.config(text="▼ " + self.t(title_key))
            return body

        def _steps_box(self, parent, key, **kw):
            """Hand steps for the Portal, as a numbered list.

            The body is written as an intro, lines numbered in
            the text itself, and optional notes (steps_box_lines
            splits those parts); the box re-numbers the steps so
            the user does only these, in this order (the
            wizard's presentation for steps done on the device
            itself).
            """
            frame = ttk.Frame(parent, relief="groove", borderwidth=1)
            frame.pack(fill="x", pady=(4, 4))
            intro, steps, notes = steps_box_lines(self.t(key, **kw))
            wrap = int(800 * self.ui_scale)
            for ln in intro:
                ttk.Label(frame, text=ln, wraplength=wrap,
                          justify="left").pack(fill="x", padx=8,
                                               pady=1)
            for i, ln in enumerate(steps, 1):
                ttk.Label(frame, text=f"{i}. {ln}",
                          wraplength=wrap,
                          justify="left").pack(fill="x", padx=8,
                                                pady=1)
            for ln in notes:
                ttk.Label(frame, text=ln, wraplength=wrap,
                          justify="left").pack(fill="x", padx=8,
                                                pady=1)
            return frame

        def _page_welcome(self):
            f = self.page_frame; self._title(f, "w_title"); self._est(f)
            self._body(f, "w_body")
            self._body(f, "w_warn", warn=True)
            if self.log_file is not None:
                ttk.Label(f, text=self.t("log_file", p=str(self.log_file)),
                          wraplength=int(820 * self.ui_scale), justify="left").pack(fill="x", pady=(6, 2))
            ttk.Button(f, text=self.t("start_flow"),
                       command=self._on_next).pack(fill="x", pady=(8, 2))
            # Self-update check: present but out of the way, in a
            # collapsed section (the check itself runs in the
            # background from startup).
            det = self._collapsible(f, "selfupd_title")
            self._body(det, "selfupd_body")
            row = ttk.Frame(det); row.pack(fill="x", pady=2)
            ttk.Label(row, text=self.t("selfupd_title"), width=18).pack(side="left")
            ttk.Button(row, text=self.t("upd_recheck"), command=lambda: self._start_selfupd_check(manual=True)).pack(side="left", padx=(8, 0))
            self.selfupd_result = ttk.Label(det, text=self._selfupd_status_text(), wraplength=int(820 * self.ui_scale), justify="left")
            self.selfupd_result.pack(fill="x", pady=(4, 2))

        def _page_branch(self):
            f = self.page_frame; self._title(f, "b_title"); self._est(f)
            self._body(f, "b_body")
            self._body(f, "b_needs")
            for branch in BRANCHES:
                ttk.Radiobutton(f, text=self.t(f"b_{branch}"),
                                variable=self.branch_var, value=branch,
                                command=self._on_branch).pack(fill="x")

        def _on_branch(self):
            if self.branch_var.get() == self.branch:
                return  # re-click on the already-selected
                # branch: nothing changes, and the done steps
                # / route of the CURRENT branch must survive.
            if getattr(self, "_op", None) is not None:
                # Mid-operation branch switching would
                # rewrite _done_steps/route under the running
                # operation: refuse it with the same busy
                # refusal as _enter_welcome, and put the
                # radio back on the running branch.
                self.branch_var.set(self.branch)
                self.logln(self.t("op_busy"))
                self._show_dialog(self.t("app_title"),
                                  self.t("op_busy"),
                                  close_progress=False)
                return
            self.branch = self.branch_var.get()
            # The update and Root steps are done by entirely
            # different means on the other branch (WSL serving
            # vs Pi/ESP), so their completion does not carry
            # over; the shared steps (WSL prep, decrypt, GSI,
            # sideload) keep theirs.
            self._done_steps -= {"u", "s", "e", "a"}
            self._done_btn_ops = {
                _t for _t in self._done_btn_ops
                if _t[1] not in {"u", "s", "e", "a"}}
            self._refresh_steps()
            # The update page's route belongs to the branch; a
            # route left over from the other branch would show
            # that branch's box on the update page.
            self.route_var.set(routes_for_branch(self.branch)[0])
            self._save_settings()

        def _page_prepare(self):
            f = self.page_frame; self._title(f, "p_title"); self._est(f)
            self._body(f, "p_body")
            det = self._collapsible(f, "details")
            self._body(det, "p_glibc_note")
            row = ttk.Frame(f); row.pack(fill="x", pady=2)
            ttk.Label(row, text=self.t("p_distro"), width=18).pack(side="left")
            ttk.Entry(row, textvariable=self.distro_var, width=24).pack(side="left")
            self._op_button(f, "p_check_wsl", self._check_wsl, op="check_wsl").pack(fill="x", pady=(4, 2))
            self._op_button(f, "p_prereqs", self._prereqs, op="prereqs").pack(fill="x", pady=2)
            self._op_button(f, "p_release", lambda: self._wsl_script_bg(
                "ensure-qhen-release.sh",
                help_key="help_wsl",
                progress_title=("p_release", {})), op="ensure-qhen-release.sh").pack(fill="x", pady=2)
            self._op_button(f, "p_stage", lambda: self._wsl_script_bg(
                "stage-exploit.sh", help_key="help_wsl",
                ensure_release=True,
                progress_title=("p_stage", {})), op="stage-exploit.sh").pack(fill="x", pady=2)
            self._op_button(f, "p_proxy", self._setup_proxy, op="proxy").pack(fill="x", pady=2)

        def _on_wsl_verdict(self, payload):
            """Apply a WSL check verdict on the UI thread.

            Round 16 freshness binding (the _on_qhen_result
            triple-match rule): the worker captured the
            field's raw value (_raw_start) and the canonical
            name it checked (want) at click time. The
            verdict is applied only when the current
            _distro() equals the captured canonical value,
            OR the field still holds the captured raw value,
            OR the field holds the captured canonical value;
            when none matches, the user edited the distro
            field while the check ran and the verdict is
            dropped as stale - no dialog, no step credit -
            for a distro that was never verified. The
            distro_set and wsl_old_guide payloads keep their
            own existing bindings."""
            # Round 21: _check_wsl's progress closes here,
            # at its result handler, on EVERY verdict path
            # (applied, stale-dropped, token-dropped).
            # Round 33: the entry close is wrapped -
            # a queue-put failure here must not skip
            # the state release and verdict below.
            try:
                self._progress_done(("p_check_wsl", {}))
            except Exception as exc:  # noqa: BLE001
                try:
                    self.logln(
                        "ERROR: wsl verdict progress close "
                        f"failed: {exc}")
                except Exception:  # noqa: BLE001
                    pass
            outcome, help_key, _raw_start, want, \
                _origin_start, _picked = payload[:6]
            _verdict_token = payload[6] if len(payload) > 6 \
                else None
            # Round 21: the check's own failure-log identity,
            # captured at _check_wsl start and carried in the
            # payload (the pi_fetch origin/token precedent) -
            # the fail branch below uses THESE, so another
            # operation starting in the dispatch window cannot
            # lend its name/mark to this check's failure log.
            _verdict_op_name = payload[7] if len(payload) > 7 \
                else None
            _verdict_op_mark = payload[8] if len(payload) > 8 \
                else None
            # The name-mismatch failure carries its guidance
            # format values (the typed name, the installed
            # names) at the payload's tail; older payload
            # shapes have no tail and keep the plain key.
            _verdict_help_kw = payload[9] if len(payload) > 9 \
                else None
            try:
                _now_canonical = self._distro()
                _now_raw = self.distro_var.get()
            except Exception:  # noqa: BLE001
                _now_canonical = None
                _now_raw = None
            if _verdict_token is not None:
                # Round 17 token discipline (the
                # _on_adb_result / _on_pi_fetch pattern):
                # the verdict was dispatched for the
                # operation that started the check; when a
                # DIFFERENT operation now holds the guard,
                # applying it would credit/fail that
                # operation's step and slice its failure
                # log, so it is dropped. No held operation
                # (the ordinary dispatch timing) applies.
                _held = getattr(self, "_op", None)
                if _held is not None \
                        and _held[1] != _verdict_token:
                    self.logln(
                        "WSL check result dropped: another "
                        "operation started after this check "
                        f"(token {_verdict_token} != "
                        f"{_held[1]})")
                    return
            if _now_canonical != want \
                    and _now_raw != _raw_start \
                    and _now_raw != want \
                    and _now_raw != _picked:
                self.logln(
                    "WSL check result dropped: the distro "
                    "field changed during the check "
                    f"({_now_raw!r})")
                return
            if getattr(self, "_op", None) is None \
                    and _origin_start is not None:
                # The guard was released when the worker
                # finished; credit the verdict to the page
                # the check started on, as _succeed would
                # have while the guard was held.
                self._op_origin = _origin_start
            if outcome == "fail":
                if _verdict_op_name is not None:
                    _saved_op_name = getattr(self, "_op_name", None)
                    _saved_op_mark = getattr(
                        self, "_op_log_mark", 0)
                    self._op_name = _verdict_op_name
                    self._op_log_mark = _verdict_op_mark or 0
                    try:
                        self._fail(help_key, _verdict_help_kw)
                    finally:
                        self._op_name = _saved_op_name
                        self._op_log_mark = _saved_op_mark
                else:
                    self._fail(help_key, _verdict_help_kw)
            elif outcome == "guide":
                if getattr(self, "_op", None) is None \
                        and _origin_start is not None:
                    # The guard was already released, so
                    # _mark_done cannot see the operation:
                    # record the button colour explicitly.
                    self._note_btn_done("check_wsl",
                                        _origin_start)
                self._mark_done()
                self.logln(self.t("run_ok"))
            else:
                if getattr(self, "_op", None) is None \
                        and _origin_start is not None:
                    self._note_btn_done("check_wsl",
                                        _origin_start)
                self._succeed()

        def _check_wsl(self):
            """List the WSL distros and check the configured one exists.

            wsl.exe --list --verbose writes UTF-16LE; the output is
            captured as bytes and decoded through the common path,
            then parsed with parse_wsl_list. The verdict comes
            from wsl_check_decision: the named distro when it is
            installed; the installed default when the field is
            empty or still holds the untouched initial value;
            a failure when a name the user typed is not
            installed - a bare zero exit code proved misleading
            in the field (the step reported failure/success
            without the output ever being read correctly).
            """
            if not IS_WIN:
                self.logln(self.t("need_win"))
                return
            want = (self._distro() or "").strip()
            _raw_start = self.distro_var.get()
            _user_set_start = getattr(
                self, "_distro_user_set", False)
            if not self._op_start("check_wsl",
                                  spec=("p_check_wsl", {})):
                return
            _origin_start = self._op_origin
            _op_token_start = self._op[1] if getattr(
                self, "_op", None) else None
            _op_name_start = getattr(self, "_op_name", "check_wsl")
            _op_mark_start = getattr(self, "_op_log_mark", 0)

            def worker():
                # Round 21 (the round-19 _detect_adb
                # pattern): progress owned by this
                # operation's token, posted at start, with
                # a 15-second heartbeat while the 30 s
                # capture runs; the heartbeat stops before
                # the verdict is posted, and the progress
                # itself is closed by _on_wsl_verdict on
                # every path. (Thread-start failure goes
                # through _spawn, which posts no progress
                # because the worker never ran.)
                _wsl_spec = ("p_check_wsl", {})
                _wsl_pct = [0.0]
                _wsl_hb_stop = threading.Event()

                def _wsl_hb():
                    while not _wsl_hb_stop.wait(15):
                        _wsl_pct[0] = max(
                            _wsl_pct[0],
                            min(95.0, _wsl_pct[0] + 1.0))
                        self._progress_post(
                            _wsl_spec, _wsl_pct[0], True,
                            owner=_op_token_start)

                _wsl_hb_thread = threading.Thread(
                    target=_wsl_hb, daemon=True)
                try:
                    _wsl_hb_thread.start()
                except Exception as exc:  # noqa: BLE001
                    self.logln(
                        f"ERROR: heartbeat start failed: {exc}")
                    _wsl_hb_stop.set()
                    _wsl_hb_thread = None
                try:
                    self._progress_post(
                        _wsl_spec, 0, True,
                        owner=_op_token_start)
                except Exception as exc:  # noqa: BLE001
                    # Round 28: the post sat before the
                    # worker's result-delivering code; a
                    # raise meant no verdict was ever
                    # posted. Log and continue - the
                    # wrapped _wsl_post delivery below
                    # still delivers the verdict.
                    try:
                        self.logln(
                            "ERROR: wsl initial progress "
                            f"post failed: {exc}")
                    except Exception:
                        pass

                def _stop_wsl_hb():
                    _wsl_hb_stop.set()
                    if _wsl_hb_thread is not None:
                        _wsl_hb_thread.join(timeout=3)

                # Round 26 (B5): wrapped delivery for
                # every post this worker makes. A verdict
                # put failure posts ONE fallback verdict
                # in the ("fail", "help_wsl_install", ...)
                # shape _on_wsl_verdict accepts (it closes
                # the progress and delivers the failure);
                # distro_set / wsl_old_guide puts retry the
                # same payload once. Every failure logs an
                # ERROR line.
                def _wsl_post(_kind, _payload):
                    try:
                        self.upd_queue.put((_kind, _payload))
                    except Exception as _pexc:  # noqa: BLE001
                        if _kind == "wsl_verdict":
                            try:
                                self.upd_queue.put(
                                    ("wsl_verdict",
                                     ("fail",
                                      "help_wsl_install",
                                      _raw_start, want,
                                      _origin_start, None,
                                      _op_token_start,
                                      _op_name_start,
                                      _op_mark_start)))
                                return
                            except Exception:
                                pass
                        else:
                            try:
                                self.upd_queue.put(
                                    (_kind, _payload))
                                return
                            except Exception:
                                pass
                        if _kind == "wsl_verdict":
                            # Round 34: close the
                            # check's progress directly -
                            # _on_wsl_verdict, the only
                            # place that closes it, will
                            # never run, and the progress
                            # slot stays bound to this
                            # check's spec, silently
                            # rejecting later
                            # operations' progress posts
                            # until a rebuild.
                            try:
                                self._progress_done(
                                    ("p_check_wsl", {}))
                            except Exception:
                                pass
                        try:
                            self.logln(
                                "ERROR: wsl " + _kind
                                + f" delivery failed: {_pexc}")
                        except Exception:
                            pass

                cmd = ["wsl.exe", "--list", "--verbose"]
                self.logln("$ " + " ".join(cmd))
                try:
                    _rc, out_text, _err = run_capture(
                        cmd, timeout=30, creationflags=0x08000000)
                    for line in out_text.splitlines():
                        if line.strip():
                            self.logln(line.rstrip())
                    entries = parse_wsl_list(out_text)
                    self._distro_cache = entries
                    _names = [e.get("name") for e in entries]
                    _action, picked = wsl_check_decision(
                        entries, want, _user_set_start)
                    if _action == "fail_name":
                        # A name the user typed that is not
                        # installed is a failure, never a
                        # silent swap for the default distro:
                        # name both in the log/dialog and leave
                        # distro_var unchanged. The guidance
                        # is the name-mismatch one
                        # (help_wsl_distro_name, formatted
                        # with the typed and installed names
                        # carried at the payload's tail), not
                        # the WSL-not-installed one.
                        self.logln(
                            f"WSL distro not installed: {want} "
                            f"(installed: {_names})")
                        _stop_wsl_hb()
                        _wsl_post(
                            "wsl_verdict",
                            ("fail", "help_wsl_distro_name",
                             _raw_start, want, _origin_start,
                             None, _op_token_start, _op_name_start,
                             _op_mark_start,
                             {"want": want,
                              "names": ", ".join(
                                  str(n) for n in _names)}))
                        return
                    picked = pick_distro(entries, want)
                    if picked is None:
                        _stop_wsl_hb()
                        _wsl_post(
                            "wsl_verdict",
                            ("fail", "help_wsl_install",
                             _raw_start, want, _origin_start,
                             None, _op_token_start, _op_name_start, _op_mark_start))
                    else:
                        _stop_wsl_hb()
                        _wsl_post(
                            "distro_set", (picked, _raw_start))
                        if picked != want:
                            self.logln(self.t("p_distro_auto", d=picked))
                        ver = ubuntu_version(picked)
                        if ver is not None and ver < (22, 4):
                            # Success, with the old-Ubuntu
                            # guidance attached: one log line
                            # and one dialog carrying both,
                            # not the verdict's dialog plus
                            # this one. The verdict itself is
                            # delivered through the upd queue
                            # and applied on the UI thread by
                            # _on_wsl_verdict (round 16
                            # freshness binding), ahead of
                            # the guide payload queued after
                            # it, whose own binding is
                            # unchanged.
                            _stop_wsl_hb()
                            _wsl_post(
                                "wsl_verdict",
                                ("guide", None, _raw_start,
                                 want, _origin_start, picked, _op_token_start, _op_name_start, _op_mark_start))
                            _stop_wsl_hb()
                            _wsl_post(
                                "wsl_old_guide",
                                (_raw_start, picked,
                                 _op_token_start))
                        else:
                            _stop_wsl_hb()
                            _wsl_post(
                                "wsl_verdict",
                                ("ok", None, _raw_start, want,
                                 _origin_start, picked, _op_token_start, _op_name_start, _op_mark_start))
                except Exception as exc:  # noqa: BLE001
                    self.logln(f"ERROR: {exc}")
                    _stop_wsl_hb()
                    _wsl_post(
                        "wsl_verdict",
                        ("fail", "help_wsl_install",
                         _raw_start, want, _origin_start, None,
                         _op_token_start, _op_name_start,
                         _op_mark_start))
            self._spawn(worker)

        def _prereqs(self):
            """Prerequisites inside WSL: system packages, then mitmproxy."""
            if not IS_WIN:
                self.logln(self.t("need_win"))
                return
            distro = self._distro()
            if not self._op_start("prereqs",
                                  spec=("p_prereqs", {})):
                return

            def worker():
                title = ("p_prereqs", {})
                try:
                    self._progress_post(title, 0, True)
                except Exception as exc:  # noqa: BLE001
                    # Round 28: first statement of the
                    # worker - a raise meant the steps
                    # never ran and no _fail was
                    # delivered. Log and continue.
                    try:
                        self.logln(
                            "ERROR: prereqs initial "
                            f"progress post failed: {exc}")
                    except Exception:
                        pass
                for name in ("prereqs-apt.sh", "prereqs-mitmproxy.sh"):
                    hk = "help_mitm" if name == "prereqs-mitmproxy.sh" else "help_wsl"
                    cmd = self._wsl_cmd(name, root=True, distro=distro)
                    self.logln("$ " + " ".join(str(c) for c in cmd))
                    # Round 16 heartbeat (the established
                    # 15-second shape): the mitmproxy
                    # download step is a silent curl bounded
                    # at 3,660 s and apt phases can run long
                    # without lines, so without this the
                    # progress dialog can freeze for up to
                    # an hour. _hb_last mirrors the per-line
                    # progress value; the heartbeat only ever
                    # nudges it upward. It is stopped and
                    # joined in the finally below, on every
                    # exit path.
                    _hb_last = [0.0]
                    _hb_stop = threading.Event()

                    def _pr_heartbeat():
                        while not _hb_stop.wait(15):
                            _hb_last[0] = max(
                                _hb_last[0],
                                min(95.0, _hb_last[0] + 1.0))
                            self._progress_post(
                                title, _hb_last[0], True)

                    _hb = threading.Thread(
                        target=_pr_heartbeat, daemon=True)
                    try:
                        _hb.start()
                    except Exception as exc:  # noqa: BLE001
                        _hb_stop.set()
                        _hb = None
                        self.logln(
                            f"ERROR: heartbeat start failed: {exc}")
                        self._progress_done(title)
                        self._fail(hk)
                        return
                    _wd_done = None
                    try:
                        proc, lines = popen_lines(
                            cmd, creationflags=0x08000000)
                        # Outer deadlines (item 4):
                        # prereqs-apt.sh's in-script worst
                        # case is 4220 s (round 25: two group
                        # payloads at 1800+10 each, + 600
                        # clean), so 4260 s (4220 + 40 margin
                        # - checked
                        # against the script's current sum, it
                        # covers it). prereqs-mitmproxy.sh's
                        # wrapped worst case is 11640 s
                        # (round 22): the failed fast-path
                        # probes (360) fall through to the
                        # full path (5820 = curl 3660 +
                        # checksum 600 + tar list 600 +
                        # extract 600 + staged probe 360),
                        # plus the now-bounded backup copies
                        # (3 x timeout 300 = 900), the
                        # installs (1800), the staging
                        # cleanup (300), the post-install
                        # probes (480) and the rollback
                        # copies (per binary a worst of 660 =
                        # cp 300 + sha256 120 + sha256 120 +
                        # mv 60 + rm 60, x 3 = 1980 - the
                        # round-22 script rework verifies
                        # restored copies by SHA-256 equality
                        # (two timeout-120 sha256sum per
                        # binary) in place of the single
                        # 120 s version probe): 360 + 5820 +
                        # 900 + 1800 + 300 + 480 + 1980 =
                        # 11640 s - so 11700 s (11640 + 60
                        # margin). The
                        # round-16 script change behind the
                        # earlier figures: --version probes
                        # (timeout 60 each) for mitmproxy
                        # and mitmweb in BOTH the staged
                        # probe (120 -> 240) and the
                        # post-install verification
                        # (360 -> 480), +240 s in all. The
                        # round-20 script change: the staged
                        # mitmdump probe gained the >= 12.3
                        # version floor and a timeout-120
                        # --help/--emudhra check, taking the
                        # staged probe 240 -> 360 (+120 s).
                        _wd_deadline = \
                            4260 if name == "prereqs-apt.sh" \
                            else 11700
                        _wd_done, _wd_state = \
                            _arm_popen_watchdog(
                                proc, _wd_deadline)
                        _wd_start = time.monotonic()
                        if name == "prereqs-apt.sh":
                            phase_install = False
                            seen = 0
                            last = 0.0
                            for line in lines:
                                st = parse_apt_status(line)
                                if st is not None:
                                    phase_install = True
                                    last = 15.0 + 0.75 * st
                                    _hb_last[0] = last
                                    self._progress_post(title, last, False)
                                    continue
                                self.logln(line.rstrip())
                                if not phase_install:
                                    seen += 1
                                    last = max(last, min(15.0, float(seen)))
                                    _hb_last[0] = last
                                    self._progress_post(title, last, True)
                        else:
                            seen = 0
                            last = 90.0
                            for line in lines:
                                self.logln(line.rstrip())
                                seen += 1
                                last = max(last, min(99.0, 90.0 + seen * 3.0))
                                _hb_last[0] = last
                                self._progress_post(title, last, True)
                        # Round 18: bounded wait, watchdog
                        # still armed across it (the finally
                        # below still disarms on every path).
                        _rc = _bounded_popen_wait(
                            proc, _wd_done, _wd_state,
                            _wd_deadline, _wd_start)
                        if _wd_state["timed_out"]:
                            self.logln(
                                f"ERROR: {name} timed out")
                            self._progress_done(title)
                            self._fail(hk)
                            return
                        if _rc != 0:
                            self._progress_done(title)
                            self._fail(hk)
                            return
                    except Exception as exc:  # noqa: BLE001
                        self.logln(f"ERROR: {exc}")
                        self._progress_done(title)
                        self._fail(hk)
                        return
                    finally:
                        # Round 17: disarm the popen watchdog
                        # on EVERY path out of the line loop,
                        # including the exception path (the
                        # sibling streamed workers set it in
                        # their finally blocks; here it was set
                        # only after normal completion).
                        if _wd_done is not None:
                            _wd_done.set()
                        _hb_stop.set()
                        if _hb is not None:
                            _hb.join(timeout=3)
                self._progress_done(title)
                self._succeed()
            self._spawn(worker)

        def _page_esp(self):
            f = self.page_frame; self._title(f, "e_title"); self._est(f)
            self._body(f, "e_body")
            if self.branch == "wifi":
                self._body(f, "e_branch_note")
            row = ttk.Frame(f); row.pack(fill="x", pady=2)
            ttk.Label(row, text=self.t("e_model"), width=18).pack(side="left")
            ttk.Combobox(row, textvariable=self.model_var, values=list(ESP_MODELS),
                         state="readonly", width=22).pack(side="left")
            row2 = ttk.Frame(f); row2.pack(fill="x", pady=2)
            ttk.Label(row2, text=self.t("e_port"), width=18).pack(side="left")
            self.port_box = ttk.Combobox(row2, textvariable=self.port_var, width=22,
                                         values=list(getattr(self, "_port_values", []) or []))
            self.port_box.pack(side="left")
            self.port_box.bind("<<ComboboxSelected>>",
                               lambda _e: self._start_chip_detect())
            ttk.Button(row2, text=self.t("e_detect"), command=self._detect_ports).pack(side="left", padx=(8, 0))
            self.fw_label = ttk.Label(f, text=""); self.fw_label.pack(fill="x", pady=(6, 2))
            det = self._collapsible(f, "details")
            self._body(det, "e_flash_note")
            self._body(f, "e_unverified", warn=True)
            self._op_button(f, "e_flash", self._flash, op="flash").pack(fill="x", pady=(4, 2))
            self._update_fw_label()
            # model_var is app-lifetime (round 7); clear earlier
            # page builds' traces so they cannot stack up.
            for _modes, _n in list(self.model_var.trace_info()):
                if "write" in _modes:
                    try:
                        self.model_var.trace_remove("write", _n)
                    except Exception:
                        pass
            self.model_var.trace_add("write", lambda *a: self._update_fw_label())

        def _update_fw_label(self):
            try:
                self.fw_label.config(text=self.t("e_firmware", p=str(firmware_path(self.model_var.get()))))
            except Exception:
                pass

        def _detect_ports(self):
            if getattr(self, "_op", None) is not None:
                self.logln(self.t("op_busy"))
                self._show_dialog(self.t("app_title"),
                                  self.t("op_busy"),
                                  close_progress=False)
                return
            ports, diag = detect_serial_ports()
            for line in diag:
                self.logln(line)
            self.port_box["values"] = ports
            self._port_values = list(ports)
            if ports:
                # Round 27: the same keep rule as the
                # drives - a typed designator that differs
                # only in case ("com3") still names the
                # enumerated port; only a selection that is
                # gone takes the first port.
                _curp = (self.port_var.get() or "").strip()
                _hitp = [p for p in ports
                         if p.casefold() == _curp.casefold()]
                self.port_var.set(_hitp[0] if _hitp
                                  else ports[0])
                for p in ports:
                    self.logln("PORT: " + p)
                self._start_chip_detect()
                self._show_dialog(self.t("e_title"),
                                  "\n".join("PORT: " + p for p in ports))
            else:
                self.logln(self.t("e_none"))
                self._show_dialog(self.t("e_title"),
                                  self.t("e_none"))

        def _start_chip_detect(self):
            """Auto-detect the ESP model on the selected port (background).

            Runs at most one detection at a time. A miss is not an
            error: the model simply stays as the user selected it.
            """
            if getattr(self, "_closing", False):
                # Round 24 (D3): chip detection takes no
                # operation guard, so the _on_close re-check
                # cannot see it - refuse to START a detection
                # while the app is closing (button/retry
                # driven, like the Pi continuation gate).
                self.logln(
                    "ESP chip detection skipped: "
                    "the app is closing")
                return False
            if self.chip_busy:
                return False
            if getattr(self, "_op", None) is not None:
                # Round 19: this refusal reason - and ONLY
                # this one - registers a deferred retry:
                # _op_end fires it for the then-current port.
                # The chip_busy refusal above (a detection
                # already holding the port) and the no-port
                # refusal below must NOT register one. The
                # reasons are distinguished by which guard
                # check fails here, in this order.
                self._chip_retry_pending = True
                return False  # esptool must not contend with a
                # running operation (a flash above all) for
                # the same COM port.
            port = (self.port_var.get() or "").strip()
            if not port:
                return False
            self._chip_start_failed = False
            self.chip_busy = True
            self.logln(self.t("e_chip_detecting", port=port))
            def worker():
                # Round 21 (the round-19 _detect_adb
                # pattern, tokenless discipline: chip detect
                # holds no operation guard): an initial
                # progress post plus a 15-second heartbeat
                # while detect_esp_model's capture runs; the
                # progress is closed by _on_chip_result on
                # every path, including a re-detect (which
                # posts a fresh initial progress).
                _chip_spec = ("e_title", {})
                _chip_pct = [0.0]
                _chip_stop = threading.Event()

                def _chip_hb():
                    while not _chip_stop.wait(15):
                        _chip_pct[0] = max(
                            _chip_pct[0],
                            min(95.0, _chip_pct[0] + 1.0))
                        self._progress_post(
                            _chip_spec, _chip_pct[0], True,
                            owner=None)

                _chip_thread = threading.Thread(
                    target=_chip_hb, daemon=True)
                try:
                    _chip_thread.start()
                except Exception as exc:  # noqa: BLE001
                    self.logln(
                        f"ERROR: heartbeat start failed: {exc}")
                    _chip_stop.set()
                    _chip_thread = None
                # Round 26 (B5): the initial progress
                # post is wrapped - on failure, log and
                # CONTINUE the worker body (the serve
                # worker's round-25 wrap is the model), so
                # the worker still reaches its result post.
                try:
                    self._progress_post(
                        _chip_spec, 0, True, owner=None)
                except Exception as exc:  # noqa: BLE001
                    try:
                        self.logln(
                            "ERROR: chip initial progress "
                            f"post failed: {exc}")
                    except Exception:
                        pass
                try:
                    model = detect_esp_model(port)
                except Exception:  # noqa: BLE001
                    model = None
                finally:
                    _chip_stop.set()
                    if _chip_thread is not None:
                        _chip_thread.join(timeout=3)
                # Round 25 (A7): wrapped final put - on
                # failure, ONE fallback ("chip", (port,
                # None)) post: _on_chip_result handles a
                # None model safely (it closes progress,
                # clears chip_busy and logs the unknown-
                # chip line when the port still matches).
                try:
                    self.upd_queue.put(("chip", (port, model)))
                except Exception as exc:  # noqa: BLE001
                    try:
                        self.upd_queue.put(
                            ("chip", (port, None)))
                    except Exception:
                        # Round 31: direct release - the
                        # handler that clears chip_busy
                        # will never run.
                        # Round 33: also close the
                        # detection progress, as the
                        # handler would.
                        try:
                            self.chip_busy = False
                        except Exception:
                            pass
                        try:
                            self._progress_done(
                                ("e_title", {}))
                        except Exception:
                            pass
                        try:
                            self.logln(
                                "ERROR: chip result delivery "
                                f"failed: {exc}")
                        except Exception:
                            pass
                        # Round 41: mirror the handler's
                        # stale-port branch - if the user
                        # changed the port while this
                        # detection ran, the handler would
                        # detect the new port now (or
                        # register the deferred retry);
                        # without it the new port stayed
                        # undetected until a manual
                        # re-selection. Guarded like the
                        # rest of this release so it can
                        # never raise.
                        try:
                            _cur41 = (self.port_var.get()
                                      or "").strip()
                            if (hasattr(self, "model_var")
                                    and _cur41 != port):
                                if not self._start_chip_detect():
                                    if getattr(
                                            self,
                                            "_chip_start_failed",
                                            False):
                                        self._chip_start_failed = False
                                        self._chip_retry_pending = True
                                    elif getattr(
                                            self, "_op",
                                            None) is not None:
                                        self._chip_retry_pending = True
                        except Exception:
                            pass
            try:
                threading.Thread(target=worker, daemon=True).start()
            except Exception as exc:  # noqa: BLE001
                self.chip_busy = False
                # Distinguish a thread-START failure from
                # the busy / op-running / no-port refusals
                # above: retry call sites re-pend on this
                # signal, the refusals have their own
                # handling already.
                self._chip_start_failed = True
                self.logln(f"ERROR: {exc}")
                return False
            return True

        def _on_chip_result(self, payload):
            # Round 21: close chip detect's progress here,
            # on every result path (applied, stale-port
            # re-detect, page-gone return).
            # Round 33: the entry close is wrapped -
            # a queue-put failure here must not skip
            # the state release and verdict below.
            try:
                self._progress_done(("e_title", {}))
            except Exception as exc:  # noqa: BLE001
                try:
                    self.logln(
                        "ERROR: chip result progress close "
                        f"failed: {exc}")
                except Exception:  # noqa: BLE001
                    pass
            self.chip_busy = False
            port, model = payload
            # The ESP page may have been rebuilt, or the user may have
            # changed the port while detection was running: only apply
            # the result to the port it belongs to.
            if not hasattr(self, "model_var"):
                return
            if (self.port_var.get() or "").strip() != port:
                # The user moved to another port while this
                # detection ran: detect that port now instead
                # of leaving it undetected until a manual
                # retry. If an operation is running and the
                # start is refused, register a deferred retry
                # instead of dropping it silently (_op_end
                # fires it, detecting the then-current port).
                if not self._start_chip_detect():
                    if getattr(self, "_chip_start_failed", False):
                        self._chip_start_failed = False
                        self._chip_retry_pending = True
                    elif getattr(self, "_op", None) is not None:
                        self._chip_retry_pending = True
                return
            if model:
                self.model_var.set(model)
                self._update_fw_label()
                # Round 18: decision line only when no
                # operation is held (see _on_serve_verdict).
                if getattr(self, "_op", None) is None:
                    self.logln(self.t("e_chip_found", model=model))
            else:
                if getattr(self, "_op", None) is None:
                    self.logln(self.t("e_chip_unknown"))

        def _log_cb(self, s):
            """Log callback for the module-level workers
            (flash_esp / write_pi_image): they emit either an
            i18n key or a plain line. A "missing: <path>" line
            goes through the `missing` key, so it is not left
            in English in every language."""
            if s in STRINGS.get(self.lang, STRINGS["en"]):
                self.logln(self.t(s))
            elif isinstance(s, str) and s.startswith("missing: "):
                self.logln(self.t("missing",
                                  p=s[len("missing: "):]))
            else:
                self.logln(s)

        def _flash(self):
            self._mark_here("esp_flash")
            port = (self.port_var.get() or "").strip()
            model = self.model_var.get()
            if not port:
                self.logln(self.t("e_none")); self._fail_or_busy("help_esp"); return
            if getattr(self, "chip_busy", False):
                # A detection is holding the port with its
                # own esptool run; flashing now would start
                # a second esptool on the same port.
                self.logln(self.t("op_busy"))
                self._show_dialog(self.t("app_title"),
                                  self.t("op_busy"))
                return
            # The guard is taken BEFORE the destructive
            # confirmation (the _run_stock_build pattern):
            # asking first would let a queued dispatch inside
            # the confirmation's nested loop take the guard
            # meanwhile, and the just-confirmed flash would
            # then be refused as busy.
            if not self._op_start("flash",
                                  spec=("e_flash", {})):
                return
            try:
                _flash_ok = self._ask_yesno(
                    self.t("e_flash"), self.t("e_flash_note"))
            except Exception:
                self._op_end(name="flash")
                raise
            if not _flash_ok:
                self._op_end(name="flash")
                return
            # Only now - guard held, confirmation accepted -
            # may the start be logged.
            self.logln(self.t("flash_start", model=model, port=port))
            _flash_token = self._op[1] if getattr(
                self, "_op", None) else None

            def worker():
                # Round 20 progress + heartbeat (the round-18
                # transfer-worker pattern, owner = this
                # operation's token): the flash had neither,
                # so a hung esptool was silent until its
                # 600 s watchdog fired. Step logic, watchdog
                # and success criteria are unchanged; the
                # heartbeat is stopped/joined and the
                # progress closed on every path, including
                # exceptions (the finally below).
                _fl_title = ("e_flash", {})
                _fl_pct = [0.0]
                _fl_hb_stop = threading.Event()
                _fl_closed = [False]

                def _fl_heartbeat():
                    while not _fl_hb_stop.wait(15):
                        _fl_pct[0] = max(
                            _fl_pct[0],
                            min(95.0, _fl_pct[0] + 1.0))
                        self._progress_post(
                            _fl_title, _fl_pct[0], True,
                            owner=_flash_token)

                _fl_hb = threading.Thread(
                    target=_fl_heartbeat, daemon=True)
                _fl_hb_failed = False
                try:
                    _fl_hb.start()
                except Exception as exc:  # noqa: BLE001
                    self.logln(
                        f"ERROR: heartbeat start failed: {exc}")
                    _fl_hb_stop.set()
                    _fl_hb = None
                    _fl_hb_failed = True

                def _fl_done():
                    if _fl_closed[0]:
                        return
                    _fl_closed[0] = True
                    _fl_hb_stop.set()
                    if _fl_hb is not None:
                        _fl_hb.join(timeout=3)
                    # Round 32: wrapped - this helper
                    # runs in the worker's finally, and
                    # a bare close raise there escaped
                    # to _spawn's generic wrapper
                    # before the _succeed/_fail verdict
                    # below could be issued.
                    try:
                        self._progress_done(_fl_title)
                    except Exception as exc:  # noqa: BLE001
                        try:
                            self.logln(
                                "ERROR: flash progress close "
                                f"failed: {exc}")
                        except Exception:
                            pass

                if _fl_hb_failed:
                    _fl_done()
                    self._fail("help_flash")
                    return
                try:
                    try:
                        self._progress_post(
                            _fl_title, 0, True,
                            owner=_flash_token)
                    except Exception as exc:  # noqa: BLE001
                        # Round 28: the post sat inside
                        # the try/finally but a raise
                        # skipped flash_esp entirely and
                        # delivered no _fail. Log and
                        # continue into the flash.
                        try:
                            self.logln(
                                "ERROR: flash initial "
                                "progress post failed: "
                                f"{exc}")
                        except Exception:
                            pass
                    ok = flash_esp(model, port, self._log_cb)
                finally:
                    _fl_done()
                if ok:
                    self._succeed()
                else:
                    self._fail("help_flash")
            self._spawn(worker)

        def _page_update(self):
            f = self.page_frame; self._title(f, "u_title"); self._est(f)
            self._body(f, "u_body")
            ttk.Label(f, text=self.t("u_route"), font=("TkDefaultFont", 10, "bold")).pack(fill="x", pady=(2, 2))
            routes = routes_for_branch(self.branch)
            for route in routes:
                ttk.Radiobutton(f, text=self.t(f"u_{route}"), variable=self.route_var,
                                value=route, command=self._update_route_view).pack(fill="x")
            self.u_route_body = ttk.Label(f, text="", wraplength=int(820 * self.ui_scale), justify="left")
            self.u_route_body.pack(fill="x", pady=(6, 8))
            # WSL route: serve start + serve-log version decision
            self.wsl_box = ttk.Frame(f)
            self._op_button(self.wsl_box, "u_serve_start", self._start_serve, op="serve").pack(fill="x", pady=2)
            ttk.Button(self.wsl_box, text=self.t("u_serve_check"),
                       command=lambda: self._check_serve_log("update")).pack(fill="x", pady=2)
            # Pi route: drive selection + image write (double confirmation)
            self.pi_box = ttk.Frame(f)
            ttk.Label(self.pi_box, text=self.t("u_pi_image", p=str(pi_image_path())),
                      wraplength=int(820 * self.ui_scale), justify="left").pack(fill="x", pady=(2, 4))
            row = ttk.Frame(self.pi_box); row.pack(fill="x", pady=2)
            ttk.Label(row, text=self.t("u_pi_drive"), width=18).pack(side="left")
            self.drive_box = ttk.Combobox(row, textvariable=self.drive_var, width=22,
                                          values=list(getattr(self, "_drive_values", []) or []))
            self.drive_box.pack(side="left")
            ttk.Button(row, text=self.t("u_pi_detect"), command=self._detect_drives).pack(side="left", padx=(8, 0))
            ttk.Label(self.pi_box, text=self.t("u_pi_write_note"), wraplength=int(820 * self.ui_scale),
                      justify="left", foreground="#b00020").pack(fill="x", pady=(4, 2))
            self._op_button(self.pi_box, "u_pi_write", self._write_pi, op="pi_write").pack(fill="x", pady=(2, 2))
            ttk.Label(self.pi_box, text=self.t("u_pi_unverified"), wraplength=int(820 * self.ui_scale),
                      justify="left", foreground="#b00020").pack(fill="x", pady=(2, 4))
            self._update_route_view()

        def _update_route_view(self):
            route = self.route_var.get()
            self.u_route_body.config(text=self.t(f"u_{route}_body"))
            if route == "wsl":
                self.wsl_box.pack(fill="x", pady=2)
            else:
                self.wsl_box.pack_forget()
            if route == "pi":
                self.pi_box.pack(fill="x", pady=2)
            else:
                self.pi_box.pack_forget()

        def _detect_drives(self):
            if getattr(self, "_op", None) is not None:
                self.logln(self.t("op_busy"))
                self._show_dialog(self.t("app_title"),
                                  self.t("op_busy"),
                                  close_progress=False)
                return
            drives = list_removable_drives()
            self.drive_box["values"] = drives
            self._drive_values = list(drives)
            if drives:
                # Round 27: the keep test compares the
                # NORMALISED form, like every other drive
                # comparison in the app (_write_pi,
                # _on_pi_fetch, _retry_pi_write): a typed
                # designator that differs only in case or
                # trailing slash still names the enumerated
                # drive, and a Detect click must not
                # silently re-target the Pi write at the
                # first drive instead.
                _cur = norm_drive(self.drive_var.get())
                _hit = [d for d in drives
                        if norm_drive(d) == _cur]
                self.drive_var.set(_hit[0] if _hit
                                   else drives[0])
                for d in drives:
                    self.logln("DRIVE: " + d)
                self._show_dialog(self.t("u_title"),
                                  "\n".join("DRIVE: " + d for d in drives))
            else:
                self.logln(self.t("u_none_drive"))
                self._show_dialog(self.t("u_title"),
                                  self.t("u_none_drive"))

        def _write_pi(self):
            self._mark_here("pi_write")
            drive = norm_drive(self.drive_var.get())
            if not drive:
                self.logln(self.t("u_none_drive")); self._fail_or_busy("help_pi"); return
            # The drive box accepts typed text; the write must
            # only ever target a drive Windows reports as
            # removable, never a typed-in fixed drive.
            if drive not in [norm_drive(d)
                             for d in list_removable_drives()]:
                self.logln(self.t("u_none_drive"))
                if getattr(self, "_op", None) is not None:
                    self._fail_or_busy("help_pi")
                else:
                    self._show_dialog(self.t("u_title"),
                                      self.t("u_none_drive"))
                return
            if IS_WIN:
                try:
                    import ctypes as _ct
                    if not _ct.windll.shell32.IsUserAnAdmin():
                        if getattr(self, "_op", None) is not None:
                            self._fail_or_busy("help_pi")
                        else:
                            self._show_dialog(
                                self.t("u_title"),
                                self.t("u_pi_admin"))
                        return
                except Exception:
                    pass
            if not self._op_start(
                    "pi_write",
                    spec=(("u_pi_verify", {})
                          if pi_image_path().exists()
                          else ("u_pi_dl", {}))):
                return
            _pi_token = self._op[1] if getattr(
                self, "_op", None) else None
            # The origin page is captured HERE, where the
            # guard was first taken, and carried in the
            # pi_fetch payload: the fetch can take minutes,
            # navigation is not blocked meanwhile, and the
            # write's re-acquisition must credit THIS page,
            # not whichever page shows at completion.
            _pi_origin = getattr(self, "_op_origin", None) \
                or self.page_key
            self.logln(self.t("u_pi_dl"))
            title = ("u_pi_verify", {}) if pi_image_path().exists() \
                else ("u_pi_dl", {})

            def worker():
                # Round 22 heartbeat (the round-20 Pi-write
                # pattern, owner = the fetch operation
                # token): the release-API reads (120 s
                # deadline), the full-file SHA-256 passes
                # over the ~623 MB image and a
                # Content-Length-less download are all
                # silent far beyond 15 s without it. It is
                # stopped/joined on every path before the
                # pi_fetch result is posted; progress
                # closing stays in _on_pi_fetch as before
                # (the _progress_done in the finally below
                # is the worker's existing post).
                _fetch_pct = [0.0]
                # Round 24 (D10): per-cell lock, as in
                # _start_qhen_check above.
                _fetch_lock = threading.Lock()
                _fetch_stop = threading.Event()

                def _fetch_hb():
                    while not _fetch_stop.wait(15):
                        with _fetch_lock:
                            _fetch_pct[0] = max(
                                _fetch_pct[0],
                                min(95.0, _fetch_pct[0] + 1.0))
                        self._progress_post(
                            title, _fetch_pct[0], True,
                            owner=_pi_token)

                _fetch_thread = threading.Thread(
                    target=_fetch_hb, daemon=True)
                _fetch_hb_failed = False
                try:
                    _fetch_thread.start()
                except Exception as exc:  # noqa: BLE001
                    self.logln(
                        f"ERROR: heartbeat start failed: {exc}")
                    _fetch_stop.set()
                    _fetch_thread = None
                    _fetch_hb_failed = True

                def _fetch_done():
                    _fetch_stop.set()
                    if _fetch_thread is not None:
                        _fetch_thread.join(timeout=3)

                if _fetch_hb_failed:
                    _fetch_done()
                    # Round 32: wrapped like the finally
                    # close below - a bare close here
                    # could raise past the wrapped
                    # result post and wedge the guard.
                    try:
                        self._progress_done(title)
                    except Exception as exc:  # noqa: BLE001
                        try:
                            self.logln(
                                "ERROR: pi_fetch heartbeat-"
                                "failure progress close "
                                f"failed: {exc}")
                        except Exception:
                            pass
                    # Round 26 (B5, extra site of the
                    # same class): this failed-result post
                    # is wrapped - one retry of the same
                    # payload, ERROR log on failure.
                    try:
                        self.upd_queue.put(
                            ("pi_fetch",
                             ({"state": "failed",
                               "why": "heartbeat start failed"},
                              drive, _pi_token, _pi_origin)))
                    except Exception as _pexc:  # noqa: BLE001
                        try:
                            self.upd_queue.put(
                                ("pi_fetch",
                                 ({"state": "failed",
                                   "why": "heartbeat start failed"},
                                  drive, _pi_token, _pi_origin)))
                        except Exception:
                            # Round 32: direct release -
                            # the handler that releases
                            # the pi_write guard by this
                            # token will never run (the
                            # one round-31 site of this
                            # class that was missed).
                            try:
                                self._op_end(token=_pi_token)
                            except Exception:
                                pass
                            try:
                                self.logln(
                                    "ERROR: pi_fetch "
                                    "heartbeat-failure delivery "
                                    f"failed: {_pexc}")
                            except Exception:
                                pass
                    return
                # Round 26 (B5): the initial progress post
                # is wrapped - on failure, log and CONTINUE
                # the worker body, so the worker still
                # reaches its result post.
                try:
                    self._progress_post(title, 0, False)
                except Exception as exc:  # noqa: BLE001
                    try:
                        self.logln(
                            "ERROR: pi_fetch initial progress "
                            f"post failed: {exc}")
                    except Exception:
                        pass

                def cb(done, total):
                    if total:
                        with _fetch_lock:
                            _fetch_pct[0] = max(
                                _fetch_pct[0],
                                done * 100.0 / total)
                        self._progress_post(
                            title, _fetch_pct[0], False)
                try:
                    res = pi_image_fetch_sync(cb)
                except Exception as exc:  # noqa: BLE001
                    # _on_pi_fetch owns the guard release and
                    # the failure dialog; it must always run.
                    res = {"state": "failed", "why": f"fetch: {exc}"}
                finally:
                    _fetch_done()
                    # Round 32: the close is wrapped -
                    # a bare _progress_done here raised
                    # out of the finally on a single
                    # queue-put failure and the wrapped
                    # result post below never ran,
                    # wedging the pi_write guard with
                    # no verdict.
                    try:
                        self._progress_done(title)
                    except Exception as exc:  # noqa: BLE001
                        try:
                            self.logln(
                                "ERROR: pi_fetch progress close "
                                f"failed: {exc}")
                        except Exception:
                            pass
                # Round 25 (A7): the final result put is
                # wrapped - on failure, ONE fallback
                # failed-result post with the same
                # (drive, token, origin) so _on_pi_fetch
                # still releases the guard.
                try:
                    self.upd_queue.put(
                        ("pi_fetch", (res, drive, _pi_token,
                                      _pi_origin)))
                except Exception as exc:  # noqa: BLE001
                    try:
                        self.upd_queue.put(
                            ("pi_fetch",
                             ({"state": "failed",
                               "why": f"result delivery: {exc}"},
                              drive, _pi_token, _pi_origin)))
                    except Exception:
                        # Round 31: direct release - the
                        # handler that releases the
                        # pi_write guard by this token
                        # will never run.
                        try:
                            self._op_end(token=_pi_token)
                        except Exception:
                            pass
                        try:
                            self.logln(
                                "ERROR: pi_fetch result "
                                f"delivery failed: {exc}")
                        except Exception:
                            pass
            try:
                threading.Thread(target=worker, daemon=True).start()
            except Exception as exc:  # noqa: BLE001
                # Round 22: the worker never ran, so no
                # heartbeat exists to stop here; the failed
                # result is posted directly, as before.
                # Round 26 (B5): wrapped start-failure
                # delivery (UI thread) - on failure,
                # release the pi_write guard by its token
                # directly and log ERROR.
                try:
                    self.upd_queue.put(
                        ("pi_fetch",
                         ({"state": "failed",
                           "why": f"thread start: {exc}"}, drive,
                          _pi_token, _pi_origin)))
                except Exception as _pexc:  # noqa: BLE001
                    try:
                        self._op_end(token=_pi_token)
                    except Exception:
                        pass
                    try:
                        self.logln(
                            "ERROR: pi_fetch start-failure "
                            f"delivery failed: {_pexc}")
                    except Exception:
                        pass

        def _register_pi_write_retry(self, res, drive,
                                     origin=None):
            # Round 23: register ONE pending retry for a
            # completed fetch whose write continuation
            # could not start because a different operation
            # holds the guard (or _write_pi_confirmed was
            # refused). _op_end consumes the flag and
            # re-posts it; a registration while one is
            # already pending is a no-op, so a pending
            # retry is never duplicated.
            # Round 25 (A3): the check-set is atomic under
            # _pi_retry_lock, so a registration racing a
            # poster's claim cannot be lost or duplicated.
            with self._pi_retry_lock:
                if getattr(self, "_pi_write_retry_pending",
                           False):
                    return
                self._pi_write_retry_pending = True
                self._pi_write_retry_args = (res, drive, origin)
                self._pi_confirm_pending = True

        def _retry_pi_write(self, args):
            # Round 23: the deferred Pi write continuation,
            # re-run when the guard's holder ended. The
            # drive selection is re-validated exactly as
            # _on_pi_fetch validates it; a modal/queue or
            # a newly busy guard defers again (the guard
            # frees eventually) instead of dropping the
            # write, and the closing flag drops it.
            if not args:
                return
            res, drive, origin = args
            if getattr(self, "_closing", False):
                if not getattr(self, "_close_committed", False):
                    # Round 24 (D2): the close is not
                    # committed yet (a confirmation is still
                    # pending) - re-register the single-shot
                    # retry instead of dropping the write;
                    # _on_close re-posts it if the close is
                    # cancelled, and drops it once committed.
                    self._register_pi_write_retry(
                        res, drive, origin)
                    return
                self._pi_confirm_pending = False
                self.logln(
                    "PI-DL deferred write confirmation "
                    "cancelled: the app closed before it ran")
                return
            try:
                _cur_drive = norm_drive(self.drive_var.get())
            except Exception:
                _cur_drive = None
            if _cur_drive != norm_drive(drive):
                self._pi_confirm_pending = False
                self.logln(
                    "PI: drive selection changed during "
                    f"the fetch ({drive} -> {_cur_drive}); "
                    "write aborted, nothing was written")
                self._show_dialog(
                    self.t("u_title"),
                    self.t("u_pi_drive") + ": "
                    + str(drive) + " -> " + str(_cur_drive)
                    + "\n" + self.t("u_pi_write_note"))
                return
            if getattr(self, "_modal_count", 0) > 0 \
                    or self._dialog_queue():
                self._pi_confirm_pending = True
                self._dialog_queue().append(
                    lambda: self._write_pi_confirmed(
                        drive, origin=origin))
                self._drain_pending_dialogs()
                return
            if getattr(self, "_op", None) is not None:
                self._register_pi_write_retry(res, drive, origin)
                return
            self._write_pi_confirmed(drive, origin=origin)

        def _on_pi_fetch(self, res, drive, token=None,
                         origin=None):
            # Release the guard FIRST, on both branches,
            # mirroring _on_adb_result: the fallible log
            # lines below must not run while pi_write is
            # still held. _write_pi_confirmed's own release
            # is owner-checked, so this never double-releases.
            if token is not None:
                self._op_end(token=token)
            else:
                self._op_end(name="pi_write")
            if res.get("why"):
                self.logln("PI-DL " + str(res["why"]))
            for _d in res.get("dropped") or []:
                self.logln("PI-DL removed old copy: " + str(_d))
            if res.get("state") in ("present", "downloaded"):
                if getattr(self, "_closing", False):
                    # Round 23: the app is closing - a Pi
                    # write must not START now (the close
                    # sweep would kill it mid-flight).
                    if not getattr(self, "_close_committed",
                                   False):
                        # Round 24 (D2): the close is not
                        # committed yet - register the
                        # single-shot retry instead of
                        # dropping the continuation, so a
                        # cancelled close does not lose the
                        # write (see _on_close).
                        self._register_pi_write_retry(
                            res, drive, origin)
                        return
                    # Log the cancellation in the
                    # _pi_confirm_pending close style and
                    # drop the continuation.
                    self._pi_confirm_pending = False
                    self.logln(
                        "PI-DL deferred write confirmation "
                        "cancelled: the app closed before it ran")
                    return
                # Round 19: the captured drive must still be
                # the current selection before ANY
                # confirmation - the fetch can take minutes
                # and a selection changed meanwhile must not
                # be silently ignored. The guard was already
                # released at this handler's entry (the same
                # release every abort path here relies on),
                # so aborting the write chain here leaks no
                # guard and writes nothing.
                try:
                    _cur_drive = norm_drive(self.drive_var.get())
                except Exception:
                    _cur_drive = None
                if _cur_drive != norm_drive(drive):
                    self.logln(
                        "PI: drive selection changed during "
                        f"the fetch ({drive} -> {_cur_drive}); "
                        "write aborted, nothing was written")
                    # No existing key states this: the
                    # dialog uses the closest existing keys -
                    # the u_pi_drive label naming both
                    # letters and u_pi_write_note.
                    self._show_dialog(
                        self.t("u_title"),
                        self.t("u_pi_drive") + ": "
                        + str(drive) + " -> " + str(_cur_drive)
                        + "\n" + self.t("u_pi_write_note"))
                    return
                self.logln(self.t("u_pi_dl_done"))
                # Round 23: a DIFFERENT operation holding
                # the guard is also a defer condition -
                # evaluated here, AFTER this handler's
                # entry released the fetch's own token, so
                # a non-None _op can only be another
                # operation's guard.
                _other_op23 = getattr(self, "_op", None) is not None
                if getattr(self, "_modal_count", 0) > 0 \
                        or self._dialog_queue() or _other_op23:
                    # A modal is open (this dispatch can fire
                    # inside another modal's nested event
                    # loop) or dialogs are already queued: the
                    # two _ask_yesno confirmations must not
                    # open a native modal on top of it, and
                    # must not be split by a queued dialog
                    # draining between them. Defer the WHOLE
                    # confirmation sequence through the
                    # pending-dialog queue, in FIFO order; it
                    # runs when the queue drains with no modal
                    # open. The guard is NOT held across the
                    # deferral (it was released at this
                    # handler's entry): _write_pi_confirmed
                    # re-acquires it, with the carried origin,
                    # when the sequence actually runs, and its
                    # busy refusal is the failure if another
                    # operation took the guard meanwhile - so
                    # the guard cannot leak and the write
                    # cannot run unguarded.
                    self._pi_confirm_pending = True
                    if _other_op23:
                        # Round 23: no modal may
                        # follow the holding
                        # operation, so a queue
                        # thunk alone could strand
                        # the write: register the
                        # _op_end retry instead
                        # (single-shot; it
                        # re-validates the drive
                        # and re-runs this
                        # continuation when the
                        # holder ends). A modal
                        # that is ALSO open is
                        # handled by the retry's
                        # own modal fallback.
                        self._register_pi_write_retry(
                            res, drive, origin)
                        return
                    else:
                        self._dialog_queue().append(
                            lambda: self._write_pi_confirmed(
                                drive, token=token, origin=origin))
                        self._drain_pending_dialogs()
                        return
                self._write_pi_confirmed(drive, token=token,
                                         origin=origin)
            else:
                # "failed", and any state this build does not
                # know: the guard is released before the
                # failure dialog - an unknown state must not
                # leave pi_write held with no worker behind
                # it. The guard was already released at this
                # handler's entry (above), by the token
                # captured when the fetch started, so a stale
                # result cannot clear a newer operation's
                # guard.
                self._fail("help_pi")

        def _write_pi_confirmed(self, drive, token=None,
                                origin=None):
            # _on_pi_fetch released the fetch guard BEFORE
            # calling here (round 9), so the confirmations and
            # the destructive write must RE-ACQUIRE the guard
            # first, on the origin page _write_pi started on -
            # carried through the pi_fetch payload as `origin`,
            # because the minutes-long fetch does not block
            # navigation and the current page at completion
            # may be a different page entirely: without it
            # the write ran with no guard at all (another
            # operation could start concurrently, close showed
            # no warning, progress posted as spec-owned and
            # _mark_done could credit the wrong page). If
            # another operation now holds the guard,
            # _op_start's busy refusal is the failure and
            # nothing is written.
            # The deferred thunk (if this call is one) has
            # now run: it is no longer pending for _on_close.
            self._pi_confirm_pending = False
            if getattr(self, "_closing", False):
                # Round 23: never start a write while the
                # app is closing (see _on_pi_fetch).
                if not getattr(self, "_close_committed", False):
                    # Round 24 (D2): uncommitted close -
                    # register the single-shot retry (the
                    # busy-branch shape below, res=None)
                    # instead of dropping the write.
                    self._register_pi_write_retry(
                        None, drive, origin)
                    return
                self.logln(
                    "PI-DL deferred write confirmation "
                    "cancelled: the app closed before it ran")
                return
            if not self._op_start("pi_write", origin=origin):
                # Round 23 safety net: another operation
                # holds the guard - register the _op_end
                # retry instead of silently dropping the
                # completed fetch's write.
                self.logln(
                    "PI-DL write deferred: another "
                    "operation is running; the write will "
                    "start when that operation ends")
                self._register_pi_write_retry(
                    None, drive, origin)
                return
            _new_token = self._op[1] if getattr(
                self, "_op", None) else None
            # Drain hold: while the two confirmations below
            # run, no queued dialog may drain between them
            # (_ask_yesno's finally and _drain_pending_dialogs
            # both honour the hold). _end() releases the hold
            # and drains; the success path releases it after
            # the worker is spawned.
            self._drain_hold = getattr(self, "_drain_hold", 0) + 1
            _hold_released = [False]

            def _release_hold():
                if _hold_released[0]:
                    return
                _hold_released[0] = True
                self._drain_hold = max(
                    0, getattr(self, "_drain_hold", 0) - 1)
                self._drain_pending_dialogs()
            # Exception safety: any exception between the
            # guard's re-acquisition and the normal release
            # points releases the guard exactly once,
            # token-correctly (the NEW token), via _end();
            # _op_end is owner-checked, so the explicit
            # releases on the normal paths never double up.
            # The write worker is spawned while the new guard
            # is held, so _spawn captures the new token and
            # its finally releases it, and progress posts from
            # the worker are op-owned again.
            def _end():
                if _new_token is not None:
                    self._op_end(token=_new_token)
                else:
                    self._op_end(name="pi_write")
                _release_hold()
            try:
                _yes1 = self._ask_yesno(
                    self.t("u_pi_write"),
                    self.t("u_pi_write_note") + "\n"
                    + self.t("u_pi_drive") + ": " + str(drive))
            except Exception:
                _end()
                raise
            if not _yes1:
                _end()
                return
            try:
                _yes2 = self._ask_yesno(
                    self.t("u_pi_write"),
                    self.t("u_pi_confirm2") + "\n"
                    + self.t("u_pi_drive") + ": " + str(drive))
            except Exception:
                _end()
                raise
            if not _yes2:
                _end()
                return
            # The fetch and the two confirmations can take a
            # while; the drive letter must still name a
            # removable drive at write time.
            try:
                _removable = [norm_drive(d) for d in
                              list_removable_drives()]
            except Exception:
                _end()
                raise
            if norm_drive(drive) not in _removable:
                self.logln(self.t("u_none_drive"))
                _end()
                self._show_dialog(self.t("u_title"),
                                  self.t("u_none_drive"))
                return
            self.logln(self.t("u_pi_writing", d=drive))
            wtitle = ("u_pi_writing", {"d": drive})

            def worker():
                # Round 20 heartbeat (the established 15 s
                # shape, owner = this operation's token): the
                # write had none, so the dialog froze at 0%
                # for the whole decompression pre-count pass
                # inside write_pi_image (which makes no
                # progress calls there - no honest percentage
                # exists until the count finishes) and at
                # 100% for the read-back pass. The heartbeat
                # carries liveness through the pre-count; the
                # read-back now reports real progress through
                # cb. The heartbeat is stopped/joined and the
                # progress closed on every path (the finally
                # below), including exceptions.
                _pi_pct = [0.0]
                # Round 25 (A5): per-cell lock, as for the
                # round-24 fetch cell - the heartbeat and
                # the progress callback both do read-max-
                # write on _pi_pct from different threads.
                _pi_lock = threading.Lock()
                _pi_hb_stop = threading.Event()
                _pi_closed = [False]

                def _pi_heartbeat():
                    while not _pi_hb_stop.wait(15):
                        with _pi_lock:
                            _pi_pct[0] = max(
                                _pi_pct[0],
                                min(95.0, _pi_pct[0] + 1.0))
                            _pi_v = _pi_pct[0]
                        self._progress_post(
                            wtitle, _pi_v, True,
                            owner=_new_token)

                _pi_hb = threading.Thread(
                    target=_pi_heartbeat, daemon=True)
                _pi_hb_failed = False
                try:
                    _pi_hb.start()
                except Exception as exc:  # noqa: BLE001
                    self.logln(
                        f"ERROR: heartbeat start failed: {exc}")
                    _pi_hb_stop.set()
                    _pi_hb = None
                    _pi_hb_failed = True

                def _pi_done():
                    if _pi_closed[0]:
                        return
                    _pi_closed[0] = True
                    _pi_hb_stop.set()
                    if _pi_hb is not None:
                        _pi_hb.join(timeout=3)
                    # Round 32: wrapped - this helper
                    # runs in the worker's finally, and
                    # a bare close raise there escaped
                    # to _spawn's generic wrapper
                    # before the _succeed/_fail verdict
                    # below could be issued.
                    try:
                        self._progress_done(wtitle)
                    except Exception as exc:  # noqa: BLE001
                        try:
                            self.logln(
                                "ERROR: pi write progress close "
                                f"failed: {exc}")
                        except Exception:
                            pass

                if _pi_hb_failed:
                    _pi_done()
                    self._fail("help_pi")
                    return
                try:
                    try:
                        self._progress_post(wtitle, 0, False)
                    except Exception as exc:  # noqa: BLE001
                        # Round 29: the one initial post
                        # the round-28 wrap group missed
                        # (the Pi WRITE worker; the Pi
                        # fetch worker's post was wrapped
                        # in round 26). A raise here
                        # skipped write_pi_image entirely
                        # and delivered no _fail. Log and
                        # continue into the write.
                        try:
                            self.logln(
                                "ERROR: pi write initial "
                                "progress post failed: "
                                f"{exc}")
                        except Exception:
                            pass

                    def cb(done, total):
                        if total:
                            with _pi_lock:
                                _pi_pct[0] = max(
                                    _pi_pct[0],
                                    done * 100.0 / total)
                                _pi_v2 = _pi_pct[0]
                            self._progress_post(
                                wtitle, _pi_v2, False)
                    ok = write_pi_image(
                        drive,
                        self._log_cb,
                        cb)
                finally:
                    _pi_done()
                if ok:
                    self._succeed()
                else:
                    self.logln(self.t("u_pi_lockhelp"))
                    self._fail("help_pi")
            self._spawn(worker)
            _release_hold()

        def _page_start(self):
            f = self.page_frame; self._title(f, "s_title"); self._est(f)
            self._body(f, "s_body")
            if self.branch == "wifi":
                self._steps_box(f, "s_wifi_body")
                ttk.Button(f, text=self.t("s_check_shell"),
                           command=lambda: self._check_serve_log("shell")).pack(fill="x", pady=2)
            else:
                self._steps_box(f, "s_esp_body")
            row = ttk.Frame(f); row.pack(fill="x", pady=2)
            ttk.Label(row, text=self.t("s_ip"), width=18).pack(side="left")
            ttk.Entry(row, textvariable=self.portal_ip_var, width=24).pack(side="left")
            self._op_button(f, "s_adb_connect", self._adb_connect, op="adb_connect").pack(fill="x", pady=(4, 2))

        def _adb_connect(self):
            """adb connect + adb root against the Portal (bundled adb)."""
            self._mark_here("adb_connect")
            ip = portal_host(self.portal_ip_var.get())
            if not ip:
                self.logln(self.t("s_shell_none"))
                self._fail_or_busy("help_serve")
                return
            adb = adb_path()
            if not adb.exists():
                self.logln(self.t("missing", p=str(adb)))
                self._fail_or_busy("help_serve")
                return
            target = f"{ip}:{ADB_PORT}"
            if not self._op_start("adb_connect",
                                  spec=("s_adb_connect", {})):
                return

            _adb_token = self._op[1] if getattr(
                self, "_op", None) else None

            def worker():
                # Round 20 progress + heartbeat (the round-18
                # transfer-worker pattern, owner = this
                # operation's token): the connect had neither,
                # so a hung adb step was silent until its
                # 300 s watchdog fired. Step logic, watchdogs
                # and success criteria are unchanged;
                # _adb_done stops/joins the heartbeat and
                # closes the progress, and is called on every
                # exit path below, including exceptions.
                _adb_title = ("s_adb_connect", {})
                _adb_pct = [0.0]
                _adb_hb_stop = threading.Event()
                _adb_closed = [False]

                def _adb_heartbeat():
                    while not _adb_hb_stop.wait(15):
                        _adb_pct[0] = max(
                            _adb_pct[0],
                            min(95.0, _adb_pct[0] + 1.0))
                        self._progress_post(
                            _adb_title, _adb_pct[0], True,
                            owner=_adb_token)

                _adb_hb = threading.Thread(
                    target=_adb_heartbeat, daemon=True)
                _adb_hb_failed = False
                try:
                    _adb_hb.start()
                except Exception as exc:  # noqa: BLE001
                    self.logln(
                        f"ERROR: heartbeat start failed: {exc}")
                    _adb_hb_stop.set()
                    _adb_hb = None
                    _adb_hb_failed = True

                def _adb_done():
                    if _adb_closed[0]:
                        return
                    _adb_closed[0] = True
                    _adb_hb_stop.set()
                    if _adb_hb is not None:
                        _adb_hb.join(timeout=3)
                    # Round 33: wrapped like _fl_done /
                    # _pi_done - pre-verdict call sites
                    # (heartbeat failure, success exit)
                    # must still reach their verdict.
                    try:
                        self._progress_done(_adb_title)
                    except Exception as exc:  # noqa: BLE001
                        try:
                            self.logln(
                                "ERROR: adb progress close "
                                f"failed: {exc}")
                        except Exception:  # noqa: BLE001
                            pass

                if _adb_hb_failed:
                    _adb_done()
                    self._fail("help_serve")
                    return
                try:
                    self._progress_post(
                        _adb_title, 0, True,
                        owner=_adb_token)
                except Exception as exc:  # noqa: BLE001
                    # Round 28: the post preceded the
                    # try; a raise meant no step ran and
                    # no _fail was delivered. Log and
                    # continue into the steps.
                    try:
                        self.logln(
                            "ERROR: adb connect initial "
                            f"progress post failed: {exc}")
                    except Exception:
                        pass
                try:
                    for args in (["connect", target],
                                 ["-s", target, "root"],
                                 ["connect", target]):
                        cmd = [str(adb)] + args
                        self.logln("$ " + " ".join(cmd))
                        _adb_pct[0] = max(
                            _adb_pct[0],
                            min(95.0, _adb_pct[0] + 5.0))
                        self._progress_post(
                            _adb_title, _adb_pct[0], True,
                            owner=_adb_token)
                        proc, lines = popen_lines(
                            cmd,
                            creationflags=0x08000000 if IS_WIN else 0)
                        # Watchdog (300 s): connect/root are
                        # short operations; a hung adb must
                        # fail the step through the timed_out
                        # path below, not hold the guard
                        # forever.
                        _wd_done, _wd_state = \
                            _arm_popen_watchdog(proc, 300)
                        _wd_start = time.monotonic()
                        step_out = []
                        try:
                            for line in lines:
                                self.logln(line.rstrip())
                                step_out.append(line)
                        except Exception:
                            _wd_done.set()
                            raise
                        # Round 18: bounded wait, watchdog
                        # still armed across it.
                        _rc = _bounded_popen_wait(
                            proc, _wd_done, _wd_state, 300,
                            _wd_start)
                        if _wd_state["timed_out"]:
                            self.logln(
                                "ERROR: adb step timed out")
                            self._fail("help_serve")
                            _adb_done()
                            return
                        if _rc != 0:
                            self._fail("help_serve")
                            _adb_done()
                            return
                        if args[-1] == "root" and any(
                                "cannot run as root" in ln
                                for ln in step_out):
                            # adb root exits 0 even when adbd
                            # refuses: judge the refusal here,
                            # or it surfaces only at the decrypt
                            # step, far from its cause.
                            self._fail("help_serve")
                            _adb_done()
                            return
                    if not self._adb_wait_ready(adb, ip):
                        # Round 27 (user-ordered; the
                        # reference wizard's Stage 4
                        # lesson): the reachability verdict
                        # is this stage's stop point - fail
                        # it with the plain dedicated
                        # message, not the generic serve
                        # guidance, so the flow stops here
                        # instead of failing later with an
                        # unrelated error.
                        self._fail("help_adb_unreachable")
                        _adb_done()
                        return
                    if not self._adb_is_root(adb, target):
                        # T2-D1: _adb_wait_ready proves the
                        # device is usable, not that the root
                        # step took effect - a non-root adbd
                        # passes get-state too. Verify the
                        # shell identity here, at the step
                        # whose effect is missing, instead of
                        # letting the phantom root surface
                        # inside decrypt/unlock later. (A later
                        # batch re-points this failure to the
                        # dedicated root help text.)
                        self._fail("help_serve")
                        _adb_done()
                        return
                except Exception as exc:  # noqa: BLE001
                    self.logln(f"ERROR: {exc}")
                    self._fail("help_serve")
                    _adb_done()
                    return
                _adb_done()
                self._succeed()
            self._spawn(worker)

        def _adb_is_root(self, adb, target, attempts=2, delay=1):
            """Confirm adbd really restarted as root.

            get-state == "device" (see _adb_wait_ready) says
            nothing about root: a non-root adbd reports
            "device" too. The shell identity is the verdict:
            `adb shell id` must show uid=0. The id output is
            logged either way, so a failure carries the
            identity the device actually reported (e.g.
            uid=2000(shell)). Runs in a worker thread.
            """
            import time as _time
            cf = 0x08000000 if IS_WIN else 0
            for _i in range(attempts):
                try:
                    _rc, out, _err = run_capture(
                        [str(adb), "-s", target, "shell", "id"],
                        timeout=8, creationflags=cf)
                    for line in (out or "").splitlines():
                        if line.strip():
                            self.logln("adb id: "
                                       + line.rstrip())
                    if parse_adb_root_id(out):
                        return True
                except Exception as exc:  # noqa: BLE001
                    self.logln(f"ERROR: {exc}")
                if _i + 1 < attempts:
                    _time.sleep(delay)
            return False

        def _adb_wait_ready(self, adb, ip, attempts=6, delay=2):
            """Connect and confirm the Portal is really usable.

            adb connect can look successful while no device is
            behind it; get-state is the source of truth (the
            wizard's finding, adopted as reference). Poll it,
            reconnecting when the device shows as offline or
            unauthorized, and report ready only on "device".
            Runs in a worker thread.
            """
            import time as _time
            target = f"{ip}:5555"
            cf = 0x08000000 if IS_WIN else 0
            for i in range(attempts):
                state = ""
                try:
                    _rc, out, _err = run_capture(
                        [str(adb), "connect", target], timeout=8,
                        creationflags=cf)
                    for line in out.splitlines():
                        if line.strip():
                            self.logln(line.rstrip())
                    _rc, out, _err = run_capture(
                        [str(adb), "-s", target, "get-state"],
                        timeout=8, creationflags=cf)
                    state = out.strip()
                    self.logln("adb state: "
                               + (state or "no response"))
                except Exception as exc:  # noqa: BLE001
                    self.logln(f"ERROR: {exc}")
                if state == "device":
                    return True
                if state in ("offline", "unauthorized"):
                    try:
                        run_capture([str(adb), "disconnect", target],
                                    timeout=8, creationflags=cf)
                    except Exception:
                        pass
                if i + 1 < attempts:
                    _time.sleep(delay)
            return False

        def _page_later(self):
            f = self.page_frame; self._title(f, "l_title"); self._est(f)
            self._body(f, "l_body")
            self._body(f, "l_steps_body")
            self._body(f, "l_erase_warn", warn=True)
            row = ttk.Frame(f); row.pack(fill="x", pady=2)
            ttk.Label(row, text=self.t("s_ip"), width=18).pack(side="left")
            ttk.Entry(row, textvariable=self.portal_ip_var, width=24).pack(side="left")
            self._op_button(f, "l_decrypt", self._run_decrypt, op="decrypt").pack(fill="x", pady=(4, 2))
            ttk.Button(f, text=self.t("bk_open"),
                       command=self._open_backup_dir).pack(fill="x", pady=2)
            self._op_button(f, "l_unlock_dry", self._run_unlock_dry, op="unlock-dryrun.sh").pack(fill="x", pady=2)
            self._op_button(f, "l_unlock", self._run_unlock, op="unlock.sh").pack(fill="x", pady=2)
            self._body(f, "upd_block_body")
            # ADB detection box (bundled adb, LAN scan) - same style as
            # the update page's Pi box: label + Detect button + result.
            ttk.Label(f, text=self.t("adb_title"), font=("TkDefaultFont", 10, "bold")).pack(fill="x", pady=(6, 2))
            self._body(f, "adb_body")
            row = ttk.Frame(f); row.pack(fill="x", pady=2)
            ttk.Label(row, text=self.t("adb_title"), width=18).pack(side="left")
            self._op_button(row, "adb_detect", self._detect_adb, op="adb_detect").pack(side="left", padx=(8, 0))
            self.adb_result = ttk.Label(f, text=getattr(self, "_adb_result_text", ""), wraplength=int(820 * self.ui_scale), justify="left")
            self.adb_result.pack(fill="x", pady=(4, 2))
            # Q-HEN auto-update box: same layout as the ADB box above -
            # title + body, a row with the title and a re-check button,
            # and a status line. The check itself runs in the background
            # from startup.
            ttk.Label(f, text=self.t("qhen_title"), font=("TkDefaultFont", 10, "bold")).pack(fill="x", pady=(6, 2))
            self._body(f, "qhen_body")
            row = ttk.Frame(f); row.pack(fill="x", pady=2)
            ttk.Label(row, text=self.t("qhen_title"), width=18).pack(side="left")
            ttk.Button(row, text=self.t("upd_recheck"), command=lambda: self._start_qhen_check(manual=True)).pack(side="left", padx=(8, 0))
            self.qhen_result = ttk.Label(f, text=self._qhen_status_text(), wraplength=int(820 * self.ui_scale), justify="left")
            self.qhen_result.pack(fill="x", pady=(4, 2))

        def _run_decrypt(self):
            self._mark_here("decrypt")
            ip = portal_host(self.portal_ip_var.get())
            if not ip:
                self._fail_or_busy("help_decrypt")
                return
            if not IS_WIN:
                self.logln(self.t("need_win"))
                return
            if not wsl_script_path("decrypt.sh").exists():
                self.logln(self.t("missing",
                                  p=str(wsl_script_path("decrypt.sh"))))
                self._fail_or_busy("help_decrypt")
                return
            distro = self._distro()
            if not self._op_start("decrypt",
                                  spec=("l_decrypt", {})):
                return

            def worker():
                # Round 17 progress (the _copy_out_bg shape):
                # the streamed steps post per-line progress
                # under this operation's token (the default
                # _progress_post owner capture at post time),
                # and a 15 s heartbeat runs through the WHOLE
                # operation - including the post-DECRYPT_DONE
                # backup phase, whose captures (1860 s and
                # 660 s) and local hash of the ~GB zip can
                # stay silent for ~42 minutes. _dec_done
                # stops/joins the heartbeat and closes the
                # progress, and is called on every exit path
                # below (idempotently).
                _dec_title = ("l_decrypt", {})
                _dec_pct = [0.0]
                _dec_hb_stop = threading.Event()
                _dec_closed = [False]

                def _dec_heartbeat():
                    while not _dec_hb_stop.wait(15):
                        _dec_pct[0] = max(
                            _dec_pct[0],
                            min(95.0, _dec_pct[0] + 1.0))
                        self._progress_post(
                            _dec_title, _dec_pct[0], True)

                _dec_hb = threading.Thread(
                    target=_dec_heartbeat, daemon=True)
                _dec_hb_failed = False
                try:
                    _dec_hb.start()
                except Exception as exc:  # noqa: BLE001
                    self.logln(
                        f"ERROR: heartbeat start failed: {exc}")
                    _dec_hb_stop.set()
                    _dec_hb = None
                    _dec_hb_failed = True

                def _dec_done():
                    if _dec_closed[0]:
                        return
                    _dec_closed[0] = True
                    _dec_hb_stop.set()
                    if _dec_hb is not None:
                        _dec_hb.join(timeout=3)
                    # Round 33: wrapped like _fl_done /
                    # _pi_done - the heartbeat-failure
                    # call site is pre-verdict.
                    try:
                        self._progress_done(_dec_title)
                    except Exception as exc:  # noqa: BLE001
                        try:
                            self.logln(
                                "ERROR: decrypt progress close "
                                f"failed: {exc}")
                        except Exception:  # noqa: BLE001
                            pass

                if _dec_hb_failed:
                    _dec_done()
                    self._fail("help_decrypt")
                    return
                # Readiness is checked on the path the decrypt
                # script itself uses: the WSL adb, its server
                # port and its key (a Windows-side check with a
                # different adb could fail a working route, or
                # pass a broken one).
                ready_cmd = ["wsl.exe",
                             *wsl_distro_segment(distro),
                             "--exec", "bash", "-c",
                             "export ANDROID_ADB_SERVER_PORT=5038; "
                             "for i in 1 2 3 4 5 6; do "
                             "timeout 30 adb connect "
                             "\"$PORTAL_IP:5555\" "
                             ">/dev/null 2>&1; "
                             "st=$(timeout 30 adb -s "
                             "\"$PORTAL_IP:5555\" get-state "
                             "2>/dev/null); "
                             "echo \"adb state: $st\"; "
                             "if [ \"$st\" = \"device\" ]; then "
                             "exit 0; fi; sleep 3; done; exit 1"]
                steps = [self._wsl_cmd("ensure-qhen-release.sh", distro=distro),
                         ready_cmd,
                         self._wsl_cmd("decrypt.sh", distro=distro)]
                done = False
                for idx, cmd in enumerate(steps):
                    self.logln("$ " + " ".join(str(c) for c in cmd))
                    try:
                        env = wsl_env_with({"PORTAL_IP": ip})
                        proc, lines = popen_lines(
                            cmd, env=env, creationflags=0x08000000)
                        # Outer deadlines (item 4): step 0 is
                        # ensure-release
                        # (ENSURE_RELEASE_BUDGET_S, as in
                        # _wsl_script_bg); step 1's readiness
                        # loop is 6 x (30 + 30) s plus sleeps,
                        # so 600 s; decrypt.sh's in-script
                        # timeouts sum to 8400 s (its
                        # is_zipfile check is wrapped in
                        # timeout 1800, matching testzip), so
                        # DECRYPT_SCRIPT_BUDGET_S.
                        _wd_deadline = \
                            (ENSURE_RELEASE_BUDGET_S, 600,
                             DECRYPT_SCRIPT_BUDGET_S)[idx]
                        _wd_done, _wd_state = \
                            _arm_popen_watchdog(
                                proc, _wd_deadline)
                        _wd_start = time.monotonic()
                        try:
                            for line in lines:
                                self.logln(line.rstrip())
                                if idx == 2 and "DECRYPT_DONE" in line:
                                    done = True
                                _pp = parse_progress_pct(line)
                                if _pp is not None:
                                    _dec_pct[0] = max(
                                        _dec_pct[0],
                                        min(99.0, _pp))
                                    self._progress_post(
                                        _dec_title, _dec_pct[0],
                                        False)
                                else:
                                    _dec_pct[0] = max(
                                        _dec_pct[0],
                                        min(95.0,
                                            _dec_pct[0] + 0.5))
                                    self._progress_post(
                                        _dec_title, _dec_pct[0],
                                        True)
                        except Exception:
                            _wd_done.set()
                            raise
                        # Round 18: bounded wait, watchdog
                        # still armed across it.
                        _rc = _bounded_popen_wait(
                            proc, _wd_done, _wd_state,
                            _wd_deadline, _wd_start)
                        if _wd_state["timed_out"]:
                            self.logln(
                                "ERROR: decrypt step timed out")
                            self._fail("help_decrypt")
                            _dec_done()
                            return
                        if _rc != 0:
                            self._fail("help_decrypt")
                            _dec_done()
                            return
                    except Exception as exc:  # noqa: BLE001
                        self.logln(f"ERROR: {exc}")
                        self._fail("help_decrypt")
                        _dec_done()
                        return
                if done:
                    if self._backup_decrypted_zip(distro):
                        self._succeed()
                else:
                    self._fail("help_decrypt")
                _dec_done()
            self._spawn(worker)

        def _backup_decrypted_zip(self, distro=None):
            """Copy the decrypted 8.0.0 zip out of WSL and verify it.

            Runs in the decrypt worker thread after DECRYPT_DONE. The
            copy lands in app_data/backup on the Windows side (it
            survives a WSL distro reset) and is only accepted when its
            SHA-256 matches the WSL original.
            """
            dest = backup_zip_path()
            try:
                dest.parent.mkdir(parents=True, exist_ok=True)
            except Exception as exc:  # noqa: BLE001
                self.logln(f"ERROR: {exc}")
                self._fail("help_backup")
                return False
            self.logln(self.t("bk_start", p=str(dest)))
            # Copy to a temp name first: the verified backup
            # already at the destination is replaced only by
            # a copy whose hash has verified, so an
            # interrupted or damaged copy can never destroy
            # the one good backup.
            tmp_dest = dest.with_name(dest.name + ".part")

            def _cleanup_part_wsl():
                # Best effort: when a capture times out, the
                # WSL-side cp may keep running and recreate /
                # keep writing the .part after the local
                # unlink. Ask WSL to remove its side too
                # (short timeout); cleanup failures are
                # ignored by design.
                try:
                    run_capture(
                        ["wsl.exe",
                         *wsl_distro_segment(
                             distro if distro is not None
                             else self._distro()),
                         "--exec", "bash", "-c",
                         f'timeout 30 rm -f "{bash_dq_escape(dest_wsl)}"'],
                        timeout=90, creationflags=0x08000000)
                except Exception:
                    pass
            try:
                dest_wsl = win_to_wsl_path(tmp_dest)
                cmd = ["wsl.exe",
                       *wsl_distro_segment(
                           distro if distro is not None
                           else self._distro()),
                       "--exec", "bash", "-c",
                       f'timeout 1800 cp "$HOME/Q-HEN/{DECRYPTED_ZIP_NAME}" '
                       f'"{bash_dq_escape(dest_wsl)}"']
                self.logln("$ " + " ".join(cmd))
                # Outer timeouts carry headroom over the
                # in-WSL timeouts (the _copy_out_bg pattern:
                # outer = inner + 60), so the in-WSL command
                # finishes or fails first and an orphaned cp
                # never keeps writing the .part after the app
                # side has given up on it.
                rc, out, _err = run_capture(cmd, timeout=1860, creationflags=0x08000000)
                if rc != 0:
                    _cleanup_part_wsl()
                    tmp_dest.unlink(missing_ok=True)
                    self._fail("help_backup")
                    return False
                cmd = ["wsl.exe",
                       *wsl_distro_segment(
                           distro if distro is not None
                           else self._distro()),
                       "--exec", "bash", "-c",
                       f'timeout 600 sha256sum "$HOME/Q-HEN/{DECRYPTED_ZIP_NAME}"']
                rc, out, _err = run_capture(cmd, timeout=660, creationflags=0x08000000)
                src_sha = parse_sha256_text(out or "")
                if rc != 0 or not src_sha:
                    _cleanup_part_wsl()
                    tmp_dest.unlink(missing_ok=True)
                    self._fail("help_backup")
                    return False
                if sha256_file(tmp_dest) == src_sha:
                    os.replace(tmp_dest, dest)
                    self.logln(self.t("bk_ok", p=str(dest)))
                    return True
                _cleanup_part_wsl()
                tmp_dest.unlink(missing_ok=True)
                self._fail("help_backup")
                return False
            except Exception as exc:  # noqa: BLE001
                _cleanup_part_wsl()
                try:
                    tmp_dest.unlink(missing_ok=True)
                except Exception:
                    pass
                self.logln(f"ERROR: {exc}")
                self._fail("help_backup")
                return False

        def _open_backup_dir(self):
            """Open the backup folder (Explorer on Windows)."""
            d = backup_dir()
            try:
                d.mkdir(parents=True, exist_ok=True)
            except Exception:
                pass
            if IS_WIN:
                try:
                    os.startfile(str(d))  # noqa: S606 - user's own folder
                    return
                except Exception as exc:  # noqa: BLE001
                    self.logln(f"ERROR: {exc}")
            self.logln(str(d))

        def _run_unlock_dry(self):
            """The unlock dry-run, with the same Portal-IP
            validation as the real unlock: an empty address
            otherwise fails only inside WSL, under no
            failure-log mark of its own. Its success must
            not mark the step done either - only the real
            unlock is the step's operation."""
            self._mark_here("unlock_dry")
            ip = portal_host(self.portal_ip_var.get())
            if not ip:
                self._fail_or_busy("help_unlock")
                return
            self._suppress_pending = True
            # Round 18: a progress title, like the sibling
            # steps - without one, _wsl_script_bg engages
            # no heartbeat/progress for this long step.
            # ("l_title" is this page's existing title key.)
            self._wsl_script_bg(
                "unlock-dryrun.sh", help_key="help_unlock",
                env_extra={"PORTAL_IP": ip}, ensure_release=True,
                progress_title=("l_title", {}))

        def _run_unlock(self):
            self._mark_here("unlock")
            ip = portal_host(self.portal_ip_var.get())
            if not ip:
                self._fail_or_busy("help_unlock")
                return
            # Existence checks BEFORE the guard and the
            # destructive confirmation (the _run_decrypt /
            # _run_stock_build pattern): on an install missing
            # unlock.sh the user must not be asked to confirm
            # the erase for an operation that then ends
            # silently inside _wsl_script_bg's log-only
            # missing-file path.
            if not IS_WIN:
                self.logln(self.t("need_win"))
                self._fail_or_busy("help_unlock")
                return
            if not wsl_script_path("unlock.sh").exists():
                self.logln(self.t(
                    "missing",
                    p=str(wsl_script_path("unlock.sh"))))
                self._fail_or_busy("help_unlock")
                return
            # The guard is taken BEFORE the destructive
            # confirmation (the _run_stock_build pattern):
            # asking first would let a queued dispatch inside
            # the confirmation's nested loop take the guard
            # meanwhile. The guard is released again before
            # _wsl_script_bg re-acquires it - with no nested
            # loop in between, no dispatch can interleave.
            if not self._op_start("unlock"):
                return
            try:
                _unlock_ok = self._ask_yesno(
                    self.t("l_unlock"), self.t("l_unlock_warn"))
            except Exception:
                self._op_end(name="unlock")
                raise
            self._op_end(name="unlock")
            if not _unlock_ok:
                return
            # unlock.sh expects qhen_unlock already pushed by the
            # dry-run; it runs the real --install on the Portal.
            self._wsl_script_bg("unlock.sh", help_key="help_unlock",
                                env_extra={"PORTAL_IP": ip},
                                ensure_release=True,
                                expect_marker="UNLOCK_RAN",
                                progress_title=("l_title", {}))

        def _page_gsi(self):
            f = self.page_frame; self._title(f, "g_title"); self._est(f)
            self._body(f, "g_body")
            self._op_button(f, "g_build", lambda: self._wsl_script_bg(
                "build-gsi.sh", help_key="help_gsi",
                ensure_release=True,
                progress_title=("g_build", {})), op="build-gsi.sh").pack(fill="x", pady=(4, 2))

        def _gsi_zip_path(self):
            return APP_DIR / GSI_ZIP_NAME

        def _page_sideload(self):
            f = self.page_frame; self._title(f, "d_title"); self._est(f)
            self._steps_box(f, "d_body")
            ttk.Label(f, text=self.t("d_path", p=str(self._gsi_zip_path())),
                      wraplength=int(820 * self.ui_scale), justify="left").pack(fill="x", pady=(2, 4))
            self._op_button(f, "d_copy", self._copy_gsi, op="cmd").pack(fill="x", pady=2)
            self._op_button(f, "d_sideload", self._sideload_gsi, op="sideload").pack(fill="x", pady=2)

        def _copy_gsi(self):
            """Copy the built GSI zip out of WSL, next to this app."""
            self._suppress_pending = True
            self._copy_out_bg(GSI_ZIP_NAME, self._gsi_zip_path(),
                              "help_sideload")

        def _sideload_gsi(self):
            """adb sideload of the GSI zip with the bundled Windows adb."""
            self._mark_here("sideload_gsi")
            adb = adb_path()
            if not adb.exists():
                self.logln(self.t("missing", p=str(adb)))
                self._fail_or_busy("help_sideload")
                return
            zipp = self._gsi_zip_path()
            if not zipp.is_file():
                self.logln(self.t("missing", p=str(zipp)))
                self._fail_or_busy("help_sideload")
                return
            ip = portal_host(self.portal_ip_var.get())
            if not self._op_start("sideload",
                                  spec=("d_title", {})):
                return

            def worker():
                # Round 18 heartbeat (the _copy_out_bg
                # pattern): a 15-second progress post
                # while this operation's long waits run,
                # owned by THIS operation's token; the
                # finally below stops and joins it and
                # closes the progress on every path,
                # including exceptions.
                _hb_tok = self._op[1] if getattr(
                    self, "_op", None) else None
                _hb_spec = ("d_title", {})
                _hb_pct = [0.0]
                _hb_stop = threading.Event()

                def _hb_fn():
                    while not _hb_stop.wait(15):
                        _hb_pct[0] = max(
                            _hb_pct[0],
                            min(95.0, _hb_pct[0] + 1.0))
                        self._progress_post(
                            _hb_spec, _hb_pct[0], True,
                            owner=_hb_tok)

                _hb = threading.Thread(
                    target=_hb_fn, daemon=True)
                try:
                    _hb.start()
                except Exception as exc:  # noqa: BLE001
                    # Round 21 (the _wsl_script_bg
                    # precedent): a heartbeat that cannot
                    # start is reported loudly and the
                    # operation fails through its existing
                    # failure path; the guard is released by
                    # _spawn's finally on this return.
                    _hb_stop.set()
                    _hb = None
                    self.logln(
                        f"ERROR: heartbeat start failed: {exc}")
                    self._progress_done(_hb_spec)
                    self._fail("help_sideload")
                    return
                try:
                    target = f"{ip}:{ADB_PORT}" if ip else None
                    if target:
                        # Typed address: issue adb connect first;
                        # the device collection below must then
                        # show THIS target in sideload state.
                        try:
                            _ccmd = [str(adb), "connect", target]
                            self.logln("$ " + " ".join(_ccmd))
                            _crc, _cout, _cerr = run_capture(
                                _ccmd, timeout=30,
                                creationflags=0x08000000 if IS_WIN
                                else 0)
                            for _ln in (_cout or "").splitlines():
                                if _ln.strip():
                                    self.logln(_ln.rstrip())
                        except Exception as exc:  # noqa: BLE001
                            self.logln(f"ERROR: {exc}")
                    dev_text = ""
                    try:
                        _dcmd = [str(adb), "devices"]
                        self.logln("$ " + " ".join(_dcmd))
                        proc, lines = popen_lines(
                            _dcmd,
                            creationflags=0x08000000 if IS_WIN else 0)
                        # Watchdog (300 s): `adb devices` is a
                        # short query; a hung adb must fail the
                        # step, not hold the guard forever.
                        _wd_done, _wd_state = \
                            _arm_popen_watchdog(proc, 300)
                        _wd_start = time.monotonic()
                        try:
                            for line in lines:
                                self.logln(line.rstrip())
                                dev_text += line
                        except Exception:
                            _wd_done.set()
                            raise
                        _rc = _bounded_popen_wait(
                            proc, _wd_done, _wd_state, 300,
                            _wd_start)
                        if _wd_state["timed_out"]:
                            self.logln(
                                "ERROR: adb devices timed out")
                            self._fail("help_sideload")
                            return
                        if _rc != 0:
                            self._fail("help_sideload")
                            return
                    except Exception as exc:  # noqa: BLE001
                        self.logln(f"ERROR: {exc}")
                        self._fail("help_sideload")
                        return
                    if target:
                        _states = parse_adb_device_states(
                            dev_text)
                        if target not in [sn for sn, _st
                                          in _states]:
                            # Round 27 (user-ordered; the
                            # wizard's Stage 5 lesson): the
                            # named Portal is not on the adb
                            # link at all - re-checked here,
                            # immediately before the file is
                            # sent, and stopped with the
                            # plain dedicated message instead
                            # of sliding into the transfer's
                            # own "no devices found" failure.
                            self.logln(
                                "adb sideload: typed target "
                                f"{target} not found in "
                                "adb devices")
                            self._fail("help_adb_unreachable")
                            return
                        if (target, "sideload") not in _states:
                            self.logln(
                                "adb sideload: typed target "
                                f"{target} is not in sideload state")
                            self._fail("help_sideload")
                            return
                        # Pin the transfer to the Portal the user
                        # named, never to an arbitrary default.
                        cmd = [str(adb), "-s", target,
                               "sideload", str(zipp)]
                    else:
                        _states = parse_adb_device_states(
                            dev_text)
                        if not _states:
                            # Round 27: no device at all on
                            # the adb link - the dedicated
                            # message, as for the typed
                            # target's absence above.
                            self.logln(
                                "adb sideload: no device "
                                "found in adb devices")
                            self._fail("help_adb_unreachable")
                            return
                        _sl = [sn for sn, st in _states
                               if st == "sideload"]
                        if len(_sl) != 1:
                            self.logln(
                                "adb sideload: exactly one device "
                                "in sideload state is required, "
                                f"found {len(_sl)}")
                            self._fail("help_sideload")
                            return
                        cmd = [str(adb), "-s", _sl[0],
                               "sideload", str(zipp)]
                    out_text = ""
                    self.logln("$ " + " ".join(cmd))
                    try:
                        proc, lines = popen_lines(
                            cmd,
                            creationflags=0x08000000 if IS_WIN else 0)
                        # Watchdog (3600 s): sideloading a large
                        # GSI zip is a long transfer, so the
                        # deadline is generous - but finite, so a
                        # hung adb fails the step instead of
                        # holding the guard forever.
                        _wd_done, _wd_state = \
                            _arm_popen_watchdog(proc, 3600)
                        _wd_start = time.monotonic()
                        try:
                            for line in lines:
                                self.logln(line.rstrip())
                                out_text += line
                        except Exception:
                            _wd_done.set()
                            raise
                        _rc = _bounded_popen_wait(
                            proc, _wd_done, _wd_state, 3600,
                            _wd_start)
                        if _wd_state["timed_out"]:
                            self.logln(
                                "ERROR: adb sideload timed out")
                            self._fail("help_sideload")
                            return
                        if _rc != 0:
                            self._fail("help_sideload")
                            return
                    except Exception as exc:  # noqa: BLE001
                        self.logln(f"ERROR: {exc}")
                        self._fail("help_sideload")
                        return
                    if parse_sideload_ok(out_text):
                        self._succeed()
                    else:
                        self._fail("help_sideload")
                finally:
                    _hb_stop.set()
                    if _hb is not None:
                        _hb.join(timeout=3)
                    self._progress_done(_hb_spec)
            self._spawn(worker)

        def _detect_adb(self):
            if getattr(self, "_op", None) is not None:
                # The busy refusal comes first, like
                # _detect_ports / _detect_drives: the
                # missing-adb dialog must not bypass it.
                self.logln(self.t("op_busy"))
                self._show_dialog(self.t("app_title"),
                                  self.t("op_busy"),
                                  close_progress=False)
                return
            adb = adb_path()
            if not adb.exists():
                self.logln(self.t("missing", p=str(adb)))
                self._show_dialog(self.t("run_ng"),
                                  self.t("missing", p=str(adb)))
                return
            if not self._op_start("adb_detect",
                                  spec=("adb_title", {})):
                return
            _adb_token = self._op[1] if getattr(
                self, "_op", None) else None
            self.logln(self.t("adb_searching"))

            def worker():
                # Round 26 (B5): wrapped result delivery -
                # one retry post of the same (devices,
                # token) payload; if that also fails, an
                # ERROR log line (nothing further exists -
                # the guard is held until _on_adb_result
                # runs, so the retry must be attempted).
                def _adb_post(_payload):
                    try:
                        self.upd_queue.put(("adb", _payload))
                    except Exception as _pexc:  # noqa: BLE001
                        try:
                            self.upd_queue.put(("adb", _payload))
                        except Exception:
                            # Round 31: direct release -
                            # the handler that releases
                            # the guard by this token will
                            # never run.
                            # Round 33: also close the
                            # detection progress, as the
                            # handler would.
                            try:
                                self._op_end(
                                    token=_adb_token)
                            except Exception:
                                pass
                            try:
                                self._progress_done(
                                    ("adb_title", {}))
                            except Exception:
                                pass
                            try:
                                # Round 37: the handler
                                # also sets the
                                # page-independent result
                                # text from the payload;
                                # without it, a
                                # re-detection whose
                                # delivery failed twice
                                # left the previous
                                # device list displayed
                                # as the current result.
                                _devs37 = _payload[0] \
                                    if isinstance(
                                        _payload, tuple) \
                                    else _payload
                                self._adb_result_text = (
                                    "\n".join(
                                        self.t(
                                            "adb_found", d=d)
                                        for d in _devs37)
                                    if _devs37 else self.t(
                                        "adb_none"))
                            except Exception:
                                pass
                            try:
                                self.logln(
                                    "ERROR: adb result delivery "
                                    f"failed: {_pexc}")
                            except Exception:
                                pass
                # Round 19: transfer-worker treatment -
                # progress posts owned by this operation's
                # token plus a 15-second heartbeat during
                # the sequential per-host scan. The
                # heartbeat is stopped/joined BEFORE the
                # result is posted on every path; the
                # progress itself is closed by
                # _on_adb_result (see there), NOT here -
                # that handler releases the guard by this
                # token, and its _progress_done at entry is
                # the close that belongs to that release.
                _adb_spec = ("adb_title", {})
                _adb_pct = [0.0]
                _adb_stop = threading.Event()

                def _adb_hb():
                    while not _adb_stop.wait(15):
                        _adb_pct[0] = max(
                            _adb_pct[0],
                            min(95.0, _adb_pct[0] + 1.0))
                        self._progress_post(
                            _adb_spec, _adb_pct[0], True,
                            owner=_adb_token)
                _adb_thread = threading.Thread(
                    target=_adb_hb, daemon=True)
                try:
                    _adb_thread.start()
                except Exception as exc:  # noqa: BLE001
                    # Round 21: report loudly and deliver
                    # the failure through this detection's
                    # existing result path (_on_adb_result
                    # closes the progress and releases the
                    # guard by token).
                    self.logln(
                        f"ERROR: heartbeat start failed: {exc}")
                    _adb_stop.set()
                    _adb_thread = None
                    _adb_post(([], _adb_token))
                    return
                try:
                    self._progress_post(
                        _adb_spec, 0, True, owner=_adb_token)
                except Exception as exc:  # noqa: BLE001
                    # Round 27: the chip / Pi-fetch
                    # treatment (rounds 25/26) for this
                    # worker too - its guard is held by the
                    # result handler, so a raise here would
                    # wedge the guard for the session; log
                    # and continue into the detection.
                    try:
                        self.logln(
                            "ERROR: adb initial progress "
                            f"post failed: {exc}")
                    except Exception:
                        pass
                try:
                    devices = detect_adb_devices()
                except Exception:  # noqa: BLE001
                    devices = []
                finally:
                    _adb_stop.set()
                    if _adb_thread is not None:
                        _adb_thread.join(timeout=3)
                _adb_post((devices, _adb_token))
            # Not _spawn: the guard must stay held until the
            # result is handled on the UI thread (_on_adb_result
            # releases it). Releasing it when the result is only
            # queued lets another operation start, and this
            # result's dialog then closes that operation's
            # progress dialog.
            try:
                threading.Thread(target=worker, daemon=True).start()
            except Exception as exc:  # noqa: BLE001
                self.logln(f"ERROR: {exc}")
                # Round 26 (B5): thread-start-failure post
                # on the UI thread - on failure, release
                # the guard directly by token (the release
                # _on_adb_result would do) and log ERROR.
                try:
                    self.upd_queue.put(("adb", ([], _adb_token)))
                except Exception as _pexc:  # noqa: BLE001
                    try:
                        self._op_end(token=_adb_token)
                    except Exception:
                        pass
                    try:
                        # Round 37: mirror the
                        # handler's result-text
                        # assignment for the empty
                        # fallback payload, as in
                        # _adb_post's direct release.
                        self._adb_result_text = self.t(
                            "adb_none")
                    except Exception:
                        pass
                    try:
                        self.logln(
                            "ERROR: adb start-failure delivery "
                            f"failed: {_pexc}")
                    except Exception:
                        pass

        def _on_adb_result(self, payload):
            # Round 19: close this operation's progress
            # here, at the handler that releases its guard
            # by token (the _on_qhen_result pattern) - the
            # detection worker deliberately does not close
            # it before posting, so the close cannot race
            # ahead of the token-checked release below.
            # Round 33: the entry close is wrapped -
            # a queue-put failure here must not skip
            # the state release and verdict below.
            try:
                self._progress_done(("adb_title", {}))
            except Exception as exc:  # noqa: BLE001
                try:
                    self.logln(
                        "ERROR: adb result progress close "
                        f"failed: {exc}")
                except Exception:  # noqa: BLE001
                    pass
            # The payload carries the operation token captured
            # when the detection started; older payloads are a
            # bare device list and fall back to the name check.
            if isinstance(payload, tuple) and len(payload) == 2:
                devices, _adb_tok = payload
            else:
                devices, _adb_tok = payload, None
            if _adb_tok is not None:
                self._op_end(token=_adb_tok)
            else:
                self._op_end(name="adb_detect")
            # The result is logged first: it must survive the
            # user leaving the page before the detection returns.
            if devices:
                for d in devices:
                    self.logln(self.t("adb_found", d=d))
            else:
                self.logln(self.t("adb_none"))
            if devices:
                # A found device is this button's success.
                # The detection ends its operation here,
                # without _succeed, so the button colour is
                # recorded explicitly.
                self._note_btn_done("adb_detect", "l")
            # The page-independent result text is set BEFORE
            # the widget check: when the label no longer
            # exists (the user left the page), returning to
            # the page must still show this result, not a
            # stale one.
            if devices:
                _text = "\n".join(
                    self.t("adb_found", d=d) for d in devices)
            else:
                _text = self.t("adb_none")
            self._adb_result_text = _text
            if not (hasattr(self, "adb_result")
                    and self.adb_result.winfo_exists()):
                return
            self.adb_result.config(text=_text)
            self._show_dialog(self.t("adb_title"), _text)

        def _page_finish(self):
            f = self.page_frame; self._title(f, "a_title"); self._est(f)
            flow = flow_keys_for(self.branch)
            if all(k in self._done_steps for k in flow[:-1]):
                ttk.Label(f, text="✓",
                          font=("TkDefaultFont", 40, "bold"),
                          foreground="#2e7d32",
                          anchor="center").pack(fill="x",
                                                 pady=(2, 0))
            self._body(f, "a_body")
            # The APK install item sits at the end of BOTH branches:
            # both flows end on this page.
            ttk.Button(f, text=self.t("m_apk"),
                       command=lambda: self._show_page("k")).pack(
                           fill="x", pady=(2, 6))
            self._body(f, "upd_block_body")

        # ---- APK install page (after the GSI install, Android up) ----
        def _page_apk(self):
            f = self.page_frame; self._title(f, "k_title"); self._est(f)
            self._body(f, "k_body")
            self.drop_label = ttk.Label(
                f, text=self.t("k_drop"), relief="sunken", anchor="center",
                wraplength=int(820 * self.ui_scale), justify="center")
            self.drop_label.pack(fill="x", pady=(2, 6), ipady=14)
            if HAS_DND:
                try:
                    self.drop_label.drop_target_register(DND_FILES)
                    self.drop_label.dnd_bind("<<Drop>>", self._on_apk_drop)
                except Exception:
                    pass
            ttk.Button(f, text=self.t("k_choose"),
                       command=self._choose_apk).pack(fill="x", pady=2)
            self.apk_file_label = ttk.Label(
                f, text="", wraplength=int(820 * self.ui_scale), justify="left")
            self.apk_file_label.pack(fill="x", pady=(4, 2))
            self._refresh_apk_label()
            row = ttk.Frame(f); row.pack(fill="x", pady=2)
            ttk.Label(row, text=self.t("s_ip"), width=18).pack(side="left")
            ttk.Entry(row, textvariable=self.portal_ip_var,
                      width=24).pack(side="left")
            self._op_button(f, "k_install", self._install_apk, op="apk").pack(fill="x", pady=(4, 2))

        def _refresh_apk_label(self):
            try:
                p = (self.apk_var.get() or "").strip()
                self.apk_file_label.config(
                    text=self.t("k_file", p=p) if p
                    else self.t("k_no_file"))
            except Exception:
                pass

        def _on_apk_drop(self, event):
            path = parse_drop_data(getattr(event, "data", ""))
            if path:
                self.apk_var.set(path)
                self._refresh_apk_label()

        def _choose_apk(self):
            path = self._ask_openfilename(
                title=self.t("k_choose"),
                filetypes=[("APK", "*.apk"), ("*", "*.*")])
            if path:
                self.apk_var.set(path)
                self._refresh_apk_label()

        def _install_apk(self):
            """Install the chosen APK on the Portal with the bundled adb.

            The Portal must be running Android (after the GSI install).
            With an IP typed, adb connects over the network first;
            without one, the USB-connected default device is used.
            Failures log the in-place recovery guidance (help_apk).
            """
            self._mark_here("install_apk")
            path = (self.apk_var.get() or "").strip()
            if not path or not Path(path).is_file():
                self.logln(self.t("k_no_file"))
                self._fail_or_busy("help_apk")
                return
            adb = adb_path()
            if not adb.exists():
                self.logln(self.t("missing", p=str(adb)))
                self._fail_or_busy("help_apk")
                return
            ip = portal_host(self.portal_ip_var.get())
            target = f"{ip}:{ADB_PORT}" if ip else None
            cmds = adb_install_cmds(adb, path, target)
            if not self._op_start("apk",
                                  spec=("k_title", {})):
                return

            def worker():
                # Round 18 heartbeat (the _copy_out_bg
                # pattern): a 15-second progress post
                # while this operation's long waits run,
                # owned by THIS operation's token; the
                # finally below stops and joins it and
                # closes the progress on every path,
                # including exceptions.
                _hb_tok = self._op[1] if getattr(
                    self, "_op", None) else None
                _hb_spec = ("k_title", {})
                _hb_pct = [0.0]
                _hb_stop = threading.Event()

                def _hb_fn():
                    while not _hb_stop.wait(15):
                        _hb_pct[0] = max(
                            _hb_pct[0],
                            min(95.0, _hb_pct[0] + 1.0))
                        self._progress_post(
                            _hb_spec, _hb_pct[0], True,
                            owner=_hb_tok)

                _hb = threading.Thread(
                    target=_hb_fn, daemon=True)
                try:
                    _hb.start()
                except Exception as exc:  # noqa: BLE001
                    # Round 21 (the _wsl_script_bg
                    # precedent): a heartbeat that cannot
                    # start is reported loudly and the
                    # operation fails through its existing
                    # failure path; the guard is released by
                    # _spawn's finally on this return.
                    _hb_stop.set()
                    _hb = None
                    self.logln(
                        f"ERROR: heartbeat start failed: {exc}")
                    self._progress_done(_hb_spec)
                    self._fail("help_apk")
                    return
                try:
                    nonlocal cmds
                    if target is None:
                        # No IP typed: the install would go to
                        # whatever the default device is. Require
                        # exactly one device in "device" state
                        # first, so the APK cannot land on an
                        # arbitrary device.
                        dev_text = ""
                        try:
                            _dcmd = [str(adb), "devices"]
                            self.logln("$ " + " ".join(_dcmd))
                            proc, lines = popen_lines(
                                _dcmd,
                                creationflags=0x08000000 if IS_WIN else 0)
                            # Watchdog (300 s): `adb devices`
                            # is a short query; a hung adb must
                            # fail the step, not hold the guard
                            # forever.
                            _wd_done, _wd_state = \
                                _arm_popen_watchdog(proc, 300)
                            _wd_start = time.monotonic()
                            try:
                                for line in lines:
                                    self.logln(line.rstrip())
                                    dev_text += line
                            except Exception:
                                _wd_done.set()
                                raise
                            # Round 18: bounded wait (was a
                            # bare unbounded wait whose result
                            # was not even checked), watchdog still
                            # armed across it. The exit code
                            # stays unchecked here, as before:
                            # the device-state parse below is
                            # this step's verdict.
                            _bounded_popen_wait(
                                proc, _wd_done, _wd_state, 300,
                                _wd_start)
                            if _wd_state["timed_out"]:
                                self.logln(
                                    "ERROR: adb devices timed out")
                                self._fail("help_apk")
                                return
                        except Exception as exc:  # noqa: BLE001
                            self.logln(f"ERROR: {exc}")
                            self._fail("help_apk")
                            return
                        _devs = [sn for sn, st in
                                 parse_adb_device_states(dev_text)
                                 if st == "device"]
                        if len(_devs) != 1:
                            self.logln(
                                "adb install: exactly one device "
                                "in device state is required, "
                                f"found {len(_devs)}")
                            self._fail("help_apk")
                            return
                        # Pin the install to THAT device's serial:
                        # the command list computed before the
                        # check was unpinned and must not be run.
                        cmds = adb_install_cmds(adb, path, _devs[0])
                    last_out = ""
                    for cmd in cmds:
                        self.logln("$ " + " ".join(cmd))
                        try:
                            proc, lines = popen_lines(
                                cmd,
                                creationflags=0x08000000 if IS_WIN else 0)
                            # Watchdog: connect is short (300 s);
                            # installing a large APK is a long
                            # transfer (3600 s). Either way the
                            # deadline is finite, so a hung adb
                            # fails the step instead of holding
                            # the guard forever.
                            _wd_deadline = 3600 if "install" in cmd \
                                else 300
                            _wd_done, _wd_state = \
                                _arm_popen_watchdog(
                                    proc, _wd_deadline)
                            _wd_start = time.monotonic()
                            last_out = ""
                            try:
                                for line in lines:
                                    self.logln(line.rstrip())
                                    last_out += line
                            except Exception:
                                _wd_done.set()
                                raise
                            _rc = _bounded_popen_wait(
                                proc, _wd_done, _wd_state,
                                _wd_deadline, _wd_start)
                            if _wd_state["timed_out"]:
                                self.logln(
                                    "ERROR: adb install step "
                                    "timed out")
                                self._fail("help_apk")
                                return
                            if _rc != 0:
                                self._fail("help_apk")
                                return
                        except Exception as exc:  # noqa: BLE001
                            self.logln(f"ERROR: {exc}")
                            self._fail("help_apk")
                            return
                    if parse_install_ok(last_out):
                        self._succeed()
                    else:
                        self._fail("help_apk")
                finally:
                    _hb_stop.set()
                    if _hb is not None:
                        _hb.join(timeout=3)
                    self._progress_done(_hb_spec)
            self._spawn(worker)

        # ---- restore page: back to stock 8.0.0 (two ways) ----
        def _page_restore(self):
            f = self.page_frame; self._title(f, "r_title"); self._est(f)
            self._body(f, "r_body")
            row = ttk.Frame(f); row.pack(fill="x", pady=2)
            ttk.Label(row, text=self.t("r_zip"), width=18).pack(side="left")
            ttk.Entry(row, textvariable=self.stock_zip_var,
                      width=44).pack(side="left")
            ttk.Button(row, text=self.t("r_choose_zip"),
                       command=self._choose_stock_zip).pack(
                           side="left", padx=(8, 0))
            self._body(f, "r_zip_note")
            ttk.Label(f, text=self.t("r_stock_title"),
                      font=("TkDefaultFont", 10, "bold")).pack(
                          fill="x", pady=(6, 2))
            self._body(f, "r_stock_body")
            self._op_button(f, "r_stock_build", lambda: self._run_stock_build(False), op="stock", flavor="stock").pack(
                           fill="x", pady=2)
            ttk.Label(f, text=self.t("r_full_title"),
                      font=("TkDefaultFont", 10, "bold")).pack(
                          fill="x", pady=(8, 2))
            self._body(f, "r_full_warn", warn=True)
            self._op_button(f, "r_full_build", self._run_stock_full, op="stock", flavor="full").pack(fill="x", pady=2)
            self.stock_out_label = ttk.Label(
                f, text="", wraplength=int(820 * self.ui_scale), justify="left")
            self.stock_out_label.pack(fill="x", pady=(6, 2))
            self._refresh_stock_label()
            self._op_button(f, "r_copy", self._copy_stock, op="cmd").pack(fill="x", pady=2)
            self._op_button(f, "r_sideload", lambda: self._sideload_file(
                APP_DIR / self.stock_out,
                "help_restore"), op="sideload").pack(fill="x", pady=2)

        def _refresh_stock_label(self):
            try:
                self.stock_out_label.config(
                    text=self.t("r_out", p=str(APP_DIR / self.stock_out)))
            except Exception:
                pass

        def _choose_stock_zip(self):
            path = self._ask_openfilename(
                title=self.t("r_choose_zip"),
                filetypes=[("ZIP", "*.zip"), ("*", "*.*")])
            if path:
                self.stock_zip_var.set(path)

        def _run_stock_full(self):
            """Full return: the strong warning + final
            confirmation are asked inside _run_stock_build,
            AFTER its guard is held (asking here, before the
            guard, would let a queued dispatch inside the
            confirmation's nested loop take the guard
            meanwhile and the just-confirmed action would
            then be refused as busy)."""
            self._run_stock_build(True)

        def _run_stock_build(self, full):
            """Build the return-to-stock OTA inside WSL.

            Steps: fetch the Q-HEN release (checksum verified), copy a
            PC-side zip into WSL when one was chosen, then run the
            build script (build-stock.sh keeps the unlock;
            build-stock-full.sh is the irreversible full return).
            """
            if not IS_WIN:
                self.logln(self.t("need_win"))
                return
            script = "build-stock-full.sh" if full else "build-stock.sh"
            if not wsl_script_path(script).exists():
                self._mark_here("stock")
                self.logln(self.t("missing",
                                  p=str(wsl_script_path(script))))
                self._fail_or_busy("help_restore")
                return
            zip_win = (self.stock_zip_var.get() or "").strip()
            distro = self._distro()
            if not self._op_start(
                    "stock",
                    spec=(("r_full_build", {}) if full
                          else ("r_stock_build", {})),
                    flavor=("full" if full else "stock")):
                return
            if full:
                # The full-return confirmation, asked only
                # after the guard is held (see _run_stock_full).
                try:
                    _full_ok = self._ask_yesno(
                        self.t("r_full_title"),
                        self.t("r_full_confirm"))
                except Exception:
                    self._op_end(name="stock")
                    raise
                if not _full_ok:
                    self._op_end(name="stock")
                    return
            if zip_win:
                try:
                    problem = win_zip_problem(zip_win)
                except Exception:
                    self._op_end(name="stock")
                    raise
                if problem is not None:
                    self._op_end(name="stock")
                    if problem == "path":
                        self._show_dialog(
                            self.t("r_title"),
                            self.t("path_unsupported"))
                    else:
                        self._show_dialog(
                            self.t("r_title"),
                            self.t("zip_invalid"))
                    return
            if zip_win and Path(zip_win).name != DECRYPTED_ZIP_NAME:
                # Asked only after the guard is held: asking
                # first would let a second operation start
                # while this confirmation waits, and its
                # dialogs would land under that operation.
                try:
                    _name_ok = self._ask_yesno(
                        self.t("r_title"),
                        self.t("zip_name_warn",
                               p=Path(zip_win).name))
                except Exception:
                    # An exception from the dialog must not
                    # wedge the guard for the session.
                    self._op_end(name="stock")
                    raise
                if not _name_ok:
                    self._op_end(name="stock")
                    return
            self.stock_out = STOCK_FULL_ZIP_NAME if full else STOCK_ZIP_NAME
            self._refresh_stock_label()

            def worker():
                # Round 19: progress + 15-second heartbeat
                # BEFORE the silent prologue (full CRC
                # testzip plus SHA-256 of a ~GB zip), with a
                # log line before the CRC step; the prologue
                # runs inside the try/finally below, which
                # stops/joins the heartbeat and closes the
                # progress on every prologue path, including
                # CRC failure and exceptions.
                _pro_title = ("r_full_build", {}) if full else ("r_stock_build", {})
                _pro_tok = self._op[1] if getattr(
                    self, "_op", None) else None
                _pro_pct = [0.0]
                _pro_stop = threading.Event()
                def _pro_hb():
                    while not _pro_stop.wait(15):
                        _pro_pct[0] = max(
                            _pro_pct[0],
                            min(95.0, _pro_pct[0] + 1.0))
                        self._progress_post(
                            _pro_title, _pro_pct[0], True,
                            owner=_pro_tok)
                _pro_thread = threading.Thread(
                    target=_pro_hb, daemon=True)
                try:
                    _pro_thread.start()
                except Exception as exc:  # noqa: BLE001
                    _pro_stop.set()
                    _pro_thread = None
                    self.logln(
                        f"ERROR: heartbeat start failed: {exc}")
                    self._progress_done(_pro_title)
                    self._fail("help_restore")
                    return
                try:
                    self._progress_post(
                        _pro_title, 0, True, owner=_pro_tok)
                except Exception as exc:  # noqa: BLE001
                    # Round 28: the post sat after the
                    # prologue heartbeat started and
                    # before the try whose finally stops
                    # it - a raise leaked the heartbeat
                    # for the session (the round-16
                    # shape). Log and continue into the
                    # prologue; its finally still stops
                    # the heartbeat.
                    try:
                        self.logln(
                            "ERROR: build prologue "
                            "initial progress post "
                            f"failed: {exc}")
                    except Exception:
                        pass
                if zip_win:
                    self.logln(f"ZIP CRC check: {zip_win}")
                try:
                    if zip_win and not zip_crc_ok(zip_win):
                        # Full CRC test in the worker (never on
                        # the UI thread): a CRC-corrupt zip fails
                        # here, BEFORE the in-WSL copy can
                        # overwrite the decrypted zip.
                        self.logln(f"ZIP CRC check FAILED: {zip_win}")
                        self._fail("help_restore")
                        return
                    steps = [self._wsl_cmd("ensure-qhen-release.sh", distro=distro)]
                    if zip_win:
                        src = win_to_wsl_path(zip_win)
                        try:
                            _src_sha = sha256_file(zip_win)
                        except Exception as exc:  # noqa: BLE001
                            # Round 16: the hash sat in an
                            # unguarded worker prologue, so an
                            # exception here (the file removed or
                            # quarantined between the CRC pass
                            # and the hash) ended the operation
                            # with only _spawn's ERROR log and no
                            # failure dialog; fail through _fail
                            # with this page's help key, like the
                            # CRC failure above.
                            self.logln(f"ERROR: {exc}")
                            self._fail("help_restore")
                            return
                        steps.append(
                            ["wsl.exe", *wsl_distro_segment(distro),
                             "--exec", "bash", "-c",
                             f'timeout 3600 cp "{bash_dq_escape(src)}" '
                             f'"$HOME/Q-HEN/{DECRYPTED_ZIP_NAME}.part" '
                             f'&& test -s "$HOME/Q-HEN/{DECRYPTED_ZIP_NAME}.part" '
                             f"&& timeout 600 python3 -c 'import zipfile,sys; "
                             f"sys.exit(0 if zipfile.is_zipfile(sys.argv[1]) else 1)' "
                             f'"$HOME/Q-HEN/{DECRYPTED_ZIP_NAME}.part" '
                             # Content, not only structure: the
                             # .part's SHA-256 must equal the
                             # Windows source's before mv may
                             # replace the canonical zip.
                             f'&& [ "$(timeout 600 sha256sum "$HOME/Q-HEN/{DECRYPTED_ZIP_NAME}.part" '
                             f"| cut -d' ' -f1)\" = \"{_src_sha}\" ] "
                             f'&& mv -f "$HOME/Q-HEN/{DECRYPTED_ZIP_NAME}.part" '
                             f'"$HOME/Q-HEN/{DECRYPTED_ZIP_NAME}"'])
                    steps.append(self._wsl_cmd(script, distro=distro))
                finally:
                    _pro_stop.set()
                    if _pro_thread is not None:
                        _pro_thread.join(timeout=3)
                    # Round 23: phase-boundary close -
                    # the step loop re-posts this spec
                    # under the same token, so a dismissal
                    # during the prologue must survive
                    # (the round-22 serve pattern).
                    # Round 32: wrapped - a bare close
                    # raise in this finally escaped to
                    # _spawn's generic wrapper and the
                    # build steps never ran, with no
                    # _fail verdict.
                    try:
                        self._progress_done_keep(_pro_title)
                    except Exception as exc:  # noqa: BLE001
                        try:
                            self.logln(
                                "ERROR: build prologue progress close "
                                f"failed: {exc}")
                        except Exception:
                            pass
                _copy_idx = 1 if zip_win else -1
                title = ("r_full_build", {}) if full \
                    else ("r_stock_build", {})
                pct = 0.0
                for _idx, cmd in enumerate(steps):
                    self.logln("$ " + " ".join(str(c) for c in cmd))
                    # Progress + 15-second heartbeat per step
                    # (the _run_update_build treatment, round
                    # 15): progress posts on output lines, and
                    # the heartbeat keeps the dialog alive on
                    # silent steps; it stops in the line loop's
                    # finally below.
                    _hb_stop = threading.Event()

                    def _heartbeat():
                        nonlocal pct
                        while not _hb_stop.wait(15):
                            pct = max(pct, min(95.0, pct + 1.0))
                            self._progress_post(title, pct, True)

                    _hb = threading.Thread(target=_heartbeat,
                                           daemon=True)
                    _hb_started = False
                    try:
                        _hb.start()
                        _hb_started = True
                    except Exception as exc:  # noqa: BLE001
                        self.logln(f"ERROR: {exc}")
                        self._progress_done(title)
                        self._fail("help_restore")
                        return
                    try:
                        proc, lines = popen_lines(
                            cmd, creationflags=0x08000000)
                        # Outer deadlines (item 4): step 0 is
                        # ensure-release
                        # (ENSURE_RELEASE_BUDGET_S); the copy-in
                        # chain is cp 3600 + bounded verify
                        # 600 + 600, so 5400 s; the build
                        # script's worst case is 5 x 3600 =
                        # 18010 s (with the +10 s kill
                        # grace), so BUILD_SCRIPT_BUDGET_S.
                        _wd_deadline = \
                            5400 if _idx == _copy_idx \
                            else ENSURE_RELEASE_BUDGET_S if _idx == 0 \
                            else BUILD_SCRIPT_BUDGET_S
                        _wd_done, _wd_state = \
                            _arm_popen_watchdog(
                                proc, _wd_deadline)
                        _wd_start = time.monotonic()
                        try:
                            for line in lines:
                                self.logln(line.rstrip())
                                pp = parse_progress_pct(line)
                                if pp is not None:
                                    pct = max(pct, min(99.0, pp))
                                    self._progress_post(
                                        title, pct, False)
                                else:
                                    pct = max(pct,
                                              min(95.0, pct + 0.5))
                                    self._progress_post(
                                        title, pct, True)
                        except Exception:
                            _wd_done.set()
                            raise
                        _rc = _bounded_popen_wait(
                            proc, _wd_done, _wd_state,
                            _wd_deadline, _wd_start)
                        if _wd_state["timed_out"]:
                            if _idx == _copy_idx:
                                _rm_part_wsl(distro)
                            self.logln(
                                "ERROR: stock build step "
                                "timed out")
                            self._progress_done(title)
                            self._fail("help_restore")
                            return
                        if _rc != 0:
                            if _idx == _copy_idx:
                                _rm_part_wsl(distro)
                            self._progress_done(title)
                            self._fail("help_restore")
                            return
                    except Exception as exc:  # noqa: BLE001
                        if _idx == _copy_idx:
                            _rm_part_wsl(distro)
                        self.logln(f"ERROR: {exc}")
                        self._progress_done(title)
                        self._fail("help_restore")
                        return
                    finally:
                        # Round 16 (the _run_update_build
                        # structure): the heartbeat is stopped
                        # and joined in this OUTER finally,
                        # covering the popen / watchdog-arm /
                        # line-loop sequence - when popen_lines
                        # or _arm_popen_watchdog raised before
                        # the loop, the old inner-finally stop
                        # never ran and the daemon heartbeat
                        # kept posting every 15 s forever,
                        # resurrecting a spec-owned progress
                        # window for the finished operation.
                        _hb_stop.set()
                        if _hb_started:
                            _hb.join(timeout=3)
                self._progress_done(title)
                self._succeed()
            self._spawn(worker)

        def _copy_stock(self):
            """Copy the built return-to-stock zip out of WSL."""
            self._copy_out_bg(self.stock_out,
                              APP_DIR / self.stock_out,
                              "help_restore")

        def _sideload_file(self, zipp, help_key):
            """adb sideload of an arbitrary zip with the bundled adb."""
            self._mark_here("sideload")
            adb = adb_path()
            if not adb.exists():
                self.logln(self.t("missing", p=str(adb)))
                self._fail_or_busy(help_key)
                return
            if not Path(zipp).is_file():
                self.logln(self.t("missing", p=str(zipp)))
                self._fail_or_busy(help_key)
                return
            ip = portal_host(self.portal_ip_var.get())
            if not self._op_start(
                    "sideload",
                    spec=({"help_restore": "r_title",
                           "help_update": "up_title"}.get(
                               help_key, "d_title"), {})):
                return

            def worker():
                # Round 18 heartbeat (the _copy_out_bg
                # pattern): a 15-second progress post
                # while this operation's long waits run,
                # owned by THIS operation's token; the
                # finally below stops and joins it and
                # closes the progress on every path,
                # including exceptions.
                _hb_tok = self._op[1] if getattr(
                    self, "_op", None) else None
                # Round 29: this worker is also
                # launched from the Restore and
                # Device-update pages; its progress
                # title follows the launching page,
                # not always the GSI sideload page's.
                _hb_spec = ({"help_restore": "r_title",
                             "help_update": "up_title"}.get(
                                 help_key, "d_title"), {})
                _hb_pct = [0.0]
                _hb_stop = threading.Event()

                def _hb_fn():
                    while not _hb_stop.wait(15):
                        _hb_pct[0] = max(
                            _hb_pct[0],
                            min(95.0, _hb_pct[0] + 1.0))
                        self._progress_post(
                            _hb_spec, _hb_pct[0], True,
                            owner=_hb_tok)

                _hb = threading.Thread(
                    target=_hb_fn, daemon=True)
                try:
                    _hb.start()
                except Exception as exc:  # noqa: BLE001
                    # Round 21 (the _wsl_script_bg
                    # precedent): a heartbeat that cannot
                    # start is reported loudly and the
                    # operation fails through its existing
                    # failure path; the guard is released by
                    # _spawn's finally on this return.
                    _hb_stop.set()
                    _hb = None
                    self.logln(
                        f"ERROR: heartbeat start failed: {exc}")
                    self._progress_done(_hb_spec)
                    self._fail(help_key)
                    return
                try:
                    target = f"{ip}:{ADB_PORT}" if ip else None
                    if target:
                        # Typed address: issue adb connect first;
                        # the device collection below must then
                        # show THIS target in sideload state.
                        try:
                            _ccmd = [str(adb), "connect", target]
                            self.logln("$ " + " ".join(_ccmd))
                            _crc, _cout, _cerr = run_capture(
                                _ccmd, timeout=30,
                                creationflags=0x08000000 if IS_WIN
                                else 0)
                            for _ln in (_cout or "").splitlines():
                                if _ln.strip():
                                    self.logln(_ln.rstrip())
                        except Exception as exc:  # noqa: BLE001
                            self.logln(f"ERROR: {exc}")
                    dev_text = ""
                    try:
                        _dcmd = [str(adb), "devices"]
                        self.logln("$ " + " ".join(_dcmd))
                        proc, lines = popen_lines(
                            _dcmd,
                            creationflags=0x08000000 if IS_WIN else 0)
                        # Watchdog (300 s): `adb devices` is a
                        # short query; a hung adb must fail the
                        # step, not hold the guard forever.
                        _wd_done, _wd_state = \
                            _arm_popen_watchdog(proc, 300)
                        _wd_start = time.monotonic()
                        try:
                            for line in lines:
                                self.logln(line.rstrip())
                                dev_text += line
                        except Exception:
                            _wd_done.set()
                            raise
                        _rc = _bounded_popen_wait(
                            proc, _wd_done, _wd_state, 300,
                            _wd_start)
                        if _wd_state["timed_out"]:
                            self.logln(
                                "ERROR: adb devices timed out")
                            self._fail(help_key)
                            return
                        if _rc != 0:
                            self._fail(help_key)
                            return
                    except Exception as exc:  # noqa: BLE001
                        self.logln(f"ERROR: {exc}")
                        self._fail(help_key)
                        return
                    if target:
                        _states = parse_adb_device_states(
                            dev_text)
                        if target not in [sn for sn, _st
                                          in _states]:
                            # Round 27 (user-ordered; the
                            # wizard's Stage 5 lesson): the
                            # named Portal is not on the adb
                            # link at all - re-checked here,
                            # immediately before the file is
                            # sent, and stopped with the
                            # plain dedicated message.
                            self.logln(
                                "adb sideload: typed target "
                                f"{target} not found in "
                                "adb devices")
                            self._fail("help_adb_unreachable")
                            return
                        if (target, "sideload") not in _states:
                            self.logln(
                                "adb sideload: typed target "
                                f"{target} is not in sideload state")
                            self._fail(help_key)
                            return
                        # Pin the transfer to the Portal the user
                        # named, never to an arbitrary default.
                        cmd = [str(adb), "-s", target,
                               "sideload", str(zipp)]
                    else:
                        _states = parse_adb_device_states(
                            dev_text)
                        if not _states:
                            # Round 27: no device at all on
                            # the adb link - the dedicated
                            # message, as for the typed
                            # target's absence above.
                            self.logln(
                                "adb sideload: no device "
                                "found in adb devices")
                            self._fail("help_adb_unreachable")
                            return
                        _sl = [sn for sn, st in _states
                               if st == "sideload"]
                        if len(_sl) != 1:
                            self.logln(
                                "adb sideload: exactly one device "
                                "in sideload state is required, "
                                f"found {len(_sl)}")
                            self._fail(help_key)
                            return
                        cmd = [str(adb), "-s", _sl[0],
                               "sideload", str(zipp)]
                    out_text = ""
                    self.logln("$ " + " ".join(cmd))
                    try:
                        proc, lines = popen_lines(
                            cmd,
                            creationflags=0x08000000 if IS_WIN else 0)
                        # Watchdog (3600 s): sideloading a large
                        # zip is a long transfer, so the deadline
                        # is generous - but finite, so a hung adb
                        # fails the step instead of holding the
                        # guard forever.
                        _wd_done, _wd_state = \
                            _arm_popen_watchdog(proc, 3600)
                        _wd_start = time.monotonic()
                        try:
                            for line in lines:
                                self.logln(line.rstrip())
                                out_text += line
                        except Exception:
                            _wd_done.set()
                            raise
                        _rc = _bounded_popen_wait(
                            proc, _wd_done, _wd_state, 3600,
                            _wd_start)
                        if _wd_state["timed_out"]:
                            self.logln(
                                "ERROR: adb sideload timed out")
                            self._fail(help_key)
                            return
                        if _rc != 0:
                            self._fail(help_key)
                            return
                    except Exception as exc:  # noqa: BLE001
                        self.logln(f"ERROR: {exc}")
                        self._fail(help_key)
                        return
                    if parse_sideload_ok(out_text):
                        self._succeed()
                    else:
                        self._fail(help_key)
                finally:
                    _hb_stop.set()
                    if _hb is not None:
                        _hb.join(timeout=3)
                    self._progress_done(_hb_spec)
            self._spawn(worker)

        # ---- device update (GSI-to-GSI, data kept) ----
        def _page_device_update(self):
            f = self.page_frame; self._title(f, "up_title"); self._est(f)
            self._body(f, "up_body")
            self._body(f, "up_notes", warn=True)
            # Round 28: the backup default is filled
            # only while the user has not taken the
            # field over. A value the user cleared (or
            # replaced) is detected by comparing with
            # the value seen at the previous build of
            # this page; a cleared field stays cleared
            # across rebuilds instead of silently
            # refilling, which would copy a ZIP the user
            # removed into WSL over the decrypted one.
            _upd_cur = (self.upd_zip_var.get() or "").strip()
            if _upd_cur != getattr(self, "_upd_zip_last", ""):
                self._upd_zip_last = _upd_cur
                if not _upd_cur:
                    self._upd_zip_cleared = True
            if not _upd_cur \
                    and not getattr(
                        self, "_upd_zip_cleared", False) \
                    and backup_zip_path().is_file():
                self.upd_zip_var.set(str(backup_zip_path()))
                self._upd_zip_last = str(backup_zip_path())
            row = ttk.Frame(f); row.pack(fill="x", pady=2)
            ttk.Label(row, text=self.t("up_zip"), width=18).pack(side="left")
            ttk.Entry(row, textvariable=self.upd_zip_var,
                      width=44).pack(side="left")
            ttk.Button(row, text=self.t("up_choose_zip"),
                       command=self._choose_upd_zip).pack(
                           side="left", padx=(8, 0))
            self._op_button(f, "up_build", self._run_update_build, op="update_build").pack(
                           fill="x", pady=(4, 2))
            ttk.Label(f, text=self.t("up_out",
                                     p=str(APP_DIR / UPDATE_GSI_ZIP_NAME)),
                      wraplength=int(820 * self.ui_scale), justify="left").pack(
                          fill="x", pady=(6, 2))
            self._op_button(f, "up_copy", self._copy_update, op="cmd").pack(fill="x", pady=2)
            self._op_button(f, "up_sideload", lambda: self._sideload_file(
                APP_DIR / UPDATE_GSI_ZIP_NAME,
                "help_update"), op="sideload").pack(fill="x", pady=2)

        def _choose_upd_zip(self):
            path = self._ask_openfilename(
                title=self.t("up_choose_zip"),
                filetypes=[("ZIP", "*.zip"), ("*", "*.*")])
            if path:
                self.upd_zip_var.set(path)

        def _run_update_build(self):
            """Rebuild the GSI with the latest Q-HEN, keeping data.

            Steps: fetch the Q-HEN release (checksum verified), copy
            the chosen PC-side zip into WSL when one is set, then run
            build-gsi-update.sh (qhen_ota_build --gsi --no-wipe).
            """
            if not IS_WIN:
                self.logln(self.t("need_win"))
                return
            script = "build-gsi-update.sh"
            if not wsl_script_path(script).exists():
                self._mark_here("update_build")
                self.logln(self.t("missing",
                                  p=str(wsl_script_path(script))))
                self._fail_or_busy("help_update")
                return
            zip_win = (self.upd_zip_var.get() or "").strip()
            distro = self._distro()
            if not self._op_start("update_build",
                                  spec=("up_build", {})):
                return
            if zip_win:
                try:
                    problem = win_zip_problem(zip_win)
                except Exception:
                    self._op_end(name="update_build")
                    raise
                if problem is not None:
                    self._op_end(name="update_build")
                    if problem == "path":
                        self._show_dialog(
                            self.t("up_title"),
                            self.t("path_unsupported"))
                    else:
                        self._show_dialog(
                            self.t("up_title"),
                            self.t("zip_invalid"))
                    return
            if zip_win and Path(zip_win).name != DECRYPTED_ZIP_NAME:
                try:
                    _name_ok = self._ask_yesno(
                        self.t("up_title"),
                        self.t("zip_name_warn",
                               p=Path(zip_win).name))
                except Exception:
                    self._op_end(name="update_build")
                    raise
                if not _name_ok:
                    self._op_end(name="update_build")
                    return

            def worker():
                # Round 19: progress + 15-second heartbeat
                # BEFORE the silent prologue (full CRC
                # testzip plus SHA-256 of a ~GB zip), with a
                # log line before the CRC step; the prologue
                # runs inside the try/finally below, which
                # stops/joins the heartbeat and closes the
                # progress on every prologue path, including
                # CRC failure and exceptions.
                _pro_title = ("up_build", {})
                _pro_tok = self._op[1] if getattr(
                    self, "_op", None) else None
                _pro_pct = [0.0]
                _pro_stop = threading.Event()
                def _pro_hb():
                    while not _pro_stop.wait(15):
                        _pro_pct[0] = max(
                            _pro_pct[0],
                            min(95.0, _pro_pct[0] + 1.0))
                        self._progress_post(
                            _pro_title, _pro_pct[0], True,
                            owner=_pro_tok)
                _pro_thread = threading.Thread(
                    target=_pro_hb, daemon=True)
                try:
                    _pro_thread.start()
                except Exception as exc:  # noqa: BLE001
                    _pro_stop.set()
                    _pro_thread = None
                    self.logln(
                        f"ERROR: heartbeat start failed: {exc}")
                    self._progress_done(_pro_title)
                    self._fail("help_update")
                    return
                try:
                    self._progress_post(
                        _pro_title, 0, True, owner=_pro_tok)
                except Exception as exc:  # noqa: BLE001
                    # Round 28: the post sat after the
                    # prologue heartbeat started and
                    # before the try whose finally stops
                    # it - a raise leaked the heartbeat
                    # for the session (the round-16
                    # shape). Log and continue into the
                    # prologue; its finally still stops
                    # the heartbeat.
                    try:
                        self.logln(
                            "ERROR: build prologue "
                            "initial progress post "
                            f"failed: {exc}")
                    except Exception:
                        pass
                if zip_win:
                    self.logln(f"ZIP CRC check: {zip_win}")
                try:
                    if zip_win and not zip_crc_ok(zip_win):
                        self.logln(f"ZIP CRC check FAILED: {zip_win}")
                        self._fail("help_update")
                        return
                    steps = [self._wsl_cmd("ensure-qhen-release.sh", distro=distro)]
                    if zip_win:
                        src = win_to_wsl_path(zip_win)
                        try:
                            _src_sha = sha256_file(zip_win)
                        except Exception as exc:  # noqa: BLE001
                            # Round 16: see the stock build's
                            # identical guard - an exception in
                            # the unguarded hash prologue ended
                            # the operation with only _spawn's
                            # ERROR log and no failure dialog.
                            self.logln(f"ERROR: {exc}")
                            self._fail("help_update")
                            return
                        steps.append(
                            ["wsl.exe", *wsl_distro_segment(distro),
                             "--exec", "bash", "-c",
                             f'timeout 3600 cp "{bash_dq_escape(src)}" '
                             f'"$HOME/Q-HEN/{DECRYPTED_ZIP_NAME}.part" '
                             f'&& test -s "$HOME/Q-HEN/{DECRYPTED_ZIP_NAME}.part" '
                             f"&& timeout 600 python3 -c 'import zipfile,sys; "
                             f"sys.exit(0 if zipfile.is_zipfile(sys.argv[1]) else 1)' "
                             f'"$HOME/Q-HEN/{DECRYPTED_ZIP_NAME}.part" '
                             # Content, not only structure: the
                             # .part's SHA-256 must equal the
                             # Windows source's before mv may
                             # replace the canonical zip.
                             f'&& [ "$(timeout 600 sha256sum "$HOME/Q-HEN/{DECRYPTED_ZIP_NAME}.part" '
                             f"| cut -d' ' -f1)\" = \"{_src_sha}\" ] "
                             f'&& mv -f "$HOME/Q-HEN/{DECRYPTED_ZIP_NAME}.part" '
                             f'"$HOME/Q-HEN/{DECRYPTED_ZIP_NAME}"'])
                    steps.append(self._wsl_cmd(script, distro=distro))
                finally:
                    _pro_stop.set()
                    if _pro_thread is not None:
                        _pro_thread.join(timeout=3)
                    # Round 23: phase-boundary keep close,
                    # as in _run_stock_build.
                    # Round 32: wrapped like the stock
                    # build prologue - a bare close raise
                    # in this finally escaped with no
                    # _fail verdict and the steps never
                    # ran.
                    try:
                        self._progress_done_keep(_pro_title)
                    except Exception as exc:  # noqa: BLE001
                        try:
                            self.logln(
                                "ERROR: update build prologue progress close "
                                f"failed: {exc}")
                        except Exception:
                            pass
                _copy_idx = 1 if zip_win else -1
                title = ("up_build", {})
                pct = 0.0
                for _idx, cmd in enumerate(steps):
                    self.logln("$ " + " ".join(str(c) for c in cmd))
                    # Heartbeat (the _wsl_script_bg mechanism):
                    # the copy-in step is one silent shell chain
                    # (up to ~4,800 s) and progress otherwise
                    # posts only on output lines, so a periodic
                    # progress post while the step runs shows it
                    # is alive; the heartbeat stops when the
                    # step ends (the finally below).
                    _hb_stop = threading.Event()

                    def _heartbeat():
                        nonlocal pct
                        while not _hb_stop.wait(15):
                            pct = max(pct, min(95.0, pct + 1.0))
                            self._progress_post(title, pct, True)

                    _hb = threading.Thread(target=_heartbeat,
                                           daemon=True)
                    _hb_started = False
                    try:
                        _hb.start()
                        _hb_started = True
                    except Exception as exc:  # noqa: BLE001
                        self.logln(f"ERROR: {exc}")
                        self._progress_done(title)
                        self._fail("help_update")
                        return
                    try:
                        try:
                            proc, lines = popen_lines(
                                cmd, creationflags=0x08000000)
                            # Outer deadlines (item 4): step 0 is
                            # ensure-release
                            # (ENSURE_RELEASE_BUDGET_S); the copy-in
                            # chain is cp 3600 + bounded verify
                            # 600 + 600, so 5400 s; the build
                            # script's worst case is 5 x 3600 =
                            # 18010 s (with the +10 s kill
                            # grace), so BUILD_SCRIPT_BUDGET_S.
                            _wd_deadline = \
                                5400 if _idx == _copy_idx \
                                else ENSURE_RELEASE_BUDGET_S if _idx == 0 \
                                else BUILD_SCRIPT_BUDGET_S
                            _wd_done, _wd_state = \
                                _arm_popen_watchdog(
                                    proc, _wd_deadline)
                            _wd_start = time.monotonic()
                            try:
                                for line in lines:
                                    self.logln(line.rstrip())
                                    pp = parse_progress_pct(line)
                                    if pp is not None:
                                        pct = max(pct, min(99.0, pp))
                                        self._progress_post(title, pct, False)
                                    else:
                                        pct = max(pct, min(95.0, pct + 0.5))
                                        self._progress_post(title, pct, True)
                            except Exception:
                                _wd_done.set()
                                raise
                            _rc = _bounded_popen_wait(
                                proc, _wd_done, _wd_state,
                                _wd_deadline, _wd_start)
                            if _wd_state["timed_out"]:
                                if _idx == _copy_idx:
                                    _rm_part_wsl(distro)
                                self.logln(
                                    "ERROR: update build step timed out")
                                self._progress_done(title)
                                self._fail("help_update")
                                return
                            if _rc != 0:
                                if _idx == _copy_idx:
                                    _rm_part_wsl(distro)
                                self._progress_done(title)
                                self._fail("help_update")
                                return
                        except Exception as exc:  # noqa: BLE001
                            if _idx == _copy_idx:
                                _rm_part_wsl(distro)
                            self.logln(f"ERROR: {exc}")
                            self._progress_done(title)
                            self._fail("help_update")
                            return
                    finally:
                        _hb_stop.set()
                        if _hb_started:
                            _hb.join(timeout=3)
                self._progress_done(title)
                self._succeed()
            self._spawn(worker)

        def _copy_update(self):
            """Copy the built update GSI zip out of WSL, next to this app."""
            self._copy_out_bg(UPDATE_GSI_ZIP_NAME,
                              APP_DIR / UPDATE_GSI_ZIP_NAME,
                              "help_update")

    app = App()
    if not getattr(app, "_aborted", False):
        app.mainloop()
    release_instance_lock()


def main():
    if "--smoke" in sys.argv:
        result = run_smoke()
        try:
            (APP_DIR / "smoke_result.txt").write_text("\n".join(result), encoding="utf-8")
        except Exception:
            pass
        print("\n".join(result))
        return
    if apply_pending_update() != "none":
        # "applied": the swap batch will start the new build.
        # "inflight": a batch is already in flight and will
        # start the new build; opening the GUI here on the
        # old exe would block that update (see
        # apply_inflight_skip). Only "none" opens the GUI.
        return
    main_gui()


if __name__ == "__main__":
    main()
