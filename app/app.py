# -*- coding: utf-8 -*-
"""PS Portal Q-HEN for Windows 10 + ESP - tutorial wizard (tkinter).

Scope (user's words): software that works on Windows 10 with an ESP board,
based on mbcrump/psportal-qhen-windows; the ESP firmware is created
separately (esp-original/ folder, original firmware written for this
project, not part of this app) and this app installs it to the board.
12 languages, default = system language.

Design notes:
- Windows 10 only premise. WSL mirrored networking is NOT assumed
  (it does not exist on Windows 10); no page depends on it.
- No toolchain install is asked of the user: the flasher is expected
  bundled under tools/ (esptool) next to the app at packaging time.
- The 6.0.0 update page offers exactly three routes: the PC's built-in
  Wi-Fi, a USB (external) Wi-Fi adapter on the PC, or a Raspberry Pi.
  In every route the Portal joins the Wi-Fi broadcast by the PC or the
  Pi, never the home router directly (a direct router connection would
  install the official latest firmware instead of 6.0.0). The ESP board
  is NOT an update route.
- The Pi route writes the verified Pi image to a selected drive/card
  (double confirmation in the GUI); a real write is Unverified - it was
  not test-run while building this app.
- Pages after the update page are frames marked Unverified: their
  detailed procedure waits for the research results.
- The user's 5.1.0 research Portal is kept as-is; nothing here targets it.
- Run with --smoke for a headless self-test (no window is created):
  checks i18n completeness, page list, ESP models, port detection and
  the language fallback, writes smoke_result.txt beside this file.
"""
import ctypes
import glob
import json
import locale
import lzma
import os
import queue
import socket
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from i18n import STRINGS, LANG_ORDER, LANG_NAMES, check_i18n  # noqa: E402

BUILD = "20270101-0103"
IS_WIN = sys.platform.startswith("win")

# All three models the user confirmed ("all"): model -> (esptool chip, file slug)
ESP_MODELS = {
    "ESP32-WROOM-32": ("esp32", "esp32-wroom-32"),
    "ESP32-C3": ("esp32c3", "esp32-c3"),
    "ESP32-S3": ("esp32s3", "esp32-s3"),
}
PAGE_KEYS = ["w", "e", "u", "s", "l", "a"]  # welcome, esp, update, start, later, finish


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


def detect_serial_ports():
    """Return a list of serial port device names, stdlib-only fallback.

    Prefers pyserial's list_ports when it is importable (it will be in
    the packaged app); otherwise enumerates COM ports on Windows via
    the registry-free `mode` fallback is unreliable, so on Windows it
    probes the device list through ctypes QueryDosDevice, and on other
    systems it globs the usual tty names. Never raises.
    """
    ports = []
    try:
        from serial.tools import list_ports  # type: ignore
        return [p.device for p in list_ports.comports()]
    except Exception:
        pass
    if IS_WIN:
        try:
            buf = ctypes.create_unicode_buffer(65536)
            n = ctypes.windll.kernel32.QueryDosDeviceW(None, buf, 65536)
            if n:
                names = buf.raw[: n * 2].decode("utf-16-le", "ignore").split("\x00")
                ports = sorted(x for x in names if x.upper().startswith("COM")
                               and x[3:].isdigit())
        except Exception:
            ports = []
    else:
        for pat in ("/dev/ttyUSB*", "/dev/ttyACM*", "/dev/tty.usb*", "/dev/cu.usb*"):
            ports.extend(sorted(glob.glob(pat)))
    return ports


def firmware_path(model_label: str) -> Path:
    slug = ESP_MODELS[model_label][1]
    return ESP_DIR / f"firmware-{slug}.bin"


# ---- 6.0.0 update routes: builtin / external (USB) Wi-Fi / Raspberry Pi ----
UPDATE_ROUTES = ["builtin", "external", "pi"]

# The verified Pi image: packaged location first, then the known build
# output of the earlier standalone project (read-only source).
PI_IMAGE_CANDIDATES = [
    APP_DIR / "pi_os" / "psportal-pi.img.xz",
    ROOT_DIR / "pi_os" / "psportal-pi.img.xz",
    Path.home() / "workspace" / "psportal-qhen-standalone" / "build" / "psportal-pi.img.xz",
]


def pi_image_path():
    """First existing Pi image candidate, or the packaged path if none."""
    for p in PI_IMAGE_CANDIDATES:
        if p.exists():
            return p
    return PI_IMAGE_CANDIDATES[0]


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
        subprocess.run([str(adb), "connect", target],
                       capture_output=True, text=True, errors="replace",
                       timeout=15, creationflags=flags)
        out = subprocess.run(
            [str(adb), "-s", target, "shell",
             "getprop ro.product.model; getprop ro.build.version.release"],
            capture_output=True, text=True, errors="replace",
            timeout=15, creationflags=flags)
        lines = [ln.strip() for ln in out.stdout.splitlines() if ln.strip()]
        if out.returncode != 0 or not lines:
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
        for host in open_hosts:
            desc = _adb_confirm(host)
            if desc:
                devices.append(desc)
    except Exception:
        pass
    return devices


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
        out = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
            capture_output=True, text=True, errors="replace", timeout=20,
            creationflags=0x08000000)
        return [ln.strip() for ln in out.stdout.splitlines() if ln.strip()]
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


def write_pi_image(drive: str, logln) -> bool:
    """Write the Pi image to `drive`, decompressing .xz on the fly.

    DESTRUCTIVE: everything on the target drive/card is erased. The GUI
    asks for confirmation twice before calling this. A real write was
    NOT test-run while building this app: Unverified on real hardware.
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
    logln(f"PI-IMAGE {img} -> {target}")
    try:
        opener = lzma.open if img.suffix == ".xz" else open
        with opener(img, "rb") as src, open(target, "wb") as dst:
            while True:
                chunk = src.read(4 * 1024 * 1024)
                if not chunk:
                    break
                dst.write(chunk)
            dst.flush()
        return True
    except Exception as exc:  # noqa: BLE001
        logln(f"ERROR: {exc}")
        return False


def esptool_cmd(model_label: str, port: str, fw: Path):
    """Build the bundled-esptool write command, or None if no flasher bundled."""
    chip = ESP_MODELS[model_label][0]
    exe = TOOLS_DIR / ("esptool.exe" if IS_WIN else "esptool")
    script = TOOLS_DIR / "esptool.py"
    if exe.exists():
        base = [str(exe)]
    elif script.exists():
        base = [sys.executable, str(script)]
    else:
        return None
    return base + ["--chip", chip, "--port", port, "--baud", "460800",
                   "write_flash", "0x0", str(fw)]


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
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True,
                                errors="replace",
                                creationflags=0x08000000 if IS_WIN else 0)
        for line in proc.stdout:
            logln(line.rstrip())
        return proc.wait() == 0
    except Exception as exc:  # noqa: BLE001
        logln(f"ERROR: {exc}")
        return False


# ---------------- headless smoke test (no Tk needed) ----------------

def run_smoke() -> list:
    result = []
    ok_i18n = check_i18n()
    result.append(f"SMOKE pages={len(PAGE_KEYS)} keys={PAGE_KEYS}")
    result.append(f"SMOKE esp_models={sorted(ESP_MODELS)}")
    ports = detect_serial_ports()
    result.append(f"SMOKE ports_detected={len(ports)} (list call ok)")
    lang = system_language()
    result.append(f"SMOKE system_language={lang} in_order={lang in LANG_ORDER}")
    for label in ESP_MODELS:
        p = firmware_path(label)
        result.append(f"SMOKE firmware_path[{label}]={p.name} exists={p.exists()} dir={p.parent.name}")
    result.append(f"SMOKE update_routes={UPDATE_ROUTES}")
    adapters = list_wifi_adapters()
    result.append(f"SMOKE wifi_adapters={len(adapters)} (list call ok)")
    drives = list_removable_drives()
    result.append(f"SMOKE removable_drives={len(drives)} (list call ok)")
    pi = pi_image_path()
    result.append(f"SMOKE pi_image={pi.name} exists={pi.exists()}")
    adb = adb_path()
    bundled = adb_bundled()
    result.append(f"SMOKE adb={adb.name} exists={adb.exists()} bundled_all={bundled}")
    devices = detect_adb_devices()
    result.append(f"SMOKE adb_devices={len(devices)} (detect call ok)")
    ok = (ok_i18n and lang in LANG_ORDER and len(ESP_MODELS) == 3
          and len(PAGE_KEYS) == 6 and UPDATE_ROUTES == ["builtin", "external", "pi"]
          and ESP_DIR.name == "esp-original" and bundled)
    result.append(f"SMOKE i18n_ok={ok_i18n}")
    result.append("SMOKE-OK" if ok else "SMOKE-NG")
    return result


# ---------------- GUI ----------------

def main_gui():
    import tkinter as tk
    from tkinter import ttk, messagebox

    class App(tk.Tk):
        def __init__(self):
            super().__init__()
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            self.lang = self._load_lang()
            self.page_index = 0
            self.log_queue = queue.Queue()
            self.title(self.t("app_title"))
            self.geometry("880x720")
            self.minsize(780, 620)
            self._build_shell()
            self._show_page(0)
            self.after(150, self._drain_log)

        def t(self, key, **kw):
            s = STRINGS.get(self.lang, STRINGS["en"]).get(key) or STRINGS["en"][key]
            return s.format(**kw) if kw else s

        def _load_lang(self):
            try:
                data = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
                if data.get("lang") in LANG_ORDER:
                    return data["lang"]
            except Exception:
                pass
            return system_language()

        def _save_lang(self):
            try:
                SETTINGS_FILE.write_text(json.dumps({"lang": self.lang}, ensure_ascii=False), encoding="utf-8")
            except Exception:
                pass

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
            self.page_frame = ttk.Frame(self); self.page_frame.pack(fill="both", expand=True, padx=12, pady=6)
            nav = ttk.Frame(self); nav.pack(fill="x", padx=12, pady=(0, 6))
            self.back_btn = ttk.Button(nav, text=self.t("back"), command=lambda: self._show_page(self.page_index - 1)); self.back_btn.pack(side="left")
            self.next_btn = ttk.Button(nav, text=self.t("next"), command=self._on_next); self.next_btn.pack(side="right")
            ttk.Label(self, text=self.t("log_label")).pack(fill="x", padx=12)
            self.log = tk.Text(self, height=8, wrap="word"); self.log.pack(fill="both", padx=12, pady=(0, 10))

        def _on_lang(self, _evt=None):
            for code, name in LANG_NAMES.items():
                if name == self.lang_var.get():
                    self.lang = code; break
            self._save_lang(); idx = self.page_index; self._build_shell(); self._show_page(idx)

        def logln(self, text):
            self.log_queue.put(str(text))

        def _drain_log(self):
            try:
                while True:
                    line = self.log_queue.get_nowait()
                    self.log.insert("end", line + "\n"); self.log.see("end")
            except queue.Empty:
                pass
            self.after(150, self._drain_log)

        def _show_page(self, idx):
            builders = [self._page_welcome, self._page_esp, self._page_update,
                        self._page_frame_s, self._page_frame_l, self._page_finish]
            idx = max(0, min(idx, len(builders) - 1)); self.page_index = idx
            for w in self.page_frame.winfo_children():
                w.destroy()
            self.step_label.config(text=self.t("step_of", a=idx + 1, b=len(builders)))
            self.back_btn.config(state="disabled" if idx == 0 else "normal")
            self.next_btn.config(text=self.t("finish") if idx == len(builders) - 1 else self.t("next"))
            builders[idx]()

        def _on_next(self):
            if self.page_index >= len(PAGE_KEYS) - 1:
                self.destroy()
            else:
                self._show_page(self.page_index + 1)

        def _title(self, parent, key):
            ttk.Label(parent, text=self.t(key), font=("TkDefaultFont", 12, "bold")).pack(fill="x", pady=(2, 6))

        def _body(self, parent, key, warn=False):
            ttk.Label(parent, text=self.t(key), wraplength=820, justify="left",
                      foreground="#b00020" if warn else "").pack(fill="x", pady=(2, 8))

        # pages
        def _page_welcome(self):
            f = self.page_frame; self._title(f, "w_title"); self._body(f, "w_body")
            self._body(f, "w_warn", warn=True); self._body(f, "credits")

        def _page_esp(self):
            f = self.page_frame; self._title(f, "e_title"); self._body(f, "e_body")
            row = ttk.Frame(f); row.pack(fill="x", pady=2)
            ttk.Label(row, text=self.t("e_model"), width=18).pack(side="left")
            self.model_var = tk.StringVar(value=list(ESP_MODELS)[0])
            ttk.Combobox(row, textvariable=self.model_var, values=list(ESP_MODELS),
                         state="readonly", width=22).pack(side="left")
            row2 = ttk.Frame(f); row2.pack(fill="x", pady=2)
            ttk.Label(row2, text=self.t("e_port"), width=18).pack(side="left")
            self.port_var = tk.StringVar(value="")
            self.port_box = ttk.Combobox(row2, textvariable=self.port_var, width=22)
            self.port_box.pack(side="left")
            ttk.Button(row2, text=self.t("e_detect"), command=self._detect_ports).pack(side="left", padx=(8, 0))
            self.fw_label = ttk.Label(f, text=""); self.fw_label.pack(fill="x", pady=(6, 2))
            self._body(f, "e_flash_note"); self._body(f, "e_unverified", warn=True)
            ttk.Button(f, text=self.t("e_flash"), command=self._flash).pack(fill="x", pady=(4, 2))
            self._detect_ports(); self._update_fw_label()
            self.model_var.trace_add("write", lambda *a: self._update_fw_label())

        def _update_fw_label(self):
            try:
                self.fw_label.config(text=self.t("e_firmware", p=str(firmware_path(self.model_var.get()))))
            except Exception:
                pass

        def _detect_ports(self):
            ports = detect_serial_ports()
            self.port_box["values"] = ports
            if ports:
                self.port_var.set(ports[0])
                for p in ports:
                    self.logln("PORT: " + p)
            else:
                self.logln(self.t("e_none"))

        def _flash(self):
            port = (self.port_var.get() or "").strip()
            model = self.model_var.get()
            if not port:
                self.logln(self.t("e_none")); return
            if not messagebox.askyesno(self.t("e_flash"), self.t("e_flash_note")):
                return
            self.logln(self.t("flash_start", model=model, port=port))
            def worker():
                ok = flash_esp(model, port, lambda s: self.logln(self.t(s) if s in STRINGS[self.lang] else s))
                self.logln(self.t("run_ok") if ok else self.t("run_ng"))
            threading.Thread(target=worker, daemon=True).start()

        def _page_update(self):
            f = self.page_frame; self._title(f, "u_title"); self._body(f, "u_body")
            ttk.Label(f, text=self.t("u_route"), font=("TkDefaultFont", 10, "bold")).pack(fill="x", pady=(2, 2))
            self.route_var = tk.StringVar(value="builtin")
            for route in UPDATE_ROUTES:
                ttk.Radiobutton(f, text=self.t(f"u_{route}"), variable=self.route_var,
                                value=route, command=self._update_route_view).pack(fill="x")
            self.u_route_body = ttk.Label(f, text="", wraplength=820, justify="left")
            self.u_route_body.pack(fill="x", pady=(6, 8))
            # external route: USB Wi-Fi adapter selection
            self.adapter_row = ttk.Frame(f)
            ttk.Label(self.adapter_row, text=self.t("u_adapter"), width=18).pack(side="left")
            self.adapter_var = tk.StringVar(value="")
            self.adapter_box = ttk.Combobox(self.adapter_row, textvariable=self.adapter_var, width=34)
            self.adapter_box.pack(side="left")
            ttk.Button(self.adapter_row, text=self.t("u_adapter_detect"),
                       command=self._detect_adapters).pack(side="left", padx=(8, 0))
            # Pi route: drive selection + image write (double confirmation)
            self.pi_box = ttk.Frame(f)
            ttk.Label(self.pi_box, text=self.t("u_pi_image", p=str(pi_image_path())),
                      wraplength=820, justify="left").pack(fill="x", pady=(2, 4))
            row = ttk.Frame(self.pi_box); row.pack(fill="x", pady=2)
            ttk.Label(row, text=self.t("u_pi_drive"), width=18).pack(side="left")
            self.drive_var = tk.StringVar(value="")
            self.drive_box = ttk.Combobox(row, textvariable=self.drive_var, width=22)
            self.drive_box.pack(side="left")
            ttk.Button(row, text=self.t("u_pi_detect"), command=self._detect_drives).pack(side="left", padx=(8, 0))
            ttk.Label(self.pi_box, text=self.t("u_pi_write_note"), wraplength=820,
                      justify="left", foreground="#b00020").pack(fill="x", pady=(4, 2))
            ttk.Button(self.pi_box, text=self.t("u_pi_write"), command=self._write_pi).pack(fill="x", pady=(2, 2))
            ttk.Label(self.pi_box, text=self.t("u_pi_unverified"), wraplength=820,
                      justify="left", foreground="#b00020").pack(fill="x", pady=(2, 4))
            self._update_route_view()

        def _update_route_view(self):
            route = self.route_var.get()
            self.u_route_body.config(text=self.t(f"u_{route}_body"))
            if route == "external":
                self.adapter_row.pack(fill="x", pady=2)
                self._detect_adapters()
            else:
                self.adapter_row.pack_forget()
            if route == "pi":
                self.pi_box.pack(fill="x", pady=2)
                self._detect_drives()
            else:
                self.pi_box.pack_forget()

        def _detect_adapters(self):
            adapters = list_wifi_adapters()
            self.adapter_box["values"] = adapters
            if adapters:
                if not self.adapter_var.get():
                    self.adapter_var.set(adapters[0])
                for a in adapters:
                    self.logln("WI-FI: " + a)
            else:
                self.logln(self.t("u_no_adapter"))

        def _detect_drives(self):
            drives = list_removable_drives()
            self.drive_box["values"] = drives
            if drives:
                self.drive_var.set(drives[0])
                for d in drives:
                    self.logln("DRIVE: " + d)
            else:
                self.logln(self.t("u_none_drive"))

        def _write_pi(self):
            drive = (self.drive_var.get() or "").strip()
            if not drive:
                self.logln(self.t("u_none_drive")); return
            if not messagebox.askyesno(self.t("u_pi_write"), self.t("u_pi_write_note")):
                return
            if not messagebox.askyesno(self.t("u_pi_write"), self.t("u_pi_confirm2")):
                return
            self.logln(self.t("u_pi_writing", d=drive))
            def worker():
                ok = write_pi_image(drive, lambda s: self.logln(self.t(s) if s in STRINGS[self.lang] else s))
                self.logln(self.t("run_ok") if ok else self.t("run_ng"))
            threading.Thread(target=worker, daemon=True).start()

        def _page_frame_s(self):
            f = self.page_frame; self._title(f, "s_title"); self._body(f, "s_body")

        def _page_frame_l(self):
            f = self.page_frame; self._title(f, "l_title"); self._body(f, "l_body")
            self._body(f, "upd_block_body")
            # ADB detection box (bundled adb, LAN scan) - same style as
            # the update page's Pi box: label + Detect button + result.
            ttk.Label(f, text=self.t("adb_title"), font=("TkDefaultFont", 10, "bold")).pack(fill="x", pady=(6, 2))
            self._body(f, "adb_body")
            row = ttk.Frame(f); row.pack(fill="x", pady=2)
            ttk.Label(row, text=self.t("adb_title"), width=18).pack(side="left")
            ttk.Button(row, text=self.t("adb_detect"), command=self._detect_adb).pack(side="left", padx=(8, 0))
            self.adb_result = ttk.Label(f, text="", wraplength=820, justify="left")
            self.adb_result.pack(fill="x", pady=(4, 2))

        def _detect_adb(self):
            adb = adb_path()
            if not adb.exists():
                self.logln(self.t("missing", p=str(adb))); return
            self.logln(self.t("adb_searching"))
            devices = detect_adb_devices()
            if devices:
                for d in devices:
                    self.logln(self.t("adb_found", d=d))
                self.adb_result.config(text="\n".join(self.t("adb_found", d=d) for d in devices))
            else:
                self.logln(self.t("adb_none"))
                self.adb_result.config(text=self.t("adb_none"))

        def _page_finish(self):
            f = self.page_frame; self._title(f, "a_title"); self._body(f, "a_body")
            self._body(f, "upd_block_body"); self._body(f, "credits")

    App().mainloop()


def main():
    if "--smoke" in sys.argv:
        result = run_smoke()
        try:
            (APP_DIR / "smoke_result.txt").write_text("\n".join(result), encoding="utf-8")
        except Exception:
            pass
        print("\n".join(result))
        return
    main_gui()


if __name__ == "__main__":
    main()
