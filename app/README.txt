PS Portal Q-HEN for Windows 10 + ESP - app (source only, no exe built yet)

Run:  python app.py            (Windows, Python/tkinter; packaged exe later)
Smoke: python app.py --smoke   (headless; also: python smoke_test.py)
i18n check: python verify_i18n.py

- One unified tutorial flow, 9 pages: Before you start / Prepare WSL /
  Install to the ESP board / Update to 6.0.0 / Start the jailbreak (root) /
  Later steps (decrypt + unlock) / Build the GSI / Install the GSI
  (sideload) / Finish.
- First split: does this PC have a Wi-Fi adapter that can serve the
  Portal (built-in or USB)?
  * With Wi-Fi: the PC does everything. The Q-HEN host tools run in
    WSL; serving is the proxy method (NAT + Windows port forwarding on
    8080), the same on Windows 10 and 11. Mirrored networking is NOT
    used.
  * Without Wi-Fi: a Raspberry Pi serves the 6.0.0 update (update
    only), an ESP board serves the root page (Portal already on 6.0.0
    or later only), and the PC does decrypt / unlock / GSI build /
    sideload.
- The update decision is read from the qhen_serve log lines
  ("Allowing PUP targeting firmware 6.0.0" / "Blocked PUP"), with a
  manual-check fallback text.
- Q-HEN is never built from source: scripts/wsl/ensure-qhen-release.sh
  downloads the official Q-HEN.zip inside WSL and verifies it against
  the publisher's SHA-256. scripts/wsl/ also holds the prerequisites,
  exploit staging (own adb key injection), proxy serve, decrypt,
  unlock (dry-run + real) and GSI build scripts.
- ESP install page: model selection for ESP32-WROOM-32 / ESP32-C3 /
  ESP32-S3 (all three), serial-port detection, chip auto-detection, and
  a [Write firmware to ESP] button. Firmware files are expected at
  ../esp-original/firmware-<model>.bin (the original firmware made for
  this software); the flasher (esptool) is expected bundled under
  tools/ at packaging time, so the user installs no toolchain.
  NOTE: the ESP firmware serves only the files baked into it at build
  time (currently a placeholder), and the staged exploit assets need
  the user's own adb key, so the ESP root page is guidance only for
  now (see VERIFY.md / the change list).
- The on-screen log is also saved to a file under app_data/logs/; its
  path is shown on the first page. Failures print recovery guidance in
  place, and every page shows a rough time estimate.
- 12 languages (ja/en/fr/de/it/es/ru/pt/pl/ko/zh-Hans/zh-Hant).
  Default language: saved choice -> system language -> en.
- Real hardware: Unverified.
