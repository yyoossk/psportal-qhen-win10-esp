PS Portal Q-HEN for Windows 10 + ESP - app (source only, no exe built yet)

Run:  python app.py            (Windows 10, Python/tkinter; packaged exe later)
Smoke: python app.py --smoke   (headless; also: python smoke_test.py)
i18n check: python verify_i18n.py

- Tutorial wizard, 6 pages: Before you start / Install to the ESP board /
  Update to 6.0.0 (route selection, see below) / Jailbreak start (frame,
  Unverified) / Later steps on Windows 10 (frame, Unverified) / Finish.
- ESP install page: model selection for ESP32-WROOM-32 / ESP32-C3 / ESP32-S3
  (all three), serial-port auto-detection, and a [Write firmware to ESP]
  button. Firmware files are expected at ../esp-original/firmware-<model>.bin
  (the original firmware made for this software); the flasher (esptool) is
  expected bundled under tools/ at packaging time, so the user installs no
  toolchain.
- Update to 6.0.0 page: three routes - PC built-in Wi-Fi (qhen_serve AP
  mode), PC external USB Wi-Fi (adapter selection + qhen_serve AP mode),
  Raspberry Pi (write the verified Pi image to a selected drive/card with
  double confirmation, then the Pi broadcasts the update Wi-Fi). In every
  route the Portal joins the PC/Pi Wi-Fi, never the home router directly.
  A real Pi image write was NOT test-run: Unverified.
- Windows 10 premise only: WSL mirrored networking is NOT assumed.
- 12 languages (ja/en/fr/de/it/es/ru/pt/pl/ko/zh-Hans/zh-Hant).
  Default language: saved choice -> system language -> en.
- Real hardware: Unverified.
