# PSportalQHEN for Windows 10 and ESP

This software runs the Q-HEN tutorial flow on Windows 10.
It does not require WSL mirrored networking.
The tutorial is a step-by-step wizard.
The app supports 12 languages.
The initial language follows the system language, then English.
The 6.0.0 update step offers three routes.
The first route uses the PC built-in Wi-Fi.
The second route uses an external USB Wi-Fi adapter.
The third route uses a Raspberry Pi.
The Portal must join the Wi-Fi emitted by the PC or the Raspberry Pi.
Do not connect the Portal directly to your router for the 6.0.0 update.
A direct router connection installs the official latest update instead.
The app can flash the ESP firmware from the app itself.
The ESP firmware covers ESP32 (WROOM-32), ESP32-C3, and ESP32-S3.
The ESP firmware in `esp-original/` was written from scratch for this project.
It provides a Wi-Fi access point, DNS, SNTP, and static file serving over HTTP.
The exploit payload itself is not included in the ESP firmware.
Payload files are placed in `esp-original/files/` before building and are served as static files.
The Raspberry Pi image is not stored in this repository.
The Raspberry Pi image is attached to the GitHub Release.
Real hardware is unverified.
Windows 10, ESP devices, Raspberry Pi, and the Portal are all unverified on real hardware.
Do not use this software on the 5.1.0 research Portal unit.

# PSportalQHEN Windows 10・ESP版

このソフトは、Q-HEN のチュートリアル工程を Windows 10 で進めるためのソフトです。
WSL の mirrored ネットワークは前提にしません。
チュートリアルは手順を順に進めるウィザード形式です。
12言語に対応しています。
初期言語はシステムの言語、次に英語の順で決まります。
6.0.0 へのアップデート工程では、3つの経路から選べます。
1つ目は PC の内蔵 WiFi を使う経路です。
2つ目は外付け USB WiFi アダプタを使う経路です。
3つ目はラズパイを使う経路です。
Portal は、PC またはラズパイが出す Wi-Fi に繋いでください。
6.0.0 へのアップデートで、Portal をルーターへ直接繋がないでください。
直接繋ぐと公式の最新版が入ってしまいます。
ESP 用ファームウェアは、このソフトから ESP へインストールできます。
ESP ファームウェアは ESP32（WROOM-32）、ESP32-C3、ESP32-S3 に対応します。
`esp-original/` の ESP ファームウェアは、このプロジェクトのために新規に書いた自作ファームウェアです。
機能は Wi-Fi アクセスポイント、DNS、SNTP、HTTP での静的ファイル配信です。
exploit のペイロード自体は ESP ファームウェアには含まれていません。
ペイロードはビルド前に `esp-original/files/` へ静的ファイルとして置き、そのまま配信する設計です。
Raspberry Pi イメージはこのリポジトリには入っていません。
Raspberry Pi イメージは GitHub Release に添付しています。
実機は未確認です。
Windows 10、ESP 実機、ラズパイ実機、Portal 実機は全て未確認です。
5.1.0 の研究用 Portal 本体には使わないでください。
