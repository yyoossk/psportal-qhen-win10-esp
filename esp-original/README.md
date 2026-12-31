# 自作 ESP ファームウェア（psportal_original）

このフォルダのファームウェアは、upstream（milh0usec 等）のコードを使わず、
このプロジェクトのために新規に書いた ESP-IDF 用 C プロジェクトです。
upstream のコードは読んでいません、開いていません、複写していません。

## 成果物（merged binary、オフセット 0x0 へそのまま書き込み可能）

| 機種 | ファイル | サイズ (bytes) | SHA-256 |
|---|---|---|---|
| ESP32 (WROOM-32) | firmware-esp32-wroom-32.bin | 4194304 | ef4b7687ce15d8821b7bb00b67b22480fb761039809035b53bd3e81eabf1b9af |
| ESP32-C3 | firmware-esp32-c3.bin | 4194304 | 762b314df730768713c07f1d4aab8eb8b8f1fa48da103e85db94241e74433483 |
| ESP32-S3 | firmware-esp32-s3.bin | 4194304 | 3e919c3a24d70fcab4676c895ad508f984f92dc3e8343293b2871d58ea04a760 |

- サイズと SHA-256 は sha256sum と Python hashlib の2方法で計算し、一致しました。
- 3機種ともアプリ本体バイナリの先頭バイト 0xE9（ESP イメージのマジック）を確認しました。
- 3機種ともバイナリ内に SSID 文字列 `PSPortalJailbreak` と案内ページ HTML が
  含まれていることを strings で確認しました。

書き込み方法（ソフト側の ESP インストール機能が使う想定）:

```
esptool.py --chip <esp32|esp32c3|esp32s3> --port <PORT> write_flash 0x0 firmware-<機種>.bin
```

merged binary の内訳: bootloader（esp32 は 0x1000、C3/S3 は 0x0）、
partition-table 0x8000、factory app 0x10000、SPIFFS storage 0x190000。

## 機能（自作コードで実装したもの）

- Wi-Fi アクセスポイント: SSID `PSPortalJailbreak`、IP 192.168.4.1、認証なし、ch 6
- DNS サーバー (UDP 53): 全ての A クエリに 192.168.4.1 を返す
- SNTP サーバー (UDP 123): ESP のシステム時計を NTP 形式で返す。
  時計は起動時に 2026-01-01 UTC を初期値にする（1970 年にはならない）
- HTTP サーバー (TCP 80):
  - `/` … 接続確認用の案内ページ（組み込み HTML）
  - それ以外のパス … SPIFFS パーティション（マウント先 /files）に置かれた
    静的ファイルをそのまま返す。`/files/<名前>` というパスでも同じファイルを返す。
    パストラバーサル（`..`）は 400 で拒否する

## exploit ペイロードについて（重要・対応済みと偽りません）

- **exploit 固有のペイロード自体は、このファームウェアには含まれていません。**
- ペイロードは、利用者がビルド前にこのプロジェクトの `files/` フォルダへ
  静的ファイルとして置く設計です。その内容は SPIFFS イメージ
  （storage.bin、パーティション 0x190000）に焼き込まれ、HTTP サーバーが
  そのまま配信します。現在 `files/` に入っているのは動作確認用の
  `hello.txt` のみです。
- したがって、このファームウェア単体で Portal の root 取得や
  6.0.0 アップデートの .pup 配信ができるわけではありません。
  AP／DNS／SNTP／静的ファイル配信までが実装範囲です。

## ビルド

- 使用 ESP-IDF: **v5.3.2**（このフォルダ内の `esp-idf/` と `.espressif/` に導入）
- 再ビルド: `./build_all.sh`（3ターゲットをビルドし merged binary を再生成する）
- ソース: `main/main.c`（AP・SPIFFS）、`main/dns_server.c`、`main/sntp_server.c`、
  `main/http_server.c`、`partitions.csv`、`sdkconfig.defaults`
- ビルドログ: `build-esp32.log` / `build-esp32c3.log` / `build-esp32s3.log`
- 初回ビルドで出た自作コードのコンパイルエラー2件（IP4_ADDR の include 不足、
  snprintf の書式切り捨て警告）は修正済みで、その後3機種ともビルド成功しました。

## 未確認

- 実機未確認: ESP 3機種の実機への書き込みと起動、Portal 実機からの接続・
  DNS・SNTP・HTTP の動作は全て未確認です。
- ユーザーの 5.1.0 研究用 Portal 本体には何も入れていません。
