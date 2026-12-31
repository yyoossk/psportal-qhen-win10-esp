# VERIFY - packaging/（配布パッケージ準備）

日付: 2026-12-31 (JST)。書き込みは packaging/ 配下のみ。
app/ と esp-original/ は読み取りのみ（変更なし）。
exe の本ビルドは行っていません（ファームウェア完成待ち）。

## 成果物
- build_package.py - PyInstaller exe 化＋ファームウェア3件＋pi_os/ を
  配布 zip に同梱する手順。ファームウェア不足時は表示して停止。
- README.md - パッケージ構成、ビルド手順、未確認事項。

## 構文チェック
- `python3 -m py_compile build_package.py` → OK（終了コード 0）。

## ドライラン確認 1: ファームウェア未完成時（現在の実状態）
esp-original/ には .bin が0件（ビルド並行作業中）という実状態で実行:
- `python3 build_package.py --dry-run` → 終了コード 2。
- 出力: 「STOP: ESP firmware is not ready. Missing firmware file(s):」に
  続けて不足3件の絶対パス（firmware-esp32-wroom-32.bin /
  firmware-esp32-c3.bin / firmware-esp32-s3.bin）を表示し、
  「No package was built.」で停止。
- dist/ は作成されていません（何もビルド・コピーされていないことを確認）。

## ドライラン確認 2: ファームウェアが揃った状態の事前確認経路
esp-original/ には書き込めない（読み取りのみ）ため、`--esp-dir` で
packaging/.test-tmp/esp/ に置いたテスト用ダミー3件
（中身は "TEST-FIXTURE-NOT-FIRMWARE" の25バイト。実ファームウェアでは
ありません）を指して実行し、確認後にダミーは削除しました:
- `python3 build_package.py --dry-run --esp-dir .test-tmp/esp`
  → 終了コード 0。
- 出力: Preflight OK（3件のサイズと SHA-256 を表示）、
  Pi イメージ存在確認（psportal-pi.img.xz、623,408,592 バイト）、
  exe 化と配置の計画表示、「DRY-RUN: ready. Nothing was built or copied.」
- この経路でも dist/ は作成されていません。

## 未確認・未実施
- exe の本ビルド（PyInstaller 実行）は未実施です。ファームウェア完成後、
  Windows 10 のビルド機で `python build_package.py` を実行する手順です
  （PyInstaller はクロスコンパイル不可のため、この Linux VM では
  Windows exe を作れません）。
- Windows 10 実機・exe の実機起動は未確認です。
- ESP 実機・ラズパイ実機・Portal 本体での動作は全て未確認です。
