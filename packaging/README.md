# packaging/ - 配布パッケージ準備

対象ソフト: PS Portal Q-HEN（Windows 10 + ESP）。範囲はユーザーの指示どおり:
Windows 10 と ESP で使えるソフト、6.0.0 へのアップデートは内蔵 WiFi /
外付け WiFi / ラズパイの3経路、ESP 用ファイルはソフトからインストール
できるようにする、チュートリアル形式、12言語・初期言語はシステムの
デフォルト。

**現段階は準備のみです。exe の本ビルドはまだ行いません**
（自作 ESP ファームウェアの完成待ち）。

## パッケージ構成（ビルド後の配布 zip の中身）

```
PSportalQHEN-Win10-ESP/
  app/
    PSportalQHEN-Win10-ESP.exe        app/ を PyInstaller で exe 化したもの
    README.txt                        app/ の README のコピー
  esp-original/
    firmware-esp32-wroom-32.bin       自作 ESP ファームウェア（ESP32 / WROOM-32）
    firmware-esp32-c3.bin             自作 ESP ファームウェア（ESP32-C3）
    firmware-esp32-s3.bin             自作 ESP ファームウェア（ESP32-S3）
  pi_os/
    psportal-pi.img.xz                ラズパイ経路用の検証済み Pi イメージ
  README.md                           配布用 README（ビルド時に生成）
```

この配置は app/app.py の実行時の参照方法に合わせています:
- exe 化時は exe のあるフォルダが APP_DIR、その親が ROOT_DIR になり、
  ファームウェアは `ROOT_DIR/esp-original/firmware-<model>.bin` を参照します。
- Pi イメージは `APP_DIR/pi_os/` → `ROOT_DIR/pi_os/` の順に探すため、
  配布ルートの `pi_os/` は2番目の候補として見つかります。

Pi イメージの取得元（読み取りのみ）:
`~/workspace/psportal-qhen-standalone/build/psportal-pi.img.xz`
（623,408,592 バイト、存在確認済み。`--pi-image` で変更可）

## ビルド手順

前提: ビルド機は Windows 10（PyInstaller はクロスコンパイルできないため、
Windows 用 exe は Windows 上でビルドします）。ビルド機にだけ
Python と PyInstaller が必要で、利用者側にツールチェーンの
インストールは求めません。

```
cd packaging
python build_package.py --dry-run   # 事前確認だけ（ファームウェア不足なら停止）
python build_package.py             # 本ビルド: exe 化 → 配置 → zip 化
```

主なオプション: `--esp-dir`（ファームウェア置き場、既定 `../esp-original`）、
`--pi-image`、`--output-dir`（既定 `./dist`）、`--name`、`--skip-zip`、
`--allow-missing-pi`（Pi イメージなしで進める。ラズパイ経路は使えなくなります）。

動作:
1. 事前確認: app/ のソース（app.py / i18n.py）と、esp-original/ の
   ファームウェア3件が全てあるかを確認します。
2. **ファームウェアが1件でも無い場合は、不足ファイル名を表示して
   停止します（終了コード 2）。代替ファイルの生成や捏造はしません。**
3. PyInstaller（onefile / windowed）で `app/app.py` を exe 化します。
4. 上記構成で `dist/` に配置し、配布用 README を生成し、zip 化します
   （.xz は再圧縮せず格納）。exe とファームウェアのサイズと
   SHA-256 を表示します。

## 未確認事項

- exe の本ビルドは未実施です（ファームウェア完成待ち）。
- Windows 10 実機での動作、exe の実機起動は未確認です。
- ESP 実機（3機種とも）への書き込み、ラズパイ実機、Portal 本体での
  手順は全て未確認です。5.1.0 の研究用 Portal 本体は対象外です。
- app 側の想定では書き込み用ツール（esptool）は exe 隣の `tools/` に
  同梱する前提ですが、その同梱はこの packaging 準備の範囲には
  含まれていません（未対応として明記します）。
