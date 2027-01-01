# FINDINGS — Windows 10 + ESP で Q-HEN を行うための調査

確認日: 2026-12-31（JST）。本書は調査担当の成果物で、`research/` 配下のみに置く。
実機確認は一切していない。Portal 本体（ユーザーの 5.1.0 研究用機を含む）には何も入れていないし、触っていない。
「確定」は下記ソースの本文・コードで直接確認できたこと、「未確定」はソースで確認できなかったこと・推測を含むことにのみ使う。

## 適用ルールと範囲（冒頭確認）

- 範囲はユーザーの verbatim 引用のみ: 「https://github.com/mbcrump/psportal-qhen-windows これをWindows10とespでできるソフト作ってespは作成し、インストールできるように」「他言語対応12か国で言語はシステムのデフォルト」「チュートリアルでわかりやすく」、および確認への回答「全て」（= ESP32-WROOM-32 / ESP32-C3 / ESP32-S3 の全て）。範囲外（Raspberry Pi 等）は入れない。
- ツールチェーンは利用者に別途インストールさせない（同梱または初回自動取得）が前提。本書の構成案もその前提で書く。
- 12言語セット（ja/en/fr/de/it/es/ru/pt/pl/ko/zh-Hans/zh-Hant）は本調査の対象外（アプリ担当）。

## 読んだソース（全て 2026-12-31 に取得）

| # | ソース | URL | 読み方 |
|---|---|---|---|
| S1 | mbcrump/psportal-qhen-windows | https://github.com/mbcrump/psportal-qhen-windows | リポジトリを取得し README.md / docs/STEP-BY-STEP.md / docs/WINDOWS-FINDINGS.md / scripts 一覧を読んだ |
| S2 | TheOfficialFloW/Q-HEN | https://github.com/TheOfficialFloW/Q-HEN | リポジトリを取得し README.md / Makefile / Dockerfile / mk/toolchain.mk / host/qhen_serve/src/{main,ap,mitm,cli,pup}.rs / host/qhen_ota_build/Makefile を読んだ |
| S3 | Q-HEN 公式リリース | https://github.com/TheOfficialFloW/Q-HEN/releases | リリースページを読んだ（tag `latest`、後述） |
| S4 | milh0usec/psportal-6.0.0-root | https://github.com/milh0usec/psportal-6.0.0-root | リポジトリを取得し README.md / tools/build_and_flash.py / sdkconfig.defaults / partitions.csv / main/{http_server.c,pspp_cfg.h,Kconfig.projbuild} を読んだ |
| S5 | Sy1ens/qLiteOut | https://codeberg.org/Sy1ens/qLiteOut | **直接取得は未完了**: Codeberg ページが HTTP 429 を返し本文を読めなかった。代わりに S4 の README 内クレジット・系譜記述と、二次報道（下記）で確認できた範囲だけを書き、一次本文でしか分からない点は未確定とする |
| S6 | Microsoft WSL ドキュメント | https://learn.microsoft.com/en-us/windows/wsl/networking ほか | 検索結果で mirrored の要件を確認 |
| S7 | mitmproxy 公式ドキュメント | https://docs.mitmproxy.org/dev/overview/installation/ | 検索結果で Windows 版の有無を確認 |
| S8 | qLiteOut 二次報道 | https://www.f0il.com/playstation-portal-shown-streaming-steam-as-a-developer-claims-root-on-firmware-8-0-0-but-the-only-public-tool-needs-old-firmware/ / https://videocardz.com/newz/playstation-portal-gets-open-source-jailbreak | qLiteOut の置き場所（Codeberg）・対象基板・検証 FW の傍証としてのみ使用 |

---

## 1) 工程ごとの実行場所と、ESP 代替の可否

Q-HEN 公式手順（S2 README「Installation」）の工程を分解し、各工程の実行主体を S1〜S4 で確認した。

### 1.0 前提の確定事項

- **確定**: Q-HEN 公式の前提は「Linux `x86_64` host is required to build and install Q-HEN」。ビルド系は `mk/toolchain.mk` で `HOST_ARCH_TAG := linux-x86_64` と固定され、Dockerfile も Debian（linux_x86_64 の Android CLI）でビルドする。公式リリースのホストバイナリはこの Linux ビルドの成果物である（S2 README / Dockerfile / mk/toolchain.mk、S3）。
- **確定**: mbcrump 版（S1）はその Linux 前提を「Windows 11 22H2+（22621+）+ WSL2（Ubuntu 24.04、`networkingMode=mirrored` がデフォルト）」で満たした実地検証記録であり、検証環境は Windows 11 Pro build 22621 / WSL 3.0.5 / CFI-Y1001・FW 6.0.0。Windows 10 での検証記述は S1 のどこにもない。
- **確定**: mirrored ネットワーキングは Windows 11 22H2 以降が必要（S6: Microsoft ドキュメント「Requires Windows 11 version 22H2 or later. The default value is `nat`」）。**Windows 10 の WSL2 はデフォルトの NAT モードしか使えない**。したがって S1 の手順のうち mirrored を前提にした部分（WSL が Windows の LAN IP を共有する、Hyper-V ファイアウォール規則、adb の 5037 競合と `ANDROID_ADB_SERVER_PORT=5038` 対策）は、そのままでは Windows 10 に適用できない。逆に言えば、それらは mirrored 固有の問題であり、NAT では発生形態が変わる（後述、個別には未確定を含む）。

### 1.1 工程別表

| 工程 | 元の実行場所（確定） | ESP で代替できるか | Windows 10 側の実行場所候補 | 判定根拠 |
|---|---|---|---|---|
| A. exploit 資材の staging（`build/www_fw73/` の生成、adbkey.pub 注入、`ro.debuggable` パッチ） | ホスト（S2 README の Python スニペット / S1 の `05-stage-exploit.sh`、WSL 内） | **できる（確定）**。milh0usec の `build_and_flash.py` が同じ staging（`stage_fw73_variant`）を ESP ファームウェアのビルド時に行い、`make_web_content.py` が `~/.android/adbkey.pub` を埋め込む（S4 README「Build & Flash」/ tools/build_and_flash.py） | ESP ビルド時に取り込む。Windows 側は「どの adbkey.pub を注入するか」の決定だけを行う | S2 / S4 |
| B. Portal への配信サーバー（Wi-Fi AP、DNS、SNTP、HTTP/HTTPS、更新ページと exploit ページの配信、telemetry/SSO の肩代わり） | ホストの `qhen_serve`（AP モード: NetworkManager + dnsmasq + iptables、S2 host/qhen_serve/src/ap.rs） | **できる（確定）**。milh0usec / qLiteOut 系 ESP ファームウェアが SoftAP `PSPortalJailbreak`（192.168.4.1）+ ローカル DNS + SNTP + HTTP/HTTPS を単体で提供する（S4 README / main/*.c）。TLS 証明書は `make_certs.py` が mitmproxy v12.3.1 の中間証明書チェーンを取得（SHA-256 検証付き）して P-256 リーフを発行する | 不要（ESP が担う） | S4 README / main/http_server.c / tools/build_and_flash.py |
| C. **6.0.0 へのアップデート（.pup 本体のダウンロード配信）** | ホストの `qhen_serve` 経由で Portal が Sony サーバーから取得。`qhen_serve` は対象 FW が上限（6.0.0）以下の .pup だけを許可し、それより新しいものをブロックする（S2 host/qhen_serve/src/pup.rs、README「Update to `6.0.0`」） | **現行 upstream ファームウェアではできない**。ESP ファームウェアの更新ホスト処理は `/info.json` に同梱 JWT を返すだけで、**それ以外のパスは全て 403**（コードコメント: "all other paths return 403 so firmware packages cannot download"）。ESP の AP はインターネット接続を持たず、4 MB フラッシュでは .pup（GB 級）を保持できない（S4 main/http_server.c `handle_update_host` / partitions.csv）。これは現行 upstream ファームウェアの設計についての事実であり、ESP 一般で不可能と確認されたわけではありません。ファームウェア改修による可否は未確定です | 別途必要（1.2 参照）。Portal が既に 6.0.0〜7.3.0 なら、この工程自体が不要（S2 README「Skip this step if … already on firmware 6.0.0 through 7.3.0」） | S2 / S4 |
| D. mitmproxy 本体（`qhen_serve` が起動する `mitmdump --emudhra`、PUP ガード用 addon、map-remote ルール） | Linux ホスト。`qhen_serve` は `mitmdump` を子プロセスとして起動する（S2 host/qhen_serve/src/mitm.rs `run_mitmdump`） | B の範囲では ESP 内蔵の HTTP/HTTPS サーバーが役割を肩代わりする（確定）。ただしそれは qLiteOut 系チェーンの配信であり、`qhen_serve` の PUP ガード（上限 6.0.0 の許可判定）とは挙動が違う（C 参照） | mitmproxy 自体には Windows インストーラー / スタンドアロンバイナリがある（確定、S7）。ただし `qhen_serve` バイナリ自体は Windows ネイティブでは動かない（1.2 参照） | S2 / S7 |
| E. Root 取得（Jailbreak タップ → `SHELL_OK` → 無線 root ADB） | Portal 上で exploit が実行され、配信側は B | **できる（確定）**。ESP 配信の fw73 チェーンで 6.0.0 の一時 root + 無線 ADB が実機検証済みと S4 README に記載（2026-12-25 検証、`7_3_0_WIP/VALIDATION_6_0_0.md`）。5.1.0 はデフォルト `www/` チェーンで検証済み | 接続側は「ESP の AP に参加したホスト」から `adb connect <PORTAL_IP>:5555`。S4 README はホスト OS を限定していない | S4 |
| F. 8.0.0 PUP の復号（`qhen_pup_decrypt`） | **Portal 上**（Android aarch64 バイナリを `adb push` して Portal 内で実行し、結果の .zip を `adb pull`）。ホストは .pup のダウンロードと `adb reverse` + HTTP サーバー（`python3 -m http.server 8000`）だけを担う（S2 README「Decrypt 8.0.0 Firmware」） | ESP の担当工程ではない（不要）。ESP はこの工程に関与しない | Windows 10 で完結可能（後述 3 章）。ダウンロードは Windows 側 curl 等、HTTP 配信は Windows 側の静的サーバー、push/pull は Windows `adb.exe` で置き換えられる。ただし S1 の実装スクリプト（`10-decrypt.sh`）は WSL bash で書かれており、Windows ネイティブ手順としての実地検証は**未確定** | S2 / S1 |
| G. ブートローダ unlock（`qhen_unlock --install`） | **Portal 上**（Android バイナリを push して実行、自動で 3 回再起動、全データ消去）。ホストは adb の push/chmod/実行起動だけ（S2 README「Unlock Bootloader」） | ESP の担当工程ではない（不要） | F と同じく Windows `adb.exe` で置き換え可能。S1 の `11-unlock.sh` / `11-unlock-dryrun.sh` は WSL bash 実装だが、中身は adb コマンドの列であることは S1 docs から確定。Windows 10 実機は**未確定** | S2 / S1 |
| H. **GSI ビルド（`qhen_ota_build --gsi`）** | **ホスト**。Linux x86_64 バイナリが 8.0.0.zip を入力に GSI OTA（約 1.26 GB）を作り、途中で Google の GSI（約 1.5 GB）をダウンロードする（S2 README / S1 docs Phase 8） | **できない（確定）**。ESP はストレージ・処理能力ともに対象外で、この工程を担う記述は全ソースにない | **WSL2（NAT で可）が現実解**（3 章）。公式リリース同梱の `qhen_ota_build` は Linux ELF のため Windows ネイティブ実行はできない（確定: S2 toolchain / Dockerfile / S3 のビルド方式）。Windows 向けクロスコンパイルの可否は**未確定**（1.2 参照） | S2 / S3 / S1 |
| I. GSI の sideload（リカバリ「Apply update from ADB」→ `adb sideload`） | S1 では**最初から Windows 側**（「USB is invisible to WSL」なので `sideload-gsi.ps1` / Windows `adb.exe` で実行、確定） | 不要 | Windows 10 の `adb.exe` でそのまま担える見込み。S1 の検証は Windows 11 であり、Windows 10 実機は**未確定** | S1 README / docs Step 12 |
| J. （任意）fastbootd での GSI 更新 / stock 戻し OTA の sideload | ホストの `adb` / `fastboot` + H で作った OTA（S2 README） | 不要 | I と同じく Windows 側バイナリで担う工程。Windows 10 実機は**未確定** | S2 |

### 1.2 個別論点

- **`qhen_serve` が Windows ネイティブで動かないこと（確定）**: ソースは `libc::geteuid` / `sigaction` / `getifaddrs`、`/proc/net/arp` の読み取り、`iw`、`nmcli`（NetworkManager）、`/etc/NetworkManager/dnsmasq-shared.d` への書き込み、`iptables`、`sysctl net.ipv4.ip_forward` を直接使う（S2 host/qhen_serve/src/main.rs, ap.rs）。これは Linux 専用実装である。
- **`qhen_serve --proxy` モードの切り分け（確定）**: `--proxy` の場合、AP セッション（NetworkManager/dnsmasq/iptables）は生成されず、資産サーバー + `mitmdump`（regular モード）のみが動く（main.rs の `run()`）。つまり proxy モードに限れば Linux 固有処理は「mitmdump の起動」と「資産サーバー」に縮む。ただしバイナリ自体は Linux 用なので、Windows 10 では WSL2 内で動かすことになる。
- **WSL2 NAT（Windows 10）で `--proxy` が Portal から届くか（未確定）**: NAT モードでは WSL の IP は Windows の LAN IP と別になる。mbcrump の検証は mirrored 前提で、NAT + ポート転送（例: Windows 側 `netsh interface portproxy` で LAN:8080 → WSL:8080）での Portal 到達性は S1/S2 のどちらにも記述がない。加えて `qhen_serve` の proxy バナー表示はデフォルト経路の送信元 IP（= WSL の NAT 側アドレス）を出す実装で、Portal に入力すべき Windows 側 LAN アドレスとは一致しない（main.rs `default_route_ipv4` / `print_proxy_banner`）。よって「Windows 10 + WSL2 NAT で qhen_serve --proxy が使える」は**未確定**（実機・実環境での確認が必要）とし、確定事項として扱わない。
- **adb の 5037 競合は mirrored 固有（推測につき未確定）**: S1 の所見 #2（Windows adb.exe が 5037 を握り WSL の adb がハング）は「mirrored がループバックを共有する」ことが原因と S1 docs に明記されている。NAT ではループバックは共有されないため同競合は起きないはずだが、これはソースからの推論であり実測ではないので**未確定**と表記する。
- **`qhen_ota_build` の Windows クロスコンパイル（未確定）**: Rust 製ホストツールだが、その Makefile は `build-host` の前提として APK 群のビルド（Android SDK の aapt2/d8/apksigner 等、Linux 前提のツールチェーン解決 `mk/toolchain.mk` は `linux-x86_64` の NDK パスを参照）を含む。Windows でビルドできたという記述は全ソースにない。**「Windows ネイティブ exe 化できる」とは書けない**。
- **ESP チェーンと Q-HEN 本体の接続点（未確定）**: S4 の ESP ファームウェアが得るのは「一時 root + 無線 ADB（RAM のみ、再起動で消える）」まで。その状態から S2 公式手順の F（復号）・G（unlock）にそのまま進めるかは、S2 が前提とする staging（fw73 バリアント + `ro.debuggable` パッチ付きで `qhen_serve` から配信）が ESP 配信でも等価に揃うかに依存する。S4 の fw73 staging は Q-HEN README の staging と同じ `stage_fw73_variant` 系であり adbkey 注入も行うが、**「ESP で root を取った Portal に対して公式手順 F 以降を最後まで通した」という記録は、読んだ範囲の S1〜S4 にはない**。よって全工程の通し可否は**未確定**。なお S1 の通し検証（SHELL_OK → 復号 → unlock → GSI sideload → PPSSPP 起動）は、あくまで `qhen_serve --proxy`（WSL）配信での記録である。

---

## 2) ESP 3 機種: 元ファームウェアの有無とビルド方法

土台は milh0usec/psportal-6.0.0-root（S4）。これは qLiteOut（S5）の派生で、S4 README のクレジットに「qLiteOut by Sy1ens — original standalone ESP32 firmware, 5.1.0 chain」とあり、元の git 履歴を保持すると明記されている。qLiteOut 本体は Codeberg にあり（S1 README のクレジット URL、S8）、一次本文は取得できなかった（429）ため、qLiteOut 単体についての記述は S4/S8 の範囲に限る。

### 2.1 ESP32-WROOM-32（target: `esp32`）— 元ファームウェア **あり（確定）**

- S4 のタイトル自体が「PlayStation Portal Temporary Root (ESP32-WROOM-32)」。デフォルト target が `esp32`（tools/build_and_flash.py `DEFAULT_TARGET = "esp32"`）。
- 前提: ESP32-WROOM-32 開発ボード、4 MB フラッシュ（DIO）、データ通信用 USB ケーブル。ホスト側に ESP-IDF v6.1（または PlatformIO 同梱の ESP-IDF）、Python 3、OpenSSL、`~/.android/adbkey.pub`（S4 README「Hardware & Prerequisites」）。
- `sdkconfig.defaults` は WROOM-32 前提で調整されている（4 MB DIO、CPU 240 MHz、TLS 用に mbedTLS の P-256/P-384 有効化、lwIP ソケット 16 等）。
- ビルド + 書き込み（S4 README）:
  - FW 6.0.0 / 7.3.0 + ランチャー同梱: `python tools/build_and_flash.py --fw73 --apk --port <PORT>`
  - FW 7.3.0 / 6.0.0（ADB のみ）: `python tools/build_and_flash.py --fw73 --port <PORT>`
  - FW 5.1.0: `python tools/build_and_flash.py --port <PORT>`（`--apk` で Vulcan ランチャー追加）
  - ビルドのみ: `--no-flash`
  - パイプライン: `make_certs.py`（証明書生成、mitmproxy チェーン取得はオンライン + SHA-256 検証、オフライン時は `--chain` 指定）→ staging + `make_web_content.py`（adbkey 注入）→ `idf.py build` → flash（`--apk` 時は esptool で `0x300000` に APK）。
- プリビルドバイナリの書き込み先表も README にある: bootloader `0x1000` / partition-table `0x8000` / app `0x10000` /（任意）launcher APK `0x300000`。
- 検証範囲（S4 README）: 5.1.0 はデフォルトチェーンで検証済み、6.0.0 は fw73 チェーンで 2026-12-25 に実機検証済み、その他 6.x は未検証、7.3.0 は `--fw73` でビルドする旨の記載。

### 2.2 ESP32-C3（target: `esp32c3`）— 元ファームウェア **あり（確定）**

- S4 README が「also supports `--target esp32c3`」と明記し、Hardware 欄にも「(also supports `--target esp32c3`)」とある。ビルド方法は WROOM と同じスクリプトで `--target esp32c3` を付けるだけ（`build_and_flash.py` が target 切替時に `set-target` / sdkconfig 再生成を行う）。
- C3 固有の差分（S4 から確定できたもの）:
  - bootloader の書き込み先は `0x0`（WROOM は `0x1000`）。partition-table `0x8000` / app `0x10000` / APK `0x300000` は共通（README のプリビルド表、partitions.csv のコメント「ESP32-WROOM-32 / ESP32-C3」4 MB レイアウト）。
  - ESP32-C3 SuperMini/Mini では送信出力を `34`（8.5 dBm）に下げる指示が Kconfig ヘルプと sdkconfig コメントにある（デフォルト `60` = 15.0 dBm は WROOM 前提）。
- 系譜: 元の qLiteOut 自体が ESP32-C3 用ファームウェアとして公開されたもの（S8: 「runs on an external ESP32-C3 development board」「ESP32-C3 board with 4 MB of flash」、検証 FW は 5.1.0）。つまり C3 は系譜上の本家基板である。
- **未確定**: S4（milh0usec 版）の C3 実機検証の明記は、読んだ README 範囲では WROOM-32 が主で、C3 での 6.0.0 検証記録は確認できなかった。S4 の C3 サポートは「ビルド・書き込み経路が用意されている」ことが確定、「C3 実機で 6.0.0 root が取れた」ことは未確定。

### 2.3 ESP32-S3（target: `esp32s3`）— 元ファームウェア **なし（確定）**

- S4 の README・ビルドスクリプト・sdkconfig・partitions のどこにも ESP32-S3 への言及はない。対応 target として現れるのは `esp32`（デフォルト）と `esp32c3` のみ。qLiteOut（S5/S8）も C3 のみ。Q-HEN / mbcrump 側にも ESP は出てこない（S1 の所見にも「ESP32 soft-AP profile … that's the other (ESP32) route」とだけあり、対象は milh0usec 系を指す）。
- `build_and_flash.py --target` は任意の文字列を受ける作りだが、S3 向けの調整（bootloader オフセットは C3 と同じ `0x0` 系、フラッシュ容量は S3 ボードでは 8/16 MB が一般的、`sdkconfig.defaults` の 4 MB DIO / ESP32 用 CPU 設定の扱い、S3 のネイティブ USB（USB-Serial-JTAG）でのポート検出）は一切用意されていない。
- **結論**: S3 用の元ファームウェアは存在しない。S3 対応は「既存ファームウェアのビルド」ではなく**新規移植 + 実機検証が必要**であり、ESP-IDF が汎用的に S3 を target にできることをもって「対応できる」とは書けない（その可否自体も本調査では未確定）。

### 2.4 ESP ファームウェア共通の重要制約（アプリ設計に直結、確定）

- **adbkey はビルド時に焼き込まれる**: `make_web_content.py` がビルド時にホストの `~/.android/adbkey.pub` を Web 資材へ注入する（S4）。したがって「プリビルド済み .bin を配って書き込むだけ」の方式では、利用者ごとの adb 公開鍵を入れられない（開発者の鍵が入ったバイナリでは利用者の adb が認証できない）。配布形態は (a) 利用者の PC 上で ESP-IDF を自動取得してビルドする、(b) ファームウェア側を改修して鍵を後から差し替え可能にする、のいずれかが必要で、(b) の実現可否は**未確定**（現行コードにその仕組みはない）。
- **証明書もビルド時に生成される**: `make_certs.py` はビルドごとに新しい 365 日リーフを発行し、その際に mitmproxy のチェーン取得でネットワークアクセスを要する（オフライン時は `--chain` で代替可）（S4 build_and_flash.py のdocstring とコード）。
- ESP の AP は最大接続 4 台（Kconfig `PSPP_MAX_CLIENTS` デフォルト 4）。Portal と、adb 接続する PC が同じ AP に入る運用が S4 README の想定（「the PC itself consumes one address」）。

---

## 3) Windows 10 側で完結させるための構成案

### 3.1 使える部品（確定）

- **公式リリースのプリビルド成果物**: Q-HEN 公式リリース tag `latest`（2026-12-31 00:04 公開、commit `b5a36d8e8941bcfb33e05e035aec5403c45c1712`）に `qhen-build.tar.gz`（SHA-256: `2ba0ad94134b0e2c3979d0d1dd7f7a296941a4bffe455204c4d3f4a524617771`）があり、中身は `build/host/`（`qhen_ota_build`, `qhen_serve`, `qhen_validate`）と `build/android/`（`qhen_init`, `qhen_pup_decrypt`, `qhen_unlock`, `qhen_unlock_init`）の 7 バイナリ（S3）。**これにより Q-HEN 本体のソースビルド（Rust/Android SDK/NDK の一式）は利用者側で不要にできる**。ただし host 側 3 本は Linux バイナリである（1.0）。
- **Windows `adb.exe`**: S1 の手順で、sideload と USB adb は最初から Windows 側 platform-tools の `adb.exe` が担っている（確定）。F/G 工程も adb コマンド列であり、実行主体は Portal 側バイナリである（1.1）。
- **mitmproxy の Windows 版**: 公式に Windows インストーラー / スタンドアロンバイナリがある（確定、S7）。ただし現行の配信は `qhen_serve`（Linux バイナリ）が mitmdump を駆動する構成であり、Windows ネイティブ mitmdump だけで `qhen_serve` の資産サーバー + PUP ガード addon + map-remote ルールを再現する実装は上流にない（再現作業の規模は未確定）。

### 3.2 推奨構成（案 A: ESP 配信 + WSL2 は GSI ビルド専用 + Windows adb）

工程の割り当て:

1. **配信・exploit・root（工程 B, E）**: ESP（WROOM-32 / C3 は既存ファームウェア、S3 は移植が前提条件）。Portal は ESP の AP `PSPortalJailbreak` に接続。PC も同じ AP に参加して `adb connect` する（S4 の想定運用）。
2. **staging と ESP 書き込み（工程 A）**: Windows アプリが利用者の `%USERPROFILE%\.android\adbkey.pub`（Windows adb が生成する鍵ペアの公開鍵）を ESP ビルドへ渡す。2.4 の制約により、ESP-IDF の自動取得 + ローカルビルド、またはファームウェア改修のどちらかが必須。どちらにするかは本調査では決めない（改修可否が未確定のため）。
3. **復号・unlock（工程 F, G）**: Windows `adb.exe`（platform-tools をアプリに同梱）。8.0.0 .pup のダウンロード（S2 README に公式 URL あり）と HTTP 配信（`adb reverse` 先）も Windows 側で完結させる。S1 の bash スクリプト相当をアプリ側で再実装する形になる（adb コマンド列であることは確定済み）。
4. **GSI ビルド（工程 H）**: WSL2（Ubuntu 24.04）内で公式リリースの `qhen_ota_build` を実行する。**この工程はネットワーク的には NAT で足りる**（必要なのは GSI ダウンロード等の外向き通信とローカルファイル処理のみで、Portal から WSL へ届く必要がない）。WSL2 と Ubuntu 24.04 の導入はアプリが自動案内 / 自動取得する前提（利用者に手作業で入れさせない）。ビルド自体に WSL を使うこと自体は S1 が実証した方式の部分適用だが、Windows 10 の WSL2 での実行は**未確定**（S1 の実証は Windows 11 + mirrored 環境）。
5. **sideload（工程 I, J）**: Windows `adb.exe` / `fastboot.exe`（USB は WSL から見えないため、S1 でも Windows 担当だった工程）。

この案で **mirrored は一切不要**になり、Windows 11 前提（mirrored、Hyper-V ファイアウォール、5038 対策）は構成から外れる。

### 3.3 案 B（WSL2 の `qhen_serve --proxy` を Windows 10 でも使う）— 未確定

- 6.0.0 未満の Portal のアップデート工程（C）は ESP では代替できないため、もし対象に含めるなら `qhen_serve` の出番が残る。Windows 10 では WSL2 NAT + Windows 側ポート転送で Portal → `qhen_serve` の到達性を作れる可能性があるが、1.2 の通り到達性・表示アドレス・ファイアウォールのいずれも未検証であり、**案 B は未確定のまま**とする。確定させたい場合は Windows 10 実機 + 実 Portal での検証が前提。
- 代替として「対象 Portal は 6.0.0〜7.3.0 のみとし、C 工程は行わない」という範囲設定なら、案 A のみで構成が閉じる（S2 README が 6.0.0〜7.3.0 ではアップデート工程をスキップすると明記しているため）。範囲の決定は本調査の権限外なので、選択肢としてのみ記す。

### 3.4 案 C（Windows ネイティブ完結: WSL を使わない）— 現行ソースの範囲では成立しないと判断する根拠

- `qhen_ota_build` の Windows ネイティブ実行手段が存在しない（Linux ELF のみ。クロスコンパイル可否は未確定、1.2）。
- `qhen_serve` も Linux 専用実装である（確定）。
- よって「公式リリースバイナリ + Windows adb.exe だけ（WSL なし）」では工程 H が欠ける。**WSL なし構成は、現行ソースの範囲では成立しない（確定）**。成立させるには `qhen_ota_build` の Windows 移植という新規開発が前提になり、その可否・工数は未確定。

### 3.5 未確定事項の一覧（この調査で確定できなかったこと）

1. Windows 10 実機での全工程の通し可否（S1 の実証は Windows 11 のみ）。個別には F/G/I の Windows 10 `adb.exe` 実行、H の Windows 10 WSL2 実行。
2. ESP で root を取った Portal に対し、公式手順 F（復号）→ G（unlock）→ H（GSI）→ I（sideload）を最後まで通した記録の有無（読んだ範囲にはない）。
3. WSL2 NAT（Windows 10）での `qhen_serve --proxy` の Portal 到達性（ポート転送併用時を含む）。
4. ESP32-S3 への移植可否と必要作業量。
5. milh0usec 版ファームウェアの ESP32-C3 実機での 6.0.0 検証有無。
6. adbkey をビルドなしで差し替えるファームウェア改修の可否。
7. qLiteOut 一次本文（Codeberg）の内容 — 取得が 429 で失敗したため未読。S4 がその派生であること、クレジット記述、および二次報道の範囲でのみ言及した。
8. NAT 環境で adb の 5037 競合が起きないこと（ソースからの推論のみで、実測なし）。

### 3.6 確定事項の要約

- Windows 11 mirrored 前提の正体は「WSL に LAN IP を共有させるため」であり、工程のうち配信（B/E）は ESP が、復号・unlock（F/G）は Portal 上のバイナリ + Windows adb が、sideload（I）は Windows adb が担える。**現行 upstream ファームウェアで ESP が代替できないのは C（.pup 配信、更新ホストがコード上 403 を返す仕様。改修による可否は未確定）と H（GSI ビルド、ホスト Linux バイナリ必須）**。
- H のために WSL2 は残るが、NAT で足りる工程なので Windows 10 でも WSL2 を使う構成（案 A）はソース上の根拠がある。WSL を完全に無くす構成（案 C）は現行ソースでは成立しない。
- ESP の元ファームウェアは WROOM-32 と C3 にはあり（同一リポジトリ・同一ビルドスクリプト、C3 は `--target esp32c3`）、S3 にはない。
- 配布設計上の最大の注意点は「adbkey と証明書が ESP ビルド時に生成・注入される」こと（2.4）。プリビルド配布だけでは利用者ごとの鍵を入れられない。
