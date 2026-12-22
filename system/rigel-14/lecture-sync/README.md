# rigel-14: B2 後期の Google Drive 同期

`~/Documents/B2/後期` を通常のローカルフォルダとして使い、ログイン中は systemd ユーザータイマーから約 5 分ごとに rclone bisync を実行する。マウントではないので、ネット接続がなくてもローカルのファイルを開ける。初回同期が成功するまでタイマーは有効にしない。

## 初回準備

1. マイドライブ直下の大学用 `B2` と後期フォルダの ID をブラウザの URL で確認する。同期先は後期フォルダの ID で固定する。旧 Windows PC の `Documents` 側は対象外。
2. rclone の専用設定を Git 管理外に作り、本人がブラウザで Google アカウントを認証する。既存の暗号化された `~/.config/rclone/rclone.conf` は使用・変更しない。

   ```bash
   install -d -m 700 ~/.config/rclone-lecture-sync
   RCLONE_CONFIG="$HOME/.config/rclone-lecture-sync/rclone.conf" rclone config
   chmod 600 ~/.config/rclone-lecture-sync/rclone.conf
   ```

   新しい remote 名は `rigel14_lectures`、種類は `drive`、スコープは読み書き可能な `drive` にする。Advanced config の `root_folder_id` には、後期フォルダの親である大学用 **`B2` フォルダの ID** を入力する。認証時には目的の Google アカウントを選ぶ。認証情報や設定ファイルを dotfiles、Git、同期対象フォルダに置かない。

   rclone の共有 Google Drive client ID は 2026 年中に廃止予定。長期運用には [rclone の公式手順](https://rclone.org/drive/#making-your-own-client-id) で本人用の OAuth Desktop client を作り、client ID と secret をこの専用設定に入力してブラウザで再認証する。secret はチャットにも Git にも貼らない。Google の OAuth アプリを Testing のままにすると付与が短期で失効するため、公式手順の公開設定も確認する。
3. 対象を ID と名前で記録し、接続を確認する。`FOLDER_ID` は `後期` 自体の ID、`FOLDER_NAME` は Drive 上の実名を指定する。

   ```bash
   ~/dotfiles/scripts/rigel-14-lecture-sync set-target FOLDER_ID B2_後期
   rclone --config "$HOME/.config/rclone-lecture-sync/rclone.conf" lsjson rigel14_lectures: --dirs-only
   ```

4. 初回処理を実行する。ローカル既存データは `~/.local/state/rigel-14-lecture-sync/backups/initial-*/local/` にコピーし、Drive 既存データは `B2/.rclone-bisync-backups-後期/initial-*` にコピーする。両方の退避に成功した後だけ、アクセス確認ファイルを置いて dry-run と初回 `--resync-mode newer` を実行する。

   ```bash
   ~/dotfiles/scripts/rigel-14-lecture-sync init
   ```

5. ユニットを配置してタイマーを有効にする。リポジトリのホスト別 profile にこのパッケージが含まれる。ほかの dotfiles を再配置したくない場合は専用パッケージだけ Stow する。

   ```bash
   stow --dir="$HOME/dotfiles/arch" --target="$HOME" --no-folding lecture-sync-rigel-14
   systemctl --user daemon-reload
   systemctl --user enable --now rigel-14-lecture-sync.timer
   ```

## 共有 client ID から本人専用 ID への切り替え

現在の同期を止めずに Google Cloud 側を準備できる。rclone の [公式手順](https://rclone.org/drive/#making-your-own-client-id) に沿い、プロジェクトを作って Google Drive API を有効にし、OAuth 同意画面を設定する。アプリ名は任意、Audience は `External`、利用者には自分を追加する。Data Access に公式手順の Drive 関連スコープを追加し、公開状態を `In Production` にする。`Testing` では認証が 7 日で失効する。OAuth client の種類は `Desktop app` を選び、資格情報 JSON をダウンロードする。JSON の中身をチャットや Git に貼らない。

Google が外部向けアプリの公開に説明ページを要求する場合は、このリポジトリの `docs/rigel-lecture-sync/` にある公開用ページを使う。内容はアプリの用途とデータの扱いのみで、講義資料や認証情報を含まない。`docs/` だけを GitHub Pages に載せるワークフローを用意してある。本人が変更を commit・push した後、GitHub のこのリポジトリの **Settings → Pages → Build and deployment → Source** を **GitHub Actions** に設定し、Actions の `Publish lecture sync information` が成功したことを確認する。公開 URL は `https://toramutton.github.io/dotfiles/rigel-lecture-sync/` と `https://toramutton.github.io/dotfiles/rigel-lecture-sync/privacy.html`。両方をブラウザで開けることを確認してから、Google Auth Platform の Branding で承認済みドメインに `toramutton.github.io` を追加し、ホームページとプライバシーポリシーの URL を入力して保存する。公開ページの維持には、この GitHub Pages 設定とリポジトリが必要。

資格情報 JSON ができたら、タイマーを一時停止し、Git 管理外にある現在の `rclone.conf` を権限 `600` で退避する。本人専用 client ID と secret を同じ remote に設定し、ブラウザで再認証する。その後、`B2_後期` のフォルダ ID が以前と同じことを確認し、サービスの手動実行が成功してからタイマーを再開する。失敗した場合は退避した `rclone.conf` を戻してタイマーを再開する。同期対象や bisync の履歴は変えない。

## 保護と確認

- 定期実行は対象フォルダの ID とアクセス確認ファイルを検査する。Drive を読めない間は失敗して止まり、次のタイマーで再試行する。`--resilient --recover` は通常の一時エラーや中断からの回復に使う。
- `bisync-filters.txt` で LaTeX や C のビルド中間生成物 (`*.aux`, `*.log`, `*.fdb_latexmk`, `*.synctex.gz`, `*.o` など) を同期対象から外している。同期中に書き換わって md5 不一致 (`corrupted on transfer`) になり bisync が止まるのを防ぐため。このファイルを変更すると rclone が `--resync` を要求するので、タイマーを止め、別の作業ディレクトリで `--resync --resync-mode newer --dry-run` を確認してから実行する。
- 同時変更は双方の `.conflict*` ファイルとして残す。50% を超える削除は停止し、同期で置き換わる旧版はローカルと Drive のバックアップフォルダに退避する。バックアップは自動削除しない。
- 実行状況: `systemctl --user list-timers rigel-14-lecture-sync.timer`、`systemctl --user status rigel-14-lecture-sync.service`。
- 同期が失敗すると `rigel-14-lecture-sync-notify.service` がデスクトップ通知を出す。失敗が続いても同じ通知を上書きするので、通知は積み重ならない。次の同期が成功すると通知は自動で閉じる。ただし通知デーモンの再起動や再ログインをまたいだ古い通知は、手動で閉じる。
- 失敗の詳細: `journalctl --user -u rigel-14-lecture-sync.service -n 100 --no-pager`、`tail -n 100 ~/.local/state/rigel-14-lecture-sync/logs/bisync.log`。接続確認など rclone 実行前の失敗は同じ場所の `runner.log` にも残る。`bisync.log` は 10 MiB でローテーションし、圧縮した旧ログを 5 世代まで残す。
- `rclone bisync` が再 `--resync` を要求した場合はタイマーを止め、ログと両側のデータ、バックアップを確認してから手動で復旧する。むやみに `--force` や毎回の `--resync` を使わない。

## 動作確認

初回同期後、次を実ファイルで確認する。テスト名には日付などを付けて既存ファイルと区別する。

1. Arch 側で `~/Documents/B2/後期` にテキストを作り、`systemctl --user start rigel-14-lecture-sync.service` の後にスマホの Google Drive アプリまたはブラウザで表示されることを確認する。
2. Drive 側の対象フォルダに別のテキストを作り、サービスを実行して Nautilus の `~/Documents/B2/後期` に現れることを確認する。
3. Wi-Fi を切った状態でローカルのテキストを編集し、サービスが失敗してもファイルが残ることを確認する。再接続してサービスを実行し、Drive 側に反映されることを確認する。
4. ログアウトして再ログインした後、`systemctl --user list-timers` と `journalctl --user -u rigel-14-lecture-sync.service --since today` で自動実行を確認する。

Google ドキュメント形式のファイルは rclone が通常の `.docx` / `.xlsx` / `.pptx` 等に書き出す。形式変換を伴うため、重要な Google ネイティブ文書の移動・改名・編集後は Drive 側を確認する。
