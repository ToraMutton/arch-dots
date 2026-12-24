# rigel-14 内蔵キーボードの監視

このディレクトリで `bash install.sh` を実行すると、スクリプトと systemd ユニットをコピーし、自動起動を有効にする。更新時も同じ手順を使う。テストは `python3 -B -m unittest` で実行する。

## 記録の確認

```sh
systemctl status keyboard-watch
journalctl -u keyboard-watch --since '1 week ago' -g 'suspect='
```

起動時の `Keyboard monitor ready` は入力デバイスを開いてフィルターを設定できたことを示す。
内蔵の Z X C V M , . Enter について、次の条件でキー名と理由を journal に記録する。
時刻は journal が付ける。同じキーの同じ理由は60秒につき1件まで。

- `held-5s` は押下またはリピートから5秒以上、解放を確認できなかった場合。意図的な長押しも含む。
- `4-presses-in-250ms` は250ミリ秒以内に4回の押下を検出した場合。通常の長押しリピートは回数に含めない。

通常の打鍵履歴はファイルに保存しない。判定用に各キー直近4回の押下時刻と押下状態をメモリに保持する。
イベントが一切届かない無反応や、アプリ内だけで起きる連続入力は検出できない。入力の抑止や設定変更は行わない。

## 停止と再開

```sh
sudo systemctl disable --now keyboard-watch.service
sudo systemctl enable --now keyboard-watch.service
```
