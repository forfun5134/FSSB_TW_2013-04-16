# FreeStyle TW — 伺服器模擬器（原型）

依據 `docs/protocol_overview.md` 逆向出的協定實作，可完成與
`FreeStyleU_DEVM.exe` 的連線握手、加解密與封包分派。

## 檔案

| 檔案 | 說明 |
|---|---|
| `coder.py` | 封包編解碼器（`sub_C73420`/`sub_C73480`/`sub_C78BA0`/`sub_C78740` 的伺服器端鏡像） |
| `emulator.py` | TCP 伺服器：握手 → 加密 → 收封包 → 分派（game logic 為 stub） |
| `test_client.py` | 模擬主程式握手行為的測試客戶端 |
| `dispatch.json` | 由 `tools/master_table.json` 產生的 ID→名稱/ handler 表 |

## 執行

```bash
python3 -u server/emulator.py --port 10001 --bind 0.0.0.0
python3 -u server/test_client.py 127.0.0.1 10001   # 另一個 terminal
```

測試客戶端已驗證：握手（10→11→12）、加密 C→S 封包（6038）解碼、
S→C 回應（6039）加密，往返正確。

## 協定重點

- 框架：8-byte header（`+4`=id、`+6`=len）+ payload。
- 握手：封包 10（C→S 明文）→ 11（S→C 明文，帶 skey/ckey）→ 12（C→S 明文）。
- 加密：送方向用 `c*_key`、收方向用 `s*_key`（與官方用戶端相反）。
- `s1 = 1942215`（非官方的 1823489），但 `GenKey` 的 `key` 未被使用，故不影響互通。

## 待辦

- [ ] 實作登入（1003/1013/1023 …）與 channel/room 流程
- [ ] 補齊 7001–7110 遊戲層封包（主程式由 `CLogicLayer_Game` 的 vtable 分派，
      不在 `sub_A4BE60`/`sub_A60CD0` 內）
- [ ] 接力（relay）/ P2P（9001–9013）
- [ ] 資料庫（帳號、角色、道具、俱樂部）
