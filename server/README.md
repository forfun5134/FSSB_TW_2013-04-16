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

測試客戶端已驗證：握手（10→11→12）、加密 C→S 封包解碼、S→C 回應加密，
往返正確。目前覆蓋（全部通过 `test_client.py` 實測）：

- `1003 C2S_REQ_USERCERT` → `1004 S2C_USERCERT_RESULT`（`iErrorCode=0`）
- `1023` → `1024`、`1013` → `1014`
- `6008 C2S_FS_GAMESVR_LIST_REQ` → `6007 S2C_FS_GAMESVR_LIST_RES`（exe 78-byte entry）
- `6010 C2S_FS_GAMESVR_SELECT_REQ` → `6009 S2C_FS_GAMESVR_SELECT_RES`
- `6012 C2S_FS_AVATAR_SELECT_REQ` → `6011 S2C_FS_AVATAR_SELECT_RES`
- `3001 C2S_REQ_ROOMLIST` → `3002 S2C_ROOM_INFO`（OP0 / OP1… / OP4）
- `3005 C2S_REQ_CREATE_ROOM` → `3006 S2C_CREATE_ROOM_RESULT`（建立後會實際開房）
- `3007 C2S_REQ_JOIN_ROOM` → `3008 S2C_JOIN_ROOM_RESULT`
- `6038 C2S_USER_INFO_REQ` → `6039 S2C_USER_INFO_RES`
- 房內層（見 `docs/room_layer.md`）：
  - `6018` → `6017`（OP0 / OP1… / OP4，exe 142-byte user record）
  - `6020` → `6017`、`6022` → `6023`、`6032` → `6033`
  - `6034` → `4010` + `6041`、`6040` → `6041`、`6044` → `6045`
  - `6046` → `6047`、`6048` → `6049`、`6053` → `6054`
  - `6055` → `6056`、`6058` → `6059` + `6060`
  - `6024` → `6025`、`6031` → `6030`、`6028` → `6029`（stub）
  - 道具頁：`6063` → `6064`、`6065` → `6066`、`6067` → `6068`、`6069` → `6070`（空清單）
  - 前置流程：`6083` → `6083`、`6084` → `6083`、`6089` → `6087` + `6090`、`6085` → `6086`
  - 技能商店：`6103` → `6104`、`6105` → `6106`、`6107` → `6108`、
    `6113` → `6114`、`6115` → `6116`、`6117` → `6118`、`6119` → `6120`（清單類為空 payload stub）
  - AntiCp：`6382` → `6383`（`dwRet=0`）、`6385` → `6386`（空）

房間為 process 內全域狀態（`ROOMS`），所以不同連線之間會看到彼此開的房。
`(註：6023/6027/6029/6036/6037/6049/6050/6056/6059/6060 在 exe 中沒有
client handler，詳見 docs/room_layer.md §5。)`

## 遊戲層

遊戲進行期的 S2C/C2S（7001–7110）由主程式 `sub_A28430`（0xA28430）分派，
不由 `sub_A4BE60`/`sub_A60CD0` 處理；C2H/H2C 主機權威封包由
`CLogicLayer_Game::sub_A25300`（0xA25300）處理。完整 ID→handler 表與
payload 欄位見 `docs/game_layer.md`（`7019/7071/7073/7075/7112` 屬 TW 版特有 ID）。

## 協定重點

- 框架：8-byte header（`+4`=id、`+6`=len）+ payload。
- 握手：封包 10（C→S 明文）→ 11（S→C 明文，帶 skey/ckey）→ 12（C→S 明文）。
- 加密：送方向用 `c*_key`、收方向用 `s*_key`（與官方用戶端相反）。
- `s1 = 1942215`（非官方的 1823489），但 `GenKey` 的 `key` 未被使用，故不影響互通。

## 待辦

- [x] 握手 / 加密 / 1003→1004、6038→6039 協議級 stub
- [x] channel 選擇（6008/6007/6010/6009）與大廳（3001/3002/3005/3006/3007/3008）流程
      （payload 依 exe 版layout，見 `docs/lobby_room.md`）
- [x] 房內層 6015–6070（6017/6023/6025/6030/6033/6041/6045/6047/6049/6054/6056/6059/6060）
      （payload 依 exe 版 layout，見 `docs/room_layer.md`）
- [x] 房內前置流程 6083–6090、道具頁 6061–6070、技能商店 6101–6124
- [ ] 遊戲層 7001–7110 handler（分派表已剖析，見 `docs/game_layer.md`）
- [ ] 接力（relay）/ P2P（9001–9013）
- [ ] 資料庫（帳號、角色、道具、俱樂部）
