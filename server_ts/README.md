# FSSB TW server — TypeScript + Bun + SQLite

以 **TypeScript 7.1 + Bun 1.4.5 + SQLite** 重寫的 FreeStyle Street Basketball
（TW 2013-04-16）伺服器。與 Python 原型 `server/emulator.py` 協議完全一致，
wire format 由 `test/coder.test.ts` 對 Python 向量逐字节驗證。

```
server_ts/
├── package.json          # bun scripts: start / typecheck / test
├── tsconfig.json         # TypeScript 7.1 (rc), strict, noEmit
├── src/
│   ├── coder.ts          # 握手密鑰衍生 + C→S / S→C 加解密（移植自 coder.py）
│   ├── protocol.ts       # 8-byte header、Writer/Reader、協定常數
│   ├── ids.ts            # 707 個封包 ID 表（tools/gen_ts_ids.py 產生）
│   ├── world.ts          # 頻道/房間/道具/技能 + SQLite 持久化
│   ├── conn.ts           # 每連線狀態、握手、封包分派
│   ├── handlers.ts       # 各 ID 的 payload 組拆（對應 docs/room_layer.md）
│   ├── ranking.ts        # 61xx 排行榜版面（exe consumer 為準）
│   ├── club.ts           # 64xx 俱樂部版面 + CheckID（無俱樂部 DB，清單恆空）
│   ├── game.ts           # 對局狀態機、每人記錄、6025/6030/7052/7013 建構器
│   ├── listen.ts         # TCP listener（server 與測試共用）
│   └── server.ts         # 進入點（--port/--bind/--db/--reset）
└── test/
    ├── vectors.json      # Python coder 產生的一致性向量
    ├── coder.test.ts     # 加解密與 Python 逐字节比對
    └── integration.test.ts  # 登入→頻道→大廳→房間 端對端
```

## 需求

- Bun **1.4.5**（`npm i -g bun@1.4.5`）
- TypeScript **7.1**（`typescript@7.1.1-rc`，dev dependency）

## 執行

```bash
cd server_ts
npm install                 # 或 bun install
bun run src/server.ts --port 10001 --bind 0.0.0.0
# 測試用干净資料庫：
bun run src/server.ts --port 10001 --reset
```

`--reset` 會清空 accounts / rooms / room_members / items / skills。
資料庫預設 `data/fssb.db`（可用 `--db` 改，`:memory:` 為臨時）。

## 驗證

```bash
bun test                    # 29 個測試：coder 向量 + 端對端（含整場對局、63xx 社交、排行榜、64xx 俱樂部）
cd ../server && python3 test_client.py 127.0.0.1 10001
```

Python 的 `server/test_client.py` 可直接對 TS server 跑（同一協定）。

## 已知範圍

- 已實作：握手/加密、1003/1023/1013 認證、6008–6012 頻道/角色、3001/3005/3007
  房間、房內層 6018–6058（含**跨連線廣播**：換隊/準備/換位）、道具頁 6063–6069、
  前置 6083–6089（6087 `iEnable` 在建房/進房後送，6089 在沒有俱樂部球衣時不回包）、
  技能商店 6103–6119、6205 模式選擇、遊戲層控制
  7101/7103/7107、AntiCp 6382/6385。
- 道具/技能的 S2C 版面以 **exe 端 consumer**為準（6066/6068/6070 皆為
  variable-length）；三端不一致處整理在 `docs/gaps.md` §10。
- **俱樂部（64xx）**：模擬器沒有俱樂部資料庫，狀態等同「新開的伺服器」——每個帳號
  `GetClubSN() == 0`、`CClubManager` 空。這狀態下 6411/6413（進出俱樂部頁，回 `int
  iCode = 0`）、6440/6442（清單，回空頁 + 搜尋字回音）、6450（建立，`CheckID` 失敗回
  **2**、點數 0 < 10000 回 **3**）真的有回包；其餘 18 個請求在官方就是組包前 `return`
  或 `FindClub` 失敗，所以**靜默**（不送假的好結果）。版面見 `docs/packets_s2c.md`
  §6441/6443/6451，分歧與依據見 `docs/gaps.md` §10.11。
- 6055 換位依官方語意：只有隊長（`IsTeamChief`）能改，成功後**廣播** 6056 給全房。
- 6085 不回 6086（需要跨場連勝 ≥ 5 才會觸發，模擬器沒有該狀態）。
- **開局握手**（`docs/room_layer.md` §6.1）：`6022 → 6083 → 6084 → 6030 →
  6031 → 6025 → 6024`，狀態機 `wait → netcheck → load → game → game_end → wait`
  （`src/game.ts`）。6030 的記錄是 exe 版 113 B 版面；6025 的 `iNetworkOption`
  送 server 的 `GetNetWorkType()`（0 = TCP）。
- **遊戲層（7xxx）**：6028 得分（只認 2/3 分寫入個人 POINT2/POINT3）、7014 出手、
  7028/7030/7032/7034 個人記錄、7003 延長賽、7067 剩餘時間、7303→7304 載入進度；
  7051 中場（sMode 0）/最終（sMode 1）→ 7052，7052 半場只放自己的記錄、
  全場才兩隊全員、尾段 EXP/POG 為 0（缺官方設定表）；7012/7064 收尾 →
  per-team 7013；7065 → 7063 廣播。
- 持久化：accounts / rooms / room_members / items / skills（SQLite，`--reset` 清空）。
- 尚未實作：observer 路徑的 7052/7070、EXP/skill point 實值、球場內物理
  （client 端權威，host 中繼）、LoginServer-only 的重複 GameID 檢查（8100–8105）、
  **Nexus UDP/P2P（32xxx）**、排行榜的**實際名次**（無對局記錄表 → 清單全空）、
  團隊（8001–8041）的商業邏輯、以及好友/信件的**持久化**
  （63xx 目前只存在 process 記憶體，重開 server 就清空；官方存在 ODBC/CenterServer）。
  - 32xxx 的 payload 佈局已從 exe 反向整理在
    `docs/packet_semantics.md` §15（含 §15.1 解析端、§15.2 host/遊戲層組框），
    但**官方 Nexus 只有 `#define`、沒有 handler**，無法交叉驗證；
    因此本版刻意不送出 32100、也不解釋 32101，避免送出未驗證的封包。
  - 要啟用時最少需實作：32100→32101（`(序號, -1, 0)`）與
    32102/32108/32114 的否定回應（32103/32109/32115）。
- 房間/成員為單一 process 記憶體 + SQLite；廣播為同 process 內所有房間連線。
