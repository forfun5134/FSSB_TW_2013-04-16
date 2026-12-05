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
bun test                    # 11 個測試：coder 向量 + 端對端
cd ../server && python3 test_client.py 127.0.0.1 10001
```

Python 的 `server/test_client.py` 可直接對 TS server 跑（同一協定）。

## 已知範圍

- 已實作：握手/加密、1003/1023/1013 認證、6008–6012 頻道/角色、3001/3005/3007
  房間、房內層 6018–6058（含**跨連線廣播**：換隊/準備）、道具頁 6063–6069、
  前置 6083–6089、技能商店 6103–6119、6205 模式選擇、遊戲層控制
  7101/7103/7107、AntiCp 6382/6385。
- 持久化：accounts / rooms / room_members / items / skills（SQLite，`--reset` 清空）。
- 尚未實作：遊戲層 7xxx 的實際遊戲邏輯（7052 結果、7063/7070 等僅文件）、
  LoginServer-only 的重複 GameID 檢查（8100–8105）與公告 5201、
  **Nexus UDP/P2P（32xxx）**、排行/俱乐部/好友信的商業邏輯。
  - 32xxx 的 payload 佈局已從 exe 反向整理在
    `docs/packet_semantics.md` §15（含 §15.1 解析端、§15.2 host/遊戲層組框），
    但**官方 Nexus 只有 `#define`、沒有 handler**，無法交叉驗證；
    因此本版刻意不送出 32100、也不解釋 32101，避免送出未驗證的封包。
  - 要啟用時最少需實作：32100→32101（`(序號, -1, 0)`）與
    32102/32108/32114 的否定回應（32103/32109/32115）。
- 房間/成員為單一 process 記憶體 + SQLite；廣播為同 process 內所有房間連線。
