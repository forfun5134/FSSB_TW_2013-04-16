# FreeStyle 街頭籃球 (TW 2013-04-16) — 封包協議參考

由 `FreeStyleU_DEVM.exe` (Hex-Rays 反編譯) 逆向，並以 JCE 官方 FSSB 原始碼
(`iurymds/FreeStyleBasketball`) 的 `FSGameCommon.h` / `PacketDef.h` 交叉核對。

- 封包 ID 總數: 407
- C->S: 158  S->C: 171  其他: 78

## 目錄

1. [協定總覽](protocol_overview.md) — 連線握手、封包框架、加密、分派器
2. [C->S 封包](packets_c2s.md) — 158 個
3. [S->C 封包](packets_s2c.md) — 171 個
4. [其他方向](packets_other.md) — 78 個
5. [遊戲層封包](game_layer.md) — 7001–7110、C2H/H2C 主機權威封包
6. [登入/大廳/房間流程](login_flow.md) — 封包時序與版本差異
7. [大廳/房間層協定](lobby_room.md) — 3001–3012、6007–6012、6038–6039 逐欄剖析與 exe 分派器
8. [房內層協定](room_layer.md) — 6015–6070 房內封包、6017/6030 版面差異、時序與模擬器實作

## 產生方式

```
python3 tools/extract_structs2.py   # 官方 source -> tools/structs2.json
python3 tools/build_master.py       # 交鋒比對 -> tools/master_table.json
python3 tools/gen_docs.py           # 產生本目錄 md
python3 tools/parse_game_dispatch.py # 0xA28430 -> tools/game_dispatch.json
python3 tools/gen_game_doc.py       # 產生 game_layer.md
```

## 主要工具

- `tools/parse_packets.py` — 切分 59,141 個函式、統計封包活動
- `tools/extract_all.py` / `tools/augment_dec.py` — 分派器 case→handler
- `tools/build_master.py` — 官方↔反編譯 ID/handler 主表
- `tools/extract_structs2.py` — handler 的 payload 讀寫序列與型別
- `tools/parse_game_dispatch.py` — 遊戲層 0xA28430 分派器 ID→handler
