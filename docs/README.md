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

## 產生方式

```
python3 tools/extract_structs2.py   # 官方 source -> tools/structs2.json
python3 tools/build_master.py       # 交鋒比對 -> tools/master_table.json
python3 tools/gen_docs.py           # 產生本目錄 md
```

## 主要工具

- `tools/parse_packets.py` — 切分 59,141 個函式、統計封包活動
- `tools/extract_all.py` / `tools/augment_dec.py` — 分派器 case→handler
- `tools/build_master.py` — 官方↔反編譯 ID/handler 主表
- `tools/extract_structs2.py` — handler 的 payload 讀寫序列與型別
