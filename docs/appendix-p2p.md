# 附錄 C：P2P 遊戲封包總表（由 `tools/re/gen_docs_tables.py` 自動產生）

> 來源：`tools/re/p2p_layouts.json`（159 個 `(dir,pid)` handler 綁定：72 C2H + 87 H2C，0 未解析區間）。
> 下表結構為 `CPacketDecomposer` 的 **payload 部分**（不含 5-byte `{u8 checksum, u16 id, u16 len}` 標頭，也不含 RakNet/ENet 的 `0xD1` 前綴）。
> 前綴 `?` 代表該欄位只在特定條件分支讀取；`*loop<N>` 代表迴圈重複；`-` 代表 0-byte payload（無 decomposer 讀取）。
> 所有 P2P 發送皆為 **reliable**（RakNet `RELIABLE_ORDERED` ch0 / ENet `ENET_PACKET_FLAG_RELIABLE` ch0；objdump 驗證 `sub_A1A8D0`/`sub_A57890` 忽略可靠性參數並硬編碼 `push 1`）。

- 唯一 P2P PID 數：**111**（sender↔handler exact=81、mismatch=1、no_counterpart=29；host-relay↔H2C verified=49、mismatch=0；6501 的靜態 sender discrepancy 未定案，見 [05-p2p-game-protocol.md](05-p2p-game-protocol.md)）

| PID | 方向 | Handler（VA / `.c` 行） | Payload 結構 | 靜態長度 | 交叉驗證 | 字串 / Lua 事件 | 語義註解 | 信心度 |
|---:|---|---|---|---:|---|---|---|---|
| `0` | SendOnly |  |  | 0 | 無對照端 |  |  | 結構已抽出 |
| `1000` | C2H | `0x00A4E430` (L759619) | `w32[4] w32[4] f32[4] f32[4] f32[4]` | 20 | send↔recv 一致 |  | C2H_CHARACTER_MOVE：{u32 charID, u32 flag(持球), f32 x, y, z}（20B） | 已驗證 |
| `1001` | C2H/H2C | `0x00A1B370` (L738028)<br>`0x00549600` (L170669)<br>（共 4） | `u8[1] u8[1] u8[1] ?f32[4] ?f32[4] ?f32[4]`<br>（另有 sink 不讀取） | 15 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1003` | C2H/H2C | `0x00A245B0` (L742145)<br>`0x00A17310` (L736251)<br>（共 3） | `?u8[1] ?u8[1] ?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?u8[1]`<br>（另有 sink 不讀取） | 38 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1004` | C2H/H2C | `0x00A24A60` (L742282)<br>`0x00A4F3E0` (L759975) | `?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4]` | 11 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1007` | C2H/H2C | `0x00A1C150` (L738400)<br>`0x00A4F950` (L760105) | `?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4] ?f32[4] ?w32[4] ?u8[1] ?u8[1] ?u8[1] ?u8[1] ?u8[1]` | 24 | send↔recv 一致<br>relay↔H2C 一致 |  | SendPacket_Shoot 投籃動作（A1BDA0 建立 1007） | 已驗證 |
| `1008` | C2H/H2C | `0x00A1D820` (L739041)<br>`0x00A17310` (L736251)<br>（共 3） | `?u8[1] ?u8[1] ?u8[1] ?u8[1] ?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?u8[1]`<br>（另有 sink 不讀取） | 40 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1009` | C2H/H2C | `0x00A24DB0` (L742375)<br>`0x00A17310` (L736251)<br>（共 3） | `?u8[1] ?u8[1] ?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4]`<br>（另有 sink 不讀取） | 13 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1011` | C2H/H2C | `0x00A1E4E0` (L739423)<br>`0x00A17310` (L736251)<br>（共 3） | `?u8[1] ?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4]`<br>（另有 sink 不讀取） | 24 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1012` | C2H/H2C | `0x00A20270` (L740237)<br>`0x00A52810` (L761110) | `?u8[1] ?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4] ?u8[1]` | 13 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1013` | C2H/H2C | `0x00A1B970` (L738201)<br>`0x00A17310` (L736251)<br>（共 4） | `?u8[1] ?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4]`<br>（另有 sink 不讀取） | 12 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1015` | C2H/H2C | `0x00A25100` (L742465)<br>`0x00A57590` (L762910) | `?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4]` | 11 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1016` | C2H/H2C | `0x00A1F000` (L739728)<br>`0x00549600` (L170669)<br>（共 4） | `?u8[1] ?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4] ?f32[4] ?w32[4] ?u8[1] ?u8[1]`<br>（另有 sink 不讀取） | 22 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1017` | C2H/H2C | `0x00A1EA60` (L739567)<br>`0x00A17310` (L736251)<br>（共 3） | `?u8[1] ?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?u8[1]`<br>（另有 sink 不讀取） | 37 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1018` | C2H/H2C | `0x00A1FA00` (L739996)<br>`0x00A51AC0` (L760854) | `?u8[1] ?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4]` | 40 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1019` | C2H/H2C | `0x00A1FEE0` (L740137)<br>`0x00A52CC0` (L761208) | `?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4] ?u8[1] ?u8[1]` | 13 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1020` | C2H/H2C | `0x00A20610` (L740341)<br>`0x00A17310` (L736251)<br>（共 3） | `?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4] ?f32[4] ?u8[1]`<br>（另有 sink 不讀取） | 16 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1021` | C2H/H2C | `0x00A20AF0` (L740481)<br>`0x00A556D0` (L762235) | `u8[1] u8[1] u8[1] u8[1] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4]` | 24 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1022` | C2H/H2C | `0x00A20EE0` (L740594)<br>`0x00A53220` (L761333) | `?u8[1] ?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4] ?f32[4]` | 16 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1023` | C2H/H2C | `0x00A21270` (L740698)<br>`0x00A534A0` (L761395) | `?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4] ?f32[4]` | 15 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1024` | C2H/H2C | `0x00A215E0` (L740798)<br>`0x00A536E0` (L761452) | `?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4] ?f32[4]` | 15 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1025` | C2H/H2C | `0x00A21CB0` (L740998)<br>`0x00A53B60` (L761566) | `?u8[1] ?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4]` | 12 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1026` | C2H/H2C | `0x00A22300` (L741182)<br>`0x00A54090` (L761692) | `?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4] ?f32[4]` | 15 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1027` | C2H/H2C | `0x00A22860` (L741342)<br>`0x00A542D0` (L761749) | `?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4] ?f32[4] ?f32[4]` | 19 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1028` | C2H/H2C | `0x00A1B640` (L738111)<br>`0x00A4E9A0` (L759749) | `?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4]` | 11 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1029` | H2C | `0x00A1D3A0` (L738934) | `w32[4] w32[4] w32[4] f32[4] f32[4] f32[4]` | 24 | send↔recv 一致 |  |  | 結構已交叉驗證 |
| `1030` | H2C | `0x00A1C4F0` (L738519) | `w32[4] w32[4] f32[4] f32[4] f32[4] f32[4] f32[4] f32[4]` | 32 | send↔recv 一致 |  |  | 結構已交叉驗證 |
| `1031` | C2H/H2C | `0x00A23BE0` (L741871)<br>`0x00549600` (L170669)<br>（共 3） | `?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4] ?u8[1] ?u8[1] ?w32[4] ?w32[4]`<br>（另有 sink 不讀取） | 21 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1032` | C2H/H2C | `0x00A23EA0` (L741959)<br>`0x005499F0` (L170767)<br>（共 3） | `u8[1] u8[1]`<br>（另有 sink 不讀取） | 2 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1033` | C2H/H2C | `0x00A240E0` (L742017)<br>`0x00541DC0` (L166743)<br>（共 3） | `?u8[1] ?f32[4] ?f32[4] ?f32[4]`<br>（另有 sink 不讀取） | 13 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1034` | C2H/H2C | `0x00A1C7D0` (L738591)<br>`0x0051FB60` (L151353)<br>（共 3） | `?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4] ?f32[4] ?u8[1]`<br>（另有 sink 不讀取） | 16 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1035` | C2H/H2C | `0x00A1AFB0` (L737926)<br>`0x0051FA70` (L151334)<br>（共 3） | `u8[1] u8[1]`<br>（另有 sink 不讀取） | 2 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1036` | SendOnly |  |  | 0 | 無對照端 |  |  | 結構已抽出 |
| `1037` | SendOnly |  |  | 0 | 無對照端 |  |  | 結構已抽出 |
| `1038` | C2H/H2C | `0x00A1D1A0` (L738877)<br>`0x00A4CB90` (L759054) | `u8[1] u8[1] u8[1] f32[4] f32[4] f32[4]` | 15 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1039` | C2H/H2C | `0x00A22560` (L741260)<br>`0x00A4C790` (L758949) | `u8[1] u8[1] u8[1] f32[4] f32[4] f32[4]` | 15 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1040` | C2H/H2C | `0x00A21950` (L740900)<br>`0x00A53920` (L761509) | `?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4] ?f32[4]` | 15 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1041` | C2H/H2C | `0x00A1BCA0` (L738285)<br>`0x00549600` (L170669)<br>（共 3） | `?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4]`<br>（另有 sink 不讀取） | 11 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1042` | C2H/H2C | `0x00A1DD10` (L739197)<br>`0x00A1E0C0` (L739310)<br>（共 4） | `?u8[1] ?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4] ?f32[4]`<br>（另有 sink 不讀取） | 16 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1043` | C2H/H2C | `0x00A21FA0` (L741086)<br>`0x00A53E50` (L761636) | `?u8[1] ?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4]` | 12 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1044` | C2H/H2C | `0x00A1E0C0` (L739310)<br>`0x00549600` (L170669)<br>（共 3） | `?u8[1] ?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4] ?f32[4]`<br>（另有 sink 不讀取） | 16 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1045` | C2H/H2C | `0x00A1DE50` (L739240)<br>`0x00549CA0` (L170824)<br>（共 12） | `u8[1] u8[1]`<br>（另有 sink 不讀取） | 2 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1046` | C2H/H2C | `0x00A38F80` (L750298)<br>`0x00A54900` (L761897) | `u8[1] u8[1]` | 2 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1047` | C2H/H2C | `0x00A41090` (L754042)<br>`0x00A59970` (L763886) | `u8[1] u8[1]` | 2 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1060` | C2H/H2C | `0x00A1D010` (L738828)<br>`0x0047DAC0` (L82245)<br>（共 4） | `u8[1] u8[1] u8[1] f32[4]`<br>（另有 sink 不讀取） | 7 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1101` | C2H/H2C | `0x00A30320` (L746895)<br>`0x0097EB90` (L663746)<br>（共 3） | `w32[4] w32[4] w32[4] bytes[dyn(Size)] w32[4] w32[4] w32[4] f32[4] w32[4] ?w32[4] ?f32[4] ?f32[4] ?f32[4]` | 可變/條件 | send↔recv 一致<br>relay↔H2C 一致 | LogicLayer_Game.cpp<br>LogicLayer_GamePlayGround.cpp | ProcessPacket_UserLogin（P2P 房間玩家登入/資料同步） | 已驗證 |
| `1102` | C2H/H2C | `0x00A30B50` (L747101)<br>`0x00A4E2A0` (L759587) | `w32[4]` | 4 | send↔recv 一致<br>relay↔H2C 一致 |  | ProcessPacket_UserLogout（u32 charID） | 已驗證 |
| `1103` | C2H/H2C | `0x00A30BF0` (L747119)<br>`0x0097F360` (L663946)<br>（共 3） | `w32[4]` | 4 | send↔recv 一致<br>relay↔H2C 一致 | LogicLayer_Game.cpp<br>LogicLayer_GamePlayGround.cpp | ProcessPacket_UserRequest（u32 req） | 已驗證 |
| `1200` | C2H | `0x00A572F0` (L762841) | `?w32[4] ?w32[4] ?w32[4] ?w32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4]` | 40 | 無對照端 |  |  | 結構已抽出 |
| `1230` | C2H | `0x00A4CEE0` (L759130) | `u8[1]` | 1 | send↔recv 一致 |  |  | 結構已交叉驗證 |
| `1231` | H2C | `0x00A39030` (L750330) | `u8[1]` | 1 | send↔recv 一致 |  |  | 結構已交叉驗證 |
| `1240` | C2H | `0x00A4D080` (L759168) | `u8[1] u8[1] u8[1]` | 3 | send↔recv 一致 |  |  | 結構已交叉驗證 |
| `1241` | H2C | `0x00A394C0` (L750432) | `u8[1] u8[1] u8[1]` | 3 | send↔recv 一致 |  |  | 結構已交叉驗證 |
| `1242` | C2H/H2C | `0x00A1F390` (L739844)<br>`0x0050CE50` (L143065)<br>（共 3） | `?u8[1] ?u8[1] ?u8[1] ?f32[4] ?f32[4] ?w32[4] ?u8[1] ?u8[1]`<br>（另有 sink 不讀取） | 17 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `1243` | C2H | `0x00A4D450` (L759259) | `u8[1] u8[1] u8[1]` | 3 | send↔recv 一致 |  |  | 結構已交叉驗證 |
| `1244` | C2H | `0x00A4C900` (L758984) | `u8[1] u8[1]` | 2 | send↔recv 一致 |  |  | 結構已交叉驗證 |
| `1245` | C2H | `0x00A4CA70` (L759017) | `-` | 0 | 無對照端 |  |  | 結構已抽出 |
| `1300` | C2H/H2C | `0x00A1CBE0` (L738690)<br>`0x00989B00` (L668208)<br>（共 3） | `u8[1] ?u8[1] ?u8[1]*loop<until_break> ?u8[1]*loop<until_break>` | 可變/條件 | send↔recv 一致<br>relay↔H2C 一致 |  | 候選權重／pair list（業務用途僅推定；結構 `{u8 field0, u8 count, count×{u8, u8}}`，相應讀取分支為 2+2*count B；A4D770 的 count-bounded read loop 與 iterator write loop 均被解析，並與 H2C 對應分支 layout 對上；未做 runtime capture） | 結構已交叉驗證 |
| `1301` | C2H | `0x00A487C0` (L757410) | `u8[1]` | 1 | send↔recv 一致 |  |  | 結構已交叉驗證 |
| `1304` | C2H | `0x00A4CFA0` (L759147) | `u8[1] u8[1]` | 2 | send↔recv 一致 |  |  | 結構已交叉驗證 |
| `1305` | H2C | `0x00A391E0` (L750366) | `u8[1] u8[1]` | 2 | send↔recv 一致 |  |  | 結構已交叉驗證 |
| `5011` | H2C | `0x00A38620` (L750013) | `-` | 0 | 無對照端 | call_relax | Lua call_relax（罰球/放鬆動作事件） | 已驗證 |
| `5013` | H2C | `0x00A38700` (L750076) | `-` | 0 | 無對照端 |  |  | 結構已抽出 |
| `5014` | C2H | `0x00A58DE0` (L763561) | `-` | 0 | 無對照端 |  |  | 結構已抽出 |
| `5015` | C2H | `0x00A58E00` (L763568) | `-` | 0 | 無對照端 |  |  | 結構已抽出 |
| `6500` | H2C | `0x00A25270` (L742512)<br>`0x00A089D0` (L729447)<br>（共 3） | `w32[4] w32[4] f32[4] f32[4] f32[4] f32[4] f32[4] f32[4] f32[4]`<br>（另有 sink 不讀取） | 36 | send↔recv 一致 |  | S2C_MOVE_DATA 移動同步（對照 VSLobby 同名錯誤字串） | 部分 |
| `6501` | H2C | `0x00A25200` (L742500)<br>`0x00549600` (L170669) | `w32[4] w32[4] f32[4] f32[4] f32[4] u8[1] u8[1]`<br>（另有 sink 不讀取） | 22 | **send↔recv 差異** |  | H2C reader A25200 讀取 {u32 id, u32 flag, f32 x,y,z, u8 a, u8 b}（22B）；目前唯一抽出的 P2P sender candidate A4BB00 寫入 {u32 id, u32 flag, f32 x,y,z, u32 a, u8 b}（25B），其 runtime 可達性及 P2P sender direction/role 均未證。A4BB00 只有 direct caller A4B600；A4B600 無 direct caller，完整 raw-backed PE sections 的 VA/RVA scan 未命中指標，抽出的 RTTI vtables 亦無 entry，故是強靜態 orphan 候選，非已證 runtime dead code。6501 的有效線上 sender／layout 留待 runtime 證據 | 推定／待驗證 |
| `6600` | H2C | `0x00A31CB0` (L747506) | `w32[4] w32[4] w32[4] w32[4]` | 16 | send↔recv 一致 |  | 比賽時間/節次狀態（4×u32；呼叫 Game.v[9] +36） | 部分 |
| `6601` | H2C | `0x00A32A90` (L747861)<br>`0x0097FB00` (L664156)<br>（共 3） | `?w32[4] ?w32[4] ?w32[4] ?w32[4]*loop<Src> ?w32[4]*loop<Src> ?w32[4]*loop<Src> ?w32[4]*loop<Src> ?w32[4]*loop<Src>` | 可變/條件 | send↔recv 一致 |  | 比賽結束/延長賽與結算（呼叫 v[9] overtime / v[10] endgame -> call_endgame/call_overtime） | 已驗證 |
| `6602` | H2C | `0x00A35060` (L748487)<br>`0x00981250` (L664585)<br>（共 3） | `?w32[4] ?w32[4] ?w32[4] ?f32[4]`<br>`w32[4] w32[4] w32[4] f32[4]` | 16 | send↔recv 一致 | call_event_xmas<br>call_start | 開賽/跳球/節慶事件（call_start, call_event_xmas, call_straight_victory） | 已驗證 |
| `6603` | H2C | `0x00A35800` (L748706)<br>`0x0099FB30` (L676246) | `?u8[1] ?u8[1] ?u8[1] ?u8[1] ?u8[1] ?u8[1] ?u8[1] ?u8[1]`<br>`u8[1] u8[1] u8[1] u8[1] u8[1] u8[1] u8[1] u8[1]` | 8 | send↔recv 一致 |  |  | 結構已交叉驗證 |
| `6604` | H2C | `0x009A2840` (L677271)<br>`0x00A35DF0` (L748849) | `w32[4] w32[4] w32[4]`<br>`?w32[4]` | 4, 12 | send↔recv 一致 |  |  | 結構已交叉驗證 |
| `6605` | H2C | `0x00A361A0` (L748952)<br>`0x009A28F0` (L677297) | `?w32[4]`<br>`w32[4]` | 4 | send↔recv 一致 |  |  | 結構已交叉驗證 |
| `6606` | H2C | `0x00A368B0` (L749153)<br>`0x009A2990` (L677317) | `-` | 0 | 無對照端 | call_violation | 一般違例（call_violation） | 已驗證 |
| `6607` | H2C | `0x00A37120` (L749490)<br>`0x0099FDD0` (L676304) | `w32[4]`<br>（另有 sink 不讀取） | 4 | send↔recv 一致 |  |  | 結構已交叉驗證 |
| `6608` | H2C | `0x00A371B0` (L749507) | `-` | 0 | 無對照端 |  |  | 結構已抽出 |
| `6609` | H2C | `0x00A37510` (L749563) | `-` | 0 | 無對照端 |  |  | 結構已抽出 |
| `6610` | H2C | `0x00A360C0` (L748927) | `w32[4]` | 4 | send↔recv 一致 |  |  | 結構已交叉驗證 |
| `6611` | H2C | `0x00A34AC0` (L748361) | `w32[4]` | 4 | send↔recv 一致 |  | 比賽時間/狀態（u32；呼叫 Game.v[9] +36） | 部分 |
| `6612` | C2H/H2C | `0x00A363B0` (L749023)<br>`0x00A48700` (L757387) | `-` | 0 | 無對照端 |  |  | 結構已抽出 |
| `6613` | C2H | `0x00A487A0` (L757404) | `-` | 0 | 無對照端 |  |  | 結構已抽出 |
| `6614` | H2C | `0x00A36C90` (L749304) | `-` | 0 | 無對照端 | call_violation_8sec | 8 秒違例（call_violation_8sec） | 已驗證 |
| `6615` | H2C | `0x00A36AB0` (L749242) | `-` | 0 | 無對照端 | call_violation_5sec | 5 秒違例（call_violation_5sec） | 已驗證 |
| `6616` | H2C | `0x00A36680` (L749081) | `w32[4] w32[4]` | 8 | 無對照端 |  |  | 結構已抽出 |
| `6617` | H2C | `0x00A36280` (L748988) | `w32[4] w32[4]` | 8 | send↔recv 一致 |  |  | 結構已交叉驗證 |
| `6618` | H2C | `0x00A36E80` (L749368) | `-` | 0 | 無對照端 | call_violation_backcourt | 回場違例（call_violation_backcourt） | 已驗證 |
| `6619` | C2H/H2C | `0x00A31C90` (L747498)<br>`0x00A485D0` (L757349) | `w32[4]` | 4 | send↔recv 一致 |  |  | 結構已交叉驗證 |
| `6620` | C2H/H2C | `0x00981F00` (L664931)<br>`0x00A57FF0` (L763207) | `w32[4]` | 4 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `6621` | C2H/H2C | `0x00981850` (L664759)<br>`0x00A58460` (L763310) | `w32[4]*loop<6> w32[4]*loop<6> w32[4]*loop<6> w32[4]*loop<6> w32[4]*loop<6> w32[4]*loop<6> w32[4]*loop<6> w32[4]*loop<6> w32[4]*loop<6> w32[4]*loop<6> w32[4]*loop<6> w32[4]*loop<6>` | 288 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `6622` | C2H/H2C | `0x009817C0` (L664738)<br>`0x00A58580` (L763339) | `w32[4] w32[4]` | 8 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `6623` | SendOnly |  |  | 0 | 無對照端 |  |  | 結構已抽出 |
| `6625` | C2H/H2C | `0x00A36570` (L749059)<br>`0x00A48660` (L757370) | `-` | 0 | 無對照端 |  |  | 結構已抽出 |
| `6627` | C2H | `0x00A4CAA0` (L759029) | `-` | 0 | 無對照端 |  |  | 結構已抽出 |
| `6628` | C2H | `0x00A4CAD0` (L759038) | `-` | 0 | 無對照端 |  |  | 結構已抽出 |
| `6629` | H2C | `0x00A364C0` (L749045) | `-` | 0 | 無對照端 |  |  | 結構已抽出 |
| `6630` | H2C | `0x00A36F70` (L749432) | `-` | 0 | 無對照端 | call_violation_3sec | 3 秒違例（call_violation_3sec） | 已驗證 |
| `6631` | H2C | `0x00A367C0` (L749118) | `?w32[4]` | 4 | send↔recv 一致 |  |  | 結構已交叉驗證 |
| `6632` | C2H/H2C | `0x00981F70` (L664944)<br>`0x00A58360` (L763287) | `w32[4]` | 4 | send↔recv 一致<br>relay↔H2C 一致 |  |  | 結構已交叉驗證 |
| `6633` | C2H/H2C | `0x00932D70` (L627715)<br>`0x00A580D0` (L763227) | `-` | 0 | send↔recv 一致 |  | 比賽狀態切換（呼叫 Game.v[9] +36） | 部分 |
| `6640` | H2C | `0x00A37200` (L749517) | `-` | 0 | 無對照端 |  |  | 結構已抽出 |
| `6660` | C2H | `0x00A4C9B0` (L759001) | `-` | 0 | 無對照端 |  |  | 結構已抽出 |
| `6661` | H2C | `0x00A29E20` (L744210) | `-` | 0 | 無對照端 | T_MSG_GIVEUP_01<br>T_MSG_GIVEUP_02 | 投降/認輸（T_MSG_GIVEUP_01/02；呼叫 Game.v[9] +36） | 已驗證 |
| `6662` | SendOnly |  |  | 0 | 無對照端 |  |  | 結構已抽出 |
| `6702` | C2H | `0x00A481F0` (L757244) | `?u8[1] ?u8[1] ?u8[1] ?u8[1] ?w32[4]` | 8 | send↔recv 一致 |  | C2H 比分/時間/狀態校驗（"Home: %d, Away: %d", "Time Wrong", "State Wrong"） | 已驗證 |
| `6703` | C2H | `0x00A47FA0` (L757160) | `u8[1] u8[1]` | 2 | send↔recv 一致 |  | C2H 進球請求/阻攻（"Goal Reqest..!!" / "Goal Blocked..!!"） | 已驗證 |
| `6704` | C2H | `0x00A480B0` (L757203) | `u8[1] u8[1] u8[1]` | 3 | send↔recv 一致 |  | C2H Host 準備完成（"Host m_bIsGameReady is true"） | 已驗證 |
| `6705` | C2H | `0x00A48180` (L757224) | `u8[1]` | 1 | send↔recv 一致 |  | C2H 開賽前請求（"Game didn't started yet."） | 已驗證 |
| `6707` | H2C | `0x00A31A50` (L747448) | `w32[4] ?w32[4]*loop<until_break> ?w32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break> ?f32[4]*loop<until_break>` | 可變/條件 | 無對照端 |  |  | 結構已抽出 |
| `6708` | H2C | `0x00A3A220` (L750802) | `?w32[4] ?w32[4] ?u8[1] ?u8[1] ?w32[4] ?w32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?f32[4] ?w32[4] ?w32[4] ?w32[4] ?w32[4] ?w32[4]*loop<v50> ?f32[4]*loop<v50> ?f32[4]*loop<v50> ?f32[4]*loop<v50> ?f32[4]*loop<v50> ?f32[4]*loop<v50> ?f32[4]*loop<v50> ?w32[4]*loop<v50> ?w32[4]*loop<v50> ?w32[4]*loop<v50> ?w32[4]*loop<v50> ?f32[4]*loop<v50>` | 可變/條件 | send↔recv 一致 |  |  | 結構已交叉驗證 |
| `20005` | C2H/H2C | `0x00A27E80` (L743343)<br>`0x00A4CDC0` (L759108) | `w32[4] w32[4]` | 8 | send↔recv 一致<br>relay↔H2C 一致 |  | P2P Ping/RTT 請求（2×u32） | 部分 |
| `20006` | H2C | `0x00A27F70` (L743372) | `w32[4] w32[4] w32[4]` | 12 | send↔recv 一致 |  | P2P Ping/RTT 回覆（3×u32） | 部分 |