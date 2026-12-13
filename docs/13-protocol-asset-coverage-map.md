# 全倉庫封包／客戶端資產逆向工程證據地圖

**盤點日期：2026-12-05。** 本章是 repo-wide coverage map 與後續調查索引，不宣稱所有 assets 已完成語義解析、所有 client
path 已證明可達，或所有 server contracts 已知。它把目前已有的封包、檔案清冊、IDA
source 與本地 server 結果放在同一張 evidence map，並列出尚未閉合的交叉驗證。

> **證據分層**：**S（static client）**＝PE／IDA C 中可見的 sender、reader、控制流或呼叫點；**A（archive
> snapshot）**＝本 checkout
> 的檔名、位移、雜湊、格式簽章與有限 metadata；**L（local server）**＝目前 Python Server 的程式及 loopback
> regression；**R（runtime／official）**＝真實 stock
> client、封包 capture、正式伺服器或可追溯的官方資料。S、A、L 彼此對得上仍不自動升格為 R。

## 1. 覆蓋地圖與既有章節

| 工作面 | 目前索引／主要產物 | 已有證據可支持的範圍 | 尚不能宣稱 |
|---|---|---|---|
| TCP frame、crypto 與 client transport | [01](01-tcp-transport.md)、[`tcp_codec.py`](../tools/re/tcp_codec.py) | S：frame/header、握手與靜態 codec 行為；L：Python codec regression | Stock client 實際執行順序、抓包確認、官服驗收上限 |
| Login／拓撲／Channel／Lobby | [02](02-login-and-topology.md)、[06](06-launch-channel-lobby.md) | S：已定位 sender／reader 與部分欄位；L：本地流程可 loopback | 虛擬呼叫、launcher runtime、stock-client 與官服回覆語義 |
| Room 與比賽 TCP／P2P | [03](03-p2p-transport.md)、[05](05-p2p-game-protocol.md)、[07](07-room.md) | S：transport、部分 send/read layouts、狀態路徑；L：已實作分支的本地 regression | 未 capture 的 runtime reachability、Host／NAT／Result 完整 stock-client 路徑 |
| 全量 packet census | [10](10-packet-audit-matrix.md)、[附錄 A](appendix-tcp-c2s.md)、[附錄 B](appendix-tcp-s2c.md)、[附錄 C](appendix-p2p.md) | 靜態 send-site、dispatcher／reader binding、symbolic length 與 P2P 對帳；各統計單位分開列出 | PID 鄰接、同名 ID、reader layout 或 local ACK 單獨證明 request/reply／server contract |
| 缺口、硬編碼與可封存證據 | [08](08-audit-gaps-and-hardcoding.md)、[09](09-open-items-and-evidence.md) | 現有 F/M/D/H issue 與 non-✅ blockers 有逐項索引 | 清冊完整不代表未知歸零；local policy 不代表 official policy |
| Lua provenance | [11](11-lua-build-lineage.md) | 71 個 `.lua`／32 個 `.lub` 的 hash、embedded source name、TODO marker 靜態對帳 | source／bytecode 等價、runtime reachability、recompile 結果 |
| PAK 資產 metadata 與 item selector | [附錄 D](appendix-client-asset-index.md)、[12](12-item-archive-selector-audit.md) | A：完整 scanner-scope metadata/signatures；S＋A：ItemShop/PakNum/BML 有限 join；§2 另有一組非 item reader/caller 切片 | PAK 全域 mount/search precedence、duplicate winner、所有非 item asset 語義 |
| 本章新增的 crosswalk | [§2 reader/caller 切片](#2-checkout-與-pak-snapshot-的確切邊界)、[CGameFactory table readers](#4-cgamefactory-資料表載入呼叫點與路徑大小寫差異)、[文字資產盤點](#5-全部-27-個-txt-entry-的編碼與分布) | S＋A：15 個靜態 table-reader call sites；另抽樣映射 sound/camera/animation/script/UI 等 archive families 的 source calls 與本地候選 | 不透過靜態字串／manifest 對帳推論 stock runtime 是否成功載入 |

### Packet census 的分母不可混用

- TCP C2S inventory 有 **414 個數字 PID key**、**950 筆 numeric-key＋4 筆 `var:` sender records＝954 筆 records**。其中
  **825
  筆為靜態長度**、129 筆保留 symbolic/non-static expression；舊 inventory 可直接對帳的 805 筆整數長度均與 sender site
  **805/805 相符**，另解出
  20 筆，無矛盾／越界。這些數字是靜態 sender census，不是 954 個獨立業務 contracts。
- TCP S2C 有 **501 個 layer/global PID**；base scope 另外是 **69 PID／70 actions**，與 layer/global 的聯集是 523。base
  routine
  不等於每個 layer 都註冊該 PID；72 個 layer/global entries「無 direct
  read」也不等於沒有間接、common-pre-dispatch 或 runtime 路徑。
- P2P 有 **111 IDs**：exact layout 對帳 81、mismatch 1（`6501`）、no counterpart 29；relay 另有 49 個 verified、0
  mismatch。`1300` 迴圈對帳一致，`6501` sender／reader 差異仍未定案。
- 目前 Python Server 對 414 個數字 C2S keys 有 112 個 `on_<PID>`
  handlers；302 個沒有。這是 code/key 差集，不是 302 個都已證明為 server
  request，也不構成「完整 Server」完成率。新 handler 仍需：reachable sender 或明確 receive
  condition、對應 reader／format、reply 或
  no-reply 證據、state／permission 規則，以及正向與反向 regression。UI 動作本身不建立 server contract。

## 2. Checkout 與 PAK snapshot 的確切邊界

`tools/re/asset_inventory.json`／[附錄 D](appendix-client-asset-index.md) 在目前 checkout 中索引 2,748 個 client-origin
regular files（2,481,165,769 bytes），包含 811 個 PGFN v2 PAK（2,004,279,450 bytes、46,369
entries）及 PAK 外 1,937 個 loose files（476,886,319 bytes）。機械 filename family 分組為 101 組；normalized
path 有 43,683 個 unique keys，1,156 個
duplicate-path groups／3,842 個 duplicate references，其中 525 組 payload identical、631 組不同。這些是此 scanner scope
的完整性基線，不是歷史版本、官方發行包或 runtime mount set 的完整性證明。

PGFN format 的 header／entry chain／footer、client parser clues 與 scanner 假設列在[附錄
D](appendix-client-asset-index.md)。extension signature checks 只驗 bounded format clues：例如 20,093 個 archive
PNG 結構
CRC 通過、14,144 個 SMD header 符合簽章、310 個 SAP header 符合簽章。這不等於逐 mesh／動畫／貼圖做完整 decode。`.bml`
共 10,931 entries：10,923
個 CP950＋XOR-aware XML 可解析；另有 5 個 strict CP950 decode errors（其中 4 個只由 alternative
decoder 診斷性解析）、2 個 XML parse errors、1 個 empty payload。這些分類以 inventory 的診斷欄位為準；alternative
decoder 僅供 diagnostics，不能直接改成 canonical encoding。

| Family 概覽 | Snapshot 基線 | 命名／語義限制 |
|---|---:|---|
| `item` | 212 archives／9,678 entries（均為 BML） | `sub_9A9850` 有 folder-name branch model；完整 join／重複與 local catalog 差異見第 12 章。不能推 global PAK precedence。 |
| `icon`、`res` | 各以 214 個 archives 為主的分片家族 | 編號分片與檔名只能定位資產；不能單憑家族名推載入順序或商品 render winner。 |
| `stage`、`sap*`、`skill`、`effect`、`camera` 等 | 幾何、貼圖、動畫／效果等 binary 與描述 entries | 家族是 filename 規則分類；本章未對每個格式完成 semantic decoder 或 runtime reader map。 |
| 63 個 `ui_*` 家族 | 1,838 entries | 名稱有 UI 意味，但不代表每個 BML／PNG 已映射至可達 screen 或 network message。 |
| `text_data`、`item_text`、`map_text`、`mission`、`episode`、`specialcharacter_info`、`curse`、`macroanim`、`animation_list` | 9 個文字／metadata family archives | 其中部分有 CGameFactory 靜態 table reader；見 §4–§6。 |
| 其他 | `macro`、`script`、`gfx`、`hs_config` 等 | 尚未形成逐 entry 的 reader/caller completeness map。 |

Family labels 是 `asset_inventory.py` 依檔名的機械 grouping，不是 client subsystem／掛載層／官方 asset
domain 的分類。沒有 case-only entry-path collision 也不能證明 caller 的 requested spelling 與 archive
spelling 一致（見下節）。

### 已追到的 archive-family → reader/caller 路徑（部分）

這是先用高訊號靜態 callsites 建立的**代表性切片**，不是 101 個 mechanical families 的完整 reader
map。`sub_58E1D0`（L207270–207398）有明確的
`a4` 分支：非零時以 `DFileGPack::sub_B30090` 開指定 group／leaf，將 stream 交給 `sub_58E600`；為零時由 leaf 組出 `.xml`
名稱、先要求該 packed entry，再建立 XML loader 並傳入 `.\FSResource\<group>\<xml-leaf>`
路徑。`sub_5E71C0`（L254371–254429；39 個 direct xref callers）與 `sub_5E73C0`（L254430–254470；135 個）都以
`dword_11B67F0 == 1` 作為此 flag；前者成功後把 `.bml` stem 交給
`sub_C1E0C0`，後者把回傳物件交給 `sub_C1D700`。§4 另由 PE entrypoint／CRT table 定位 default-1 initializer；但沒有
runtime trace
證明 callback 已執行、flag 未覆寫或 reader branch 實際被選中。下表的
**exact**＝同 family archive
裡找到逐字相同 leaf；**case-only**＝只找到大小寫不同的 casefold 候選；**absent**＝在整份 PAK manifest／loose-file
path 清單都沒有 casefold
候選；**dynamic**＝leaf/group 從 XML、參數或 runtime 字串形成，不能僅靠此處列出完整路徑。對 dynamic
pattern 命中的 archive leaf
只列為候選，不假設未知參數等於該 leaf。這些都是 source＋checkout 對帳，不是 runtime load result。

| Manifest family | Static reader → caller／requested resource | Snapshot cross-check |
|---|---|---|
| `item_text`、`text_data`、`map_text`、`episode`、`specialcharacter_info`、`mission` | `CGameFactory::possible_ctor_or_dtor`（`00598190`）15 個 table-reader calls → `sub_9B49D0`；`text_data/text.txt` 另走 `sub_9B9300`。完整欄位與 leaf 對帳見 §4。 | §4 有 13 個 filename 候選、9 個 case-only、2 個 absent；這些 counts 不等於 startup success/failure。 |
| `sound` | `sub_5597A0`（L178917–180577）以 `sub_58E1D0` 讀 `sound/bgm.bml`；`sub_72A390`（L396061，call 在 L396161）會呼叫它。相同函式另以 `DFileGPack` 要求 `sound/02_4minute_Free_Style_Inst.mp3`、`sound/The_Boys.mp3`、`sound/The_Boys_cut.mp3`。 | `sound.pak:bgm.bml` exact，該 archive 共 3 個 BML；上述三個 MP3 leaf 在本 checkout 的 PAK 與 loose-file paths 均 absent。這是有限的硬編碼音訊引用對帳，不代表分支曾執行。 |
| `camera` | `sub_574280`（L193641–194274）以 `DFileGPack` 讀 `event_camera_01/02/03.cam`；另一條 `sub_5D4350`（L243534–244290）→ `sub_5D0B70`（L241874–242386）先要求 camera scene list，再把 list-derived name 與固定 `camera` group 傳給 reader。 | `camera.pak` 的三個 event `.cam` exact；`sub_5D4350` requested `camera/SceneInfoList.bml`，本地 leaf `sceneinfolist.bml` 為 case-only。後續 camera leaf 為 dynamic；inventory matches 只列候選，不把未知 list name 對應到特定 `.cam`。 |
| `animation_list`、`sap*` | `sub_57C720`（L197960–199285；caller `sub_72A390`）讀 `animation_list/amin_list.bml`，再使用 list-derived SAP groups；`sub_5CAF30`（L238594–238875）讀 `animation_list/npc_amin_list.bml`，後續使用 `sap_npc` 與 dynamic leaf。 | 兩個 `animation_list.pak` BML exact；SAP family archives 在 inventory 中存在，但這兩條動態清單不等於所有 SAP entries 的 reader/caller coverage。 |
| `curse`、`macroanim` | `CGameFactory::possible_ctor_or_dtor`（`00598190`；call `sub_AE9E60` at L212444）先走 `sub_AEA0A0` 要求 `curse/macrochat.txt`，成功後才由 `sub_AEA150` 要求 `macroanim/animname.txt`；兩個 helper 都用 `DFileGPack::sub_B30090`。 | `curse.pak:macrochat.txt`、`macroanim.pak:animname.txt` 均 exact。這是 embedded-entry reader；§5 另列 `sub_585A10("curse.pak")` 的 raw-file `fopen`／fallback 路徑，不能視為同一個 `curse.txt` 解包流程。成功條件與 runtime branch 未觀察。 |
| `skill`、`actionslot` | `sub_766210`（L421746–421889；caller `sub_766710`）以 `skill` 起始，miss 後合成 `skill%d` group 並用 `DFileGPack` 試讀；`sub_768BD0`（L422873–423005；caller `sub_7689E0`）用 `ActionSlot` group、runtime leaf。 | Manifest 有 `skill.pak`／`skill2.pak`／`skill3.pak` 及 `ActionSlot.pak`；leaf 由參數決定，這裡沒有把每一個技能 ID join 完。 |
| `script` | `sub_47E0B0`（L82467–82997）請求 `script/LogicEdit.bml`；`sub_917350`（L614103–614532）請求 `script/character.bml`；`sub_B1A520`（L854724–855804）請求 `script/QuickConnection.bml`；三者都走 `sub_58E1D0`。 | `character.bml` exact；`logicedit.bml` 與 `quickconnection.bml` 分別是兩個 case-only 候選。 |
| `macro`、`ui_boost` | `sub_688850`（L325866–325911；calls at L212463 and L368661）把 `macro8/m3910421.bml`、`ui_boost/ui_boost.bml`、`macro8/LooseIcons.bml` 傳給 `sub_5E73C0`。 | 前兩個 leaf 分別在 `macro8.pak`、`ui_boost.pak` exact；`LooseIcons.bml` 在 PAK entries 與 loose paths 都 absent。這些是固定名稱請求，不代表呼叫分支或成功開檔。 |
| `hs_config` | `sub_5A4F80`（L218442–218906）與 `sub_5C87D0`（L237762–237982）都以 `sub_58E1D0` 請求 `hs_config/HS_Config.bml`。 | `hs_config.pak:hs_config.bml` 是 case-only 候選。 |
| `episode` | `sub_92DED0`（L625284–627200）先讀 `episode/episode.bml`，再依 `v240[111]` branch 選 `episode_stage.bml`、`episode_stage_wonder.bml` 或 `episode_stage_kbl.bml`，並送入通用 reader。 | `episode.bml`、`episode_stage.bml` exact；兩個 branch-specific `_wonder`／`_kbl` leaves 在 PAK 與 loose paths 均 absent。Branch applicability/runtime result 未證。 |
| `crowd_info` | `sub_A0F9D0`（L732716–733272）要求 `stage_full.bml`、`stage_general.bml`；`sub_A10CC0`（L733318–733762）要求 `npc_info.bml`。 | 三個 leaf 都在 `crowd_info.pak` exact。 |
| `minigame` | `sub_ADD230`（L827841–828341）要求 `minigame/oxzoneInfo.bml`；`sub_ADFC40`（L829313 起）要求 `minigame.bml`，並載入 `oxzone_o/x.smd`。 | `minigame.bml` 與兩個 `.smd` exact；`oxzoneinfo.bml` 是 `oxzoneInfo.bml` 的 case-only 候選。 |
| `effect`、`npc`、`simulator` | `sub_5E3020`（L251841–251895）要求 `effect/effectlist.bml`，再交由 `sub_58B2C0`／`sub_58E1D0`；`sub_911DF0`（L611273–611432）讀 `npc/npc.bml`；`sub_5514C0`（L174266–174299）→ `sub_5515C0` 讀 `simulator/shootsolutionset.bml`。 | 三個 manifest leaf 均 exact。 |
| `ev_environment` | `sub_5A1550`（L216605–216614）呼叫 `sub_5CF4D0`（L241145–241286），後者依 `a2` 的固定 switch alternatives 對 `ev_environment` 呼叫 `sub_BA9C00`：`reconstruction_sky.smd`、`greatwall_sky.smd`、`s9_cloud.smd`、`stage_skybox.smd` 或 default `skydome.smd`。 | 五個 hard-coded leaf 在 `ev_environment.pak` 都 exact；`reconstruction_sky.smd` 另見於 `stage04.pak`。switch 是有限固定名稱選擇，不是動態 leaf；duplicate candidate 不證明 winner，`a2` 分支亦非 runtime observation。 |
| `ui_background` | `sub_611B70`（L275023–275135）依 `a2` 的固定 switch cases 經 `sub_5E73C0` 要求 `ui_background1/2/3/4/5/7.bml`；switch case 5 沒有 resource request。這是 source-visible alternatives，不代表實際選中的 case。 | `ui_background.pak` 的 `ui_background1/2/3/5/7.bml` 均 exact；`ui_background4.bml` 在整份 PAK manifest 與 loose-file paths 都 absent。有限 case 名單及 snapshot 對帳不證明該分支執行或載入結果。 |
| `stage`、`map_text` | `GControl::sub_B79090`（L900557 起）用 `sub_B35620` 的 reader object 依 no-flash flag 選 `stage_NoFlash.nsf`、否則 `stage.nsf`，或在 optional-name 條件下組成 **dynamic** `stage_%s.nsf`；`sub_B7A690` 另由 stage key 加 `.nsf`，兩條都續讀 `default.ev2`。`sub_B78E60` 另有 explicit environment request，miss 後依序試 `default.ev2`／`stage.ev2`。`CGameFactory` 的 `map_text/Stage.txt` 以 `StageIndex` 建 table（L212643 起；§4）。 | `stage`: 25 archives／3,152 entries；`stage.nsf` 25 個 exact、`default.ev2` 16 個 exact、`stage.ev2` 23 個 exact。Requested `stage_NoFlash.nsf` 僅有 `stage57.pak:stage_noflash.nsf` case-only；literal `stage_*.nsf` scan 只找到 `stage_10-.nsf` 與 `stage_noflash.nsf`，未知 name argument 不可推成其中之一。`map_text` 中 `Stage.txt` 只有 `stage.txt` case-only。 |
| `item`、`icon`、`res` | `sub_9A9850`（L679751–679932；32 個直接 xref caller functions）先查 item table exact code，再查末位改成 `1` 的 retry；兩者皆 miss 時 direct fallback 為 `item`／`icon` 或 ID ≥2,000,000 的 `item2`／`icon2`；有 table row 則由 `PakNum` 決定 base／numbered group，0 回空 group；本地 `item_text.pak:ItemShop.txt` 的 `2112961→PakNum 2`／`2110531→PakNum 9` 與下列 item2/item9 BML examples 相符。具體 `sub_610670`（L274395–274485）形成 `u%d.png`，以 `a2=1` 取得 icon group，再將 group／leaf 傳給 `sub_B895F0`（69 個直接 xref callers）。`DGraphicStore::sub_BA9C00`（L923380–923409；22 callers）包裝 group／leaf 資源取得，委派 `DArchive::possible_ctor_or_dtor_7`（L923575–924107）；該 reader 用 `DFileGPack::sub_B30090` 開 archive entry，含 SSKF／`GMeshGrp` parse 與 generic `DMemoryReader` 路徑。後續在條件分支 `a5 != 3` 下，它會枚舉可見的 material/resource records，並以 `sub_B895F0` 要求同 group 下的動態 leaf。 | `item`: 212／9,678；numeric `i<code>.bml` 為 9,479 occurrences／9,377 unique codes。`icon`: 214／9,562；`u<digits>.png` 9,503 occurrences。`res`: 214／19,931；numeric-`i` PNG/SMD pattern 14,151 entries（5,217 PNG、8,934 SMD）。BML spot-check：`item2.pak:i2112961.bml` 引用 `res02\cf-medium shaggy-t.smd`、`res02\cf-medium shaggy-n.smd`、`res02\cf-medium shaggy 01.png`，三個 leaf 在 `res02.pak` 均 exact。`item9.pak:i2110531.bml` 引用 `res09\F_hair.smd`／`.png`，但 `res09.pak` 只有 lower-case `f_hair.smd`／`.png` case-only candidates；同名 `i2110531.bml` 也在 `item.pak`，其不同內容引用未加 suffix 的 `res\F_hair.smd`／`.png`，`ItemShop.txt` 的 `PakNum=9` 在精確表格命中分支靜態選出 `item9` group；這不等於資源檔成功開啟或全域 search precedence 已證。這些是 decoded static refs，不證明 target files runtime load。 |
| `ui_*` | `sub_58E1D0` 有 61 個 direct xref callers。直接以它讀 BML 的例子：`sub_474F10`→`ui_shop/ui_specialshop_slot.bml`、`sub_60CBE0`→`ui_shop/ui_itemshop_slot.bml`、`sub_479420`→`ui_randomcardshop/ui_randomcardshop_slot.bml`、`sub_5A70D0`→`ui_login/skin.bml`。另有上述 `sub_5E71C0`／`sub_5E73C0` wrappers；後者 direct callers 包含 `sub_448250` frame-check、`sub_449580` group-battle result、`sub_44B7B0` Kurupon action、`sub_5E8930`／`sub_601480` group-battle electronic display、`sub_8FCDF0` group-battle list、`sub_611B70` background、`sub_6125F0` channel、`sub_633900`／`sub_641790` club list/lobby、`sub_65F220`／`sub_6605A0` create-character 1/2。僅列 source callsites，不表示各分支曾執行。 | Exact examples：`ui_pop_framecheck.bml`；`ui_groupbattle` 的 `ui_pop_groupbattleresult.bml`、`ui_pop_groupbattle_electronicdisplay.bml`、`ui_popup_groupbattle_reward_pointandcash.bml`、`ui_pop_groupbattlelist.bml`；common-chat `ui_chatshout.bml`／`ui_playtime_check.bml`；`ui_channel.bml`／`ui_premiumslot_channel.bml`；`ui_clublist.bml`／`ui_clublobby_main.bml`；`ui_createchar_top.bml`／`ui_createchar_1.bml`／`ui_createchar_2.bml`；`ui_popup_swear_chatban.bml`／`ui_popup_swear_userselect.bml`；`ui_login/skin.bml`、itemshop/randomcardshop slots、`ui_result.bml`／`popup_levelup.bml` 及 selected background 1/2/3/5/7。`ui_popup_itembag.bml` exact 在不同的 `ui_pop_itembag.pak`，不是 `ui_popup.pak`。Requested `ui_background4.bml`、`ui_randomcardshop/ui_kurupon_action.bml`（`sub_44B7B0`）、`ui_shop/ui_specialshop_slot.bml` 在 PAK entries 與 loose paths 均 absent。這些是代表切片，不是 63 個 `ui_*` families 完成 mapping。 |

`DGraphicStore::sub_BA9C00`（22 個直接 xref callers）→
`DArchive::possible_ctor_or_dtor_7`（L923575–924107）提供一條更具體的
group／leaf 靜態資源讀取線索：透過 `DFileGPack::sub_B30090` 開 entry，包含 SSKF／`GMeshGrp` 與 generic `DMemoryReader`
分支；解析後的資源迴圈在 `a5 != 3` 條件下，會依可見的 material/resource records 呼叫 `sub_B895F0`（69 個直接 xref
callers）查找動態 leaf。這是部分
mesh→graphic-resource reader/caller 路徑，不是 `item` BML 至所有 `res*` shards 的完整 reference graph。另一個 Scaleform
`FsPackFileOpener::sub_43C1D0`（`0043C1D0`；L52042–52143）對 `.png`、`.gfx`、`.dds` 呼叫 `DFileGPack::sub_B30110`；該
opener 在目前 xref DB 有 0 個直接 callers，因此只能列作靜態候選路徑，不能當成上述 UI／icon
callsites 的已證實下游。第 12 章仍是 `item` selector 的專門有限
join；所有這些 family 對帳均不表示完整 semantic decoder 或 runtime precedence。

對這些 case-only rows，已檢查的 PGFN entry index comparator 是 `strcmp`（§3）。**若該 call site 原樣進入該 archive
branch，大小寫不同的
leaf 不會 match**；但 filesystem fallback、virtual dispatch／mode flags、optional／regional data 與 stock runtime
reachability 尚未閉合，不能改寫成 client load failure。反過來，exact filename
candidate 也只代表靜態名字相同，並不證明該 caller 實際載入它。

## 3. Static PGFN reader 證據與不確定點

- S：`sub_B2E0B0`（`FreeStyleU_DEVM.exe.c` L864833–864883）檢查 `PGFN`、version、entry
  chain；`sub_B2DE20`（L864772–864831）讀取 variable-length metadata；`sub_B2E340`（L864885–864913）建立 0x18-byte entry
  records；`sub_B2E6C0`／`sub_B2E700`（L864978 起）以 `strcmp` comparator 對 entry-name index 排序。
- S：`sub_B32BC0`（L867328–867336）直接呼叫 `strcmp`。`sub_B32410`（L867081–867131）對輸入 string
  bytes 做 hash，collision chain 仍以 `strcmp`
  比較；它不會在該本文中 lower-case／casefold。`sub_B2D540`（L864541 起）將從 archive 讀到的 name 傳給一般字串 copy
  helper；該 copy 本文沒有大小寫正規化。
- S：`sub_B2EFA0`（L865272–865486）有 filesystem 與 pack lookup 分支，pack-entry binary search 以 `sub_B32BC0` 精確比較
  candidate name。這證明已檢查的 index/search 比較是 case-sensitive；不能僅從此段推出所有 virtual
  dispatch／caller 都走同一分支，也不能推出 mounted PAK precedence。
- S＋A：`CGameFactory::possible_ctor_or_dtor`（`00598190`；L211942 起）註冊多個資料表，呼叫共同
  `sub_9B49D0`（L685110–685312）。共同
  loader 的失敗分支回傳 false；此 constructor 的這 15 個 call sites 不檢查回傳值。這是 source-level
  evidence，不是觀察到的 stock startup outcome。

## 4. CGameFactory 資料表載入呼叫點與路徑大小寫差異

下表把反編譯中的 requested group／filename／lookup columns 對到 scanner manifest 的 archive leaf。manifest join
**故意按 ASCII casefold 找候選**；這是離線對帳方便，不代表 client 會 casefold。

| CGameFactory requested group／filename | Lookup columns → 註冊 namespace | Manifest 中的候選 leaf | 對帳 |
|---|---|---|---|
| `item_text`／`ItemShop.txt` | `ItemCode` → `item` | `item_text.pak`／`itemshop.txt` | 有 casefold match；filename case 不同 |
| `text_data`／`skillshop.txt` | `SkillNo`, `Kind` → `skill` | `text_data.pak`／`skillshop.txt` | exact spelling |
| `text_data`／`TrainingShop.txt` | `TrainingNo` → `training` | `text_data.pak`／`trainingshop.txt` | 有 casefold match；filename case 不同 |
| `map_text`／`Stage.txt` | `StageIndex` → `map` | `map_text.pak`／`stage.txt` | 有 casefold match；filename case 不同 |
| `episode`／`episode_text.txt` | `Code` → `episode` | `episode.pak`／`episode_text.txt` | exact spelling |
| `specialcharacter_info`／`Special_text.txt` | `CharID` → `sp_text` | `specialcharacter_info.pak`／`special_text.txt` | 有 casefold match；filename case 不同 |
| `specialcharacter_info`／`SNSD_PLAYERNOTE.txt` | `CharID`, `TYPE` → `snsd_playernote` | 無 | snapshot 中無此 leaf |
| `episode`／`episode_char.txt` | `CharID` → `episodechar` | `episode.pak`／`episode_char.txt` | exact spelling |
| `loadingtip`／`loadingtip.txt` | `Code` → `loadingtip` | 無 | snapshot 中無此 leaf |
| `mission`／`quest_title.txt` | `QKey`, `Text` → `questTitle` | `mission.pak`／`quest_title.txt` | exact spelling |
| `mission`／`quest_targetMode.txt` | `QTargetMode`, `Text` → `questTargetMode` | `mission.pak`／`quest_targetmode.txt` | 有 casefold match；filename case 不同 |
| `mission`／`quest_targetType.txt` | `QTargetType`, `datatype`, `Text` → `questTargetType` | `mission.pak`／`quest_targettype.txt` | 有 casefold match；filename case 不同 |
| `text_data`／`CoachCardShop.txt` | `CardCode` → `CoachCard` | `text_data.pak`／`coachcardshop.txt` | 有 casefold match；filename case 不同 |
| `text_data`／`AchieveReward.txt` | `AchievementRewardNo` → `AchieveReward` | `text_data.pak`／`achievereward.txt` | 有 casefold match；filename case 不同 |
| `text_data`／`ActionSlot.txt` | `Code` → `ActionSlot` | `text_data.pak`／`actionslot.txt` | 有 casefold match；filename case 不同 |

**交叉檢查結果：15 個 call sites 中，13 個 requested leaf 在本地 PAK
corpus 有 case-insensitive 候選；其中只有 4 個大小寫完全相同、9 個只是
casefold 相同；另 2 個（`SNSD_PLAYERNOTE.txt`、`loadingtip.txt`）在 scanner 的所有 PAK entries 與 loose-file
paths 都找不到。** `ItemShop.txt` 等表頭／欄位名稱則在相關表中存在；此表只盤 filename／static lookup
columns，不抽樣推出商店政策。

由於可見的 PAK entry sort/search comparator 是 case-sensitive，**若這 9 個呼叫以原樣字串走已檢查的 archive-index
branch，該 branch
會找不到大小寫不同的 leaf**。另一方面 `sub_B2EFA0` 還有 filesystem fallback、helper 具 virtual
dispatch，而本次沒有 Windows/Wine runtime
或 capture；本 checkout 的 loose files 亦沒有 `FSResource`／`Resource` table path。故目前結論是「有明確的 static
requested-vs-stored case mismatch，值得追 reader/fallback/runtime」，不是「證明 stock
startup 載入失敗」或「已證明遊戲實際忽略這些 tables」。同理，兩個未在 snapshot 找到的
requested leaf 可能是 optional、歷史外部 patch asset 或不完整 checkout，不能只憑缺檔斷言 crash。

### `DFileGPack` table lookup：IDA pseudocode 與 raw PE 交叉核對

這一段用 CGameFactory 呼叫點、Hex-Rays 輸出、PE vtable 與 raw x86 bytes 互相核對；靜態路徑不能代表 runtime 已選定：

| 層 | 已交叉核對 | 證據界線 |
|---|---|---|
| Table caller | `CGameFactory::possible_ctor_or_dtor`（`00598190`）有 **15 次** `sub_9B49D0` 呼叫；每次都是獨立 statement，沒有測試 loader 的 bool 回傳。`sub_9B49D0` 失敗分支回 `0`，成功解析後回 `1`。 | 只證明這些 constructor callsites 不因該回傳值直接分支；不代表下游 table lookup 必然安全，也不代表缺表在 stock startup 沒影響。 |
| `DFileGPack` wrapper | `sub_B30090` 位於 `0x00B30090`；Hex-Rays pseudocode 只顯示傳入 `a2`，但 raw x86 `0x00B300BF..0x00B300E9` 先計算 `dword_11B67F0 == 1`，再依序轉送原 `a2`、`a3`、該布林 mode 與原 `a4`，呼叫 vtable `+0x50`。 | 對本 exe 的 bytes 是直接證據；反編譯函式簽名／body 本身不足以還原參數轉送。 |
| vtable target | `DFileGPack` vtable `0x010BA54C` 的 slot 20（byte offset `0x50`）指向 `sub_B30110`（`0x00B30110`）；其 source 先試請求 group，再於失敗時合成 `<group>_ext` 重試。 | 靜態 vtable mapping 不表示呼叫分支已 runtime 執行；`_ext` 也不證明 snapshot 有相應 archive 或其勝出順序。 |
| `dword_11B67F0` default / CRT registration | `sub_105CE60`（`0x0105CE60`）呼叫 `sub_AE8E10(&dword_11B67F0)`；後者在 L833944 對 `*this` 寫入 `1`。PE entrypoint `0x00FE1556` 進入 CRT startup；其 `0x00FE133E` 呼叫 `msvcr100.dll!_initterm`，傳入 bounds `0x0106D9CC`、`0x010724AC`；span 內 `0x0106DC00` 的 function pointer 是 `0x0105CE60`。 | 這證明 default-1 initializer 已登記在該 PE 的 CRT `_initterm` 範圍，不再只是「IDA caller 未找到」；仍是靜態啟動路徑，不是 Windows runtime trace，也不排除後續的間接或 computed overwrite。 |
| `sub_5C8FB0` profile-reader entry | `WinMain`（`0x005C9EF0`）在 `0x005C9F03` 直接呼叫 entry `0x005C8FB0`；entry 的 `0x005C8FB4` bytes 為 `E9 BF 0E 00 00`，跳到 `0x005C9E78`（epilogue），因此 ordinary entry 略過 `0x005C8FB9..0x005C9E77`。此 body 含全部 **119** 個 `call [0x0106D16C]`（`GetPrivateProfileIntA` IAT；首 `0x005C8FD5`、末 `0x005C9E6D`）；`m_Client_pak_use` 呼叫在 `0x005C9D9F` 以目前 `dword_11B67F0` 作 default，並於 `0x005C9DB5` 將 API 回傳值寫回該 global。 | 全檔 direct CALL／JMP／conditional-branch target scan 未找到進入 skipped body 的 direct transfer；唯一進入該 function span 的 direct call 是 `WinMain -> 0x005C8FB0`。對所有非 `.text` PE sections 的 bytewise dword scan 未找到指向 function span 的絕對指標。這些靜態檢查不排除未以固定 VA 表示的 computed／indirect transfer，也不是 runtime reachability 結論。 |
| Path／archive branches | `sub_B2EFA0` 的非零 mode branch 組 `Resource\\<group>\\<leaf>`，先走 filesystem helper；miss 後查 group archive，若查得 archive 再按 sorted entry name 搜尋。零 mode branch組 `FSResource\\<group>\\<leaf>` 並走 filesystem helper，該 branch 本文沒有 pack-manager lookup。若 default initializer 已執行且 flag 最終仍為 `1`，wrapper 傳入的 mode 才會是 `1` 並走前一 branch。 | `sub_B36370` 使用 `findfirst64i32`；傳入 `1` 時還有目錄列舉／遞迴 fallback。CRT callback 是否已執行、computed／indirect entry 或後續 flag 寫入、filesystem 命中與 branch 結果均未 runtime 觀察。 |
| Pack leaf comparison | `sub_B32BC0` 的本文是 `strcmp(Str1, Str2)`；`sub_B2EFA0` 的 pack-index binary search 使用它比對 requested leaf，因此**該 archive-index path 是 case-sensitive**。 | 結論只限已檢查的 pack-index comparator；不外推至 Windows filesystem semantics、其他 reader 或全域 PAK mount/search precedence。 |

PE 靜態資料確認 default-1 callback 已登記在 CRT `_initterm` 範圍，但不證明 CRT 曾執行。`WinMain` 對 `sub_5C8FB0` 的
direct entry 會由 `0x005C8FB4` 跳過所有 119 個 profile-read call；全檔直接 call／branch sweep 沒有找到進入 skipped body
的 direct transfer，非 `.text` sections 也沒有指向該 function span 的絕對 dword pointer。這仍不能排除未以固定 VA 表示的
computed／indirect entry 或 runtime writes，因此**不推定 `dword_11B67F0` 的最終值，也不把 repo 未附 `clientoption.opt`
當成該檔已被讀取或讀取結果為 0 的證據**。只有在某次 reader call 當下 mode 確為 `1` 時，這 9 個 case-only row 才會於
`Resource` filesystem helper miss、且相應 group archive lookup 成功並含該 leaf 時面臨精確大小寫 archive-index 比較；實際
filesystem／遞迴 fallback、group archive 是否已建立、`_ext` 命中與 table reader 結果仍未知。本地 snapshot 的
missing/case-only 不能升格為 client load failure 或官方 server 行為。

## 5. 全部 27 個 `.txt` entry 的編碼與分布

下列數量由本輪逐一讀取每個 manifest-listed PAK 的 `.txt` payload，使用 strict
decoders 作本地 diagnostics；原始 payload 沒有轉碼或寫出。結果是
**24 個 CP950 strict decode、2 個 CP932 strict decode、1 個 CP949-compatible strict decode**。`curse.txt` 的 CP950 在
byte offset 905 失敗，但 CP949 可 strict decode；這只是 encoding compatibility
diagnostic，不是來源地／官方資料 provenance 證明。

| Archive | `.txt` entries（physical split-line count） | Strict decode finding |
|---|---|---|
| `curse.pak` | `curse.txt` (664)、`macrochat.txt` (6) | `curse.txt` CP949-compatible；`macrochat.txt` CP950 |
| `episode.pak` | `episode_char.txt` (63)、`episode_text.txt` (1,877)、`sp_char.txt` (27)、`sp_char_kara.txt` (6)、`sp_char_wonder.txt` (6) | 全為 CP950 |
| `item_text.pak` | `itemshop.txt` (6,419) | CP950；第 12 章另對帳有效 rows／ItemCodes |
| `macroanim.pak` | `animname.txt` (76) | CP950 |
| `map_text.pak` | `stage.txt` (21) | CP950 |
| `mission.pak` | `quest_targetmode.txt` (80)、`quest_targettype.txt` (88)、`quest_title.txt` (96) | 全為 CP950 |
| `specialcharacter_info.pak` | `special_text.txt` (52) | CP950 |
| `stage45.pak` | `stage_exp_pos.txt` (28)、`stage_exp_pos_.txt` (19) | 全為 CP950；結構不是一般 tabular header |
| `stage49.pak` | `ppl_exportposition.txt` (30) | CP950；結構不是一般 tabular header |
| `stage56.pak` | `stage56.txt` (19) | CP950；結構不是一般 tabular header |
| `text_data.pak` | `achievereward.txt` (19)、`actionslot.txt` (89)、`coachcardshop.txt` (91)、`managername.txt` (3)、`managerscript.txt` (201)、`npchelp.txt` (242)、`skillshop.txt` (142)、`text.txt` (4,102)、`trainingshop.txt` (97) | `managername.txt`／`managerscript.txt` 為 CP932；其他 7 個為 CP950（另有獨立 `test_text_sidecars` strict round-trip regression） |

`split-line count` 不是有效資料 row 數：header、空白、註解、註記均可能佔一行。`text_data` 的 9 個 sidecars
regression 逐一以 strict encoding
解碼並 round-trip；對其餘 18 個檔案，本次是 metadata/decoder audit，尚未建立全表欄位 schema 或 client-reader
regression。

### `curse.txt` 的 source／asset／local-catalog 三方不一致

- **A：** `curse.pak` 是 PGFN v2 archive，包含兩個 entries：`curse.txt`（7,704 payload bytes）與
  `macrochat.txt`（137 bytes）。`curse.txt` 在本地是 CP949-compatible strict text，不是 CP950 strict text。
- **S：** CGameFactory 呼叫 `sub_585A10("curse.pak")`；該函式（L202563–202597）直接 `fopen` 指定 path，`fgets`
  讀 stream、略過首
  byte 為 `$`／`;`／newline 的 records，再以 `sprintf` 累加到 global buffer。只有開檔失敗才嘗試
  `FSResource\\curse\\curse.txt`。之後
  `sub_5A7D20`（L219855–219862）將該 buffer 與長度存入物件。這段 routine 沒有在本文中呼叫 PGFN entry
  extractor；不要把它等同 `DFileGPack` 對
  embedded `curse.txt` 的正常解包。
- **S：** 另一條 `CMacroChat` loader（`sub_AE9E60`, L834092–834127）明確透過 `DFileGPack` 查
  `curse`／`macrochat.txt`，並查
  `macroanim`／`animname.txt`。此 route 與上述 `fopen("curse.pak")` byte-stream path 是不同 call chain。
- **L：** `server/catalog.py` 目前以 CP950 `errors="replace"` 解 `curse.txt`，再套本地 name-filter logic；`584`
  個載入詞是 local catalog result，不是對 client buffer／官方禁詞政策的 byte-for-byte equivalence。沒有改 Server
  decoder／過濾規則，因為 exact client/runtime meaning 尚未釐清。

因此後續需要分別追 raw `curse.pak` reader 的呼叫條件與 global buffer consumers、`DFileGPack` entry
path，以及 CP949/CP950
的字元比對方式；不可只因 archive 有 `curse.txt` 就認定兩條載入路徑等價。

## 6. 現有 Server 消費範圍與 policy boundary

目前 `server/` 是 Python Server，不是 TypeScript implementation。`server/catalog.py` 會把 item
BML、`itemshop.txt`、`skillshop.txt`、`trainingshop.txt`、`curse.txt` 組成 local catalog；現有 snapshot 結果是 2,133
items、232 skills/trainings、584 curse words。第 12 章已證明 item BML scan-order overwrite 不是 client PakNum／runtime
precedence 證據。

- `itemshop.txt` 提供本地 item names／PakNum mapping，但未由這張表導出官方 currency price、永久期限制或 entitlement
  transaction。現有
  price formulas 與 per-item JSON overlay 是明示的 private-server policy；見 [08 章
  H-30](08-audit-gaps-and-hardcoding.md)／[09 章](09-open-items-and-evidence.md)。
- `skillshop.txt`／`trainingshop.txt` 欄位提供 IDs、kind、names／descriptions，沒有可直接當作官方 price／level policy
  的足夠資料。現有門檻／價格公式及 overlay 不標成官服行為。
- `ActionSlot.txt`、`CoachCardShop.txt`、`AchieveReward.txt` 等資料表雖有 source reader，並不自動提供已驗證的 server
  purchase／ownership／reward contracts；仍須逐 PID 過 sender、reader、state/permission、reply/no-reply 證據門檻。
- `item_archive_join` 的 7 個 focused tests 是 supplemental，與登錄的 Python suite 分開計數；它們只鎖定第 12 章的
  read-only join／selector model，不證明 runtime asset winner。

## 7. TypeScript／Bun／SQLite implementation status

`server-ts/` 現有獨立、增量式的 TypeScript/Bun implementation；專案鎖定 TypeScript `7.1.1-rc`、Bun `1.4.5` 與
Bun 內建 SQLite。這是明確選用的 prerelease toolchain，不是 TypeScript 7.1
stable 的聲明。模組範圍、啟動方式、目前已實作路徑與
已知缺口以 [`server-ts/README.md`](../server-ts/README.md) 為準。

2026-12-05 本地重驗：`npm run typecheck` 通過；Bun 1.4.5 **40 pass／0 fail／690 expect
calls**（6 files）。有限房間子集含 `6031/6032/6040` 設定路由、`6031` 固定長度 guard，以及 `6173/6175`
房間／隊名變更；測試對照 Python reference 的本地路徑，並涵蓋 codec vectors、模組測試及本地 TCP／SQLite 回歸。不證明
stock-client 相容、官方 server contract、外網可達性，亦不代表 TypeScript port 已取代 Python reference。更完整的
repository-local 測試與缺口索引見 [09 章](09-open-items-and-evidence.md)
及[TypeScript 移植清冊](typescript-port-ledger.md)；
相關測試計數以 [`server-ts/README.md`](../server-ts/README.md) 與 [`tools/re/README.md`](../tools/re/README.md)
的當前清單為準。

後續 CP950 codec follow-up：TS `npm run typecheck` 通過；Bun 1.4.5 **40 pass／0 fail／690 expect calls**（6 files）。
Python `cp950` 與 `iconv-lite` 的 65,792 個單／雙 byte inputs、13,879 個 Python-encodable scalars，及 126,990 個差異
pair 周邊 3-byte contexts 作 exhaustive local differential comparison；所有映射相符。這只建立 TypeScript 對 repository
Python reference 的本地 codec evidence，不代表 stock-client／官方 server mapping。

`item_archive_join` 的 7 個 focused tests 是補充測試，與登錄的 Python suite 分開計數；它們只驗第 12 章的 read-only
selector／manifest join，不證明 runtime asset winner。

## 8. 下一輪的優先 cross-check

1. **閉合資料表 reader case mismatch。** 逐個驗證 `sub_9B49D0` → `DFileGPack` virtual route、pack entry
   search、filesystem fallback、call-site return consumers；特別比較 9 個 case-only filename rows 與兩個 absent
   leaves。若沒有 runtime harness，保留「static direct branch would miss」的限定，不寫成 client failure。
2. **補全所有 PAK family 的 source-to-asset reader map。** 從 archive entry names、完整 client string references、reader
   functions／callers／format signatures建立 coverage 機制；先處理 `res`／`stage`／`sap*`／`skill`／UI
   family，再記明目前只完成
   metadata/signature 的項目。不要以家族名替代 asset schema。
3. **完成 ItemShop lookup table 的建構／重複 key／caller provenance。** 延續第 12 章，還原 `sub_9B5080`
   table 的來源、row insertion
   順序、`sub_9A9850` callers 的 `a2/a3`，仍將 selector 分支、archive winner 與 global mount/search order 分別記錄。
4. **持續逐項處理 packet evidence gaps，而非依 UI 或 PID 鄰近補 handler。** 第 10 章 matrix 是 review
   queue；每個候選 handler 要達到
   sender/receive-condition、reader/layout、reply/no-reply、state/permission、positive/negative regression 的既有
   evidence bar。
5. **保留 runtime blocker。** 目前 sandbox 沒有 Wine／stock Windows client／capture tools，也沒有 pcap/pcapng/etl
   traces。若環境補齊，按 [09 章 M-15](09-open-items-and-evidence.md) 優先錄製尚未由靜態證據閉合的 end-to-end
   flows，再用 trace 對照
   source-derived layouts；loopback 不替代該證據。
6. **等 stack version 明確後再建 TS implementation。** 完成 protocol/asset contract map 與 TypeScript stable-version
   decision 之前，不把既有 Python implementation 當作「complete Server」已完成。
