# 03 — P2P 傳輸層（TCP 中繼控制、RakNet、ENet 變體、NAT 打洞與 Composer）

> 球局內的即時封包不走主 TCP，而是由主 TCP 的 **`32100..32117`** 控制通道協調，透過 **RakNet** 或 **ENet（1.1 相容變體）** 在玩家之間傳輸（Host 中繼或 UDP 打洞直連）。
> 本文所有關鍵行為（後端選擇、可靠性參數、ENet 標頭格式）皆以 `objdump` 機器碼驗證。

## 1. TCP 中繼控制通道（`32100..32118`）與後端選擇

> **第五輪勘誤與結案（M-01）**：舊版本節／`docs/08` §2.1 把一般對戰長度寫成 `32102=42B`、`32112=54B`、`32106=0B`，並誤判 `32108` 建 socket。逐指令比對一般對戰 Room 的 send/receive 路徑後，Room 長度確認為 `32102/32114=22B`、`32112=44B`、`32106=8+51*k`。先前另稱的 VSLobby `42B/54B` 長度，現有 client handler 只能證明讀取下界：`sub_AA5970`/`sub_AA6690` 讀至 `@21`（≥22B），`sub_AA61B0` 讀至 `@43`（≥44B）。VSLobby dispatcher `sub_A879E0` 雖將 payload length 傳給這三個 handler，但 handlers 不使用該參數；未找到 VSLobby 封包 builder／server protocol path 可確認完整 wire 長度，因此不把 `42B/54B` 當成已證實長度。以下表格描述一般對戰 Room 層逐指令 `objdump`＋`.c` 核對後的佈局，並已由 `server/protocol.py`（builders/parsers）、`server/p2p_enet.py`（UDP ENet STUN）與 `server/start_handshake.py`（非同步狀態機）實作。
>
> **玩家 Host vs 官方專用 HSServer（關鍵勘誤）**：追查 `CLogicLayer_Host` 的 `IFSP2PNetEventHandler` vtable（`0x10B0A18`，slot 0 = `sub_A58E70` → `sub_A4BE60` L758711）證實：**玩家客戶端當 Host 時只透過 `sub_C6EF10` 驗 checksum 分派 `CPacketComposer` PID（`1101`/`1200`/…），完全沒有 raw `0x35 ('5')` 分支**；`FSP2PNetEnetServer::sub_C70120` 也不會自動回覆 `'5'`。因此 `32112 @4!=0`（state 7/8，送 45B `0xD1 '5'+44B 規則` 向對方索取新球局 port）是 **`32110 host_missing>0`（UI 顯示 `"host-server is now hosting"`）時連官方專用 Host Server** 的協定。**當 `host_missing==0` 由玩家擔任 Host 時，Client 必須收 `32114`（22B）→ state 6 直接 ENet `CONNECT` 到 Host 的 `mgr+404` 並回 `32115`**。

`FSGameStartProcessMgr`（`0x11B1930`，getter `sub_808D30` L492508）狀態機函式群位於 `0x00AEAA60..0x00AEF630`。狀態 tick `sub_AEBF00` 由 worker 執行緒 `sub_AEB500`（`SetThreadPriority(2)`，每 1ms）驅動；所有整數／port 在 TCP 通道皆為 **LE**。

| TCP ID | 方向 | 長度（Room） | Wire layout（偏移） | Room handler → `FSGameStartProcessMgr` 行為 |
|---:|---|---:|---|---|
| `32100` | S->C | **12** | `{u32 seq@0, u32 arg1@4, u32 net_type@8}` | `sub_83D060` (L514649) → `sub_AEF150`：`mgr+276=seq`、`mgr+560=arg1`、`mgr+552=net_type`，本機角色名取自 `byte_11B1920` 存 `mgr+316`；不建 socket，立即回 `32101` |
| `32101` | C->S | **12** | `{u32 seq@0, i32 code@4, i32 mgr+556@8}` | 全員（含未來 Host）確認後端設定 |
| `32102` | S->C | **22** | `{u32 seq@0, char[16] ip@4, u16 port@20}` | `sub_83D320` → `sub_AEE230`：以 `local_port=0` 啟動 ENet/RakNet client（role 5/1），連至 `(ip,port)` 進 **state 1（8s 逾時）**；每 300ms 送 `0xD1 '0'+seq+tick`（9B），收滿 5 次 echo 回 `32103`。seq 不符回 `32103` **5B** `{0,-3}` |
| `32103` | C->S | **53**（早期中止 5） | `{u32 seq@0, i8 status@4, char[16] pub_ip@5, u16 pub_port@21, char[16] loc_ip@23, u16 loc_port@39, i32 avg_rtt@41, i32 +548@45, i32 a3@49}` | `sub_AEF220` (L836285)：回報 STUN 觀察到的公網位址、本機位址（`mgr+404`）與平均 RTT；逾時 `status=-1, a3=-2`。收滿 5 次後 ENet 主動對 STUN 端 `DISCONNECT` |
| `32110` | S->C | **213** | `{u32 seq@0, i32 host_missing@4, char[15] host_name@8, 10×{char[15] name, i32 ping_bar}@23}` | `sub_83DC70` → `sub_AF0000`：**純 UI 公告**（`"%s is hosting the game."` 與房內訊號格），**不改變交握 state** |
| `32106` | S->C | **`8+51*k`** | `{u32 seq@0, u32 k@4, k×{char[15] name@0, char[16] pub_ip@15, u16 pub_port@31, char[16] loc_ip@33, u16 loc_port@49}}` | `sub_83D520` → `sub_AEE4F0`/`sub_AEE7D0`：填入 148B/筆 peer 表（`mgr+300`），進 **state 2**（8s 逾時，重用 `mgr+404` socket 對 peers 打洞）；`k==0`（單人）立即回 `32107`。seq 不符回 `32107` 12B 全 0 |
| `32107` | C->S | **`12+41*k`** | `{u32 seq@0, i32 +556@4, i32 k@8, k×{char[15] name@0, char[16] obs_ip@15, u16 obs_port@31, i32 recv_cnt@33, i32 rtt_sum@37}}` | `sub_AEF630` (L836365)：回報對各 peer 實際觀察到的打洞位址、收到次數（上限 8）與 RTT 總和 |
| `32108` | S->C | **8** | `{u32 seq@0, u32 bw_kbps@4}` | `sub_83DB10` → `sub_AEE8E0`：`mgr+532=bw_kbps`，進 **state 4（1500ms）**，經 `vtbl[9]`（raw UDP `0x0A` / RakNet `0x2A`）對 peers 打洞位址單向發 200B `'a'` 封包；seq 不符回 `32109` 4B `{0}` |
| `32109` | C->S | **`8+19*k`** | `{u32 seq@0, i32 k@4, k×{char[15] name@0, i32 speed@15}}` | `sub_AEFA40` (L836420)：統計 500..1300ms 窗口收到的對端測速包數，`speed = 1600*cnt / 0.8` |

> **P2P 計數界限（伺服器端防線，非客戶端 wire 上限證據）**：此專案的 Room `max_players` 僅接受 2/4/6，入房也受房間容量限制；`GameStartHandshake` 只從該房間成員建 participant 集合，所以正常 `32106` 每位玩家最多收到其餘 5 人（`k≤5`）。`parse_32107`／`parse_32109` 另以 `0≤k≤64` 作為一致的防禦性 parser 上限和精確 payload 長度檢查；`build_32106` 現亦套用相同 64 上限。**64 不是由 client layout 推得的合法最大房間人數**，正常房間仍是至多 6 人；邊界回歸測試涵蓋 64/65。
>
> **32108 測速頻寬界限（伺服器政策，不是 client layout 上限）**：預設 `DEFAULT_P2P_BW_KBPS=128`，可由 `--p2p-bw-kbps` 調低或調高；單一 `MAX_P2P_BW_KBPS=4096` 上限用於 CLI 設定及 `build_32108` 防禦性夾取，`0` 可停用測速流量。這些數值是伺服器的負載政策，不能解讀為客戶端協定的硬限制；預設值與上限共用常數並有邊界回歸測試。

| `32112` | S->C | **44** | `{u32 seq@0, i32 nat_flag@4, u16 port1@8, char[16] ip@10, u16 port2@26, 4×i32 opts@28..40}` | `sub_83E120` (L515173)：`opts = {rule0, golden_ball, rule_3sec, rule2}`（印 `"GoldenBall : %d, 3sce : %d\n"`）。**`@4==0` → `sub_AEEA20`（state 5，is_host=1，綁 `mgr+404` 建 `FSP2PNetEnetServer`，註冊 `CLogicLayer_Host+4` 回呼；`sub_AEDBA0` 對各 peer 的 `obs_ip:obs_port` 經 `sub_C70710` 送 5B 零值 raw UDP 預打洞）**；`@4!=0` → `sub_AEECC0`（**僅 HSServer 模式**：state 7 每 700ms 送 45B `0xD1 '5'+44B 規則`，收 `0x35` 回覆後轉 state 8 重連指定 port）。seq 不符回 `32113{0,-1,0}` |
| `32113` | C->S | **10** | `{u32 seq@0, i32 res@4, u16 port@8}` | `sub_AEFD10`：玩家 Host ready（state 5→0，`sub_AEDB20`）送 `{seq,0,0}`；HSServer 模式 Client state 8 ready 送 `{seq,0,port}`。錯誤：`-1` Host 綁定 8s 逾時、`-2` state 7 8s 逾時、`-3` state 8 5s 逾時 |
| `32114` | S->C | **22** | `{u32 seq@0, char[16] ip@4, u16 port@20}` | `sub_83E6C0` → `sub_AEEB40` → `sub_AEDD10`：**state 6（玩家 Host 模式下 Client 連 Host 的標準路徑）**：重設計時並以 `mgr+404` 同一 socket `CONNECT` 至 `(ip,port)`，5s 內 `IsConnected` 回 `32115{seq,0}`，逾時 `{seq,-1}`；seq 不符回 `{0,-2}` |
| `32115` | C->S | **8** | `{u32 seq@0, i32 res@4}` | `sub_AEFE90` (L836505)：state 6 ENet 已連上玩家 Host 回 `{seq,0}`（`6025` 後於同一 peer 送 Composer `1101`）；5s 逾時回 `{seq,-1}` |
| `32117` | C->S | **12** | `{i32 1000, i32 op, i32 val}` | `sub_A2B040` (L744688)：Game OnInit 遙測（非交握封包） |
| `32118` | C->S | **10** | `{u16 orig_pid@0, i32 res@2, i32 wsa_err@6}` | `sub_C6E650`：**僅在 TCP `sub_C6E600` 發送失敗時**回報 |

### 1.1 伺服器端開局交握順序（`server/start_handshake.py` 已實作）

1. C->S `6022{0}`（房長）→ 房間鎖定（`playing=True`，所有成員 `stage` 仍為 `"room"`），`seq = ++room.game_seq`。
2. 全員 `32100{seq, 0, net_type=2}` → 收齊 `32101{seq, 0, ...}`。
3. 全員 `32102{seq, advertise_ip, p2p_port}` → 客戶端對 Python UDP ENet STUN 端點（`server/p2p_enet.py`）完成 ENet 握手並收滿 5 次 **`0xD1 '0' <u32 seq> <u32 req_tick> <char[16] obs_ip> <u16 LE obs_port>`（28B）** → 收齊 `32103`（`sub_AEC030` L835183–835193 確認客戶端收滿 5 包時**直接從回包 `@9..@26` 複製伺服器觀測的 `pub_ip:pub_port`**，不是取 UDP 來源位址；僅逾時且區網可用時 L835141–835147 才 fallback 把 `loc_ip` 當 `pub_ip` 並回 `status=-1`）。**F-40 防打洞反射**：`_normalized_endpoint` 將 `32103.pub_ip` 一律綁定為 TCP `conn.peer_ip`（原版客戶端本就填伺服器觀測 IP，防改機偽造受害者公網 IP），且 `loc_ip` 僅保留 RFC1918／CGNAT（`100.64.0.0/10`）或等於 `peer_ip` 的直連公網 IP，其餘清空（原版客戶端 `sub_...` 取得的本機網卡位址本就屬此類；改機無法藉 `32106` 誘使其他玩家對任意公網 IP 發 UDP）。
4. 依 STUN RTT 初選 Host → 全員 `32110` 公告 → 對每人送 `32106`（**排除本人**的其他成員公網＋區網位址）→ 收齊 `32107`。
5. 多人（≥2）時全員 `32108{seq, bw_kbps}` → 收齊 `32109`（單人 `k=0` 無對手可測，直接跳過）。
6. **最終 Host 評選**：全員可達（`recv_cnt>0` 的 peer 數 == 其他玩家數）＞ Open NAT（`pub==loc`）＞ 可達數 ＞ 平均 RTT（STUN＋打洞）＞ 上傳測速 ＞ 房長 ＞ 入房順序。若與初選不同，再廣播一次 `32110`。
7. **對稱 NAT／打洞失敗的透明 UDP Relay**（`server/p2p_relay.py`，預設開啟，`--no-p2p-relay` 關閉）：若某 Client 與最終 Host 在 `32107` **雙向 `recv_cnt` 皆為 0**（任一方收到 `'2'` 即代表該路徑 UDP 雙向已通且雙方都已由 `'1'` 學到真實映射口，不需 relay），為 `(Host, Client)` 建立 `RelayPair`，對 **Host＋受影響的 Clients** 重送代入 relay 位址的 `32106`（`sub_AEE4F0` 整表覆寫）→ 再收一輪 `32107`（詳見 §1.2）。
8. **先對 Host** 送 `32112{seq, 0, port1=0, ip="", port2=0, opts}` → Host 進 state 5 建 ENet Server（重用 `mgr+404`），並在 `sub_AEDBA0` 對各 peer `obs_ip:obs_port` 送 **5B 零值 raw UDP** 打開出向 NAT 孔 → 等 Host 回 `32113{seq, 0, 0}`。
9. **再對每位 Client** 送 **`32114{seq, host_ip, host_port}`（22B）**。位址優先序：(a) 有 relay 時用 `(relay_ip, pair.port_for(host))`；(b) **該 Client `recv_cnt>0` 實測打通的 `obs_ip:obs_port`**（同時涵蓋區網直連與「兩戶共用 CGNAT 公網 IP 但 `192.168.x.x` 互不相通」的情況）；(c) 同公網 IP 時 `host.loc_ip:(ready_port or loc_port)`；(d) 單向觀察到的 `obs_ip:obs_port`；(e) `host.pub_ip:(ready_port or pub_port)` → Client 進 state 6 發 ENet `CONNECT` → 收齊所有 Client **`32115{seq, 0}`（8B）**。
10. **全員就緒才廣播 `6025{i32 0}`** 並切換 `stage="game"`；任一步回非 0 錯誤碼、逾時、房長 `6046` 取消或有人中途離房，整局中止回 Room（`playing=False`，房內 `5002 type=9` 提示原因＋**`6025{-1}`（STUN/ENET）或 `6025{-2}`（逾時／連線失敗）解鎖房長 `room+1853`**，取消／離房則送無彈窗 **`6025{-8}`**，F-33/F-41；大廳 `8002(2)`＋`8002(4)` 恢復等待中），不會讓部分玩家單獨卡進 Game 或讓房長開始鈕永久鎖死。

> **D-01 結案補充（二輪 `objdump` 全掃）**：`0x11B5ED8` 經 150 處參照確認為 **Replay 錄影單例**（`CReplayDataHandle`），與 P2P 無關；`6025` 只讀 `@0 i32 res` 負責切場景。所有 UDP socket 都由 **`sub_AEBDD0`（L835039）以 `beginthreadex(sub_AEB500)`** 建立：首次在 `32102` 以 port 0 綁定後，`mgr+404` 保存實際 port，後續 `32106`/`32108`/`32112`/`32114` 因 role 與 port 不變（或 Host/Client 切換 role 時沿用 `mgr+404`）**整場比賽重用同一個 UDP port**。

### 1.2 對稱 NAT 透明 UDP Relay（`server/p2p_relay.py`，已實作）

客戶端協定本身沒有 TURN/relay 標記，但因 `32106` 指定打洞目標、`32107` 回報實際觀察位址、`32114` 指定連線目標，伺服器可做到**完全不需修改客戶端**的透明中繼：

1. **配對雙端口**：`RelayPair` 為 `(A, B)` 綁定兩個 ephemeral UDP socket：`side[A]`（對 B 公告為「A 的位址」）與 `side[B]`（對 A 公告為「B 的位址」）。
   - B 把封包送到 `side[A]` → relay 學習 B 的位址，並**從 `side[B]` 轉發給 A**；A 看到的來源即為 `(relay_ip, side[B])`，回包送到 `side[B]` → **從 `side[A]` 轉回 B**。
2. **重打洞（第二輪 `32106→32107`）**：`sub_AEE4F0`（L835893）每次收到 `32106` 都會**清空並重建整張 peer 表**，`sub_AEC6B0` 會把第一個收到的 `0x0A '1'` 來源記入 `peer+92/+120`。因此對 Host 與受影響 Client 重送代入 relay 位址的 `32106`（`loc_ip=""`, `loc_port=0`）後：
   - Host 的 peer 表中，該 Client 的 `obs_ip:obs_port` 變成 `side[Client]` → Host state 5 的 `sub_AEDBA0` 會正確對 `side[Client]` 送 **5B 零值預打洞**（經 relay 轉給 Client）。
   - Client 的 `32107` 觀察到 Host 的 `obs_ip:obs_port` 為 `side[Host]` → `32114` 指向 `side[Host]`，ENet `CONNECT`/`VERIFY_CONNECT`/`ACK` 與進 Game 後所有 `0xD1` Composer 封包皆透明雙向轉發。
3. **生命週期與防護**：
   - 交握成功時 relay 配對移交 `room.relays` **保留整場比賽**，直到 `8107` 比賽結束、交握失敗／取消、相關玩家離房或閒置超過 `p2p_relay_idle_timeout`（預設 180s）才釋放。
   - 每側僅接受該玩家已知的 `pub_ip`/`loc_ip`/TCP `peer_ip`（同 IP 允許 port 更新以容錯重綁），**雙端皆學習到位址前絕不發包**，杜絕第三方 UDP 反射放大；全服上限 `p2p_relay_max_pairs`（預設 256）。
   - **F-39 加固**：白名單收斂為**非空集合**（`_allowed_ips` 移除任何空白字串，若該玩家無可用位址則整側丟棄，不再出現 `if allowed and ip not in allowed` 對空名單放行的漏洞）；`release` 回收後若同一 `(A,B)` pair 被重用，舊 `RelayPair` 實例的 `addr_a/addr_b` 即歸零，不會沿用上一局殘留的對端位址。另 Python ENet STUN 端點（`p2p_enet.py`）區分 half-open（未收 ACK）與 established peer：預設每 IP 最多 **16** 個 half-open CONNECT、全表上限 **512**（滿表優先逐出最舊 half-open，不踢已建立 STUN 連線），half-open 閒置 **5s**、established 閒置 **20s** 回收；H-14 第二十三輪新增 `--p2p-enet-retransmit-interval`（預設 `0.25s`）、`--p2p-enet-retransmit-max`（`12`）、`--p2p-enet-peer-idle-timeout`（`20s`）、`--p2p-enet-half-open-idle-timeout`（`5s`）、`--p2p-enet-max-peers`（`512`）及 `--p2p-enet-max-half-open-per-ip`（`16`），並限制在安全範圍；預設 wire 行為不變。
   - 星狀拓撲只需保證 **Client↔Host** 連通（Client 動作請求送給 Host 驗證後再由 Host 廣播給其他玩家，見 [05 章 §1](05-p2p-game-protocol.md)），3v3 最多僅需 5 條 relay 配對而非 full-mesh。

### `mgr+552` 後端類型（`32100 @8` → `sub_AEF150` 寫入）

`sub_AEB500`（`0x00AEB500`, L834850，plugin factory）依 `net_type` 與 Client/Server 建立 plugin：

| `net_type` | Factory code（Client / Server） | Plugin 類別 | 說明 |
|---:|---:|---|---|
| `0` | `1` / `2` | `FSP2PNetRaknetClient` / `FSP2PNetRaknetServer` | RakNet 3.x（最多 12 peers）；**Python STUN 端點尚未實作 RakNet 離線握手** |
| `1` | `3` / `4` | （無對應實作，回 `nullptr`） | 缺少 plugin，**不可使用** |
| `2` | `5` / `6` | `FSP2PNetEnetClient` / `FSP2PNetEnetServer` | **ENet（1.1 相容變體）**——私服預設；`32102` STUN 由 `server/p2p_enet.py` 提供 |

Host 端啟動：`sub_AEEA20`（`0x00AEEA20`, L836004）設 `mgr+464 = 1`、`mgr+468 = CLogicLayer_Host+4`；worker 收到的 `ev6` 經 `sub_AEAFC0(mgr+60, ev6, …)`（L834642）入佇列，由常駐執行緒 `sub_AEF090`（L836194）每 1ms 轉交 `CLogicLayer_Host+4`（`sub_A58E70`）處理；該 handler 僅在 `a2==6` 時經 `sub_A4BE60` 驗 `CPacketComposer` checksum 並分派 P2P PID，**不處理 raw `'5'`**（`6025` 前 state 6 僅建立 ENet 連線，進 Game 後才由 Client 送出首個 Composer `1101`）。

## 2. 共用應用層事件與可靠性（重要）

RakNet 與 ENet wrapper 都把底層事件轉成同一組回呼事件（`ev`）：

| `ev` | 觸發時機（RakNet `data[0]` / ENet `ENetEventType`） | 備註 |
|---:|---|---|
| `1` | RakNet `0x10` (`ID_CONNECTION_REQUEST_ACCEPTED`)；ENet connect 成功設 `this+4=1` | RakNet 設 timeout `30000` ms |
| `2` | RakNet `0x11` (`ID_NEW_INCOMING_CONNECTION` / `0x12`?) | Server 端新連線 |
| `3` | RakNet `0x12` | 連線階段事件 |
| `4` | RakNet `0x14`/`0x15`（斷線/連線失敗）；ENet `ENET_EVENT_TYPE_DISCONNECT` (`2`) | 斷線 |
| `5` | RakNet `0x2A`；ENet 未連線 UDP 且 `buf[0]==0x0A`（`sub_C6FD50`） | 打洞/探測回應（payload 從 `data+1` 起） |
| `6` | RakNet `0xD1` (`ID_USER_PACKET_ENUM`+…)；ENet receive 且 `data[0]==0xD1` | **遊戲封包**（payload 為 `CPacketDecomposer` 資料） |
| `7` | RakNet/ENet `0xD2` | 次要遊戲/控制封包 |

RakNet 接收入口：`sub_C70A50`（`0x00C70A50`, L1023807，Receive thread callback）。
ENet 接收入口：`IFSP2PNetClient::sub_C6FBE0`（`0x00C6FBE0`, L1023101，呼叫 `enet_host_service`）。

### 所有 P2P 遊戲發送皆為 Reliable（objdump 已驗證）

三個遊戲層發送包裝：
- `sub_A1A8D0`（`0x00A1A8D0`, L737750）
- `sub_A57890`（`0x00A57890`, L762996）
- `sub_A57A80`（`0x00A57A80`, L763051）

雖然部分呼叫點（如 `0x00A4CB90` pid `1038`、`0x00A4E620` pid `1001`）在第 3 參數傳 `0`，但 `objdump` 顯示：
- `0x00A1A9AA`: `push 1`
- `0x00A57A3A`: `push 1`

兩者皆**忽略傳入的可靠性參數**，硬編碼 `reliable = 1`：
- **RakNet**：`sub_C70CE0`（client, L1023899）、`sub_C70FF0`（server broadcast, L1024051）、`sub_C710F0`（server unicast, L1024100，peer 表 `this+56`、stride 12、上限 12）：在 composer 資料前加上 **`0xD1`**，`RakPeer::Send(..., priority=HIGH(3)? /*內部常數*/, reliability=RELIABLE_ORDERED, channel=0, ...)`；broadcast 位址為 `(-1, 0xFFFF, true)`。
- **ENet**：`sub_C77A10(buf, len+1, 1)` = `enet_packet_create(..., ENET_PACKET_FLAG_RELIABLE)`（`0x00C77A10`, L1028916），`sub_C75450(peer, 0, packet)` = `enet_peer_send` channel 0（`0x00C75450`, L1026838），再呼叫 `sub_C77830` = `enet_host_flush`（`0x00C77830`, L1028800）。

> 對私服實作的意義：實作 Host 或中繼時，**不需要**實作 unreliable/unsequenced 遊戲資料通道；所有 `0xD1` 遊戲封包走 reliable ordered channel 0 即可（信心度：已驗證）。

## 3. RakNet 版本線索

`.rdata` 中 RakNet 字串位於 `0x010C2474..0x010C5AD8`，包含：
- `RakNet` command parser、`PacketConsoleLogger`、`PacketLog%i.csv`
- `ID_MODIFIED_PACKET` (`0x010C3C3C`)、`ID_NAT_SEND_OFFLINE_MESSAGE_AT_TIME` (`0x010C41AC`)
- `SEND_TIME` (`0x010C5AD8`)

為早期 RakNet 3.x 世代（含 `ID_NAT_SEND_OFFLINE_MESSAGE_AT_TIME` 等舊枚舉）。由於客戶端預設 `net_type=0` 會連到**房長（Host）玩家的 RakNet**，私服若只做 TCP 中繼而不模擬 RakNet peer，需確保房長端能正常接受其餘玩家的 RakNet 連線（或在 `32100` 指定 `net_type=2` 改用 ENet，並自行實作下節的 ENet 變體）。

## 4. ENet 後端：**不是**標準 ENet 1.2 / 1.3 線上格式（已驗證）

`0x00C74500..0x00C781DF` 是靜態連結的 ENet（含標準 `win32.c`：`sub_C78070` = `enet_socket_send`，`sub_C78110` = `enet_socket_receive`）。但 protocol 屬於 **ENet 1.1 風格標頭 + 1.2 命令集合的過渡／修改版**，與現成 `enet` 1.3 套件**不相容**：

| 特性 | 標準 ENet 1.3 | 本客戶端（`sub_C769D0` / `sub_C77580`） | 證據 |
|---|---|---|---|
| Datagram 前綴 | `u16 peerID`（有 checksum 時前置 4B CRC32） | **固定前置 `u32 connectID`（little-endian，不換位元組序）**；**無 CRC/checksum** | `0x00C769D0` L1028115 比對 `peer+8`；`0x00C77580` L1028773 直接寫入 |
| `peerID` 位置 | `+0` | **`+4`（big-endian u16）** | L1028092 `ntohs(*(u16*)(v4+4))` |
| Flags | `0x8000` sentTime, `0x4000` compressed | 僅使用 **`0x8000` sentTime**；peerID mask `0x7FFF`；`0x7FFF` 為無 peer（connect） | L1028093–1028096 |
| `sentTime` | 可選 `u16 BE` | 有 `0x8000` 時位於 **`+6..7`**；命令從 `+6`（無 sentTime）或 `+8`（有 sentTime）開始 | L1028123；`0x00C77580` L1028776–1028786（iov[0].len = 6 或 8） |
| Session ID / 壓縮 | 有 `incomingSessionID/outgoingSessionID` | **無 session ID、無 range coder 壓縮** | `C75AF0`/`C76580` 無 session 檢查 |
| MTU 欄位 | CONNECT 中為 `u32` | CONNECT / VERIFY_CONNECT 中為 **`u16 BE` @ `cmd+6`**，clamp 到 `[576, 4096]` | `C75AF0` L1027352–1027361；`C76580` L1027819–1027830 |
| 接收緩衝 | `host->packetData` | `host+1876`，最大 **4096 bytes**（`ENET_MTU_MAX=4096`） | `C769D0` L1028066–1028070 |

### ENet 命令大小表（`dword_118D230` @ `0x0118D230`）

所有 command header 皆為 4B（`u8 cmd_and_flags`、`u8 channelID`、`u16 reliableSequenceNumber BE`），body 整數除 `connectID` 外皆為 big-endian：

| cmd | 名稱 | 總大小（bytes） | 與 1.3 差異 |
|---:|---|---:|---|
| 1 | `ACKNOWLEDGE` | 8 | 同 |
| 2 | `CONNECT` | **40 (`0x28`)** | `hdr(4) + outgoingPeerID(u16@4) + mtu(u16@6) + windowSize@8 + channelCount@12 + inBW@16 + outBW@20 + throttleInterval@24 + throttleAccel@28 + throttleDecel@32 + connectID@36 (LE)` |
| 3 | `VERIFY_CONNECT` | **36 (`0x24`)** | `hdr(4) + outgoingPeerID(u16@4) + mtu(u16@6) + windowSize@8 + channelCount@12 + inBW@16 + outBW@20 + throttleInterval@24 + throttleAccel@28 + throttleDecel@32` |
| 4 | `DISCONNECT` | 8 | 同 |
| 5 | `PING` | 4 | 同 |
| 6 | `SEND_RELIABLE` | 6 (+data) | 同 |
| 7 | `SEND_UNRELIABLE` | 8 (+data) | 同 |
| 8 | `SEND_FRAGMENT` | 24 (`0x18`) (+data) | 同 |
| 9 | `SEND_UNSEQUENCED` | 8 (+data) | — |
| 10 | `BANDWIDTH_LIMIT` | 12 (`0x0C`) | 同 |
| 11 | `THROTTLE_CONFIGURE` | 16 (`0x10`) | 同 |

- 命令編號 `>= 12` 直接丟棄（`C769D0` L1028133 `if (v16 >= 0xC) break`）。
- Peer 結構大小 **340 bytes**（`340 * peerID`，`C769D0` L1028105）；channel 結構 **56 bytes**（`C75AF0` L1027327）。
- `channelCount` 合法範圍 `1..255`（`C75AF0` L1027282 `netlong - 1 > 0xFE`）。
- 重複連線檢查：同 IP、Port 且 `connectID == cmd.connectID` 的舊 peer 會拒絕（`C75AF0` L1027290–1027293）。
- 其他對應：`sub_C77880` = `enet_host_service`（L1028818）、`sub_C75790` = dispatch（L1027022）、`sub_C75AF0` = handle_connect（L1027255）、`sub_C76580` = handle_verify_connect（L1027804，驗證 `channelCount`/`inBW`/`outBW`/`throttleInterval` 一致，windowSize clamp `[4096, 32768]`）、`sub_C77CB0` = `enet_time_get`（L1029089）、`sub_C77A90` = `enet_packet_destroy`（L1028946）。

> **實作現況（M-01）**：`server/p2p_enet.py` 已用純 Python `asyncio.DatagramProtocol` 實作上述 1.1 變體 datagram header、40B/36B `CONNECT`/`VERIFY_CONNECT`、reliable ch0 序號去重與 ACK、逾時重傳與閒置清理，供 `32102` STUN／RTT 探測使用（不需 fork ENet 即可服務 STUN 端點）。若後續要自架球局 Host/Relay，亦可重用同一份 datagram 編解碼，或 fork ENet 1.2/1.3 對齊上表。

### 未連線 UDP 探測（`0x0A` 前綴）

`sub_C6FD50`（`0x00C6FD50`, L1023197）：直接在 ENet host socket 上 `WSARecvFrom`，若 `len > 0` 且 **`buf[0] == 0x0A`（10）**，視為打洞/探測回應，觸發 `ev5`（payload 從 `buf+1` 起）並帶回來源 IP/Port。此封包不走 ENet protocol header。

## 5. P2P 路由與 NAT 打洞階段（`sub_AEDDB0` / `sub_AEC030` / `sub_AED470`）

全域路由旗標：`byte_11B1930` 與 `sub_808D30()`（`0x00808D30`, L492508）。`mgr+556` 存放每幀 tick 差值（dt）。

| 函式 | 觸發狀態 | 送出內容與介面 | 成功條件 | 信心度 |
|---|---|---|---|---|
| `sub_AEC030` (`0x00AEC030`, L835109) | **state 1**（`32102` STUN/RTT） | 經 **connected reliable `vtbl[7]`（`+0x1C`，自動加 `0xD1`）** 每 300ms 送 **9B**：`{0x30, u32 seq(mgr+276), u32 tick}`（`dword_11B6A60 != 0` 時為 27B，多帶 `mgr+560` 與 14B 名字） | 收到 `ev6`（或 `ev5`）且首碼 `0x30`、`@1..4 == seq`：從 **`@9..24` 讀 `pub_ip`、`@25..26` 讀 LE `pub_port`**；收滿 **5 次**送 `32103` 並對 ENet STUN 端 `DISCONNECT` | 已驗證 |
| `sub_AEC6B0` (`0x00AEC6B0`, L835239) | **state 2/3**（`32106` peer 打洞） | 經 **unconnected `vtbl[9]`（`+0x24`）**（ENet raw UDP `0x0A` / RakNet `0x2A`）對各 peer 的公網＋區網位址發 24B `{0x31 '1' / 0x32 '2', ...}` | 每 peer 收滿 8 次或 8s 逾時 → 送 `32107`（含 `obs_ip:obs_port`、`recv_cnt`、`rtt_sum`） | 已驗證 |
| `sub_AED470` (`0x00AED470`, L835489) | **state 4**（`32108` 上傳測速） | 經 **unconnected `vtbl[9]`（`+0x24`）** 以 `mgr+532 * 1024 / 8 / peer_cnt` B/s（`mgr+532` 單位為 **kbps**，L835531）對各 peer 打洞位址發 **200B** `{0x61 'a', char[15] 本機名稱, u32 seq, 0...}` | **對端不回包**；雙方同時互發，各自以對端封包序號去重、統計首包後 500..1300ms 窗口收到的 `ev5` `0x61` 封包數，1500ms 後送 `32109`（`speed = 1600*cnt/0.8` **bits/s**，L836462） | 已驗證 |
| `sub_AEDBA0` / `sub_AEDB20` (`0x00AEDBA0`, L835643) | **state 5**（`32112 @4==0` 玩家 Host） | `sub_AEEA20` 設 `mgr+464=1`、`mgr+468=CLogicLayer_Host+4` 並綁 `mgr+404`；state 5 tick（`sub_AEDB20`）就緒後呼叫 `sub_AEDBA0`：對 peer 表每筆非空 `obs_ip:obs_port`（`+92/+120`）呼叫 `IFSP2PNetServer::vtbl[5]`（`sub_C70710`）直接 `sendto` **5B 零值 raw UDP** 預打洞，並觸發 `vtbl[1](this,-2,ip,port)` | `sub_AEDB20` 送 `32113{seq,0,0}`（8s 逾時送 `-1` 並清 `mgr+404=0`） | 已驗證 |
| `sub_AEDD10` (`0x00AEDD10`, L835685) | **state 6**（`32114` Client 連玩家 Host） | 重設計時並以 `sub_AEBDD0(role=5, mgr+404, mgr+168)` 重用 UDP socket，`CONNECT` 至 `32114 @4..21` 指定的 `(ip,port)` | `IsConnected()` 為真即送 `32115{seq,0}`（5s 逾時送 `-1`），state 歸 0 保留連線供 Game 使用 | 已驗證 |
| `sub_AEDDB0` (`0x00AEDDB0`, L835709) | **state 7/8**（`32112 @4!=0` **僅官方 HSServer** Client） | 經 **connected reliable `vtbl[7]`** 每 700ms 送 **45B** `{0x35 '5', 11×i32 規則（含地圖 `mgr+4752`、時間 `mgr+4760` 與 `32112 opts`）}` | 收到 HSServer `ev6` 首碼 `0x35`（`@1..2` 為 port）→ state 8 重連該 port → `IsConnected` 後送 `32113{seq,0,port}` | 已驗證 |

## 6. `CPacketComposer` / `CPacketDecomposer` 線上格式

記憶體佈局（`this` 指向 composer/decomposer 物件）：
- `this+0..3`：vtable / 管理欄位
- `this+4`：**線上緩衝起點**（長度 `0x4000`）
- `this+0x4004` (`16388`)：游標（相對於 `this+4`，初始為 `5`）
- `this+0x4008` (`16392`)：有效旗標（`sub_C6EEB0` L1022497 設 1；`sub_C6EED0` L1022504 設 0；`sub_C6EEF0` L1022511 檢查）
- `this+0x400C` (`16396`)：建構時保存的 header 備份

線上格式（放在 `0xD1` 之後，或 Observer TCP `9004` 的 composer 區段）：

| 相對 `this+4` 偏移 | 型別 | 說明 |
|---:|---|---|
| `+0` | `u8 checksum` | `sum(bytes[1 .. len+4]) & 0xFF`（不含自己） |
| `+1` | `u16 id` (LE) | P2P PID（`sub_C6EFF0` L1022544 讀取） |
| `+3` | `u16 len` (LE) | **payload 長度**（不含 5B 標頭） |
| `+5` | `u8[len]` | payload |

驗證邏輯 `sub_C6EF10`（`0x00C6EF10`, L1022517）：
- 收到總長 `a3` 必須滿足 `5 <= a3 <= 0x4000`（16384）。
- 計算 `i = 1 .. len + 4` 的 u8 總和（mod 256），不等於 `byte[0]` 則回傳 0（註：上層 `sub_A28000` L743399 在某些路徑未檢查此回傳值，實作接收端仍應嚴格計算 checksum）。
- `sub_C6F020`（L1022553）回傳總封包長（`len + 5`）。

### 基本型別讀寫函式對照（全部已驗證）

| 型別 | Decomposer（讀） | Composer（寫值 / 寫指標） | 位元組序 |
|---|---|---|---|
| `u8` / `i8` | `sub_C6F0E0` (L1022586) / `sub_C6F320` | `sub_C6F680` (L1022821) / `sub_C6F8C0` / `sub_C6F640` | 1B |
| `u16` | `sub_C6F140` (L1022600) | `sub_C6F5C0` (L1022788) / `sub_C6F600` / `sub_C6F580` | LE |
| `u32` / `i32` | `sub_C6F1A0` (L1022615) / `sub_C6F200` / `sub_C6F260` (L1022645) | `sub_C6F740` / `sub_C6F780` (L1022865) / `sub_C6F800` / `sub_C6F6C0` / `sub_C6F700` / `sub_C6F7C0` | LE |
| `f32`（預設） | `sub_C6F2C0` (L1022660) | `sub_C6F880` (L1022909) / `sub_C6F840` | IEEE-754 binary32 LE |
| `bytes[N]` | `sub_C6F080` (L1022571, `memcpy` + cursor += Size) | `sub_C6F530` (L1022764) | raw |

### 自訂 16-bit float（`sub_9A7F70` / `sub_A424B0`）預設**不啟用**

- `sub_9A7F70`（`0x009A7F70`, L679219，f32→自訂 u16）與 `sub_A424B0`（`0x00A424B0`, L754627，自訂 u16→f32）：格式為 **bit15 sign、bits 11..14 exponent（bias = 7）、bits 0..10 mantissa（11 bits，隱含前導 1）**。Hex-Rays 對 `sub_A424B0` 的指數偏差反編譯曾顯示錯誤，已以 objdump 確認 bias 為 `7`。
- **啟用條件**：`dword_11B696C`（`m_Udpsizepacking`）與 **`dword_11B6A68`**。全程式**沒有任何寫入 `dword_11B6A68` 的位置**（恆為 `.bss` 初值 0），且 `clientoption.opt` 不存在使 `m_Udpsizepacking=0`。因此實際線上所有 `C6F2C0`/`C6F880` 都走 **4-byte `float`**（信心度：已驗證）。

## 7. 錄影（Replay）環狀佇列

- 錄製入口：遊戲層 vslot 63 等 handler 呼叫 `sub_A022C0`（`0x00A022C0`, L725980），在 `mgr+136` 環狀佇列寫入 16B 描述項 `{u16 id, u16 size=C6F020(), u32 tick - mgr[131], void* heap_copy}`。
- 回放消費：`sub_A01D10`（`0x00A01D10`, L725829），當 `m_Replay`（`dword_11B69A8`）開啟且 `sub_A01000()`（`0x00A01000`, L725327）回傳 `2` 時，於 `CLogicLayer_Game::sub_A15760`（`0x00A15760`, L735642）、`0x00979240`、`0x00986C80` 將封包重新餵入同一套 P2P handler。
- 觀察者旗標：`dword_11B687C` = `m_Observer`。
