# ItemShop PakNum／BML selector 與重複資產對帳

**盤點日期：2026-12-05。**
本文是範圍有限、可重現的靜態／metadata 對帳；它不是完整資產語義抽取，也不是已完成的封包／資產 master audit。

## 1. 範圍與重現方式

```bash
python3 tools/re/item_archive_join.py
python3 -m unittest tools.re.test_item_archive_join -v
```

`item_archive_join.py` 由 `tools/re/asset_inventory.json` 的完整 archive 清單挑出全部 `item*.pak`，不是 root-only
glob；本次為
**212 個 archive、9,678 個 entries**（清單中的 item archives 均在 root）。掃描前逐檔驗證 archive SHA-256 與 entry
count，讀取數字名稱
`i<code>.bml` 的 payload 到記憶體作 hash／CP950-XOR-aware XML
metadata 比較；不解出或改寫 payload，也不寫產物。七個專用回歸測試涵蓋 static branch model、manifest
join、duplicate 對帳與 client selector 的反編譯順序；這是獨立補充測試，不納入登錄的 Python
suite 計數。完整執行命令與當前 suite 範圍見 [`tools/re/README.md`](../tools/re/README.md)。

三種證據刻意分開：

1. **Client static RE**：反編譯的資料夾名稱選擇控制流程。
2. **Checkout inventory**：哪些 `i<code>.bml` 出現在完整 item
   archive 清單、各自在哪些 archive、內容 hash／可解析 metadata。
3. **Server catalog**：本地 `_scan_vfs()` 的排序、覆寫、filter 與目前載入結果。

任一層都不能單獨證明 client 的 PAK mount 順序、重複資產的 runtime winner 或官方商城規則。

## 2. `sub_9A9850` 靜態控制流程

`FreeStyleU_DEVM.exe.c` 的 `sub_9A9850`（約 L679751–679931）將 `a3` 格式化為十進位字串，再依序執行：

1. 以原始 code 查 runtime table（`sub_9B5080`）。
2. 若查無，將十進位字串**最後一個字元改成 `'1'`**，再查一次。
3. 若兩次都查無，走直接 code-path fallback：`a2==0` 時選 `item` 或（`a3 >= 2,000,000`）`item2`；`a2==1` 時選 `icon` 或
   `icon2`。其他
   `a2` 值走空字串路徑。
4. 若原始 key 或 retry key 查到 table row，另以欄名 `PakNum` 經 `sub_9B3DB0` 取值，再用 `atoi`
   轉數字。轉成 0 時回傳空字串；1 對應未加數字的
   `item`／`icon`，其他非零數字形成 `itemN`／`iconN`。

相關 helper 的可見結構：`sub_9B5080`（L685320–685344）逐項比對 runtime table key，命中時即呼叫 `sub_9B5230`
並返回；`sub_9B3DB0`（L684755–684845）處理欄位查詢。這些函式足以支持上述**名稱選擇分支模型**，但尚未完整還原 table 建構、重複 key 的實際儲存／順序，亦未由此證明 archive
是如何掛載或搜尋。

`item2`／`icon2` 是「原始 key 與最後位改 1 的 retry key 都未命中」時的直接 fallback，不是所有 `code >= 2,000,000`
商品都無條件優先使用的全域規則。回傳的
`itemN`／`iconN` 是路徑／資源名稱選擇，不是 global PAK precedence。

## 3. 完整 inventory join 結果

| 對帳範圍 | 結果 |
|---|---:|
| `itemshop.txt` | 6,414 rows；6,413 unique ItemCodes；`2115051` 有兩列 |
| 完整 item archive corpus 的數字 BML | 9,479 occurrences；9,377 unique codes |
| ItemShop unique code 與同碼 BML 的交集 | 4,639 |
| ItemShop unique code 沒有同碼 BML | 1,774 |
| BML unique code 沒有 ItemShop row | 4,738 |
| 非空 PakNum rows 的「指定 archive 內有同碼 BML」 | 4,633 |
| 非空 PakNum rows 的指定 archive 同碼 miss | 1,777 = 5 個只在其他 item archive 出現 + 1,772 個在 corpus 無同碼 BML |
| 空 PakNum rows | 4；本資料沒有字面值 `0` 的 PakNum row |

每列 PakNum 對帳如下：

| ItemCode / itemshop.txt line | PakNum 所指 archive | 完整 corpus 中的同碼 BML |
|---|---|---|
| `2810111` / 1989 | `item520.pak` | `item.pak` |
| `2314711` / 2897 | `item46.pak` | `item45.pak` |
| `2115051` / 3261 | `item73.pak` | `item72.pak` |
| `2317871` / 4755 | `item199.pak` | `item9.pak` |
| `2310301` / 5243 | `item1001.pak` | `item.pak` |

四筆空 PakNum 是 `2117511`、`2100003`、`2100103`、`52110681`；其中 `2100003` 與 `2100103` 在 `item.pak`
有同碼 BML，另兩筆沒有。空值在本地
`atoi` 模型中成為 0／無指定 folder；本結果不等於已證明 client 對這些商品的最終資源行為。

另有診斷候選 `2510012`：沒有同碼 BML，但 `item.pak` 有 `i2510011.bml`。這只是 suffix 候選，**不構成 client
retry 規則或可替代 assets 的證據**。

## 4. 依反編譯分支建立的 BML-ID join 模型

以下把每個 BML unique code 依 `sub_9A9850` 可見順序歸入一個 branch：原始 ItemCode key、末位改 1 retry
key，或兩者皆未命中後的 direct fallback。exact/last-digit branches 依 itemshop PakNum 建模；`item2` 門檻套用在 direct
fallback。duplicate ItemCode row 的多個
PakNum target 保留為 ambiguous，不挑一個當「正解」。

| 模型 branch | BML unique IDs | 同碼 BML 在模型 target folder | target folder 無同碼 BML | 零／空 PakNum、無 folder | 多個 PakNum target |
|---|---:|---:|---:|---:|---:|
| exact ItemCode key | 4,639 | 4,632 | 4 | 2 | 1 |
| 最後一位改成 1 的 retry key | 4,707 | 4,689 | 16 | 0 | 2 |
| direct-code fallback | 31 | 20 | 11 | 0 | 0 |
| **合計** | **9,377** | **9,341** | **31** | **2** | **3** |

「target folder 無同碼 BML」不表示完全沒有該 ID 的 payload：前節列出五個 exact-code
BML 只出現在不同 archive 的 row-level 例子。行級 PakNum join
與 unique-BML branch join 的分母也不同；例如 `2115051` 的兩列造成 row 數與 unique ItemCode 數差異。

## 5. 重複 BML 與本地 catalog 對照

完整 item corpus 有 **100 個 duplicate BML ID groups／102 個額外 occurrences**：9 組 payload
hash 相同、91 組不同。79 個與 ItemShop
相交且有唯一非零 PakNum target 的 duplicate groups 中，target archive 的 occurrence 都存在；依 `server/catalog.py`
的 local sort／overwrite 結果比較：

- 本地 sorted-overwrite winner 與 PakNum target archive 相同：22 組；不同：57 組。
- 57 組中，56 組 hash 不同、56 組解析後 metadata 不同；其中 52 組 mesh/texture
  reference 不同、6 組 channel 不同、4 組 asset-resolvable character-type set 不同。這些分類彼此重疊。
- 44 個 path-mismatch code 存在於目前載入的 catalog；current local load 為 2,133 items。技能／訓練共 232
  entries、ItemShop text IDs
  為 6,413，均是當前 server catalog 結果，不代表官方資料。

具體差異：`2511381`（ItemShop 名稱 `慈愛之劍`）的 PakNum target 是 `item15.pak`，解析 channel 16、asset-resolvable type
`{5}`；local sorted-overwrite winner 是 `item67.pak`，解析 channel 0、type `{4}`。本地 catalog
eligibility 規則接受 target metadata、拒絕該
local winner metadata；商品目前**不在** catalog。這只顯示 local overwrite
policy 與 PakNum 對帳結果不一致，不代表 client 一定選
`item15.pak`，也不構成改用另一個 duplicate 的依據。

`2115051` 的 ItemShop row 於 line 3242／3261 重複，PakNum 分別為 72／73；前列名稱為
`俏麗頭髮`、後列名稱空白。離線 join 對 exact key 保留兩個
target。雖然 `sub_9B5080` 的反編譯本文顯示它在 runtime table scan 中遇到第一個 key
match 即返回，table 如何建構、duplicate key
是否保留及其順序尚未完全追完；因此本 audit 不把兩個 target 武斷收斂成 client winner。Server catalog 的
`text_names.setdefault()` 與 BML overwrite 是其本地實作細節，不能代替 client table semantics。

## 6. 結論邊界與下一步

- `server/catalog.py:_item_pak_sort_key()`／`_scan_vfs()` 定義的是**本地 catalog 的 deterministic scan／overwrite
  policy**。程式註解已明確限定此處不等於 client archive priority，也不選出 canonical duplicate BML winner。
- `sub_9A9850` 靜態證據顯示的是 folder-name lookup 順序與 branch，不是 client 全域 PAK mount／search
  precedence；目前未能由靜態
  lookup、asset inventory 或 loopback 測試推出重複 BML 的 runtime winner。
- `dword_11BB298` 等 runtime BSS-backed lookup/interner state 無法單由 PE 的 zero-filled BSS 還原。client table build
  path、重複 ItemCode row 的解析結果、呼叫端 `a2/a3` 來源，以及 archive mount order 仍需獨立追查。
- Inventory 是此 checkout 的 scoped metadata/signature view；第 12 章仍只對 numeric BML 做有限欄位解讀。新增的 [13
  章](13-protocol-asset-coverage-map.md) 是 repo-wide packet/asset coverage
  map，**不是**逐 payload 語義抽取或已完成的 full protocol/asset audit。沒有 Windows/Wine runtime capture、官方 archive
  precedence、官服商品政策或 stock-client 實測證據。

後續依 [13 章 §8](13-protocol-asset-coverage-map.md#8-下一輪的優先-cross-check) 先追 table loader／duplicate-key
construction
及 `sub_9A9850` callsite 的實際參數，再尋找可驗證的 client runtime／mount-order 證據；在此之前保持各 branch
miss、duplicate ambiguity 與
catalog/local-policy 差異為 open findings，不改 server 的 BML winner 或聲稱 master audit 已完成。
