# 07 — Asset system: `.pak` packs and data files

Everything the client loads from disk goes through one container format — **`PGFN`
packs** — read by the `DFile` / `DFileGPack` / `DFileGPackManager` class family
(all confirmed by `[PyClassInformer]` tags in `FreeStyleU_DEVM.exe.c`). This
document is cross-verified two ways: (a) decompiled loader code, (b) a parser
written against the real files that validates every structural invariant on all
sampled packs (header magic, entry chain, footer).

---

## 1. Inventory (client root)

**811 `.pak` files** in the client root. Families (prefix → count):

| family | count | contents (sampled) |
|---|---|---|
| `res*.pak` | 213 | UI/general textures (PNG) |
| `icon*.pak` | 213 | inventory/icon PNGs (e.g. `icon.pak` = 3,781 PNGs) |
| `item*.pak` | 210 | item icons (PNG) + per-item `iNNNNNNN.bml` |
| `sap_sp*.pak` | 32 | character animation (`.sap`, magic `SAMF`) |
| `stage*.pak` | 25 | stage meshes `NN.smd` (magic `SSKF`), positions, `stage*.txt` |
| `sap*.pak` (rest) | 18 | `sap.pak`, `sap_f.pak`, `sap_npc.pak`, `sap_kara.pak`, `sap_Wondergirls.pak`, … |
| `ui_*.pak` | ~70 | per-screen GUI: `*.bml` (XOR-FF XML) + PNG (e.g. `ui_login.pak` = 8 files, `ui_lobby.pak` = 27) |
| `skill.pak` | 1 | 555 files: PNG + extension-less skill defs + `smd`/`sap` |
| singletons | … | `text_data.pak` (game strings TSV), `script.pak` (6× bml incl. `window.bml`), `sound.pak` (`bgm.bml`, `sound.bml`, …), `mission.pak` (quest TSV), `map_text.pak` (`stage.txt`), `episode.pak`, `curse.pak`, `macroanim.pak`, `effect.pak`, `ActionSlot.pak` (camera-export text), `camera.pak` (`.cam`/`.bml`/`.xml`), `coachcard.pak`, `crowd_info.pak`, `npc.pak`, `simulator.pak` (34 bml), `specialcharacter_info.pak`, `ev_environment.pak`, `title.pak` (200 PNG), `hs_config.pak`, `gfx.pak` (0 files), `minigame.pak`, `animation_list.pak` |

Loose (non-pack) files/dirs: `game.cfg`, `Option.ini`, `FSLauncher*.exe`,
`Fullfileinfo.patch` (binary patch manifest — starts with a 64-hex SHA-256-style
digest), `HackShield/`, `sound/*.wav`, `BroadCast/`, `shader/`, `replay/`,
`snapshot/`, `dreamAI/`, `fix/`. Code also references the loose path
`FSResource\curse\curse.txt` (not shipped in this dump).

---

## 2. `PGFN` container format (verified)

```
offset  size  field
0       4     magic  "PGFN"  (LE dword 1313228624 = 0x4E464750)
4       4     version u32  (must be ≤ 2; all shipped packs = 2)
8       4     reserved = 0
12      4     reserved = 0
16      4     reserved = 0
20      4     legacy grouped-name count (0 in all v2 packs → branch unused)
24      4     fileCount u32
28      …     fileCount × entries, INTERLEAVED with their data:
              per entry:
                u32  nameLen        (includes the NUL terminator)
                u32  dataStart      (absolute; == entryPos + 16 + nameLen)
                u32  dataLen
                u32  dataEnd        (== dataStart + dataLen)
                char name[nameLen]  (NUL-terminated)
                u8   data[dataLen]  (raw file bytes, stored verbatim)
…       16    footer: "ICUS" + u32(1) + u32(0) + u32(0)
```

Key points:

- **No compression.** Payload bytes are stored exactly as on disk (PNG starts
  `\x89PNG`, `.smd` starts `SSKF`, `.sap` starts `SAMF`, camera exports are
  plain text).
- The **name table is not required to be sorted on disk** — `icon.pak`,
  `crowd_info.pak`, `Item8.pak`, `ActionSlot.pak` are sorted; `effect.pak` and
  `stage100.pak` are not. The loader **qsorts** the in-memory index by name
  (`sub_B2E6C0` → `qsort(..., 0x18 /*24*/, sub_B2E700 /*strcmp*/)`), then does
  binary search per lookup (`sub_B2EFA0`).
- The `dataStart` field is redundant (derivable) but is written and validated.

Validated parser (checks every invariant; ran against gfx/hs_config/
crowd_info/curse/icon/effect/stage100/sap/ActionSlot and all sampled packs —
entry chains always land exactly on the `ICUS` footer):

```python
import struct
def parse_pak(path):
    b = open(path, 'rb').read()
    assert b[:4] == b'PGFN', 'magic'
    ver, = struct.unpack_from('<I', b, 4); assert ver <= 2, 'version'
    count, = struct.unpack_from('<I', b, 24)
    pos, out = 28, []
    for _ in range(count):
        nameLen, dataStart, dataLen, dataEnd = struct.unpack_from('<4I', b, pos)
        assert dataStart == pos + 16 + nameLen, 'name/data contiguity'
        assert dataEnd == dataStart + dataLen, 'end == start+len'
        name = b[pos+16:pos+16+nameLen].rstrip(b'\0').decode('latin1')
        out.append((name, b[dataStart:dataEnd]))
        pos = dataEnd
    assert b[pos:pos+4] == b'ICUS', 'footer magic'
    assert struct.unpack_from('<III', b, pos+4) == (1, 0, 0), 'footer fields'
    assert pos + 16 == len(b), 'footer is last'
    return out
```

---

## 3. Loader architecture (code)

Class family (vtable addresses from `tools/out/vtables.json`):

| class | vtable | role |
|---|---|---|
| `DFile` | `0x10BA5AC` | plain `fopen`/`fread`/`fseek` wrapper (`sub_B31CC0` open, `sub_B31E10` read, `sub_B31FE0` seek, `sub_B31DC0` close). Mode nibble `flags & 0xF`: 1=read(rb), 2/4=write(wb/ab); `flags & 0xF00 == 0x100` → text mode. |
| `DFileGPack` : `DFile` | `0x10BA54C` | a file *inside* a pack; `sub_B30090(pack, packIdx, fileIdx, 1)` = open by index, `sub_B30050` open loose, `sub_B30110` open with `_ext` pack fallback, `sub_B304A0` close |
| `DFileGPackManager` | `0x10BA514` | singleton: `sub_B2EB40(path)` open by path (appends nothing), `sub_B2EA60(packIdx, …)` build `"<name>.pak"` (`sub_552D10` = string append helper, not a loader) and open, `sub_B2EDE0` close, `sub_B2E720` ctor stores `getcwd()` as base dir + `chdir` |
| `DTextParser` | `0x10BA78C` | line/keyword parser for `TOTAL … =` / `ID = …` text files (`sub_B376B0` slurp, `sub_B37D60` find keyword, `sub_B38BC0` read count, `sub_B38AD0` read key/value pair) |

Open flow (`sub_B2E0B0`, line ≈864500 region):

1. `DFile` open of `"<name>.pak"`.
2. read u32 → must equal `1313228624` (`"PGFN"`); read version → must be `≤ 2`.
3. seek to `fileSize-16`, read footer: u32 must equal `1398096713`
   (`"ICUS"` = `0x53554349`).
4. seek 0 → `sub_B2DE20` re-reads the header (the legacy grouped-name branch at
   reserved[3]≠0 is dead for v2 packs).
5. `sub_B2E340`: read `fileCount`, allocate `count × 24`-byte index records
   (`operator new[]`, count prefix + vector ctor `sub_B2D540` per record), then
   for each record: read `[nameLen][dataStart][dataLen][dataEnd]` + name,
   force-NUL the name, **seek to `dataEnd`** (skipping the interleaved data).
   Record layout: `+0 nameLen, +4 name* , +8 dataStart, +12 dataLen, +16 dataEnd`.
6. `sub_B2E6C0`: `qsort` records by `strcmp(name)`.
7. Lookups (`sub_B2EFA0`) binary-search the sorted records; callers then
   `fseek` to `dataStart` and `fread` `dataLen` bytes.

Pack-name table: global `dword_11BB298` (array of `char*`-records, name string
at `record+8`), count `dword_11BB29C`. Used to resolve pack indices → file
names (e.g. line 124661: `strncmp(name, "SPECIALK_INGAME_M", 0x11)`).

`_ext` packs: `sub_B30110` appends `"_ext"` to the pack name
(`sub_552D10(v10, "_ext")` at line 865902), map-looks the result, and falls
back to an alternate pack index — an overlay mechanism (no `*_ext.pak` files
present in this dump).

`Resource\` prefix: `sub_B2EFA0` first tries
`"Resource\\" + packName + "\\" + fileName` via `chdir` for loose overrides
before touching the pack — development override path (dir absent here).

---

## 4. Content types and encodings (empirically verified)

| ext | stored form | decode |
|---|---|---|
| `.png` | raw PNG | none |
| `.smd` | raw, magic `SSKF` (stage/skill models) | none |
| `.sap` | raw, magic `SAMF` (animation) | none |
| `.cam` / `.cpy` / camera exports | plain ASCII text (`;Camera export data…`) | none |
| `.wav` | loose files under `sound/` (not in packs) | none |
| **`.bml`** | **XOR 0xFF of XML text** (i.e. bytewise `~b`) | `sub_58E600` (line 207399): `fread` → `for(i) Buffer[i] = ~Buffer[i];` → MSXML `pDoc.CreateInstance(stru_1081060)` parse. Verified: `hs_config.bml`, `npc_info.bml`, `bgm.bml`, all `i*.bml` in `Item8.pak`, all `ui_*.bml` decode to clean `<root>…` XML. |
| `.txt` | **raw bytes, mixed encodings per file** | see below |

### Text encodings (all three verified by full decode)

- **Big5 (CP950)** — the TW localization: `text_data.pak` → `text.txt`,
  `skillshop.txt`, `achievereward.txt`, `coachcardshop.txt`,
  `trainingshop.txt`, …, **`item_text.pak` → `itemshop.txt`** *(M5 fix:
  `itemshop.txt` lives in `item_text.pak`, not `text_data.pak` — verified
  by full TOC scan of all 811 packs)* (decodes to proper
  Chinese: `第一得分`, `第一籃板` …), `episode.pak` → `episode_text.txt`,
  `mission.pak` quest TSVs, `map_text.pak` → `stage.txt`, and
  `curse.pak` → **`macrochat.txt`** (decodes to `唉,sorry,抱歉,…` / `單挑` / `呵呵`).
- **CP949 / EUC-KR extension** — `curse.pak` → **`curse.txt`** is *Korean*, not
  Chinese: decodes with **0 errors** under cp949 (euc-kr fails on 158 bytes) to
  meaningful profanity categories, e.g. `빨통\t가슴`, `유방\t가슴`
  (“breast” category). FreeStyle is a Korean-origin game; this list was never
  localized. Structure: `word \t category` per line, CRLF, `;`-prefixed
  comment lines; 665 lines / 633 distinct words / 50 distinct categories.
  (Its consumer was not located by string reference — `sub_585A10` reads a
  loose `FSResource\curse\curse.txt` into a `$;`-comment-stripped buffer
  instead, so the in-pak copy may be legacy.)
- **Plain ASCII** — `animname.txt` (`TOTAL ANIMNAMELINE = 75` / `ID = …`
  format), `ActionSlot` entries, `ppl_exportposition.txt`, macrochat's ASCII
  fragments.

`macrochat.txt` (the file the client actually loads for macros, via
`CMacroChat`): `TOTAL MACROLINE = 5` header, then `ID = n <a>,<b>,<c>,` —
comma-separated macro phrases, mixed ASCII + Big5.

---

## 5. Data-file pipelines in code

| data | pack → file | loader |
|---|---|---|
| game strings | `text_data.pak` → `text.txt` (`CodeName\tCodeText`) | generic text readers (`sub_42FF80` name lookups everywhere in UI code) |
| item shop | `text_data.pak` → `ItemShop.txt` (`ItemCode\tPakNum\tItemName\tComment`) | `sub_9B49D0` with key column `ItemCode` (line ≈212540) |
| skill shop | `text_data.pak` → `skillshop.txt` (`SkillNo\tKind\tName\tComment\tDescription`) | `sub_9B49D0` with keys `SkillNo`,`Kind` |
| macros | `curse.pak` → `macrochat.txt`; `macroanim.pak` → `animname.txt` | `CMacroChat::sub_AE9E60` → `sub_AEA0A0` (`DFileGPack` open) → `sub_AEA440`/`DTextParser` |
| GUI | `ui_*.pak`, `script.pak` → `*.bml` | `sub_58E1D0` → `DFileGPack` open → `sub_58E600` invert + MSXML |
| BML anywhere | any pack → `*.bml` | same invert-then-MSXML path; other BML readers (`DTextParser::sub_B376B0`) slurp raw — those consumers handle plain (non-inverted) sources |
| config | loose `game.cfg` | `sub_5AA590` (line ≈212490: `"(game.cfg)"` → parse) |

`DTextParser` keyword grammar (seen in `sub_AEA2A0`): find
`"TOTAL ANIMNAMELINE ="` → `sub_B38BC0` reads the integer → loop `n` times:
find `"ID ="` → `sub_B38AD0(...,2,...)` reads two ints → `sub_B37A60` reads the
rest-of-line string. Same pattern drives `macrochat`/`animname`-style files.

---

## 6. What the server needs from assets

- **Nothing at runtime** — packs are client-side. The server never serves
  `PGFN` data (the 2013 client downloads patches from
  `patch2k8.fsonline.com.tw`, out of scope).
- **Seeding (M5, now in use):** `tools/seed_defs.py` extracts
  `item_text.pak` → `itemshop.txt` and `text_data.pak` → `skillshop.txt`
  (Big5 → UTF-8) into `server/src/db/seed_defs.sql` (idempotent
  `INSERT OR IGNORE`), executed by `migrate()` — `item_defs` gets6416
  rows, `skill_defs`81 unique `SkillNo`s (the141 TSV rows repeat per
  `Kind`). **Still optional:** `mission.pak` quest tables, `map_text.pak`
  → `stage.txt` (stage index ↔ pak number ↔ name), `curse.pak` →
  `curse.txt`/`macrochat.txt` if the server wants a chat filter (decode
  with cp949 / Big5 respectively).
- All of these are plain TSV once extracted with the parser in §2; no
  server-side XOR/decryption is involved.

---

## 7. Evidence index (decompile line numbers in `FreeStyleU_DEVM.exe.c`)

| fact | location |
|---|---|
| `sub_552D10` = string append (`".pak"`), not loader | 175180 |
| `DFileGPackManager::sub_B2EA60` builds `name+".pak"` | ~865095 |
| magic checks `1313228624` (PGFN) / version ≤ 2 | `sub_B2E0B0`, `sub_B2DE20` |
| footer magic `1398096713` (ICUS) + 3 u32s | `sub_B2D2E0` |
| 24-byte index records, seek-to-dataEnd skip | `sub_B2E340`, `sub_B2D540` |
| qsort by strcmp | `sub_B2E6C0` / `sub_B2E700` |
| binary search by name | `sub_B2EFA0` (record `+4` = name) |
| `_ext` pack fallback | `sub_B30110` (line 865902) |
| `Resource\` loose override + chdir | `sub_B2EFA0`, `sub_B2E870` (getcwd in mgr ctor) |
| **BML invert loop** `Buffer[i] = ~Buffer[i]` + MSXML | `sub_58E600` line 207399–207445 |
| CMacroChat loads `curse`/`macrochat.txt` + `macroanim`/`animname.txt` | `sub_AE9E60` line 834092 |
| loose `FSResource\curse\curse.txt` fallback reader | `sub_585A10` line 212431 |
| item/skill text loaders with column keys | lines ≈212540–212600 |
