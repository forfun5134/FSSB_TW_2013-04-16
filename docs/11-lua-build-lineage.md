# 11 — Lua source／bytecode build-lineage audit

> 本頁只記錄倉庫內可重現的靜態證據。它不是官方建置規格，也不宣稱已從目前 `.lua` 重建或驗證任何 `.lub`。原始 Lua／bytecode／Batch 資產未修改。

## 摘要與結論

- `work_dreamAI/Script/` 有 **71 個 `.lua`**（21,069 source lines）；`dreamAI/script/` 有 **32 個 `.lub`**。
- 以 Lua bytecode 內嵌的 debug source-name 字串做 Windows-style case-insensitive path 對帳，**63/71 個 source path** 出現在至少一個 `.lub`；另 **8 個**沒有在目前 32 個 artifact 中找到相符 debug source name。這是 path/name 關聯，不是 content/hash 相等證明，也不能單獨判斷 source 是否 unused、template 或功能缺漏。
- **32/32 個 `.lub`** 都有 magic bytes `1B 4C 75 61`；目前 header 組合：`1b 4c 75 61 50 01 04 04 04 06 08 09`。Lua 5.0 bytecode version marker 為 `0x50`、format 為 `0x01`。
- 僅 **19 組** source／`.lub` 在相對路徑與 stem 上完全相同；多數 artifact 的 debug source map 是多對一／一對多，不能按檔名假設一份 source 對一份 bytecode。
- JCE README 的版本宣告、同目錄 compiler、同目錄 DLL 和 bytecode header **互相衝突**；README 提到的 `dreamAI_compile.bat` 不在 checkout。原始 compile command、完整 input ordering、flags、compiler provenance、source-bytecode content identity 均未能確證。

## 建置工具版本證據（靜態）

| 證據物 | 觀察 | 可支持／不能支持的結論 |
|---|---|---|
| `work_dreamAI/Batch/JCE_README.txt` | 2007-09-05 註記；宣稱 `luac.exe` version **5.1**；來源 `../work_dreamAI/script`、輸出 `../dreamAI/`，並列出 `dreamAI_compile.bat`。 | Windows 路徑大小寫可與 checkout 的 `work_dreamAI/Script/` 對應；路徑與指令仍是 README claim，無法取代缺失的 batch file 或驗證工具實際版本。 |
| `work_dreamAI/Batch/luac.exe` | 目前二進位含 `Lua 5.0` 字串，且 PDB pathname suffix 指向 `lua-5.0\Release\luac.pdb`。 | 與 README 的 5.1 宣告不一致；只說明這個 checked-in EXE 的內嵌標記，不能證明它就是原 `.lub` 的產生者或完整可重現 build。 |
| `work_dreamAI/Batch/lua5.1.dll` | 內嵌版本字串為 **Lua 5.1.1**；是另一個檔案。 | 不足以證明 `luac.exe` 使用它、遊戲載入它，或它曾產生目前 `.lub`；用途仍未知。 |
| `dreamAI/script/*.lub` | 32/32 個 header 均為 Lua 5.0 marker `0x50`, format `0x01`（header 見下表）。 | 強烈支持目前 artifact 是 Lua 5.0 格式；不驗證其 chunks 可由現有 runtime 執行，也不提供 byte-for-byte source match。 |
| Client 靜態字串 | `FreeStyleU_DEVM.exe.c` 的 client binary/decompilation 有 `Lua 5.0` 字串。 | 與 `.lub` 版本相容的靜態線索，不是執行期載入／執行測試。 |
| `work_dreamAI/Batch/dreamAI_compile.bat` | **缺失**；全 checkout 的既有檔案搜尋未找到 `.bat`／`.cmd`。 | 無法恢復 README 所述實際命令、參數、輸入順序、錯誤處理或輸出覆寫政策。 |

**操作決定：** 不以 5.1 DLL、README 宣告或 `luac.exe` 單一版本字串猜選 compiler；在原始 build script／可信 toolchain／stock-client 驗證到位前，不執行 compiler，也不覆寫任何 `.lub`。

## `.lua` → `.lub` embedded source-name 對照（完整 71-source inventory）

資料來源是各 `.lub` 中的可列印 Lua debug source-name。工具將路徑分隔符正規化，並以 case-insensitive key 對應此 Windows 專案的 source tree；表中的 `.lub` 路徑相對於 `dreamAI/script/`。SHA-256 欄是本次盤點資產的 fingerprint，不構成 source／bytecode 內容對應或相等的證明。

| Source `.lua`（相對 `work_dreamAI/Script/`） | Source SHA-256 | 出現該 source-name 的 `.lub` artifact（相對 `dreamAI/script/`） |
|---|---|---|
| `agentprofile.lua` | `5e516cc8606fad1ef20953aa4ac75139aedf871f80f739ebb3101eb5166c7e21` | `init.lub`, `minigame/2PointShoot.lub`, `minigame/3PointShoot.lub`, `minigame/Block.lub`, `minigame/Boxout.lub`, `minigame/DiveCatch.lub`, `minigame/DoubleClutch.lub`, `minigame/Faceup.lub`, `minigame/PowerDrible.lub`, `minigame/Rebound.lub`, `minigame/Screen.lub`, `minigame/Shootmark.lub`, `minigame/Steal.lub`, `minigame/TipinShoot.lub`, `practice/ai_dunk.lub`, `practice/ai_jumpshoot.lub`, `practice/ai_jumpshoot_for_block.lub`, `practice/ai_layup.lub`, `practice/ai_pass.lub`, `practice/null.lub`, `tutorial/block.lub`, `tutorial/break.lub`, `tutorial/faceup.lub`, `tutorial/interrupt.lub`, `tutorial/null.lub`, `tutorial/pass.lub`, `tutorial/rebound.lub`, `tutorial/screen.lub`, `tutorial/screen_new.lub`, `tutorial/shoot.lub`, `tutorial/steal.lub`, `tutorial/through.lub` |
| `init.lua` | `6aae01b7b868e9631915c58cc6db014dcb2207d8266a7042971c4b12c0566595` | `init.lub` |
| `minigame/2Pointshoot/AgentProfile.lua` | `ad4ec8a1181d34d769fd029b56cf8e5699740bff2132800fddb157e26cd5b2ab` | —（沒有與目前 source tree 相符的 embedded source-name hit） |
| `minigame/2Pointshoot/PositionAction.lua` | `78cfa53ac921361c66eb5995f92d1c3b280e05cd011ffac91a883baf8678ec7c` | `minigame/2PointShoot.lub` |
| `minigame/2Pointshoot/Scenario.lua` | `c1819880f35d3025d2833a81123228fd90fd14d49f089f5a4e965b0a2a8ee783` | `minigame/2PointShoot.lub` |
| `minigame/3Pointshoot/AgentProfile.lua` | `ad4ec8a1181d34d769fd029b56cf8e5699740bff2132800fddb157e26cd5b2ab` | —（沒有與目前 source tree 相符的 embedded source-name hit） |
| `minigame/3Pointshoot/PositionAction.lua` | `78cfa53ac921361c66eb5995f92d1c3b280e05cd011ffac91a883baf8678ec7c` | `minigame/3PointShoot.lub` |
| `minigame/3Pointshoot/Scenario.lua` | `0d15db12865a0b39bb61311ec2ac7dfbbc8b5025dae9f9e46319bfb9e8c42809` | `minigame/3PointShoot.lub` |
| `minigame/Action.lua` | `ef226974cdb02a15f833bece0520c58b908c351d53bbc610d4efdfa93ef31dc8` | `minigame/2PointShoot.lub`, `minigame/3PointShoot.lub`, `minigame/Boxout.lub`, `minigame/DiveCatch.lub`, `minigame/DoubleClutch.lub`, `minigame/Rebound.lub`, `minigame/TipinShoot.lub` |
| `minigame/base.lua` | `cfa0ea067055b2bedced939484d89b210fd0aecba143e939190c9b04b813e93e` | —（沒有與目前 source tree 相符的 embedded source-name hit） |
| `minigame/Block/Scenario.lua` | `cb6ae32d0fecebc8dd2c93aa6c24d24c4f1edc6421220476cdafcc7732c06b42` | `minigame/Block.lub` |
| `minigame/Boxout/AgentProfile.lua` | `ad4ec8a1181d34d769fd029b56cf8e5699740bff2132800fddb157e26cd5b2ab` | —（沒有與目前 source tree 相符的 embedded source-name hit） |
| `minigame/Boxout/PositionAction.lua` | `e3f40deba27afbfe3d2fbc18387b476dbb05b3dc1bc6d5bb59a327ec244fa35d` | `minigame/Boxout.lub` |
| `minigame/Boxout/Scenario.lua` | `5530b8b522f27539570eeec33227e76c9cf2d5c25c3acd13bf747078e61e0064` | `minigame/Boxout.lub` |
| `minigame/Common_Func.lua` | `0c599db1d3748edebb047b7c0bddb7551093a816d60a2bdacd96254829b19667` | `minigame/2PointShoot.lub`, `minigame/3PointShoot.lub`, `minigame/Block.lub`, `minigame/Boxout.lub`, `minigame/DiveCatch.lub`, `minigame/DoubleClutch.lub`, `minigame/Faceup.lub`, `minigame/PowerDrible.lub`, `minigame/Rebound.lub`, `minigame/Screen.lub`, `minigame/Shootmark.lub`, `minigame/Steal.lub`, `minigame/TipinShoot.lub` |
| `minigame/Divecatch/AgentProfile.lua` | `ad4ec8a1181d34d769fd029b56cf8e5699740bff2132800fddb157e26cd5b2ab` | —（沒有與目前 source tree 相符的 embedded source-name hit） |
| `minigame/Divecatch/PositionAction.lua` | `e5cc3fe1218683966f74103bb4d25ed1e670545080140fa2d27c9db249412da4` | `minigame/DiveCatch.lub` |
| `minigame/Divecatch/Scenario.lua` | `a04628db0291f91e5ba127c9b93a567554aac3d2766d6fd2b6836968a4e604d3` | `minigame/DiveCatch.lub` |
| `minigame/Doubleclutch/AgentProfile.lua` | `55c391792e7b782f0600ee1280ea2def0626bd9d8f543ad5bb9fe98fa05de665` | `minigame/DoubleClutch.lub` |
| `minigame/Doubleclutch/PositionAction.lua` | `7c3d6941d7286436562f423d1c6841f145ba009996bc9d1f862f089c8a1e385a` | `minigame/DoubleClutch.lub` |
| `minigame/Doubleclutch/Scenario.lua` | `08a78556b3a8b1a2a8add19dd8da659ff4164f0e9f1b9b706b1a3264cf79ba3d` | `minigame/DoubleClutch.lub` |
| `minigame/Faceup/Scenario.lua` | `6784edcd2d02617bc131af7180af511b9eaefd91692bb44a950e03f0b0f6354a` | `minigame/Faceup.lub` |
| `minigame/Minigame_Action.lua` | `b8e32db689a08317a4b93deec1ebe124d749c729e7fb56354822a717398fb500` | `minigame/2PointShoot.lub`, `minigame/3PointShoot.lub`, `minigame/Block.lub`, `minigame/Boxout.lub`, `minigame/DiveCatch.lub`, `minigame/DoubleClutch.lub`, `minigame/Faceup.lub`, `minigame/PowerDrible.lub`, `minigame/Rebound.lub`, `minigame/Screen.lub`, `minigame/Shootmark.lub`, `minigame/Steal.lub`, `minigame/TipinShoot.lub` |
| `minigame/Minigame_AgentProfile.lua` | `ad4ec8a1181d34d769fd029b56cf8e5699740bff2132800fddb157e26cd5b2ab` | —（沒有與目前 source tree 相符的 embedded source-name hit） |
| `minigame/Powerdrible/Scenario.lua` | `5a64a2a6c01fc887044ca096fcdf6cfa249b1a4ab4b1bf6aa797e6e23d1b6035` | `minigame/PowerDrible.lub` |
| `minigame/Rebound/AgentProfile.lua` | `ad4ec8a1181d34d769fd029b56cf8e5699740bff2132800fddb157e26cd5b2ab` | —（沒有與目前 source tree 相符的 embedded source-name hit） |
| `minigame/Rebound/PositionAction.lua` | `eca119b4c2ce338c42a14940b45411b8dd30de1771f6731906f45e755600f9f9` | `minigame/Rebound.lub` |
| `minigame/Rebound/Scenario.lua` | `b9e5428180a8a82660b4553804f32d091af8d063b1fb33a076941f33ab3a7725` | `minigame/Rebound.lub` |
| `minigame/Screen/Scenario.lua` | `addd4a9e792ebbffe7a36e8915808e22932fc732a87aed66521f7815b95463ab` | `minigame/Screen.lub` |
| `minigame/Shootmark/Scenario.lua` | `5e83784867d723d4e1b4a65b44128d0bd258113208d46e1617fd38c8adcb0dd7` | `minigame/Shootmark.lub` |
| `minigame/Steal/Scenario.lua` | `f8cffa6f572347b46169c8f6e836e427896e5d14bc50e3628273a29a691c5ea3` | `minigame/Steal.lub` |
| `minigame/TipinShoot/AgentProfile.lua` | `aca296d7cf6fc593c3419cfcabc14d912e464b14f2745adad240344d01950368` | —（沒有與目前 source tree 相符的 embedded source-name hit） |
| `minigame/TipinShoot/PositionAction.lua` | `6c9b84bec6b4592aefe7579b3d92dd99378bff3e9ab3365da1d48b148a7acc90` | `minigame/TipinShoot.lub` |
| `minigame/TipinShoot/Scenario.lua` | `2c02ea493b1c61916f05141ec4752718fc6916144b74a6ad84ad469480262408` | `minigame/TipinShoot.lub` |
| `position/CenterAgentProfile.lua` | `74fa9fbf16e73357ddcaac47866d8c7267d59ec2f461eb968bc980c9060e09a3` | `init.lub` |
| `position/CenterAI.lua` | `63887a0f73e31f4ee13dc0e7da1f942f62da0f35f9bd4fe17a9278add85da5fa` | `init.lub`, `minigame/2PointShoot.lub`, `minigame/3PointShoot.lub`, `minigame/Boxout.lub`, `minigame/DiveCatch.lub`, `minigame/DoubleClutch.lub`, `minigame/Rebound.lub`, `minigame/TipinShoot.lub` |
| `position/CenterProfile.lua` | `782db4e824489c2bd790a8c12469a1f1d53fac300c29002596e41b5a2ed9dfb7` | `init.lub`, `minigame/2PointShoot.lub`, `minigame/3PointShoot.lub`, `minigame/Boxout.lub`, `minigame/DiveCatch.lub`, `minigame/Rebound.lub`, `minigame/TipinShoot.lub` |
| `position/ForwardAgentProfile.lua` | `9800901e0d4a0eac0da17f2a4266fa68a743d39ac73a94919821ecf8722cde94` | `init.lub` |
| `position/ForwardAI.lua` | `37c3416099bae340c1cd903ba87ecc9225cbfaf66782ba580f1e02ee7f57dc65` | `init.lub`, `minigame/2PointShoot.lub`, `minigame/3PointShoot.lub`, `minigame/Boxout.lub`, `minigame/DiveCatch.lub`, `minigame/DoubleClutch.lub`, `minigame/Rebound.lub`, `minigame/TipinShoot.lub` |
| `position/ForwardProfile.lua` | `e6cd4d1e7337bf161d25a05b88aefca556ab25d67830087940eb5523fd771435` | `init.lub`, `minigame/2PointShoot.lub`, `minigame/3PointShoot.lub`, `minigame/Boxout.lub`, `minigame/DiveCatch.lub`, `minigame/Rebound.lub`, `minigame/TipinShoot.lub` |
| `position/GuardAgentProfile.lua` | `a76caf27dabad29e2cf38056bbbb69280f5ffe8472f692cf1a5eac6cdc76faa6` | `init.lub` |
| `position/GuardAI.lua` | `2a1f5d03b64e2f2431efb1fd07f900da3ab9cb6f7f1d4acaaf78edac1749e073` | `init.lub`, `minigame/2PointShoot.lub`, `minigame/3PointShoot.lub`, `minigame/Boxout.lub`, `minigame/DiveCatch.lub`, `minigame/DoubleClutch.lub`, `minigame/Rebound.lub`, `minigame/TipinShoot.lub` |
| `position/GuardProfile.lua` | `21b5e4106523694ce9b963de0f9aa80345010b85804dedf8aac8caab90462e00` | `init.lub`, `minigame/2PointShoot.lub`, `minigame/3PointShoot.lub`, `minigame/Boxout.lub`, `minigame/DiveCatch.lub`, `minigame/Rebound.lub`, `minigame/TipinShoot.lub` |
| `position/ProfileFunc.lua` | `7348acd0e370ef14f881c608f29c3358f16dc99aec3b87274a225c6a1af4c7dd` | `init.lub`, `minigame/2PointShoot.lub`, `minigame/3PointShoot.lub`, `minigame/Boxout.lub`, `minigame/DiveCatch.lub`, `minigame/DoubleClutch.lub`, `minigame/Rebound.lub`, `minigame/TipinShoot.lub` |
| `practice/ai_dunk.lua` | `9cbde5ef3535949dccc8d1b7c9d3e602d755bd7ef7d707c13de49370802964ca` | `practice/ai_dunk.lub` |
| `practice/ai_jumpshoot.lua` | `fd7721a0f53b1493eff58c2995f24b130fe0d20014ebb69556612f05887dfc35` | `practice/ai_jumpshoot.lub` |
| `practice/ai_jumpshoot_for_block.lua` | `e152bcc48577de83306354f3ab97c09567d435c83377253c66e9554184e094c5` | `practice/ai_jumpshoot_for_block.lub` |
| `practice/ai_layup.lua` | `5847f6c741ae21c9e4015048bfd32f8c5061f5e7d201cb30be05b3211e3246ab` | `practice/ai_layup.lub` |
| `practice/ai_pass.lua` | `f5f5d48f31b2f1e2604b55ca4282c34cc9de1ce27e429f26d145d8d89c1cadba` | `practice/ai_pass.lub` |
| `practice/null.lua` | `101c004cd167cb6ab7202d9996ab81bcb7facf495577572c137022e3843eb9b5` | `practice/null.lub` |
| `practice_const.lua` | `6a299140356ab99220b2d05d51f16840649c6b3121422f60ad42a75b18079c9f` | `practice/ai_dunk.lub`, `practice/ai_jumpshoot.lub`, `practice/ai_jumpshoot_for_block.lub`, `practice/ai_layup.lub`, `practice/ai_pass.lub`, `practice/null.lub` |
| `practice_functions.lua` | `b55f7d1fad1871c448d67b2530970faef3fd76d6b30e5aa325f3fe68dc287d15` | `practice/ai_dunk.lub`, `practice/ai_jumpshoot.lub`, `practice/ai_jumpshoot_for_block.lub`, `practice/ai_layup.lub`, `practice/ai_pass.lub`, `practice/null.lub` |
| `practice_profile.lua` | `3580d0303e16efac327946cd7755522ca585490f55382614d20caae3a241a352` | `practice/ai_dunk.lub`, `practice/ai_jumpshoot.lub`, `practice/ai_jumpshoot_for_block.lub`, `practice/ai_layup.lub`, `practice/ai_pass.lub`, `practice/null.lub` |
| `system_const.lua` | `8e9c064aee3fc3870bbdd2df1f66951d896ecc33f0db8ec9187fdb5065319a8b` | `init.lub`, `minigame/2PointShoot.lub`, `minigame/3PointShoot.lub`, `minigame/Block.lub`, `minigame/Boxout.lub`, `minigame/DiveCatch.lub`, `minigame/DoubleClutch.lub`, `minigame/Faceup.lub`, `minigame/PowerDrible.lub`, `minigame/Rebound.lub`, `minigame/Screen.lub`, `minigame/Shootmark.lub`, `minigame/Steal.lub`, `minigame/TipinShoot.lub` |
| `system_functions.lua` | `f309c13a081749426c0e8cb06755deed63656f24aa9420de944ab89f010dc9c7` | `init.lub`, `minigame/2PointShoot.lub`, `minigame/3PointShoot.lub`, `minigame/Block.lub`, `minigame/Boxout.lub`, `minigame/DiveCatch.lub`, `minigame/DoubleClutch.lub`, `minigame/Faceup.lub`, `minigame/PowerDrible.lub`, `minigame/Rebound.lub`, `minigame/Screen.lub`, `minigame/Shootmark.lub`, `minigame/Steal.lub`, `minigame/TipinShoot.lub` |
| `system_profile.lua` | `3db4eb5b6437912f1d189a9a5d4250c15ff9cb6b003868b0108b3d5f84cca6a3` | `init.lub`, `minigame/2PointShoot.lub`, `minigame/3PointShoot.lub`, `minigame/Block.lub`, `minigame/Boxout.lub`, `minigame/DiveCatch.lub`, `minigame/DoubleClutch.lub`, `minigame/Faceup.lub`, `minigame/PowerDrible.lub`, `minigame/Rebound.lub`, `minigame/Screen.lub`, `minigame/Shootmark.lub`, `minigame/Steal.lub`, `minigame/TipinShoot.lub` |
| `tuto_const.lua` | `08ff9f73e0ead3d43afdad6f9387b291f3639fab30ea2031525001948d3d8171` | `tutorial/block.lub`, `tutorial/break.lub`, `tutorial/faceup.lub`, `tutorial/interrupt.lub`, `tutorial/null.lub`, `tutorial/pass.lub`, `tutorial/rebound.lub`, `tutorial/screen.lub`, `tutorial/screen_new.lub`, `tutorial/shoot.lub`, `tutorial/steal.lub`, `tutorial/through.lub` |
| `tuto_functions.lua` | `61c138866a632eb129f8fc1643de2a7dbb1e7920c64db960571509bf761b53f1` | `tutorial/block.lub`, `tutorial/break.lub`, `tutorial/faceup.lub`, `tutorial/interrupt.lub`, `tutorial/null.lub`, `tutorial/pass.lub`, `tutorial/rebound.lub`, `tutorial/screen.lub`, `tutorial/screen_new.lub`, `tutorial/shoot.lub`, `tutorial/steal.lub`, `tutorial/through.lub` |
| `tuto_profile.lua` | `07d6d591f9efcd40356337fc9e5b40ce0aa983a49f714ffd3db1647b50973ca4` | `tutorial/block.lub`, `tutorial/break.lub`, `tutorial/faceup.lub`, `tutorial/interrupt.lub`, `tutorial/null.lub`, `tutorial/pass.lub`, `tutorial/rebound.lub`, `tutorial/screen.lub`, `tutorial/screen_new.lub`, `tutorial/shoot.lub`, `tutorial/steal.lub`, `tutorial/through.lub` |
| `tutorial/block.lua` | `33853039481db6d865855ba00b0043269c8d95919aeadd868f66bb47a60a5d6c` | `tutorial/block.lub` |
| `tutorial/break.lua` | `f641db561c0999688ca3d22088c57e7070e7f5f4303a2d9225e6c441d4a91818` | `tutorial/break.lub` |
| `tutorial/faceup.lua` | `8c16fabda53286e565baeb4206c025c05f8850d709175ed5c6b732bd1e5f1149` | `tutorial/faceup.lub` |
| `tutorial/interrupt.lua` | `8320eb40ebc66d60afecee73628a9c31fed96b2b0f3b00c54b1563b4e38b97e9` | `tutorial/interrupt.lub` |
| `tutorial/null.lua` | `101c004cd167cb6ab7202d9996ab81bcb7facf495577572c137022e3843eb9b5` | `tutorial/null.lub` |
| `tutorial/pass.lua` | `4761d0972db014e16acd9cd28c986a4ad8b14784685fb1fa0843cde91b94b8f6` | `tutorial/pass.lub` |
| `tutorial/rebound.lua` | `d5163e85cbaf86633111c87cf1d3b714d6d0fd8bcbe531c01c022421ee4a9db4` | `tutorial/rebound.lub` |
| `tutorial/screen.lua` | `3f549c35b3b5de6d9c8b29597845f1e10ba8f003e21e9f389a1fc5e340645fd1` | `tutorial/screen.lub` |
| `tutorial/screen_new.lua` | `5c77091075d3e7db32715b1f8cfd6db0a01e0c7e596a70c89bb74b564765a14c` | `tutorial/screen_new.lub` |
| `tutorial/shoot.lua` | `d93307da1e9c7db5adf8e6b098619a118af6d95accf917f2db7184bda7123ef4` | `tutorial/shoot.lub` |
| `tutorial/steal.lua` | `e837618c8a0804bac7f1e8ac4ba20fee4f936520d457d6e010a5325bcb95ce19` | `tutorial/steal.lub` |
| `tutorial/through.lua` | `930d52979f80d5afd95f9daa843d716e5b66cdc9079a437697c0e089f55aa8f1` | `tutorial/through.lub` |

## `.lub` artifact headers and fingerprints

| Artifact（相對 `dreamAI/script/`） | Bytes | 12-byte header | Artifact SHA-256 | 對帳到的 source path 數 |
|---|---:|---|---|---:|
| `init.lub` | 284,008 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `995bb5be73324b20430e25e8302c8ba497adcd93b9641531f08437f7cbce652d` | 15 |
| `minigame/2PointShoot.lub` | 307,472 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `6d832e32d69c458260543678ac95977821729040aa194dc306d6bfdd8ec7049c` | 16 |
| `minigame/3PointShoot.lub` | 307,472 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `1b16a4719cea378718726f98df4f249ace2a037b083a307b66211c4ffbbbe253` | 16 |
| `minigame/Block.lub` | 144,636 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `9a7b4ed4f1e54c088113b7dc37622ca49e17d69d4d9ec006a8c04e0d74b920fd` | 7 |
| `minigame/Boxout.lub` | 308,595 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `a53e3c389f8a8874081fa0fa78a19d4a0fc75d0933621afabc64e32bff1ee73a` | 16 |
| `minigame/DiveCatch.lub` | 310,605 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `f5dcd8525f7d0e602f55c4aab691a46e0b86cdc56f30faf41f5f667bea8ecb77` | 16 |
| `minigame/DoubleClutch.lub` | 303,776 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `68c9cce1123819791a4f6a11bdf6371ebaa28d874ed36482ec026b3dc829899c` | 14 |
| `minigame/Faceup.lub` | 140,007 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `edd10d0e59e8accd0babecafc20f66595bee0ffedb481d0829c6193bc9ab7077` | 7 |
| `minigame/PowerDrible.lub` | 139,781 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `10d4dfdbf0e774e73d201006d46ae44f68ac5997e8d71eabcdfc7d1d8401f16b` | 7 |
| `minigame/Rebound.lub` | 311,163 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `77ca73f2efee0cb6de160263fbfbbdb900dd05df7862ea9f0a4797dcd9d273e5` | 16 |
| `minigame/Screen.lub` | 142,090 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `63b9936ab4829847b03913c0b63713d7ac926e8d50c171db08f96305fda2d481` | 7 |
| `minigame/Shootmark.lub` | 141,311 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `e1abdae7f67fb1e32665317e48c1a1fced10536b808eac845a7977ce3e6e20f2` | 7 |
| `minigame/Steal.lub` | 138,436 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `d742f5dbf7ef07bd1d9b6d56a0ab1e8f627fcde68a2556a6fbe3bbba7a99c926` | 7 |
| `minigame/TipinShoot.lub` | 300,030 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `8a1bde8fb9ae38ec4827a525341719ecaec1d7f20b6342860d57263d05003066` | 16 |
| `practice/ai_dunk.lub` | 37,503 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `9d4ed6d441800e1f532d11c686f63601125b6b152d7db8a2801e32b83abf0641` | 5 |
| `practice/ai_jumpshoot.lub` | 39,181 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `6389c48b44cc653f7db115016aecfb3c918b98fc21b1d93a18081daeff54c502` | 5 |
| `practice/ai_jumpshoot_for_block.lub` | 38,551 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `eb9454cd0bdba03f92d0b55b79abfc3343c349e894506b1d742ee459ec81c99b` | 5 |
| `practice/ai_layup.lub` | 37,941 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `cb2c7c8760764065fdef0ee8c84df25868d1ebab41b5041debdc1e0e8c1018c5` | 5 |
| `practice/ai_pass.lub` | 36,601 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `a77bde04a238f4c39173ec6f8167dc38e5a88588ec01c39f0d1d0593c0b994e6` | 5 |
| `practice/null.lub` | 32,589 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `18615e6588de57ab4519887e9cd5599607485f9fe42311acf1b03d9963088b1f` | 5 |
| `tutorial/block.lub` | 30,446 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `2343c3a4dfe782de832ce7f4c4fc9a2ede222a4214ec1ff88c0e067f601a2074` | 5 |
| `tutorial/break.lub` | 30,606 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `17165a5346914b1d84ad0a8f2dbd9f4a3bbb3a198401e5754610968d4c2c78ae` | 5 |
| `tutorial/faceup.lub` | 30,034 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `3b19ae3d9f8f06e0215bbc6abcef6061d327ddd0cbe6a388afca6d5a611984e5` | 5 |
| `tutorial/interrupt.lub` | 31,031 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `341ecff6f9bd2ec1b61653824bb3acf780b6d58db43b18a24e958be2c6b512f6` | 5 |
| `tutorial/null.lub` | 26,406 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `5f4f314556e3146c6dbe69ee763149f82b56e8a14c6abae5925ef1e52a61768b` | 5 |
| `tutorial/pass.lub` | 33,751 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `56d3151e76c1daf0bb9983f4aa947405f7c77ddf9b77a9e72383bc1e15ae85a8` | 5 |
| `tutorial/rebound.lub` | 29,827 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `87a85f800e9d41ad6486f8eff60e42f2c1f156ad55a8e0855b6871a6dc0fd1e7` | 5 |
| `tutorial/screen.lub` | 34,147 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `19e229bac1cc209547f3f66ce854e38ef76b5bb46f4ba260c2e7e52d839ff97b` | 5 |
| `tutorial/screen_new.lub` | 33,510 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `3fd177c35e01e4869dde326a96fdef02aef316975162a2ae92eb41a4eee968cd` | 5 |
| `tutorial/shoot.lub` | 31,192 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `0adfbf7dce953c6925ff8efca277f703d1fa1755a013e59f3014c9663e5b973f` | 5 |
| `tutorial/steal.lub` | 30,319 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `ef467302edee83a203cf78c1812c92ef93b002f0276ce0b737cc46140bd532d1` | 5 |
| `tutorial/through.lub` | 32,013 | `1b 4c 75 61 50 01 04 04 04 06 08 09` | `9c6d23cb93f8f4a444cec493d7c40fdcaee098d71d23451539f1243985ef5493` | 5 |

## 沒有 embedded path hit 的 source files（8）

- `minigame/2Pointshoot/AgentProfile.lua`
- `minigame/3Pointshoot/AgentProfile.lua`
- `minigame/base.lua`
- `minigame/Boxout/AgentProfile.lua`
- `minigame/Divecatch/AgentProfile.lua`
- `minigame/Minigame_AgentProfile.lua`
- `minigame/Rebound/AgentProfile.lua`
- `minigame/TipinShoot/AgentProfile.lua`

這些檔案可能是模板、未使用／舊版來源、由別的資產載入，或與 bytecode source label 不同；目前證據無法在這些解釋間裁決。尤其 `minigame/base.lua` 的 TODO/template 註記不能單獨證明對應 bytecode 缺漏；反過來，source path 不出現在 `.lub` debug strings 也不證明它安全可刪。

## TODO／工作流程註記逐檔盤點

CP949 解碼掃描 `work_dreamAI/Script/**/*.lua` 共找到 **115 個 TODO/FIXME/XXX marker**，分布在 **14 個檔案**。此表列每個命中行；「review note」是 code-neighborhood 靜態複核，不是完整 Lua parser、call-graph 或 runtime 驗證。

### 依情境／生命週期分組

| 註記類型 | 數量 | 靜態解讀 |
|---|---:|---|
| Scenario table 擴充提示 | 24 | 資料／情境清單提示；不表示已列情境缺失。 |
| 可選 include 提示 | 7 | 只表示可加入額外 include；對應 include 行目前是註解。 |
| 角色初始化擴充提示 | 9 | 多數位於初始化函式內；需看 TODO 後是否已有一般初始化流程。 |
| ExplainStep callback 標籤 | 16 | 有些 handler 為空、有些呼叫 stop；需確認該角色／步驟是否需要動作。 |
| TryStep callback 標籤 | 15 | 多處緊接情境分支或 helper dispatch；不能因註記判為空 handler。 |
| ResultStep callback 標籤 | 13 | 多處緊接 stop 或結果處理；標籤不等於未完成。 |
| UpdateStartLoop 擴充提示 | 8 | 計時器更新後的可選 hook 提示。 |
| StepChange 擴充提示 | 11 | 需與下方 step reset／key release 邏輯一起閱讀。 |
| UpdateEndLoop 擴充提示 | 12 | 常見空的可選 loop-end hook；是否必須執行未知。 |

### 含 TODO 的 14 個 source／scenario 檔

| Source file | TODO count／line anchors | Embedded `.lub` source-name hit | Scenario／workflow 交叉複核 |
|---|---|---|---|
| `minigame/2Pointshoot/Scenario.lua` | 6 ([L12](../work_dreamAI/Script/minigame/2Pointshoot/Scenario.lua#L12), [L23](../work_dreamAI/Script/minigame/2Pointshoot/Scenario.lua#L23), [L30](../work_dreamAI/Script/minigame/2Pointshoot/Scenario.lua#L30), [L87](../work_dreamAI/Script/minigame/2Pointshoot/Scenario.lua#L87), [L159](../work_dreamAI/Script/minigame/2Pointshoot/Scenario.lua#L159), [L175](../work_dreamAI/Script/minigame/2Pointshoot/Scenario.lua#L175)) | `minigame/2PointShoot.lub` | 2／4 人 scenario table 與主要 step/update 程式並存；多數 TODO 是 include、清單或可選 lifecycle 擴充提示。 |
| `minigame/3Pointshoot/Scenario.lua` | 6 ([L12](../work_dreamAI/Script/minigame/3Pointshoot/Scenario.lua#L12), [L23](../work_dreamAI/Script/minigame/3Pointshoot/Scenario.lua#L23), [L30](../work_dreamAI/Script/minigame/3Pointshoot/Scenario.lua#L30), [L87](../work_dreamAI/Script/minigame/3Pointshoot/Scenario.lua#L87), [L159](../work_dreamAI/Script/minigame/3Pointshoot/Scenario.lua#L159), [L175](../work_dreamAI/Script/minigame/3Pointshoot/Scenario.lua#L175)) | `minigame/3PointShoot.lub` | 結構與 2Pointshoot 相近；場景表及 step/update 程式存在，TODO 文字本身不表示缺少場景或事件行為。 |
| `minigame/base.lua` | 25 ([L10](../work_dreamAI/Script/minigame/base.lua#L10), [L44](../work_dreamAI/Script/minigame/base.lua#L44), [L48](../work_dreamAI/Script/minigame/base.lua#L48), [L52](../work_dreamAI/Script/minigame/base.lua#L52), [L56](../work_dreamAI/Script/minigame/base.lua#L56), [L60](../work_dreamAI/Script/minigame/base.lua#L60), [L111](../work_dreamAI/Script/minigame/base.lua#L111), [L125](../work_dreamAI/Script/minigame/base.lua#L125), [L128](../work_dreamAI/Script/minigame/base.lua#L128), [L131](../work_dreamAI/Script/minigame/base.lua#L131), [L134](../work_dreamAI/Script/minigame/base.lua#L134), [L137](../work_dreamAI/Script/minigame/base.lua#L137), [L143](../work_dreamAI/Script/minigame/base.lua#L143), [L153](../work_dreamAI/Script/minigame/base.lua#L153), [L156](../work_dreamAI/Script/minigame/base.lua#L156), [L159](../work_dreamAI/Script/minigame/base.lua#L159), [L162](../work_dreamAI/Script/minigame/base.lua#L162), [L167](../work_dreamAI/Script/minigame/base.lua#L167), [L170](../work_dreamAI/Script/minigame/base.lua#L170), [L173](../work_dreamAI/Script/minigame/base.lua#L173), [L176](../work_dreamAI/Script/minigame/base.lua#L176), [L179](../work_dreamAI/Script/minigame/base.lua#L179), [L187](../work_dreamAI/Script/minigame/base.lua#L187), [L193](../work_dreamAI/Script/minigame/base.lua#L193), [L206](../work_dreamAI/Script/minigame/base.lua#L206)) | —（沒有與目前 source tree 相符的 embedded source-name hit） | 明確共用範本：scenario 僅列 End、AI_CHARACTER_NUM 預設 0，含多個通用空 callback；目前 32 個 .lub 的 embedded source names 未引用它。不得直接等同已載入遊戲內容或缺功能。 |
| `minigame/Block/Scenario.lua` | 2 ([L151](../work_dreamAI/Script/minigame/Block/Scenario.lua#L151), [L176](../work_dreamAI/Script/minigame/Block/Scenario.lua#L176)) | `minigame/Block.lub` | 兩個 ExplainStep handler 的 TODO 後只有 block-commented 範例；屬可檢視的 no-op 候選，但不知該 step 是否需要角色動作。 |
| `minigame/Boxout/Scenario.lua` | 10 ([L32](../work_dreamAI/Script/minigame/Boxout/Scenario.lua#L32), [L39](../work_dreamAI/Script/minigame/Boxout/Scenario.lua#L39), [L105](../work_dreamAI/Script/minigame/Boxout/Scenario.lua#L105), [L108](../work_dreamAI/Script/minigame/Boxout/Scenario.lua#L108), [L115](../work_dreamAI/Script/minigame/Boxout/Scenario.lua#L115), [L131](../work_dreamAI/Script/minigame/Boxout/Scenario.lua#L131), [L159](../work_dreamAI/Script/minigame/Boxout/Scenario.lua#L159), [L173](../work_dreamAI/Script/minigame/Boxout/Scenario.lua#L173), [L179](../work_dreamAI/Script/minigame/Boxout/Scenario.lua#L179), [L200](../work_dreamAI/Script/minigame/Boxout/Scenario.lua#L200)) | `minigame/Boxout.lub` | ExplainStep handler 為空；舊 AI_2 Try 範例在 block comment 中，另有 active ShooterUpdateTry；需以角色／step 路徑判定，不把註記等同缺漏。 |
| `minigame/Divecatch/Scenario.lua` | 9 ([L23](../work_dreamAI/Script/minigame/Divecatch/Scenario.lua#L23), [L29](../work_dreamAI/Script/minigame/Divecatch/Scenario.lua#L29), [L122](../work_dreamAI/Script/minigame/Divecatch/Scenario.lua#L122), [L136](../work_dreamAI/Script/minigame/Divecatch/Scenario.lua#L136), [L182](../work_dreamAI/Script/minigame/Divecatch/Scenario.lua#L182), [L194](../work_dreamAI/Script/minigame/Divecatch/Scenario.lua#L194), [L203](../work_dreamAI/Script/minigame/Divecatch/Scenario.lua#L203), [L209](../work_dreamAI/Script/minigame/Divecatch/Scenario.lua#L209), [L223](../work_dreamAI/Script/minigame/Divecatch/Scenario.lua#L223)) | `minigame/DiveCatch.lub` | Explain／Result handler 呼叫 stop；Try handler 分派 blocker、shooter、passer helper，周邊計時與 step reset 亦有實作。 |
| `minigame/Doubleclutch/Scenario.lua` | 4 ([L24](../work_dreamAI/Script/minigame/Doubleclutch/Scenario.lua#L24), [L88](../work_dreamAI/Script/minigame/Doubleclutch/Scenario.lua#L88), [L140](../work_dreamAI/Script/minigame/Doubleclutch/Scenario.lua#L140), [L150](../work_dreamAI/Script/minigame/Doubleclutch/Scenario.lua#L150)) | `minigame/DoubleClutch.lub` | Explain／Result handler 呼叫 stop，Try handler 有角色／情境分支；TODO 是 handler 標籤，不代表函式沒有邏輯。 |
| `minigame/Faceup/Scenario.lua` | 8 ([L11](../work_dreamAI/Script/minigame/Faceup/Scenario.lua#L11), [L26](../work_dreamAI/Script/minigame/Faceup/Scenario.lua#L26), [L72](../work_dreamAI/Script/minigame/Faceup/Scenario.lua#L72), [L92](../work_dreamAI/Script/minigame/Faceup/Scenario.lua#L92), [L163](../work_dreamAI/Script/minigame/Faceup/Scenario.lua#L163), [L180](../work_dreamAI/Script/minigame/Faceup/Scenario.lua#L180), [L186](../work_dreamAI/Script/minigame/Faceup/Scenario.lua#L186), [L193](../work_dreamAI/Script/minigame/Faceup/Scenario.lua#L193)) | `minigame/Faceup.lub` | ExplainStep handler 為空；Result handler、計時與 step-change 區段另有程式。是否需要 Explain 動作未由靜態證據決定。 |
| `minigame/Powerdrible/Scenario.lua` | 10 ([L10](../work_dreamAI/Script/minigame/Powerdrible/Scenario.lua#L10), [L22](../work_dreamAI/Script/minigame/Powerdrible/Scenario.lua#L22), [L76](../work_dreamAI/Script/minigame/Powerdrible/Scenario.lua#L76), [L86](../work_dreamAI/Script/minigame/Powerdrible/Scenario.lua#L86), [L92](../work_dreamAI/Script/minigame/Powerdrible/Scenario.lua#L92), [L101](../work_dreamAI/Script/minigame/Powerdrible/Scenario.lua#L101), [L165](../work_dreamAI/Script/minigame/Powerdrible/Scenario.lua#L165), [L174](../work_dreamAI/Script/minigame/Powerdrible/Scenario.lua#L174), [L180](../work_dreamAI/Script/minigame/Powerdrible/Scenario.lua#L180), [L187](../work_dreamAI/Script/minigame/Powerdrible/Scenario.lua#L187)) | `minigame/PowerDrible.lub` | ExplainStep handler 為空；AI_2 與共用角色 Try handler 含分支邏輯，TODO 文字對 AI 編號也有複製殘留。 |
| `minigame/Rebound/Scenario.lua` | 4 ([L168](../work_dreamAI/Script/minigame/Rebound/Scenario.lua#L168), [L193](../work_dreamAI/Script/minigame/Rebound/Scenario.lua#L193), [L229](../work_dreamAI/Script/minigame/Rebound/Scenario.lua#L229), [L264](../work_dreamAI/Script/minigame/Rebound/Scenario.lua#L264)) | `minigame/Rebound.lub` | Explain／Try／Result 路徑可見 stop 或 shooter/pass helper 分派；TODO 標籤不等同空 handler。 |
| `minigame/Screen/Scenario.lua` | 7 ([L10](../work_dreamAI/Script/minigame/Screen/Scenario.lua#L10), [L34](../work_dreamAI/Script/minigame/Screen/Scenario.lua#L34), [L42](../work_dreamAI/Script/minigame/Screen/Scenario.lua#L42), [L51](../work_dreamAI/Script/minigame/Screen/Scenario.lua#L51), [L220](../work_dreamAI/Script/minigame/Screen/Scenario.lua#L220), [L245](../work_dreamAI/Script/minigame/Screen/Scenario.lua#L245), [L261](../work_dreamAI/Script/minigame/Screen/Scenario.lua#L261)) | `minigame/Screen.lub` | TODO 分布於場景清單、結果與 lifecycle hook；至少 Result handler 有分支邏輯。 |
| `minigame/Shootmark/Scenario.lua` | 9 ([L10](../work_dreamAI/Script/minigame/Shootmark/Scenario.lua#L10), [L32](../work_dreamAI/Script/minigame/Shootmark/Scenario.lua#L32), [L39](../work_dreamAI/Script/minigame/Shootmark/Scenario.lua#L39), [L103](../work_dreamAI/Script/minigame/Shootmark/Scenario.lua#L103), [L113](../work_dreamAI/Script/minigame/Shootmark/Scenario.lua#L113), [L205](../work_dreamAI/Script/minigame/Shootmark/Scenario.lua#L205), [L218](../work_dreamAI/Script/minigame/Shootmark/Scenario.lua#L218), [L224](../work_dreamAI/Script/minigame/Shootmark/Scenario.lua#L224), [L243](../work_dreamAI/Script/minigame/Shootmark/Scenario.lua#L243)) | `minigame/Shootmark.lub` | ExplainStep handler 為空；Try／Result helper 與 step reset 有邏輯，需確認 Explain 是否預期無動作。 |
| `minigame/Steal/Scenario.lua` | 8 ([L42](../work_dreamAI/Script/minigame/Steal/Scenario.lua#L42), [L89](../work_dreamAI/Script/minigame/Steal/Scenario.lua#L89), [L99](../work_dreamAI/Script/minigame/Steal/Scenario.lua#L99), [L120](../work_dreamAI/Script/minigame/Steal/Scenario.lua#L120), [L144](../work_dreamAI/Script/minigame/Steal/Scenario.lua#L144), [L153](../work_dreamAI/Script/minigame/Steal/Scenario.lua#L153), [L159](../work_dreamAI/Script/minigame/Steal/Scenario.lua#L159), [L164](../work_dreamAI/Script/minigame/Steal/Scenario.lua#L164)) | `minigame/Steal.lub` | ExplainStep handler 為空，StepChange 目前只更新 step number；Try 區段有決策邏輯。兩個 no-op 候選不單獨構成缺漏證據。 |
| `minigame/TipinShoot/Scenario.lua` | 7 ([L43](../work_dreamAI/Script/minigame/TipinShoot/Scenario.lua#L43), [L51](../work_dreamAI/Script/minigame/TipinShoot/Scenario.lua#L51), [L106](../work_dreamAI/Script/minigame/TipinShoot/Scenario.lua#L106), [L123](../work_dreamAI/Script/minigame/TipinShoot/Scenario.lua#L123), [L146](../work_dreamAI/Script/minigame/TipinShoot/Scenario.lua#L146), [L153](../work_dreamAI/Script/minigame/TipinShoot/Scenario.lua#L153), [L174](../work_dreamAI/Script/minigame/TipinShoot/Scenario.lua#L174)) | `minigame/TipinShoot.lub` | Scenario、AI_2／共用角色 Try 與 StepChange 都有實際處理；loop-end hook 是空的通用擴充點。 |

**複核邊界：** TODO 註記中的 `Explain/Try/Result` 通常是 handler 位置標籤；本次逐檔確認其中既有空函式，也有 `stop()`、分支或 helper 呼叫。空的 Explain／StepChange／loop-end hook 可能是刻意 no-op，也可能需要在特定 minigame step 執行操作，現有 source 與 debug-name inventory 無法裁決。相反地，註記下方出現程式碼也只證明有靜態 body，不證明該 callback 會被呼叫或玩法正確。

## 建置缺口與安全界線

- Batch README 期待的 script 在現有 checkout 不存在；工具版本資料互相矛盾。無法用目前材料證明 71 個 source 全是必需輸入、32 個 `.lub` 是否涵蓋所有可載入腳本、原始 compiler options，或每個輸出與目前 source bytes 同版。
- 沒有可用的 native Lua／luac、Lua 5.0 runtime 或 Wine；本次僅讀取檔案 hashes、header／debug strings、PE marker 與 decompilation，不 load/execute `.lub`。因此 chunk validity、source-bytecode semantic equivalence、Lua runtime reachability、TODO hook 是否被呼叫和 stock-client gameplay 都仍未驗證。
- 重新建立可接受的 build baseline 前，應先找回原始 batch／等價 command manifest；用隔離目錄輸出，核對 compiler version、輸入序列、options、輸出 path、既有 `.lub` hashes，最後以相同 client build 做載入測試。不可直接試編譯到 `dreamAI/script/`。
- **Freshness 2026-12-05**：本頁 hashes、path map、header 與 TODO inventory 由 `gen_lua_build_map.py` 在本地重新盤點生成；這是靜態資產／註記快照，不代表重新編譯，也不改變 H-31 的 2026-12-05 歷史日期或任何 stock-client／官方／runtime 證據狀態。

## 可重現檢查

```bash
python3 tools/re/gen_lua_build_map.py --check
```

`--check` 比對本頁與目前 source bytes/hashes、debug-name/header inventory、TODO lines 及工具標記；它不產生／改寫 `.lub`。若 source／bytecode asset 改動或工具鏈證據改變，先審查差異與本文限制，再明確重生此頁。
