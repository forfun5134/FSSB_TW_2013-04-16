# FreeStyle Street Basketball TW (2013-04-16) — Reverse-Engineering Documentation

Source material:

- Full client dump in repository root (client binaries, `*.pak` assets, configs).
- `FreeStyleU_DEVM.exe.c` — Hex-Rays 9.5.0.261026 decompilation of `FreeStyleU_DEVM.exe`
  (1,898,268 lines / 55.9 MB). Primary source for all protocol RE.
- `tools/parse_c.py` — extractor producing `tools/out/funcs.json` (per-function packet facts),
  `compose_ops.json`, `func_index.json`.
- `tools/dump_vtables.py` — vtable dumper producing `tools/out/vtables.json`.
- `tools/gen_tables.py`, `tools/gen_catalog.py` — opcode table generators.

## Document map

| Doc | Content | Status |
|---|---|---|
| [01-architecture.md](01-architecture.md) | Client/server architecture, connections, modes, global flags | verified |
| [02-transport.md](02-transport.md) | TCP framing, handshake (pkt 10/11/12), packet checksum, CTCPPacketCoder crypto, heartbeat | verified (objdump) |
| [03-protocol-A.md](03-protocol-A.md) | Connection A (InterLayer): C2S/S2C mechanics, login flow, key opcodes | verified core, tables generated |
| [04-protocol-B.md](04-protocol-B.md) | Connection B (game session): opcodes 9000–9009, inner-packet relay | verified |
| [05-game-protocol.md](05-game-protocol.md) | Inner game opcodes (P2P/relay), dispatchers, routing, score/time chains (§3.5), 6501-band handler map (§3.6), movement band 1000–1245 layouts (§3.7) | verified structure, catalog generated |
| [06-packet-catalog.md](06-packet-catalog.md) | Generated master catalog: 410 C2S / 953 S2C / 107 inner opcodes → senders/handlers | generated (`tools/gen_catalog.py`) |
| [07-assets.md](07-assets.md) | `PGFN` `.pak` format (parser verified), DFile/DFileGPack loaders, encodings (Big5/CP949/XOR-FF) | verified |
| [08-server-design.md](08-server-design.md) | Design for the TypeScript 7.1 + Bun 1.4.5 + SQLite server | M0–M8 + special-char band implemented in `server/` (78 tests green) |
| [09-message-bodies.md](09-message-bodies.md) | Hand-decoded reply/body layouts: login bootstrap (1501/1004/3407/3408), stage 1003/1023, conn-B address (8066/8072), room flow, shop opens (6062/6066/6102), quest family (15008–15021), channel flow (6006/6007/6008/6010/6121/15401/15402/6012), character creation (8036/8037/8038/6013) | verified core |
| [10-m8-live-checklist.md](10-m8-live-checklist.md) | Operator checklist for the first real-client run: log lines to capture, pass criteria, known-open items | ready for live run |
| [11-semantics-inventory.md](11-semantics-inventory.md) | Per-opcode semantic inventory: meaning + data-source tag (REAL/ASSET/[I]/HONEST-0/…), zero-fill audit, pak→table map, open gaps | living document |

## Reading order for server work

1. `02-transport.md` — you cannot talk to the client without this.
2. `03-protocol-A.md` — the main server channel (login → lobby → room → items → match).
3. `09-message-bodies.md` — exact reply/body layouts for the core flow (read with 03).
4. `04-protocol-B.md` + `05-game-protocol.md` — gameplay relay channel.
5. `06-packet-catalog.md` — per-opcode lookup while implementing handlers.
6. `07-assets.md` — reference for text/asset extraction (server-side seeding:
   item/skill names, stage list, optional chat filter).
7. `08-server-design.md` — then start milestone M0.
