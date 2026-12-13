# TypeScript server port ledger

> **Current status: incremental port; Python remains the reference runtime.** The TypeScript tests below establish only
> the
> paths they exercise. They are not evidence of complete parity, stock-client compatibility, external-network behavior,
> or
> official server policy. Do not remove `server/` until every deletion gate at the end of this ledger is satisfied.

This ledger is the working comparison for the Python runtime, the TypeScript implementation, persistence, policy, and
regression coverage. “Partial” means a named subset exists; it never means the whole Python feature family has been
ported. Any unknown packet layout, policy, or client-runtime dependency stays explicitly unresolved rather than being
filled in by guesswork.

## Runtime and evidence baseline

- Runtime target: Bun **1.4.5**, TypeScript **7.1** (the lockfile currently pins `7.1.1-rc`), and SQLite through Bun's
  built-in SQLite driver.
- A deterministic packet vector or local TCP test can show local behavior against its fixture/reference. It does not
  show that the 2013 stock client reaches the path or that an official service used the same policy.
- Cross-audit revalidation on 2026-12-05: warnings-as-errors registered Python suite **172/172** (44 smoke + 128 RE)
  and supplemental item-archive join tests **7/7** passed; `server/*.py` and `tools/re/*.py` also passed `py_compile`.
  This is local regression evidence, not stock-client or official-server parity.
- Current TypeScript verification after the Room chat/command-boundary follow-up: `npm run typecheck` passed; Bun 1.4.5
  ran
  **46/46** tests with **842 expectations** across 6 files. Storage tests exercise starter template types 1–5, all three
  local fields, the static item-vector snapshot against the current Python `default_items()` reference, owned-item
  persistence, invalid direct-store settings failing before account creation, and startup recovery/opt-out/idempotency
  for persisted empty accounts. Room-service tests cover strict `6031` shape, `6032/6040`, room/team title changes
  `6173/6175` and their `6176/6174` outputs, size reduction/slot repacking, Ready reset, mode normalization, settings
  refresh, private-map-cycle behavior, `C6A1` title round-trip, ordinary Room chat normalization, same-team-only type 4
  delivery, Tournament-layout drop, exact Python-known `5001` admin-token suppression without execution/secret echo,
  `/passwd2` pass-through, per-connection interval limits, and a composed TCP room-chat round-trip. These are
  local regression results, not official policy, official templates, dynamic catalog parity, or stock-client
  compatibility evidence.

## Feature and module comparison

| Feature family | Python reference | TypeScript location and present boundary | Status | Required parity evidence |
|---|---|---|---|---|
| TCP plaintext handshake and encrypted framing | `server/fs_server.py`, `tools/re/tcp_codec.py` | `src/protocol/tcp-codec.ts`, `src/server/client-connection.ts`; TCP `10/11/12`, directional frame layouts, rolling keys, validation, timers, and bounded buffering | Partial server; codec/connection slice locally tested | Differential vectors for every valid/invalid boundary; connection lifecycle and timeout cases; no stock-client claim without runtime capture |
| Authentication, reauthentication, redirects | `server/fs_server.py`, `server/storage.py` | `src/server.ts`, `src/auth/*`, `src/storage/store.ts`; fresh `1003`/`15001`, `1023`, one-use Slot B/C redirect flows, PBKDF2 policy and local limiter | Partial | Compare every login result/error, ticket rotation, ban, account-race, redirect binding/expiry, and strict-version path; preserve security defaults |
| Channel, character-slot display, and lobby presence/chat | `server/fs_server.py` | `src/server.ts`; channel list/entry, selected-character slot display, lobby avatar sync, basic public Lobby chat (`5001` types `0/12`) with the shared configurable per-connection limiter | Partial | Still compare character selection, lobby entry/exit/presence rebuild, whispers and command paths, rate-limit boundaries, and cross-channel isolation; no stock-client runtime claim |
| Waiting-room list, create/join, snapshots, team/ready/leave | `server/fs_server.py`, `server/protocol.py` | `src/server/room-service.ts`, `src/server/types.ts`; `8001/8029`, `8005`, `6018/8023`, `6020`, `15301`, `8007/4001`; in-memory, channel-scoped rooms | Partial | Compare success/failure codes, pagination, duplicate/stale membership, roster ordering, chief transfer, reconnect/disconnect and every room stage transition |
| Room defaults and settings | `server/fs_server.py`, `server/protocol.py` | `6031/6032/6040`; configurable room size, default map ID and private map cycle; mode/sub-mode normalization and room-list mode encoding. `6031` enforces the source-derived 4B shape; `6032` and `6040` retain their separately reviewed shapes | Ported subset; Python remains | Regression for `6031` malformed lengths, both `6032` forms, invalid headers/candidates, capacity rejection, ready reset, slot repacking, `6033/8024/8002` order and bytes, map-cycle wrap/off-cycle behavior, and chief-only checks |
| Room/team title changes | `server/fs_server.py`, `server/protocol.py` | TypeScript `6173/6175`; source-derived 33B CP950 input; room title `6173→6176` also refreshes lobby `8002(2)`, while team title `6175→6174` does not mutate the room-list title | Ported to Python-reference behavior; runtime parity unverified | Test exact input/output lengths, fixed-field truncation/whitespace, chief/playing gates, room state/list refresh, team-title non-mutation, and emitted 41B/33B fields |
| Room/team public chat | `server/fs_server.py`, audited `5001`/`5002` client layouts | `src/server/room-service.ts`; ordinary `5001` types `0/9` normalize to all-member Room `5002 type=9`; type `4` goes only to current same-team members; non-text/Tournament layout is dropped; shared `chatMinIntervalMs` matches the Python 350 ms default and can be disabled. A narrow guard suppresses Python's exact `5001` command tokens (`/passwd`, `/setgm`, `/ban`, `/unban`, non-whisper `/announce`) before rate limiting/broadcast, but does not execute or reply to them; prefix lookalikes such as `/passwd2` remain text | Ported narrow local behavior; stock-client/Tournament runtime unverified | Keep byte-layout mutation tests, current-membership checks, team isolation, Tournament-layout non-routing, exact admin-token suppression/no-secret-echo, prefix-lookalike pass-through, rate-limit boundary/config tests, and composed TCP regression; command effects/GM replies, whispers, and separate command-PID behavior remain unported |
| CP950 text codec | `server/protocol.py` plus Python's `cp950` codec; strict credential encoding in `server/storage.py` | `src/protocol/binary.ts` and `cp950-overrides.ts` reconcile `iconv-lite` 0.6.3 with Python's CP950 decoder/encoder choices; strict password, account-name, and configuration validation use the compatibility encoder | Locally differentially matched for the compared codec domain | Keep the overlay tied to the pinned dependency; exhaustive local check: 65,792 one-/two-byte decode inputs, 13,879 Python-encodable Unicode scalars, and 126,990 three-byte contexts around the discrepant pairs; 249 decode and 260 encode overrides. Regression covers `C6A1`/`C7B3`, Python's `A246` encode-only alias, canonical encoder choices, and the room-title route. This does not establish stock-client mapping or official server policy |
| Other room behavior | `server/fs_server.py` | No full equivalent yet: password verification/changes, invitation/kick, observer policy, quick inventory, private whispers, administrative chat commands, and broader permission/race handling remain out of scope. The narrow public-chat guard only suppresses known Python `5001` admin tokens to avoid echo; it does not execute commands or produce GM replies. | Partial subsystem | Identify each remaining Python handler and its exact semantics before implementing; test authorization, stage, state mutation, and all emitted packets |
| Character lifecycle | `server/fs_server.py`, `server/storage.py` | Slot display plus new-account starter creation and startup-backfill of persisted empty accounts when enabled; local type/position/height are configurable and checked-in item vectors match current Python `default_items(1..5)`; no full client create/delete/lock/unlock/rename/focus implementation | Partial (bootstrap only) | Port Win8/Win9 create/delete and related flows against the audited Python behavior; test validation, uniqueness, limits, atomicity, replies, and persistence. Preserve the `autoCreateCharacter` opt-out and treat starter vectors as a checked-in asset-filtered snapshot, not a dynamic catalog or official template |
| Catalog, inventory, item/skill shops, gifting | `server/catalog.py`, `server/fs_server.py`, `server/storage.py` | No TypeScript catalog or gameplay transaction layer | Not ported | Build local catalog parity from the same assets; test pagination, ownership, lock state, pricing policy, equip/unequip, purchases, gift transaction rollback, and response ordering |
| P2P ENet/STUN and UDP relay | `server/p2p_enet.py`, `server/p2p_relay.py` | No TypeScript UDP endpoint or relay | Not ported | Port packet parsing, source-IP/endpoint validation, quotas, TTLs, cleanup and failure paths; loopback UDP tests are necessary but not evidence of public NAT traversal |
| Start handshake, game/result lifecycle, settlement | `server/start_handshake.py`, `server/fs_server.py` | No TypeScript match/game stage or start-handshake state machine | Not ported | Compare every transition, timeout, abort, report validation, result path and idempotent settlement transaction; unknown client/server layouts remain blockers |
| Persistence and migrations | `server/storage.py` | `src/storage/schema.ts`, `src/storage/store.ts`; schema-v3 tables, account authentication, starter account/character, casefold identity migration/triggers, and atomic identity writes | Partial | Field-by-field load/save parity, v1/v2/v3 migration behavior, JSON validation, owner/slot reconciliation, ID floors, rollback, concurrency, permissions, and durable gameplay transactions |
| Configuration and deployment policy | `server/fs_server.py` | `src/server-config.ts`, `src/main.ts`; listener/auth/channel controls, room-size/map defaults/cycle, local starter type/position/height flags, and per-connection `chatMinIntervalMs`/`--chat-min-interval-ms` | Partial | Inventory every Python `ServerConfig` field, default, CLI flag, normalization, validation bound, and side effect; explicitly document intentionally omitted controls. Chat interval is an integer-ms local translation of Python's 0.35 s default, not a protocol rule. Starter item vectors are a static snapshot cross-checked against the current asset-filtered Python reference, not an official template or dynamic TS catalog |
| RE/document generation/audits | `tools/re/` | Intentionally remains Python tooling, not part of server migration | Retained | Keep generator output reproducible and audits passing; do not delete `tools/re/` with the Python server |

## TypeScript packet-route snapshot

This is a snapshot of explicit TypeScript routes, not a complete C2S protocol census. Unknown or unimplemented PIDs are
not
implicitly supported.

| Area | Explicit TypeScript requests |
|---|---|
| Handshake/auth/session | Plaintext `10/11/12`; `1003`, `1023`, `1031`, `15001`; global `20000`, `20002` |
| Channel, lobby, and Room chat | `6134`, `6099`, `6008`, `15401`, `6010`, `8740`, `9184`, `6121`, `6081`, `6016`, `5001` (Lobby basic public chat; Room public/team subset); `3407` is ignored as untrusted client-supplied metadata |
| Waiting room and settings | `8001`, `8029`, `8005`, `6018`, `8023`, `6020`, `15301`, `6031`, `6032`, `6040`, `6173`, `6175`, `8007`, `4001` |

This snapshot lists explicit TypeScript route comparisons; a route can still implement only a subset of Python behavior.

## Packet-route set-difference snapshot (2026-12-05)

The following is a source-shape inventory, not a semantic parity verdict. It counts unique Python AST method names
matching `on_<decimal PID>` and numeric `pid === <PID>` comparisons in `server-ts/src/server.ts` plus
`server-ts/src/server/room-service.ts`. It does not resolve dynamic dispatch, compare method bodies, establish client
reachability, or prove that every C2S sender requires a server reply.

- Python `on_<PID>` method IDs: **113 unique**.
- Explicit TypeScript numeric route IDs: **32**; all 32 also occur in the Python method set.
- Python-only explicit method IDs (**81**): `3001`, `3007`, `3450`, `4003`, `4015`, `4131`, `5060`, `5503`, `5505`,
  `5507`, `6006`, `6012`, `6022`, `6024`, `6028`, `6029`, `6034`, `6038`, `6046`, `6053`, `6061`, `6063`, `6065`,
  `6067`, `6069`, `6079`, `6085`, `6095`, `6101`, `6105`, `6107`, `6113`, `6115`, `6117`, `6119`, `6167`, `6197`,
  `6200`, `6201`, `6211`, `6213`, `6385`, `6393`, `6880`, `6886`, `6888`, `6890`, `6897`, `7012`, `7051`, `7064`,
  `7065`, `7072`, `7302`, `7415`, `8003`, `8036`, `8038`, `8043`, `8051`, `8063`, `8080`, `8082`, `8213`, `8263`,
  `8307`, `8310`, `8710`, `8716`, `8750`, `8802`, `32101`, `32103`, `32107`, `32109`, `32113`, `32115`, `32117`,
  `32118`, `40001`, `40002`.

This **81-ID set difference is not a count of 81 proven missing client features**: some Python handlers are one-way,
logging-only, policy fallbacks, or belong to subsystems intentionally absent from this incremental port. Each item needs
its own request/reply, state, authorization, persistence, and evidence classification before adding TypeScript behavior.
The count/list are mechanically checked by `tools/re/audit_coverage.py` and must be refreshed when either route surface
changes.

## Persistence and policy invariants

- Keep the existing SQLite schema-v3 contract and migration behavior; a matching table definition alone is not proof
  that
  every field or transaction has been ported.
- Preserve wire byte layouts, result codes, defaults, authentication checks, authorization checks, and transaction
  semantics. Refactors do not authorize behavior changes. A behavior correction needs separate evidence and regression.
- **Ready-policy regression:** do not require Ready by default. `--require-ready` may be enabled only after every
  client's effective `m_Readybutton` has been confirmed nonzero at runtime. A `.opt` file alone is not confirmation.
  The current TypeScript server has no match-start path, so it does not yet implement or prove this policy.
- Keep the Python reverse-engineering, documentation generators, inventory tools, audits, and their tests under
  `tools/re/`; only `server/` runtime files and the server smoke suite are in the eventual deletion scope.
- Keep generated Markdown appendices generator-owned. Edit their source/generator and regenerate; do not hand-edit their
  generated tables.

## Regression checklist and Python deletion gate

The following must all be complete before deleting the Python server runtime or its smoke tests:

- [ ] Enumerate every Python runtime packet handler, state transition, background task, socket endpoint, CLI option,
  config field, persistence operation, and external side effect. Each row must link its TypeScript implementation and
  named regression test, or explain with evidence why the route is intentionally absent.
- [ ] Compare request lengths/fields, wire builders, response ordering, error codes, stage/auth/role gates, state
  changes,
  defaults and cleanup behavior. Add byte-level or differential tests where the behavior can be compared locally.
- [ ] Compare all persistence columns and migrations, including malformed/legacy rows, owner and slot identity,
  monotonic IDs, transaction rollback, concurrent writes, and filesystem permissions.
- [ ] Port and exercise P2P UDP, start-handshake, match, result and settlement behavior; validate cleanup on success,
  failure, timeout, disconnect and shutdown.
- [ ] Port every supported configuration/CLI setting with the same default and validation semantics, or document an
  explicitly approved, evidence-backed policy difference as a separate change.
- [ ] Run the complete Python server + `tools/re/` regression/audit/generator checks while the Python reference still
  exists; run the complete Bun 1.4.5 test suite and TypeScript typecheck after each final parity change.
- [ ] Recheck generated-document freshness, local Markdown links/anchors, table shape and whitespace; search all project
  files for stale `server/` runtime references before deletion.
- [ ] Confirm that only the Python server runtime and its smoke tests are removed. Preserve `tools/re/` and its Python
  tests, and preserve all unresolved evidence limitations in the documentation.

Until every box is checked, the Python runtime is an intentional reference implementation and must remain in the tree.
