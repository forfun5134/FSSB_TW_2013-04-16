# FreeStyle TW 2013-04-16 TypeScript/Bun Server

This is a **separate, incremental port** alongside the existing Python implementation. It targets **TypeScript
`7.1.1-rc`, Bun `1.4.5`, and Bun's built-in SQLite driver**. The Python files and `docs/` remain the reference; they are
not evidence that this TypeScript port is complete.

## Current port boundary

The first vertical slice now has executable code for:

- The plaintext `10 → 11 → 12` TCP handshake and the stateful encrypted TCP frame codec, including the
  direction-specific header layouts, rolling keys, sequence/check-tag validation, and payload XOR schedule.
- CP950 fixed-width fields and strict password input checks. A compatibility overlay aligns the 249 decode and 260
  encode mapping differences between Python's CP950 codec and `iconv-lite` 0.6.3. The local differential check covered
  all 65,792 one-/two-byte inputs, 13,879 Unicode scalar values Python's codec encodes, and 126,990 three-byte contexts
  around discrepant pairs. This is local Python-reference parity, not stock-client or official-server wire evidence.
- A schema-v3 SQLite store, startup migration/casefold-key reconciliation, owner-only POSIX database-file permissions,
  monotonic account/character/item counters, and `BEGIN IMMEDIATE` writes.
- Register/open/strict authentication policy, PBKDF2-HMAC-SHA256 (16-byte salt, 32-byte digest, 120,000 default
  iterations; effective work factor is normalized to 1,000..1,000,000), bad-password/ban replies, passwordless-account
  policy, and process-local session tokens. In `open` mode, non-loopback fresh `1003`/`15001` logins are denied by
  default; `--allow-remote-open-login` is the explicit local-policy opt-in. A valid ticket/token `1003` re-auth follows
  the credential path and does not require that fresh-login opt-in.
- Fresh `1003`/`15001` login, `1023` reauthentication, one-use peer-IP/ticket/token-bound Slot B redirects, the armed
  Slot C `9184 → 9185 → 1031` path, channel list/entry replies, character-slot listing, and basic Lobby presence/chat.
- Basic waiting-room public/team chat: ordinary `5001` types `0/9` become Room `5002 type=9` broadcasts, while type `4`
  is filtered to the sender's current team. The parser drops the distinct NUL-inclusive Tournament layout instead of
  treating it as Room team chat. The per-connection rate limit is shared across Lobby and Room and configurable through
  `--chat-min-interval-ms` (default 350 ms; `0` disables it). Python's `5001` handler recognizes exact first tokens
  `/passwd`, `/setgm`, `/ban`, `/unban`, and non-whisper `/announce`; this TS slice suppresses those exact tokens on its
  supported text routes before limiting/broadcast, but does not execute commands, reply with GM status, or mutate
  account
  state. In particular, `/passwd` arguments are never echoed; lookalikes such as `/passwd2` remain ordinary chat.
  Whispers and separate command-PID behavior are not ported. This is a narrow local feature slice, not evidence of
  stock-client runtime or Tournament semantics.
- A deliberately limited normal-room and room-settings slice: legacy `8001` room listing, `8005` create/join,
  `6018`/`8023` snapshots, `6020` team changes, `15301` Ready toggles, `6031` settings refresh, `6032` size/mode
  changes, `6040` private map-cycle controls, source-backed `6173/6175` room/team title updates, and `8007`/`4001`
  leave. `6031` accepts only the source-derived 4-byte request shape; `6173/6175` accept 33-byte CP950 fields, with
  room-title changes broadcasting `6176` plus a lobby `8002` refresh and team-title changes broadcasting `6174`.
  These handlers follow the local Python reference; they do not prove official policy or stock-client runtime behavior.
  The room/settings handlers remain only a subset of the room subsystem: Resize checks team capacity, repacks slots,
  clears Ready, and broadcasts the settings family; map changes use the validated private cycle. In-memory rooms are
  channel-isolated and disconnect cleanup is covered locally. Defaults are six players, map ID 1, the private map
  cycle, and `"<character>'s Room"`; these are local development policy, not official server defaults or stock-client
  compatibility evidence.
- A local starter-character template for new accounts and existing empty accounts backfilled at startup when
  `autoCreateCharacter` is enabled (default `char_type=1`, face `0`, height `180`, position `0`, BP `5000`, SP `0`).
  `--default-char-type`, `--default-char-position`, and `--default-char-height` expose the Python reference template
  bounds (`1..5`, `0..2`, and `160..200 cm`) for those bootstrap characters only; this is not the full client-driven
  create/delete/lock lifecycle. The starter item sets
  match the current Python `default_items(char_type)` vectors: types 1–3 use `[2111221, 2313381, 2411061, 2510731]`,
  while types 4–5 use `[2112881, 2313461, 426001, 2510731]`. This is a checked-in snapshot of the current
  asset-filtered Python reference, not a dynamic TypeScript catalog or an official character template.

The port is **not the complete server yet**. Room/team title changes (`6173/6175`) and the narrow public/team chat
slice now follow the audited Python behavior. The current room slice still does not implement password verification or
password changes, kicking, observers, invitations, private whispers, the administrative chat-command suite, start/P2P
handshake, game/result transitions, or the full race/permission policy. Full character
create/delete/lock flows, inventory and shop operations, the separate M-11 gifting transaction, P2P ENet/STUN/relay,
match lifecycle/settlement, and the remaining Python handler surface still need independent TypeScript
implementations and tests. The exact static
Python-handler/TypeScript-route set difference is recomputed in the port ledger; it is a route inventory, not a count of
proven missing client features. The complete working comparison and deletion gate are in the
[TypeScript port ledger](../docs/typescript-port-ledger.md); Chapter 09 records protocol/evidence omissions, not an
exhaustive port task count. A loopback room test is not proof of stock-client compatibility.

## Module boundaries

- `src/server/client-connection.ts` owns one socket's plaintext handshake, encrypted frame stream, timers, bounded
  buffering, and close callback. Its `ConnectionOwner` interface keeps packet dispatch outside the transport.
- `src/server/room-service.ts` owns the in-memory normal waiting-room slice, source-backed settings/title handlers, and
  the narrow public/team chat route; it depends on a narrow lobby/connection host interface and does not implement
  match lifecycle or P2P.
- `src/server/types.ts` holds shared connection, redirect, session, and room shapes; `src/server-config.ts` holds
  defaults and configuration validation.
- `src/server.ts` composes those modules with authentication, session/redirect handling, channel selection, and lobby
  behavior.

The modules have direct tests as well as composed TCP integration coverage. This separation makes the current slice
easier to verify; it does not expand the port's protocol or compatibility claims. The
[port ledger](../docs/typescript-port-ledger.md) tracks Python-to-TypeScript gaps and the gate for eventual
Python-server
removal.

## Install and run

Use Bun **1.4.5** and Node.js for npm dependency installation/type checking. The lockfile pins TypeScript `7.1.1-rc`;
that exact prerelease was selected for this port rather than silently substituting a stable or beta version.

```sh
cd server-ts
npm ci
bun --version                 # 1.4.5
npm run typecheck
npm test
npm start -- --host 0.0.0.0 --port 10001 --db ../server/data/fs_server.db
```

Useful options:

```sh
bun src/main.ts --help
bun src/main.ts --host 127.0.0.1 --port 0 --db :memory: --pbkdf2-iters 1000
```

The default DB path resolves to the repository's ignored `server/data/fs_server.db`; the SQLite schema is intended to
remain compatible with schema-v3 data. Use `:memory:` for disposable local runs. `open` authentication is for isolated
development only. A reachable TCP listener or a loopback test does not establish stock-client compatibility.

## Configuration and local resource policy

`FreeStyleServer` validates and normalizes the direct `ServerConfig` before constructing the store or opening a
listener. The checks cover NUL-free host/database paths, a usable IPv4 redirect address (the client field is
`char[16]`), optional redirect-port bounds, exact booleans, finite integer-millisecond timers, signed-i32 starting
BP/SP, CP950 starter/channel names, channel count and unique IDs while preserving configured order, every serialized
channel field, room size choices, signed-i16 preview map IDs, and a non-empty unique private map cycle. Negative
starting
balances retain the Python reference's local normalize-to-zero behavior;
values above signed-i32 are rejected.

The TypeScript slice uses the Python server's local TCP cap (default 1,024; configurable 1..65,536), fresh-login
rate/burst defaults (60/minute and 64), and a maximum of 32 concurrent PBKDF2 jobs (default 4); the source-IP LRU
defaults to 4,096 entries and is bounded. These are private operational safeguards, not official capacity or DDoS
guarantees. The CLI exposes every field in the current TypeScript `ServerConfig`: `--pbkdf2-iters`, `--max-c2s-payload`,
`--max-tcp-connections`, `--handshake-timeout-ms`, `--idle-timeout-ms`, `--body-timeout-ms`,
`--chat-min-interval-ms`, `--auth-attempts-per-minute`, `--auth-attempt-burst`, `--auth-kdf-concurrency`,
`--default-character-name`, `--default-char-type`,
`--default-char-position`, `--default-char-height`, `--initial-bp`, `--initial-sp`, `--room-size`, `--map-id`, and
`--room-maps`, in addition to the listener/auth/version/character/channel options. `chatMinIntervalMs` defaults to
350 ms (the Python reference's 0.35-second default), accepts integer milliseconds from 0 to one day, and is disabled
at 0; millisecond granularity is a TypeScript CLI/config representation, not a protocol rule. This is a local
abuse-mitigation
policy. All values are checked against the same constructor bounds. PBKDF2 uses the shared `DEFAULT_PBKDF2_ITERATIONS`
value (120,000);
requests in 0..1,000,000 below the 1,000-iteration minimum are normalized to 1,000, while larger values are rejected.
The signed-i32 balance ceiling `MAX_CURRENCY_I32` (`0x7fffffff`) is shared by configuration, CLI, and storage; starting
BP/SP still normalize negative values to zero. `--allow-remote-open-login` is an explicit opt-in for password-ignoring
remote fresh logins only; the default remains false and it does not gate a valid ticket/token `1003` re-auth. The
encrypted C2S payload setting permits 0..65,535 because that is the frame's u16 representational range; it is not
evidence that a stock client or official server accepts that payload size. Timer values are locally bounded to 100
ms..one day. Channels can be supplied with `--channels-json PATH`, using the Python-compatible list or
`{ "channels": [...] }` format and snake_case wire fields; the loader rejects duplicate/unknown keys, non-integer JSON
numbers, invalid CP950/control names and out-of-range serialized fields before server construction. An empty path
retains built-in channels. This is local configuration parity only, not evidence of official channel policy. The
TypeScript starter-name check covers wire encoding/length, control/whitespace/punctuation, and reserved
`System`/`Unknown` names; it does not load the Python catalog's `curse.txt` list.

## Validation in this port

- `bun test`: deterministic packet vectors checked against the existing Python codec, stateful bidirectional codec
  tests, schema/migration/auth regressions, direct tests for configuration/connection/room-service modules, and local
  TCP end-to-end tests that exercise the Bun server with a small test client.
- `npm run typecheck`: strict TypeScript checking with the pinned TypeScript RC.

The TCP test client uses the TypeScript codec for the loopback exchange. Those tests prove this implementation's
self-consistent local path plus the separately fixed Python-reference codec vectors; they are **not** captures from the
unmodified game executable, an external official service, or proof of external runtime reachability.

SQLite `name_key` values use a bundled case-fold mapping generated from Python's Unicode database **14.0.0**, matching
the source server's `str.casefold()` policy for that database version. Migration tests cover a legacy v1-shaped schema
and fail-closed casefold collisions; they do not replace a corpus-wide migration test against every production DB
variant.

## Existing Python reference

See `../server/fs_server.py`, `../server/protocol.py`, `../server/storage.py`, `../server/catalog.py`, and the protocol
chapters under `../docs/`. Keep this code in parallel until the TypeScript server has independently ported and validated
each subsystem. The Chapter 13 crosswalk and its remaining open items are a separate workstream; neither that audit nor
this first TypeScript slice closes them.
