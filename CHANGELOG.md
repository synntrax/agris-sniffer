# Changelog

Notable changes to agris-sniffer. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow the `vX.Y.Z` tags. **Every change adds an entry under [Unreleased]**; see `AGENTS.md`.

## [Unreleased]

## [0.3.0] - 2026-12-03

### Added
- **Gathering pickups are reported as loot** (lumbering, sap, mining, foraging; minigame multipliers included). Gathering never sends the combat `85 fa 57 45` marker. The server reports each gather in its own message, which `sniffer-core/src/gather.rs` parses by its header: `len u16`, `00`, `d6 0b 01 00 fc ff ff`, a record count `n`, then `n` records 224 bytes apart starting at byte 16, each opening with `item_id u32, qty u64`. The length is always `14 + 224n`, which rejects lookalikes. Each record becomes a normal `loot` event, so the protocol is unchanged. Ids missing from `--items` arrive named `Unknown (<id>)`, so new gatherables show up instead of being dropped.
  - The TCP reassembler reads each whole message exactly once, even when it's split across segments or retransmitted (`stream.rs` `scan_gathers`). It keeps the message's bytes until the tail arrives.
  - Verified against captures: Fir Sap 25 and 200 (without and with the minigame), and a chopping/foraging session (Maple Timber 8 + 160, Ash Timber 35, Log 128, Apple 2). The tests use the real 686-byte Fir Sap message (`testdata_gather_fir_sap.hex`; no names or ids).
  - **Adapts to layout changes** (`GatherTracker`): the message is found by its framing and the `d6 0b` type alone. If records stop lining up, the count position, first record and record size are re-learned from known items in the message, and adopted after 2 messages agree.
  - Combat drops don't send gather messages: in a combat capture (31 pickups, 50 items) the replay counts every drop once, all from the combat marker.
  - `examples/replay_probe.rs` replays a `--probe` capture through the parsers offline.

## [0.2.1] - 2026-11-19

### Fixed
- Loot counted twice (exactly double the in-game quantity).
  - **Cause:** `LootOffsetTracker` resolves each prefix to the closest valid `(item_id, qty)` pair within ±window bytes, looking backwards too, and nothing recorded which pairs were already counted. When the game sends the marker twice near one record, or a stray marker follows soon after a record, both anchors claimed the same pair. Widening the window made this happen for normal drops.
  - **Fix:** each pair is counted once. `resolve_from(data, anchor, min_off)` (`sniffer-core/src/tracker.rs`) ignores pairs before `min_off`. The TCP reassembler tracks an absolute `claimed_end` per flow (`stream.rs`), and `parse_payload` does the same within each UDP datagram (`parser.rs`). A rejected duplicate anchor no longer relearns a wrong offset.
  - Regression tests at windows 30 and 60.

### Changed
- `WINDOW` is now a single constant in `tracker.rs`. `NEED_AFTER` and `KEEP_BEHIND` in `stream.rs` are derived from it, so widening the window keeps reassembly consistent.
- `--payloads` and `--probe` hex-encode with a lookup table into one allocation (`to_hex`), instead of one `format!` String per byte. This cuts CPU per forwarded packet while the game is running.

## [0.2.0] - 2026-11-17
### Added
- `--payloads`: forward the server's TCP data to the app, raw (used for class detection).

## [0.1.1] - 2026-11-14
### Changed
- libpcap is linked statically, so the Linux binary runs on every distro.

## [0.1.0] - 2026-11-14
### Added
- First release: pcap/Npcap capture, loot parsing with TCP reassembly, JSON-lines protocol.

### Security
- Hardened against floods (flow, pending-segment and queue caps) and pcap filter injection (`--ips` validation).
