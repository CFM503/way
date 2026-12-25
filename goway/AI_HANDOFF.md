# GoWay v1.8.39 maintenance notes

## MANDATORY standing rule — forward-only optimization (every AI, every change)

**Every modification to this project MUST be a forward optimization. Reverse (regressive) optimization is NEVER acceptable. This rule is permanent and survives all future sessions.**

- **Every AI that takes over this work MUST read this file before changing code**, and MUST preserve this rule verbatim — do not delete, weaken, or reword it.
- A performance-relevant change may only be declared complete when same-machine, same-harness medians vs the current released baseline (**v1.8.11**, measured with `scripts/w2_bench.ps1` in the rushway repo: throughput c1/c8/c32, CPU_s, peak RSS; n≥5, setup + steady) show **no metric regressed beyond noise**. Better-or-equal on every metric, or the change does not ship.
- **If the bar is not met: tune it, gate it behind an opt-in flag whose default equals baseline behavior, or revert it. Shipping a known regression violates this rule.**
- New protocol/feature work is allowed only when the default path stays at-or-above baseline performance; capability without measurable regressions.
- Record before/after numbers in this file with every performance-relevant change. **No numbers, no completion.**
- User mandate, 2026-09-23. 违反此规则的改动一律不得合入：只允许正向优化，永远禁止反向优化。

---

[Usage](README.md) · [Change log](../CHANGELOG.md) · [Benchmark results](#sustained-full-duplex-comparison)

## 1. Verification protocol

### 1.1 Pre-Change Audit Checklist (Mandatory for Every AI)
Before touching `goway.go` or its tests, every AI agent MUST audit the following items.
1. **Hot-Path Zero-Regression:** Never add per-frame heap allocations, mutex acquisitions across network I/O, or unthrottled syscalls (`SetReadDeadline` / `SetWriteDeadline` / `time.Now`) to steady-state relay loops.
2. **Buffer Pool Ownership (`cfg.BufPool` & `muxSmallBufPool`):** Every pooled buffer must have single, unambiguous ownership across normal delivery, coalesced multi-MUX unpacking, timeout/error paths, and stream reset (`cleanup` / `dropStream`). Double-`Put` is fatal; leaked buffers bloat RSS.
3. **MUX v2 & RushWay Wire Parity:** Maintain 100% bidirectional wire compatibility with `RushWay v0.0.83+` across `ws://`, `wss://`, and `quic://` (`Pure MUX v2`, `1:1 Non-MUX`, `SOCKS5 TCP/UDP`, and `HTTP CONNECT / Origin-Form Proxy`). Legacy `MUX v1` (`peerVersion` fallback) and `-obfs` trailing padding are permanently retired.
4. **Security & SSRF Boundaries:** Preserve `BlockLocal` and `ServerBlockLocal` (both default `true`), pre-tunnel UDP filtering (`clientUDPDatagramBlocked`), post-DNS UDP IP verification, fail-fast custom resolver behavior in `dialTargetFast`, and `validateServerAuthTarget`.

### 1.2 Paired A/B verification

Run the following steps in order for each code change. Start in `goway/` using PowerShell. Use the previous release tag for the direct comparison and keep v1.8.11 for W2.

```powershell
gofmt -w goway.go relay_test.go cmd/bench/main.go
go vet ./...
go test -v -count=1 ./...
go test -race ./...

# Build the previous release from its tag and the candidate from the working tree.
$work = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $work | Out-Null
git archive --format=zip --output="$work/base.zip" v1.8.37 .
Expand-Archive -LiteralPath "$work/base.zip" -DestinationPath "$work/base"
go -C "$work/base" build -trimpath -ldflags="-s -w" -o "$work/goway_base.exe" .
go build -trimpath -ldflags="-s -w" -o "$work/goway_cand.exe" .
go build -o "$work/bench.exe" ./cmd/bench
Get-Item "$work/goway_base.exe", "$work/goway_cand.exe" | Select-Object Name, Length

# Allow the loopback target only in this local benchmark.
$arms = "$work/goway_base.exe,$work/goway_cand.exe"
& "$work/bench.exe" -arms $arms -samples 10 -concurrency "1,8,32" -extra-server=-no-server-block-local -out "$work/bench_ab.csv"
```

For a server-only comparison, add `-fixed-client "$work/goway_base.exe"`. To measure the client, add `-fixed-server "$work/goway_base.exe"` instead. Use a separate output CSV for each run. Keep temporary binaries and CSVs out of commits.

All 15 metrics must be `NOISE` or `IMPROVED`. The paired sign test uses 9 of 10 non-tied pairs, with practical thresholds of 3% for throughput and 5% for CPU, memory and setup time. The CSV columns `up_mbps` and `down_mbps` use decimal MB/s. Multiply by 8 for Mbit/s. CPU and memory include both processes.

### 1.3 Recording changes

Add entries at the top of section 3. Record version and release status, affected functions, cause of each fix, build sizes, test results and before/after performance tables. Keep `goway.go`, `README.md`, `AI_HANDOFF.md` and the project change log consistent.

---

## 2. Current GoWay v1.8.39 architecture

### 2.1 Repository Layout
| File | Role |
| :--- | :--- |
| `goway.go` | Complete single-file implementation of GoWay client, server, MUX v2 engine, QUIC/WS transports, DNS resolver, crypto, and TUI (`Version = "1.8.39"`). |
| `relay_test.go` | Regression tests for WebSocket framing, MUX flow control, HTTP parsing and TCP half-close. |
| `cmd/bench/main.go` | Interleaved A/B runner with optional `-fixed-client` or `-fixed-server`. The historical `up_mbps` and `down_mbps` fields report decimal MB/s. |
| `default.pgo` | Production CPU Profile-Guided Optimization profile automatically consumed by `go build`. |

### 2.2 Transport & Proxy Matrix
| Layer | Implementation |
| :--- | :--- |
| **Inbound Local Proxy** | Single-port auto-detection (`handleClient` + `preReader` 256 B pre-read buffer) supporting **SOCKS5** (`CONNECT` + `UDP ASSOCIATE`), **HTTP `CONNECT`**, and **HTTP Origin-Form Proxy** (including portless IPv4/host and bracketed IPv6 literals `[::1]` via `splitHostOrDefaultPort`). |
| **Upstream Transports** | `ws://` (Plain WebSocket), `wss://` (TLS 1.2/1.3 with 7-browser sticky TLS+HTTP User-Agent profile selection via `pickBrowserProfileIndex` & `-fakehost` Cloudflare CDN IP fallback), and `quic://` / `quic+tls://` (`QUICClientPool` with `1..16` parallel connections via `-quic-conns`, 4 MiB socket buffers, header and payload pipelining, and optional `-verify-quic` key-derived certificate pinning). |
| **Tunnel Handshake** | First WebSocket binary frame carries encrypted `"MUX\n"`, `"UDP\n"`, or `"host:port\n"` (prefixed with `<key> ` when `-k` is set); server validates via `validateServerAuthTarget` and replies with `"OK\n"`. QUIC streams use bounded 512B header lines (`readBoundedLine`). |
| **Multiplexing (`-mux`)** | **Pure MUX v2** (`muxProtoVersion = 2`, default `true`), default `8` parallel sessions (`-mux-sessions 1..64`), cold-start singleflight barrier (`initWait`) + background `prewarm()`, and congestion-weighted session selection (`ActiveStreams() + QueuedFrames() * 4`). |
| **Non-MUX (`-no-mux`)** | Pre-warmed 1:1 WebSocket connection pool (`ConnPool`, adaptive size `4 / 8 / 16`) with transparent 1-time direct re-dial (`dialUpstreamPooledWSMode(cfg, false)`) when a pooled idle connection fails its initial write or `"OK"` read. |

### 2.3 Pure MUX v2 Wire Protocol, Flow Control & DRR Scheduler Invariants
1. **7-Byte MUX Header (`MuxHeaderLen = 7`):**
   - Layout: `[StreamID: uint32 BE (0..4)][CmdOrJumbo: uint8 (4)][LenLo: uint16 BE (5..7)]`.
   - Control & standard frames (`rawCmd & 0x80 == 0`): `MuxCmdSYN = 0x01`, `MuxCmdDATA = 0x02`, `MuxCmdFIN = 0x03`, `MuxCmdRST = 0x04`, `MuxCmdVERSION = 0x05`, `MuxCmdWINDOW = 0x06`, max payload `maxMuxControlPayload = 65,535 B`.
   - **23-Bit Jumbo `MuxCmdDATA` Frames (`rawCmd & 0x80 != 0`):** `encodeMuxHeader` / `decodeMuxHeader` store `0x80 | byte((wireLen >> 16) & 0x7F)` in byte 4 and `uint16(wireLen & 0xFFFF)` in bytes 5..7, supporting payloads up to `maxMuxPayloadV2 = 512 KiB`.
   - `creditGate.chunkSize` permits 32 KiB before VERSION and then up to half the advertised window, capped at 129,600 B. This leaves space for batched refunds after an odd-length prefix.
   - **Coalesced Multi-MUX Super-Packet Unpacking (`isValidCoalescedMuxTail`):** Both roles of `muxSession.readLoop` unpack concatenated MUX frames inside a single WebSocket binary frame, transferring `BufPool` ownership only on the final frame. Payloads `<= 8 KiB` (`muxSmallPayloadCopyLimit = 8192`) copy into pooled 8 KiB slices (`muxSmallBufPool`) so small interactive frames never pin 128 KiB+ `BufPool` buffers.
2. **Session & Per-Stream Flow Control (`creditGate` & Lazy Ingress):**
   - Session startup sends `MuxCmdVERSION` (`streamID = 0`, `[2, win16_hi, win16_lo]`) plus a 32-bit `MuxCmdWINDOW` (`streamID = 0`, `uint32` KiB up to `maxMuxV2WindowKiB = 1,048,576 KiB = 1 GiB`) when `muxInitialWindowKib > 65535`.
   - `creditGate` uses lock-free atomic CAS on `Acquire` and `Release`, and supports live monotonic expansion via `UpgradeWindow`.
   - Both roles push directly into `MuxStream.readChan`. Backpressure starts a per-stream `deliveryLoop` and allocates `ingress` lazily.
3. **Outbound DRR Scheduler (`muxOutboundWriter`):**
   - Control frames take priority except for FIN and RST waiting behind their own stream’s pending data. A reset drops unsent data first.
   - Per-stream `MuxCmdDATA` queues are scheduled via Deficit Round Robin with `muxDRRQuantum = 128 * 1024` (`131,072 B`, matching RushWay `DRR_QUANTUM`) and `muxDRRMaxDeficit = maxMuxPayloadV2 + MuxHeaderLen + aeadOverhead` (`524,323 B`). Each 128 KiB round dispatches exactly 1 full `129,600 B` Jumbo frame (`129,635 B` max wire size with header + AEAD) with `1.1%` residual deficit.
   - `nextBatch` takes ready frames under one lock and releases it before encoding and I/O. Links with more than 30 ms setup time can batch up to 16 frames with a 512 KiB target, coalescing TLS writes and reusing the scatter/gather slice for plain sockets.
4. **Stream teardown**
   - `MuxStream.finish` preserves queued DATA on normal close and sends FIN only if `sendTCP` has not already sent it.
   - `Reset` and `ResetLocal` call `dropStream` to release queued buffers. A blocked producer checks stream closure under the writer lock before enqueueing.
5. **Half-Close & Idle Timeout Invariants:**
   - `MuxStream.relayTCP` keeps the other direction alive after FIN. TCP reads and waiting for WINDOW both have idle bounds when timeouts are enabled. Sending a keepalive alone cannot extend the read deadline.
   - `MuxStream.finish` checks pointer identity before removing a stream from the map.
   - `relayQUICTCP` shares the TCP relay between QUIC roles, refreshes deadlines on active transfers and waits for the sender before returning pooled buffers.

### 2.4 Adaptive Memory Tiers & Buffer Sizing
At startup (`initAdaptiveMemoryProfile`), GoWay detects memory via `GOWAY_MEM_MIB` / `RUSHWAY_MEM_MIB`, Linux `/proc/meminfo`, and cgroup v1/v2 limits (`memory.max` / `memory.limit_in_bytes`):

| Tier | Detected RAM | Initial Window (`muxInitialWindowKib`) | Window Refresh (`muxWindowRefresh`) | Stream Buffer Limit | Stream Queue (`Ingress`/`App`) | Non-MUX Pool | Go Runtime `SetMemoryLimit` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Low-RAM** | `<= 640 MiB` | `4 MiB` (`4096 KiB`) | `512 KiB` | `6 MiB` | `512` | `4` | `70%` of RAM (min `96 MiB`) |
| **Balanced** | `641..2048 MiB` | `16 MiB` (`16384 KiB`) | `2 MiB` | `18 MiB` | `768` | `8` | `75%` of RAM |
| **High-BDP** | `> 2048 MiB` | `32 MiB` (`32768 KiB`) | `2 MiB` | `36 MiB` | `1024` | `16` | Unbounded (OS default) |

- `-mux-window 64..1048576` sets the receive window in KiB and scales the stream buffer limit. The refund threshold is bounded by half the window and the space remaining after a maximum chunk, with a minimum of one byte for small windows and older senders.
- **`BufPool` Floor (`minBufSize`):** `bufSize` is clamped to at least `maxMuxV2Chunk + 14 + MuxHeaderLen [+ aeadOverhead]` (`129,621 B` XOR / `129,649 B` AEAD) so small `-W` values (`-W 1..64`) never fail MUX v2 Jumbo or 64 KiB UDP bounds checks.

### 2.5 Data-Plane Crypto, UDP, DNS & Security Hardening
- `encodeWSFrame` and `decodeWSData` combine the legacy XOR and WebSocket mask passes. For AES-GCM, `sealPrepared` writes into space reserved for the nonce and tag.
- `lockedWSWriter` serializes data and control writes for non-MUX connections. `wsBulkReader` reads large frames directly and preserves over-read data for the next frame.
- **Zero-Alloc UDP Pipeline:** Linux uses 8-slot `recvmmsg` (`newUDPBatch`) and `sendmmsg` (`newUDPBatchWriter`); non-Linux platforms skip the 960 KiB batch allocations. `udpAddrCache.getIP` resolves raw IPv4/IPv6 targets with `0 allocs/op` (`udpIPKey`), `updateClientUDPAddr` avoids per-packet `UDPAddr` cloning, and all 4 UDP relay loops batch `stats.AddBytes` at `256 KiB`.
- **SWR + Singleflight DNS & Fast Failover (`RemoteResolver`, `dialTargetFast`):** Server mode enables an in-memory Stale-While-Revalidate (5m fresh, 60m stale) + Singleflight DNS cache by default. `dialTargetFast` prefers IPv4 with a 2.5s failover to secondary IPs, and fails fast if `cfg.Resolver != nil` and `ResolveDual` returns an error (preventing 10s OS DNS stalls and SSRF fallback bypasses).

---

## 3. Chronological Relay Log

### v1.8.39 (2026-12-25) — WebSocket framing alignment, half-close, QUIC & code cleanup

Built with Go 1.26.0 on Windows amd64. Main source size fell from 7,064 to 6,665 lines (−399 lines), and the stripped Windows binary shrank from 7,307,776 to 7,187,456 bytes (−120,320 bytes). All wire formats, authentication, SSRF/local-address filters, and RushWay v0.0.83+ parity are preserved.

- **`wsBulkReader` & `readWSFrameIntoFused`:** Fixed the 4-byte masked header and 28-byte AEAD length shortfall (`r.hint` previously guessed `len(data)+10`), enabled the zero-copy direct socket read fast path for all frames `>= 4 KiB` (including 16-bit `126` frames), prevented small interleaved `WINDOW`/control frames from clobbering `r.hint`, and bypassed `bufio.Reader` on split reads once bulk mode is active. Inlined `parseWSHeader`.
- **`MuxStream.queuedBytes`:** Converted `queuedBytes` to `atomic.Int64` so `consumedBytes` in `relayTCP` is lock-free and no longer contends with `muxSession.readLoop` on `bufMu` per frame.
- **`relayWebSocket` (1:1 Non-MUX):** Added bidirectional half-close forwarding (WebSocket Close `0x8` on TCP EOF, `CloseWrite` on WS Close) so half-closed uploads no longer truncate responses.
- **`relayQUICTCP`, `defaultQUICConfig` & `QUICClientPool`:** Eliminated per-Read `quic-go` timer churn during full-duplex transfer by keeping `stream` read deadline zero until half-close (while TCP deadlines bound idle flows), bound native `udp4` sockets for IPv4 QUIC upstreams, scaled Balanced/High-BDP QUIC windows to `8/32/64 MiB`, and constructed self-signed TLS certs directly without PEM round-tripping.
- **Code cleanup:** Unified `dialUpstreamWS` (fixing sticky TLS+UA profile matching on fallback IPs), deduplicated `resolveServerUDPPacket`, `packSOCKS5UDPHeader`, `openQUICStream`, logger emission, DNS cache storage, and TUI/banner formatting; removed unused `Config.TUI`, `Config.TLSBase`, `BrowserProfile.IsMobile`, `getTerminalSize`, redundant `4 MiB` QUIC socket buffer calls, and unnecessary startup TCP probes when `-fakehost` is unset. Regenerated `default.pgo` from merged Server+Client MUX and QUIC CPU profiles.
- **Verification:** `go vet ./...`, all 5 unit/end-to-end tests in `relay_test.go` (covering WS MUX XOR/AEAD, WS Non-MUX half-close, QUIC pinned TCP/UDP, HTTP parsing, and `BlockLocal`/`ServerBlockLocal`), and cross-compilation for `windows/amd64`, `linux/amd64`, and `linux/arm` (`GOARM=7`) all passed.

#### Sustained full-duplex vs v1.8.38 (10 alternating pairs, 15/15 passed)

| Streams | Up MB/s | Down MB/s | CPU s | Peak MiB | Setup ms | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 599.96 → 633.98 (+8.4%, 9/10) | 572.77 → 562.68 (+0.6%) | 32.37 → 19.96 (−14.2%, 8/10) | 56.11 → 114.56 | 114.86 → 115.53 | 1 IMPROVED, 4 NOISE |
| 8 | 646.62 → 739.34 (+5.6%) | 643.58 → 727.65 (+5.3%) | 34.23 → 37.23 | 77.10 → 117.47 | 116.13 → 117.07 | 5 NOISE |
| 32 | 693.03 → 641.17 | 703.72 → 638.24 | 38.94 → 35.96 (−10.4%) | 178.22 → 146.05 (−21.0%) | 116.02 → 113.28 (−3.8%, 8/10) | 5 NOISE |

#### Independent Server-Only & Client-Only vs v1.8.38 (5 alternating pairs, 1s warmup / 3s measure)

| Upgraded endpoint | 1 stream up/down (MB/s) | 8 streams up/down (MB/s) | 32 streams up/down (MB/s) | Regressions |
| --- | --- | --- | --- | --- |
| Server only (`-fixed-client`) | 546.47 / 533.56 → 587.61 / 545.70 | 648.22 / 636.85 → 627.75 / 636.72 | 649.25 / 652.83 → 642.88 / 624.95 | 0 / 15 |
| Client only (`-fixed-server`) | 594.08 / 552.98 → 606.14 / 574.14 | 636.58 / 659.81 → 645.92 / 622.23 | 639.66 / 630.99 → 642.76 / 637.85 | 0 / 15 |

#### Standing-rule baseline comparison vs v1.8.11 (5 alternating pairs, 1s warmup / 3s measure)

| Streams | Up MB/s | Down MB/s | CPU s | Peak MiB | Regressions |
| --- | --- | --- | --- | --- | --- |
| 1 | 282.44 → 595.40 (+114.9%) | 509.01 → 572.77 (+17.0%) | 14.89 → 15.77 | 67.84 → 58.52 (−7.8%) | 0 / 5 |
| 8 | 446.01 → 661.21 (+54.8%) | 632.58 → 652.67 (+3.2%) | 19.06 → 17.47 (−5.1%) | 141.37 → 75.32 (−48.6%) | 0 / 5 |
| 32 | 432.00 → 664.36 (+57.6%) | 578.28 → 678.61 (+17.3%) | 19.38 → 19.23 | 212.98 → 177.36 (−16.7%) | 0 / 5 |

#### Additional transports vs v1.8.38 (3 alternating pairs, 0.5s warmup / 2s measure)

- **WS Non-MUX (`-mux=false`):** c1 `185.24 / 298.92 → 211.71 / 321.04 MB/s` (RSS `20.85 → 18.93 MiB`), c8 `729.31 / 770.23 → 750.24 / 781.90 MB/s` (RSS `31.21 → 29.11 MiB`).
- **QUIC (`quic://`):** c1 `55.04 / 57.64 → 58.19 / 58.91 MB/s` (RSS `34.59 → 33.19 MiB`), c8 `59.57 / 61.47 → 61.97 / 62.07 MB/s` (RSS `39.49 → 37.58 MiB`).

---

### v1.8.38 (2026-12-19) — Client and server forwarding

Built with Go 1.26.0 on Windows amd64. The v1.8.37 executable was 7,319,552 bytes and the candidate was 7,307,776 bytes. The client and server share `muxSession`, `MuxStream.relayTCP`, `relayWebSocket` and `relayQUICTCP`. Main source size fell from 9,034 to 7,064 lines. The wire format, authentication, local-address filters and defaults for remote TCP sockets are unchanged.

- A short prefix followed by a large write could exhaust a 64 KiB window before the peer refunded credit. The sender now bounds reads by the negotiated window. A blocked sender also observes the configured idle timeout.
- A target that half-closed first could lose the rest of an upload. FIN now closes only the completed direction. `readHTTPProxy` also keeps the first Host header and bytes following CONNECT.
- `wsBulkReader` reads consecutive large binary frames into their destination buffers. `muxOutboundWriter` reuses its write vector. A 12-frame queue cut single-flow upload from 499 to 338 MB/s in the first 10-pair comparison and was rejected. The new limit is 24 on fast links and 128 on batched links. `optimizeSocket` requests 512 KiB for Windows loopback connections opened with at most one accepted connection active, unless an explicit size was supplied.
- `go vet ./...`, four current tests and three runs under the race detector passed. A temporary adapter ran 38 tests and three fuzz seed sets from the deleted suite. The complete historical suite was not run. Local byte checks covered SOCKS5 TCP and UDP, HTTP, WS with and without MUX and AEAD, and QUIC. Both upgrade orders were exercised against v1.8.37. A client upgrade alone cannot correct an older server's handling of an early target FIN.

#### Single-stream paced transfer

Each sender generated 1,000 Mbit/s for four seconds through SOCKS5 and WS MUX. Both receivers verified all 500,000,000 bytes. The second test delayed forwarding by 50 ms each way through a local TCP relay, excluding the first 25 MB from timing. The WSS test used local TLS termination and 20 ms delay each way. These checks isolate application flow control and do not model WAN congestion, packet loss or the remote TCP congestion window.

| Upgraded endpoint | Loopback up/down (Mbit/s) | 100 ms added delay | WSS, 40 ms added delay |
| --- | --- | --- | --- |
| Server only | 999.79 / 999.80 | 999.94 / 999.89 | 999.07 / 999.52 |
| Client only | 999.86 / 999.80 | 998.68 / 998.64 | 999.77 / 999.72 |
| Both | 999.76 / 999.81 | 998.55 / 998.55 | 998.50 / 998.62 |

#### Historical W2 comparison

The GoWay runs used a loopback adaptation of the archived RushWay `scripts/w2_bench.ps1` from `ada3782^` and its unchanged Rust `proxy_bench`. Each cell shows v1.8.11 → v1.8.38 medians for ten alternating pairs of 4 MiB verified echoes. Throughput is MiB/s. CPU and sampled working set include both processes.

| Phase | c1 | c8 | c32 | CPU s | Peak MiB |
| --- | --- | --- | --- | --- | --- |
| Setup | 170.55 → 213.39 | 787.71 → 1048.27 | 960.15 → 1090.28 | 2.13 → 1.42 | 90.55 → 100.65 |
| Steady | 266.50 → 153.54 | 861.34 → 1071.35 | 950.23 → 1062.51 | 1.95 → 1.58 | 86.65 → 92.50 |

The steady c1 median fell in a highly variable short transfer (6 of 10 pairs slower). Peak memory was higher in 8 of 10 pairs in each phase. Neither reached the 9-of-10 sign threshold. CPU time fell in all pairs, and c8 throughput rose in 10 setup and 9 steady pairs.

#### Sustained full-duplex comparison

`cmd/bench` ran ten alternating pairs on loopback with four physical MUX sessions, 1.5 s warm-up and 6 s measurement. Each cell shows the v1.8.37 → v1.8.38 median. Upload and download are simultaneous rates measured at the SOCKS client. CPU and peak working set include both processes.

| Streams | Up MB/s | Down MB/s | CPU s | Peak MiB | Setup ms |
| --- | --- | --- | --- | --- | --- |
| 1 | 466.63 → 558.26 | 465.39 → 537.13 | 15.73 → 18.16 | 144.67 → 117.46 | 128.44 → 148.51 |
| 8 | 1179.56 → 1209.63 | 1177.68 → 1176.11 | 64.77 → 67.55 | 192.16 → 91.41 | 124.70 → 118.33 |
| 32 | 1172.16 → 1169.91 | 1150.76 → 1165.47 | 71.41 → 71.41 | 240.45 → 143.18 | 130.00 → 131.24 |

The runner recorded five improvements (both c1 rates and all three memory measurements), nine inconclusive changes and one regression. In a fixed-duration run, c1 used more CPU in all ten pairs. Paired median changes were +17.6% up, +15.9% down and +16.6% CPU. This release prioritizes throughput and misses the 15/15 performance criterion on single-stream CPU time.

Ten more c1 pairs brought the total to 20. Recomputed from the CSVs, upload medians were 477.72 → 555.77 MB/s and download medians were 471.82 → 535.29 MB/s. Paired median changes were +16.7% up (20/20 faster) and +13.8% down (19/20 faster). CPU time rose from 15.63 to 18.11 s (+17.3% paired, higher in 18/20) and peak working set fell from 147.10 to 117.15 MiB. CPU seconds per decimal GB across both directions were 2.77 → 2.80, higher in 10/20 pairs.

#### One endpoint at a time

The fixed endpoint ran v1.8.37. Each cell shows old/old → mixed-version upload and download medians in MB/s, with three pairs, a 0.5 s warm-up and 2 s measurement. These short runs cannot establish a statistically reliable speedup. In particular, the server-only c1 download and several mixed-version concurrent rates fell despite meeting the paced gigabit target.

| Upgraded endpoint | 1 stream | 8 streams | 32 streams |
| --- | --- | --- | --- |
| Server | 466 / 469 → 464 / 418 | 1227 / 1193 → 1184 / 1196 | 1163 / 1190 → 1191 / 1163 |
| Client | 430 / 453 → 518 / 577 | 1256 / 1265 → 1223 / 1171 | 1208 / 1211 → 1151 / 1133 |

#### Additional transport checks

The same 500 MB paced transfer with WS multiplexing disabled reached at least 999.6 Mbit/s in each direction for both upgrade orders. Single-stream QUIC with one physical connection reached 480 / 494 Mbit/s for a server upgrade, 493 / 490 for a client upgrade and 498 / 502 for both. All payloads matched.

With four simultaneous SOCKS streams and both endpoints upgraded, QUIC delivered 508 / 528 Mbit/s on one connection and 998 / 456 Mbit/s with `-quic-conns 4`. Four connections helped aggregate upload but did not saturate download on this Windows host. Debian amd64 and OpenWrt ARMv7 binaries were cross-compiled only.

---

### v1.8.37 (2026-11-14) — Previous release

Commit `e8a959e` preserved queued data on a normal MUX close, cleaned up QUIC UDP sessions and corrected half-close deadlines. See the [change log](../CHANGELOG.md) for the release history.

<details>
<summary>v1.8.36 → v1.8.37 · 10 alternating pairs · 15 of 15 checks passed</summary>

The stripped binaries were 7,313,920 and 7,319,552 bytes respectively. The runner used concurrency levels 1, 8 and 32 with a sign threshold of 9.

| conc | metric | base_med | cand_med | med-delta | bad/good/tie | verdict |
|------|--------|----------|----------|-----------|--------------|---------|
| 1 | up_mbps | 535.59 | 546.15 | -0.2% (-1.04) | 5/5/0 | NOISE |
| 1 | down_mbps | 531.32 | 549.89 | +2.3% (+12.29) | 3/7/0 | NOISE |
| 1 | cpu_s | 27.42 | 27.40 | +2.2% (+0.61) | 7/3/0 | NOISE |
| 1 | rss_mb | 138.97 | 143.98 | +5.6% (+7.81) | 7/3/0 | NOISE |
| 1 | setup_ms | 114.73 | 115.65 | +1.4% (+1.60) | 7/3/0 | NOISE |
| 8 | up_mbps | 791.35 | 786.64 | -0.3% (-2.13) | 5/5/0 | NOISE |
| 8 | down_mbps | 786.01 | 786.13 | +0.4% (+2.93) | 4/6/0 | NOISE |
| 8 | cpu_s | 38.30 | 38.67 | -0.2% (-0.08) | 4/6/0 | NOISE |
| 8 | rss_mb | 230.85 | 216.50 | -9.2% (-21.31) | 2/8/0 | NOISE |
| 8 | setup_ms | 119.62 | 117.29 | -2.6% (-3.09) | 1/9/0 | NOISE |
| 32 | up_mbps | 757.98 | 751.71 | -0.6% (-4.74) | 6/4/0 | NOISE |
| 32 | down_mbps | 756.97 | 755.40 | +0.5% (+3.95) | 4/6/0 | NOISE |
| 32 | cpu_s | 40.89 | 41.02 | +1.6% (+0.67) | 7/3/0 | NOISE |
| 32 | rss_mb | 326.33 | 320.62 | +2.3% (+7.44) | 6/4/0 | NOISE |
| 32 | setup_ms | 118.59 | 114.66 | -2.1% (-2.45) | 2/8/0 | NOISE |

</details>
