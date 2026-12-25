# Build Scope

Status: latest tagged release is Build 11 (release hardening: draining-FIFO transport, robust
reconnect, real LLM compaction, ESC-to-interrupt, tool-directive rendering), `build-11`. Build 12 —
the capability-tiered memory-layout redesign, native Responses tool calling, environment save/load,
the full memory-scaling ladder through 386 unreal mode, and the 286 secure tier (real ECDHE +
pinned-key RSA cert auth, with silent re-pinning on leaf rotation) — is patched and
validated but not yet tagged. Build 13's runtime/driver split is also complete
and validated: the runtime is `SEED.SYS`, NIC drivers are external files under
`SEED/DRIVERS/`, and driver packaging is optional. See the build sections for
completed features and "Forward-looking ideas" for the backlog.

Seed's loading marker has four semantic states plus the boot splash:

```text
none         boot sector, loader, SEED.SYS load
"." dark     hardware then internet: SEED.SYS entry, display baseline, hardware detection, adapter init, handoff, then IP configuration, DNS, and reachability proof
"o" dark     TLS handshake: selected endpoint setup and the selected TLS 1.3 route
"o" normal   local crypto: TLS key schedule and key-material derivation
"o" bright   agent/environment: API validation, model/session, and environment handoff
splash       boot banner after display/CPU-class setup; no driver or network validation happens here
```

`retry` returns to the dark `"."` hardware phase; it does not reread floppy sectors or rerun the
boot-sector/loader path. A build maps to a user-visible readiness goal — it can be larger than its
internal checkpoints, and commits inside it can still be small.

## Current Map

```text
build 1   boot floppy proof
build 2   minimal boot presentation: centered marker and fast-type banner
build 3   no-marker bootstrap: loader boundary, display baseline, handoff block, retry boundary
build 4   "." dark phase: hardware setup, adapter autodetect/fallback questions, hardware handoff
build 5   internet readiness under the "." phase: IP config, DNS, reachability proof
build 6   "o" dark + normal + bright phases: TLS handshake, credentials, minimal provider API proof
build 7   ROM BASIC 16 KiB entry and windowed-nucleus release target
build 8   Default Prompt Interface chat loop
build 9   minimal context management for agentic continuity
build 10  minimal tool calling through controlled RAM access
build 11  release hardening: FIFO budget, robust reconnect, real compaction, ESC, tool-directive rendering
build 12  capability-tiered layout (one runtime file, NIC HAL, 32K cached chat loop, 2-image),
          native Responses tools, env save/load, 8088 far + EMS + 286 HMA/native extended +
          386 unreal memory scaling, and the 286 secure tier (real ECDHE + pinned RSA cert auth,
          auto-recertify)
build 13  SEED.SYS runtime rename, SEED/ directory layout, optional external
          SEED/DRIVERS/*.DRV NIC files with metadata-based selection, splash before
          driver loading, immutable TLS 1.3 trust objects, and full current 86Box
          Ethernet adapter coverage except modem/PLIP
```

Builds 1–4 are the boot-presentation and hardware-setup milestones listed above; the substantive
builds get a short section each below.

## Build 5 — internet readiness

Brings the network up from cold and proves outbound reachability without starting TLS (the dark
`"."` phase). Intentionally broad: NE-family packet init, Ethernet TX/RX, DHCP (discover/offer/
request/ack plus subnet/router/DNS capture), DNS-server ARP, DNS A-resolution of the `NET.CFG`
probe host, subnet-aware next-hop ARP, and a TCP connect to port 80. Validated across the 5150 NIC
families: 3c501, 3c503, NE1000/NE2000, Novell NE1000, WD8003.

## Build 6 — TLS handshake + minimal provider API

Connects to a selected provider and completes a minimal request/response (the `"o"` phases). From
the FAT12 floppy + runtime file: agent config (AGENTS.CFG, built-in openai/anthropic/google, USER.CFG
for secrets), DNS + TCP 443, a hand-rolled TLS 1.2 ClientHello (P-256 ECDHE / ChaCha20-Poly1305),
the full handshake through ServerHelloDone, 8086 P-256 field/point/scalar primitives (OpenSSL-cross-
checked), a SHA-256 transcript + TLS-PRF key schedule, ChaCha20-Poly1305 records, and a minimal
OpenAI Responses request that returns `ok`. Validated on all seven 4.77 MHz NIC profiles.

Honest caveat: this path substitutes a scalar-1 stub for the ECDHE scalar (the premaster
becomes the server's public X), so no real key agreement runs — fast boot, not a secure channel.
Closed at the 286 in Build 12 (real ECDHE + pinned-key RSA cert auth, silent re-pin on leaf
rotation); the stock-8088 floor stays this way.

## Build 7 — 16 KiB entry contract

The same floppy supports two entry modes: >=32 KiB BIOS-boots the runtime directly; below 32 KiB the
user types a generated ROM BASIC sidecar helper that loads the same runtime. One image, one visible
runtime file, one code path after entry. Implemented as a windowed nucleus — a tiny resident control
plane plus reloadable cold/post-answer windows, with one no-floppy provider-critical window held
from TLS start to the answer. Validated: all seven 16 KiB BASIC-sidecar NIC profiles returned `ok`;
no-card CGA/MDA profiles fail cleanly. (Literal 24 KiB 86Box 5150 profiles stop in POST before ROM
BASIC, so 16 KiB is the release entry target.)

## Build 8 — Default Prompt Interface

The first usable chat loop on the 16 KiB entry: an initial model greeting, a `">"` prompt, bright
user text / normal model text, readable streamed responses, and multiple turns per boot session.
Each prompt may still be a fresh request (no semantic context yet); no tool calling. Validated 7/7
NICs across multi-turn short / long / idle-reconnect runs; the long-render flake was fixed with
keep-alive reuse + a completion fallback. DPI is a disposable starter interface, not the final
user/agent environment.

## Build 9 — minimal context management

Gives continuity across turns without a writeable boot medium. Each request is four layers: identity
(static, on the floppy) + ledger (compact tool memory map from runtime state) + conversation (a
model-compacted rolling window) + the current prompt. The request streams as chunked TLS records so
the prefix needn't fit one send buffer; the conversation is compacted by the model (never local
heuristics), reconnect-safe in RAM reclaimed from the stack reserve, and shares that pool with a
user/agent arena. The model is held to plain ASCII (the CP437 terminal can't render UTF-8). Validated
7-NIC: recall survives a compaction collapse, and the keep-alive held a 20-minute render.

## Build 10 — minimal tool calling

The first controlled tool surface, on top of the Build 9 context path:

```text
$r ADDR LEN   - read up to 32 B of RAM (seg 0); the bytes flow back into the window
$w ADDR BYTES - write RAM (seg 0)
$x ADDR       - CALL a seg-0 address; AX/CF flow back into the window
RAM detection - int 0x12 in the loader, so the pool scales with the machine (~49 KiB at 64 KiB+)
arena advert  - the ledger carries a@/r= for the safe seg-0 arena base/ceiling
agentic loop  - a fired tool auto-continues (capped at 8 hops), then control returns to the user
```

Validated 7/7 NICs, and the capstone: the model wrote `b8 34 12 c3` (`mov ax,0x1234; ret`) into the
arena, ran it with `$x`, and read back `AX=0x1234`. `$x` is a bare CALL with no sandbox — the agent
owns the crash, reboot from trusted media recovers (Authority Model / Recovery Boundary).

## Build 11 — release hardening

Hardens the first public release on top of Build 10. The FIFO redesign led — it freed the memory
budget the rest depended on.

```text
draining-FIFO receive + RX shrink - one streamed receive path keeping incremental per-record
  Poly1305 (app-data stays MAC-verified) + an RX-buffer shrink 1460->592 via a SYN MSS option.
robust reconnect - one dim "> reconnect", up to 3 silent rebuilds, then "> reconnect failed" + a
  soft-fail to DPI. Root-caused the idle-close asymmetry to a chunk-1 double-send and fixed it.
real LLM compaction (note-as-memory) - a model-maintained terse note + a verbatim recent-dialogue
  tail replaces the sliding-window trim; static prompts stream off the floppy. Fixes small-machine amnesia.
ESC to interrupt - single ESC gracefully stops a render ("> stopped"); Ctrl+ESC hard-escapes
  ("> panic stopped", reconnect next turn). An int 9 hook gated on a live DPI.
history-echo - the carried window stores each turn role-labeled (" User: .. You: ..") so the model
  tells its own prior answers from user text.
tool-directive rendering - a '$' renders DIMMED (not hard-cut) and only when it starts a line, matching
  a whole-line execution gate (runs only if the line is just the directive). Multiple directive lines run
  in order; in-sentence mentions stay inert prose.
```

Validated 7/7 NICs (boot+greeting) on the final transport state; the compaction, ESC, and
tool-directive paths deep-validated on ne2k8 @ 16K/32K with wd8003e + 3c501 spot-checks. Working
record in `notes/old/build11-hardening-attempts.md`.

## Build 12 — scaling + capability tiers

Build 12 is a completed but untagged milestone in the current tree. It turns
Seed from a fixed 16 KiB survival exercise into one runtime file that scales by
detected capability while keeping the 16 KiB ROM BASIC sidecar and 32 KiB
direct boot green.

```text
layout + HAL      capability vector, lifetime-ordered bands, one active NIC driver loaded
32K cache         normal chat turns avoid floppy I/O; 16K still demand-loads
native tools      Responses function_call loop with local store:false replay
env save/load     optional ENV.DAT when the boot medium is writable
memory ladder     8088 far conventional, EMS, 286 HMA/native extended, 386 unreal
secure tier       286+ real ECDHE + pinned RSA auth, auto-recertify, pre-286 "insecure"
UI polish         grouped render spacing, word-wrap near the right edge, ASCII guardrails
```

Validation summary: the 16 KiB and 32 KiB tool loops are green with a uniform
4-byte read/write cap; far conventional and EMS high-address mapping are green;
tracked 286 and 386 representative profiles exist before their memory tiers are
used; generated 286 @6 and @8 runs complete real authenticated TLS and reject a
tampered pin. The 286 post-DPI runner is still less mature than the
16K/32K/EMS harnesses, so 286 validation should keep pairing tracked profile
boot evidence with targeted/generated secure-path evidence until that runner is
hardened.

Detailed records now live in the focused docs: memory maps in `docs/memory.md`,
runtime structure in `docs/architecture.md`, security/trust in `docs/security.md`,
and working logs in `notes/old/build12-layout-redesign-attempts.md`,
`notes/old/build12-memory-scaling-attempts.md`, and
`notes/old/auto-recertify-attempts.md`.

## Build 13 — runtime/drivers split

```text
SEED.SYS          visible root runtime file
SEED/             runtime-owned directory for shipped config, prompts, and optional local state
SEED/DRIVERS/     optional external one-sector NIC driver files scanned at boot
driver ABI        vtable header, SDRV metadata, family mask, and shared helper addresses
driver selection  one suitable driver autoloads; multiple suitables ask; none fails cleanly
build switches    INCLUDE_NIC_DRIVERS=0 omits all drivers; INCLUDE_NIC_DRIVER_NE,
                  INCLUDE_NIC_DRIVER_WD80X3, INCLUDE_NIC_DRIVER_3C503,
                  INCLUDE_NIC_DRIVER_3C501, INCLUDE_NIC_DRIVER_PCNET,
                  INCLUDE_NIC_DRIVER_TULIP, INCLUDE_NIC_DRIVER_RTL8139, and
                  INCLUDE_NIC_DRIVER_EPIC100 omit individual files
FAT12 builder     nested 8.3 directory support for the scoped runtime layout
splash order      draw the CPU-class splash before driver loading/failure handling
floppy policy     startup reads only; user save/config writes only when requested
TLS trust         no SEED/LEAF.DER in the TLS 1.3 image; immutable exact-leaf
                  and WE1/YE2 objects plus volatile same-boot RAM state
NE.DRV            shared NE/DP8390 driver validated on 16-bit NE2000 and Novell NE2000
NE PnP            RTL8019AS and DE-220P ISA PnP activation, then shared NE.DRV
NE PCI            RTL8029AS PCI BIOS discovery, then shared NE.DRV
WD80X3.DRV        shared WD80x3 driver covers WD8003E/EB and WD8013EBT
MCA               PS/2 Model 55SX POS discovery covers NetWorth EtherNext/MC
                  through NE.DRV and WD8003ET/A, WD8003E/A, and WD8013EP/A
                  through WD80X3.DRV; WD MCA uses DC000 shared RAM
PCNET.DRV         shared PCnet/LANCE driver covers AMD PCnet-ISA, Racal
                  EtherBlaster, and AMD PCnet-ISA+; ISA+ uses ISA PnP first
PCNET VLB         AMD PCnet-32 fixed-base VLB discovery, then shared PCNET.DRV
                  on the CS4031 VLB profile with checked-in AMI setup NVR
PCNET PCI         AMD PCnet-PCI II and PCnet-FAST III PCI BIOS discovery, then
                  shared PCNET.DRV
TULIP.DRV        shared DEC Tulip driver covers DEC 21040 ROM MAC reads and
                  21140/21143 SROM MAC reads, including the Virtual PC 21140
                  variant
RTL8139.DRV      Realtek RTL8139C+ PCI BIOS discovery, then legacy RX-ring/TX-slot
                  TX/RX
EPIC100.DRV       SMC EtherPower II EPIC/100 PCI BIOS discovery, then direct
                  bus-master descriptor TX/RX
3c501 receive     keep the single-buffer sample below the response phase, preserve ES,
                  and ignore truncated TCP payloads instead of ACKing partial data
coverage audit    current 86Box net_cards has 28 Ethernet entries; Seed covers all
                  28, plus the Gateway/Tomahawk onboard PCnet profile; modem and
                  PLIP are intentionally out of scope
```

`SEED.SYS` remains the first FAT data file so the reserved loader and ROM BASIC
sidecar still share the same runtime image. Driver additions or driver fixes can
now replace `.DRV` files without replacing the monolithic runtime when the
resident driver ABI is unchanged. A floppy can also intentionally ship without
drivers; a NIC-present boot then reaches the same hardware phase and reports
`driver setup failed` with retry/restart. New hardware detection, new shared
helpers, or ABI changes still require a matching `SEED.SYS` update.

Validation summary: `make inspect` is green with all eight driver files in
`SEED/DRIVERS/`; `INCLUDE_NIC_DRIVERS=0 inspect` produces a valid no-driver
image; no-card and no-driver boots fail cleanly with retry/restart; 16 KiB
ROM BASIC and 32 KiB direct `vm-net-ne2k8` reached DPI and returned `ok`; and
representative driver-family coverage reached DPI and returned `ok` across
3c501, 3c503, NE ISA PnP/PCI, WD8013EBT, PCnet ISA/ISA+/Racal/VLB/onboard,
DEC 21040/21143 Tulip, RTL8139C+, EPIC/100, and MCA NE/WD profiles.

### TLS 1.3 replacement — integration under validation

The same build replaces, rather than retains beside, the TLS 1.2 product path.
There is still one self-selecting `SEED.SYS` and one floppy:

```text
provider          OpenAI/api.openai.com only
8088 floor        4.77 MHz, 16 KiB; bounded Seed boundary, effective
                  ML-KEM-only KEX, deferred FO and exact-leaf/CV proof
8088 route        provisional Finished + authenticated credential-free
                  H2 preface/SETTINGS/NST; offline full FO/exact-leaf/CV; final
                  no-0RTT resumption with fresh KEM work and H2 liveness
286 floor         6 MHz, 512 KiB; fully conforming X25519MLKEM768,
                  WE1 or YE2 issuer and hostname/UTC-validity/CV authentication
286 route         provisional acquisition + credential-free H2 preface/SETTINGS/NST;
                  offline full FO/X.509/CV promotion; final no-0RTT PSK-DHE
                  resumption with independent hybrid keys and strict EE->Finished
286 pre-TCP       12-sector symmetric image, with the 8088 raw-writer tail
                  replaced by the canonical SHA tail and its already-canonical
                  state operand verified;
                  complemented early-derived value; 4,608-byte / nine-polynomial
                  public ML-KEM matrix; all status-last, one-shot, and fail-closed
286 timing        current serialized 6 MHz structural gate passes; the historical
                  YE2-only issuer component measured 1,572 ticks / 86.3427 s
                  outside the provider deadline; no current whole-route timing claim
286 live gate     current read-only exact-floor four-flow gate passes;
                  authenticated dependent replies, native write/execute/read,
                  session reuse, ten-minute idle and one bounded reconnect
8088 live gate    current read-only 16 KiB four-flow captures pass on all seven
                  original-speed ISA profiles; first response and post-idle reconnect;
                  authenticated response, reuse, and bounded reconnect
8088 activity     historical HTTP/1 sample: 404.3 s harnessed power-on-to-DPI;
                  59.1 s ROM BASIC entry plus 345.2 s Seed runtime;
                  reused test turn is 64.3 s
286 activity      historical WE1/HTTP/1 sample: a 117.8 s bounded pre-text
                  retry completed in 304.5 s; the normalized clean route was
                  186.7 s. These are not current dual-issuer route timings
failure/visual    hostile/torn/abort and conventional-RAM guard gates pass;
                  NIC-present CGA/MDA screens are clean; current no-card
                  CGA/MDA and isolated no-driver retry/restart menus pass
read-only         target-generated private state; cold phases and packs read
                  from floppy; no writable scratch, leaf cache, or helper host
reconnect         one fresh same-request retry only for a human no-text failure;
                  no replay after text or for tool continuations
resident          four sectors / 2,048 bytes, unchanged
SEED.SYS          150,016 bytes / 293 sectors in the current integration image
8088 pack         130 cold sectors at file sectors 45..174
286 tail          82 sectors at file sectors 212..293; 41-sector module pack
286 RAM reserve   top 64 KiB conventional; 512 KiB floor leaves 192 KiB arena
                  and 192 KiB context under the current 50/50 split
FAT budget        293 runtime + 15 auxiliary sectors use 308/309 data sectors;
                  one free one-sector cluster is the required packaging guard,
                  so usable runtime sector-growth headroom is zero
16/32 KiB pool    96/96-byte and 224/224-byte arena/context contracts unchanged
```

The conventional-RAM-only source is a working emulator checkpoint: exact pack
composition, lifecycle, hostile-input, application-record, warm-restart,
module, dispatch, FAT, driver/image build, both exact-floor live routes,
reuse/reconnect, CGA/MDA display, read-only media, failure menus, and the
seven-NIC matrix pass. Representative physical timing samples from the 8088's
already-required floppy reads and from the 286 RTC/PIT source, plus more
cold-boot/provider-edge repetition, remain release gates. The earlier
boot/activity and YE2-only issuer timings remain historical; they do not
measure current whole-route latency.

The current compatibility checkpoint refreshes the immutable 8088 leaf and
authenticates the 286 leaf under either independently verified WE1/P-256/SHA-256
or YE2/P-384/SHA-384. The existing pack header stores both public points; target
table generation and captured TBS hashing preserve the same RAM reservation,
293-sector runtime and required free FAT cluster. Build/inspection/BASIC,
twenty HTTP/2 gates, sixteen standalone guards, dual-issuer hostile checks,
6,234 application multiplication executions, serialized 286 timing and nine
reviewed live cases with 27 prompted turns pass.

The fixed-work response multiplication unroll remains integrated. Its
previously accepted layout measured 3.30% / 3.27% component reductions for
unsplit / fragmented 4 KiB synthetic responses at 4.77 MHz. These remain
component measurements, without a whole-turn or provider latency claim.

The preceding space-recovery checkpoint omitted an uncalled legacy TLS 1.2
Finished wrapper, recovering 77 executable bytes: K then used 4,019 of its
4,096-byte budget. Every surviving instruction and external reference remained
equivalent under relocation. Both response fixtures retained their output,
instruction counts, reads, records and stack use. Runtime size, FAT allocation,
user memory and phase loads were unchanged. Build/offline checks and the
nine-case original-speed live matrix passed; all eight serialized 286 timing
payloads remained byte-identical. This
checkpoint recovers code space and introduces no new elapsed-time claim.
The 32 KiB native answer requires the documented functional visual review:
it reports the correct values in words, so numeric-format compliance fails.
The first 16 KiB attempt repeated native actions and is excluded; its unchanged
full repeat passes with the requested numeric answer. No native-loop fix or
broader reliability improvement is claimed. A test-supervisor shutdown race
interrupted that completed repeat's reporting and the first WD8003EB startup.
The audit preserves the original records, reconstructed reports and complete
NIC repeat.
Measurements, validation and prior failed attempts remain in
[the campaign ledger](optimization-campaign.md#opt-032--recover-k-space-from-an-unreachable-legacy-finished-wrapper).

The application now specializes ChaCha ROL7 as a byte permutation plus one
fixed right rotation. K uses 4,034 bytes, leaving 62 bytes; the extra four-step
unroll was not selected. Byte-identical native timing payloads retain the
measured 4 KiB response-component savings: 381 -> 373 ticks unsplit and
384 -> 376 fragmented, or 0.4394 seconds / 2.10% and 2.08%. This is a controlled
component measurement, without a whole-turn or provider-latency claim.

Build/inspection/BASIC, twenty final-image HTTP/2 gates, nineteen standalone
guards, both issuer fixtures, 6,234 multiplication executions, 431 fixed-trace
ChaCha blocks and 25,164 direct rotations pass. All eight serialized 286 timing
payloads remain byte-identical. Nine reviewed live cases complete 27 prompted
turns, covering both entry floors, the conforming 286 floor, all seven ISA NICs,
reuse, a full ten-minute quiet interval, bounded reconnect and native
write/execute/read. RAM, stack, phase loads, runtime sectors and FAT allocation
remain unchanged.

Three initial launches stopped before greetings. The original reports and
blank-disk UI diagnostics remain preserved. The maintainer reported a laptop
lock; the unchanged harness passes after the reported unlock. No product or
accessibility workaround was added. The 32 KiB native answer passes the
documented timed visual review with correct values in words and exactly one
write/execute/read; numeric-format compliance remains false. The 286's
documented OCR-omission review retains the correctly displayed numeric result
and returned prompt alongside the unchanged detector miss.

A later short screen lock held only the two UI controllers during their
existing idle sleeps. VMs, packet captures and independent supervision
continued; both cases retain the full quiet interval and reconnect acceptance.
Earlier native-repeat limitations remain open; this change does not claim a
native-loop repair. The
[ROL7 campaign record](optimization-campaign.md#opt-034--integrate-the-measured-application-rol7-specialization)
binds the complete evidence. The runtime splash number is unchanged.

Native phase-load recovery now stops continuation when M or O cannot load.
It reloads M once only to discard the pending call and display the failure;
if cleanup cannot load, the existing fatal UI retires native state and live
application keys before retry/restart. Completed memory operations remain in
place. Ordinary tool errors and the executed routine's carry flag retain
structured results. Repeated hardware setup also preserves the original BIOS
keyboard vector, fixing input freezing after Retry.

The final runtime passes build/inspection/BASIC, 21 HTTP/2 gates, 19 standalone
guards, both issuer fixtures and the existing arithmetic/trace matrices.
New coverage includes 50 native phase-load/error/stop cases and six hook
reinstallation scenarios with 18 ordinary key chains. Three read-only failure
menu cases pass live invalid input, Retry, further input and warm Restart.
Nine reviewed original-speed network cases complete 27 prompted turns across
both 8088 entry floors, the conforming 286 floor and all seven ISA NICs.
All 36 TLS windows pass, with a maximum of 11.233071 seconds; every
owned connection, reuse and the full ten-minute quiet/reconnect intervals are
accounted for. Each floor case completes one native write/execute/read with
AX 42 and bytes `B8 2A 00 CB`.

The 32 KiB native answer passes the documented timed visual review with correct values in words and exactly one write/execute/read. Its automatic detector miss is preserved; numeric-format compliance remains false.

K remains byte-identical at 4,034 bytes. The repair stays within existing
F/H/M/O slots, fixed resident callbacks, 293 runtime sectors, FAT 308/309 and
the existing RAM floors. Both measured response payloads and all eight
serialized 286 timing payloads remain byte-identical. The earlier live native
repeats remain unattributed; this repair addresses the independently reproduced
load-error continuation defect. The
[repair campaign record](optimization-campaign.md#opt-036--stop-native-continuation-after-a-tool-phase-load-failure)
binds current acceptance, preserved failed attempts and evidence. The runtime
splash number is unchanged.

The application Poly1305 multiplier now runs four fixed shift/add rounds per
loop iteration, retaining all sixteen bit steps and the existing register,
carry and 24-byte stack contract. The exact measured helper is integrated into
the regenerated product image. Byte-identical controlled response payloads
retain the 373 -> 367 unsplit and 376 -> 370 fragmented BIOS-tick results:
six ticks / 0.3296 seconds, or 1.61% / 1.60%. This is a response-component gain;
no whole-turn or provider-latency improvement is claimed.

The helper costs 30 executable bytes. K uses 4,064 of 4,096 bytes, leaving 32;
RAM floors, arena/context, stack, 34 response reads, eight outgoing records,
phase-sector budgets, 293 runtime sectors and FAT 308/309 remain unchanged.
Canonical build/inspection/BASIC, 21 HTTP/2 gates, 19 standalone guards,
6,234 multiplication executions, 431 ChaCha blocks, 25,164 direct rotations,
50 tool-load failure cases and six keyboard Retry scenarios pass. All eight
serialized 286 timing payloads retain exact identity.

Nine reviewed original-speed live cases complete 27 prompted turns across
both 8088 entry floors, the conforming 286 floor and all seven ISA NICs.
All 36 TLS windows pass, with a maximum of 11.214563 seconds; every owned
connection, reuse, full ten-minute quiet interval and bounded reconnect is
accounted for. Each floor completes exactly one native write/execute/read
with AX 42 and bytes `B8 2A 00 CB`. The 32 KiB answer uses words and passes the
documented timed functional review; its literal-number detector miss and
numeric-format noncompliance remain recorded. Three read-only no-card/no-driver
Retry/Restart cases also pass. All VMs are closed; overlap never exceeded three.
User-requested partial attempts remain preserved outside complete acceptance.
The [integration record](optimization-campaign.md#opt-039--integrate-the-measured-four-round-multiplication-helper)
binds the evidence and preservation audit. Physical entropy characterization,
broader provider-edge repetition and historical native-repeat attribution
remain open. The runtime splash number is unchanged.

The resident transport now retires a validated TCP reset promptly. Endpoint,
exact expected sequence, packet bounds, nonfragmented IPv4 flags and both
checksums must match before the existing local-port selector is cleared.
Every control/data sender rejects that closed selector, including the actual
TLS cursor after the unchanged 3c501 pre-receive fallback. Invalid resets leave
received bytes and the connection unchanged. Existing TLS key retirement,
one human retry and no replay after native effects remain in force.

Three isolated original-speed 16 KiB ROM BASIC samples improve from 512 to
one BIOS wait each, saving 511 ticks / 28.066880 seconds in this failed-receive
component. The silence control remains 512 ticks. Live post-idle wire gaps
are observational and include host, provider and transport effects; no
whole-turn or calibrated live CPU improvement follows from those gaps.

All nonresident bytes remain identical to the accepted baseline, including
the original 455-byte response owner and K at 4,064/4,096 bytes. Fixed callbacks,
RAM, phase reads, 293 runtime sectors, FAT 308/309 and eight NIC files remain
unchanged. Canonical build, inspection and BASIC generation pass, along with
21 HTTP/2 gates, 19 standalone guards, 50 tool-load failure cases, the expanded
45-case sender guard and the reset/parser/fallback/retirement matrices. All
eight serialized 286 timing payloads retain exact identity.

Nine original-speed live cases complete 27 prompted turns across the three
CPU/RAM floors and all seven ISA NIC profiles. All 36 TLS windows pass, with
a maximum of 11.225239 seconds. Every owned connection, reuse, full
600-second quiet interval and bounded reconnect is accounted for. Each floor
completes exactly one native write/execute/read with AX 42 and `B8 2A 00 CB`.
The 32 KiB answer uses decimal words for the correct values; its timed manual
review proves functional completion while preserving the literal-number miss
and numeric-format failure. Three read-only no-card/no-driver Retry/Restart
cases pass, with all 15 screens reviewed. All VMs are closed; overlap never
exceeds three.

Across the seven 16 KiB captures, the observed reset-to-preparation median is
32.555545 -> 5.889772 seconds (current range 4.463665–6.057828). These host
intervals support the direction of the controlled receiver result; they are
not paired CPU measurements or whole-turn claims.

The [reset-retirement integration](optimization-campaign.md#opt-041--end-a-failed-receive-promptly-on-a-validated-tcp-reset)
binds current acceptance and all preserved partial attempts. Broad captures
that include unfinished connections from other VMs retain their original
results; complete PID/endpoint-bound record checks cover every owned TLS flow.
Physical entropy characterization, broader provider-edge repetition and
historical native-repeat attribution remain open. The runtime splash number
is unchanged.

The preceding change added immutable public tables to the authentication worker.
Removing unused auth-only routines made room for the independently checked
512-byte tables in the existing slot and initially reduced the worker from
6,592 to 6,512 bytes. Other
runtime phases, generic P-256, trust assets, RAM and phase reads remain unchanged.
Three matched original-speed 16 KiB samples improve from 965 to 864 BIOS ticks:
101 ticks / 5.547466 seconds / 10.466% in the full worker, including copy/setup.
Both timing fixtures prove actual guest and host write protection. No whole-turn
or provider-latency claim follows from this isolated timing.

Canonical build/inspection/BASIC, all 21 HTTP/2 and 19 standalone gates,
independent table and rejection/clearing checks, and retained exact serialized
286 timing payloads pass. Nine reviewed original-speed live cases complete
27 prompted turns across the three floors and seven ISA NICs, including one
native write/execute/read per floor. All 36 TLS windows pass, with a maximum
of 11.225195 seconds; reuse, ten-minute quiet intervals and bounded
reconnects are accounted for. Three read-only failure-menu cases pass with
all 15 screens reviewed. All VMs close within the three-VM limit.

The native answer in ne2k8-32k uses decimal words for the correct
values. Timed manual review proves functional completion while preserving
the literal-number detector miss and numeric-format noncompliance.

K remains 4,064/4,096 bytes, the runtime 293 sectors and FAT 308/309. The
[auth-table integration record](optimization-campaign.md#opt-043--replace-auth-public-table-construction-within-the-existing-slot)
binds the product change and full evidence. Physical entropy characterization,
broader provider-edge repetition and historical native-repeat attribution
remain open. The runtime splash number is unchanged.

The authentication worker also specializes same-operand squares: it reuses
the Karatsuba half difference and computes each symmetric half-product once,
doubling cross terms through the existing carry chain. Removing unused copies
of generator coordinates keeps every auth interface within its original cap.
The compact worker is 6,576 bytes, 64 bytes above the preceding checkpoint,
with 80 bytes spare in the same 13-sector slot. Historical/synthetic interfaces
use 6,616 bytes. No RAM, phase reads or sectors are added; generic P-256,
trust assets and all other runtime bytes remain unchanged.

Three matched original-speed 16 KiB samples improve from 864 to 844 BIOS ticks:
20 ticks / 1.098508 seconds / 2.315% in the complete auth worker. The exact
payloads retain identical wrappers and prove guest and host write protection.
This is a worker result, not a whole-turn or provider-latency claim.

Canonical/offline gates, the 5,442-case arithmetic gate, complete auth variants
and the reviewed three-floor/seven-NIC live matrix pass. All 27 prompted turns,
36 TLS windows (maximum 11.289984 seconds), native tools, reuse,
ten-minute quiet intervals and bounded reconnects are accounted for. Three
read-only failure-menu cases pass with all 15 screens reviewed. All VMs close
within the three-VM limit.

The native answer in ne2k8-32k spells out the correct AX and
byte values. Timed manual review proves functional completion while preserving
the literal-number detector miss and numeric-format noncompliance.

K remains 4,064/4,096 bytes, the runtime 293 sectors and FAT 308/309. The
[auth-squaring result](optimization-campaign.md#opt-044--measure-the-authentication-squaring-tradeoff)
records the variants, retained failed size attempt and final evidence.
Physical entropy characterization, broader provider-edge repetition and
historical native-repeat attribution remain open. The runtime splash number
is unchanged.

The root-seeded KeyGen and full-FO workers now replace the indexed Keccak
theta-D word loop with four fixed word XORs, preserving the register contract,
all 24 rounds and full rejection behavior. KeyGen grows from 3,187 to 3,193
bytes and FO from 2,915 to 2,919 bytes within their existing seven- and
six-sector slots. The conditioner's linked addresses follow the KeyGen change;
generic KeyGen and every other runtime phase remain byte-identical.

Three matched original-speed 16 KiB samples reduce complete KeyGen from
332 to 321 BIOS ticks (0.604179 seconds / 3.313%) and full FO from 334 to
323 ticks (0.604179 seconds / 3.293%). The integrated workers and complete
timing payloads exactly match those measured candidates. These are isolated
worker gains, with no whole-turn or provider-latency claim.

Canonical build/inspection/BASIC, all 21 HTTP/2 gates, 19 standalone guards,
64 independent Keccak permutation/trace cases, full KeyGen/FO oracles,
application/reset regressions and 50 tool-load failure cases pass. All eight
serialized 286 timing payloads remain unchanged. Nine reviewed original-speed
live cases complete 27 prompted turns across the three floors and seven ISA
NICs. All 36 TLS windows pass, with a maximum of 11.224179 seconds; every
owned connection, reuse, full ten-minute quiet interval and bounded reconnect
is accounted for. Each floor completes exactly one native write/execute/read.
Three read-only recovery-menu cases pass with all 15 screens reviewed.

The 32 KiB native answer spells out the correct AX and byte values. Timed
manual review proves functional completion within the original budget while
preserving the literal-number detector miss and numeric-format noncompliance.
The controlled observer stop and continuation queue remain in the evidence.
All VMs are closed, and overlap never exceeded three.

No RAM, phase reads or sectors are added. K remains 4,064/4,096 bytes, the
runtime 293 sectors and FAT 308/309. The
[theta-D integration record](optimization-campaign.md#opt-046--integrate-fixed-word-keccak-theta-d-mixing)
binds the product change and full acceptance. Physical entropy
characterization, broader provider-edge repetition and historical native-repeat
attribution remain open. The runtime splash number is unchanged.

The root-seeded KeyGen and full-FO workers now load each lane once and use
short carry chains selected by the public rotation count. They preserve the
one-bit path, seven saved registers, all 24 rounds and full rejection behavior.
KeyGen is 3,183 bytes and FO 2,909 bytes, each ten bytes smaller within the
existing seven- and six-sector slots. The conditioner's linked addresses follow
the change; generic KeyGen, all eight NIC files and every other phase remain
unchanged.

Three matched original-speed 16 KiB samples reduce complete KeyGen from
321 to 291 BIOS ticks (1.647762 seconds / 9.346%) and full FO from 323 to
295 ticks (1.537911 seconds / 8.669%). Integrated workers and complete timing
payloads exactly match the measured compact candidate. These are isolated
worker gains, with no whole-turn or provider-latency claim.

Canonical build/inspection/BASIC, 21 HTTP/2 gates, 19 standalone guards,
64 independent permutations, 17,280 direct rotation/ABI/trace checks, full
KeyGen/FO oracles, application/reset regressions and 50 tool-load failure cases
pass. Eight private fault checks reject arithmetic, register and memory-contract
errors; all eight serialized 286 timing payloads remain unchanged. Nine reviewed
live cases cover the three floors and seven ISA NICs, completing 27 prompted
turns and 36 TLS windows; the maximum window is 11.253592 seconds. Reuse,
every owned connection, full ten-minute quiet intervals and bounded reconnect
are accounted for. Three read-only recovery-menu cases pass with all 15 screens
reviewed. Every VM is closed, with at most three open at once.

Both 8088 native results retain documented observer qualifications. The
16 KiB answer uses the correct digits, but the unchanged OCR omits the result
lines. The 32 KiB answer expresses the correct values in words, so numeric-
format compliance fails. Actual saved frames show exactly one write/execute/read
and a returned prompt within each original 2,400-second budget. Both automatic
misses, controlled observer stops and the continuation queue remain in the
evidence; the existing acceptance checker handles both review kinds.

No RAM, phase reads or sectors are added. K remains 4,064/4,096 bytes, the
runtime 293 sectors and FAT 308/309. The
[compact-rotation integration record](optimization-campaign.md#opt-048--integrate-compact-keccak-carry-chain-rotations)
binds the product change and acceptance. Physical entropy characterization,
broader provider-edge repetition and historical native-repeat attribution remain
open. The runtime splash number is unchanged.

The acquisition and resumption FO controllers now load their existing
six-sector worker with one track-bounded BIOS request after the PIT recorder
is capped or frozen. Live recording and track-boundary cases retain the
resident loader; partial reads retain immediate abort and complete clearing.
The two controllers grow by 55 bytes each to 482/512 and 490/512 bytes, with
unchanged arithmetic workers, resident code, phase order, RAM and FAT allocation.

Six matched original-speed 16 KiB BASIC observations reduce that load from
23–24 to 5 BIOS ticks, saving 0.988657–1.043583 seconds per load. These are
isolated warm-motor disk intervals, excluding worker execution, restoration and
provider time; no complete reconnect speedup is claimed. Sector counts remain
six while BIOS requests fall from six to one.

Canonical build/inspection/BASIC, all 21 HTTP/2 gates and 19 standalone guards,
1,260 linked-controller geometry/recorder/read-failure cases, both real FO
compositions and 12 private fault checks pass. Both complete KeyGen/FO timing
payloads and all eight serialized 286 payloads remain byte-identical. Nine
reviewed live cases complete 27 turns and 36 TLS windows, maximum
11.253368 seconds, with reuse, bounded reconnect and full ten-minute quiet
intervals. Three read-only recovery-menu cases pass with all 15 screens
reviewed. Every VM is closed; at most three were open.

The 32 KiB native test returned the correct AX and code bytes in words. It
failed the requested numeric format; reviewed functional completion is accepted
separately, with the original automatic failure and saved screen retained.

The runtime remains 293 sectors, FAT 308/309, K 4,064/4,096 bytes and response
owner 455 bytes. The [bounded FO-loading integration record](optimization-campaign.md#opt-050--integrate-bounded-six-sector-fo-loading)
binds the implementation and full result. Physical entropy characterization,
broader provider-edge repetition and historical native-repeat attribution remain
open. The runtime splash number is unchanged.

## Forward-looking ideas

Not yet built. Completed untagged Build 12 items are no longer listed here;
their details belong in the focused docs linked from the Build 12 section.

Polish:

```text
render-phase room - free a safe 2-sector render phase for glyph mapping and future renderer work;
  likely by tightening the RX read window. This touches receive/handshake behavior, so it needs
  handshake and multi-NIC re-validation.
apostrophe glyph - the model's occasional curly apostrophe (UTF-8) renders as CP437 garbage.
  Mitigated in prompt text; a guaranteed fix needs render-level non-ASCII->ASCII mapping.
```

Bigger bets and research:

```text
conforming TLS on the 4.77 MHz 8088 - post-Build 13 research curiosity, not a
  milestone dependency. The measured server-dependent X25519 operation is
  45.75 s and must precede Finished inside the provider's observed ~15 s
  connection window. Revisit only if a credible variable-base X25519
  breakthrough, provider-supported conforming KEM-only group or longer
  handshake window, or target-local accelerator changes that boundary. More
  RAM alone does not solve it; the path must remain self-contained and
  read-only, with trusted time and physical entropy addressed as well.
full TCP retransmit - unacked-byte buffer, RTO timers, ACK tracking, and receive reordering.
receive-side loss tolerance - wait longer for server retransmits under heavy download loss, balanced
  against slower failure on a genuinely dead link.
render-rate optimization - improve very long replies without weakening ACK/render pacing.
64-bit host memory - long mode / no-BIOS path reaching beyond 386-era memory tiers.
```

Rich UI on top of DPI remains out of scope for the boot runtime. DPI is the
starter interface; richer reasoning and workspace views belong to the
user/agent environment Seed can build after boot.

## Release Gate

Any tagged build should keep these properties green:

```text
16 KiB ROM BASIC sidecar boots and reaches DPI
32 KiB direct boot reaches DPI
memory/tool gates match the advertised tier caps
supported NIC matrix is documented or explicitly scoped
8088 and 286 conforming TLS claims remain distinct and honest
OpenAI is the only product provider route
no TLS 1.2 fallback or mutable leaf file is packaged
bounded reconnect never replays tools or partially rendered responses
one write-protected 160 KiB FAT12 floppy image remains the recovery boundary
one visible SEED.SYS remains the root runtime artifact
external NIC driver files remain under SEED/DRIVERS/
```

Build 8-10 release-floor criteria remain the baseline for the public chat/tool
experience:

```text
Build 8 chat loop stable across repeated prompt/response turns
Build 9 context management prevents fresh-prompt amnesia
Build 10+ tool calling stable enough that local crashes recover by reboot
supported NIC matrix documented
```
