# Testing

How to exercise the IBM PC 5150 runtime in 86Box. This is the knowledge a fresh
session needs to validate Seed without rediscovering it.

## Harness

`tools/run-basic-bootstrap-86box.py` drives 86Box headless: it builds the floppy,
launches a profile, waits for the Default Prompt Interface, types prompts, and
captures the screen. `tools/run-86box.sh <profile>` launches a profile
interactively (no typing) for manual poking.

Use private profile copies and exact VM PIDs for automated typing, screenshots
and cleanup. Parallel tests must use PID-specific targeting and share a launch
limit of three VMs. Close each test VM in a `finally` block as soon as its
evidence is captured, including failures and interrupted runs. A queued test
waits for a free slot before opening a window. Keep an interactive demonstration
open only when the maintainer asks to use it; do not kill unrelated VMs.

Keep the host awake and online during live provider tests. Record host sleep
or network outages with the capture and monitor timeline. An idle-sleep
assertion does not prevent explicit lid sleep or loss of connectivity.
Preserve failed or incomplete attempts and use a new case label for a full
repeat. Never infer uninterrupted timing from a run that crossed a host
suspension, or relabel the interrupted attempt as a pass.

## Two boot modes

Seed boots two ways, and they exercise different memory sizes:

- **16 KiB, ROM BASIC sidecar** (`--entry basic`, the default). The floppy sits
  in drive B:, the machine powers into ROM BASIC, and the harness types a BASIC
  bootstrap that POKEs `SEED.SYS` into RAM and runs it. `ram_top` ends up
  `0x4000`; in the current layout the reconnect-safe pool leaves a
  96 B conversation window and a 96 B arena. This is the
  compatibility gate. The loader also replaces ROM BASIC's live INT 1Ch timer
  callback with the permanent resident `IRET` at `0000:15ff` before Seed
  reclaims BASIC workspace.
- **>=32 KiB, direct floppy boot** (`--entry direct`). The floppy
  sits in drive A:, the BIOS boots it directly - no sidecar, no BASIC. `ram_top`
  is `0x8000`; the 32 KiB tier uses the extra low RAM for the cached normal-turn chat
  loop cache and tools-schema cache, leaving a 224 B seg-0 window and 224 B
  arena. This is the direct-boot / cache-path gate. Direct runs preserve the
  profile's checked-in `mem_size` unless `--ram-kib N` is passed explicitly.

`--entry direct` rewrites the profile cfg to put the floppy in A:. Without it a
stale cfg leaves the floppy in B: and the machine lands in ROM BASIC.

## Key flags

- `--profile <name>` - the 86Box profile (a NIC; see the matrix below).
- `--ram-kib N` - machine RAM override (sets `mem_size`). Omit it for direct
  profile gates so the profile's representative RAM tier is preserved. The
  ROM BASIC sidecar defaults to 16 KiB.
- `--entry basic|direct` - boot mode (above).
- `--post-dpi-text "..."` - one chat turn; repeatable, one per turn. Each is
  typed after the DPI is ready and gated on the screen oracle. This drives a
  multi-turn conversation.
- `--screen-oracle` - required with `--post-dpi-text`; gates turns on screen state.
- `--screenshot PATH` - save a final screenshot (then read it; see below).
- `--post-dpi-idle N` - idle N seconds before a turn to force the keep-alive to
  close, exercising a real reconnect.
- `--pcap PATH` / `--pcap-iface IFACE` - capture the wire to a pcap; see Wire
  capture below (the capture is host-wide, so seed must be isolated from it).

## Reading results

**The OCR is unreliable** - the status bar bleeds in, dim (`0x08`) text is
invisible, and digits get mangled (`7` -> `?`). **Read the screenshot image**
with the Read tool; do not trust the printed OCR transcription. The screen
oracle's success/failure verdict is reliable; its transcribed text is not.

## Wire capture (pcap)

`--pcap PATH` (optionally `--pcap-iface IFACE`, default `en0`) captures the wire
during a run. **Caveat:** 86Box's SLiRP NATs the VM out through the *host's* IP,
so the capture is the Mac's entire network (browser, Slack, ...), not just seed.
You must isolate seed's traffic - and SLiRP terminates the VM's TCP and opens its
own host socket, so the SYN options and source ports on the wire are the *host's*,
not seed's. Identify seed only by destination IP + its TLS handshake fingerprint,
never by source port.

1. **OpenAI's edge IP** - `dig +short api.openai.com` (Cloudflare, e.g.
   `162.159.140.245` / `172.66.0.243`); the harness also prints "HTTPS remotes:".
2. **Walk only Seed's streams** - use `tcpdump -tttt -nr <pcap>` with the
   resolved destination IP, then feed the candidate flow to the current TLS
   1.3 product/PoC pcap parser for the route under test. The older
   `tools/tls-flow.py` CCS/Finished summary was written for TLS 1.2 and is not
   an acceptance oracle for the replacement path.

   ```sh
   # 8088 bounded Seed route
   python3 tools/crypto-bench/tls13-poc/live_k15_pcap.py capture.pcap \
     --server-ip 162.159.140.245 --expect reconnect

   # 286 conforming route
   python3 tools/crypto-bench/tls13-product/live_286_pcap.py capture.pcap \
     --server-ip 162.159.140.245 --expect reconnect
   ```

   The analyzers enforce different ClientHello profiles. In particular, the
   conforming 286 route deliberately omits `compress_certificate`; do not use
   the 8088 analyzer for its capture.
3. **Seed's TLS 1.3 fingerprint** - a large hybrid ClientHello followed by
   multi-second 8088 compute gaps, client Finished near the observed provider
   deadline, and the fixed credential-free H2 preface/SETTINGS before any
   credentialed OpenAI request. Both fresh and resumed connections send the
   preface after client Finished; the resumed ClientHello must not offer
   `early_data`. Do not apply the old ClientKeyExchange/CCS timing
   interpretation.
4. **"Did seed even dial out?"** - `tcpdump -nr <pcap> 'host <openai-ip>'`. Zero
   packets to OpenAI after an event means seed never opened a socket - a
   client-side bug, not a handshake or network failure. (This is exactly how the
   post-panic reconnect bug was caught: the reconnects produced no OpenAI
   connection at all, only the original request did.)

## TLS 1.3 acceptance gates

The TLS 1.3 source is integrated. Its current HTTP/2 transport passes
exact-floor repetition, reconnect and native-program validation. Older
HTTP/1 captures below remain regression history. Offline gates never replace
live target results, and emulator timing receives no physical entropy credit.
See [http2.md](http2.md) for the current memory and protocol contract.

A host capture can contain several concurrent Seed VMs. First identify the
route's exact hello fingerprint and correlate its connection times with that
VM's launch/turn evidence. Then explicitly scope all of its client ports; ports
alone do not identify Seed. The H2 case gate binds wire records to reviewed
screenshots instead of counting encrypted control traffic as model turns:

```sh
python3 tools/crypto-bench/tls13-product/check_live_h2_case.py <case-directory> \
  --ports <acquisition-port> <use-port> [<reconnect-acquisition-port> <reconnect-use-port>]
```

The case must retain binding/events/results and have its saved answer screens
reviewed. Include every attempt belonging to the VM. Close completed test VMs;
concurrent independent profiles are permitted. The final image must pass
`make` (including the bound HTTP/2 composition) and `make inspect`.

The existing 8088 controller opens and cleanly closes one TCP connection
without payload before each acquisition, including the bounded reconnect.
Account for those preparation connections separately from the four TLS
connections in a complete idle-reconnect case. Bind every connection to the
VM's PID and endpoint observations; require empty payloads, clean closes and
the expected ordering for preparation. An unexplained extra attempt fails the
case. The 286 route has no such preparation connection.

Apply record-size checks to the same complete set of PID/endpoint-bound TLS
connections. A broad capture can end during another VM's handshake; retain
that broad result, then validate every record on every owned connection
separately. Never drop a failed owned flow or an unexplained extra attempt.
Preserve both reports and their capture/ownership hashes.

If the native-program oracle misses a correct result because the model spells
out the numbers, preserve the automatic result and record the format mismatch.
Only after reviewing the complete result and returned input prompt may the
observer be stopped and `--manual-completion` used with a separate timed,
screenshot-hash-bound review. That path establishes functional completion;
it does not establish numeric-format compliance or waive runtime errors.
If the model used digits but OCR omitted the result, record `review_kind` as
`ocr-omission` and retain the unchanged detector's output on the same saved
image in `ocr-observation.json`. This separate review requires the correct
complete result, a recognized returned prompt, and completion within the
original native observer budget. Preserve the automatic miss and distinguish
the observed numeric compliance from automatic detection; neither review path
may excuse a runtime failure. The native scenario also requires exactly one
write, one execute and one read. A correct final value after repeated actions
does not pass that scenario; retain the attempt separately from any later
unchanged repeat.

Run the product-level offline gates:

```sh
make
python3 tools/check-tls13-existing-read-sampler.py
python3 tools/check-secure-warm-restart.py
python3 tools/crypto-bench/tls13-poc/existing_read_entropy_check.py
python3 tools/crypto-bench/tls13-poc/system_ram_hello_check.py
python3 tools/crypto-bench/tls13-poc/system_ram_resumed_hello_check.py
python3 tools/crypto-bench/tls13-poc/system_ram_candidate_check.py
python3 tools/crypto-bench/tls13-poc/system_ram_fo_check.py
python3 tools/crypto-bench/tls13-poc/generate_auth_p256_tables.py
python3 tools/crypto-bench/tls13-poc/auth_p256_check.py
python3 tools/crypto-bench/tls13-poc/system_ram_auth_check.py
python3 tools/crypto-bench/tls13-poc/check_tls13_sym_system_ram.py
python3 tools/crypto-bench/tls13-poc/check_tls13_sym_system_ram_resumption.py
```

`make` builds and executes the exact RAM-only product-pack composition gate,
core dispatch/config/application guards, reconnect/replay, 286 module and
controller KATs, product-tail hostile matrix, FAT budget, and final image
binding. The component commands above keep the individual 8088 ABI boundaries
easy to rerun while debugging. The integration gate explicitly proves that
video RAM, adapter RAM, config, and arena/context are unchanged.
Its HTTP/2 composition exercises full legal TLS records, fragmented controls,
forgery isolation, every phase-swap failure, outbound credit, response completion,
native effects, compaction/retry and far-context serialization. Keep maximum
record and torn-read cases: short successful replies do not cover those lifetimes.

The exact product-pack gate also executes both linked FO controllers through
their disk-load and abort paths. Its 1,260 cases cover current and boundary
geometries, live/capped/frozen recorder states, every one-sector fallback failure
position, and partial BIOS writes. It checks read bounds, sampler activity,
installed worker bytes, returned carry, caller stack, restored UI state and
complete private-state erasure, while protecting resident/driver, config,
arena, video and adapter state. Fresh and resumed composition exercise the real
six-sector BIOS call. For loading changes, retain original-speed measurements
of the exact helper and repeat the three-floor/seven-NIC live and recovery
gates; isolated read intervals do not establish whole reconnect latency.

The exact-pin authentication image includes immutable width-4 G and leaf-Q
tables. The generator's default mode rejects stale table data; use `--write`
only after reviewing an intentional pin update. The auth checker independently
computes every emitted table point with word-based Jacobian arithmetic and
checks the point/SPKI binding for historical, synthetic and compact live
variants. The exact product composition uses the same table check alongside
signature rejection, input/capsule sentinels and complete scratch clearing.
Generic P-256 users retain their original routines. After an auth or pin change,
rebuild the canonical image and repeat the affected offline and live gates.

The auth and exact product-RAM checkers also compare emitted half-product
and field arithmetic with independent Python integer results. Their 5,442
cases cover every bit boundary, maximal carries, prime boundaries,
deterministic random inputs, equal and distinct pointers, and output aliases.
Memory guards, preserved registers and the caller stack remain mandatory
alongside full signature rejection and clearing. Generator coordinates are
checked directly in the existing immutable table.

The product-pack gate executes the exact linked KeyGen and full-FO Keccak
permutations against an independent 24-round oracle. Its 64 cases cover zero,
all-one, alternating and deterministic random states. Each worker must retain
the same instruction and data-address trace across inputs, return with a
balanced stack, stay within 16 KiB, and write only its existing scratch and
stack. BIOS and port operations are rejected. These checks complement the
KeyGen epoch and full-FO valid, rejection, relocation and read-failure gates;
they do not establish physical timing or side-channel behavior.

The same exact-worker gate also performs 17,280 direct lane-rotation checks.
It covers every low-six-bit count over all 64 basis bits and deterministic
random/special values, and all 256 CL values for modulo-64 handling and trace
checks. Odd addresses, both initial carry values, all seven saved registers,
unchanged input, output guards and the caller-only stack are checked. Memory
access must stay within the eight-byte source/output or original stack frame;
BIOS and port operations are rejected. Instruction/address traces must match
across tested values for each public count.

The application Poly1305 multiplier uses four fixed shift/add rounds per loop
iteration, covering all sixteen bits in four iterations. Its build gate checks
the emitted K image against an independent integer oracle, including full-width
operands, preserved registers, bounded
reads/writes and the existing 24-byte stack frame. It also compares instruction
and memory-address traces across operand patterns in a 16 KiB mapping. This
checks fixed work without claiming physical side-channel characterization.
Rerun it against the final runtime with:

```sh
python3 tools/crypto-bench/tls13-product/check_poly1305_app_multiply.py \
  --core build/ibm_pc_5150/SEED.SYS \
  --listing build/ibm_pc_5150/SEED.SYS.lst
```

The application ChaCha ROL7 uses a byte permutation followed by one fixed
right rotation, retaining all twenty rounds and the caller/stack contract.
Its emitted-block gate compares 431 independent key, nonce and counter vectors,
requires the same instruction and data-address trace for every vector, and
checks arbitrary caller CX, preserved registers and a 30-byte stack in a
16 KiB mapping. Run it against the final runtime with:

```sh
python3 tools/crypto-bench/tls13-product/check_chacha_app_rotations.py \
  --core build/ibm_pc_5150/SEED.SYS \
  --listing build/ibm_pc_5150/SEED.SYS.lst
```

K uses 4,064 of its 4,096 executable bytes, leaving 32 bytes for code growth.
The product application omits the uncalled legacy TLS 1.2 Finished wrapper;
historical/non-product assembly retains it. The eight-sector load and fixed
file slot are unchanged. After any layout change, regenerate the cold and
ordinary application references and repeat the layout/composition and affected
live gates. The [campaign ledger](optimization-campaign.md#opt-032--recover-k-space-from-an-unreachable-legacy-finished-wrapper)
records the wrapper-removal instruction/reference audit. The
[ROL7 integration record](optimization-campaign.md#opt-034--integrate-the-measured-application-rol7-specialization)
records that helper's independent validation. The
[four-round multiplication integration](optimization-campaign.md#opt-039--integrate-the-measured-four-round-multiplication-helper)
records the emitted image, matched response/timing payloads and full
exact-floor live matrix at that integration. Its additional 30 executable
bytes produced the measured 373 -> 367 unsplit and 376 -> 370 fragmented
BIOS-tick results for the controlled 4 KiB response component, with the same
34 reads and eight outgoing records. The resident TCP reset change leaves K
untouched but changes the complete response fixture; the earlier payload
identity and timing results remain historical evidence. Reassemble and
remeasure the current complete response before claiming identical payloads
or retained timings. These component measurements do not establish whole-turn
or provider latency.

The 286 product directory contains the module/controller KATs. Its aggregate
serialized exact-floor timing gate is:

```sh
python3 tools/crypto-bench/tls13-product/run_286_tls13_serialized_gate.py
```

That result is deliberately not a live-product pass. It sums individually
tick-aligned target operations. The matrix is 4,608 bytes / nine A^T
polynomials and removes 27 matrix SHAKE128 permutations from live
decapsulation. The v4 report measures post-connect HELLO TX/RX wrappers and
protected-flight controllers, but still excludes named resident
connect/load/NIC work and complete offline authentication timing. The current
live exact-floor captures are bound in the [campaign ledger](optimization-campaign.md).
The activity timelines in
[`architecture.md`](architecture.md#historical-exact-floor-activity-timelines)
are historical. Rerun the serialized gate and live monitors after timing-affecting source,
model, or provider changes; do not substitute the structural report for a live
measurement. Run the cache/controller hostile gates alongside the timing model:

```sh
python3 tools/crypto-bench/tls13-product/check_mlkem_product_modules.py
python3 tools/crypto-bench/tls13-product/check_286_hello_controller.py
python3 tools/crypto-bench/tls13-product/check_286_flight.py
```

Those gates must prove the 12-sector symmetric image is read before TCP,
published status-last, consumed once, relocated, and CRC-checked; the
early-derived value has a complete bytewise complement and is consumed/wiped;
and the public matrix is generated before TCP and consumed once by full cached
FO after ServerHello. Missing/torn/reversed/stale cache status must abort before
client Finished or application publication. Matrix payload corruption must
take the full implicit-rejection path and then fail server Finished, never
becoming a candidate-only shortcut.

The dual-issuer repair additionally requires the shipping SHA-384/P-384 gate,
complete authentication controller, both captured issuer fixtures and flight gate:

```sh
python3 tools/crypto-bench/tls13-product/check_issuer_p384.py
python3 tools/crypto-bench/tls13-product/check_286_auth.py
python3 tools/crypto-bench/tls13-product/check_286_dual_issuer.py
python3 tools/crypto-bench/tls13-product/check_286_flight.py
```

These cover independent arithmetic/hash oracles, strict signature scalars,
both real issuer signatures, inner/outer algorithm mismatches, altered TBS
spans/digests/corruption guards, rehashed unsigned certificates, wrong issuer
keys, date/hostname failures, status-last ticket promotion and scratch retirement. The flight gate accepts
a correctly framed 4,096-byte Certificate and refuses 4,097 bytes. The retained
YE2 fixture, current WE1 capture and earlier research fixtures remain separate.
The wire analyzer accepts the exact dual certificate offer and rejects unknown,
duplicate or reversed schemes and a changed CertificateVerify offer.

The final 286 gate is a 6 MHz, 512 KiB pcap
showing a provisional hybrid acquisition, verified protected flight, client
Finished plus the immutable credential-free H2 preface/SETTINGS, peer SETTINGS/ACK and
NewSessionTicket capture, offline full FO/X.509/hostname/UTC/issuer/CV
authentication, and a final no-0RTT PSK-DHE resumption. The final connection
must use independent ML-KEM/X25519 keys, a correct binder,
`selected_identity=0`, the three pre-TCP cache lifecycles, full FO after
ServerHello, and only EncryptedExtensions-to-Finished before client Finished
and credential publication. It must then show authenticated OpenAI application
data, reuse, and one bounded reconnect.

The exact-floor harness may bypass the unusually slow AMI286 POST count, but
only after a loader-safe 90-second count window. This avoids aborting at the
first roughly 96-KiB display step, which is below the current `SEED.SYS`
direct-load span. Use `--platform-rtc-utc` to configure the emulator's platform
clock; Seed asks no RTC question and the harness injects no clock answer. The
harness also recognizes and resumes an emulator window launched at `0 Hz` so
focus-loss auto-pause cannot masquerade as target latency.

The historical HTTP/1 read-only exact-floor reconnect capture has the required ordered
`acquisition -> resumption -> acquisition -> resumption` topology. Its four
ServerHello-to-client-Finished intervals are 8.8880, 8.6428, 8.9518, and
8.6425 seconds, and the target renders the authenticated `FORTYTWO` response
before returning to DPI. The corresponding CPU/RAM, time, entropy,
certificate/CV, Finished, FO/cache, pack, and abort rejection gates pass.
Physical RTC/PIT characterization remains separate.

The 8088 final gate is 4.77 MHz, exactly 16 KiB, ROM BASIC entry, read-only
media, with fresh Finished inside the deadline, authenticated fresh SETTINGS/ACK and
ticket completion, full FO and dated exact-leaf/CV proof, a no-0RTT resumed
flow with authenticated post-Finished H2 liveness, status-last credential
unlock, returned OpenAI text, reuse, and bounded reconnect. A close before
fresh liveness/ticket completion, late Finished, resumed early data, or a
credentialed provisional record must fail. Repeat both CGA and MDA display
profiles and all seven
original-speed ISA NIC profiles. The display must remain an ordinary Seed
screen throughout; dense binary/random glyphs indicate unintended memory
corruption and fail the run. The executable RAM-only gate must also retain its
unchanged video/adapter/config/arena guards, including the exact 32 KiB
success/abort restoration trampoline.

The historical HTTP/1 RAM-only 8088 architecture passed the exact ordered
`fresh -> resumed -> fresh -> resumed` capture on all seven original-speed
profiles. Values are ServerHello-to-client-Finished seconds; every interval has
a 15-second budget.

| Profile | Fresh 1 | Resumed 1 | Fresh 2 | Resumed 2 |
| --- | ---: | ---: | ---: | ---: |
| `vm-net-3c501` | 12.977 | 6.487 | 12.774 | 6.433 |
| `vm-net-3c503` | 13.790 | 7.017 | 13.600 | 7.010 |
| `vm-net-ne1k` | 13.470 | 6.938 | 13.470 | 6.991 |
| `vm-net-ne2k8` | 13.471 | 6.961 | 13.296 | 6.938 |
| `vm-net-novell-ne1k` | 13.468 | 6.984 | 13.461 | 6.945 |
| `vm-net-wd8003e` | 13.614 | 6.950 | 13.616 | 6.993 |
| `vm-net-wd8003eb` | 13.616 | 6.847 | 13.612 | 7.005 |

Each capture observes the credential-free HEAD, bounded one-reconnect policy,
authenticated OpenAI text, and a clean DPI return. The NIC-present MDA display
case passes the same four-flow gate at 13.4648, 6.9930, 13.5233, and 6.9963
seconds; CGA was covered by that seven-profile matrix. The historical no-card
CGA/MDA and isolated no-driver images reached the documented retry/restart
menus. Repeat these cases for the HTTP/2 runtime.

`make basic-bootstrap` statically gates the ROM BASIC boundary. It requires the
resident `IRET` byte, the atomic INT 1Ch vector sequence in both A: and B:
loader binaries, interrupts remaining disabled through the `0000:1000`
handoff, and byte-exact reconstruction of each loader from its generated BASIC
DATA lines. This gate is necessary but does not replace the exact-floor VM run.

Emulator timing inputs receive zero entropy credit. The 8088 route still needs
representative physical traces of PIT phases attached to its already-required
floppy reads; the 286 route needs physical RTC-periodic/PIT traces.
Conservative min-entropy estimates and calibrated health tests remain separate
acceptance gates for both sources.

### Activity timing sweep

The three activity monitors—8088 cold start, a reused 8088 dialogue
turn, and 286 cold start—live in
[`architecture.md`](architecture.md#historical-exact-floor-activity-timelines).
Capture them at the exact CPU/RAM floors from a read-only image, using the same
short `FORTYTWO` prompt and recording both pcap timestamps and screen-oracle DPI
timestamps. Those historical measurements used `gpt-5.6-sol` with `xhigh`
reasoning; the current local reliability runs use `gpt-6.1-sol` with `max`.

For a reusable-turn endpoint, set `--post-dpi-wait 0` and poll for the prompt;
a fixed post-DPI delay produces only an upper bound. Keep a 35-second capture
delay for the ROM BASIC sidecar so the harness does not mistake the typed BASIC
listing for a dense corrupted Seed screen. A 286 timing sweep may retain a
bounded failed pre-text route as provider-edge characterization, but it is not
the strict topology gate. The authoritative 286 acceptance artifact remains
the clean ordered four-flow capture described above.

## Validation recipes

- **Validated TCP reset retirement**: after the canonical build, run
  `python3 tools/check-tcp-reset.py --json-out build/ibm_pc_5150/tcp-reset.json` and
  `python3 tools/crypto-bench/tls13-product/http2/check_h2_reset_retirement.py`.
  The first executes emitted parsing, checksum, receive and send paths with
  exactly 16 KiB mapped: malformed and wrong-endpoint/sequence resets must
  leave the connection active and received bytes unchanged, including repeated
  parsing. Valid resets retire the local-port selector; normal silence still
  waits 512 ticks. Exercise the unchanged 3c501 fallback and actual TLS cursor
  through its ACK sender, plus control/data sends, driver failures and the
  declared TCP payload limit. The second runs actual reset ingress and TLS
  retirement through human retry, exhaustion and a native continuation after
  a completed write. Require cleared keys/IVs/sequences, at most one human
  replay, no replay after native effects, and unchanged stack and phase-read
  costs. Synthetic packet arrivals and BIOS-tick leaves establish behavior;
  isolated original-speed BIOS timing and the three-floor/seven-NIC live
  reuse/reconnect matrix are required for timing and product acceptance.
- **TLS sender bounds**: `python3 tools/check-tls13-send-bounds.py` executes
  the emitted TLS sealer and resident TCP framing with exactly 16 KiB mapped.
  The 436-byte plaintext limit leaves room for the TLS and network headers
  inside the 512-byte NIC scratch. The guard independently authenticates the
  emitted records, checks the adjacent code/configuration, and rejects larger
  plaintext before transmission without advancing the sequence. The allocated
  plaintext buffer remains 440 bytes, preserving existing RAM/ENV offsets.
  Closed connections and driver failures must emit no successful status
  publication or advance the TLS sequence. Successful transmission may publish
  only the existing connected-status byte; the complete handoff contents must
  remain unchanged from their connected-entry state.
  `make` runs this gate; its mocked NIC transmit leaf is not a live NIC test.
- **Chat receive and recovery**: `python3 tools/check-tls13-chat-recovery.py`
  executes the emitted response parser, tool phase and context mirror.
  The HTTP/2 composition suite separately covers full-size legal records,
  fragmented frames, corrupt tags, invalid inner types, flow-credit bounds,
  incomplete tool responses, bounded retries, continuation replay denial,
  fresh human turns after failure, and explicit stop. Guards check
  conventional-RAM bounds, untouched display memory, stack/segment restoration
  and publication only after authentication. `make` runs these gates on the
  composed runtime; their synthetic peers do not replace live testing.
  The reconnect gate with `--image` also runs the actual 16 KiB R/X request
  rebuild after each interrupted tool state, checking complete identical
  requests and cleared capture state before receiving the retry's response.
  It also checks identical no-output compaction retries and the pending
  question after a replacement note shorter than its predecessor. The real
  response-parser gate distinguishes metadata from captured summary text;
  the far-memory mirror retains the conversation prefix on a pending retry
  and replaces it only after summary text has been captured.
  For live repeated chat, require visible answers to several dependent
  prompts and a matching pcap. Report oversized records against the selected
  negotiated protocol and HTTP/2 credit. Both CPU routes accept legal full-size
  TLS records through bounded journals. A displayed answer alone does not prove the HTTP response completed
  or that its session remains reusable.
- **Native phase-load failures**: the HTTP/2 composition suite runs
  `tools/crypto-bench/tls13-product/http2/check_h2_tool_load_failure.py`
  against the final image. Its 50 cases cover every M/O sector with a partial
  overwrite before the first action and after completed write/execute, on the
  16 KiB disk and actual 32 KiB phase-cache paths. Require no automatic
  request or action, one cleanup load, cleared pending captures, visible
  failure, and a fresh human turn through the actual paused keyboard path.
  Failed cleanup loads must enter the fatal UI with application keys, IVs,
  sequences and pending native state retired; the retry choice must return
  to hardware setup. Stop/panic and ordinary tool error/carry results have
  separate cases. These synthetic BIOS/provider leaves do not replace the
  live native write/execute/read, reuse and reconnect matrix.
- **Retry keyboard chain**: `tools/check-tls13-core-dispatch.py` executes the
  emitted hook installer three times in each of six scenarios covering
  16/32 KiB and three original BIOS far pointers. All 18 ordinary
  key IRQs must reach the original BIOS handler with its frame and saved
  registers intact. Live no-card CGA/MDA and NIC-present/no-driver tests must
  accept invalid input, Retry, another invalid input and Restart, returning
  to the clean menu each time. Testing only the first Retry misses the old
  self-chaining keyboard-vector defect.
- **Both-sides recall** (the model remembers its own answers): turn 1 "invent a
  unique nonsense word, reply with only that word"; turn 2 "what word did you
  invent?". Recall of an un-derivable word proves the response entered the window.
- **Invisible compaction**: keep chatting on 16 KiB until `compacting context`
  appears (dim). Recall a fact from before it to prove the recap carried forward.
- **Big-window context flush** (needs `--entry direct` on `vm-net-ne2k8`): two ~230 B
  prompts so turn 2's window+prompt exceeds one ~440 B TLS record. Establish a
  passcode in turn 1, recall it in turn 2 - confirms the chunked send and the
  JSON-escaping of the (quoted) stored response.
- **Reconnect survival**: use `--post-dpi-idle 500` for the current OpenAI gate;
  shorter waits can exercise ordinary keep-alive reuse instead of a stale
  channel. The turn may establish exactly one fresh route and must answer
  without duplicating the request. A forced second failure returns
  `response failed; try again`. Repeat with a tool continuation and after rendered text;
  neither may replay automatically.
- **Driver packaging**: `make inspect` should list `SEED/DRIVERS/*.DRV` in the
  generated FAT image by default. `make INCLUDE_NIC_DRIVERS=0 inspect` should
  build a valid image with no `SEED/DRIVERS/` directory; a NIC-present boot from
  that image should fail as `driver setup failed` and offer retry/restart.
  Individual-image trims use `INCLUDE_NIC_DRIVER_NE`,
  `INCLUDE_NIC_DRIVER_WD80X3`, `INCLUDE_NIC_DRIVER_3C503`,
  `INCLUDE_NIC_DRIVER_3C501`, `INCLUDE_NIC_DRIVER_PCNET`, and
  `INCLUDE_NIC_DRIVER_TULIP`, `INCLUDE_NIC_DRIVER_RTL8139`, and
  `INCLUDE_NIC_DRIVER_EPIC100`.

## Representative Profiles

The checked-in 86Box profiles are the representative matrix: failure paths,
NIC families, memory tiers, and the CPU classes implied by those tiers. Profile
generation remains for automation and exact hardware mixes that should not be
tracked combinatorially.

- **16 KiB 8088 sidecar**: `vm-net-ne2k8` with the default `--entry basic`.
- **32 KiB 8088 direct**: `vm-net-ne2k8 --entry direct`.
- **256 KiB 8088 far conventional**: `vm-net-ne2k8-xt --entry direct`.
- **256 KiB 8088 + 4 MiB EMS**: `vm-net-ems --entry direct`.
- **286 conforming floor**: use an exact 6 MHz 286 with 512 KiB conventional
  RAM for the TLS gate. Larger tracked `vm-net-286` profiles remain useful for
  HMA/native-extended regression, but do not prove the floor. The exact-floor
  harness recognizes and bypasses the AMI286 BIOS memory count with one Escape
  key; Seed still performs its own CPU/RAM and silent platform-clock admission.
- **386 unreal**: tracked `vm-net-386` (`adi386sx`/`i386sx`, 4096 KiB RAM), or
  `python3 tools/run-386-86box.py` for generated automation.
- **16-bit ISA NE/DP8390 cards**: `vm-net-ne2k`, `vm-net-novell-ne2k`,
  `vm-net-ne2kpnp`, and `vm-net-de220p` use the 386SX direct-boot shape with
  the 360K image. The PnP profiles first exercise ISA PnP resource activation,
  then reuse `NE.DRV`.
- **16-bit ISA WD/DP8390 cards**: `vm-net-wd8013ebt` uses the 386SX direct-boot
  shape with the 360K image.
- **16-bit ISA PCnet/LANCE cards**: `vm-net-pcnetisa`, `vm-net-pcnetracal`,
  and `vm-net-pcnetisaplus` use the 386SX direct-boot shape with the 360K image.
  `vm-net-pcnetisaplus` first exercises ISA PnP activation, then uses
  `PCNET.DRV`.
- **PCI NE/DP8390 cards**: `vm-net-ne2kpci` uses a PCI-capable 486 direct-boot
  shape with the 360K image. It first exercises PCI BIOS discovery for the
  RTL8029AS I/O BAR, then reuses `NE.DRV`.
- **PCI PCnet/LANCE cards**: `vm-net-pcnetpci` and `vm-net-pcnetfast` use the
  same PCI-capable 486 direct-boot shape with the 360K image. PCI BIOS
  discovery resolves the AMD PCnet I/O BAR, then reuses `PCNET.DRV`.
- **PCI Tulip cards**: `vm-net-dec21040`, `vm-net-dec21140`,
  `vm-net-dec21140vpc`, and `vm-net-dec21143` use the same PCI-capable 486
  direct-boot shape with the 360K image and the shared `TULIP.DRV` path.
- **Other PCI bus-master cards**: `vm-net-rtl8139` and `vm-net-epic100` use
  the same PCI-capable 486 direct-boot shape with the 360K image and dedicated
  `RTL8139.DRV` / `EPIC100.DRV` paths.
- **VLB PCnet/LANCE cards**: `vm-net-pcnetvlb` uses the CS4031 VLB direct-boot
  shape with the 360K image. Fixed-base I/O discovery finds the AMD PCnet-32,
  then reuses `PCNET.DRV`. The profile includes checked-in AMI setup NVR so
  BIOS POST does not stop for CMOS setup.
- **MCA cards**: `vm-net-ethernextmc`, `vm-net-wd8003eta`,
  `vm-net-wd8003ea`, and `vm-net-wd8013epa` use an IBM PS/2 Model 55SX direct
  boot shape with the 1.44M image. The profiles include configured PS/2 NVR so
  BIOS POST does not stop for 162/163 setup errors. Seed scans MCA POS IDs,
  configures the selected NIC, then loads `NE.DRV` or `WD80X3.DRV`.

The harness handles 86Box's first-run "moved or copied" network-identity dialog
itself during tests; no manual button press should be needed.

For intermittent "model did not respond" captures, start the rootless watcher
before the VM run:

```sh
python3 tools/watch-86box-session.py --profile vm-net-ne2k8 --duration 7200
```

It waits for matching 86Box processes, logs TCP socket state changes, warns when
more than one 86Box TCP/443 socket remains established, and captures periodic
plus socket-change screen/OCR snapshots under `build/ibm_pc_5150/watch/`. Add
`--pcap` only on hosts where `sudo -n tcpdump --version` works; packet capture
uses a bounded rotating ring by default (`--pcap-rotate-mb`,
`--pcap-rotate-files`). Otherwise packet capture is reported as unavailable and
the watcher continues with sockets and screens.

## NIC matrix

The compatibility gate is original-speed 4.77 MHz, 16 KiB `vm-net-ne2k8` via the
sidecar. The seven original-PC NIC profiles:

`vm-net-3c501`, `vm-net-3c503`, `vm-net-ne1k`, `vm-net-ne2k8`,
`vm-net-novell-ne1k`, `vm-net-wd8003e`, `vm-net-wd8003eb`.

Additional AT/386 NIC coverage profiles:

`vm-net-ne2k`, `vm-net-novell-ne2k`, `vm-net-ne2kpnp`, `vm-net-de220p`,
`vm-net-wd8013ebt`, `vm-net-pcnetisa`, `vm-net-pcnetracal`, and
`vm-net-pcnetisaplus`.

Additional PCI coverage profiles:

`vm-net-ne2kpci`, `vm-net-pcnetpci`, `vm-net-pcnetfast`,
`vm-net-dec21040`, `vm-net-dec21140`, `vm-net-dec21140vpc`,
`vm-net-dec21143`, `vm-net-rtl8139`, and `vm-net-epic100`.

Additional VLB coverage profiles:

`vm-net-pcnetvlb`.

Additional MCA coverage profiles:

`vm-net-ethernextmc`, `vm-net-wd8003eta`, `vm-net-wd8003ea`, and
`vm-net-wd8013epa`.

`vm` and `vm-mda` have no card (expect a clean red `.` failure). Retest
individual profiles when changing TLS timing or shared packet/NIC code.

## Gotchas

- The profile's `86box.cfg` is a **test artifact** the harness rewrites - never
  commit it.
- `config/USER.CFG` holds the API key - never print or commit it.
- A transient "agent setup failed" red screen is usually a network/TLS flake -
  re-run before investigating.
- A NIC-present boot that shows `driver setup failed` means hardware detection
  resolved an adapter family, but no included `.DRV` file matched that family
  and ABI.
- IBM PS/2 MCA profiles require configured NVR. A graphical `162`/`163`
  `OK -> IBM` screen means the profile needs reference-disk autoconfiguration
  before Seed can boot; the checked-in MCA profiles already include that NVR.
- The test network can be intermittently spotty, and a network drop looks
  identical to a product bug. To tell them apart, run a background connectivity
  monitor during the test and correlate it against the failure point: `ping -i 2
  1.1.1.1` (general reachability) **plus** a probe to the *actual* endpoint
  (`curl`/`openssl s_client` to `api.openai.com:443` - ICMP to 1.1.1.1/8.8.8.8
  does not exercise the OpenAI path). Drops at the failure point => network;
  a clean ping straight through the failure => the product.
- A very long single reply can render for >20 min on the PC (render-rate, not
  network); the keep-alive holds the session. Force a long render with an essay
  prompt, not "count to N" (the Concise directive makes the model answer short).
