# Seed Optimization Campaign

## Accepted product checkpoint: OPT-050 bounded FO loading

The product's exact six-sector FO loader improves from **23–24 to 5 BIOS ticks**
in six matched original-speed 16 KiB observations: **0.988657–1.043583 seconds
saved per load**. Both existing controller slots contain the 55-byte helper;
resident code, arithmetic, RAM, sectors and phase order remain unchanged.
This is isolated disk timing, not whole reconnect latency.

Canonical/offline gates, 1,260 controller cases, both compositions, 12 injected
faults, reviewed recovery and all nine live cases pass. The live matrix completes
27 turns and 36 TLS windows, maximum 11.253368 seconds, with reuse,
bounded reconnect and full ten-minute quiet intervals. All VMs are closed.
Product docs and evidence are current. The maintainer has authorized committing
and pushing this validated checkpoint on the existing work branch.
Overall rocks turned remains **58% (rough 48–68%)**.

Next selected work is **OPT-051**: measure the remaining reconnect restoration
time on the current 16 KiB floor before selecting another product change.
No OPT-051 experiment has started.

## Accepted product checkpoint: OPT-048 compact Keccak rotations

OPT-048 integrates the selected compact carry-chain helpers. Complete KeyGen
improves **321 -> 291 BIOS ticks** and full FO **323 -> 295 ticks**, with
ten bytes saved in each worker and unchanged RAM, stack, sectors and reads.
Canonical/offline gates, the reviewed three-floor/seven-NIC live matrix,
native tools, reuse/reconnect and read-only recovery checks pass. All 27 turns
and 36 TLS windows are accounted for; the maximum window is 11.253592 seconds.
The documented 16 KiB OCR omission and 32 KiB numeric-format qualification are
preserved. All VMs are closed and overlap never exceeded three.

Product docs are current. The same checkout, earlier evidence, original shipping
snapshot and unrelated changes are preserved. The maintainer has authorized
committing and pushing this validated checkpoint on the existing work branch.
Overall rocks turned remains **57% (rough 47–67%)**; implementation does not
count the measured avenue twice.

## Completed measurement: OPT-049 reconnect loading and restoration

Matched original-speed 16 KiB measurements establish the phase-I/O opportunity:
fresh 56-sector read sums fall from 223/221/224 to 81/80/83 ticks, and resumed
42-sector sums from 160/160/161 to 55/56/55 with a private track-grouped reader.
These are isolated disk intervals, not whole reconnect latency. Restoration
has instruction attribution only; its target elapsed duration remains open.

Select OPT-050: the narrower six-sector FO load in the existing controllers.
Its 55-byte feasibility helper fits both slots and passes 630 geometry,
recorder-lifetime and partial-read-failure cases. The native general prototype
saves 18–19 ticks per FO load; exact-helper timing and product validation remain
required. All measurement VMs are closed and failed attempts are preserved.
At measurement closure, shipping source and image remained OPT-048. Overall rocks turned is **58% (rough
48–68%)**. No new commit or push is authorized.

## Completed measurement: OPT-047 remaining Keccak rotations

OPT-048 integrates and fully validates the smaller carry-chain variant
selected here. Complete KeyGen improves **321 -> 291 BIOS ticks**
(1.647762 seconds / 9.346%) and full FO **323 -> 295 ticks**
(1.537911 seconds / 8.669%), with ten bytes saved in each worker. The byte-eight
alternative saves only one additional tick per worker for 118 additional bytes
combined. RAM, stack, sectors and phase reads remain unchanged.

Independent correctness, composition, rejection, conditioner and six matched
original-speed 16 KiB timing cases pass. All twelve saved screens are reviewed;
all VMs are closed. Product bytes remain published OPT-046 at this measurement
checkpoint. The authorized continuation includes preparing integration and full
validation; no new commit or push is authorized. Overall rocks turned is
**57% (rough 47–67%)**.

## Accepted product checkpoint: OPT-046 theta-D mixing

OPT-046 integrates the measured OPT-045 candidate into root-seeded KeyGen and
full FO. Complete-worker timings improve from **332 to 321 ticks** and
**334 to 323 ticks**, respectively, at a total cost of ten bytes within the
existing slots. RAM, sectors and phase reads are unchanged.

Canonical/offline gates, the reviewed three-floor/seven-NIC live matrix,
native tools, reuse/reconnect and read-only recovery menus pass. All 27
prompted turns and 36 TLS windows are accounted for; the maximum window is
11.224179 seconds. The 32 KiB native answer retains the documented numeric-
format qualification: correct values in words, with a returned prompt within
the original budget. All VMs are closed; overlap never exceeded three.

The same checkout, original shipping snapshot, earlier evidence and unrelated
changes are preserved. The maintainer has authorized committing and pushing
this validated checkpoint. Overall rocks turned remains **56% (rough
46–66%)**; implementation does not count the measured avenue again.

## Completed measurement: OPT-045 KeyGen and FO theta-D mixing

The private candidate reduces complete KeyGen from **332 to 321 ticks**
(0.604179 seconds / 3.313%) and full FO from **334 to 323 ticks**
(0.604179 seconds / 3.293%), with three matched original-speed samples each.
It costs six KeyGen bytes and four FO bytes, with unchanged RAM, sectors and
phase reads. Independent correctness, rejection, composition, conditioner,
read-only media and native timing checks pass. All VMs are closed.

OPT-046 has integrated this candidate into the product and completed full
functional acceptance. No documentation-only commit was made for this measurement.
Overall rocks turned is **56% (rough 46–66%)**.

## Accepted product checkpoint: OPT-044 authentication squaring

OPT-044 is integrated and fully verified. Three matched original-speed samples
reduce the complete 8088 auth worker from **864 to 844 BIOS ticks**:
**1.098508 seconds / 2.315%**. The worker costs 64 additional bytes, with no
extra RAM, phase reads or sectors. This is a worker result, not a whole-turn
performance claim.

Canonical/offline gates, the reviewed three-floor/seven-NIC live matrix,
native tools, reuse/reconnect and read-only failure menus pass. All VMs are
closed. The detailed result and evidence are recorded under OPT-044 below.
The maintainer approved committing and pushing this validated checkpoint.
At that product checkpoint, overall rocks turned was **55% (rough 45–65%)**.

## Completed product implementation scope: OPT-046 theta-D mixing

The product uses the measured four-word theta-D replacement in runtime-root
KeyGen and FO, with reviewed source/object pins and updated conditioner
addresses. Generic KeyGen remains byte-identical. The full current offline,
exact-floor/seven-NIC live, native-tool, reuse/reconnect and relevant recovery
gates pass. Fresh KEM work, full FO, fixed RAM/sectors and every trust/clearing
contract are preserved. OPT-045 retains the measurement and selection;
OPT-046 below binds the product change and acceptance. The measurement
documentation belongs with this validated product change.

## Previous committed checkpoint: OPT-043 immutable authentication tables

OPT-043 is integrated and fully verified. Three matched original-speed samples
reduce the complete 8088 auth worker from 965 to 864 BIOS ticks: **5.547466
seconds / 10.466%**, with an 80-byte smaller image and no extra RAM, reads or
sectors. This is a worker result, not a whole-turn performance claim.

Canonical/offline gates, the reviewed three-floor/seven-NIC live matrix,
native tools, reuse/reconnect and read-only failure menus pass. All VMs are
closed. The detailed implementation result and bound evidence are recorded
under OPT-043 below. The maintainer has authorized committing and pushing this
validated checkpoint. Overall rocks turned remains **54% (rough 44–64%)**.

## Preceding measurement: OPT-042

The reconnect-cost measurement selected **OPT-043: immutable public tables in
the 8088 authentication worker**, using space from auth-only removal of
unreachable routines. The baseline compact auth/CertificateVerify worker took
965 BIOS ticks / 53.003012 seconds on the original-speed 16 KiB ROM BASIC
fixture. Its two public-table constructions each took 50 ticks, or 100 ticks /
5.492540 seconds combined. OPT-042 identified replaceable work; OPT-043 below
now records the net saving, including replacement copy/setup and matched
complete-worker timing.

Conservative export reachability finds 415 bytes of unused named routines in
the auth module. Together with its existing 64-byte padding and 163 bytes of
table code to replace, that leaves 130 bytes for copy/setup after adding the
512-byte tables in the same 13-sector slot. No new retained RAM or phase reads
are proposed. Generic P-256 and 286 users must remain unchanged.

The exact composed proof, retained KeyGen/FO payloads, current nine accepted
captures and all nine new isolated timing checks pass. The sole new VM is
closed; no provider call was made. `OPT-042/final-audit.json` binds the evidence
and preservation checks. Shipping product bytes at that checkpoint remain
OPT-041; the subsequently authorized OPT-043 implementation is recorded below.
No documentation-only checkpoint is requested.
Overall rocks turned is **54% (rough 44–64%)**, counting the new table timing
and code-space feasibility question, not an unimplemented product gain.

## Previous committed checkpoint: OPT-041 validated TCP reset retirement

The shared resident transport now retires a fully validated TCP reset promptly
and rejects all control/data sends on the closed connection. Both endpoints,
the exact expected sequence, complete packet bounds, nonfragmented IPv4 flags
and both checksums must match. Received bytes remain unchanged. The actual
TLS cursor after the unchanged 3c501 fallback is covered. Existing key
retirement, one human retry and no replay after native effects are preserved.

Three original-speed 16 KiB ROM BASIC samples improve from **512 to one BIOS
wait**, saving **511 ticks / 28.066880 seconds** in the failed-receive component.
The normal silence control remains 512 ticks. All bytes after the shared
resident prefix are baseline-identical, including the 455-byte response owner,
K at **4,064/4,096 bytes**, fixed phase slots and all eight NIC files. No new
retained RAM, phase reads or sectors are used: core 293 sectors, FAT 308/309.
The canonical runtime SHA-256 is `acdc8ee66b99ed2a28279733557b719e921c1d84983fbeb8f0d7144e13367f9a`.

Canonical build/inspection/BASIC, **21 HTTP/2 gates**, **19 standalone guards**,
50 tool-load failure cases, the expanded 45-case sender guard, 6,234 multiply
executions and 431 ChaCha block vectors pass. Reset checks cover 35 parser
cases, 210 repeated invalid parses, 164 endpoint/checksum cases, five actual
3c501 fallbacks, 21 transmit cases, two actual TLS cursor/ACK cases and three
retirement paths. All eight serialized 286 timing payloads remain identical.
Earlier complete-response timing identities remain historical evidence because
this change modifies their resident transport code.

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

`OPT-041/integration-final/final-audit.json` binds the final image/source,
offline/live evidence, visual reviews, idle/queue audits, documents and
preservation. The same checkout, unrelated changes, optional local config,
**97,638 earlier campaign files**, **8,852 original build files**, both
intermediate build snapshots and both 156-file interrupted build snapshots
remain intact. The superseded partial live cases retain their separate
363-file manifest and do not count as acceptance. The broad record-cap
failure caused by another VM's unfinished handshake remains preserved beside
the complete exact-owner record checks. Both queues and their overlap are
accounted for; all owned VMs, monitors and sleep guards are closed.

Functional emulator acceptance gives no physical entropy credit or broader
provider-edge guarantee. Historical native repeats remain unattributed.
The maintainer approved committing and pushing this checkpoint after reviewing
its validation. The final audit retains pre-commit HEAD `0e19569` and the
validated documentation snapshot; `OPT-041/publication/` binds that snapshot,
this approval/status update and the resulting commit and push. Overall rocks
turned at acceptance was **52% (rough 42–62%)**. OPT-042's completed
measurement and its proposed OPT-043 follow-up are recorded below.

## Previous committed checkpoint: OPT-039 four-round multiplication

The selected fixed-work Poly1305 multiplication helper is integrated into the
canonical product. Four shift/add rounds per iteration retain sixteen bit
steps with four public loop branches. The exact regenerated response payloads
retain OPT-038's measured **373 -> 367 unsplit / 376 -> 370 fragmented BIOS
ticks**: six ticks / **0.3296 seconds**, or **1.61% / 1.60%**, in the controlled
4 KiB response component. No whole-turn or provider-latency gain is claimed.

The helper costs 30 executable bytes: K uses **4,064/4,096 bytes**, leaving
**32 bytes**. RAM floors, the 96/96-byte 16 KiB arena/context, stack, 34 response
reads, eight outgoing records, phase-sector budgets, 293 runtime sectors and
FAT 308/309 remain unchanged. The runtime SHA-256 is
`679587f303b93786e1537fd867bf7781f91ca4439c3a2adca6364b90e8415f70`.

Canonical build/inspection/BASIC, **21 HTTP/2 gates**, **19 standalone guards**,
both issuer fixtures, 6,234 multiplication executions, 431 fixed-trace ChaCha
blocks, 25,164 direct rotations, 50 tool-load failure cases and six keyboard
Retry scenarios pass. All eight serialized 286 timing payloads remain
byte-identical. Three read-only CGA/MDA no-card and NIC-present no-driver cases
pass invalid input, Retry, another invalid input and Restart; all 15 screens
are reviewed.

Nine reviewed original-speed live cases complete **27 prompted turns** across
16 KiB ROM BASIC, 32 KiB direct boot, the conforming 286/512 KiB floor and all
seven ISA NICs. Each floor performs exactly one native write/execute/read,
reports AX 42 and bytes `B8 2A 00 CB`, and returns to input. All owned
connections, reuse, full ten-minute quiet intervals and bounded reconnects
pass. All **36 TLS deadline windows** pass; the maximum is **11.214563 seconds**.

The 32 KiB native answer spells out the correct values. Its documented timed
visual review passes functional completion while preserving the original
literal-42 detector miss and observer interruption. Numeric-format compliance
remains false. The continuation queue runs only the five unlaunched cases;
the queue audit accounts for both queues and their overlap. The earlier three
user-stopped partial cases remain unchanged and outside complete acceptance.

`OPT-039/integration/final-audit.json` binds the final image/source, offline and
live acceptance, documents, queue ownership and preservation. All VMs, owned
monitors and sleep guards are closed; overlap never exceeds three. The same
checkout, unrelated changes, optional local configuration, **86,267 earlier
campaign files**, **8,852 previous-build files**, 592 historical-build files,
nine symlinks and eleven baseline artifacts remain intact. The stopped live
attempt retains its separate 294-file manifest.

Functional emulator acceptance gives no physical entropy credit or broader
provider-edge guarantee. Historical native repeats remain unattributed.
OPT-037/038 measurement documentation is carried into this product change,
without a documentation-only commit. The maintainer approved committing and
pushing this checkpoint after reviewing its validation. The final audit retains
pre-commit HEAD `ef68db1` and the validated documentation snapshot;
`OPT-039/publication/` binds that snapshot, this approval/status update and the
resulting commit and push. Overall rocks turned remains **52% (rough 42–62%)**.
OPT-040's saved-evidence post-idle attribution is complete below. It selects
validated TCP-reset retirement for OPT-041, now integrated and validated above.
That investigation started no VMs or provider calls and preserved this product;
the OPT-041 implementation and validation are recorded below.

## Previous committed checkpoint: OPT-036 native phase-load recovery

Failed M/O native-tool loads now stop the interrupted continuation. The resident
loop reloads M once solely to discard the pending call and display the failure;
if cleanup also cannot load, the existing fatal UI retires pending native state
and live application keys before offering retry/restart. Completed memory
operations are not undone. Ordinary tool errors and the executed routine's
carry flag remain structured results. Repeated hardware setup also preserves
the original BIOS keyboard vector, fixing input freezing after Retry.

The canonical runtime is `940bcd34937ffd3f6d3a60a96ba0405a40fccf174b932a045703b95931037ed7`.
Build/inspection/BASIC, **21 HTTP/2 gates**, **19 standalone guards**, both
issuer fixtures, 6,234 multiplication executions, 431 fixed-trace ChaCha blocks
and 25,164 direct rotations pass. New coverage includes **50 native phase-load,
stop and tool-result cases**, plus six hook-installation scenarios exercising
18 ordinary keyboard IRQs. Three read-only CGA/MDA no-card and NIC-present
no-driver cases pass invalid input, Retry, another invalid input and Restart;
all 15 saved screens are reviewed.

Nine reviewed original-speed live cases complete **27 prompted turns** across
16 KiB ROM BASIC, 32 KiB direct boot, the conforming 286/512 KiB floor and all
seven ISA NICs. Each floor case performs exactly one native write/execute/read,
reports AX 42 and bytes `B8 2A 00 CB`, and returns to input. All owned connections,
reuse, full ten-minute quiet intervals and bounded reconnects pass. All
**36 TLS deadline windows** pass; the maximum is **11.233071 seconds**.

The 32 KiB native answer spells out the correct values. Its documented timed
visual review passes functional completion while preserving the original
literal-42 detector miss and observer interruption. Numeric-format compliance
remains false. The continuation queue runs only the four unlaunched cases;
the final queue audit accounts for both queues and their overlap.

K remains byte-identical at **4,034/4,096 bytes**, with **62 bytes** free.
Fixed resident callbacks, phase-sector budgets, 293 runtime sectors, FAT
308/309, RAM floors and the 96/96-byte 16 KiB arena/context remain unchanged.
Both measured response payloads and all eight serialized 286 timing payloads
retain exact identity. This is a reliability repair, without a new speed or
user-memory claim. Earlier live native repeats remain unattributed.

`OPT-036/revision-02/integration/final-audit.json` binds the final image/source,
offline and live acceptance, documentation, VM ownership and preservation.
All VMs, owned monitors and sleep guards are closed; overlap never exceeds
three. The same checkout, unrelated changes, 64,740 earlier campaign files,
8,850 previous-build files, 592 historical-build files, 9,943 first-revision
evidence files and its 8,852-file build snapshot remain intact. Failed
first-candidate tests and observer corrections are preserved as non-acceptance.
Functional emulator acceptance gives no physical entropy credit or broader
provider-edge guarantee. Overall rocks turned remains **52% (rough 42–62%)**.
The maintainer approved committing and pushing this checkpoint after reviewing
its validation. The final audit retains pre-commit HEAD `2a0eaab` and the
validated documentation snapshot; `OPT-036/revision-02/publication/` binds that
snapshot, this approval/status update and the resulting commit and push.
OPT-037's saved-evidence attribution and OPT-038's matched four-round
multiplication measurements are recorded below. OPT-039 subsequently integrates
and validates that measured helper in the product; its checkpoint is above.

## Previous committed checkpoint: OPT-034 application ChaCha ROL7

The selected fixed-work ROL7 specialization is integrated into application K.
Byte-identical timing payloads retain OPT-033's measured **2.10% unsplit and
2.08% fragmented** reduction in a controlled 4 KiB response component:
381 -> 373 and 384 -> 376 BIOS ticks, saving 0.4394 seconds. The helper costs
15 executable bytes: K uses **4,034 of 4,096 bytes**, leaving **62 bytes**.
All twenty ChaCha rounds, RAM/stack limits, 34 response reads, eight outgoing
records, eight K load sectors, 293 runtime sectors and FAT 308/309 are retained.
No whole-turn, provider-latency or user-memory gain is claimed.

The canonical runtime is `ce71504affef5f2e4f60bf1d198e3b643c2615aabaaa8ec4ad94f6ce166af227`.
Build/inspection/BASIC, twenty final-image HTTP/2 gates, nineteen standalone
guards, both issuer fixtures and hostile checks, 6,234 multiplication executions,
431 fixed-trace ChaCha blocks and 25,164 direct rotations pass. All eight
serialized 286 timing payloads and both selected response timing payloads are
byte-identical to their measured versions. The larger ROL12 unroll remains a
measured, unselected alternative rather than a pending implementation promise.

Nine reviewed original-speed live cases complete **27 prompted turns** across
16 KiB ROM BASIC, 32 KiB direct boot, 286/512 KiB and all seven ISA NIC profiles.
All owned connections, reuse, ten-minute quiet intervals and bounded reconnects
pass; all **36 TLS deadline windows** pass, with a maximum of **11.272922 seconds**.

The 32 KiB native answer (`ne2k8-32k-ui1`) spells out the correct values.
Timed screenshot-bound review preserves the original detector miss: values
and one write/execute/read pass, while numeric-format compliance remains false.

The documented OCR-omission review covers `286-512k-ui1`.
Its correct numeric answer, exact bytes, single write/execute/read and returned
prompt are preserved with the unchanged detector omission. Observed numeric
compliance passes; automatic detection remains a miss.

Three initial launches stopped at the copied-VM dialog before greetings.
Original reports, captures and blank-disk diagnostics are preserved as
non-acceptance. The maintainer reported a laptop lock; the unchanged harness
succeeds after the reported unlock. No product or accessibility workaround
is included. This supports a host UI
availability diagnosis without claiming a controlled lock/unlock experiment.

A later brief screen lock held only the final two UI controllers during idle.
The VMs, packet captures and independent supervisor continued; explicit unlock
preceded UI resumption. The hold audit retains the longer Novell idle interval
and requires the full wire-quiet and reconnect proofs for both cases.

`OPT-034/integration/final-audit.json` binds the current source/image, offline
and live evidence, docs and preservation. All VMs, owned monitors and sleep
guards are closed; no more than three VMs overlapped. The same checkout,
unrelated changes, 53,555 earlier campaign files, 8,850 preserved earlier
shipping-build files and 592 current historical-build files remain intact.
Functional emulator acceptance gives no physical entropy credit or broader
provider-edge guarantee; earlier native-repeat limitations remain open.
Overall rocks turned is **52% (rough 42–62%)**. The maintainer approved this
checkpoint's commit and push after reviewing its validation. The audit retains
pre-commit HEAD `973d4a6` and the validated documentation snapshot;
`OPT-034/publication/` binds that snapshot, this approval/status update and the
resulting commit and push.

OPT-035 completes the bounded native-repeat attribution investigation below.
Thirty-two exact-image offline cases distinguish supplied calls, target
operations and emitted history on the 16 KiB disk and 32 KiB cached paths.
No tested single response dispatches an action twice. Injected M/O phase-load
errors do expose a separate continuation defect: a failed M load after execute
resends the original request without tool history, while a failed O load sends
an empty result without performing its operation. Historical live causality
remains unproven; those failures contain no corresponding disk-error trace.

OPT-036 subsequently repairs the reproduced M/O load-error continuation and
the keyboard Retry defect discovered during verification. Its validated
checkpoint and remaining limits are recorded above.

## Previous committed checkpoint: OPT-032 application executable headroom

The product application omits its unreachable legacy TLS 1.2 Finished wrapper,
recovering **77 executable bytes**: K uses **4,019 of 4,096 bytes**. All 1,689
surviving instructions and external references remain equivalent under
relocation. Runtime size, the eight-sector K load, its fixed file slot,
308/309 FAT allocation, user memory and stack budgets are unchanged. This is
code-space recovery, without a new elapsed-time or RAM-capacity claim.

The runtime is `5f068397521319be6ebe20f4427e03f7436f3d754a495bb031af56de34beac55`.
Build/inspection/BASIC, twenty final-image HTTP/2 gates, sixteen standalone
guards, both issuer fixtures and hostile checks, and 6,234 multiplication
executions pass. Both 4 KiB response fixtures retain their output, instruction
counts, 34 reads, eight outgoing records and 64-byte peak stack. All eight
serialized 286 payloads remain byte-identical to the accepted timing payloads.

Nine reviewed original-speed cases complete 27 prompted turns across 16 KiB
ROM BASIC, 32 KiB direct boot, 286/512 KiB and all seven ISA NIC profiles.
Each accepted main case performs exactly one native write, execute and read,
reports AX 42 and bytes `B8 2A 00 CB`, and returns to the prompt. Every owned
connection is accounted for, including the two payload-free preparation opens
on each 8088 case. All 36 TLS windows pass the deadline gate; the largest is
11.255 seconds. This is functional emulator acceptance, with no physical
entropy credit or broader provider-edge claim.

The 32 KiB native answer uses the documented format-mismatch review:
the values are correct but spelled out. The original detector miss and timed,
screenshot-bound review remain intact; numeric-format compliance is false.
The first 16 KiB attempt repeated execute and read and is excluded. Its one
unchanged full repeat passes the required functional scenario. The cause of
native repeats remains unproven; this change introduces no native-loop fix or
broader reliability claim.

A separate test-supervisor exit race interrupted the completed 16 KiB repeat's
reporting and the first WD8003EB startup. The native repeat's five original
automatic answer/prompt events, numeric result and complete capture pass; its
missing report is explicitly reconstructed from preserved evidence. WD8003EB's
interrupted startup is excluded, and one unchanged full repeat passes. Original
logs, events and supervisor records remain intact under the recovery audit.

The first final-audit pass rejected WD8003EB's 599.996709-second span between
UTC idle markers. The unchanged runner requests 600 seconds; the next prompt
is submitted 603.985832 seconds after idle start and the first client payload
follows at 610.779107 seconds. `integration/idle-window-audit.json` proves a
full 600-second quiet interval before each next prompt and payload in all nine
cases (minimum wire interval 604.763343 seconds). The original audit source,
failure and marker discrepancy remain preserved; no test interval is shortened.

`OPT-032/integration/final-audit.json` binds the image, source, offline checks,
live reviews, connection accounting, documentation and preservation. All VMs,
owned monitors and sleep guards are closed; overlap never exceeded three.
The same checkout, unrelated local changes, 49,957 earlier campaign files and
592 historical build files are preserved. Product capacity/testing docs and
this ledger are updated. The maintainer approved committing and pushing this
checkpoint after reviewing the result. The validation audit retains pre-commit
HEAD `f0ca175` and the validated documentation snapshot; `OPT-032/publication/`
binds the approval/status update and the commit that records this implementation.
Overall rocks turned remains **50% (rough 40–60%)**.

OPT-033's private measurement is complete. The selected fixed-work ROL7
specialization saves **2.10% unsplit and 2.08% fragmented** in the controlled
4 KiB response component, at a cost of 15 executable bytes. All eighteen
original-speed samples and the arithmetic, authentication and composition
checks pass. The larger unroll is not selected: another 25 bytes buys only two
more ticks per response. Shipping code remains unchanged at this measurement
boundary. OPT-034 subsequently integrates and validates the selected helper;
see its current accepted checkpoint above and detailed ledger below. Overall
rocks turned is **52% (rough 42–62%)**. No new commit or push was authorized
at that measurement boundary.

## Previous committed checkpoint: OPT-031 issuer repair and OPT-030 multiplication

The fixed-work response multiplication unroll is integrated and functionally
verified. Byte-identical native timing payloads retain the measured controlled
4 KiB response-component gains of **3.30% unsplit and 3.27% fragmented** at
4.77 MHz: 394 -> 381 and 397 -> 384 BIOS ticks, saving 0.7140 seconds per
fixture. Synthetic external callbacks isolate that component; this is not a
whole-turn or live-provider latency claim. K uses all 4,096 executable bytes.
Measured RAM, stack, record/read counts and FAT allocation are unchanged.

The compatibility repair retains independently authenticated WE1/P-256/SHA-256
and YE2/P-384/SHA-384 issuer keys and refreshes the 8088 image-dated exact leaf.
The public points occupy existing pack-header space. Target TBS hashing,
strict span binding and full ECDSA verification preserve full FO, hostname,
UTC validity on the 286, CertificateVerify, status-last authority and erasure.
The CRC checks RAM corruption and grants no cryptographic authority. Both
routes remain target-local, conventional-RAM-only and compatible with
write-protected media.

The accepted runtime is
`bb0c1ce10d6e8f3096b6ebf60914f38f3ef33bc3994a233c6c100ac92737e6ba`,
150,016 bytes / 293 sectors, using 308/309 FAT clusters. Build/inspection/BASIC,
twenty final-image HTTP/2 gates, sixteen standalone guards, both issuer
fixtures and hostile checks, 6,234 application multiplication executions and
all eight serialized 286 timing components pass. The single stale optional
padding expectation in an unused HELLO-checker helper is corrected; the active
gate and fresh build pass with byte-identical artifacts.

Nine reviewed original-speed live cases complete 27 prompted turns across
16 KiB ROM BASIC, 32 KiB direct boot and 286/512 KiB, including all seven ISA
NICs, reuse and bounded reconnect after a ten-minute idle. The three main
cases each complete exactly one native write, execute and read, report AX 42
and bytes `B8 2A 00 CB`, and return to the input prompt. Every owned TCP attempt
is accounted for: four TLS connections per case, plus two payload-free
preparation connections on the 8088. No unexplained attempt is excluded.

The new uninstrumented `ne2k8-32k-repeat-4` passes the functional gate on the
unchanged frozen candidate through the documented manual format-mismatch
review. Its final answer correctly spells out AX and the hex bytes, but does
not follow the request for digits. The original literal-42 detector miss,
correct full answer and returned prompt are bound to the saved screenshot;
completion was observed within the original budget. No numeric-format
compliance is claimed. All five prior exclusions remain intact: the
original 32 KiB repeated write, its outage-interrupted repeat, two repeats
with a second execute, and the NE1000 failure spanning confirmed host sleep.
NE1000's separate unchanged full repeat passes. The successful private serial
diagnostic remains separate from product acceptance. It captured intact
native journal, read output, context and prompt metadata. Synthetic comparisons
and the two previously approved host probes are retained. **The cause of the
earlier repeated native actions remains unproven**; no native-loop fix was
made, and the later successful run does not establish broader reliability.

`OPT-031/integration/final-audit.json` binds the accepted image, source,
screenshots, wire/connection accounting, documentation and preserved evidence.
The pause checkpoint and `integration/resume-2026-11-20/` retain the resume
authorization, matching provider certificate, independent monitor history and
cleanup. All VMs and owned monitors/idle guards are closed. The resumed run
used one VM; the campaign maximum remains three. All 46,033 earlier campaign
files, 592 historical build files and unrelated local changes are preserved.

Product and target docs describe the dual-issuer capability, RAM lifetime,
layout and validation. This is functional emulator acceptance; physical entropy
characterization and broader provider-edge repetition remain separate, and
86Box receives no entropy credit. The maintainer approved committing and
pushing this checkpoint after reviewing the result. The validation audit
retains pre-commit HEAD `3410dd7`; the commit containing this section records
the accepted implementation. Overall rocks turned remains **50% (rough 40–60%)**.
The next optimization is to recover K executable headroom before further
code growth.

### Preserved OPT-030 integration before the compatibility repair

The following is chronological pre-repair history. OPT-031 completes
the authorized compatibility repair and acceptance; original evidence
and earlier limitations remain recorded.

The retained fixed-work multiplication unroll reduces controlled 4 KiB response
processing by **3.30% unsplit and 3.27% fragmented** at 4.77 MHz: 394 -> 381 and
397 -> 384 BIOS ticks, respectively. All three repetitions of each image and
shape agree, saving 0.7140 seconds per fixture. This is emitted response-code
timing with synthetic disk, NIC, provider and display callbacks in a private
64 KiB test rig; separate correctness gates enforce the product's 16 KiB
bounds. It is not a whole-turn or live-provider speed claim.

Arithmetic, fixed-work, full AEAD, credit and loader guards pass. K grows
4,081 -> 4,096 bytes, consuming its last 15 bytes; measured RAM, stack,
read/record counts and private runtime size are unchanged. The committed
baseline is `3410dd7`. OPT-030 implementation and testing are now
authorized and active; product acceptance is pending. OPT-029's measurement
used at most one VM and closed all of them. Its frozen evidence is preserved.
No new commit or push is authorized.
Overall rocks turned is **50% (rough 40–60%)**.

The local integration image is now
`ca4c22dc18be4186e8b698ea199725dfe96e49d97ecf817dbaeee6bb9ddbda52`.
Build/inspect/BASIC, twenty final-image HTTP/2 gates, sixteen standalone guards,
the 6,234-execution application arithmetic gate and eight serialized 286
components pass. Its ordinary response fixtures produce byte-identical native
timing payloads to OPT-029, retaining the measured component gain. Cold
controller sectors 162 and 165 have regenerated application references. All
eight NIC driver files, boot/loader bytes and FAT allocation remain unchanged.
One private replay assembly attempt omitted a copied `serial.inc`; its failed
log is retained, the exact retained include was restored, and the preflight
passed without product changes.

Live acceptance stopped after setup failure `00/12` on 16 KiB BASIC, 32 KiB
direct boot and 286/512 KiB. The unchanged committed baseline reproduces the
failure on 32 KiB and 286. All five VMs closed, overlap never exceeded three,
and no other NIC cases or prompted turns were launched. Credential-free,
system-CA/hostname/time-verified probes on both observed provider addresses
receive the same new leaf, issued November 3, 2026 under Google Trust Services
WE1 (P-256/SHA-256), rather than the November 2 leaf and YE2 issuer supported
by the current image. The current leaf fails verification under YE2.
`OPT-030/provider-diagnostic/diagnosis.json` binds the probe evidence, baseline
controls and visually reviewed failures. Encrypted VM captures do not identify
the exact peer certificate or first rejected target check; the independent
trust mismatch and baseline reproduction establish the compatibility blocker.

The optimization and its successful offline evidence are preserved locally.
No live-product acceptance is claimed. A scope decision is pending: retain
both independently authenticated issuer keys in the 286 route, refresh the
8088 exact leaf, and repeat full acceptance. That compatibility work has not
started, and no trust asset or authentication rule has been changed. Overall
rocks turned remains **50% (rough 40–60%)**.

## Previous committed checkpoint: OPT-028 issuer repair and OPT-027 DATA fast path

The issuer repair is integrated and functionally verified on the same checkout.
The 8088 route uses the independently authenticated current exact leaf; the
286 route verifies the YE2 P-384/SHA-384 issuer on target, then the P-256 leaf's
CertificateVerify. Both routes retain their existing authority, RAM, read-only
media, entropy and bounded-reconnect boundaries. The current runtime is
`9d83b0e2f3bf0293530cd344bb2e2a55144be19f380a5648d3d68e9567f04ea1`,
150,016 bytes / 293 sectors. The two selected OPT-027 request/response sectors
are byte-identical to the preserved candidate.

Fresh build/inspect/BASIC, twenty HTTP/2 gates, sixteen standalone TLS/fixture
guards and eight serialized 286 components pass. Nine reviewed original-speed
live cases complete 27 prompted turns on 16 KiB BASIC, 32 KiB direct boot and
286/512 KiB, including all seven ISA NIC profiles, ten-minute idle recovery,
one bounded reconnect, and native write/execute/read on the three main paths.
The 286 native OCR omission and 32 KiB numeric-format mismatch have separate
timed visual reviews; their automatic misses remain intact. The first 16 KiB
attempt repeated native actions and is excluded. One unchanged full repeat
passes automatically with exactly one write, execute and read, the correct
AX/bytes, and a returned prompt. No failure is relabeled as a pass.

`build/optimization-campaign/OPT-028/integration/final-audit.json` binds the
accepted image, source, captures, reviews and documentation. All ten attempted
live cases are retained, all VMs are closed, and overlap never exceeded three.
All 42,368 prior evidence files and unrelated local changes are preserved.
Fifteen directly affected product/target docs now describe the current issuer
and layout. This is functional emulator acceptance, with no physical entropy
credit or new whole-dialogue latency claim.

The maintainer requested this repair and successful verification in this same
chat before considering new work in a fresh chat. That verification is now
complete. This checkpoint was committed and pushed as `3410dd7`,
`fix: restore provider trust and validate HTTP/2 fast path`, on
`codex/build-13-tls13-rearchitecture-spike`. Its predecessor `b5402f6` remains
the audit's recorded pre-commit HEAD. Overall rocks turned was **48% (rough
38–58%)** at that product checkpoint; OPT-029's later measurement is above.

## Previous committed checkpoint: OPT-026 response-credit batching

OPT-026 was validated against the committed `29bca48` baseline. Its frozen image
is retained alongside the now-accepted local OPT-027/028 image described above.
The controlled fragmented 4 KiB response uses 12.42% fewer instruction hooks,
40.88% fewer sector reads and half as many outgoing records. The unsplit case
adds 99 hooks (0.0013%) with unchanged reads and records. Only the response-owner
sector changes; there is no RAM, stack or FAT growth. These are exact-code
synthetic measurements, not a live dialogue-latency gain.

Build/inspect/BASIC, nineteen HTTP/2 gates, thirteen standalone guards and the
strengthened fourteen-case credit gate pass. Nine reviewed original-speed live
cases complete 27 prompted turns across all three CPU/RAM paths and seven ISA
NICs, with reuse, ten minutes idle, bounded reconnect and fresh native-tool
coverage on the three main paths. Separate reviews retain the 16 KiB native OCR
omission and 32 KiB numeric-format mismatch; neither automatic miss is hidden.
All VMs are closed, overlap never exceeded three, and protected inputs and prior
evidence match. `build/optimization-campaign/OPT-026/integration/final-audit.json`
binds the pre-commit validation checkpoint. The maintainer approved committing
and pushing this implementation and its documentation as
`perf: batch HTTP/2 response receive credit` on the current work branch.
That checkpoint's runtime is
`707f614c955194abc486d31882ab978abbb2236f8facd9450bafe4a3d9ebd54f`.
Overall rocks turned remains **48% (rough 38–58%)**.

The maintainer stopped wider optimization work until the original 4.77 MHz
8088 / exactly 16 KiB floor was reliable. OPT-017 and OPT-020 now satisfy the
functional emulator repair gate on the shipping-source implementation. The
8088/16 KiB ROM BASIC, 8088/32 KiB direct-boot and 286/512 KiB paths complete
four dependent replies, ten minutes idle, one bounded reconnect and native
write/execute/read with the correct result. All seven original-speed ISA NIC
profiles pass first-response/reuse/reconnect checks, including 3c503/MDA and
two separate 3c501 runs.

The committed reliability runtime is
`e3e0b888fa41e2ea72db3854e54da6a28226752f84c6c0a5a25da94e0815574f`.
`OPT-020/final-audit.json` binds all ten reviewed runs and 29 prompted turns to
that runtime, the canonical images, exact owned captures and unchanged
read-only/protected inputs. The build, 18 HTTP/2 composition gates, standalone
TLS guards, RAM/erasure, ENV/cancel, failure menus and serialized 286 components
pass. Earlier failed and partial experiments below remain historical evidence.

This is functional acceptance with explicit limits: the 32 KiB model spelled
out the correct native result instead of following the numeric-format request;
the automatic result is preserved and independently reviewed completion is
recorded. At 16 KiB, text replies took about 4–13 minutes and the post-idle
native sequence about 32 minutes. Physical entropy validation and broader
provider-edge characterization remain separate security work. This is not an
unconditional secure-floor or release claim.

The reliability investigation is 100% complete for this gate; the wider
campaign's rocks-turned estimate is approximately 44%. The validated
checkpoint was committed as `38b2f40` and pushed to
`codex/build-13-tls13-rearchitecture-spike` with the maintainer's approval.
The subsequently requested OPT-016 source cleanup is now validated locally.
Its runtime is
`2e5d631fa81bb575343fb52782195672e0fc3e4d797a905c9142b329cf3e65b1`;
`OPT-016/integration/final-audit.json` accepts nine cases and 27 prompted turns
across all three CPU/RAM paths and seven ISA NIC profiles. The 32 KiB
numeric-format caveat remains explicitly recorded. The build and current
offline gates pass; all VMs used for this validation are closed.

The OPT-016 cleanup and its campaign checkpoint were committed as `831170c`
and pushed to the current work branch with the maintainer's approval. Later
implementation checkpoints still require their own commit and push approval. The maintainer requested a fresh
context and continuation with OPT-022 after this cleanup. The selected FO
rotation helper is now a validated local working improvement on this same
checkout. Its runtime is
`866fba3b4cdf77f6fce9830791f409cfb78e6ee6f7e768bea038a41a328a6b0a`.
Original-speed target A/B measures 415 -> 334 BIOS ticks for the complete FO
worker: 22.7940 -> 18.3451 s, 19.52% less elapsed time. The worker is 2,915 B
inside the same six sectors, with unchanged 26-B stack, RAM layout, FAT size
and phase-read geometry. Shipping build, inspection, BASIC helper generation,
18 HTTP/2 and 13 standalone TLS gates pass. Eight serialized 286 payloads
remain byte-identical to their accepted timing baseline.

`OPT-022/integration/final-audit.json` accepts nine reviewed cases and 24 text
replies across all three CPU/RAM paths and seven original-speed ISA NICs,
with reuse, a ten-minute idle window and one bounded reconnect per case.
Native/ENV acceptance is retained separately from OPT-016 by unchanged bytes.
The initial 3c501 early-peer-close failure and WD8003EB UI timeout remain
unaccepted evidence; unchanged repeats pass. The WD8003EB repeat used a
1,800-second UI observer budget and actually completed its second turn in
1,011.68 s; its earlier 1,200-second timeout is not relabeled as success.
Earlier interrupted/invalid observations are retained too. Their underlying
causes remain unestablished. All VMs are closed and protected inputs match.
This is functional emulator acceptance and FO computation timing, with zero
physical entropy credit and no whole-proof speed claim. OPT-022 finished
uncommitted, as originally requested. The separate OPT-016 checkpoint changed
no protected source or runtime bytes.
Future concurrent tests must keep at most three VMs open and close each VM as
soon as its test finishes. Historical entries retaining VMs do not override
that request.

OPT-023 then attributed the composed 8088 proof and measured regeneration on
this exact baseline. OPT-024 is now a second validated local improvement:
full runtime-root KeyGen takes 417 -> 332 BIOS ticks, 22.903892 -> 18.235233 s,
**20.38% less worker computation time**. Code grows 84 B inside the same seven
sectors; stack, mutable RAM, phase reads and FAT size are unchanged. Only the
KeyGen slot and its conditioner's relocated references change. The shipping
runtime is
`3790f719c938f48f4e2e5c5070e413a90a64a52e841d51dbe72cee6b4fa2a74a`.
Build/inspect/BASIC, 18 HTTP/2 and 13 standalone TLS gates pass, and eight 286
payloads remain byte-identical. `OPT-024/integration/final-audit.json` accepts
nine cases / 24 text replies with reuse and bounded post-idle reconnect across
all three CPU/RAM paths and seven ISA NICs. Native/ENV acceptance is retained
by unchanged bytes. The original NE1000 1,200-second post-idle observer timeout
remains failed evidence; one unchanged repeat passes in 948.83 s under the same
limit. Its cause remains unestablished. All VMs are closed, overlap never
exceeded three, and prior source/config/evidence is preserved. This is worker
timing and functional emulator acceptance, with no whole-route latency or
physical entropy claim. Overall rocks turned is **46% (rough 36–56%)**.
OPT-022 and OPT-024 were uncommitted at validation. With the maintainer's
approval, the combined rotation checkpoint was committed and pushed as
`29bca48` on the current work branch. It includes both verified helpers, the
required Makefile prerequisite and this ledger. Existing VM cfg/NVR,
screenshots, captures and ignored evidence stayed outside the commit. Later
implementation checkpoints still require their own commit and push approval.

This file is the durable controller for an open-ended Seed optimization
campaign. It exists so a maintainer can start or resume the campaign with one
short instruction instead of reconstructing its constraints, measurements, and
prior decisions in every model context.

The product baseline is commit `e34f3c4`. A later documentation-only commit may
add or update this controller without changing that product baseline.

This is a wishlist, not a prescribed sequence of three large work packages.
The campaign model owns decomposition: it should turn the wishes into small,
testable spikes and choose their order from evidence and dependencies. Spikes
normally run sequentially in the campaign task. When a genuinely fresh context
would improve a substantial spike, the model must request one from the
maintainer with an exact handoff prompt. Commit and push remain explicit
maintainer gates.

## How to start or resume

Initial instruction:

> Read `docs/optimization-campaign.md` completely and run the optimization
> campaign autonomously. Begin with the next campaign action, not a summary of
> the file.

The same instruction works in a fresh context. In an existing campaign context,
this shorter instruction is sufficient:

> Continue the optimization campaign.

At the start of every context, the model must read this file, `AGENTS.md`, and
the current state recorded below. It must then inspect the actual branch,
worktree, HEAD, image, and relevant source before acting. The file is a routing
brief, not a substitute for current evidence.

## Automation boundary

The model should continue automatically through ordinary investigation,
experiments, implementation, validation, rejected hypotheses, and selection of
the next spike. It should not stop merely to explain what it plans to inspect or
to ask which wishlist item comes next.

It must pause when:

- `AGENTS.md` requires explicit approval before a commit;
- a push has not been explicitly requested;
- representative physical hardware or another unavailable external resource is
  essential;
- a substantial spike genuinely needs a fresh top-level context; or
- a change would alter a hard invariant below; or
- two materially different product directions require a maintainer decision.

When a spike produces no worthwhile code change, record the negative result and
move to the next spike automatically. When it produces a validated working
checkpoint, give a concise before/after report and proposed commit message, then
wait for approval. After the maintainer commits or says `continue`, select the
next action from this file without requiring the campaign context to be
re-explained.

Never commit or push as part of an automatic handoff between spikes.

The maintainer does not want documentation-only campaign commits. Carry
measurement results into the next justified product implementation and its
validation checkpoint; do not pause to propose a commit containing only the
ledger or private experiment results.

## Context and spike protocol

The campaign task is the controller and the default execution context. A spike
is a logical unit of work, not automatically a new chat. Run ordinary and
closely related spikes sequentially in the campaign task; normal context
compaction is not by itself a reason to stop.

The model must not assume it can jump into another chat. For deep algorithmic
work, an independent security argument, or a spike likely to consume a large
fresh context, it should first record the spike in the ledger and then ask the
maintainer for a new context using exactly this compact form:

```text
Fresh context requested for spike <id>: <one-line reason>.
Start it with: Read AGENTS.md and docs/optimization-campaign.md, then execute
spike <id> from the ledger. Do not commit or push.
```

That request is a handoff, not a claim that the new context already exists. The
maintainer creates the context on the same checkout/working tree and sends the
supplied instruction. A separate worktree is safe only when the campaign record
and spike entry have already been committed and the handoff names that commit;
otherwise it will not see uncommitted state. The new context reads the shared
ledger, performs the spike, and records its result. The campaign controller
resumes only after that result is available or the maintainer tells it to
proceed elsewhere.

Before starting a spike, append a compact entry to the spike ledger containing:

```text
spike id
wishlist item(s)
one falsifiable question
baseline metric or behavior
allowed source surface
required evidence
exit condition
status and owning context, if separate
```

A spike should test one coherent hypothesis. Do not create one context per file,
primitive, or trivial edit. Do not run code-editing spikes concurrently in the
same worktree. Parallel read-only research is safe only when its ownership is
clear and it cannot race generated artifacts or emulator state.

The controller must inspect and validate returned work rather than accepting a
subtask's conclusion on trust. Detailed generated traces, reports, and temporary
binaries belong under `build/optimization-campaign/`. Durable conclusions and
the minimum information needed by the next context belong in this file or in
the existing authoritative product document.

## Hard invariants

Every proposal and implementation must retain all of these unless the
maintainer explicitly changes scope:

- one self-selecting `SEED.SYS` for the IBM-compatible target;
- the functional 4.77 MHz 8088 / 16 KiB ROM BASIC floor;
- the conforming 6 MHz 286 / 512 KiB `X25519MLKEM768` floor;
- OpenAI at `api.openai.com` as the only current provider route;
- TLS 1.3 only, with no TLS 1.2 fallback or downgrade;
- the documented distinction between the bounded 8088 credential-release
  boundary and the conforming 286 route;
- target-local private work and operation from a write-protected floppy;
- no helper machine, persisted private key, writable crypto scratch, mutable
  leaf file, trust-on-first-use, or unauthenticated time source;
- conventional system RAM as the only TLS memory; video RAM remains display
  state and adapter RAM remains device state;
- the existing status-last authority transitions, full FO checks, strict
  Finished checks, zeroization, and bounded reconnect/replay policy;
- the documented root configuration and prompt paths, current ENV contract, and
  target-local native memory tools;
- external independently selectable NIC drivers, with inactive drivers using
  no resident RAM;
- non-fatal station-address PROM reads and established no-card/no-driver
  recovery behavior;
- the 8086 instruction lock, real mode, current text mode, BIOS text output,
  handoff ABI, cursor behavior, and UI rules; and
- no general OS-style infrastructure or unrequested 64-bit/no-BIOS rewrite.

An apparent speedup does not count if it moves work past an authority boundary,
removes a rejection check, makes a provisional value authoritative, consumes
uncredited emulator entropy, borrows device memory, assumes writable media, or
special-cases one NIC at the expense of another.

## Current measured baseline

The block below records campaign-entry measurements at `e34f3c4`. Later
accepted changes and qualifications appear in the wishlist state and spike
ledger. Use current source and regenerated artifacts before attributing a new
improvement; OPT-005 in particular qualifies the short-turn reuse baseline.

```text
8088 floor                 4.77 MHz, exactly 16 KiB, ROM BASIC, read-only
8088 fresh worst case      13.7898 s ServerHello -> client Finished
8088 cold                  404.3 s harnessed power-on -> DPI
8088 Seed runtime          345.2 s runtime boundary -> DPI
8088 first offline proof   154.6 s
8088 resumed proof/commit   69.4 s
8088 reused short turn      64.3 s submit -> DPI
  target response work      53.3 s
8088 arena/context          96 B / 96 B

286 floor                  6 MHz, 512 KiB, direct boot, read-only
286 strict live intervals  8.8880 / 8.6428 / 8.9518 / 8.6425 s
286 normalized cold        186.7 s power-on -> DPI

SEED.SYS                   150,016 B / 293 sectors
auxiliary files            15 sectors
FAT use                    308 / 309 data sectors
usable runtime growth      0 sectors after the required free-cluster guard
resident nucleus           4 sectors / 2,048 B
active NIC driver          fourth resident sector / 512 B
K executable               5,310 B, rounds to 11 sectors in a 15-sector slot
```

The architecture timing monitor is authoritative for phase definitions. Live
emulator timing is not physical entropy evidence and the observed provider
close is not an SLA.

## Required evidence for every spike

Record:

```text
current cost             cycles/ticks, seconds, bytes, sectors, reads, or behavior
measured hot path        exact functions, phases, and source files
hypothesis and mechanism
expected benefit         derived estimate or target
actual result            same baseline and measurement method
RAM/floppy tradeoff
security-boundary effect
compatibility effect
validation performed
disposition              accepted, rejected, superseded, blocked, or follow-up
```

Prefer target-derived measurements, instruction counts, emitted binary sizes,
and exact-floor live traces. A modern-host microbenchmark is not evidence of an
8088 or 286 improvement unless its target instruction model is validated.
Measure the complete affected route: a primitive-level win that adds phase
loads, FAT sectors, reconnect latency, or another hot-path cost may be a net
loss.

## Wishlist

The numbering preserves the original discussion. Item 7, the isolated 286
provider-edge retry investigation, is intentionally outside this campaign. The
controller may reorder the included wishes, split them into multiple spikes, or
combine tightly coupled hypotheses. It must record why.

### 1. Increase the 8088 handshake margin

Reduce the seven-NIC worst case from 13.7898 seconds to below 12 seconds;
10–11 seconds is the stretch target. Profile every operation from ServerHello
through client Finished, especially ML-KEM candidate processing, transcript
SHA-256, ChaCha20-Poly1305, record parsing, receive pacing, copies, phase
transitions, and driver interactions. Preserve the credential-free provisional
boundary and every later proof.

### 2. Optimize the 8088 normal dialogue loop

Reduce the 64.3-second reused short turn, initially targeting less than 35
seconds. Approximately 53.3 seconds is target response authentication, SSE
scanning, rendering, and prompt restoration while provider wait and wire arrival
are under two seconds. Investigate a single-pass authenticated SSE/JSON path,
fewer copies, faster record opening, phase retention, contiguous loading,
overlap of work, and safe BIOS text batching. Preserve family-specific
ACK/render pacing and exact response semantics.

### 3. Reduce 8088 offline proof time

Reduce the approximately 154.6-second first full-FO/exact-leaf/CV span and the
69.4-second resumed proof/commit span. Audit ML-KEM re-encryption, NTT,
polynomial comparison, SHAKE/Keccak, P-256 verification, immutable public-data
precomputation, repeated derivations, table representations, and phase reloads.
These spans are outside provider handshake windows, but secret and
connection-dependent lifetime independence remains mandatory.

### 4. Recover floppy capacity

Recover at least 10 FAT sectors if possible and identify a credible path toward
20. Search for cross-phase routine and immutable-table duplication, safe
cold-phase compression, compact constants, removable padding, and file-layout
waste. Preserve documented configuration/prompt paths and independently
selectable drivers. A contract-changing asset container is a proposal requiring
maintainer approval, not an automatic implementation. Distinguish K-slot
padding from actual FAT capacity: consuming its 2,370 internal padding bytes
does not itself free sectors after the fixed slot.

### 5. Recover 16 KiB arena/context or executable space

Seek at least 256 additional safe persistent bytes, with 512 as the stretch
target, and separately identify executable-window gains. Perform byte-level
lifetime analysis of TLS state, reconnect scratch, buffers, status fields,
stack high-water, active-driver representation, and cold-phase windows. The
fourth resident sector contains the selected NIC driver; it is not unused
padding. Recovered memory must survive bounded reconnect and complete
success/abort zeroization.

### 6. Reduce interactive floppy activity

Inventory successful reads and seeks for cold boot, first dialogue, reused
dialogue, tool continuation, reconnect, and failure. Add no entropy-only reads.
Reduce or regularize activity after the DPI appears through phase retention,
safe prefetch, contiguous placement, fewer reloads, or work moved into an
already-required noninteractive cold phase. Prioritize interactive behavior over
offline load time.

### 8. Seek fully conforming hybrid TLS at the 8088 floor

Determine whether genuine server-dependent X25519 can fit with ML-KEM-768 and
the rest of client Finished inside the provider window on a 4.77 MHz 8088. The
prior variable-base X25519 measurement is about 45.75 seconds by itself;
precomputation depending on the unknown server share does not count.

Use isolated PoCs first. Explore 8088 field representation, multiplication and
reduction, inversion, ladder scheduling, register allocation, generated
assembly, and joint critical-path optimization. Also inspect genuinely
standards-conforming provider-supported schedules. Do not relabel fixed-share,
KEM-only, or nonconforming bootstrap behavior as conforming hybrid TLS.

A valid disposition is either a reproducible target PoC with a credible
complete sub-15-second schedule, or a bounded infeasibility result quantifying
the missing speedup/provider capability.

### 9. Improve 8088 identity freshness and rotation

Investigate whether the dated exact-leaf object can gain an issuer-authorized
rotation path and meaningful freshness without trusted RTC hardware, a helper,
writable state, TOFU, unauthenticated time, or allowing an expired compromised
leaf to assert its own time. Model the trust graph explicitly. Deliver a sound
self-contained construction or the precise impossibility and smallest
additional assumption that resolves it, including byte, cycle, RAM, and
operational costs.

### 10. Perform a whole-system Pareto audit

This is both a wishlist item and a periodic reconciliation tool. Run it after
meaningful accepted changes or when local spikes stop producing wins. Search for
duplication and simplification across primitives, phase boundaries, file
geometry, buffer ownership, dispatch, and the driver ABI. Check that a local win
did not worsen another dimension.

Maintain a Pareto table covering:

```text
8088 fresh-handshake worst case and margin
8088 cold and reused-turn time
286 cold time and handshake margin
resident and active-driver bytes
largest executable window and phase
16 KiB arena/context bytes
SEED.SYS and auxiliary sectors, free FAT clusters
interactive and cold floppy reads
security assumptions and assurance
NIC/display/reconnect compatibility
```

Rank remaining work by expected benefit, confidence, engineering cost, and
regression radius. Explicitly identify attractive ideas that should not be
pursued.

## Wishlist state

Use `backlog`, `active`, `partially solved`, `complete`, `blocked`, or `rejected`.
“Complete” means the wish has no remaining worthwhile in-scope opportunity, not
merely that one spike ran.

| Wish | State | Best current result | Active/next spike |
| --- | --- | --- | --- |
| 1. 8088 handshake margin | partially solved | seven-NIC matrix worst 11.2196 s; matched 3c503 13.7220 -> 11.2317 s; under-12 target observed | OPT-002 committed as `de9cf53` |
| 2. 8088 dialogue loop | partially solved | OPT-034 retains the measured 373/376-tick response components; OPT-039 reaches 367/370 ticks, a further 1.61% / 1.60% saving | OPT-041 integrates validated-reset retirement: 512 -> 1 BIOS wait, 511 ticks / 28.066880 s saved in that failed-receive component; full live acceptance passes, with no whole-dialogue claim |
| 3. 8088 offline proof | partially solved | OPT-022 FO: 415 -> 334 BIOS ticks; OPT-024 KeyGen: 417 -> 332 ticks; OPT-043/044 auth: 965 -> 864 -> 844 ticks; OPT-045/046 KeyGen: 332 -> 321 and full FO: 334 -> 323 ticks; OPT-047/048 KeyGen: 321 -> 291 and full FO: 323 -> 295 ticks | OPT-048 integrates the carry-chain rotations, saving ten bytes per worker; OPT-050 adds the validated bounded FO load, saving 0.988657–1.043583 s per isolated load with unchanged worker times, RAM and sectors; no whole-route gain is claimed |
| 4. Floppy capacity | backlog | 308/309 FAT sectors remain allocated; K uses 4,064 bytes but retains eight loaded sectors inside its fixed fifteen-sector file slot | OPT-032 recovers executable headroom only; no FAT-sector saving |
| 5. 16 KiB memory/executable space | partially solved | OPT-032 recovers 77 K executable bytes, 4,096 -> 4,019; user arena/context remains 96/96 B and RAM/stack/load bounds are unchanged | The selected ROL7 and four-round multiplication changes leave 32 executable bytes in K; OPT-044 leaves 80 executable bytes free in the auth worker within its unchanged 13-sector slot; the larger ROL12 unroll remains unselected |
| 6. Interactive floppy activity | partially solved | OPT-027 controlled responses reach 34 reads from 146 unsplit / 162 fragmented; OPT-050 reduces each existing six-sector FO load from six BIOS requests to one and 23–24 to 5 ticks | OPT-049/050 measure and integrate the bounded FO loader, saving 0.988657–1.043583 s per isolated load with unchanged RAM/FAT and sector count; restoration and complete reconnect latency remain open |
| 8. Conforming hybrid TLS on 8088 | backlog | ~45.75 s X25519 blocker | — |
| 9. 8088 freshness/rotation | backlog | image refresh restores the exact leaf and bounded WE1/YE2 compatibility; general 8088 on-target freshness/rotation remains open | OPT-003 operational evidence and OPT-031 dual-issuer repair |
| 10. Whole-system Pareto audit | partially solved | OPT-009/010 receiver/overlay bounds and OPT-011/012 codec work reconciled with OPT-013 cache reconstruction: 509 named preserved bytes, 414-B component, 8-B stack; existing loader schedule still exceeds 16 KiB | OPT-013 audit complete; broader audit remains open |

## Progress reporting

The maintainer requests an overall completion estimate whenever the campaign
pauses or hands work back. Completion means **investigation coverage: rocks
turned**, including supported negative findings and bounded infeasibility.
It does not require every wish to be implementable or delivered in the product.
A failed construction closes only the question actually tested; it does not
automatically close its entire wish.

After this clarification, the estimate is rebased to approximately **35%
explored**, with a rough **25–45% range**. This replaces the former 20% estimate
that mixed exploration with implementation and validation; historical spike
estimates remain as recorded. Handshake and dialogue/record behavior have been
examined deeply, with partial memory/floppy/I/O accounting. Offline-proof
optimization, conforming 8088 TLS and freshness/rotation remain mostly
unexplored. Count resolved avenues and remaining worthwhile questions across
the campaign, not the number of spikes or successful implementations. Explain
material revisions as the remaining search space becomes clearer.

After the accepted reliability repair and OPT-016/021 measurements, the current
estimate was approximately **42% explored**, with a rough **32–52% range**.
This increase reflects the completed prefetch question and the first concrete
offline-proof attribution; it does not count an unimplemented rotation gain.

After OPT-022's equivalence, rejection, composition and original-speed timing
results, the current estimate is approximately **44% explored**, with a rough
**34–54% range**. The narrow public-count rotation avenue now has a measured
working improvement; its final nine-case live integration matrix is complete.
This counts investigation coverage, not completed product or whole-proof work.

After OPT-023's composed fresh/resumed proof attribution and original-speed
regeneration timing, the estimate is approximately **46% explored**, with a
rough **36–56% range**. The newly measured regeneration and phase-load costs
close an attribution gap; no unimplemented KeyGen speedup is counted.

After OPT-024's full equivalence, timing, composition and live regression, the
estimate remains **46% explored (rough 36–56%)**. This is a validated application
of the already identified rotation avenue, not a reason to count the wider
proof or dialogue questions as closed. The retained NE1000 observer timeout
also limits any broader reliability or latency inference.

After OPT-025's exact-flow dialogue attribution and emitted-code profiling,
the estimate is **48% explored (rough 38–58%)**. This closes a current-cost
attribution gap and identifies a bounded fragmentation question; it does not
count OPT-026's candidate as an accepted improvement.

After OPT-026's complete-route comparison, tradeoff check and live regression,
the estimate remains **48% explored (rough 38–58%)**. It validates the identified
fragmentation avenue; ordinary record processing, whole-dialogue latency and
the wider proof, memory and security questions remain open.

After OPT-027's selected DATA shortcut and OPT-028's issuer repair and full live
verification, the estimate remains **48% explored (rough 38–58%)**. These close
the selected implementation and compatibility checks, without closing general
rotation, physical entropy or the remaining optimization search space.

After OPT-029's matched original-speed response-component timings, the estimate
is **50% explored (rough 40–60%)**. This closes the retained fixed-work
multiplication timing question and establishes its complete affected-response
cost on the current path. It does not count the unintegrated candidate as a
product win or close the wider dialogue, code-space, proof or security wishes.

After OPT-033's current ChaCha attribution, equivalence and matched original-
speed comparisons, the estimate is **52% explored (rough 42–62%)**. This closes
the bounded application-rotation question and measures its marginal time/space
tradeoff. OPT-034 validates the selected product implementation without
counting that investigation again. Wider dialogue, memory, offline-proof,
freshness and conforming-8088 questions remain open.

After OPT-035's bounded attribution and OPT-036's validated load-failure and
Retry repairs, the estimate remains **52% explored (rough 42–62%)**. These
resolve the reproduced reliability defects without closing the wider native-
repeat question or counting another optimization gain.

After OPT-037's current-image dialogue attribution, the estimate remains
**52% explored (rough 42–62%)**. Refreshing this already explored cost surface
and separating compaction-shaped traffic from record cycles does not count
the same avenue twice. OPT-038 subsequently measures the further loop-width
tradeoff within the existing fixed-work multiplication avenue; the estimate
remains 52%, without counting the unintegrated candidate as a product gain.

OPT-039 integrates and validates that selected helper in the canonical product.
The estimate remains **52% explored (rough 42–62%)**: implementation acceptance
does not count the measured multiplication avenue a second time.

OPT-040/041 attribute and remove the validated-reset wait within the already
explored dialogue path. The estimate remains **52% explored (rough 42–62%)**;
implementation acceptance does not count the same avenue again.

After OPT-042's original-speed authentication/table timing and auth-specific
reachability/space audit, the estimate is **54% explored (rough 44–64%)**. This
closes the newly bounded immutable-public-table cost and feasibility question.
The refreshed instruction profile is not counted twice. Net candidate timing
and implementation were still open at that measurement checkpoint.

OPT-043 integrated the tables and validated their complete-worker saving,
fixed space/RAM/read contracts and full live matrix. The estimate remained
**54% explored (rough 44–64%)**.

OPT-044 measures and implements the auth-only squaring tradeoff, including
slower alternatives and the interface-size repair. The estimate is now
**55% explored (rough 45–65%)**. Full acceptance validates that result without
counting it again. Wider proof/loading/memory/security questions remain open;
OPT-045 subsequently closes the bounded theta-D mixing time/space question
with matched complete-worker gains and finer current-code attribution. The
estimate is **56% explored (rough 46–66%)**. OPT-046 integrates and fully
validates that candidate without counting the same avenue again. OPT-047's
bounded carry-chain/byte-eight rotation comparison advances the estimate to
**57% explored (rough 47–67%)**. Product integration does not count this avenue
again. Wider Keccak, memory, freshness and conforming-8088 questions remain open.

OPT-049 closes the bounded phase-I/O and implementation-feasibility questions,
advancing investigation coverage to **58% (rough 48–68%)**. OPT-050 integrates
and fully validates the selected six-sector FO loader without counting the
same avenue twice. Restoration time, wider loading opportunities and the
remaining proof, memory, freshness and conforming-8088 questions remain open.

## Selection policy

The model chooses the next spike. Prefer, in order:

1. release/security reliability and handshake margin;
2. measured interactive user benefit;
3. blockers to future code growth or product capability;
4. high-confidence changes with narrow regression radius;
5. measurements that cheaply eliminate broad but weak hypotheses; and
6. moonshots whose value justifies a dedicated fresh context.

Dependencies override this order. Do not repeatedly choose the easiest byte
savings while a critical reliability question remains unmeasured. Conversely,
do not let the conforming-8088 moonshot consume the entire campaign while
practical improvements remain.

## Validation and checkpoint rule

Every accepted implementation must pass `make`, produce a fresh `SEED.SYS`, and
pass `make inspect`. Run the exact component, hostile-input, composition,
layout, RAM-lifetime, zeroization, and wire gates for what changed. Timing,
phase loading, packet, or TLS application changes require exact-floor live
evidence and the affected original-speed NIC profiles. Preserve read-only
operation, no-card/no-driver recovery, CGA/MDA behavior, and unchanged video and
adapter RAM outside normal device use.

Before requesting a commit, remove diagnostic scaffolding and report:

- spike disposition and affected wishlist state;
- exact before/after measurements;
- files changed;
- validation commands and results;
- regressions and open risks; and
- one proposed commit message.

Wait for explicit approval. A push requires a separate explicit request or an
approval that clearly includes it.

## Spike ledger

Append entries below. Keep them concise but sufficient for a fresh context to
resume without conversation history. Large evidence stays under
`build/optimization-campaign/`.

### OPT-001 — Attribute the 8088 handshake deadline cost

- Wishes: 1; supporting measurements for 2 and 10. Chosen first because the
  3c503 fresh handshake has the smallest measured margin.
- Question: does target instruction profiling identify at least 1.79 seconds
  of plausibly removable computation/stream-handling cost in the existing
  ServerHello-to-Finished route, without changing its security schedule?
- Baseline: product `e34f3c4`; seven-NIC worst fresh interval 13.7898 s;
  `SEED.SYS` 150,016 B. Rebuild and inspect before attributing any change.
- Allowed surface: campaign ledger and isolated measurement tools/artifacts
  under `build/optimization-campaign/OPT-001/`; product sources read-only.
- Required evidence: regenerated image identity/layout, current candidate and
  symmetric hot paths, target instruction/cycle attribution with its modeling
  limits, and a read-only 4.77 MHz / 16 KiB 3c503 live baseline if available.
- Exit: rank one narrow follow-up by measured benefit and regression radius,
  or record why the 1.79-second opportunity is unsupported. No product claims
  from a primitive model alone.
- Status: measurement completed in the campaign context. Initial checkout has pre-existing
  modified 286 cfg/NVR and untracked 3c501 screenshots and `wire.pcap`; preserve
  those. The campaign controller itself was untracked at entry.
- Result/disposition: **follow-up to OPT-002**. `make -B`, `make inspect`, and
  `make basic-bootstrap` pass. Regenerated runtime and image are byte-identical
  to entry (`SEED.SYS` SHA-256 `c97d3961fca9ac214992d77f335f8f9e87a3deb7a69dd8e6e07099a9f7b2d01c`),
  retaining 293 runtime sectors, 308/309 FAT use, and the 96 B / 96 B floor.
  The current read-only 3c503 pcap measures a 13.857140 s fresh interval.
  Its frozen-image dialogue capture exposed the OPT-003 prerequisite below;
  resume performance A/B from the repaired, authenticated baseline.
- Hot path: exact packed acquisition symmetric image, 6,128 B, executes
  2,577,729 instructions for the deterministic 1,925-byte flight and handshake
  schedule through client Finished. `poly1305_mul_acc_r` accounts for 823,732;
  `chacha_quarter_round` for 424,320. The exact 2,189-byte live ML-KEM candidate
  executes 360,052. Isolated profiling is reproducible with
  `python3 build/optimization-campaign/OPT-001/profile.py`.
- Mechanism tested in isolation: replace the 17-by-16 byte schoolbook product
  with nine-by-eight word rows, explicitly zero-extending the last accumulator
  byte. The product, reduction path, plaintext, and Finished remain exact.
  The prototype removes 694,068 symmetric-path instructions (26.9%), retains
  the 6,128-byte aligned image, and needs four additional peak stack bytes.
  The existing cycle model predicts 2.71 s saved but has byte-MUL, REP,
  CL-shift, and prefetch limitations; this is a ranking estimate, **not** an
  elapsed-time result. Target A/B timing must decide acceptance.
- Read-accounting correction: the former `architecture.md` annotation said
  F/R perform no floppy reads, but executed product composition proves 5 candidate +
  11 symmetric-prefix + 3 fresh / 2 resumed protected-controller sectors in
  the deadline terminal, plus its one-sector entry controller. No reads were
  added by this spike. OPT-003 includes the annotation correction.
- RAM/floppy/security/compatibility: product unchanged; no authority transition
  moved. All measurements/prototype sources are under
  `build/optimization-campaign/OPT-001/`. Defer broader ChaCha/SHA changes until
  the measured larger, narrower multiply opportunity is resolved.

### OPT-002 — Use word products in Poly1305

- Wishes: 1 and 2, with whole-route reconciliation for 10.
- Question: can exact wordwise multiplication recover at least 1.79 seconds
  in the 8088 fresh handshake without growing the shipped image, changing
  reduction/rejection behavior, or exhausting the current stack window?
- Baseline: committed OPT-003 (`b25c84a`) with the current authenticated pin;
  exact symmetric fixture 2,577,729 instructions, multiply 823,732 instructions.
  Keep OPT-001's original immutable image as historical evidence.
- Allowed surface: `boot/core/poly1305.inc`, a focused executable arithmetic
  gate and Makefile wiring, necessary existing gate expectations, campaign
  ledger and the documented deadline-read annotation. No phase, driver, trust,
  or record-protocol redesign.
- Required evidence: independent full-width product oracle over edge/carry
  cases, symmetric hostile-input/Finished gates, RAM/stack/zeroization guards,
  fresh build/inspect, exact-floor A/B, seven-NIC reuse/reconnect, 286 serialized
  and live regression, and read-only/recovery/CGA/MDA behavior.
- Exit: a validated working checkpoint if the complete route improves;
  otherwise revert the product edit, retain evidence, and select the next spike.
- Status/disposition: **accepted and committed** as `de9cf53` after explicit
  maintainer approval. Only the multiplier, arithmetic gate, and Makefile are
  committed; campaign and architecture Markdown remain local. No push performed.
  `committed-checkpoint.json` verifies the exact three-file scope, parent, and
  committed source hashes against the validated frozen images. Pre-existing
  286 cfg/NVR and other untracked files remain untouched. No further commit or
  push is approved.

Current implementation and binding:

- The row multiplier lives in preserved BP; DS is copied into ES through AX.
  Nine by eight word rows replace 17 by 16 byte rows. The final accumulator
  byte is explicitly zero-extended. The full carry bound is retained, reduction
  is unchanged, and operands do not spill to the stack.
- Primitive size: 115 -> 111 code bytes. Primitive stack including near return:
  18 -> 18 B; full symmetric peak: 52 -> 52 B. No new persistent storage,
  phase loads, FAT sectors, authority transitions, or trust assumptions.
- The 6,128-byte exact symmetric image has SHA-256
  `50c76c33b186a14fa1f690c4357d5119bbaeb255bf199c2ace93ec46242582dd`.
  It executes 1,881,357 instructions (696,372 fewer, 27.02%); multiply accounts
  for 127,360. These counts are exact for the fixture, not live elapsed time.
- Runtime remains 150,016 B / 293 sectors, SHA-256
  `f3844b03da73c4b76772be45566ced67c0d1cff3dbc3c1c09791118bd814f228`.
  Frozen images and BASIC helper are at OPT-002's root, bound by
  `word-image.json` and `validation-source.json`. All eight DRVs are identical.
  The only resident difference is one linked-call displacement byte (-4), not
  a resident logic change. R/Y request/response phases are byte-identical;
  other linked references move with the smaller multiplier.

Completed exact-revision offline validation:

- The new build-wired integer oracle passes 3,117 operand pairs in both ordinary
  and distinct DS/SS segments (6,234 executions), with full-width products,
  all-register preservation, bounded reads/writes, near-return integrity, and
  identical stack bytes for fixed caller registers across all operands.
  Dropped-carry, high-byte-overread, and operand-dependent stack-residue
  mutations are rejected. See `multiply-register.json` and `mutations-register/`.
- All eleven existing component/hostile-input gates pass: existing-read
  sampler, warm restart, entropy, fresh/resumed HELLO, candidate, full FO,
  exact-leaf authentication, both RAM-only symmetric images, and full symmetric
  hostile-input/Finished checks. See `offline-register.json`.
- Fresh `make`, `make inspect`, and `make basic-bootstrap` pass, including
  composition, lifetime/zeroization, dispatch/config, application bounds,
  reconnect/replay, FAT, and 286 module/controller gates. Logs have the
  `*-register.log` suffix. Sources/images remain unchanged throughout live tests.
- Complete 6 MHz / 512 KiB serialized CPU gate passes: acquisition 147 ticks /
  8.0740 s; final resumption 165 ticks / 9.0627 s. The exact report is
  `286-serialized-register-report.json`. Its resident/NIC/I/O and complete
  offline-authentication exclusions remain; this is not live-product acceptance.

Current-revision live evidence and limits:

- Revised long-prompt 3c503: fresh/resumed/reconnect-fresh/reconnect-resumed
  Finished 11.231663 / 6.827783 / 11.013447 / 6.787113 s; strict four-flow pcap
  and unchanged read-only image hash pass. Greeting and first `FORTYTWO` pass.
  Launch-to-DPI 379.494 s, BASIC-RUN-to-DPI 324.873 s, first reused turn
  46.036 s. Matched baseline: 13.722039 / 7.034048 s, 407.007 / 352.662 /
  57.899 s respectively. Sequential single samples, same long prompt and
  2-second DPI polling; provider payload size varies, so cold/dialogue deltas
  are observations rather than fixed-workload cycle attribution.
- Long-prompt second answer fails: both this candidate and committed `b25c84a`
  answer the displayed ninety/nine question with `FORTYTWO` and reach clean DPI.
  Candidate has four TLS flows; baseline has six after a post-compaction
  connection close. Retain screenshots, pcaps and failure records under
  `matrix/vm-net-3c503/` and `reconnect-baseline/`. This repeated answer predates
  the multiplier change. The actual live compacted note was not captured;
  its causal role is a hypothesis, recorded for OPT-004.
- Exact emitted R/X diagnostic with a synthetic credential and note preserves
  the new question across reconnect while placing the prior note in request
  `instructions` (`note-request-result.json`). It proves input preservation in
  that fixture, not the cause of the live repeated answer.
- TLS matrix uses distinct shorter arithmetic questions from
  `short-prompt-contract.json`: `6*7` and `90+9`, A-Z words only; neither
  expected answer is in its question. Existing keyboard injection lowercases
  A-Z to a-z, so visible answers are `fortytwo` / `ninetynine`. Expected-text
  matching is case-insensitive; direct image inspection remains required.
  Source-checked first-turn storage is 49 B, next preflight 89 B and stored
  prefix before answer 91 B, all within the 96-byte cap; 49 B is below the
  72-byte compaction trigger. Cold greeting text is not stored.
- Every short case uses frozen read-only media, 4.77 MHz / exactly 16 KiB ROM
  BASIC, greeting, immediate first-answer reuse, 500-second idle, distinct second
  answer after one reconnect, strict four-flow pcap, final image inspection,
  and unchanged image hash. A case is accepted only when `verdict.json` passes
  and `visual_inspection_pending` is false. `aggregate-register.py` summarizes
  completed/partial cases without relabeling failures.

| Short case | Fresh / resumed / reconnect fresh / resumed (seconds) | State |
| --- | --- | --- |
| 3c503 | 11.039792 / 6.784898 / 11.011743 / 6.766514 | Pass, inspected |
| NE2000 | 11.022054 / 6.782806 / 11.017779 / 6.786861 | Pass, inspected |
| 3c501 | 10.435306 / 6.196370 / 10.452289 / 6.045011 | Pass, inspected |
| NE1000 | 11.020124 / 6.739979 / 11.076236 / 6.774365 | Pass, inspected |
| Novell NE1000 | 11.019796 / 6.748265 / 11.047854 / 6.809210 | Repeat passes, inspected |
| WD8003E | 11.026969 / 6.843651 / 11.219148 / 6.757537 | Pass, inspected |
| WD8003EB | 11.219607 / 6.786808 / 11.054778 / 6.760608 | Pass, inspected |
| NE2000 / MDA | 11.047932 / 6.810721 / 11.212508 / 6.791210 | Pass, inspected |

- **OPT-005 qualification:** these are passes of the original answer/flow
  topology gates. A later canonical record-cap audit finds one oversized
  server application record on the first short turn in all seven NIC cases
  and MDA (2,915–4,251 wire bytes versus the 2,069-byte ceiling). New diagnostic
  captures and exact shipped-code execution establish the corresponding
  post-text failure path: retain the displayed answer, erase the application
  capability and return to DPI without replay. The forced 500-second idle
  did not distinguish this already-retired session from a healthy idle one.
  Keep the timings and handshake evidence, but do not treat this matrix as
  certification of a reusable session after its first answer. See OPT-005;
  future dialogue gates must check record bounds and immediate follow-up reuse.

- Novell's first attempt had a provider connection close during the first
  reused answer. One fresh/resumed recovery returned correct `fortytwo` and
  clean DPI, directly inspected. Stop there: this cannot meet the planned
  immediate-reuse/four-flow idle-reconnect contract. Preserve it under
  `matrix-short-attempts/novell-ne1k-early-close-1/`; image unchanged, cause
  unestablished. The successful repeat does not erase this observation.
- All thirteen required live cases are complete and visually inspected: seven
  ISA NICs, MDA, 286 live, 32 KiB direct boot, CGA/MDA no-card and no-driver.
  Recovery cases reach readable retry/restart menus with their expected clean-
  failure exit 2. Every read-only image is unchanged. All tests used isolated
  profiles. `aggregate-register.json` contains case timings and verdicts.
  `final-checkpoint.json` binds the proposed three-file checkpoint to the exact
  sources/images, checks an empty index and stopped campaign VMs, preserves
  original user cfg/NVR hashes, and records limits and the proposed message.
- Display limitation: a greeting can contain UTF-8 waving-hand bytes displayed
  as CP437 by the unchanged BIOS byte renderer. Expected ASCII answers remain
  readable; no encoding fix is part of this spike. Emulator timing supplies
  no physical entropy credit or new security-floor claim.

- The 6 MHz / 512 KiB read-only direct-boot 286 live gate passes with both
  answers and clean DPI directly inspected. The dedicated strict 286 analyzer
  passes four flows, independent hybrid shares, acquisition close, reuse and
  one reconnect. Finished intervals: 8.098887 / 8.600794 / 8.149059 /
  8.600072 s. Image hash is unchanged; original user 286 cfg/NVR hashes remain
  untouched. Evidence is `extra-register/286/`; the remaining direct/recovery
  runs also completed in `extra-register-run.log`.

- Read-only 4.77 MHz / 32 KiB direct boot also passes greeting, expected
  first answer, strict two-flow reuse and final DPI, directly inspected.
  Finished intervals are 11.021815 / 6.779109 s. Evidence is
  `extra-register/direct32/`. CGA/MDA no-card and missing-driver recovery
  subsequently passed, with final screens directly inspected.

Superseded evidence, kept for audit:

- OPT-001's initial prototype estimate overstated stack growth as four bytes.
  The first product stack-operand variant measured +2 B (20 B including return)
  and explicitly erased its row temporary. Its exact symmetric instruction
  count was 1,884,813; emitted multiply grew 2 B, within padding.
- That variant passed offline/serialized and matched 3c503 A/B: fresh baseline
  13.722039 -> 11.210950 s, resumed 7.034048 -> 6.778222 s; launch-to-DPI
  407.007 -> 378.485 s, BASIC RUN 352.662 -> 323.623 s, reused turn
  57.899 -> 40.195 s. Its partial NE2000 matrix stopped after the first answer
  during idle (11.217657 / 6.858159 s). Sources, images and reports are in
  `stack-variant/`, partial matrix in `matrix-stack-variant/`.
  These passes do not certify the current register revision. The pre-consolidation
  ledger is retained under OPT-002 for historical detail.

### OPT-003 — Restore a current authenticated exact-leaf baseline

- Wishes: 1 reliability prerequisite; 9 rotation operational evidence.
- Question: does an independently authenticated refresh of the immutable leaf
  asset restore current-provider dialogue, and does a mismatched leaf reach
  the documented fail-closed recovery path?
- Baseline: unchanged `e34f3c4` image reaches client Finished in 13.857140 s,
  then returns to ROM BASIC before DPI. Host TLS chain/hostname validation
  confirms the endpoint now presents a Sep 5–Dec 4 certificate with a different
  public key from the baked Jul 8–Oct 6 fixture; comparison saved under OPT-001.
- Allowed surface: isolated baseline/rejection diagnostics, existing immutable
  leaf fixtures and their derived program assets, narrowly necessary recovery
  corrections if proven, relevant gates, and campaign record. No trust-model,
  writable-state, clock, authority-boundary, or provider changes.
- Required evidence: repeated frozen-image behavior, current leaf verified
  against the existing issuer trust source and hostname/validity, exact-floor
  read-only live proof/DPI, explicit wrong-leaf rejection/recovery, full affected
  offline composition/zeroization and build/inspect gates.
- Exit: one validated maintenance checkpoint before resuming OPT-002; or
  record an actual unavailable resource/product-direction blocker and pause.
- Status/disposition: **accepted and committed** as `b25c84a` after explicit
  maintainer approval. The requested commit contains only the recovery fix,
  leaf assets/notes, and regression gates; campaign and architecture Markdown
  changes remain local and uncommitted. No push performed. OPT-002 resumes.
- Findings: a second unchanged-image run also returned to ROM BASIC. The
  actual rejected-auth continuation clears `1800..35a0`, then calls its helper
  at `3594`, which is already zero. A frozen-image Unicorn reproduction
  catches that execution with a coherent root frame. This is a recovery
  defect, not a stack exhaustion finding: direct stack-write tracing of real
  valid and rejected CV equations reaches `3fa8` (72 bytes below checker SP),
  preserving the return frame. The older component's printed 240-byte stack
  figure comes from comparing randomized guard bytes with an A5 sentinel.
- Validated implementation: restore prompt/capability state after the
  low clear and before erasing the helper. This reorders one call and adds no
  runtime bytes. The new product gate reproduces the old failure and passes
  five rejected/result/status/load cases plus the 32 KiB arena-restoration
  trampoline, complete owned-span retirement, and unchanged resident/driver,
  config, arena, video, and adapter guards.
- Current immutable pin/fixture: SPKI SHA-256
  `94655ad1e178ae4e1a28f7bfc97c0b0e48684f4b6370c639ab988a27d11e028f`,
  valid Sep 5–Dec 4. Captured without credentials/application data; independently
  verified under the existing tracked WE1 issuer, hostname, server purpose,
  capture-time validity, and real CertificateVerify. The host fixture uses
  X25519/ChaCha20-Poly1305/SHA-256 and supplies no target timing or runtime
  assistance. The legacy `AUTH_P256_LIVE_202607_PIN` build selector remains
  stable and selects the current image-dated asset.
- Offline validation: `system_ram_auth_check.py`, `issuer_auth_check.py`, and
  `auth_p256_check.py` pass with the refreshed real CV fixture. Fresh `make`,
  `make inspect`, and `make basic-bootstrap` pass, including exact product
  composition, high-abort tests, dispatch/config, application bounds,
  reconnect/replay, FAT budget, and 286 module/controller gates. Reports and
  logs are under `build/optimization-campaign/OPT-003/`.
- Exact-floor NE2000 live result: read-only ROM BASIC, 4.77 MHz, 16 KiB;
  fresh 13.511007 s and resumed 6.988781 s, followed by authenticated greeting
  and a verified `FORTYTWO` answer on the reused application connection.
  `live_k15_pcap.py --expect reuse` passes. These are current observations,
  not an optimization comparison against OPT-001's different NIC.
- Exact-floor 3c503 live result: the same read-only 4.77 MHz / 16 KiB entry
  passes fresh (13.722967 s), resumed (7.019561 s), authenticated greeting,
  expected `FORTYTWO` answer, and return to DPI on the reused connection.
  `live_k15_pcap.py --expect reuse` passes, and the final screenshot was
  inspected directly. OPT-001's same-profile fresh observation was 13.857140 s;
  this maintenance change does not attribute that variation to optimization.
- Wrong-pin live result: an isolated copy of the repaired image with only the
  previous immutable pin restored reaches the clean retry/restart menu on
  read-only 4.77 MHz / 16 KiB 3c503. It stops after the first rejected full
  identity proof. The pcap contains one fresh ClientHello (1,393 B), Finished
  (58 B), and fixed credential-free HEAD geometry (72 B), totaling 1,523
  outbound TLS bytes, with no later application record or resumed flow.
  The harness submits no DPI text and exits 2 as expected for a failure menu;
  direct screenshot inspection confirms readable recovery rather than ROM
  BASIC. Source/offline authority gates and wire geometry establish blocked
  credential release; the pcap itself is encrypted. Wrong-pin diagnostics
  never modified the source or shipping image.
- Image delta: `SEED.SYS` remains 150,016 B / 293 sectors, SHA-256
  `9c42c111c84c264491f34b9c73f62ac37c67faa1825404055377ca4efc2e23eb`;
  95 changed immutable authentication bytes and 30 reordered return-capsule
  bytes, with every other byte identical to the baseline. The resident core,
  drivers, other 8088 phases, and complete 286 tail are unchanged. No added
  runtime RAM, FAT sectors, or phase loads; use remains 308/309 FAT sectors.
- Source scope: `system_ram_product_controllers.asm`,
  `check_system_ram_product_pack.py`, immutable `auth_p256_pins.inc` and
  `issuer_auth_live_leaf.pem` / `issuer_auth_live_vector.json`, fixture notes
  in `issuer_auth_README.md` / `auth_p256_check.py`, `docs/architecture.md`,
  and this ledger. All diagnostics and faulted images remain under `build/`.
  Pre-existing 286 config/NVR hashes are unchanged; the timing prototype is
  absent from product source. Final image hashes also match after read-only
  live tests. `git diff --check` and Python compilation pass.
- Remaining limits: pin refresh is manual and another rotation can precede
  certificate expiry. Seven-NIC timing optimization/reconnect and new 286
  live measurements remain OPT-002 work; deadline, application, driver, and
  286 phase binaries are unchanged, and existing offline reconnect/replay and
  286 gates pass.
  No physical entropy claim or solved-freshness claim is added.
- Proposed commit: `fix: restore current exact-leaf TLS authentication and recovery`.

### Reconciliation after OPT-001 / OPT-003

This is a maintenance comparison, not an accepted speedup. Historical timing
values remain benchmarks to reproduce when their path is optimized.

| Dimension | Baseline / current evidence | Maintenance effect |
| --- | --- | --- |
| 8088 fresh / margin | OPT-001 3c503 13.857140 s / 1.142860 s; current 3c503 13.722967 s / 1.277033 s and NE2000 13.511007 s / 1.488993 s | Deadline code unchanged; no speedup attributed |
| 8088 cold / reused turn | Historical 404.3 s / 64.3 s; current authenticated NE2000 and 3c503 greetings and reused answers verified | Successful dialogue restored; end-to-end latency not remeasured |
| 286 cold / handshake | Historical 186.7 s; strict intervals 8.6425–8.9518 s | Complete 286 tail byte-identical; offline gates pass; no new live timing claim |
| Resident / active driver | 2,048 B total, including 512 B selected driver | Byte-identical |
| 8088 executable phases | Largest packed phase: authentication 6,592 B / 13 sectors; K 5,310 B / 11 sectors in its 15-sector slot | Same sizes and destinations |
| 16 KiB arena / context | 96 B / 96 B | Unchanged; abort guards and direct-tier arena restoration pass |
| Runtime / auxiliary / FAT | 293 / 15 sectors; 308 of 309 used, one free cluster | Unchanged; no usable sector growth |
| Floppy reads | Deadline inventory 20 fresh / 19 resumed sectors; full cold and interactive inventories still open | No added loads; prior no-read annotation corrected |
| Trust and assurance | Exact dated leaf, full FO/CV/Finished and status-last release; physical sampler characterization still separate | Current authenticated pin, rejected-identity recovery fixed; no new assumption or entropy credit |
| Compatibility | NE2000 and 3c503 successful reuse, 3c503 stale-pin failure menu; resident/driver and other phases identical | Recovery restored; config/arena/video/adapter guards pass; broader timing/NIC regression belongs to OPT-002 |

That earlier ranking selected OPT-002. Its validated result and next action
are recorded in the reconciliation below. Manual pin refresh remains operational
rotation evidence only; no new runtime trust path is authorized.

### Reconciliation after OPT-002 validation

The validated checkpoint was committed as `de9cf53` with explicit maintainer
approval: `perf: use word products for Poly1305`. It contains only `Makefile`,
`targets/ibm_pc_5150/boot/core/poly1305.inc`, and
`tools/crypto-bench/tls13-product/check_poly1305_multiply.py`. Campaign and
architecture Markdown stay local, as requested; nothing was pushed.

| Dimension | Before -> current | Interpretation |
| --- | --- | --- |
| 8088 fresh / margin | Matched 3c503 13.722039 -> 11.231663 s; seven-NIC matrix max 11.219607 s / 3.780393 s margin | 2.490376 s (18.15%) less on matched 3c503; under-12 target observed across all seven NICs. Across all current-revision observations, 11.231663 s is the maximum, including the long-prompt case |
| 8088 cold | Matched launch-to-DPI 407.007 -> 379.494 s; BASIC RUN-to-DPI 352.662 -> 324.873 s | Same boundaries and long prompt, sequential single samples; provider payloads vary |
| 8088 reused turn | Matched long turn 57.899 -> 46.036 s; current short matrix 37.454–53.443 s | Improvement observed; under-35 goal remains open. Two-second oracle polling and provider/payload variation limit attribution |
| 286 cold / margin | Current raw harness launch-to-DPI 181.123 s; live Finished 8.098887 / 8.600794 / 8.149059 / 8.600072 s, worst margin 6.399206 s; serialized gate 8.0740 / 9.0627 s | Read-only 6 MHz / 512 KiB greeting, reuse and reconnect pass. Raw launch timing is not the historical normalized cold boundary; no matched 286 speedup claim. Serialized exclusions remain explicit |
| Resident / active driver | 2,048 / 512 B -> unchanged; all eight DRVs byte-identical | One resident linked-call displacement changes; no added resident logic or active-driver RAM |
| Executable windows | K 5,310 -> 5,306 B, still 11 sectors in its 15-sector slot; largest packed auth 6,592 B / 13 sectors unchanged | Four code bytes saved; no new usable FAT capacity |
| Stack / persistent RAM | Multiplier 18 -> 18 B, full symmetric 52 -> 52 B; arena/context 96 / 96 B unchanged | No row-operand spill or new persistent scratch |
| Runtime / auxiliary / FAT | 293 / 15 sectors, 308/309 data sectors, one free cluster -> unchanged | No usable sector growth; four extra K padding bytes are not recovered FAT sectors |
| Reads | Deadline inventory 20 fresh / 19 resumed sectors -> unchanged | No load schedule or read changes; broader cold/interactive inventory remains open |
| Trust and assurance | Exact dated leaf / conforming 286 split, full FO/CV/Finished/status-last, conventional RAM and zeroization -> unchanged | All affected hostile/composition/dispatch/bounds/replay gates pass; emulator supplies zero physical entropy credit |
| Compatibility / findings | Seven NICs, CGA/MDA, direct32, 286, no-card/no-driver recovery pass | Retained early-close Novell attempt; repeat passes. Long-prompt repeated answer also exists on baseline, and UTF-8 greeting glyph limitation remains |

Validation commands include fresh `make`, `make inspect`, `make basic-bootstrap`,
the build-wired multiplication oracle, the eleven component commands in
`offline-register.json`, full serialized 286 timing, and the strict live wire
analyzers through `run-matrix-short.py` / `run-extra-register.py`. The final
source/image binding and whitespace/index/user-file checks pass. Detailed
commands, logs, pcaps, screenshots, and raw timings remain under OPT-002.

After the approved commit, OPT-004 investigated the repeated long-prompt answer
and reached the bounded negative disposition below. OPT-005 now attributes the
remaining reused-turn cost; the earlier correctness failures remain open.
Defer broad primitive rewrites and the conforming-8088 moonshot while this
narrower correctness/interactive work is unresolved. Do not remove K/track
padding on byte counts alone; actual deadline I/O geometry still matters.

### OPT-004 — Distinguish memory-note directives from the current question

- Wishes: 2 (response correctness) and 10. Follow-up selected from OPT-002's
  failed long-prompt reuse/reconnect validation. Active baseline is committed
  `de9cf53`, with frozen OPT-002 source/image bindings unchanged.
- Question: does promotion of a compacted note into request instructions make
  a prior one-turn answer directive override a different subsequent question?
- Baseline behavior: on both `b25c84a` and OPT-002's candidate, the first long
  question returns `FORTYTWO`; after a 500-second idle the displayed ninety/nine
  question also returns `FORTYTWO`. Optimized wire topology is four flows;
  baseline took six after a post-compaction connection close. Both reach DPI.
- Allowed initial surface: isolated request/compaction diagnostics, exact
  emitted request fixtures, and the ledger. Preserve current ENV, prompt paths,
  native tools, status-last authority and bounded replay. Do not infer a new
  memory/product contract before the cause is demonstrated.
- Required evidence: capture or reconstruct the actual compacted note and
  emitted next request, separate provider/model behavior from target input
  preservation, compare normal reuse and reconnect, and reproduce any proposed
  correction at the 16 KiB floor with recall and tool/replay regressions.
- Exit: a proven narrow correction with all affected gates, or a bounded
  negative result identifying the remaining cause/assumption. Any genuine
  product-direction choice goes to the maintainer.
- Status/disposition: **bounded negative result; no product change**. Both new
  live captures produce the note `FORTYTWO` and then correctly answer the new
  question with `NINETYNINE`. Earlier failures remain preserved and unexplained;
  neither the note's authority nor a target input/parser fault is established as
  their cause. Do not claim the response bug is fixed. Evidence is under
  `build/optimization-campaign/OPT-004/`; `disposition.json` binds the outcome.
  On recurrence, capture the restored pending prompt as well as the note before
  changing framing. Continue the campaign with OPT-005's latency attribution.

Initial OPT-004 diagnostic evidence:

- Isolated `note-diagnostic-floppy-160k.img` replaces R's unused 16 KiB
  far-context helper with a 74-byte COM1 snapshot shim and one five-byte call
  hook. It captures only the prior compaction flag, note length, used length,
  and used conversation bytes. The product sources/shipping images are unchanged;
  this image is restricted to the 16 KiB diagnostic and supplies no timing claim.
- All 194 valid length/compaction-state shim cases preserve caller registers,
  flags, and exact snapshot bytes. Exact R/X ordinary/reconnect fixtures with
  zero-, 29-, and 48-byte notes emit identical requests with and without the shim.
  See `note-diagnostic.json` and `diagnostic-preservation.json`.
- First live capture is the original-speed read-only 3c503 two-long-question
  case without forced idle (`note-reuse/`). The exact R/X reconstruction helper
  consumes captured note metadata with a synthetic credential; its output omits
  HTTP headers. The long first prompt exceeds the 96-byte context cap, so
  pre-compaction trimming is another cause to distinguish. Live result follows.

- First diagnostic live result: the pre-compaction 96-byte transcript exactly
  matches unchanged R/X/T execution (`first-turn-storage.json`), including loss
  of the initial `U:` marker. Captured compacted note is exactly `FORTYTWO`;
  the next request preserves the ninety/nine question and appends that note to
  instructions, but the live answer is correct `NINETYNINE`, with clean DPI
  directly inspected. This rules out deterministic repetition from that bare
  note alone. Read-only image unchanged; strict four-flow wire gate passes.
- The no-idle attempt nevertheless retired its application channel after the
  compaction exchange and took one fresh/resumed route before the final answer.
  Keep it as an observed recovery, not a two-flow ordinary-reuse control.
  Whether completion detection or another transport condition caused this
  retirement is unestablished. See `note-reuse/observation.json`.
- Exact reconstruction around a modeled no-output compaction failure shows
  note_len changes 0 -> 96 on rebuild but the emitted compaction body/records
  remain identical (`failed-compaction-rebuild.json`); this excludes that
  metadata change alone as the source of a changed request in this case.
- Next: repeat the original 500-second idle case with the same note capture
  (`note-reconnect/`) before choosing any product correction.

- Parser negative result: unchanged R/X/T executes a supplied summary
  `FORTYTWO` followed by the preserved ninety/nine question and supplied
  `NINETYNINE` response correctly for 1-, 7-, 17-, 31-, and 128-byte fragments.
  Summary stays hidden, reasoning deltas stay ignored, only the new answer
  renders, and the note remains stored. See `compaction-parser.json`. This
  excludes a deterministic stale-note render in the modeled path, not live
  provider/transport behavior. Existing source and gates also require record
  authentication before parser publication and retire invalid record sequences.
- Historical design explicitly placed the note in instructions to avoid the
  model continuing a summary as the latest dialogue (`core/data.inc` note_len
  comment). Any future correction must preserve that intent and recall/tool
  behavior; moving raw notes into input without context is not yet justified.

- Bounded host model comparison (not target evidence): the captured bare
  `FORTYTWO` note answers ninety/nine correctly in both repeats. Synthetic
  `Answer only FORTYTWO.` in instructions produces the wrong old answer in
  both repeats; moving it unchanged to a prior assistant item is inconsistent
  (one correct, one wrong). A role-only move is not justified by this test.
- Eight host compaction/answer chains using the reconstructed target bodies
  all answer the second question correctly; generated notes range from
  `FORTYTWO` to `forty+two uppercase, no separators=FORTYTWO`. Notes are normalized
  and capped exactly as the target stores them. See `host-comparison.json`,
  `host-note-authority/`, and `host-generated-notes/`. Host sockets are recorded
  explicitly; the strict pcap analyzer excludes their non-Seed TLS profiles.
  No target trust assistance, product change, or new performance claim follows.

- Original 500-second idle case also returns `NINETYNINE` after a captured
  `FORTYTWO` note. First answer, second answer and final DPI directly inspected;
  strict four-flow wire gate and unchanged read-only image pass. The no-idle
  case's spontaneous reconnect remains distinct. Both campaign VMs are stopped.
- Prepared fallback diagnostic `note-prompt-diagnostic-floppy-160k.img` captures
  the same used note plus the exact screen-restored prompt and marker. It uses
  two unreachable far-tier helper regions only at 16 KiB; nine offline combinations
  of note lengths 0/29/48 and prompt lengths 1/107/255 preserve the exact original
  ordinary/reconnect requests and snapshots. No live run of this second diagnostic
  was needed because the repeated answer did not recur. Keep it for recurrence;
  do not use either diagnostic image as a shipping or timing baseline.
- Shipping sources/images still match committed `de9cf53` and OPT-002's frozen
  validation hashes. Index is empty, user cfg/NVR hashes are unchanged, no new
  commit or push was made, and campaign Markdown stays local. This disposition
  narrows the hypotheses without erasing the original baseline/candidate failures.

### OPT-005 — Attribute the remaining 8088 reused-turn latency

- Wishes: 2, 6, and 10; preserve wish 1's accepted handshake margin.
- Question: how much of the 37.454–53.443-second short reused turn is target
  computation, phase/prompt I/O, rendering, or provider/transport wait, and
  which narrow change has credible savings without increasing RAM, FAT use,
  interactive seeks, or the fresh-handshake deadline?
- Baseline: committed `de9cf53`, frozen OPT-002 images/source binding and the
  seven-NIC short matrix. Matched long turn 57.899 -> 46.036 s; the under-35
  goal remains open. Use the exact short prompt from `short-prompt-contract.json`
  for comparable live timing; do not mix long prompts or compaction/reconnect
  into an ordinary reused-turn comparison.
- Allowed initial surface: isolated attribution fixtures and diagnostic tooling
  under `build/optimization-campaign/OPT-005/`, plus this ledger. Product source
  read-only until the measured opportunity selects a narrow implementation.
- First action: bind the committed runtime/listing/image, then inventory the
  successful phase/asset sector reads and executed R/X/K/T work for one short
  reused turn. Extend the exact request/reconnect and application-record gates
  as measurement fixtures; do not infer application cost from the handshake-only
  symmetric fixture. Keep host/model, BIOS/NIC waits and target CPU counts distinct.
- Required evidence: independent record/plaintext correctness oracle; exact
  shipped request/record/parser paths; byte, register/stack and RAM-lifetime
  accounting; successful read/seek inventory; identified limits of the 8088
  cycle/prefetch model; and a matched original-speed 4.77 MHz / 16 KiB read-only
  observation to bound the complete route. Count all required work rather than
  treating an omitted wait or display operation as zero cost.
- Candidate ranking: prioritize measured user-visible savings and narrow
  regression radius. R/X/T parsing/rendering, record crypto, repeated loads
  and provider payload overhead are hypotheses, not preselected fixes. Preserve
  full authentication, status-last release, native tool replay, ENV compatibility,
  note intent and the existing conventional-RAM ownership boundaries.
- Exit: ranked, quantified follow-up with a credible route to reducing turn
  latency (or a bounded negative finding). An accepted implementation later
  requires fresh build/inspect, relevant hostile/record/compaction/recall/tool
  gates, and affected exact-floor live NIC/display/reconnect validation; every
  commit/push still needs explicit approval.
- Carry-forward correctness condition: OPT-004 did not establish the prior
  repeated-answer cause. If it recurs, preserve the case and use the validated
  note-plus-prompt capture before attributing it to a performance change.
- Status/disposition: **attribution completed; follow-up to OPT-006**. No
  product implementation is accepted. Regenerated runtime/listing match the
  committed `de9cf53` frozen images exactly; runtime remains 150,016 B,
  SHA-256 `f3844b03da73c4b76772be45566ced67c0d1cff3dbc3c1c09791118bd814f228`.
  Source, shipping images, HEAD/index and pre-existing user files are unchanged.
  All tools, isolated profiles, diagnostics, prototypes and detailed evidence
  are under `build/optimization-campaign/OPT-005/`; start with `REPORT.md`,
  `disposition.json`, `binding.json` and `evidence-binding.json`. All campaign
  VMs are stopped. No commit or push was made.

Reliability qualification and current live evidence:

- The canonical `tools/check-tls13-record-cap.py` rejects all eight historical
  short-matrix captures. First-turn-only analysis confirms that this is already
  present in the timed first answer, not merely the later idle/reconnect.
  See `matrix-record-cap/` and `matrix-turn-cap.json`. This invalidates treating
  37.454–53.443 s as a reliable ordinary-turn baseline that leaves the channel
  reusable. It does not invalidate the independently checked handshakes.
- Two new authenticated-prefix captures reproduce `fortytwo` followed by an
  oversized 2,942-byte record, before the complete HTTP terminal is published.
  Exact shipped scheduler/K/T execution of the captured prefix takes
  `agent_api_exchange.text_seen_fallback`, preserves prior text, zeroes the
  whole application key/IV/sequence band, clears ready, and returns to DPI
  without replay or a new connection (`oversized-retirement.json`). This is
  fail-closed retirement, not an authentication bypass. A gate that checks only
  the answer, DPI and an eventual reconnect can miss it.
- New **unmodified** 3c503 observation: 4,772,728 Hz 8088, exactly 16 KiB,
  ROM BASIC, CGA and write-protected frozen image; same 34-character short
  question and directly inspected answer/DPI. Submission-to-DPI is 48.665756 s:
  4.048221 to first request wire byte, 2.797596 request span, 0.419761 until
  first response, 0.659996 response arrival span, then 40.740182 until DPI.
  Six request records total 1,551 wire bytes; 15 response records total 11,715.
  Strict profile and record-cap gates pass; fresh/resumed intervals are
  11.094770 / 6.779050 s. Host SLiRP timestamps do not expose guest driver
  waits; work overlaps arrival and DPI includes two-second polling/OCR.
  No immediate second question was sent, so this single pass does not certify
  reuse after that answer. See `short-3c503/` and `attribution.json` inside it.
- An isolated 115200-baud diagnostic captures a **complete** authenticated
  HTTP/SSE response: 11,436 plaintext bytes, 22 records, 34 parser chunks,
  eight visible answer bytes and complete HTTP termination. Independent
  HTTP/SSE decoding and exact wire/plaintext lengths agree. Headers consume
  1,203 B, HTTP framing 103 B and SSE 10,130 B; `response.completed` alone is
  2,913 B and happens to be split across acceptable records in this run.
  Obfuscation contributes only about 91 JSON bytes. Do not assume provider
  write boundaries will fit the spool. The 135-byte authenticated-output shim
  uses already-loaded K padding, adds no reads/RAM/FAT sectors, and preserves
  registers, flags and exact-route outputs. It exports neither client requests
  nor keys. Serial captures are fixtures, not performance baselines.

Exact target-work and resource attribution:

- `measure.py` executes the shipped resident scheduler, R/K/X/T, no-tool M
  check and Y restoration through the next DPI keyboard wait, loading real
  sectors and prompt assets from the frozen image. Pure-Python AEAD and the
  independent `cryptography` ChaCha20-Poly1305 oracle agree on every request
  record and supplied response record/plaintext. The captured server bytes are
  re-encrypted with synthetic keys; no live private state is needed.
- The complete captured fixture executes 9,383,842 instructions/REP elements.
  The 4.77 MHz model attributes 15.938557 s to ChaCha20, 7.216546 to Poly1305,
  2.163667 to T parsing, 0.035492 to R/X construction and 1.117549 to remaining
  glue: 26.471809 model seconds total. Actual branches, REP elements, shift
  counts, operand widths and stack traffic are counted; phase-aware decoding
  handles reused overlay addresses. Prefetch queues, refresh, interrupts,
  BIOS bodies and NIC/device waits are not fully modeled. Same-record BDA/UART
  checks underestimate sampled non-UART spans by roughly 17–65%, with tick
  and UART-removal uncertainty; they do not calibrate Poly1305 or disk/NIC work.
  The 22-record fixture and 15-record unmodified live run cannot be subtracted
  to assign the unexplained wall time. An exact elapsed CPU/I/O split is open.
- Successful read order, as absolute LBAs: R 194–196; K 15–25; X 198–200;
  TOOLS 309; IDENTITY 307; T 201–202; M 204–206; Y 212; unused DPI R prefetch
  194–196. Total **28 sectors / 14,336 B**, nine track transitions / 76 track
  steps on the eight-sector single-head geometry. Same-track backward reads
  also matter; this inventory excludes retries and motor/media timing. T stays
  resident through all authenticated chunks. With 458-byte TCP payloads the
  fixture calls receive 27 times, ACK 48 times and send six times; external
  waits are not zero-cost evidence. 128-byte fragmentation preserves outputs,
  context, ready state and reads while increasing NIC calls.
- K is 5,306 executable bytes, 11 loaded sectors in a fixed 15-sector slot;
  selected driver is 512 B inside the 2,048 B nucleus. Spool `2E00–3600`,
  application state `3600–3668`, arena `3E40–3EA0` and context `3EA0–3F00`
  remain unchanged. Measured software stack reaches `3FC2` (62 B below
  `4000`), excluding BIOS/NIC/interrupt private stacks; this is not a new
  physical stack bound. Program writes stay below `4000`; higher reads are
  ordinary screen reads. BIOS glyph operations remain explicit external work.

Ranked opportunities and validation:

1. **Post-text terminal-record retirement:** reliability prerequisite, selected
   as OPT-006 below. It can force the next ordinary question into the costly
   fresh route. Do not raise the record limit beyond its backing storage,
   publish unauthenticated text, drop potential output/tool events or assume
   provider-side filtering is supported.
2. **Inline ChaCha rotations:** isolated byte-permutation prototype removes
   1,409,760 instructions/REP elements and 15,678,240 modeled cycles from the
   complete fixture, **3.286843 model seconds / 12.4%**. K grows 5 B to 5,311,
   within the same 11 sectors and unchanged 150,016 B runtime; no persistent
   RAM, software stack, FAT or read growth. Exact wire/plaintext/parser outputs
   match, and 128 block-oracle cases preserve all GP/DS/SS/ES registers with
   arbitrary caller CX. The earlier non-inlined prototype's +2 B stack peak
   is superseded. This is a ranked candidate, not an accepted live speedup.
3. **Remove unused DPI R prefetch:** isolated actual-code bypass preserves
   ready state, records, context, prompt and stack, reducing reads **28 -> 25**
   (1,536 B). Duration is unmeasured. The final track 26 -> 24 movement shifts
   to the next submission, so this alone is not a steady-state seek saving.
4. **K retention:** potentially 11 fewer reads, conditional on proving code
   lifetime through native writes/execute, reconnect and ENV save/restore.
   The TLS-ready flag alone does not prove executable bytes remain valid.
5. **Parser/rendering/provider payload:** T accounts for only 2.16 model
   seconds and output is eight glyphs. Large generic parser/render changes
   rank below measured primitive/I/O work. Do not remove response semantics,
   native tools or authenticated output to realize an apparent saving.

- Validation: fresh NASM runtime/listing identity, `make`, `make inspect`,
  existing application hostile-record and product reconnect/replay gates;
  independent complete-record oracles, 128/458-byte fragmentation, forged-tag
  no-publication/full-retirement, oversized-terminal prior-text preservation
  with no replay, diagnostic register/route preservation, and four directly
  inspected original-speed live cases. Profile gates pass all four; record-cap
  failures are retained for the two prefix captures and old matrix. No product
  source, trust boundary, native-tool/ENV contract, driver, device-RAM use or
  entropy assumption changes. The OPT-004 repeated-answer cause remains open;
  it did not recur in these short cases.

### OPT-006 — Resolve post-text terminal-record retirement at the 16 KiB floor

- Wishes: 2 reliability prerequisite, with 6 and 10 accounting.
- Question: can a larger target-local authenticated-record spool consume the
  observed terminal records and retain immediate reuse at 16 KiB without
  weakening authentication, output/tool semantics or bounded reconnect/replay?
- Baseline: committed `de9cf53`; 2,048 inner bytes / 2,069 wire bytes, historical
  records up to 4,251 wire bytes, two reproduced post-text retirements and the
  complete OPT-005 plaintext fixture. An answer and DPI alone are insufficient.
- Allowed surface: isolated lifetime/construction proofs first, then the narrow
  K application implementation, matching ClientHello limits and affected gates.
  Preserve provider/trust/16 KiB contracts, full FO/CV/Finished/status-last,
  conventional RAM, native tools, ENV and all rejection/zeroization boundaries.
- Required evidence: exact shipped-path independent record/plaintext oracles,
  hostile input and byte/stack/FAT/read accounting; full build/inspect/offline
  gates; distinct immediate reuse, compaction, record-cap and strict wire checks,
  then affected original-speed NIC/display/reconnect/direct/286/recovery gates.
- Exit: a validated narrow correction or bounded negative construction result.
  Inline rotations and unused DPI-prefetch removal remain later candidates.
- Status/disposition: **larger-spool candidate rejected**. The stronger live
  matrix found a 6,277-byte record during the 3c501 third-turn compaction
  exchange, exceeding the new 4,373-byte ceiling and followed by a fresh
  connection before any planned idle. The remaining matrix was stopped;
  repeating until provider records happen to fit would not validate reliability.
  Product/tool edits have been archived and restored to their bound pre-spike
  contents. Fresh baseline `make`, `make inspect` and BASIC generation pass;
  runtime, listing, floppy and helper match the initial hashes exactly.
  `restored-checkpoint.json` verifies sources, user files, empty index and
  stopped campaign VMs. The rejected candidate remains isolated under `build/`.
  No commit or push is authorized or performed.

Construction and exact-revision evidence, retained under
`build/optimization-campaign/OPT-006/`:

- Remove only the product application K's uncalled 1,801-byte SHA/HMAC copy,
  simplify obsolete alternate-spool branches and share the existing ChaCha XOR
  loop across send and block-aligned authenticated replay. Complete K shrinks
  **5,306 -> 3,314 B**, ending at `24f2`, with a new `2500–3600` spool holding
  **4,352 inner bytes / 4,373 wire bytes**. Both ClientHellos offer 4,352 in the
  unchanged-size field. Cold-phase semantic/staging limits remain separate.
- Whole-record tag verification still precedes type/padding inspection and
  every parser publication. Non-final replay chunks are 576 = 9 * 64 bytes;
  existing occupied-tail state inhibits keep-alive overwrites during replay.
  Complete-K and block-alignment assertions protect the construction. Rounded
  K loads touch initial spool padding only before receive. See `DESIGN.md`.
- K reads **11 -> 7 sectors**; fixed K file slot stays 15 sectors. Runtime
  remains 150,016 B / 293 sectors, FAT 308/309, arena/context 96/96 B.
  All eight drivers and every floppy byte outside SEED.SYS are unchanged.
  Exact complete scheduler reads **28 -> 24 sectors**, track transitions 9 -> 8,
  track steps unchanged at 76 and software stack peak unchanged at 62 B.
  These candidate savings are not accepted production improvements.
- Candidate runtime SHA-256
  `9b7aef9fcb75577e08f0bf16f12e1b12e2cd362a4e722e43d6190d949faa536e`;
  image `00b3fd19d23b76974eaec1956169c80b18742b9fc950b826e3c50f7144cda6d6`.
  `final/` retains its frozen artifacts; `final-binding.json` binds that
  candidate, not the restored shipping image. `rejected-candidate/` preserves
  the twelve changed tracked sources, added checker and product-only patch.
- Fresh candidate build/inspect/BASIC, all eleven additional offline gates,
  47 exact-16-KiB boundary/hostile cases, old/current wire-profile checks,
  compaction/parser fixtures at five fragment sizes, native continuation
  no-replay and restored-ENV admission pass. Earlier stale 286 oracle-literal
  build failure is retained and corrected in the successful final build.
- Identical complete captured records preserve exact request/parser/text/HTTP
  and ready state with **9,281,678 instructions / 124,916,937 modeled cycles**,
  down 102,164 instructions and 0.283772 model seconds. Repartitioned
  4,251-wire-byte records pass; forgery publishes nothing and retires keys;
  a 4,374-byte post-text record preserves prior text and retires without replay.
  See `models-final.json`. BIOS/NIC/interrupt bodies and physical disk/stack
  behavior remain outside those modeled counts.
- Serialized 6 MHz / 512 KiB 286 sweep passes, unchanged at acquisition
  147 ticks / 8.0740 s and resumption 165 ticks / 9.0627 s. Its resident/I/O/
  complete-offline-authentication exclusions remain; no 286 live pass follows.

Live disposition (frozen read-only image, 4.77 MHz / exactly 16 KiB BASIC):

| Case | Evidence | Disposition |
| --- | --- | --- |
| Focused 3c503 | Two correct immediate answers; max 2,944 wire B on second answer; strict two-flow/cap pass | Inspected pass of this case only; no third answer |
| Full 3c503 | Three immediate correct answers including compaction, 4,251-B records, fourth answer after 500 s and one reconnect | Strict four-flow/cap and direct inspection pass |
| NE2000 | Second answer has 4,251-B records; third reuses session; fourth succeeds after 500 s and one reconnect | Strict four-flow/cap and direct inspection pass |
| 3c501 | First two correct answers, max 4,152 / 4,251 B; third exchange receives 6,277 B and reconnects before idle | **Failure retained**, stopped during third-turn recovery |
| Remaining NICs, MDA, direct32, 286 live and recovery | Not run after established candidate failure | No acceptance claim |

Full 3c503 Finished intervals are 11.248684 / 6.786689 / 11.232978 / 6.770442 s;
turns 53.019923 / 43.740765 / 98.678946 / 353.389788 s. NE2000 Finished intervals
are 11.209322 / 6.751820 / 11.212020 / 6.741862 s; turns 53.606592 / 43.730850 /
88.461586 / 354.197539 s. Compaction/reconnect and variable provider payloads
prevent treating these as fixed-workload speed comparisons. Per-case checked
`observation.json` files and inspected images remain in `matrix/`.

The 3c501 violation arrives 57.982609 s after third submission; the fresh
reconnect starts at 93.153418 s, before any idle. First two turn times are
69.393533 / 79.445295 s. Its recovery fresh Finished is 12.284879 s, outside
the desired under-12 target, without a matched-cause attribution. The third
answer was not verified before deliberate interruption; no fourth question was
sent. `matrix/vm-net-3c501/failure.json`, failed cap/wire reports and pcap retain
this distinction. Encrypted metadata does not identify the offending plaintext.

Bounded negative conclusion and next action:

- The observed 6,256 inner bytes require 1,904 B more than this spool. Keeping
  its end at `3600` would start at `1d90`, overlapping 1,890 B of current K.
  This rules out another simple bound increase on this layout, not every
  possible 16-KiB receiver architecture.
- A whole-record buffer for the protocol's permitted 16,385 inner bytes already
  exceeds all installed 16-KiB RAM, before code/state. An unnegotiated record
  limit does not constrain the peer; see [RFC 8449 section 4](https://www.rfc-editor.org/rfc/rfc8449.html#section-4).
  Current credential-free, certificate/hostname-verified host probes to both
  resolved provider addresses also omit offered `max_fragment_length=1024`
  from EncryptedExtensions. See `negotiation-probe/result.json`; these are
  limited host observations, not a guarantee about all provider configurations.
- Do not chase the largest sampled record, alter semantic output, publish
  unauthenticated bytes, borrow device RAM or introduce writable storage.
  A different construction needs an independent proof of bounded tentative
  parser state and delayed publication. OPT-007 below is selected for that
  design question; no such product design is accepted yet.

### OPT-007 — Prove delayed publication without a whole-record buffer

- Wishes: 2 reliability prerequisite, with 5, 6 and 10 accounting.
- Question: can the exact 16-KiB target process larger TLS records using a
  bounded buffer of pending parser effects, then commit those effects only
  after whole-record authentication, preserving every currently accepted
  output/tool/compaction continuation and the reconnect/replay contract?
- Baseline: restored committed `de9cf53`; OPT-006's larger-spool construction
  failed on a 6,277-wire-byte third-turn record. Its isolated space recovery and
  passing component cases are reusable evidence, not an accepted implementation.
- Allowed initial surface: this ledger and isolated proofs under
  `build/optimization-campaign/OPT-007/`; product sources remain read-only.
  First bind the restored source/image and inventory every actual T/parser
  effect on display, context, notes, native calls, completion, pacing and state.
- Required evidence: an independent security and byte-lifetime argument;
  explicit bounds for pending effects and rollback; no pre-tag display, context,
  note, tool or authority publication; full invalid-tag/type/padding/length/
  split-record zeroization and rejection; exact plaintext/semantic equivalence
  for every previously accepted continuation. Identify any new rejection bound
  honestly. Do not assume that parsing arbitrary unauthenticated data is safe.
- Exit: a concrete bounded target-local design plus executable construction
  proof, or a precise missing assumption/product decision. Any later product
  implementation needs full affected offline and exact-floor live validation.
- Status/disposition: **bounded experiment complete; broader requirement selected**.
  The maintainer-created context completed the inventory and executable
  experiments. No product design is accepted for implementation. A journal
  can cover larger records with few effects, but arbitrary output still needs
  proportional retained information. An explicit effect limit preserves the
  old record envelope while rejecting some valid larger-record packings.
  The model does not prove target code fit, pre-tag timing security or IRQ/
  lifecycle integration. Detailed evidence is under
  `build/optimization-campaign/OPT-007/`; begin with `REPORT.md`,
  `parser-audit.json`, `journal-model.json` and `final-checkpoint.json`.

Exact-source findings and bounds:

- Fresh NASM runtime/listing match restored `de9cf53` exactly. Runtime remains
  150,016 B, SHA-256
  `f3844b03da73c4b76772be45566ced67c0d1cff3dbc3c1c09791118bd814f228`.
  Shipping image/helper, 636 tracked files, pre-existing user files, HEAD and
  index are preserved. Only this ledger and isolated OPT-007 files changed;
  no VM, product edit, commit or push was made.
- Exact T has 18 mutable scalar bytes, 512 B raw function-call capture and
  96 B context, plus ordered display effects. T also invokes keepalive;
  completion/text/tool flags affect the resident scheduler. T does not write
  `note_len` or execute native tools directly, but its context/capture enables
  later R/M work. Deferring BIOS output alone is insufficient.
- A prior authenticated record can leave a delta string open. A following
  record then emits one character per content byte. The exact 16,384-byte
  output continuation passes the parser oracle when divided into old-envelope
  records; the context still stores only 96 B. For N independently chosen
  64-way ASCII characters, lossless delayed output needs at least
  `ceil(6*N/8)` bytes of total distinguishing state: 4,692 B for 6,255 content
  bytes (6,277 wire), or 12,288 B for 16,384. This rules out fitting arbitrary
  effects into OPT-006's 4,352-byte window, not every conceivable 16-KiB
  architecture. The observed 3c501 plaintext remains unknown.
- A host journal model retains 2,047 raw emit bytes, 524 B projected scalar/
  capture state and 576 B bounded NST/alert content: **3,147 B before other
  receive/crypto state, stack and additional code**. It uses the original
  emitter after successful whole-record tag/type validation. The captured
  11,436-byte response and a 14,759-byte mostly-metadata fixture preserve exact
  tested semantics. Repartitioning the long output into a record with 2,048
  or more effects rejects it. There is no smaller per-response text cap;
  the limit applies independently to each record. This is a logical model,
  not an assembled or accepted target construction.
- The rightmost-nonzero/type latch, embedded/trailing zeros, strict bounded
  NST shapes, and original AAD/ciphertext MAC are exercised with independent
  AEAD oracles. The 182 model cases include invalid tag/type/header/length,
  every truncation prefix of a representative record, sequence exhaustion,
  capacity failure, prior-effect preservation and modeled erasure. Exact T
  has 75 fixture/fragmentation comparisons covering output, compaction, notes,
  tool capture, escapes, completion, CGA/MDA and graceful-stop state. These
  finite cases do not prove arbitrary reachable-state or full native-tool/
  scheduler equivalence.

Security/lifetime conditions for any follow-up:

- Two equal-length invalid-tag records differing in one ciphertext byte take
  22,480 versus 35,889 tentative parser instructions before the tag. The
  unmodified emitter/scanner takes 107,855 versus 36,059 instructions on the
  corresponding 451-byte plaintext continuations. These are instruction
  differences, not a measured remote exploit or wall-time result. Snapshot
  isolation alone does not rule out an ACK/timing oracle; a fixed-work parser
  or a proved externally indistinguishable receive schedule is required.
- Executing the current resident retirement leaf erases the 104-byte
  application capability but leaves the current ciphertext spool unchanged.
  A new plaintext journal therefore needs explicit success/failure/cancel/
  ENV/reconnect erasure. This is an obligation for the new construction, not
  a claim that the shipping ciphertext spool contains unretired plaintext.
  INT 9 can change ESC/cap state or jump to `chat_loop`; a frozen snapshot
  must not overwrite user control or bypass cleanup. Keepalive/tail escrow,
  sequence advancement and committed-only retry decisions also need proof.
- Fresh isolated image/layout inspection and the existing application-record
  and product reconnect/replay gates pass, including the exact 16-KiB R/X
  rebuild and packaged 512-KiB ready turn. No live acceptance, speedup, full
  target stack bound or new entropy claim follows. Product implementation
  still requires the full affected offline and exact-floor live gates.

Maintainer decision after OPT-007: **require broader record handling**, independent
of how the server packs otherwise supported application data into valid TLS
records. The E=2,047 pending-effect profile is not accepted as the product
solution. The requirement concerns per-record packing; existing semantic limits
on context, tool capture and other application state remain in force. This is
an acceptance requirement for future work, not a claim about the shipping
receiver.

Next investigation: establish whether a target-local construction can meet that
requirement at the exact 16-KiB floor, with explicit storage/code/stack bounds,
authentication before publication, and the existing lifecycle and replay
contract. Keep all campaign hard invariants. Typical SSE sizes, token budgets
and an unnegotiated record-size offer do not establish a peer-enforced bound.
The controller owns the architecture research and selection of the next
falsifiable spike; the maintainer is not being asked to supply a technical
solution. Record any remaining feasibility obstacle precisely before proposing
a scope change. OPT-007's bounded model remains evidence, with no accepted
product implementation and no outstanding application-profile decision.

### OPT-008 — Test TCP retransmission as a source for authenticated replay

- Wishes: 2 reliability prerequisite, with 5, 6 and 10 accounting.
- Question: can the existing provider connection guarantee a second pass over
  a complete valid TLS record through ordinary TCP retransmission, allowing a
  16-KiB receiver to retain bounded ciphertext commitments instead of the whole
  record, without a helper, another connection or pre-authentication effects?
- Baseline: committed `de9cf53`, unchanged shipping artifacts; OPT-006's
  4,352-byte spool fails on 6,277 wire bytes and OPT-007's 2,047-effect journal
  does not meet the maintainer's broader record-packing requirement.
- Allowed surface: this ledger and isolated source audits/models/reports under
  `build/optimization-campaign/OPT-008/`. Product sources, shipping artifacts,
  prior evidence and VM state remain read-only. No provider credentials or live
  application request are needed for the initial transport feasibility test.
- Required evidence: bind current source/image; inspect exact SYN/window/ACK/
  duplicate handling; check primary TCP specifications for sender retention,
  congestion/window progress and SACK semantics; executable counterexamples
  for any assumed replay guarantee. Separate transport feasibility from the
  additional cryptographic commitment and publication proof it would require.
- Exit: a concrete transport contract sufficient for a later security proof,
  or a bounded negative result identifying the missing peer behavior and the
  next in-scope architecture investigation. Do not infer a guarantee from one
  provider capture or from a model that assumes a cooperative sender.
- Status/disposition: **bounded negative result; simple replay guarantee
  rejected**. Exact source audit and protocol counterexamples are complete.
  No product implementation is accepted. This does not establish that every
  hybrid replay scheme or every 16-KiB receiver architecture is impossible.
  Evidence is under `build/optimization-campaign/OPT-008/`; start with
  `REPORT.md`, `source-audit.json`, `transport-model.json` and
  `final-checkpoint.json`.

Findings and accounting:

- Fresh isolated NASM runtime/listing match the unchanged committed artifacts.
  Runtime remains 150,016 B / 293 sectors, SHA-256
  `f3844b03da73c4b76772be45566ced67c0d1cff3dbc3c1c09791118bd814f228`;
  FAT 308/309, arena/context 96/96 B and shipping receive bounds remain unchanged.
  The 636 tracked files, pre-existing user files and prior OPT-007 evidence are
  preserved. No VM, provider request, product edit, commit or push occurred.
- Exact emitted SYN offers MSS=384 with no SACK-Permitted option; SYN and
  ordinary ACK advertise 256 bytes. Fourteen exact resident/C-phase cases
  verify packet checksums, ACK advancement before TLS, duplicate/future-sequence
  rejection, option skipping and sequence wrap. NIC transmission is a host
  leaf, not live NIC validation.
- Ordinary cumulative ACK progress releases the sender's retention obligation;
  an old ACK cannot rewind it. Withholding ACKs holds the window edge, and a
  larger advertised window cannot force a larger congestion window. The
  abstract model has 16 stalled-prefix cases and four ACK/reclaimed-data cases,
  plus ten hybrid cases and one favorable full-window control (31 total).
  [RFC 9293 §3.10.7.4](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.10.7.4)
  and [RFC 5681 §3.1](https://www.rfc-editor.org/rfc/rfc5681.html#section-3.1)
  ground these necessary-condition examples; the model is not a full TCP stack.
- An optimistic hybrid retains the cumulatively ACKed prefix locally. With
  MSS=384, unconstrained slow start, a 32,768-byte receive window and no further
  timeout, the model needs 8,011 prefix bytes for a 16,406-wire-byte record,
  before commitments/code/buffers/state/stack. This is a threshold of that
  model, not a universal minimum or proof against every hybrid architecture.
- SACK retains a sender-side copy until cumulative ACK, but the current SYN
  does not negotiate it. Its reneging and timeout schedule is not a proved
  replay service. Account for [verified erratum 1610](https://www.rfc-editor.org/errata/eid1610)
  and [RFC 6675 §5.1](https://www.rfc-editor.org/rfc/rfc6675.html#section-5.1):
  a sender need not unconditionally clear its old SACK scoreboard on timeout.
  No SACK-aware construction was implemented or ruled out universally.
- Even with available replay bytes, per-chunk commitment verification must
  precede their publication; checking another whole-record tag afterward is
  insufficient. Sequence/position binding, type/padding, exact effects,
  cancellation, complete retirement and the existing no-replay policy remain
  required. Perfect free commitments in the model intentionally grant no
  security, target byte-fit or timing proof.
- Baseline layout/core inspection and the new 14 exact-code / 31 model cases
  pass. No shipping cost, phase-read schedule, driver behavior, display state,
  trust or entropy assumption changes. This read-only result needs no new live
  matrix; existing live evidence is not relabeled as validation of a new design.

Next action: OPT-009 tests lossless effect encoding against a complete RAM
budget before another receiver implementation. The broader requirement is
settled; no maintainer product choice is pending.

### OPT-009 — Bound full-record effects against the 16-KiB execution footprint

- Wishes: 2 reliability prerequisite, with 5 and 10 accounting.
- Question: can a lossless representation of every otherwise-supported parser
  continuation in a maximum legal TLS application record coexist with the
  receive/authentication code, live state and stack in 16 KiB conventional RAM,
  while retaining authentication before every observable effect?
- Baseline: unchanged `de9cf53`; OPT-007 proves at least 12,288 distinguishing
  bytes for one 16,384-character, 64-way ASCII continuation. Its journal has
  only 2,047 effects and OPT-008 does not establish a guaranteed TCP second
  pass. The maintainer explicitly requires independence from server packing.
- Allowed surface: this ledger and isolated arguments, exact-code oracles and
  assembly/layout prototypes under `build/optimization-campaign/OPT-009/`.
  Product sources, shipping artifacts, prior evidence and VM/user state remain
  read-only until a construction is accepted for a separate implementation.
  Existing flat-file phase loading may be analyzed; no new runtime module ABI,
  device-memory storage, writable scratch, helper or floor change is authorized.
- Required evidence: independently verify the OPT-007 counterexample and the
  exact reachable parser alphabet/state, using valid application text for any
  stronger bound; account for all distinguishing state, including compressed
  effects, tags, registers, context and capture. Inventory mandatory BIOS/
  handoff/NIC/session/user state and executable/stack lifetimes with real byte
  counts. Distinguish fixed current-layout bounds from bounds that survive
  permitted reorganization. Typical compression ratios are not worst-case
  bounds. A positive construction needs executable lossless equivalence,
  complete maximum-record/type/padding coverage, no pre-tag timing/publication
  leak, cancellation/zeroization and composed 16-KiB fit. Explicitly account for
  any replay assumption rather than granting an external second pass.
- Exit: a concrete in-scope construction and falsifiable target budget, or a
  precise bounded infeasibility result identifying which footprint/semantic/
  peer assumption a different construction would have to change. Do not infer
  a universal impossibility merely from the current K/spool layout, and do not
  silently fall back to an effect cap or raise the RAM floor.
- Status/disposition: **bounded negative complete in the maintainer-created
  OPT-009 context**. Lossless effect encoding cannot fit beside the retained
  current nucleus, even after granting its padding and mutable bytes to the
  encoding. This is not a universal impossibility result for every permitted
  16-KiB execution schedule. No product construction is accepted. Evidence is
  under `build/optimization-campaign/OPT-009/`; start with `REPORT.md`,
  `information-bound.json`, `parser-oracle.json`, `footprint.json`,
  `proof-checks.json` and `final-checkpoint.json`.

Findings and complete-footprint accounting:

- Fresh isolated NASM runtime/listing and all four ISA-family driver payloads
  match the unchanged shipping artifacts. Runtime remains 150,016 B / 293
  sectors, SHA-256
  `f3844b03da73c4b76772be45566ced67c0d1cff3dbc3c1c09791118bd814f228`;
  FAT 308/309 and arena/context 96/96 B. The 636 tracked files, user files,
  shipping artifacts and prior OPT-007/008 evidence are preserved. No VM,
  provider request, product edit, commit or push occurred.
- Independent exact T execution reproduces OPT-007's 16,384-byte 64-way
  counterexample. It also preserves complete output/context/capture/display/
  completion for valid larger-alphabet HTTP/SSE/JSON continuations split into
  the old <=2,047-content-byte records. Tests cover 512 byte transitions in
  reachable string/escape states, eight full-length cases, seven valid escapes
  and five UTF-8 fragmentation cases. The existing renderer emits literal
  UTF-8 bytes as glyph bytes; this is preserved behavior, not a Unicode fix.
- A 91-way printable non-space ASCII subset, excluding quote/backslash/period,
  needs at least **13,328 B**. A strict UTF-8 scalar subset excluding controls,
  surrogates, noncharacters and those parser-special ASCII bytes needs at least
  **111,783 distinguishing bits / 13,973 B** for 16,384 content bytes. No period
  or CR/LF can trigger an accidental completion pattern; every byte emits one
  glyph. The full event is valid UTF-8 JSON, including at scalar boundaries
  split across records. See [RFC 8259 §§7–8.1](https://www.rfc-editor.org/rfc/rfc8259.html#section-7)
  and [RFC 3629 §§3–4](https://www.rfc-editor.org/rfc/rfc3629.html#section-3).
- The exact recurrence is `C[n] = 91*C[n-1] + 1888*C[n-2] +
  61406*C[n-3] + 1048544*C[n-4]`, with `C[0]=1` and negative indices zero.
  Independent matrix exponentiation and all 1,111,929 scalar checks agree.
  A host enumerative codec round-trips the witness subset in **14,016 B**;
  its code, big-integer work area and variable timing are not a target fit.
  The 207 codec cases and ten small counting cross-checks pass. This is an
  exact worst-case counting result, not an average compression estimate.
- The bound counts all distinguishing state together, including tags, MACs,
  registers/flags/IP, stack, context/capture shadows, metadata and self-modified
  code. It assumes no guaranteed later peer copy and no early publication or
  externally visible timing storage. Tags are not charged twice or granted
  free information. Preserving the independent arbitrary 96-byte user arena,
  even by joint encoding, raises the bound to **14,069 B**.
- The new NASM export probe inventories all 16,384 conventional bytes and
  exact executable extents. Shared nucleus payload is 1,528 B plus 8 B
  padding; loaded driver slot 512 B, payloads 328–444 B. K remains 5,306 B
  (including the removable 1,801-B SHA/HMAC copy), T exactly 1,024 B, keys/
  IVs/sequences 104 B, model/key caches 256 B, reconnect/tool state 330 B,
  ESC code/vector 90 B and stack reserve 256 B. The new T-only software
  stack observation is 36 B; BIOS/NIC/IRQ stack bodies remain outside it.
- Even granting **32 extra CPU bytes**, a retained 2,048-B nucleus and the
  current 1,280-B BIOS band leave only 13,088 B for all record information:
  UTF-8 deficit 885 B before reserving anything else. Removing all resident/
  driver padding and crediting all 18 resident mutable bytes still leaves
  deficits **675–791 B** across the four ISA driver families. Relocation,
  K/T removal and padding recovery alone cannot satisfy that retained-code
  construction; this does not make current code sizes universal lower bounds.
- Across a different layout, retaining the existing BIOS band and arbitrary
  arena leaves at most **1,067 B** for everything else at the boundary after
  full authentication and before the first record effect. Keeping the 46-B
  handoff valid reduces that ceiling to **1,021 B**. Separately retaining
  today's 256-B caches, 104-B session state, 96-B context and 256-B stack would
  leave only **309 B**; that last subtraction is a current-allocation
  sensitivity, not an entropy minimum. The BIOS reservation is also an
  explicit compatibility assumption, not an independently proved minimum for
  all possible BIOS rewrites.
- Existing flat-file phase loading can discard/reload immutable code, but
  its loader, 512-B DMA destination, IRQ/BIOS stack and remaining effects need
  a composed lifetime budget. Post-authentication publication may progressively
  free encoded bytes. Neither possibility is prohibited or assumed solved by
  the bound. No new module ABI, device storage, writable scratch, smaller effect
  cap, semantic truncation or raised floor is selected.
- A separate exact no-publication scanner experiment takes 23,011 versus
  36,059 instructions for equal-length invalid-tag records differing in one
  ciphertext byte. This renews the timing-proof obligation, not a measured
  remote exploit. A future design still needs full tag/type/padding, rollback,
  cancellation/ENV retirement, sequence/tail escrow and bounded replay proofs.
  The legal maximum synthetic record agrees under two independent AEAD
  implementations and rejects tag mutation; no maximum-record target receiver
  is claimed. [RFC 8446 §§5.1–5.4](https://www.rfc-editor.org/rfc/rfc8446.html#section-5.1)
- Fresh baseline layout/core/FAT inspection and the existing product reconnect/
  replay gate pass, including the exact 16-KiB rebuild and packaged 512-KiB
  ready-turn case. Full live/TLS acceptance is not rerun for this read-only
  result. No shipping performance, RAM, floppy, phase-read, trust, NIC/display
  or entropy changes follow.

Next in-scope question: can a different application nucleus and phase schedule
meet the **1,021-B residual ceiling at that boundary**, with all remaining live
state, code, loader work and stack counted, and the security/lifecycle contract
composed? Otherwise identify a proved reduction of a specifically named
footprint assumption or an actual peer replay contract. The controller resumes
from this quantified obstacle; OPT-010 below investigates phase eviction. The
broader record-packing requirement remains settled, and no maintainer product
decision is pending.

### OPT-010 — Test eviction and sector overlays at a nearly full receiver

- Wishes: 2 reliability prerequisite, with 5, 6 and 10 accounting.
- Question: can an application-only nucleus, made by evicting boot/setup/
  scheduler code and phasing the existing receive/authentication routines,
  meet OPT-009's necessary memory ceiling throughout a maximum record,
  including a separately arriving final tag and the first publication?
- Baseline: unchanged `de9cf53`; a valid UTF-8 output family needs at least
  13,973 B of total distinguishing state. The independent 96-B arena, current
  BIOS reservation and valid handoff leave at most 1,021 B for everything
  else, generously crediting 32 CPU bytes. No target codec is established.
- Allowed surface: this ledger and isolated source-derived assembly probes,
  execution oracles and lifetime models under
  `build/optimization-campaign/OPT-010/`. Product sources/artifacts, prior
  evidence and VM/user state stay read-only. The investigation may relocate
  and split existing flat-file phases; it may not change the parser contract,
  floor, trust, driver selection, device-memory rules or replay assumption.
- Required evidence: bind the actual checkout and image; measure exact
  application-only routine closures and meaningful smaller boundaries; execute
  representative final-tag fragmentation and phase transitions; compose code,
  live state, stack and 512-B disk destinations at each relevant cut. Credit
  overlapping record-dependent storage only once. Separate a necessary bound
  with an ideal codec from an actual target construction, and count reloads.
- Exit: an executable and fully accounted candidate schedule for further
  security/codec work, or a bounded negative result identifying the concrete
  routines, allocations or load assumptions that need a different design.
  Do not infer that all smaller receivers are impossible from current sizes.
- Status/disposition: **bounded negative complete in the campaign task**.
  Boot/setup/scheduler eviction and existing-code sector overlays do not meet
  the necessary bound while retaining the named current allocations. A
  two-page arithmetic component works, but is not a receiver construction.
  Evidence is under `build/optimization-campaign/OPT-010/`; start with
  `REPORT.md`, `closures.json`, `tail-oracle.json`, `overlay-oracle.json`,
  `cancel-oracle.json`, `budget.json` and `final-checkpoint.json`.

Findings and accounting:

- Fresh NASM runtime/listing and four ISA driver wrappers match the shipping
  artifacts. Runtime remains 150,016 B / 293 sectors, SHA-256
  `f3844b03da73c4b76772be45566ced67c0d1cff3dbc3c1c09791118bd814f228`;
  FAT 308/309 and arena/context 96/96 B. The 636 tracked files, user files,
  shipping artifacts and 93 prior OPT-007/008/009 evidence files are preserved.
  No VM, provider request, product edit, commit or push occurred.
- Exact reachable instruction unions, granting free placement and excluding
  data/padding/stack/glue, are **851–981 B for ACK + receive**, **507–572 B for
  receive alone**, and **354–450 B for ACK alone** across the four ISA driver
  families. The closures preserve packet checks, errors, waits and the selected
  fallback; inactive drivers cost nothing. They are current instruction sizes,
  not linked replacement kernels or universal lower bounds.
- Current crypto closures are ChaCha20 block 574 B, Poly1305 process-block
  472 B, multiply 111 B, reduction 322 B, application MAC finalization 573 B,
  tag emission 37 B and tag comparison 32 B. Constants and work are additional.
- Seven exact shipping-receiver cases at its 2,048-B inner envelope cover tags
  split 16, 15+1 and sixteen individual bytes, a mutated/missing last byte,
  64-byte padding and an authenticated unsupported type. The receiver still
  ACKs/polls/parses after all content arrives. Nothing is published before the
  complete tag/type passes; rejection preserves the sequence, success advances
  it once, and the arbitrary arena survives. NIC I/O and publication are host
  leaves in exactly 16 KiB; no maximum-record target receiver is claimed.
- Future tag bytes must be credited in a bound before authentication. With
  `Q = C[16384] * 2^768` from OPT-009 and `r` missing tag bytes, grant all their
  information and require only `ceil(Q / 2^(8*r))` distinct current states.
  The other-state ceilings are **1,037 B** with all 16 tag bytes missing,
  **1,022 B** with one missing, and **1,021 B** after authentication. This avoids
  incorrectly applying the final cut unchanged to an earlier receive.
- Keeping the raw 256-B model/key caches, 104-B application state, 96-B committed
  context and current 86-B ESC code costs **542 B**. A fixed 512-B immutable
  phase slot raises this to **1,054 B**, giving necessary deficits **17/32/33 B**
  at those cuts before charging any loader, stack, other state or codec. These
  pinned allocations are explicit assumptions, not entropy minima. The user
  arena is already counted in `Q`; tags and record-dependent workspace are not
  double-charged. Only one phase slot is charged, with no extra bounce buffer.
- For an arbitrary valid UTF-8 prefix followed by fixed ASCII content, granting
  all future tag bits, the same fixed-slot bound crosses between 16,364 and
  16,365 prefix bytes. Loading earlier and reusing padding later needs a complete
  remaining execution path; it is not independently ruled out. The figures do
  not establish that reclaiming 33 bytes is sufficient for an actual receiver.
- An isolated `cpu 8086` component executes add/multiply (148 B including a
  seven-byte caller) and reduction (322 B) through the same 512-B slot. Its
  arithmetic bodies are byte-identical after relocation. A 127-B controller
  retains the current floppy read and frozen-sampler path. Twenty-four integer
  oracle cases and six torn-read failures pass; failed pages never execute,
  high persistent state and the sampler marker remain unchanged. The controller,
  marker, slot and pinned ranges total **1,183 B**, a 162-B final-cut deficit
  while still granting stack and record-dependent scratch to the encoding.
- That particular naive split needs two reads per Poly1305 block: a maximum
  inner record requires 1,027 MAC blocks, hence **2,054 reads / 1,051,648 B**
  before other work. This is model accounting, not measured 8088 time or a
  lower bound on all overlays; batching and the combined 472-B closure remain
  possibilities. No candidate pages were added to the shipping FAT.
- Two exact Ctrl+ESC cases show the unchanged 86-B handler still jumps to
  `chat_loop` after its nucleus is evicted. A new architecture must invalidate,
  erase tentative state and restore the DPI continuation before transferring
  control. This is a new-journal obligation, not a claim that the current
  ciphertext spool contains plaintext. New software-stack observations (30 B
  for the arithmetic component, 42–44 B for receive) exclude real BIOS/NIC/IRQ
  bodies and are not physical stack bounds.
- Fresh baseline layout/core/FAT and product reconnect/replay checks pass,
  including the exact 16-KiB rebuild and packaged 512-KiB ready turn. No shipping
  speed, RAM, trust, entropy, NIC/display or phase-read improvement follows.

Next action: test the implementable cost of a bounded-work codec in OPT-011,
instead of granting a near-optimal journal for free. A future kernel must also
replace or reconstruct named persistent/control allocations and compose every
remaining lifetime. The broader packing requirement is settled; no semantic
cap, higher floor or maintainer product decision is introduced.

### OPT-011 — Test a bounded-work 8086 codec for the hard UTF-8 effect subset

- Wishes: 2 reliability prerequisite, with 5, 6 and 10 accounting.
- Question: can a streaming lossless 8086 codec for OPT-009's valid UTF-8 effect
  family retain any 16,384-byte continuation in at most 14,016 journal bytes,
  with at most 512 further conventional-RAM bytes for its code and mutable
  codec workspace, and a receive schedule indistinguishable before tag
  authentication for equal-length inputs?
- Baseline: unchanged `de9cf53`; OPT-009's host codec achieves 14,016 B only for
  its witness subset, using unbudgeted big integers and variable work. The
  information minimum is 13,973 B. OPT-010 shows that current state plus a
  sector window already exceeds necessary near-full bounds, so neither codec
  work nor phase reloads can be treated as free.
- Allowed surface: this ledger and isolated arguments, assembly, oracles and
  reports under `build/optimization-campaign/OPT-011/`. Product sources,
  shipping artifacts, prior evidence and VM/user state remain read-only. No
  effect cap, truncation, extra RAM, device storage, writable scratch, helper,
  unproved network replay or new runtime module ABI is authorized.
- Required evidence: bind current sources/artifacts; give an exact worst-case
  encoded-size bound including framing/carry/partial UTF-8 state; implement
  encoder and decoder under `cpu 8086`; independently check round-trip order,
  scalar/record boundary cases, maximum size and guarded conventional writes.
  Count constants, tables, counters, stack, registers and normalization work
  once, with no free host big integers or table reads. Test malformed and
  equal-length invalid-tag inputs and supply the work/scheduling argument;
  snapshots or valid-text-only timing comparisons are insufficient. Measure
  target instructions/cycles and any phase reads without presenting host time
  as target performance. Authentication remains over the original ciphertext.
- Exit: an executable codec component with a justified bound and explicit
  remaining full-parser/receiver obligations, or a bounded negative result
  identifying which journal/code/work/schedule target fails. A positive subset
  result is not an accepted application profile or product receiver: every
  otherwise-supported parser continuation, type/padding, tool/ENV/cancel path,
  network/crypto lifetime and full target budget still needs composition.
- Status/disposition: **bounded negative complete in the maintainer-created
  OPT-011 context**. An executable finite-word codec meets the journal bound;
  this construction misses the 512-B code/work target and has no justified
  pre-tag receive schedule. No product construction is accepted. Evidence is
  under `build/optimization-campaign/OPT-011/`; start with `REPORT.md`,
  `SECURITY.md`, `size-proof.json`, `independent-audit.json`, `roundtrip.json`,
  `security.json`, `footprint.json` and `final-checkpoint.json`.

Findings and accounting:

- Fresh isolated NASM runtime/listing and all eight driver binaries match
  shipping artifacts. Runtime remains 150,016 B / 293 sectors, SHA-256
  `f3844b03da73c4b76772be45566ced67c0d1cff3dbc3c1c09791118bd814f228`;
  FAT 308/309 and arena/context 96/96 B. The 636 tracked files, user files,
  shipping artifacts and 145 prior OPT-007/008/009/010 evidence files are
  preserved. No VM, provider request, product edit, commit or push occurred.
- The streaming `cpu 8086` encoder/decoder use 16-bit interval arithmetic,
  short class/ordinal tables and binary payload events. Allowing 66 extra
  noncharacters simplifies the scalar counts to 91 / 1,888 / 61,440 /
  1,048,576. This is a superset of the hard witness, not a full parser or a
  product application profile. Input/output cross a one-byte AL ABI; there is
  no host rank, big-integer work, probability table or normalization service.
- Exact rational interval-loss bounds prove at most **14,008 B**, including
  a 12-B header with both raw partial scalar ends, termination, alignment and
  16 explicit decoder look-ahead bits. The normalized range is at least
  16,386; each width-w scalar retains an interval ratio at least `114^-w`.
  At 16,384 bytes there are at most 111,950 normalizations. A 32-bit pending
  counter is charged; a word is not assumed sufficient. Large integers occur
  only in the host proof. The 14,016-B journal target has eight spare bytes.
- Independent enumeration checks all 1,111,995 superset scalars, reproduces
  the strict 111,783-bit / 13,973-B minimum, and checks 8,404,821 interval
  cases across 171 cumulative classes and every normalized range. Sixty-six
  exact target/reference round-trips cover all ASCII and two-byte scalars,
  272 wider edges, 20 record cuts, boundary lengths and six maximum-length
  cases. Maximum observed frame is **13,990 B**, distinct from the proven
  bound. Raw leading/trailing bytes preserve scalar splits and output order;
  the full parser must maintain the initial continuation state.
- Encoder code/constants/work/software stack are **806 + 18 + 31 + 8 =
  863 B**; decoder **752 + 22 + 32 + 8 = 814 B**. Separate residency is already
  granted. Even removing cold init/wipe/finish code with free relocation leaves
  feed/pull closures plus tables/work/stack of **691 / 657 B**, exceeding the
  target by **179 / 145 B** before loader or caller glue. These are current
  implementation footprints, not universal lower bounds for every codec.
- The private 16-KiB machine maps no device RAM and guards every data access,
  but loads code over the BIOS region. It is not a bootable receiver. The
  28 architectural register bytes are inventoried; caller saves and BIOS/NIC/
  IRQ stacks are additional obligations. No phase reads execute. Ordinary
  rounded storage would take two sectors per direction before a loader; no
  phases are packaged or FAT capacity claimed.
- Maximum-case encoding executes **4,994,344–7,506,448 instructions** and
  decoding **5,288,529–8,353,208**, including component initialization and
  finalization. The uncalibrated campaign model gives **23.25–38.57 s** encode
  and **26.98–46.51 s** decode at 4,772,728 Hz, before crypto, caller, network,
  BIOS or disk work. These are target instruction/model results, not host
  elapsed times, physical timing, or a shipping performance claim.
- Two equal-length invalid-tag fixtures differing in one ciphertext byte
  execute **325,687 versus 25,363 encoder instructions**. Both independent
  AEAD oracles reject the original ciphertext/tag; no decoder is invoked.
  The work differs at equal public fragment cuts, so an immediate-return
  ACK/poll path would inherit it. Six detailed cases and 256 byte mutations
  cover valid-text and malformed paths. A finite total-work bound and delayed
  publication do not prove an indistinguishable receive schedule. Deferred
  bit flushing and real CPU/I/O/IRQ timing still need a new scheduling proof.
- Eighteen explicit malformed/overlength cases, sixteen journal-corruption
  cases and ten interrupted encode/decode erasure cuts pass their bounds and
  cleanup checks. The explicit leaf clears journal, workspace, expired stack
  spills and GP registers. It does not compose Ctrl+ESC, ENV, reconnect,
  committed context or full TLS retirement. The codec is not an integrity
  check, and subset rejection must not become a product semantic cap.
- Fresh read-only layout/core/FAT, application-record hostile-input and
  product reconnect/replay gates pass, including exact-16-KiB rebuild and the
  packaged 512-KiB ready turn. No shipping speed, RAM, trust, entropy, display,
  NIC or phase-read change follows; live acceptance is not rerun.

Next in-scope question: can a smaller byte-oriented grammar/coder fit its active
code/work while providing a content-independent receive schedule for arbitrary
pre-tag input? Splitting this codec inside byte calls instead owes explicit
loader, I/O and fixed scheduling costs. Either route still needs full parser,
type/padding, tool/ENV/cancel, network/crypto and target-budget composition.
This result does not prove every 512-B codec or every 16-KiB receiver impossible.
No effect cap, floor change, peer-packing assumption or maintainer product
decision is introduced. No next spike is started in this OPT-011 context.

### OPT-012 — Test a byte-oriented codec and fixed receive schedule

- Wishes: 2 reliability prerequisite, with 5, 6 and 10 accounting.
- Question: can a byte-oriented UTF-8 state machine replace OPT-011's scalar
  conversion and deferred-bit work, retaining the hard subset in at most
  14,016 journal bytes with at most 512 additional code/work/stack bytes and
  an input-independent public receive schedule before tag authentication?
- Baseline: unchanged `de9cf53`; OPT-011 proves 14,008 journal bytes but uses
  863/814 B for full encode/decode components, or 691/657 B for active
  feed/pull closures with free cold-code removal. Equal-length invalid-tag
  records take 325,687 versus 25,363 encoder instructions. No receiver is
  accepted; full record-packing independence remains required.
- Allowed surface: this ledger and isolated arguments, assembly, oracles and
  reports under `build/optimization-campaign/OPT-012/`. Product sources,
  shipping artifacts, earlier evidence and user/VM state remain read-only.
  Keep all campaign invariants. No helper, new runtime module ABI, device RAM,
  writable scratch, unproved peer replay, semantic cap or raised floor.
- Required evidence: bind sources/artifacts; exact worst-case journal bound
  including partial-byte/scalar state and normalization; `cpu 8086` encoder
  and decoder with independent byte-order/round-trip and hostile-input checks;
  count active/cold code, constants, workspace, registers, stack and phase
  loads. Bound work across every input byte, including malformed sequences
  and deferred normalization, and test equal-length invalid-tag records.
  Any schedule must account for its real code, timer/CPU/IRQ/I/O assumptions;
  host time or a padding model alone cannot certify target wire timing.
  Authentication stays over original ciphertext. A positive subset component
  still needs full parser, type/padding, tool/ENV/cancel, network/crypto and
  complete 16-KiB lifetime composition before product integration.
- Exit: a justified executable component meeting these targets, or a bounded
  negative result quantifying which part of this construction fails and what
  remains unproved. Do not infer a universal impossibility from one encoding.
- Status/disposition: **bounded negative complete in the existing campaign
  context**, explicitly authorized after OPT-011. The executable byte codec
  meets the journal bound and reduces code/work, but still misses 512 B. The
  emitted IRQ gate proves only its conditional release behavior, not a real
  receiver deadline or wire schedule. No product construction is accepted.
  Evidence is under `build/optimization-campaign/OPT-012/`; start with
  `REPORT.md`, `SECURITY.md`, `size-proof.json`, `independent-audit.json`,
  `roundtrip.json`, `work-bound.json`, `security.json`, `gate.json`,
  `footprint.json` and `final-checkpoint.json`.

Findings and accounting:

- Fresh isolated NASM runtime/listing and eight driver binaries match shipping
  artifacts. Runtime remains 150,016 B / 293 sectors, SHA-256
  `f3844b03da73c4b76772be45566ced67c0d1cff3dbc3c1c09791118bd814f228`;
  FAT 308/309 and arena/context 96/96 B. All 636 tracked files, user/VM state,
  shipping artifacts and 205 earlier evidence files are preserved. No VM,
  provider request, product edit, commit or push occurred.
- Nine byte-grammar states replace scalar reconstruction. A leading byte
  selects width and weighted head; each continuation uses one uniform event.
  Counts remain the witness superset 91 / 1,888 / 61,440 / 1,048,576, including
  66 noncharacters beyond the strict witness. A five-byte header records input
  length, payload length and initial state; partial scalar ends are encoded in
  order without raw prefix/suffix arrays. This is not a product semantic cap.
- Exact rational interval bounds give **14,004 B**, including termination,
  alignment, 16 look-ahead bits and up to three bytes of incomplete-scalar
  credit. The normalized range remains at least 16,386; each complete scalar
  retains at least `114^-width`. At 16,384 input bytes there are at most 111,970
  normalizations. The charged four-byte pending counter accommodates 111,971
  including termination. The 14,016-B journal has twelve spare bytes.
- Independent enumeration checks all 1,111,995 superset scalars, reproduces
  the strict 111,783-bit / 13,973-B minimum, validates all 2,304 state/byte
  transitions with an independent UTF-8 decoder and actual encoder/decoder,
  and checks 15,040,206 interval cases across 306 cumulative classes. Sixty-six
  round-trips cover all ASCII/two-byte scalars, 272 wider edges, 20 record cuts,
  boundary lengths and six maximum-length cases. Largest observed frame is
  **13,984 B**, distinct from the proven bound.
- Every input byte, including malformed data mapped to valid dummy transitions,
  executes at most two arithmetic events and **14 normalizations**. The error
  latch does not skip subsequent public-length work. Whole deferred output
  bytes use bounded REP STOSB; 144 directed tests cover both bits, every partial
  alignment and pending counts through 111,971. Conservative per-byte CFG
  bounds are 24,040 encoder / 2,528 decoder instructions. Those internal-state
  tests and instruction bounds do not prove physical deadlines or reachability
  of every injected state.
- Full encoder code/constants/work/owned stack is **673 + 105 + 19 + 8 =
  805 B**; decoder **596 + 101 + 17 + 8 = 722 B**. Favorable active closures
  with free cold-code removal are **658 / 588 B**, over 512 by **146 / 76 B**.
  Active decode uses its static six-byte call/push depth; its full wipe owns
  eight bytes. The active savings over OPT-011 are 33 / 69 B. This measures
  one implementation and is not a universal lower bound for every codec.
- Maximum-length cases execute **4,296,482–5,235,138 encode instructions** and
  **4,320,588–5,323,474 decode instructions** including init/finalization. The
  uncalibrated model gives **19.67–24.88 s / 22.07–28.48 s** at 4,772,728 Hz,
  before caller, AEAD, BIOS/IRQ, NIC, gate waits or disk. No shipping speed or
  physical timing claim follows. Registers, tables, workspace and stack are
  inventoried; no phase loader/read executes and no FAT space is claimed.
- Two 1,046-byte invalid-tag records differing in one ciphertext byte execute
  **336,773 versus 337,856 encoder instructions**; a valid-ASCII mutation also
  changes work. Equal public 128-byte cuts differ. Six detailed cases and 256
  mutations are rejected by two original-ciphertext AEAD oracles; no target
  decoder runs for them. Eighteen malformed/overlength, sixteen corrupt-journal
  and ten interrupted erasure cases pass their bounds. Erasure remains a
  caller-invoked component leaf, not full TLS/ENV/Ctrl+ESC/reconnect retirement.
- The separate emitted IRQ gate costs **110 B code + 8 B state**. It chains
  IRQ0, canonicalizes GP/FLAGS, then uses STI/HLT for a public deadline. Eight
  on-time arrival cases release at the same tick; three late cases reject;
  all restore the vector. This assumes work arrives at least two ticks early,
  bounded BIOS behavior, the same external IRQ history and gated caller I/O.
  Its synthetic IRET handler and separate overlapping test map do not prove
  those conditions for the product. Adding it already raises active totals
  to **782 / 712 B**, including only the additional six-byte hardware IRQ
  frame and still excluding real BIOS/NIC stack, loader and caller costs.
- Codec tests preserve IVT/BDA and guard exactly 16 KiB of conventional RAM,
  but their code overlaps the real 0600 handoff; no full receiver is composed.
  Fresh read-only layout/core/FAT, hostile application-record and reconnect/
  replay gates pass, including exact-16-KiB reconstruction and the packaged
  512-KiB ready turn. No live acceptance, trust/entropy, NIC/display, product
  floor, phase-read or complete zeroization claim is changed.

Remaining in-scope work needs a materially smaller active construction or an
explicitly costed phase schedule before full parser, type/padding, tool/ENV/
cancel, network/crypto and conventional-RAM lifetime composition. This result
does not prove either route impossible. No effect cap, floor change, peer
replay assumption or maintainer product decision is introduced. No next spike
is started in this bounded OPT-012 task.

### OPT-013 — Compact the preserved model cache and audit reconstruction cost

- Wishes: 2 reliability prerequisite, with 5, 6 and 10 accounting.
- Question: can the existing 64-B model/reasoning/prompt cache be represented
  in 31 B with exact request-visible behavior, no new input restriction or
  media dependency, and does the saving reopen the near-full receiver budget
  after reconstruction code and scratch are charged?
- Baseline: unchanged `de9cf53`; OPT-010's named 542-B preserved ranges plus
  a 512-B phase slot exceed the optimistic authenticated-cut ceiling by 33 B,
  or by 162 B with its loader/sampler. OPT-012's active codec remains 658/588 B.
  The current model cache stores up to 29 model bytes, a fixed JSON fragment,
  one of six supported efforts, a terminator and a live prompt-length byte.
- Allowed surface: this ledger, isolated evidence under
  `build/optimization-campaign/OPT-013/`, and correction of the existing
  `tools/check-tls13-product-config.py` oracle if its expected cache format is
  stale. Runtime sources, shipping artifacts, prior evidence and VM/user state
  remain read-only. No packed cache is integrated into the product in this spike.
- Required evidence: bind current sources/artifacts; execute the exact emitted
  cache publisher and request consumer; check every model length and effort,
  default/missing effort, malformed metadata, maximum values and preservation
  of credentials/prompt state. Implement bounded `cpu 8086` pack/restore leaves,
  guard memory/stack, check erasure and account code/constants/scratch plus all
  reload lifetimes. Audit why optional config files, existing TLS state,
  committed context and cancellation do or do not supply other free storage.
  Repair and validate a stale baseline checker without changing runtime behavior.
- Exit: a validated compact cache component with an exact lifetime/budget
  reconciliation, or a bounded negative finding; neither alone is a full
  receiver or a shipping RAM gain. Continue the campaign from the remaining
  quantified obstacle, keeping the record-packing and lifecycle requirements.
- Status/owner: **complete in the existing campaign context**. Validated
  isolated component and repaired checker checkpoint; the complete receiver
  remains open. No commit or push is authorized or performed.
- Result: a 31-B descriptor (29 model bytes, five-bit length/three-bit effort,
  prompt byte) restores the exact emitted V publisher's model/reasoning tail
  for the actual R bounded consumer. A reverse leaf recovers length/effort from
  that tail and repacks it, so repeated use needs neither retired config fields
  nor another persistent metadata byte. All 33 saved bytes are needed again
  while expanding into the existing 64-B cache. Full pack/restore/repack/erase
  payload is 414 B: 340 executable + 74 tables, with 8 B owned software stack.
  Caller mode, loading, IRQ/abort continuation and request buffers remain owed.
- Component evidence: 721 accepted repeated-use cases; all 256 metadata values
  (180 valid / 76 reserved); 40 bad model/effort/embedded-NUL cases; 309
  interrupted pack cuts and 1,519 restore/repack cuts; 38 malformed expanded
  tails. Guards keep IVT/BDA, handoff, credentials/context and other memory
  intact in private exact-16-KiB mappings. No original config reads are allowed
  during restore/repack; owned-region/spill/register erasure passes. Interruptions
  invoke a test ABI, not a product IRQ/abort scheduler. Metadata is not an
  integrity tag or TLS authority. No live request or product integration occurs.
- Target counts: pack 56–308, restore 179–310, repack 379–1,022 instructions;
  no calibrated elapsed-time claim. Current emitted V/R/X source sizes are
  223/1,527/1,531 B (one/three/three sectors). The isolated component makes zero
  phase reads; its single-page packaging and safe scheduling remain hypothetical.
- Budget: named preserved bytes fall 542 -> 509. With a 512-B phase this is
  exactly OPT-010's optimistic 1,021-B ceiling, before loader, work and stack.
  Existing 127-B controller + 2-B sampler leave a **129-B deficit**, down from
  162 B. With OPT-012's actual 14,004-B journal and no CPU storage credit,
  BIOS/handoff/arena/named-state/phase/controller/sampler need **16,576 B**,
  already **192 B over** before stack or crypto work. The 658/588-B active
  codec alternative is still 209/139 B over before networking/authentication.
  Another 330 B of reconnect/tool state and the 4-B old IRQ vector were already
  omitted from the optimistic bound; removing them cannot be credited twice.
  Optional media, arbitrary credential bytes, live application keys, committed
  context, and the existing ESC continuation supply no demonstrated free home.
  This is not universal impossibility or a shipping 33-B gain.
- Tooling checkpoint: the existing config checker's nominally valid 63-B model
  exceeded the current 29-B limit and its raw-cache expectation was stale.
  `tools/check-tls13-product-config.py` now exports current NASM symbols and
  validates the emitted model/reasoning tail, exact OpenAI/effort admission,
  overlapping 192-B credential copy, guards and DF/return behavior in 16 KiB.
  It passes **482 cases (465 accepted), stack <=4 B**. This checker is the only
  tracked code edit; runtime sources and the pre-existing worktree remain intact.
- Validation: fresh private `make ... all` and `make ... inspect` pass, including
  the ordinary 286 module/tail dependencies. A copied report first rejected its
  different private prefix path; the authoritative builder regenerated that
  report and the unchanged path checks passed. Runtime, three floppy images,
  both BASIC helpers and all eight drivers match the original build. Fresh
  layout/core/FAT/app/reconnect gates and independent driver assembly pass.
  No live timing, entropy, NIC/display, zeroization-composition or product
  acceptance claim changes. FAT remains 308/309 and arena/context remains 96/96 B.
- Evidence: `build/optimization-campaign/OPT-013/REPORT.md`, `binding.json`,
  `cache-tests.json`, `restore-cuts.json`, `source-audit.json`, `budget.json`,
  `build-checks.json` and `final-checkpoint.json`; prior evidence is read-only.
- Checkpoint disposition: pause at the validated checker checkpoint under the
  campaign rule, respecting the explicit no-commit/no-push instruction.
  Proposed checker-only message for a later maintainer decision:
  `test: align OpenAI config cache gate with current wire format`.
  Overall completion remains approximately **20%** (rough range **15–30%**).
  The next controller action is a complete receive/control lifetime schedule
  that addresses the measured loader/state and codec deficits while preserving
  authentication, record packing, tool/ENV/cancel and bounded reconnect. Do not
  integrate this cache alone and describe the full-record receiver as fixed.

### OPT-014 — Integrate the isolated application ChaCha rotations

- Wishes: 2, with 1, 5, 6 and 10 regression/accounting. The maintainer approved
  a focused product-improvement checkpoint before returning to the full-record
  receiver architecture. Prior rejected constructions and their evidence remain
  intact; this does not claim their reliability problem is solved.
- Question: does enabling the isolated inline byte-permutation rotations in
  product application K preserve exact ChaCha/record behavior and improve live
  original-speed dialogue processing without increasing RAM, stack, FAT sectors
  or reads, while leaving the already-optimized handshake implementation intact?
- Baseline: `de9cf53`, plus the preserved OPT-013 checker repair. K is 5,306 B
  / 11 loaded sectors; runtime 150,016 B / 293 sectors, FAT 308/309, arena/context
  96/96 B. OPT-005's isolated candidate has K 5,311 B and removes 1,409,760
  instructions/REP elements from its complete fixture, or 3.286843 modeled
  seconds (12.4%). These are prospective fixture results, not live speed claims.
- Allowed surface: product-K include selection in `boot/core.asm`, scoped
  rotation logic in `boot/core/chacha20.inc`, a focused persistent regression
  gate and its Makefile wiring, this ledger, and evidence under
  `build/optimization-campaign/OPT-014/`. Regenerate normal build artifacts.
  Keep handshake/286 crypto behavior, record limits, spool/parser semantics,
  native tools/ENV, config, drivers and all security boundaries intact.
  Preserve prior evidence, the existing checker repair and pre-existing
  architecture/VM/user state. Use isolated VM/profile copies for live gates.
- Required evidence: bind current source/artifacts; compare exact emitted K
  against the isolated prototype; independent known-answer/random/carry/bit
  ChaCha tests with arbitrary caller CX, memory/register/stack guards and hostile
  record/retirement checks; complete fixture attribution and binary/phase/read
  reconciliation. Pass fresh make/inspect and current TLS offline gates before
  live claims. Measure matched 4.77 MHz / 16 KiB read-only dialogue, distinguish
  provider/record-geometry variation and existing record-cap failures, and run
  affected seven-NIC, reconnect, display, direct32 and conforming286 regressions.
  Do not accept a passing answer/DPI as proof of immediate session reuse.
- Exit: a validated working product checkpoint with a narrowly supported live
  improvement, or retain the bounded result and undo only this spike's product
  edits if the benefit or required compatibility cannot be established.
- Status/owner: **complete as a narrow local performance checkpoint** in the
  existing campaign context.
  Retain the isolated product change locally. No commit or push is authorized.
  Exploration coverage remains approximately **35%** (25–45% range); this
  closes one investigated implementation avenue rather than an entire wish.
- Mechanism/result: select the existing byte-permutation rotations for product
  application K and inline ROL8 inside ROL12 to avoid a nested call. The block
  entry clears internal CX; public caller CX and registers remain preserved.
  The handshake's optimized implementation is unchanged. K grows 5,306 ->
  5,311 B, still 11 loaded sectors. Runtime stays 150,016 B / 293 sectors, FAT
  308/309, arena/context 96/96 B, with no added reads or stack. All eight driver
  files and handshake/286 crypto bytes are identical; other phase differences
  are only relocated calls into K.
- Deterministic evidence: the persistent emitted-block gate passes 431
  independent known-answer, random, carry and key/nonce-bit cases with arbitrary
  caller CX and register/memory/stack guards in exactly 16 KiB. Each block drops
  from 22,786 to 17,506 instructions/REP elements (23.17% fewer), with the same
  30-B software stack. Both complete runtime and floppy images exactly match
  OPT-005's corresponding baseline and inline prototype. Only after binding all
  images and inputs, reuse that earlier complete-fixture execution: 1,409,760
  fewer instructions/REP elements and 15,678,240 fewer modeled cycles, about
  3.3 seconds / 12.4% of its CPU model. Request, sealed records, response,
  rendering, retirement, loads and reads agree; fixture stack stays 62 B.
  This fixture was not reexecuted; BIOS/NIC/I/O/provider time is excluded.
- Fresh make, inspect, BASIC helpers and all 19 recorded build/offline commands
  pass, including current product pack, layout/dispatch, application bounds,
  hostile record/retirement, reconnect/replay, config, cold-send, FAT, sampler,
  RAM lifetime, warm restart, FO/authentication and 286 module/controller gates.
  Fresh serialized 286 models pass at 8.0740 / 9.0627 s, with their existing
  resident/I/O/complete-offline-auth/live-product exclusions.
- Matched read-only 4.77 MHz / 16 KiB 3c503 first-answer observations measure
  submission-to-DPI at 47.291 s baseline and 42.518 s candidate (4.772 s lower).
  Both return correct `fortytwo`; each receives 19 records, with 11,836 versus
  11,833 wire bytes and 7.315 versus 7.296 s to the first server record. This
  is one close-workload observation with two-second polling and small geometry
  differences, not fixed-work attribution or a universal percentage speed claim.
  Both immediate second answers fail on the existing record cap (maximum wire
  records 2,944 / 2,917 B). Keep those failed pairs; text/DPI do not certify
  post-answer session health.
- Seven-NIC first-answer observations are complete and visually inspected.
  NE2000, the 3c501 repeat, NE1000, Novell NE1000 and WD8003E pass the named
  single-answer/handshake/record-bound/read-only gates. WD8003EB displays the
  correct answer but fails the bound on a 2,942-B wire record. All seven have
  correct first text, including the failed 3c503 pair, but the matrix is not a
  universal dialogue/reuse/reconnect pass. Direct 32-KiB NE2000 passes its
  single-answer, handshake, record-bound and read-only gates.
- Retained startup limits: one candidate 3c503 launch never establishes Seed
  entry (BIOS `1C 301`) and is invalid for product/timing attribution. The local
  evidence wrapper now requires the ROM BASIC prompt before typing. The first
  3c501 attempt fails before captured TLS payload at setup `00/12`; baseline
  control and one candidate repeat pass. Its cause remains unestablished.
  Identical cold/driver bytes and the post-TLS application-call placement isolate
  the changed code statically; this is an inference, not an instruction trace.
- The 16-KiB MDA short-prompt case returns correct first text, then fails the
  immediate second answer on 2,537-, 2,518- and 4,251-B wire records. DPI returns
  without `ninetynine`; the planned third-turn idle gate is never reached.
- The first separate NE2000 idle case passes first-answer bounds, then fails
  after 500 seconds idle. Its old session sends 369 B 3.939 s after submission;
  the peer RST arrives 7.485 ms later. No new Seed-profile TLS flow or second
  answer appears; DPI returns. Cause remains unestablished. The baseline
  control and one bounded candidate repeat both return correct second answers
  through four strict flows, but their first answers already exceed the cap
  (4,251 / 4,152 wire bytes). Thus they show recovery after retirement and
  cannot isolate the original clean-session reset failure. All failed verdicts
  remain failed; no more repeats were run and no gate was weakened.
- The read-only 6 MHz / 512 KiB 286 passes both answers, 500-second idle,
  strict four-flow topology, independent ML-KEM/X25519/hello/ticket checks,
  record bounds and image preservation. Finished intervals are 8.0960 / 8.6009
  / 8.1525 / 8.5964 s. Its existing analyzer accepts the closed stale request
  only after the complete ordered reconnect sequence.
- No-card CGA, no-card MDA and no-driver NE2000 ROM BASIC checks pass the
  expected clean-failure and read-only-image gates. Screenshots show the correct
  errors and retry/restart menus. This adds boot/menu coverage, not retry-key,
  warm-restart-key or physical audio testing. The no-driver test image uses the
  exact candidate runtime and normal FAT builder.
- Disposition: retain the independent application performance change with the
  stated evidence and open compatibility limits. This does not qualify full
  receiver/reuse/reconnect reliability. The clean-session 8088 failure is not
  proven to be a regression or pre-existing; isolate it before claiming that
  route is qualified. No physical entropy credit or product acceptance claim
  changes. The existing OPT-013 checker repair, user state and prior rejected
  prototypes remain separate and preserved.
- Evidence: `build/optimization-campaign/OPT-014/REPORT.md`, `offline.json`,
  `candidate-binding.json`, `fixture-reconciliation.json`,
  `matched-first-turn.json`, `nic-matrix-summary.json`, `live/` and `recovery/`.
  `final-checkpoint.json` binds the validated source and shipping artifacts, all
  17 live/three recovery observations, pre-existing user state and 412 unchanged
  prior evidence files. HEAD is unchanged and the index empty.
- Proposed message: `perf: use inline ChaCha rotations for application records`.
- Next after the maintainer continues: investigate isolated TLS dead-code
  cleanup. Keep cache/codec/overlay integration with the full-record receiver
  and receive/control lifetime design; prefetch requires separate timing.


### Reconciliation after OPT-014

With explicit maintainer approval, the isolated ChaCha checkpoint was committed
as `28705e2` (`perf: use inline ChaCha rotations for application records`). The
commit contains only Makefile, core.asm, chacha20.inc and the persistent block
gate. Campaign/architecture Markdown and the prior OPT-013 checker repair remain
local; pre-existing VM/user state is preserved. Nothing was pushed. OPT-014's
pre-commit bindings remain immutable historical evidence. The maintainer asked
to continue with the next scoped improvement.

### OPT-015 — Remove the uncalled application SHA/HMAC copy

- Wishes: 6 and 5, with 2 and 10 accounting; wish 4 receives no sector-saving
  credit while the fixed K file slot remains unchanged.
- Question: can removing only application K's uncalled 1,801-B SHA/HMAC copy
  reduce its load from eleven sectors to seven while preserving exact live
  application behavior, all security/record/retirement boundaries, the handshake
  images, current memory layout and the deadline-sensitive FAT geometry?
- Baseline: committed `28705e2`, plus the preserved OPT-013 config-checker repair.
  K is 5,311 B / eleven loaded sectors within a fixed fifteen-sector file slot.
  Runtime remains 150,016 B / 293 sectors, FAT 308/309, arena/context 96/96 B.
  OPT-006 removed this copy in a rejected larger-spool construction; that
  construction's other changes and reliability claims are not included here.
- Allowed surface: only the product application include in core.asm and its
  explanatory comment, narrowly necessary existing gate adjustments if actual
  emitted-address assumptions are stale, this local ledger, and isolated
  evidence under `build/optimization-campaign/OPT-015/`. Regenerate ordinary
  artifacts. Keep legacy/handshake SHA implementations, spool/record limits,
  phase IDs/file placement, config/native tools/ENV, driver and security logic.
- Required evidence: bind all current source/artifacts/user state and previous
  evidence; establish zero callers of the removed copy; reconcile emitted
  relocation and phase tables; compare the exact full request/record/parser
  fixture, hostile/retirement/tool/reconnect gates, register/stack/RAM and read
  accounting. Fresh make/inspect/BASIC and current TLS offline gates precede
  affected original-speed NIC/display/direct32/286/recovery observations.
  Keep record-cap failures and the unexplained OPT-014 clean-session reset
  distinct; do not claim this cleanup resolves either. An elapsed speed claim
  requires a close-workload comparison and explicit provider/geometry limits.
- Exit: a narrowly validated local cleanup/read-reduction checkpoint, or revert
  only this spike's edits if removal changes behavior or does not reduce the
  actual loaded work. Record negative results and select the next bounded
  question under the campaign policy. Do not commit or push this new spike
  without separate maintainer approval.
- Status/owner: **validated local checkpoint; awaiting maintainer commit approval**. Investigation
  coverage starts at approximately **35%** (rough 25–45% range). No extra
  runtime RAM, broader receiver integration or physical entropy credit is claimed.
- Initial evidence: product pack-base assembles with K at 3,510 B / seven
  sectors. Removing the first include exposed the ChaCha gate's forty-line
  listing lookahead; it now uses the actual K phase table for file/load geometry
  and checks the complete rounded load. The standalone app-oracle image still
  uses the historical controller, so its SHA dependency is retained behind the
  non-product conditional. No app-oracle behavior or shipping record limit
  changes. The first two failed build attempts are retained under OPT-015;
  the corrected build/offline run passes all nineteen recorded commands.
- Built/frozen result: K is 3,510 B, seven loaded sectors; fixed slot/FAT,
  arena/context and all eight drivers are unchanged. Emitted comparison covers
  all 1,523 surviving K instructions, 20 internal relocation sites and 16
  external/key sites; only K metadata changes from eleven to seven sectors.
  All other phase bytes and floppy bytes outside the runtime are identical.
- Five fresh full-scheduler/fragmentation/forgery/oversized-record fixtures pass.
  Exact dialogue reads fall 28 -> 24 sectors, transitions 9 -> 8, track steps
  stay 76; only K LBAs 22–25 disappear. Outputs, state and 62-B software stack
  agree. CPU work changes by only 20 instructions/260 modeled cycles, so the
  claim is reduced I/O, with physical elapsed savings unmeasured.
- All nineteen fresh build/offline commands pass. The first serialized286
  attempt fails its initial ML-KEM benchmark; its image/payload are byte-identical
  to OPT-014's passing component. One bounded private-profile control passes
  all eight components with exact prior payload/image hashes and 147/165 ticks
  (8.0740/9.0627 s). The failed attempt remains recorded with cause unestablished;
  it contains none of the changed application K code. Live results are recorded below.
- Live progress: all seven original-speed read-only NIC profiles return correct
  first text/DPI and pass strict fresh/resumed wire checks; worst fresh Finished
  is 11.2213 s. Five named single-answer cases pass. 3c503 and WD8003EB stay
  failed on 4,251- and 2,942-B wire records despite visible correct answers.
  NE2000/NE1000/Novell greetings include garbled non-ASCII glyphs; no Unicode
  rendering claim follows. The direct 32-KiB NE2000 single-answer/wire/bound/
  read-only case passes, with the same greeting glyph limitation.
- The 16-KiB MDA short pair returns `fortytwo`, then fails the immediate second
  answer on 3,740- and 2,545-B wire records. DPI returns without `ninetynine`.
  The failed capture/screenshot and the owned-harness interruption after this
  conclusive failure remain explicit. No-card CGA/MDA and no-driver NE2000
  pass boot/menu/read-only checks; these do not exercise recovery keys or audio.
- The separate 8088 idle case has a correct, bound-clean first answer frozen
  before its 500-second idle. It then sends 369 B on the old session 2.928139 s
  after the second submission; peer RST follows in 12.060 ms. No new Seed TLS
  flow or `ninetynine` appears, and DPI returns. The record cap passes. A bound
  comparison confirms the same symptom in OPT-014's original clean-session
  failure (3.938602 s /7.484913 ms), so it predates SHA cleanup. Its cause and
  whether it predates the earlier rotations remain unknown. No further 8088
  control was run; cap-contaminated earlier controls retain their limitations.
- The read-only 6 MHz /512 KiB 286 passes both answers, 500-second idle,
  strict four-flow reconnect topology, record bounds and image preservation.
  Finished intervals are 8.0963 /8.5989 /8.1232 /8.5997 s. The unchanged analyzer
  accepts the unanswered stale request only after the complete ordered
  reconnect, not as an ordinary successful round.
- Disposition: retain the isolated cleanup/read reduction with the documented
  limits. It does not qualify full receiver/reuse/reconnect acceptance, add
  user arena/context, free a FAT sector or earn physical entropy credit. The
  initial serialized failure and all failed live cases remain explicit.
- Evidence: `build/optimization-campaign/OPT-015/REPORT.md`, `offline.json`,
  `candidate-binding.json`, `relocation.json`, `models.json`, `io-accounting.json`,
  `serialized-comparison.json`, `nic-matrix-summary.json`,
  `idle-reset-comparison.json`, `live/` and `recovery/`. `final-checkpoint.json`
  binds all 11 live/three recovery observations, the two expected source changes,
  shipping artifacts/eight drivers and 882 unchanged prior evidence files.
- Proposed message: `perf: stop loading unused application SHA code`.
  OPT-015 remains uncommitted; nothing was pushed. Exploration remains
  approximately **35%**, with the same rough **25–45%** range.
- Next after the maintainer continues: trace the 8088 clean-session
  send/reset/retirement path to explain why it returns to DPI without the
  bounded reconnect. The two bound-clean observations make this a concrete
  reliability question ahead of further unused-prefetch timing. Keep
  cache/codec/overlay integration with the full receiver/control lifetime design.


### Reconciliation after OPT-015

With explicit maintainer approval, OPT-015 was committed as `88175d7`
(`perf: stop loading unused application SHA code`). Only core.asm and the
existing emitted-block checker entered the commit. Its reviewed checkpoint,
source/image identities and all previous evidence were rechecked before staging;
no rebuild was needed because the validated source and artifacts were unchanged.
Campaign/architecture Markdown, the earlier OPT-013 config-checker repair and
pre-existing VM/user state remain local. Nothing was pushed. OPT-015's final
checkpoint and evidence remain immutable historical records.

The maintainer has explicitly tabled diagnosis of the intermittent 8088
idle-reconnect failure. Its cause remains unresolved and its existing evidence
and compatibility limits stay recorded. Do not select reset diagnosis or more
failure-isolation repeats as the next campaign work; this direction supersedes
the recommendation at the end of OPT-015. Deferral does not close the issue or
turn a failed observation into a pass.

The next selected question is the redundant request-phase load before DPI input.
OPT-005's isolated bypass eliminated three sector reads, but did not measure
elapsed benefit; a seek moved to the next submission. Evaluate the full cycle
before deciding whether this is worth product integration. Once that bounded
question is settled, profile the largely unexplored 8088 offline-proof spans
(approximately 154.6 s first proof and 69.4 s resumed proof in the entry baseline).
Exploration coverage remains approximately 35% (rough 25–45%).

### OPT-016 — Measure the redundant DPI request-phase prefetch

- Wishes: 6 and 2, with whole-route accounting for 10.
- Question: does removing the request-phase prefetch before the input prompt
  reduce complete 16 KiB dialogue work and observed wait, without moving the
  same cost into the next submission or changing prompt, tool/ENV, retirement
  and security behavior?
- Baseline: committed `88175d7`, plus the preserved OPT-013 checker repair.
  OPT-015's bound complete dialogue fixture reads 24 sectors with 8 track
  transitions / 76 steps. The old OPT-005 isolated bypass saved three reads on
  its then-current baseline, but duration and complete consecutive-turn timing
  remain unmeasured. A new 24 -> 21 read result is a hypothesis until rerun.
- Allowed surface: start with isolated evidence/measurement only under
  `build/optimization-campaign/OPT-016/` and this ledger. The candidate is the
  request-helper preload in `targets/ibm_pc_5150/boot/phases/dpi.inc`; preserve
  its save-prep order, readiness semantics, native auto-continuations and all
  hard invariants. Consider a product edit only after the complete-route
  measurement establishes a worthwhile benefit. Do not reopen the deferred
  reconnect diagnosis or integrate cache/codec/receiver prototypes here.
- Required evidence: fresh baseline binding; exact actual-code fixtures across
  consecutive turns with reads/loads/seeks and state/output/stack comparisons;
  distinguish prompt-restoration wait from next-submit wait and exclude user
  typing time. Include normal cached 32 KiB+ behavior and tool/ENV paths in the
  lifetime check. A retained product change requires the campaign's relevant
  build/offline/live regression gates; do not repeat broad live matrices for
  a hypothesis that can first be rejected by deterministic evidence.
- Exit: a measured, narrowly validated product improvement, or a bounded
  negative finding if the work only shifts or the benefit is not worthwhile.
  Record either result and then select the offline-proof profiling question.
- Status/owner: **complete; source cleanup committed with this checkpoint**,
  in the existing campaign context. The private baseline is byte-bound to the
  accepted HTTP/2 runtime; the old HTTP/1 counts above are historical.
  The maintainer's later cleanup request supersedes the measured deferral below.

#### OPT-016 measurement on the accepted HTTP/2 runtime

Twelve private actual-code runs compare the exact committed runtime against a
single layout-preserving branch over the DPI prefetch. All other bytes stay
identical. Two text turns read 145 -> 142 sectors; write/execute/read plus its
answer and the next human turn read 404 -> 401; a native `save_env` attempt on
write-protected media, its continuation and the next human turn read 223 -> 220.
Each pair removes three prompt-restoration reads, with no additional next-submit
work. Track transitions and total head steps do not change. The corresponding
cached-loader fixtures read 56 -> 56, 170 -> 170 and 91 -> 91 sectors, saving
only a RAM copy. These cached cases exercise the canonical 32 KiB cache with
the fixture's 16 KiB stack/arena, not a new full 32 KiB live acceptance.

The request documents, rendered output, display, live state/key/context/arena
hashes, native execution count, ENV write attempts, stack and segment/DF
contracts match at both returned prompts. Uncached instruction-hook counts drop
by only 100–103 among 4.31–14.14 million; cached counts by 802–805. Counts include
REP terminal hooks and external-leaf entries; no elapsed-time or calibrated
cycle saving has been established. The prototype uses the same sectors and RAM.

Disposition: **measurement complete; defer this small standalone integration**.
The 0.7–2.1% read-count reduction is real in these fixtures, but gives no seek
reduction, cached disk benefit or recovered FAT sector. It does not justify
another product phase-loading change and full live NIC matrix before profiling
the much larger unexplored offline-proof spans. This is a prioritization
judgment, not a claim that three removed reads have zero latency. No shipping
source changed and no live VM was started. Evidence: `OPT-016/prototype-binding.json`,
`measure.py`, `comparison.json`, and the twelve per-case reports. Continue with
OPT-021; revisit prefetch when it can accompany a larger measured phase-loading
improvement. Do not promote the old HTTP/1 24 -> 21 estimate to this baseline.

#### OPT-016 source integration

The maintainer explicitly requested the small OPT-016 cleanup before a fresh
context for the next optimization. This supersedes the prioritization deferral;
it does not authorize a commit or push. The candidate removes only DPI's
request-helper prefetch and its now-unused failure branch/macro. Save preparation
still precedes input or native continuation; the resident scheduler retains the
actual request load and its failure handling. Validation must bind the rebuilt
source candidate, rather than treating the earlier binary bypass as acceptance.
The source candidate is
`2e5d631fa81bb575343fb52782195672e0fc3e4d797a905c9142b329cf3e65b1`.
Only runtime sector 201 (DPI) changes; its emitted code shrinks from 511 to
480 bytes, with the same one-sector padding, 150,016-byte runtime, RAM contract
and FAT geometry. The full build, inspection, BASIC timer-quarantine checks,
18 HTTP/2 composition gates and 13 standalone RAM/config/erasure/cold-send gates
pass. All eight reassembled serialized 286 timing payloads are byte-identical
to the accepted measurements; those prior timings are retained, not rerun or
presented as new DPI timing.

Six source-candidate comparisons confirm the measured 145 -> 142, 404 -> 401
and 223 -> 220 uncached reads, with unchanged cached read counts, seeks and
both returned-prompt snapshots. Source removal saves 102–108 instruction hooks
uncached and 804–810 cached; these remain uncalibrated instruction counts.
Additional baseline/candidate pairs preserve ESC clearing, backspace editing,
the submitted request and cursor state. A partial request-helper read failure
produces the visible retry message, returns to input and accepts a successful
subsequent turn.

The initial cached ENV comparison mixed the old synthetic disk's 12 free
clusters with the shipping disk's one free cluster. It correctly reached the
full-media path before attempting a write. That failed fixture observation is
preserved under `integration/initial-shipping-media/`; the corrected comparison
uses identical synthetic media, replacing only the candidate runtime sector.
The separate shipping-image ENV gates passed unchanged. Evidence is under
`OPT-016/integration/`, including `candidate-binding.json`,
`comparison-media-binding.json`, `comparison.json`,
`request-phase-failure.json` and `offline-checkpoint.json`.

Current status: **offline and live integration acceptance complete**.
`integration/final-audit.json` passes all nine cases, 27 prompted turns and
seven distinct original-speed 16 KiB NIC profiles, binding their exact owned
captures, reviewed replies, unchanged read-only images and protected inputs to
the source candidate. Both `286-512k-02` and `ne2k8-16k-02` pass all five
visible turns, exact-flow TLS/reconnect checks, AX=42 and readback
`B8 2A 00 CB`. `ne2k8-32k-02` passes the functional and exact-flow gates through
the existing manual-completion path: the model spelled out the correct AX and
hex bytes despite the numeric request. Its literal-format failure and observer
stop remain preserved, with the reviewed screenshot and semantic result in
`manual-completion.json`; this is not an automatic numeric-format pass.

The six additional NIC cases (`3c503-16k-mda`, `wd8003e-16k`, `ne1k-16k`,
`3c501-16k`, `novell-ne1k-16k` and `wd8003eb-16k`) pass both visible dependent
turns and the post-idle reconnect, with their exact-flow gates accepted. All
test VMs are closed, the queue is empty and the three-VM cap was retained.
`integration/closure.json` records the final audit hash and zero active VM PIDs.
Local `gpt-6.1-sol` / `max` preferences and the pre-existing tracked VM config
and NVR state remain unchanged. No elapsed-time improvement is inferred from
this regression matrix.

The first three live observers were deliberately stopped and their VMs closed
after a harness mismatch: the revised question allowed ordinary word formatting,
the 286 visibly returned `Forty-two.` plus its input prompt, but the observer
expected the literal unpunctuated `FORTYTWO`. The private runner now tolerates
punctuation/spaces for the four arithmetic word answers, with wrong-answer
checks and literal native numeric matching retained. Initial captures/results
and `integration/initial-live-observer/reason.json` preserve this observer
failure. Replacement main-path cases have the `-02` suffix; no product change
or runtime failure is inferred from the stopped observers.

The copied runner initially used nonexistent canonical paths for two auxiliary
capture analyzers. Their original exit-2 logs remain preserved; completed
captures are reprocessed with the unchanged OPT-020 compatibility wrappers,
recorded in each affected case's `postprocess-repair.json`. The tracked
`check_live_h2_case.py` exact-owned-flow gate is the acceptance authority; the
generic analyzer may reject mixed captures containing other VMs/host traffic.

Disposition: retain the narrowly validated source cleanup in the maintainer-
approved checkpoint, `perf: remove redundant DPI request prefetch`. The
maintainer also approved pushing the current branch. OPT-022 is separate
ongoing work; preserve its edits and ignored evidence without including its
unfinished implementation in this checkpoint.

### Local testing model selection after OPT-015

At the maintainer's request, local `config/USER.CFG` now selects `gpt-6-astra`
with reasoning effort `max`, replacing `gpt-5.6-sol` / `xhigh`. All other config
bytes and permissions were preserved. The current 160/360/1440 KiB test images
were repacked with the unchanged validated OPT-015 runtime; each embedded
`USER.CFG` was verified byte-for-byte. The 482-case config gate, an exact
`gpt-6-astra` / `max` shipping-publisher case, FAT budget and ordinary offline
reconnect/replay gate pass. No live provider validation was performed.
Frozen campaign evidence remains historical; future live comparisons must bind
both baseline and candidate to the same model/effort. OPT-016 remains unstarted,
the intermittent reconnect diagnosis remains deferred, and exploration coverage
remains approximately 35% (rough 25–45%). Nothing was committed or pushed.

### Priority override after live Astra testing — paused by maintainer

The maintainer stopped the RAM-program experiment, requested a simpler chat
test, then explicitly paused all work and made the resulting chat failure the
next priority. Resume with OPT-017 before OPT-016 or further performance work.
Do not resume either experiment automatically while paused.

The unchanged product, configured for `gpt-6-astra` / `max`, produced a live
greeting and the correct `fortytwo` answer on the read-only 6 MHz / 512 KiB
286. The second prompt, asking to add eight, received 2,530- and 2,538-byte
TLSCiphertext records, exceeding the product's 2,064-byte bound. No `fifty`
answer appeared. Seed returned to a ready-looking prompt; the maintainer's
subsequent `continue`, `what did you reply previously?`, and `hello?` also
produced no visible answers. This is a failed repeated-chat test, not evidence
that the model cannot answer. The exact failure/recovery mechanism remains
unproven.

The earlier RAM-program experiment confirmed individual writes and reads but
no completed program or execution. Its first response exceeded the same
record limit, while a later tool continuation stopped without additional
oversized records. Do not attribute every continuation failure to record size
or present manual prompting as an autonomous tool-loop pass.

Evidence is under `build/optimization-campaign/astra-max-286-chat/attempt-01/`
(`binding.json`, `events.json`, `answer-1.png`, `current.png`, `wire.pcap`,
`progress-cap.json`, `result.json`) and `astra-max-286-e2e/`. Automatic prompt
progression and captures are stopped. The chat VM was left open at the
maintainer's request; only the maintainer closes it. Shared config/NVR, runtime,
shipping image and user config were verified unchanged. No product fix, commit
or push was made. Exploration remains approximately 35% (rough 25–45%).

### OPT-017 — Restore reliable repeated chat and failure recovery

- Priority/status: **functional emulator acceptance complete through OPT-020;
  checkpoint committed and pushed as `38b2f40`**. The current shipping-source receiver and native
  journal pass repeated conversation, bounded reconnect and native execution on
  all three CPU/RAM paths, plus the seven-profile NIC matrix. The earlier
  small-record and tool-continuation failures are preserved below as history.
  Physical-source security work remains separate. No commit or push.
- Wishes: 2 (response handling/reliability), with native-tool compatibility.
- Question: can repeated human turns complete after the current failure
  trigger, with explicit recoverable failures instead of a silently unusable
  ready prompt, while preserving authentication and bounded replay?
- Baseline: committed `88175d7`, preserved local OPT-013 checker repair,
  `gpt-6-astra` / `max`, and the bound 286 text-only failure above. Start from
  this capture and source rather than another long RAM-program demonstration.
- Allowed surface: response receive/parser state, session retirement,
  human-turn versus tool-continuation admission, and their existing UI/error
  handling. Inspect `core/tls13_app.inc`, `core/net_phase.inc`, `core/main.inc`,
  `phases/agent_response.inc`, and the relevant existing gates. These are
  investigation candidates, not established causes. Record fresh evidence
  under `build/optimization-campaign/OPT-017/`.
- Required evidence: reproduce the captured oversize rejection and subsequent
  human-turn behavior deterministically; establish whether incomplete parser
  or tool state blocks a new human turn; distinguish this from the separately
  observed tool-continuation failure. Preserve valid-record authentication,
  complete retirement/zeroization, the non-replayable tool-side-effect rule,
  bounded reconnect, all target memory floors and conventional-RAM-only state.
  Do not simply raise a length check without proving backing storage/lifetimes.
- Exit: a validated working fix with repeated simple live replies and relevant
  offline/failure-path coverage, plus honest remaining receiver/tool limits.
  Keep VM lifetime under the maintainer's control; no automatic close for an
  interactive demonstration. Commit still requires explicit approval.
- The previously deferred intermittent 8088 idle-reset diagnosis remains
  deferred; this new priority does not silently reopen that investigation.
- Resumption evidence: the unchanged 150,016-B runtime and current Astra/max
  images are frozen under `OPT-017/baseline/`; all nineteen fresh build/offline
  commands pass (`offline.json`). These passes do not certify repeated live
  chat. Exact-code probes confirm that incomplete tool states 4/5 survive M
  and prevent a new human request from establishing a route after retirement.
  A separate valid-tool fixture marks completion before the HTTP terminal;
  this is another concrete defect, not yet attribution of the text-only case.
- An isolated authenticated-response capture reproduces `fortytwo` followed
  by an unanswered second prompt. That run includes 2,104- and 4,246-byte
  TLSCiphertext records and no observed fresh reconnect. Its captured prefix
  contains no tool call, so the stale-tool explanation remains unproven for
  this failure. `diagnostic-live-01/` retains the failed run; its VM is left
  open. Diagnostic UART work changes timing and is not performance evidence.
- A second isolated diagnostic records six nonsecret turn-state flags. Its
  initial controller was blocked by an 86Box identity dialog: AppleScript
  process references stored by name can target the other open 86Box instance
  despite a PID-based lookup. The local evidence helper now keeps the PID
  query inline. The controller was interrupted, the VM retained, and capture
  reattached under `diagnostic-live-02/attached/`; startup failure is not a
  product result. No product source change has yet been accepted.
- Candidate implemented: the 286 application receiver reuses the existing
  arena-excluded handshake reservation for up to 16,624 inner bytes, with a
  separate 16,384-byte content bound and MAC/type-before-publication. The
  2,048-byte small-memory cap is unchanged. T no longer marks a captured tool
  item as rendered text or a completed HTTP response; API/M require the
  completion event and HTTP terminal. A final failed-turn flag survives the
  scheduler return until M clears incomplete state and fast-types
  `> response failed; try again`, preserving explicit stop and no tool replay.
  This is a candidate working fix, not yet an approved commit.
- The second baseline diagnostic eventually returned three correct short
  replies, but required a reconnect for the second and retired TLS after the
  third. Its captured prefixes contain no function call. Both baseline runs
  encounter records above the small spool limit; the exact reason the first
  run did not reconnect remains unproven. Do not attribute that text-only
  failure to the independently demonstrated stale-tool bug.
- Candidate `b42bdeb456d7a3bad372e01722cba82704cf178e514d2e51258888a0dcbddb0b`
  remains 150,016 bytes / 293 sectors, with unchanged driver bytes and floppy
  allocation. Twenty fresh build/offline commands pass. The permanent
  `check-tls13-chat-recovery.py` gate passes 29 boundary/recovery cases; all
  35 existing harness tests pass. Four complete 16 KiB scheduler fixtures
  reach DPI: ordinary/fragmented replies, forged-tag rejection with no
  publication, and post-text oversize retirement. Each retains 24 phase reads;
  synthetic fixtures are not live transport or elapsed-time evidence.
- The shipping candidate (no UART instrumentation) returns `fortytwo`,
  `fifty`, `twentyfive`, and `four` in four consecutive Astra/max human turns
  on a read-only 6 MHz / 512 KiB 286. The final screen was visually inspected.
  The strict 286 pcap gate passes reuse on two flows. Of 95 post-handshake
  records, 11 exceed the old ciphertext limit; the maximum is 6,294 bytes,
  within the new tier's bound. `candidate-live-01/` binds config, image,
  prompts, source, pcap, screenshots and VM lifetime. The VM is left open.
- The first new 16 KiB controller incorrectly ran its dense-glyph oracle before the
  BASIC listing cleared. Its capture is retained under
  `nic-live/vm-net-3c503-16k/`; the running VM subsequently reached an ordinary
  Seed screen. This is an invalid startup/controller result, not a product
  regression or a passing NIC test. Subsequent runs retain the documented
  35-second post-BASIC delay. No VM is automatically stopped or restarted.
- Fresh serialized 286 timing passes all eight components with unchanged
  conservative acquisition/resumption budgets of 147/165 ticks
  (8.0740/9.0627 seconds). `serialized-private/report.json` binds current
  source and component images; it remains a CPU model, not a complete
  product/physical timing or entropy claim. Each benchmark used a private
  read-only profile and its VM was retained.
- The corrected 16 KiB NE2000 candidate run reaches fresh client Finished in
  11.0476 seconds and sends the credential-free HEAD, then returns
  `agent setup failed 00/12` without a resumed connection or greeting.
  A matched frozen-baseline control reproduces the same screen and topology
  (11.2073 seconds to Finished). Both post-Finished record streams fit the
  small cap (maximum ciphertext 1,179/1,177 bytes). The public ECDSA
  certificate at both observed provider addresses still matches the baked
  image pin (`leaf-check/result.json`); this does not identify the failed
  target-side check. The original-speed NIC sweep was stopped, not marked
  passing. This cold-start failure is distinct from the deferred idle reset.
  The maintainer subsequently brought this 8088 cold-route failure into the
  current priority fix; the earlier proposed review checkpoint is superseded.
- Baseline evidence is under `nic-live/vm-net-ne2k8-16k-baseline-02/`; its raw
  capture includes two credential-free host certificate probes. The retained
  `seed-only.pcap` is filtered by the exact identified target TCP tuple, with
  source/derived hashes and filter in `filter.json`. Its strict reuse gate
  still fails for missing resumption; its record-cap gate passes. The candidate
  capture under `vm-net-ne2k8-16k-attached/` needs no such filtering. The initial
  NE2000 controller stopped at a late identity dialog; it was reattached at
  the untouched BASIC prompt before Seed boot, without restarting the VM.
- Earlier candidate scope/provenance: the phase map, driver bytes and embedded handshake
  code are unchanged. Product edits are the resident turn scheduler and
  K/V/X/T/M application phases; X's resolved shared addresses move with K.
  `binary-diff.json` and `candidate-binding.json` retain exact identities.
  User config and shared VM config/NVR remain unchanged. No diagnostic UART
  code is in the shipping candidate. `REPORT.md` in the evidence directory
  summarizes the validated result and limitations.
- Earlier checkpoint disposition: retain the product fix and permanent recovery gate for review.
  Do not claim complete 8088 live regression coverage, a solved small-memory
  record ceiling, a live native-tool program, or resolution of the older
  no-tool/no-reconnect failure mechanism. The four-turn 286 result demonstrates
  that larger records and repeated simple chat work on the requested local
  model. Proposed commit: `Fix repeated chat recovery and 286 record handling`.
  Ask before committing; OPT-016 remains deferred until this review checkpoint
  is accepted. Overall exploration remains approximately **35%**, with the
  same rough **25–45%** range: this resolves concrete defects in an already
  deeply explored area, rather than closing another broad campaign wish.
- Continued scope: the maintainer requires the 8088 fix too, and repeated
  actual model replies rather than accepting a failure message as completion.
  Diagnose cold setup, unexplained empty returns, record reception and bounded
  recovery on both targets without weakening authentication or replay rules.
  The local user preference is now `gpt-6.1-sol` / `max`; only those local
  preference bytes changed. Fresh evidence is under
  `OPT-017/continued-8088/`. VMs remain under maintainer lifetime control.
  No commit or push is authorized by this continuation.
- 8088 cold failure isolated: private stage-only UART reaches full FO,
  identity restore, and the authenticated post-HEAD receiver, then aborts.
  The former plaintext slice at `3400..35bf` overlaps live symmetric record
  state at `3510..355c`. The old 1,125-byte HEAD fixture misses it; a synthetic
  1,162-byte HEAD reproduces rejection with the exact baseline code. The live
  diagnostic retains `agent setup failed 00/12` and its read-only VM.
- Cold-route candidate: move the same 448-byte slice to retired handshake
  inputs at `3600..37bf`, below the application keys. No extra RAM, sector,
  record cap, crypto change or diagnostic code is needed. The strengthened
  composition gate passes fresh/resumed observed-size and full 1,433-byte
  inner-record cases, including ticket/PSK preservation, correct publication,
  retirement and existing memory guards. Broader build and live acceptance
  are still in progress; this is not yet a completed 8088 fix claim.
- Continued validation: the cold-route fix passes twenty build/offline commands.
  With the requested `gpt-6.1-sol` / `max`, the 286 returns four correct
  consecutive answers; strict reuse passes and the largest observed record
  is 5,116 bytes. The fixed 16 KiB NE2000 reaches greeting and answers
  `fortytwo`, then reconnects and answers `pleaseprovidethepreviousanswer` to
  the follow-up. This is a failed repeated-chat test. Its capture again has
  records above the small-memory limit (maximum 4,246 bytes). Evaluated with
  the correct four-flow reconnect expectation, its strict wire gate passes:
  11.267/6.792/11.017/6.774 seconds to client Finished. The original runner
  incorrectly requested the two-flow reuse topology; this correction does
  not change the failed recall or record-cap result.
- Evidence correction on continuation: the NE2000 controller's apparent
  second-turn success captured a different open 286 VM after the target window
  disappeared. `continued-8088/chat-live/ne2k8-16k-01/visual-review.json`
  supersedes that automated result while retaining the original evidence.
  The harness now refuses cross-PID window fallback and checks process
  lifetime again after OCR; all 37 harness tests pass. A vanished VM is never
  replaced by another screen for acceptance.
- Retry admission defect: unexecuted tool captures were treated as executed
  effects and denied the permitted human retry. The candidate permits states
  1/3/4/5, clears their stale parser state during the actual request rebuild,
  and retains the veto for executed state 2 and every agent-loop continuation.
  Build/offline validation is in progress. The missing context after an 8088
  reconnect remains under investigation; no completed reliability claim or
  commit is implied. Overall rocks turned remains approximately 35%.
- Retry candidate validation completed: runtime
  `eff8f21d0a287d5e0fc8bc0c6cd20348cbb2d8507d64b9aa0911101c83b8e0be`
  remains 150,016 bytes / 293 sectors, with 308/309 FAT data sectors used.
  All twenty build/offline commands pass, including 41 chat recovery cases
  and five exact 16 KiB R/X replay cases. The latter rebuild byte-identical
  complete requests after ordinary failure and states 1/3/4/5. Separate
  executed-output and pending-continuation tests retain the no-replay veto.
  `continued-8088/retry-fix/` contains the frozen candidate and gate results.
- A private 16 KiB diagnostic captures only the arithmetic conversation note
  and restored prompt before each request. Its nine exact-code preservation
  cases leave all outgoing request bytes unchanged. The unchanged R/X/T
  fixture stores the first short question and `fortytwo` correctly in 61
  bytes; live capture will test the subsequent compaction/reconnect path.
  Diagnostic code is absent from the shipping candidate and carries no
  timing or release claim. VM lifetime remains maintainer-controlled and
  existing evidence is retained.
- The new live diagnostic confirms a bounded retry of the identical first
  question after 2,828/4,147-byte records exceed the small spool. It answers
  `fortytwo` and stores the exact 61-byte dialogue. The next compaction turn
  encounters a 4,246-byte record and ends with `response failed; try again`;
  no completed note was captured, so this run does not attribute the earlier
  missing-context answer. The controller/captures were stopped at that visible
  failure and VM 5999 was retained. This diagnostic uses the cold-fix runtime,
  before the newly validated partial-tool retry correction.
- Compaction-policy counterexample: two host-only requests using the exact
  captured dialogue and current `gpt-6.1-sol/max` request body returned
  `6*7 a-z words: fortytwo` and `-`. Thus the old instruction to drop trivia
  permits discarding an answer needed by a follow-up. This is a demonstrated
  policy defect, not proof of the prior live failure's cause. A clearer
  policy preserves the latest answer, explains `~N/M`, and asks for ASCII.
  Six bounded host checks of the final policy preserve arithmetic, an
  arbitrary word, and exact memory bytes within 48 characters; all pass.
- The updated `prompts/compact.txt` is 362 bytes and fits its existing sector.
  `make`, `make inspect`, and `make basic-bootstrap` pass; runtime bytes remain
  `eff8f21d...`. `continued-8088/final-candidate/` freezes the updated images;
  `compact-policy-host/` and `compact-policy-final/` retain the bounded
  provider evidence. These host checks do not replace live 16 KiB compaction
  acceptance or remove the small-memory record ceiling.
- Final-runtime 286 regression: four consecutive `gpt-6.1-sol/max` answers
  are correct, with strict two-flow reuse passing at 8.095/8.602 seconds to
  Finished. Its 107 post-handshake records include 11 over the old small cap;
  the maximum is 6,293 bytes and all fit the new tier. The screenshot was
  inspected and VM 9211 retained. This run uses the final runtime and original
  compaction file; its large window does not compact during these four turns.
- Exact final-image R/X reconstruction confirms the revised compaction file,
  complete prior dialogue, size suffix, note promotion, and pending prompt
  are transmitted correctly. A host follow-up with the preserved answer
  returns `fifty`. The old `-` note yielded no text in that host probe, whose
  helper did not record function calls; that result must not be represented
  as an empty provider response. `continued-8088/compact-chain/` retains
  this evidence. Final uninstrumented 16 KiB testing is in progress.
- Final 16 KiB result: greeting and `fortytwo` succeed, but the follow-up ends
  in `response failed; try again`. The capture contains 4,121-, 4,246-, and
  2,735-byte records. The controller was stopped at the verified failure and
  VM 11252 retained. This is not a completed 8088 fix or a passing NIC matrix.
- Additional exact-code defects reproduced while tracing compaction: with
  61 bytes of dialogue and a pending follow-up, the first request selects
  compaction, but a no-output retry promotes the unchanged dialogue into a
  61-byte note and sends a different normal request. Also, an eight-byte
  replacement note after a 48-byte note is rejected by R before any send:
  validation compares the new used length against the obsolete note length.
  `continued-8088/compaction-state-before.json` records both reproductions.
  Next correction: distinguish pending compaction from captured summary text
  in the existing flag, replay pending compaction unchanged, and promote a
  replacement note before validating its new range. Preserve all phase/RAM
  ceilings and existing no-replay rules; no commit is authorized.
- Compaction-state correction: the existing flag now distinguishes pending
  compaction from captured summary text. R repeats a no-output compaction
  unchanged, and promotes a captured replacement before checking its length.
  T marks capture only on actual output text. The far-context mirror also
  preserves previously flushed dialogue while compaction is pending; its
  former nonzero test reproduced history loss on the 286 path. The changes
  fit the existing R/T/G sectors and allocate no additional state.
- Exact R/X reconstruction now passes both original counterexamples. The
  permanent floppy-backed gate checks two complete compaction/retry/question
  sequences, including an eight-byte replacement for a 48-byte note. The
  recovery gate passes 45 cases, adding actual T capture and all three
  far-mirror states. Full build/offline and new live acceptance are in
  progress under `continued-8088/compaction-fix/`; no completed 8088
  reliability or broad record-size claim follows from these local fixes.
- The prior final 16 KiB failure screenshot has now been inspected and saved
  as `final-chat-live/ne2k8-final-01/visual-review.json`. Its strict pcap
  passes with the correct reconnect topology (`wire-reconnect.json`), while
  the unanswered follow-up and oversize-record failures remain unchanged.
- The frozen compaction candidate is
  `7ccad9a25dedc1101b12b2de90f385110e0648e8c48361b305d650e625758177`,
  still 150,016 bytes / 293 sectors and 308/309 FAT data sectors. All twenty
  build/offline commands pass against the fixed source snapshot. R is
  1,536/1,536 bytes, T 1,024/1,024 and G 470/512; K and X only adjust the
  corresponding template/validator references. An intermediate build caught
  the mirror edit arriving after its prefix was assembled; its failure log
  is retained separately and its image was not tested live. The clean rebuild
  and frozen helpers match. New live checks use `compaction-final/`.
- New 16 KiB live progress: the frozen candidate greets, returns `fortytwo`
  in 42.97 seconds, then correctly returns `fifty` after compaction and fresh
  connections. The dependent turn takes 659.08 seconds; this is not an acceptable
  latency or general reliability claim. The inspected `answer-2.png` is
  recorded by `compaction-live/ne2k8-compaction-01/visual-progress.json`.
  The capture already includes 4,121- and 4,246-byte records. Further turns
  remain in progress; the 8088 receiver ceiling is still open.
- The third 16 KiB prompt ends with `response failed; try again`; the fourth
  is not attempted. The screen was inspected, the controller stopped, and
  VM 16074 retained. Final capture: six hybrid flows with each handshake
  individually passing, plus 4,121-, 4,246-, 4,246- and 3,548-byte record
  violations. The generic wire analyzer does not certify a six-flow
  multi-turn topology; do not relabel it as the strict two/four-flow gate.
  `visual-review.json` supersedes the interrupted runner's two-element turn
  list. Image, user config and shared profile hashes are unchanged. This is
  a failed repeated-chat run despite the newly successful dependent answer.
- A separate host-only feasibility probe used one synthetic
  `gpt-6.1-sol/max` background generation with `store=false`, followed by two
  GETs of the same event suffix. Both return all 14 expected events, identical
  after excluding obfuscation, and the same `SEEDREPLAY` text. The documented
  [background replay interface](https://developers.openai.com/api/docs/guides/background)
  is an application-level lead distinct from OPT-008's rejected TCP replay
  assumption. No product protocol changed. Temporary retention, exact
  event/chunk binding, authentication before publication, parser timing,
  RAM/code fit, cancellation, tool effects and bounded reconnect all still
  need proof. Evidence and an unselected design note are under
  `continued-8088/background-replay-host/` and `background-replay-notes.md`.
- Final 286 validation of the same frozen candidate: all four visible answers
  are correct (`fortytwo`, `fifty`, `twentyfive`, `four`), with submission-to-ready
  times 24.246, 20.943, 23.350 and 21.881 seconds. The read-only 6 MHz / 512 KiB
  VM uses `gpt-6.1-sol` / `max` and remains open. Its 108 post-handshake records
  include twelve above the small-RAM limit, with maximum ciphertext 4,932 B.
  Image, user config and shared profile hashes are unchanged. This short test
  does not exercise the 286's much larger compaction threshold; that correction
  has exact-code evidence, not a live forced-compaction claim.
- The raw 286 wire gate counts an extra tuple and fails. It contains fourteen
  delayed, payload-free FIN/RST packets from the preceding 8088 connection:
  the exact tuple and next client sequence match the earlier capture. Removing
  only that prior tuple leaves every new connection attempt intact; the strict
  `--expect reuse` gate then passes with two independent hybrid flows and
  8.097/8.599-second handshake phases. Raw/scoped captures, hashes, exact filter,
  sequence comparison and both analyzer results are retained under
  `continued-8088/compaction-286-live-01/`. No analyzer rule was weakened.
- Remaining attribution limit: the final 8088 capture shows the third turn's
  compaction request followed by oversize responses, but no subsequent SYN.
  It does not expose the internal state responsible for returning the failure
  status; do not claim that the record cap alone explains every missing retry.
  Existing captured-summary behavior also permits an authenticated partial
  summary after transport failure; this patch does not introduce an atomic
  full-summary transaction. The expected compaction status line was not visible
  in the reviewed live run and remains a UI gap, not a removed product rule.
- Disposition: retain the validated local corrections uncommitted. Full OPT-017
  acceptance, the seven-NIC regression sweep, and a live native-tool program
  remain incomplete. There is no general no-missing-response claim and no
  commit request while those acceptance obligations remain open. The earlier
  intermittent idle-reset investigation stays deferred. Overall investigation
  coverage remains approximately **35%** (rough **25–45%**). A current report
  and evidence binding are in `continued-8088/REPORT.md` and
  `continued-8088/handoff-binding.json`.

### OPT-018 — Test authenticated application replay within the 16 KiB floor

- Priority/status: **application replay set aside; OPT-020 supplies the accepted
  receiver**. The replay experiments below remain private and do not establish
  a target construction. The bounded cached-connect wait correction is part of
  the later combined repair, validated with its full NIC/reconnect matrix.
- Wishes: 2 (reliable replies), 5 (16 KiB storage/lifetimes), 10 (whole-system
  accounting).
- Question: can the documented background Response event replay interface
  support a receiver that authenticates complete records before any effect,
  then verifies replayed chunks against retained authenticated commitments,
  while fitting the actual 4.77 MHz / 16 KiB target and all existing contracts?
- Baseline: final OPT-017 image hash
  `7ccad9a25dedc1101b12b2de90f385110e0648e8c48361b305d650e625758177`;
  150,016 B, 308/309 FAT sectors, 96/96-B arena/context, 2,048-B small spool.
  The final 8088 run fails turn three with records up to 4,246 B; previous
  campaign evidence already rules out treating a 4 KiB effect bound as the
  full requirement. OPT-011–013's complete-journal budget remains over 16 KiB.
  A host-only `store=false` background generation replays the same fourteen
  parsed events twice, excluding obfuscation. That is finite feasibility
  evidence, not an API promise of byte-identical JSON, records or retention.
- Allowed surface: begin with read-only source/API audit and private design,
  threat model, exact-byte accounting and isolated `cpu 8086` PoCs under
  `build/optimization-campaign/OPT-018/`. Do not change shipping request mode,
  authentication, replay policy, retention preference or target floor before
  the construction is justified. Preserve the current OPT-017 sources and
  frozen evidence; do not commit, push, close or restart the retained VMs.
- Required evidence: establish the provider's precise response-ID/cursor and
  temporary-retention contract from primary documentation, then distinguish
  event equality from JSON/TLS byte equality. Bind commitments to response,
  event, position, length, type and order. A second TLS tag arriving after
  publication is insufficient. Reject substitution, truncation, cross-response
  reuse and invalid tags without display, context, tool, timing/ACK or other
  unauthorized effects. Account for arbitrary valid supported event content,
  record packing/boundaries and a full legal record; an ASCII-only fixture or
  a 2/4 KiB logical-effect cap is not acceptance.
- Required composition: exact code/constants/commitments/parser snapshots,
  active keys, request buffers, loader/IRQ/stack and old retained state in
  conventional RAM, with erasure and interrupted transitions. Prove any new
  keyed construction independently; do not assume key reuse or free hash code.
  Preserve ENV, graceful/hard stop, target-local tools, no replay of executed
  effects and the bounded reconnect policy. Include original-speed transfer,
  parsing and render cost against temporary retention; durable server storage,
  a helper or extra RAM requires a separate maintainer decision.
- Exit: either a credible security argument plus measured exact-target
  component/composition path worth implementing, or a bounded rejection with
  the specific remaining resource/API assumption. Neither exit alone completes
  OPT-017. Return to live repeated replies and affected NIC acceptance only
  after the receiver path is justified. Do not relabel the still-unexplained
  pre-SYN failure as solved by this hypothesis.
- Handoff reason: this introduces an independent authentication/publication
  construction and a new application transport schedule, materially different
  from the local compaction and receive-buffer corrections. Use the campaign's
  fresh-context protocol for that security argument; ordinary compaction or
  task duration is not the reason for the handoff.
- Resumed on 2026-10-07 in the controller after the maintainer asked to fix
  8088 reliability. No separate context was created. The exact 16 KiB contract
  remains in force while a RAM-scope clarification is pending; no answer is
  not authorization to raise the floor. Continue the existing pre-SYN failure
  diagnosis alongside the replay feasibility analysis, preserving prior source
  and frozen evidence. No commit, push or automatic VM shutdown is authorized.
- A private stage-at-M diagnostic repeats the exact 16 KiB NE2000 arithmetic
  failure. `fortytwo` returns in 43.832 s; `fifty` returns in 665.375 s; the
  third prompt displays `response failed; try again`. The third turn has
  captured 22 bytes of summary (`compacting=2`, text seen) against the prior
  25-byte note, then returns with TLS retired before R promotes the new note.
  This is an observation, not proof that the note lengths caused failure.
  Unlike the preceding uninstrumented run, this pcap contains new TCP attempts
  after the failed compaction. The last establishes host-side TCP but sends
  no TLS ClientHello before the peer closes at 15.006 s. SLiRP capture does
  not establish whether the guest accepted its SYN-ACK. The private diagnostic
  uses M native-parser space and is arithmetic-only; it is not a product image.
  `OPT-018/turn-live/state-01/visual-review.json` records inspected screens,
  states and limits. Only the controller was stopped; the VM remains open.
- A host-only authentication/replay model passes 27 fragmentation/length cases
  and associated tag/binding/chunk mutation checks. Full-size inner plaintext
  requires 33 SHA-256 receipts (1,056 B) at 512-byte chunks. Receipts become
  authoritative only after the original record tag/type pass. Reordered JSON
  keys preserve event meaning but fail raw receipt equality, so this does not
  justify API replay. No target parser, complete memory composition, constant
  timing, retention schedule, or tool/cancellation proof is supplied. See
  `OPT-018/replay-receipt-model.json`; no shipping request mode changed.
- Next attribution experiment: private HELLO stage markers around the cached
  connector, pending-fragment return and first TCP send, in the existing root
  and HELLO slots. `OPT-018/hello-diagnostic.json` binds the diagnostic. It
  adds no phase reads and changes timing; it is not acceptance evidence.
- That experiment reproduces the third-turn failure. The complete UART trace
  is `RABCDERABCDERABCDERAB!`: three fresh routes reach and return from their
  first TCP send; the fourth returns carry from `hello_cached_connect`, before
  the pending-fragment check or any ClientHello payload send. First/second
  answers remain correct; the second again takes roughly eleven minutes.
  This localizes the active failure to the cached opener, not the later R/X
  summary validation. Flush, SYN transmit, SYN-ACK wait/parse and final ACK
  still need separate attribution; increasing a timer is not yet justified
  as the proved fix. The controller detects the visible terminal error and
  finishes without closing the VM. See
  `OPT-018/hello-live/hello-01/visual-review.json`. Its raw capture also contains
  the concurrent 32 KiB comparison; do not claim strict raw topology acceptance.
- The first inner-connector diagnostic was invalid: its 3,933-byte HELLO
  crossed the `2700` first-fragment staging boundary despite fitting the
  eight-sector load slot. It failed during setup and supplies no product-fault
  evidence. The replacement keeps HELLO at 3,827 B, checks that boundary, and
  passes eight connector classifications plus exact transcript/staging gates.
  UART output waits for THRE so adjacent markers are not lost.
- The corrected diagnostic again greets, returns `fortytwo` and `fifty`, then
  fails turn three. Trace `RA5RA5RA4!R` identifies exhaustion of the fresh
  cached SYN-ACK wait; every poll in the final attempt was empty. It does not
  attribute the earlier attempts or prove why the NIC exposed no frame. The
  following root exits before its cached opener. See
  `OPT-018/connect2-live/connect-02/visual-review.json`; VM 54959 remains open.
- A private uninstrumented candidate changes the non-3c501 cached wait from
  four to 32 PIT wraps per attempt, retaining three SYN attempts and the
  existing 3c501 limit. It changes exactly two bytes of the frozen image and
  passes 22 delayed-delivery comparisons plus unchanged 3c501 bounds. Its
  exact-floor live test is running. This is still a hypothesis: empty NIC
  polls can also reflect receive-state failure, and the shared DP8390 driver
  has no explicit overflow recovery. Do not integrate a timer-only correction
  without checking the live result. Shipping sources remain unchanged by
  this experiment; candidate SHA-256 is
  `1c32f1782ea16f091e765629de3eed1819b0af4389aad5662bba26a94fe58a12`.
- The private wait candidate completes all four correct answers on the exact
  16 KiB / 4.77 MHz / NE2000 / read-only ROM BASIC floor, returning to DPI
  after each. Submission-to-ready times are 43.702, 359.506, 682.169 and
  675.212 s. VM 56722 remains open; its controller/capture finished normally.
  This is one successful trial, not proof that the shorter wait caused every
  earlier failure or that a timer-only change fixes reliability.
- Its capture contains six complete fresh/resumed pairs. Each individual
  wire gate passes; fresh ServerHello-to-Finished intervals remain about
  11.0–11.3 s. The strict aggregate topology gate still fails, as does the
  application record-cap gate: nine of 304 post-handshake records exceed the
  existing 2,064-B ciphertext ceiling, with maximum 4,246 B. Preserve these
  failures; four visible answers do not establish bounded retry acceptance.
  The long waits/repeated acquisition still make this unsuitable as the
  finished 16 KiB experience.
- Raw/scoped pcaps, exact self-owned host-probe exclusions, unchanged image/
  config hashes and the inspected final screenshot are recorded under
  `OPT-018/wait-live/wait-01/visual-review.json` and `scope.json`. Only the two
  explicitly attributed host HTTP/2 probe tuples are excluded; every other
  packet and every Seed attempt remains. Shipping sources remain unchanged
  by OPT-018. The wait candidate stays private pending affected NIC/reconnect
  validation; pursue OPT-020 for the independent record-storage blocker.

### OPT-019 — Bound a full-record receiver using the 32 KiB phase cache

- Status: **private comparison prototype; set aside**. The maintainer explicitly
  reaffirmed the functional 16 KiB floor on 2026-10-07 as Seed's headline
  capability. The positive 32 KiB comparison does not satisfy OPT-017 and will
  not replace work on its required floor.
- Wishes: 2, 5 and 6.
- Question: can an 8088 with 32 KiB receive the full legal TLS application
  record by combining the existing 2,048-byte low spool with 14,576 bytes of
  the evictable phase/prompt cache, preserving arena/context and stack?
- Baseline: OPT-017 candidate `7ccad9a25dedc1101b12b2de90f385110e0648e8c48361b305d650e625758177`.
  `2e00..3600` is the low spool; `4000..7a00` is tools/phase/prompt cache;
  the direct-boot stack guard begins at `7a00`. Cached loads and prompt/schema
  reads are gated by `loop_cache_count`; it must clear before any overwrite.
- Allowed surface: private copied source, generated images, oracles and reports
  under `build/optimization-campaign/OPT-019/`; shipping sources remain unchanged.
  No helper, new crypto path, device RAM, writes to media or early publication.
- Evidence: actual `cpu 8086` maximum-size, padding, split-boundary, invalid-tag,
  record-type and stack/arena guards; unchanged 16 KiB and 286 behavior; proof
  every cache consumer falls back safely after invalidation. A positive live
  32 KiB test is comparison evidence and does not validate 16 KiB reliability.
- Exit: a concrete safe implementation option and measured tradeoff, or a
  bounded rejection. Any product integration or changed reliability floor
  depends on the maintainer's answer; no commit or push is authorized.
- The private `cpu 8086` implementation uses `2e00..3600` plus `4000..78f0`,
  clears the cache count before overwrite, and maps authenticated replay
  across the split on ChaCha block boundaries. It passes 64 exact-machine
  receiver/recovery cases, including maximum content plus padding, corrupt
  tags, invalid types, split boundaries, 16/24 KiB rejection, the unchanged
  286 gate, and arena/stack/device-RAM guards. Publication occurs only after
  the full tag arrives. Layout inspection passes; K grows from seven to eight
  loaded sectors inside its existing file slot, and total file/FAT use is
  unchanged. A live 32 KiB NE2000 comparison is in progress. Native-tool,
  cancellation/ENV, reconnect, full-NIC and complete integration acceptance
  remain outstanding; these component checks are not a product claim.
- The private 32 KiB / 4.77 MHz / NE2000 read-only live comparison returns
  all four correct answers (`fortytwo`, `fifty`, `twentyfive`, `four`). Times
  from submission to ready are 48.303, 51.949, 53.080 and 114.660 s. The
  fourth request follows the expected compaction threshold from the emitted
  request/context code; this image has no internal compaction trace. Its 131
  post-handshake records include fifteen above the old small-RAM ceiling,
  with maximum ciphertext 6,406 B. The strict scoped `--expect reuse` gate
  passes; no reconnect occurs. Concurrent-VM load/provider variation prevent
  treating the timings as a controlled speed comparison.
- The raw capture includes the simultaneously running 16 KiB diagnostic and
  fails its topology gate. Saved exact-PID `lsof` snapshots attribute every
  tuple. Excluding only that other VM's three tuples preserves every 32 KiB
  attempt, including its empty preflight. Raw/scoped captures, original failed
  result, filter, owner snapshots and inspected final screenshot are retained
  in `OPT-019/live/ne2k8-32k-01/visual-review.json`; no analyzer rule changed.
  Both VMs remain open. This receiver is still a private comparison.
- Integration audit found the legacy ENV region extends through `4200`,
  including the first 512 bytes of the proposed upper spool. Exact W-phase
  execution confirms this (`OPT-019/env-overlap.json`). A separate private
  `env-safe` variant clears that overlap and invalidates the cache before
  serialization, including after an interrupted receive, without changing the
  ENV byte layout. Eight exact-code cases pass for live/invalidated cache,
  RAM gates, adjacent-state guards and unchanged 16 KiB/286 paths. Only W
  differs from the live-tested receiver image; all other bytes are identical.
  This is not a full ENV round-trip or native-tool acceptance claim. The
  receiver-only and ENV-safe hashes are respectively
  `b123716f3be5d5c6fd59f1f97e3266a1621ea4cfa52b96bd931fc1aa1df55ca0`
  and `e9a8c466eadf7678a4c9cfaa3a24baa6094fa78d301aee3fafd29b311fcdce8a`.
- Decision checkpoint: the 32 KiB comparison is positive, with 64 receiver/
  recovery cases, eight ENV-isolation cases, layout checks and four visible
  live answers. The shipping image remains the OPT-017 `7ccad9...` baseline;
  no source integration, commit or push was performed for OPT-019. The maintainer
  has since reaffirmed the functional 16 KiB floor; the RAM decision is closed.
  Continue OPT-018's receiver construction and the localized cached-opener
  diagnosis. Preserve this comparison as evidence, without integrating it as
  a replacement for the required floor. Overall rocks-turned estimate remains
  approximately **35%** (rough **25–45%**); reliability is not complete.

### OPT-020 — Test HTTP/2 flow control as a bounded authenticated receiver

- Status: **integrated; functional emulator acceptance complete; checkpoint
  committed and pushed as `38b2f40`**.
  The shipping-source OpenAI route uses HTTP/2 on both CPU profiles. Guarded
  authentication/publication composition, exact-floor repeated chat, native
  write/execute/read, bounded reconnect and all seven NIC profiles pass on the
  final candidate recorded at the top of this ledger. The 16 KiB memory floor
  and 96/96-byte user pool remain unchanged. Physical entropy and broader
  provider-edge characterization remain separate; the experiments below
  describe how this checkpoint was reached, including rejected candidates.
- Wishes: 2, 5, 6 and 10.
- Question: can one active HTTP/2 response stream, with a small advertised DATA
  window replenished only after TLS authentication and consumption, bound the
  required body storage independently of legal TLS record packing?
- Baseline: OPT-017 `7ccad9...`; the 2,048-B TLS spool rejects legitimate
  responses, while whole-record storage and prior complete-effect journals
  do not fit the current 16 KiB footprint. HTTP/2 has not been tested here.
- Mechanism to falsify: require acknowledged SETTINGS before opening a stream,
  disable push and dynamic header-table storage, allow only one active response,
  and advertise a 512-B stream window. Retain at most that outstanding DATA
  allowance provisionally while authenticating an entire legal TLS record.
  Non-DATA frames remain unbounded by that allowance and need a separately
  bounded, validated parser. No assumption that TLS records become small is
  permitted. [RFC 9113 §§5.2, 6.5 and 6.9](https://www.rfc-editor.org/rfc/rfc9113.html#section-5.2)
- Allowed surface: source/API/RFC audit, credential-free endpoint probes,
  small authorized model tests using the existing local preference, and private
  host/8086 proofs under `build/optimization-campaign/OPT-020/`. Preserve the
  shipping sources, request storage preference, crypto/trust gates, current
  ENV/native tools, and all retained VMs. No helper or memory-floor change.
- Required evidence: actual endpoint ALPN and SETTINGS behavior; frame/TLS
  boundary independence; flow-credit conservation; full legal record, padding,
  continuation, invalid-tag and hostile control-frame cases; no pre-tag output,
  state publication, control response or timing/ACK oracle. Account for HPACK,
  control state, code, crypto, stack and erasure in the complete 16 KiB map.
  Any implementation must preserve credential-free liveness, reuse, bounded
  failure reconnect and no replay of executed native effects on all affected
  targets/NICs.
- Exit: a concrete bounded construction with target evidence worth integrating,
  or a precise rejection. A host server-flow test alone is not an 8088 receiver
  or a product reliability claim.
- Host feasibility passes on IPv6 and the IPv4 route used by Seed. Both require
  SETTINGS acknowledgment, disable push/dynamic-table storage, verify that a
  zero DATA window blocks the credential-free response, then run two ordinary
  `store=false`, foreground `gpt-6.1-sol` / `max` responses. Each returns
  `FORTYTWO`, then `FIFTY`, without any authenticated TLS record containing
  more than 512 DATA payload bytes. Bodies are about 11 KiB each. These probes
  use host OpenSSL/AES-GCM, not Seed's ChaCha/ML-KEM trust route. See
  `OPT-020/checkpoint.json` and the two `host-h2-*` directories.
- A private `cpu 8086` DATA projection component passes 563 cases in a guarded
  16 KiB mapping. It occupies 458 code bytes, 198 state/metadata bytes and a
  512-byte journal. Cases cover every TLS split in a two-DATA-frame fixture,
  DATA padding, a full 16,384-byte content record plus 239 padding bytes,
  invalid tags/types/streams/window overruns, and 16 KiB of output across 32
  consecutive credit windows. A pre-last-nonzero state snapshot removes the
  TLS inner type/padding before commitment. The original AEAD verdict is
  supplied by the independent host oracle, not integrated target crypto.
- This component deliberately ignores non-DATA frames and is **not an HTTP/2
  receiver or a shipping fix**. HPACK/control semantics, ALPN and both fresh/
  resumed credential-free liveness, persistent state through R/X/M/ENV,
  authenticated END_STREAM completion, cancellation/erasure, FAT/RAM
  composition and all affected target/NIC gates remain. Equal-length forged
  inputs take 14,681 versus 55,641 projection instructions: a proved fixed
  receive/ACK schedule or equivalent constant-work construction is mandatory.
  PING echo queues and other non-flow-controlled effects also need explicit
  bounded handling; a small DATA window alone does not solve those obligations.
- A third host probe delays each flow-credit replenishment by two seconds.
  Both foreground model replies complete (44.986 and 88.753 s), with no more
  than 512 DATA payload bytes per authenticated record. This establishes
  endpoint tolerance of that particular slow-consumer schedule; it is not
  target timing, a provider guarantee, or Seed trust-path acceptance. Saved
  separately as `OPT-020/host-h2-slow-ipv4-01/`.
- A separate `cpu 8086` HPACK Huffman primitive uses canonical counts/symbols
  instead of a large decode table: 227 code bytes, 287 table bytes and 12
  bytes of state. It passes 68,211 comparisons against hpack's independent
  nibble-DFA, including all one- and two-byte encodings, every symbol,
  EOS/padding errors and longer strings. It does not implement HPACK field
  grammar or HTTP/2 header semantics. Its output remains tentative and its
  timing is data-dependent. Rebuilding reproduces the tested binary hash
  `77186a6bfa544a6845df196a89414404aeb49a11d8ea04fc483d5fa322e4706f`.
- The exact remaining construction, scripts, component limits and evidence
  are in `build/optimization-campaign/OPT-020/README.md` and `checkpoint.json`.
  Prioritize the complete control/HPACK state machine, credit conservation,
  fixed receive/ACK timing, full 16 KiB RAM/FAT lifetimes and complete erasure
  before product integration. Then preserve ALPN/transcript checks on both
  routes, fresh/resumed credential-free liveness, authenticated END_STREAM,
  the native-tool no-replay contract, ENV/cancel, and all affected NIC gates.
- Handoff remains on this same dirty checkout: ledger and research are not
  committed and would not appear in a new worktree. Shipping image remains
  `7ccad9a25dedc1101b12b2de90f385110e0648e8c48361b305d650e625758177`;
  no commit or push is authorized. All retained VMs stay open; no controller
  or capture remains running at this checkpoint. Overall rocks-turned estimate
  is approximately **40%** (rough **30–50%**), with functional 16 KiB
  reliability still incomplete.
- Continued repair after the maintainer's priority clarification: a separate
  `h2_retention.asm` prototype retains raw DATA plus frame headers/known control
  payloads for interpretation after authentication. Unknown extension payloads
  can be skipped. This keeps HPACK decoding out of the tentative byte path.
  Its 630 exact-8086 cases cover split control/DATA boundaries, padded DATA,
  all known frame-type retention, full legal records dominated by unknown
  payload, multi-record headers, repeated credit windows, control exhaustion,
  invalid types/tags and guard/rollback behavior.
- This variant has 514 code bytes and 1,990 bytes of state/journals inside
  `2e00..35c6`, within the existing 2 KiB spool. That does **not** account for
  the complete product or remaining post-tag protocol state. Retained DATA
  includes padding and is not display-ready. The 1,280-byte per-record control
  budget still needs an explicit authenticated resource-error policy. Complete
  HTTP/2/HPACK semantics, post-handshake TLS controls, timing/ACK isolation,
  product composition/lifetimes and all target gates remain. Shipping sources
  and image are unchanged by this component. See
  `build/optimization-campaign/OPT-020/retention-gate.json`; tested binary hash
  is `3ef0cb2ca1fb77cdf576ea8323dd39f397b93f1d2c9b8c640ab2460157baa582`.
- Continued repair now applies OPT-018's bounded cached-connect wait to the
  product source: non-3c501 waits 32 PIT wraps per attempt, with three attempts;
  the 3c501's 128-wrap allowance is unchanged. The exact connector gate adds
  delayed SYN-ACKs after 4, 18, 31, 32, 63 and 95 empty polls, stable retry
  port/ISN checks and the unchanged 3c501 timeout. `make` and `make inspect`
  pass. The resulting runtime is byte-identical to the previously live-tested
  wait candidate, SHA-256
  `1c32f1782ea16f091e765629de3eed1819b0af4389aad5662bba26a94fe58a12`.
  Exactly two bytes differ from the frozen receiver baseline, with unchanged
  150,016-byte extent and FAT 308/309. Evidence is in
  `OPT-018/cached-connect-source-{gate,binding}.json` and the build/inspect
  logs. This is a narrow connection correction, not resolution of the
  oversized-record failures or proof that every earlier timeout is explained.
- The new `h2_retention_ct.asm` removes input-dependent control flow from the
  speculative byte entry. Static inspection finds only one fixed 14-word
  snapshot loop; 52,648 guarded byte cases execute an identical 344-instruction
  trace. The complete 630-case retention matrix also passes. Code is 871 bytes;
  state/journals occupy 1,904 bytes at `2e00..3570`. This is a component path
  property, not a composed AEAD/IRQ/TCP-ACK timing proof. See
  `OPT-020/retention-ct-gate.json` and `retention-trace-gate.json`.
- `hpack_response.asm` adds post-authentication response-field decoding:
  zero dynamic table, indexed and literal fields, Huffman, status/pseudo-field
  ordering, forbidden connection fields, checked content length and trailers.
  Its 1,906 code/table bytes and 76 state bytes pass 491 independent-oracle
  cases. The 4,096-byte decoded header-list limit must be advertised; encoded
  string and decimal-value limits/error mapping are recorded explicitly.
  This is still a private decoder, not the complete HTTP/2 state machine.
- A combined gate runs collector and decoder in the same guarded 16 KiB
  machine, replacing their code window between phases. All 152 cases pass:
  header/TLS/CONTINUATION splits, long headers, full legal records with
  ignored extension bodies, and forged-record rollback without HPACK or body
  publication. State and journals together use 1,980 of the current spool's
  2,048 bytes. AEAD and HTTP/2 sequencing are still host oracles. Target
  control/reply handling, post-handshake TLS controls, complete lifetimes and
  erasure, ALPN/liveness and the live acceptance matrix remain required.
  `OPT-020/receiver-composition-gate.json` binds both images. The repair is
  incomplete; the wider campaign stays paused at roughly 40% rocks turned.
- The post-tag `h2_post.asm` controller now executes frame/control semantics
  on the target too. Its 3,957-byte image (including HPACK) passes 111 cases
  for initial SETTINGS/ACK, response/reused streams, continuation, padding,
  priority prefixes, PING replies, TX window changes, GOAWAY, RST, trailers,
  content-length completion and forged-record isolation. A 16-byte reply
  prefix handles a PING whose earlier 16 bytes arrived in the preceding
  record; guards reject any overwrite of unread control or DATA input.
- An independent h2 server then drives five packing/padding scenarios through
  three reused streams each: all 15 streams and 56,895 body bytes pass.
  Collector, controller and HPACK execute as 8086 bytes in guarded 16 KiB RAM.
  TLS AEAD, outgoing request encoding and WINDOW_UPDATE transmission are still
  host leaves. Evidence is `OPT-020/h2-post-gate.json` and
  `h2-interop-gate.json`; this is not a live product reliability claim.
- The remaining integration is concrete: validate the candidate 84-byte
  controller/reply alias at `062e..0682` through real application lifetimes;
  compose actual AEAD and TLS control handling without pre-tag timing/output;
  integrate ALPN, both liveness paths, request framing and END_STREAM; preserve
  native/ENV/cancel/reconnect behavior. The current K file slot cannot simply
  append these components: nine collector/K sectors plus eight controller
  sectors exceed its fixed 15 sectors. Replacing the obsolete receiver and
  accounting for a safe phase-transition path is necessary. Full link/FAT,
  zeroization, original-speed and all affected NIC/286 gates remain open.
  No new VM was opened or closed, no provider request was sent, and no commit
  or push was made during this construction pass.
- The next construction composes the collector with Seed's actual application
  ChaCha20/Poly1305 receiver in a mapping of exactly 16 KiB. A fixed-position
  577-byte prefix preserves the existing bounded NST/alert contract until the
  tag is checked. The saved 65-byte receive MAC moves into `35bc..35fd`; the
  next encrypted TCP tail stays in RX while authenticated DATA remains in its
  journal. Failed tentative state, the prefix and retired primitive work are
  erased. This is private source, not a new product capability.
- The combined forged-record trace test exposed variable work in the existing
  application Poly1305 reduction. A private fixed-work multiply/reduce path
  now passes 3,215 full-width operand pairs and 289 arbitrary 264-bit products
  in each of two data/stack-segment layouts, with bounded access, preserved
  registers and 24-byte primitive stack peak. Three equal-geometry forged
  records now have identical complete instruction traces and ACK positions.
  Physical timing, IRQ composition and complete stack/register erasure are
  still required; these results are not that proof. The failed earlier image
  and traces remain in `OPT-020/tls-receiver/pre-ct-poly/`.
- The actual-crypto receiver passes 28 cases: byte-fragmented TCP, maximum
  16,384-byte content with 239 padding bytes, invalid tags/types, truncation,
  resource exhaustion, alerts, and an NST during an HPACK continuation. A
  following encrypted record survives deliberate overwrite of the TX arena.
  See `OPT-020/tls-receiver/aead-gate.json`; image SHA-256 is
  `53b7e5466b9014ca5766d2120bf4ea9700ddd9d151f6171cb92a21b1d47f6068`.
- A real file-layout construction now fits: K plus its invocation leaf is
  4,085 bytes (eight loaded sectors). The 3,957-byte H2 controller uses seven
  former K-padding sectors and 373 bytes of existing S-phase padding; an
  83-byte low transition fits beside that last fragment. Runtime extent stays
  150,016 bytes, later sectors/286 tail are unchanged, and the free FAT cluster
  remains available. This uses the existing flat-file phase mechanism.
- Its 20-case composition executes the resident disk loader, actual AEAD and
  H2 phase, including all 16 read-failure positions with a partial destination
  overwrite. Before K replacement, failure returns CF into intact K. After
  replacement begins, failure clears protocol/key/record state and unwinds to
  a supplied resident return frame; it never returns into a partial K image.
  Real X/K callers still must set and validate that abort anchor. See
  `OPT-020/phase-bridge/gate.json`, image
  `f1d0af8081e13b6de0e940062394bfce91f84f7e10e229bee3e65d8573751ec9`.
- These images are explicitly **not bootable product integrations**. ALPN,
  fresh/final credential-free liveness, outgoing request/credit/control
  handling, END_STREAM plus model-completion wiring, whole-product lifetimes
  and all original-speed/NIC/286 acceptance remain. In particular, an unsent
  request fragment cannot coexist in TX with the receive control prefix:
  credit waiting must account for that lifetime. `OPT-020/INTEGRATION.md`
  records the next steps and exact map. Shipping remains `1c32f178...58a12`;
  no provider call, VM lifecycle action, commit or push occurred. Overall
  rocks turned is approximately **45%** (rough **35–55%**); the functional
  16 KiB reliability requirement remains open and wider optimizations paused.

- Continued the blocking 16 KiB construction through real 8088 h2 ALPN,
  transcript/binder and Finished/preface handling. The handshake and preface
  variants each pass 71 guarded cases. The real deadline phase chain preserves
  the larger 79-byte coalesced resumed flight (70 existing low bytes plus nine
  below configuration) and sends Finished plus the h2 preface. No bytes already
  acknowledged by the transport are discarded. The narrow 8088 EE shape still
  requires ALPN-only h2; optional EE extensions remain outside that profile.
- The new cold-only NST phase validates all bounded messages before retaining
  the first ticket, derives its PSK with actual SHA/HMAC, publishes status last
  and retires dead work/master/source state. It passes 378 cases and uses the
  six remaining cold-pack sectors. Its actual AEAD/disk/HPACK composition passes
  19 cases, including all 14 partial-sector failure positions and a following
  encrypted record. K fits exactly in its existing 4,096-byte loaded window.
  Evidence is under `OPT-020/h2-{bootstrap,nst,cold}/`; the cold receiver image
  is `e33332cf...32c5`. Ordinary callers are not yet wired, so this is not a
  bootable product integration or a live reliability claim.
- Both new cold liveness owners fit their existing slots and are undergoing
  composed validation. A larger control-reply test caught a real four-byte
  overrun into the low owner: 440 plaintext + 22 TLS + 54 network bytes exceed
  the 512-byte NIC scratch. The cold sender now fragments at 436 bytes. The
  corresponding normal sender lifetime remains part of request integration.
  A separate 286 ALPN draft is 105 compressed bytes over its existing slot;
  no storage limit or memory floor was relaxed. Overall rocks turned is about
  48%; broader optimizations remain paused. Shipping and retained VMs remain
  unchanged; no provider request, commit or push was made.

- The cold H2 liveness composition now passes 122 guarded 16 KiB cases,
  including all 96 partial-sector read failures, fragmented input, maximum
  legal TLS content, forgery and missing-ACK refusal, and 1,267 control-reply
  bytes across multiple sends. Fresh mode reaches the actual lifecycle
  preparation; final mode executes the existing success capsule. Evidence is
  `OPT-020/h2-liveness/gate.json`, image `0733dc28...a5b6bc`. This remains a
  private component integration: parent publication, ordinary requests,
  Responses completion, whole-product lifetimes and live acceptance are open.
- The packet-buffer overrun also reproduced in the normal product sender:
  437 plaintext bytes already write to `0900`, beyond its 512-byte packet
  scratch. The product now uses a separate 436-byte send limit, retaining the
  440-byte allocation and existing RAM/ENV offsets. A new 15-case guard runs
  actual TLS sealing and TCP framing, authenticates emitted records separately,
  and checks rejection before transmission at 437/439/440/441 bytes. Full
  `make` and the final-image guard pass. Runtime SHA-256 is
  `2efa4301f0969b74dd7a60f1c8ea71ca215f8c361242b77a127f652c515eb970`,
  still 150,016 bytes and FAT 308/309. This corrects the prior entry's statement
  that shipping sources were unchanged. It proves the overwrite fix, not that
  it caused all hangs; no new live reliability claim follows. Rocks turned is
  approximately **52%** (rough **45–65%**). Wider optimizations remain paused.
  No provider call, retained-VM lifecycle action, commit or push was made.

- The outbound H2 credit path now passes 37 guarded cases, including negative
  and zero windows, 512-byte source preservation while receiving controls and
  tickets, all sixteen phase-read failures, and a 70,012-byte request received
  identically by an independent h2 peer. Three forged record shapes have the
  same 1,805,235-instruction trace and ACK positions; this remains emulator
  evidence, not physical timing. Rebound cold controllers pass all 122 cases.
- Actual R/X request serialization is now composed too: seven cases cover the
  cold greeting, ordinary chat, one-byte/zero/wide credit, maximum key length
  and compaction. The real JSON keeps tools, identity, escaped prompt text and
  gpt-6.1-sol/max. A 401-byte request helper fits unused conventional-RAM code
  headroom and R's existing third file sector; X stays within three sectors.
  The image remains 150,016 bytes. Evidence is in `OPT-020/h2-requests/`, image
  `72edad5c...80bb3f`. This is still non-bootable: response/scheduler wiring,
  tool/far-source/error composition, complete lifetimes and original-speed
  acceptance remain. Current product stays `2efa4301...b970`; no provider call,
  VM lifecycle action, commit or push occurred. Roughly **55% rocks turned**
  (range **48–68%**); the 16 KiB blocker remains open.

- The private response owner now connects actual R/X, TLS/H2, T and the
  resident retry scheduler. It requires the model completion event plus
  authenticated END_STREAM, rejects non-200 bodies before T, and prevents
  replay after partial text or cancellation. The 23-case response gate caught
  and corrected a disk-swap unwind anchor two bytes too low. Eight scheduler
  cases cover identical no-output retry, visible failure and the next prompt,
  as well as compaction followed by the human answer.
- The actual M/O/DPI native loop now writes `b8 2a 00 cb`, executes MOV AX,42 /
  RETF, reads it back, receives an answer and returns to input across four
  reused streams. This exposed a second integration bug: a byte-copy helper
  changed carry and made a successful native continuation report send failure.
  It now preserves flags. Three native cases also prove the tested write is
  not repeated after a failed continuation and an incomplete unexecuted call
  retries before one dispatch. These are synthetic peer tests, not live model
  or original-speed emulator results.
- Four publication cases join the real root frame, final liveness controller,
  success/abort capsules and parent READY store to the first response. Missing
  acknowledgement or forged liveness sends no credentials; exhaustion reaches
  the visible failure message. The middle secure acquisition/resumption/FO
  flight remains a fixture in this gate, so full cryptographic boot composition
  is still open. All 122 cold-controller cases pass again with the response
  helper present in their shared third file sector.
- The exact latest private image passes **160 composed cases** and is SHA-256
  `d7e6e98499d41d164e684222a89cdcca234d2b2bd467339b3b3bf64a384dcfb9`;
  the separately rebuilt request-only image passes seven cases. Runtime extent
  remains 150,016 bytes, K is 4,096, R 1,536, X 1,495, T 957; the request and
  response helpers are 403 and 318 bytes. The 96-byte arena/context floor is
  preserved. Evidence and remaining protocol/lifetime/286/live gates are in
  `OPT-020/INTEGRATION.md` and `checkpoint.json`. H2 remains private; shipping
  stays `2efa4301...b970`. No provider call, retained-VM lifecycle action,
  commit or push occurred. Roughly **60% rocks turned** (range **53–72%**);
  functional 16 KiB reliability remains the blocker for wider optimizations.

- First live H2 boots reached the server but rejected its authenticated empty
  SNI acknowledgement before client Finished. The private 8088 handshake now
  accepts exactly h2 plus an optional empty SNI acknowledgement in either
  order. The resumed CCS/record handoff holds 83 bytes in the existing low
  span and configuration gap. All 131 handshake cases and both real ML-KEM
  deadline compositions pass. An additional 23 cases cross the formerly
  separate fresh deadline/protected-controller boundary. The header parser's
  code retires before the authenticated tail reuses its RAM; no RAM or file
  sector was added.
- The rebuilt private image is `37829626050b5a26854ceba97a57deea3f2bd30a0aa29e3a487acd780e85b3f1`.
  Its full 122-case cold-controller matrix and 25 bound root/FO/auth/lifecycle
  slots pass. On original-speed NE2000 with exactly 16 KiB and read-only media,
  the fresh client Finished arrived 11.168 seconds after ServerHello. The live
  VM subsequently rendered the model greeting and accepted its first follow-up
  prompt. Follow-up/reuse, other NICs, complete lifetimes and the 286 H2 route
  remain open; greeting alone is not reliability acceptance. Evidence is under
  `OPT-020/live/h2-ne2k8-16k-sni-01/`. The same image is now being tested on the
  32 KiB direct-entry path. All VMs are retained for the maintainer. Shipping
  remains `2efa4301...b970`; no commit or push was made.

- The private 286 H2 acquisition/resumption route now passes 43 actual-flight
  composition cases, including all nine partial parser/helper reads on each
  route, control-send failures, forgery, and protocol/ALPN refusal. A 334-byte
  adapter uses the unused third fresh-post sector and retired conventional RAM
  at `5500`; the shared parser remains byte-identical. HELLO is 5,630 stored
  bytes and flight is 3,041, retaining their 11- and 6-sector slots. The exact
  tail graph and 12 hostile packaging cases pass at 293 runtime sectors.
- Live 16 KiB runs consistently completed the greeting but stalled after the
  first human submission. Metadata plus wire records show six authenticated
  WINDOW_UPDATE records were consumed before the response header stopped.
  The receive loop acknowledged only while collecting a partial TLS record;
  complete short records could fill the advertised 256-byte TCP window without
  an ACK. A new actual-code peer-window test reproduces the stall with 245
  unacknowledged bytes and no rendered answer. The private receive path now
  acknowledges before waiting for a new TCP payload. Five backpressure cases
  (0/1/6/8/20 controls) and all 23 response/reuse/failure cases pass afterward.
  This is a reproduced transport fix; its live acceptance is still running.
- The 286 live probe also displayed a model greeting, then failed its follow-up.
  The 32 KiB probe completed final authenticated liveness but did not reach its
  direct-return trampoline. A separate return-frame trace is in progress.
  Two earlier 32 KiB waits were harness identity-dialog races, not product
  failures; the startup check now requires the exact PID's main VM menu, and
  its targeted regression passes. Shipping remains `2efa4301...b970` while
  these H2 changes are private. Current ACK-fixed universal candidate is
  `1cd78877b9206e6f863571f9571f2288e4e495d696c8f86d1837c432e4e36316`.
  Approximately **65% rocks turned**; all three paths still require repeated
  live turns and integration acceptance. VMs are retained; no commit or push.

- The ACK-fixed private universal image completed a live greeting plus four
  correct 286 turns: fortytwo, fifty, twentyfive, four. Screens show the prompt
  returned after each answer; model context was preserved. The host capture
  includes concurrent 8088 probes and needs per-flow H2-aware wire accounting;
  the old HTTP/1 dialogue checker cannot count H2 control replies as requests.
- The 32 KiB loss is now reproduced: cold NST retirement scrubbed `3f1c..SP`
  even on the `8000` stack, erasing the direct return trampoline and arena.
  Retirement now selects the direct stack floor `7a40`, preserving its live
  64-byte return reservation. The original fails at its first `3f1c` write;
  381 updated NST cases pass, including direct-tier success/failure/repeated
  ticket preservation. A corrected 32 KiB live run is in progress. Universal
  candidate is `f7a53351e2dfa2d514f7aaa2198d75475d902e6272fb312f374b32c205243614`.
  Approximately **70% rocks turned**; shipping integration and full floor
  reliability acceptance remain open. No commit or push; all VMs retained.


- After the maintainer's battery interruption, saved screens and captures
  confirm four correct dependent replies on the 286, 8088/32 KiB and 8088/16
  KiB NE2000 paths. The 16 KiB 3c503 also completed four replies; a diagnostic
  3c501 run completed them across one bounded reconnect. These are private
  candidate results, not final acceptance. The earlier ordinary 3c501 cold
  failure remains part of the repetition requirement. All old VMs had exited
  with the interrupted host session; new test runners close their own VM.
- H2 implementation is now promoted into canonical sources, retaining the
  293-sector flat runtime, eight-sector K, original driver/FAT contract and
  96-byte arena/context floor. Independent canonical gates cover authenticated
  receive, credit/backpressure, actual R/X requests, response completion,
  compaction/retry, native write/execute/read and root publication. Handshake
  Poly1305 remains byte-identical; only the application primitive uses the
  fixed-work reduction. The full build/regression chain is still running.
- A later 286 idle reconnect failed before a new SYN. This is reproduced:
  retiring a failed H2 request wipes temporary prompt length/buffer, while the
  286 bootstrap requires that length to match its durable resend length.
  The N phase now reconstructs the unexecuted human prompt from its ordinary
  display text before escrow, preserves video, and refuses executed/pending
  tools. Forty-three exact N/bootstrap cases pass across prompt lengths,
  CGA/MDA widths, poisoned temporary state and invalid/replay states.
- Fresh readonly runs are exercising four dependent replies plus a native
  four-byte program on all three target paths. The 286 additionally waits ten
  minutes before the program prompt to exercise the repaired idle reconnect.
  Their frozen candidate is `d39a473cf3b825b5c91fbdab3de9901a353cd3847dbbe4ec95d23531fffdfe51`.
  A subsequently observed non-ASCII greeting is traced to cold `Greet.` omitting
  the ordinary ASCII instruction; that request is now explicitly ASCII too.
  The final build and affected fresh live repeats must include this small
  request change. Do not report all three reliable until those gates finish.
- New exact larger-memory request tests preserve 32 KiB context and stream a
  65,543-byte conventional far context through JSON escaping and peer credit
  replenishment; 22,000-byte far compaction also passes. Wire evidence now
  scopes explicit ports and reviewed UI turns: encrypted H2 control traffic
  is never counted as model replies. Evidence is under
  `OPT-020/product-integration/` and `OPT-020/live/`. No commit or push.

- Canonical offline request composition exposed a cold-start edge case: R left
  dialogue offset/count as uninitialized BASIC scratch before X's new final
  bounds check. Cold R now explicitly clears all three words; poisoned-state
  cold/ready serialization passes. The seven normal request cases, far requests,
  response, retry, native, publication, backpressure, disk failures, NST,
  handshake and liveness gates pass on the isolated canonical candidate.
- The repaired 286 idle route now completes fresh acquisition/resumption and
  native write/execute/read. Its final answer nevertheless repeats the earlier
  word `four`, so the live case is a failure, not acceptance. It was stopped
  and its VM closed after evidence capture. A faithful BIOS-scroll regression
  reproduces two causes: native continuations omit the user label, and tool
  scrolls do not move the originating prompt marker. Later requests serialize
  blank cells or a tool-status line instead of the human request.
- X now labels the originating human request on every native continuation.
  Renderer/tool/save status scrolling tracks that prompt's display row. The
  exact four-request write/execute/read/answer gate now preserves the complete
  prompt both high on screen and after six BIOS scrolls. Runtime sectors and
  memory ceilings are unchanged. This candidate is
  `1bc86e85bbcecd73e0b461890174c9517de489db4ffb73b81f18fd7d5e5436ad`;
  full make and affected live repeats remain required. New cancellation cases
  also prove a visible stop without replay and a working next human request.

- ENV regression uncovered an existing alias bug: the save directory lookup
  wrote its cluster into `fs_file_cluster`, which is also the live
  `save_region_stored` word. The writer produced a header declaring 295 region
  bytes in a 174-byte file. The lookup now returns its cluster in AX without
  touching the trim size. Actual 16 KiB save/restore, header/payload corruption
  rejection, read-only failure, unchanged H2/key/user state, and stream-three
  reuse pass. This fixes the codec and lifetime boundary; it is not a live
  native save_env model test. Candidate is
  `9d1eda26f3f5ce271aede0b7c2685df11e2b60089e8468975d4da508d62d9051`;
  only W differs from the prompt-fixed live image, and no memory/file layout
  changes. Wider campaign remains about 40%; reliability repair investigation
  is roughly 80% with live acceptance outstanding.

- The full packaged ENV gate exposed a second real save failure: the allocator
  stopped at cluster 300 even though the last valid data cluster is 310. With
  the current full floppy, its one remaining free cluster was never visited.
  The bound is now derived from the 160 KiB geometry. The writable regression
  forces allocation of that last cluster; readonly and full-media cases pass.
  The intermediate candidate `184cd51693dbd3295bc6f52dc520a4b1524663eb01f07c2374cc84b5242e85b0`
  passed `make`, all 18 HTTP/2 gates, and the remaining standalone TLS guards.
- A later 286 native run correctly retained its prompt but repeatedly executed
  write/execute/read without a final answer. Exact synthetic requests sent to
  the configured model reproduced this: two retained tool pairs omit the
  original write after the read. Restoring that result, either as a full pair
  or a compact completed-result journal, produced AX 42 and the four bytes.
  These host diagnostics explain the failure; they are not target acceptance.
- The current candidate replaces the old prior-pair allocation with a bounded
  90-byte journal of whole result lines and preserves the current structured
  call/output. It requests one tool per response. After eight calls it sends
  the last output with tools disabled; an unexpected ninth call cannot execute.
  Exact 16 KiB request, native, budget, failed-continuation and BIOS-scroll gates
  pass. The 293-sector file, resident addresses and 96/96-byte floor are unchanged.
  Frozen candidate `e3e0b888fa41e2ea72db3854e54da6a28226752f84c6c0a5a25da94e0815574f`
  is undergoing the three main live runs and full build. Superseded runs are
  preserved as partial evidence and their VMs closed.
- Test launches now share a hard three-VM cap. No-card CGA/MDA and missing-driver
  menus were checked and all their VMs closed. The updated 286 serialized timing
  harness executes the current H2 preface/control exchange and locates its own
  code above the parser's RAM; its semantic gate passes. Fresh serialized timing
  and the batched ISA NIC matrix remain required. Reliability investigation is
  about 85%; the wider optimization campaign remains about 40%. No commit/push.

- The final journal candidate now passes `make`, `make inspect`, BASIC helper
  generation, all 18 H2 integration gates and the standalone TLS regressions.
  Canonical and frozen `SEED.SYS` are byte-identical. The 286 live run completed
  four correct dependent text replies, a ten-minute idle, one fresh reconnect,
  and exactly one write/execute/read sequence. Its final visible answer is
  `AX (decimal): 42` and `Bytes: B8 2A 00 CB`, followed by the input prompt.
  The explicit-flow capture gate passes for ports 56542/56588/57106/57127;
  all four ServerHello-to-Finished intervals are below 8.60 seconds. Its VM
  closed automatically and the read-only image and protected inputs remained
  unchanged. Evidence: `OPT-020/live/h2-286-tool-journal-01/`.
  Both 8088 main runs, the remaining NIC repetitions and serialized timing
  are still in progress; this is not yet three-path reliability acceptance.

- Fresh serialized 286 timing now passes all eight components on the exact
  6 MHz / 512 KiB profile. Conservative acquisition and resumption CPU sums
  are 147 ticks / 8.074 s and 170 ticks / 9.337 s. The input manifest remained
  unchanged, and all eight private VMs closed with unchanged read-only images.
  `OPT-020/serialized-final/report.json` records the remaining measurement
  limits: component CPU sums exclude NIC/TCP wall time and do not measure the
  whole offline certificate path as one interval. The separate reviewed live
  286 capture above supplies connection, application and reconnect evidence.

- The final 32 KiB direct-boot candidate completed four correct text replies,
  ten minutes idle, one fresh reconnect and one write/execute/read sequence,
  then returned to input. The model spelled the correct result as
  `axfortytwobytesbeighttwoazerozerocb`, carrying over the earlier letters-only
  request. Numeric format compliance failed; functional execution and response
  completion passed independent visual review. The literal `42` observer was
  stopped only after a fresh exact-PID screenshot showed the returned prompt,
  and its original interrupted result is preserved. The VM closed immediately.
  The flow gate's explicit manual-completion mode binds that review to its
  screenshot hash and time, retains the formatting caveat, and rejects actual
  runtime errors, wrong results, missing prompts and altered evidence. Six
  hostile review cases are rejected. Ports 56615/56662/57446/57560 pass, with
  fresh deadlines below 11.21 s and resumed deadlines below 6.79 s. Evidence:
  `OPT-020/live/h2-ne2k8-32k-tool-journal-01/`. The 16 KiB native run and the NIC
  matrix remain pending. Reliability investigation is about 88%; no commit/push.

- The current exact 16 KiB 3c503/MDA regression passes greeting, reused first
  response (`fortytwo`), ten-minute idle, one fresh reconnect and dependent
  second response (`fifty`), with returned input prompts. Its explicit four
  flows pass both fresh deadlines below 11.23 s and resumed deadlines below
  6.84 s. Read-only media and protected files are unchanged; the VM closed
  before the NE1000 case started. Evidence:
  `OPT-020/live/h2-nic-3c503-mda-journal-a1/`. Reliability investigation is
  about 89%; the 16 KiB native result and remaining NIC cases are still open.

- The final original-speed NE2000 / exactly 16 KiB ROM BASIC run now passes
  all five turns: four correct dependent text replies, ten minutes idle, one
  bounded fresh reconnect, then one write/execute/read of `B8 2A 00 CB`.
  The visible final answer is `AX = 42; Bytes: B8 2A 00 CB`, with the input
  prompt returned. Its ordinary automatic oracle and independent visual review
  both pass. Explicit flows 56723/56786/58107/58180 pass, with fresh deadlines
  below 11.20 s and resumed deadlines below 6.80 s. The image and protected
  inputs are unchanged, and its VM closed automatically. Evidence:
  `OPT-020/live/h2-ne2k8-16k-tool-journal-01/`.
  All three main CPU/RAM paths therefore have current functional acceptance,
  retaining the 32 KiB numeric-format caveat above. At 16 KiB, text turns took
  about 4–13 minutes and the post-idle native sequence about 32 minutes; these
  are measured slow completions, not latency improvements. Remaining ISA NIC
  cases still block closure of the whole repair gate. Reliability investigation
  is about 92%, wider campaign about 40%; no commit or push.

- WD8003EB now passes the same exact 16 KiB first-response/reuse/idle-reconnect
  regression, with `fortytwo` then `fifty` and the returned input prompt. Its
  four owned TLS flows are 58112/58187/58689/58772; fresh deadlines are below
  11.26 s and resumed deadlines below 6.80 s. The old socket accepted one send
  before its close was observed, returned no response records, and retired
  before the fresh acquisition. The NIC capture gate now accepts that permitted
  pending-turn retry, matching the main-path policy, while retaining the exact
  four-flow limit and new-session answer requirement. Extra/missing/reordered
  connection evidence is rejected; the clean-close 3c503 case still passes.
  The read-only image and protected inputs are unchanged, and the WD8003EB VM
  closed before the second 3c501 repetition opened. Evidence:
  `OPT-020/live/h2-nic-wd8003eb-journal-b3/`. Reliability investigation is
  about 93%; the remaining NIC cases continue under the three-VM limit.

- NE1000 now passes the exact 16 KiB first-response/reuse/idle-reconnect
  regression with both correct answers and the returned input prompt. Its
  four owned TLS flows are 58500/58568/59107/59171; fresh deadlines are below
  11.20 s and resumed deadlines below 6.79 s. The second reply completed in
  about 1,001 seconds after the idle. Read-only media and protected inputs
  remained unchanged, and its VM closed before WD8003E started. Evidence:
  `OPT-020/live/h2-nic-ne1k-journal-a2/`. Reliability investigation is about
  94%; WD8003E, two 3c501 runs and Novell NE1000 remain. No commit or push.

- The first current-candidate 3c501 run passes greeting, first-response reuse,
  ten-minute idle, one fresh reconnect, `fortytwo` / `fifty`, and returned
  input. Owned flows 58959/59024/59540/59617 pass, with fresh deadlines below
  10.45 s and resumed deadlines below 6.27 s. The read-only image and protected
  inputs are unchanged; its VM closed before Novell NE1000 started. Evidence:
  `OPT-020/live/h2-nic-3c501-journal-b1/`. The separate 3c501 repetition remains
  required because of the earlier intermittent cold failure. Reliability
  investigation is about 95%; WD8003E and Novell NE1000 also remain open.

- The separate 3c501 repetition also passes, including both correct replies,
  a ten-minute idle and returned input after one fresh reconnect. Its owned
  flows 59127/59203/59729/59814 pass fresh deadlines below 10.45 s and resumed
  deadlines below 6.36 s. This run exercised the permitted pending send on
  the old socket before its retirement; the answer completed on the new
  session. Read-only media and protected inputs remain unchanged. The VM
  closed automatically, leaving only the WD8003E and Novell NE1000 cases
  running. Evidence: `OPT-020/live/h2-nic-3c501-journal-b4/`. Reliability
  investigation is about 96%; no commit or push.

- WD8003E passes the exact-floor greeting, reused first response, ten-minute
  idle and bounded reconnect with `fortytwo` / `fifty` and returned input.
  Its owned flows 59542/59629/60182/60250 pass fresh deadlines below 11.18 s
  and resumed deadlines below 6.79 s. One pending send used the old socket
  before its retirement, then the answer completed on the new session. The
  image and protected inputs are unchanged; the VM closed automatically.
  Evidence: `OPT-020/live/h2-nic-wd8003e-journal-a3/`. Only Novell NE1000
  remains active. Reliability investigation is about 97%; wider campaign
  remains about 40%. No commit or push.

- Novell NE1000 completes the final NIC case with `fortytwo` / `fifty`,
  ten-minute idle, one bounded reconnect and returned input. Owned flows
  60016/60076/60613/60687 pass, with fresh deadlines below 11.17 s and resumed
  deadlines below 6.86 s. A pending send used the old socket before retirement;
  the answer completed on the new session. Read-only/protected inputs are
  unchanged, and the VM closed automatically. Evidence:
  `OPT-020/live/h2-nic-novell-ne1k-journal-b2/`. The queue reused the already
  completed WD8003EB and 3c501 cases without launching duplicate VMs.
- Final acceptance is complete on 2026-10-09: ten reviewed runs, 29 prompted
  turns, all three main CPU/RAM paths and all seven original-speed ISA NIC
  profiles, with a second 3c501 run. `OPT-020/final-audit.json` rechecks every
  scoped capture gate, extracts the same runtime through each image's FAT
  chain, verifies canonical/frozen/test image equality, and checks protected
  input and capture hashes. All 18 H2 gates, 13 standalone TLS guards and
  eight serialized 286 components are current; timing-measurement limits are
  retained. `vm-cleanup-final.json` confirms zero remaining 86Box processes.
  Functional reliability investigation: 100%; wider campaign: about 40%.
  The 32 KiB numeric-format caveat, slow 16 KiB timings and physical entropy
  limits remain explicit. No commit or push. Proposed checkpoint message:
  `Fix minimum-memory chat and native-tool reliability`.

### OPT-021 — Attribute the 8088 offline-proof workers

- Wishes: 3, with whole-route accounting for 1, 2 and 10.
- Question: do current, byte-bound full-FO and exact-leaf/CV worker profiles
  identify a concentrated computation cost worth a narrowly scoped follow-up?
- Baseline: `38b2f40`, runtime `e3e0b888fa41e2ea72db3854e54da6a28226752f84c6c0a5a25da94e0815574f`.
  Campaign-entry 154.6 s initial and 69.4 s resumed proof spans are historical,
  not measurements of this HTTP/2 revision or of either worker in isolation.
- Allowed surface: isolated measurement under `build/optimization-campaign/OPT-021/`
  and this ledger; no shipping crypto or trust changes. Start with exact packed
  FO and authentication workers, then account for regeneration/controllers and
  phase I/O before any whole-route performance claim.
- Required evidence: match emitted worker bytes to this runtime's actual pack
  slots; execute valid deterministic or recorded credential-free public vectors;
  attribute instructions to routines; retain the worker's result, RAM bounds,
  stack and preserved-state checks. State cycle-model and elapsed-time limits.
  Physical entropy, provider deadline and live-security claims stay separate.
- Exit: rank one measured follow-up with explicit missing evidence, or record
  why the supposed hotspot is not supported. Implementation still requires its
  own bounded spike and relevant acceptance; no optimization commit is approved.
- Status/owner: **scoped worker profiling complete**, in the existing campaign
  context; follow-up OPT-022 selected below.

#### OPT-021 result and selected follow-up

Both independently rebuilt workers match the bytes and SHA-256 in the committed
runtime's actual pack slots. The valid full-FO vector passes in 5,835,668
instruction hooks: `fo_rotl64_to` accounts for 3,053,688 (52.3%) and the remaining
`fo_keccak_f1600` body for 2,169,307 (37.2%). Together Keccak accounts for 89.5%.
The FO image is 2,829 bytes in its existing six-sector slot, leaving 243 bytes
of padding. Its stack low-water is `0x3fe6` (26 bytes below the floor stack top).

The recorded credential-free exact-leaf/CV vector passes in 9,906,882 hooks.
`p256_kmul8` accounts for 41.9%, reduction for 13.1%, and the other multiplication,
add/subtract and inversion helpers account for much of the rest. The auth image
is 6,592 bytes in thirteen sectors, with 64 bytes of padding; stack low-water
is `0x3fa8` (88 bytes). Both runs reject CPU instruction/data accesses at or
above `0x4000` while executing and retain the original checker result and
preserved-state assertions. The harness maps extra poison sentinels, not extra
usable target memory.

These are **worker instruction counts**, including REP terminal and callback
hooks. Variable-count shifts and multiplication make instruction percentages
especially unsuitable as wall-clock percentages. Regeneration, candidate work,
controllers, floppy loads and the complete current proof spans remain outside
these numbers. They do not imply a measured 89.5% proof-time opportunity.

Disposition: **profiling complete for the two scoped workers; select OPT-022**.
Prioritize FO rotations because FO repeats in both proof epochs, its hotspot is
concentrated, and its current slot has more implementation room than P-256.
Keep the P-256 result as a later measured avenue. Evidence is
`OPT-021/fo-profile.json`, `auth-profile.json`, `profile.py` and their exact
assembled worker/listing files. Product source, runtime, images and local model
configuration remain unchanged after the reliability commit.

### OPT-022 — Test faster 8088 full-FO Keccak rotations

- Wishes: 3; preserve whole-route and floppy accounting for 1, 2, 4 and 10.
- Question: can public-count specialization or less loop/address bookkeeping in
  `fo_rotl64_to` reduce complete full-FO target computation by at least 10%
  while retaining its six-sector slot and current RAM/stack contract?
- Baseline: the validated OPT-016 DPI cleanup committed with this entry;
  current runtime
  `2e5d631fa81bb575343fb52782195672e0fc3e4d797a905c9142b329cf3e65b1`.
  OPT-016 changes only runtime sector 201, so the packed FO and auth workers
  remain byte-identical to OPT-021. Bind prototypes to this current source
  using `OPT-016/integration/candidate-binding.json` and `final-audit.json`.
  OPT-021 exact packed FO is 2,829 bytes, 5,835,668 instruction hooks,
  rotation share 52.3%, stack low-water `0x3fe6`.
  No calibrated current elapsed time exists yet. The helper already decomposes
  rotations into whole words plus paired variable shifts; it is not a naive
  64-iteration bit loop.
- Allowed surface: first isolate prototypes/measurements under
  `build/optimization-campaign/OPT-022/`; only consider
  `tools/crypto-bench/tls13-poc/fo_tail_kernel.asm` for eventual integration.
  Do not propagate a candidate into keygen, candidate, P-256, deadline or
  application crypto copies without separate byte/cost/lifetime accounting.
- Required evidence: all rotation counts and word boundaries, register/source/
  destination/stack equivalence, complete valid and implicit-rejection FO,
  hostile/corrupted inputs, exact pack composition and zeroization. Preserve
  public-only addressing/control choices and all authority transitions.
  Count emitted bytes, full-worker instructions and variable-shift costs;
  use original-speed target A/B timing before claiming elapsed savings. Before
  integration run the relevant current build/offline/live gates, with no extra
  VM windows beyond the established cleanup policy.
- Exit: a narrowly validated working improvement, or a bounded negative if
  net full-worker benefit, slot size or security/memory checks do not hold.
  Later commit/push still require maintainer approval.
- Status/owner: **validated local working improvement; uncommitted as
  requested**. This fresh campaign context completed the carry/rotation rewrite,
  equivalence argument, original-speed timing and nine-case source integration.
  OPT-016 and OPT-021 evidence is retained by exact source/runtime bindings.
  Use this same checkout so the active OPT-022 edits and ignored measurement
  artifacts remain available. Preserve unrelated VM config/NVR,
  screenshots and capture state, and keep the local model preference unchanged.

#### OPT-022 private result and integration gate

The first prototype unrolls four residual-shift outputs with fixed source-word
loads and a public destination-word index, removing the offset-pair loads and
mutable loop bookkeeping. A second adds a public one-bit path for theta and
rho=1, using a carry chain without spilling lane operands. The selected worker
is 2,915 bytes, leaving 157 bytes in the same six-sector slot (baseline 2,829 /
243). Its full valid execution is 4,599,332 instruction hooks versus 5,835,668
(21.2% fewer), with unchanged stack low-water `0x3fe6`. The simpler unrolled
variant is 2,875 bytes / 4,735,556 hooks. CL-shift EU accounting is included in
the private ranking model; its common-instruction, REP/prefetch and IRQ limits
remain explicit. It is not a calibrated cycle total.

Each of the three variants passes 7,360 primitive cases: all 64 rotation counts,
all one-bit basis lanes, word/carry boundaries, zero/ones and deterministic
random lanes, high count bits, varied registers/CH and odd source/destination
addresses. Registers, source bytes, destination guards, exact write ranges and
caller-only stack residue agree. Both original and selected full workers pass
the same 31 valid/corruption/implicit-rejection and public-read-failure cases,
with floor memory guards and preserved config/capsule/video/device sentinels.
Addresses, branches and shift counts depend only on public rotation counts;
comparison, selection and authority transitions are unchanged.

Sequential read-only ROM BASIC A/B runs on the original 4.772728 MHz / exactly
16 KiB profile execute the exact packed bytes and real RAM public-object copies.
Three valid repeats plus one implicit-rejection run each measure 415 baseline
ticks and 334 candidate ticks: 22.7940 -> 18.3451 s, saving 4.4490 s / 19.52%.
Setup, serial and output verification are outside each interval; timer IRQs are
included. Both VMs closed immediately. These are emulator full-worker timings,
not whole-route, provider-deadline or physical entropy claims.

The private exact pack changes only FO. Its keys/destinations, 130-sector pack,
293-sector runtime, RAM ranges and fresh/resumed phase-load sequences stay
unchanged. Both real regeneration/candidate/full-FO chains, fresh exact-leaf/CV,
root status-last, abort cleanup and eight-entry lifecycle/erasure gates pass.
OPT-021's FO baseline and auth evidence remain bound to OPT-016's runtime by
exact slot bytes; auth was not reprofiled. The selected private runtime is
`866fba3b4cdf77f6fce9830791f409cfb78e6ee6f7e768bea038a41a328a6b0a`.
The initial private flat-runtime binding (`238e5105...`) incorrectly replaced
the final 286 adapter in reserved raw-pack sector 164 with zeroes. Shipping
Make preserved the adapter correctly. The private binder now replaces only
FO's actual six sectors and explicitly checks sector 164 preservation; the
corrected flat image equals the shipping build and differs only in 126–131.
This was caught before any product VM launch. The worker/vector/timing evidence
is unaffected; the corrected composition report supersedes the earlier log.

The source helper is now selected for integration in `fo_tail_kernel.asm` only.
`make`, `make inspect` and `make basic-bootstrap` pass on the corrected runtime,
along with 18 HTTP/2 composition and 13 standalone TLS gates. Eight serialized
286 payloads independently reassemble byte-identically to their accepted
baseline; prior timing acceptance is retained without a new timing claim.
The final live acceptance below passes; earlier incomplete observations are
retained as history. Live validation uses four dependent text turns with one
ten-minute idle/reconnect on the three CPU/RAM paths, and two turns with idle/reconnect on the remaining six original-speed
NIC profiles. Native/ENV/application workers are byte-identical; their OPT-016
acceptance is retained separately, not relabeled as newly exercised native
turns. Evidence and the equivalence argument are under
`OPT-022/REPORT.md`, `binding.json`, variant profiles/hostile results,
`equivalence.json`, private timing results and `composition/report.json`.

The first live queue accepted the 286/512 KiB and 8088/32 KiB cases: four visible
text replies each, exact owned TLS flows, deadline checks, reuse and one bounded
post-idle reconnect. The 8088/16 KiB case completed its first three dependent
replies, and 3c503/MDA completed its first reply. Their pending post-idle replies
and NE1000's first reply were interrupted when all three 86Box processes exited
within ten seconds, before the 1,200-second reply timeout. Logs report process
exit rather than a runtime failure screen; no new 86Box crash report was found.
The cause is unknown. The initial queue stopped
without launching remaining cases, and all its VMs closed. Protected entry
inputs and read-only images remain byte-identical. These captures remain
unaccepted in `integration/interrupted/` and `integration/interruption.json`.
The related campaign chat separately committed and pushed OPT-016 as `831170c`
while intending OPT-022 to continue. `integration/concurrent-checkpoint.json`
records unchanged protected source/runtime bytes across that checkpoint.
No pause instruction was received; the two accepted cases were retained and
the seven unfinished cases were rerun. The nine-case gate was incomplete at
that resume checkpoint and subsequently passes in the final audit below. This OPT-022 chat has made no commit or push.

The first NE2K retry hit a private observer failure: a ROM BASIC syntax error in
line 90 was mistaken for the greeting by the prompt-shape oracle. It never
established Seed acceptance and was closed and archived separately. Concurrent
host modifier-key sequences are a suspected injection cause. The private
runner now serializes exact-PID input, requires `Hello` at greeting and refuses
BASIC syntax-error frames. The other two retry VMs completed both replies and
passed their owned wire gates; NE2K was rerun with the stricter observer and
passed all four replies.
Product and tracked harness sources are unchanged. Details are in
`integration/observer-failure.json` and `integration/interrupted/`.

The first 3c501 attempt visibly fails at `agent setup failed 00/12`. Its exact
owned acquisition flow has 12 client retransmit payloads, and peer FIN precedes
client Finished by 1.7981 seconds. This failed gate is retained under
`integration/failures/3c501-before-greeting-01/`; the failure cause remains
unestablished. Full FO is scheduled after acquisition retirement, and the
failing deadline workers are byte-identical; this placement is a static
inference, not an instruction trace. The one bounded candidate repeat on the same
image/profile/model completed both replies and passed independent visual and
owned wire gates. Independent process inspection confirms closure;
the automatic report briefly retained the old PID, so the private runner now
waits for PID retirement after scoped closure. No wire gate is waived.

The initial WD8003EB second turn exceeded the private 1,200-second UI
observation budget. Its final screenshot contains the correct `Fifty` answer
but no returned input prompt, so the case closed without acceptance. The delay
cause is unestablished. `integration/wd8003eb-observer-timeout.json` binds its
result, screenshot and capture. One unchanged-image/profile/model repeat
completed as `wd8003eb-16k-02` with a 1,800-second UI observation budget; answer,
input-prompt, ownership and all TLS deadline/wire checks passed. No product
or tracked harness change was made for this observation budget.

#### OPT-022 final local checkpoint

`integration/final-audit.json` independently rechecks the exact candidate core,
all frozen read-only FAT images, protected source/config/capture inputs, complete
hash-bound visual reviews, owned TLS flows and post-idle connection ordering.
All nine cases / 24 text replies pass. It requires exactly four owned TLS flows
per case and the second acquisition after the full idle window; the main cases'
first three replies reuse the initial use connection. Every VM closed at its
test end, the shared launch guard kept at most three open, and zero remain.
The source integration changes only the FO helper and this campaign ledger;
unrelated cfg/NVR, original 3c501 screenshots, root capture and local model
preference remain preserved. HEAD is the independently approved OPT-016
checkpoint `831170c`, not a new OPT-022 commit.

The complete FO worker saves 4.4490 s / 19.52%, meets the >=10% question and
retains the six-sector/RAM/stack contract. This closes OPT-022 as a narrow working
improvement. Broader proof/dialogue latency, physical entropy and provider-edge
characterization remain separate work. Investigation coverage stays about
**44% explored** (rough **34–54%**), counting the resolved rotation avenue rather
than treating the wider wishes as solved. No further optimization, commit or
push is included in this request. A future coherent checkpoint title is
`perf: speed up 8088 full-FO Keccak rotations`; committing still requires the
maintainer's explicit go.

### OPT-023 — Attribute the composed 8088 offline proof after OPT-022

- Wishes: 3, with 1, 2, 4, 6 and 10 cost reconciliation.
- Question: after the accepted FO rotation change, which remaining worker or
  phase-loading cost dominates the fresh and resumed offline proof, and does
  that evidence favor a narrow regeneration/Keccak change over P-256 work?
- Baseline: HEAD `831170c` plus the uncommitted OPT-022 helper; current runtime
  `866fba3b4cdf77f6fce9830791f409cfb78e6ee6f7e768bea038a41a328a6b0a`.
  FO alone measures 334 BIOS ticks / 18.3451 s. OPT-021 omitted regeneration,
  candidate/controller execution and phase loads; the campaign-entry whole-
  proof times are not current-revision measurements.
- Allowed surface: this ledger and isolated evidence under
  `build/optimization-campaign/OPT-023/`. Shipping sources, current images,
  OPT-022's uncommitted helper, local config and all prior evidence stay intact.
- Required evidence: independently recheck OPT-022's recorded result; bind
  freshly assembled pack bytes to the shipping runtime; execute both actual
  offline chains with routine/phase attribution, exact successful load/sector
  accounting, preserved-state and conventional-RAM guards. Separate target
  instruction counts from elapsed time and modeled disk reads from real I/O.
  Use original-speed isolated timing if needed to rank the dominant workers;
  at most three VMs may be open and each closes when finished.
- Exit: a quantified next optimization with a bounded source/validation scope,
  or a supported negative result. No product gain follows from attribution
  alone. Continue ordinary investigation automatically; a substantial new
  algorithm/security construction follows the recorded fresh-context rule.
- Status/owner: **completed in the resumed campaign controller**. The designated
  OPT-022 chat is completed/idle, and process inspection found zero 86Box VMs.
  Preserve earlier failed observations. No commit or push is authorized.
  Overall rocks turned starts at approximately **44%** (rough **34–54%**).

#### OPT-023 result

Disposition: **attribution complete; select OPT-024**. The redirected OPT-022
audit rechecks all nine cases / 24 replies without rewriting prior evidence.
Freshly assembled pack bytes match the shipping runtime, allowing only its
already documented reserved 286-adapter sector. Both exact offline chains pass
their original output/status/lifetime guards plus below-16-KiB CPU access guards.

The fresh chain executes 20,857,974 instruction hooks: KeyGen 5,966,592, candidate
375,360, FO 4,598,900 and exact-leaf/CV 9,906,881. The resumed chain executes
10,950,948: KeyGen 5,966,488, candidate 375,377 and FO 4,598,796. Remaining hooks
are controllers, copies and host-service entries. KeyGen rotation and remaining
Keccak body account for 3,195,720 and 2,270,205 hooks, respectively (91.6% of
regeneration combined). Instruction percentages are not wall-time percentages.

The chains request 56 / 42 phase sectors; 53 / 39 are loaded before the fixture
stops at the next three-sector owner request. Adjacent requested-track transitions
are 16 / 12 and head steps 52 / 41. Initial entry loading, post-proof liveness,
BIOS/media/NIC time and IRQ work are excluded from these instruction/load counts.
This is the composed cryptographic offline interval, not the complete cold route.
The synthetic stack lows (3fb8h / 3fe6h) are not full product/BIOS stack bounds.

A separate read-only 4.772728 MHz / exactly 16 KiB ROM BASIC run times the exact
3,103-byte KeyGen worker. Three repeats each take 417 BIOS ticks / 22.903892 s;
all 2,400 output bytes match the independent oracle. Setup, serial and comparison
are outside timing; BIOS timer IRQs are included and INT 1Ch is quarantined.
Its VM closed immediately, leaving zero VMs. Shipping sources/images and prior
evidence are unchanged. `OPT-023/REPORT.md`, `comparison.json`, profiles, pack
binding and `keygen-timing/result.json` retain the details and host-profiler
failures. No physical entropy or whole-route speed claim follows.

KeyGen is the next narrow candidate because it repeats in both offline epochs,
has a measured 22.9-second cost and 481 bytes free in its seven-sector slot,
and can test the rotation mechanism already proved for FO. P-256 is larger in
the fresh instruction profile but has 64 bytes of slot padding and needs a
different arithmetic investigation. Overall rocks turned is about **46%**
(rough **36–56%**). No commit or push was made.

### OPT-024 — Test the FO rotation mechanism in 8088 runtime-root KeyGen

- Wishes: 3, with 1, 4, 6 and 10 regression/accounting.
- Question: can the accepted public-count rotation helper reduce full 8088
  runtime-root KeyGen computation by at least 10%, without adding sectors,
  stack, persistent RAM or phase reads, or changing any derived output?
- Baseline: OPT-023's byte-bound current runtime; KeyGen is 3,103 bytes / seven
  sectors, 417 ticks / 22.903892 s for its acquisition fixture. OPT-022 remains
  uncommitted and must be preserved.
- Allowed surface: private variants and evidence under
  `build/optimization-campaign/OPT-024/`; eventual selection only in the shared
  `tools/crypto-bench/tls13-spike/mlkem768_integrated_core.inc`, explicitly gated
  to the 8088 runtime-root KeyGen route. Scope includes narrowly necessary
  persistent checks and this ledger. Other candidate, deadline, FO, P-256 and
  286 arithmetic must remain byte-identical. Do not widen the optimization to
  those consumers automatically.
- Required evidence: all rotation counts/register/stack/write-range equivalence;
  both root epochs, complete KeyGen and nonce outputs, invalid-epoch refusal,
  conditioner output and erasure, preserved ciphertext/config/arena/device
  sentinels, and exact composed pack/lifetime/authority gates. Account for
  relocated conditioner references and every changed slot. Original-speed A/B
  timing must measure the full worker. A retained source change requires fresh
  build/inspect/BASIC, current offline gates, affected live CPU/RAM/NIC/reuse/
  reconnect regression and unchanged 286 payloads. Keep at most three VMs open
  and close each at completion; preserve all failed evidence.
- Exit: a narrowly validated working checkpoint, or revert only this spike's
  source edits and retain its supported negative result. No commit or push.
- Status/owner: **validated local working checkpoint**, after OPT-023 completed.
  No separate chat or agent is running this spike; no commit or push was made.

#### OPT-024 result — validated local working checkpoint

The runtime-root-only selection reduces full KeyGen from 417 to 332 BIOS
ticks: 22.903892 -> 18.235233 s, saving 4.668659 s / 20.38%. Three repeats of
each worker agree on the original 4.772728 MHz / exactly 16 KiB ROM BASIC
profile. Each checks all 2,400 derived-key bytes outside the timed interval;
setup and serial work are excluded, timer IRQs included, and INT 1Ch is
quarantined. Both timing VMs closed immediately. This is worker computation
timing, not a whole-proof, provider-deadline or physical entropy claim.

Each rotation implementation passes 7,360 primitive cases, including all
counts, one-bit basis lanes, high count bits, odd addresses, register and write
guards. Eight full-worker cases cover both public epochs on the baseline root
and three candidate roots; complete keys and nonces match independent oracles,
invalid AL epochs refuse without state mutation, and stack use stays 26 B.
The private report excludes an initially miscalculated nonce-hook estimate;
output/refusal/guard checks and measured KeyGen hooks are unaffected. Raw
observations are preserved in `OPT-024/full-results.json` and the qualified
result is `full-validation.json`.

KeyGen grows 3,103 -> 3,187 B inside the same seven sectors, leaving 397 B.
Only the KeyGen slot and its conditioner's relocated references change. Eight
packed-conditioner cases retain exact outputs, health refusal, freeze, abort
and shared-work erasure. Both real offline chains, exact-leaf/CV, root
status-last, abort and eight-entry lifetime gates pass on the private pack.
The candidate runtime is
`3790f719c938f48f4e2e5c5070e413a90a64a52e841d51dbe72cee6b4fa2a74a`;
its only changed sectors against OPT-022 are 57–61 and 64. Runtime length,
phase reads, slot geometry and all other workers remain unchanged.

The source selection is integrated only under `MLKEM_KEYGEN_RUNTIME_ROOT` in
the shared core; OPT-022's FO change remains intact. The first build stopped
because the default host Python lacked `cryptography`; its evidence remains,
and the existing OPT-011 environment supplied the dependency without a product
workaround. The resumed build's independent HTTP/2 image-binding guard then
caught a stale 8088 pack before any live launch. The shared core was a 286-tail
prerequisite but absent from common pack prerequisites. One necessary Makefile
line repairs that incremental dependency. Both rejected build logs and original
hashes remain; no check is bypassed.

The corrected shipping runtime matches the private candidate exactly. `make`,
`make inspect`, `make basic-bootstrap`, the incremental dependency check,
18 HTTP/2 composition gates and 13 standalone TLS gates pass. All eight
serialized 286 payloads independently reassemble byte-identically to OPT-022's
accepted baseline. Runtime length is still 150,016 B / 293 sectors, FAT use is
308/309 data sectors, and all phase-read geometry is unchanged.

`OPT-024/integration/final-audit.json` accepts nine independently reviewed
cases / 24 text replies. Exactly 16 KiB ROM BASIC, 32 KiB direct boot and
286/512 KiB each complete four replies, reuse, ten minutes idle and one bounded
reconnect. The six remaining original-speed NIC cases complete two dependent
replies around the same idle/reconnect test, covering all seven ISA NIC profiles
including 3c503/MDA. Every saved answer screen has the correct answer and
returned input prompt. Each capture is restricted to its exact recorded VM's
owned TLS flows. Local model/config and read-only images remain frozen.
Native/ENV and 286 timing acceptance are retained by explicit unchanged bytes;
these are new text-turn tests, not new native/ENV coverage.

The first NE1000 post-idle turn exceeded its fixed 1,200-second observer without
a second visible answer or returned input prompt. Its VM closed and the matrix
stopped launching new cases; the already active WD8003E and 3c501 cases finished
and passed. The failed capture passes all four exact-owned TLS boundaries,
contains complete records and shows application traffic within five seconds of
timeout without a peer close. Its cause remains unestablished; this cannot prove
eventual completion or provider semantics. All 343 failed-case files remain
hash-identical and unaccepted. One unchanged NE1000 repeat completed its second
turn in 948.83 s under the same 1,200-second limit. WD8003EB retained its
predeclared 1,800-second observer and completed its second turn in 947.00 s.
No timeout is relabeled as success and no product deadline is relaxed.

Ten live attempts submitted 26 prompts: the accepted nine cases contain 24
completed replies; the retained failed NE1000 case contains one completed and
one timed-out turn. All VMs closed at completion or timeout. Recorded live
lifetime intervals overlap by at most three, and final process inspection shows
zero VMs. The audit verifies 690 protected files, all 4,471 OPT-022 evidence
files and all 126 OPT-023 evidence files remain unchanged. Existing cfg/NVR,
screenshots, wire capture, local config and OPT-022 edits are preserved.

Overall rocks turned remains **46% (rough 36–56%)**. The measured gain is full
KeyGen computation; it does not establish whole-proof, dialogue-latency,
provider-deadline or physical entropy improvement. The source change is a
working checkpoint; at validation HEAD was `831170c` and no commit or push had
been performed. The maintainer subsequently approved committing and pushing
the combined OPT-022/024 checkpoint as
`perf: speed up 8088 Keccak rotations`.

Next after the maintainer continues: attribute current dialogue/return latency,
starting from these preserved captures and screens to separate proof,
application-record, provider and compaction costs. The long post-idle turns and
retained observer timeout make that a higher-priority measurement than assuming
another small arithmetic gain will materially shorten the full interaction.
P-256 and remaining Keccak-body work remain open; neither wish is closed.

### OPT-025 — Attribute current dialogue and post-idle return latency

- Wishes: 2 and 6, with 3 and 10 as supporting attribution. The combined
  OPT-022/024 rotation checkpoint is committed and pushed as `29bca48`.
- Question: do preserved current-runtime captures and source attribution locate
  a dominant avoidable local dialogue/return cost, distinct from reconnect
  proof and provider wait?
- Baseline: runtime
  `3790f719c938f48f4e2e5c5070e413a90a64a52e841d51dbe72cee6b4fa2a74a`;
  OPT-024's exact 16 KiB NE2000 turns take 293.42, 646.06, 745.29 and
  959.76 seconds to the returned prompt. The final turn follows ten minutes
  idle. Its original NE1000 observer timeout remains failed evidence.
- Allowed surface: this ledger and isolated scripts/reports under
  `build/optimization-campaign/OPT-025/`. Product code, local configuration,
  generated shipping artifacts and prior evidence remain read-only.
- Required evidence: exact owned-flow and runtime binding; record arrival and
  transmit timelines aligned with submitted/returned-prompt events; source
  attribution and explicit limits where encryption or missing target traces
  prevent separation. Compare the three CPU/RAM paths and retained timeout.
- Exit: identify one bounded follow-up with measured potential, or record why
  these observations cannot support the proposed attribution and select the
  next useful measurement. No latency win from record counts alone.
- Status/owner: completed in the current campaign chat, sequentially after the
  committed OPT-022/024 checkpoint. No new VM, commit or push authorized by
  this entry. Overall rocks turned remains **46% (rough 36–56%)**.

#### OPT-025 result — measurement complete; credit batching selected

All nine accepted OPT-024 captures and the retained NE1000 timeout are rebound
to their exact VM-owned flows and current runtime. Ordinary 543-byte incoming /
48-byte outgoing record cycles have median gaps of about 6.6 s at 16 KiB,
4.87 s at 32 KiB and 2.49 s on the 286; the next incoming record typically
follows in 13–15 ms. Disjoint incoming-to-outgoing gaps cover 89.3%, 92.9% and
94.3% of the three reused 16 KiB NE2000 turns. These are host-side wire
intervals combining local work, delivery and scheduling, not pure CPU or
provider-compute times. A provider-wait-only explanation is unsupported.

The retained NE1000 case repeats 58/516-byte incoming records, consistent with
27/485-byte DATA frames, and sends 68 credit-shaped records during its first
turn versus 35 on the unchanged repeat. Its failed post-idle turn spends most
of the observer window in response-shaped traffic before another request-shaped
burst at 1009.51 s. No eventual completion or sole cause is inferred; that
case remains unaccepted. Source and wire support compaction before later
16 KiB replies and the added post-idle route setup, but ciphertext and missing
target traces prevent an exact split of all provider/proof/compaction costs.

The exact emitted 993-byte synthetic response fixture executes 2,033,992
instruction hooks and 50 sector reads: two T reads plus three 16-sector H2/K
round trips. Fixed-work Poly1305 word multiplication is the largest hook group
(37.75%), followed by retention (17.57%) and ChaCha quarter rounds (16.57%,
excluding rotation helpers). Hook shares are not elapsed-time shares.
`OPT-025/REPORT.md`, `capture-attribution.json` and `two-window-profile.json`
retain methods, bindings and limits. No product or prior evidence changed,
and no VM or provider request was needed.

Select bounded credit batching next: the current immediate per-record
replenishment may sustain the observed two-part window fragmentation. Test
whether waiting for consumption of the full grant collapses that pattern,
with exact partial-frame accounting and end-of-stream connection credit.
[RFC 9113 §6.9.1](https://www.rfc-editor.org/rfc/rfc9113.html#section-6.9.1)
permits the receiver to choose replenishment timing and advises against tiny
increments. Post-tag phase-load avoidance and fixed-work multiplication remain
ranked alternatives. Overall rocks turned is now **48% (rough 38–58%)** for the
attribution gap and tested source explanation, not an unimplemented gain.

### OPT-026 — Batch consumed HTTP/2 receive credit

- Wishes: 2 and 6, with 10 as a tradeoff check.
- Question: can authenticated, consumed-credit batching collapse a persistent
  27/485-byte response split into full 512-byte grants, reducing record work and
  phase reads while preserving exact flow-credit, rejection and lifetime rules?
- Baseline: committed `29bca48` and OPT-025's bound current-runtime attribution.
  The retained NE1000 first turn has 68 credit-shaped records and takes 424.89 s;
  its unchanged repeat has 35 and takes 291.99 s. This is observational context,
  not a controlled A/B or proof of identical provider bodies.
- Allowed surface: isolated experiments under `OPT-026/`, then the narrow
  receive-credit routine and directly affected HTTP/2 gates if justified.
  Preserve pre-tag crypto/retention, 512-B DATA capacity, all trust and memory
  invariants, model/config, prior evidence and unrelated checkout changes.
- Required evidence: independent peer reproduction; complete/split/padded DATA
  frames and TLS records; zero and final partial credit; hostile overrun and
  forgery; continued control processing; repeated streams, compaction, native,
  cancel/abort/reconnect; emitted size and read accounting. Any source checkpoint
  needs build/inspect, current composition gates and exact-floor live regression
  across the three CPU/RAM routes and affected original-speed ISA NICs.
- Exit: validated worthwhile working checkpoint, or a supported rejection and
  automatic selection of the next measured opportunity. No unvalidated timing
  claim or relaxed observer deadline. Commit and push require maintainer approval.
- Status/owner: integrated and validated in this campaign chat, sequentially
  after OPT-025. The maintainer approved this checkpoint's commit and push.
  All VMs are closed. Overall rocks turned remains **48% (rough 38–58%)**.

#### OPT-026 result — integrated and validated

The response owner now returns consumed DATA credit after the entire 512-byte
grant is consumed, or retires final connection credit at END_STREAM. It checks
both remaining budget and carried payload before replenishing; control frames
continue to be processed. No persistent counter or authority transition changes.
The owner grows 318 -> 360 bytes inside its existing sector. Only file sector
167 differs from `29bca48`; runtime length remains 150,016 bytes / 293 sectors,
FAT use 308/309, and RAM/stack allocation unchanged. Shipping runtime:
`707f614c955194abc486d31882ab978abbb2236f8facd9450bafe4a3d9ebd54f`.

The independent peer sends the identical 4,096-byte response through the actual
emitted R/X/K/H2/T route and real AEAD. With an initial 27/485-byte split, DATA
frames fall 16 -> 9, outgoing TLS records 16 -> 8, sector reads 274 -> 162,
and instruction hooks 8,765,564 -> 7,676,601 (12.42% fewer). The unsplit response
retains eight frames, eight outgoing records and 146 reads; hooks increase
7,614,896 -> 7,614,995, just 99 / 0.0013%. Both reach the same synthetic stack
low of 0x3fac. Measurement excludes request upload; BIOS, NIC, display and
provider are fixture leaves. This is neither target-cycle nor elapsed-time A/B.

Thirteen baseline and fourteen candidate cases cover split headers/payloads,
padding, trailers, carried PING, final partial credit, forged records and
ungranted DATA overrun. Credit conservation includes padding and no zero or
duplicate grants. The permanent gate's final strengthening explicitly checks
one matching PING ACK; all fourteen cases pass again on the frozen runtime.
The rejected K-slot placement and the observer's earlier complete-frame parser
failure on both variants remain preserved private evidence.

Fresh build, inspection and BASIC helper generation pass, with nineteen HTTP/2
composition gates and thirteen standalone TLS/RAM/config guards. Eight serialized
286 components reassemble byte-identically to their accepted timing baseline.
The final audit accepts nine cases / 27 prompted turns. Exactly 16 KiB ROM BASIC,
32 KiB direct boot and 286/512 KiB each complete four dependent text replies,
ten minutes idle, bounded reconnect and native write/execute/read with AX 42
and bytes B8 2A 00 CB. The six remaining original-speed NIC profiles complete
two dependent replies around the same idle/reconnect check, including 3c503/MDA.
Each gate uses the exact VM-owned four-flow capture and reviewed saved pixels.

The 32 KiB native model spells its correct result in words. The 16 KiB model
uses digits correctly, but the unchanged OCR detector omits its lower result
lines despite recognizing the input prompt. Both complete results and returned
prompts were reviewed before stopping their observers, within the original
2,400-second budget. Raw automatic misses remain `KeyboardInterrupt()` results;
separate timed, screenshot-hash-bound reviews establish functional completion.
The case validator and testing documentation now distinguish these two review
kinds; five test methods cover two positive cases and 23 refusals, including
runtime errors, missing prompts, wrong bindings and late completion. No timeout
is relabeled success. An incomplete-preview inference was corrected by decoded
pixels and exact image identity; all original PNGs and earlier review notes remain.

The initial supervisor stopped new launches after the first manual observer
stop. Its final global-empty assertion then saw the resumed NIC queue; that
exit and traceback remain recorded separately. The resumed supervisor finishes
successfully. The independent final audit verifies all nine VMs closed, maximum
overlap three and zero remaining processes, plus 688 protected files and all
8,058 prior evidence files unchanged. Existing cfg/NVR, screenshots, root capture
and user-local model/config remain preserved. At validation, HEAD was `29bca48`.
The subsequent documentation update describes batching in `docs/http2.md`;
all validated implementation, test and built-image bytes remain unchanged.

Disposition: retain this narrow response-credit improvement. No original-speed
dialogue gain, physical entropy credit or provider-deadline improvement is
claimed. Live full-record cycle medians remain about 6.6 s at 16 KiB, 4.88 s at
32 KiB and 2.49 s on the 286; these are observational intervals, not controlled
A/B. Next compare post-tag phase-load avoidance against fixed-work Poly1305
multiplication over the complete normal response route. Overall rocks turned
remains **48% (rough 38–58%)**. The maintainer subsequently approved commit and
push with the message `perf: batch HTTP/2 response receive credit`.

### OPT-027 — Compare ordinary response phase loads and fixed-work multiplication

- Wishes: 2 and 6, with 5 and 10 as footprint and whole-route checks.
- Question: which bounded construction removes more ordinary response work
  without growing the 16 KiB live footprint or changing authentication,
  protocol rejection, credit, native effects, or reconnect behavior?
- Baseline: committed `b5402f6`, runtime
  `707f614c955194abc486d31882ab978abbb2236f8facd9450bafe4a3d9ebd54f`.
  The controlled 4 KiB unsplit response takes 7,614,995 instruction hooks,
  146 sector reads and eight outgoing records; its fragmented counterpart
  takes 7,676,601 hooks and 162 reads. K uses 4,081 of 4,096 executable bytes;
  the response owner uses 360 of 512. These are synthetic instruction/read
  measurements, not target timing or a live latency claim.
- Allowed surface: isolated scripts, source copies and images under
  `build/optimization-campaign/OPT-027/`, plus this ledger. A justified narrow
  winner may then change its application implementation and directly affected
  gates. Preserve the shipping build during the comparison and all earlier
  evidence, local config and unrelated changes throughout.
- Required evidence: identical split/unsplit complete response fixtures;
  emitted size, phase reads/seeks, memory/stack lifetime and fixed-work checks;
  arithmetic or parser equivalence and hostile-input refusals appropriate to
  the candidate. A product checkpoint additionally needs fresh build/inspect,
  current offline gates and original-speed CPU/RAM/NIC live regression.
- Exit: select and validate a worthwhile narrow implementation, or record the
  supported negative result and select the next measured opportunity. Seek a
  fresh context only if the selected work needs a substantial independent
  algorithmic or security investigation. Do not commit or push.
- Status/owner: selected locally and functionally accepted through OPT-028 in
  the same campaign chat. Baseline and preservation inventory remain frozen in
  `OPT-027/`; the initial provider-compatibility failures below are retained.
  Overall rocks turned remains **48% (rough 38–58%)**.

#### OPT-027 selection — DATA fast path; live acceptance completed through OPT-028

The multiplication prototype doubles the fixed-loop body, growing K by its
remaining 15 bytes to 4,096. The identical unsplit 4 KiB response drops from
7,614,995 to 7,433,555 instruction hooks (2.38%) but keeps 146 reads. It is not
selected. The refined DATA fast path instead uses 7,403,450 hooks (2.78% fewer)
and 34 reads (76.71% fewer); requested adjacent track changes fall 45 to 10.
For the fragmented fixture, hooks fall 7,676,601 -> 7,464,013 and reads 162 ->
34 (79.01% fewer), with track changes 50 -> 10. Both keep eight outgoing
records and the same measured response stack low. These are synthetic emitted
instruction/read counts, not calibrated target timing, physical seeks or a
live latency gain.

Only a complete authenticated, unpadded, non-final DATA frame on an established
active stream can use the shortcut. Strict queue/header/state checks, body-count
overflow and content-length bounds precede publication; every other case uses
the unchanged shared parser. The differential gate compares full persistent
parser/queue state and output, with 746 accepted equivalence cases and 93
side-effect-free fallbacks. Strengthening that test to include a set direction
flag exposed a missing CLD in an intermediate prototype; the final one fixes
it and passes all 839 cases. Earlier artifacts and the failed audit remain.

The request helper grows 403 -> 510 bytes and the response owner 360 -> 455,
both within existing sectors. K stays 4,081 bytes, and no RAM, stack allocation
or FAT sector is added. The private final prototype changes only sectors 167
and 185, with runtime
`b34b33a098c8129315b7a50f6e977ea6dd7fa564aa3a2234bdeebff475dcfa6c`.
Its symbolic helper export and differential gate are now in the product source.
`OPT-027/comparison.json` and `DESIGN.md` retain the comparison and boundary
argument. The following integration result supersedes their earlier pending
build status. No commit or push; overall rocks turned remains **48% (rough
38–58%)**.

#### OPT-027 integration and provider compatibility pause

Fresh `make`, `make inspect` and `make basic-bootstrap` pass. The emitted
runtime exactly matches the selected prototype above. All 20 HTTP/2 gates
(including the 839-case differential and 14-case credit gates), 13 standalone
sampler/entropy/RAM/retirement/dispatch/cold-send guards and the eight unchanged
serialized 286 component bindings pass. `OPT-027/integration/` retains the
logs, immutable boot/test copies and source/artifact hashes. No additional
source change followed that validation.

The fallback tradeoff is bounded: the 200-byte final response takes 553,684 ->
553,728 instruction hooks (+0.00795%), with 34 reads and one outgoing record
unchanged. A padded 4 KiB response takes 7,888,804 -> 7,889,104 hooks (+0.00380%),
with 162 reads and nine outgoing records unchanged. Neither fixture uses the
shortcut; the added refusal checks do not introduce a phase read. These remain
synthetic response-only counts, not live elapsed time.

The fresh read-only live matrix stopped after its first three cases: original
4.77 MHz NE2000 at 16 KiB BASIC and 32 KiB direct boot, plus 6 MHz 286/512 KiB.
Each shows the pre-greeting setup failure. The unchanged frozen OPT-026 image
also fails before greeting on 16 KiB and 286. All five VMs closed when their
observations finished; no other NIC case was launched and no turn, reuse,
reconnect or native-tool acceptance is claimed. Raw failures, OCR, screenshots,
socket ownership and captures remain under `integration/live/`; the shared
config, user config and frozen images are unchanged.

Credential-free host probes on both observed provider addresses verify the
current certificate chain, hostname and validity, including a repeat with
Seed's TLS 1.3 ChaCha20-Poly1305, X25519MLKEM768, P-256 CertificateVerify and h2
selection. The observed leaf is valid from November 2, 2026 to January 31, 2027, with SPKI
SHA-256 `6ea3c81fbd1ba27325dfa35f3d518bc1b66076d6e9e74a09a86f5cef92a6d6c2`,
different from the image's `94655ad1...11e028f`. Its issuer is Let's Encrypt
YE2, whose key is P-384; the leaf certificate signature uses SHA-384. Verification
under the tracked WE1 anchor refuses the leaf. Public probe logs/certificates,
chain-link checks and exact-flow failure summaries are in `OPT-027/diagnosis/`.

The 8088 target captures contain only the fresh ClientHello, Finished and fixed
credential-free HEAD geometry, with no resumed connection. The 286 captures
stop after ClientHello and a larger protected server flight, before client
Finished. Those encrypted captures do not identify the first rejected target
check or independently reveal the peer certificate. The host-verified trust
mismatch is a concrete compatibility blocker; baseline reproduction prevents
attributing these failures to the DATA shortcut. Live candidate acceptance
still needs to be completed after compatibility is restored.

Disposition: preserve the local candidate and its evidence, leave product
capability claims unchanged, and pause for the trust-scope decision below.
`OPT-027/pause/checkpoint.json` binds the preserved candidate and records the
final preservation audit. Nothing is committed or pushed. Overall rocks turned
remains **48% (rough 38–58%)**.

### OPT-028 — Provider certificate and issuer compatibility repair

- Wishes: 1 and 9, as a live-acceptance prerequisite for OPT-027.
- Question: can the newly authenticated provider leaf and YE2 issuer route be
  supported on both existing floors, with strict on-target authentication and
  unchanged RAM/media/authority/entropy/reconnect boundaries?
- Baseline: frozen OPT-026 and local OPT-027 both fail before greeting; public
  host verification establishes the new P-256 leaf and P-384/SHA-384 issuer.
  See OPT-027's diagnosis and preservation checkpoint. The existing 286
  certificate-capture and signature bounds also need explicit review.
- Approved scope: replace the explicit WE1-only issuer
  constraint with an independently authenticated immutable current issuer;
  assess and implement the required bounded P-384/SHA-384 authentication,
  refresh the 8088 image-dated leaf through an independently verified fixture,
  and update directly affected composition, rejection, timing and product docs.
  Retain the conforming 286 route and every other hard invariant. A pin-only
  refresh does not repair the required 286 issuer path.
- Required evidence: current certificate/hostname/time/CV provenance; hostile
  arithmetic/parser/pack/authority/lifetime/zeroization checks; full target-local
  composition and footprint/timing accounting; fresh build/inspect; read-only
  16 KiB/32 KiB/286 first response, reuse, reconnect and original-speed NIC
  acceptance. Rerun OPT-027's live matrix after the repaired baseline works.
- Exit: validated compatibility checkpoint, or a concrete infeasibility or
  product-direction decision. No automatic commit, push, downgrade or relaxed
  verification.
- Status: **validated in this same campaign chat, explicitly authorized by the
  maintainer after the OPT-027 pause**. The maintainer requests repair and
  successful verification here before reconsidering a chat for new work.
  This supersedes the earlier fresh-context requirement for this spike. No new
  chat or agent has been started. `OPT-028/before.json` freezes the incoming
  checkout, OPT-027 candidate and all prior evidence. The final verification
  result below completes the repair; the maintainer subsequently approved
  committing and pushing the verified checkpoint.
  Overall rocks turned remains **48% (rough 38–58%)**.

#### OPT-028 chronological validation record

The repair is integrated locally and under full validation. The independently
verified November 2 credential-free fixture carries a 928-byte P-256 leaf,
the immutable YE2 P-384 anchor, and a 3,434-byte ordinary Certificate message.
The new SHA-384/P-384 verifier fits in the existing offline auth controller:
6,935 raw bytes and 6,121 stored bytes in twelve sectors. It shares one strict
signature-scalar parser with the X.509 profile and erases its public scratch
in the retired low module window before P-256 table generation. Historical
WE1 research fixtures remain unchanged; the product uses separate current
fixtures and the refreshed exact-leaf pin.

The module pack contracts from 44 to 41 sectors by removing unused padding.
Config escrow moves into that freed gap, allowing a 4 KiB Certificate
quarantine without increasing conventional RAM or moving private-state slots.
The 286 advertises the issuer's certificate algorithm separately from its
unchanged P-256 CertificateVerify offer, keeping ClientHello length constant.
The first full composition found HELLO five stored bytes over its sector
boundary; redundant carry clears and stronger host-side LZ4 packing recover
the existing eleven-sector allocation. This is not a relaxed FAT budget.

The independent target-code arithmetic/hash gate passes 900 field cases,
70 inverses, signature/DER/point failures and guarded-memory checks. The real
composed authentication gate passes full FO, YE2/hostname/UTC/CV proof,
status-last authority ordering, scratch retirement and altered-signature
rejections. Updated tablegen, ECDSA, root/pack and abort-restoration gates pass.
The exact issuer routine takes 1,572 BIOS ticks (86.3427 s) on the 6 MHz /
512 KiB 286, including SHA-384, P-384 and scratch erasure, with a separate
changed-signature refusal. Its VM closed. This is an offline component
measurement; full shipping build, serialized deadline timing and live matrix
acceptance are still pending. Evidence is in `OPT-028/`; no commit or push.

The current acquisition/resumption HELLO and protected-flight gates also pass,
including the 3,434-byte captured chain and correctly framed 4,096/4,097-byte
Certificate boundaries. The exact-leaf and publication gates pass. An optional
historical shared-parser regression initially stopped before executing target
code because it still hard-coded July lengths/dates against its unchanged
September fixture. Binding those expectations to the recorded capture and
independently decoded certificate dates restores its full tamper/time matrix;
the original failure remains recorded. A mid-repair audit confirms all 42,368
prior evidence files match, including the preserved OPT-027 checkpoint.

Fresh `make`, inspection and BASIC sidecar generation now pass, including all
twenty HTTP/2 gates and sixteen standalone TLS/fixture guards. The repaired
runtime is `9d83b0e2f3bf0293530cd344bb2e2a55144be19f380a5648d3d68e9567f04ea1`,
still 150,016 bytes / 293 sectors. Compared with the frozen OPT-027 image,
only the TLS loader, exact pin and 286 tail differ; the two OPT-027 HTTP/2
request/response sectors remain byte-identical.

The first serialized timing attempt stopped before opening a VM because the
larger certificate fixture exceeded the benchmark's reserved data area by
280 bytes. Moving its benchmark-only callbacks and timer support up one
512-byte page restores the checked separation. The semantic gate passes
unchanged shipping flight bytes, exact ciphertext, ticket export and final
key/sequence publication. The original failure remains recorded. All eight
serialized components now pass: the conservative current-controller CPU
totals are 158 ticks / 8.6782 s for acquisition and 170 ticks / 9.3373 s for
resumption. Disk, network and resident callback latency still require live
evidence. `OPT-028/integration/candidate-binding.json` binds the frozen image
and completed gates; the three main live cases are running with at most three
VMs. Product-documentation proposals are prepared but remain unapplied until
live acceptance. No new checkpoint is claimed yet.

Live verification is in progress on the frozen image. The 286, 32 KiB
NE2000 and 16 KiB 3c503/MDA cases pass their explicit owned-flow and visual
gates. The 286 native result needs the separately preserved OCR-omission
review; the 32 KiB model spells out its correct result, requiring the separate
numeric-format review. Neither raw automatic miss is relabeled success.

The first 16 KiB main run completes the four text turns, idle/reconnect and
correct native AX/bytes, but repeats native actions (three writes, three
executes, two reads). It is not accepted by the one-sequence gate. A private
exact-image diagnostic covers the actual 80-byte wrapped prompt, required
compaction, native journal and BIOS scrolling. Baseline and candidate produce
identical requests and tool results. Its initial incomplete fixture omitted the
compaction reply; that diagnostic failure and its requests are retained.
An unchanged full main-floor repeat is queued after the first VM closes.
Remaining ISA cases continue under the three-VM limit. Full acceptance and
product-documentation promotion are still pending; no commit or push.

The unchanged 16 KiB full repeat now passes automatic completion and independent
visual/owned-flow review: four correct text replies, ten minutes idle, bounded
reconnect, exactly one native write/execute/read, AX 42, bytes `B8 2A 00 CB`,
and returned input. The first repeated-action attempt remains excluded.
The 3c501, Novell NE1000, NE1000 and WD8003E cases also pass. Eight cases are
accepted and closed; only WD8003EB's post-idle dependent reply remains active.
Fifteen directly affected documentation files are prepared for promotion after
that gate. The image and shipping sources remain frozen. No commit or push;
overall rocks turned remains **48% (rough 38–58%)**.

#### OPT-028 final verification

All nine required cases pass on the frozen image: 16 KiB NE2000 (the unchanged
full repeat), 32 KiB NE2000, 286/512 KiB, 3c503/MDA, NE1000, WD8003E, 3c501,
Novell NE1000 and WD8003EB. The three main cases complete four text turns and
the native program; the six additional NIC cases complete two text turns each,
for 27 accepted prompted turns. Each case uses four exact-PID-owned TLS flows,
completes at least ten minutes idle and one bounded reconnect, and returns to
input with the correct replies. The main cases reuse their first final
connection for the first three text turns. Every 286 ClientHello carries the
separate P-384/SHA-384 certificate-signature offer.

Native acceptance retains the two reviewed observer exceptions: the 286's
correct numeric result was omitted by OCR, while the 32 KiB model spelled out
the correct value/bytes. Both complete within the original observer budget;
their raw automatic misses and timed screenshot-hash-bound reviews remain
separate. The first 16 KiB attempt's three writes, three executes and two reads
remain an explicit rejection despite its correct final result. The unchanged
full repeat passes automatically with one of each action, AX 42 and bytes
`B8 2A 00 CB`. The private wrapped-prompt comparison did not establish the cause
of the original repetition; no reliability or latency conclusion is drawn
from the repeat alone.

The private wire observer initially used the 8088 parser on the 286 capture and
included unrelated VM flows. Its failed output remains intact. The corrected
observer selects the bound CPU route and exact-PID-owned ports, reproduces a
preserved 8088 control, and agrees with the independently applied canonical
286 gate. This observer repair changes no shipping code or acceptance rule.

Both live controllers exit successfully. All ten attempted VMs are closed,
maximum overlap is three, and the original read-only images, protected config,
unrelated changes and 42,368 prior evidence files are preserved. The final
audit binds these checks, the 20 HTTP/2 and 16 standalone gates, all eight
serialized components, current source/image hashes, and 15 updated documentation
files. The 86.3427-second issuer measurement remains a component cost, not a
whole-route speed claim. Physical entropy and provider-edge repetition remain
separate open work.

The first final-audit attempt treated `capture_finished` logging timestamps as
exact VM exit times. Two completion records lagged slot reuse by 0.546 and
0.365 seconds, making four observation intervals overlap. The shared launch
lock and process-count history enforce/show at most three live VMs; the
completion log is written after shutdown, polling and evidence hashing. The
audit now records both quantities and reconciles those exact events with the
PID snapshots. Its initial source/failure and the reconciliation remain in
`OPT-028/audit-observation-repair/`; no live evidence or shipping code changed.

This was a validated local working checkpoint before commit approval; the
recorded audit remains that pre-commit evidence. The maintainer subsequently
approved commit and push. The next selected measurement is OPT-029; a new chat
is optional for that bounded work now that a verified checkpoint exists.
Overall rocks turned remains **48% (rough 38–58%)**.

Earlier proposed handoff, retained for history; the repair was completed here:

```text
Read AGENTS.md and docs/optimization-campaign.md, then execute spike OPT-028
from the ledger. The maintainer authorizes replacing the WE1-only issuer
constraint with the independently authenticated current provider issuer and
the bounded verification required for it. Preserve OPT-027 and all existing
changes/evidence. Keep at most three VMs open and close each when finished.
Report overall rocks-turned completion at every pause. Do not commit or push.
```

### OPT-029 — Time fixed-work response multiplication on the current path

- Wishes: 2 and 6, with 3 and 10 as cost and tradeoff checks.
- Question: after credit batching and the DATA shortcut, does the existing
  fixed-work Poly1305 multiplication prototype produce a worthwhile measured
  original-speed response gain within the unchanged code/RAM/stack/FAT budget?
- Baseline: the accepted OPT-027/028 checkpoint containing this entry, runtime
  `9d83b0e2f3bf0293530cd344bb2e2a55144be19f380a5648d3d68e9567f04ea1`.
  OPT-027's unsplit 4 KiB fixture uses 7,403,450 instruction hooks, 34 reads and
  eight outgoing records. Its unselected multiplication-only prototype reduced
  old-path hooks by 2.38% and occupied all 4,096 K-slot bytes; it has no measured
  elapsed-time gain and has not been accepted into the product.
- Allowed surface: isolated copies, harnesses and reports under
  `build/optimization-campaign/OPT-029/`, plus this ledger. Keep shipping source,
  images, local config, prior evidence and unrelated changes read-only.
  Reuse the existing prototype and profiling fixtures rather than duplicating
  OPT-025's attribution or claiming its old hook shares are current timings.
- Required evidence: exact baseline/candidate image binding; current response
  cost attribution; identical split/unsplit fixtures and full fixed-work AEAD
  behavior; emitted size, read/record counts, RAM/stack guards; repeated matched
  4.77 MHz target timing with provider/display substitutions stated explicitly.
  Keep forged-record and data-independent-work checks. New measurements must
  distinguish component timing from complete-turn latency.
- Exit: select a justified narrow implementation follow-up or record the
  bounded negative result and rank the next remaining cost. This measurement
  does not authorize a new crypto design, relaxed verification, product change,
  commit or push. Keep at most three VMs open and close each when finished.
- Status/disposition: **measurement complete; OPT-030 integration selected**.
  HEAD remains `3410dd7`. `OPT-029/before.json` freezes the source/image and
  preservation inventory; no other campaign process or VM was active at entry.
  Product source and images remain unchanged. No commit or push was made.

#### OPT-029 result and tradeoff

The isolated baseline is byte-identical to the accepted runtime. The ordinary
response candidate is
`4e40733c4dc9d75e58de90ba210debd892a3b3546a500c5aeabe443d412da84c`.
It repeats the same seven-instruction fixed-word body twice per public loop
iteration, reducing sixteen iterations to eight. It introduces no hardware
MUL premise, operand-dependent branch/address or new mutable scratch.

| Identical 4 KiB response | Baseline | Candidate | Reduction |
| --- | ---: | ---: | ---: |
| Unsplit instruction hooks | 7,403,450 | 7,222,010 | 2.45% |
| Fragmented instruction hooks | 7,464,013 | 7,280,845 | 2.45% |
| Unsplit BIOS ticks, each of three samples | 394 | 381 | 3.30% |
| Fragmented BIOS ticks, each of three samples | 397 | 384 | 3.27% |
| Unsplit component seconds | 21.6406 | 20.9266 | 0.7140 s |
| Fragmented component seconds | 21.8054 | 21.0914 | 0.7140 s |

Both shapes retain 34 sector reads, eight outgoing records, 99 fixture
callbacks and response stack low-water `0x3fc0`. The independent peer checks
the same full response, credit and exact encrypted outgoing packets. Current
baseline hook attribution is fixed-word multiplication 41.36%, all ChaCha
routines 25.06%, pre-tag retention 19.55%, and other work 14.03%. Those shares
are not elapsed-time shares. The measured candidate changes only the
fixed-word group's hook count.

K grows 4,081 -> 4,096 bytes. The helper remains 510 bytes, the owner 455, and
the isolated runtime 150,016 bytes / 293 sectors. The exact multiplication
frame remains 24 bytes, with no response RAM or stack growth. Shipping FAT use
remains 308/309 because the shipping image is untouched. Full product rebinding
and its final FAT/layout check belong to OPT-030: the measurement composition
does not regenerate or accept its cold-pack and 286 references.

For each exact image, 3,117 full-width operand pairs execute in two DS/SS
layouts (6,234 executions), preserving registers, access bounds and
operand-independent stack residue. Five arithmetic instruction/address traces
match within each image. Fourteen credit scenarios, the full 28-case AEAD
matrix, the focused 18-case hostile/trace matrix and twenty real-loader
composition/failure cases pass in guarded 16 KiB RAM. Equal-geometry forged
records retain identical pre-verification instruction/ACK schedules. The
initial equate-lookup and inherited cold-worker stack-bound fixture failures
are retained; the application frame is 24 bytes in both images.

Original-speed timing executes the actual lower-16-KiB response and phase
loader code. A private 64 KiB fixture stores the validated external transcript
and dispatcher above product memory. BIOS disk, NIC, provider and display are
substitutions; common dispatcher work is included, and UART/final CRC work is
outside the measured interval. Every callback checks input registers/SP and
outgoing packets, and the assembled fixture passes full lower-memory comparison
against the independent peer before VM use. Target CRC32 and transcript
exhaustion pass on every sample. This is component timing, not 16 KiB boot,
physical I/O, full-turn, entropy or live-provider acceptance.

Four accepted read-only VM runs provide twelve samples, with baseline-first
order for unsplit and candidate-first for fragmented. The initial high-density
drive attempt fell through to ROM BASIC and collected no timing; it remains
failed and excluded. Two offline native-fixture misses (scroll callback and
ordinary displayed prompt) also remain recorded. All VMs are closed, maximum
overlap is one, and all media hashes match. `comparison.json` and
`final-audit.json` under `OPT-029/` bind the results, ledger, unchanged 9,551
protected files (excluding the allowed ledger edit) and 44,543 prior evidence
files. Existing unrelated cfg/NVR, screenshot and pcap changes are preserved.

The measured, repeatable saving justifies the narrow two-round implementation
follow-up. Its zero remaining K headroom is an explicit cost: recover
executable space before larger unrolls or other code-expanding response work.
ChaCha is the next measured computation group to examine after that constraint;
pre-tag retention has a higher verification risk. Do not trade fixed work for
variable-time multiplication or weaken authentication to gain speed. Overall
rocks turned is **50% (rough 40–60%)**.

### OPT-030 — Integrate the measured fixed-work response multiplication

- Wishes: 2, with 5, 6 and 10 as budget and compatibility checks.
- Question: can the exact OPT-029 two-round unroll become a fully validated
  product checkpoint while retaining the measured component gain and every
  existing trust, RAM, stack, layout, read-only and reconnect boundary?
- Baseline: committed `3410dd7`, runtime `9d83b0e2f3bf0293530cd344bb2e2a55144be19f380a5648d3d68e9567f04ea1`.
  Reuse OPT-029's frozen images, oracle, response fixtures and native timings.
- Allowed surface: `boot/core/poly1305_app.inc`, focused exact-image arithmetic
  regression coverage and necessary build/test bindings, affected documentation,
  this ledger and isolated `build/optimization-campaign/OPT-030/` evidence.
  Preserve earlier evidence and all unrelated changes in this same checkout.
- Required evidence: regenerate all dependent product/cold/286 bindings;
  `make`, inspect and BASIC helpers; all current TLS/application offline gates,
  exact arithmetic and fixed-work checks, bounds/erasure/hostile inputs;
  unchanged FAT/RAM/stack/read/record budgets and K <=4,096 bytes. Reconcile
  the rebuilt ordinary route with the timed candidate before retaining its gain.
  Run relevant 16 KiB BASIC, 32 KiB direct and 286/512 KiB live gates, all seven
  original-speed ISA NICs, reuse, bounded reconnect, and affected native/ENV,
  cancellation, recovery and display lifetimes. Retain every failed attempt.
- Exit: a working, fully validated product checkpoint, or revert only this
  candidate's product edits and record why the integration cannot be accepted.
  No new crypto design, trust assumption, module system or relaxed verification.
  Keep at most three VMs open and close each when finished.
- Status: **implemented and accepted through OPT-031**,
  explicitly authorized in this campaign chat by the
  maintainer for implementation and testing. `OPT-030/before.json` freezes
  `3410dd7`, existing changes, canonical build hashes and all earlier evidence.
  No other campaign process or VM was active at entry. Commit and push were not
  authorized at entry. Overall rocks turned remains **50% (rough 40–60%)** during this
  integration and its required acceptance work.

The final-image offline checks and exact OPT-029 timing-payload reconciliation
are complete. `integration/candidate-binding.json` binds the integration image and
`integration/pre-live-invariants.json` confirms 699 unrelated protected inputs
are unchanged. The private replay's missing-include failure and successful
repair are preserved under `harness-repair/`.

The three main CPU/RAM cases all fail before greeting at `00/12`; unchanged
baseline controls on 32 KiB and 286 reproduce the failure. All five cases are
retained under `integration/live/`, with failed results, reviewed screenshots,
exact-PID ownership and raw pcaps. All VMs are closed and the maximum was three.
No other NIC case or prompted turn ran. Public probes on both provider
addresses verify a new November 3 WE1/P-256/SHA-256 leaf, whose SPKI SHA-256 is
`ce0265df44be9bacfcf32d6c12a74ffb5b7222e4aec845e44f527a740744657c`.
It differs from the frozen November 2 exact leaf and is refused under the
immutable YE2 key. The host probes establish compatibility evidence only;
their certificates and computations are not runtime helpers.

Pre-repair disposition, retained for history and resolved by OPT-031:
preserve the local implementation and completed checks while awaiting
the maintainer's trust-scope decision. The proposed follow-up retains
both independently authenticated WE1 and YE2 issuer keys, refreshes only the
8088 image-dated exact leaf, and keeps hostname/time/CV/FO/publication/erasure
and every RAM/media boundary intact. Its footprint must be measured: the 286
auth controller currently has 233 raw bytes and 23 packed bytes of headroom.
No compatibility implementation, trust-asset edit, commit or push has occurred.
All seven NIC profiles, reuse, idle reconnect, native completion and visual/wire
review remain required before accepting OPT-030. Overall rocks turned remains
**50% (rough 40–60%)**.

### OPT-031 — Restore both observed issuer routes and finish OPT-030 acceptance

- Wishes: compatibility and verification prerequisites for OPT-030; this does
  not count as another optimization avenue turned.
- Authorization: the maintainer selected “Repair compatibility and finish
  testing”: retain the independently authenticated WE1 and YE2 issuer keys,
  refresh the 8088 image-dated exact leaf, and complete the live matrix.
- Baseline: the preserved OPT-030 implementation on `3410dd7`, including its
  successful offline checks and five failed live/control runs. `OPT-031/before.json`
  freezes source, unrelated changes, boot artifacts and all earlier evidence.
- Scope: bounded dual issuer selection, the current exact-leaf asset and public
  provenance fixtures, necessary certificate/hash/wire-profile bindings, hostile
  gates and documentation. Preserve strict hostname, UTC validity, issuer/CV,
  full FO, status-last authority, erasure, conventional-RAM-only state and
  write-protected media. Reuse the existing phase/module architecture.
- Validation: measure emitted raw/packed/FAT/RAM budgets; prove both real issuer
  paths and hostile/mismatched inputs; run all current offline gates, serialized
  timing and the exact ordinary response implementation checks. Then complete
  16 KiB BASIC, 32 KiB direct, 286/512 KiB, all seven ISA NICs, reuse, bounded
  reconnect, native and affected lifetime gates, with actual screen/wire review.
- Status: **accepted product checkpoint**. Nine reviewed cases and
  27 prompted turns pass the exact frozen product image. The resumed
  `ne2k8-32k-repeat-4` completes four text turns, ten-minute idle recovery and
  exactly one native write/execute/read with AX 42, correct bytes and returned
  prompt. The final values are expressed in words; a separate timed visual
  review establishes functional completion while preserving the automatic
  literal-match miss and numeric-format noncompliance. All five excluded
  attempts and the separate instrumented diagnostic
  are preserved. Earlier repeated-action cause remains unproven; no native-loop
  fix was made. Product documentation is updated. All VMs are closed, with
  resumed overlap one and campaign overlap at most three. The maintainer has
  authorized this checkpoint's commit and push. Overall rocks turned remains
  **50% (rough 40–60%)**.

#### OPT-031 result and evidence

The 320-byte public-point object fits the existing 41-sector pack header.
Authentication occupies 7,156 raw / 6,143 stored bytes in twelve sectors;
the H2 helper remains one sector. Matching inner/outer signature algorithms
select WE1/SHA-256 or YE2/SHA-384. Exact encoded TBS capture follows acquisition
Finished and credential-free liveness. Strict offline parsing binds its span
and RAM-corruption guard before full issuer ECDSA verification. Temporary
capture state is wiped before promotion and on abort. No additional private
key, writable media or trusted runtime helper is introduced.

Both real issuer paths pass target execution and hostile input checks,
including altered algorithms, spans, digests, guards, points, signatures,
CV and rehashed unsigned certificates. Initial over-budget attempts, a
date-extraction sequencing failure and stale fixture assumptions are retained
in `rejected-attempts.json`; none are relabeled as passes.

Five excluded product attempts remain under their original case directories:
`ne2k8-32k` repeated a write; `ne2k8-32k-repeat-1` was stopped incomplete for
the planned outage; `ne2k8-32k-repeat-2` and `ne2k8-32k-repeat-3` repeated an
execute; `ne1k-16k` failed across a confirmed 136-second clamshell sleep.
The latter's unchanged full repeat passes. The three native-repeat captures
account for all their connections, but do not establish the encrypted
application's reason for repeating an action. No product fix was inferred
from that wire evidence.

Four synthetic cache/compaction/scrolling cases and two full lifecycle
comparisons produce identical baseline/candidate requests and tool results.
The two separately authorized host continuation probes returned the correct
AX and bytes without another tool call. The approved private serial diagnostic
then completed the full live scenario and showed intact journal, context,
read result and original prompt metadata. These remain diagnostic evidence;
they do not establish the earlier cause or count as canonical acceptance.
The maintainer subsequently resumed testing, and the independently reviewed
uninstrumented `ne2k8-32k-repeat-4` completed the missing functional product
case. Its final answer is "AX is forty-two. Hex bytes: bee eight, two ay,
zero zero, see bee." The saved pixels show one of each action and a returned
input prompt. The unchanged detector still misses literal `42`, so its
original automatic result is preserved and the documented numeric-format
mismatch review supplies functional completion only. The owned observer was
stopped after that review; its nonzero exit is not presented as an automatic
pass. A conservative cleanup guard first rejected the relative script argument;
the guard failure and exact-path resolution before scoped closure are retained.

`integration/candidate-binding.json`, `dual-issuer.json`,
`response-reconciliation.json`, `serialized-286.json`, each accepted case's
`connection-accounting.json` and `h2-live-gate.json`, and `final-audit.json`
bind this checkpoint. `integration/native-trace-pause-checkpoint.json`,
`target-native-trace/conclusion.json` and `integration/resume-2026-11-20/`
retain the pause, diagnostic and resumed verification separately. Monitor
histories are preserved without rewriting old observations. All owned VMs,
monitors and temporary idle guards closed. Current remaining limitations are
physical entropy, wider provider repetition, unexplained historical native
repeats and no executable headroom in K. The controlled 3.30% / 3.27% gain is
not a whole-dialogue latency claim.

### OPT-032 — Recover K space from an unreachable legacy Finished wrapper

- Wishes: 5, with 2, 4, 6 and 10 for full-route and layout accounting.
- Question: can omitting only the uncalled TLS 1.2 Finished-message wrapper
  from product application K recover at least 64 executable bytes while keeping
  every reachable operation, load count, RAM/stack budget and trust boundary?
- Baseline: committed and pushed `f0ca175`, runtime
  `bb0c1ce10d6e8f3096b6ebf60914f38f3ef33bc3994a233c6c100ac92737e6ba`.
  K is exactly 4,096 bytes in eight loaded sectors; its fifteen-sector file
  slot also contains the separately loaded HTTP/2 parser. Runtime is 293
  sectors, FAT use 308/309, and the 16 KiB arena/context remains 96/96 bytes.
- Allowed surface: this ledger and isolated evidence under
  `build/optimization-campaign/OPT-032/` first. After proving absence of callers,
  narrowly gate the legacy wrapper in `boot/core/poly1305_app.inc`; change
  existing check/binding code only if an emitted-address assumption needs a
  documented update. Update directly affected capacity/testing docs after
  acceptance. Keep legacy `poly1305.inc`, live arithmetic, phase geometry,
  trust assets, networking, driver selection and runtime interfaces unchanged.
- Required evidence: preserve source/artifacts/unrelated state and all prior
  evidence; exact product and non-product reference inventory; emitted size
  and instruction/relocation equivalence for all surviving code; private
  ordinary-route request/response, hostile/retirement/native/reconnect gates;
  unchanged RAM, stack, record/read counts, FAT and parser placement. If the
  result is worthwhile, integrate it and run fresh make/inspect/BASIC, current
  TLS/application gates and affected original-speed 16 KiB, 32 KiB and 286
  live acceptance across all seven ISA NICs. Preserve every failed attempt.
- Exit: a fully validated space-recovery checkpoint, or preserve the bounded
  negative finding and select another in-scope headroom hypothesis. Do not
  claim faster execution, extra arena/context, fewer reads or FAT savings
  without evidence. No commit or push without new maintainer approval.
- Status/owner: **complete; maintainer approved commit and push**. The same
  checkout and all earlier evidence are preserved.
  All VMs and owned monitors are closed; maximum overlap was three. Overall
  rocks turned remains **50% (rough 40–60%)**.

The private omission measures **4,096 -> 4,019 bytes**, recovering 77 bytes
without changing the eight-sector K load or its fixed file allocation.
`private-audit.json` accounts for all 1,689 surviving K instructions, relocated
references and three unchanged data bytes. The preceding instruction is a
return, and the only named callers belong to the historical TLS 1.2 source
with its separate `poly1305.inc`. Historical/non-product Poly1305 assembly
remains byte-identical. The first preprocessing comparator rejected two added
blank lines; that failure remains in `private-build.log`, and the emitted
comparison passes without changing any product code.

The private ordinary-route images were not live candidates: cold/286 references
required complete product regeneration after the narrow source edit.
`private-checks.json` passes arithmetic, AEAD, phase-bridge and complete
unsplit/fragmented response checks. `parser-range-correction.json` corrects
the original audit's misplaced range assertion; the original report remains
preserved. All 3,584 parser bytes at file offset 6,144 are unchanged.

The canonical runtime is now
`5f068397521319be6ebe20f4427e03f7436f3d754a495bb031af56de34beac55`.
`integration/composition-audit.json` binds the private K proof to that image
and accounts for all 37 changed bytes outside K: twenty-four near-call
operands and two keepalive-state addresses. Every surviving operation,
parser placement, boot/loader/BASIC helper, driver and non-runtime floppy byte
is unchanged under that relocation. Runtime is still 293 sectors with
308/309 FAT clusters; user arena/context and stack budgets are unchanged.

Build/inspection/BASIC, twenty final-image HTTP/2 gates, sixteen standalone
guards, both issuer fixtures and hostile checks, and 6,234 final multiplication
executions pass. Both 4 KiB response shapes match the accepted baseline in
instruction counts, output, 34 reads, eight outgoing records and 64-byte peak
stack use. All eight current serialized 286 payloads match their previously
measured bytes, retaining those timings without a new timing claim.
`integration/candidate-binding.json` freezes the checked images and 610
source/configuration hashes. Credential-free TLS checks matched the accepted
leaf on both resolved IPv4 provider edges before live testing.

Nine accepted cases complete 27 prompted turns: 286/512 KiB, 32 KiB NE2000,
the full 16 KiB NE2000 repeat, 3c503/MDA, NE1000, WD8003E, 3c501, Novell
NE1000 and WD8003EB. Each includes session reuse and one bounded reconnect
after a full ten-minute idle. Each accepted main native test performs exactly
one write, execute and read, reports the expected AX and bytes, and returns to
the prompt. All four TLS connections and, on the 8088, both empty preparation
opens are bound to each VM's socket ownership and capture. No unexplained
attempt is excluded. The largest accepted TLS window is 11.255 seconds.

The 32 KiB native answer spells out the correct AX and hexadecimal
bytes instead of following the request for digits. The documented functional
review retains the automatic literal-42 miss, observed returned prompt,
original time budget and exact screenshot hashes. Numeric-format compliance
is explicitly false. This does not waive any runtime error or repeated action.

The original 16 KiB attempt is excluded: its saved screen shows one write,
two executes and two reads. Only that invalid case's observer was interrupted;
its VM closed and its automatic result, capture and `nonacceptance.json` are
retained. The first stop helper refused an absolute-versus-relative process
path mismatch before sending any signal. Its failed source and result, the
corrected exact-path check and all failure screenshots remain intact.

`integration/repeat-decision.json` records the single unchanged complete
16 KiB repeat, from cold boot through the same prompts, idle and native gate.
That repeat passes. The cause of the earlier repeats remains unproven; neither
a native-loop fix nor a broader reliability improvement is claimed.

The 16 KiB repeat passes all five original automatic observations, including
its numeric native answer and returned prompt. During its subsequent shutdown,
the supervisor asserted a stale PID between inventory and identity lookup,
then sent duplicate interrupts in its cleanup path. This interrupted the
native runner's reporting and WD8003EB's first startup before its greeting.
The original supervisor records and logs remain unchanged. The recovery audit
reconstructs the two missing reports from unchanged events and captures;
WD8003EB's interrupted attempt is excluded without a target verdict. Its
orphaned read-only VM was closed by the normal SIGTERM/SIGKILL fallback.

The final one-case monitor tolerates a PID that retired after inventory and
sends only one cleanup interrupt. One unchanged complete WD8003EB repeat
passes. `integration/final-nic-decision.json` binds this bounded repeat; no
accepted native scenario is repeated for the reporting repair.

All four queues keep their separate original histories.
`integration/queue-audit.json` reconciles eleven distinct case claims, two
exclusions, report reconstruction, global VM counts, monitor ownership and
sleep guards. Earlier snapshots may contain another queue's VM, or the
explicitly recovered orphan. Final global VM count is zero. Maximum overlap
is three and no gap occurs during accepted case observations. The interval
between the failed supervisor and its replacement is documented separately;
no accepted case spans it. The same frozen image is used throughout.

Architecture, testing and build-history documentation describe the current
capacity and qualifications. `integration/final-audit.json` binds those docs,
all accepted gates and both excluded attempts, while the preservation audit
retains all 49,957 prior campaign files, 592 historical build files, original
artifacts and unrelated local changes. No physical entropy credit, extra
user memory, reduced read count, FAT-sector saving or new elapsed-time gain
is claimed. The maintainer approved commit and push after reviewing this
working checkpoint. The preserved validation snapshot and publication record
bind the status-only documentation update to the tested source and images.
Overall rocks turned remains **50% (rough 40–60%)**. The next selected
investigation is bounded ChaCha20 response work; it has not started.

### OPT-033 — Measure bounded fixed-work ChaCha rotations

- Wishes: 2 and 6, with 5 and 10 for code/RAM and whole-route accounting.
- Question: can specializing the existing fixed ChaCha rotations reduce the
  matched original-speed response component by at least 1% within K's 77-byte
  headroom, retaining identical output, fixed work, RAM/stack, reads and records?
- Baseline: committed and pushed `973d4a6`, runtime
  `5f068397521319be6ebe20f4427e03f7436f3d754a495bb031af56de34beac55`.
  K is 4,019/4,096 bytes; runtime 293 sectors, FAT 308/309, arena/context 96/96 B.
  The retained 4 KiB unsplit/split fixtures use 7,222,010 / 7,280,845 hooks,
  34 reads, eight outgoing records and a 64-byte peak stack. Reprofile the
  current path; OPT-029's older 25.06% ChaCha hook share is not elapsed time.
- Mechanism: compare ROL7 as the existing ROL8 byte permutation followed by a
  fixed ROR1 register sequence; separately measure bounded unrolling of the
  remaining public four-bit rotation. Keep the cold/286 and legacy variants
  byte-identical, and retain all twenty ChaCha rounds and authentication checks.
- Allowed surface: this ledger and isolated copies under
  `build/optimization-campaign/OPT-033/`. Private overrides of `core.asm` and
  `core/chacha20.inc` select only application K. Shipping source, artifacts,
  trust/configuration, networking, previous evidence and unrelated files remain
  read-only during measurement. No live calls or trust repair are part of this
  measurement; timing fixtures have synthetic external leaves.
- Required evidence: frozen baseline and preservation inventory; current
  routine attribution; independent block/rotation equivalence including carry
  boundaries, exact caller state, 16 KiB access/stack guards and fixed traces;
  full AEAD/hostile, response-credit and loader composition checks; matched
  split/unsplit response fixtures and repeated 4.77 MHz component timing.
  Report code/RAM/stack/read/record/FAT tradeoffs and all failed attempts.
- Exit: select a measured narrow integration follow-up, or preserve a bounded
  negative result and select another worthwhile avenue. A private win is not
  product acceptance; integration requires fresh product binding and the
  affected original-speed live matrix. No commit or push without new approval.
- Status/owner: **measurement complete; OPT-034 integration selected**. OPT-022 is complete/inactive,
  no other campaign worker or VM was active at entry, and the same checkout
  remains in use. At most three VMs may be open; close every owned VM when
  finished. Overall rocks turned starts at **50% (rough 40–60%)**.

#### OPT-033 result — select the compact ROL7 specialization

Fresh attribution of the accepted response assigns 1,855,636 of 7,222,010
instruction hooks (25.69%) to ChaCha. The selected ROL7 helper expresses ROL8
as the existing byte permutation, then performs ROR1 through a carry seeded
from the unchanged low word. It restores the existing CX-zero internal
invariant, uses no additional stack or mutable storage, and retains all twenty
rounds. The independently checked construction and flag contract are recorded
in `OPT-033/mechanism.md`.

| Private variant | K bytes / remaining headroom | Unsplit ticks | Fragmented ticks |
| --- | --- | --- | --- |
| Accepted baseline | 4,019 / 77 | 381, 381, 381 | 384, 384, 384 |
| Byte-permutation ROL7, selected | 4,034 / 62 | 373, 373, 373 | 376, 376, 376 |
| ROL7 plus four-step unroll, not selected | 4,059 / 37 | 371, 371, 371 | 374, 374, 374 |

The selected change saves eight BIOS ticks, **0.439403 seconds**, or **2.0997%
unsplit / 2.0833% fragmented**, at 4.77 MHz. The additional unroll is correct
and faster, but its extra 25 bytes save only two more ticks (0.109851 seconds)
per fixture. Retain the larger 62-byte headroom for subsequent application
work. Both candidates remain measured alternatives; no general unrolling or
ChaCha opportunity is declared closed.

The complete response instruction counts are 7,222,010 -> 7,043,930 unsplit
and 7,280,845 -> 7,101,085 fragmented. Output and encrypted outgoing records
match. Both shapes retain 34 reads, eight outgoing records and a 64-byte peak
stack. The private runtime stays 150,016 bytes / 293 sectors, with eight K
load sectors inside its fixed fifteen-sector slot. Shipping FAT allocation
remains 308/309 and arena/context remains 96/96 bytes; no RAM, sector or read
saving is claimed.

All three images pass 25,164 direct rotation executions and 431 independent
full-block vectors each, including both incoming carry states, caller state,
fixed helper instruction/address traces, 16 KiB guards and the unchanged
30-byte block stack. Each also passes 28 AEAD/hostile cases, fourteen response-
credit cases and twenty phase-bridge cases. All pre-existing non-application
ChaCha selections emit identical bytes with the same external addresses.
The six native fixtures pass three full-memory preflight comparisons each,
then three target CRC/packet/ABI-checked timing repetitions each.

These are emitted response-code component timings in a private 64 KiB rig,
with code/state/stack below 16 KiB and synthetic external callbacks. Common
transcript overhead is included. They establish no whole-turn/provider-
latency, physical-entropy or product-acceptance claim. Primitive stack guards
do not model physical IRQ/BIOS stack behavior. Full product regeneration and
the affected original-speed live matrix remain required.

`OPT-033/comparison.json`, `native-sequence.json` and `final-audit.json` bind
the candidates, every test and all eighteen timing samples. There are no
failed native attempts. At most one VM was open; all six VMs and the owned
sleep guard are closed. Shipping sources/artifacts, unrelated local changes,
52,496 earlier campaign files and 8,850 shipping-build files remain preserved.
The same checkout remains in use. No commit or push. Overall rocks turned is
**52% (rough 42–62%)**. Next: integrate the selected ROL7 helper as OPT-034,
retaining its exact emitted behavior and every product acceptance boundary.

### OPT-034 — Integrate the measured application ROL7 specialization

- Wishes: 2 and 6, with 5 and 10 for the executable-space tradeoff.
- Question: can the selected OPT-033 byte-rotation helper become a validated
  product checkpoint with its measured 2.10% / 2.08% response-component saving,
  unchanged RAM/stack/read/record/FAT bounds and all existing TLS authority checks?
- Baseline: committed/pushed `973d4a6`, runtime
  `5f068397521319be6ebe20f4427e03f7436f3d754a495bb031af56de34beac55`.
  The selected private image is
  `fdc8c0feb4249f69c2e3947d0a1855106fcc878ee04f955d75a3895a26b5ad0f`;
  K grows 4,019 -> 4,034 bytes, leaving 62 bytes. The additional four-step
  unroll is not selected. OPT-033's completed evidence remains immutable.
- Allowed surface: the K-only selection in `core.asm`, the selected helper in
  `core/chacha20.inc`, focused fixed-trace coverage in the existing application
  ChaCha checker, directly affected product/testing/campaign docs, and isolated
  tools/evidence under `build/optimization-campaign/OPT-034/`. No trust asset,
  provider configuration, native-tool behavior, packet logic or unrelated
  source change is included. Regenerate ordinary, cold and 286 references from
  the canonical build; retain all existing non-application ChaCha selections.
- Required evidence: fresh `make`, `make inspect` and BASIC helpers; complete
  final-image HTTP/2 gates and TLS offline guards; rotation/block fixed work,
  full FO, status-last, hostile input, lifetime and erasure checks; exact private
  K and response/timing-payload binding; both issuer fixtures and eight 286
  serialized components, retaining timing only for byte-identical payloads.
  Then run the exact 16 KiB BASIC, 32 KiB direct and 286/512 KiB live scenarios
  and all seven original-speed ISA NICs, including reuse, ten-minute idle,
  bounded reconnect, native write/execute/read and connection accounting.
- Exit: a working, fully validated product checkpoint, or retain the candidate
  and evidence with a concrete blocker. No product claim from the private
  timing result alone. Commit and push require new explicit maintainer approval.
- Status/owner: **validated product checkpoint; commit and push approved**
  in this campaign chat. Work continued on the same checkout with
  no other campaign worker or VM active at entry. All VMs are closed; overlap
  never exceeded three. Overall rocks turned remains **52% (rough 42–62%)**.

#### OPT-034 integration — offline verification complete, live matrix pending

The canonical candidate is
`ce71504affef5f2e4f60bf1d198e3b643c2615aabaaa8ec4ad94f6ce166af227`.
`make all inspect basic-bootstrap`, twenty final-image HTTP/2 gates, nineteen
standalone guards, both issuer fixtures/hostile checks, 6,234 multiplication
executions, 431 ChaCha blocks and 25,164 direct rotations pass. The existing
block checker now requires an identical instruction/data-address trace across
its independent key, nonce and counter vectors, retaining the same 16 KiB
bounds, caller state and 30-byte stack.

K is byte-identical to OPT-033's selected measured image. Both canonical
response fixtures and native timing payloads match that image exactly, retaining
the 2.10% / 2.08% component gain. All eight current serialized 286 payloads are
byte-identical to their accepted timing payloads. Outside K, every changed word
is one of 24 near-call references or two keepalive-state references moved by
15 bytes: 28 changed bytes total, including regenerated cold references.
Boot/BASIC bytes, all eight drivers, parser bytes, non-runtime floppy bytes,
eight K load sectors, 293 runtime sectors and FAT 308/309 are unchanged.

Credential-free, hostname/chain/time-verified TLS preflights receive the existing
November 3 WE1 leaf from both currently resolved IPv4 edges. No credential,
HTTP request or trust-asset change is involved. The live supervisor keeps the
existing test scenarios and gates, but tolerates a VM retiring between its PID
snapshot and read-only socket observation and sends at most one cleanup
interrupt per runner. This addresses the previous reporting race without
changing product behavior or accepting an incomplete test.

`OPT-034/integration/candidate-binding.json` binds the checked image and 610
source/configuration hashes. All 53,555 earlier campaign files and unrelated
local changes are preserved; all 8,850 earlier shipping-build files also have
an independently hashed copy-on-write snapshot under `OPT-034/shipping-before/`.
The required nine-case live matrix is next. No product acceptance or new
whole-turn latency claim yet; no commit or push. Overall rocks turned remains
**52% (rough 42–62%)**.


The first three live launches stopped at 86Box's copied-machine identity dialog
before a greeting or submitted prompt. Their original reports and captures are
preserved as non-acceptance. Blank-disk diagnostics reproduced an on-screen
dialog with no accessible windows; the maintainer then reported a 30–60 minute
laptop lock and confirmed it was unlocked. The unchanged named-button handler
subsequently accepted the dialog and exposed the main VM menu. This supports a
host UI availability diagnosis; no controlled lock/unlock experiment or product
failure is claimed. All diagnostic VMs closed and made no provider requests.

`integration/launcher-diagnosis.json` binds that evidence. The full nine-case
matrix resumes under `integration/unlocked-recovery/`, using new names for the
three startup attempts and the unchanged runner, source, image and acceptance
contract. No activation workaround enters product or test source. At most three
VMs remain open; each closes at completion. Live acceptance is still pending;
overall rocks turned remains **52% (rough 42–62%)**.


The 286 unlocked case has passed its five-turn visual/wire gate, including
reconnect and exactly one native write/execute/read. Its saved image reports
AX 42 and `B8 2A 00 CB` and returns the prompt; the unchanged OCR omits that
result. The existing documented `ocr-omission` review retains the detector
output and original interrupted observer report, with observed numeric-format
compliance true. The VM closed normally. This is not a runtime failure or a
numeric-format mismatch.

The recovery queue had already launched 3c503/MDA as that VM retired, then
stopped new launches on the retained automatic miss. Its other active cases
continue. `integration/nic-continuation/` owns only the five unclaimed NICs,
verifies the existing exact-PID ownership, and shares the global three-VM launch
lock. Final cleanup must account explicitly for any other queue's still-live
VMs at a supervisor's retirement, and require all owned VMs/monitors/guards
closed and the global VM set empty. No existing report is rewritten to hide
that overlap. The full matrix remains pending; rocks turned is **52%**.


The unlocked 32 KiB case also passes its five-turn visual/wire gate and closes.
Its native result spells out forty-two and the correct hexadecimal program
bytes, with exactly one write/execute/read and a returned prompt. The documented
numeric-format-mismatch review preserves the automatic miss; numeric-format
compliance is false. This is separate from the 286's correct numeric output
omitted by OCR. NE1000 starts in the freed slot; the 16 KiB native test,
3c503/MDA reconnect and remaining NIC queue continue. No product source changes
or extra provider probes were needed. Overall rocks turned remains **52%**.


All three main entry/floor cases now pass their five-turn visual/wire gates.
The 16 KiB BASIC case returns the requested numeric native result and prompt
automatically, with exactly one write/execute/read. All three main VMs are
closed. The six additional ISA NIC regressions continue under the same image,
source and three-VM limit; the 3c503/MDA reconnect is active and NE1000 and
WD8003E have started. Full product acceptance and the final preservation/docs
audit remain pending. Overall rocks turned remains **52% (rough 42–62%)**.


#### OPT-034 temporary screen-lock hold

Seven reviewed cases now pass, covering 23 of the 27 required prompted turns.
Only Novell NE1000 and WD8003EB remain; both have passed their first answer and
entered the configured 600-second idle. Before the maintainer's brief screen
lock could reach another UI step, only their exact owned runner processes were
held with SIGSTOP. Both VMs, their packet-capture children, the independent
socket/VM supervisor and caffeinate guard remain running; two VMs are open.
`integration/screen-lock-hold-01/` records ownership, prior event hashes and
health. No product source, image or test scenario is changed. Resume these
exact runners with SIGCONT only after the maintainer confirms unlock; preserve
any longer idle interval and require the complete 600-second wire-quiet proof.
Full acceptance and the final documentation/preservation audit remain pending.
No commit or push. Overall rocks turned remains **52% (rough 42–62%)**.


The maintainer confirmed unlock, and both exact runners resumed after a
151-second controller-only hold. Their prior event/source hashes and protected
inputs still match, both VMs and packet captures remained running, and the
independent supervisor recorded no host gap. Novell NE1000's idle marker spans
647.95 seconds; WD8003EB resumed before its original 600-second sleep expired.
`integration/screen-lock-hold-01/resumed.json` binds the authorization and PIDs.
Both final reconnect questions remain required; the final audit will bind this
intervention and the full wire-quiet proof without changing the test contract.
Overall rocks turned remains **52% (rough 42–62%)**.


#### OPT-034 result — validated working checkpoint

The current accepted checkpoint at the top of this ledger records the complete
result. `integration/final-audit.json` binds all nine reviewed cases and the
three excluded startup attempts to the canonical candidate, full offline
matrix, unchanged measured timing payloads, quiet-window audit, queue cleanup,
product documentation and preservation. No native-loop, trust, endpoint,
configuration or packet-logic change was needed. All owned VMs are closed.
Overall rocks turned remains **52% (rough 42–62%)**; implementation acceptance
does not count the same measured opportunity again. The maintainer approved
this checkpoint's commit and push. `publication/` preserves the validated
snapshot and binds the approval update, resulting commit and remote ref.

### OPT-035 — Attribute native-tool repeats before changing behavior

- Wishes: dialogue reliability and attribution prerequisites for wishes 2 and 10.
- Question: can one supplied native action cause more than one target execution
  through response fragmentation, repeated SSE descriptions, or failure and
  reconnect around a continuation on the current accepted runtime?
- Baseline: committed/pushed `2a0eaab`, runtime
  `ce71504affef5f2e4f60bf1d198e3b643c2615aabaaa8ec4ad94f6ce166af227`.
  The latest three native scenarios each execute one write/execute/read. Older
  failures repeat actions, but their encrypted captures do not identify the
  requested calls. The successful OPT-031 diagnostic has intact bounded state
  but lacks raw provider-call events and complete plaintext requests.
- Allowed surface: private analysis/fixtures under
  `build/optimization-campaign/OPT-035/`, focused existing native/HTTP2 checker
  coverage if supported by a deterministic finding, and this ledger. Product
  behavior, provider/trust configuration and earlier evidence remain unchanged
  during attribution. A fix needs a separately recorded causal scope.
- Required evidence: bind the current image/source and preserved historical
  failures; distinguish supplied call events, actual target operations and
  emitted continuation history; execute representative exact-image offline
  cases across the 16 KiB disk and 32 KiB cached paths, including failure/replay
  boundaries. Retain all failed fixtures and state what they cannot establish.
- Exit: a reproducible runtime cause with a bounded repair scope, or a supported
  negative result and the minimum missing evidence needed to distinguish model
  requests from runtime repetition. No live root-cause claim from a synthetic
  peer or the earlier successful diagnostic.
- Status/owner: active in this campaign chat on the same checkout. OPT-022 is
  complete/inactive and no other Seed worker or VM is active at entry. Start
  with saved evidence and offline replay; earlier one-use provider/diagnostic
  approvals are exhausted. Keep at most three VMs and close each when finished.
  Overall rocks turned remains **52% (rough 42–62%)**. No commit or push.

#### OPT-035 result — attribution bounded; phase-load defect reproduced

`historical-evidence.json` binds all five preserved rejected native attempts,
their image/capture/screenshot evidence and the earlier continuation probes.
The saved action lines are not raw call or dispatch logs. The three OPT-031
connection audits exclude extra TCP attempts, not additional requests on an
existing connection. The earlier successful diagnostic did not reproduce a
repeat and lacks complete provider events and plaintext requests.

`attribution-review.json` independently matches supplied call IDs/arguments,
actual arena writes/reads and code entries, visible action lines, continuation
results and whole-line history across **32 current-image cases**. Twenty-four
normal/transport cases cover full Responses envelopes, 2 KiB reasoning items,
fragmented DATA/TLS/TCP input, repeated SSE descriptions, numeric arguments and
long call IDs, explicit second-call controls, post-execute/read failures,
missing completion boundaries, forged records and bounded first-call retry.
The eight injected disk-fault cases characterize error handling; they are not
successful native-work acceptance. All use synthetic credentials and a local
peer, without provider calls or 86Box VMs.

No tested single completed response executes an action twice. Explicit second
execute responses produce the second execution, including a repeated-ID
attribution control that is not a provider conformance claim. Continuation
transport failures do not replay completed work, and incomplete or forged
execute replies never execute. These results narrow the hypotheses without
identifying what the historical live provider requested.

The disk cases expose a concrete defect on both RAM paths. Resident
`chat_loop` ignores the failure return from loading M (tool parser) and O
(memory helper). After a write and execute, failure to load M for the next
read leaves automatic continuation pending: the fourth request is identical
to the original request, with no tool history. A failed O load before write or
read sends an empty `function_call_output` although the operation never ran.
A first M-load failure silently returns to input with the unconsumed capture.
The synthetic peer's fixed answer in these fault cases proves no correct
native result. None directly re-executes an action; they can deprive the model
of completed-work evidence, but no disk failure was established in the old
live repeats. Do not label their historical cause fixed or proven.

The first two M-fault fixture attempts are preserved as non-acceptance. The
inherited isolated fixture left `save_pending` at poisoned `0xa5`; bypassing
M then entered an unmodelled ENV-save path. The corrected entry sets it to
zero, as the preceding M invocation does before real human input. Product
bytes and memory guards are unchanged. The history binder's first read-only
attempt also remains preserved: it incorrectly interpreted `wire_sha256` as
the JSON report rather than the pcap; all named historical hashes verify after
correcting that mapping.

`next-repair-scope.json` records the causal source boundary, failure contract,
sector-fault/next-human tests, and required product validation. The repair must
stop automatic continuation on M/O load failure, show the existing failure
path, clear stale pending state and preserve completed actions. Any later
live attribution run needs ordered provider events, complete credential-free
request bodies, actual operation entries and phase-load outcomes from the
same failing exchange; previous one-use diagnostic approvals are exhausted.

Only this ledger and new private OPT-035 evidence change. The final audit
binds the unchanged accepted image/source, protected files and prior evidence.
All tests are finished; zero 86Box VMs are open. This attribution checkpoint
does not add an implemented optimization or count the same coverage twice.
Overall rocks turned remains **52% (rough 42–62%)**. No commit or push.

### OPT-036 — Stop native continuation after a tool-phase load failure

- Wishes: dialogue reliability and trustworthy completion of native actions.
- Question: can the current M/O disk-load failures return visibly to human
  input without another request or operation, while retaining fixed resident
  callbacks, phase/FAT/arena/stack contracts and normal native behavior?
- Baseline: OPT-035's current-image fault fixtures reproduce original-request
  resubmission after M failure and empty unexecuted output after O failure on
  both 16 KiB disk and 32 KiB cached paths. HEAD remains `2a0eaab`.
- Authorization: the maintainer requested fixing the tool-phase load failures
  and running the full verification. Same checkout; no commit or push.
- Allowed surface: the resident chat-loop dispatch, native M/O phase return
  contract, pending-state/session retirement in the existing fatal UI, focused
  exact-image failure/recovery checks, idempotent keyboard-hook installation on
  hardware retry, corresponding build
  gate wiring, documentation, and new private OPT-036 evidence. Preserve the
  earlier ledger, accepted build snapshot, unrelated files and all evidence.
  No trust/provider/configuration, tool ABI, NIC behavior or memory-floor change.
- Implementation direction: make M tail-dispatch its queued O helper so the
  resident caller sees either load error. On error, mark the turn failed and
  reload M once only for its existing cleanup/fast-typed failure path. This
  recovery must never dispatch the captured action. If even the error phase
  cannot load, use the existing fatal retry/restart path instead of sending a
  request or executing partially loaded code. Keep the resident callback ABI
  and all existing sector budgets; the retired NTP call padding can fund the
  small control-flow change.
- Required evidence: fail every M/O sector with a partial overwrite before
  first action and after completed execute, on both RAM paths; check actual
  operations, no automatic request, cleared pending state, visible error,
  next-human recovery, repeated recovery-load failure and explicit stop paths.
  Run the complete final-image offline matrix, both issuer/CPU/RAM/RTC/negative
  gates, composition/crypto/timing equivalence, then the original-speed live
  16 KiB, 32 KiB, 286/512 KiB and seven-ISA-NIC acceptance matrix. Bind all
  connections, fresh deadlines, reuse and full quiet/reconnect intervals.
- Exit: a validated working product checkpoint and updated docs, or a specific
  preserved failure requiring further repair. The old live repeats remain
  unattributed unless new evidence establishes their cause. Never count an
  instrumented or synthetic result as live acceptance.
- Owner/status: this campaign chat; validation complete and commit/push approved.
  Keep no more than three VMs and
  close each when finished. Overall rocks turned **52% (rough 42–62%)**.
- Implementation checkpoint: the private assembled repair passes 50 exact-image
  cases: 28 partial-sector M/O failures, 12 failed-cleanup/fatal-UI cases, six
  explicit-stop/panic cases and four tool-result/CF cases across 16 KiB and
  32 KiB. Next-human recovery executes the actual paused keyboard continuation.
  The earlier native-tool, prompt/scroll and ENV gates also pass. F retires
  pending captures and all application keys/IVs/sequences before retry/restart
  if M cannot load even for cleanup. The canonical build and complete offline
  suite are running; these private results are not live product acceptance.
- Preservation: `OPT-036/preservation-during-build.json` verifies all 64,740
  earlier evidence files, 8,850 previous-build snapshot files, 592 historical
  acceptance files in the build tree and unrelated changes. HEAD and index
  remain unchanged. Current public IPv4 provider preflight matches the accepted
  exact leaf and WE1 chain without sending credentials or an application request.
- First-candidate offline checkpoint: runtime
  `2f3234c234bd84761ebd4742aaafc2ee91c0f7b81c7acf5a35cf247c7217d9f0`
  passes build/inspection/BASIC, 21 HTTP/2 gates (including all 50 injected
  tool-load failures), 19 standalone guards, both issuers, 6,234 multiplication
  executions, 431 fixed-trace ChaCha blocks and 25,164 direct rotations.
  All eight serialized 286 payloads retain exact identity. Both response
  fixtures were rebuilt and measured again: three repetitions each at 373
  unsplit and 376 fragmented BIOS ticks. Their timing VMs closed cleanly.
  K remains byte-identical at 4,034/4,096 bytes; runtime size is 293 sectors,
  and FAT allocation remains 308/309. F/M/O use 852/1,479/1,780 bytes within
  their existing two/three/four-sector slots. Fixed resident callbacks and
  every phase-table entry remain unchanged; the hard-escape jump is regenerated
  for the two-byte-earlier chat-loop entry.
- Test-harness corrections: preserve the first private composition audit's
  bounded listing-label scan error and the response fixture's missing
  `serial.inc` build failure. The corrected audit reads phase starts from the
  emitted table; the missing unchanged include is copied with provenance.
  Successful checks are retained by their logs and image/source binding.
  Neither correction changes the product binary or waives a product gate.
- First-candidate status: `OPT-036/integration/candidate-binding.json` binds
  its offline results. Live negative tests stopped at the keyboard retry defect
  described below; the nine-case network matrix never started. Full visual/wire
  review and updated product docs remain pending; no commit/push.
- The first no-card CGA observer timed out because default OCR omitted the
  dim error line, although the original screenshot visibly shows the correct
  error, choices and prompt. That VM closed and its failed result is retained.
  `failure-menu-observer-correction.json` records the raw screenshot and the
  private observer correction: combine default and adaptive OCR from the same
  image, retaining both outputs and requiring the exact error, choices and input
  prompt. The corrected full three-case run is separate under
  `integration/failure-menus-02/`; the product and shared harness are unchanged.
- The corrected observer then exposed a real retry failure: the error menu
  redraws, but a subsequent key cannot reach the BIOS. The emitted hardware
  setup installs INT 9 again and saves its own `0000:3de6` pointer as the old
  handler, producing an endless self-chain. `keyboard-retry-before-fix.json`
  reproduces this in both the previously accepted image and the first repair
  candidate; it is not caused by the new M/O dispatch. Both negative-test VMs
  closed, with unchanged images and protected profiles.
- The bounded retry repair preserves the old BIOS vector when the complete
  current far pointer already names Seed's hook. Staging now disables interrupts
  before copying that active handler. A new emitted-code dispatch gate covers
  16/32 KiB, three original-vector placements (including the same offset in a
  different segment), and three installations each: all 18 ordinary keyboard
  IRQs chain to the original BIOS leaf, with stack/registers intact. Prototype
  `940bcd34937ffd3f6d3a60a96ba0405a40fccf174b932a045703b95931037ed7`
  passes. H gains 15 bytes within its existing four-sector slot; no new runtime
  memory, phase sectors, provider/trust change or driver behavior is introduced.
- Current verification is isolated under `OPT-036/revision-02/`. The first
  candidate's complete 8,852-file build and all 9,943 first-revision evidence
  files are separately preserved and hashed. The canonical build, complete
  offline suite and preservation audit are running again with both fixes.
  Inspect `revision-02/integration/finish-candidate.log` and the recorded VM
  ownership before continuing. No VMs are currently open. Overall rocks turned
  remains **52% (rough 42–62%)**.
- Second-candidate offline acceptance: the canonical runtime is
  `940bcd34937ffd3f6d3a60a96ba0405a40fccf174b932a045703b95931037ed7`.
  Build/inspection/BASIC, all 21 HTTP/2 gates, 19 standalone guards, both
  issuer fixtures and the arithmetic/trace matrices pass again. The dispatch
  gate includes six repeated-hook scenarios and 18 ordinary keyboard chains.
  All eight serialized timing payloads and both measured response payloads
  remain byte-identical. The composition audit confirms fixed callbacks,
  unchanged phase sectors, K at 4,034 bytes and FAT at 308/309.
  The three read-only CGA/MDA no-card and NIC-present/no-driver tests now pass
  initial menu, invalid input, Retry, another invalid input and warm Restart;
  all 15 screenshots are reviewed and those VMs are closed. The nine-case
  original-speed live network matrix is running under the three-VM limit.
  Product docs and the final visual/wire audit remain pending.
- Live progress: the 286/512 KiB, 32 KiB direct-entry and 3c503/MDA cases
  pass their visual and complete wire/connection reviews. The 286 native result
  passes automatically. The 32 KiB native result correctly spells out AX and
  the bytes, with exactly one write/execute/read and a returned prompt within
  the original budget. Its documented timed format-mismatch review preserves
  the literal-42 detector miss; numeric-format compliance remains false.
  Stopping that finished observer leaves its original `KeyboardInterrupt()`
  result intact. The original queue finishes its already launched cases;
  `revision-02/coordinate_remaining.py` owns only the four unlaunched cases.
  Both share the global three-VM limit, and the final queue audit accounts for
  overlap and every owned VM. Completed VMs are closed. The remaining live
  cases and final audit are active; no product acceptance or commit/push yet.

#### OPT-036 result — repaired and fully functionally verified

The second candidate passes the complete offline matrix, all three live
failure-menu sequences and all nine original-speed network cases. The final
checkpoint at the top of this file records the image, counts, timing bounds,
32 KiB numeric-format limitation and retained capacity. Both fixes are in the
shipping runtime. Product architecture, UI, testing and build-history docs
describe the verified behavior.

The two-queue audit accounts for every attempted case, the original queue's
documented format-review stop and all overlap. The quiet-window audit proves
the full 600 seconds before both the next submitted prompt and client payload
in every case. The final preservation audit retains all prior evidence and
unrelated changes, including the first candidate and every failed observation.
No runtime gate is waived by the manual format review.

`revision-02/integration/final-audit.json` is the checkpoint entry point.
All owned VMs, captures, supervisors and sleep guards are closed. The validation
snapshot retains HEAD `2a0eaab` and an empty index. The maintainer subsequently
approved this checkpoint's commit and push. `revision-02/publication/` preserves
the validated snapshot and binds the approval update, resulting commit and
remote ref. Overall rocks turned remains **52% (rough 42–62%)**.


### OPT-037 — Refresh current whole-dialogue cost attribution

- Wishes: 2 and 6, with 3, 5 and 10 for reconnect, capacity and whole-route
  accounting. Status: measurement complete in this campaign chat on the same
  checkout; OPT-038 selected. No new VM or provider call.
- Question: after the accepted response-credit, phase-load and arithmetic
  changes, which remaining local cost most limits the current 16 KiB dialogue
  and post-idle return path, and which bounded change offers the best measured
  benefit within the retained memory and executable-space budgets?
- Baseline: OPT-036's validated runtime
  `940bcd34937ffd3f6d3a60a96ba0405a40fccf174b932a045703b95931037ed7`,
  its nine accepted captures, 27 submitted turns and reviewed return screens.
  K uses 4,034/4,096 bytes; runtime/FAT and the 96/96-byte arena/context remain
  unchanged. OPT-025 predates the accepted credit, read-count, multiplication
  and ChaCha changes, so its attribution cannot simply be reused as current.
- First pass: bind the saved final-image captures and events, compare the
  16 KiB, 32 KiB and 286 paths, and identify request/response traffic and
  returned-prompt intervals. Focus on repeated compaction, ordinary record
  handling and post-idle proof/setup. Corroborate candidate explanations with
  current source and emitted-code attribution; use isolated synthetic fixtures
  if needed to distinguish costs that ciphertext alone cannot establish.
- Allowed surface: this ledger and new private evidence under `OPT-037/`.
  Product source, shipping artifacts, configuration, trust and all earlier
  evidence remain read-only during measurement. Begin with saved evidence;
  no new VM or provider request is part of this first pass. Earlier one-use
  diagnostic approvals remain exhausted.
- Required evidence: exact image/owned-flow binding, complete submitted-to-ready
  timelines, explicit treatment of compaction/native continuations, and a
  distinction between observed wire intervals, instruction counts and measured
  elapsed component time. Never assign encrypted traffic to provider semantics
  without supporting evidence or claim a speedup from unmatched live runs.
- Exit: rank the remaining costs and select one bounded follow-up with a
  concrete time/code/RAM/read tradeoff, or record the minimum missing evidence
  if the current data cannot support that choice. Do not select the unchosen
  larger ChaCha unroll merely because it is already measured; its extra 25
  bytes saved only two ticks in the controlled response fixture.
- Historical native-repeat causes remain unattributed; this measurement must
  not relabel them as fixed. Overall rocks turned remains **52% (rough 42–62%)**
  until new investigation is completed. All VMs are closed at selection.

#### OPT-037 result — current costs and the next bounded experiment

The saved final-image captures account for all nine cases and 27 prompted
turns, without new provider calls or 86Box runs. Every owned flow, record,
submit/ready boundary, accepted gate and visual review is bound to the current
runtime. No record crosses a submitted/ready observation boundary.

The median full-window incoming-543-byte to outgoing-48-byte cycle is
**2.632905 s at 16 KiB, 2.632360 s at 32 KiB and 0.873333 s at 286/512 KiB**,
across 1,545 / 546 / 400 cycles. Median delivery of the next incoming record is
about 0.0038 s. Post-upload incoming-to-48-byte gaps occupy 81.07%, 87.60% and
89.88% of the first three NE2000 16 KiB turns. These are host wire intervals
combining local work, transport, emulation and scheduling, not pure CPU time.

Actual emitted hardware initialization confirms context/compaction thresholds
of 96/72 bytes at 16 KiB and 224/168 at 32 KiB. Nine synthetic R/X cases verify
threshold, pending-prompt overflow, captured-summary promotion and compaction
retry decisions. Two additional ample-credit cases reproduce the fixed
normal/compaction chunk shapes. Compaction itself emits 34- and 48-byte DATA
records: several larger outbound bursts can belong to one request. The
analysis therefore groups source-supported silhouettes and excludes upload
gaps before describing response handling.

Those silhouettes support a compaction followed by the normal request on the
16 KiB reused text turns, and a compaction plus four ordinary/native requests
on its native turn. The 32 KiB reused text turns have one request each and its
native turn has four. The extra compaction-shaped responses account for
33,197 / 48,683 bytes on the two reused 16 KiB text turns and 71,542 bytes on
its native turn. These are encrypted TLS wire bytes including overhead, not
decoded summary text or provider reasoning. Historical native repeats remain
unattributed. The preserved 32 KiB word-form result retains its numeric-format
limitation and timed manual-review boundary.

The first request on the new post-idle connection begins at **290.665 / 262.002
/ 138.724 s** from submission on the main 16 KiB / 32 KiB / 286 cases. Of that,
73.520 / 61.455 / 6.347 s follows client Finished. The 8088 security boundary
deliberately permits credential-free liveness before full FO/proof and
status-last credential unlock; Finished does not mark application readiness.
The wire evidence cannot split that proof/liveness/load/restoration interval
into component timings. This remains a separate attribution opportunity.

Fresh emitted-code profiling exactly reproduces the retained 4 KiB totals:
7,043,930 unsplit / 7,101,085 fragmented hooks, 34 reads, eight outgoing
records and stack low `0x3fc0`. Unsplit shares are **40.89% fixed-word multiply,
23.82% ChaCha, 20.55% pre-tag retention and 3.90% response parsing**. The
retention snapshot alone is 5.85%. These are work counts; the already measured
373/376-tick component timings remain unchanged and no live speedup is inferred.

Ranked next work: first measure a mechanical four-round multiplication unroll
within the current K slot; retain compaction/provider-volume and post-idle
phase attribution as larger but less isolated questions. The previously
measured larger ChaCha unroll spends 25 bytes for two ticks, while retention
changes have a higher authentication-state proof burden. Neither is selected
merely because its code is available or its hook share is large.

The first private capture analyzer failure is preserved. It applied an older
286 HTTP/1.1 aggregate flag to accepted HTTP/2 flows. The corrected observer
uses the unchanged current HTTP/2 framing/deadline boundary and retains every
original gate hash; no product gate is waived. `OPT-037/REPORT.md`,
`attribution-summary.json` and `final-audit.json` bind the observations,
synthetic corroboration, unchanged product and full preservation inventory.
No shipping source, artifact, configuration or earlier evidence changed.
No commit or push. Overall rocks turned remains **52% (rough 42–62%)**.

### OPT-038 — Measure a four-round fixed-work multiplication loop

- Wishes: 2 and 6, with 5 and 10 for executable space and whole-route cost.
- Question: does repeating four identical bit rounds per public loop iteration
  instead of two improve both matched 4.77 MHz 4 KiB response fixtures by at
  least 1%, without changing arithmetic, fixed work, RAM, stack, reads or slots?
- Baseline: OPT-036's accepted runtime
  `940bcd34937ffd3f6d3a60a96ba0405a40fccf174b932a045703b95931037ed7`,
  K 4,034/4,096 bytes, retained response timings 373/376 ticks and OPT-037's
  exact current profiles. Four-round unrolling predicts 30 added bytes,
  K 4,064/4,096 with 32 free, and 90,720 / 91,584 fewer hooks (about 1.29%).
  Those predictions are not a measured elapsed gain.
- Allowed surface: this ledger and new isolated `OPT-038/` copies, fixtures
  and reports. The private application helper may repeat the unchanged
  seven-instruction bit body four times and change the public count to four.
  No new multiplication design, hardware MUL, data-dependent control flow,
  scratch, provider call, trust/configuration or shipping source/artifact edit.
  Preserve prior evidence and unrelated changes on this same checkout.
- Required evidence: exact baseline/candidate size and byte binding; full-width
  arithmetic/carry/caller/stack equivalence and fixed traces; AEAD/hostile,
  response-credit and real-loader composition checks; identical split/unsplit
  output, packets and memory; repeated matched original-speed component timing
  with all synthetic leaves stated; RAM/read/record/sector/FAT tradeoffs and a
  final preservation audit. Keep at most three VMs; close each when finished.
- Exit: select a measured narrow integration follow-up or record the bounded
  negative result and continue selection. A private win does not change product
  acceptance; integration needs complete regeneration and the affected live
  matrix. No commit or push without fresh approval.
- Status/owner: **measurement complete; OPT-039 integration selected** in this
  campaign chat. The shipping runtime remains unchanged. All VMs and the owned
  sleep guard are closed. Overall rocks turned **52% (42–62%)**.

#### OPT-038 result — select the four-round helper

The private candidate
`1f5bf052e44081210f39c9740d4561cdcfd98953696163251346633ef2101167`
repeats the exact accepted seven-instruction bit body four times per public
loop iteration, reducing eight loop branches to four while retaining all
sixteen bit rounds. It introduces no new arithmetic algorithm, hardware MUL,
operand-dependent branch/address, mutable scratch or stack growth.

| Matched 4 KiB response | Baseline | Four-round candidate | Reduction |
| --- | ---: | ---: | ---: |
| Unsplit instruction hooks | 7,043,930 | 6,953,210 | 1.29% |
| Fragmented instruction hooks | 7,101,085 | 7,009,501 | 1.29% |
| Unsplit BIOS ticks, each of three samples | 373 | 367 | 1.6086% |
| Fragmented BIOS ticks, each of three samples | 376 | 370 | 1.5957% |

Both shapes save six ticks, **0.329552 seconds**, passing the predeclared
one-percent threshold on every sample. Only the multiply group's hook count
changes. Exact response output and encrypted outgoing packets match. K grows
4,034 -> **4,064/4,096 bytes**, leaving **32 bytes**. Both shapes retain 34
reads, eight outgoing records, 99 fixture callbacks and response stack low
`0x3fc0`; the multiply frame remains 24 bytes. Every phase-table entry and
fixed callback address is unchanged. The private runtime stays 150,016 bytes /
293 sectors; shipping FAT and the 96/96-byte arena/context remain unchanged.

Each image passes 6,234 full-width arithmetic executions in two data/stack
layouts, five equal instruction/address traces, caller/access/stack-residue
checks, 28 authenticated-record/hostile cases, fourteen response-credit cases
and twenty real-loader cases. Equal-geometry forged records retain identical
pre-verification instruction/ACK schedules within each image. Each of four
native payloads passes three complete-memory preflight comparisons.

Four read-only 4.77 MHz VM runs provide twelve samples, with baseline-first
ordering for unsplit and candidate-first for fragmented. The private 64 KiB
rig places the real response code/state/stack below 16 KiB and synthetic
external transcript/dispatcher above it. BIOS disk, NIC, provider and display
are substitutions; callback validation is common measured overhead. Every
sample checks outgoing packets, callback ABI, transcript exhaustion and
target CRC32. This is response-component timing, not live-provider,
whole-turn, physical-entropy, 16 KiB boot or product acceptance.

The first private composition checker wrongly required the code preceding
the helper to remain byte-identical. An existing forward jump to the reducer
must relocate by 30 bytes. Its failed source/log remain preserved; the
corrected checker decodes both jump targets, then requires all other preceding
K bytes, the full phase table and callback addresses to match. No runtime gate
is waived and no product repair was needed.

`OPT-038/comparison.json`, `REPORT.md` and `final-audit.json` bind the result,
all checks and every native sample. At most one VM was open; every VM and the
sleep guard closed. Product source/artifacts, unrelated changes, all 85,724
earlier campaign files, 8,852 shipping-build files and nine symlinks remain
preserved. The isolated composition does not regenerate cold/286 application
references and is not a bootable product candidate. The same checkout remains
in use; no commit or push. Overall rocks turned remains **52% (42–62%)**.

### OPT-039 — Integrate the measured four-round multiplication helper

- Wishes: 2 and 6, with 5 and 10 for executable space and whole-route cost.
- Question: can the exact OPT-038 helper retain its measured component gain
  in the fully regenerated product and pass all current floor/NIC acceptance
  without changing trust, native-tool, ENV, memory or retry behavior?
- Baseline: committed/pushed `ef68db1`, accepted runtime
  `940bcd34937ffd3f6d3a60a96ba0405a40fccf174b932a045703b95931037ed7`.
  OPT-038's selected prototype saves six ticks in both controlled shapes,
  costs 30 bytes, and leaves 32 bytes in K. It is not yet shipping code.
- Allowed surface: the exact body/count/comment in `core/poly1305_app.inc`,
  canonical generated artifacts and image-bound validation, corresponding
  current documentation and new private `OPT-039/` evidence. Preserve the full
  prior shipping build before regeneration, all earlier evidence, optional
  local config and unrelated changes. No new algorithm, scratch, hardware MUL,
  provider/trust change or ABI expansion.
- Required evidence: `make`, inspection and BASIC helpers; all current
  final-image HTTP/2, standalone, arithmetic, hostile, lifetime, zeroization,
  issuer, CPU/RAM/RTC and failure/recovery gates. Regenerate cold/286 and
  application references. Compare controlled response output, work, packets,
  memory and native timing payloads to OPT-038. Retain response/serialized
  timing only by exact regenerated payload identity; otherwise measure again.
  Then run read-only no-card/no-driver Retry/Restart and the nine original-speed
  live cases across 16 KiB, 32 KiB, 286/512 KiB and seven ISA NICs. Account for
  every owned flow, quiet interval, deadline, reuse, reconnect and returned
  screen; close each VM and keep at most three open.
- Exit: a fully validated product checkpoint with updated docs, or a specific
  preserved failure requiring repair. No whole-turn speedup follows merely
  from the component timing. Historical native repeats remain unattributed.
  No commit or push without fresh approval.
- Status/owner: **product integration and verification complete; commit and push approved** in this campaign
  chat on the same checkout. The maintainer wants the measured result carried
  into a product change, without a separate documentation-only commit. The
  complete 8,852-file previous build is preserved before regeneration; current
  public IPv4 certificate compatibility passes without credentials or HTTP.
  No separate context is required for this mechanical integration. Overall
  rocks turned **52% (42–62%)**. Publication approval and evidence are recorded
  under `OPT-039/publication/`.

#### OPT-039 product integration pause

The exact selected helper is now in `core/poly1305_app.inc`. The canonical
build, image inspection and BASIC helpers pass; regenerated runtime SHA-256
is `679587f303b93786e1537fd867bf7781f91ca4439c3a2adca6364b90e8415f70`.
K is byte-identical to the measured candidate at **4,064/4,096 bytes**, with
32 bytes free. All 26 external relocations are accounted for; boot, loader,
BASIC, drivers, non-runtime floppy bytes, 293 runtime sectors and FAT 308/309
remain unchanged.

All 21 HTTP/2 gates, 19 standalone guards, 6,234 multiplication executions,
431 ChaCha blocks, 25,164 direct rotations, 50 tool-load failure cases and the
six keyboard Retry scenarios pass. Both response timing payloads and all
eight serialized 286 payloads retain exact identity, preserving the measured
component gain without a new whole-turn speedup claim.

The user requested a pause before any live VM or provider test began. The
remaining preservation audit was interrupted with SIGINT; its original log
and nonzero exit are retained, and no completed preservation or candidate
binding is claimed. All owned processes are stopped and **zero VMs are open**.
`OPT-039/pause-2026-12-03/` records cleanup, evidence hashes and precise resume
instructions. Resume that audit under a new log, bind the candidate, then run
the no-card/no-driver checks and full nine-case live matrix. Do not rerun or
overwrite the completed build, offline checks or earlier evidence. Update
product capability documentation only after live acceptance. No commit or
push; overall rocks turned remains **52% (42–62%)**.

#### OPT-039 resumed verification

The maintainer requested continuation. The paused source, image and completed
reports still match their checkpoint hashes. The resumed preservation audit
passes for all 86,267 earlier evidence files, 8,852 previous-build files,
592 historical-build files, nine symlinks and eleven baseline artifacts;
unrelated changes and optional local configuration remain intact. The original
interrupted audit is retained separately. `integration/candidate-binding.json`
binds the product, and a fresh credential-free public check still matches the
baked leaf on both IPv4 edges.

All three read-only no-card/no-driver Retry/Restart cases pass, with all fifteen
screens visually reviewed and their VMs closed. The nine-case live queue
started with the 16 KiB, 32 KiB and 286/512 KiB configurations. Inspect
`OPT-039/integration/coordinator.json` and `matrix-progress.json` before any
continuation; do not duplicate active cases. `OPT-039/resume-01/live-start.json`
binds the resumed checkpoint. Full live acceptance and product documentation
updates remain pending; no commit or push, overall rocks turned **52%**.

#### OPT-039 live-matrix wrap-up pause

At the maintainer's wrap-up request, the verified coordinator received SIGINT
and closed all three observers, VMs, packet captures and its sleep guard through
normal cleanup. The global VM count is zero; the run never exceeded three VMs
and recorded no host-observation gaps. `OPT-039/pause-02/cleanup.json` binds the
closed queue, preserved captures and partial results. The generic queue status
“needs diagnosis” and `KeyboardInterrupt()` exits record this requested stop;
they are not product-failure diagnoses or successful full-case acceptance.

All three floors booted and greeted. Reviewed text replies completed turns one
and two on 16 KiB, and turns one through three on both 32 KiB and 286/512 KiB.
The 286 completed its idle interval and had submitted turn four; its response
was still pending when stopped. No native test was submitted. All six other
NIC cases remain unlaunched. The source, build, offline acceptance and all
three reviewed failure-menu cases are retained. The complete nine-case live
matrix remains pending; restart the interrupted floor cases in a fresh
attempt directory and preserve every file from this stopped attempt.

Do not restart the old coordinator or overwrite its fixed output paths. On
continuation, inspect the pause checkpoint and actual process state first,
recheck source/image identity and provider compatibility as needed, and prepare
fresh live output paths. Update product documentation after complete live
acceptance. No commit or push; overall rocks turned **52% (42–62%)**.

#### OPT-039 fresh live attempt

The maintainer requested continuation. Source, image, candidate binding and
all stopped-attempt evidence match the pause checkpoint; no prior process or
VM was still running. A fresh credential-free public TLS check passes on both
IPv4 edges. The earlier completed offline and failure-menu evidence remains
bound to the unchanged image, so those checks are retained.

Fresh live output is isolated under `OPT-039/integration/attempt-02/`; the
original three partial runs and original coordinator files remain unchanged.
`OPT-039/resume-02/` records the prior-attempt manifest and the exact harness
path changes. Inspect the new `attempt-02/coordinator.json` and
`attempt-02/matrix-progress.json` before continuing; do not duplicate active
work. The nine-case queue keeps at most three VMs and closes each when done.
Full live acceptance and current product documentation updates remain pending.
No commit or push; overall rocks turned **52% (42–62%)**.

#### OPT-039 native format review and remaining queue

The 286/512 KiB and 32 KiB cases now pass their complete visual and wire gates.
The 32 KiB case performs exactly one write, execute and read, reports the correct
AX and hexadecimal bytes in words, and returns to input within its native
budget. The documented timed, screenshot-bound format-mismatch review retains
the unchanged literal-42 detector miss and the observer's `KeyboardInterrupt()`;
functional completion passes and numeric-format compliance remains false.
Both completed VMs are closed.

Stopping that verified observer halted new launches in the original queue.
Its 16 KiB native test and 3c503/MDA reconnect case continue uninterrupted.
The separate `attempt-02/continuation-01/` queue starts only the five unlaunched
NIC cases, beginning with NE1000. Both queues share the global three-VM limit.
`resume-02/continuation-01/` preserves harness provenance, initial queue
snapshots and the two-queue audit adaptation. Inspect both coordinators before
continuing; do not duplicate any active case. Complete acceptance and product
documentation updates remain pending. No commit or push; overall rocks turned
**52% (42–62%)**.

The 16 KiB native test and 3c503/MDA case subsequently pass, bringing complete
live acceptance to four of nine cases and 17 prompted turns. The 16 KiB native
answer uses digits and passes automatic completion. All three native scenarios
retain exactly one write/execute/read. The original queue has retired its
observers, owned VMs and sleep guard; its final global VM snapshot records
the continuation queue's three live NIC cases, which remain subject to the
final ownership/overlap audit. NE1000, WD8003E and 3c501 are running; Novell
NE1000 and WD8003EB remain queued. Full acceptance is still pending.

#### OPT-039 result — validated product integration

All nine fresh live cases now pass, completing 27 prompted turns and all
36 TLS deadline windows, with a maximum of **11.214563 seconds**. The three
floor cases each complete exactly one write/execute/read with AX 42, bytes
`B8 2A 00 CB` and a returned input prompt. The 16 KiB and 286 native answers
use digits and pass automatic completion. The 32 KiB answer passes the
documented timed word-form review; its literal-42 miss, observer interruption
and false numeric-format compliance remain recorded.

Every owned TCP attempt is accounted for, including empty 8088 preparation
connections, reuse and bounded reconnect. The idle audit proves a full
600-second quiet interval before each next prompt and first client payload;
the minimum wire interval is **604.724800 seconds**. It retains two slightly
short UTC marker spans separately, rather than treating those markers as the
wire-quiet proof. Both coordinators are finished, every owned VM/capture/guard
is closed, and the two-queue audit proves a global maximum of three VMs with
no host-observation gaps. The original queue's retirement snapshot contains
only proven live owners from the continuation queue, all subsequently closed.

The earlier completed build, offline, arithmetic, hostile, recovery and
failure-menu evidence remains bound to the unchanged canonical runtime.
Both regenerated response timing payloads and all eight serialized 286 timing
payloads retain exact identity; the measured six-tick component saving is now
part of the product. K uses **4,064/4,096 bytes**, leaving 32, with no change
to RAM, stack, read/record counts, phase sectors, runtime sectors or FAT budget.
All 26 external relocations are accounted for. Boot, loader, BASIC helpers,
NIC drivers and non-runtime floppy bytes remain unchanged.

Current architecture, testing and build documentation now describe the
four-round helper, current executable headroom and its measured limits.
`product-docs-before/` preserves their prior contents; `product-docs.json`
binds the updated documents. `integration/preservation-final.json` and
`integration/final-audit.json` bind the final working checkpoint, prior
86,267-file evidence set, 8,852-file previous-build snapshot, unrelated changes
and complete acceptance. The user-stopped first live attempt remains intact
under its separate 294-file manifest and is not counted as a complete case.

No product diagnostics, trust change, new ABI or hardware-MUL timing premise
is included. Functional emulator acceptance gives no physical entropy credit;
broader provider-edge repetition and historical native-repeat attribution
remain open. The maintainer approved the checkpoint commit and push with
message `perf: unroll application Poly1305 multiplication`. The immutable
validation reports retain their pre-publication state; `publication/` binds
the approval/status delta and resulting commit/remote ref. Overall rocks turned
remains **52% (rough 42–62%)**.

### OPT-040 — Attribute the 8088 post-idle return path

- Status: **complete; saved-evidence attribution and follow-up selected**.
  No VM or provider request was started; shipping source/artifacts are unchanged.
- Wishes: 2 and 10, with 3 and 6 for proof and phase-loading costs.
- Question: which local proof, loading or state-restoration work dominates
  the interval between a post-idle submission and the first authenticated
  request, and which bounded product change offers the largest measured gain?
- Baseline: OPT-039's accepted runtime
  `679587f303b93786e1537fd867bf7781f91ca4439c3a2adca6364b90e8415f70`,
  its nine accepted captures, 27 submitted turns and reviewed return screens.
  K has 32 executable bytes free. OPT-037 found roughly four to five minutes
  before the first post-idle request on the earlier 8088 image; refresh that
  observation against this accepted image before treating it as current.
- First pass: use the saved captures/events and exact emitted source to
  separate transport/deadline windows from offline proof, phase loading and
  application restoration. Finished is not the 8088 credential-unlock boundary.
  Where ciphertext cannot separate components, identify the minimum isolated
  target timing needed; do not infer CPU costs from wire gaps alone.
- Allowed measurement surface: this ledger and new private `OPT-040/` evidence.
  Keep shipping source/artifacts, trust, config and earlier evidence read-only.
  Begin without new provider calls or VMs. Any later target measurement must
  have a bounded, image-bound plan and retain the three-VM limit and cleanup.
- Exit: a ranked time/code/RAM/read tradeoff and one concrete implementation
  candidate, or a specific missing measurement. Carry useful measurements into
  the next validated product change under the existing checkpoint policy.
  Earlier native repeats remain unattributed; overall rocks turned stays
  **52% (rough 42–62%)** until new investigation is completed.

#### OPT-040 result — current timeline and reset-wait mechanism

The nine accepted OPT-039 captures, 27 submitted turns, original visual reviews
and owned connections are rebound to the unchanged image. The first new
request-shaped transmission arrives **310.965–314.324 seconds** after the
post-idle prompt on the seven 16 KiB NIC cases (median **313.519 seconds**),
**288.393 seconds** on 32 KiB and **164.366 seconds** on the separate 286 route.
These are observed current runs, not a controlled comparison with OPT-037.

Finished is followed by a credential-free 79-byte H2 preface/SETTINGS record.
The later 31-byte record is consistent with the authenticated SETTINGS ACK;
neither is the status-last credential-unlock boundary. The first request is
identified separately by its 261-byte header-shaped record and the fixed
458/34-byte compaction or 458/68-byte ordinary DATA prefix. Two current-image
synthetic serializer cases corroborate the body prefixes; their synthetic
HEADERS are 120 bytes, so this is a source-supported ciphertext inference,
not recovery of the live headers or provider plaintext.

| Current 16 KiB interval | Median | Attribution limit / tradeoff |
| --- | ---: | --- |
| Acquisition liveness to SETTINGS ACK | 121.000 s | Deferred symmetric work, regenerated KeyGen/candidate/full FO, exact-leaf/CV proof, restoration and H2 handling; arithmetic versus loading remains unresolved |
| Use liveness to SETTINGS ACK | 60.902 s | Regenerated KeyGen/candidate/full FO, symmetric restoration and final H2 handling; no second fresh certificate verifier |
| Old-connection RST to preparation SYN | 32.556 s | Current receive loop requests 512 BIOS ticks after a synthetic matching RST; target ingress time is not visible in host capture |
| Acquisition FIN to use SYN | 28.630 s | Lifecycle/ticket/age, KeyGen/nonce and resumed HELLO/controller setup |
| Preparation SYN to acquisition SYN | 28.512 s | Empty connect/close, symmetric preload, conditioner, KeyGen/nonce and fresh HELLO/controller setup |
| Use SETTINGS ACK to first request | 11.540 s | Remaining authenticated control handling, final publication/restoration and request preparation/loading |

All nine stale connections send one 261-byte record and receive a payload-free
TCP RST, with the captured sequence matching the next expected server-stream
sequence. There is no old-connection body/upload completion. The eight 8088
cases then show **32.242–32.624 seconds** before the preparation SYN. This does
not establish when the emulated NIC delivered the reset.

Six exact-image synthetic receiver cases establish the mechanism: silence,
matching-sequence RST, wrong-sequence RST and wrong-source RST all consume
**512 one-tick waits**. Immediate valid payload consumes zero; matching RST
followed by valid payload consumes one and returns the payload. The current
parser rejects RST into the ordinary not-payload path before its sequence
comparison. Transport then continues fallback/polling. No product byte was
changed in this experiment; NIC arrival and BIOS ticks are explicit host
leaves, not calibrated target timing.

The selected next candidate is prompt retirement of a **validated** reset.
The nominal 512-tick timeout is about **28.122 seconds**; removing it is a
conditional opportunity, not a measured live saving or a claim that the full
32.556-second interval is recoverable. The shared resident tail has eight
padding bytes and fixed callback addresses. K's separate 32 free bytes are
not shared resident space. Target zero new retained RAM, phase loads or
sectors, while retaining normal response waits and all TLS proofs.

The larger proof/loading intervals remain open. Emitted KeyGen/FO/auth occupy
3,187/2,915/6,592 bytes in seven/six/thirteen sectors. The existing current-image
fresh/final H2-liveness fixtures report 56/40 reads, but these synthetic counts
cannot be assigned to a live subinterval. Wire gaps cannot rank the individual
arithmetic, disk and state-copy costs without isolated target measurements.

`OPT-040/REPORT.md`, `post-idle-attribution.json`, `reset-wait.json` and
`next-spike.json` record the timeline, exact source/phase bindings, mechanism,
tradeoffs and remaining measurements. A sandboxed serializer process exited
132 before producing a result; its empty log and exit remain recorded. The
identical offline script passed outside the execution sandbox, without any
weakened assertion. Older copied quick reports with another runtime hash are
not counted as current acceptance. Final preservation verification binds the
unchanged checkout inputs, prior evidence and shipping artifacts.

No provider request, 86Box VM, product change, commit or push was performed.
Carry this measurement into the next justified product implementation; do not
make a documentation-only commit. Historical native repeats remain
unattributed. Overall rocks turned remains **52% (rough 42–62%)**: this refresh
and narrow reset finding do not close the wider proof or transport avenues.

### OPT-041 — End a failed receive promptly on a validated TCP reset

- Status: **integrated and fully validated; commit and push approved**.
  The corrected candidate passes canonical build/inspection/BASIC, every
  required offline gate, all nine live cases, full idle/reconnect/native
  acceptance and three reviewed failure-menu cases. Earlier failed/partial
  attempts remain preserved outside acceptance. Publication approval and
  evidence are recorded under `OPT-041/publication/`.
- Wishes: 2 and 10; preserve 3 and 6 costs and all TLS/NIC contracts.
- Falsifiable question: can a reset matching the active endpoint and exact
  expected sequence terminate the failed receive promptly, with unchanged
  fixed callbacks, normal payload waits, RAM/read budgets and bounded replay?
- Baseline: OPT-039 runtime
  `679587f303b93786e1537fd867bf7781f91ca4439c3a2adca6364b90e8415f70`;
  OPT-040's synthetic matching RST consumes 512 BIOS waits, and the seven
  16 KiB captures have a median 32.556-second RST-to-preparation interval.
- Allowed surface: initial private `OPT-041/` prototype/evidence; then the
  shared resident transport/parser and only necessary private TLS/fallback
  callers if fixed ABI/code-space feasibility is proved. Relevant focused
  regression, existing verification harness and product documentation belong
  to the same coherent implementation. No trust/crypto/driver expansion.
- Required evidence: exact emitted diff and fixed callbacks; malformed,
  wrong-endpoint/wrong-sequence, reset/data/fallback and delayed-payload cases;
  stack/retirement/one-human-replay and no-tool-replay checks; RAM, sector and
  phase-read accounting. Normal server silence must retain its existing wait.
- Measurement: image-bound baseline/candidate receiver/scheduler tick counts,
  then original-speed read-only 16 KiB NE2K reset-ingress/post-idle timing.
  Run current offline gates before live claims. Shared transport changes need
  all affected seven NICs and three floors, reuse/reconnect/native tools and
  failure-menu acceptance; retain the three-VM limit and close every owner.
- Exit: a validated integrated improvement or a bounded negative result.
  If safe reset propagation does not fit the resident/ABI constraints, reject
  that construction and measure the remaining KeyGen/FO/auth/loading buckets
  in isolation. No documentation-only commit and no commit/push without the
  maintainer's explicit instruction. Overall rocks turned **52% (42–62%)**.

#### OPT-041 progress — superseded integration, acceptance incomplete

The first fully checked offline candidate was
`368572f1c819c56a0b305185219b26e0d9582e021e9a585367df2b38942f0e04`.
The shared parser matches both IP addresses and ports, the exact expected
sequence, header/capture bounds, fragment flags and both checksums before
clearing the existing local-port selector. Received bytes remain unchanged,
including after repeated malformed packets. Ordinary payload behavior and
the 512-tick silence limit are preserved. The response owner skips FIN after
that selector is closed and still retires the TLS capability and keys through
the existing bounded-retry path. No new retained RAM or public callback is used.

An initial private construction reused checksum writers on the discarded RX
buffer. Review rejected that mutation; pure checksum readers now share the
same arithmetic with TX wrappers. Protocol-term initialization, the nonempty
TCP checksum loop and a dead-register exchange fund the wrappers within the
fixed resident budget. The separate FIN guard uses seven existing padding
bytes: the response owner is 462/512 bytes. K remains 4,064/4,096 bytes, the
runtime remains 293 sectors, FAT use remains 308/309, and all eight NIC driver
files and non-runtime floppy bytes are unchanged.

The compared offline fixtures pass 35 reset/parser cases, 210 repeated invalid
parses, 231 payload/frame comparisons, 164 additional endpoint/checksum cases,
and five executions of the unchanged 3c501 fallback. Six baseline/candidate
scheduler cases prove one human replay, exhaustion and no replay after a local
tool write; phase reads and maximum stack usage match. The permanent final-image
reset and retirement gates pass alongside all 21 HTTP/2 gates, 19 standalone
guards, arithmetic checks and 50 tool-load failures. All eight reassembled
286 serialized timing payloads remain byte-identical to their measured evidence.

The no-network native fixture enters through ROM BASIC with exactly 16 KiB
at 4.77 MHz, using the product's actual receive loop and BIOS timer with
synthetic NIC arrivals. Three baseline reset samples each take 512 ticks;
three final-candidate samples each take one. Both silence controls take 512.
The measured component saving is 511 BIOS ticks, nominally **28.066880 seconds**.
This is not yet a live post-idle or whole-turn claim. All timing VMs are closed;
the superseded candidate's measurements and the prelaunch drive-selection
assertion failure remain separate and preserved.

`OPT-041/integration/candidate-binding.json` binds the final image, offline
results, component timing, 613 source/configuration hashes and fixed capacity.
The original shipping tree and the first intermediate build are independently
preserved. Fresh credential-free checks of both resolved IPv4 provider edges
match the current immutable trust fixture. The three-floor/seven-NIC live queue
is under `integration/attempt-01/`; its captures, return-screen reviews, idle
windows and reconnect accounting remain required before a product checkpoint.
No commit or push is authorized. Overall rocks turned stays **52% (42–62%)**.

#### OPT-041 correction — guard all sends after a fallback reset

The additional `fallback-ack-reproduction.json` executes the actual TLS cursor
and ACK sender, which the earlier scheduler fixture had treated as a leaf.
A reset consumed by the pre-receive fallback cleared the local port, then the
cursor sent a 60-byte ACK from port zero before the receive guard could run.
This contained no credential data, but it is not acceptable closed-connection
behavior. `integration/attempt-01/revision-stop-action.json` records the
coordinator interruption; its three VMs, captures and sleep guard all closed.
Those partial live cases are not acceptance evidence.

The corrected candidate is
`acdc8ee66b99ed2a28279733557b719e921c1d84983fbeb8f0d7144e13367f9a`.
Control and payload sends share a guarded resident frame sender. Every send
rejects the closed selector before building or transmitting a frame. Sharing
that sender and its successful-status return funds the guard while preserving
every fixed callback. The separate response-owner FIN guard is removed; all
bytes after the shared resident prefix now match the accepted baseline,
including the original 455-byte response owner and unchanged K.

The original private parser/checksum/fallback and scheduler comparisons pass
again. The permanent gate adds 21 ACK/FIN/RST/data, closed-port, driver-failure
and declared TCP-limit cases, plus two real TLS cursor-to-ACK cases, including
the unchanged 3c501 driver fallback. The general TCP limit remains 1,460 bytes;
the initial test fixture incorrectly used the application's 458-byte bound
and was corrected without changing the product limit. Failed fixture logs
remain preserved.

`shipping-before-transmit/` preserves every generated file from the superseded
candidate, and `integration/` remains intact. New canonical and acceptance
work is under `integration-final/`; the new isolated timing measurement is
under `receiver-timing-final/`. Do not reuse the stopped queue or earlier
candidate binding as final acceptance. Overall rocks turned remains **52%**.

The corrected canonical attempt passes all 21 HTTP/2 gates, including the
50 native phase-load failures, before the TLS sender memory guard rejects
the shared sender's successful connected-status store at `0x061a`. The existing
fixture treated that handoff byte as unwritable. Its correction permits only
one exact connected-status byte store after a successful NIC transmission,
initializes the real connection invariant, and requires the complete handoff
contents to remain unchanged. All 45 normal, closed-selector and driver-failure
size cases pass; failed and oversized sends must make no status publication.
The product image remains byte-identical to the candidate above.

`send-bounds-correction/` preserves the failed build, original checker and
156 generated evidence files. The canonical retry is
`integration-final/build-attempts/02/`; the fresh live queue remains gated on
its successful completion and remaining offline results. No final live case
has yet been accepted. Overall rocks turned remains **52%**.

#### OPT-041 pause — build and queued continuations stopped

The maintainer requested a pause before disconnecting. Canonical attempt 02
was interrupted during the HTTP/2 tool-prompt gate; its interruption is not a
completed gate or a newly diagnosed product failure. The build, verifier and
automatic live continuation are all stopped. Zero VMs remain open, and the
final live matrix has not launched. `pause-final-01/cleanup.json` records exact
process ownership and shutdown; its checkpoint preserves the partial outputs
and restart instructions. The selected product bytes are unchanged. Resume
with the canonical build and remaining offline gates before launching live
verification. No commit or push was performed. Overall rocks turned **52%**.

The maintainer subsequently resumed work. `resume-final-01/preflight.json`
confirms unchanged paused source and evidence, unchanged unrelated inputs,
and no running campaign processes or VMs. Canonical attempt 03 and new logged
offline/live continuations resume the same candidate; neither earlier partial
build nor the superseded live attempt counts as final acceptance.

Canonical attempt 03 passes build, inspection and BASIC generation with the
exact selected image. All 21 HTTP/2 gates and the strengthened 45-case sender
guard pass. The composition audit retains the original 455-byte response owner,
all nonresident bytes, fixed callbacks and existing capacity. All eight
reassembled serialized timing payloads remain byte-identical. The remaining
standalone offline guards and the fresh live/failure-menu matrix still gate
final product acceptance.

All remaining offline rows subsequently pass, including reset retirement,
19 standalone guards, both arithmetic gates and the final TCP reset matrix.
`integration-final/candidate-binding.json` binds the image, 613 source inputs,
controlled reset timing and unchanged capacity. Fresh credential-free checks
of both provider edges pass. The three floor cases have started under
`integration-final/attempt-01/`, with six further NIC cases queued and a global
limit of three VMs. Live results, visual review and final audits remain pending.

All remaining offline gates pass, and the final candidate is bound to the
canonical image. The fresh matrix has started. Its 286 case completes all five
turns, including exactly one native write/execute/read with AX 42 and code bytes
B8 2A 00 CB, and passes the explicit four-flow gate. The broad record-cap
collector also saw an unfinished handshake belonging to the concurrent 32 KiB
VM. Its original failure is retained; exact socket ownership isolates all four
286 connections, whose 510 protected records pass the unchanged bound. The
queued NIC continuation uses that same ownership check, with no product or
live-runner change. The two 8088 floors and six additional NICs remain under
verification; full acceptance and product documentation remain pending. Overall
rocks turned remains **52%**; no commit or push.

The 32 KiB case also passes all five turns and its complete owned-connection
checks. Its native answer uses words: AX forty-two and decimal bytes 184, 42,
0, 203, equivalent to `B8 2A 00 CB`. The timed visual review proves exactly one
write/execute/read and returned input; the unchanged literal-42 detector miss
and numeric-format failure remain recorded. Only that completed observer was
interrupted, and its VM closed. `manual-word-review-01/result.json` binds the
review and gates. Two of nine live cases are accepted; the continuation queue
has started the NE1000 case within the three-VM limit. Overall rocks turned
remains **52%**; no commit or push.

#### OPT-041 accepted integration — final checkpoint

The shared resident transport now retires a fully validated TCP reset promptly
and rejects all control/data sends on the closed connection. Both endpoints,
the exact expected sequence, complete packet bounds, nonfragmented IPv4 flags
and both checksums must match. Received bytes remain unchanged. The actual
TLS cursor after the unchanged 3c501 fallback is covered. Existing key
retirement, one human retry and no replay after native effects are preserved.

Three original-speed 16 KiB ROM BASIC samples improve from **512 to one BIOS
wait**, saving **511 ticks / 28.066880 seconds** in the failed-receive component.
The normal silence control remains 512 ticks. All bytes after the shared
resident prefix are baseline-identical, including the 455-byte response owner,
K at **4,064/4,096 bytes**, fixed phase slots and all eight NIC files. No new
retained RAM, phase reads or sectors are used: core 293 sectors, FAT 308/309.
The canonical runtime SHA-256 is `acdc8ee66b99ed2a28279733557b719e921c1d84983fbeb8f0d7144e13367f9a`.

Canonical build/inspection/BASIC, **21 HTTP/2 gates**, **19 standalone guards**,
50 tool-load failure cases, the expanded 45-case sender guard, 6,234 multiply
executions and 431 ChaCha block vectors pass. Reset checks cover 35 parser
cases, 210 repeated invalid parses, 164 endpoint/checksum cases, five actual
3c501 fallbacks, 21 transmit cases, two actual TLS cursor/ACK cases and three
retirement paths. All eight serialized 286 timing payloads remain identical.
Earlier complete-response timing identities remain historical evidence because
this change modifies their resident transport code.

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

`OPT-041/integration-final/final-audit.json` binds the final image/source,
offline/live evidence, visual reviews, idle/queue audits, documents and
preservation. The same checkout, unrelated changes, optional local config,
**97,638 earlier campaign files**, **8,852 original build files**, both
intermediate build snapshots and both 156-file interrupted build snapshots
remain intact. The superseded partial live cases retain their separate
363-file manifest and do not count as acceptance. The broad record-cap
failure caused by another VM's unfinished handshake remains preserved beside
the complete exact-owner record checks. Both queues and their overlap are
accounted for; all owned VMs, monitors and sleep guards are closed.

Functional emulator acceptance gives no physical entropy credit or broader
provider-edge guarantee. Historical native repeats remain unattributed.
The maintainer approved committing and pushing this checkpoint after reviewing
its validation. The final audit retains pre-commit HEAD `0e19569` and the
validated documentation snapshot; `OPT-041/publication/` binds that snapshot,
this approval/status update and the resulting commit and push. Overall rocks
turned at acceptance was **52% (rough 42–62%)**. OPT-042's completed
measurement and its proposed OPT-043 follow-up are recorded below.

### OPT-042 — Isolate the remaining reconnect preparation and proof costs

- Status: **measurement complete**. Current-image attribution and isolated
  target timing select OPT-043 below; no product change was made.
- Wishes: 2, 3, 6 and 10; preserve all TLS, RAM, media and NIC contracts.
- Question: which local cryptographic, phase-loading or restoration component
  dominates the remaining 8088 post-idle return path, and which bounded product
  change offers the largest measured gain within the current code/RAM budget?
- Baseline: OPT-041's accepted runtime
  `acdc8ee66b99ed2a28279733557b719e921c1d84983fbeb8f0d7144e13367f9a`,
  its nine accepted captures, 27 prompted turns and reviewed return screens.
  The seven 16 KiB captures show 283.177–287.657 seconds from post-idle
  submission to first request (median 287.176). These are observed host
  intervals, not isolated CPU timings or a whole-turn performance promise.
- First pass: bind OPT-040's remaining cost map to the current emitted image
  and captures, then specify the smallest original-speed target fixtures that
  separate KeyGen, full FO, certificate/CV authentication, phase loading and
  final publication/restoration. Reuse earlier measurements only when the
  complete measured payload and entry conditions match; unchanged helper
  bytes alone do not prove complete-response timing identity.
- Allowed measurement surface: this ledger and new private `OPT-042/`
  evidence. Keep shipping source/artifacts, trust, config and prior evidence
  read-only. Begin with saved evidence and no new provider calls or VMs. Any
  later target timing needs a bounded image-bound plan, original-speed RAM
  floors, at most three VMs and cleanup of every owner.
- Exit: a ranked time/code/RAM/read tradeoff and one concrete implementation
  candidate, or a specific missing measurement. Do not rank proof primitives
  by subtracting unrelated wire intervals or shorten normal response waits.
  Carry useful measurements into the next validated product change; no
  documentation-only commit. Historical native repeats remain unattributed.
  Entry coverage was **52% (rough 42–62%)**; the completed result below advances
  the newly examined table-cost and space-feasibility question.

#### OPT-042 result — bound auth-table work and its code-space tradeoff

The exact current RAM-only composition passes with 19,597,357 fresh and
9,657,108 resumed instruction hooks. Fresh auth accounts for 9,940,104; KeyGen
and full FO account for about 4.67 M and 4.60 M in both paths. These are counts,
not elapsed-time shares. All executed CPU accesses remain below 16 KiB. The
fixture executes 53 fresh / 39 resumed sectors and requests 56 / 42 including
the final three-sector owner, whose execution lies outside the fixture. Loads
are host copies; initial/deferred phase work, final restoration, post-proof
liveness and real BIOS/NIC/IRQ/disk duration remain outside that measurement.

KeyGen and FO retain their earlier original-speed 16 KiB timings only after
reassembling and comparing the **entire measured payload**, not just the worker:
332 ticks / 18.235233 s and 334 ticks / 18.345084 s respectively. The accepted
current nine captures and 27 turns are rebound to their unchanged wire, event,
gate, connection-accounting and emitted-phase hashes. The seven 16 KiB
post-idle submission-to-first-request intervals remain 283.177–287.657 s,
median 287.175523 s. Wire gaps include provider, disk, transport, emulation and
host scheduling; no residual CPU cost is assigned by subtracting isolated
timings. Record-shape markers do not identify the credential-unlock boundary.

One private, network-disabled, host-read-only 4.77 MHz 8088 / exactly 16 KiB
ROM BASIC VM runs three interleaved full compact-auth, generator-table and
pinned-leaf-table samples. Every triple is **965 / 50 / 50 BIOS ticks**, or
**53.003012 / 2.746270 / 2.746270 seconds**. Verification status, unchanged input,
retained-state guards and stack return pass. Both public tables match an
independent affine-arithmetic oracle byte for byte. Serial output and BASIC /
completed screenshots are reviewed. The VM and sleep guard close; maximum
overlap is one. No credential, provider request or physical entropy claim is
involved. The sandbox profiler termination and initial wrapper assembly failure
remain separate from successful evidence.

The first final-audit attempt is retained as well: 86Box omitted explicit
network-none and B-drive write-protect fields when saving its config. Launch
settings, unchanged CPU/RAM/dynarec fields, unchanged 0444 image and refused
host write-open are bound separately. The guest write-protect bit was requested
but not independently probed; this timing fixture does not supply a new guest
media-protection acceptance result.

The two table constructions account for 100 ticks / 5.492540 s, about 10.36% of
the measured auth worker. This is not yet a saving: replacement copy/setup and
complete-worker before/after timing are required. The compact auth worker is
also not the entire certificate/trust or reconnect path.

A conservative CFG from all three callable auth exports, following both
conditional branches and rejecting unresolved indirect control flow, finds
**415 bytes of complete unreachable named routines**. The current image is
6,592 B in a 6,656 B slot. Removing those auth-only routines and replacing the
128-byte table builder plus 35-byte saver makes room for 512 bytes of immutable
tables, leaving **130 bytes** for copy/setup and possible alignment/branch
growth. Point-conversion/setup savings and further dead code are not credited.
This is a source-range budget, not an assembled candidate. Generic ECDHE and
other P-256 users must retain their current routines.

Ranked next work: (1) immutable auth tables with the existing public-table RAM
and phase schedule; (2) specialized squaring, observed in 1,819 of 3,356 field
calls but with no measured net gain and a larger arithmetic proof burden;
(3) further KeyGen/FO work within the existing fixed-work and slot contracts;
(4) a matched target fixture for disk/loading/restoration before changing that
schedule. Multiply counts and wire gaps are not speedup evidence.

`OPT-042/REPORT.md`, `result.json`, `next-spike.json` and `final-audit.json`
bind the result to the published OPT-041 runtime. All **126,927 earlier campaign
files**, **8,853 shipping artifacts**, **713 protected checkout files** other
than this allowed ledger update, and **nine symlinks** remain unchanged. The
index and HEAD are unchanged; all VMs are closed. Overall rocks turned is
**54% (rough 44–64%)**. No product implementation, commit or push occurred.

### OPT-043 — Replace auth public-table construction within the existing slot

- Status: **implemented and fully verified; commit and push authorized**.
  OPT-042 is carried into this coherent product change. The validated snapshot
  and subsequent publication record remain separate evidence.
- Wishes: 3, 5 and 10; preserve all TLS, RAM, media and NIC contracts.
- Question: can immutable width-4 G and exact pinned-leaf Q tables remove most
  of the measured 100-tick construction cost within the current 13-sector auth
  slot, with no new retained RAM, reads or trust assumptions?
- Candidate: auth-only guards for the proven unused routines, independently
  verified immutable tables bound to the existing point/SPKI assets, and copies
  into the existing public-table scratch. Keep verification arithmetic, strict
  DER, rejection, status-last publication, capsule and zeroization unchanged.
  Preserve generic P-256 and the conforming 286 path.
- Gate before integration: exact assembled size/fixed callbacks; independent
  table oracle and valid/tampered signature, DER and pin-binding cases; full
  scratch/input/capsule bounds and scrub checks; matched original-speed 16 KiB
  complete-worker timing with both baseline and candidate emitted payloads.
- Product acceptance: canonical build/inspect/BASIC and all current TLS 1.3
  offline gates, exact composed RAM-only path, retained serialized 286 payload
  identity or renewed timing where needed, then the three-floor/seven-NIC live
  first-response/reuse/reconnect and native-tool matrix plus relevant read-only
  failure paths. At most three VMs globally; close every owner. No product win
  or whole-turn claim before that evidence; no commit/push without maintainer
  authorization.

#### OPT-043 result — immutable tables within the existing product slot

The 8088 authentication worker now copies immutable width-4 G and exact
pinned-leaf Q tables into its existing scratch instead of constructing them.
Independent affine generation and word-based Jacobian checking bind every
point to the unchanged public pin/SPKI assets. Auth-only guards omit unused
routines while generic P-256 and every other product phase remain identical.

Matched original-speed 16 KiB ROM BASIC samples improve from **965 to 864 BIOS
ticks** in all three repeats: **101 ticks / 5.547466 seconds / 10.466%** in the
complete authentication worker, including replacement copy/setup. Both exact
payloads use identical wrappers, confirm guest write-protect error 03 and
host read-only media, preserve guards and return correctly. This is an isolated
worker gain, not a complete trust/reconnect or whole-turn claim.

The compact worker is **6,512 B**, 80 B smaller, within the same 13-sector
slot. All other runtime bytes, boot/BASIC helpers, eight driver files and
non-runtime floppy bytes are identical. Scratch remains `0x0700..0x0fb6`;
no retained RAM, phase reads or sectors are added. K stays **4,064/4,096 B**,
the response owner 455 B, core 293 sectors and FAT 308/309. The runtime SHA-256
is `f2cc5c6737dc3912178a3067cf4647deb5a302b0e4666523d89172779a07af93`.

Canonical build/inspection/BASIC, **21 HTTP/2 gates**, **19 standalone guards**,
50 tool-load failure cases, the existing sender/reset matrices, 6,234 multiply
executions and 431 ChaCha block vectors pass. Historical, synthetic and compact
live auth variants pass independent table, strict DER, signature, guard and
clearing checks. Eighteen static table/pin corruptions and two representative
damaged-table execution cases reject cleanly. All eight serialized 286 timing
payloads retain exact identity. Current credential-free provider checks match
the unchanged leaf on both resolved IPv4 endpoints.

Nine original-speed live cases complete **27 prompted turns** across the
three CPU/RAM floors and all seven ISA NIC profiles. All **36 TLS windows**
pass; the maximum is **11.225195 seconds**. Every owned connection,
reuse, full 600-second quiet interval and bounded reconnect is accounted for.
Each floor completes exactly one native write/execute/read with AX 42 and
`B8 2A 00 CB`. Three read-only no-card/no-driver Retry/Restart cases pass,
with all 15 screens reviewed. All VMs close; overlap never exceeds three.

The native answer in ne2k8-32k uses decimal words for the correct
values. Timed manual review proves functional completion while preserving
the literal-number detector miss and numeric-format noncompliance.

`OPT-043/integration/final-audit.json` binds the final source/image, offline
and live checks, target timing, visual reviews, idle/queue audits, documents
and preservation. OPT-042's measurement is carried into this product change.
The same checkout, optional local config, unrelated changes, earlier campaign
evidence and the original shipping snapshot are preserved. The final audit
retains the pre-commit HEAD and validated documentation snapshot. The maintainer
subsequently authorized committing and pushing this checkpoint;
`OPT-043/publication/` binds that snapshot, the approval/status updates and the
resulting commit and push.

Functional emulator acceptance gives no physical entropy credit or broader
provider-edge guarantee. Historical native repeats remain unattributed.
Overall rocks turned remains **54% (rough 44–64%)**: implementation does not
count the already measured table-cost question a second time.


### OPT-044 — Measure the authentication squaring tradeoff

- Status: **implemented and fully verified; publication approved**.
  The maintainer approved committing and pushing this checkpoint.
- Wishes: 3, 5 and 10; retain every TLS, RAM, media and NIC contract.
- Question: can an auth-only same-operand square specialization reduce the
  complete 864-tick authentication worker within its current 6,656-byte slot
  and existing scratch, including dispatch and copy overhead?
- Baseline: committed OPT-043 (`014bad7`), 6,512-byte worker with 144 bytes
  spare; three matched original-speed 16 KiB samples of 864 BIOS ticks.
- Allowed surface: private experiments under `OPT-044/`, the auth-only path
  in `core/p256.inc`, auth composition/checkers and their existing immutable
  assets when justified by the measured size budget. Preserve generic P-256,
  the 286 route, exact pins, fixed callbacks and scratch/stack bounds.
- Required evidence: refreshed emitted-code attribution; independent integer
  carry/boundary/alias checks; field and complete-verifier equivalence and
  hostile-input/rejection/clearing gates; exact assembled size; matched
  original-speed complete-worker timing with actual read-only media.
- Exit: accept only a correct net worker improvement inside the existing slot
  and RAM/read contracts, then integrate and run canonical/offline and affected
  three-floor/seven-NIC live acceptance. Preserve any negative result. No
  documentation-only commit. At most three VMs globally; close every owner.
- Entry preservation: `OPT-044/before.json` binds 716 protected checkout files,
  137,820 earlier campaign files and 8,853 current shipping files. The shipping
  tree remains untouched during private experiments; snapshot it before any
  canonical rebuild. Overall rocks turned starts at **54% (rough 44–64%)**.


#### OPT-044 result — square specialization in the existing auth slot

The refreshed committed worker executes 3,236 field operations, including
1,771 same-pointer squares. Independent integer checks and complete verifier
accept/reject/clear checks precede matched original-speed 16 KiB ROM BASIC
timing. Every variant has three samples, identical wrappers and native BIOS
write-protect error 03; all timing VMs are closed.

| Variant | Worker bytes | BIOS ticks, each of three samples | Disposition |
| --- | ---: | ---: | --- |
| Committed baseline | 6,512 | 864 | Control |
| Reuse identical Karatsuba half difference | 6,532 | 852 | Correct smaller alternative |
| Original symmetric half-square alone | 6,634 | 869 | Rejected: slower |
| Original loop plus difference reuse | 6,654 | 860 | Superseded: poor loop overhead |
| Refined cursor plus difference reuse | 6,640 | 844 | Superseded: standalone ABI exceeded cap |
| Refined cursor, difference reuse, remove unused G copies | 6,576 | 844 | Integrated and fully verified |

The final auth-only kernel uses 36 distinct 16-bit products for an 8-word
square, doubles cross terms through the existing 48-bit carry chain and shares
the established result-copy path. Column control uses the output cursor.
The cursors reuse existing reduction scratch only before reduction; every one
of 3,236 traced reducer calls initializes all 36 bytes before its first read.
The complete verifier executes 472,548 word MULs, 148,764 fewer than baseline,
with an identical field-operand corpus. Instruction counts are attribution;
the matched native timing supplies the speed claim.

The exact final worker repeats **844 / 844 / 844 ticks** against the committed
baseline's **864 / 864 / 864**: **20 ticks / 1.098508 seconds / 2.315%**.
It uses **6,576 bytes**, 64 more than baseline and 80 spare in the fixed
6,656-byte slot. Historical/synthetic workers are 6,616 bytes. Generic P-256,
generator/table/pin sources, all other runtime bytes, boot/BASIC helpers,
eight drivers and non-runtime floppy bytes remain unchanged. No retained RAM,
phase reads, sectors or ABI changes are added. K stays 4,064/4,096 bytes,
the response owner 455 bytes, core 293 sectors and FAT 308/309.
The runtime SHA-256 is `deae8a6d45b58ff0af3772fcd5b154bb92248728960248a4c13b26f4f359c7c4`; the auth worker is
`6e2e6d5cd51bb9ee0826599d799c404991519365d894af3a893c469cb0336475`.

The first 6,640-byte compact candidate passed the canonical build and 21 H2
gates, but its 6,680-byte historical/synthetic interface exceeded the unchanged
13-sector cap. That failure remains in `integration-initial-6640/` with the
initial selection, preflight and timing records. Removing 64 unused G-coordinate
bytes repaired every interface; the checker reads the existing table directly.
The intermediate alias-label parser failure remains under
`revision-02/alias-attempt/`. No limit or verification rule was weakened.
The first candidate's 8,853 shipping files are independently preserved too.

A reported laptop lid closure overlapped the third final-worker timing sample.
Its 844 guest ticks agreed with the other samples, but a separate clean repeat
also returns 844/844/844 ticks with no sleep/wake overlap or host observation
gap. Both runs remain preserved; `clean-timing-recheck.json` binds the repeat.
The live matrix started after the recorded host interruption.

Canonical build/inspection/BASIC, **21 HTTP/2 gates**, **19 standalone
guards**, 50 tool-load failure cases, the existing sender/reset matrices,
6,234 multiply executions and 431 ChaCha block vectors pass. The independent
auth arithmetic gate covers 5,442 carry/boundary/pointer/alias cases; a separate
final private corpus covers 22,153 half-product/full-product/field cases.
Historical, synthetic and compact auth variants pass signature, strict DER,
guard and complete clearing checks. Eighteen static table/pin faults and two
emitted damaged-table cases reject. All eight serialized 286 timing payloads
retain exact identity. Both resolved provider IPv4 edges match the unchanged
leaf in credential-free TLS checks.

Nine original-speed live cases complete **27 prompted turns** across the three
CPU/RAM floors and all seven ISA NIC profiles. All **36 TLS windows** pass;
the maximum is **11.289984 seconds**. Every owned connection, reuse,
full 600-second quiet interval and bounded reconnect is accounted for. Each
floor completes exactly one native write/execute/read with AX 42 and
`B8 2A 00 CB`. Three read-only no-card/no-driver Retry/Restart cases pass,
with all 15 screens reviewed. All VMs close within the three-VM limit.

The native answer in ne2k8-32k spells out the correct AX and
byte values. Timed manual review proves functional completion while preserving
the literal-number detector miss and numeric-format noncompliance.

`OPT-044/integration/final-audit.json` binds the final source/image, offline
and live checks, target timing, visual reviews, idle/queue audits, documents
and preservation. `selection.json`, `auth-timing/selected-comparison.json`,
`selected-permanent-gate.json`, `selected-static-table-gate.json`,
`selected-call-profile.json`, `table-faults.json` and `revision-02/` bind the
final optimization proofs. Earlier comparison files describe superseded
prototypes, not the final product.

The same checkout, unrelated changes, optional local config, 137,820 earlier
campaign files and 8,853 original shipping files are preserved. The maintainer
approved committing and pushing this checkpoint after reviewing its validation.
The final audit retains pre-publication HEAD `014bad7` and the validated
documentation snapshot; `OPT-044/publication/` binds that snapshot, the approval
and status update, and the resulting commit and remote ref. Functional emulator
acceptance gives no physical entropy credit or broader provider-edge guarantee.
Historical native repeats remain unattributed. Overall rocks turned remains
**55% (rough 45–65%)**.

### OPT-045 — Attribute remaining KeyGen and full FO work

- Status: measurement complete; candidate subsequently implemented and accepted in OPT-046.
  The maintainer authorized the measurement after OPT-044 was published.
- Entry: the published OPT-044 product, in the same checkout. The entry
  snapshot binds 716 protected checkout inputs, 157,636 earlier evidence
  files and 8,853 shipping artifacts. No VMs were open.
- Hypothesis: the remaining Keccak cost can be reduced within the existing
  KeyGen/FO slots. Start with current emitted-code attribution and retained
  complete-payload timing equivalence. The theta-D loop contains cancelling
  XORs and repeated public word-index work; evaluate it before spending code
  space on another rotation specialization.
- Allowed surface: private sources, binaries, oracle checks and bounded
  original-speed offline timing under `build/optimization-campaign/OPT-045/`,
  plus this ledger. Product implementation requires a concrete measured
  selection. No commit or push is authorized.
- Contracts: unchanged fresh KeyGen, full FO re-encryption/comparison/implicit
  rejection, fixed/public work and addressing, RAM/sectors, status-last trust,
  lifetime guards and zeroization. No credentials or provider requests are
  needed. Native timing uses an isolated network-disabled, read-only 8088 /
  16 KiB ROM BASIC VM; global maximum three VMs, each closed when finished.
- Evidence: `PLAN.md`, `before.json`, `CURRENT.md` and the private exact-pack
  profile. Instruction counts are attribution only, not elapsed-time claims.
  Overall rocks turned starts at **55% (rough 45–65%)**.

#### OPT-045 result — fixed four-word theta-D mixing

The current product pack reassembles exactly, with the reserved 286 adapter
slot excluded from that comparison. Complete retained worker timing payloads
are byte-identical to their prior evidence. Current fresh/resumed compositions
both pass; KeyGen executes 45 Keccak permutations and FO executes 43. Their
theta-D inner loops account for 302,400 / 288,960 instruction hooks, about
6.47% / 6.28% of the respective workers. These are counts, not calibrated
cycles. Rotations remain the largest Keccak cost; theta-application, chi and
further rotation choices remain open.

The private replacement directly mixes four public word positions. It removes
cancelling XORs, repeated pointer saves and word-offset reconstruction while
preserving all old register outputs. The following INC/CMP overwrite changed
flags before any consumer. Only runtime-root KeyGen selects the shared-core
change; generic KeyGen remains byte-identical.

| Complete worker | Matched baseline ticks | Candidate ticks | Saving | Code cost | Remaining slot bytes |
| --- | --- | --- | --- | --- | --- |
| KeyGen | 332 / 332 / 332 | 321 / 321 / 321 | 11 ticks / 0.604179 s / 3.313% | +6 B, 3,187 -> 3,193 | 391 |
| Full FO | 334 / 334 / 334 | 323 / 323 / 323 | 11 ticks / 0.604179 s / 3.293% | +4 B, 2,915 -> 2,919 | 153 |

The timed FO invalid-ciphertext/implicit-rejection sample also passes at
334 -> 323 ticks. Each pair uses the exact workers, identical wrapper prefix
and fixture tail, original 4,772,728 Hz 8088 / exactly 16 KiB ROM BASIC entry,
the same enabled timer IRQ/minimal INT 1Ch handler, and no networking or
credentials. All full-output checks, native BIOS write-protect error 03,
unchanged 0444 media, screenshot reviews and closure checks pass. No host
observation gap or overlapping sleep/wake event was found. Four VMs ran
sequentially; at most one was open, and all are closed. These are isolated
worker savings, not whole-proof or dialogue latency measurements.

Both KeyGen epochs pass independent key/nonce, invalid-epoch and lifetime
checks. FO retains all original vector/output pins and passes independent
valid/rejection, relocation and public-stream failure checks; only the private
source/object input pins are refreshed and explicitly recorded. Both complete
compositions pass. Sixty-four direct Keccak permutations match an independent
oracle with fixed instruction/address traces across varied inputs and strict
scratch/16 KiB guards. The exact candidate conditioner/KeyGen pair passes
three derivations, four rejections and abort/clearing. Only KeyGen, FO and the
conditioner's linked symbol references differ in the private pack; all phase
keys, sectors, destinations and RAM bounds remain fixed. Emulator evidence
gives no physical entropy credit or new product/live-provider acceptance.

`OPT-045/REPORT.md`, `binding.json`, the two `*-profile.json` files,
`retained-timing/equivalence.json`, `candidate/result.json`,
`candidate/conditioner.json`, `timing/comparison.json`, `visual-reviews.json`
and `selection.json` bind the result. `selected-code.patch` is the reviewable
two-file candidate. `final-audit.json` binds preservation of the unchanged
product, shipping artifacts, unrelated changes, optional local config and
all prior evidence; the index and HEAD remain unchanged.

The selected next step was OPT-046 product integration and full validation,
recorded below. No product source change, commit or push was made during this
measurement. Overall rocks turned reached **56% (rough 46–66%)**, counting the
newly resolved theta-D question without treating broader Keccak work as complete.


### OPT-046 — Integrate fixed-word Keccak theta-D mixing

- Status: product integration and full functional acceptance complete,
  authorized by the maintainer after reviewing OPT-045. Same checkout; no
  commit or push.
- Entry: published OPT-044 plus the completed, uncommitted OPT-045 ledger.
  The snapshot binds 716 protected inputs, 157,971 earlier campaign files and
  8,853 shipping files. An independent shipping-tree copy is verified before
  the canonical rebuild. All VMs were closed at entry.
- Allowed source surface: the measured runtime-root KeyGen and FO mix,
  explicit FO source/object pins, the existing independent Keccak oracle's
  regression helper and the exact product-pack gate that invokes it. Product
  documentation follows only after live acceptance.
- Initial checks: integrated KeyGen/FO/conditioner bytes match the timed
  candidate; generic KeyGen is unchanged. Both KeyGen epochs and K14/K15 FO
  component gates pass. The permanent exact-worker gate covers 64 independent
  permutations with fixed instruction/address traces and conventional-RAM
  guards; four private arithmetic/write-contract faults are rejected.
- Canonical build, inspection, BASIC, all 21 HTTP/2 gates, 19 standalone
  guards and the application/reset regressions pass. Complete KeyGen/FO
  timing payloads exactly match the measured candidate, and all eight
  serialized 286 payloads remain unchanged. Core, RAM, FAT and driver
  composition checks pass; the fresh candidate is bound in
  `integration/candidate-binding.json`.
- At the local checkpoint, remaining acceptance was the full
  three-floor/seven-NIC live matrix, native
  tools, reuse/reconnect, relevant recovery/visual checks and final
  preservation. The maintainer subsequently explicitly approved the prepared
  payload and `api.openai.com` destination after the earlier automatic
  approval rejection. The reverified candidate then entered the live matrix.
  All three local-only recovery cases pass, including visual review of all
  15 invalid-input, Retry and Restart screens; each VM is closed, with a
  maximum of one open during this check. Global VM limit three.
- Local checkpoint: `integration/offline-checkpoint.json` binds the completed
  build/offline/recovery checks without claiming live acceptance. Preservation
  verifies all 157,971 earlier campaign files, the 8,853-file original shipping
  copy, 592 historical build evidence files, unrelated changes, HEAD and the
  empty index. No commit or push was performed. Product documentation wording
  remained a private draft until live acceptance.
- First live acceptance: the 286/512 KiB case passed visual and complete
  connection review: five prompted turns, exactly one native write/execute/read,
  correct AX and code bytes, reuse/reconnect, four TLS timing windows with a
  maximum of 8.605397 seconds, and no unexpected connection attempts. That VM
  closed. The remaining matrix was still active at that interim checkpoint;
  it did not yet constitute full product acceptance.
- Evidence: `OPT-046/PLAN.md`, `before.json`, `shipping-before/`, `CURRENT.md`
  and `preflight/`. Overall rocks turned remains **56% (rough 46–66%)**;
  implementing the measured avenue does not count it a second time.

#### OPT-046 result — integrated and fully verified

The canonical product contains the exact measured four-word theta-D mix.
Root-seeded KeyGen is **3,193 bytes (+6)** and full FO **2,919 bytes (+4)**,
within the original seven- and six-sector slots. The conditioner's linked
addresses follow the KeyGen layout; generic KeyGen and all other runtime
phases remain byte-identical. The core is 293 sectors, FAT 308/309, K
4,064/4,096 bytes and the response owner 455 bytes. No RAM, phase reads,
driver changes or trust/clearing changes are introduced. The canonical core
SHA-256 is `78249e4d3a5040f7b4dc51a72c6075a27d5ff276792eca1755d4cf008192f1e1`.

The integrated workers and complete timing payloads exactly match OPT-045's
measured candidates: KeyGen **332 -> 321 ticks** (0.604179 seconds / 3.313%)
and full FO **334 -> 323 ticks** (0.604179 seconds / 3.293%), with three
matched original-speed samples each. Full rejection also retains its measured
323-tick result. These are isolated worker results; no whole-turn or provider-
latency improvement is claimed.

Canonical build, inspection and BASIC generation pass, along with all 21
HTTP/2 gates, 19 standalone guards, 50 tool-load failure cases, 6,234 multiply
executions, 431 ChaCha blocks and the current TCP reset/retirement and keyboard
Retry checks. The permanent exact-worker gate covers 64 independent Keccak
permutations with fixed instruction/address traces, balanced stack and 16 KiB
write bounds. Four private gate-sensitivity faults are rejected. Both KeyGen
epochs and full-FO valid/rejection/relocation/read-failure oracles remain intact;
all eight serialized 286 timing payloads retain exact identity.

Nine original-speed live cases complete **27 prompted turns** across all
three CPU/RAM floors and seven ISA NIC profiles, including the 3c503/MDA case.
Each floor completes exactly one native write/execute/read, producing AX 42
and `B8 2A 00 CB`. Every owned connection is accounted for, with no unexpected
attempts. All **36 TLS windows** pass:

| Case | Prompted turns | Maximum TLS window |
| --- | ---: | ---: |
| 286 / 512 KiB | 5 | 8.605397 s |
| NE2000 8-bit / 16 KiB | 5 | 11.224179 s |
| NE2000 8-bit / 32 KiB | 5 | 11.221109 s |
| 3c503 / MDA / 16 KiB | 2 | 11.021904 s |
| NE1000 / 16 KiB | 2 | 11.032150 s |
| WD8003E / 16 KiB | 2 | 11.042702 s |
| 3c501 / 16 KiB | 2 | 10.526301 s |
| Novell NE1000 / 16 KiB | 2 | 11.222862 s |
| WD8003EB / 16 KiB | 2 | 11.040426 s |

Reuse and bounded reconnect pass. All nine cases retain a full 600-second
quiet interval before the next prompt and client payload; the shortest
observed wire interval is 604.754533 seconds, with zero owned client payload
bytes during each required quiet window. Read-only image and protected-input
checks pass. Three no-card/no-driver recovery cases pass, with all 15
invalid-input, Retry and Restart screens visually reviewed.

The 32 KiB native answer uses words for the correct accumulator and code
bytes. Visual review confirms exactly one write/execute/read and a returned
input prompt within the original 2,400-second budget. Its literal-42 detector
miss, numeric-format noncompliance, automatic result and controlled observer
stop remain preserved. The original queue retired with that qualified stop;
the continuation launched only its four previously unstarted cases. Both
queues are accounted for, every VM is closed, no host observation gap was
recorded and global overlap never exceeded three.

Architecture, testing and build documentation now describe the integrated
change. Evidence is bound by `OPT-046/integration/final-audit.json`, with the
individual visual reviews, live gates, complete connection accounting,
`attempt-01/idle-window-audit.json`, `attempt-01/queue-audit.json`, recovery
reviews and exact timing-payload equivalence. The final preservation check
covers 157,971 earlier campaign files, the 8,853-file original shipping copy,
592 historical build evidence files, unrelated working changes, HEAD and the
empty index. Physical entropy characterization, broader provider-edge
repetition and historical native-repeat attribution remain open.

No commit or push was made. Overall rocks turned remains **56% (rough
46–66%)**; this implementation validates the measured avenue without counting
it again.

#### OPT-046 publication authorization

The maintainer explicitly authorized committing and pushing the validated
checkpoint. Product source, canonical artifacts and accepted evidence were
reverified unchanged before publication. `OPT-046/publication/` preserves the
pre-publication checkpoint and records the approval/status delta, commit tree
and remote-ref verification. The final validation audit and closure remain
immutable records of the earlier HEAD and empty index. Overall rocks turned
remains **56% (rough 46–66%)**.

### OPT-047 — Compare remaining fixed-count Keccak rotations

- Entry status: active, authorized by the maintainer after the OPT-046 publication
  and the bounded rotation-comparison proposal. Same checkout; no new commit
  or push is authorized.
- Entry: published `f7a75c5`; complete KeyGen and FO baselines are 321 and
  323 BIOS ticks. Their existing slots have 391 and 153 bytes spare. The entry
  snapshot binds 716 protected inputs, 168,702 earlier campaign files and
  8,853 shipping artifacts. No campaign job or VM was active at entry.
- Question: can short fixed-count carry-chain rotations, optionally with an
  eight-bit fast path, reduce complete-worker time within those slots?
  Refresh attribution against the exact current product before comparing.
- Initial surface: private sources, binaries, oracles and timing under
  `build/optimization-campaign/OPT-047/`, plus this ledger. Retain all rounds,
  register contracts, fixed/public work and addressing, fresh KeyGen, full FO
  comparison/implicit rejection, trust/status-last release and zeroization.
  Generic KeyGen and shipping artifacts remain unchanged during comparison.
- Verification: all rotation counts and basis bits, odd addresses, preserved
  registers, bounded writes/stack, independent permutations and complete
  KeyGen/FO/composition checks before native timing. Measure exact complete
  workers with matched wrappers/fixtures on a read-only, network-disabled
  original-speed 8088 / exactly 16 KiB ROM BASIC fixture. At most three VMs
  globally; close every owned VM and preserve all results.
- Exit: a measured bounded selection for product integration, or a supported
  negative result. Do not make a documentation-only commit. Product/live
  acceptance requires the full relevant verification after integration.
- Evidence: `OPT-047/PLAN.md`, `before.json`, `CURRENT.md` and the private
  comparison. Overall rocks turned begins at **56% (rough 46–66%)**.

#### OPT-047 result — select smaller carry-chain rotations

Six sequential original-speed 4,772,728 Hz 8088 / exactly 16 KiB ROM BASIC
cases compare the published workers and both private candidates. All use
network-disabled, read-only media and identical timing wrappers/fixture tails.
Three matched valid samples agree for every worker/variant; each full-FO
rejection sample has the same timing as its corresponding valid result.

| Complete worker | Variant | Baseline ticks | Candidate ticks | Saving | Code cost | Slot headroom |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| KeyGen | selected carry chain | 321 | 291 | 1.647762 s / 9.346% | -10 B | 401 B |
| KeyGen | byte-eight fast path | 321 | 290 | 1.702687 s / 9.657% | +48 B | 343 B |
| full FO | selected carry chain | 323 | 295 | 1.537911 s / 8.669% | -10 B | 163 B |
| full FO | byte-eight fast path | 323 | 294 | 1.592837 s / 8.978% | +50 B | 103 B |

Select the compact variant: the extra byte-eight path saves just one tick
(0.054925 seconds) per worker for another 58 KeyGen bytes and 60 FO bytes.
The selected implementation loads each input lane once and uses short
public-count carry chains, preserving the existing one-bit path and all seven
saved registers. It adds no RAM, stack, sectors or phase reads. Generic KeyGen
is byte-identical; only the private KeyGen/FO images and the conditioner's
linked symbol addresses change within the exact pack.

51,840 direct rotation/ABI/trace checks, 128 independent full permutations,
both KeyGen epochs, K14/K15 full-FO valid/rejection/relocation/read-failure,
fresh/resumed composition and both conditioner pairs pass. All original vector
and output pins remain unchanged. The six native runs pass full output,
host read-only and guest write-protection checks. All twelve saved screens are
reviewed; there are no host observation gaps or overlapping sleep/wake events.
At most one VM was open; every owned VM and the queue are closed.

The initial sandboxed profile's exit 132 and partial artifacts are preserved;
the identical script passed outside that sandbox without altered assertions.
No native retry was needed. `OPT-047/REPORT.md`, `selection.json`,
`selected-code.patch`, both profile reports, `rotation-checks.json`, the two
variant results and `timing/comparison.json` bind the measured selection.
`final-audit.json` binds unchanged shipping artifacts, unrelated changes,
optional local config, earlier evidence, HEAD and the empty index.

These are complete-worker measurements, excluding loading, network/provider
time and route orchestration. No whole-turn, physical entropy or new live
acceptance claim follows. Product sources remain unchanged at this checkpoint.
The authorized continuation is OPT-048 integration and full verification;
no documentation-only commit is proposed. Overall rocks turned is **57%
(rough 47–67%)**, closing this bounded time/space question only.

### OPT-048 — Integrate compact Keccak carry-chain rotations

- Status: accepted product integration and full validation, authorized by the
  maintainer's continuation of the bounded OPT-047 comparison and integration
  proposal. Same checkout; no new commit or push authorization.
- Wishes: 3 and 10, with executable-space preservation under wish 5.
- Entry: published `f7a75c5` plus completed OPT-047. The verified snapshot
  binds 716 protected inputs, 169,471 earlier campaign files and 8,853 shipping
  artifacts. The independent shipping copy is complete; no VM was active.
- Question: does the selected 291-tick KeyGen / 295-tick full-FO implementation
  retain exact measured bytes and all canonical/offline/live product contracts?
- Allowed surface: the measured runtime-root KeyGen and FO rotation helper,
  reviewed FO source/object input pins, permanent direct-rotation/ABI/trace
  checks in the existing oracle/product-pack gate, necessary validation
  bindings and documentation after acceptance. Generic KeyGen remains unchanged.
- Required evidence: exact worker and full timing-payload identity; independent
  rotations, permutations, complete-worker/rejection/composition and conditioner
  checks; fresh canonical build/inspection/BASIC; all current offline gates;
  three-floor/seven-NIC live, native-tool, reuse/reconnect, full quiet intervals
  and relevant read-only Retry/Restart checks. Preserve every raw attempt and
  unrelated change; at most three VMs globally, closing each when finished.
- Exit: a validated product checkpoint with current docs and proposed commit
  message, or a specific recorded blocker. Do not commit measurement-only docs.
- Evidence: `OPT-048/PLAN.md`, `before.json`, `shipping-before/` and `CURRENT.md`.
  Overall rocks turned remains **57% (rough 47–67%)**; implementation does not
  count the resolved measurement twice.

#### OPT-048 local checkpoint

The canonical core contains the exact selected workers: KeyGen 3,183 bytes
and full FO 2,909 bytes, each ten bytes smaller. The conditioner follows their
linked addresses; every other product byte and all eight NIC files remain
unchanged. Core 293 sectors, FAT 308/309, K 4,064/4,096 bytes and the 455-byte
response owner retain their budgets. Core SHA-256:
`0eccc010876a43c840303e1a2f1915f45d2ee37c244336d8e3346100b4b9f1e9`.

Canonical build/inspection/BASIC, 21 HTTP/2 gates, 19 standalone guards,
50 tool-load failure cases, 6,234 multiply executions, 431 ChaCha blocks,
64 independent permutations and 17,280 permanent rotation/ABI/trace checks
pass. Both KeyGen epochs and K14/K15 full-FO oracles remain intact. Eight
private arithmetic, register and memory-contract faults are rejected. The
initial sensitivity-script import error is preserved beside its corrected
passing run; no product assertion was weakened.

Both complete worker timing payloads exactly match OPT-047's selected
291/295-tick results, and all eight serialized 286 payloads remain unchanged.
The three read-only no-card/no-driver Retry/Restart cases pass, with all
15 screens reviewed and every VM closed. Preservation verifies 169,471
earlier campaign files, the 8,853-file original shipping copy, 592 historical
build files, unrelated changes, HEAD and the empty index.

`integration/offline-checkpoint.json` and `integration/candidate-binding.json`
bind this local result. `live-request.json` binds the fresh image and unchanged
runtime-instruction/synthetic-prompt payload for the prepared nine-case matrix.
No live application request or product acceptance is claimed at this checkpoint.
Product documentation remains a private draft until full acceptance. No commit
or push; overall rocks turned remains **57% (rough 47–67%)**.

The prepared live launch subsequently passed automatic execution review and
entered the nine-case matrix under the authorized continuation. Its runtime
instructions and synthetic arithmetic/native-tool payload are unchanged from
the previously explicitly approved matrix. `live-approval.json` binds that
authorization basis, the new core and the completed local checkpoint. The
coordinator enforces three VMs globally and closes each owned VM. Live
acceptance, final product docs and final audits remain pending.

#### OPT-048 accepted live result

All nine live cases pass functional acceptance with reviewed screens and exact
owned-connection accounting. All 27 prompted turns and 36 TLS windows pass;
the maximum window is 11.253592 seconds.

| Case | Prompted turns | Maximum TLS window |
| --- | ---: | ---: |
| 286-512k | 5 | 8.605433 s |
| 3c501-16k | 2 | 10.478789 s |
| 3c503-16k-mda | 2 | 11.217499 s |
| ne1k-16k | 2 | 11.224315 s |
| ne2k8-16k | 5 | 11.180709 s |
| ne2k8-32k | 5 | 11.197615 s |
| novell-ne1k-16k | 2 | 11.253592 s |
| wd8003e-16k | 2 | 11.069096 s |
| wd8003eb-16k | 2 | 11.232854 s |

All nine cases retain full 600-second quiet intervals, with no owned client
payload during each required window; the shortest observed wire interval is
604.717933 seconds. Read-only media, protected inputs, reuse and bounded reconnect
pass. The three recovery cases retain their 15 reviewed screens.

Both 8088 native results retain documented observer qualifications. The
16 KiB answer uses the correct digits, but the unchanged OCR omits the result
lines. The 32 KiB answer expresses the correct values in words, so numeric-
format compliance fails. Actual saved frames show exactly one write/execute/read
and a returned prompt within each original 2,400-second budget. Both automatic
misses, controlled observer stops and the continuation queue remain in the
evidence; the existing acceptance checker handles both review kinds.

The original queue and four-case continuation launch each case exactly once,
remain within three VMs globally and close all owned processes. A read-only
snapshot during the longer 32 KiB reconnect wait showed continuing traffic;
it added no requests and is retained under `integration/observations/`.
Product sources and all bound live harness inputs remain unchanged throughout
acceptance. `product-docs.json`, the final preservation check and
`integration/final-audit.json` bind this checkpoint. No commit or push;
overall rocks turned remains **57% (rough 47–67%)**.

### OPT-049 — Measure reconnect loading and restoration

- Status: completed measurement in campaign chat `01a123db-7a12-7df1-9463-cea62a2afbc7`.
- Wishes: 2, 3, 6 and 10.
- Question: does the existing 8088 phase-read/restoration schedule contain a
  measurable cost large enough to justify a bounded product follow-up?
- Baseline: published OPT-048 at `a37bd5a`; exact runtime SHA-256
  `0eccc010876a43c840303e1a2f1915f45d2ee37c244336d8e3346100b4b9f1e9`.
  Complete KeyGen/full FO/auth workers take 291/295/844 BIOS ticks. The earlier
  composed fixture requests 56 fresh / 42 resumed sectors, including its
  unexecuted next-owner load; these counts are not disk durations.
- Allowed surface: private fixtures and reports under
  `build/optimization-campaign/OPT-049/`, plus this ledger. Keep shipping source,
  image, schedule, RAM, trust and rejection checks unchanged during measurement.
- Evidence: current source/object and loader bindings; exact phase requests;
  guarded functional preflight; matched 4.77 MHz, exactly 16 KiB ROM BASIC
  timing on read-only media; explicit distinction between isolated I/O,
  restoration and complete live-route time; reviewed screens, host continuity,
  owned-VM cleanup and preservation of prior evidence. Use no provider calls
  or credentials for the isolated fixture and claim no emulator entropy credit.
- Exit: a quantified implementation candidate with code/RAM/read tradeoffs,
  or a supported negative result. Do not infer the unexplained live interval
  by subtracting isolated worker timings. Carry the measurement into a justified
  product checkpoint; no documentation-only commit.
- Progress on entry: 57% rocks turned (rough 47–67%). No new commit or push is
  authorized, and no other spike may mutate this checkout concurrently.

#### OPT-049 result — measured I/O opportunity, bounded FO follow-up

Matched original-speed 16 KiB ROM BASIC runs use the exact current resident
loader and product sectors, no NIC/credential/provider access, and read-only
media. Fresh 56-sector intervals total 223/221/224 ticks with the existing loader
versus 81/80/83 with the private grouped reader, saving 7.744–7.799 s. Resumed
42-sector intervals total 160/160/161 versus 55/56/55, saving 5.712–5.822 s.
Phase order, byte contents and destinations are identical. BIOS calls fall
56 -> 17 / 42 -> 13; sector counts do not fall. The initial corrected baseline
run agrees. All phase checks, aggregate sums, reviewed screens, host continuity,
media/config preservation and owned-VM cleanup pass; overlap never exceeds one.
These are warm-motor isolated read-interval sums, excluding intervening worker
execution, restoration and provider scheduling, not complete reconnect gains.

The 98-byte general helper does not fit the shared resident tail's eight free
bytes. The selected bounded follow-up is the FO phase: six sectors at LBA 137
fit one track for the current 8/9/18-sector geometries. A 55-byte private helper
fits the existing acquisition/resumption slots at 482/512 and 490/512 bytes.
Its 630 isolated cases retain the live PIT sampler via the existing loader,
handle track-boundary fallback, and propagate BIOS errors including partial
writes. The general native prototype saves 18–19 ticks / 0.989–1.044 s at that
load in six observations. The narrower helper still needs exact composed,
abort/clearing, native timing and full product acceptance; it is not integrated.

The current composition passes with 19,406,589 fresh / 9,608,532 resumed hooks.
Outside KeyGen/candidate/FO/auth are 10,241 / 10,287 hooks, including lifecycle,
copying, symmetric initialization and continuation work. This does not measure
restoration time. Initial/deferred loads, the final unexecuted owner and later
liveness remain outside that fixture. Do not derive a residual route cost by
subtracting isolated timings from live wire gaps.

The initial NASM bounds error, native logger failure and track-fixture report-key
error are preserved separately. The rejected native run printed zero phase
values despite nonzero sequence totals. The corrected logger preserves BP
across BIOS output and passes an adversarial BP-clobber preflight. Accepted
native attempts retain all raw evidence and require phase sums to match totals.
`OPT-049/REPORT.md`, `comparison.json`, `fo-load-feasibility.json` and the final
preservation audit bind this result. Product source/image remain `a37bd5a`.
Overall rocks turned is **58% (rough 48–68%)**, for the newly measured I/O and
bounded feasibility questions; no implemented gain or complete restoration
attribution is counted. Continue with OPT-050; no documentation-only commit.

### OPT-050 — Integrate bounded six-sector FO loading

- Status: accepted product integration and full validation in campaign chat `01a123db-7a12-7df1-9463-cea62a2afbc7`,
  continuing the measured OPT-049 result under the maintainer's `continue`.
- Wishes: 3 and 6, with 2 and 10 for reconnect/resource accounting.
- Question: can the two existing FO controllers load their six-sector worker
  with one track-bounded BIOS request while preserving every sampler, failure,
  clearing and RAM/phase contract and producing a measured product saving?
- Baseline: published OPT-048 (`a37bd5a`), runtime
  `0eccc010876a43c840303e1a2f1915f45d2ee37c244336d8e3346100b4b9f1e9`.
  OPT-049 observes 23–24 versus 4–5 BIOS ticks for this load using a larger
  private prototype. Its selected 55-byte feasibility helper passes 630 cases
  and fits both one-sector controllers; it is not yet a product win.
- Allowed source surface: the FO-controller source and a shared NASM include,
  pack-builder binding of resident geometry addresses, the permanent product
  pack/composition/failure gates, and affected product/campaign docs. Keep the
  shared resident loader, NICs, worker arithmetic, phase slots, FAT allocation,
  retained RAM and all trust decisions unchanged. Preserve existing sampling
  via fallback while the PIT recorder remains live; preserve ordinary geometry
  fallback and immediate failure/clearing on a bad or partial BIOS read.
- Evidence: exact linked size/byte-range audit; real fresh/resumed composition;
  linked-controller geometry, recorder, partial-read and complete abort/erasure
  matrix; sensitivity checks; matched original-speed 16 KiB native timing of
  the exact helper; canonical build/inspection/BASIC and all offline gates;
  relevant read-only recovery, three-floor/seven-NIC live, native-tool,
  reuse/reconnect, quiet-window, ownership, visual and preservation evidence.
- Exit: a validated product checkpoint with a measured bounded I/O gain, or
  restore product bytes and retain a negative result. Do not claim a whole-route
  gain, weaken a test, omit partial-read cleanup, or commit measurement alone.
- Entry: 58% rocks turned (rough 48–68%). The complete shipping tree is cloned
  independently before rebuild. No new commit or push is authorized.

#### OPT-050 local checkpoint and live launch

The fresh canonical runtime exactly matches the measured candidate:
`22466108e2ef9ad821f451961cae85b6e520a555f2b9b6ecf072a98ff62e5f20`.
Build, inspection, BASIC, 21 HTTP/2 gates, 19 standalone guards, 50 tool-load
failure cases and all current arithmetic/record/reset checks pass. Complete
KeyGen/FO and eight serialized 286 timing payloads remain byte-identical.
All three read-only recovery cases pass with all 15 screens actually reviewed.
Preservation verifies 180,443 earlier evidence files and the independent
8,853-file original shipping copy, unrelated changes, HEAD and empty index.

The provider's credential-free compatibility preflight passes. The prepared
nine-case live launch passed automatic execution review under the current
continuation; runtime instruction files and synthetic arithmetic/native-tool
payload are unchanged from the previously approved matrix. Its image, payload,
local checkpoint and authorization basis are bound in OPT-050. The coordinator
enforces at most three VMs and closes each when finished. At that checkpoint, live acceptance and
final product documentation/audit were pending. No commit/push. Overall rocks
turned remains **58% (rough 48–68%)**.

#### OPT-050 accepted result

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
owner 455 bytes. Physical entropy characterization,
broader provider-edge repetition and historical native-repeat attribution remain
open. The runtime splash number is unchanged.

| Case | Prompted turns | Maximum TLS window |
| --- | ---: | ---: |
| 286-512k | 5 | 8.594245 s |
| 3c501-16k | 2 | 10.552385 s |
| 3c503-16k-mda | 2 | 11.040547 s |
| ne1k-16k | 2 | 11.219312 s |
| ne2k8-16k | 5 | 11.189533 s |
| ne2k8-32k | 5 | 11.188644 s |
| novell-ne1k-16k | 2 | 11.027580 s |
| wd8003e-16k | 2 | 11.253368 s |
| wd8003eb-16k | 2 | 11.225848 s |

All nine quiet intervals contain no owned client payload for the required 600 seconds; the shortest observed interval is 604.688142 seconds.

Observer qualifications: ne2k8-32k: numeric-format-mismatch. See each original result, reviewed frame and manual-completion record.

The two preflight setup errors (missing output directory and terminal-label
lookup) remain preserved. The corrected checks retain all assertions. Exact
helper timing, canonical images, read-only media, per-case visual/wire/ownership
proofs and preservation are bound under `OPT-050/`. No prior evidence or
unrelated change is discarded. `integration/final-audit.json` closes the result.
This is a product checkpoint; no documentation-only commit is proposed.
The maintainer has now authorized its coherent product commit and push.
Overall rocks turned stays **58% (rough 48–68%)**.

### OPT-051 — Measure remaining reconnect restoration time

- Status: selected next measurement; not started. No VM or provider request is
  launched as part of publishing OPT-050.
- Wishes: 2, 3, 6 and 10.
- Question: on the accepted product, what target elapsed time remains in
  restoring the application owner and prompt after the offline proof, and
  does that measured cost justify a bounded product follow-up?
- Baseline: accepted OPT-050, runtime
  `22466108e2ef9ad821f451961cae85b6e520a555f2b9b6ecf072a98ff62e5f20`.
  The bounded six-sector FO load takes five BIOS ticks. OPT-049 measured other
  isolated read intervals, but its composition stops before executing the final
  owner load and does not establish restoration duration. The general grouped
  reader does not fit the existing resident headroom.
- Allowed surface: private fixtures and reports under
  `build/optimization-campaign/OPT-051/`, plus this ledger. Keep shipping source,
  phase slots, retained RAM, FAT allocation, trust and rejection rules unchanged
  during measurement. Begin with credential-free local fixtures.
- Evidence: bind the current emitted image and exact restoration entries;
  execute the real loading/return path with stack, state and RAM guards; measure
  original-speed 4.77 MHz, exactly 16 KiB ROM BASIC runs on read-only media.
  Distinguish disk intervals, local restoration, proof workers and provider
  scheduling. Do not infer a residual by subtracting independent component
  timings from a live wire gap. Review saved screens, host continuity, ownership
  and cleanup, preserving every attempt and the existing three-VM limit.
- Exit: a quantified restoration cost and a justified implementation candidate
  with explicit code/RAM/read tradeoffs, or a supported negative result. Carry
  useful findings into the next validated product change; no measurement-only
  commit and no whole-reconnect speedup claim from isolated timings.
- Entry: **58% rocks turned (rough 48–68%)**. Selecting this question does not
  count it as investigated or authorize another commit or push.
