# Tundra key briefing — context for the diagnostic-key effort (2026-12-26)

Brief for collaborators (and their agents) working the 2022 Tundra key problem.

## Goal

The truck's own SecOC key so openpilot can sign `0x183` for longitudinal
(opendbc PR 1385 code path is already in the fork). Lateral is already solved.
A secondary goal: diagnostic unlock of the FRC camera / radar ECUs
(T-0008-22 FRONT REC / T-0009-22 RADAR, DiagIDs `07506D` / `07500F`).

## The ECU-Security-Key door (public — kai's recovery; untested on the Tundra)

Toyota's own ECU-Security-Key (MACKey Registration) workflow is fully recovered
in [kaikozlov/ghidra_rh850, `docs/security/mackey-registration.md`](https://github.com/kaikozlov/ghidra_rh850/blob/main/docs/security/mackey-registration.md)
— exact UDS frames, from Techstream V18 + GTS+ 2026 binaries:

- Master ECU opens at diagnostic address `0x763`; key-management mode via
  `10 4F`.
- SecurityAccess: `27 41` → 16-byte seed, then `27 42 || key[16]`.
- Read-only inventory: VIN `22 F1 90`, master MAC tuple `22 10 2E`
  (M1[16]+M2[32]+M3[16]), safe-key identity `22 10 10`, topology `22 10 33`
  (write: `2E 10 35`).
- Key write: `31 01 30 02 || M1 || M2 || M3` (standard SHE `CMD_LOAD_KEY`),
  poll `31 03 30 02` → state + `M4[32] || M5[16]` proof. GTS+ also carries RID
  `0x1010` and `0xD904` carriers, selected per OEM and diagnostic phase.
- M1–M5 packages are wrapped under `K2 = KDF(KEY_AuthID, …)` and constructed by
  Toyota's online backend — **capture alone yields wrapped material; offline
  rekey is out**. The ECU relays opaque packages; plaintext never crosses the
  diagnostic wire.

What this changes for the Tundra:

- Session `10 4F` and SA level `27 41`/`27 42` are testable with the published
  family secrets — the same `AES-DEC(secret, zeros)` intermediate pattern as
  `--method eps-boot`.
- Read-only DID reads (`22 10 2E`, `22 10 10`, `22 10 33`) can inventory the
  truck's key domain with zero mutation risk. Captured M1/M2/M3 tuples are
  wrapped key material — treat as sensitive, never publish.
- The `SafekeyNumber ↔ MCU ID` join is the one open edge in the public
  recovery (Toyota's backend requires both MCU ID and VIN).

## Tools ready (this repository)

`uds_security_probe.py` — one SecurityAccess attempt per run over a comma
panda, full NRC decoding, hard stop on lockout:

- `--method eps-boot` (try FIRST): seed requested WITH a 16-byte zero payload,
  key = `AES-ENC(AES-DEC(EPS boot SA root, zeros), seed)`. Proven on SecOC-era
  Toyota EPS ([I-CAN-hack/secoc](https://github.com/I-CAN-hack/secoc),
  confirmed RAV4 Prime / Sienna / 2022 Tundra EPS versions).
- `--method cuw`: calibration-file derivation, keys embedded (`07506D` camera,
  `07500F` radar). Alternate. Note: the embedded cuw keys are live-unverified
  (see README Status) — that is exactly why `eps-boot` goes first.
- `--selftest`: mock ECU, no hardware — run this first.
- Session hint: on NRC `0x24` / `0x7F`, retry with `--session 02` before
  assuming the key is wrong.

## Suggested order

1. `--selftest` on the laptop.
2. Camera probe, `--method eps-boot`, then `--method cuw` (separate ignition
   cycles — lockout NRCs `0x36`/`0x37` mean stop and power-cycle).
3. Read-only key-domain inventory on the master and camera: `22 F1 90`,
   `22 10 2E`, `22 10 10`, `22 10 33` (wrapped material — log privately).
4. Key-management mode: `10 4F` → `27 41`/`27 42` with the eps-boot derivation.
5. Radar key write (T-SB-0111-20, pending): sniff the bus passively during the
   Techstream write — the exact MACKey sequence in the wild; decode with the
   SHE M1–M5 tooling (see References).
6. If both SA modes return `0x35` on the camera: the camera uses its own
   scheme; firmware dump + Ghidra is the remaining route.

## Safety

One key attempt per run; wrong keys can latch the SecurityAccess limiter
(`0x36`/`0x37`). Power off / wait out the delay between attempts. EPS writes
can brick the rack — never flash without the checked kit.

## References (curated — Toyota ground truth always wins)

| Purpose | Source |
|---|---|
| Toyota-specific analysis (authoritative) | [kaikozlov/ghidra_rh850](https://github.com/kaikozlov/ghidra_rh850) — esp. `docs/security/secoc/key-recovery-assessment.md` |
| Proven SecOC-era extraction flow | [I-CAN-hack/secoc](https://github.com/I-CAN-hack/secoc) (see `tundra` branch) |
| SecOC semantics (MAC/freshness, spec-accurate) | [autoas/as](https://github.com/autoas/as) — `infras/communication/SecOC/` + `doc/EN/SecOC.md` |
| SHE M1–M5 message generate/parse tooling | [Deejuha/SecureHardwareExtension](https://github.com/Deejuha/SecureHardwareExtension) — validate its 6-flag AUTOSAR layout against real Toyota captures before trusting (Vector uses 5 flags) |
| SHE reference implementation / bench HSM double | [wolfSSL/wolfHSM](https://github.com/wolfSSL/wolfHSM) |
| Automotive HSM background | [Lularible/hsm-book](https://github.com/Lularible/hsm-book) |

Not recommended: generic SecOC demos with wrong primitives (e.g. HMAC-SHA256
toys) — real SecOC is AES-128-CMAC with monotonic freshness counters; a
simulation using anything else will mislead.
