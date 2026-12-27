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

- **Native updater flow (V18 recovery; the Subaru branch in GTS+):** master ECU
  opens at diagnostic address `0x763`, key-management mode via `10 4F`,
  SecurityAccess `27 41` → 16-byte seed, then `27 42 || key[16]`.
- Read-only inventory (V18 MACKey flow): VIN `22 F1 90`, master MAC tuple
  `22 10 2E` (M1[16]+M2[32]+M3[16]), safe-key identity `22 10 10`, topology
  `22 10 33` (write: `2E 10 35`).
- Key write: `31 01 30 02 || M1 || M2 || M3` (standard SHE `CMD_LOAD_KEY`),
  poll `31 03 30 02` → state + `M4[32] || M5[16]` proof. GTS+ also carries RID
  `0x1010` and `0xD904` carriers, selected per OEM and diagnostic phase.
- M1–M5 packages are wrapped under `K2 = KDF(KEY_AuthID, …)` and constructed by
  Toyota's online backend — **capture alone yields wrapped material; offline
  rekey is out**. The ECU only needs to relay opaque packages: the replacement
  key and `KEY_AuthID` do not *need* to appear in plaintext in the ECU's UDS
  path.
- **Carrier selection is per OEM/phase — do not mix branches.** The V18
  master/slave flow carries `31 01 30 02`; the GTS+ ordinary worker branches
  are P4 (`3B F5`/`3B F6` + `21 FC`), P5 (`31 01 10 10` in extended session
  `10 03`, poll `31 03 10 10`, all-zero proof, 1 s timeout) and P6
  (`31 01 D9 04`). The `10 4F` + `27 41`/`27 42` + topology-walk detail is the
  native Subaru-branch updater flow — it must not be projected onto the P5
  camera branch. The Tundra FRC packages are `P5-Unified` ContactType, so the
  P5 branch is the relevant one.

What this changes for the Tundra:

- Read-only DID reads (`22 10 2E`, `22 10 10`, `22 10 33`) can inventory the
  truck's key domain with zero mutation risk. Captured M1/M2/M3 tuples are
  wrapped key material — treat as sensitive, never publish.
- The P5 camera branch runs in ordinary extended session `10 03` — the
  existing SA probe (`eps-boot`/`cuw` modes) is still the gate to characterize
  first; no new key derivation is known for P5.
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
3. Read-only key-domain inventory: VIN `22 F1 90`, `22 10 2E`, `22 10 10`,
   `22 10 33` (wrapped material — log privately).
4. For the P5 camera branch: extended session `10 03` → carrier RID `0x1010`
   (`31 01 10 10 || M1||M2||M3`, poll `31 03 10 10`). Note the write itself
   needs Toyota backend exchange records (VIN + Safekey matched); the local
   value is characterizing the session/routine surface, not a standalone rekey.
5. Radar key write (T-SB-0111-20, pending): sniff the bus passively during the
   Techstream write — the exact MACKey sequence in the wild; decode with the
   SHE M1–M5 tooling (see References).
6. If both SA modes return `0x35` on the camera: the camera uses its own
   scheme; firmware dump + Ghidra is the remaining route.

## Safety

One key attempt per run; wrong keys can latch the SecurityAccess limiter
(`0x36`/`0x37`). Power off / wait out the delay between attempts. EPS writes
can brick the rack — never flash without the checked kit.

## Findings log — 2026-12-26

- The ECU-Security-Key (MACKey Registration) workflow is fully recovered
  publicly (see the section above): exact frames, per-OEM carriers, packages
  are standard SHE `CMD_LOAD_KEY` objects built by Toyota's online backend.
- Branch discipline: the `10 4F`/`27 41`-`27 42`/topology flow is the
  Subaru-branch native updater; the P5 camera class uses ordinary session
  `10 03` + RID `0x1010`. Unconfirmed hypothesis: cuw `ContactType: P5-Unified`
  ↔ worker branch P5 — first live check is a read-only `31 03 10 10`.
- Key location on HSM variants: the ICU/HSM keystore, referenced only by slot
  (matching the Camry F33 "ICU-S slot 4" precedent). EPS DataFlash key dumps
  are a dead end on those variants.
- Lateral control on the Tundra is solved
  ([davispitts/openpilot-tundra-secoc](https://github.com/davispitts/openpilot-tundra-secoc):
  one-byte patch per CPU, first drive 2026-12-19). Remaining goal: the truck's
  SecOC key for longitudinal; signer approaches ruled out by the owner.
- The derived cuw diagnostic keys round-trip but failed a live attempt
  (2026-12-26): a round-trip check is internal consistency only and cannot
  prove the ECU expects the key — hence `--method eps-boot` goes first.
- SHE Command-10 (`EXPORT_RAM_KEY`) cannot export native slot-4 keys —
  chip-level, applies to the Tundra EPS HSM and the radar's NXP SHE alike.
- No key has ever been pulled from any Toyota radar; 2022+ Tundra EPS,
  2023 Corolla Cross, and 2021 Venza airbag all keep keys in the HSM.

## References (curated — Toyota ground truth always wins)

| Purpose | Source |
|---|---|
| Toyota-specific analysis (authoritative) | [kaikozlov/ghidra_rh850](https://github.com/kaikozlov/ghidra_rh850) — esp. `docs/security/secoc/key-recovery-assessment.md` |
| Proven SecOC-era extraction flow | [I-CAN-hack/secoc](https://github.com/I-CAN-hack/secoc) (see `tundra` branch) |
| SecOC semantics (MAC/freshness, spec-accurate) | [autoas/as](https://github.com/autoas/as) — `infras/communication/SecOC/` + `doc/EN/SecOC.md` |
| SHE M1–M5 message generate/parse tooling | [Deejuha/SecureHardwareExtension](https://github.com/Deejuha/SecureHardwareExtension) — validate its 6-flag AUTOSAR layout against real Toyota captures before trusting (Vector uses 5 flags) |
| Proven EPS DataFlash extraction+install (`8965B4514000` only) | [Bk2ol/tsk_extraction_by_can_log](https://github.com/Bk2ol/tsk_extraction_by_can_log) — validated on 2025 Sienna `8965B4514000` incl. ACC; upstream explicitly excludes other EPS parts (e.g. `8965B4512000`) and it does not transfer to the Tundra's HSM dual-CPU EPS |
| SHE reference implementation / bench HSM double | [wolfSSL/wolfHSM](https://github.com/wolfSSL/wolfHSM) |
| Automotive HSM background | [Lularible/hsm-book](https://github.com/Lularible/hsm-book) |

Not recommended: generic SecOC demos with wrong primitives (e.g. HMAC-SHA256
toys) — real SecOC is AES-128-CMAC with monotonic freshness counters; a
simulation using anything else will mislead.
