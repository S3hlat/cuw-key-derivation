# Tundra key briefing — context for the diagnostic-key effort (2026-12-26)

Brief for collaborators (and their agents) working the 2022 Tundra key problem.

## Goal

The truck's own SecOC key so openpilot can sign `0x183` for longitudinal
(opendbc PR 1385 code path is already in the fork). Lateral is already solved.
A secondary goal: diagnostic unlock of the FRC camera / radar ECUs
(T-0008-22 FRONT REC / T-0009-22 RADAR, DiagIDs `07506D` / `07500F`).

## Live lead (not yet public, not yet tested)

Toyota's own ECU-Security-Key procedure for the FRC camera (Visconti5 on-die
HSM class) uses UDS `10 4F` + RID `0x3002` with a SHE M1–M5 key flow.
M1–M5 is Toyota's native write-the-ECU-security-key mechanism. The Tundra FRC
is the same ECU class. Plausible chain: unlock camera SecurityAccess → reach
RID `0x3002` → observe/participate in Toyota's own key procedure. Untested on
the Tundra camera.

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
3. If either unlocks: probe for RID `0x3002` / ECU-Security-Key routine next.
4. Radar key write (T-SB-0111-20, pending): sniff the bus during the
   Techstream write — key material in transit.
5. If both SA modes return `0x35` on the camera: the camera uses its own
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
