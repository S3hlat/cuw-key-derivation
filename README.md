# cuw-key-derivation — Toyota/Denso .cuw security key tooling

Tools and notes for working with Toyota/Denso **`.cuw` calibration containers**:
parsing the container, deobfuscating the INI `ServiceAuthKey`/`Nonce` fields,
and deriving Techstream-equivalent diagnostic SecurityAccess keys with the wrap
algebra published in [`kaikozlov/ghidra_rh850`](https://github.com/kaikozlov/ghidra_rh850)
(MIT — see `THIRD-PARTY-NOTICES.md`).

Start with [`KEY_BRIEFING.md`](KEY_BRIEFING.md) for the current state of the
2022 Tundra effort and the recommended probe order.

**This repository contains no calibration samples and no per-package
credential values** (ServiceAuthKey/Nonce). Working keys for the 2022 Tundra
camera/radar packages **are embedded** in `uds_security_probe.py` (owner
decision, 2026-12-26; public since 2026-12-27); `.gitignore` still guards
against committing key files or calibration data by accident.

## What this does (plain English)

The vehicle's camera/radar ECU keeps its diagnostics locked until you answer a
challenge correctly. `uds_security_probe.py` performs that handshake over CAN
from a comma panda:

1. Asks the ECU to enter a diagnostic session.
2. Keeps the session alive with tester-present pings.
3. Asks for a challenge (`27 01`) — the ECU returns a random 16-byte seed.
4. Encrypts that seed with the working key you supply and sends the answer (`27 02`).

A correct answer unlocks the session (calibration writes become possible). A
wrong one returns a negative response code, which the script decodes — wrong
key vs. wrong session vs. ECU now locked — and stops, so the ECU's limited
retry allowance isn't burned. Working keys for the 2022 Tundra camera/radar
packages are embedded in the script; other ECUs take a key via `--key-file`.
Key bytes are never printed or logged.

Its practical job: turning "the keys didn't work" into a specific diagnosis —
wrong key (keep hunting for key material) vs. wrong procedure (fix the
handshake).

## Contents

| File | Purpose |
|---|---|
| `cuw_serviceauth_tool.py` | Parse a `.cuw`, deobfuscate its `ServiceAuthKey`/`Nonce`/DiagID fields, unwrap the effective working key with a user-supplied wrap key, and round-trip-check the algebra. |
| `cuw_payload_decrypt.py` | EPS-family payload path: derive the body key from a `--bl-key` root + `SeedKey` DID, AES-CBC decrypt S-record image regions, verify CMAC. Keys passed on the command line only. |
| `verify_payload_opaque.py` | Probe whether image bodies are decryptable with any key derivable from the package's own material + wrap key (ECB and CBC). Reports entropy and best decryption signal. |
| `uds_security_probe.py` | Live one-attempt SecurityAccess probe over a comma panda: session → tester-present → `27 01`/`27 02`. Working keys for the 2022 Tundra camera/radar packages are embedded; other ECUs via `--key-file`. Has a `--selftest` mock-ECU mode. |
| `cuw_attach.py` | Vendored `attach.att` descriptor parser (from `kaikozlov/ghidra_rh850`, MIT). |

## Container format (verified against 2022 Tundra camera/radar packages)

- **Header**: 22 bytes — `\x00CALIBRATION\x00` + 1 format byte (`0x67` on
  current `P5-Unified` packages).
- **Member table**: repeated `u16 name length + name + u32 payload length +
  u32 crc32` + payload.
- **First member** is `attach.att`: an INI-like descriptor with per-block
  fields including `ServiceAuthKey`, `Nonce`, and diagnostic IDs.
- **Remaining members**: S-record (`S0`/`S3`/`S7`) image streams.

### Field obfuscation

The INI hex fields are stored index-shifted:

```
out[i] = raw[i] - i   (mod 256)   # yields ASCII hex
```

### SecurityAccess algebra (published model)

```
working_key    = AES-128-ECB-DEC(wrap_key, ServiceAuthKey)
ServiceAuthKey = AES-128-ECB-ENC(wrap_key, working_key)
27 02 response = AES-128-ECB-ENC(working_key, seed from 27 01)
```

The Techstream wrap key and the EPS-family boot/application SA roots are
published in the upstream `ghidra_rh850` repo; the EPS boot SA root is also
embedded in `uds_security_probe.py` for `--method eps-boot` (public constant),
while the wrap key itself is not restated here. Unlock flow
(Techstream-equivalent, ReproStd/Unified):

1. Connect to the ECU's diagnostic address.
2. Enter programming/extended session (`10`).
3. `27 01` → ECU returns a random 16-byte seed.
4. Reply `27 02` with `AES-ENC(working_key, seed)`.

## Usage

```bash
# Enumerate and unwrap ServiceAuthKey fields (wrap key from upstream repo)
python3 cuw_serviceauth_tool.py --cuw SAMPLE.cuw --wrap-key <32 hex chars>

# EPS-family payload decryption (body key derived from --bl-key + SeedKey DID)
python3 cuw_payload_decrypt.py --bl-key <32 hex chars> --cuw SAMPLE.cuw --out out/

# Probe whether image bodies decrypt with any derivable key
python3 verify_payload_opaque.py --cuw SAMPLE.cuw --wrap-key <32 hex chars>
```

Dependencies: Python 3.10+, [`cryptography`](https://cryptography.io/).

## Status & verification

- The wrap algebra **round-trips bit-exactly** and was independently
  re-verified with a second AES library (`cryptography` vs the upstream
  pycryptodome path).
- Diagnostic keys derived this way are **not confirmed against a live ECU
  handshake**. A live attempt in December 2026 did not succeed; the root cause
  (procedural differences — session/routing/framing — vs. wrong per-vehicle
  key material) is not yet isolated. Treat the model as plausible but
  unverified until a captured genuine Techstream session confirms it.
  Note: the round-trip check is internal consistency only — it cannot prove
  the ECU expects this key or this response transform. That is why
  `--method eps-boot` exists: it implements the flow independently confirmed
  on SecOC-era Toyota EPS (see the probe section) and is the recommended
  first live attempt, with `cuw` mode as the alternate.
- **Image body decryption is a dead end** with package-internal material: the
  ReproStd body transform is not the documented EPS CBC/CMAC scheme, and an
  independent probe (S-record oracle, ~10 candidate keys × ECB/CBC, plus a
  community CMAC-oracle audit) found zero hits. The decoded S-record payload
  data measures ~8.0 bits/byte entropy. Diagnostic unlock does not require
  decrypting the local copy of the image.

## Live SecurityAccess probe (no Techstream)

`uds_security_probe.py` performs one scripted unlock attempt over a comma
panda: diagnostic session → tester-present → `27 01` seed → `27 02` with the
working key (embedded for the 2022 Tundra camera/radar packages, or loaded
from a `--key-file` for other ECUs; never printed or logged). Every negative
response is decoded with next-step guidance, and lockout responses (0x36/0x37)
stop the script.

```bash
python3 uds_security_probe.py --selftest           # mock ECU, no hardware needed
python3 uds_security_probe.py --diagid 0750AB --bus 0 --method eps-boot
python3 uds_security_probe.py --diagid 0750AB --bus 0 --key-file key.hex
```

Two key-derivation modes (`--method`):

- **`eps-boot`** — the flow proven on SecOC-era Toyota EPS by
  [`I-CAN-hack/secoc`](https://github.com/I-CAN-hack/secoc) (confirmed by users
  on 2021–2023 RAV4 Prime, 2021 Sienna, and the 2022 Tundra EPS versions): the
  seed is requested **with a 16-byte zero payload**, and the response key is
  `AES-ENC(AES-DEC(EPS boot SA root, zeros), seed)` from the published boot
  root. No calibration file involved. Recommended first try.
- **`cuw`** (default) — the calibration-file derivation:
  `working_key = AES-DEC(Techstream wrap key, ServiceAuthKey)`, embedded for
  the 2022 Tundra camera/radar packages or via `--key-file`. Kept as the
  alternate; it round-trips but has not unlocked a live session.

The DiagID → CAN-ID mapping (`0750xx` → request `0x18DAxxF1` / response
`0x18DAF1xx`) is a best-effort convention — verify before running; override
with `--tx-addr`/`--rx-addr` if your routing differs. Use only on ECUs you own
or are authorized to service: wrong keys can trip the SecurityAccess attempt
limiter, so the script sends exactly one key per run. If the ECU answers with
a sequence/session NRC (0x24, 0x7F), retry with a different `--session`
(e.g. `--session 02` for programming-gated ECUs) before assuming the key is
wrong.

## If Techstream is unavailable

Ordered by cost:

1. **Techstream Lite** — a short TIS subscription (~$55) plus any ~$25 mini-VCI
   J2534 cable runs on any Windows laptop. The only route that yields both a
   genuine unlock and the VIN-correct calibration file.
2. **Scripted probe** (above) — free with a comma panda; re-tests derived keys
   and captures the exact negative response code, which distinguishes key
   problems from procedural ones.
3. **Firmware dump + Ghidra** — dump the ECU (bootloader read or a community
   dump) and lift the actual SecurityAccess handler constants with the
   [`ghidra_rh850`](https://github.com/kaikozlov/ghidra_rh850) tooling.
   Most work, but definitive.
4. **Commercial key calculators** — OBDSTAR / Autel / Lonsdor units with
   built-in Toyota Denso seed→key support.
5. **Known-good seed→key capture** — observing any genuine unlock (dealer or a
   friend's Techstream session on CAN) verifies or refutes the wrap model
   instantly, even though one pair cannot reveal the key.

## Privacy policy

- **This repository is public as of 2026-12-27 by owner decision.** The derived
  working keys for the 2022 Tundra camera/radar packages are embedded in
  `uds_security_probe.py` (`EMBEDDED_KEYS`, keyed by DiagID) and are present in
  git history. They are derived algebraically and remain **live-unverified**;
  they were published deliberately to support collaborator work.
- Anyone using this repository: run the tools only against ECUs you own or are
  authorized to service. Wrong keys can trip SecurityAccess lockouts; EPS
  writes can brick the rack.
- Still excluded: per-package `ServiceAuthKey`/`Nonce` values, calibration
  files (`.cuw`), VINs, and any other vehicle-identifying data.
- Run the tools only against ECUs you own or are authorized to service.
- Note: the embedded keys are derived algebraically and remain
  **live-unverified** — embedding does not change that status.

## License

MIT — see `LICENSE`. `cuw_attach.py` is vendored from
[`kaikozlov/ghidra_rh850`](https://github.com/kaikozlov/ghidra_rh850) under
MIT; see `THIRD-PARTY-NOTICES.md`.
