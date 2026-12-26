#!/usr/bin/env python3
"""Parse a Toyota/Denso .cuw calibration container and unwrap its
ServiceAuthKey material with a user-supplied Techstream wrap key.

No key material is embedded in this tool — the wrap key is published upstream
(kaikozlov/ghidra_rh850, tools/techstream/cuw_security_up.py); pass it via
--wrap-key.

    python3 cuw_serviceauth_tool.py --cuw SAMPLE.cuw --wrap-key <32 hex chars>

Optional offline cross-checks:
    --expect-sa <32 hex>   verify a deobfuscated ServiceAuthKey
    --expect-wk <32 hex>   verify an unwrapped working key
"""
from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from cuw_attach import parse_attach_bytes


def read_attach(path: Path):
    """Return (attach dict, container format byte) from a .cuw container."""
    with path.open("rb") as f:
        header = f.read(22)
        assert header[:13] == b"\x00CALIBRATION\x00", "bad CUW header"
        fmt = header[13]
        (name_len,) = struct.unpack(">H", f.read(2))
        name = f.read(name_len)
        payload_len, _crc = struct.unpack(">II", f.read(8))
        payload = f.read(payload_len)
        assert name == b"attach.att", f"first member {name!r}, expected attach.att"
    return parse_attach_bytes(payload), fmt


def deobf(value: str) -> bytes:
    """Index-obfuscated hex field -> raw bytes (out[i] = raw[i] - i mod 256)."""
    raw = bytes.fromhex(value)
    ascii_hex = bytes((b - i) & 0xFF for i, b in enumerate(raw[:32]))
    return bytes.fromhex(ascii_hex.decode("ascii"))


def aes_ecb(key: bytes, data: bytes, decrypt: bool = False) -> bytes:
    op = Cipher(algorithms.AES(key), modes.ECB())
    op = op.decryptor() if decrypt else op.encryptor()
    return op.update(data) + op.finalize()


def find_fields(attach: dict) -> list[dict]:
    """Collect ServiceAuthKey / Nonce / DiagID fields across logical blocks."""
    out = []
    for block, fields in sorted(attach.items()):
        if not isinstance(fields, dict):
            continue
        row = {"block": block}
        for k, v in fields.items():
            lk = k.lower()
            if "serviceauthkey" in lk:
                row["sa_raw"] = v
            elif "nonce" in lk:
                row["nonce_raw"] = v
            elif "diagid" in lk or "diagnosticid" in lk:
                row["diag"] = v
        if "sa_raw" in row:
            out.append(row)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cuw", required=True)
    ap.add_argument("--wrap-key", required=True, help="32 hex chars (16 bytes)")
    ap.add_argument("--expect-sa", help="optional deobfuscated ServiceAuthKey to verify")
    ap.add_argument("--expect-wk", help="optional working key to verify")
    args = ap.parse_args()

    wrap = bytes.fromhex(args.wrap_key)
    if len(wrap) != 16:
        sys.exit("--wrap-key must be 32 hex chars (16 bytes)")

    attach, fmt = read_attach(Path(args.cuw))
    print(f"container format byte: 0x{fmt:02X}")
    rows = find_fields(attach)
    print(f"blocks with ServiceAuthKey: {len(rows)}")

    ok = True
    for r in rows:
        sa = deobf(r["sa_raw"])
        wk = aes_ecb(wrap, sa, decrypt=True)
        rt = aes_ecb(wrap, wk)  # re-encrypt must equal SA (round trip)
        print(f"  block {r['block']}:")
        print(f"    ServiceAuthKey (deobfuscated): {sa.hex().upper()}")
        print(f"    working key (AES-DEC(wrap, SA)): {wk.hex()}")
        print(f"    round-trip re-encrypt: {'bit-exact' if rt == sa else 'FAILS'}")
        if "nonce_raw" in r:
            print(f"    Nonce (deobfuscated): {deobf(r['nonce_raw']).hex().upper()}")
        if "diag" in r:
            print(f"    DiagID: {r['diag']}")
        if rt != sa:
            ok = False
        if args.expect_sa and sa.hex().upper() != args.expect_sa.upper():
            print(f"    ** SA does not match --expect-sa {args.expect_sa.upper()}")
            ok = False
        if args.expect_wk and wk.hex() != args.expect_wk.lower():
            print(f"    ** working key does not match --expect-wk {args.expect_wk.lower()}")
            ok = False

    print("VERDICT: algebra consistent" if ok else "VERDICT: discrepancy — see above")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
