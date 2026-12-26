#!/usr/bin/env python3
"""Probe whether .cuw image bodies are decryptable with keys derivable from
the package's own material (ServiceAuthKey, Nonce) plus a user-supplied wrap
key, under ECB and CBC. Success criterion: decrypted plaintext containing
S-record ASCII (S0/S1/S2/S3 line starts) or a printable-ratio spike.

This is the generic form of the probe used for the 2022 Tundra camera/radar
packages, where the result was: image bodies remain opaque (see README).
"""
from __future__ import annotations

import argparse
import math
import struct
import sys
from collections import Counter
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from cuw_attach import parse_attach_bytes


def aes(key: bytes, data: bytes, dec: bool = False) -> bytes:
    op = Cipher(algorithms.AES(key), modes.ECB())
    op = op.decryptor() if dec else op.encryptor()
    return op.update(data) + op.finalize()


def deobf(value: str) -> bytes:
    """Index-obfuscated hex field -> raw bytes (out[i] = raw[i] - i mod 256)."""
    raw = bytes.fromhex(value)
    ascii_hex = bytes((b - i) & 0xFF for i, b in enumerate(raw[:32]))
    return bytes.fromhex(ascii_hex.decode("ascii"))


def entropy(b: bytes) -> float:
    n = len(b)
    return -sum((c / n) * math.log2(c / n) for c in Counter(b).values())


def read_container(path: Path):
    """Return (attach dict, [(member name, bytes)]) skipping the header."""
    with path.open("rb") as f:
        header = f.read(22)
        assert header[:13] == b"\x00CALIBRATION\x00", "bad CUW header"
        (nl,) = struct.unpack(">H", f.read(2))
        name = f.read(nl)
        pl, _crc = struct.unpack(">II", f.read(8))
        attach_raw = f.read(pl)
        assert name == b"attach.att", f"first member {name!r}"
        cnt = f.read(1)[0]
        members = []
        for _ in range(cnt):
            (nl,) = struct.unpack(">H", f.read(2))
            mname = f.read(nl).decode("ascii")
            pl, _crc = struct.unpack(">II", f.read(8))
            members.append((mname, f.read(pl)))
    return parse_attach_bytes(attach_raw), members


def srec_lines(b: bytes) -> int:
    return sum(1 for ln in b.split(b"\n") if ln[:2] in (b"S0", b"S1", b"S2", b"S3"))


def printable_ratio(b: bytes) -> float:
    return sum(32 <= c < 127 or c in (9, 10, 13) for c in b) / len(b)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cuw", required=True)
    ap.add_argument("--wrap-key", required=True, help="32 hex chars (16 bytes)")
    args = ap.parse_args()

    wrap = bytes.fromhex(args.wrap_key)
    if len(wrap) != 16:
        sys.exit("--wrap-key must be 32 hex chars (16 bytes)")

    attach, members = read_container(Path(args.cuw))

    # Package-internal key material only (never hardcoded here).
    sa_vals, nonce_vals = [], []
    for fields in attach.values():
        if not isinstance(fields, dict):
            continue
        for k, v in fields.items():
            lk = k.lower()
            if "serviceauthkey" in lk:
                val = deobf(v)
                if len(val) == 16:
                    sa_vals.append(val)
            elif "nonce" in lk:
                val = deobf(v)
                if len(val) == 16:
                    nonce_vals.append(val)
    if not sa_vals:
        sys.exit("no ServiceAuthKey fields found in attach.att")

    for name, data in members:
        if name == "attach.att":
            continue
        print("=" * 62)
        print(f"member {name}: {len(data):,} bytes")
        head = data[:65536]
        raw_srec = srec_lines(data[:200000])
        print(f"  entropy {entropy(head):.3f} bits/byte, "
              f"printable {printable_ratio(head):.1%}, "
              f"raw S-records in first 200 KB: {raw_srec}")
        if raw_srec > 0 and printable_ratio(head) > 0.99:
            print("  note: member is a plaintext S-record stream; the high-entropy "
                  "ciphertext is inside the decoded payload, so raw-byte key probes "
                  "on this member are off-target (see README status).")

        ct = data[: (len(data) // 16) * 16][:4096]
        ivs = {"zeros": bytes(16), **{f"nonce[{i}]": n for i, n in enumerate(nonce_vals)}, "ct0": ct[:16]}
        keys = {f"SA[{i}]": sa for i, sa in enumerate(sa_vals)}
        keys["WRAP"] = wrap
        keys.update({f"ECBdec(WRAP,SA[{i}])": aes(wrap, sa, dec=True) for i, sa in enumerate(sa_vals)})
        keys.update({f"ECBenc(WRAP,SA[{i}])": aes(wrap, sa) for i, sa in enumerate(sa_vals)})
        keys.update({f"ECBdec(SA[{i}],SA[{j}])": aes(sa, sa_vals[j], dec=True)
                     for i, sa in enumerate(sa_vals) for j in range(len(sa_vals))})

        hits = 0
        best = (0.0, "")
        for kn, key in keys.items():
            pt = aes(key, ct, dec=True)
            s, p = srec_lines(pt), printable_ratio(pt)
            if s + p > best[0]:
                best = (s + p, f"ECB {kn}: srec={s} printable={p:.1%}")
            if s > 4:
                hits += 1
                print(f"  !! ECB {kn}: {s} S-record lines")
            for ivn, iv in ivs.items():
                o = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
                pt = o.update(ct) + o.finalize()
                s = srec_lines(pt)
                if s > 4:
                    hits += 1
                    print(f"  !! CBC/{ivn} {kn}: {s} S-record lines")
        print(f"  candidate probes: {len(keys)} keys x (ECB, CBC x {len(ivs)} IVs) -> {hits} S-record hits")
        print(f"  best signal: {best[1]}")

    print("\nInterpretation: opaque if no hits — the body transform is not derivable "
          "from package-internal material. (For calibration packages the ~8 bits/byte "
          "figure refers to the decoded S-record payload, not the raw ASCII stream.)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
