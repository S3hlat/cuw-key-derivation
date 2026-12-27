#!/usr/bin/env python3
"""Live UDS SecurityAccess (service 0x27) probe over a comma panda.

One unlock attempt per run: enter a diagnostic session (0x10), keep it alive
with tester-present, request a seed (27 01), reply with the working key (27 02),
and decode the ECU's answer into a verdict.

Two key-derivation modes (--method):

- `cuw` (default): working_key = AES-128-ECB-DEC(Techstream wrap key,
  ServiceAuthKey) — the calibration-file derivation. Embedded for the 2022
  Tundra camera/radar packages, or loaded from --key-file.
- `eps-boot`: the flow proven on SecOC-era Toyota EPS (I-CAN-hack/secoc,
  confirmed on 2021-2023 RAV4 Prime, 2021 Sienna, and the 2022 Tundra EPS
  versions): seed requested WITH a 16-byte zero payload, response key =
  AES-128-ECB-ENC( AES-128-ECB-DEC(EPS boot SA root, zeros), seed ). The boot
  SA root is a published constant; no calibration file is involved.

Key material is never printed or logged.

Addressing: Toyota 29-bit diagnostic CAN IDs follow the 18DA<dst><src> pattern;
a Techstream DiagID of the form 0750xx maps to request 0x18DAxxF1 / response
0x18DAF1xx (mapping is a best-effort convention — verify against your vehicle):

    python3 uds_security_probe.py --diagid 0750AB --bus 0 --key-file key.hex

Override with --tx-addr/--rx-addr (hex; 11-bit if <= 0x7FF, else 29-bit) when
your routing differs, and --bus for the panda CAN bus the ECU sits on.

USE ONLY ON A VEHICLE/ECU YOU OWN OR ARE AUTHORIZED TO SERVICE. Wrong keys can
trigger temporary SecurityAccess lockouts (NRC 0x36/0x37). This script sends
exactly one key per run and refuses further attempts after a lockout response;
between runs, power-cycle or wait out the ECU's delay before retrying.
"""
from __future__ import annotations

import argparse
import sys
import threading
import time
from pathlib import Path

NRC_NAMES = {
    0x10: "generalReject",
    0x11: "serviceNotSupported",
    0x12: "subFunctionNotSupported",
    0x13: "incorrectMessageLengthOrInvalidFormat",
    0x22: "conditionsNotCorrect",
    0x24: "requestSequenceError",
    0x31: "requestOutOfRange",
    0x33: "securityAccessDenied",
    0x35: "invalidKey",
    0x36: "exceededNumberOfAttempts (ECU LOCKED — stop, power-cycle/wait)",
    0x37: "requiredTimeDelayNotExpired (ECU LOCKED — stop, wait)",
    0x72: "generalProgrammingFailure",
    0x7E: "subFunctionNotSupportedInActiveSession",
    0x7F: "serviceNotSupportedInActiveSession",
}

VERDICTS = {
    0x35: "INVALID KEY: the key was rejected. Key/algorithm is wrong for this "
          "ECU (or the wrong SecurityAccess level). Do not keep retrying — "
          "each failure burns an attempt.",
    0x36: "LOCKED: attempt limit exceeded. Stop. Power off / ignition off and "
          "wait (typically tens of seconds to minutes) before any retry.",
    0x37: "LOCKED: required time delay not expired. Stop and wait.",
    0x24: "SEQUENCE ERROR: the ECU expected something else first — usually the "
          "session dropped (tester-present gap) or the wrong session level. "
          "Re-run with the correct --session; the key itself was not judged.",
    0x33: "DENIED: security access refused in this state — likely the wrong "
          "session level or a precondition (ignition state, speed) is unmet.",
    0x11: "SERVICE NOT SUPPORTED: this ECU does not use UDS 0x27 in this form "
          "(or addressing/session is wrong).",
    0x12: "SUB-FUNCTION NOT SUPPORTED: wrong SecurityAccess level (try "
          "27 03/27 04, 27 05/27 06 ...) or wrong session.",
    0x7E: "SUB-FUNCTION NOT SUPPORTED IN ACTIVE SESSION: switch --session.",
    0x7F: "SERVICE NOT SUPPORTED IN ACTIVE SESSION: switch --session.",
}

# Owner-supplied working keys (derived 2026-12-22, live-unverified; published
# deliberately — public since 2026-12-27 by owner decision). Keyed by Techstream DiagID. Used in --method cuw.
EMBEDDED_KEYS = {
    "07506D": "cf4a30a97d41ce5faef633693cfb8ab0",  # FRC camera, 2022 Tundra
    "07500F": "5cde2dc12035abdc93f0933a01af43f5",  # radar, 2022 Tundra
}

# Published EPS boot SA root (public: kaikozlov/ghidra_rh850 and
# I-CAN-hack/secoc SEED_KEY_SECRET; confirmed on 2022 Tundra EPS versions).
# Used in --method eps-boot: working key = AES-DEC(root, 16 zero bytes).
EPS_BOOT_SA_ROOT = bytes.fromhex("f05f36b7d78c03e24ab4faef2a57d044")


def load_key(path: str) -> bytes:
    text = Path(path).read_text().strip()
    key = bytes.fromhex(text)
    if len(key) != 16:
        sys.exit(f"key file must contain 32 hex chars (16 bytes), got {len(key)}")
    return key


def resolve_key(args, tx: int, rx: int) -> tuple[bytes, str]:
    """Return (key, source description) without ever printing key bytes."""
    if args.key_file:
        return load_key(args.key_file), f"file {args.key_file}"
    if args.diagid:
        d = args.diagid.strip().upper()
        if d in EMBEDDED_KEYS:
            return bytes.fromhex(EMBEDDED_KEYS[d]), f"embedded key for DiagID {d}"
    sys.exit(f"no --key-file and no embedded key for DiagID {args.diagid or '(none)'} "
             f"(tx=0x{tx:X}/rx=0x{rx:X})")


def resolve_addrs(args) -> tuple[int, int]:
    if args.tx_addr is not None and args.rx_addr is not None:
        return args.tx_addr, args.rx_addr
    if args.diagid:
        d = args.diagid.strip().lower()
        if len(d) != 6:
            sys.exit("--diagid must be 6 hex chars, e.g. 0750AB")
        target = d[4:6]
        return int(f"18da{target}f1", 16), int(f"18daf1{target}", 16)
    sys.exit("need --diagid or both --tx-addr and --rx-addr")


class IsoTp:
    """Minimal ISO-TP (ISO 15765-2) over classic CAN, 8-byte frames."""

    def __init__(self, send_frame, next_rx_frame, timeout: float = 3.0, pad: int = 0x00):
        self.send_frame = send_frame
        self.next_rx_frame = next_rx_frame
        self.timeout = timeout
        self.pad = pad

    def request(self, payload: bytes) -> bytes | None:
        n = len(payload)
        if n <= 7:
            self.send_frame(bytes([n]) + payload)
        else:
            self.send_frame(bytes([0x10 | ((n >> 8) & 0x0F), n & 0xFF]) + payload[:6])
            bs, stmin = self._flow_control()
            idx, seq, block = 6, 1, 0
            while idx < n:
                self.send_frame(bytes([0x20 | (seq & 0x0F)]) + payload[idx:idx + 7])
                idx += 7
                seq = (seq + 1) & 0x0F
                block += 1
                if bs and block >= bs and idx < n:
                    bs, stmin = self._flow_control()
                    block = 0
                delay = self._stmin_seconds(stmin)
                if delay:
                    time.sleep(delay)
        return self._recv_response()

    def _flow_control(self) -> tuple[int, int]:
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            frame = self.next_rx_frame(deadline)
            if frame is not None and (frame[0] >> 4) == 3:
                return frame[1], frame[2]
        sys.exit("no ISO-TP flow control received — ECU not answering multi-frame")

    def _recv_response(self) -> bytes | None:
        deadline = time.time() + self.timeout
        frame = self.next_rx_frame(deadline)
        if frame is None:
            return None
        pci = frame[0] >> 4
        if pci == 0:
            return frame[1:1 + frame[0]]
        if pci == 1:
            # Spec: receiver must grant flow control before the ECU sends CFs.
            self.send_frame(bytes([0x30, 0x00, 0x0A]))  # BS=0 (send all), STmin 10 ms
            total = ((frame[0] & 0x0F) << 8) | frame[1]
            data = bytearray(frame[2:8])
            while len(data) < total:
                cf = self.next_rx_frame(deadline)
                if cf is None:
                    sys.exit("multi-frame response truncated")
                data += cf[1:]
            return bytes(data[:total])
        sys.exit(f"unexpected PCI 0x{pci:X} in response")

    @staticmethod
    def _stmin_seconds(v: int) -> float:
        if v <= 0x7F:
            return v / 1000.0            # milliseconds
        if 0xF1 <= v <= 0xF9:
            return (v - 0xF0) / 10000.0  # 100 µs units
        return 0.0                       # 0xF0 / 0xFA-0xFF reserved


def decode_response(resp: bytes | None, service: int, sub: int) -> tuple[str, bool]:
    """Returns (human verdict, is_positive)."""
    if resp is None:
        return "NO RESPONSE: wrong bus/address, ECU asleep, or gateway filtering. " \
               "Do NOT retry blindly — verify addressing first.", False
    if resp[0] == (0x40 | service):
        return f"positive response ({resp.hex(' ')})", True
    if resp[0] == 0x7F and len(resp) >= 3 and resp[1] == service:
        nrc = resp[2]
        name = NRC_NAMES.get(nrc, f"unknown NRC 0x{nrc:02X}")
        verdict = VERDICTS.get(nrc, f"negative response: {name}.")
        return f"NRC 0x{nrc:02X} {name} — {verdict}", False
    return f"unexpected response: {resp.hex(' ')}", False


class PandaTransport:
    def __init__(self, bus: int, tx_addr: int):
        try:
            from panda import Panda  # noqa: import at use so --selftest needs no panda
        except ImportError:
            sys.exit("panda package not installed — see https://github.com/commaai/panda")
        self.p = Panda()
        self.p.set_can_loopback(False)
        self.bus = bus
        self.tx_addr = tx_addr

    def send(self, addr: int, data: bytes) -> None:
        self.p.can_send(addr, data.ljust(8, b"\x00"), self.bus)

    def frames(self):
        while True:
            for addr, _trash, dat, _bus in self.p.can_recv():
                if addr == self.tx_addr:
                    continue  # our own echo
                yield addr, bytes(dat)


def probe(args) -> int:
    tx, rx = resolve_addrs(args)
    if args.method == "eps-boot":
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        dec = Cipher(algorithms.AES(EPS_BOOT_SA_ROOT), modes.ECB()).decryptor()
        key = dec.update(bytes(16)) + dec.finalize()
        key_source = "EPS boot SA root (published constant)"
    else:
        key, key_source = resolve_key(args, tx, rx)
    print(f"addrs: tx=0x{tx:X} rx=0x{rx:X} bus={args.bus} "
          f"session=0x{args.session:02X} method={args.method} "
          f"(key source: {key_source}, not displayed)")

    transport = PandaTransport(args.bus, tx)
    frame_iter = transport.frames()

    def send_frame(data: bytes) -> None:
        transport.send(tx, data)

    def next_rx_frame(deadline: float):
        while time.time() < deadline:
            for addr, dat in frame_iter:
                if addr != rx:
                    continue
                # Skip tester-present replies (7E xx, or 7F 3E) — they share the
                # rx CAN ID and must never be mistaken for a UDS response.
                if dat[0] == 0x7E or (dat[0] == 0x7F and dat[1:2] == b"\x3e"):
                    continue
                return dat
            time.sleep(0.005)
        return None

    isotp = IsoTp(send_frame, next_rx_frame)

    stop = threading.Event()

    def tester_present():
        while not stop.is_set():
            transport.send(tx, bytes([0x3E, 0x80]))
            stop.wait(2.0)

    # 1) diagnostic session
    resp = isotp.request(bytes([0x10, args.session]))
    text, ok = decode_response(resp, 0x10, args.session)
    print(f"[10 {args.session:02X}] {text}")
    if not ok:
        return 1

    tp = threading.Thread(target=tester_present, daemon=True)
    tp.start()

    # 2) seed — eps-boot mode requests it WITH a 16-byte zero payload
    seed_req = bytes([0x27, 0x01]) + (bytes(16) if args.method == "eps-boot" else b"")
    resp = isotp.request(seed_req)
    text, ok = decode_response(resp, 0x27, 0x01)
    print(f"[27 01] {text}")
    if not ok or resp is None:
        stop.set()
        return 1
    seed = resp[2:]
    print(f"        seed: {seed.hex()} ({len(seed)} bytes)")

    # 3) key
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    key_resp = enc.update(seed) + enc.finalize()

    # 4) key reply — exactly one attempt
    resp = isotp.request(bytes([0x27, 0x02]) + key_resp)
    stop.set()
    text, ok = decode_response(resp, 0x27, 0x02)
    print(f"[27 02] {text}" + (" — SESSION UNLOCKED" if ok else ""))
    return 0 if ok else 1


# ---------------------------------------------------------------- self test

class FakePanda:
    """Scripted ECU for --selftest: records sends, plays responses.

    Response entries: (uds-prefix, frames, stray-frames). Stray frames are
    queued BEFORE the scripted response to prove filtering (e.g. a stray
    tester-present reply sharing the rx CAN ID).
    """

    def __init__(self, responses):
        self.responses = responses
        self.rx_queue: list[tuple[int, int, bytes, int]] = []
        self.sent: list[bytes] = []
        self.sent_addrs: list[int] = []

    def set_can_loopback(self, _v):
        pass

    def can_send(self, addr, dat, bus):
        data = bytes(dat)
        self.sent.append(data)
        self.sent_addrs.append(addr)
        if data[0] >> 4 == 1:  # first frame -> ECU emits flow control
            self.rx_queue.append((0x18DAF16D, 0, bytes([0x30, 0x08, 0x0A]).ljust(8, b"\x00"), 0))
        uds = data[2:] if data[0] >> 4 == 1 else data[1:]
        for i, (prefix, out, strays) in enumerate(self.responses):
            if uds.startswith(prefix):
                del self.responses[i]
                frames = list(strays or []) + (out if isinstance(out, list) else [out])
                for f in frames:
                    self.rx_queue.append((0x18DAF16D, 0, f.ljust(8, b"\x00"), 0))
                return

    def can_recv(self):
        out, self.rx_queue = self.rx_queue[:1], self.rx_queue[1:]
        return out


def selftest() -> int:
    seed = bytes(range(16))
    wk = bytes(16)
    tmp = Path("/tmp/_uds_selftest_key.hex")
    tmp.write_text("00" * 16)

    long_resp = bytes([0x67, 0x01]) + seed  # 18 bytes -> multi-frame
    ff = bytes([0x10 | ((len(long_resp) >> 8) & 0x0F), len(long_resp) & 0xFF]) + long_resp[:6]
    cf1 = bytes([0x21]) + long_resp[6:13]
    cf2 = bytes([0x22]) + long_resp[13:18]

    scenarios = [
        ("happy path (multi-frame seed response + stray tester-present reply)", [
            (b"\x10\x03", bytes([0x06, 0x50, 0x03]), None),
            (b"\x27\x01", [ff, cf1, cf2], [bytes([0x7E, 0x00])]),
            (b"\x27\x02", bytes([0x02, 0x67, 0x02]), None),
        ], 0),
        ("invalid key", [
            (b"\x10\x03", bytes([0x06, 0x50, 0x03]), None),
            (b"\x27\x01", [ff, cf1, cf2], None),
            (b"\x27\x02", bytes([0x03, 0x7F, 0x27, 0x35]), None),
        ], 1),
        ("lockout", [
            (b"\x10\x03", bytes([0x06, 0x50, 0x03]), None),
            (b"\x27\x01", [ff, cf1, cf2], None),
            (b"\x27\x02", bytes([0x03, 0x7F, 0x27, 0x36]), None),
        ], 1),
        ("embedded-key resolution (camera DiagID, no --key-file)", [
            (b"\x10\x03", bytes([0x06, 0x50, 0x03]), None),
            (b"\x27\x01", [ff, cf1, cf2], None),
            (b"\x27\x02", bytes([0x02, 0x67, 0x02]), None),
        ], 0),
        ("eps-boot mode (zero-payload seed request, root-derived key)", [
            (b"\x10\x03", bytes([0x06, 0x50, 0x03]), None),
            (b"\x27\x01", [ff, cf1, cf2], None),
            (b"\x27\x02", bytes([0x02, 0x67, 0x02]), None),
        ], 0),
    ]
    import types
    failures = 0
    for name, responses, want_rc in scenarios:
        fake = FakePanda(responses)
        module = types.SimpleNamespace(Panda=lambda: fake)
        saved = sys.modules.get("panda")
        sys.modules["panda"] = module
        args = types.SimpleNamespace(
            diagid=None, tx_addr=0x18DA6DF1, rx_addr=0x18DAF16D, bus=0,
            session=0x03, key_file=str(tmp), timeout=2.0, method="cuw")
        if name.startswith("embedded-key"):
            args.key_file = None
            args.diagid = "07506D"
        if name.startswith("eps-boot"):
            args.key_file = None
            args.method = "eps-boot"
        print(f"--- selftest: {name} ---")
        rc = probe(args)
        sys.modules["panda"] = saved
        saw_ff = any(f[0] >> 4 == 1 for f in fake.sent)
        saw_cf = any(f[0] >> 4 == 2 for f in fake.sent)
        saw_fc = any(f[0] >> 4 == 3 for f in fake.sent)  # FC granted for received multi-frame
        zero_seed_req = any(
            (f[0] >> 4 == 1 and f[2:4] == b"\x27\x01" and f[4:8] == bytes(4))
            or (f[0] >> 4 == 0 and f[1:3] == b"\x27\x01" and f[3:7] == bytes(4))
            for f in fake.sent)
        status = "OK" if rc == want_rc and saw_ff and saw_cf and saw_fc else "FAIL"
        if name.startswith("eps-boot") and not zero_seed_req:
            status = "FAIL (no zero-payload seed request)"
        if status == "FAIL":
            failures += 1
        print(f"    rc={rc} (want {want_rc}), ISO-TP FF/CF sent: {saw_ff}/{saw_cf}, "
              f"FC granted for rx multi-frame: {saw_fc}, "
              f"zero-payload seed request: {zero_seed_req if name.startswith('eps-boot') else 'n/a'} "
              f"-> {status}")
    tmp.unlink(missing_ok=True)
    print(f"SELFTEST {'PASSED' if failures == 0 else f'FAILED ({failures})'}")
    return 0 if failures == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--diagid", help="Techstream DiagID, e.g. 0750AB -> tx 0x18DAABF1 / rx 0x18DAF1AB")
    ap.add_argument("--tx-addr", type=lambda x: int(x, 16), help="request CAN ID (hex)")
    ap.add_argument("--rx-addr", type=lambda x: int(x, 16), help="response CAN ID (hex)")
    ap.add_argument("--bus", type=int, default=0, help="panda CAN bus (default 0)")
    ap.add_argument("--session", type=lambda x: int(x, 16), default=0x03,
                    help="diagnostic session for 0x10 (hex, default 03)")
    ap.add_argument("--method", choices=["cuw", "eps-boot"], default="cuw",
                    help="key derivation: cuw = calibration-file derivation "
                         "(embedded keys/--key-file); eps-boot = published EPS "
                         "boot SA root with zero-payload seed request "
                         "(proven on SecOC-era Toyota EPS)")
    ap.add_argument("--key-file", help="file with the working key, 32 hex chars")
    ap.add_argument("--selftest", action="store_true", help="run against a mock ECU, no hardware")
    args = ap.parse_args()

    if args.selftest:
        return selftest()
    if not args.key_file and not (args.diagid and args.diagid.strip().upper() in EMBEDDED_KEYS):
        sys.exit("no --key-file and --diagid does not resolve to an embedded key")
    return probe(args)


if __name__ == "__main__":
    sys.exit(main())
