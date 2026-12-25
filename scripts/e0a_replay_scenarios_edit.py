#!/usr/bin/env python3
"""e0a_replay_scenarios_edit.py -- Fix 2 / E0a: add replay scenarios S6-S8 to
contiki/test/host/e2e_test.py.

Each new scenario starts from a genuine, completed session (MSG_1 produced by
the REAL device firmware, MSG_2 delivered, KCV matches), then an attacker
resends bytes to the gateway:

  S6  in-epoch replay of the identical MSG_1: RETRANSMISSION with the stored
      MSG_2, MAX_RESENDS (4) times, then REPLAY_DETECTED. One acceptance on the
      sheet throughout, no new session key.
  S7  same nonce_d, one signature bit flipped: REPLAY_DETECTED. A bad signature
      can never reach record(), so this reason proves the read-only lookup
      caught it before any signature check.
  S8  replay after the epoch rolls: empty sheet, signature fails against the
      new beacon -> SIGNATURE_INVALID, nothing accepted.

Also fixes a pre-existing fragility in S2: a failed gateway result made S2
call .hex() on None and crash the whole run instead of reporting [BAD].

Safety:
  * every anchor must occur exactly once, or NOTHING is written;
  * refuses to run if S6 is already present;
  * touches only contiki/test/host/e2e_test.py. No protocol code changes.

Usage (repo root):  python3 scripts/e0a_replay_scenarios_edit.py
"""
import sys
from pathlib import Path

TARGET = Path("contiki/test/host/e2e_test.py")

EDITS = [
    # 1. import MAX_RESENDS (the test asserts the cap, it does not hard-code 4)
    ("from src.beacon import Beacon, EpochState",
     "from src.beacon import MAX_RESENDS, Beacon, EpochState"),

    # 2. MSG_1 field keys, for S7's one-bit mutation
    ("from src.cert_info import encode_cert_info",
     "from src.cbor_codec import KEY_NONCE_D, KEY_SIGNATURE                       # noqa: E402\n"
     "from src.cert_info import encode_cert_info"),

    # 3. docstring: describe S6-S8
    ("     lines) is ignored; no MSG_1 without a beacon; the device still works afterwards\n"
     "Prints verdicts only.\n",
     "     lines) is ignored; no MSG_1 without a beacon; the device still works afterwards\n"
     "  S6 in-epoch replay of the firmware's own MSG_1 after a completed session:\n"
     "     RETRANSMISSION with the stored MSG_2, MAX_RESENDS times, then\n"
     "     REPLAY_DETECTED; one acceptance throughout, no new key\n"
     "  S7 same nonce_d, one signature bit flipped: REPLAY_DETECTED at the\n"
     "     read-only lookup (a bad signature can never reach record())\n"
     "  S8 replay after the epoch rolls: empty sheet, signature fails against the\n"
     "     new beacon: SIGNATURE_INVALID, nothing accepted\n"
     "Prints verdicts only (and, if S6-S8 fail, the reason codes observed).\n"),

    # 4. the scenarios, inserted just before the verdict loop
    ("        for label, ok in results.items():\n",
     '''        # ---- S6-S8: an attacker replays the firmware's own MSG_1 ----
        # Each starts from a genuine, completed session (real firmware MSG_1,
        # MSG_2 delivered, KCV matches). Then the attacker resends bytes.
        def completed_session():
            gw, clock = gateway(); dev = Device(exe)
            dev.send(beacon_line(gw.current_beacon()))
            m1 = msg1_of(dev.wait_for(r"^MSG1:", 10))
            res = gateway_process_msg1_build_msg2(keystore, m1, epoch_state=gw) if m1 else None
            ok = bool(res and res.success)
            if ok:
                dev.send("MSG2:" + res.msg2_bytes.hex())
                ok = dev.wait_for(r"^KCV:", 10) == f"KCV:{kcv(res.session_key)}"
            return gw, clock, dev, m1, res, ok

        def no_acceptance(rp, occupancy, gw):
            """Not a success, no key derived, sheet unchanged."""
            return (not rp.success) and rp.session_key is None and gw.occupancy == occupancy

        # ---- S6 in-epoch replay: T2 resends up to the cap, then refused ----
        gw, _, dev, m1, res, ok = completed_session()
        seq = []
        if ok:
            for _ in range(MAX_RESENDS + 1):
                rp = gateway_process_msg1_build_msg2(keystore, m1, epoch_state=gw)
                seq.append(rp.reason)
                ok = ok and no_acceptance(rp, 1, gw)
                if rp.reason is AuthFailureReason.RETRANSMISSION:
                    ok = ok and rp.msg2_bytes == res.msg2_bytes
            ok = ok and seq == ([AuthFailureReason.RETRANSMISSION] * MAX_RESENDS
                                + [AuthFailureReason.REPLAY_DETECTED])
        if not ok:
            print("    S6 reasons:", [s.name if s else None for s in seq])
        finish(dev, f"S6 in-epoch replay: RETRANSMISSION x{MAX_RESENDS} (stored MSG_2), "
                    "then REPLAY_DETECTED; one acceptance, no new key",
               ok, res.session_key if res else None)

        # ---- S7 same nonce_d, different bytes: caught before any signature check ----
        gw, _, dev, m1, res, ok = completed_session()
        rp = None
        if ok:
            fields = cbor2.loads(m1)
            sig = bytearray(fields[KEY_SIGNATURE]); sig[0] ^= 0x01
            fields[KEY_SIGNATURE] = bytes(sig)
            forged = cbor2.dumps(fields)
            ok = forged != m1 and fields[KEY_NONCE_D] == cbor2.loads(m1)[KEY_NONCE_D]
            rp = gateway_process_msg1_build_msg2(keystore, forged, epoch_state=gw)
            # A flipped signature can never pass verification, so it can never
            # reach record(). REPLAY_DETECTED therefore comes from the lookup.
            ok = ok and rp.reason is AuthFailureReason.REPLAY_DETECTED and no_acceptance(rp, 1, gw)
        if not ok and rp is not None:
            print("    S7 reason:", rp.reason)
        finish(dev, "S7 same nonce_d, one signature bit flipped: REPLAY_DETECTED "
                    "before the signature check; no new acceptance",
               ok, res.session_key if res else None)

        # ---- S8 cross-epoch replay: new epoch, empty sheet, signature fails ----
        gw, clock, dev, m1, res, ok = completed_session()
        rp = None
        if ok:
            clock.advance(EPOCH_S)
            rp = gateway_process_msg1_build_msg2(keystore, m1, epoch_state=gw)
            ok = rp.reason is AuthFailureReason.SIGNATURE_INVALID and no_acceptance(rp, 0, gw)
        if not ok and rp is not None:
            print("    S8 reason:", rp.reason)
        finish(dev, "S8 replay after the epoch rolls: SIGNATURE_INVALID against the "
                    "new beacon; nothing accepted",
               ok, res.session_key if res else None)

        for label, ok in results.items():
'''),

    # 5. eight scenarios now
    ("        good = len(results) == 5 and all(results.values())",
     "        good = len(results) == 8 and all(results.values())"),

    # 6. pre-existing S2 fragility: a failed gateway result has no MSG_2, and
    #    S2 called .hex() on it unconditionally, crashing the whole run instead
    #    of reporting [BAD]. Found by sabotaging the replay lookup.
    ('            dev.send("MSG2:" + r2.msg2_bytes.hex())\n',
     '            if r2.msg2_bytes is not None:                    # a failed result has no MSG_2\n'
     '                dev.send("MSG2:" + r2.msg2_bytes.hex())\n'),
]


def main() -> int:
    if not TARGET.is_file():
        print(f"ABORT: {TARGET} not found. Run from the repo root."); return 1
    text = TARGET.read_text()
    if "S6 in-epoch replay" in text:
        print("ABORT: S6 already present; this edit has been applied. Not running twice."); return 1
    for old, _ in EDITS:
        n = text.count(old)
        if n != 1:
            print(f"ABORT: anchor found {n} times (need exactly 1), nothing written:\n  {old.splitlines()[0]!r}")
            return 1
    for old, new in EDITS:
        text = text.replace(old, new, 1)
    tmp = TARGET.with_suffix(".py.tmp")
    tmp.write_text(text)
    tmp.replace(TARGET)
    print(f"OK: {len(EDITS)} edits applied to {TARGET}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
