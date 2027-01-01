#!/usr/bin/env python3
"""
e0c_wipe_ephemeral_edit.py -- E0c: erase the one-time secret after login.

Why: the Tamarin forward-secrecy lemmas assume ephemeral secrets never leak,
but the firmware kept e_d in static RAM after the session key was derived.
Whoever read that RAM later could recompute the session key from a recorded
MSG_2, even if the session key itself had been deleted.

  * contiki/device_auth.c: wipe() (volatile, so the compiler cannot drop it).
    The shared secret is wiped as soon as HKDF has used it; the whole handshake
    state (e_d and the MSG_1 hash) is wiped only on SUCCESS. A forged or
    broken MSG_2 leaves the state alone, so the genuine one still works.
    With the state gone, any further MSG_2 fails (AUTH_ERR_VERIFY).
  * contiki/device_auth.h: comment only.
  * contiki/test/host/test_main.c: reports a key only if the state is all zero.
  * contiki/test/host/host_test.py: bad MSG_2s now come BEFORE the good one
    (after it they would be refused for the wrong reason); a second good MSG_2
    must be refused; the T2 key check uses a fresh device run per MSG_2.

Not covered: copies micro-ecc and HKDF leave in their own stack frames.
No change to any message byte or to the protocol.

Run from the repo root (~/Desktop/FYP).

    python3 scripts/e0c_wipe_ephemeral_edit.py --diff
    python3 scripts/e0c_wipe_ephemeral_edit.py --apply

Every edit must match exactly once; otherwise nothing is written. Refuses to
run twice (detects wipe() in contiki/device_auth.c).
"""
import difflib
import sys
from pathlib import Path

ROOT = Path.cwd()
C, H = "contiki/device_auth.c", "contiki/device_auth.h"
TM, HT = "contiki/test/host/test_main.c", "contiki/test/host/host_test.py"
FILES = [C, H, TM, HT]
EDITS = []


def lit(f, label, old, new):
    EDITS.append((f, label, old, new))


lit(C, "add wipe()",
    "/* ---------------------------------------------------------------------------\n"
    " * device_auth_process_msg2\n",
    "/* Erase a secret. volatile: a plain memset() of memory that is never read\n"
    " * again may be removed by the compiler. */\n"
    "static void wipe(void *p, size_t len)\n"
    "{\n"
    "    volatile uint8_t *b = p;\n"
    "\n"
    "    while(len--) {\n"
    "        *b++ = 0;\n"
    "    }\n"
    "}\n"
    "\n"
    "/* ---------------------------------------------------------------------------\n"
    " * device_auth_process_msg2\n")

lit(C, "wipe shared secret after HKDF; wipe state on success",
    "        session_key,   AUTH_SESSION_KEY_LEN\n"
    "    );\n",
    "        session_key,   AUTH_SESSION_KEY_LEN\n"
    "    );\n"
    "    wipe(shared_secret, sizeof(shared_secret));\n"
    "    if(ret == 0) {\n"
    "        /* Forward secrecy: e_d has done its job. Only on success: a forged\n"
    "         * MSG_2 must not cost us the state the genuine one needs. */\n"
    "        wipe(state, sizeof(*state));\n"
    "    }\n")

lit(H, "state comment",
    " *   e_d        ephemeral private key, needed for ECDH when MSG_2 arrives.\n",
    " *   e_d        ephemeral private key, needed for ECDH when MSG_2 arrives.\n"
    " *              The whole state is wiped once the session key is derived.\n")

lit(TM, "key only counts if the state was wiped",
    "if(r==0)hex(\"KEY\",key,16); else",
    "int left=0; for(size_t i=0;i<sizeof st;i++) left|=((const uint8_t*)&st)[i];\n"
    "    if(r==0&&left){ printf(\"ERR2 state-not-wiped\\n\"); fflush(stdout); }\n"
    "    else if(r==0)hex(\"KEY\",key,16); else")

lit(HT, "bad MSG_2s first, then good, then good again",
    'cases = [msg2_for(m1b), msg2_for(m1b, "flip_sig"), msg2_for(m1b, "drop_nonce")]\n',
    'good = msg2_for(m1b)\n'
    '            cases = [msg2_for(m1b, "flip_sig"), msg2_for(m1b, "drop_nonce"), good, good]\n')
lit(HT, "key position",
    'if out2[2] != f"KEY {cases[0][1].hex()}":\n'
    '                fails.append(f"seed {seed}: session key != gateway\'s")\n'
    '            if out2[3:5] != ["ERR2 -3", "ERR2 -2"]:\n'
    '                fails.append(f"seed {seed}: bad MSG_2 not rejected as expected: {out2[3:5]}")\n',
    'if out2[2:4] != ["ERR2 -3", "ERR2 -2"]:\n'
    '                fails.append(f"seed {seed}: bad MSG_2 not rejected as expected: {out2[2:4]}")\n'
    '            if out2[4] != f"KEY {good[1].hex()}":\n'
    '                fails.append(f"seed {seed}: no gateway key after bad MSG_2s, or state not wiped: {out2[4][:24]}")\n'
    '            if out2[5] != "ERR2 -3":\n'
    '                fails.append(f"seed {seed}: MSG_2 accepted after the state was wiped")\n')
lit(HT, "T2: fresh device run per MSG_2",
    'keys = run("host", 101, "testrng", first.msg2_bytes.hex() + "\\n" + again.msg2_bytes.hex() + "\\n")\n',
    'keys = [run("host", 101, "testrng", m.hex() + "\\n") for m in (first.msg2_bytes, again.msg2_bytes)]\n')
lit(HT, "T2: check both runs",
    "keys is not None and keys[2:4] == [want, want])",
    "all(k is not None and k[2:3] == [want] for k in keys))")

lit(HT, "summary line: 4 MSG_2 cases", "3 MSG_2 cases", "4 MSG_2 cases")


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in ("--diff", "--apply"):
        print(__doc__)
        return 2
    for f in FILES:
        if not (ROOT / f).exists():
            print(f"ABORT: {f} not found (run from the repo root)")
            return 1
    original = {f: (ROOT / f).read_text() for f in FILES}
    if "static void wipe(" in original[C]:
        print("ABORT: already applied (wipe() is in contiki/device_auth.c).")
        return 1
    edited, bad = dict(original), 0
    for f, label, old, new in EDITS:
        got = edited[f].count(old)
        print(f"  [{'ok ' if got == 1 else 'BAD'}] {f}: {label}  (found {got})")
        if got == 1:
            edited[f] = edited[f].replace(old, new)
        else:
            bad += 1
    if bad:
        print(f"\nABORT: {bad} edit(s) did not match exactly; NOTHING was written.")
        return 1
    if sys.argv[1] == "--diff":
        for f in FILES:
            sys.stdout.writelines(difflib.unified_diff(
                original[f].splitlines(True), edited[f].splitlines(True), f"a/{f}", f"b/{f}"))
        print("\n(diff only: nothing written)")
        return 0
    for f in FILES:
        (ROOT / f).write_text(edited[f])
        print(f"  wrote {f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
