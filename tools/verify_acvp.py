#!/usr/bin/env python3
"""Validate Python SLH-DSA-SHA2-128s implementation against official NIST FIPS 205 ACVP test vectors."""

from __future__ import annotations

import json
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import slhdsa_128s as slh

ACVP_DIR = pathlib.Path(__file__).resolve().parent.parent / "test" / "vectors" / "acvp"


def test_keygen() -> int:
    data = json.loads((ACVP_DIR / "sha2_128s_keyGen.json").read_text())
    passed = 0
    for g in data["testGroups"]:
        for t in g["tests"]:
            sk, pk = slh.slh_keygen_internal(
                bytes.fromhex(t["skSeed"]),
                bytes.fromhex(t["skPrf"]),
                bytes.fromhex(t["pkSeed"]),
            )
            if sk.hex().upper() != t["sk"].upper():
                raise RuntimeError(f"keyGen tcId={t['tcId']} sk mismatch")
            if pk.hex().upper() != t["pk"].upper():
                raise RuntimeError(f"keyGen tcId={t['tcId']} pk mismatch")
            passed += 1
    print(f"[PASS] NIST ACVP keyGen: {passed}/{passed}")
    return passed


def test_sigver() -> int:
    data = json.loads((ACVP_DIR / "sha2_128s_sigVer.json").read_text())
    passed = 0
    for g in data["testGroups"]:
        if g.get("preHash") == "preHash":
            continue
        iface = g["signatureInterface"]
        for t in g["tests"]:
            pk = bytes.fromhex(t["pk"])
            msg = bytes.fromhex(t["message"])
            sig = bytes.fromhex(t["signature"])
            expected = bool(t["testPassed"])
            if iface == "external":
                ctx = bytes.fromhex(t.get("context", ""))
                actual = slh.slh_verify(msg, sig, ctx, pk)
            else:
                actual = slh.slh_verify_internal(msg, sig, pk)
            if actual != expected:
                raise RuntimeError(
                    f"sigVer tgId={g['tgId']} tcId={t['tcId']} expected={expected} actual={actual}"
                )
            passed += 1
    print(f"[PASS] NIST ACVP sigVer (external/pure + internal): {passed}/{passed}")
    return passed


def test_siggen() -> int:
    data = json.loads((ACVP_DIR / "sha2_128s_sigGen.json").read_text())
    passed = 0
    for g in data["testGroups"]:
        if g.get("preHash") == "preHash":
            continue
        iface = g["signatureInterface"]
        det = g["deterministic"]
        for t in g["tests"]:
            sk = bytes.fromhex(t["sk"])
            msg = bytes.fromhex(t["message"])
            expected_sig = bytes.fromhex(t["signature"])
            addrnd = None if det else bytes.fromhex(t["additionalRandomness"])
            if iface == "external":
                ctx = bytes.fromhex(t.get("context", ""))
                actual_sig = slh.slh_sign(msg, ctx, sk, addrnd=addrnd, hedged=not det)
                if not slh.slh_verify(msg, actual_sig, ctx, sk[32:64]):
                    raise RuntimeError(f"sigGen self-verify failed tgId={g['tgId']} tcId={t['tcId']}")
            else:
                actual_sig = slh.slh_sign_internal(msg, sk, addrnd=addrnd)
                if not slh.slh_verify_internal(msg, actual_sig, sk[32:64]):
                    raise RuntimeError(f"sigGen internal self-verify failed tgId={g['tgId']} tcId={t['tcId']}")
            if actual_sig != expected_sig:
                raise RuntimeError(f"sigGen tgId={g['tgId']} tcId={t['tcId']} sig mismatch")
            passed += 1
    print(f"[PASS] NIST ACVP sigGen (external/pure + internal, det + hedged): {passed}/{passed}")
    return passed


if __name__ == "__main__":
    t0 = time.time()
    n1 = test_keygen()
    n2 = test_sigver()
    n3 = test_siggen()
    print(f"ALL {n1 + n2 + n3} OFFICIAL NIST FIPS 205 ACVP VECTORS PASSED in {time.time() - t0:.2f}s!")
