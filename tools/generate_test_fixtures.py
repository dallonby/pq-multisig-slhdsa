#!/usr/bin/env python3
"""
Generate real NIST FIPS 205 SLH-DSA-SHA2-128s cryptographic fixtures for Foundry tests.

Uses fixed test-only deterministic seeds (NEVER for production) and produces genuine
7,856-byte FIPS 205 signatures verified locally against our ACVP-validated verifier.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import slhdsa_128s as slh
import pq_multisig_cli as cli

OUT_FILE = pathlib.Path(__file__).resolve().parent.parent / "test" / "vectors" / "multisig_fixtures.json"

# Fixed deterministic addresses used via vm.etch / vm.deployCodeTo in Foundry tests
CHAIN_ID = 31337
WALLET_POC = "0x000000000000000000000000000000000000A111"
WALLET_OPT = "0x000000000000000000000000000000000000B222"
TARGET_RECIPIENT = "0x000000000000000000000000000000000000C333"
TARGET_RECEIVER = "0x000000000000000000000000000000000000D444"
DEADLINE = 1_800_000_000


def derive_keypair(label: str):
    h = hashlib.sha512(f"PQMultisigTestKey:{label}".encode()).digest()
    return slh.slh_keygen_internal(h[0:16], h[16:32], h[32:48])


def sign_det(digest: bytes, ctx: bytes, sk: bytes, salt_tag: str | None = None) -> bytes:
    if salt_tag is None:
        sig = slh.slh_sign(digest, ctx, sk, addrnd=None, hedged=False)
    else:
        rnd = hashlib.sha256(salt_tag.encode()).digest()[:16]
        sig = slh.slh_sign(digest, ctx, sk, addrnd=rnd, hedged=True)
    assert slh.slh_verify(digest, sig, ctx, sk[32:64])
    return sig


def build_wallet_suite(wallet_addr: str, keys):
    """Build real SLH-DSA signatures for all test flows bound to `wallet_addr`."""
    sks = [k[0] for k in keys]
    pks = [k[1] for k in keys]

    # 1. Single CALL action: send 1 ETH + call ping(42) on TARGET_RECEIVER
    # Selector ping(uint256) = 0x773acdef
    ping_calldata = bytes.fromhex("773acdef" + (42).to_bytes(32, "big").hex())
    act_call_hash = cli.hash_action(
        cli.KIND_MAP["CALL"],
        calls=[(TARGET_RECEIVER, 10**18, 50_000, ping_calldata)],
    )

    # 2. BATCH_CALL action: 2 calls (send 0.5 ETH to TARGET_RECIPIENT + ping(77) to TARGET_RECEIVER)
    ping77 = bytes.fromhex("773acdef" + (77).to_bytes(32, "big").hex())
    act_batch_hash = cli.hash_action(
        cli.KIND_MAP["BATCH_CALL"],
        calls=[
            (TARGET_RECIPIENT, 5 * 10**17, 0, b""),
            (TARGET_RECEIVER, 0, 50_000, ping77),
        ],
    )

    # 3. Governance actions
    act_add_signer3_hash = cli.hash_action(cli.KIND_MAP["ADD_SIGNER"], signer_a=pks[3])
    act_remove_signer2_hash = cli.hash_action(cli.KIND_MAP["REMOVE_SIGNER"], signer_a=pks[2])
    act_replace_s1_s4_hash = cli.hash_action(cli.KIND_MAP["REPLACE_SIGNER"], signer_a=pks[1], signer_b=pks[4])
    act_set_delay_hash = cli.hash_action(cli.KIND_MAP["SET_EXECUTION_DELAY"], param=3600)
    act_unpause_hash = cli.hash_action(cli.KIND_MAP["SET_PAUSED"], param=0)

    # --- Flow A: Staged proposalId=0 (epoch=1) for CALL (signed by signers 0, 1 + alt randomized signer 0) ---
    d_prop0 = cli.proposal_digest(CHAIN_ID, wallet_addr, 1, 0, act_call_hash, DEADLINE)
    sig_prop0_s0 = sign_det(d_prop0, cli.CTX_PROPOSAL, sks[0])
    sig_prop0_s0_alt = sign_det(d_prop0, cli.CTX_PROPOSAL, sks[0], salt_tag="rerandomized-dup")
    sig_prop0_s1 = sign_det(d_prop0, cli.CTX_PROPOSAL, sks[1])

    # --- Flow B: Atomic executeDirect (epoch=1, directNonce=0) for BATCH_CALL (signers 0, 1) ---
    d_dir0 = cli.direct_digest(CHAIN_ID, wallet_addr, 1, 0, act_batch_hash, DEADLINE)
    sig_dir0_s0 = sign_det(d_dir0, cli.CTX_DIRECT, sks[0])
    sig_dir0_s0_alt = sign_det(d_dir0, cli.CTX_DIRECT, sks[0], salt_tag="rerandomized-direct")
    sig_dir0_s1 = sign_det(d_dir0, cli.CTX_DIRECT, sks[1])

    # --- Flow C: Cancel proposalId=0 (epoch=1) (signers 0, 2) ---
    d_cancel0 = cli.cancel_digest(CHAIN_ID, wallet_addr, 1, 0, DEADLINE)
    sig_cancel0_s0 = sign_det(d_cancel0, cli.CTX_CANCEL, sks[0])
    sig_cancel0_s2 = sign_det(d_cancel0, cli.CTX_CANCEL, sks[2])

    # --- Flow D: Emergency pause (epoch=1, pauseNonce=0, pauseThreshold=1 -> signer 2) ---
    d_pause0 = cli.pause_digest(CHAIN_ID, wallet_addr, 1, 0, DEADLINE)
    sig_pause0_s2 = sign_det(d_pause0, cli.CTX_PAUSE, sks[2])

    # --- Flow E: Unpause via executeDirect while paused (epoch=1, directNonce=0 -> signers 0, 1) ---
    d_unpause_dir0 = cli.direct_digest(CHAIN_ID, wallet_addr, 1, 0, act_unpause_hash, DEADLINE)
    sig_unpause_dir0_s0 = sign_det(d_unpause_dir0, cli.CTX_DIRECT, sks[0])
    sig_unpause_dir0_s1 = sign_det(d_unpause_dir0, cli.CTX_DIRECT, sks[1])

    # --- Flow F: Governance REMOVE_SIGNER(s2) via executeDirect (epoch=1, directNonce=0 -> signers 0, 1) ---
    d_rem_s2_dir0 = cli.direct_digest(CHAIN_ID, wallet_addr, 1, 0, act_remove_signer2_hash, DEADLINE)
    sig_rem_s2_s0 = sign_det(d_rem_s2_dir0, cli.CTX_DIRECT, sks[0])
    sig_rem_s2_s1 = sign_det(d_rem_s2_dir0, cli.CTX_DIRECT, sks[1])

    # --- Flow G: Governance ADD_SIGNER(s3) via executeDirect (epoch=1, directNonce=0 -> signers 0, 1) ---
    d_add_s3_dir0 = cli.direct_digest(CHAIN_ID, wallet_addr, 1, 0, act_add_signer3_hash, DEADLINE)
    sig_add_s3_s0 = sign_det(d_add_s3_dir0, cli.CTX_DIRECT, sks[0])
    sig_add_s3_s1 = sign_det(d_add_s3_dir0, cli.CTX_DIRECT, sks[1])

    # --- Flow H: Governance SET_EXECUTION_DELAY(3600) via executeDirect (epoch=1, directNonce=0 -> signers 0, 1) ---
    d_delay_dir0 = cli.direct_digest(CHAIN_ID, wallet_addr, 1, 0, act_set_delay_hash, DEADLINE)
    sig_delay_s0 = sign_det(d_delay_dir0, cli.CTX_DIRECT, sks[0])
    sig_delay_s1 = sign_det(d_delay_dir0, cli.CTX_DIRECT, sks[1])

    # --- Flow I: EIP-1271 signature for msgHash (epoch=1 -> signers 0, 2) ---
    erc1271_msg = hashlib.sha256(b"Permit2:Swap:1000USDC").digest()
    d_1271 = cli.erc1271_digest(CHAIN_ID, wallet_addr, 1, erc1271_msg)
    sig_1271_s0 = sign_det(d_1271, cli.CTX_ERC1271, sks[0])
    sig_1271_s0_alt = sign_det(d_1271, cli.CTX_ERC1271, sks[0], salt_tag="rerandomized-1271")
    sig_1271_s2 = sign_det(d_1271, cli.CTX_ERC1271, sks[2])
    packed_1271_valid = cli.pack_erc1271_signatures([(pks[0], sig_1271_s0), (pks[2], sig_1271_s2)])
    packed_1271_dup = cli.pack_erc1271_signatures([(pks[0], sig_1271_s0), (pks[0], sig_1271_s0_alt)])

    # --- Flow J: Cross-context attack sig: sign d_dir0 using CTX_ERC1271 instead of CTX_DIRECT! ---
    sig_wrong_ctx_s0 = sign_det(d_dir0, cli.CTX_ERC1271, sks[0])

    # --- Flow K: Epoch-2 proposal (after REMOVE_SIGNER(s2) bumped epoch 1 -> 2) ---
    d_ep2_unpause = cli.direct_digest(CHAIN_ID, wallet_addr, 2, 1, act_unpause_hash, DEADLINE)
    sig_ep2_unpause_s0 = sign_det(d_ep2_unpause, cli.CTX_DIRECT, sks[0])
    sig_ep2_unpause_s1 = sign_det(d_ep2_unpause, cli.CTX_DIRECT, sks[1])

    return {
        "wallet": wallet_addr,
        "actionCallHash": "0x" + act_call_hash.hex(),
        "actionBatchHash": "0x" + act_batch_hash.hex(),
        "erc1271MsgHash": "0x" + erc1271_msg.hex(),
        "digestProp0": "0x" + d_prop0.hex(),
        "digestDir0": "0x" + d_dir0.hex(),
        "digestCancel0": "0x" + d_cancel0.hex(),
        "digestPause0": "0x" + d_pause0.hex(),
        "digest1271": "0x" + d_1271.hex(),
        "sigProp0S0": "0x" + sig_prop0_s0.hex(),
        "sigProp0S0Alt": "0x" + sig_prop0_s0_alt.hex(),
        "sigProp0S1": "0x" + sig_prop0_s1.hex(),
        "sigDir0S0": "0x" + sig_dir0_s0.hex(),
        "sigDir0S0Alt": "0x" + sig_dir0_s0_alt.hex(),
        "sigDir0S1": "0x" + sig_dir0_s1.hex(),
        "sigCancel0S0": "0x" + sig_cancel0_s0.hex(),
        "sigCancel0S2": "0x" + sig_cancel0_s2.hex(),
        "sigPause0S2": "0x" + sig_pause0_s2.hex(),
        "sigUnpauseDir0S0": "0x" + sig_unpause_dir0_s0.hex(),
        "sigUnpauseDir0S1": "0x" + sig_unpause_dir0_s1.hex(),
        "sigRemS2S0": "0x" + sig_rem_s2_s0.hex(),
        "sigRemS2S1": "0x" + sig_rem_s2_s1.hex(),
        "sigAddS3S0": "0x" + sig_add_s3_s0.hex(),
        "sigAddS3S1": "0x" + sig_add_s3_s1.hex(),
        "sigDelayS0": "0x" + sig_delay_s0.hex(),
        "sigDelayS1": "0x" + sig_delay_s1.hex(),
        "packed1271Valid": "0x" + packed_1271_valid.hex(),
        "packed1271Dup": "0x" + packed_1271_dup.hex(),
        "sigWrongCtxS0": "0x" + sig_wrong_ctx_s0.hex(),
        "sigEp2UnpauseS0": "0x" + sig_ep2_unpause_s0.hex(),
        "sigEp2UnpauseS1": "0x" + sig_ep2_unpause_s1.hex(),
    }


def main():
    from concurrent.futures import ProcessPoolExecutor

    t0 = time.time()
    print("Deriving 5 SLH-DSA-SHA2-128s test keypairs...")
    keys = [derive_keypair(f"signer-{i}") for i in range(5)]
    print(f"Keypairs derived in {time.time() - t0:.2f}s. Signing POC & Optimized wallet suites in parallel...")

    with ProcessPoolExecutor(max_workers=2) as pool:
        f_poc = pool.submit(build_wallet_suite, WALLET_POC, keys)
        f_opt = pool.submit(build_wallet_suite, WALLET_OPT, keys)
        poc_suite = f_poc.result()
        opt_suite = f_opt.result()

    out = {
        "chainId": CHAIN_ID,
        "deadline": DEADLINE,
        "targetRecipient": TARGET_RECIPIENT,
        "targetReceiver": TARGET_RECEIVER,
        "pubKeys": ["0x" + k[1].hex() for k in keys],
        "poc": poc_suite,
        "opt": opt_suite,
    }
    OUT_FILE.write_text(json.dumps(out, indent=2) + "\n")
    print(f"Wrote {OUT_FILE} ({OUT_FILE.stat().st_size // 1024} KB) in {time.time() - t0:.2f}s.")


if __name__ == "__main__":
    main()
