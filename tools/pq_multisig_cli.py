#!/usr/bin/env python3
"""
Off-chain NIST FIPS 205 SLH-DSA-SHA2-128s CLI & digest engine for PQMultisigWallet.

Zero external dependencies (Python 3 stdlib only). Computes SHA-256 domain-separated
digests identical to PQMultisigWalletPOC / PQMultisigWalletOptimized on EVM.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys
from typing import Dict, List, Sequence, Tuple

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import slhdsa_128s as slh

# Exact FIPS 205 context strings (MUST match Solidity contracts byte-for-byte)
CTX_PROPOSAL = b"PQMultisig:v1:Proposal"
CTX_DIRECT = b"PQMultisig:v1:Direct"
CTX_CANCEL = b"PQMultisig:v1:Cancel"
CTX_PAUSE = b"PQMultisig:v1:EmergencyPause"
CTX_ERC1271 = b"PQMultisig:v1:ERC1271"

# Exact SHA-256 typehashes (MUST match Solidity contracts byte-for-byte)
TYPEHASH_DOMAIN = hashlib.sha256(b"PQMultisigDomain(uint256 chainId,address wallet)").digest()
TYPEHASH_CALL = hashlib.sha256(
    b"CallSpec(address target,uint256 value,uint256 minGas,bytes32 dataHash)"
).digest()
TYPEHASH_ACTION = hashlib.sha256(
    b"Action(uint8 kind,uint256 callsLength,bytes32 callsHash,bytes32 signerA,bytes32 signerB,uint64 param)"
).digest()
TYPEHASH_PROPOSAL = hashlib.sha256(
    b"Proposal(bytes32 domainSeparator,uint64 epoch,uint64 proposalId,bytes32 actionHash,uint64 deadline)"
).digest()
TYPEHASH_DIRECT = hashlib.sha256(
    b"Direct(bytes32 domainSeparator,uint64 epoch,uint64 directNonce,bytes32 actionHash,uint64 deadline)"
).digest()
TYPEHASH_CANCEL = hashlib.sha256(
    b"Cancel(bytes32 domainSeparator,uint64 epoch,uint64 proposalId,uint64 deadline)"
).digest()
TYPEHASH_PAUSE = hashlib.sha256(
    b"EmergencyPause(bytes32 domainSeparator,uint64 epoch,uint64 pauseNonce,uint64 deadline)"
).digest()
TYPEHASH_ERC1271 = hashlib.sha256(
    b"ERC1271(bytes32 domainSeparator,uint64 epoch,bytes32 hash)"
).digest()

KIND_MAP = {
    "CALL": 0,
    "BATCH_CALL": 1,
    "ADD_SIGNER": 2,
    "REMOVE_SIGNER": 3,
    "REPLACE_SIGNER": 4,
    "SET_THRESHOLD": 5,
    "SET_PAUSE_THRESHOLD": 6,
    "SET_EXECUTION_DELAY": 7,
    "SET_PAUSED": 8,
}


def _u256(val: int) -> bytes:
    if val < 0 or val >= (1 << 256):
        raise ValueError(f"uint256 out of range: {val}")
    return val.to_bytes(32, "big")


def _addr(addr_hex: str) -> bytes:
    raw = bytes.fromhex(addr_hex.removeprefix("0x"))
    if len(raw) != 20:
        raise ValueError(f"Invalid EVM address length: {addr_hex}")
    return b"\x00" * 12 + raw


def _b32(hex_str: str) -> bytes:
    raw = bytes.fromhex(hex_str.removeprefix("0x"))
    if len(raw) != 32:
        raise ValueError(f"Expected 32 bytes, got {len(raw)}")
    return raw


def domain_separator(chain_id: int, wallet: str) -> bytes:
    return hashlib.sha256(TYPEHASH_DOMAIN + _u256(chain_id) + _addr(wallet)).digest()


def hash_call(target: str, value: int, min_gas: int, data: bytes) -> bytes:
    data_hash = hashlib.sha256(data).digest()
    return hashlib.sha256(
        TYPEHASH_CALL + _addr(target) + _u256(value) + _u256(min_gas) + data_hash
    ).digest()


def hash_action(
    kind: int,
    calls: Sequence[Tuple[str, int, int, bytes]] = (),
    signer_a: bytes = b"\x00" * 32,
    signer_b: bytes = b"\x00" * 32,
    param: int = 0,
) -> bytes:
    if len(signer_a) != 32 or len(signer_b) != 32:
        raise ValueError("signerA and signerB must be 32 bytes")
    concat = b"".join(hash_call(t, v, mg, d) for (t, v, mg, d) in calls)
    calls_hash = hashlib.sha256(concat).digest()
    return hashlib.sha256(
        TYPEHASH_ACTION
        + _u256(kind)
        + _u256(len(calls))
        + calls_hash
        + signer_a
        + signer_b
        + _u256(param)
    ).digest()


def proposal_digest(
    chain_id: int, wallet: str, epoch: int, proposal_id: int, action_hash: bytes, deadline: int
) -> bytes:
    return hashlib.sha256(
        TYPEHASH_PROPOSAL
        + domain_separator(chain_id, wallet)
        + _u256(epoch)
        + _u256(proposal_id)
        + action_hash
        + _u256(deadline)
    ).digest()


def direct_digest(
    chain_id: int, wallet: str, epoch: int, direct_nonce: int, action_hash: bytes, deadline: int
) -> bytes:
    return hashlib.sha256(
        TYPEHASH_DIRECT
        + domain_separator(chain_id, wallet)
        + _u256(epoch)
        + _u256(direct_nonce)
        + action_hash
        + _u256(deadline)
    ).digest()


def cancel_digest(chain_id: int, wallet: str, epoch: int, proposal_id: int, deadline: int) -> bytes:
    return hashlib.sha256(
        TYPEHASH_CANCEL
        + domain_separator(chain_id, wallet)
        + _u256(epoch)
        + _u256(proposal_id)
        + _u256(deadline)
    ).digest()


def pause_digest(chain_id: int, wallet: str, epoch: int, pause_nonce: int, deadline: int) -> bytes:
    return hashlib.sha256(
        TYPEHASH_PAUSE
        + domain_separator(chain_id, wallet)
        + _u256(epoch)
        + _u256(pause_nonce)
        + _u256(deadline)
    ).digest()


def erc1271_digest(chain_id: int, wallet: str, epoch: int, msg_hash: bytes) -> bytes:
    return hashlib.sha256(
        TYPEHASH_ERC1271 + domain_separator(chain_id, wallet) + _u256(epoch) + msg_hash
    ).digest()


def pack_erc1271_signatures(proofs: Sequence[Tuple[bytes, bytes]]) -> bytes:
    """Canonical non-ABI packed EIP-1271 encoding: uint8(count) || (pk[32] || sig[7856])*."""
    if len(proofs) == 0 or len(proofs) > 64:
        raise ValueError("proof count must be in [1, 64]")
    out = bytearray([len(proofs)])
    for pk, sig in proofs:
        if len(pk) != slh.PK_BYTES or len(sig) != slh.SIG_BYTES:
            raise ValueError("Invalid pk or sig length")
        out.extend(pk)
        out.extend(sig)
    return bytes(out)


def _cmd_keygen(args: argparse.Namespace) -> None:
    if args.seed:
        seed_bytes = hashlib.sha512(args.seed.encode()).digest()
        sk, pk = slh.slh_keygen_internal(seed_bytes[0:16], seed_bytes[16:32], seed_bytes[32:48])
    else:
        sk, pk = slh.slh_keygen()
    obj = {
        "algorithm": "SLH-DSA-SHA2-128s",
        "standard": "NIST FIPS 205",
        "publicKey": "0x" + pk.hex(),
        "secretKey": "0x" + sk.hex(),
    }
    if args.out:
        p = pathlib.Path(args.out)
        p.write_text(json.dumps(obj, indent=2) + "\n")
        p.chmod(0o600)
        print(f"Wrote keypair to {p} (chmod 0600). Public key: {obj['publicKey']}")
    else:
        print(json.dumps(obj, indent=2))


def _cmd_sign(args: argparse.Namespace) -> None:
    sk_data = json.loads(pathlib.Path(args.keyfile).read_text())
    sk = bytes.fromhex(sk_data["secretKey"].removeprefix("0x"))
    pk = bytes.fromhex(sk_data["publicKey"].removeprefix("0x"))
    digest = _b32(args.digest)
    ctx_map = {
        "proposal": CTX_PROPOSAL,
        "direct": CTX_DIRECT,
        "cancel": CTX_CANCEL,
        "pause": CTX_PAUSE,
        "erc1271": CTX_ERC1271,
    }
    ctx = ctx_map[args.context]
    sig = slh.slh_sign(digest, ctx, sk, hedged=not args.deterministic)
    assert slh.slh_verify(digest, sig, ctx, pk), "Self-verification failed!"
    out = {
        "algorithm": "SLH-DSA-SHA2-128s",
        "context": ctx.decode(),
        "digest": "0x" + digest.hex(),
        "publicKey": "0x" + pk.hex(),
        "signature": "0x" + sig.hex(),
    }
    print(json.dumps(out, indent=2))


def _cmd_verify(args: argparse.Namespace) -> None:
    pk = _b32(args.pubkey)
    digest = _b32(args.digest)
    sig = bytes.fromhex(args.signature.removeprefix("0x"))
    ctx = args.context.encode()
    ok = slh.slh_verify(digest, sig, ctx, pk)
    print("VALID" if ok else "INVALID")
    sys.exit(0 if ok else 1)


def main() -> None:
    parser = argparse.ArgumentParser(description="PQMultisig SLH-DSA-SHA2-128s CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_kg = sub.add_parser("keygen", help="Generate an SLH-DSA-SHA2-128s keypair")
    p_kg.add_argument("--seed", help="Optional deterministic test seed (DO NOT use in production)")
    p_kg.add_argument("--out", help="Write keypair JSON file with mode 0600")
    p_kg.set_defaults(func=_cmd_keygen)

    p_sign = sub.add_parser("sign", help="Sign a 32-byte digest with a wallet context")
    p_sign.add_argument("--keyfile", required=True)
    p_sign.add_argument("--digest", required=True)
    p_sign.add_argument("--context", choices=["proposal", "direct", "cancel", "pause", "erc1271"], required=True)
    p_sign.add_argument("--deterministic", action="store_true", help="Use deterministic FIPS 205 signing")
    p_sign.set_defaults(func=_cmd_sign)

    p_ver = sub.add_parser("verify", help="Verify an SLH-DSA-SHA2-128s signature")
    p_ver.add_argument("--pubkey", required=True)
    p_ver.add_argument("--digest", required=True)
    p_ver.add_argument("--context", required=True)
    p_ver.add_argument("--signature", required=True)
    p_ver.set_defaults(func=_cmd_verify)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
