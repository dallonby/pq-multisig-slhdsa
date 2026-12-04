#!/usr/bin/env python3
"""
Off-chain NIST FIPS 205 SLH-DSA-SHA2-128s CLI & digest engine for PQMultisigWallet.

Zero external dependencies (Python 3 stdlib only). Computes SHA-256 domain-separated
digests and content-addressed proposal IDs identical to PQMultisigWalletPOC /
PQMultisigWalletOptimized on EVM.

Security properties (hardened after adversarial red-team audit):
  - Exclusive O_CREAT | O_EXCL | O_NOFOLLOW 0o600 keyfile creation (no TOCTOU / symlink hijack)
  - Refuses to read keyfiles with group/other permissions (st_mode & 0o077 != 0)
  - Validates publicKey == secretKey[32:64] and non-assert runtime self-verification
  - Strict uint64 / uint256 / 32-byte / hex regex validation (never accepts bool or overflow)
  - Full structured digest & sign-action subcommands so signers inspect every field before signing
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import pathlib
import re
import stat
import sys
from typing import Any, Dict, List, Sequence, Tuple

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import slhdsa_128s as slh

# Exact FIPS 205 context strings (MUST match Solidity contracts byte-for-byte)
CTX_PROPOSAL = b"PQMultisig:v1:Proposal"
CTX_DIRECT = b"PQMultisig:v1:Direct"
CTX_CANCEL = b"PQMultisig:v1:Cancel"
CTX_PAUSE = b"PQMultisig:v1:EmergencyPause"
CTX_ERC1271 = b"PQMultisig:v1:ERC1271"

CTX_MAP = {
    "proposal": CTX_PROPOSAL,
    "direct": CTX_DIRECT,
    "cancel": CTX_CANCEL,
    "pause": CTX_PAUSE,
    "erc1271": CTX_ERC1271,
}

# Exact SHA-256 typehashes (MUST match Solidity contracts byte-for-byte)
TYPEHASH_DOMAIN = hashlib.sha256(b"PQMultisigDomain(uint256 chainId,address wallet)").digest()
TYPEHASH_CALL = hashlib.sha256(
    b"CallSpec(address target,uint256 value,uint256 minPreCallGas,bytes32 dataHash)"
).digest()
TYPEHASH_ACTION = hashlib.sha256(
    b"Action(uint8 kind,uint256 callsLength,bytes32 callsHash,bytes32 signerA,bytes32 signerB,uint64 param)"
).digest()
TYPEHASH_PROPOSAL_ID = hashlib.sha256(
    b"ProposalId(bytes32 domainSeparator,uint64 epoch,bytes32 actionHash,uint64 deadline,bytes32 salt)"
).digest()
TYPEHASH_PROPOSAL = hashlib.sha256(
    b"Proposal(bytes32 domainSeparator,uint64 epoch,bytes32 proposalId,bytes32 actionHash,uint64 deadline)"
).digest()
TYPEHASH_DIRECT = hashlib.sha256(
    b"Direct(bytes32 domainSeparator,uint64 epoch,uint64 directNonce,bytes32 actionHash,uint64 deadline)"
).digest()
TYPEHASH_CANCEL = hashlib.sha256(
    b"Cancel(bytes32 domainSeparator,uint64 epoch,bytes32 proposalId)"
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
VALID_KINDS = frozenset(KIND_MAP.values())
KIND_NAMES = {v: k for k, v in KIND_MAP.items()}
MAX_SIGNERS = 64
MAX_BATCH_CALLS = 32
MAX_EXECUTION_DELAY = 30 * 24 * 3600
_ACTION_KEYS = frozenset({"kind", "calls", "signerA", "signerB", "param"})
_CALL_KEYS = frozenset({"target", "value", "minPreCallGas", "data"})
_HEX_RE = re.compile(r"^(?:0[xX])?([0-9a-fA-F]*)$")
_DEC_INT_RE = re.compile(r"^[0-9]+$")


def _strict_int(val: Any, name: str) -> int:
    if isinstance(val, bool):
        raise ValueError(f"{name} must be an integer, not bool")
    if isinstance(val, int):
        return val
    if isinstance(val, str) and _DEC_INT_RE.fullmatch(val):
        return int(val, 10)
    raise ValueError(f"{name} must be an integer or base-10 integer string, got {val!r}")


def _parse_hex(hex_str: str, expected_bytes: int | None = None) -> bytes:
    if not isinstance(hex_str, str):
        raise ValueError("Hex value must be a string")
    m = _HEX_RE.fullmatch(hex_str)
    if m is None:
        raise ValueError(f"Malformed hex string: {hex_str!r}")
    body = m.group(1)
    if len(body) % 2 != 0:
        raise ValueError(f"Odd-length hex string: {hex_str!r}")
    raw = bytes.fromhex(body)
    if expected_bytes is not None and len(raw) != expected_bytes:
        raise ValueError(f"Expected {expected_bytes} bytes, got {len(raw)}")
    return raw


def _u256(val: int) -> bytes:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val >= (1 << 256):
        raise ValueError(f"uint256 out of range: {val!r}")
    return val.to_bytes(32, "big")


def _u64(val: int) -> bytes:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val >= (1 << 64):
        raise ValueError(f"uint64 out of range: {val!r}")
    return val.to_bytes(32, "big")


def _addr(addr_hex: str) -> bytes:
    raw = _parse_hex(addr_hex, expected_bytes=20)
    return b"\x00" * 12 + raw


def _b32(hex_str: str) -> bytes:
    return _parse_hex(hex_str, expected_bytes=32)


def _check_b32(val: bytes, name: str) -> bytes:
    if not isinstance(val, (bytes, bytearray)) or len(val) != 32:
        raise ValueError(f"{name} must be exactly 32 bytes")
    return bytes(val)


def domain_separator(chain_id: int, wallet: str) -> bytes:
    return hashlib.sha256(TYPEHASH_DOMAIN + _u256(chain_id) + _addr(wallet)).digest()


def hash_call(target: str, value: int, min_gas: int, data: bytes) -> bytes:
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("call data must be bytes")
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
    if isinstance(kind, bool) or kind not in VALID_KINDS:
        raise ValueError(f"Invalid ProposalKind: {kind!r}")
    signer_a = _check_b32(signer_a, "signer_a")
    signer_b = _check_b32(signer_b, "signer_b")
    concat = b"".join(hash_call(t, v, mg, d) for (t, v, mg, d) in calls)
    calls_hash = hashlib.sha256(concat).digest()
    return hashlib.sha256(
        TYPEHASH_ACTION
        + _u256(kind)
        + _u256(len(calls))
        + calls_hash
        + signer_a
        + signer_b
        + _u64(param)
    ).digest()


def compute_proposal_id(
    chain_id: int, wallet: str, epoch: int, action_hash: bytes, deadline: int, salt: bytes
) -> bytes:
    return hashlib.sha256(
        TYPEHASH_PROPOSAL_ID
        + domain_separator(chain_id, wallet)
        + _u64(epoch)
        + _check_b32(action_hash, "action_hash")
        + _u64(deadline)
        + _check_b32(salt, "salt")
    ).digest()


def proposal_digest(
    chain_id: int, wallet: str, epoch: int, proposal_id: bytes, action_hash: bytes, deadline: int
) -> bytes:
    return hashlib.sha256(
        TYPEHASH_PROPOSAL
        + domain_separator(chain_id, wallet)
        + _u64(epoch)
        + _check_b32(proposal_id, "proposal_id")
        + _check_b32(action_hash, "action_hash")
        + _u64(deadline)
    ).digest()


def direct_digest(
    chain_id: int, wallet: str, epoch: int, direct_nonce: int, action_hash: bytes, deadline: int
) -> bytes:
    return hashlib.sha256(
        TYPEHASH_DIRECT
        + domain_separator(chain_id, wallet)
        + _u64(epoch)
        + _u64(direct_nonce)
        + _check_b32(action_hash, "action_hash")
        + _u64(deadline)
    ).digest()


def cancel_digest(chain_id: int, wallet: str, epoch: int, proposal_id: bytes) -> bytes:
    return hashlib.sha256(
        TYPEHASH_CANCEL
        + domain_separator(chain_id, wallet)
        + _u64(epoch)
        + _check_b32(proposal_id, "proposal_id")
    ).digest()


def pause_digest(chain_id: int, wallet: str, epoch: int, pause_nonce: int, deadline: int) -> bytes:
    return hashlib.sha256(
        TYPEHASH_PAUSE
        + domain_separator(chain_id, wallet)
        + _u64(epoch)
        + _u64(pause_nonce)
        + _u64(deadline)
    ).digest()


def erc1271_digest(chain_id: int, wallet: str, epoch: int, msg_hash: bytes) -> bytes:
    return hashlib.sha256(
        TYPEHASH_ERC1271
        + domain_separator(chain_id, wallet)
        + _u64(epoch)
        + _check_b32(msg_hash, "msg_hash")
    ).digest()


def pack_erc1271_signatures(
    proofs: Sequence[Tuple[bytes, bytes]], *, allow_duplicates: bool = False
) -> bytes:
    """Canonical non-ABI packed EIP-1271 encoding: uint8(count) || (pk[32] || sig[7856])*."""
    if len(proofs) == 0 or len(proofs) > 64:
        raise ValueError("proof count must be in [1, 64]")
    seen = set()
    out = bytearray([len(proofs)])
    for pk, sig in proofs:
        if len(pk) != slh.PK_BYTES or len(sig) != slh.SIG_BYTES:
            raise ValueError("Invalid pk or sig length")
        if not allow_duplicates:
            if pk == b"\x00" * slh.PK_BYTES:
                raise ValueError("Zero public key forbidden")
            if pk in seen:
                raise ValueError("Duplicate signer public key in EIP-1271 signature pack")
            seen.add(pk)
        out.extend(pk)
        out.extend(sig)
    return bytes(out)


def _validate_action_fields(
    kind: int,
    calls: Sequence[Tuple[str, int, int, bytes]],
    signer_a: bytes,
    signer_b: bytes,
    param: int,
    wallet: str | None = None,
) -> None:
    """Mirror Solidity `_validateAction` so signers cannot sign unexecutable actions."""
    zero_b32 = b"\x00" * 32
    zero_addr = b"\x00" * 20
    wallet_raw = _parse_hex(wallet, expected_bytes=20) if wallet is not None else None

    if kind == 0:  # CALL
        if len(calls) != 1 or signer_a != zero_b32 or signer_b != zero_b32 or param != 0:
            raise ValueError("Invalid CALL action: requires exactly 1 call and zero signerA/signerB/param")
    elif kind == 1:  # BATCH_CALL
        if not (1 <= len(calls) <= MAX_BATCH_CALLS) or signer_a != zero_b32 or signer_b != zero_b32 or param != 0:
            raise ValueError(
                f"Invalid BATCH_CALL action: requires 1..{MAX_BATCH_CALLS} calls and zero signerA/signerB/param"
            )
    elif kind in (2, 3):  # ADD_SIGNER, REMOVE_SIGNER
        if len(calls) != 0 or signer_a == zero_b32 or signer_b != zero_b32 or param != 0:
            raise ValueError("Invalid ADD_SIGNER/REMOVE_SIGNER action: requires non-zero signerA only")
    elif kind == 4:  # REPLACE_SIGNER
        if len(calls) != 0 or signer_a == zero_b32 or signer_b == zero_b32 or signer_a == signer_b or param != 0:
            raise ValueError("Invalid REPLACE_SIGNER action: requires distinct non-zero signerA and signerB only")
    elif kind in (5, 6):  # SET_THRESHOLD, SET_PAUSE_THRESHOLD
        if len(calls) != 0 or signer_a != zero_b32 or signer_b != zero_b32 or not (1 <= param <= MAX_SIGNERS):
            raise ValueError(f"Invalid threshold action: requires param in [1, {MAX_SIGNERS}] only")
    elif kind == 7:  # SET_EXECUTION_DELAY
        if len(calls) != 0 or signer_a != zero_b32 or signer_b != zero_b32 or param > MAX_EXECUTION_DELAY:
            raise ValueError(f"Invalid SET_EXECUTION_DELAY action: requires param <= {MAX_EXECUTION_DELAY} only")
    elif kind == 8:  # SET_PAUSED
        if len(calls) != 0 or signer_a != zero_b32 or signer_b != zero_b32 or param > 1:
            raise ValueError("Invalid SET_PAUSED action: requires param in {0, 1} only")
    else:
        raise ValueError(f"Invalid ProposalKind: {kind!r}")

    if kind in (0, 1):
        for idx, (target, value, min_gas, _) in enumerate(calls):
            _u256(value)
            _u256(min_gas)
            t_raw = _parse_hex(target, expected_bytes=20)
            if t_raw == zero_addr:
                raise ValueError(f"calls[{idx}].target cannot be the zero address")
            if wallet_raw is not None and t_raw == wallet_raw:
                raise ValueError(f"calls[{idx}].target cannot be the wallet itself")


def _load_action_json(path: str) -> Tuple[int, List[Tuple[str, int, int, bytes]], bytes, bytes, int, Dict[str, Any]]:
    raw = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Action JSON root must be an object")
    unknown_top = set(raw.keys()) - _ACTION_KEYS
    if unknown_top:
        raise ValueError(f"Unexpected Action JSON keys (possible typo): {sorted(unknown_top)}")
    if "kind" not in raw:
        raise ValueError("Action JSON missing required field 'kind'")

    kind_val = raw["kind"]
    if isinstance(kind_val, str):
        if kind_val not in KIND_MAP:
            raise ValueError(f"Unknown ProposalKind name: {kind_val!r}")
        kind = KIND_MAP[kind_val]
    else:
        kind = _strict_int(kind_val, "kind")
        if kind not in VALID_KINDS:
            raise ValueError(f"Invalid ProposalKind: {kind!r}")

    raw_calls = raw.get("calls", [])
    if not isinstance(raw_calls, list):
        raise ValueError("Action JSON 'calls' must be a list")

    calls: List[Tuple[str, int, int, bytes]] = []
    for idx, c in enumerate(raw_calls):
        if not isinstance(c, dict):
            raise ValueError(f"calls[{idx}] must be an object")
        unknown_call = set(c.keys()) - _CALL_KEYS
        if unknown_call:
            raise ValueError(f"Unexpected keys in calls[{idx}] (possible typo): {sorted(unknown_call)}")
        if "target" not in c:
            raise ValueError(f"calls[{idx}] missing required field 'target'")
        target = c["target"]
        _parse_hex(target, expected_bytes=20)
        value = _strict_int(c.get("value", 0), f"calls[{idx}].value")
        min_gas = _strict_int(c.get("minPreCallGas", 0), f"calls[{idx}].minPreCallGas")
        _u256(value)
        _u256(min_gas)
        data = _parse_hex(c.get("data", "0x"))
        calls.append((target, value, min_gas, data))

    signer_a = _b32(raw.get("signerA", "0x" + "00" * 32))
    signer_b = _b32(raw.get("signerB", "0x" + "00" * 32))
    param = _strict_int(raw.get("param", 0), "param")
    _u64(param)
    return kind, calls, signer_a, signer_b, param, raw


def _read_keyfile(path: str) -> Tuple[bytes, bytes]:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Refusing to read symlink keyfile: {path}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing to read non-regular keyfile: {path}")
        if (st.st_mode & 0o077) != 0:
            raise PermissionError(
                f"Refusing to read insecure keyfile {path} (mode {oct(stat.S_IMODE(st.st_mode))}); run chmod 0600"
            )
        with os.fdopen(fd, "r", encoding="utf-8") as f:
            fd = -1
            data = json.loads(f.read())
    finally:
        if fd >= 0:
            os.close(fd)

    if not isinstance(data, dict):
        raise ValueError("Keyfile JSON root must be an object")
    sk = _parse_hex(data["secretKey"], expected_bytes=slh.SK_BYTES)
    pk = _parse_hex(data["publicKey"], expected_bytes=slh.PK_BYTES)
    if pk != sk[32:64]:
        raise ValueError("Keyfile integrity failure: publicKey does not match secretKey[32:64]")
    return sk, pk


def _write_keyfile_exclusive(path: pathlib.Path, content: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
    except Exception:
        try:
            path.unlink()
        except OSError:
            pass
        raise


def _cmd_keygen(args: argparse.Namespace) -> None:
    if args.seed_stdin:
        seed_text = sys.stdin.read().strip()
        if not seed_text:
            raise ValueError("Empty seed received on stdin")
        seed_bytes = hashlib.sha512(seed_text.encode()).digest()
        sk, pk = slh.slh_keygen_internal(seed_bytes[0:16], seed_bytes[16:32], seed_bytes[32:48])
    else:
        sk, pk = slh.slh_keygen()

    obj = {
        "algorithm": "SLH-DSA-SHA2-128s",
        "standard": "NIST FIPS 205",
        "publicKey": "0x" + pk.hex(),
        "secretKey": "0x" + sk.hex(),
    }
    payload = json.dumps(obj, indent=2) + "\n"
    if args.out:
        p = pathlib.Path(args.out)
        _write_keyfile_exclusive(p, payload)
        print(f"Wrote keypair atomically to {p} (0600, O_EXCL). Public key: {obj['publicKey']}")
    elif args.unsafe_stdout:
        print(payload, end="")
    else:
        raise ValueError("Specify --out <file> (or pass --unsafe-stdout explicitly to print secretKey)")


def _sign_and_format(sk: bytes, pk: bytes, digest: bytes, ctx: bytes, deterministic: bool) -> Dict[str, str]:
    sig = slh.slh_sign(digest, ctx, sk, hedged=not deterministic)
    if not slh.slh_verify(digest, sig, ctx, pk):
        raise RuntimeError("Self-verification failed after signing!")
    return {
        "algorithm": "SLH-DSA-SHA2-128s",
        "context": ctx.decode(),
        "digest": "0x" + digest.hex(),
        "publicKey": "0x" + pk.hex(),
        "signature": "0x" + sig.hex(),
    }


def _cmd_sign(args: argparse.Namespace) -> None:
    sk, pk = _read_keyfile(args.keyfile)
    digest = _b32(args.digest)
    ctx = CTX_MAP[args.context]
    print(json.dumps(_sign_and_format(sk, pk, digest, ctx, args.deterministic), indent=2))


def _cmd_sign_action(args: argparse.Namespace) -> None:
    sk, pk = _read_keyfile(args.keyfile)
    if args.deadline == 0:
        raise ValueError("deadline must be non-zero (on-chain ZeroDeadline)")
    kind, calls, signer_a, signer_b, param, _ = _load_action_json(args.action_file)
    _validate_action_fields(kind, calls, signer_a, signer_b, param, wallet=args.wallet)
    act_hash = hash_action(kind, calls, signer_a, signer_b, param)

    if args.mode == "proposal":
        if args.salt is None:
            raise ValueError("--salt is required when --mode proposal")
        if args.nonce is not None:
            raise ValueError("--nonce is only valid when --mode direct")
        salt = _b32(args.salt)
        pid = compute_proposal_id(args.chain_id, args.wallet, args.epoch, act_hash, args.deadline, salt)
        digest = proposal_digest(args.chain_id, args.wallet, args.epoch, pid, act_hash, args.deadline)
        ctx = CTX_PROPOSAL
        extra = {"proposalId": "0x" + pid.hex(), "salt": "0x" + salt.hex()}
        mode_summary = f"salt=0x{salt.hex()} proposalId=0x{pid.hex()}"
    else:
        if args.nonce is None:
            raise ValueError("--nonce is required when --mode direct")
        if args.salt is not None:
            raise ValueError("--salt is only valid when --mode proposal")
        digest = direct_digest(args.chain_id, args.wallet, args.epoch, args.nonce, act_hash, args.deadline)
        ctx = CTX_DIRECT
        extra = {"directNonce": args.nonce}
        mode_summary = f"directNonce={args.nonce}"

    # Print complete human-readable authorization payload to stderr (anti-blind-signing)
    sys.stderr.write(
        f"[SIGN-ACTION] mode={args.mode} chainId={args.chain_id} wallet={args.wallet} "
        f"epoch={args.epoch} deadline={args.deadline} {mode_summary}\n"
        f"  kind={KIND_NAMES[kind]}({kind}) calls={len(calls)} "
        f"signerA=0x{signer_a.hex()} signerB=0x{signer_b.hex()} param={param}\n"
        f"  actionHash=0x{act_hash.hex()} digest=0x{digest.hex()}\n"
    )
    for idx, (target, value, min_gas, data) in enumerate(calls):
        sys.stderr.write(
            f"  call[{idx}] target={target} value={value} minPreCallGas={min_gas} "
            f"dataLen={len(data)} data=0x{data.hex()}\n"
        )

    out = _sign_and_format(sk, pk, digest, ctx, args.deterministic)
    out["actionHash"] = "0x" + act_hash.hex()
    out.update(extra)
    print(json.dumps(out, indent=2))


def _cmd_verify(args: argparse.Namespace) -> None:
    pk = _b32(args.pubkey)
    digest = _b32(args.digest)
    sig = _parse_hex(args.signature)
    ctx = CTX_MAP.get(args.context, args.context.encode())
    ok = slh.slh_verify(digest, sig, ctx, pk)
    print("VALID" if ok else "INVALID")
    sys.exit(0 if ok else 1)


def _cmd_domain(args: argparse.Namespace) -> None:
    print("0x" + domain_separator(args.chain_id, args.wallet).hex())


def _cmd_hash_action(args: argparse.Namespace) -> None:
    kind, calls, signer_a, signer_b, param, _ = _load_action_json(args.action_file)
    print("0x" + hash_action(kind, calls, signer_a, signer_b, param).hex())


def _cmd_digest_proposal(args: argparse.Namespace) -> None:
    kind, calls, signer_a, signer_b, param, _ = _load_action_json(args.action_file)
    act_hash = hash_action(kind, calls, signer_a, signer_b, param)
    salt = _b32(args.salt)
    pid = compute_proposal_id(args.chain_id, args.wallet, args.epoch, act_hash, args.deadline, salt)
    dig = proposal_digest(args.chain_id, args.wallet, args.epoch, pid, act_hash, args.deadline)
    print(json.dumps({
        "actionHash": "0x" + act_hash.hex(),
        "proposalId": "0x" + pid.hex(),
        "digest": "0x" + dig.hex(),
        "context": CTX_PROPOSAL.decode(),
    }, indent=2))


def _cmd_digest_direct(args: argparse.Namespace) -> None:
    kind, calls, signer_a, signer_b, param, _ = _load_action_json(args.action_file)
    act_hash = hash_action(kind, calls, signer_a, signer_b, param)
    dig = direct_digest(args.chain_id, args.wallet, args.epoch, args.nonce, act_hash, args.deadline)
    print(json.dumps({
        "actionHash": "0x" + act_hash.hex(),
        "digest": "0x" + dig.hex(),
        "context": CTX_DIRECT.decode(),
    }, indent=2))


def _cmd_digest_cancel(args: argparse.Namespace) -> None:
    pid = _b32(args.proposal_id)
    dig = cancel_digest(args.chain_id, args.wallet, args.epoch, pid)
    print(json.dumps({"digest": "0x" + dig.hex(), "context": CTX_CANCEL.decode()}, indent=2))


def _cmd_digest_pause(args: argparse.Namespace) -> None:
    dig = pause_digest(args.chain_id, args.wallet, args.epoch, args.nonce, args.deadline)
    print(json.dumps({"digest": "0x" + dig.hex(), "context": CTX_PAUSE.decode()}, indent=2))


def _cmd_digest_erc1271(args: argparse.Namespace) -> None:
    dig = erc1271_digest(args.chain_id, args.wallet, args.epoch, _b32(args.hash))
    print(json.dumps({"digest": "0x" + dig.hex(), "context": CTX_ERC1271.decode()}, indent=2))


def _cmd_pack_erc1271(args: argparse.Namespace) -> None:
    proofs: List[Tuple[bytes, bytes]] = []
    expected_ctx = CTX_ERC1271.decode()
    expected_digest: bytes | None = None
    for fpath in args.proof_files:
        obj = json.loads(pathlib.Path(fpath).read_text(encoding="utf-8"))
        if not isinstance(obj, dict):
            raise ValueError(f"Proof file {fpath} must be a JSON object")
        ctx = obj.get("context")
        if ctx != expected_ctx:
            raise ValueError(
                f"Proof file {fpath} has context {ctx!r}; expected {expected_ctx!r} for EIP-1271 packing"
            )
        if "digest" in obj:
            dig = _b32(obj["digest"])
            if expected_digest is None:
                expected_digest = dig
            elif dig != expected_digest:
                raise ValueError(f"Proof file {fpath} digest does not match previous proofs")
        proofs.append((_b32(obj["publicKey"]), _parse_hex(obj["signature"], expected_bytes=slh.SIG_BYTES)))
    print("0x" + pack_erc1271_signatures(proofs).hex())


def main() -> None:
    parser = argparse.ArgumentParser(description="PQMultisig SLH-DSA-SHA2-128s CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_kg = sub.add_parser("keygen", help="Generate an SLH-DSA-SHA2-128s keypair (0600, O_EXCL)")
    p_kg.add_argument("--seed-stdin", action="store_true", help="Read deterministic test seed from stdin (test-only)")
    p_kg.add_argument("--out", help="Write keypair JSON atomically with mode 0600 and O_EXCL")
    p_kg.add_argument("--unsafe-stdout", action="store_true", help="Allow printing plaintext secretKey to stdout")
    p_kg.set_defaults(func=_cmd_keygen)

    p_sign = sub.add_parser("sign", help="Sign a precomputed 32-byte digest with a wallet context")
    p_sign.add_argument("--keyfile", required=True)
    p_sign.add_argument("--digest", required=True)
    p_sign.add_argument("--context", choices=list(CTX_MAP.keys()), required=True)
    p_sign.add_argument("--deterministic", action="store_true")
    p_sign.set_defaults(func=_cmd_sign)

    p_sa = sub.add_parser("sign-action", help="Compute digest from structured Action JSON and sign (anti-blind-signing)")
    p_sa.add_argument("--keyfile", required=True)
    p_sa.add_argument("--action-file", required=True)
    p_sa.add_argument("--mode", choices=["proposal", "direct"], required=True)
    p_sa.add_argument("--chain-id", type=int, required=True)
    p_sa.add_argument("--wallet", required=True)
    p_sa.add_argument("--epoch", type=int, required=True)
    p_sa.add_argument("--deadline", type=int, required=True)
    p_sa.add_argument("--salt", default=None, help="32-byte proposal salt (required for mode=proposal)")
    p_sa.add_argument("--nonce", type=int, default=None, help="directNonce (required for mode=direct)")
    p_sa.add_argument("--deterministic", action="store_true")
    p_sa.set_defaults(func=_cmd_sign_action)

    p_ver = sub.add_parser("verify", help="Verify an SLH-DSA-SHA2-128s signature")
    p_ver.add_argument("--pubkey", required=True)
    p_ver.add_argument("--digest", required=True)
    p_ver.add_argument("--context", required=True, help="Alias (proposal/direct/cancel/pause/erc1271) or full PQMultisig:v1:*")
    p_ver.add_argument("--signature", required=True)
    p_ver.set_defaults(func=_cmd_verify)

    p_dom = sub.add_parser("domain", help="Compute SHA-256 domainSeparator(chainId, wallet)")
    p_dom.add_argument("--chain-id", type=int, required=True)
    p_dom.add_argument("--wallet", required=True)
    p_dom.set_defaults(func=_cmd_domain)

    p_ha = sub.add_parser("hash-action", help="Compute SHA-256 hashAction from Action JSON file")
    p_ha.add_argument("--action-file", required=True)
    p_ha.set_defaults(func=_cmd_hash_action)

    p_dp = sub.add_parser("digest-proposal", help="Compute proposalId & proposalDigest from Action JSON")
    p_dp.add_argument("--action-file", required=True)
    p_dp.add_argument("--chain-id", type=int, required=True)
    p_dp.add_argument("--wallet", required=True)
    p_dp.add_argument("--epoch", type=int, required=True)
    p_dp.add_argument("--deadline", type=int, required=True)
    p_dp.add_argument("--salt", required=True)
    p_dp.set_defaults(func=_cmd_digest_proposal)

    p_dd = sub.add_parser("digest-direct", help="Compute directDigest from Action JSON")
    p_dd.add_argument("--action-file", required=True)
    p_dd.add_argument("--chain-id", type=int, required=True)
    p_dd.add_argument("--wallet", required=True)
    p_dd.add_argument("--epoch", type=int, required=True)
    p_dd.add_argument("--nonce", type=int, required=True)
    p_dd.add_argument("--deadline", type=int, required=True)
    p_dd.set_defaults(func=_cmd_digest_direct)

    p_dc = sub.add_parser("digest-cancel", help="Compute cancelDigest(epoch, proposalId)")
    p_dc.add_argument("--chain-id", type=int, required=True)
    p_dc.add_argument("--wallet", required=True)
    p_dc.add_argument("--epoch", type=int, required=True)
    p_dc.add_argument("--proposal-id", required=True)
    p_dc.set_defaults(func=_cmd_digest_cancel)

    p_dpa = sub.add_parser("digest-pause", help="Compute pauseDigest(epoch, pauseNonce, deadline)")
    p_dpa.add_argument("--chain-id", type=int, required=True)
    p_dpa.add_argument("--wallet", required=True)
    p_dpa.add_argument("--epoch", type=int, required=True)
    p_dpa.add_argument("--nonce", type=int, required=True)
    p_dpa.add_argument("--deadline", type=int, required=True)
    p_dpa.set_defaults(func=_cmd_digest_pause)

    p_d1271 = sub.add_parser("digest-erc1271", help="Compute erc1271Digest(epoch, hash)")
    p_d1271.add_argument("--chain-id", type=int, required=True)
    p_d1271.add_argument("--wallet", required=True)
    p_d1271.add_argument("--epoch", type=int, required=True)
    p_d1271.add_argument("--hash", required=True)
    p_d1271.set_defaults(func=_cmd_digest_erc1271)

    p_pk = sub.add_parser("pack-erc1271", help="Pack signed proof JSON files into canonical EIP-1271 bytes")
    p_pk.add_argument("proof_files", nargs="+")
    p_pk.set_defaults(func=_cmd_pack_erc1271)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
