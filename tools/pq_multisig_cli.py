#!/usr/bin/env python3
"""
Off-chain NIST FIPS 205 SLH-DSA-SHA2-128s CLI & digest engine for PQMultisigWallet.

Zero external dependencies (Python 3 stdlib only). Computes SHA-256 domain-separated
digests and content-addressed proposal IDs identical to PQMultisigWalletPOC /
PQMultisigWalletOptimized on EVM.

Security properties (hardened after adversarial red-team audit):
  - Exclusive O_CREAT | O_EXCL | O_NOFOLLOW 0o600 keyfile creation (no TOCTOU / symlink hijack)
  - O_NOFOLLOW | O_NONBLOCK + fstat(fd) S_ISREG + 0o077 enforcement when reading keyfiles
  - Hardware-backed YubiKey RAM-only SLH-DSA derivation (FIDO2 hmac-secret 256-bit HMAC-SHA-256
    or OTP Slot 2 Challenge-Response + mandatory scrypt passphrase) — zero secretKey on disk
  - Validates publicKey == secretKey[32:64] and non-assert runtime self-verification
  - Strict uint64 / uint256 / 32-byte / hex regex & Action JSON schema validation
  - Full structured digest, anti-blind-signing `sign-action`, and `build-calldata` ABI encoder
"""

from __future__ import annotations

import argparse
import base64
import datetime
import decimal
import errno
import getpass
import hashlib
import hmac
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
from collections.abc import Mapping
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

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
MAX_PAUSE_THRESHOLD = 16
MAX_BATCH_CALLS = 32
MAX_EXECUTION_DELAY = 30 * 24 * 3600
_ACTION_KEYS = frozenset({"kind", "calls", "signerA", "signerB", "param"})
_CALL_KEYS = frozenset({"target", "value", "minPreCallGas", "data"})
_YK_FORMAT = "pq-multisig-yubikey-v1"
_YK_DEFAULT_RP_ID = "pq-multisig.slh-dsa.local"
_YK_FIDO2_KEYS = frozenset({
    "format", "algorithm", "standard", "mode", "label", "rpId", "credentialId",
    "salt", "usePassphrase", "scryptSalt", "scryptN", "scryptR", "scryptP", "publicKey",
})
_YK_CHALRESP_KEYS = frozenset({
    "format", "algorithm", "standard", "mode", "label", "slot", "challenge",
    "usePassphrase", "scryptSalt", "scryptN", "scryptR", "scryptP", "publicKey",
})
_SCRYPT_N_DEFAULT = 32768
_SCRYPT_R_DEFAULT = 8
_SCRYPT_P_DEFAULT = 1
_MIN_PASSPHRASE_LEN = 12
_HEX_RE = re.compile(r"^(?:0[xX])?([0-9a-fA-F]*)$")
_DEC_INT_RE = re.compile(r"^[0-9]+$")
_LABEL_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

# Canonical 4-byte EVM selectors (cross-verified against PQMultisigWalletOptimized methodIdentifiers)
SELECTORS = {
    "propose": bytes.fromhex("ffb8b617"),
    "approve": bytes.fromhex("256d28e0"),
    "approve-batch": bytes.fromhex("5efc10e7"),
    "execute-proposal": bytes.fromhex("362eb6b8"),
    "approve-cancel": bytes.fromhex("28f76ec7"),
    "approve-cancel-batch": bytes.fromhex("fd213370"),
    "cancel-proposal": bytes.fromhex("1b3cba87"),
    "execute-direct": bytes.fromhex("eba2c124"),
    "emergency-pause": bytes.fromhex("2ae1b745"),
}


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
    elif kind == 5:  # SET_THRESHOLD
        if len(calls) != 0 or signer_a != zero_b32 or signer_b != zero_b32 or not (1 <= param <= MAX_SIGNERS):
            raise ValueError(f"Invalid SET_THRESHOLD action: requires param in [1, {MAX_SIGNERS}] only")
    elif kind == 6:  # SET_PAUSE_THRESHOLD
        if len(calls) != 0 or signer_a != zero_b32 or signer_b != zero_b32 or not (1 <= param <= MAX_PAUSE_THRESHOLD):
            raise ValueError(f"Invalid SET_PAUSE_THRESHOLD action: requires param in [1, {MAX_PAUSE_THRESHOLD}] only")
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


# =========================================================================
# YubiKey Hardware-Backed Post-Quantum Key Derivation (RAM-Only, Zero Disk SK)
# =========================================================================


def _zeroize(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0


def _hkdf_sha512(salt: bytes, ikm: bytes, info: bytes, length: int = 48) -> bytearray:
    """RFC 5869 HKDF-SHA-512 returning a mutable bytearray for explicit zeroization."""
    if length <= 0 or length > 255 * 64:
        raise ValueError("HKDF output length out of range")
    prk = bytearray(hmac.new(salt, ikm, hashlib.sha512).digest())
    out = bytearray()
    t = b""
    counter = 1
    try:
        while len(out) < length:
            t = hmac.new(bytes(prk), t + info + bytes([counter]), hashlib.sha512).digest()
            out.extend(t)
            counter += 1
        return bytearray(out[:length])
    finally:
        _zeroize(prk)
        _zeroize(out)


def _derive_slh_from_seed_material(
    hw_secret: bytes,
    domain_salt: bytes,
    info: bytes,
    passphrase: Optional[str] = None,
    scrypt_salt: Optional[bytes] = None,
    scrypt_n: int = _SCRYPT_N_DEFAULT,
    scrypt_r: int = _SCRYPT_R_DEFAULT,
    scrypt_p: int = _SCRYPT_P_DEFAULT,
) -> Tuple[bytes, bytes]:
    """Derive a FIPS 205 SLH-DSA-SHA2-128s keypair strictly in RAM from hardware secret (+ optional passphrase)."""
    ikm = bytearray(hw_secret)
    pp_key = bytearray()
    seed = bytearray()
    try:
        if passphrase is not None:
            if scrypt_salt is None or len(scrypt_salt) != 32:
                raise ValueError("scrypt_salt must be 32 bytes when passphrase is used")
            pp_key = bytearray(
                hashlib.scrypt(
                    passphrase.encode("utf-8"),
                    salt=scrypt_salt,
                    n=scrypt_n,
                    r=scrypt_r,
                    p=scrypt_p,
                    maxmem=128 * 1024 * 1024,
                    dklen=32,
                )
            )
            ikm.extend(pp_key)
        seed = _hkdf_sha512(domain_salt, bytes(ikm), info, length=48)
        sk, pk = slh.slh_keygen_internal(bytes(seed[0:16]), bytes(seed[16:32]), bytes(seed[32:48]))
        return sk, pk
    finally:
        _zeroize(ikm)
        _zeroize(pp_key)
        _zeroize(seed)


def _prompt_passphrase(confirm: bool, from_stdin: bool) -> str:
    if from_stdin:
        line = sys.stdin.readline().rstrip("\r\n")
        if not line:
            raise ValueError("Empty passphrase received on stdin")
        if confirm and len(line) < _MIN_PASSPHRASE_LEN:
            raise ValueError(f"Passphrase must be at least {_MIN_PASSPHRASE_LEN} characters")
        return line
    pp = getpass.getpass("Enter YubiKey PQ derivation passphrase: ")
    if not pp:
        raise ValueError("Passphrase cannot be empty")
    if confirm:
        if len(pp) < _MIN_PASSPHRASE_LEN:
            raise ValueError(f"Passphrase must be at least {_MIN_PASSPHRASE_LEN} characters")
        pp2 = getpass.getpass("Confirm passphrase: ")
        if not hmac.compare_digest(pp, pp2):
            raise ValueError("Passphrases do not match")
    return pp


def _yubikey_chalresp_hw(slot: int, challenge: bytes) -> bytes:
    """Query YubiKey OTP Challenge-Response (HMAC-SHA1) via ykman or ykchalresp (shell=False)."""
    if slot not in (1, 2):
        raise ValueError("YubiKey OTP slot must be 1 or 2")
    if len(challenge) != 32:
        raise ValueError("Challenge must be 32 bytes")
    chal_hex = challenge.hex()

    ykman_bin = shutil.which("ykman")
    ykchal_bin = shutil.which("ykchalresp")
    if ykman_bin:
        cmd = [ykman_bin, "otp", "calculate", str(slot), chal_hex]
    elif ykchal_bin:
        cmd = [ykchal_bin, f"-{slot}", "-x", chal_hex]
    else:
        raise RuntimeError(
            "Neither 'ykman' nor 'ykchalresp' was found on PATH. "
            "Install YubiKey Manager (e.g. `brew install ykman`) and configure Slot 2 with "
            "`ykman otp chalresp --generate --touch 2`."
        )

    sys.stderr.write(f"[YUBIKEY] Touch your YubiKey (OTP Slot {slot})...\n")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"YubiKey challenge-response failed (rc={proc.returncode}): {err}")
    raw_hex = proc.stdout.strip().splitlines()[-1].strip()
    return _parse_hex(raw_hex, expected_bytes=20)


def _yubikey_fido2_client(rp_id: str, *, pin_cache: Optional[List[str]] = None):
    """Create a python-fido2 Fido2Client compatible with both fido2 v1.x and v2.x.

    In python-fido2 v2.x, HmacSecretExtension defaults to `allow_hmac_secret=False`
    (only enabling WebAuthn `prf`), so we explicitly pass `HmacSecretExtension(allow_hmac_secret=True)`.
    """
    try:
        from fido2.client import Fido2Client, UserInteraction
        from fido2.hid import CtapHidDevice
    except ImportError as exc:
        raise RuntimeError(
            "Python package 'fido2' is required for --mode fido2. "
            "Install it with `pip install fido2` (or use `--mode chalresp` with `ykman`)."
        ) from exc

    devices = list(CtapHidDevice.list_devices())
    if not devices:
        raise RuntimeError("No FIDO2 YubiKey detected over USB HID. Plug in your YubiKey and retry.")
    dev = devices[0]

    class _CliInteraction(UserInteraction):
        def __init__(self) -> None:
            self._used_cached_pin = False

        def prompt_up(self) -> None:
            sys.stderr.write("[YUBIKEY] Touch your YubiKey now...\n")
            sys.stderr.flush()

        def request_pin(self, permissions, rd_id):
            if pin_cache is not None and pin_cache and not self._used_cached_pin:
                self._used_cached_pin = True
                return pin_cache[0]
            pin = getpass.getpass("Enter YubiKey FIDO2 PIN: ")
            if pin_cache is not None:
                pin_cache[:] = [pin]
                self._used_cached_pin = True
            return pin

        def request_uv(self, permissions, rd_id):
            sys.stderr.write("[YUBIKEY] Complete user verification on your YubiKey...\n")
            sys.stderr.flush()

    origin = f"https://{rp_id}"
    try:
        from fido2.client import DefaultClientDataCollector
        from fido2.ctap2.extensions import HmacSecretExtension

        return Fido2Client(
            dev,
            client_data_collector=DefaultClientDataCollector(origin),
            user_interaction=_CliInteraction(),
            extensions=[HmacSecretExtension(allow_hmac_secret=True)],
        )
    except ImportError:
        return Fido2Client(dev, origin, user_interaction=_CliInteraction())


def _yk_fido2_user_id(label: str) -> bytes:
    return hashlib.sha256(f"PQMultisig:v1:User:{label}".encode("utf-8")).digest()


def _yk_fido2_salt(label: str) -> bytes:
    return hashlib.sha256(f"PQMultisig:v1:YubiKey:FIDO2:Salt:{label}".encode("utf-8")).digest()


def _yk_fido2_scrypt_salt(label: str) -> bytes:
    return hashlib.sha256(f"PQMultisig:v1:YubiKey:FIDO2:ScryptSalt:{label}".encode("utf-8")).digest()


def _yk_chalresp_challenge(label: str) -> bytes:
    return hashlib.sha256(f"PQMultisig:v1:YubiKey:ChalResp:Challenge:{label}".encode("utf-8")).digest()


def _yk_chalresp_scrypt_salt(label: str) -> bytes:
    return hashlib.sha256(f"PQMultisig:v1:YubiKey:ChalResp:ScryptSalt:{label}".encode("utf-8")).digest()


def _get_fido2_extension_results(response: Any) -> Any:
    """Return client extension results across python-fido2 v2.x (`client_extension_results`)
    and v1.x (`extension_results`)."""
    ext = getattr(response, "client_extension_results", None)
    if ext is not None:
        return ext
    return getattr(response, "extension_results", None)


def _extract_hmac_created(response: Any) -> bool:
    ext = _get_fido2_extension_results(response)
    if ext is None:
        return False
    val = getattr(ext, "hmac_create_secret", None)
    if isinstance(val, bool):
        return val
    if isinstance(ext, Mapping):
        return bool(ext.get("hmacCreateSecret"))
    return False


def _extract_hmac_output1_optional(response: Any) -> Optional[bytes]:
    """Extract raw 32-byte hmac-secret `output1` across python-fido2 v2.x and v1.x.

    Note: In python-fido2 v2.x, dict access on `AuthenticationExtensionsClientOutputs`
    base64url-encodes `bytes` fields, whereas attribute access (`.hmac_get_secret.output1`)
    returns raw `bytes`. We prefer attribute access and also safely decode base64url fallback.
    """
    ext = _get_fido2_extension_results(response)
    if ext is None:
        return None
    hmac_obj = getattr(ext, "hmac_get_secret", None)
    if hmac_obj is not None:
        out1 = getattr(hmac_obj, "output1", None)
        if isinstance(out1, (bytes, bytearray)) and len(out1) == 32:
            return bytes(out1)
    if isinstance(ext, Mapping):
        hmac_res = ext.get("hmacGetSecret")
        if hmac_res is not None:
            out1 = getattr(hmac_res, "output1", None)
            if out1 is None and isinstance(hmac_res, Mapping):
                out1 = hmac_res.get("output1")
            if isinstance(out1, (bytes, bytearray)) and len(out1) == 32:
                return bytes(out1)
            if isinstance(out1, str):
                padded = out1 + "=" * (-len(out1) % 4)
                decoded = base64.urlsafe_b64decode(padded)
                if len(decoded) == 32:
                    return decoded
    return None


def _extract_hmac_output1(assertion: Any) -> bytes:
    output1 = _extract_hmac_output1_optional(assertion)
    if output1 is None:
        raise RuntimeError("FIDO2 authenticator did not return a 32-byte hmac-secret output")
    return output1


def _extract_created_credential_id(res: Any) -> bytes:
    raw_id = getattr(res, "raw_id", None)
    if isinstance(raw_id, (bytes, bytearray)) and raw_id:
        return bytes(raw_id)
    att_obj = getattr(res, "attestation_object", None)
    if att_obj is None:
        inner = getattr(res, "response", None)
        att_obj = getattr(inner, "attestation_object", None)
    cred_data = att_obj.auth_data.credential_data if att_obj is not None else None
    if cred_data is None or not cred_data.credential_id:
        raise RuntimeError("FIDO2 make_credential returned empty credentialId")
    return bytes(cred_data.credential_id)


def _select_resident_assertion_index(assertions: Sequence[Any], label: str) -> int:
    """Match a discoverable FIDO2 assertion to `label` by user.id or user.name."""
    if not assertions:
        raise LookupError(f"No resident FIDO2 credentials found on YubiKey for label {label!r}")
    expected_uid = _yk_fido2_user_id(label)
    found_labels: List[str] = []
    for idx, a in enumerate(assertions):
        user = getattr(a, "user", None)
        if isinstance(user, dict):
            uid = user.get("id")
            uname = user.get("name")
            if isinstance(uname, str):
                found_labels.append(uname)
            if uid is not None and bytes(uid) == expected_uid:
                return idx
            if uname == label:
                return idx
    # CTAP2 omits `user` on single-credential responses when UV was not required
    if len(assertions) == 1 and not getattr(assertions[0], "user", None):
        return 0
    raise LookupError(
        f"No resident YubiKey credential matching label {label!r} "
        f"(found labels: {found_labels or ['<unnamed>']})"
    )


def _ctap_error_code(exc: Exception) -> Optional[int]:
    """Extract raw CTAP2 error byte from either a CtapError or a wrapping ClientError."""
    cause = getattr(exc, "cause", None)
    cause_code = getattr(cause, "code", None)
    if isinstance(cause_code, int):
        return cause_code
    code = getattr(exc, "code", None)
    # Only treat exc.code as a CTAP2 byte when it isn't a ClientError.ERR enum (which wraps cause)
    if cause is None and type(exc).__name__ == "CtapError" and isinstance(code, int):
        return code
    return None


def _is_ctap_no_credentials(exc: Exception) -> bool:
    """Return True ONLY when the authenticator explicitly reports CTAP2_ERR_NO_CREDENTIALS (0x2E)."""
    return _ctap_error_code(exc) == 0x2E


def _translate_fido2_error(exc: Exception) -> None:
    """Translate common YubiKey / CTAP2 errors into clear, human-friendly messages."""
    ctap_code = _ctap_error_code(exc)
    exc_name = type(exc).__name__
    cause = getattr(exc, "cause", None)
    msg = f"{exc} {cause or ''}".lower()

    if ctap_code == 0x31 or "pin_invalid" in msg:
        raise RuntimeError(
            "Incorrect YubiKey FIDO2 PIN. Please retry with the right PIN "
            "(note: 3 consecutive wrong attempts require unplugging/replugging; 8 locks FIDO2)."
        ) from exc
    if ctap_code == 0x34 or "pin_auth_blocked" in msg:
        raise RuntimeError(
            "YubiKey FIDO2 PIN temporarily blocked after too many wrong attempts. "
            "Unplug and replug your YubiKey, then retry with the correct PIN."
        ) from exc
    if ctap_code == 0x32 or "pin_blocked" in msg:
        raise RuntimeError(
            "YubiKey FIDO2 PIN is permanently blocked after too many failed attempts. "
            "FIDO2 on this YubiKey would need a factory reset (which wipes resident keys)."
        ) from exc
    if exc_name == "PinRequiredError":
        raise RuntimeError("A YubiKey FIDO2 PIN is required (empty PIN entered). Please retry.") from exc
    if (
        ctap_code == 0x35
        or "pin_not_set" in msg
        or "pin not set" in msg
        or ("user verification" in msg and ("not configured" in msg or "unavailable" in msg or "not supported" in msg))
    ):
        raise RuntimeError(
            "YubiKey FIDO2 PIN (user verification) is REQUIRED so CTAP 2.1 always derives the same "
            "hmac-secret key. Set a FIDO2 PIN first (via Yubico Authenticator or "
            "`ykman fido access change-pin`) and retry."
        ) from exc
    if ctap_code in (0x05, 0x2F, 0x3A) or "action_timeout" in msg or "user_action_timeout" in msg:
        raise RuntimeError("Timed out waiting for you to touch your YubiKey. Please retry.") from exc
    if ctap_code == 0x2D or "keepalive_cancel" in msg:
        raise RuntimeError("YubiKey operation was cancelled.") from exc
    if ctap_code == 0x28 or "key_store_full" in msg:
        raise RuntimeError(
            "YubiKey resident credential storage is full. Free a slot in Yubico Authenticator and retry."
        ) from exc
    if ctap_code in (0x3C, 0x3F) or "uv_blocked" in msg or "uv_invalid" in msg:
        raise RuntimeError("YubiKey user verification failed or is temporarily blocked. Retry or use PIN.") from exc


def _yubikey_fido2_create_credential(
    rp_id: str,
    label: str,
    *,
    resident: bool = True,
    salt: Optional[bytes] = None,
    pin_cache: Optional[List[str]] = None,
) -> Tuple[bytes, Optional[bytes]]:
    """Create a FIDO2 credential (discoverable/resident by default) with hmac-secret & UV required.

    Enforces `userVerification: "required"` so CTAP 2.1 authenticators always bind derivation to
    `credRandomWithUV` (preventing silent key rotation if a PIN is added after initialization).
    Returns `(credential_id, mc_hmac_output1)` where `mc_hmac_output1` is populated when the
    authenticator supports CTAP 2.2 `hmac-secret-mc` and `salt` was provided.
    """
    client = _yubikey_fido2_client(rp_id, pin_cache=pin_cache)
    user_id = _yk_fido2_user_id(label)
    challenge = os.urandom(32)
    auth_sel: Dict[str, Any] = {
        "residentKey": "required" if resident else "discouraged",
        "userVerification": "required",
    }
    if resident:
        auth_sel["requireResidentKey"] = True
    extensions: Dict[str, Any] = {"hmacCreateSecret": True}
    if salt is not None:
        if len(salt) != 32:
            raise ValueError("FIDO2 hmac-secret salt must be 32 bytes")
        extensions["hmacGetSecret"] = {"salt1": salt}
    options = {
        "rp": {"id": rp_id, "name": "PQMultisig SLH-DSA"},
        "user": {"id": user_id, "name": label, "displayName": f"PQMultisig {label}"},
        "challenge": challenge,
        "pubKeyCredParams": [
            {"type": "public-key", "alg": -7},   # ES256
            {"type": "public-key", "alg": -8},   # EdDSA
        ],
        "authenticatorSelection": auth_sel,
        "extensions": extensions,
    }
    try:
        res = client.make_credential(options)
    except Exception as exc:
        if pin_cache is not None:
            pin_cache.clear()
        _translate_fido2_error(exc)
        raise
    if not _extract_hmac_created(res):
        raise RuntimeError("Connected FIDO2 authenticator did not enable hmac-secret extension")
    cred_id = _extract_created_credential_id(res)
    mc_secret = _extract_hmac_output1_optional(res)
    return cred_id, mc_secret


def _yubikey_fido2_hmac_secret(
    rp_id: str,
    salt: bytes,
    *,
    credential_id: Optional[bytes] = None,
    label: Optional[str] = None,
    pin_cache: Optional[List[str]] = None,
) -> bytes:
    """Fetch deterministic 32-byte HMAC-SHA-256 output from YubiKey FIDO2 hmac-secret (UV required).

    When `credential_id` is omitted, discovers the resident credential stored inside the YubiKey
    for `(rp_id, label)` — requiring ZERO local files on disk.
    """
    if len(salt) != 32:
        raise ValueError("FIDO2 hmac-secret salt must be 32 bytes")
    client = _yubikey_fido2_client(rp_id, pin_cache=pin_cache)
    options: Dict[str, Any] = {
        "rpId": rp_id,
        "challenge": os.urandom(32),
        "userVerification": "required",
        "extensions": {"hmacGetSecret": {"salt1": salt}},
    }
    if credential_id is not None:
        options["allowCredentials"] = [{"type": "public-key", "id": credential_id}]
    try:
        selection = client.get_assertion(options)
    except Exception as exc:
        if pin_cache is not None:
            pin_cache.clear()
        if not _is_ctap_no_credentials(exc):
            _translate_fido2_error(exc)
        raise
    if credential_id is not None:
        assertion = selection.get_response(0)
    else:
        if not label:
            raise ValueError("label is required for zero-file resident credential discovery")
        assertions = selection.get_assertions()
        idx = _select_resident_assertion_index(assertions, label)
        assertion = selection.get_response(idx)
    return _extract_hmac_output1(assertion)


def _yubikey_fido2_try_existing_secret(
    rp_id: str,
    label: str,
    salt: bytes,
    *,
    pin_cache: Optional[List[str]] = None,
) -> Optional[bytes]:
    """Fail-closed check for an existing resident credential for `(rp_id, label)`.

    Returns `None` ONLY when the authenticator positively reports CTAP2_ERR_NO_CREDENTIALS (0x2E)
    or returns a valid assertion set containing only other labels (`LookupError`). Any parse failure,
    missing hmac-secret extension output, PIN error, or other CTAP error fails CLOSED to prevent
    accidental credential destruction without `--overwrite`.
    """
    try:
        return _yubikey_fido2_hmac_secret(
            rp_id, salt, credential_id=None, label=label, pin_cache=pin_cache
        )
    except LookupError:
        return None
    except Exception as exc:
        if _is_ctap_no_credentials(exc):
            return None
        raise RuntimeError(
            f"Refusing to initialize label {label!r}: could not positively confirm no credential exists "
            f"({exc}). Fix the error above, or pass --overwrite ONLY if you intentionally want to "
            "destroy and replace any existing resident credential for this label."
        ) from exc


def _read_yubikey_descriptor(path: str) -> Dict[str, Any]:
    """Read and strictly validate a non-secret YubiKey descriptor JSON (no TOCTOU/symlink/FIFO)."""
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Refusing to read symlink descriptor: {path}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing to read non-regular descriptor: {path}")
        with os.fdopen(fd, "r", encoding="utf-8") as f:
            fd = -1
            data = json.loads(f.read())
    finally:
        if fd >= 0:
            os.close(fd)

    if not isinstance(data, dict):
        raise ValueError("YubiKey descriptor root must be a JSON object")
    if "secretKey" in data:
        raise ValueError("Refusing keyfile passed to --yubikey; use --keyfile for plaintext keyfiles")
    if data.get("format") != _YK_FORMAT or data.get("algorithm") != "SLH-DSA-SHA2-128s":
        raise ValueError(f"Unsupported YubiKey descriptor format/algorithm in {path}")

    mode = data.get("mode")
    if mode == "fido2":
        unknown = set(data.keys()) - _YK_FIDO2_KEYS
        if unknown:
            raise ValueError(f"Unexpected keys in FIDO2 descriptor: {sorted(unknown)}")
        _parse_hex(data["credentialId"])
        _parse_hex(data["salt"], expected_bytes=32)
        if not isinstance(data.get("rpId"), str) or not data["rpId"]:
            raise ValueError("Invalid rpId in FIDO2 descriptor")
    elif mode == "chalresp":
        unknown = set(data.keys()) - _YK_CHALRESP_KEYS
        if unknown:
            raise ValueError(f"Unexpected keys in chalresp descriptor: {sorted(unknown)}")
        slot = _strict_int(data["slot"], "slot")
        if slot not in (1, 2):
            raise ValueError("YubiKey slot must be 1 or 2")
        _parse_hex(data["challenge"], expected_bytes=32)
        if data.get("usePassphrase") is not True:
            raise ValueError("chalresp descriptor MUST require passphrase (usePassphrase=true) for 128-bit PQ security")
    else:
        raise ValueError(f"Unsupported YubiKey mode: {mode!r}")

    label = data.get("label")
    if not isinstance(label, str) or not _LABEL_RE.fullmatch(label):
        raise ValueError(f"Invalid YubiKey label: {label!r}")
    _b32(data["publicKey"])

    use_pp = data.get("usePassphrase")
    if not isinstance(use_pp, bool):
        raise ValueError("usePassphrase must be a boolean")
    if use_pp:
        _parse_hex(data["scryptSalt"], expected_bytes=32)
        n = _strict_int(data["scryptN"], "scryptN")
        r = _strict_int(data["scryptR"], "scryptR")
        p = _strict_int(data["scryptP"], "scryptP")
        if n < 16384 or (n & (n - 1)) != 0 or r < 8 or p < 1:
            raise ValueError("Weak or invalid scrypt parameters in YubiKey descriptor")
    return data


def _derive_from_yubikey_descriptor(
    desc: Dict[str, Any],
    *,
    passphrase_stdin: bool = False,
    hw_provider: Optional[Callable[[Dict[str, Any]], bytes]] = None,
) -> Tuple[bytes, bytes]:
    """Derive SLH-DSA (sk, pk) strictly in RAM from a validated YubiKey descriptor and check pk match."""
    mode = desc["mode"]
    label = desc["label"]
    expected_pk = _b32(desc["publicKey"])
    use_pp = desc["usePassphrase"]

    if hw_provider is not None:
        hw_secret = hw_provider(desc)
    elif mode == "fido2":
        hw_secret = _yubikey_fido2_hmac_secret(
            desc["rpId"],
            _parse_hex(desc["salt"], expected_bytes=32),
            credential_id=_parse_hex(desc["credentialId"]),
        )
    else:
        hw_secret = _yubikey_chalresp_hw(
            _strict_int(desc["slot"], "slot"), _parse_hex(desc["challenge"], expected_bytes=32)
        )

    pp = _prompt_passphrase(confirm=False, from_stdin=passphrase_stdin) if use_pp else None
    scrypt_salt = _parse_hex(desc["scryptSalt"], expected_bytes=32) if use_pp else None
    scrypt_n = _strict_int(desc["scryptN"], "scryptN") if use_pp else _SCRYPT_N_DEFAULT
    scrypt_r = _strict_int(desc["scryptR"], "scryptR") if use_pp else _SCRYPT_R_DEFAULT
    scrypt_p = _strict_int(desc["scryptP"], "scryptP") if use_pp else _SCRYPT_P_DEFAULT

    if mode == "fido2":
        domain_salt = _parse_hex(desc["salt"], expected_bytes=32)
        info = b"PQMultisig:v1:YubiKey:FIDO2:SLH-DSA-SHA2-128s:" + label.encode("utf-8")
    else:
        domain_salt = _parse_hex(desc["challenge"], expected_bytes=32)
        info = b"PQMultisig:v1:YubiKey:ChalResp:SLH-DSA-SHA2-128s:" + label.encode("utf-8")

    sk, pk = _derive_slh_from_seed_material(
        hw_secret,
        domain_salt,
        info,
        passphrase=pp,
        scrypt_salt=scrypt_salt,
        scrypt_n=scrypt_n,
        scrypt_r=scrypt_r,
        scrypt_p=scrypt_p,
    )
    if not hmac.compare_digest(pk, expected_pk):
        raise ValueError(
            "Derived SLH-DSA public key does not match YubiKey descriptor "
            "(wrong YubiKey, wrong slot, or wrong passphrase)"
        )
    return sk, pk


def _derive_from_yubikey_stateless(
    label: str,
    *,
    mode: str = "fido2",
    rp_id: str = _YK_DEFAULT_RP_ID,
    slot: int = 2,
    require_passphrase: bool = False,
    passphrase_stdin: bool = False,
    expected_pubkey: Optional[bytes] = None,
    hw_provider: Optional[Callable[[str, bytes], bytes]] = None,
) -> Tuple[bytes, bytes]:
    """Zero-file YubiKey derivation: discovers resident FIDO2 credential or OTP Slot directly from hardware."""
    if not _LABEL_RE.fullmatch(label):
        raise ValueError(f"Invalid --label {label!r} (allowed: 1..64 of A-Za-z0-9._-)")

    if mode == "fido2":
        salt = _yk_fido2_salt(label)
        hw_secret = (
            hw_provider(mode, salt)
            if hw_provider is not None
            else _yubikey_fido2_hmac_secret(rp_id, salt, credential_id=None, label=label)
        )
        pp = _prompt_passphrase(confirm=False, from_stdin=passphrase_stdin) if require_passphrase else None
        scrypt_salt = _yk_fido2_scrypt_salt(label) if require_passphrase else None
        info = b"PQMultisig:v1:YubiKey:FIDO2:SLH-DSA-SHA2-128s:" + label.encode("utf-8")
        sk, pk = _derive_slh_from_seed_material(
            hw_secret, salt, info, passphrase=pp, scrypt_salt=scrypt_salt
        )
    elif mode == "chalresp":
        if slot not in (1, 2):
            raise ValueError("--slot must be 1 or 2")
        challenge = _yk_chalresp_challenge(label)
        scrypt_salt = _yk_chalresp_scrypt_salt(label)
        hw_secret = hw_provider(mode, challenge) if hw_provider is not None else _yubikey_chalresp_hw(slot, challenge)
        pp = _prompt_passphrase(confirm=False, from_stdin=passphrase_stdin)
        info = b"PQMultisig:v1:YubiKey:ChalResp:SLH-DSA-SHA2-128s:" + label.encode("utf-8")
        sk, pk = _derive_slh_from_seed_material(
            hw_secret, challenge, info, passphrase=pp, scrypt_salt=scrypt_salt
        )
    else:
        raise ValueError(f"Unsupported YubiKey mode: {mode!r}")

    if expected_pubkey is not None and not hmac.compare_digest(pk, expected_pubkey):
        raise ValueError(
            f"Derived SLH-DSA public key 0x{pk.hex()} does not match --expected-pubkey 0x{expected_pubkey.hex()} "
            "(wrong YubiKey, label, or passphrase)"
        )
    return sk, pk


def _load_signer_credentials(args: argparse.Namespace) -> Tuple[bytes, bytes]:
    if getattr(args, "yubikey_label", None):
        exp_pk = _b32(args.expected_pubkey) if getattr(args, "expected_pubkey", None) else None
        return _derive_from_yubikey_stateless(
            args.yubikey_label,
            mode=getattr(args, "yubikey_mode", "fido2"),
            rp_id=getattr(args, "rp_id", _YK_DEFAULT_RP_ID),
            slot=getattr(args, "slot", 2),
            require_passphrase=getattr(args, "require_passphrase", False),
            passphrase_stdin=getattr(args, "passphrase_stdin", False),
            expected_pubkey=exp_pk,
        )
    if getattr(args, "yubikey", None):
        desc = _read_yubikey_descriptor(args.yubikey)
        return _derive_from_yubikey_descriptor(desc, passphrase_stdin=getattr(args, "passphrase_stdin", False))
    return _read_keyfile(args.keyfile)


def _cmd_yubikey_init(args: argparse.Namespace) -> None:
    if not _LABEL_RE.fullmatch(args.label):
        raise ValueError(f"Invalid --label {args.label!r} (allowed: 1..64 of A-Za-z0-9._-)")

    if args.mode == "fido2":
        salt = _yk_fido2_salt(args.label)
        use_pp = bool(args.require_passphrase)
        scrypt_salt = _yk_fido2_scrypt_salt(args.label) if use_pp else None
        info = b"PQMultisig:v1:YubiKey:FIDO2:SLH-DSA-SHA2-128s:" + args.label.encode("utf-8")

        pin_cache: List[str] = []
        try:
            if not args.overwrite:
                sys.stderr.write(
                    f"[YUBIKEY] Checking for an existing resident credential for label {args.label!r}...\n"
                )
                sys.stderr.flush()
                existing_secret = _yubikey_fido2_try_existing_secret(
                    args.rp_id, args.label, salt, pin_cache=pin_cache
                )
                if existing_secret is not None:
                    pp_existing = (
                        _prompt_passphrase(confirm=False, from_stdin=args.passphrase_stdin)
                        if use_pp
                        else None
                    )
                    _, existing_pk = _derive_slh_from_seed_material(
                        existing_secret, salt, info, passphrase=pp_existing, scrypt_salt=scrypt_salt
                    )
                    raise RuntimeError(
                        f"A resident YubiKey credential for label {args.label!r} ALREADY EXISTS on this YubiKey "
                        f"(publicKey: 0x{existing_pk.hex()}). Refusing to overwrite; pass --overwrite only if "
                        "you intentionally want to destroy and replace it."
                    )

            pp = _prompt_passphrase(confirm=True, from_stdin=args.passphrase_stdin) if use_pp else None
            sys.stderr.write(
                f"[YUBIKEY] Creating resident hmac-secret credential for label {args.label!r}...\n"
            )
            sys.stderr.flush()
            cred_id, hw_secret = _yubikey_fido2_create_credential(
                args.rp_id, args.label, resident=True, salt=salt, pin_cache=pin_cache
            )
            if hw_secret is None:
                sys.stderr.write(
                    f"[YUBIKEY] Deriving post-quantum public key for label {args.label!r}...\n"
                )
                sys.stderr.flush()
                hw_secret = _yubikey_fido2_hmac_secret(
                    args.rp_id, salt, credential_id=cred_id, pin_cache=pin_cache
                )
        finally:
            pin_cache.clear()
        _, pk = _derive_slh_from_seed_material(
            hw_secret, salt, info, passphrase=pp, scrypt_salt=scrypt_salt
        )
        desc: Dict[str, Any] = {
            "format": _YK_FORMAT,
            "algorithm": "SLH-DSA-SHA2-128s",
            "standard": "NIST FIPS 205",
            "mode": "fido2",
            "label": args.label,
            "rpId": args.rp_id,
            "credentialId": "0x" + cred_id.hex(),
            "salt": "0x" + salt.hex(),
            "usePassphrase": use_pp,
            "scryptSalt": ("0x" + scrypt_salt.hex()) if scrypt_salt else None,
            "scryptN": _SCRYPT_N_DEFAULT if use_pp else None,
            "scryptR": _SCRYPT_R_DEFAULT if use_pp else None,
            "scryptP": _SCRYPT_P_DEFAULT if use_pp else None,
            "publicKey": "0x" + pk.hex(),
        }
    else:
        if args.slot not in (1, 2):
            raise ValueError("--slot must be 1 or 2")
        challenge = _yk_chalresp_challenge(args.label)
        scrypt_salt = _yk_chalresp_scrypt_salt(args.label)
        pp = _prompt_passphrase(confirm=True, from_stdin=args.passphrase_stdin)
        hw_secret = _yubikey_chalresp_hw(args.slot, challenge)
        info = b"PQMultisig:v1:YubiKey:ChalResp:SLH-DSA-SHA2-128s:" + args.label.encode("utf-8")
        _, pk = _derive_slh_from_seed_material(
            hw_secret, challenge, info, passphrase=pp, scrypt_salt=scrypt_salt
        )
        desc = {
            "format": _YK_FORMAT,
            "algorithm": "SLH-DSA-SHA2-128s",
            "standard": "NIST FIPS 205",
            "mode": "chalresp",
            "label": args.label,
            "slot": args.slot,
            "challenge": "0x" + challenge.hex(),
            "usePassphrase": True,
            "scryptSalt": "0x" + scrypt_salt.hex(),
            "scryptN": _SCRYPT_N_DEFAULT,
            "scryptR": _SCRYPT_R_DEFAULT,
            "scryptP": _SCRYPT_P_DEFAULT,
            "publicKey": "0x" + pk.hex(),
        }

    if args.out:
        out_path = pathlib.Path(args.out)
        _write_keyfile_exclusive(out_path, json.dumps(desc, indent=2) + "\n")
        print(
            f"Initialized YubiKey (mode={args.mode}, label={args.label}) & wrote optional descriptor {out_path}. "
            f"Public key: {desc['publicKey']}"
        )
    else:
        print(
            f"Initialized YubiKey resident PQ signer (mode={args.mode}, label={args.label}, ZERO files written to disk).\n"
            f"Public key: {desc['publicKey']}"
        )


def _cmd_yubikey_pubkey(args: argparse.Namespace) -> None:
    if args.yubikey:
        desc = _read_yubikey_descriptor(args.yubikey)
        _, pk = _derive_from_yubikey_descriptor(desc, passphrase_stdin=args.passphrase_stdin)
    else:
        _, pk = _derive_from_yubikey_stateless(
            args.label,
            mode=args.mode,
            rp_id=args.rp_id,
            slot=args.slot,
            require_passphrase=args.require_passphrase,
            passphrase_stdin=args.passphrase_stdin,
        )
    print("0x" + pk.hex())


# =========================================================================
# Pure-Stdlib Solidity ABI Encoder (`build-calldata`)
# =========================================================================


def _abi_pad32(data: bytes) -> bytes:
    rem = len(data) % 32
    return data if rem == 0 else data + b"\x00" * (32 - rem)


def _abi_encode_bytes(data: bytes) -> bytes:
    return _u256(len(data)) + _abi_pad32(data)


def _abi_encode_tuple(items: Sequence[Tuple[bool, bytes]]) -> bytes:
    head_len = sum(32 if is_dyn else len(enc) for (is_dyn, enc) in items)
    head = bytearray()
    tail = bytearray()
    for is_dyn, enc in items:
        if is_dyn:
            head.extend(_u256(head_len + len(tail)))
            tail.extend(enc)
        else:
            head.extend(enc)
    return bytes(head) + bytes(tail)


def _abi_encode_call(target: str, value: int, min_pre_call_gas: int, data: bytes) -> bytes:
    return _abi_encode_tuple([
        (False, _addr(target)),
        (False, _u256(value)),
        (False, _u256(min_pre_call_gas)),
        (True, _abi_encode_bytes(data)),
    ])


def _abi_encode_calls_array(calls: Sequence[Tuple[str, int, int, bytes]]) -> bytes:
    enc_items = [_abi_encode_call(t, v, mg, d) for (t, v, mg, d) in calls]
    return _u256(len(enc_items)) + _abi_encode_tuple([(True, item) for item in enc_items])


def _abi_encode_action(
    kind: int,
    calls: Sequence[Tuple[str, int, int, bytes]],
    signer_a: bytes,
    signer_b: bytes,
    param: int,
) -> bytes:
    return _abi_encode_tuple([
        (False, _u256(kind)),
        (True, _abi_encode_calls_array(calls)),
        (False, _check_b32(signer_a, "signer_a")),
        (False, _check_b32(signer_b, "signer_b")),
        (False, _u64(param)),
    ])


def _abi_encode_proof(pk: bytes, sig: bytes) -> bytes:
    if len(sig) != slh.SIG_BYTES:
        raise ValueError(f"Expected {slh.SIG_BYTES}-byte SLH-DSA signature, got {len(sig)}")
    return _abi_encode_tuple([
        (False, _check_b32(pk, "publicKey")),
        (True, _abi_encode_bytes(sig)),
    ])


def _abi_encode_proofs_array(proofs: Sequence[Tuple[bytes, bytes]]) -> bytes:
    enc_items = [_abi_encode_proof(pk, sig) for (pk, sig) in proofs]
    return _u256(len(enc_items)) + _abi_encode_tuple([(True, item) for item in enc_items])


def _load_proof_file(path: str, expected_ctx: bytes) -> Tuple[bytes, bytes, Dict[str, Any]]:
    obj = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    if not isinstance(obj, dict):
        raise ValueError(f"Proof file {path} must be a JSON object")
    ctx = obj.get("context")
    if ctx != expected_ctx.decode():
        raise ValueError(f"Proof file {path} has context {ctx!r}; expected {expected_ctx.decode()!r}")
    pk = _b32(obj["publicKey"])
    sig = _parse_hex(obj["signature"], expected_bytes=slh.SIG_BYTES)
    return pk, sig, obj


def build_wallet_calldata(
    fn: str,
    *,
    action: Optional[Tuple[int, Sequence[Tuple[str, int, int, bytes]], bytes, bytes, int]] = None,
    proposal_id: Optional[bytes] = None,
    salt: Optional[bytes] = None,
    deadline: Optional[int] = None,
    proofs: Sequence[Tuple[bytes, bytes]] = (),
) -> bytes:
    if fn not in SELECTORS:
        raise ValueError(f"Unknown calldata function: {fn!r}")
    sel = SELECTORS[fn]
    if fn == "propose":
        if action is None or salt is None or deadline is None or len(proofs) != 1:
            raise ValueError("propose requires action, salt, deadline, and 1 proof")
        body = _abi_encode_tuple([
            (False, _check_b32(salt, "salt")),
            (True, _abi_encode_action(*action)),
            (False, _u64(deadline)),
            (True, _abi_encode_proof(*proofs[0])),
        ])
    elif fn in ("approve", "approve-cancel"):
        if proposal_id is None or len(proofs) != 1:
            raise ValueError(f"{fn} requires proposal_id and 1 proof")
        body = _abi_encode_tuple([
            (False, _check_b32(proposal_id, "proposal_id")),
            (True, _abi_encode_proof(*proofs[0])),
        ])
    elif fn in ("approve-batch", "approve-cancel-batch", "cancel-proposal"):
        if proposal_id is None or len(proofs) == 0:
            raise ValueError(f"{fn} requires proposal_id and >= 1 proof")
        body = _abi_encode_tuple([
            (False, _check_b32(proposal_id, "proposal_id")),
            (True, _abi_encode_proofs_array(proofs)),
        ])
    elif fn == "execute-proposal":
        if proposal_id is None or action is None:
            raise ValueError("execute-proposal requires proposal_id and action")
        body = _abi_encode_tuple([
            (False, _check_b32(proposal_id, "proposal_id")),
            (True, _abi_encode_action(*action)),
        ])
    elif fn == "execute-direct":
        if action is None or deadline is None or len(proofs) == 0:
            raise ValueError("execute-direct requires action, deadline, and >= 1 proof")
        body = _abi_encode_tuple([
            (True, _abi_encode_action(*action)),
            (False, _u64(deadline)),
            (True, _abi_encode_proofs_array(proofs)),
        ])
    elif fn == "emergency-pause":
        if deadline is None or len(proofs) == 0:
            raise ValueError("emergency-pause requires deadline and >= 1 proof")
        body = _abi_encode_tuple([
            (False, _u64(deadline)),
            (True, _abi_encode_proofs_array(proofs)),
        ])
    else:
        raise ValueError(f"Unsupported function: {fn!r}")
    return sel + body


def _cmd_build_calldata(args: argparse.Namespace) -> None:
    fn = args.fn
    ctx_for_fn = {
        "propose": CTX_PROPOSAL,
        "approve": CTX_PROPOSAL,
        "approve-batch": CTX_PROPOSAL,
        "approve-cancel": CTX_CANCEL,
        "approve-cancel-batch": CTX_CANCEL,
        "cancel-proposal": CTX_CANCEL,
        "execute-direct": CTX_DIRECT,
        "emergency-pause": CTX_PAUSE,
    }
    action = None
    if args.action_file:
        kind, calls, sa, sb, param, _ = _load_action_json(args.action_file)
        _validate_action_fields(kind, calls, sa, sb, param)
        action = (kind, calls, sa, sb, param)

    loaded_proofs: List[Tuple[bytes, bytes]] = []
    if args.proofs:
        exp_ctx = ctx_for_fn.get(fn)
        if exp_ctx is None:
            raise ValueError(f"--proofs is not used by {fn}")
        for ppath in args.proofs:
            pk, sig, _ = _load_proof_file(ppath, exp_ctx)
            loaded_proofs.append((pk, sig))

    pid = _b32(args.proposal_id) if args.proposal_id else None
    salt = _b32(args.salt) if args.salt else None
    cd = build_wallet_calldata(
        fn,
        action=action,
        proposal_id=pid,
        salt=salt,
        deadline=args.deadline,
        proofs=loaded_proofs,
    )
    print("0x" + cd.hex())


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
    sk, pk = _load_signer_credentials(args)
    digest = _b32(args.digest)
    ctx = CTX_MAP[args.context]
    print(json.dumps(_sign_and_format(sk, pk, digest, ctx, args.deterministic), indent=2))


# Well-known chain names and canonical ERC-20 token metadata for human-readable pre-signing review
_CHAIN_NAMES: Dict[int, str] = {
    1: "Ethereum Mainnet",
    10: "OP Mainnet",
    8453: "Base Mainnet",
    42161: "Arbitrum One",
    11155111: "Ethereum Sepolia",
    84532: "Base Sepolia",
}

_KNOWN_TOKENS: Dict[Tuple[int, str], Tuple[str, int]] = {
    # Ethereum Mainnet (1)
    (1, "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"): ("USDC", 6),
    (1, "0xdac17f958d2ee523a2206206994597c13d831ec7"): ("USDT", 6),
    (1, "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2"): ("WETH", 18),
    (1, "0x2260fac5e5542a773aa44fbcfedf7c193bc2c599"): ("WBTC", 8),
    (1, "0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf"): ("cbBTC", 8),
    (1, "0x6b175474e89094c44da98b954eedeac495271d0f"): ("DAI", 18),
    # Base Mainnet (8453)
    (8453, "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"): ("USDC", 6),
    (8453, "0x4200000000000000000000000000000000000006"): ("WETH", 18),
    (8453, "0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf"): ("cbBTC", 8),
    # Arbitrum One (42161)
    (42161, "0xaf88d065e77c8cc2239327c5edb3a432268e5831"): ("USDC", 6),
    (42161, "0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9"): ("USDT", 6),
    (42161, "0x82af49447d8a07e3bd95bd0d56f35241523fbab1"): ("WETH", 18),
}

_MAX_UINT256 = (1 << 256) - 1


def _fmt_units(raw: int, decimals: int) -> str:
    if raw == 0:
        return "0"
    with decimal.localcontext() as ctx:
        ctx.prec = 80
        val = decimal.Decimal(raw) / (decimal.Decimal(10) ** decimals)
        s = format(val, "f")
        if "." in s:
            s = s.rstrip("0").rstrip(".")
        return s


def _fmt_token_amount(chain_id: Optional[int], target: str, raw: int) -> Tuple[str, str]:
    tok = _KNOWN_TOKENS.get((chain_id, target.lower())) if chain_id is not None else None
    if raw == _MAX_UINT256:
        if tok:
            return f"UNLIMITED (MAX_UINT256) {tok[0]}", f"{tok[0]} ({target})"
        return "UNLIMITED (MAX_UINT256) raw units", target
    if tok:
        sym, dec = tok
        return f"{_fmt_units(raw, dec)} {sym} (raw {raw})", f"{sym} ({target})"
    return f"{raw} raw units (unknown decimals — verify token contract!)", target


def _decode_abi_address_word(word: bytes) -> Optional[str]:
    if len(word) != 32 or word[:12] != b"\x00" * 12:
        return None
    return "0x" + word[12:].hex()


def _format_human_call_lines(
    idx: int,
    target: str,
    value: int,
    min_gas: int,
    data: bytes,
    *,
    chain_id: Optional[int] = None,
) -> List[str]:
    eth_str = f"{_fmt_units(value, 18)} ETH" + (f" ({value} wei)" if value != 0 else "")
    lines: List[str] = []

    if len(data) == 0:
        lines.append(f"  call[{idx}]:  Native ETH transfer -> {eth_str}")
        lines.append(f"            To:        {target}")
        lines.append(f"            GasFloor:  minPreCallGas={min_gas}")
        return lines

    sel = data[:4]
    decoded = False

    if sel == bytes.fromhex("a9059cbb") and len(data) == 68:
        to_addr = _decode_abi_address_word(data[4:36])
        if to_addr is not None:
            raw_amt = int.from_bytes(data[36:68], "big")
            amt_str, tok_label = _fmt_token_amount(chain_id, target, raw_amt)
            lines.append(f"  call[{idx}]:  ERC-20 transfer -> {amt_str}")
            lines.append(f"            To:        {to_addr}")
            lines.append(f"            Token:     {tok_label}")
            decoded = True
    elif sel == bytes.fromhex("095ea7b3") and len(data) == 68:
        spender = _decode_abi_address_word(data[4:36])
        if spender is not None:
            raw_amt = int.from_bytes(data[36:68], "big")
            amt_str, tok_label = _fmt_token_amount(chain_id, target, raw_amt)
            lines.append(f"  call[{idx}]:  ERC-20 approve -> {amt_str}")
            lines.append(f"            Spender:   {spender}")
            lines.append(f"            Token:     {tok_label}")
            if raw_amt == _MAX_UINT256:
                lines.append("            [WARN]     UNLIMITED token allowance (MAX_UINT256)!")
            decoded = True
    elif sel == bytes.fromhex("23b872dd") and len(data) == 100:
        from_addr = _decode_abi_address_word(data[4:36])
        to_addr = _decode_abi_address_word(data[36:68])
        if from_addr is not None and to_addr is not None:
            raw_amt = int.from_bytes(data[68:100], "big")
            amt_str, tok_label = _fmt_token_amount(chain_id, target, raw_amt)
            lines.append(f"  call[{idx}]:  ERC-20 transferFrom -> {amt_str}")
            lines.append(f"            From:      {from_addr}")
            lines.append(f"            To:        {to_addr}")
            lines.append(f"            Token:     {tok_label}")
            decoded = True
    elif sel == bytes.fromhex("d0e30db0") and len(data) == 4:
        lines.append(f"  call[{idx}]:  WETH/Contract deposit()  (value={eth_str})")
        lines.append(f"            Contract:  {target}")
        decoded = True
    elif sel == bytes.fromhex("2e1a7d4d") and len(data) == 36:
        raw_amt = int.from_bytes(data[4:36], "big")
        amt_str, tok_label = _fmt_token_amount(chain_id, target, raw_amt)
        lines.append(f"  call[{idx}]:  WETH/Contract withdraw({amt_str})")
        lines.append(f"            Contract:  {tok_label}")
        decoded = True

    if not decoded:
        sel_hex = "0x" + sel.hex() if len(data) >= 4 else f"<short:{len(data)}B>"
        lines.append(f"  call[{idx}]:  [CUSTOM CONTRACT CALL] selector={sel_hex} ({len(data)} bytes)")
        lines.append(f"            Contract:  {target}")
        lines.append("            [WARN]     Unrecognized selector — verify raw calldata independently before signing!")

    lines.append(f"            ETH sent:  {eth_str}")
    lines.append(f"            GasFloor:  minPreCallGas={min_gas}")
    lines.append(f"            RawData:   0x{data.hex()}")
    if min_gas == 0:
        lines.append(
            f"            [WARN]     Contract call ({len(data)} B) has minPreCallGas=0. If the target "
            "swallows inner OOG, an untrusted relayer could under-gas and consume the proposal/nonce."
        )
    return lines


def _format_human_action_review(
    kind: int,
    calls: Sequence[Tuple[str, int, int, bytes]],
    signer_a: bytes,
    signer_b: bytes,
    param: int,
    act_hash: bytes,
    *,
    chain_id: Optional[int] = None,
    wallet: Optional[str] = None,
    mode: Optional[str] = None,
    epoch: Optional[int] = None,
    deadline: Optional[int] = None,
    mode_summary: Optional[str] = None,
    digest: Optional[bytes] = None,
) -> str:
    out: List[str] = []
    out.append("==================== REVIEW BEFORE SIGNING ====================")
    out.append(f"Action:   {KIND_NAMES[kind]} (kind={kind})")
    if chain_id is not None:
        cname = _CHAIN_NAMES.get(chain_id, f"Chain {chain_id}")
        out.append(f"Network:  {cname} (chainId={chain_id})")
    if wallet is not None:
        out.append(f"Vault:    {wallet}")
    if mode is not None:
        ep_part = f"epoch={epoch}, " if epoch is not None else ""
        ms_part = mode_summary or ""
        out.append(f"Mode:     {mode} ({ep_part}{ms_part})")
    if deadline is not None:
        try:
            dt = datetime.datetime.fromtimestamp(deadline, tz=datetime.timezone.utc).strftime(
                "%Y-%m-%d %H:%M:%S UTC"
            )
            out.append(f"Expires:  {dt} (unix {deadline})")
        except (OverflowError, OSError, ValueError):
            out.append(f"Expires:  unix {deadline}")
    out.append("---------------------------------------------------------------")

    if kind in (0, 1):
        for idx, (target, value, min_gas, data) in enumerate(calls):
            out.extend(_format_human_call_lines(idx, target, value, min_gas, data, chain_id=chain_id))
    elif kind == 2:
        out.append(f"  ADD SIGNER:          0x{signer_a.hex()}")
        out.append("  Effect:              Adds this SLH-DSA pubkey & bumps signerEpoch")
    elif kind == 3:
        out.append(f"  REMOVE SIGNER:       0x{signer_a.hex()}")
        out.append("  Effect:              Removes this SLH-DSA pubkey & bumps signerEpoch")
    elif kind == 4:
        out.append(f"  REPLACE SIGNER OLD:  0x{signer_a.hex()}")
        out.append(f"  REPLACE SIGNER NEW:  0x{signer_b.hex()}")
        out.append("  Effect:              Atomically swaps signer & bumps signerEpoch")
    elif kind == 5:
        out.append(f"  SET THRESHOLD:       {param} required signatures (bumps signerEpoch)")
    elif kind == 6:
        out.append(f"  SET PAUSE THRESHOLD: {param} required pause signatures (bumps signerEpoch)")
    elif kind == 7:
        hrs = param / 3600.0
        out.append(f"  SET TIMELOCK DELAY:  {param} seconds ({hrs:.2f} hours)")
        if param > 0:
            out.append("  Effect:              Enables timelock; disables executeDirect & ERC-1271")
        else:
            out.append("  Effect:              Disables timelock; enables executeDirect & ERC-1271")
    elif kind == 8:
        out.append(f"  SET PAUSED:          {'PAUSE VAULT (1)' if param == 1 else 'UNPAUSE VAULT (0)'}")

    out.append("---------------------------------------------------------------")
    out.append(f"actionHash: 0x{act_hash.hex()}")
    if digest is not None:
        out.append(f"digest:     0x{digest.hex()}")
    out.append("===============================================================")
    return "\n".join(out) + "\n"


def _cmd_inspect_action(args: argparse.Namespace) -> None:
    kind, calls, signer_a, signer_b, param, _ = _load_action_json(args.action_file)
    _validate_action_fields(kind, calls, signer_a, signer_b, param, wallet=args.wallet)
    act_hash = hash_action(kind, calls, signer_a, signer_b, param)
    print(
        _format_human_action_review(
            kind,
            calls,
            signer_a,
            signer_b,
            param,
            act_hash,
            chain_id=args.chain_id,
            wallet=args.wallet,
            deadline=args.deadline,
        ),
        end="",
    )


def _cmd_sign_action(args: argparse.Namespace) -> None:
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
        mode_summary = f"salt=0x{salt.hex()}, proposalId=0x{pid.hex()}"
    else:
        if args.nonce is None:
            raise ValueError("--nonce is required when --mode direct")
        if args.salt is not None:
            raise ValueError("--salt is only valid when --mode proposal")
        digest = direct_digest(args.chain_id, args.wallet, args.epoch, args.nonce, act_hash, args.deadline)
        ctx = CTX_DIRECT
        extra = {"directNonce": args.nonce}
        mode_summary = f"directNonce={args.nonce}"

    # Print decoded human-readable authorization payload BEFORE prompting YubiKey PIN/touch!
    sys.stderr.write(
        _format_human_action_review(
            kind,
            calls,
            signer_a,
            signer_b,
            param,
            act_hash,
            chain_id=args.chain_id,
            wallet=args.wallet,
            mode=args.mode,
            epoch=args.epoch,
            deadline=args.deadline,
            mode_summary=mode_summary,
            digest=digest,
        )
    )
    sys.stderr.flush()

    sk, pk = _load_signer_credentials(args)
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

    p_yk = sub.add_parser(
        "yubikey-init",
        help="Initialize resident YubiKey SLH-DSA signer inside hardware (ZERO files on disk required)",
    )
    p_yk.add_argument("--mode", choices=["fido2", "chalresp"], default="fido2", help="fido2 (discoverable resident HMAC-SHA-256, recommended) or chalresp (OTP Slot 2 + passphrase)")
    p_yk.add_argument("--label", required=True, help="Short signer label stored on the YubiKey (e.g. tommy, rob, vault0)")
    p_yk.add_argument("--out", default=None, help="Optional: also save a non-secret descriptor JSON (not required for signing)")
    p_yk.add_argument("--rp-id", default=_YK_DEFAULT_RP_ID, help="FIDO2 Relying Party ID (mode=fido2)")
    p_yk.add_argument("--slot", type=int, default=2, choices=[1, 2], help="YubiKey OTP slot (mode=chalresp, default=2)")
    p_yk.add_argument("--require-passphrase", action="store_true", help="Also mix a scrypt passphrase in mode=fido2 (always enabled for chalresp)")
    p_yk.add_argument("--passphrase-stdin", action="store_true", help="Read passphrase from stdin instead of interactive prompt")
    p_yk.add_argument("--overwrite", action="store_true", help="Allow overwriting an existing resident credential for this label on the YubiKey")
    p_yk.set_defaults(func=_cmd_yubikey_init)

    p_ykpk = sub.add_parser("yubikey-pubkey", help="Derive and print SLH-DSA publicKey directly from a YubiKey (zero local files)")
    ykpk_src = p_ykpk.add_mutually_exclusive_group(required=True)
    ykpk_src.add_argument("--label", help="Signer label stored on the YubiKey (zero-file mode)")
    ykpk_src.add_argument("--yubikey", help="Optional legacy descriptor JSON (*.yk.json)")
    p_ykpk.add_argument("--mode", choices=["fido2", "chalresp"], default="fido2")
    p_ykpk.add_argument("--rp-id", default=_YK_DEFAULT_RP_ID)
    p_ykpk.add_argument("--slot", type=int, default=2, choices=[1, 2])
    p_ykpk.add_argument("--require-passphrase", action="store_true")
    p_ykpk.add_argument("--passphrase-stdin", action="store_true", help="Read passphrase from stdin")
    p_ykpk.set_defaults(func=_cmd_yubikey_pubkey)

    p_sign = sub.add_parser("sign", help="Sign a precomputed 32-byte digest with a wallet context")
    sign_src = p_sign.add_mutually_exclusive_group(required=True)
    sign_src.add_argument("--yubikey-label", help="Zero-file resident YubiKey signer label (e.g. tommy)")
    sign_src.add_argument("--yubikey", help="Optional YubiKey descriptor JSON (*.yk.json)")
    sign_src.add_argument("--keyfile", help="Path to 0600 plaintext keyfile JSON")
    p_sign.add_argument("--yubikey-mode", choices=["fido2", "chalresp"], default="fido2")
    p_sign.add_argument("--rp-id", default=_YK_DEFAULT_RP_ID)
    p_sign.add_argument("--slot", type=int, default=2, choices=[1, 2])
    p_sign.add_argument("--require-passphrase", action="store_true")
    p_sign.add_argument("--expected-pubkey", default=None, help="Optional 0x... bytes32 pubkey check before signing")
    p_sign.add_argument("--passphrase-stdin", action="store_true", help="Read YubiKey passphrase from stdin")
    p_sign.add_argument("--digest", required=True)
    p_sign.add_argument("--context", choices=list(CTX_MAP.keys()), required=True)
    p_sign.add_argument("--deterministic", action="store_true")
    p_sign.set_defaults(func=_cmd_sign)

    p_ia = sub.add_parser(
        "inspect-action",
        help="Decode an Action JSON into plain English (ETH, ERC-20 transfer/approve, governance) without signing",
    )
    p_ia.add_argument("--action-file", required=True)
    p_ia.add_argument("--chain-id", type=int, default=None, help="Optional chainId for network & known token symbol lookup")
    p_ia.add_argument("--wallet", default=None, help="Optional vault address for self-call validation")
    p_ia.add_argument("--deadline", type=int, default=None, help="Optional unix deadline to display in UTC")
    p_ia.set_defaults(func=_cmd_inspect_action)

    p_sa = sub.add_parser("sign-action", help="Decode & sign a structured Action JSON with anti-blind-signing review")
    sa_src = p_sa.add_mutually_exclusive_group(required=True)
    sa_src.add_argument("--yubikey-label", help="Zero-file resident YubiKey signer label (e.g. tommy)")
    sa_src.add_argument("--yubikey", help="Optional YubiKey descriptor JSON (*.yk.json)")
    sa_src.add_argument("--keyfile", help="Path to 0600 plaintext keyfile JSON")
    p_sa.add_argument("--yubikey-mode", choices=["fido2", "chalresp"], default="fido2")
    p_sa.add_argument("--rp-id", default=_YK_DEFAULT_RP_ID)
    p_sa.add_argument("--slot", type=int, default=2, choices=[1, 2])
    p_sa.add_argument("--require-passphrase", action="store_true")
    p_sa.add_argument("--expected-pubkey", default=None, help="Optional 0x... bytes32 pubkey check before signing")
    p_sa.add_argument("--passphrase-stdin", action="store_true", help="Read YubiKey passphrase from stdin")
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

    p_cd = sub.add_parser("build-calldata", help="ABI-encode wallet transaction calldata ready for `cast send`")
    p_cd.add_argument("fn", choices=list(SELECTORS.keys()), help="Wallet function to encode")
    p_cd.add_argument("--action-file", default=None, help="Action JSON file (propose, execute-proposal, execute-direct)")
    p_cd.add_argument("--proposal-id", default=None, help="bytes32 proposalId (approve*, cancel*, execute-proposal)")
    p_cd.add_argument("--salt", default=None, help="bytes32 proposal salt (propose)")
    p_cd.add_argument("--deadline", type=int, default=None, help="uint64 deadline (propose, execute-direct, emergency-pause)")
    p_cd.add_argument("--proofs", nargs="+", default=None, help="Signed proof JSON file(s)")
    p_cd.set_defaults(func=_cmd_build_calldata)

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
    try:
        args.func(args)
    except KeyboardInterrupt:
        sys.stderr.write("\nAborted.\n")
        sys.exit(130)
    except (ValueError, RuntimeError, LookupError, FileNotFoundError, PermissionError, json.JSONDecodeError) as exc:
        if os.environ.get("PQ_DEBUG") == "1":
            raise
        sys.stderr.write(f"Error: {exc}\n")
        sys.exit(1)
    except Exception as exc:
        if os.environ.get("PQ_DEBUG") == "1":
            raise
        try:
            _translate_fido2_error(exc)
        except RuntimeError as translated:
            sys.stderr.write(f"Error: {translated}\n")
            sys.exit(1)
        sys.stderr.write(f"Error: {exc}\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
