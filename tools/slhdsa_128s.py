#!/usr/bin/env python3
"""
NIST FIPS 205 SLH-DSA-SHA2-128s (Stateless Hash-Based Digital Signature Algorithm)
Pure Python stdlib reference implementation (zero external dependencies).

Parameters (FIPS 205 Table 2 — SLH-DSA-SHA2-128s, NIST Security Category 1):
    n     = 16   (128-bit security parameter; PK = 32 bytes, SK = 64 bytes)
    h     = 63   (total hypertree height)
    d     = 7    (number of hypertree layers)
    h'    = 9    (height of each XMSS subtree = h / d)
    a     = 12   (height of each FORS tree)
    k     = 14   (number of FORS trees)
    lg_w  = 4    (w = 16 Winternitz parameter)
    len1  = 32   (ceil(8*n / lg_w))
    len2  = 3    (floor(log2(len1 * (w - 1)) / lg_w) + 1)
    len   = 35   (len1 + len2)
    m     = 30   (message digest length in bytes)
    SIG   = 7856 bytes
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import List, Optional, Tuple

# FIPS 205 Table 2 constants for SLH-DSA-SHA2-128s
N = 16
H = 63
D = 7
HP = 9        # h' = h // d
A = 12
K = 14
LG_W = 4
W = 16        # 2 ** LG_W
LEN1 = 32
LEN2 = 3
WOTS_LEN = 35
M_BYTES = 30
PK_BYTES = 32
SK_BYTES = 64
SIG_BYTES = 7856

# ADRS type constants (FIPS 205 Table 1)
WOTS_HASH = 0
WOTS_PK = 1
TREE = 2
FORS_TREE = 3
FORS_ROOTS = 4
WOTS_PRF = 5
FORS_PRF = 6

ZERO_48 = b"\x00" * 48


class ADRS:
    """32-byte FIPS 205 Address with 22-byte SHA2 compressed representation (ADRS^c)."""

    __slots__ = ("layer", "tree", "type", "w1", "w2", "w3")

    def __init__(
        self,
        layer: int = 0,
        tree: int = 0,
        type_: int = 0,
        w1: int = 0,
        w2: int = 0,
        w3: int = 0,
    ) -> None:
        self.layer = layer & 0xFFFFFFFF
        self.tree = tree & 0xFFFFFFFFFFFFFFFF
        self.type = type_ & 0xFFFFFFFF
        self.w1 = w1 & 0xFFFFFFFF
        self.w2 = w2 & 0xFFFFFFFF
        self.w3 = w3 & 0xFFFFFFFF

    def copy(self) -> "ADRS":
        return ADRS(self.layer, self.tree, self.type, self.w1, self.w2, self.w3)

    def set_layer_address(self, layer: int) -> None:
        self.layer = layer & 0xFFFFFFFF

    def set_tree_address(self, tree: int) -> None:
        self.tree = tree

    def set_type_and_clear(self, y: int) -> None:
        self.type = y & 0xFFFFFFFF
        self.w1 = 0
        self.w2 = 0
        self.w3 = 0

    def set_key_pair_address(self, i: int) -> None:
        self.w1 = i & 0xFFFFFFFF

    def get_key_pair_address(self) -> int:
        return self.w1

    def set_chain_address(self, i: int) -> None:
        self.w2 = i & 0xFFFFFFFF

    def set_tree_height(self, i: int) -> None:
        self.w2 = i & 0xFFFFFFFF

    def set_hash_address(self, i: int) -> None:
        self.w3 = i & 0xFFFFFFFF

    def set_tree_index(self, i: int) -> None:
        self.w3 = i & 0xFFFFFFFF

    def compressed(self) -> bytes:
        """Return 22-byte ADRS^c = ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32]."""
        return (
            (self.layer & 0xFF).to_bytes(1, "big")
            + (self.tree & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "big")
            + (self.type & 0xFF).to_bytes(1, "big")
            + self.w1.to_bytes(4, "big")
            + self.w2.to_bytes(4, "big")
            + self.w3.to_bytes(4, "big")
        )


# ---------------------------------------------------------------------------
# FIPS 205 Section 11.2.1 SHA2 Category 1 (n=16) hash functions
# ---------------------------------------------------------------------------

def _sha256_prefix(pk_seed: bytes) -> "hashlib._Hash":
    """Pre-compute SHA-256 compression state over the 64-byte block PK.seed || 0^48."""
    h = hashlib.sha256()
    h.update(pk_seed)
    h.update(ZERO_48)
    return h


def _hash_with_prefix(prefix: "hashlib._Hash", adrs_c: bytes, msg: bytes) -> bytes:
    h = prefix.copy()
    h.update(adrs_c)
    h.update(msg)
    return h.digest()[:N]


def prf_msg(sk_prf: bytes, opt_rand: bytes, m_prime: bytes) -> bytes:
    return hmac.new(sk_prf, opt_rand + m_prime, hashlib.sha256).digest()[:N]


def h_msg(r: bytes, pk_seed: bytes, pk_root: bytes, m_prime: bytes) -> bytes:
    inner = hashlib.sha256(r + pk_seed + pk_root + m_prime).digest()
    # MGF1-SHA-256(R || PK.seed || inner, m=30): only counter 0x00000000 needed since 30 <= 32
    return hashlib.sha256(r + pk_seed + inner + b"\x00\x00\x00\x00").digest()[:M_BYTES]


# ---------------------------------------------------------------------------
# FIPS 205 Base conversions (Algorithm 4)
# ---------------------------------------------------------------------------

def base_2b(x: bytes, b: int, out_len: int) -> List[int]:
    in_idx = 0
    bits = 0
    total = 0
    mask = (1 << b) - 1
    out: List[int] = []
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) + x[in_idx]
            in_idx += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & mask)
    return out


# ---------------------------------------------------------------------------
# WOTS+ (FIPS 205 Section 5, Algorithms 5-8)
# ---------------------------------------------------------------------------

def _wots_msg_nibbles(msg: bytes) -> List[int]:
    """Extract 32 message nibbles + 3 checksum nibbles (total 35)."""
    nibbles = [0] * WOTS_LEN
    csum = 0
    for i in range(N):
        byte_val = msg[i]
        hi = byte_val >> 4
        lo = byte_val & 0x0F
        nibbles[2 * i] = hi
        nibbles[2 * i + 1] = lo
        csum += (W - 1 - hi) + (W - 1 - lo)
    # len2 = 3, lg_w = 4 -> csum fits in 12 bits; shift left by 4 aligns to 2 bytes,
    # top 3 nibbles are simply (csum >> 8) & 0xf, (csum >> 4) & 0xf, csum & 0xf
    nibbles[32] = (csum >> 8) & 0x0F
    nibbles[33] = (csum >> 4) & 0x0F
    nibbles[34] = csum & 0x0F
    return nibbles


def _chain(x: bytes, start: int, steps: int, prefix: "hashlib._Hash", adrs: ADRS) -> bytes:
    tmp = x
    for j in range(start, start + steps):
        adrs.set_hash_address(j)
        tmp = _hash_with_prefix(prefix, adrs.compressed(), tmp)
    return tmp


def _wots_pk_gen(sk_seed: bytes, prefix: "hashlib._Hash", adrs: ADRS) -> bytes:
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(WOTS_PRF)
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address())

    wots_adrs = adrs.copy()
    tmp_parts = bytearray(WOTS_LEN * N)
    for i in range(WOTS_LEN):
        sk_adrs.set_chain_address(i)
        sk = _hash_with_prefix(prefix, sk_adrs.compressed(), sk_seed)
        wots_adrs.set_chain_address(i)
        pk_i = _chain(sk, 0, W - 1, prefix, wots_adrs)
        tmp_parts[i * N : (i + 1) * N] = pk_i

    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(WOTS_PK)
    pk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return _hash_with_prefix(prefix, pk_adrs.compressed(), bytes(tmp_parts))


def _wots_sign(msg: bytes, sk_seed: bytes, prefix: "hashlib._Hash", adrs: ADRS) -> bytes:
    nibbles = _wots_msg_nibbles(msg)
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(WOTS_PRF)
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address())

    wots_adrs = adrs.copy()
    sig = bytearray(WOTS_LEN * N)
    for i in range(WOTS_LEN):
        sk_adrs.set_chain_address(i)
        sk = _hash_with_prefix(prefix, sk_adrs.compressed(), sk_seed)
        wots_adrs.set_chain_address(i)
        sig[i * N : (i + 1) * N] = _chain(sk, 0, nibbles[i], prefix, wots_adrs)
    return bytes(sig)


def _wots_pk_from_sig(sig: bytes, msg: bytes, prefix: "hashlib._Hash", adrs: ADRS) -> bytes:
    nibbles = _wots_msg_nibbles(msg)
    wots_adrs = adrs.copy()
    tmp_parts = bytearray(WOTS_LEN * N)
    for i in range(WOTS_LEN):
        wots_adrs.set_chain_address(i)
        sig_i = sig[i * N : (i + 1) * N]
        tmp_parts[i * N : (i + 1) * N] = _chain(sig_i, nibbles[i], W - 1 - nibbles[i], prefix, wots_adrs)

    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(WOTS_PK)
    pk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return _hash_with_prefix(prefix, pk_adrs.compressed(), bytes(tmp_parts))


# ---------------------------------------------------------------------------
# XMSS Subtrees & Hypertree (FIPS 205 Sections 6-7, Algorithms 9-13)
# ---------------------------------------------------------------------------

def _xmss_build_tree(sk_seed: bytes, prefix: "hashlib._Hash", adrs: ADRS) -> List[List[bytes]]:
    """Build entire height-HP XMSS subtree bottom-up; returns levels[0..HP]."""
    num_leaves = 1 << HP
    leaf_adrs = adrs.copy()
    leaves: List[bytes] = []
    for idx in range(num_leaves):
        leaf_adrs.set_type_and_clear(WOTS_HASH)
        leaf_adrs.set_key_pair_address(idx)
        leaves.append(_wots_pk_gen(sk_seed, prefix, leaf_adrs))

    levels: List[List[bytes]] = [leaves]
    tree_adrs = adrs.copy()
    tree_adrs.set_type_and_clear(TREE)
    cur = leaves
    for height in range(1, HP + 1):
        tree_adrs.set_tree_height(height)
        nxt: List[bytes] = []
        for idx in range(len(cur) >> 1):
            tree_adrs.set_tree_index(idx)
            nxt.append(_hash_with_prefix(prefix, tree_adrs.compressed(), cur[2 * idx] + cur[2 * idx + 1]))
        levels.append(nxt)
        cur = nxt
    return levels


def _xmss_sign(msg: bytes, sk_seed: bytes, idx_leaf: int, prefix: "hashlib._Hash", adrs: ADRS) -> Tuple[bytes, bytes]:
    """Return (xmss_sig, subtree_root)."""
    levels = _xmss_build_tree(sk_seed, prefix, adrs)
    wots_adrs = adrs.copy()
    wots_adrs.set_type_and_clear(WOTS_HASH)
    wots_adrs.set_key_pair_address(idx_leaf)
    sig_wots = _wots_sign(msg, sk_seed, prefix, wots_adrs)

    auth = bytearray(HP * N)
    for j in range(HP):
        sib = (idx_leaf >> j) ^ 1
        auth[j * N : (j + 1) * N] = levels[j][sib]
    return sig_wots + bytes(auth), levels[HP][0]


def _xmss_pk_from_sig(idx_leaf: int, sig_xmss: bytes, msg: bytes, prefix: "hashlib._Hash", adrs: ADRS) -> bytes:
    wots_adrs = adrs.copy()
    wots_adrs.set_type_and_clear(WOTS_HASH)
    wots_adrs.set_key_pair_address(idx_leaf)
    sig_wots = sig_xmss[: WOTS_LEN * N]
    auth = sig_xmss[WOTS_LEN * N :]

    node = _wots_pk_from_sig(sig_wots, msg, prefix, wots_adrs)

    tree_adrs = adrs.copy()
    tree_adrs.set_type_and_clear(TREE)
    tree_idx = idx_leaf
    for j in range(HP):
        tree_adrs.set_tree_height(j + 1)
        sib = auth[j * N : (j + 1) * N]
        if (idx_leaf >> j) & 1 == 0:
            tree_idx >>= 1
            tree_adrs.set_tree_index(tree_idx)
            node = _hash_with_prefix(prefix, tree_adrs.compressed(), node + sib)
        else:
            tree_idx = (tree_idx - 1) >> 1
            tree_adrs.set_tree_index(tree_idx)
            node = _hash_with_prefix(prefix, tree_adrs.compressed(), sib + node)
    return node


def _ht_sign(msg: bytes, sk_seed: bytes, prefix: "hashlib._Hash", idx_tree: int, idx_leaf: int) -> bytes:
    adrs = ADRS(layer=0, tree=idx_tree)
    sig_tmp, root = _xmss_sign(msg, sk_seed, idx_leaf, prefix, adrs)
    sig_ht = bytearray(sig_tmp)
    for j in range(1, D):
        idx_leaf = idx_tree & ((1 << HP) - 1)
        idx_tree >>= HP
        adrs = ADRS(layer=j, tree=idx_tree)
        sig_tmp, root = _xmss_sign(root, sk_seed, idx_leaf, prefix, adrs)
        sig_ht.extend(sig_tmp)
    return bytes(sig_ht)


def _ht_verify(
    msg: bytes, sig_ht: bytes, prefix: "hashlib._Hash", idx_tree: int, idx_leaf: int, pk_root: bytes
) -> bool:
    layer_bytes = (WOTS_LEN + HP) * N
    adrs = ADRS(layer=0, tree=idx_tree)
    node = _xmss_pk_from_sig(idx_leaf, sig_ht[:layer_bytes], msg, prefix, adrs)
    for j in range(1, D):
        idx_leaf = idx_tree & ((1 << HP) - 1)
        idx_tree >>= HP
        adrs = ADRS(layer=j, tree=idx_tree)
        sig_j = sig_ht[j * layer_bytes : (j + 1) * layer_bytes]
        node = _xmss_pk_from_sig(idx_leaf, sig_j, node, prefix, adrs)
    return hmac.compare_digest(node, pk_root)


# ---------------------------------------------------------------------------
# FORS (FIPS 205 Section 8, Algorithms 14-17)
# ---------------------------------------------------------------------------

def _fors_sk_gen(sk_seed: bytes, prefix: "hashlib._Hash", adrs: ADRS, idx: int) -> bytes:
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(FORS_PRF)
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    sk_adrs.set_tree_height(0)
    sk_adrs.set_tree_index(idx)
    return _hash_with_prefix(prefix, sk_adrs.compressed(), sk_seed)


def _fors_sign(md: bytes, sk_seed: bytes, prefix: "hashlib._Hash", adrs: ADRS) -> Tuple[bytes, bytes]:
    """Return (sig_fors, pk_fors)."""
    indices = base_2b(md, A, K)
    num_leaves = 1 << A
    sig_fors = bytearray()
    roots = bytearray(K * N)

    tree_adrs = adrs.copy()
    for i in range(K):
        base_idx = i * num_leaves
        # Build tree i bottom-up
        leaves: List[bytes] = []
        tree_adrs.set_tree_height(0)
        sk_selected = b""
        for j in range(num_leaves):
            leaf_idx = base_idx + j
            sk_val = _fors_sk_gen(sk_seed, prefix, adrs, leaf_idx)
            if j == indices[i]:
                sk_selected = sk_val
            tree_adrs.set_tree_index(leaf_idx)
            leaves.append(_hash_with_prefix(prefix, tree_adrs.compressed(), sk_val))

        levels: List[List[bytes]] = [leaves]
        cur = leaves
        for h_lvl in range(1, A + 1):
            tree_adrs.set_tree_height(h_lvl)
            offset = i * (1 << (A - h_lvl))
            nxt: List[bytes] = []
            for j in range(len(cur) >> 1):
                tree_adrs.set_tree_index(offset + j)
                nxt.append(_hash_with_prefix(prefix, tree_adrs.compressed(), cur[2 * j] + cur[2 * j + 1]))
            levels.append(nxt)
            cur = nxt

        sig_fors.extend(sk_selected)
        for h_lvl in range(A):
            sib = (indices[i] >> h_lvl) ^ 1
            sig_fors.extend(levels[h_lvl][sib])
        roots[i * N : (i + 1) * N] = levels[A][0]

    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(FORS_ROOTS)
    pk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    pk_fors = _hash_with_prefix(prefix, pk_adrs.compressed(), bytes(roots))
    return bytes(sig_fors), pk_fors


def _fors_pk_from_sig(sig_fors: bytes, md: bytes, prefix: "hashlib._Hash", adrs: ADRS) -> bytes:
    indices = base_2b(md, A, K)
    roots = bytearray(K * N)
    tree_bytes = (1 + A) * N
    tree_adrs = adrs.copy()
    for i in range(K):
        chunk = sig_fors[i * tree_bytes : (i + 1) * tree_bytes]
        sk_i = chunk[:N]
        auth = chunk[N:]
        tree_idx = (i << A) + indices[i]
        tree_adrs.set_tree_height(0)
        tree_adrs.set_tree_index(tree_idx)
        node = _hash_with_prefix(prefix, tree_adrs.compressed(), sk_i)
        for j in range(A):
            tree_adrs.set_tree_height(j + 1)
            sib = auth[j * N : (j + 1) * N]
            if (indices[i] >> j) & 1 == 0:
                tree_idx >>= 1
                tree_adrs.set_tree_index(tree_idx)
                node = _hash_with_prefix(prefix, tree_adrs.compressed(), node + sib)
            else:
                tree_idx = (tree_idx - 1) >> 1
                tree_adrs.set_tree_index(tree_idx)
                node = _hash_with_prefix(prefix, tree_adrs.compressed(), sib + node)
        roots[i * N : (i + 1) * N] = node

    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(FORS_ROOTS)
    pk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return _hash_with_prefix(prefix, pk_adrs.compressed(), bytes(roots))


# ---------------------------------------------------------------------------
# FIPS 205 Internal & Pure External APIs (Algorithms 18-24)
# ---------------------------------------------------------------------------

def slh_keygen_internal(sk_seed: bytes, sk_prf: bytes, pk_seed: bytes) -> Tuple[bytes, bytes]:
    """Algorithm 18: returns (sk[64], pk[32])."""
    if len(sk_seed) != N or len(sk_prf) != N or len(pk_seed) != N:
        raise ValueError("All seeds must be exactly 16 bytes")
    prefix = _sha256_prefix(pk_seed)
    adrs = ADRS(layer=D - 1, tree=0)
    levels = _xmss_build_tree(sk_seed, prefix, adrs)
    pk_root = levels[HP][0]
    sk = sk_seed + sk_prf + pk_seed + pk_root
    pk = pk_seed + pk_root
    return sk, pk


def slh_keygen() -> Tuple[bytes, bytes]:
    """Algorithm 21: generate fresh random SLH-DSA-SHA2-128s keypair (sk[64], pk[32])."""
    return slh_keygen_internal(
        secrets.token_bytes(N),
        secrets.token_bytes(N),
        secrets.token_bytes(N),
    )


def slh_sign_internal(m_prime: bytes, sk: bytes, addrnd: Optional[bytes] = None) -> bytes:
    """Algorithm 19: internal signing returning 7,856-byte signature."""
    if len(sk) != SK_BYTES:
        raise ValueError("SK must be 64 bytes")
    sk_seed = sk[0:16]
    sk_prf = sk[16:32]
    pk_seed = sk[32:48]
    pk_root = sk[48:64]

    opt_rand = pk_seed if addrnd is None else addrnd
    if len(opt_rand) != N:
        raise ValueError("addrnd must be 16 bytes")

    r = prf_msg(sk_prf, opt_rand, m_prime)
    digest = h_msg(r, pk_seed, pk_root, m_prime)

    md = digest[0:21]
    idx_tree = int.from_bytes(digest[21:28], "big") & ((1 << (H - HP)) - 1)
    idx_leaf = int.from_bytes(digest[28:30], "big") & ((1 << HP) - 1)

    prefix = _sha256_prefix(pk_seed)
    fors_adrs = ADRS(layer=0, tree=idx_tree, type_=FORS_TREE, w1=idx_leaf)
    sig_fors, pk_fors = _fors_sign(md, sk_seed, prefix, fors_adrs)
    sig_ht = _ht_sign(pk_fors, sk_seed, prefix, idx_tree, idx_leaf)
    sig = r + sig_fors + sig_ht
    if len(sig) != SIG_BYTES:
        raise RuntimeError(f"Unexpected SLH-DSA signature length: {len(sig)}")
    return sig


def slh_sign(message: bytes, ctx: bytes, sk: bytes, addrnd: Optional[bytes] = None, hedged: bool = True) -> bytes:
    """Algorithm 22: pure external SLH-DSA-SHA2-128s signing."""
    if len(ctx) > 255:
        raise ValueError("Context string length must be <= 255 bytes")
    if not hedged and addrnd is not None:
        raise ValueError("addrnd cannot be provided when hedged=False")
    if addrnd is None and hedged:
        addrnd = secrets.token_bytes(N)
    m_prime = b"\x00" + bytes([len(ctx)]) + ctx + message
    return slh_sign_internal(m_prime, sk, addrnd=addrnd)


def slh_verify_internal(m_prime: bytes, sig: bytes, pk: bytes) -> bool:
    """Algorithm 20: internal verification (never raises on malformed input)."""
    if len(pk) != PK_BYTES or len(sig) != SIG_BYTES:
        return False
    pk_seed = pk[0:16]
    pk_root = pk[16:32]

    r = sig[0:16]
    sig_fors = sig[16:2928]
    sig_ht = sig[2928:7856]

    digest = h_msg(r, pk_seed, pk_root, m_prime)
    md = digest[0:21]
    idx_tree = int.from_bytes(digest[21:28], "big") & ((1 << (H - HP)) - 1)
    idx_leaf = int.from_bytes(digest[28:30], "big") & ((1 << HP) - 1)

    prefix = _sha256_prefix(pk_seed)
    fors_adrs = ADRS(layer=0, tree=idx_tree, type_=FORS_TREE, w1=idx_leaf)
    pk_fors = _fors_pk_from_sig(sig_fors, md, prefix, fors_adrs)
    return _ht_verify(pk_fors, sig_ht, prefix, idx_tree, idx_leaf, pk_root)


def slh_verify(message: bytes, sig: bytes, ctx: bytes, pk: bytes) -> bool:
    """Algorithm 24: pure external SLH-DSA-SHA2-128s verification."""
    if len(ctx) > 255 or len(pk) != PK_BYTES or len(sig) != SIG_BYTES:
        return False
    m_prime = b"\x00" + bytes([len(ctx)]) + ctx + message
    return slh_verify_internal(m_prime, sig, pk)
