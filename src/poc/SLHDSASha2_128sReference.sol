// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ISLHDSAVerifier} from "../interfaces/ISLHDSAVerifier.sol";

/// @title SLHDSASha2_128sReference
/// @notice Clean, textbook, audit-first Solidity POC implementation of NIST FIPS 205
///         SLH-DSA-SHA2-128s (NIST Security Category 1, 128-bit post-quantum security).
/// @dev Follows NIST FIPS 205 Algorithms 4-24 verbatim without inline assembly.
///      Serves as the readable reference specification and differential-fuzzing oracle
///      for `SLHDSASha2_128sOptimized`.
contract SLHDSASha2_128sReference is ISLHDSAVerifier {
    // =========================================================================
    // FIPS 205 Table 2 Constants — SLH-DSA-SHA2-128s
    // =========================================================================

    uint256 public constant N = 16;
    uint256 public constant H = 63;
    uint256 public constant D = 7;
    uint256 public constant HP = 9;          // h' = h / d
    uint256 public constant A = 12;          // FORS tree height
    uint256 public constant K = 14;          // Number of FORS trees
    uint256 public constant W = 16;          // Winternitz parameter (lg_w = 4)
    uint256 public constant WOTS_LEN = 35;   // len1 (32) + len2 (3)
    uint256 public constant SIG_BYTES = 7856;

    // Signature byte offsets
    uint256 internal constant FORS_OFFSET = 16;
    uint256 internal constant FORS_TREE_BYTES = 208;  // (1 + A) * N = 13 * 16
    uint256 internal constant HT_OFFSET = 2928;       // 16 + 14 * 208
    uint256 internal constant XMSS_LAYER_BYTES = 704; // (WOTS_LEN + HP) * N = 44 * 16
    uint256 internal constant WOTS_SIG_BYTES = 560;   // WOTS_LEN * N = 35 * 16

    // ADRS type constants (FIPS 205 Table 1)
    uint8 internal constant TYPE_WOTS_HASH = 0;
    uint8 internal constant TYPE_WOTS_PK = 1;
    uint8 internal constant TYPE_TREE = 2;
    uint8 internal constant TYPE_FORS_TREE = 3;
    uint8 internal constant TYPE_FORS_ROOTS = 4;

    struct Adrs {
        uint8 layer;
        uint64 tree;
        uint8 adrsType;
        uint32 word1; // keyPairAddress (or 0 for TREE)
        uint32 word2; // chainAddress (WOTS_HASH) / treeHeight (TREE, FORS_TREE)
        uint32 word3; // hashAddress (WOTS_HASH) / treeIndex (TREE, FORS_TREE)
    }

    // =========================================================================
    // External Verification API (ISLHDSAVerifier)
    // =========================================================================

    /// @inheritdoc ISLHDSAVerifier
    function verify(
        bytes32 publicKey,
        bytes calldata message,
        bytes calldata ctx,
        bytes calldata signature
    ) external pure override returns (bool) {
        if (ctx.length > 255 || signature.length != SIG_BYTES) {
            return false;
        }
        bytes memory mPrime = abi.encodePacked(bytes1(0x00), uint8(ctx.length), ctx, message);
        return _verifyInternalMem(publicKey, mPrime, signature);
    }

    /// @inheritdoc ISLHDSAVerifier
    function verifyDigest32(
        bytes32 publicKey,
        bytes32 digest,
        bytes calldata ctx,
        bytes calldata signature
    ) external pure override returns (bool) {
        if (ctx.length > 255 || signature.length != SIG_BYTES) {
            return false;
        }
        bytes memory mPrime = abi.encodePacked(bytes1(0x00), uint8(ctx.length), ctx, digest);
        return _verifyInternalMem(publicKey, mPrime, signature);
    }

    /// @inheritdoc ISLHDSAVerifier
    function verifyInternal(
        bytes32 publicKey,
        bytes calldata message,
        bytes calldata signature
    ) external pure override returns (bool) {
        if (signature.length != SIG_BYTES) {
            return false;
        }
        return _verifyInternalMem(publicKey, message, signature);
    }

    // =========================================================================
    // FIPS 205 Algorithm 20 — slh_verify_internal
    // =========================================================================

    function _verifyInternalMem(
        bytes32 publicKey,
        bytes memory mPrime,
        bytes calldata signature
    ) internal pure returns (bool) {
        bytes16 pkSeed = bytes16(publicKey);
        bytes16 pkRoot = bytes16(uint128(uint256(publicKey)));
        bytes16 r = bytes16(signature[0:16]);

        // Step 1: H_msg(R, PK.seed, PK.root, M') -> 30-byte digest in top 240 bits of bytes32
        uint256 digestWord = uint256(_hMsg(r, pkSeed, pkRoot, mPrime));

        // Extract idx_tree (54 bits from bytes [21..27]) and idx_leaf (9 bits from bytes [28..29])
        uint64 idxTree = uint64((digestWord >> 32) & 0x3fffffffffffff);
        uint32 idxLeaf = uint32((digestWord >> 16) & 0x1ff);

        // Step 2: Recover FORS public key from SIG_FORS
        bytes16 pkFors = _forsPkFromSig(signature, digestWord, pkSeed, idxTree, idxLeaf);

        // Step 3: Verify Hypertree from pkFors up to PK.root
        bytes16 computedRoot = _htVerifyRoot(pkFors, signature, pkSeed, idxTree, idxLeaf);

        return computedRoot == pkRoot;
    }

    // =========================================================================
    // FIPS 205 Section 11.2.1 — SHA2 Category 1 (n=16) Hash Functions
    // =========================================================================

    function _hMsg(
        bytes16 r,
        bytes16 pkSeed,
        bytes16 pkRoot,
        bytes memory mPrime
    ) internal pure returns (bytes32) {
        bytes32 inner = sha256(abi.encodePacked(r, pkSeed, pkRoot, mPrime));
        // MGF1-SHA-256 with m=30 <= 32 requires only counter 0x00000000
        return sha256(abi.encodePacked(r, pkSeed, inner, bytes4(0)));
    }

    function _compressAdrs(Adrs memory a) internal pure returns (bytes memory) {
        return abi.encodePacked(a.layer, a.tree, a.adrsType, a.word1, a.word2, a.word3);
    }

    function _hashF(bytes16 pkSeed, Adrs memory a, bytes16 m1) internal pure returns (bytes16) {
        bytes32 h = sha256(abi.encodePacked(pkSeed, bytes32(0), bytes16(0), _compressAdrs(a), m1));
        return bytes16(h);
    }

    function _hashH(bytes16 pkSeed, Adrs memory a, bytes16 left, bytes16 right) internal pure returns (bytes16) {
        bytes32 h = sha256(abi.encodePacked(pkSeed, bytes32(0), bytes16(0), _compressAdrs(a), left, right));
        return bytes16(h);
    }

    function _hashTl(bytes16 pkSeed, Adrs memory a, bytes memory ml) internal pure returns (bytes16) {
        bytes32 h = sha256(abi.encodePacked(pkSeed, bytes32(0), bytes16(0), _compressAdrs(a), ml));
        return bytes16(h);
    }

    // =========================================================================
    // FIPS 205 Algorithm 17 — fors_pkFromSig
    // =========================================================================

    function _forsPkFromSig(
        bytes calldata signature,
        uint256 digestWord,
        bytes16 pkSeed,
        uint64 idxTree,
        uint32 idxLeaf
    ) internal pure returns (bytes16) {
        bytes memory roots = new bytes(K * N);
        Adrs memory adrs = Adrs({
            layer: 0,
            tree: idxTree,
            adrsType: TYPE_FORS_TREE,
            word1: idxLeaf,
            word2: 0,
            word3: 0
        });

        for (uint256 i = 0; i < K; ++i) {
            // 12-bit FORS leaf index i from top 168 bits of digestWord
            uint32 idx = uint32((digestWord >> (244 - i * 12)) & 0xfff);
            uint256 treeOffset = FORS_OFFSET + i * FORS_TREE_BYTES;

            bytes16 sk = bytes16(signature[treeOffset:treeOffset + 16]);
            uint32 treeIdx = uint32((i << A) + idx);

            adrs.word2 = 0;       // treeHeight = 0
            adrs.word3 = treeIdx; // treeIndex
            bytes16 node = _hashF(pkSeed, adrs, sk);

            for (uint256 j = 0; j < A; ++j) {
                uint256 authPos = treeOffset + 16 + j * 16;
                bytes16 authNode = bytes16(signature[authPos:authPos + 16]);
                adrs.word2 = uint32(j + 1);
                treeIdx >>= 1;
                adrs.word3 = treeIdx;

                if (((idx >> j) & 1) == 0) {
                    node = _hashH(pkSeed, adrs, node, authNode);
                } else {
                    node = _hashH(pkSeed, adrs, authNode, node);
                }
            }

            // Write 16-byte root into roots[i*16 .. (i+1)*16]
            for (uint256 b = 0; b < 16; ++b) {
                roots[i * 16 + b] = node[b];
            }
        }

        // Compress K FORS roots with FORS_ROOTS ADRS
        Adrs memory pkAdrs = Adrs({
            layer: 0,
            tree: idxTree,
            adrsType: TYPE_FORS_ROOTS,
            word1: idxLeaf,
            word2: 0,
            word3: 0
        });
        return _hashTl(pkSeed, pkAdrs, roots);
    }

    // =========================================================================
    // FIPS 205 Algorithms 7, 11, 13 — wots_pkFromSig, xmss_pkFromSig, ht_verify
    // =========================================================================

    function _htVerifyRoot(
        bytes16 node,
        bytes calldata signature,
        bytes16 pkSeed,
        uint64 idxTree,
        uint32 idxLeaf
    ) internal pure returns (bytes16) {
        for (uint256 layer = 0; layer < D; ++layer) {
            if (layer > 0) {
                idxLeaf = uint32(idxTree & 0x1ff);
                idxTree >>= HP;
            }
            uint256 layerOffset = HT_OFFSET + layer * XMSS_LAYER_BYTES;
            node = _xmssPkFromSig(idxLeaf, signature, layerOffset, node, pkSeed, uint8(layer), idxTree);
        }
        return node;
    }

    function _xmssPkFromSig(
        uint32 idxLeaf,
        bytes calldata signature,
        uint256 layerOffset,
        bytes16 msgNode,
        bytes16 pkSeed,
        uint8 layer,
        uint64 idxTree
    ) internal pure returns (bytes16) {
        bytes16 node = _wotsPkFromSig(signature, layerOffset, msgNode, pkSeed, layer, idxTree, idxLeaf);

        // Climb XMSS subtree auth path of height HP = 9
        Adrs memory adrs = Adrs({
            layer: layer,
            tree: idxTree,
            adrsType: TYPE_TREE,
            word1: 0,
            word2: 0,
            word3: 0
        });
        uint32 treeIdx = idxLeaf;
        uint256 authBase = layerOffset + WOTS_SIG_BYTES;

        for (uint256 k = 0; k < HP; ++k) {
            bytes16 authNode = bytes16(signature[authBase + k * 16:authBase + (k + 1) * 16]);
            adrs.word2 = uint32(k + 1);
            treeIdx >>= 1;
            adrs.word3 = treeIdx;

            if (((idxLeaf >> k) & 1) == 0) {
                node = _hashH(pkSeed, adrs, node, authNode);
            } else {
                node = _hashH(pkSeed, adrs, authNode, node);
            }
        }
        return node;
    }

    function _wotsPkFromSig(
        bytes calldata signature,
        uint256 wotsOffset,
        bytes16 msgNode,
        bytes16 pkSeed,
        uint8 layer,
        uint64 idxTree,
        uint32 idxLeaf
    ) internal pure returns (bytes16) {
        uint8[35] memory msgNibbles;
        uint256 csum = 0;

        for (uint256 i = 0; i < 16; ++i) {
            uint8 byteVal = uint8(msgNode[i]);
            uint8 hi = byteVal >> 4;
            uint8 lo = byteVal & 0x0f;
            msgNibbles[2 * i] = hi;
            msgNibbles[2 * i + 1] = lo;
            csum += (15 - hi) + (15 - lo);
        }
        msgNibbles[32] = uint8((csum >> 8) & 0x0f);
        msgNibbles[33] = uint8((csum >> 4) & 0x0f);
        msgNibbles[34] = uint8(csum & 0x0f);

        Adrs memory adrs = Adrs({
            layer: layer,
            tree: idxTree,
            adrsType: TYPE_WOTS_HASH,
            word1: idxLeaf,
            word2: 0,
            word3: 0
        });

        bytes memory tmp = new bytes(WOTS_LEN * N);
        for (uint256 i = 0; i < WOTS_LEN; ++i) {
            adrs.word2 = uint32(i); // chainAddress
            uint256 sigPos = wotsOffset + i * 16;
            bytes16 val = bytes16(signature[sigPos:sigPos + 16]);

            for (uint256 step = msgNibbles[i]; step < W - 1; ++step) {
                adrs.word3 = uint32(step); // hashAddress
                val = _hashF(pkSeed, adrs, val);
            }

            for (uint256 b = 0; b < 16; ++b) {
                tmp[i * 16 + b] = val[b];
            }
        }

        Adrs memory pkAdrs = Adrs({
            layer: layer,
            tree: idxTree,
            adrsType: TYPE_WOTS_PK,
            word1: idxLeaf,
            word2: 0,
            word3: 0
        });
        return _hashTl(pkSeed, pkAdrs, tmp);
    }
}
