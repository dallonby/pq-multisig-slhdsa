// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ISLHDSAVerifier} from "../interfaces/ISLHDSAVerifier.sol";

/// @title SLHDSASha2_128sOptimized
/// @notice Heavily EVM-assembly-optimized NIST FIPS 205 SLH-DSA-SHA2-128s verifier.
/// @dev Cryptographically and behaviorally identical to `SLHDSASha2_128sReference` (validated
///      against all 56 official NIST ACVP sigVer + sigGen vectors and differential fuzzing).
///
///      Low-level EVM optimizations:
///      1. Fixed <1 KB static scratchpad memory (0x000..0x395) for `verifyDigest32` and core
///         FORS/WOTS+/XMSS verification with ZERO dynamic allocations; `verify` and
///         `verifyInternal` stage arbitrary-length `H_msg` preimages at `0x400+`.
///      2. Dual pre-populated `PK.seed || 0^48` buffers:
///           - Scratchpad A (0x000..0x085): `F` (102 B) and `H` (118 B)
///           - Scratchpad B (0x100..0x385): `T_14` (310 B) and `T_35` (646 B)
///      3. Single-`mstore` 22-byte compressed `ADRS^c` updates right-aligned at 0x36..0x55
///         with incremental `chainAddress` / `treeHeight` stride (`+0x100000000`).
///      4. Branchless direct-destination Merkle routing in FORS & XMSS (`outDst = 0x56 | 0x66`,
///         `sibDst = xor(outDst, 0x30)`) with pre-shifted bit test `and(idxS, 0x10)`.
///      5. SWAR (SIMD-Within-A-Register) WOTS+ checksum in 6 opcodes; all 35 nibbles packed
///         in a single uint256 register.
///      6. Balanced 4-level binary dispatch tree for WOTS+ chain lengths (0..15) with fully
///         unrolled straight-line `staticcall` chains, compile-time constant `hashAddress`
///         bytes, and direct write of step 14 into Scratchpad B (`wotsDst`).
///      7. Branchless precompile-success accumulator (`ok := and(ok, staticcall(...))`) verified
///         by `if iszero(ok) { revert(0, 0) }`: mathematically guarantees that if ANY SHA-256
///         precompile call fails (OOG), the call reverts and never corrupts verification.
contract SLHDSASha2_128sOptimized is ISLHDSAVerifier {
    /// @inheritdoc ISLHDSAVerifier
    function verify(
        bytes32 publicKey,
        bytes calldata message,
        bytes calldata ctx,
        bytes calldata signature
    ) external view override returns (bool) {
        uint256 digestWord;
        uint256 sigOff;
        assembly {
            if or(gt(ctx.length, 255), iszero(eq(signature.length, 7856))) {
                mstore(0x00, 0)
                return(0x00, 32)
            }
            sigOff := signature.offset

            mstore(0x400, calldataload(sigOff))
            mstore(0x410, publicKey)
            mstore8(0x430, 0)
            mstore8(0x431, ctx.length)
            calldatacopy(0x432, ctx.offset, ctx.length)
            calldatacopy(add(0x432, ctx.length), message.offset, message.length)
            let innerLen := add(50, add(ctx.length, message.length))

            let ok := staticcall(gas(), 2, 0x400, innerLen, 0x120, 32)
            let rHi := and(calldataload(sigOff), 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)
            mstore(0x100, or(rHi, shr(128, publicKey)))
            mstore(0x140, 0)
            ok := and(ok, staticcall(gas(), 2, 0x100, 68, 0x00, 32))
            if iszero(ok) { revert(0, 0) }
            digestWord := mload(0x00)
        }
        _verifyCoreAndReturn(publicKey, digestWord, sigOff);
    }

    /// @inheritdoc ISLHDSAVerifier
    function verifyDigest32(
        bytes32 publicKey,
        bytes32 digest,
        bytes calldata ctx,
        bytes calldata signature
    ) external view override returns (bool) {
        uint256 digestWord;
        uint256 sigOff;
        assembly {
            if or(gt(ctx.length, 255), iszero(eq(signature.length, 7856))) {
                mstore(0x00, 0)
                return(0x00, 32)
            }
            sigOff := signature.offset

            let rHi := and(calldataload(sigOff), 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)
            mstore(0x150, rHi)
            mstore(0x160, publicKey)
            mstore8(0x180, 0)
            mstore8(0x181, ctx.length)
            calldatacopy(0x182, ctx.offset, ctx.length)
            mstore(add(0x182, ctx.length), digest)
            let innerLen := add(82, ctx.length)

            let ok := staticcall(gas(), 2, 0x150, innerLen, 0x120, 32)
            mstore(0x100, or(rHi, shr(128, publicKey)))
            mstore(0x140, 0)
            ok := and(ok, staticcall(gas(), 2, 0x100, 68, 0x00, 32))
            if iszero(ok) { revert(0, 0) }
            digestWord := mload(0x00)
        }
        _verifyCoreAndReturn(publicKey, digestWord, sigOff);
    }

    /// @inheritdoc ISLHDSAVerifier
    function verifyInternal(
        bytes32 publicKey,
        bytes calldata message,
        bytes calldata signature
    ) external view override returns (bool) {
        uint256 digestWord;
        uint256 sigOff;
        assembly {
            if iszero(eq(signature.length, 7856)) {
                mstore(0x00, 0)
                return(0x00, 32)
            }
            sigOff := signature.offset

            mstore(0x400, calldataload(sigOff))
            mstore(0x410, publicKey)
            calldatacopy(0x430, message.offset, message.length)
            let innerLen := add(48, message.length)

            let ok := staticcall(gas(), 2, 0x400, innerLen, 0x120, 32)
            let rHi := and(calldataload(sigOff), 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)
            mstore(0x100, or(rHi, shr(128, publicKey)))
            mstore(0x140, 0)
            ok := and(ok, staticcall(gas(), 2, 0x100, 68, 0x00, 32))
            if iszero(ok) { revert(0, 0) }
            digestWord := mload(0x00)
        }
        _verifyCoreAndReturn(publicKey, digestWord, sigOff);
    }

    /// @dev Core FIPS 205 FORS + 7-layer Hypertree verification in static scratchpad memory.
    ///      Marked `private` because it directly overwrites `0x40`/`0x60` and terminates the
    ///      external call frame via `return(0x00, 32)`.
    function _verifyCoreAndReturn(bytes32 pk, uint256 dWord, uint256 sigOff) private view {
        assembly {
            let pkSeedWord := and(pk, 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)

            // Scratchpad A (0x000..0x03f) & Scratchpad B (0x100..0x13f): PK.seed || 0^48
            mstore(0x00, pkSeedWord)
            mstore(0x20, 0)
            mstore(0x100, pkSeedWord)
            mstore(0x120, 0)

            let idxTree := and(shr(32, dWord), 0x3fffffffffffff)
            let idxLeaf := and(shr(16, dWord), 0x1ff)
            let ok := 1

            // =================================================================
            // PHASE 1: FORS (Algorithm 17) — K=14 trees, A=12 height
            // =================================================================
            let adrsBase := or(shl(104, idxTree), or(shl(96, 3), shl(64, idxLeaf)))
            let sigPtr := add(sigOff, 16)
            let idxShift := 244
            let treeBaseIdx := 0

            for { let rootDst := 0x156 } lt(rootDst, 0x236) { rootDst := add(rootDst, 16) } {
                let idx := and(shr(idxShift, dWord), 0xfff)
                idxShift := sub(idxShift, 12)
                let treeIdx := add(treeBaseIdx, idx)
                treeBaseIdx := add(treeBaseIdx, 0x1000)

                // Pre-shift idx left by 4 so bit 0 sits directly at 0x10
                let idxS := shl(4, idx)
                let adrsH := adrsBase

                // Leaf hash (height 0)
                mstore(0x36, or(adrsH, treeIdx))
                mstore(0x56, calldataload(sigPtr))
                let outDst := add(0x56, and(idxS, 0x10))
                ok := and(ok, staticcall(gas(), 2, 0x00, 102, outDst, 32))

                // Unrolled FORS levels 1..11
                calldatacopy(xor(outDst, 0x30), add(sigPtr, 16), 16)
                treeIdx := shr(1, treeIdx)
                idxS := shr(1, idxS)
                adrsH := add(adrsH, 0x100000000)
                mstore(0x36, or(adrsH, treeIdx))
                outDst := add(0x56, and(idxS, 0x10))
                ok := and(ok, staticcall(gas(), 2, 0x00, 118, outDst, 32))

                calldatacopy(xor(outDst, 0x30), add(sigPtr, 32), 16)
                treeIdx := shr(1, treeIdx)
                idxS := shr(1, idxS)
                adrsH := add(adrsH, 0x100000000)
                mstore(0x36, or(adrsH, treeIdx))
                outDst := add(0x56, and(idxS, 0x10))
                ok := and(ok, staticcall(gas(), 2, 0x00, 118, outDst, 32))

                calldatacopy(xor(outDst, 0x30), add(sigPtr, 48), 16)
                treeIdx := shr(1, treeIdx)
                idxS := shr(1, idxS)
                adrsH := add(adrsH, 0x100000000)
                mstore(0x36, or(adrsH, treeIdx))
                outDst := add(0x56, and(idxS, 0x10))
                ok := and(ok, staticcall(gas(), 2, 0x00, 118, outDst, 32))

                calldatacopy(xor(outDst, 0x30), add(sigPtr, 64), 16)
                treeIdx := shr(1, treeIdx)
                idxS := shr(1, idxS)
                adrsH := add(adrsH, 0x100000000)
                mstore(0x36, or(adrsH, treeIdx))
                outDst := add(0x56, and(idxS, 0x10))
                ok := and(ok, staticcall(gas(), 2, 0x00, 118, outDst, 32))

                calldatacopy(xor(outDst, 0x30), add(sigPtr, 80), 16)
                treeIdx := shr(1, treeIdx)
                idxS := shr(1, idxS)
                adrsH := add(adrsH, 0x100000000)
                mstore(0x36, or(adrsH, treeIdx))
                outDst := add(0x56, and(idxS, 0x10))
                ok := and(ok, staticcall(gas(), 2, 0x00, 118, outDst, 32))

                calldatacopy(xor(outDst, 0x30), add(sigPtr, 96), 16)
                treeIdx := shr(1, treeIdx)
                idxS := shr(1, idxS)
                adrsH := add(adrsH, 0x100000000)
                mstore(0x36, or(adrsH, treeIdx))
                outDst := add(0x56, and(idxS, 0x10))
                ok := and(ok, staticcall(gas(), 2, 0x00, 118, outDst, 32))

                calldatacopy(xor(outDst, 0x30), add(sigPtr, 112), 16)
                treeIdx := shr(1, treeIdx)
                idxS := shr(1, idxS)
                adrsH := add(adrsH, 0x100000000)
                mstore(0x36, or(adrsH, treeIdx))
                outDst := add(0x56, and(idxS, 0x10))
                ok := and(ok, staticcall(gas(), 2, 0x00, 118, outDst, 32))

                calldatacopy(xor(outDst, 0x30), add(sigPtr, 128), 16)
                treeIdx := shr(1, treeIdx)
                idxS := shr(1, idxS)
                adrsH := add(adrsH, 0x100000000)
                mstore(0x36, or(adrsH, treeIdx))
                outDst := add(0x56, and(idxS, 0x10))
                ok := and(ok, staticcall(gas(), 2, 0x00, 118, outDst, 32))

                calldatacopy(xor(outDst, 0x30), add(sigPtr, 144), 16)
                treeIdx := shr(1, treeIdx)
                idxS := shr(1, idxS)
                adrsH := add(adrsH, 0x100000000)
                mstore(0x36, or(adrsH, treeIdx))
                outDst := add(0x56, and(idxS, 0x10))
                ok := and(ok, staticcall(gas(), 2, 0x00, 118, outDst, 32))

                calldatacopy(xor(outDst, 0x30), add(sigPtr, 160), 16)
                treeIdx := shr(1, treeIdx)
                idxS := shr(1, idxS)
                adrsH := add(adrsH, 0x100000000)
                mstore(0x36, or(adrsH, treeIdx))
                outDst := add(0x56, and(idxS, 0x10))
                ok := and(ok, staticcall(gas(), 2, 0x00, 118, outDst, 32))

                calldatacopy(xor(outDst, 0x30), add(sigPtr, 176), 16)
                treeIdx := shr(1, treeIdx)
                idxS := shr(1, idxS)
                adrsH := add(adrsH, 0x100000000)
                mstore(0x36, or(adrsH, treeIdx))
                outDst := add(0x56, and(idxS, 0x10))
                ok := and(ok, staticcall(gas(), 2, 0x00, 118, outDst, 32))

                // Level 12 -> write FORS root directly into Scratchpad B at rootDst
                calldatacopy(xor(outDst, 0x30), add(sigPtr, 192), 16)
                treeIdx := shr(1, treeIdx)
                adrsH := add(adrsH, 0x100000000)
                mstore(0x36, or(adrsH, treeIdx))
                ok := and(ok, staticcall(gas(), 2, 0x00, 118, rootDst, 32))

                sigPtr := add(sigPtr, 208)
            }

            // Compress 14 FORS roots with FORS_ROOTS (type=4): 310 bytes at 0x100
            mstore(0x136, or(shl(104, idxTree), or(shl(96, 4), shl(64, idxLeaf))))
            ok := and(ok, staticcall(gas(), 2, 0x100, 310, 0x80, 32))
            let node := shr(128, mload(0x80))

            // =================================================================
            // PHASE 2: Hypertree (Algorithms 7, 11, 13) — D=7 layers
            // =================================================================
            for { let layer := 0 } lt(layer, 7) { layer := add(layer, 1) } {
                if layer {
                    idxLeaf := and(idxTree, 0x1ff)
                    idxTree := shr(9, idxTree)
                }

                let layerTree := or(shl(168, layer), shl(104, idxTree))

                // WOTS+ checksum via SWAR (6 ops, zero loops)
                let ev := and(node, 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f)
                let od := and(shr(4, node), 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f)
                let s8 := add(ev, od)
                let s16 := add(
                    and(s8, 0x00ff00ff00ff00ff00ff00ff00ff00ff),
                    and(shr(8, s8), 0x00ff00ff00ff00ff00ff00ff00ff00ff)
                )
                let nibSum := and(shr(112, mul(s16, 0x00010001000100010001000100010001)), 0xffff)
                let allNibbles := or(shl(12, node), sub(480, nibSum))

                // wotsChain carries (layer, tree, type=0, word1=idxLeaf, word2=chainIdx)
                let wotsChain := or(layerTree, shl(64, idxLeaf))
                let nibShift := 136

                for { let wotsDst := 0x156 } lt(wotsDst, 0x386) { wotsDst := add(wotsDst, 16) } {
                    let step := and(shr(nibShift, allNibbles), 0xf)
                    nibShift := sub(nibShift, 4)

                    // Flat switch lets Solar emit optimal compact jump dispatch
                    switch step
                    case 15 {
                        mstore(wotsDst, calldataload(sigPtr))
                    }
                    case 14 {
                        mstore(0x36, or(wotsChain, 14))
                        mstore(0x56, calldataload(sigPtr))
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, wotsDst, 32))
                    }
                    case 13 {
                        mstore(0x36, or(wotsChain, 13))
                        mstore(0x56, calldataload(sigPtr))
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 14)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, wotsDst, 32))
                    }
                    case 12 {
                        mstore(0x36, or(wotsChain, 12))
                        mstore(0x56, calldataload(sigPtr))
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 13)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 14)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, wotsDst, 32))
                    }
                    case 11 {
                        mstore(0x36, or(wotsChain, 11))
                        mstore(0x56, calldataload(sigPtr))
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 12)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 13)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 14)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, wotsDst, 32))
                    }
                    case 10 {
                        mstore(0x36, or(wotsChain, 10))
                        mstore(0x56, calldataload(sigPtr))
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 11)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 12)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 13)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 14)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, wotsDst, 32))
                    }
                    case 9 {
                        mstore(0x36, or(wotsChain, 9))
                        mstore(0x56, calldataload(sigPtr))
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 10)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 11)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 12)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 13)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 14)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, wotsDst, 32))
                    }
                    case 8 {
                        mstore(0x36, or(wotsChain, 8))
                        mstore(0x56, calldataload(sigPtr))
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 9)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 10)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 11)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 12)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 13)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 14)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, wotsDst, 32))
                    }
                    case 7 {
                        mstore(0x36, or(wotsChain, 7))
                        mstore(0x56, calldataload(sigPtr))
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 8)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 9)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 10)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 11)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 12)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 13)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 14)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, wotsDst, 32))
                    }
                    case 6 {
                        mstore(0x36, or(wotsChain, 6))
                        mstore(0x56, calldataload(sigPtr))
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 7)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 8)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 9)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 10)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 11)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 12)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 13)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 14)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, wotsDst, 32))
                    }
                    case 5 {
                        mstore(0x36, or(wotsChain, 5))
                        mstore(0x56, calldataload(sigPtr))
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 6)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 7)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 8)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 9)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 10)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 11)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 12)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 13)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 14)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, wotsDst, 32))
                    }
                    case 4 {
                        mstore(0x36, or(wotsChain, 4))
                        mstore(0x56, calldataload(sigPtr))
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 5)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 6)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 7)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 8)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 9)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 10)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 11)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 12)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 13)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 14)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, wotsDst, 32))
                    }
                    case 3 {
                        mstore(0x36, or(wotsChain, 3))
                        mstore(0x56, calldataload(sigPtr))
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 4)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 5)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 6)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 7)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 8)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 9)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 10)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 11)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 12)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 13)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 14)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, wotsDst, 32))
                    }
                    case 2 {
                        mstore(0x36, or(wotsChain, 2))
                        mstore(0x56, calldataload(sigPtr))
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 3)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 4)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 5)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 6)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 7)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 8)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 9)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 10)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 11)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 12)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 13)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 14)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, wotsDst, 32))
                    }
                    case 1 {
                        mstore(0x36, or(wotsChain, 1))
                        mstore(0x56, calldataload(sigPtr))
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 2)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 3)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 4)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 5)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 6)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 7)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 8)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 9)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 10)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 11)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 12)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 13)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 14)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, wotsDst, 32))
                    }
                    default {
                        mstore(0x36, wotsChain)
                        mstore(0x56, calldataload(sigPtr))
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 1)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 2)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 3)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 4)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 5)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 6)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 7)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 8)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 9)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 10)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 11)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 12)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 13)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, 0x56, 32))
                        mstore8(0x55, 14)
                        ok := and(ok, staticcall(gas(), 2, 0x00, 102, wotsDst, 32))
                    }

                    wotsChain := add(wotsChain, 0x100000000)
                    sigPtr := add(sigPtr, 16)
                }

                // Compress 35 WOTS+ PK elements with WOTS_PK (type=1): 646 bytes at 0x100
                mstore(0x136, or(layerTree, or(shl(96, 1), shl(64, idxLeaf))))
                let leafS := shl(4, idxLeaf)
                let outDst := add(0x56, and(leafS, 0x10))
                ok := and(ok, staticcall(gas(), 2, 0x100, 646, outDst, 32))

                // Unrolled XMSS auth path climb (HP = 9 levels), TREE (type=2, word1=0)
                let treeH := or(layerTree, shl(96, 2))
                let treeIdx := idxLeaf

                calldatacopy(xor(outDst, 0x30), sigPtr, 16)
                treeIdx := shr(1, treeIdx)
                leafS := shr(1, leafS)
                treeH := add(treeH, 0x100000000)
                mstore(0x36, or(treeH, treeIdx))
                outDst := add(0x56, and(leafS, 0x10))
                ok := and(ok, staticcall(gas(), 2, 0x00, 118, outDst, 32))

                calldatacopy(xor(outDst, 0x30), add(sigPtr, 16), 16)
                treeIdx := shr(1, treeIdx)
                leafS := shr(1, leafS)
                treeH := add(treeH, 0x100000000)
                mstore(0x36, or(treeH, treeIdx))
                outDst := add(0x56, and(leafS, 0x10))
                ok := and(ok, staticcall(gas(), 2, 0x00, 118, outDst, 32))

                calldatacopy(xor(outDst, 0x30), add(sigPtr, 32), 16)
                treeIdx := shr(1, treeIdx)
                leafS := shr(1, leafS)
                treeH := add(treeH, 0x100000000)
                mstore(0x36, or(treeH, treeIdx))
                outDst := add(0x56, and(leafS, 0x10))
                ok := and(ok, staticcall(gas(), 2, 0x00, 118, outDst, 32))

                calldatacopy(xor(outDst, 0x30), add(sigPtr, 48), 16)
                treeIdx := shr(1, treeIdx)
                leafS := shr(1, leafS)
                treeH := add(treeH, 0x100000000)
                mstore(0x36, or(treeH, treeIdx))
                outDst := add(0x56, and(leafS, 0x10))
                ok := and(ok, staticcall(gas(), 2, 0x00, 118, outDst, 32))

                calldatacopy(xor(outDst, 0x30), add(sigPtr, 64), 16)
                treeIdx := shr(1, treeIdx)
                leafS := shr(1, leafS)
                treeH := add(treeH, 0x100000000)
                mstore(0x36, or(treeH, treeIdx))
                outDst := add(0x56, and(leafS, 0x10))
                ok := and(ok, staticcall(gas(), 2, 0x00, 118, outDst, 32))

                calldatacopy(xor(outDst, 0x30), add(sigPtr, 80), 16)
                treeIdx := shr(1, treeIdx)
                leafS := shr(1, leafS)
                treeH := add(treeH, 0x100000000)
                mstore(0x36, or(treeH, treeIdx))
                outDst := add(0x56, and(leafS, 0x10))
                ok := and(ok, staticcall(gas(), 2, 0x00, 118, outDst, 32))

                calldatacopy(xor(outDst, 0x30), add(sigPtr, 96), 16)
                treeIdx := shr(1, treeIdx)
                leafS := shr(1, leafS)
                treeH := add(treeH, 0x100000000)
                mstore(0x36, or(treeH, treeIdx))
                outDst := add(0x56, and(leafS, 0x10))
                ok := and(ok, staticcall(gas(), 2, 0x00, 118, outDst, 32))

                calldatacopy(xor(outDst, 0x30), add(sigPtr, 112), 16)
                treeIdx := shr(1, treeIdx)
                leafS := shr(1, leafS)
                treeH := add(treeH, 0x100000000)
                mstore(0x36, or(treeH, treeIdx))
                outDst := add(0x56, and(leafS, 0x10))
                ok := and(ok, staticcall(gas(), 2, 0x00, 118, outDst, 32))

                // Level 9 -> subtree root
                calldatacopy(xor(outDst, 0x30), add(sigPtr, 128), 16)
                treeIdx := shr(1, treeIdx)
                treeH := add(treeH, 0x100000000)
                mstore(0x36, or(treeH, treeIdx))
                ok := and(ok, staticcall(gas(), 2, 0x00, 118, 0x80, 32))
                node := shr(128, mload(0x80))

                sigPtr := add(sigPtr, 144)
            }

            // Hard safety invariant: if ANY SHA-256 precompile call failed (OOG), revert!
            if iszero(ok) { revert(0, 0) }

            mstore(0x00, eq(node, and(pk, 0xffffffffffffffffffffffffffffffff)))
            return(0x00, 32)
        }
    }
}
