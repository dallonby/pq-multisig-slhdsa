// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {ISLHDSAVerifier} from "../src/interfaces/ISLHDSAVerifier.sol";
import {SLHDSASha2_128sReference} from "../src/poc/SLHDSASha2_128sReference.sol";
import {SLHDSASha2_128sOptimized} from "../src/optimized/SLHDSASha2_128sOptimized.sol";

/// @notice Official NIST FIPS 205 ACVP conformance, differential fuzzing, and OOG-safety tests
///         for `SLHDSASha2_128sReference` (POC) vs `SLHDSASha2_128sOptimized` (Assembly).
contract SLHDSAAcvpTest is Test {
    using stdJson for string;

    SLHDSASha2_128sReference internal refVerifier;
    SLHDSASha2_128sOptimized internal optVerifier;

    // Cached real valid NIST ACVP external/pure vector (tgId=19, tcId=258) for fuzz mutations
    bytes32 internal validPk;
    bytes internal validMsg;
    bytes internal validCtx;
    bytes internal validSig;

    function setUp() public {
        refVerifier = new SLHDSASha2_128sReference();
        optVerifier = new SLHDSASha2_128sOptimized();

        string memory json = vm.readFile("test/vectors/acvp/sha2_128s_sigVer.json");
        // Group 0, test index 5 (tcId=258, passed=True, external/pure)
        string memory tPath = ".testGroups[0].tests[5]";
        validPk = json.readBytes32(string.concat(tPath, ".pk"));
        validMsg = json.readBytes(string.concat(tPath, ".message"));
        validCtx = _readHexOrEmpty(json, string.concat(tPath, ".context"));
        validSig = json.readBytes(string.concat(tPath, ".signature"));
    }

    // =========================================================================
    // 1. Official NIST FIPS 205 ACVP Conformance (56 Official Vectors Each)
    // =========================================================================

    function test_Reference_NIST_ACVP_SigVer_All28() public view {
        _runAcvpSigVer(refVerifier, "Reference");
    }

    function test_Reference_NIST_ACVP_SigGen_All28() public view {
        _runAcvpSigGen(refVerifier, "Reference");
    }

    function test_Optimized_NIST_ACVP_SigVer_All28() public view {
        _runAcvpSigVer(optVerifier, "Optimized");
    }

    function test_Optimized_NIST_ACVP_SigGen_All28() public view {
        _runAcvpSigGen(optVerifier, "Optimized");
    }

    // =========================================================================
    // 2. Differential Fuzzing: Reference vs Optimized Must NEVER Diverge or Revert
    // =========================================================================

    function testFuzz_Differential_BitFlipInSignature(uint16 byteIdx, uint8 bitMask) public view {
        vm.assume(bitMask != 0);
        uint256 pos = uint256(byteIdx) % 7856;
        bytes memory mutated = new bytes(7856);
        for (uint256 i = 0; i < 7856; ++i) {
            mutated[i] = validSig[i];
        }
        mutated[pos] = bytes1(uint8(mutated[pos]) ^ bitMask);

        bool r = refVerifier.verify(validPk, validMsg, validCtx, mutated);
        bool o = optVerifier.verify(validPk, validMsg, validCtx, mutated);
        assertFalse(r, "Mutated signature must fail Reference");
        assertEq(r, o, "Reference vs Optimized diverged on signature bit flip");
    }

    function testFuzz_Differential_BitFlipInPkOrCtxOrMsg(bytes32 pkXor, uint8 ctxXor, uint8 msgXor) public view {
        vm.assume(pkXor != bytes32(0) || ctxXor != 0 || msgXor != 0);

        bytes32 mutPk = validPk ^ pkXor;
        bytes memory mutCtx = bytes.concat(validCtx);
        bytes memory mutMsg = bytes.concat(validMsg);
        if (ctxXor != 0 && mutCtx.length > 0) mutCtx[0] = bytes1(uint8(mutCtx[0]) ^ ctxXor);
        if (msgXor != 0 && mutMsg.length > 0) mutMsg[0] = bytes1(uint8(mutMsg[0]) ^ msgXor);

        bool r = refVerifier.verify(mutPk, mutMsg, mutCtx, validSig);
        bool o = optVerifier.verify(mutPk, mutMsg, mutCtx, validSig);
        assertFalse(r, "Mutated pk/ctx/msg must fail Reference");
        assertEq(r, o, "Reference vs Optimized diverged on pk/ctx/msg mutation");
    }

    function testFuzz_Differential_MalformedInputsNeverRevert(
        bytes32 pk,
        bytes calldata message,
        bytes calldata ctx,
        bytes calldata sig
    ) public view {
        // Never reverts on arbitrary malformed lengths (ctx > 255, sig != 7856, empty inputs, etc.)
        bool r = refVerifier.verify(pk, message, ctx, sig);
        bool o = optVerifier.verify(pk, message, ctx, sig);
        assertEq(r, o, "Reference vs Optimized diverged on malformed verify()");

        bool ri = refVerifier.verifyInternal(pk, message, sig);
        bool oi = optVerifier.verifyInternal(pk, message, sig);
        assertEq(ri, oi, "Reference vs Optimized diverged on malformed verifyInternal()");
    }

    function testFuzz_Differential_CtxOver255ReturnsFalse(uint16 extraLen) public view {
        uint256 len = 256 + (uint256(extraLen) % 512);
        bytes memory longCtx = new bytes(len);
        assertFalse(refVerifier.verify(validPk, validMsg, longCtx, validSig));
        assertFalse(optVerifier.verify(validPk, validMsg, longCtx, validSig));
        assertFalse(refVerifier.verifyDigest32(validPk, bytes32(uint256(1)), longCtx, validSig));
        assertFalse(optVerifier.verifyDigest32(validPk, bytes32(uint256(1)), longCtx, validSig));
    }

    function testFuzz_Differential_WrongSigLengthReturnsFalse(uint16 rawLen) public view {
        uint256 len = uint256(rawLen) % 9000;
        vm.assume(len != 7856);
        bytes memory badSig = new bytes(len);
        assertFalse(refVerifier.verify(validPk, validMsg, validCtx, badSig));
        assertFalse(optVerifier.verify(validPk, validMsg, validCtx, badSig));
        assertFalse(refVerifier.verifyInternal(validPk, validMsg, badSig));
        assertFalse(optVerifier.verifyInternal(validPk, validMsg, badSig));
        assertFalse(refVerifier.verifyDigest32(validPk, bytes32(uint256(42)), validCtx, badSig));
        assertFalse(optVerifier.verifyDigest32(validPk, bytes32(uint256(42)), validCtx, badSig));
    }

    // =========================================================================
    // 3. Gas-Starvation Safety: Insufficient Gas MUST Revert, Never Corrupt Result
    // =========================================================================

    function test_GasStarvation_MustRevertNeverReturnCorruptedBool() public view {
        // Dynamically measure exact inner staticcall verification cost under the active EVM gas
        // schedule so this test makes zero hardcoded opcode/precompile gas price assumptions.
        bytes memory callData = abi.encodeCall(ISLHDSAVerifier.verify, (validPk, validMsg, validCtx, validSig));
        uint256 g0 = gasleft();
        (bool fullOk, bytes memory fullRet) = address(optVerifier).staticcall(callData);
        uint256 fullGas = g0 - gasleft();
        assertTrue(fullOk);
        assertTrue(abi.decode(fullRet, (bool)));

        uint256[5] memory caps = [fullGas / 10, fullGas / 4, fullGas / 2, (fullGas * 3) / 4, (fullGas * 9) / 10];
        for (uint256 i = 0; i < caps.length; ++i) {
            (bool ok,) = address(optVerifier).staticcall{gas: caps[i]}(callData);
            assertFalse(ok, "Gas-starved verifier call MUST revert (OOG)");
        }
    }

    function test_VerifyDigest32_ValidSignatureParityAndGas() public view {
        string memory json = vm.readFile("test/vectors/multisig_fixtures.json");
        bytes32 pk = json.readBytes32(".pubKeys[0]");
        bytes32 dig = json.readBytes32(".opt.digestDir0");
        bytes memory sig = json.readBytes(".opt.sigDir0S0");
        bytes memory ctx = "PQMultisig:v1:Direct";

        assertTrue(refVerifier.verify(pk, abi.encodePacked(dig), ctx, sig));
        assertTrue(optVerifier.verify(pk, abi.encodePacked(dig), ctx, sig));

        uint256 g0 = gasleft();
        bool r = refVerifier.verifyDigest32(pk, dig, ctx, sig);
        uint256 gasRef = g0 - gasleft();

        uint256 g1 = gasleft();
        bool o = optVerifier.verifyDigest32(pk, dig, ctx, sig);
        uint256 gasOpt = g1 - gasleft();

        assertTrue(r);
        assertTrue(o);
        console2.log("Reference verifyDigest32 gas:", gasRef);
        console2.log("Optimized verifyDigest32 gas:", gasOpt);
    }

    // =========================================================================
    // Internal Helpers
    // =========================================================================

    function _runAcvpSigVer(ISLHDSAVerifier verifier, string memory label) internal view {
        string memory json = vm.readFile("test/vectors/acvp/sha2_128s_sigVer.json");
        uint256 validGasTotal = 0;
        uint256 validCount = 0;
        for (uint256 gi = 0; gi < 2; ++gi) {
            (uint256 gasSum, uint256 count) = _runSigVerGroup(verifier, json, label, gi * 2);
            validGasTotal += gasSum;
            validCount += count;
        }
        assertGt(validCount, 0);
        console2.log(string.concat(label, " ACVP sigVer 28/28 PASS | avg valid gas:"), validGasTotal / validCount);
    }

    function _runSigVerGroup(ISLHDSAVerifier verifier, string memory json, string memory label, uint256 gIdx)
        internal view returns (uint256 gasSum, uint256 count)
    {
        string memory gPath = string.concat(".testGroups[", vm.toString(gIdx), "]");
        string memory iface = json.readString(string.concat(gPath, ".signatureInterface"));
        bool isExternal = keccak256(bytes(iface)) == keccak256("external");
        for (uint256 ti = 0; ti < 14; ++ti) {
            (bool expected, uint256 used) = _runSigVerCase(verifier, json, label, gPath, gIdx, ti, isExternal);
            if (expected) {
                gasSum += used;
                count += 1;
            }
        }
    }

    function _runSigVerCase(
        ISLHDSAVerifier verifier, string memory json, string memory label,
        string memory gPath, uint256 gIdx, uint256 ti, bool isExternal
    ) internal view returns (bool expected, uint256 used) {
        string memory tPath = string.concat(gPath, ".tests[", vm.toString(ti), "]");
        bytes32 pk = json.readBytes32(string.concat(tPath, ".pk"));
        bytes memory msgBytes = json.readBytes(string.concat(tPath, ".message"));
        bytes memory sig = json.readBytes(string.concat(tPath, ".signature"));
        expected = json.readBool(string.concat(tPath, ".testPassed"));
        bool actual;
        uint256 g0 = gasleft();
        if (isExternal) {
            bytes memory ctx = _readHexOrEmpty(json, string.concat(tPath, ".context"));
            actual = verifier.verify(pk, msgBytes, ctx, sig);
        } else {
            actual = verifier.verifyInternal(pk, msgBytes, sig);
        }
        used = g0 - gasleft();
        assertEq(actual, expected, string.concat(label, " sigVer mismatch g=", vm.toString(gIdx), " t=", vm.toString(ti)));
    }

    function _runAcvpSigGen(ISLHDSAVerifier verifier, string memory label) internal view {
        string memory json = vm.readFile("test/vectors/acvp/sha2_128s_sigGen.json");
        uint256 checked = 0;
        uint256 gasTotal = 0;

        uint256[4] memory groupIndices = [uint256(0), uint256(2), uint256(3), uint256(5)];
        for (uint256 gi = 0; gi < 4; ++gi) {
            uint256 gIdx = groupIndices[gi];
            string memory gPath = string.concat(".testGroups[", vm.toString(gIdx), "]");
            string memory iface = json.readString(string.concat(gPath, ".signatureInterface"));
            bool isExternal = keccak256(bytes(iface)) == keccak256("external");

            for (uint256 ti = 0; ti < 7; ++ti) {
                string memory tPath = string.concat(gPath, ".tests[", vm.toString(ti), "]");
                bytes memory sk = json.readBytes(string.concat(tPath, ".sk"));
                bytes32 pk;
                assembly ("memory-safe") {
                    pk := mload(add(sk, 64))
                }
                bytes memory msgBytes = json.readBytes(string.concat(tPath, ".message"));
                bytes memory sig = json.readBytes(string.concat(tPath, ".signature"));

                bool actual;
                uint256 g0 = gasleft();
                if (isExternal) {
                    bytes memory ctx = _readHexOrEmpty(json, string.concat(tPath, ".context"));
                    actual = verifier.verify(pk, msgBytes, ctx, sig);
                } else {
                    actual = verifier.verifyInternal(pk, msgBytes, sig);
                }
                gasTotal += (g0 - gasleft());

                assertTrue(
                    actual, string.concat(label, " sigGen verify failed g=", vm.toString(gIdx), " t=", vm.toString(ti))
                );
                checked += 1;
            }
        }
        assertEq(checked, 28, "Expected 28 ACVP sigGen vectors");
        console2.log(string.concat(label, " ACVP sigGen 28/28 PASS | avg valid gas:"), gasTotal / checked);
    }

    function _readHexOrEmpty(string memory json, string memory key) internal pure returns (bytes memory) {
        string memory s = json.readString(key);
        if (bytes(s).length == 0) return "";
        return vm.parseBytes(s);
    }
}
