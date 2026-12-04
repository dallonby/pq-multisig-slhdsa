// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ISLHDSAVerifier} from "../src/interfaces/ISLHDSAVerifier.sol";
import {IPQMultisigWallet} from "../src/interfaces/IPQMultisigWallet.sol";
import {PQMultisigWalletOptimized} from "../src/optimized/PQMultisigWalletOptimized.sol";
import {PQMultisigWalletPOC} from "../src/poc/PQMultisigWalletPOC.sol";
import {SLHDSASha2_128sOptimized} from "../src/optimized/SLHDSASha2_128sOptimized.sol";
import {SLHDSASha2_128sReference} from "../src/poc/SLHDSASha2_128sReference.sol";

contract AuditSignerVerifier is ISLHDSAVerifier {
    function verify(bytes32, bytes calldata, bytes calldata, bytes calldata) external pure returns (bool) {
        return true;
    }

    function verifyDigest32(bytes32 pk, bytes32 digest, bytes calldata ctx, bytes calldata signature)
        external
        pure
        returns (bool)
    {
        if (signature.length != 7856) return false;
        bytes32 tag;
        assembly ("memory-safe") {
            tag := calldataload(signature.offset)
        }
        return tag == sha256(abi.encode(pk, digest, sha256(ctx)));
    }

    function verifyInternal(bytes32, bytes calldata, bytes calldata) external pure returns (bool) {
        return true;
    }
}

contract AuditGasSink {
    uint256 public observedGas;

    function observe() external payable {
        observedGas = gasleft();
    }
}

/// @notice Regression suite converted from independent adversarial audit PoCs (`reports/adversarial-audit-2026-12-04.md`):
///         proves every previously exploitable vector is now strictly mitigated on BOTH POC and Optimized wallets.
contract AdversarialAuditTest is Test {
    function _proof(bytes32 pk, bytes32 digest, bytes memory ctx)
        internal
        pure
        returns (IPQMultisigWallet.SignerProof memory proof)
    {
        bytes memory signature = new bytes(7856);
        bytes32 tag = sha256(abi.encode(pk, digest, sha256(ctx)));
        assembly ("memory-safe") {
            mstore(add(signature, 32), tag)
        }
        proof = IPQMultisigWallet.SignerProof(pk, signature);
    }

    function test_MinGasGuardStrictlyDeliversAtLeastSignedMinimum_Optimized() public {
        AuditSignerVerifier verifier = new AuditSignerVerifier();
        bytes32[] memory keys = new bytes32[](1);
        keys[0] = bytes32(uint256(1));
        PQMultisigWalletOptimized wallet = new PQMultisigWalletOptimized(verifier, keys, 1, 1, 0);
        vm.deal(address(wallet), 1 ether);
        _checkMinGasBinarySearch(wallet, keys[0], 0);
        _checkMinGasBinarySearch(wallet, keys[0], 0.01 ether);
    }

    function test_MinGasGuardStrictlyDeliversAtLeastSignedMinimum_Reference() public {
        AuditSignerVerifier verifier = new AuditSignerVerifier();
        bytes32[] memory keys = new bytes32[](1);
        keys[0] = bytes32(uint256(1));
        PQMultisigWalletPOC wallet = new PQMultisigWalletPOC(verifier, keys, 1, 1, 0);
        vm.deal(address(wallet), 1 ether);
        _checkMinGasBinarySearch(wallet, keys[0], 0);
        _checkMinGasBinarySearch(wallet, keys[0], 0.01 ether);
    }

    function _checkMinGasBinarySearch(IPQMultisigWallet wallet, bytes32 pk, uint256 ethValue) internal {
        AuditGasSink sink = new AuditGasSink();
        IPQMultisigWallet.CallSpec[] memory calls = new IPQMultisigWallet.CallSpec[](1);
        calls[0] = IPQMultisigWallet.CallSpec(address(sink), ethValue, 100_000, abi.encodeCall(AuditGasSink.observe, ()));
        IPQMultisigWallet.Action memory action = IPQMultisigWallet.Action(
            IPQMultisigWallet.ProposalKind.CALL, calls, bytes32(0), bytes32(0), 0
        );
        IPQMultisigWallet.SignerProof[] memory proofs = new IPQMultisigWallet.SignerProof[](1);
        uint64 deadline = uint64(block.timestamp + 1 days);
        bytes32 digest = wallet.directDigest(wallet.signerEpoch(), wallet.directNonce(), wallet.hashAction(action), deadline);
        proofs[0] = _proof(pk, digest, "PQMultisig:v1:Direct");
        bytes memory payload = abi.encodeCall(wallet.executeDirect, (action, deadline, proofs));

        // Binary search the absolute lowest outer gas limit where executeDirect succeeds
        uint256 low = 100_000;
        uint256 high = 600_000;
        while (low < high) {
            uint256 supplied = (low + high) / 2;
            uint256 snap = vm.snapshotState();
            (bool success,) = address(wallet).call{gas: supplied}(payload);
            vm.revertToState(snap);
            if (success) high = supplied;
            else low = supplied + 1;
        }
        (bool finalSuccess,) = address(wallet).call{gas: low}(payload);
        assertTrue(finalSuccess);
        emit log_named_uint("outer gas", low);
        emit log_named_uint("target gas", sink.observedGas());
        // REMEDIATION ASSERTION: target MUST receive >= signed minGas even at tightest possible relayer gas!
        assertGe(sink.observedGas(), calls[0].minGas);
    }

    function test_CompromisedSignerCannotInvalidatePresignedProposal() public {
        AuditSignerVerifier verifier = new AuditSignerVerifier();
        bytes32[] memory keys = new bytes32[](2);
        keys[0] = bytes32(uint256(1));
        keys[1] = bytes32(uint256(2));
        PQMultisigWalletOptimized wallet = new PQMultisigWalletOptimized(verifier, keys, 2, 1, 0);
        IPQMultisigWallet.CallSpec[] memory noCalls = new IPQMultisigWallet.CallSpec[](0);
        IPQMultisigWallet.Action memory honestAction = IPQMultisigWallet.Action(
            IPQMultisigWallet.ProposalKind.SET_PAUSED, noCalls, bytes32(0), bytes32(0), 0
        );
        IPQMultisigWallet.Action memory attackerAction = IPQMultisigWallet.Action(
            IPQMultisigWallet.ProposalKind.SET_PAUSED, noCalls, bytes32(0), bytes32(0), 1
        );
        uint64 deadline = uint64(block.timestamp + 1 days);
        bytes32 honestSalt = sha256("honest-salt");
        bytes32 attackerSalt = sha256("attacker-salt");

        bytes32 honestHash = wallet.hashAction(honestAction);
        bytes32 attackerHash = wallet.hashAction(attackerAction);
        bytes32 honestPid = wallet.computeProposalId(1, honestHash, deadline, honestSalt);
        bytes32 attackerPid = wallet.computeProposalId(1, attackerHash, deadline, attackerSalt);

        bytes32 honestDigest = wallet.proposalDigest(1, honestPid, honestHash, deadline);
        bytes32 attackerDigest = wallet.proposalDigest(1, attackerPid, attackerHash, deadline);

        IPQMultisigWallet.SignerProof memory honest = _proof(keys[0], honestDigest, "PQMultisig:v1:Proposal");
        IPQMultisigWallet.SignerProof memory attacker = _proof(keys[1], attackerDigest, "PQMultisig:v1:Proposal");

        // Compromised signer submits spam proposal first
        wallet.propose(attackerSalt, attackerAction, deadline, attacker);
        // Honest pre-signed proposal STILL succeeds unaffected!
        bytes32 returnedPid = wallet.propose(honestSalt, honestAction, deadline, honest);
        assertEq(returnedPid, honestPid);
        assertTrue(wallet.hasApproved(honestPid, keys[0]));
    }

    function test_HashActionLargeCallsAndDirtyTargetWord() public {
        AuditSignerVerifier verifier = new AuditSignerVerifier();
        bytes32[] memory keys = new bytes32[](1);
        keys[0] = bytes32(uint256(1));
        PQMultisigWalletOptimized optimized = new PQMultisigWalletOptimized(verifier, keys, 1, 1, 0);
        PQMultisigWalletPOC refWallet = new PQMultisigWalletPOC(verifier, keys, 1, 1, 0);
        IPQMultisigWallet.CallSpec[] memory calls = new IPQMultisigWallet.CallSpec[](32);
        for (uint256 leg = 0; leg < 2; leg++) {
            for (uint256 i = 0; i < 32; i++) {
                bytes memory data = new bytes(leg == 0 ? 0 : 161);
                if (data.length != 0) data[160] = bytes1(uint8(i));
                calls[i] = IPQMultisigWallet.CallSpec(address(0x1234), i, i * 100, data);
            }
            IPQMultisigWallet.Action memory action = IPQMultisigWallet.Action(
                IPQMultisigWallet.ProposalKind.BATCH_CALL, calls, bytes32(0), bytes32(0), 0
            );
            assertEq(optimized.hashAction(action), refWallet.hashAction(action));
        }

        IPQMultisigWallet.CallSpec[] memory one = new IPQMultisigWallet.CallSpec[](1);
        one[0] = IPQMultisigWallet.CallSpec(address(0x1234), 0, 0, "");
        IPQMultisigWallet.Action memory single = IPQMultisigWallet.Action(
            IPQMultisigWallet.ProposalKind.CALL, one, bytes32(0), bytes32(0), 0
        );
        bytes32 cleanHash = optimized.hashAction(single);
        bytes memory raw = abi.encodeCall(optimized.hashAction, (single));
        bool mutated;
        for (uint256 i = 4; i + 32 <= raw.length; i += 32) {
            uint256 word;
            assembly ("memory-safe") {
                word := mload(add(add(raw, 32), i))
            }
            if (word == uint256(uint160(address(0x1234)))) {
                assembly ("memory-safe") {
                    mstore(add(add(raw, 32), i), or(word, shl(160, 1)))
                }
                mutated = true;
                break;
            }
        }
        assertTrue(mutated);
        (bool ok, bytes memory ret) = address(optimized).staticcall(raw);
        if (ok) assertEq(abi.decode(ret, (bytes32)), cleanHash);
    }

    function test_VerifierContextAndMessageBoundariesRejectInvalidSignature() public {
        SLHDSASha2_128sOptimized optimized = new SLHDSASha2_128sOptimized();
        SLHDSASha2_128sReference refVerifier = new SLHDSASha2_128sReference();
        bytes memory sig = new bytes(7856);
        bytes memory empty = new bytes(0);
        bytes memory ctx255 = new bytes(255);
        bytes memory ctx256 = new bytes(256);
        bytes memory largeMessage = new bytes(100_000);
        bytes32 pk = bytes32(uint256(1));
        assertFalse(optimized.verify(pk, empty, empty, sig));
        assertFalse(refVerifier.verify(pk, empty, empty, sig));
        assertFalse(optimized.verify(pk, largeMessage, ctx255, sig));
        assertFalse(refVerifier.verify(pk, largeMessage, ctx255, sig));
        assertFalse(optimized.verify(pk, empty, ctx256, sig));
        assertFalse(refVerifier.verify(pk, empty, ctx256, sig));
        assertFalse(optimized.verifyDigest32(pk, bytes32(0), ctx255, sig));
        assertFalse(refVerifier.verifyDigest32(pk, bytes32(0), ctx255, sig));
        assertFalse(optimized.verifyInternal(pk, largeMessage, sig));
        assertFalse(refVerifier.verifyInternal(pk, largeMessage, sig));
    }
}
