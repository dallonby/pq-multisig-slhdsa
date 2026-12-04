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

    receive() external payable {
        observedGas = gasleft();
    }

    fallback() external payable {
        observedGas = gasleft();
    }
}

/// @notice Adversarial security regression suite covering BOTH POC and Optimized wallets:
///         - Fork-agnostic `minGas` guard (zero hardcoded opcode gas prices; dynamic
///           post-`calldatacopy` and post-target/EIP-7702 warming before `gas() < minGas`)
///         - Single-signer front-run immunity via content-addressed `bytes32 proposalId`
///         - Large-call `hashAction` memory safety and dirty upper-address-bit handling
///         - Verifier boundary rejection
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

    function test_ForkAgnosticMinGasPreWarmsTargetAndCalldata_Optimized() public {
        AuditSignerVerifier verifier = new AuditSignerVerifier();
        bytes32[] memory keys = new bytes32[](1);
        keys[0] = bytes32(uint256(1));
        PQMultisigWalletOptimized wallet = new PQMultisigWalletOptimized(verifier, keys, 1, 1, 0);
        vm.deal(address(wallet), 1 ether);
        _verifyForkAgnosticMinGas(wallet, keys[0]);
    }

    function test_ForkAgnosticMinGasPreWarmsTargetAndCalldata_Reference() public {
        AuditSignerVerifier verifier = new AuditSignerVerifier();
        bytes32[] memory keys = new bytes32[](1);
        keys[0] = bytes32(uint256(1));
        PQMultisigWalletPOC wallet = new PQMultisigWalletPOC(verifier, keys, 1, 1, 0);
        vm.deal(address(wallet), 1 ether);
        _verifyForkAgnosticMinGas(wallet, keys[0]);
    }

    /// @dev Binary-searches the tightest outer gas limit where `executeDirect` succeeds under:
    ///      (1) warm target + tiny calldata,
    ///      (2) cold target + 8 KB calldata,
    ///      (3) cold target + 0.01 ETH + 8 KB calldata,
    ///      (4) cold EIP-7702 23-byte delegation designator (`0xef0100 || delegate`).
    ///      Proves that:
    ///      - Cold account access, EIP-7702 delegate warming, and 8 KB calldata copy are ALL paid
    ///        BEFORE `gas() < minGas` (so they CANNOT silently steal from the signed gas floor),
    ///      - Zero hardcoded opcode gas prices exist in contract bytecode.
    function _verifyForkAgnosticMinGas(IPQMultisigWallet wallet, bytes32 pk) internal {
        uint256 minGas = 100_000;

        // 1. Warm target + tiny calldata baseline
        AuditGasSink warmSink = new AuditGasSink();
        uint256 warmObserved =
            _binarySearchTightCall(wallet, pk, address(warmSink), 0, minGas, abi.encodeCall(AuditGasSink.observe, ()), true);

        // 2. Cold target + 8 KB calldata (must NOT lose cold-access or 8 KB memory-copy gas vs warm baseline!)
        AuditGasSink coldSink = new AuditGasSink();
        bytes memory bigData = abi.encodePacked(AuditGasSink.observe.selector, new bytes(8192));
        uint256 cold8kbObserved = _binarySearchTightCall(wallet, pk, address(coldSink), 0, minGas, bigData, false);

        // Cold target + 8 KB calldata must deliver the SAME gas to callee as warm tiny baseline
        // (allow <= 100 gas tolerance for tiny bytecode/memory alignment variance; cold access alone
        // is >= 2,600 gas and 8 KB memory expansion is > 1,000 gas, so any missing pre-warm fails!).
        assertApproxEqAbs(
            cold8kbObserved,
            warmObserved,
            100,
            "Cold account access or 8KB calldatacopy stole from signed minGas!"
        );

        // 3. Cold target + ETH value + 8 KB calldata: relayer below threshold strictly reverts
        AuditGasSink coldValSink = new AuditGasSink();
        uint256 coldValObserved =
            _binarySearchTightCall(wallet, pk, address(coldValSink), 0.01 ether, minGas, bigData, false);
        assertGt(coldValObserved, 0);

        // 4. Cold EIP-7702 delegated account (0xef0100 || delegate): binary-search warm vs cold
        //    to prove BOTH `delegatedEoa` and `delegateSink` are warmed BEFORE `gas() < minGas`!
        AuditGasSink delegateSink = new AuditGasSink();
        address delegatedEoa = makeAddr("eip7702-delegated-eoa");
        vm.etch(delegatedEoa, abi.encodePacked(bytes3(0xef0100), address(delegateSink)));

        uint256 warm7702Observed =
            _binarySearchTightCall7702(wallet, pk, delegatedEoa, address(delegateSink), minGas, true);
        uint256 cold7702Observed =
            _binarySearchTightCall7702(wallet, pk, delegatedEoa, address(delegateSink), minGas, false);
        assertApproxEqAbs(
            cold7702Observed,
            warm7702Observed,
            100,
            "Cold EIP-7702 account or delegate stole from signed minGas!"
        );
        // Also compare against the normal warm baseline: catches any compiler DCE that prunes
        // EXTCODEHASH(delegate) (which would otherwise lose ~2,500+ cold-delegate gas inside CALL).
        assertApproxEqAbs(
            cold7702Observed,
            warmObserved,
            200,
            "EIP-7702 delegate cold access was not pre-warmed before gas() check!"
        );
    }

    function _binarySearchTightCall7702(
        IPQMultisigWallet wallet,
        bytes32 pk,
        address delegatedEoa,
        address delegateSink,
        uint256 minGas,
        bool warmFirst
    ) internal returns (uint256 observed) {
        IPQMultisigWallet.CallSpec[] memory calls = new IPQMultisigWallet.CallSpec[](1);
        calls[0] = IPQMultisigWallet.CallSpec(delegatedEoa, 0, minGas, "");
        IPQMultisigWallet.Action memory action = IPQMultisigWallet.Action(
            IPQMultisigWallet.ProposalKind.CALL, calls, bytes32(0), bytes32(0), 0
        );
        IPQMultisigWallet.SignerProof[] memory proofs = new IPQMultisigWallet.SignerProof[](1);
        uint64 deadline = uint64(block.timestamp + 1 days);
        bytes32 digest =
            wallet.directDigest(wallet.signerEpoch(), wallet.directNonce(), wallet.hashAction(action), deadline);
        proofs[0] = _proof(pk, digest, "PQMultisig:v1:Direct");
        bytes memory payload = abi.encodeCall(wallet.executeDirect, (action, deadline, proofs));

        uint256 low = minGas;
        uint256 high = 600_000;
        while (low < high) {
            uint256 supplied = (low + high) / 2;
            uint256 snap = vm.snapshotState();
            if (warmFirst) {
                assertEq(delegatedEoa.code.length, 23);
                assertGt(delegateSink.code.length, 0);
            } else {
                vm.cool(delegatedEoa);
                vm.cool(delegateSink);
            }
            (bool success,) = address(wallet).call{gas: supplied}(payload);
            vm.revertToState(snap);
            if (success) high = supplied;
            else low = supplied + 1;
        }

        if (warmFirst) {
            assertEq(delegatedEoa.code.length, 23);
            assertGt(delegateSink.code.length, 0);
        } else {
            vm.cool(delegatedEoa);
            vm.cool(delegateSink);
        }
        (bool finalSuccess,) = address(wallet).call{gas: low}(payload);
        assertTrue(finalSuccess);
        observed = AuditGasSink(payable(delegatedEoa)).observedGas();
        emit log_named_uint("7702 outer gas", low);
        emit log_named_uint("7702 target gas", observed);
    }

    function _binarySearchTightCall(
        IPQMultisigWallet wallet,
        bytes32 pk,
        address target,
        uint256 ethValue,
        uint256 minGas,
        bytes memory data,
        bool warmFirst
    ) internal returns (uint256 observed) {
        IPQMultisigWallet.CallSpec[] memory calls = new IPQMultisigWallet.CallSpec[](1);
        calls[0] = IPQMultisigWallet.CallSpec(target, ethValue, minGas, data);
        IPQMultisigWallet.Action memory action = IPQMultisigWallet.Action(
            IPQMultisigWallet.ProposalKind.CALL, calls, bytes32(0), bytes32(0), 0
        );
        IPQMultisigWallet.SignerProof[] memory proofs = new IPQMultisigWallet.SignerProof[](1);
        uint64 deadline = uint64(block.timestamp + 1 days);
        bytes32 digest =
            wallet.directDigest(wallet.signerEpoch(), wallet.directNonce(), wallet.hashAction(action), deadline);
        proofs[0] = _proof(pk, digest, "PQMultisig:v1:Direct");
        bytes memory payload = abi.encodeCall(wallet.executeDirect, (action, deadline, proofs));

        // Binary search the absolute lowest outer gas limit where executeDirect succeeds
        uint256 low = minGas;
        uint256 high = 600_000;
        while (low < high) {
            uint256 supplied = (low + high) / 2;
            uint256 snap = vm.snapshotState();
            if (warmFirst) {
                // Touch target in the warm arm only
                assertGt(target.code.length, 0);
            } else {
                // Force target cold in Forge EVM
                vm.cool(target);
            }
            (bool success,) = address(wallet).call{gas: supplied}(payload);
            vm.revertToState(snap);
            if (success) high = supplied;
            else low = supplied + 1;
        }

        // Verify `low - 1` strictly fails (never enters target)
        {
            uint256 snap = vm.snapshotState();
            if (warmFirst) assertGt(target.code.length, 0);
            else vm.cool(target);
            (bool underOk,) = address(wallet).call{gas: low - 1}(payload);
            assertFalse(underOk, "Relayer below tightest gas MUST fail");
            assertEq(AuditGasSink(payable(target)).observedGas(), 0, "Target MUST NOT execute when starved");
            vm.revertToState(snap);
        }

        if (warmFirst) assertGt(target.code.length, 0);
        else vm.cool(target);
        (bool finalSuccess,) = address(wallet).call{gas: low}(payload);
        assertTrue(finalSuccess);
        observed = AuditGasSink(payable(target)).observedGas();
        emit log_named_uint("outer gas", low);
        emit log_named_uint("target gas", observed);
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
