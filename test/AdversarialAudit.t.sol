// SPDX-License-Identifier: MIT
pragma solidity ^0.8.39;

import {Test} from "forge-std/Test.sol";
import {ISLHDSAVerifier} from "../src/interfaces/ISLHDSAVerifier.sol";
import {IPQMultisigWallet} from "../src/interfaces/IPQMultisigWallet.sol";
import {PQMultisigWalletOptimized} from "../src/optimized/PQMultisigWalletOptimized.sol";
import {PQMultisigWalletPOC} from "../src/poc/PQMultisigWalletPOC.sol";
import {PQMultisigFactory} from "../src/PQMultisigFactory.sol";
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
///         - Fork-agnostic `minPreCallGas` guard (zero hardcoded opcode gas prices; dynamic
///           post-`calldatacopy` and post-target/EIP-7702 warming before `gas() < minPreCallGas`)
///         - Single-signer front-run immunity via content-addressed `bytes32 proposalId`
///         - Large-call `hashAction` memory safety and dirty upper-address-bit handling
///         - Verifier boundary rejection, EIP-7702 verifier blocking & `VERIFIER_CODEHASH` pinning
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

    /// @notice Delta Red-Team HIGH-1 regression: neither a rogue signer front-running `approveCancel`
    ///         (triggering threshold mid-batch) nor an unauthenticated MEV searcher copying `proofs[0]`
    ///         can sabotage `approveCancelBatch` to let a timelocked malicious proposal execute.
    function test_ApproveCancelBatchImmuneToRogueSignerAndMevFrontRun_BothWallets() public {
        AuditSignerVerifier verifier = new AuditSignerVerifier();
        bytes32[] memory keys = new bytes32[](5);
        for (uint256 i = 0; i < 5; ++i) {
            keys[i] = bytes32(i + 1);
        }
        PQMultisigWalletOptimized opt = new PQMultisigWalletOptimized(verifier, keys, 3, 1, 1 hours);
        PQMultisigWalletPOC poc = new PQMultisigWalletPOC(verifier, keys, 3, 1, 1 hours);
        _verifyCancelBatchFrontRunImmunity(opt, keys);
        _verifyCancelBatchFrontRunImmunity(poc, keys);
    }

    function _verifyCancelBatchFrontRunImmunity(IPQMultisigWallet wallet, bytes32[] memory keys) internal {
        vm.deal(address(wallet), 100 ether);
        address attacker = makeAddr("cancel-frontrun-attacker");
        IPQMultisigWallet.CallSpec[] memory calls = new IPQMultisigWallet.CallSpec[](1);
        calls[0] = IPQMultisigWallet.CallSpec(attacker, 50 ether, 0, "");
        IPQMultisigWallet.Action memory drain = IPQMultisigWallet.Action(
            IPQMultisigWallet.ProposalKind.CALL, calls, bytes32(0), bytes32(0), 0
        );
        uint64 dl = uint64(block.timestamp + 1 days);

        // --- Vector A: Rogue signer #3 front-runs approveCancel before honest approveCancelBatch([0,1,2]) ---
        bytes32 saltA = sha256("cancel-vec-a");
        bytes32 h = wallet.hashAction(drain);
        bytes32 pidA = wallet.computeProposalId(1, h, dl, saltA);
        bytes32 propDigA = wallet.proposalDigest(1, pidA, h, dl);
        wallet.propose(saltA, drain, dl, _proof(keys[0], propDigA, "PQMultisig:v1:Proposal"));
        wallet.approve(pidA, _proof(keys[1], propDigA, "PQMultisig:v1:Proposal"));
        wallet.approve(pidA, _proof(keys[2], propDigA, "PQMultisig:v1:Proposal"));

        bytes32 cancelDigA = wallet.cancelDigest(1, pidA);
        // Rogue signer front-runs 1 cancel approval
        wallet.approveCancel(pidA, _proof(keys[3], cancelDigA, "PQMultisig:v1:Cancel"));

        // Honest 3-proof batch STILL succeeds (breaks cleanly once canceled) and blocks execution!
        IPQMultisigWallet.SignerProof[] memory cancelBatchA = new IPQMultisigWallet.SignerProof[](3);
        cancelBatchA[0] = _proof(keys[0], cancelDigA, "PQMultisig:v1:Cancel");
        cancelBatchA[1] = _proof(keys[1], cancelDigA, "PQMultisig:v1:Cancel");
        cancelBatchA[2] = _proof(keys[2], cancelDigA, "PQMultisig:v1:Cancel");
        wallet.approveCancelBatch(pidA, cancelBatchA);
        assertTrue(wallet.getProposal(pidA).canceled);

        vm.warp(wallet.getProposal(pidA).readyAt);
        vm.expectRevert(IPQMultisigWallet.ProposalAlreadyCanceled.selector);
        wallet.executeProposal(pidA, drain);
        assertEq(attacker.balance, 0);

        // --- Vector B: Unauthenticated MEV searcher steals proofs[0] and front-runs approveCancel ---
        uint64 dlB = uint64(block.timestamp + 1 days);
        bytes32 saltB = sha256("cancel-vec-b");
        bytes32 pidB = wallet.computeProposalId(1, h, dlB, saltB);
        bytes32 propDigB = wallet.proposalDigest(1, pidB, h, dlB);
        wallet.propose(saltB, drain, dlB, _proof(keys[0], propDigB, "PQMultisig:v1:Proposal"));
        wallet.approve(pidB, _proof(keys[1], propDigB, "PQMultisig:v1:Proposal"));
        wallet.approve(pidB, _proof(keys[2], propDigB, "PQMultisig:v1:Proposal"));

        bytes32 cancelDigB = wallet.cancelDigest(1, pidB);
        IPQMultisigWallet.SignerProof[] memory cancelBatchB = new IPQMultisigWallet.SignerProof[](3);
        cancelBatchB[0] = _proof(keys[0], cancelDigB, "PQMultisig:v1:Cancel");
        cancelBatchB[1] = _proof(keys[1], cancelDigB, "PQMultisig:v1:Cancel");
        cancelBatchB[2] = _proof(keys[2], cancelDigB, "PQMultisig:v1:Cancel");

        // MEV searcher copies cancelBatchB[0] and submits it first
        wallet.approveCancel(pidB, cancelBatchB[0]);
        // Victim's approveCancelBatch skips already-recorded keys[0], applies keys[1] & keys[2], cancels!
        wallet.approveCancelBatch(pidB, cancelBatchB);
        assertTrue(wallet.getProposal(pidB).canceled);

        // Intra-batch duplicate still strictly rejected
        bytes32 saltC = sha256("cancel-vec-dup");
        bytes32 pidC = wallet.computeProposalId(1, h, dlB, saltC);
        bytes32 propDigC = wallet.proposalDigest(1, pidC, h, dlB);
        wallet.propose(saltC, drain, dlB, _proof(keys[0], propDigC, "PQMultisig:v1:Proposal"));
        bytes32 cancelDigC = wallet.cancelDigest(1, pidC);
        IPQMultisigWallet.SignerProof[] memory dupBatch = new IPQMultisigWallet.SignerProof[](2);
        dupBatch[0] = _proof(keys[0], cancelDigC, "PQMultisig:v1:Cancel");
        dupBatch[1] = dupBatch[0];
        vm.expectRevert(IPQMultisigWallet.AlreadyApprovedCancel.selector);
        wallet.approveCancelBatch(pidC, dupBatch);
    }

    /// @notice Delta Red-Team MEDIUM-1 regression: unauthenticated MEV front-running of `approveBatch`
    ///         cannot grief quorum on deadline edge; all-already-approved and intra-batch duplicates revert.
    function test_ApproveBatchImmuneToMevFrontRun_BothWallets() public {
        AuditSignerVerifier verifier = new AuditSignerVerifier();
        bytes32[] memory keys = new bytes32[](3);
        keys[0] = bytes32(uint256(1));
        keys[1] = bytes32(uint256(2));
        keys[2] = bytes32(uint256(3));
        PQMultisigWalletOptimized opt = new PQMultisigWalletOptimized(verifier, keys, 3, 1, 0);
        PQMultisigWalletPOC poc = new PQMultisigWalletPOC(verifier, keys, 3, 1, 0);
        _verifyApproveBatchFrontRunImmunity(opt, keys);
        _verifyApproveBatchFrontRunImmunity(poc, keys);
    }

    function _verifyApproveBatchFrontRunImmunity(IPQMultisigWallet wallet, bytes32[] memory keys) internal {
        IPQMultisigWallet.CallSpec[] memory noCalls = new IPQMultisigWallet.CallSpec[](0);
        IPQMultisigWallet.Action memory act = IPQMultisigWallet.Action(
            IPQMultisigWallet.ProposalKind.SET_EXECUTION_DELAY, noCalls, bytes32(0), bytes32(0), 60
        );
        uint64 dl = uint64(block.timestamp); // exact deadline edge!
        bytes32 salt = sha256("approve-batch-mev");
        bytes32 h = wallet.hashAction(act);
        bytes32 pid = wallet.computeProposalId(1, h, dl, salt);
        bytes32 dig = wallet.proposalDigest(1, pid, h, dl);

        wallet.propose(salt, act, dl, _proof(keys[0], dig, "PQMultisig:v1:Proposal"));

        IPQMultisigWallet.SignerProof[] memory batch = new IPQMultisigWallet.SignerProof[](2);
        batch[0] = _proof(keys[1], dig, "PQMultisig:v1:Proposal");
        batch[1] = _proof(keys[2], dig, "PQMultisig:v1:Proposal");

        // MEV front-runner copies batch[0]
        wallet.approve(pid, batch[0]);
        // Honest approveBatch skips keys[1], applies keys[2], reaches quorum 3/3 cleanly!
        wallet.approveBatch(pid, batch);
        assertTrue(wallet.getProposal(pid).quorumReached);
        assertEq(wallet.getProposal(pid).approvalCount, 3);

        // Resubmitting an all-already-approved batch reverts AlreadyApproved
        vm.expectRevert(IPQMultisigWallet.AlreadyApproved.selector);
        wallet.approveBatch(pid, batch);
    }

    /// @notice Delta Red-Team LOW-2 & INFO-2 regression: `PQMultisigFactory.predictAddress` rejects
    ///         EOA/codeless verifiers and preserves `ZeroPubKey` precedence over `DuplicateSigner`.
    function test_FactoryPredictAddressValidatesVerifierCodeAndZeroKeyPrecedence() public {
        PQMultisigFactory factory = new PQMultisigFactory();
        AuditSignerVerifier verifier = new AuditSignerVerifier();

        bytes32[] memory validKeys = new bytes32[](1);
        validKeys[0] = bytes32(uint256(1));
        address eoaVerifier = makeAddr("codeless-eoa-verifier");
        vm.expectRevert(IPQMultisigWallet.InvalidVerifier.selector);
        factory.predictAddress(ISLHDSAVerifier(eoaVerifier), validKeys, 1, 1, 0, bytes32(0));

        bytes32[] memory dualInvalid = new bytes32[](3);
        dualInvalid[0] = bytes32(uint256(1));
        dualInvalid[1] = bytes32(0);
        dualInvalid[2] = bytes32(uint256(1));
        vm.expectRevert(IPQMultisigWallet.ZeroPubKey.selector);
        factory.predictAddress(verifier, dualInvalid, 1, 1, 0, bytes32(0));
    }

    /// @notice CSO Re-Audit HIGH regression:
    ///         1. Both wallet constructors AND PQMultisigFactory strictly reject EIP-7702 (`0xef0100`)
    ///            and any future `0xef01xx` delegated verifier designators at deployment/prediction.
    ///         2. Even if a deployed verifier's codehash ever mutated post-deployment (designator-agnostic),
    ///            immutable `VERIFIER_CODEHASH` pinning fails closed (`InvalidVerifier` on mutating flows,
    ///            `0xffffffff` on EIP-1271 `isValidSignature`).
    function test_VerifierRejectsEip7702AndPinsCodehash_BothWalletsAndFactory() public {
        SLHDSASha2_128sOptimized honest = new SLHDSASha2_128sOptimized();
        PQMultisigFactory factory = new PQMultisigFactory();
        bytes32[] memory keys = new bytes32[](1);
        keys[0] = bytes32(uint256(1));

        // 1. Reject EIP-7702 (`0xef0100 || delegate`) in both wallet constructors & Factory
        address eip7702Verifier = makeAddr("eip7702-verifier-eoa");
        vm.etch(eip7702Verifier, abi.encodePacked(bytes3(0xef0100), address(honest)));

        vm.expectRevert(IPQMultisigWallet.InvalidVerifier.selector);
        new PQMultisigWalletOptimized(ISLHDSAVerifier(eip7702Verifier), keys, 1, 1, 0);
        vm.expectRevert(IPQMultisigWallet.InvalidVerifier.selector);
        new PQMultisigWalletPOC(ISLHDSAVerifier(eip7702Verifier), keys, 1, 1, 0);
        vm.expectRevert(IPQMultisigWallet.InvalidVerifier.selector);
        factory.predictAddress(ISLHDSAVerifier(eip7702Verifier), keys, 1, 1, 0, bytes32(0));
        vm.expectRevert(IPQMultisigWallet.InvalidVerifier.selector);
        factory.deployWallet(ISLHDSAVerifier(eip7702Verifier), keys, 1, 1, 0, bytes32(0));

        // 2. Runtime VERIFIER_CODEHASH fail-closed pinning (designator-agnostic)
        AuditSignerVerifier vOpt = new AuditSignerVerifier();
        AuditSignerVerifier vPoc = new AuditSignerVerifier();
        PQMultisigWalletOptimized wOpt = new PQMultisigWalletOptimized(vOpt, keys, 1, 1, 0);
        PQMultisigWalletPOC wPoc = new PQMultisigWalletPOC(vPoc, keys, 1, 1, 0);
        assertEq(wOpt.VERIFIER_CODEHASH(), address(vOpt).codehash);
        assertEq(wPoc.VERIFIER_CODEHASH(), address(vPoc).codehash);

        _verifyCodehashMutationFailsClosed(wOpt, address(vOpt), keys[0]);
        _verifyCodehashMutationFailsClosed(wPoc, address(vPoc), keys[0]);
    }

    function _verifyCodehashMutationFailsClosed(IPQMultisigWallet wallet, address verifierAddr, bytes32 pk) internal {
        IPQMultisigWallet.CallSpec[] memory noCalls = new IPQMultisigWallet.CallSpec[](0);
        IPQMultisigWallet.Action memory act = IPQMultisigWallet.Action(
            IPQMultisigWallet.ProposalKind.SET_EXECUTION_DELAY, noCalls, bytes32(0), bytes32(0), 60
        );
        uint64 dl = uint64(block.timestamp + 1 days);
        bytes32 dig = wallet.directDigest(1, 0, wallet.hashAction(act), dl);
        IPQMultisigWallet.SignerProof[] memory proofs = new IPQMultisigWallet.SignerProof[](1);
        proofs[0] = _proof(pk, dig, "PQMultisig:v1:Direct");

        bytes32 msgHash = sha256("erc1271-test");
        bytes32 d1271 = wallet.erc1271Digest(1, msgHash);
        IPQMultisigWallet.SignerProof memory p1271 = _proof(pk, d1271, "PQMultisig:v1:ERC1271");
        bytes memory packed1271 = abi.encodePacked(uint8(1), p1271.pubKey, p1271.signature);
        assertEq(wallet.isValidSignature(msgHash, packed1271), bytes4(0x1626ba7e));

        // Simulate post-deployment verifier bytecode mutation (e.g., hypothetical future delegation swap)
        vm.etch(verifierAddr, hex"600160005260206000f3"); // always returns true

        // Mutating verification strictly reverts InvalidVerifier(); EIP-1271 strictly returns 0xffffffff!
        vm.expectRevert(IPQMultisigWallet.InvalidVerifier.selector);
        wallet.executeDirect(act, dl, proofs);
        assertEq(wallet.isValidSignature(msgHash, packed1271), bytes4(0xffffffff));
    }

    /// @notice AUDIT-2026-12-04 #1: EIP-1271 MUST return 0xffffffff whenever `executionDelay != 0`
    ///         so EIP-3009 (USDC transferWithAuthorization) / Permit2 cannot bypass a vault timelock.
    function test_Audit_ERC1271_BlockedWhenExecutionDelayNonZero() public {
        AuditSignerVerifier verifier = new AuditSignerVerifier();
        bytes32 pk0 = sha256("erc1271-delay-pk0");
        bytes32 pk1 = sha256("erc1271-delay-pk1");
        bytes32[] memory keys = new bytes32[](2);
        keys[0] = pk0;
        keys[1] = pk1;

        PQMultisigWalletOptimized optTimed = new PQMultisigWalletOptimized(verifier, keys, 2, 1, 1 days);
        PQMultisigWalletPOC pocTimed = new PQMultisigWalletPOC(verifier, keys, 2, 1, 1 days);
        _assertERC1271BlockedOnTimedWallet(optTimed, pk0, pk1);
        _assertERC1271BlockedOnTimedWallet(pocTimed, pk0, pk1);

        PQMultisigWalletOptimized optLive = new PQMultisigWalletOptimized(verifier, keys, 2, 1, 0);
        PQMultisigWalletPOC pocLive = new PQMultisigWalletPOC(verifier, keys, 2, 1, 0);
        _assertERC1271TracksExecutionDelayToggle(optLive, pk0, pk1);
        _assertERC1271TracksExecutionDelayToggle(pocLive, pk0, pk1);
    }

    function _assertERC1271BlockedOnTimedWallet(IPQMultisigWallet w, bytes32 pk0, bytes32 pk1) internal view {
        bytes32 msgHash = sha256("usdc-eip3009-transferWithAuthorization");
        bytes32 dig = w.erc1271Digest(1, msgHash);
        IPQMultisigWallet.SignerProof memory p0 = _proof(pk0, dig, "PQMultisig:v1:ERC1271");
        IPQMultisigWallet.SignerProof memory p1 = _proof(pk1, dig, "PQMultisig:v1:ERC1271");
        bytes memory packed = abi.encodePacked(uint8(2), p0.pubKey, p0.signature, p1.pubKey, p1.signature);
        assertEq(w.isValidSignature(msgHash, packed), bytes4(0xffffffff));
    }

    function _assertERC1271TracksExecutionDelayToggle(IPQMultisigWallet w, bytes32 pk0, bytes32 pk1) internal {
        bytes32 msgHash = sha256("permit2-order-hash");
        bytes32 dig = w.erc1271Digest(1, msgHash);
        IPQMultisigWallet.SignerProof memory p0 = _proof(pk0, dig, "PQMultisig:v1:ERC1271");
        IPQMultisigWallet.SignerProof memory p1 = _proof(pk1, dig, "PQMultisig:v1:ERC1271");
        bytes memory packed = abi.encodePacked(uint8(2), p0.pubKey, p0.signature, p1.pubKey, p1.signature);

        // Allowed when executionDelay == 0
        assertEq(w.isValidSignature(msgHash, packed), bytes4(0x1626ba7e));

        // Enable a 1-second timelock via executeDirect -> EIP-1271 immediately invalidated
        IPQMultisigWallet.CallSpec[] memory noCalls = new IPQMultisigWallet.CallSpec[](0);
        IPQMultisigWallet.Action memory setDelay = IPQMultisigWallet.Action(
            IPQMultisigWallet.ProposalKind.SET_EXECUTION_DELAY, noCalls, bytes32(0), bytes32(0), 1
        );
        uint64 dl = uint64(block.timestamp + 1 days);
        bytes32 dDig = w.directDigest(1, 0, w.hashAction(setDelay), dl);
        IPQMultisigWallet.SignerProof[] memory dProofs = new IPQMultisigWallet.SignerProof[](2);
        dProofs[0] = _proof(pk0, dDig, "PQMultisig:v1:Direct");
        dProofs[1] = _proof(pk1, dDig, "PQMultisig:v1:Direct");
        w.executeDirect(setDelay, dl, dProofs);

        assertEq(w.executionDelay(), 1);
        assertEq(w.isValidSignature(msgHash, packed), bytes4(0xffffffff));

        // Reset executionDelay back to 0 via timelocked proposal -> EIP-1271 works again
        IPQMultisigWallet.Action memory clearDelay = IPQMultisigWallet.Action(
            IPQMultisigWallet.ProposalKind.SET_EXECUTION_DELAY, noCalls, bytes32(0), bytes32(0), 0
        );
        bytes32 salt = sha256("clear-delay");
        bytes32 pid = w.computeProposalId(1, w.hashAction(clearDelay), dl, salt);
        bytes32 pDig = w.proposalDigest(1, pid, w.hashAction(clearDelay), dl);
        w.propose(salt, clearDelay, dl, _proof(pk0, pDig, "PQMultisig:v1:Proposal"));
        w.approve(pid, _proof(pk1, pDig, "PQMultisig:v1:Proposal"));
        vm.warp(block.timestamp + 2);
        w.executeProposal(pid, clearDelay);

        assertEq(w.executionDelay(), 0);
        assertEq(w.isValidSignature(msgHash, packed), bytes4(0x1626ba7e));
    }

    /// @notice AUDIT-2026-12-04 #2: `pauseThreshold` is capped at `MAX_PAUSE_THRESHOLD = 16`
    ///         so atomic `emergencyPause` always fits cleanly below EIP-7825's 16,777,216 tx gas cap.
    function test_Audit_PauseThresholdCappedAt16ForEIP7825() public {
        AuditSignerVerifier verifier = new AuditSignerVerifier();
        bytes32[] memory keys = new bytes32[](20);
        for (uint256 i = 0; i < 20; ++i) {
            keys[i] = sha256(abi.encodePacked("eip7825-signer-", i));
        }

        PQMultisigFactory factory = new PQMultisigFactory();
        bytes32 salt = bytes32(uint256(7825));

        vm.expectRevert(IPQMultisigWallet.InvalidPauseThreshold.selector);
        new PQMultisigWalletOptimized(verifier, keys, 20, 17, 0);

        vm.expectRevert(IPQMultisigWallet.InvalidPauseThreshold.selector);
        new PQMultisigWalletPOC(verifier, keys, 20, 17, 0);

        vm.expectRevert(IPQMultisigWallet.InvalidPauseThreshold.selector);
        factory.predictAddress(verifier, keys, 20, 17, 0, salt);

        vm.expectRevert(IPQMultisigWallet.InvalidPauseThreshold.selector);
        factory.deployWallet(verifier, keys, 20, 17, 0, salt);

        // 16 succeeds across factory, optimized, and POC
        address predicted = factory.predictAddress(verifier, keys, 20, 16, 0, salt);
        address deployed = factory.deployWallet(verifier, keys, 20, 16, 0, salt);
        assertEq(deployed, predicted);
        PQMultisigWalletOptimized wOpt = PQMultisigWalletOptimized(payable(deployed));
        PQMultisigWalletPOC wPoc = new PQMultisigWalletPOC(verifier, keys, 20, 16, 0);
        assertEq(wOpt.pauseThreshold(), 16);
        assertEq(wPoc.pauseThreshold(), 16);

        // Governance SET_PAUSE_THRESHOLD(17) rejected at validation time on both tiers
        IPQMultisigWallet.CallSpec[] memory noCalls = new IPQMultisigWallet.CallSpec[](0);
        IPQMultisigWallet.Action memory badPauseThresh = IPQMultisigWallet.Action(
            IPQMultisigWallet.ProposalKind.SET_PAUSE_THRESHOLD, noCalls, bytes32(0), bytes32(0), 17
        );
        uint64 dl = uint64(block.timestamp + 1 days);
        bytes32 pidOpt = wOpt.computeProposalId(1, wOpt.hashAction(badPauseThresh), dl, salt);
        IPQMultisigWallet.SignerProof memory pOpt =
            _proof(keys[0], wOpt.proposalDigest(1, pidOpt, wOpt.hashAction(badPauseThresh), dl), "PQMultisig:v1:Proposal");
        vm.expectRevert(IPQMultisigWallet.InvalidAction.selector);
        wOpt.propose(salt, badPauseThresh, dl, pOpt);

        bytes32 pidPoc = wPoc.computeProposalId(1, wPoc.hashAction(badPauseThresh), dl, salt);
        IPQMultisigWallet.SignerProof memory pPoc =
            _proof(keys[0], wPoc.proposalDigest(1, pidPoc, wPoc.hashAction(badPauseThresh), dl), "PQMultisig:v1:Proposal");
        vm.expectRevert(IPQMultisigWallet.InvalidAction.selector);
        wPoc.propose(salt, badPauseThresh, dl, pPoc);
    }
}
