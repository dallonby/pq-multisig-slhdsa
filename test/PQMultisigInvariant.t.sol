// SPDX-License-Identifier: MIT
pragma solidity ^0.8.39;

import {Test} from "forge-std/Test.sol";
import {IPQMultisigWallet} from "../src/interfaces/IPQMultisigWallet.sol";
import {PQMultisigWalletPOC} from "../src/poc/PQMultisigWalletPOC.sol";
import {PQMultisigWalletOptimized} from "../src/optimized/PQMultisigWalletOptimized.sol";
import {MockFastVerifier, MockTarget} from "./PQMultisigSecurity.t.sol";

/// @notice Stateful differential fuzz handler driving `PQMultisigWalletPOC` and
///         `PQMultisigWalletOptimized` in strict lockstep across arbitrary governance,
///         content-addressed proposal, approval, staged cancel, timelock, pause, and call sequences.
contract DualWalletHandler is Test {
    PQMultisigWalletPOC public poc;
    PQMultisigWalletOptimized public opt;
    MockFastVerifier public verifier;
    MockTarget public target;

    uint256 public ghostKeyCounter = 100;
    uint256 public ghostSaltCounter = 1;

    constructor(PQMultisigWalletPOC _poc, PQMultisigWalletOptimized _opt, MockFastVerifier _v, MockTarget _t) {
        poc = _poc;
        opt = _opt;
        verifier = _v;
        target = _t;
    }

    function _activeSigners() internal view returns (bytes32[] memory) {
        return poc.getSigners();
    }

    function _signFor(IPQMultisigWallet w, bytes32 digest, bytes memory ctx, uint8 count)
        internal
        view
        returns (IPQMultisigWallet.SignerProof[] memory proofs)
    {
        bytes32[] memory s = w.getSigners();
        proofs = new IPQMultisigWallet.SignerProof[](count);
        for (uint256 i = 0; i < count; ++i) {
            proofs[i] = IPQMultisigWallet.SignerProof({
                pubKey: s[i],
                signature: verifier.makeMockSig(s[i], digest, ctx)
            });
        }
    }

    function _execActionBoth(IPQMultisigWallet.Action memory act) internal {
        uint64 dl = uint64(block.timestamp + 7 days);
        if (poc.executionDelay() == 0) {
            bytes32 dPoc = poc.directDigest(poc.signerEpoch(), poc.directNonce(), poc.hashAction(act), dl);
            bytes32 dOpt = opt.directDigest(opt.signerEpoch(), opt.directNonce(), opt.hashAction(act), dl);
            poc.executeDirect(act, dl, _signFor(poc, dPoc, "PQMultisig:v1:Direct", poc.threshold()));
            opt.executeDirect(act, dl, _signFor(opt, dOpt, "PQMultisig:v1:Direct", opt.threshold()));
        } else {
            bytes32 salt = sha256(abi.encode("INV_SALT", ++ghostSaltCounter));
            bytes32 ahPoc = poc.hashAction(act);
            bytes32 ahOpt = opt.hashAction(act);
            bytes32 pidPoc = poc.computeProposalId(poc.signerEpoch(), ahPoc, dl, salt);
            bytes32 pidOpt = opt.computeProposalId(opt.signerEpoch(), ahOpt, dl, salt);
            bytes32 dPoc = poc.proposalDigest(poc.signerEpoch(), pidPoc, ahPoc, dl);
            bytes32 dOpt = opt.proposalDigest(opt.signerEpoch(), pidOpt, ahOpt, dl);
            IPQMultisigWallet.SignerProof[] memory pPoc = _signFor(poc, dPoc, "PQMultisig:v1:Proposal", poc.threshold());
            IPQMultisigWallet.SignerProof[] memory pOpt = _signFor(opt, dOpt, "PQMultisig:v1:Proposal", opt.threshold());

            poc.propose(salt, act, dl, pPoc[0]);
            opt.propose(salt, act, dl, pOpt[0]);

            if (pPoc.length > 1) {
                IPQMultisigWallet.SignerProof[] memory restPoc = new IPQMultisigWallet.SignerProof[](pPoc.length - 1);
                IPQMultisigWallet.SignerProof[] memory restOpt = new IPQMultisigWallet.SignerProof[](pOpt.length - 1);
                for (uint256 i = 1; i < pPoc.length; ++i) {
                    restPoc[i - 1] = pPoc[i];
                    restOpt[i - 1] = pOpt[i];
                }
                poc.approveBatch(pidPoc, restPoc);
                opt.approveBatch(pidOpt, restOpt);
            }

            uint64 readyAt = poc.getProposal(pidPoc).readyAt;
            if (block.timestamp < readyAt) {
                vm.warp(readyAt);
            }
            poc.executeProposal(pidPoc, act);
            opt.executeProposal(pidOpt, act);
        }
    }

    function addSigner(uint256 seed) external {
        if (poc.signerCount() >= 64) return;
        bytes32 newPk = sha256(abi.encode("INV_KEY", ++ghostKeyCounter, seed));
        if (poc.isSigner(newPk)) return;

        IPQMultisigWallet.Action memory act = IPQMultisigWallet.Action({
            kind: IPQMultisigWallet.ProposalKind.ADD_SIGNER,
            calls: new IPQMultisigWallet.CallSpec[](0),
            signerA: newPk,
            signerB: 0,
            param: 0
        });
        _execActionBoth(act);
    }

    function removeSigner(uint8 idx) external {
        bytes32[] memory s = _activeSigners();
        if (s.length <= poc.threshold()) return;
        bytes32 victim = s[uint256(idx) % s.length];

        IPQMultisigWallet.Action memory act = IPQMultisigWallet.Action({
            kind: IPQMultisigWallet.ProposalKind.REMOVE_SIGNER,
            calls: new IPQMultisigWallet.CallSpec[](0),
            signerA: victim,
            signerB: 0,
            param: 0
        });
        _execActionBoth(act);
    }

    function replaceSigner(uint8 idx, uint256 seed) external {
        bytes32[] memory s = _activeSigners();
        bytes32 victim = s[uint256(idx) % s.length];
        bytes32 newPk = sha256(abi.encode("INV_REPL", ++ghostKeyCounter, seed));
        if (poc.isSigner(newPk)) return;

        IPQMultisigWallet.Action memory act = IPQMultisigWallet.Action({
            kind: IPQMultisigWallet.ProposalKind.REPLACE_SIGNER,
            calls: new IPQMultisigWallet.CallSpec[](0),
            signerA: victim,
            signerB: newPk,
            param: 0
        });
        _execActionBoth(act);
    }

    function setThreshold(uint8 rawThresh) external {
        uint8 minT = poc.pauseThreshold();
        uint8 maxT = poc.signerCount();
        if (minT > maxT) return;
        uint8 nextT = uint8(bound(rawThresh, minT, maxT));
        if (nextT > 8) nextT = 8;
        if (nextT < minT) nextT = minT;

        IPQMultisigWallet.Action memory act = IPQMultisigWallet.Action({
            kind: IPQMultisigWallet.ProposalKind.SET_THRESHOLD,
            calls: new IPQMultisigWallet.CallSpec[](0),
            signerA: 0,
            signerB: 0,
            param: nextT
        });
        _execActionBoth(act);
    }

    function setPauseThreshold(uint8 rawPT) external {
        uint8 nextPT = uint8(bound(rawPT, 1, poc.threshold()));
        IPQMultisigWallet.Action memory act = IPQMultisigWallet.Action({
            kind: IPQMultisigWallet.ProposalKind.SET_PAUSE_THRESHOLD,
            calls: new IPQMultisigWallet.CallSpec[](0),
            signerA: 0,
            signerB: 0,
            param: nextPT
        });
        _execActionBoth(act);
    }

    function setExecutionDelay(uint32 rawDelay) external {
        uint64 delay = uint64(rawDelay) % 2 days;
        IPQMultisigWallet.Action memory act = IPQMultisigWallet.Action({
            kind: IPQMultisigWallet.ProposalKind.SET_EXECUTION_DELAY,
            calls: new IPQMultisigWallet.CallSpec[](0),
            signerA: 0,
            signerB: 0,
            param: delay
        });
        _execActionBoth(act);
    }

    function emergencyPause() external {
        if (poc.paused()) return;
        uint64 dl = uint64(block.timestamp + 1 hours);
        bytes32 dPoc = poc.pauseDigest(poc.signerEpoch(), poc.pauseNonce(), dl);
        bytes32 dOpt = opt.pauseDigest(opt.signerEpoch(), opt.pauseNonce(), dl);
        poc.emergencyPause(dl, _signFor(poc, dPoc, "PQMultisig:v1:EmergencyPause", poc.pauseThreshold()));
        opt.emergencyPause(dl, _signFor(opt, dOpt, "PQMultisig:v1:EmergencyPause", opt.pauseThreshold()));
    }

    function unpause() external {
        if (!poc.paused()) return;
        IPQMultisigWallet.Action memory act = IPQMultisigWallet.Action({
            kind: IPQMultisigWallet.ProposalKind.SET_PAUSED,
            calls: new IPQMultisigWallet.CallSpec[](0),
            signerA: 0,
            signerB: 0,
            param: 0
        });
        _execActionBoth(act);
    }

    function executeExternalCall(uint256 val) external {
        if (poc.paused()) return;
        val = val % 1e18;
        IPQMultisigWallet.CallSpec[] memory calls = new IPQMultisigWallet.CallSpec[](1);
        calls[0] = IPQMultisigWallet.CallSpec({
            target: address(target),
            value: 0,
            minPreCallGas: 20_000,
            data: abi.encodeCall(MockTarget.ping, (val))
        });
        IPQMultisigWallet.Action memory act = IPQMultisigWallet.Action({
            kind: IPQMultisigWallet.ProposalKind.CALL,
            calls: calls,
            signerA: 0,
            signerB: 0,
            param: 0
        });
        _execActionBoth(act);
    }

    function proposeAndStagedCancel(uint256 val) external {
        uint64 dl = uint64(block.timestamp + 3 days);
        IPQMultisigWallet.CallSpec[] memory calls = new IPQMultisigWallet.CallSpec[](1);
        calls[0] = IPQMultisigWallet.CallSpec({
            target: address(target),
            value: 0,
            minPreCallGas: 0,
            data: abi.encodeCall(MockTarget.ping, (val % 1e18))
        });
        IPQMultisigWallet.Action memory act = IPQMultisigWallet.Action({
            kind: IPQMultisigWallet.ProposalKind.CALL,
            calls: calls,
            signerA: 0,
            signerB: 0,
            param: 0
        });

        bytes32 salt = sha256(abi.encode("INV_CANCEL", ++ghostSaltCounter));
        bytes32 ahPoc = poc.hashAction(act);
        bytes32 ahOpt = opt.hashAction(act);
        bytes32 pidPoc = poc.computeProposalId(poc.signerEpoch(), ahPoc, dl, salt);
        bytes32 pidOpt = opt.computeProposalId(opt.signerEpoch(), ahOpt, dl, salt);
        bytes32 dPoc = poc.proposalDigest(poc.signerEpoch(), pidPoc, ahPoc, dl);
        bytes32 dOpt = opt.proposalDigest(opt.signerEpoch(), pidOpt, ahOpt, dl);
        poc.propose(salt, act, dl, _signFor(poc, dPoc, "PQMultisig:v1:Proposal", 1)[0]);
        opt.propose(salt, act, dl, _signFor(opt, dOpt, "PQMultisig:v1:Proposal", 1)[0]);

        // Exercise staged approveCancelBatch on both wallets!
        bytes32 cPoc = poc.cancelDigest(poc.signerEpoch(), pidPoc);
        bytes32 cOpt = opt.cancelDigest(opt.signerEpoch(), pidOpt);
        poc.approveCancelBatch(pidPoc, _signFor(poc, cPoc, "PQMultisig:v1:Cancel", poc.threshold()));
        opt.approveCancelBatch(pidOpt, _signFor(opt, cOpt, "PQMultisig:v1:Cancel", opt.threshold()));
    }
}

/// @title PQMultisigInvariantTest
/// @notice Formally asserts all security invariants and strict lockstep state equivalence
///         between `PQMultisigWalletPOC` and `PQMultisigWalletOptimized`.
contract PQMultisigInvariantTest is Test {
    PQMultisigWalletPOC internal poc;
    PQMultisigWalletOptimized internal opt;
    MockFastVerifier internal verifier;
    MockTarget internal target;
    DualWalletHandler internal handler;

    function setUp() public {
        vm.warp(1_700_000_000);
        verifier = new MockFastVerifier();
        target = new MockTarget();

        bytes32[] memory initSigners = new bytes32[](3);
        initSigners[0] = sha256("INIT_0");
        initSigners[1] = sha256("INIT_1");
        initSigners[2] = sha256("INIT_2");

        poc = new PQMultisigWalletPOC(verifier, initSigners, 2, 1, 0);
        opt = new PQMultisigWalletOptimized(verifier, initSigners, 2, 1, 0);

        handler = new DualWalletHandler(poc, opt, verifier, target);
        targetContract(address(handler));
    }

    function invariant_NoLockoutAndQuorumBounds() public view {
        assertGe(poc.threshold(), 1);
        assertLe(poc.threshold(), poc.signerCount());
        assertLe(poc.signerCount(), 64);
        assertGe(poc.pauseThreshold(), 1);
        assertLe(poc.pauseThreshold(), poc.threshold());
        assertLe(poc.pauseThreshold(), 16);
    }

    function invariant_SignerBijectionAndSlotPopcount() public view {
        uint64 mask = poc.activeSlotMask();
        uint256 pop = 0;
        for (uint256 s = 0; s < 64; ++s) {
            if ((mask & (uint64(1) << uint64(s))) != 0) ++pop;
        }
        assertEq(pop, poc.signerCount());

        bytes32[] memory signers = poc.getSigners();
        assertEq(signers.length, poc.signerCount());
        for (uint256 i = 0; i < signers.length; ++i) {
            assertTrue(signers[i] != bytes32(0));
            (bool active, uint8 slot) = poc.signerSlotOf(signers[i]);
            assertTrue(active);
            assertTrue((mask & (uint64(1) << uint64(slot))) != 0);
        }
    }

    function invariant_POC_And_Optimized_StrictStateEquivalence() public view {
        assertEq(poc.signerEpoch(), opt.signerEpoch(), "epoch diverged");
        assertEq(poc.threshold(), opt.threshold(), "threshold diverged");
        assertEq(poc.pauseThreshold(), opt.pauseThreshold(), "pauseThreshold diverged");
        assertEq(poc.signerCount(), opt.signerCount(), "signerCount diverged");
        assertEq(poc.activeSlotMask(), opt.activeSlotMask(), "activeSlotMask diverged");
        assertEq(poc.paused(), opt.paused(), "paused diverged");
        assertEq(poc.executionDelay(), opt.executionDelay(), "executionDelay diverged");
        assertEq(poc.directNonce(), opt.directNonce(), "directNonce diverged");
        assertEq(poc.pauseNonce(), opt.pauseNonce(), "pauseNonce diverged");

        bytes32[] memory sPoc = poc.getSigners();
        bytes32[] memory sOpt = opt.getSigners();
        assertEq(sPoc.length, sOpt.length);
        for (uint256 i = 0; i < sPoc.length; ++i) {
            assertEq(sPoc[i], sOpt[i], "signer list diverged");
        }
    }

    function invariant_PausedOrTimelockedBlocksERC1271() public view {
        if (poc.paused() || poc.executionDelay() != 0) {
            assertEq(poc.isValidSignature(bytes32(uint256(1)), hex"00"), bytes4(0xffffffff));
            assertEq(opt.isValidSignature(bytes32(uint256(1)), hex"00"), bytes4(0xffffffff));
        }
    }
}
