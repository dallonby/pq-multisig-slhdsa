// SPDX-License-Identifier: MIT
pragma solidity ^0.8.39;

import {Test, console2} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {ISLHDSAVerifier} from "../src/interfaces/ISLHDSAVerifier.sol";
import {IPQMultisigWallet} from "../src/interfaces/IPQMultisigWallet.sol";
import {SLHDSASha2_128sReference} from "../src/poc/SLHDSASha2_128sReference.sol";
import {PQMultisigWalletPOC} from "../src/poc/PQMultisigWalletPOC.sol";
import {SLHDSASha2_128sOptimized} from "../src/optimized/SLHDSASha2_128sOptimized.sol";
import {PQMultisigWalletOptimized} from "../src/optimized/PQMultisigWalletOptimized.sol";
import {PQMultisigFactory} from "../src/PQMultisigFactory.sol";

/// @notice Helper target contract for external calls, reentrancy attacks, returnbombs, and minPreCallGas tests.
contract MockTarget {
    uint256 public lastPing;
    uint256 public totalEthReceived;
    address public lastCaller;
    uint256 public lastGasReceived;

    enum AttackMode {
        NONE,
        REENTER_EMERGENCY_PAUSE,
        RETURNBOMB_REVERT,
        RETURNBOMB_SUCCESS,
        REVERT_SIMPLE
    }

    AttackMode public mode;
    address public targetWallet;
    bytes public attackCalldata;

    function setAttack(AttackMode m, address w, bytes calldata cd) external {
        mode = m;
        targetWallet = w;
        attackCalldata = cd;
    }

    function ping(uint256 val) external payable returns (uint256) {
        lastGasReceived = gasleft();
        lastPing = val;
        totalEthReceived += msg.value;
        lastCaller = msg.sender;

        if (mode == AttackMode.REENTER_EMERGENCY_PAUSE) {
            (bool ok, bytes memory ret) = targetWallet.call(attackCalldata);
            if (!ok) {
                assembly {
                    revert(add(ret, 32), mload(ret))
                }
            }
        } else if (mode == AttackMode.RETURNBOMB_REVERT) {
            assembly {
                let ptr := mload(0x40)
                mstore(ptr, 0xdeadbeef)
                revert(ptr, 102400)
            }
        } else if (mode == AttackMode.RETURNBOMB_SUCCESS) {
            assembly {
                let ptr := mload(0x40)
                return(ptr, 102400)
            }
        } else if (mode == AttackMode.REVERT_SIMPLE) {
            revert("TARGET_BOOM");
        }
        return val * 2;
    }

    receive() external payable {
        totalEthReceived += msg.value;
    }
}

/// @notice Fast deterministic verifier ONLY for structural/invariant adversarial tests.
contract MockFastVerifier is ISLHDSAVerifier {
    function verify(bytes32 pk, bytes calldata message, bytes calldata ctx, bytes calldata sig)
        external
        pure
        override
        returns (bool)
    {
        if (ctx.length > 255 || sig.length != 7856) return false;
        bytes32 expected = sha256(abi.encode(pk, sha256(message), sha256(ctx)));
        bytes32 got;
        assembly {
            got := calldataload(sig.offset)
        }
        return got == expected;
    }

    function verifyDigest32(bytes32 pk, bytes32 digest, bytes calldata ctx, bytes calldata sig)
        external
        pure
        override
        returns (bool)
    {
        if (ctx.length > 255 || sig.length != 7856) return false;
        bytes32 expected = sha256(abi.encode(pk, digest, sha256(ctx)));
        bytes32 got;
        assembly {
            got := calldataload(sig.offset)
        }
        return got == expected;
    }

    function verifyInternal(bytes32 pk, bytes calldata message, bytes calldata sig)
        external
        pure
        override
        returns (bool)
    {
        if (sig.length != 7856) return false;
        bytes32 expected = sha256(abi.encode(pk, sha256(message)));
        bytes32 got;
        assembly {
            got := calldataload(sig.offset)
        }
        return got == expected;
    }

    function makeMockSig(bytes32 pk, bytes32 digest, bytes memory ctx) external pure returns (bytes memory sig) {
        sig = new bytes(7856);
        bytes32 tag = sha256(abi.encode(pk, digest, sha256(ctx)));
        assembly {
            mstore(add(sig, 32), tag)
        }
    }
}

/// @title PQMultisigSecurityTest
/// @notice End-to-end real FIPS 205 SLH-DSA & adversarial security test suite covering BOTH
///         `PQMultisigWalletPOC` and `PQMultisigWalletOptimized` (verified under Solar 0.3.1 & Solc 0.8.39).
contract PQMultisigSecurityTest is Test {
    using stdJson for string;

    address internal constant WALLET_POC_ADDR = address(0xA111);
    address internal constant WALLET_OPT_ADDR = address(0xB222);
    address internal constant TARGET_RECIPIENT = address(0xC333);
    address internal constant TARGET_RECEIVER = address(0xD444);
    uint64 internal constant DEADLINE = 1_800_000_000;

    SLHDSASha2_128sReference internal refVerifier;
    SLHDSASha2_128sOptimized internal optVerifier;
    PQMultisigWalletPOC internal walletPoc;
    PQMultisigWalletOptimized internal walletOpt;
    MockTarget internal receiver;

    bytes32[5] internal pks;
    bytes32 internal proposalSalt;

    function setUp() public {
        vm.chainId(31337);
        vm.warp(1_700_000_000);

        string memory json = vm.readFile("test/vectors/multisig_fixtures.json");
        proposalSalt = json.readBytes32(".proposalSalt");
        for (uint256 i = 0; i < 5; ++i) {
            pks[i] = json.readBytes32(string.concat(".pubKeys[", vm.toString(i), "]"));
        }

        refVerifier = new SLHDSASha2_128sReference();
        optVerifier = new SLHDSASha2_128sOptimized();

        deployCodeTo("test/PQMultisigSecurity.t.sol:MockTarget", TARGET_RECEIVER);
        receiver = MockTarget(payable(TARGET_RECEIVER));

        bytes32[] memory initSigners = new bytes32[](3);
        initSigners[0] = pks[0];
        initSigners[1] = pks[1];
        initSigners[2] = pks[2];

        deployCodeTo(
            "src/poc/PQMultisigWalletPOC.sol:PQMultisigWalletPOC",
            abi.encode(refVerifier, initSigners, uint8(2), uint8(1), uint64(0)),
            WALLET_POC_ADDR
        );
        walletPoc = PQMultisigWalletPOC(payable(WALLET_POC_ADDR));

        deployCodeTo(
            "src/optimized/PQMultisigWalletOptimized.sol:PQMultisigWalletOptimized",
            abi.encode(optVerifier, initSigners, uint8(2), uint8(1), uint64(0)),
            WALLET_OPT_ADDR
        );
        walletOpt = PQMultisigWalletOptimized(payable(WALLET_OPT_ADDR));

        vm.deal(WALLET_POC_ADDR, 10 ether);
        vm.deal(WALLET_OPT_ADDR, 10 ether);
    }

    function _loadJson() internal view returns (string memory) {
        return vm.readFile("test/vectors/multisig_fixtures.json");
    }

    // =========================================================================
    // 1. Cryptographic Typehash & Python CLI Digest Parity Verification
    // =========================================================================

    function test_TypehashesMatchRuntimeSha256() public view {
        assertEq(walletPoc.TYPEHASH_DOMAIN(), sha256("PQMultisigDomain(uint256 chainId,address wallet)"));
        assertEq(walletPoc.TYPEHASH_CALL(), sha256("CallSpec(address target,uint256 value,uint256 minPreCallGas,bytes32 dataHash)"));
        assertEq(
            walletPoc.TYPEHASH_ACTION(),
            sha256("Action(uint8 kind,uint256 callsLength,bytes32 callsHash,bytes32 signerA,bytes32 signerB,uint64 param)")
        );
        assertEq(
            walletPoc.TYPEHASH_PROPOSAL_ID(),
            sha256("ProposalId(bytes32 domainSeparator,uint64 epoch,bytes32 actionHash,uint64 deadline,bytes32 salt)")
        );
        assertEq(
            walletPoc.TYPEHASH_PROPOSAL(),
            sha256("Proposal(bytes32 domainSeparator,uint64 epoch,bytes32 proposalId,bytes32 actionHash,uint64 deadline)")
        );
        assertEq(
            walletPoc.TYPEHASH_DIRECT(),
            sha256("Direct(bytes32 domainSeparator,uint64 epoch,uint64 directNonce,bytes32 actionHash,uint64 deadline)")
        );
        assertEq(
            walletPoc.TYPEHASH_CANCEL(),
            sha256("Cancel(bytes32 domainSeparator,uint64 epoch,bytes32 proposalId)")
        );
        assertEq(
            walletPoc.TYPEHASH_PAUSE(),
            sha256("EmergencyPause(bytes32 domainSeparator,uint64 epoch,uint64 pauseNonce,uint64 deadline)")
        );
        assertEq(
            walletPoc.TYPEHASH_ERC1271(),
            sha256("ERC1271(bytes32 domainSeparator,uint64 epoch,bytes32 hash)")
        );

        assertEq(walletPoc.TYPEHASH_DOMAIN(), walletOpt.TYPEHASH_DOMAIN());
        assertEq(walletPoc.TYPEHASH_CALL(), walletOpt.TYPEHASH_CALL());
        assertEq(walletPoc.TYPEHASH_ACTION(), walletOpt.TYPEHASH_ACTION());
        assertEq(walletPoc.TYPEHASH_PROPOSAL_ID(), walletOpt.TYPEHASH_PROPOSAL_ID());
        assertEq(walletPoc.TYPEHASH_PROPOSAL(), walletOpt.TYPEHASH_PROPOSAL());
        assertEq(walletPoc.TYPEHASH_DIRECT(), walletOpt.TYPEHASH_DIRECT());
        assertEq(walletPoc.TYPEHASH_CANCEL(), walletOpt.TYPEHASH_CANCEL());
        assertEq(walletPoc.TYPEHASH_PAUSE(), walletOpt.TYPEHASH_PAUSE());
        assertEq(walletPoc.TYPEHASH_ERC1271(), walletOpt.TYPEHASH_ERC1271());
    }

    function test_PythonCLIDigestsMatchSolidityPOCAndOptimized() public view {
        string memory json = _loadJson();
        IPQMultisigWallet.Action memory callAct = _actionCall();
        IPQMultisigWallet.Action memory batchAct = _actionBatch();

        bytes32 callHash = walletPoc.hashAction(callAct);
        bytes32 batchHash = walletPoc.hashAction(batchAct);
        assertEq(callHash, json.readBytes32(".poc.actionCallHash"));
        assertEq(walletOpt.hashAction(callAct), json.readBytes32(".opt.actionCallHash"));
        assertEq(batchHash, json.readBytes32(".poc.actionBatchHash"));
        assertEq(walletOpt.hashAction(batchAct), json.readBytes32(".opt.actionBatchHash"));

        bytes32 pidPoc = walletPoc.computeProposalId(1, callHash, DEADLINE, proposalSalt);
        bytes32 pidOpt = walletOpt.computeProposalId(1, callHash, DEADLINE, proposalSalt);
        assertEq(pidPoc, json.readBytes32(".poc.proposalId0"));
        assertEq(pidOpt, json.readBytes32(".opt.proposalId0"));

        assertEq(walletPoc.proposalDigest(1, pidPoc, callHash, DEADLINE), json.readBytes32(".poc.digestProp0"));
        assertEq(walletOpt.proposalDigest(1, pidOpt, callHash, DEADLINE), json.readBytes32(".opt.digestProp0"));
        assertEq(walletPoc.directDigest(1, 0, batchHash, DEADLINE), json.readBytes32(".poc.digestDir0"));
        assertEq(walletOpt.directDigest(1, 0, batchHash, DEADLINE), json.readBytes32(".opt.digestDir0"));
        assertEq(walletPoc.cancelDigest(1, pidPoc), json.readBytes32(".poc.digestCancel0"));
        assertEq(walletOpt.cancelDigest(1, pidOpt), json.readBytes32(".opt.digestCancel0"));
        assertEq(walletPoc.pauseDigest(1, 0, DEADLINE), json.readBytes32(".poc.digestPause0"));
        assertEq(walletOpt.pauseDigest(1, 0, DEADLINE), json.readBytes32(".opt.digestPause0"));

        bytes32 msgHash = json.readBytes32(".poc.erc1271MsgHash");
        assertEq(walletPoc.erc1271Digest(1, msgHash), json.readBytes32(".poc.digest1271"));
        assertEq(walletOpt.erc1271Digest(1, msgHash), json.readBytes32(".opt.digest1271"));
    }

    // =========================================================================
    // 2. End-to-End Real FIPS 205 SLH-DSA Flows + Head-to-Head Gas Benchmarks
    // =========================================================================

    function test_RealSLHDSA_StagedProposeApproveExecute_POC_vs_Optimized() public {
        string memory json = _loadJson();
        _runStagedFlow(walletPoc, json, ".poc", "POC");
        _runStagedFlow(walletOpt, json, ".opt", "Optimized");
    }

    function _runStagedFlow(IPQMultisigWallet w, string memory json, string memory ns, string memory label) internal {
        IPQMultisigWallet.Action memory act = _actionCall();
        IPQMultisigWallet.SignerProof memory p0 =
            IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: json.readBytes(string.concat(ns, ".sigProp0S0"))});
        IPQMultisigWallet.SignerProof memory p0Alt =
            IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: json.readBytes(string.concat(ns, ".sigProp0S0Alt"))});
        IPQMultisigWallet.SignerProof memory p1 =
            IPQMultisigWallet.SignerProof({pubKey: pks[1], signature: json.readBytes(string.concat(ns, ".sigProp0S1"))});

        vm.prank(address(0x9999));
        uint256 g0 = gasleft();
        bytes32 pid = w.propose(proposalSalt, act, DEADLINE, p0);
        uint256 gasPropose = g0 - gasleft();
        assertEq(pid, json.readBytes32(string.concat(ns, ".proposalId0")));
        assertTrue(w.hasApproved(pid, pks[0]));

        // Duplicate signer with a DIFFERENT valid re-randomized SLH-DSA signature MUST fail!
        vm.expectRevert(IPQMultisigWallet.AlreadyApproved.selector);
        w.approve(pid, p0Alt);

        // Cannot execute with only 1-of-2 approvals
        vm.expectRevert(IPQMultisigWallet.InsufficientApprovals.selector);
        w.executeProposal(pid, act);

        // Signer 1 approves via another random relayer
        vm.prank(address(0x8888));
        uint256 g1 = gasleft();
        w.approve(pid, p1);
        uint256 gasApprove = g1 - gasleft();
        assertTrue(w.hasApproved(pid, pks[1]));

        // Execute with tampered action MUST fail ActionHashMismatch
        IPQMultisigWallet.Action memory wrongAct = _actionBatch();
        vm.expectRevert(IPQMultisigWallet.ActionHashMismatch.selector);
        w.executeProposal(pid, wrongAct);

        // Execute cleanly
        uint256 recvEthBefore = receiver.totalEthReceived();
        uint256 g2 = gasleft();
        w.executeProposal(pid, act);
        uint256 gasExec = g2 - gasleft();

        assertEq(receiver.lastPing(), 42);
        assertEq(receiver.totalEthReceived(), recvEthBefore + 1 ether);
        assertEq(receiver.lastCaller(), address(w));
        assertTrue(w.getProposal(pid).executed);

        // Replay of executed proposal MUST fail
        vm.expectRevert(IPQMultisigWallet.ProposalAlreadyExecuted.selector);
        w.executeProposal(pid, act);

        console2.log(string.concat(label, " propose gas:        "), gasPropose);
        console2.log(string.concat(label, " approve gas:        "), gasApprove);
        console2.log(string.concat(label, " executeProposal gas:"), gasExec);
    }

    function test_RealSLHDSA_ExecuteDirect_2of3_POC_vs_Optimized() public {
        string memory json = _loadJson();
        _runDirectFlow(walletPoc, json, ".poc", "POC");
        _runDirectFlow(walletOpt, json, ".opt", "Optimized");
    }

    function _runDirectFlow(IPQMultisigWallet w, string memory json, string memory ns, string memory label) internal {
        IPQMultisigWallet.Action memory act = _actionBatch();
        IPQMultisigWallet.SignerProof[] memory proofs = new IPQMultisigWallet.SignerProof[](2);
        proofs[0] = IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: json.readBytes(string.concat(ns, ".sigDir0S0"))});
        proofs[1] = IPQMultisigWallet.SignerProof({pubKey: pks[1], signature: json.readBytes(string.concat(ns, ".sigDir0S1"))});

        // Duplicate signer with re-randomized valid SLH-DSA sig MUST revert DuplicateSigner
        IPQMultisigWallet.SignerProof[] memory dupProofs = new IPQMultisigWallet.SignerProof[](2);
        dupProofs[0] = proofs[0];
        dupProofs[1] = IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: json.readBytes(string.concat(ns, ".sigDir0S0Alt"))});
        vm.expectRevert(IPQMultisigWallet.DuplicateSigner.selector);
        w.executeDirect(act, DEADLINE, dupProofs);

        // Cross-context attack (valid sig over exact digest signed with CTX_ERC1271)
        IPQMultisigWallet.SignerProof[] memory wrongCtxProofs = new IPQMultisigWallet.SignerProof[](2);
        wrongCtxProofs[0] = IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: json.readBytes(string.concat(ns, ".sigWrongCtxS0"))});
        wrongCtxProofs[1] = proofs[1];
        vm.expectRevert(IPQMultisigWallet.InvalidSignature.selector);
        w.executeDirect(act, DEADLINE, wrongCtxProofs);

        // Cross-chain hard-fork replay attack
        vm.chainId(42161);
        vm.expectRevert(IPQMultisigWallet.InvalidSignature.selector);
        w.executeDirect(act, DEADLINE, proofs);
        vm.chainId(31337);

        // Valid atomic 2-of-3 executeDirect via untrusted relayer
        uint256 balBefore = TARGET_RECIPIENT.balance;
        vm.prank(address(0x7777));
        uint256 g0 = gasleft();
        w.executeDirect(act, DEADLINE, proofs);
        uint256 gasDirect = g0 - gasleft();

        assertEq(TARGET_RECIPIENT.balance, balBefore + 0.5 ether);
        assertEq(receiver.lastPing(), 77);
        assertEq(w.directNonce(), 1);

        // Replay after nonce bump MUST fail InvalidSignature
        vm.expectRevert(IPQMultisigWallet.InvalidSignature.selector);
        w.executeDirect(act, DEADLINE, proofs);

        console2.log(string.concat(label, " executeDirect (2-of-3 batch) gas:"), gasDirect);
    }

    function test_RealSLHDSA_CrossWalletReplayRejected() public {
        string memory json = _loadJson();
        IPQMultisigWallet.Action memory act = _actionBatch();
        IPQMultisigWallet.SignerProof[] memory pocProofs = new IPQMultisigWallet.SignerProof[](2);
        pocProofs[0] = IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: json.readBytes(".poc.sigDir0S0")});
        pocProofs[1] = IPQMultisigWallet.SignerProof({pubKey: pks[1], signature: json.readBytes(".poc.sigDir0S1")});

        vm.expectRevert(IPQMultisigWallet.InvalidSignature.selector);
        walletOpt.executeDirect(act, DEADLINE, pocProofs);
    }

    function test_RealSLHDSA_StagedAndAtomicCancelProposal_POC_vs_Optimized() public {
        string memory json = _loadJson();
        _runStagedCancelFlow(walletPoc, json, ".poc");
        _runStagedCancelFlow(walletOpt, json, ".opt");
    }

    function _runStagedCancelFlow(IPQMultisigWallet w, string memory json, string memory ns) internal {
        IPQMultisigWallet.Action memory act = _actionCall();
        IPQMultisigWallet.SignerProof memory p0 =
            IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: json.readBytes(string.concat(ns, ".sigProp0S0"))});
        bytes32 pid = w.propose(proposalSalt, act, DEADLINE, p0);

        IPQMultisigWallet.SignerProof memory c0 =
            IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: json.readBytes(string.concat(ns, ".sigCancel0S0"))});
        IPQMultisigWallet.SignerProof memory c2 =
            IPQMultisigWallet.SignerProof({pubKey: pks[2], signature: json.readBytes(string.concat(ns, ".sigCancel0S2"))});

        // Staged cancel approval #1 (1-of-2: does not cancel yet, prevents duplicate cancel by same signer)
        w.approveCancel(pid, c0);
        assertTrue(w.hasApprovedCancel(pid, pks[0]));
        assertFalse(w.getProposal(pid).canceled);
        assertEq(w.getProposal(pid).cancelCount, 1);

        vm.expectRevert(IPQMultisigWallet.AlreadyApprovedCancel.selector);
        w.approveCancel(pid, c0);

        // Staged cancel approval #2 reaches threshold -> cancels automatically!
        w.approveCancel(pid, c2);
        assertTrue(w.getProposal(pid).canceled);
        assertEq(w.getProposal(pid).cancelCount, 2);

        IPQMultisigWallet.SignerProof memory p1 =
            IPQMultisigWallet.SignerProof({pubKey: pks[1], signature: json.readBytes(string.concat(ns, ".sigProp0S1"))});
        vm.expectRevert(IPQMultisigWallet.ProposalAlreadyCanceled.selector);
        w.approve(pid, p1);
        vm.expectRevert(IPQMultisigWallet.ProposalAlreadyCanceled.selector);
        w.executeProposal(pid, act);
    }

    function test_RealSLHDSA_EmergencyPause_BlocksCallsAnd1271_AllowsGovernanceRecovery() public {
        string memory json = _loadJson();
        _runPauseRecoveryFlow(walletPoc, json, ".poc", "POC");
        _runPauseRecoveryFlow(walletOpt, json, ".opt", "Optimized");
    }

    function _runPauseRecoveryFlow(IPQMultisigWallet w, string memory json, string memory ns, string memory label)
        internal
    {
        bytes32 msgHash = json.readBytes32(string.concat(ns, ".erc1271MsgHash"));
        bytes memory packedValid = json.readBytes(string.concat(ns, ".packed1271Valid"));
        bytes memory packedDup = json.readBytes(string.concat(ns, ".packed1271Dup"));

        uint256 g0 = gasleft();
        assertEq(w.isValidSignature(msgHash, packedValid), bytes4(0x1626ba7e));
        uint256 gas1271 = g0 - gasleft();
        console2.log(string.concat(label, " isValidSignature (2-of-3) gas:    "), gas1271);

        assertEq(w.isValidSignature(msgHash, packedDup), bytes4(0xffffffff));
        assertEq(w.isValidSignature(msgHash, hex"deadbeef"), bytes4(0xffffffff));

        IPQMultisigWallet.Action memory callAct = _actionCall();
        IPQMultisigWallet.SignerProof memory p0 =
            IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: json.readBytes(string.concat(ns, ".sigProp0S0"))});
        IPQMultisigWallet.SignerProof memory p1 =
            IPQMultisigWallet.SignerProof({pubKey: pks[1], signature: json.readBytes(string.concat(ns, ".sigProp0S1"))});
        bytes32 pid = w.propose(proposalSalt, callAct, DEADLINE, p0);
        w.approve(pid, p1);

        IPQMultisigWallet.SignerProof[] memory pauseProofs = new IPQMultisigWallet.SignerProof[](1);
        pauseProofs[0] = IPQMultisigWallet.SignerProof({pubKey: pks[2], signature: json.readBytes(string.concat(ns, ".sigPause0S2"))});
        w.emergencyPause(DEADLINE, pauseProofs);
        assertTrue(w.paused());
        assertEq(w.pauseNonce(), 1);

        vm.expectRevert(IPQMultisigWallet.WalletPaused.selector);
        w.executeProposal(pid, callAct);
        assertEq(w.isValidSignature(msgHash, packedValid), bytes4(0xffffffff));

        // Remove compromised signer 2 while paused -> bumps epoch 1 -> 2
        IPQMultisigWallet.Action memory remAct = _actionRemoveSigner(pks[2]);
        IPQMultisigWallet.SignerProof[] memory remProofs = new IPQMultisigWallet.SignerProof[](2);
        remProofs[0] = IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: json.readBytes(string.concat(ns, ".sigRemS2S0"))});
        remProofs[1] = IPQMultisigWallet.SignerProof({pubKey: pks[1], signature: json.readBytes(string.concat(ns, ".sigRemS2S1"))});
        w.executeDirect(remAct, DEADLINE, remProofs);

        assertFalse(w.isSigner(pks[2]));
        assertEq(w.signerCount(), 2);
        assertEq(w.signerEpoch(), 2);

        // Unpause in epoch 2 with remaining honest quorum [0, 1]
        IPQMultisigWallet.Action memory unpauseAct = _actionSetPaused(0);
        IPQMultisigWallet.SignerProof[] memory unpProofs = new IPQMultisigWallet.SignerProof[](2);
        unpProofs[0] = IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: json.readBytes(string.concat(ns, ".sigEp2UnpauseS0"))});
        unpProofs[1] = IPQMultisigWallet.SignerProof({pubKey: pks[1], signature: json.readBytes(string.concat(ns, ".sigEp2UnpauseS1"))});
        w.executeDirect(unpauseAct, DEADLINE, unpProofs);
        assertFalse(w.paused());

        // Stale epoch-1 proposal is permanently invalidated
        vm.expectRevert(IPQMultisigWallet.StaleEpoch.selector);
        w.executeProposal(pid, callAct);
    }

    function test_RealSLHDSA_TimelockEnforcementAndNoDirectBypass() public {
        string memory json = _loadJson();
        _runTimelockFlow(walletPoc, json, ".poc");
        _runTimelockFlow(walletOpt, json, ".opt");
    }

    function _runTimelockFlow(IPQMultisigWallet w, string memory json, string memory ns) internal {
        IPQMultisigWallet.Action memory delayAct = _actionSetDelay(3600);
        IPQMultisigWallet.SignerProof[] memory dProofs = new IPQMultisigWallet.SignerProof[](2);
        dProofs[0] = IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: json.readBytes(string.concat(ns, ".sigDelayS0"))});
        dProofs[1] = IPQMultisigWallet.SignerProof({pubKey: pks[1], signature: json.readBytes(string.concat(ns, ".sigDelayS1"))});
        w.executeDirect(delayAct, DEADLINE, dProofs);
        assertEq(w.executionDelay(), 3600);

        IPQMultisigWallet.Action memory batchAct = _actionBatch();
        IPQMultisigWallet.SignerProof[] memory dummyProofs = new IPQMultisigWallet.SignerProof[](2);
        vm.expectRevert(IPQMultisigWallet.TimelockActive.selector);
        w.executeDirect(batchAct, DEADLINE, dummyProofs);

        IPQMultisigWallet.Action memory callAct = _actionCall();
        IPQMultisigWallet.SignerProof memory p0 =
            IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: json.readBytes(string.concat(ns, ".sigProp0S0"))});
        IPQMultisigWallet.SignerProof memory p1 =
            IPQMultisigWallet.SignerProof({pubKey: pks[1], signature: json.readBytes(string.concat(ns, ".sigProp0S1"))});

        bytes32 pid = w.propose(proposalSalt, callAct, DEADLINE, p0);
        assertFalse(w.getProposal(pid).quorumReached);

        w.approve(pid, p1);
        uint64 expectedReady = uint64(block.timestamp) + 3600;
        assertTrue(w.getProposal(pid).quorumReached);
        assertEq(w.getProposal(pid).readyAt, expectedReady);

        vm.warp(expectedReady - 1);
        vm.expectRevert(IPQMultisigWallet.TimelockNotElapsed.selector);
        w.executeProposal(pid, callAct);

        vm.warp(expectedReady);
        w.executeProposal(pid, callAct);
        assertTrue(w.getProposal(pid).executed);
    }

    // =========================================================================
    // 3. Red-Team Regression Tests (F-01 Front-Run Immunity, F-02 Pre-CALL Gas,
    //    F-03 Staged Cancel, F-06 Factory Validation, F-07 Genesis Timestamp)
    // =========================================================================

    function test_RedTeamRegressions_FrontRunImmunity_MinGas_GenesisTimestamp_Factory() public {
        MockFastVerifier fast = new MockFastVerifier();
        bytes32[] memory signers = new bytes32[](3);
        signers[0] = pks[0];
        signers[1] = pks[1];
        signers[2] = pks[2];

        PQMultisigWalletPOC wPoc = new PQMultisigWalletPOC(fast, signers, 2, 1, 3600);
        PQMultisigWalletOptimized wOpt = new PQMultisigWalletOptimized(fast, signers, 2, 1, 3600);

        _runRedTeamRegressions(wPoc, fast);
        _runRedTeamRegressions(wOpt, fast);

        // F-06: Factory predictAddress rejects undeployable configs
        PQMultisigFactory factory = new PQMultisigFactory();
        vm.expectRevert(IPQMultisigWallet.InvalidThreshold.selector);
        factory.predictAddress(optVerifier, signers, 4, 1, 0, bytes32(0));
        vm.expectRevert(IPQMultisigWallet.InvalidVerifier.selector);
        factory.predictAddress(ISLHDSAVerifier(address(0)), signers, 2, 1, 0, bytes32(0));
        vm.expectRevert(IPQMultisigWallet.InvalidExecutionDelay.selector);
        factory.predictAddress(optVerifier, signers, 2, 1, 31 days, bytes32(0));
    }

    function _runRedTeamRegressions(IPQMultisigWallet w, MockFastVerifier fast) internal {
        vm.deal(address(w), 5 ether);
        uint64 dl = uint64(block.timestamp + 2 days);

        // --- Regression F-01: Compromised signer 2 spams proposals + even front-runs same salt ---
        IPQMultisigWallet.Action memory remS2 = _actionRemoveSigner(pks[2]);
        bytes32 honestSalt = sha256("honest-eviction-salt");
        bytes32 honestHash = w.hashAction(remS2);
        bytes32 honestPid = w.computeProposalId(w.signerEpoch(), honestHash, dl, honestSalt);
        bytes32 honestDig = w.proposalDigest(w.signerEpoch(), honestPid, honestHash, dl);

        // Honest signers pre-sign off-chain BEFORE compromised signer spams
        IPQMultisigWallet.SignerProof memory p0 =
            IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: fast.makeMockSig(pks[0], honestDig, "PQMultisig:v1:Proposal")});
        IPQMultisigWallet.SignerProof memory p1 =
            IPQMultisigWallet.SignerProof({pubKey: pks[1], signature: fast.makeMockSig(pks[1], honestDig, "PQMultisig:v1:Proposal")});

        // Compromised signer 2 spams 3 dummy proposals with different salts -> ZERO impact on honestPid!
        IPQMultisigWallet.Action memory spamAct = _actionSetDelay(7200);
        bytes32 spamHash = w.hashAction(spamAct);
        for (uint256 i = 0; i < 3; ++i) {
            bytes32 sSalt = sha256(abi.encode("spam", i));
            bytes32 sPid = w.computeProposalId(w.signerEpoch(), spamHash, dl, sSalt);
            bytes32 sDig = w.proposalDigest(w.signerEpoch(), sPid, spamHash, dl);
            w.propose(
                sSalt,
                spamAct,
                dl,
                IPQMultisigWallet.SignerProof({pubKey: pks[2], signature: fast.makeMockSig(pks[2], sDig, "PQMultisig:v1:Proposal")})
            );
        }

        // Even if compromised signer 2 mempool-front-runs the EXACT honestSalt, honest `propose` is idempotent!
        IPQMultisigWallet.SignerProof memory p2FrontRun =
            IPQMultisigWallet.SignerProof({pubKey: pks[2], signature: fast.makeMockSig(pks[2], honestDig, "PQMultisig:v1:Proposal")});
        w.propose(honestSalt, remS2, dl, p2FrontRun);

        // Honest signer 0's pre-signed `propose(honestSalt, ...)` still succeeds seamlessly and reaches quorum!
        bytes32 returnedPid = w.propose(honestSalt, remS2, dl, p0);
        assertEq(returnedPid, honestPid);
        assertTrue(w.getProposal(honestPid).quorumReached);
        // Honest signer 1 can also approve cleanly
        w.approve(honestPid, p1);
        assertEq(w.getProposal(honestPid).approvalCount, 3);

        vm.warp(w.getProposal(honestPid).readyAt);
        w.executeProposal(honestPid, remS2);
        assertFalse(w.isSigner(pks[2]));

        // --- Regression F-02: Cold target + ETH + 8KB calldata pre-CALL gas guard & type(uint256).max no panic ---
        // Deploy fresh zero-delay wallet for direct minPreCallGas tests
        bytes32[] memory s2 = new bytes32[](2);
        s2[0] = pks[0];
        s2[1] = pks[1];
        IPQMultisigWallet zeroW = address(w).code.length == address(walletPoc).code.length
            ? IPQMultisigWallet(new PQMultisigWalletPOC(fast, s2, 2, 1, 0))
            : IPQMultisigWallet(new PQMultisigWalletOptimized(fast, s2, 2, 1, 0));
        vm.deal(address(zeroW), 5 ether);

        MockTarget coldTarget = new MockTarget();
        uint64 dl2 = uint64(block.timestamp + 1 days);
        IPQMultisigWallet.CallSpec[] memory maxGasCalls = new IPQMultisigWallet.CallSpec[](1);
        maxGasCalls[0] = IPQMultisigWallet.CallSpec({
            target: address(coldTarget),
            value: 0.01 ether,
            minPreCallGas: type(uint256).max,
            data: abi.encodeCall(MockTarget.ping, (1))
        });
        IPQMultisigWallet.Action memory maxGasAct = IPQMultisigWallet.Action({
            kind: IPQMultisigWallet.ProposalKind.CALL,
            calls: maxGasCalls,
            signerA: 0,
            signerB: 0,
            param: 0
        });
        IPQMultisigWallet.SignerProof[] memory maxGasProofs = _signDirectMock(zeroW, fast, maxGasAct, dl2);
        // MUST revert InsufficientGasForCall (NOT Panic(0x11)!)
        vm.expectRevert(IPQMultisigWallet.InsufficientGasForCall.selector);
        zeroW.executeDirect(maxGasAct, dl2, maxGasProofs);

        // Cold target + ETH + 8KB payload succeeds cleanly when pre-CALL gas floor is satisfied
        bytes memory bigPayload = abi.encodePacked(MockTarget.ping.selector, uint256(99), new bytes(8192));
        maxGasCalls[0].minPreCallGas = 100_000;
        maxGasCalls[0].data = bigPayload;
        IPQMultisigWallet.Action memory bigAct = IPQMultisigWallet.Action({
            kind: IPQMultisigWallet.ProposalKind.CALL,
            calls: maxGasCalls,
            signerA: 0,
            signerB: 0,
            param: 0
        });
        IPQMultisigWallet.SignerProof[] memory bigProofs = _signDirectMock(zeroW, fast, bigAct, dl2);
        zeroW.executeDirect(bigAct, dl2, bigProofs);
        assertEq(coldTarget.lastPing(), 99);
        assertEq(coldTarget.totalEthReceived(), 0.01 ether);

        // --- Regression F-07: Genesis block.timestamp == 0 with threshold=1, delay=0 must NOT brick ---
        uint256 savedTime = block.timestamp;
        vm.warp(0);
        bytes32[] memory s1 = new bytes32[](1);
        s1[0] = pks[0];
        IPQMultisigWallet genW = address(w).code.length == address(walletPoc).code.length
            ? IPQMultisigWallet(new PQMultisigWalletPOC(fast, s1, 1, 1, 0))
            : IPQMultisigWallet(new PQMultisigWalletOptimized(fast, s1, 1, 1, 0));
        IPQMultisigWallet.Action memory gAct = _actionSetDelay(60);
        bytes32 gHash = genW.hashAction(gAct);
        bytes32 gSalt = sha256("genesis");
        bytes32 gPid = genW.computeProposalId(1, gHash, 100, gSalt);
        bytes32 gDig = genW.proposalDigest(1, gPid, gHash, 100);
        genW.propose(
            gSalt,
            gAct,
            100,
            IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: fast.makeMockSig(pks[0], gDig, "PQMultisig:v1:Proposal")})
        );
        assertTrue(genW.getProposal(gPid).quorumReached);
        assertEq(genW.getProposal(gPid).readyAt, 0);
        genW.executeProposal(gPid, gAct);
        assertEq(genW.executionDelay(), 60);
        vm.warp(savedTime);
    }

    // =========================================================================
    // 4. Adversarial EVM Security Tests (Reentrancy, Returnbomb, Call-to-Self,
    //    Canonical Action Validation, Anti-Lockout, Factory CREATE2)
    // =========================================================================

    function test_Adversarial_Reentrancy_Returnbomb_GasStarvation_BothWallets() public {
        MockFastVerifier fast = new MockFastVerifier();
        bytes32[] memory signers = new bytes32[](2);
        signers[0] = pks[0];
        signers[1] = pks[1];

        PQMultisigWalletPOC wPoc = new PQMultisigWalletPOC(fast, signers, 2, 1, 0);
        PQMultisigWalletOptimized wOpt = new PQMultisigWalletOptimized(fast, signers, 2, 1, 0);

        _runAdversarialSuite(wPoc, fast);
        _runAdversarialSuite(wOpt, fast);
    }

    function _runAdversarialSuite(IPQMultisigWallet w, MockFastVerifier fast) internal {
        vm.deal(address(w), 5 ether);
        MockTarget evil = new MockTarget();
        uint64 dl = uint64(block.timestamp + 1 days);

        IPQMultisigWallet.CallSpec[] memory selfCalls = new IPQMultisigWallet.CallSpec[](1);
        selfCalls[0] = IPQMultisigWallet.CallSpec({target: address(w), value: 0, minPreCallGas: 0, data: ""});
        IPQMultisigWallet.Action memory selfAct = IPQMultisigWallet.Action({
            kind: IPQMultisigWallet.ProposalKind.CALL,
            calls: selfCalls,
            signerA: 0,
            signerB: 0,
            param: 0
        });
        IPQMultisigWallet.SignerProof[] memory selfProofs = _signDirectMock(w, fast, selfAct, dl);
        vm.expectRevert(IPQMultisigWallet.CallToSelfForbidden.selector);
        w.executeDirect(selfAct, dl, selfProofs);

        selfCalls[0].target = address(0);
        IPQMultisigWallet.SignerProof[] memory zeroProofs = _signDirectMock(w, fast, selfAct, dl);
        vm.expectRevert(IPQMultisigWallet.ZeroTargetForbidden.selector);
        w.executeDirect(selfAct, dl, zeroProofs);

        IPQMultisigWallet.Action memory dirtyAct = IPQMultisigWallet.Action({
            kind: IPQMultisigWallet.ProposalKind.ADD_SIGNER,
            calls: new IPQMultisigWallet.CallSpec[](0),
            signerA: pks[3],
            signerB: 0,
            param: 1
        });
        IPQMultisigWallet.SignerProof[] memory dirtyProofs = _signDirectMock(w, fast, dirtyAct, dl);
        vm.expectRevert(IPQMultisigWallet.InvalidAction.selector);
        w.executeDirect(dirtyAct, dl, dirtyProofs);

        IPQMultisigWallet.CallSpec[] memory evilCalls = new IPQMultisigWallet.CallSpec[](1);
        evilCalls[0] = IPQMultisigWallet.CallSpec({
            target: address(evil),
            value: 0.1 ether,
            minPreCallGas: 0,
            data: abi.encodeCall(MockTarget.ping, (1))
        });
        IPQMultisigWallet.Action memory evilAct = IPQMultisigWallet.Action({
            kind: IPQMultisigWallet.ProposalKind.CALL,
            calls: evilCalls,
            signerA: 0,
            signerB: 0,
            param: 0
        });
        IPQMultisigWallet.SignerProof[] memory reenterProofs = _signDirectMock(w, fast, evilAct, dl);
        IPQMultisigWallet.SignerProof[] memory pauseP = new IPQMultisigWallet.SignerProof[](1);
        bytes32 pDig = w.pauseDigest(w.signerEpoch(), w.pauseNonce(), dl);
        pauseP[0] = IPQMultisigWallet.SignerProof({
            pubKey: pks[0],
            signature: fast.makeMockSig(pks[0], pDig, "PQMultisig:v1:EmergencyPause")
        });
        evil.setAttack(
            MockTarget.AttackMode.REENTER_EMERGENCY_PAUSE,
            address(w),
            abi.encodeCall(IPQMultisigWallet.emergencyPause, (dl, pauseP))
        );

        vm.expectRevert(
            abi.encodeWithSelector(
                IPQMultisigWallet.ExternalCallFailed.selector,
                0,
                abi.encodeWithSelector(IPQMultisigWallet.ReentrancyDetected.selector)
            )
        );
        w.executeDirect(evilAct, dl, reenterProofs);
        assertEq(w.directNonce(), 0);

        evil.setAttack(MockTarget.AttackMode.RETURNBOMB_REVERT, address(0), "");
        (bool okBomb, bytes memory bombRet) =
            address(w).call{gas: 2_000_000}(abi.encodeCall(IPQMultisigWallet.executeDirect, (evilAct, dl, reenterProofs)));
        assertFalse(okBomb);
        assertEq(bombRet.length, 1124);

        evil.setAttack(MockTarget.AttackMode.RETURNBOMB_SUCCESS, address(0), "");
        w.executeDirect{gas: 2_000_000}(evilAct, dl, reenterProofs);
        assertEq(w.directNonce(), 1);

        evil.setAttack(MockTarget.AttackMode.NONE, address(0), "");
        evilCalls[0].minPreCallGas = 500_000;
        IPQMultisigWallet.Action memory highGasAct = IPQMultisigWallet.Action({
            kind: IPQMultisigWallet.ProposalKind.CALL,
            calls: evilCalls,
            signerA: 0,
            signerB: 0,
            param: 0
        });
        IPQMultisigWallet.SignerProof[] memory highGasProofs = _signDirectMock(w, fast, highGasAct, dl);
        vm.expectRevert(IPQMultisigWallet.InsufficientGasForCall.selector);
        w.executeDirect{gas: 300_000}(highGasAct, dl, highGasProofs);
        assertEq(w.directNonce(), 1);

        IPQMultisigWallet.Action memory remLock = _actionRemoveSigner(pks[1]);
        IPQMultisigWallet.SignerProof[] memory remLockP = _signDirectMock(w, fast, remLock, dl);
        vm.expectRevert(IPQMultisigWallet.InvalidThreshold.selector);
        w.executeDirect(remLock, dl, remLockP);

        assertEq(
            PQMultisigWalletPOC(payable(address(w))).onERC721Received(address(0), address(0), 1, ""),
            bytes4(0x150b7a02)
        );
        assertEq(
            PQMultisigWalletPOC(payable(address(w))).onERC1155Received(address(0), address(0), 1, 1, ""),
            bytes4(0xf23a6e61)
        );
        assertTrue(PQMultisigWalletPOC(payable(address(w))).supportsInterface(0x1626ba7e));
        (bool unknownOk,) = address(w).call(hex"12345678");
        assertFalse(unknownOk, "Unknown selector must revert cleanly");
    }

    function test_Factory_DeterministicCREATE2Deployment() public {
        PQMultisigFactory factory = new PQMultisigFactory();
        bytes32[] memory initSigners = new bytes32[](3);
        initSigners[0] = pks[0];
        initSigners[1] = pks[1];
        initSigners[2] = pks[2];

        bytes32 userSalt = sha256("TreasuryVault-v1");
        address predicted = factory.predictAddress(optVerifier, initSigners, 2, 1, 0, userSalt);
        address deployed = factory.deployWallet(optVerifier, initSigners, 2, 1, 0, userSalt);
        assertEq(deployed, predicted, "CREATE2 address prediction mismatch");

        IPQMultisigWallet w = IPQMultisigWallet(deployed);
        assertEq(address(w.VERIFIER()), address(optVerifier));
        assertEq(w.threshold(), 2);
        assertEq(w.pauseThreshold(), 1);
        assertEq(w.signerCount(), 3);
        assertEq(w.signerEpoch(), 1);
    }

    // =========================================================================
    // Action Builders
    // =========================================================================

    function _actionCall() internal pure returns (IPQMultisigWallet.Action memory) {
        IPQMultisigWallet.CallSpec[] memory calls = new IPQMultisigWallet.CallSpec[](1);
        calls[0] = IPQMultisigWallet.CallSpec({
            target: TARGET_RECEIVER,
            value: 1 ether,
            minPreCallGas: 50_000,
            data: abi.encodeCall(MockTarget.ping, (42))
        });
        return IPQMultisigWallet.Action({
            kind: IPQMultisigWallet.ProposalKind.CALL,
            calls: calls,
            signerA: 0,
            signerB: 0,
            param: 0
        });
    }

    function _actionBatch() internal pure returns (IPQMultisigWallet.Action memory) {
        IPQMultisigWallet.CallSpec[] memory calls = new IPQMultisigWallet.CallSpec[](2);
        calls[0] = IPQMultisigWallet.CallSpec({target: TARGET_RECIPIENT, value: 0.5 ether, minPreCallGas: 0, data: ""});
        calls[1] = IPQMultisigWallet.CallSpec({
            target: TARGET_RECEIVER,
            value: 0,
            minPreCallGas: 50_000,
            data: abi.encodeCall(MockTarget.ping, (77))
        });
        return IPQMultisigWallet.Action({
            kind: IPQMultisigWallet.ProposalKind.BATCH_CALL,
            calls: calls,
            signerA: 0,
            signerB: 0,
            param: 0
        });
    }

    function _actionRemoveSigner(bytes32 pk) internal pure returns (IPQMultisigWallet.Action memory) {
        return IPQMultisigWallet.Action({
            kind: IPQMultisigWallet.ProposalKind.REMOVE_SIGNER,
            calls: new IPQMultisigWallet.CallSpec[](0),
            signerA: pk,
            signerB: 0,
            param: 0
        });
    }

    function _actionSetDelay(uint64 delay) internal pure returns (IPQMultisigWallet.Action memory) {
        return IPQMultisigWallet.Action({
            kind: IPQMultisigWallet.ProposalKind.SET_EXECUTION_DELAY,
            calls: new IPQMultisigWallet.CallSpec[](0),
            signerA: 0,
            signerB: 0,
            param: delay
        });
    }

    function _actionSetPaused(uint64 p) internal pure returns (IPQMultisigWallet.Action memory) {
        return IPQMultisigWallet.Action({
            kind: IPQMultisigWallet.ProposalKind.SET_PAUSED,
            calls: new IPQMultisigWallet.CallSpec[](0),
            signerA: 0,
            signerB: 0,
            param: p
        });
    }

    function _signDirectMock(IPQMultisigWallet w, MockFastVerifier fast, IPQMultisigWallet.Action memory act, uint64 dl)
        internal
        view
        returns (IPQMultisigWallet.SignerProof[] memory proofs)
    {
        bytes32 digest = w.directDigest(w.signerEpoch(), w.directNonce(), w.hashAction(act), dl);
        proofs = new IPQMultisigWallet.SignerProof[](2);
        proofs[0] = IPQMultisigWallet.SignerProof({
            pubKey: pks[0],
            signature: fast.makeMockSig(pks[0], digest, "PQMultisig:v1:Direct")
        });
        proofs[1] = IPQMultisigWallet.SignerProof({
            pubKey: pks[1],
            signature: fast.makeMockSig(pks[1], digest, "PQMultisig:v1:Direct")
        });
    }
}
