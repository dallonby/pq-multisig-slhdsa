// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {ISLHDSAVerifier} from "../src/interfaces/ISLHDSAVerifier.sol";
import {IPQMultisigWallet} from "../src/interfaces/IPQMultisigWallet.sol";
import {SLHDSASha2_128sReference} from "../src/poc/SLHDSASha2_128sReference.sol";
import {PQMultisigWalletPOC} from "../src/poc/PQMultisigWalletPOC.sol";
import {SLHDSASha2_128sOptimized} from "../src/optimized/SLHDSASha2_128sOptimized.sol";
import {PQMultisigWalletOptimized} from "../src/optimized/PQMultisigWalletOptimized.sol";
import {PQMultisigFactory} from "../src/PQMultisigFactory.sol";

/// @notice Helper target contract for external calls, reentrancy attacks, and returnbomb tests.
contract MockTarget {
    uint256 public lastPing;
    uint256 public totalEthReceived;
    address public lastCaller;

    enum AttackMode {
        NONE,
        REENTER_PROPOSE,
        REENTER_EXECUTE_PROPOSAL,
        REENTER_EMERGENCY_PAUSE,
        RETURNBOMB_REVERT,
        RETURNBOMB_SUCCESS,
        REVERT_SIMPLE
    }

    AttackMode public mode;
    address public targetWallet;
    uint64 public attackProposalId;
    bytes public attackCalldata;

    function setAttack(AttackMode m, address w, uint64 pid, bytes calldata cd) external {
        mode = m;
        targetWallet = w;
        attackProposalId = pid;
        attackCalldata = cd;
    }

    function ping(uint256 val) external payable returns (uint256) {
        lastPing = val;
        totalEthReceived += msg.value;
        lastCaller = msg.sender;

        if (mode == AttackMode.REENTER_PROPOSE || mode == AttackMode.REENTER_EXECUTE_PROPOSAL || mode == AttackMode.REENTER_EMERGENCY_PAUSE) {
            (bool ok, bytes memory ret) = targetWallet.call(attackCalldata);
            if (!ok) {
                assembly {
                    revert(add(ret, 32), mload(ret))
                }
            }
        } else if (mode == AttackMode.RETURNBOMB_REVERT) {
            // Return 100 KB of revert data to test returnbomb capping
            assembly {
                let ptr := mload(0x40)
                mstore(ptr, 0xdeadbeef)
                revert(ptr, 102400)
            }
        } else if (mode == AttackMode.RETURNBOMB_SUCCESS) {
            // Return 100 KB on success to verify wallet discards unbounded success data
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

/// @notice Fast deterministic verifier ONLY for structural adversarial tests that do not test SLH-DSA math
///         (e.g., returnbomb, reentrancy, 64-signer boundaries). Real FIPS 205 signatures are tested separately.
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
/// @notice End-to-end cryptographic & adversarial security test suite for BOTH
///         `PQMultisigWalletPOC` (Reference) and `PQMultisigWalletOptimized` (Assembly).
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

    string internal fixtureJson;
    bytes32[5] internal pks;

    function setUp() public {
        vm.chainId(31337);
        vm.warp(1_700_000_000);

        fixtureJson = vm.readFile("test/vectors/multisig_fixtures.json");
        for (uint256 i = 0; i < 5; ++i) {
            pks[i] = fixtureJson.readBytes32(string.concat(".pubKeys[", vm.toString(i), "]"));
        }

        refVerifier = new SLHDSASha2_128sReference();
        optVerifier = new SLHDSASha2_128sOptimized();

        // Deploy MockTarget at TARGET_RECEIVER
        deployCodeTo("test/PQMultisigSecurity.t.sol:MockTarget", TARGET_RECEIVER);
        receiver = MockTarget(payable(TARGET_RECEIVER));

        // Initial 2-of-3 signer set [pks[0], pks[1], pks[2]], pauseThreshold = 1, executionDelay = 0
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

    // =========================================================================
    // 1. Cryptographic Typehash & Python CLI Digest Parity Verification
    // =========================================================================

    function test_TypehashesMatchRuntimeSha256() public view {
        assertEq(walletPoc.TYPEHASH_DOMAIN(), sha256("PQMultisigDomain(uint256 chainId,address wallet)"));
        assertEq(walletPoc.TYPEHASH_CALL(), sha256("CallSpec(address target,uint256 value,uint256 minGas,bytes32 dataHash)"));
        assertEq(
            walletPoc.TYPEHASH_ACTION(),
            sha256("Action(uint8 kind,uint256 callsLength,bytes32 callsHash,bytes32 signerA,bytes32 signerB,uint64 param)")
        );
        assertEq(
            walletPoc.TYPEHASH_PROPOSAL(),
            sha256("Proposal(bytes32 domainSeparator,uint64 epoch,uint64 proposalId,bytes32 actionHash,uint64 deadline)")
        );
        assertEq(
            walletPoc.TYPEHASH_DIRECT(),
            sha256("Direct(bytes32 domainSeparator,uint64 epoch,uint64 directNonce,bytes32 actionHash,uint64 deadline)")
        );
        assertEq(
            walletPoc.TYPEHASH_CANCEL(),
            sha256("Cancel(bytes32 domainSeparator,uint64 epoch,uint64 proposalId,uint64 deadline)")
        );
        assertEq(
            walletPoc.TYPEHASH_PAUSE(),
            sha256("EmergencyPause(bytes32 domainSeparator,uint64 epoch,uint64 pauseNonce,uint64 deadline)")
        );
        assertEq(
            walletPoc.TYPEHASH_ERC1271(),
            sha256("ERC1271(bytes32 domainSeparator,uint64 epoch,bytes32 hash)")
        );

        // Verify POC and Optimized constants are identical
        assertEq(walletPoc.TYPEHASH_DOMAIN(), walletOpt.TYPEHASH_DOMAIN());
        assertEq(walletPoc.TYPEHASH_CALL(), walletOpt.TYPEHASH_CALL());
        assertEq(walletPoc.TYPEHASH_ACTION(), walletOpt.TYPEHASH_ACTION());
        assertEq(walletPoc.TYPEHASH_PROPOSAL(), walletOpt.TYPEHASH_PROPOSAL());
        assertEq(walletPoc.TYPEHASH_DIRECT(), walletOpt.TYPEHASH_DIRECT());
        assertEq(walletPoc.TYPEHASH_CANCEL(), walletOpt.TYPEHASH_CANCEL());
        assertEq(walletPoc.TYPEHASH_PAUSE(), walletOpt.TYPEHASH_PAUSE());
        assertEq(walletPoc.TYPEHASH_ERC1271(), walletOpt.TYPEHASH_ERC1271());
    }

    function test_PythonCLIDigestsMatchSolidityPOCAndOptimized() public view {
        IPQMultisigWallet.Action memory callAct = _actionCall();
        IPQMultisigWallet.Action memory batchAct = _actionBatch();

        assertEq(walletPoc.hashAction(callAct), fixtureJson.readBytes32(".poc.actionCallHash"));
        assertEq(walletOpt.hashAction(callAct), fixtureJson.readBytes32(".opt.actionCallHash"));
        assertEq(walletPoc.hashAction(batchAct), fixtureJson.readBytes32(".poc.actionBatchHash"));
        assertEq(walletOpt.hashAction(batchAct), fixtureJson.readBytes32(".opt.actionBatchHash"));

        assertEq(
            walletPoc.proposalDigest(1, 0, walletPoc.hashAction(callAct), DEADLINE),
            fixtureJson.readBytes32(".poc.digestProp0")
        );
        assertEq(
            walletOpt.proposalDigest(1, 0, walletOpt.hashAction(callAct), DEADLINE),
            fixtureJson.readBytes32(".opt.digestProp0")
        );
        assertEq(
            walletPoc.directDigest(1, 0, walletPoc.hashAction(batchAct), DEADLINE),
            fixtureJson.readBytes32(".poc.digestDir0")
        );
        assertEq(
            walletOpt.directDigest(1, 0, walletOpt.hashAction(batchAct), DEADLINE),
            fixtureJson.readBytes32(".opt.digestDir0")
        );
        assertEq(walletPoc.cancelDigest(1, 0, DEADLINE), fixtureJson.readBytes32(".poc.digestCancel0"));
        assertEq(walletOpt.cancelDigest(1, 0, DEADLINE), fixtureJson.readBytes32(".opt.digestCancel0"));
        assertEq(walletPoc.pauseDigest(1, 0, DEADLINE), fixtureJson.readBytes32(".poc.digestPause0"));
        assertEq(walletOpt.pauseDigest(1, 0, DEADLINE), fixtureJson.readBytes32(".opt.digestPause0"));

        bytes32 msgHash = fixtureJson.readBytes32(".poc.erc1271MsgHash");
        assertEq(walletPoc.erc1271Digest(1, msgHash), fixtureJson.readBytes32(".poc.digest1271"));
        assertEq(walletOpt.erc1271Digest(1, msgHash), fixtureJson.readBytes32(".opt.digest1271"));
    }

    // =========================================================================
    // 2. End-to-End Real FIPS 205 SLH-DSA Flows + Head-to-Head Gas Benchmarks
    // =========================================================================

    function test_RealSLHDSA_StagedProposeApproveExecute_POC_vs_Optimized() public {
        _runStagedFlow(walletPoc, ".poc", "POC");
        _runStagedFlow(walletOpt, ".opt", "Optimized");
    }

    function _runStagedFlow(IPQMultisigWallet w, string memory ns, string memory label) internal {
        IPQMultisigWallet.Action memory act = _actionCall();
        IPQMultisigWallet.SignerProof memory p0 =
            IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: fixtureJson.readBytes(string.concat(ns, ".sigProp0S0"))});
        IPQMultisigWallet.SignerProof memory p0Alt =
            IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: fixtureJson.readBytes(string.concat(ns, ".sigProp0S0Alt"))});
        IPQMultisigWallet.SignerProof memory p1 =
            IPQMultisigWallet.SignerProof({pubKey: pks[1], signature: fixtureJson.readBytes(string.concat(ns, ".sigProp0S1"))});

        // Any untrusted random relayer submits `propose`
        vm.prank(address(0x9999));
        uint256 g0 = gasleft();
        uint64 pid = w.propose(0, act, DEADLINE, p0);
        uint256 gasPropose = g0 - gasleft();
        assertEq(pid, 0);
        assertTrue(w.hasApproved(0, pks[0]));

        // Duplicate signer with a DIFFERENT valid re-randomized SLH-DSA signature MUST fail!
        vm.expectRevert(IPQMultisigWallet.AlreadyApproved.selector);
        w.approve(0, p0Alt);

        // Cannot execute with only 1-of-2 approvals
        vm.expectRevert(IPQMultisigWallet.InsufficientApprovals.selector);
        w.executeProposal(0, act);

        // Signer 1 approves via another random relayer
        vm.prank(address(0x8888));
        uint256 g1 = gasleft();
        w.approve(0, p1);
        uint256 gasApprove = g1 - gasleft();
        assertTrue(w.hasApproved(0, pks[1]));

        // Execute with tampered action MUST fail ActionHashMismatch
        IPQMultisigWallet.Action memory wrongAct = _actionBatch();
        vm.expectRevert(IPQMultisigWallet.ActionHashMismatch.selector);
        w.executeProposal(0, wrongAct);

        // Execute cleanly
        uint256 recvEthBefore = receiver.totalEthReceived();
        uint256 g2 = gasleft();
        w.executeProposal(0, act);
        uint256 gasExec = g2 - gasleft();

        assertEq(receiver.lastPing(), 42);
        assertEq(receiver.totalEthReceived(), recvEthBefore + 1 ether);
        assertEq(receiver.lastCaller(), address(w));
        assertTrue(w.getProposal(0).executed);

        // Replay of executed proposal MUST fail
        vm.expectRevert(IPQMultisigWallet.ProposalAlreadyExecuted.selector);
        w.executeProposal(0, act);

        console2.log(string.concat(label, " propose gas:        "), gasPropose);
        console2.log(string.concat(label, " approve gas:        "), gasApprove);
        console2.log(string.concat(label, " executeProposal gas:"), gasExec);
    }

    function test_RealSLHDSA_ExecuteDirect_2of3_POC_vs_Optimized() public {
        _runDirectFlow(walletPoc, ".poc", "POC");
        _runDirectFlow(walletOpt, ".opt", "Optimized");
    }

    function _runDirectFlow(IPQMultisigWallet w, string memory ns, string memory label) internal {
        IPQMultisigWallet.Action memory act = _actionBatch();
        IPQMultisigWallet.SignerProof[] memory proofs = new IPQMultisigWallet.SignerProof[](2);
        proofs[0] = IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: fixtureJson.readBytes(string.concat(ns, ".sigDir0S0"))});
        proofs[1] = IPQMultisigWallet.SignerProof({pubKey: pks[1], signature: fixtureJson.readBytes(string.concat(ns, ".sigDir0S1"))});

        // Attack 1: Duplicate signer with re-randomized valid SLH-DSA sig MUST revert DuplicateSigner
        IPQMultisigWallet.SignerProof[] memory dupProofs = new IPQMultisigWallet.SignerProof[](2);
        dupProofs[0] = proofs[0];
        dupProofs[1] = IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: fixtureJson.readBytes(string.concat(ns, ".sigDir0S0Alt"))});
        vm.expectRevert(IPQMultisigWallet.DuplicateSigner.selector);
        w.executeDirect(act, DEADLINE, dupProofs);

        // Attack 2: Cross-context attack (valid signature over EXACT digest but signed with CTX_ERC1271)
        IPQMultisigWallet.SignerProof[] memory wrongCtxProofs = new IPQMultisigWallet.SignerProof[](2);
        wrongCtxProofs[0] = IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: fixtureJson.readBytes(string.concat(ns, ".sigWrongCtxS0"))});
        wrongCtxProofs[1] = proofs[1];
        vm.expectRevert(IPQMultisigWallet.InvalidSignature.selector);
        w.executeDirect(act, DEADLINE, wrongCtxProofs);

        // Attack 3: Cross-chain hard-fork replay attack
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

        // Attack 4: Exact replay after nonce bump MUST fail InvalidSignature
        vm.expectRevert(IPQMultisigWallet.InvalidSignature.selector);
        w.executeDirect(act, DEADLINE, proofs);

        console2.log(string.concat(label, " executeDirect (2-of-3 batch) gas:"), gasDirect);
    }

    function test_RealSLHDSA_CrossWalletReplayRejected() public {
        // Take valid proofs bound to POC wallet and submit them to Optimized wallet (different address!)
        IPQMultisigWallet.Action memory act = _actionBatch();
        IPQMultisigWallet.SignerProof[] memory pocProofs = new IPQMultisigWallet.SignerProof[](2);
        pocProofs[0] = IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: fixtureJson.readBytes(".poc.sigDir0S0")});
        pocProofs[1] = IPQMultisigWallet.SignerProof({pubKey: pks[1], signature: fixtureJson.readBytes(".poc.sigDir0S1")});

        vm.expectRevert(IPQMultisigWallet.InvalidSignature.selector);
        walletOpt.executeDirect(act, DEADLINE, pocProofs);
    }

    function test_RealSLHDSA_CancelProposal_POC_vs_Optimized() public {
        _runCancelFlow(walletPoc, ".poc");
        _runCancelFlow(walletOpt, ".opt");
    }

    function _runCancelFlow(IPQMultisigWallet w, string memory ns) internal {
        IPQMultisigWallet.Action memory act = _actionCall();
        IPQMultisigWallet.SignerProof memory p0 =
            IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: fixtureJson.readBytes(string.concat(ns, ".sigProp0S0"))});
        w.propose(0, act, DEADLINE, p0);

        IPQMultisigWallet.SignerProof[] memory cProofs = new IPQMultisigWallet.SignerProof[](2);
        cProofs[0] = IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: fixtureJson.readBytes(string.concat(ns, ".sigCancel0S0"))});
        cProofs[1] = IPQMultisigWallet.SignerProof({pubKey: pks[2], signature: fixtureJson.readBytes(string.concat(ns, ".sigCancel0S2"))});

        w.cancelProposal(0, DEADLINE, cProofs);
        assertTrue(w.getProposal(0).canceled);

        // Neither approve nor execute nor second cancel can proceed
        IPQMultisigWallet.SignerProof memory p1 =
            IPQMultisigWallet.SignerProof({pubKey: pks[1], signature: fixtureJson.readBytes(string.concat(ns, ".sigProp0S1"))});
        vm.expectRevert(IPQMultisigWallet.ProposalAlreadyCanceled.selector);
        w.approve(0, p1);
        vm.expectRevert(IPQMultisigWallet.ProposalAlreadyCanceled.selector);
        w.executeProposal(0, act);
    }

    function test_RealSLHDSA_EmergencyPause_BlocksCallsAnd1271_AllowsGovernanceRecovery() public {
        _runPauseRecoveryFlow(walletPoc, ".poc", "POC");
        _runPauseRecoveryFlow(walletOpt, ".opt", "Optimized");
    }

    function _runPauseRecoveryFlow(IPQMultisigWallet w, string memory ns, string memory label) internal {
        // 1. Verify EIP-1271 works BEFORE pause (and rejects duplicate signer cleanly without reverting!)
        bytes32 msgHash = fixtureJson.readBytes32(string.concat(ns, ".erc1271MsgHash"));
        bytes memory packedValid = fixtureJson.readBytes(string.concat(ns, ".packed1271Valid"));
        bytes memory packedDup = fixtureJson.readBytes(string.concat(ns, ".packed1271Dup"));

        uint256 g0 = gasleft();
        assertEq(w.isValidSignature(msgHash, packedValid), bytes4(0x1626ba7e));
        uint256 gas1271 = g0 - gasleft();
        console2.log(string.concat(label, " isValidSignature (2-of-3) gas:    "), gas1271);

        assertEq(w.isValidSignature(msgHash, packedDup), bytes4(0xffffffff));
        assertEq(w.isValidSignature(msgHash, hex"deadbeef"), bytes4(0xffffffff));

        // 2. Stage proposal 0 BEFORE emergency pause
        IPQMultisigWallet.Action memory callAct = _actionCall();
        IPQMultisigWallet.SignerProof memory p0 =
            IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: fixtureJson.readBytes(string.concat(ns, ".sigProp0S0"))});
        IPQMultisigWallet.SignerProof memory p1 =
            IPQMultisigWallet.SignerProof({pubKey: pks[1], signature: fixtureJson.readBytes(string.concat(ns, ".sigProp0S1"))});
        w.propose(0, callAct, DEADLINE, p0);
        w.approve(0, p1);

        // 3. Single signer (pauseThreshold=1) triggers instant emergencyPause!
        IPQMultisigWallet.SignerProof[] memory pauseProofs = new IPQMultisigWallet.SignerProof[](1);
        pauseProofs[0] = IPQMultisigWallet.SignerProof({pubKey: pks[2], signature: fixtureJson.readBytes(string.concat(ns, ".sigPause0S2"))});
        w.emergencyPause(DEADLINE, pauseProofs);
        assertTrue(w.paused());
        assertEq(w.pauseNonce(), 1);

        // 4. While paused: outgoing calls AND EIP-1271 are blocked!
        vm.expectRevert(IPQMultisigWallet.WalletPaused.selector);
        w.executeProposal(0, callAct);
        assertEq(w.isValidSignature(msgHash, packedValid), bytes4(0xffffffff));

        // 5. While paused: full-quorum governance STILL works (remove compromised signer 2 -> bumps epoch to 2!)
        IPQMultisigWallet.Action memory remAct = _actionRemoveSigner(pks[2]);
        IPQMultisigWallet.SignerProof[] memory remProofs = new IPQMultisigWallet.SignerProof[](2);
        remProofs[0] = IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: fixtureJson.readBytes(string.concat(ns, ".sigRemS2S0"))});
        remProofs[1] = IPQMultisigWallet.SignerProof({pubKey: pks[1], signature: fixtureJson.readBytes(string.concat(ns, ".sigRemS2S1"))});
        w.executeDirect(remAct, DEADLINE, remProofs);

        assertFalse(w.isSigner(pks[2]));
        assertEq(w.signerCount(), 2);
        assertEq(w.signerEpoch(), 2);

        // 6. Now unpause in epoch 2 (directNonce=1) with remaining honest quorum [0, 1]!
        IPQMultisigWallet.Action memory unpauseAct = _actionSetPaused(0);
        IPQMultisigWallet.SignerProof[] memory unpProofs = new IPQMultisigWallet.SignerProof[](2);
        unpProofs[0] = IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: fixtureJson.readBytes(string.concat(ns, ".sigEp2UnpauseS0"))});
        unpProofs[1] = IPQMultisigWallet.SignerProof({pubKey: pks[1], signature: fixtureJson.readBytes(string.concat(ns, ".sigEp2UnpauseS1"))});
        w.executeDirect(unpauseAct, DEADLINE, unpProofs);
        assertFalse(w.paused());

        // 7. Stale epoch-1 proposal 0 is PERMANENTLY invalidated even after unpause!
        vm.expectRevert(IPQMultisigWallet.StaleEpoch.selector);
        w.executeProposal(0, callAct);
    }

    function test_RealSLHDSA_TimelockEnforcementAndNoDirectBypass() public {
        _runTimelockFlow(walletPoc, ".poc");
        _runTimelockFlow(walletOpt, ".opt");
    }

    function _runTimelockFlow(IPQMultisigWallet w, string memory ns) internal {
        // Set executionDelay = 3600 via executeDirect (while delay is currently 0)
        IPQMultisigWallet.Action memory delayAct = _actionSetDelay(3600);
        IPQMultisigWallet.SignerProof[] memory dProofs = new IPQMultisigWallet.SignerProof[](2);
        dProofs[0] = IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: fixtureJson.readBytes(string.concat(ns, ".sigDelayS0"))});
        dProofs[1] = IPQMultisigWallet.SignerProof({pubKey: pks[1], signature: fixtureJson.readBytes(string.concat(ns, ".sigDelayS1"))});
        w.executeDirect(delayAct, DEADLINE, dProofs);
        assertEq(w.executionDelay(), 3600);

        // Now executeDirect MUST be strictly blocked (TimelockActive)!
        IPQMultisigWallet.Action memory batchAct = _actionBatch();
        IPQMultisigWallet.SignerProof[] memory dummyProofs = new IPQMultisigWallet.SignerProof[](2);
        vm.expectRevert(IPQMultisigWallet.TimelockActive.selector);
        w.executeDirect(batchAct, DEADLINE, dummyProofs);

        // Staged proposal enforces full 3600s timelock from the timestamp quorum is met
        IPQMultisigWallet.Action memory callAct = _actionCall();
        IPQMultisigWallet.SignerProof memory p0 =
            IPQMultisigWallet.SignerProof({pubKey: pks[0], signature: fixtureJson.readBytes(string.concat(ns, ".sigProp0S0"))});
        IPQMultisigWallet.SignerProof memory p1 =
            IPQMultisigWallet.SignerProof({pubKey: pks[1], signature: fixtureJson.readBytes(string.concat(ns, ".sigProp0S1"))});

        w.propose(0, callAct, DEADLINE, p0);
        assertEq(w.getProposal(0).readyAt, 0);

        w.approve(0, p1);
        uint64 expectedReady = uint64(block.timestamp) + 3600;
        assertEq(w.getProposal(0).readyAt, expectedReady);

        // 1 second before readyAt MUST revert TimelockNotElapsed
        vm.warp(expectedReady - 1);
        vm.expectRevert(IPQMultisigWallet.TimelockNotElapsed.selector);
        w.executeProposal(0, callAct);

        // At exact readyAt -> executes cleanly!
        vm.warp(expectedReady);
        w.executeProposal(0, callAct);
        assertTrue(w.getProposal(0).executed);
    }

    // =========================================================================
    // 3. Adversarial EVM Security Tests (Reentrancy, Returnbomb, Gas Starvation,
    //    Call-to-Self, Canonical Action Validation, Anti-Lockout, Factory)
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

        // --- A. Call-to-Self and Zero-Target MUST be forbidden ---
        IPQMultisigWallet.CallSpec[] memory selfCalls = new IPQMultisigWallet.CallSpec[](1);
        selfCalls[0] = IPQMultisigWallet.CallSpec({target: address(w), value: 0, minGas: 0, data: ""});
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

        // --- B. Non-canonical Action (unused param != 0 on ADD_SIGNER) MUST fail ---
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

        // --- C. Reentrancy Attack during executeDirect MUST revert with ReentrancyDetected ---
        IPQMultisigWallet.CallSpec[] memory evilCalls = new IPQMultisigWallet.CallSpec[](1);
        evilCalls[0] = IPQMultisigWallet.CallSpec({
            target: address(evil),
            value: 0.1 ether,
            minGas: 0,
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
        // Set evil target to reenter `emergencyPause` (which is nonReentrant)
        IPQMultisigWallet.SignerProof[] memory pauseP = new IPQMultisigWallet.SignerProof[](1);
        bytes32 pDig = w.pauseDigest(w.signerEpoch(), w.pauseNonce(), dl);
        pauseP[0] = IPQMultisigWallet.SignerProof({
            pubKey: pks[0],
            signature: fast.makeMockSig(pks[0], pDig, "PQMultisig:v1:EmergencyPause")
        });
        evil.setAttack(
            MockTarget.AttackMode.REENTER_EMERGENCY_PAUSE,
            address(w),
            0,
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
        // Nonce MUST NOT have been consumed because the whole tx reverted atomically!
        assertEq(w.directNonce(), 0);

        // --- D. Returnbomb Revert (100 KB revert data capped cleanly at 1024 bytes!) ---
        evil.setAttack(MockTarget.AttackMode.RETURNBOMB_REVERT, address(0), 0, "");
        (bool okBomb, bytes memory bombRet) =
            address(w).call{gas: 2_000_000}(abi.encodeCall(IPQMultisigWallet.executeDirect, (evilAct, dl, reenterProofs)));
        assertFalse(okBomb);
        // Revert payload = 4B selector + 32B callIndex + 32B offset + 32B len + 1024B data = 1124 bytes (NOT 100 KB!)
        assertEq(bombRet.length, 1124);

        // --- E. Returnbomb Success (100 KB return data discarded with zero copy!) ---
        evil.setAttack(MockTarget.AttackMode.RETURNBOMB_SUCCESS, address(0), 0, "");
        w.executeDirect{gas: 2_000_000}(evilAct, dl, reenterProofs);
        assertEq(w.directNonce(), 1);

        // --- F. Relayer Gas-Starvation Guard (minGas = 500_000 called with 300_000 gas!) ---
        evil.setAttack(MockTarget.AttackMode.NONE, address(0), 0, "");
        evilCalls[0].minGas = 500_000;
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
        // Nonce MUST remain unconsumed!
        assertEq(w.directNonce(), 1);

        // --- G. Anti-Lockout: cannot remove signer below threshold ---
        IPQMultisigWallet.Action memory remLock = _actionRemoveSigner(pks[1]);
        IPQMultisigWallet.SignerProof[] memory remLockP = _signDirectMock(w, fast, remLock, dl);
        vm.expectRevert(IPQMultisigWallet.InvalidThreshold.selector);
        w.executeDirect(remLock, dl, remLockP);

        // --- H. ERC-721, ERC-1155, ERC-165 reception & unknown selector rejection ---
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
            minGas: 50_000,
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
        calls[0] = IPQMultisigWallet.CallSpec({target: TARGET_RECIPIENT, value: 0.5 ether, minGas: 0, data: ""});
        calls[1] = IPQMultisigWallet.CallSpec({
            target: TARGET_RECEIVER,
            value: 0,
            minGas: 50_000,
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
