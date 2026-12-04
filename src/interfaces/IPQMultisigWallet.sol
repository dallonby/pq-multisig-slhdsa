// SPDX-License-Identifier: MIT
pragma solidity ^0.8.39;

import {ISLHDSAVerifier} from "./ISLHDSAVerifier.sol";

/// @title IPQMultisigWallet
/// @notice Shared interface for both the clean Solidity POC and heavily assembly-optimized
///         zero-ECDSA SLH-DSA-SHA2-128s multisig wallets.
interface IPQMultisigWallet {
    // =========================================================================
    // Types
    // =========================================================================

    enum ProposalKind {
        CALL,                // 0: single external CALL (target != 0, target != address(this))
        BATCH_CALL,          // 1: atomic batch of external CALLs
        ADD_SIGNER,          // 2: add bytes32 SLH-DSA pubkey (bumps signerEpoch)
        REMOVE_SIGNER,       // 3: remove bytes32 SLH-DSA pubkey (bumps signerEpoch)
        REPLACE_SIGNER,      // 4: atomically replace oldPubKey -> newPubKey (bumps signerEpoch)
        SET_THRESHOLD,       // 5: update execution quorum threshold (bumps signerEpoch)
        SET_PAUSE_THRESHOLD, // 6: update emergency pause quorum threshold (bumps signerEpoch)
        SET_EXECUTION_DELAY, // 7: update timelock execution delay in seconds
        SET_PAUSED           // 8: pause (1) or unpause (0) via full quorum
    }

    /// @notice External call specification signed by multisig participants.
    /// @dev `minPreCallGas` enforces a fork-agnostic floor on remaining execution gas (`gasleft()`)
    ///      immediately BEFORE executing `CALL` — AFTER calldata copy (`calldatacopy`) and dynamic
    ///      target warming (`extcodesize(target)`, plus EIP-7702 delegation target warming).
    ///      It is a pre-`CALL` floor, NOT a callee-entry gas guarantee (the EVM subsequently deducts
    ///      active-fork `CALL` base/value/state-creation costs and applies EIP-150 forwarding).
    ///      The wallet hardcodes zero fork-specific opcode prices so immutable deployments remain
    ///      resilient across EVM gas repricings (e.g., Glamsterdam EIP-8037/8038/7904/2780) and L2s.
    ///      Signers size `minPreCallGas` at signing time for the live chain/fork. Set `0` to disable.
    struct CallSpec {
        address target;
        uint256 value;
        uint256 minPreCallGas;
        bytes data;
    }

    struct Action {
        ProposalKind kind;
        CallSpec[] calls;
        bytes32 signerA;
        bytes32 signerB;
        uint64 param;
    }

    struct SignerProof {
        bytes32 pubKey;
        bytes signature;
    }

    struct ProposalView {
        bytes32 actionHash;
        uint64 epoch;
        uint64 deadline;
        uint64 readyAt;
        uint64 approvalMask;
        uint64 cancelMask;
        uint8 approvalCount;
        uint8 cancelCount;
        bool quorumReached;
        bool executed;
        bool canceled;
    }

    // =========================================================================
    // Events
    // =========================================================================

    event EthReceived(address indexed sender, uint256 amount);
    event ProposalCreated(
        bytes32 indexed proposalId,
        uint64 indexed epoch,
        bytes32 indexed actionHash,
        uint64 deadline,
        bytes32 proposerPubKey,
        Action action
    );
    event ProposalApproved(
        bytes32 indexed proposalId,
        uint64 indexed epoch,
        bytes32 indexed signerPubKey,
        uint8 approvalCount,
        uint64 readyAt
    );
    event ProposalExecuted(bytes32 indexed proposalId, uint64 indexed epoch, bytes32 indexed actionHash);
    event ProposalCancelApproved(
        bytes32 indexed proposalId,
        uint64 indexed epoch,
        bytes32 indexed signerPubKey,
        uint8 cancelCount
    );
    event ProposalCanceled(bytes32 indexed proposalId, uint64 indexed epoch);
    event DirectExecuted(uint64 indexed directNonce, uint64 indexed epoch, bytes32 indexed actionHash, Action action);
    event SignerAdded(bytes32 indexed pubKey, uint8 slot, uint64 newEpoch);
    event SignerRemoved(bytes32 indexed pubKey, uint8 slot, uint64 newEpoch);
    event SignerReplaced(bytes32 indexed oldPubKey, bytes32 indexed newPubKey, uint8 slot, uint64 newEpoch);
    event ThresholdUpdated(uint8 oldThreshold, uint8 newThreshold, uint64 newEpoch);
    event PauseThresholdUpdated(uint8 oldPauseThreshold, uint8 newPauseThreshold, uint64 newEpoch);
    event ExecutionDelayUpdated(uint64 oldDelay, uint64 newDelay);
    event PausedStateChanged(bool paused);
    event EmergencyPaused(uint64 indexed pauseNonce, uint64 indexed epoch);

    // =========================================================================
    // Errors
    // =========================================================================

    error InvalidVerifier();
    error InvalidSignerSet();
    error InvalidThreshold();
    error InvalidPauseThreshold();
    error InvalidExecutionDelay();
    error ZeroPubKey();
    error DuplicateSigner();
    error SignerNotActive();
    error SignerAlreadyActive();
    error SignerLimitReached();
    error InvalidSignature();
    error InvalidProofCount();
    error InvalidAction();
    error CallToSelfForbidden();
    error ZeroTargetForbidden();
    error ProposalNotFound();
    error ProposalAlreadyExecuted();
    error ProposalAlreadyCanceled();
    error StaleEpoch();
    error DeadlineExpired();
    error ZeroDeadline();
    error AlreadyApproved();
    error AlreadyApprovedCancel();
    error InsufficientApprovals();
    error TimelockNotElapsed();
    error TimelockActive();
    error ActionHashMismatch();
    error WalletPaused();
    error AlreadyPaused();
    error InsufficientGasForCall();
    error ExternalCallFailed(uint256 callIndex, bytes revertData);
    error ReentrancyDetected();

    // =========================================================================
    // Core View Functions
    // =========================================================================

    function VERIFIER() external view returns (ISLHDSAVerifier);
    function VERIFIER_CODEHASH() external view returns (bytes32);
    function signerEpoch() external view returns (uint64);
    function threshold() external view returns (uint8);
    function pauseThreshold() external view returns (uint8);
    function signerCount() external view returns (uint8);
    function activeSlotMask() external view returns (uint64);
    function paused() external view returns (bool);
    function executionDelay() external view returns (uint64);
    function directNonce() external view returns (uint64);
    function pauseNonce() external view returns (uint64);

    function isSigner(bytes32 pubKey) external view returns (bool);
    function signerSlotOf(bytes32 pubKey) external view returns (bool active, uint8 slot);
    function getSigners() external view returns (bytes32[] memory);
    function getProposal(bytes32 proposalId) external view returns (ProposalView memory);
    function hasApproved(bytes32 proposalId, bytes32 pubKey) external view returns (bool);
    function hasApprovedCancel(bytes32 proposalId, bytes32 pubKey) external view returns (bool);

    // =========================================================================
    // Digest & Content-Addressed Proposal ID Helpers (SHA-256 + Domain Separation)
    // =========================================================================

    function domainSeparator() external view returns (bytes32);
    function hashAction(Action calldata action) external view returns (bytes32);
    function computeProposalId(uint64 epoch, bytes32 actionHash, uint64 deadline, bytes32 salt)
        external
        view
        returns (bytes32);
    function proposalDigest(uint64 epoch, bytes32 proposalId, bytes32 actionHash, uint64 deadline)
        external
        view
        returns (bytes32);
    function directDigest(uint64 epoch, uint64 nonce, bytes32 actionHash, uint64 deadline)
        external
        view
        returns (bytes32);
    function cancelDigest(uint64 epoch, bytes32 proposalId) external view returns (bytes32);
    function pauseDigest(uint64 epoch, uint64 nonce, uint64 deadline) external view returns (bytes32);
    function erc1271Digest(uint64 epoch, bytes32 hash) external view returns (bytes32);

    // =========================================================================
    // Staged Multisig Flow (Front-Run-Immune, Arbitrary Quorum <= 64, Timelock-Safe)
    // =========================================================================

    function propose(bytes32 salt, Action calldata action, uint64 deadline, SignerProof calldata proposerProof)
        external
        returns (bytes32 proposalId);

    function approve(bytes32 proposalId, SignerProof calldata proof) external;

    function approveBatch(bytes32 proposalId, SignerProof[] calldata proofs) external;

    function executeProposal(bytes32 proposalId, Action calldata action) external;

    function approveCancel(bytes32 proposalId, SignerProof calldata proof) external;

    function approveCancelBatch(bytes32 proposalId, SignerProof[] calldata proofs) external;

    function cancelProposal(bytes32 proposalId, SignerProof[] calldata proofs) external;

    // =========================================================================
    // Single-Transaction Atomic Flow & Emergency Circuit Breaker
    // =========================================================================

    function executeDirect(Action calldata action, uint64 deadline, SignerProof[] calldata proofs) external;

    function emergencyPause(uint64 deadline, SignerProof[] calldata proofs) external;

    // =========================================================================
    // EIP-1271 Post-Quantum Smart-Contract Signature Verification
    // =========================================================================

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4 magicValue);
}
