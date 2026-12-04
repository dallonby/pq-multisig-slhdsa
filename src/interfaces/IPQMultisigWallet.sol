// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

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

    struct CallSpec {
        address target;
        uint256 value;
        uint256 minGas;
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
        uint8 approvalCount;
        bool executed;
        bool canceled;
    }

    // =========================================================================
    // Events
    // =========================================================================

    event EthReceived(address indexed sender, uint256 amount);
    event ProposalCreated(
        uint64 indexed proposalId,
        uint64 indexed epoch,
        bytes32 indexed actionHash,
        ProposalKind kind,
        uint64 deadline,
        bytes32 proposerPubKey
    );
    event ProposalApproved(
        uint64 indexed proposalId,
        uint64 indexed epoch,
        bytes32 indexed signerPubKey,
        uint8 approvalCount,
        uint64 readyAt
    );
    event ProposalExecuted(uint64 indexed proposalId, uint64 indexed epoch, bytes32 indexed actionHash);
    event ProposalCanceled(uint64 indexed proposalId, uint64 indexed epoch);
    event DirectExecuted(uint64 indexed directNonce, uint64 indexed epoch, bytes32 indexed actionHash);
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
    error UnexpectedProposalId();
    error ProposalNotFound();
    error ProposalAlreadyExecuted();
    error ProposalAlreadyCanceled();
    error StaleEpoch();
    error DeadlineExpired();
    error ZeroDeadline();
    error AlreadyApproved();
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
    function signerEpoch() external view returns (uint64);
    function threshold() external view returns (uint8);
    function pauseThreshold() external view returns (uint8);
    function signerCount() external view returns (uint8);
    function activeSlotMask() external view returns (uint64);
    function paused() external view returns (bool);
    function executionDelay() external view returns (uint64);
    function nextProposalId() external view returns (uint64);
    function directNonce() external view returns (uint64);
    function pauseNonce() external view returns (uint64);

    function isSigner(bytes32 pubKey) external view returns (bool);
    function signerSlotOf(bytes32 pubKey) external view returns (bool active, uint8 slot);
    function getSigners() external view returns (bytes32[] memory);
    function getProposal(uint64 proposalId) external view returns (ProposalView memory);
    function hasApproved(uint64 proposalId, bytes32 pubKey) external view returns (bool);

    // =========================================================================
    // Digest Helpers (SHA-256 + Domain Separation)
    // =========================================================================

    function domainSeparator() external view returns (bytes32);
    function hashAction(Action calldata action) external view returns (bytes32);
    function proposalDigest(uint64 epoch, uint64 proposalId, bytes32 actionHash, uint64 deadline)
        external
        view
        returns (bytes32);
    function directDigest(uint64 epoch, uint64 nonce, bytes32 actionHash, uint64 deadline)
        external
        view
        returns (bytes32);
    function cancelDigest(uint64 epoch, uint64 proposalId, uint64 deadline) external view returns (bytes32);
    function pauseDigest(uint64 epoch, uint64 nonce, uint64 deadline) external view returns (bytes32);
    function erc1271Digest(uint64 epoch, bytes32 hash) external view returns (bytes32);

    // =========================================================================
    // Staged Multisig Flow (Arbitrary Quorum + Timelock Compatible)
    // =========================================================================

    function propose(
        uint64 expectedProposalId,
        Action calldata action,
        uint64 deadline,
        SignerProof calldata proposerProof
    ) external returns (uint64 proposalId);

    function approve(uint64 proposalId, SignerProof calldata proof) external;

    function approveBatch(uint64 proposalId, SignerProof[] calldata proofs) external;

    function executeProposal(uint64 proposalId, Action calldata action) external;

    function cancelProposal(uint64 proposalId, uint64 deadline, SignerProof[] calldata proofs) external;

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
