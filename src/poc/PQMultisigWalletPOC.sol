// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPQMultisigWallet} from "../interfaces/IPQMultisigWallet.sol";
import {ISLHDSAVerifier} from "../interfaces/ISLHDSAVerifier.sol";

/// @title PQMultisigWalletPOC
/// @notice Clean, audit-first Solidity POC of a zero-ECDSA post-quantum EVM multisig wallet
///         using NIST FIPS 205 SLH-DSA-SHA2-128s for authentication and access control.
/// @dev Security-by-design guarantees:
///      - ZERO `ecrecover` / ZERO `msg.sender` privileges (relayers are completely untrusted).
///      - Immutable verifier, non-upgradeable vault, ZERO `delegatecall`, ZERO `selfdestruct`.
///      - Hard separation between external calls (forbidding `target == address(this)`) and
///        explicitly typed governance actions.
///      - Separate FIPS 205 context strings and SHA-256 domain typehashes per action class.
///      - Dynamic `block.chainid` binding (hard-fork safe) + `signerEpoch` invalidation on every
///        signer-set or threshold mutation.
///      - Dual execution paths: staged async proposals (arbitrary M <= 64, timelock-ready) and
///        single-tx atomic `executeDirect` (strictly disabled when `executionDelay > 0`).
///      - Non-brickable emergency pause: blocks outgoing calls & EIP-1271 while keeping full-quorum
///        governance live for signer removal/replacement and unpause.
///      - Reentrancy lock, strict CEI, all-or-nothing execution, EIP-150 `minGas` enforcement, and
///        returnbomb-capped revert bubbling.
contract PQMultisigWalletPOC is IPQMultisigWallet {
    // =========================================================================
    // Constants & Cryptographic Domain Separation
    // =========================================================================

    uint8 public constant MAX_SIGNERS = 64;
    uint256 public constant MAX_BATCH_CALLS = 32;
    uint64 public constant MAX_EXECUTION_DELAY = 30 days;
    uint256 internal constant MAX_REVERT_BYTES = 1024;
    uint256 internal constant ERC1271_PROOF_STRIDE = 7888; // 32-byte pk + 7856-byte sig

    bytes4 internal constant EIP1271_MAGICVALUE = 0x1626ba7e;
    bytes4 internal constant EIP1271_INVALID = 0xffffffff;
    bytes4 internal constant ERC721_RECEIVED = 0x150b7a02;
    bytes4 internal constant ERC1155_RECEIVED = 0xf23a6e61;
    bytes4 internal constant ERC1155_BATCH_RECEIVED = 0xbc197c81;

    // Distinct FIPS 205 Pure SLH-DSA context strings (preventing cross-flow signature replay)
    bytes public constant CTX_PROPOSAL = "PQMultisig:v1:Proposal";
    bytes public constant CTX_DIRECT = "PQMultisig:v1:Direct";
    bytes public constant CTX_CANCEL = "PQMultisig:v1:Cancel";
    bytes public constant CTX_PAUSE = "PQMultisig:v1:EmergencyPause";
    bytes public constant CTX_ERC1271 = "PQMultisig:v1:ERC1271";

    // Precomputed SHA-256 typehashes (verified by unit tests against runtime sha256)
    bytes32 public constant TYPEHASH_DOMAIN =
        0xf49194ed873ea59b1995bdf082fa7cc9360c992f4807e1416ff0cc08489e7814;
    bytes32 public constant TYPEHASH_CALL =
        0x7231e203ab2cec3850c475349b59282eeae2bad494db205edbeca5c9c222e3bc;
    bytes32 public constant TYPEHASH_ACTION =
        0x642bcde8682258fb50c77cfb781600b20a33180d75c7a79d3827b4e83cfd2de3;
    bytes32 public constant TYPEHASH_PROPOSAL =
        0xd2a61d74d333172e16a87856125a3af24c5f277ac6f7614e59da44f7a7800cf4;
    bytes32 public constant TYPEHASH_DIRECT =
        0x8067a3a27e8ee4b9efb5978bff5a40e1287803a3c6cd42cc798615670e3eb811;
    bytes32 public constant TYPEHASH_CANCEL =
        0x0265db3bd2165aab3eb52f24ccccd3d7a850c7c9ada0ef55c28ac02c4e47798b;
    bytes32 public constant TYPEHASH_PAUSE =
        0xb3b9368c899cb211b4a51d405f42816e3e72153cc40baf33da6597a728a78ce3;
    bytes32 public constant TYPEHASH_ERC1271 =
        0x6ac17c4c8efd0d5065b7ecc2cdfdfdcb341495844ba6c573fe81a83c136a9d9e;

    // =========================================================================
    // Immutable Root of Trust
    // =========================================================================

    ISLHDSAVerifier public immutable override VERIFIER;

    // =========================================================================
    // State Variables
    // =========================================================================

    uint64 public override signerEpoch;
    uint8 public override threshold;
    uint8 public override pauseThreshold;
    uint8 public override signerCount;
    bool public override paused;
    uint64 public override activeSlotMask;
    uint64 public override executionDelay;
    uint64 public override nextProposalId;
    uint64 public override directNonce;
    uint64 public override pauseNonce;

    uint256 private _reentrancyLock = 1;

    /// @dev Slot index [0..63] => active SLH-DSA-SHA2-128s public key (bytes32(0) if empty).
    bytes32[64] private _slotToPubKey;

    /// @dev SLH-DSA pubkey => slot + 1 (0 means inactive).
    mapping(bytes32 => uint8) private _pubKeyToSlotPlusOne;

    /// @dev Proposal ID => Proposal state.
    mapping(uint64 => ProposalView) private _proposals;

    // =========================================================================
    // Modifiers
    // =========================================================================

    modifier nonReentrant() {
        if (_reentrancyLock != 1) revert ReentrancyDetected();
        _reentrancyLock = 2;
        _;
        _reentrancyLock = 1;
    }

    // =========================================================================
    // Constructor
    // =========================================================================

    constructor(
        ISLHDSAVerifier verifier_,
        bytes32[] memory initialSigners_,
        uint8 threshold_,
        uint8 pauseThreshold_,
        uint64 executionDelay_
    ) {
        if (address(verifier_) == address(0) || address(verifier_).code.length == 0) {
            revert InvalidVerifier();
        }
        uint256 count = initialSigners_.length;
        if (count == 0 || count > MAX_SIGNERS) revert InvalidSignerSet();
        if (threshold_ == 0 || threshold_ > count) revert InvalidThreshold();
        if (pauseThreshold_ == 0 || pauseThreshold_ > threshold_) revert InvalidPauseThreshold();
        if (executionDelay_ > MAX_EXECUTION_DELAY) revert InvalidExecutionDelay();

        VERIFIER = verifier_;
        signerEpoch = 1;
        threshold = threshold_;
        pauseThreshold = pauseThreshold_;
        executionDelay = executionDelay_;
        signerCount = uint8(count);

        uint64 mask = 0;
        for (uint256 i = 0; i < count; ++i) {
            bytes32 pk = initialSigners_[i];
            if (pk == bytes32(0)) revert ZeroPubKey();
            if (_pubKeyToSlotPlusOne[pk] != 0) revert DuplicateSigner();
            _slotToPubKey[i] = pk;
            _pubKeyToSlotPlusOne[pk] = uint8(i + 1);
            mask |= uint64(1) << i;
        }
        activeSlotMask = mask;
    }

    // =========================================================================
    // ETH & Token Reception (Safe, Non-Forwarding)
    // =========================================================================

    receive() external payable {
        emit EthReceived(msg.sender, msg.value);
    }

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return ERC721_RECEIVED;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return ERC1155_RECEIVED;
    }

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external
        pure
        returns (bytes4)
    {
        return ERC1155_BATCH_RECEIVED;
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == 0x01ffc9a7 // ERC-165
            || interfaceId == 0x1626ba7e // ERC-1271
            || interfaceId == 0x150b7a02 // ERC-721 Receiver
            || interfaceId == 0x4e2312e0; // ERC-1155 Receiver
    }

    // =========================================================================
    // View Helpers
    // =========================================================================

    function isSigner(bytes32 pubKey) external view override returns (bool) {
        return _pubKeyToSlotPlusOne[pubKey] != 0;
    }

    function signerSlotOf(bytes32 pubKey) external view override returns (bool active, uint8 slot) {
        uint8 sp1 = _pubKeyToSlotPlusOne[pubKey];
        if (sp1 == 0) return (false, 0);
        return (true, sp1 - 1);
    }

    function getSigners() external view override returns (bytes32[] memory signers) {
        signers = new bytes32[](signerCount);
        uint256 idx = 0;
        uint64 mask = activeSlotMask;
        for (uint256 slot = 0; slot < MAX_SIGNERS; ++slot) {
            if ((mask & (uint64(1) << slot)) != 0) {
                signers[idx++] = _slotToPubKey[slot];
            }
        }
    }

    function getProposal(uint64 proposalId) external view override returns (ProposalView memory) {
        return _proposals[proposalId];
    }

    function hasApproved(uint64 proposalId, bytes32 pubKey) external view override returns (bool) {
        uint8 sp1 = _pubKeyToSlotPlusOne[pubKey];
        if (sp1 == 0) return false;
        ProposalView storage p = _proposals[proposalId];
        if (p.epoch == 0 || p.epoch != signerEpoch) return false;
        return (p.approvalMask & (uint64(1) << (sp1 - 1))) != 0;
    }

    // =========================================================================
    // SHA-256 Digest Helpers
    // =========================================================================

    function domainSeparator() public view override returns (bytes32) {
        return sha256(abi.encode(TYPEHASH_DOMAIN, block.chainid, address(this)));
    }

    function hashAction(Action calldata action) public pure override returns (bytes32) {
        uint256 len = action.calls.length;
        bytes memory callHashes = new bytes(len * 32);
        for (uint256 i = 0; i < len; ++i) {
            CallSpec calldata c = action.calls[i];
            bytes32 ch = sha256(abi.encode(TYPEHASH_CALL, c.target, c.value, c.minGas, sha256(c.data)));
            for (uint256 b = 0; b < 32; ++b) {
                callHashes[i * 32 + b] = ch[b];
            }
        }
        bytes32 callsHash = sha256(callHashes);
        return sha256(
            abi.encode(
                TYPEHASH_ACTION,
                uint256(action.kind),
                len,
                callsHash,
                action.signerA,
                action.signerB,
                uint256(action.param)
            )
        );
    }

    function proposalDigest(uint64 epoch, uint64 proposalId, bytes32 actionHash, uint64 deadline)
        public
        view
        override
        returns (bytes32)
    {
        return sha256(
            abi.encode(
                TYPEHASH_PROPOSAL,
                domainSeparator(),
                uint256(epoch),
                uint256(proposalId),
                actionHash,
                uint256(deadline)
            )
        );
    }

    function directDigest(uint64 epoch, uint64 nonce, bytes32 actionHash, uint64 deadline)
        public
        view
        override
        returns (bytes32)
    {
        return sha256(
            abi.encode(
                TYPEHASH_DIRECT,
                domainSeparator(),
                uint256(epoch),
                uint256(nonce),
                actionHash,
                uint256(deadline)
            )
        );
    }

    function cancelDigest(uint64 epoch, uint64 proposalId, uint64 deadline) public view override returns (bytes32) {
        return sha256(
            abi.encode(TYPEHASH_CANCEL, domainSeparator(), uint256(epoch), uint256(proposalId), uint256(deadline))
        );
    }

    function pauseDigest(uint64 epoch, uint64 nonce, uint64 deadline) public view override returns (bytes32) {
        return
            sha256(abi.encode(TYPEHASH_PAUSE, domainSeparator(), uint256(epoch), uint256(nonce), uint256(deadline)));
    }

    function erc1271Digest(uint64 epoch, bytes32 hash) public view override returns (bytes32) {
        return sha256(abi.encode(TYPEHASH_ERC1271, domainSeparator(), uint256(epoch), hash));
    }

    // =========================================================================
    // Staged Multisig Flow (Propose -> Approve -> Execute / Cancel)
    // =========================================================================

    function propose(
        uint64 expectedProposalId,
        Action calldata action,
        uint64 deadline,
        SignerProof calldata proposerProof
    ) external override nonReentrant returns (uint64 proposalId) {
        if (deadline == 0) revert ZeroDeadline();
        if (block.timestamp > deadline) revert DeadlineExpired();

        proposalId = nextProposalId;
        if (expectedProposalId != proposalId) revert UnexpectedProposalId();

        _validateAction(action);
        bytes32 actionHash = hashAction(action);

        uint64 epoch = signerEpoch;
        uint8 sp1 = _pubKeyToSlotPlusOne[proposerProof.pubKey];
        if (sp1 == 0) revert SignerNotActive();

        bytes32 digest = proposalDigest(epoch, proposalId, actionHash, deadline);
        if (!VERIFIER.verifyDigest32(proposerProof.pubKey, digest, CTX_PROPOSAL, proposerProof.signature)) {
            revert InvalidSignature();
        }

        nextProposalId = proposalId + 1;
        uint64 bit = uint64(1) << (sp1 - 1);
        uint64 readyAt = threshold == 1 ? uint64(block.timestamp) + executionDelay : 0;

        _proposals[proposalId] = ProposalView({
            actionHash: actionHash,
            epoch: epoch,
            deadline: deadline,
            readyAt: readyAt,
            approvalMask: bit,
            approvalCount: 1,
            executed: false,
            canceled: false
        });

        emit ProposalCreated(proposalId, epoch, actionHash, action.kind, deadline, proposerProof.pubKey);
        emit ProposalApproved(proposalId, epoch, proposerProof.pubKey, 1, readyAt);
    }

    function approve(uint64 proposalId, SignerProof calldata proof) external override nonReentrant {
        ProposalView storage p = _loadApprovableProposal(proposalId);
        bytes32 digest = proposalDigest(p.epoch, proposalId, p.actionHash, p.deadline);
        _recordApproval(proposalId, p, digest, proof);
    }

    function approveBatch(uint64 proposalId, SignerProof[] calldata proofs) external override nonReentrant {
        uint256 len = proofs.length;
        if (len == 0) revert InvalidProofCount();
        ProposalView storage p = _loadApprovableProposal(proposalId);
        bytes32 digest = proposalDigest(p.epoch, proposalId, p.actionHash, p.deadline);
        for (uint256 i = 0; i < len; ++i) {
            _recordApproval(proposalId, p, digest, proofs[i]);
        }
    }

    function executeProposal(uint64 proposalId, Action calldata action) external override nonReentrant {
        ProposalView storage p = _proposals[proposalId];
        if (p.epoch == 0) revert ProposalNotFound();
        if (p.executed) revert ProposalAlreadyExecuted();
        if (p.canceled) revert ProposalAlreadyCanceled();
        if (p.epoch != signerEpoch) revert StaleEpoch();
        if (block.timestamp > p.deadline) revert DeadlineExpired();
        if (p.approvalCount < threshold) revert InsufficientApprovals();
        if (p.readyAt == 0 || block.timestamp < p.readyAt) revert TimelockNotElapsed();

        _validateAction(action);
        bytes32 actionHash = hashAction(action);
        if (actionHash != p.actionHash) revert ActionHashMismatch();

        // Checks-Effects-Interactions: mark executed BEFORE any external call
        p.executed = true;
        uint64 execEpoch = p.epoch;

        _dispatchAction(action);
        emit ProposalExecuted(proposalId, execEpoch, actionHash);
    }

    function cancelProposal(uint64 proposalId, uint64 deadline, SignerProof[] calldata proofs)
        external
        override
        nonReentrant
    {
        if (deadline == 0) revert ZeroDeadline();
        if (block.timestamp > deadline) revert DeadlineExpired();

        ProposalView storage p = _proposals[proposalId];
        if (p.epoch == 0) revert ProposalNotFound();
        if (p.executed) revert ProposalAlreadyExecuted();
        if (p.canceled) revert ProposalAlreadyCanceled();
        if (p.epoch != signerEpoch) revert StaleEpoch();

        bytes32 digest = cancelDigest(p.epoch, proposalId, deadline);
        _verifyThresholdProofs(digest, CTX_CANCEL, threshold, proofs);

        p.canceled = true;
        emit ProposalCanceled(proposalId, p.epoch);
    }

    // =========================================================================
    // Single-Transaction Atomic Flow & Emergency Circuit Breaker
    // =========================================================================

    function executeDirect(Action calldata action, uint64 deadline, SignerProof[] calldata proofs)
        external
        override
        nonReentrant
    {
        // Strict invariant: executeDirect can NEVER bypass an active timelock
        if (executionDelay != 0) revert TimelockActive();
        if (deadline == 0) revert ZeroDeadline();
        if (block.timestamp > deadline) revert DeadlineExpired();

        _validateAction(action);
        bytes32 actionHash = hashAction(action);

        uint64 epoch = signerEpoch;
        uint64 nonce = directNonce;
        bytes32 digest = directDigest(epoch, nonce, actionHash, deadline);
        _verifyThresholdProofs(digest, CTX_DIRECT, threshold, proofs);

        // Checks-Effects-Interactions: consume nonce BEFORE external call
        directNonce = nonce + 1;

        _dispatchAction(action);
        emit DirectExecuted(nonce, epoch, actionHash);
    }

    function emergencyPause(uint64 deadline, SignerProof[] calldata proofs) external override nonReentrant {
        if (paused) revert AlreadyPaused();
        if (deadline == 0) revert ZeroDeadline();
        if (block.timestamp > deadline) revert DeadlineExpired();

        uint64 epoch = signerEpoch;
        uint64 nonce = pauseNonce;
        bytes32 digest = pauseDigest(epoch, nonce, deadline);
        _verifyThresholdProofs(digest, CTX_PAUSE, pauseThreshold, proofs);

        pauseNonce = nonce + 1;
        paused = true;

        emit EmergencyPaused(nonce, epoch);
        emit PausedStateChanged(true);
    }

    // =========================================================================
    // EIP-1271 Post-Quantum Smart-Contract Signature Verification
    // =========================================================================

    /// @notice Non-reverting EIP-1271 verification using canonical packed encoding:
    ///         `uint8(count) || (bytes32 pubKey || bytes sig[7856]) * count`
    function isValidSignature(bytes32 hash, bytes calldata signature) external view override returns (bytes4) {
        if (paused) return EIP1271_INVALID;
        uint8 req = threshold;
        uint256 expectedLen = 1 + uint256(req) * ERC1271_PROOF_STRIDE;
        if (signature.length != expectedLen) return EIP1271_INVALID;
        if (uint8(signature[0]) != req) return EIP1271_INVALID;

        bytes32 digest = erc1271Digest(signerEpoch, hash);
        uint64 seenMask = 0;

        for (uint256 i = 0; i < req; ++i) {
            uint256 offset = 1 + i * ERC1271_PROOF_STRIDE;
            bytes32 pk = bytes32(signature[offset:offset + 32]);
            uint8 sp1 = _pubKeyToSlotPlusOne[pk];
            if (sp1 == 0) return EIP1271_INVALID;

            uint64 bit = uint64(1) << (sp1 - 1);
            if ((seenMask & bit) != 0) return EIP1271_INVALID;
            seenMask |= bit;

            if (!VERIFIER.verifyDigest32(pk, digest, CTX_ERC1271, signature[offset + 32:offset + ERC1271_PROOF_STRIDE]))
            {
                return EIP1271_INVALID;
            }
        }
        return EIP1271_MAGICVALUE;
    }

    // =========================================================================
    // Internal Verification & Validation Helpers
    // =========================================================================

    function _loadApprovableProposal(uint64 proposalId) internal view returns (ProposalView storage p) {
        p = _proposals[proposalId];
        if (p.epoch == 0) revert ProposalNotFound();
        if (p.executed) revert ProposalAlreadyExecuted();
        if (p.canceled) revert ProposalAlreadyCanceled();
        if (p.epoch != signerEpoch) revert StaleEpoch();
        if (block.timestamp > p.deadline) revert DeadlineExpired();
    }

    function _recordApproval(uint64 proposalId, ProposalView storage p, bytes32 digest, SignerProof calldata proof)
        internal
    {
        uint8 sp1 = _pubKeyToSlotPlusOne[proof.pubKey];
        if (sp1 == 0) revert SignerNotActive();

        uint64 bit = uint64(1) << (sp1 - 1);
        if ((p.approvalMask & bit) != 0) revert AlreadyApproved();

        if (!VERIFIER.verifyDigest32(proof.pubKey, digest, CTX_PROPOSAL, proof.signature)) {
            revert InvalidSignature();
        }

        p.approvalMask |= bit;
        uint8 newCount = p.approvalCount + 1;
        p.approvalCount = newCount;

        if (p.readyAt == 0 && newCount >= threshold) {
            p.readyAt = uint64(block.timestamp) + executionDelay;
        }

        emit ProposalApproved(proposalId, p.epoch, proof.pubKey, newCount, p.readyAt);
    }

    function _verifyThresholdProofs(
        bytes32 digest,
        bytes memory ctx,
        uint8 required,
        SignerProof[] calldata proofs
    ) internal view {
        if (proofs.length != required) revert InvalidProofCount();
        uint64 seenMask = 0;

        for (uint256 i = 0; i < required; ++i) {
            bytes32 pk = proofs[i].pubKey;
            uint8 sp1 = _pubKeyToSlotPlusOne[pk];
            if (sp1 == 0) revert SignerNotActive();

            uint64 bit = uint64(1) << (sp1 - 1);
            if ((seenMask & bit) != 0) revert DuplicateSigner();
            seenMask |= bit;

            if (!VERIFIER.verifyDigest32(pk, digest, ctx, proofs[i].signature)) {
                revert InvalidSignature();
            }
        }
    }

    function _validateAction(Action calldata action) internal view {
        ProposalKind k = action.kind;
        if (k == ProposalKind.CALL) {
            if (action.calls.length != 1 || action.signerA != 0 || action.signerB != 0 || action.param != 0) {
                revert InvalidAction();
            }
            _validateCallTarget(action.calls[0].target);
        } else if (k == ProposalKind.BATCH_CALL) {
            uint256 len = action.calls.length;
            if (len == 0 || len > MAX_BATCH_CALLS || action.signerA != 0 || action.signerB != 0 || action.param != 0) {
                revert InvalidAction();
            }
            for (uint256 i = 0; i < len; ++i) {
                _validateCallTarget(action.calls[i].target);
            }
        } else if (k == ProposalKind.ADD_SIGNER || k == ProposalKind.REMOVE_SIGNER) {
            if (action.calls.length != 0 || action.signerA == 0 || action.signerB != 0 || action.param != 0) {
                revert InvalidAction();
            }
        } else if (k == ProposalKind.REPLACE_SIGNER) {
            if (
                action.calls.length != 0 || action.signerA == 0 || action.signerB == 0
                    || action.signerA == action.signerB || action.param != 0
            ) {
                revert InvalidAction();
            }
        } else if (k == ProposalKind.SET_THRESHOLD || k == ProposalKind.SET_PAUSE_THRESHOLD) {
            if (
                action.calls.length != 0 || action.signerA != 0 || action.signerB != 0 || action.param == 0
                    || action.param > MAX_SIGNERS
            ) {
                revert InvalidAction();
            }
        } else if (k == ProposalKind.SET_EXECUTION_DELAY) {
            if (
                action.calls.length != 0 || action.signerA != 0 || action.signerB != 0
                    || action.param > MAX_EXECUTION_DELAY
            ) {
                revert InvalidAction();
            }
        } else if (k == ProposalKind.SET_PAUSED) {
            if (action.calls.length != 0 || action.signerA != 0 || action.signerB != 0 || action.param > 1) {
                revert InvalidAction();
            }
        } else {
            revert InvalidAction();
        }
    }

    function _validateCallTarget(address target) internal view {
        if (target == address(0)) revert ZeroTargetForbidden();
        if (target == address(this)) revert CallToSelfForbidden();
    }

    // =========================================================================
    // Action Dispatch (External Calls & Typed Governance)
    // =========================================================================

    function _dispatchAction(Action calldata action) internal {
        ProposalKind k = action.kind;
        if (k == ProposalKind.CALL || k == ProposalKind.BATCH_CALL) {
            if (paused) revert WalletPaused();
            uint256 len = action.calls.length;
            for (uint256 i = 0; i < len; ++i) {
                _executeExternalCall(i, action.calls[i]);
            }
        } else if (k == ProposalKind.ADD_SIGNER) {
            _addSigner(action.signerA);
        } else if (k == ProposalKind.REMOVE_SIGNER) {
            _removeSigner(action.signerA);
        } else if (k == ProposalKind.REPLACE_SIGNER) {
            _replaceSigner(action.signerA, action.signerB);
        } else if (k == ProposalKind.SET_THRESHOLD) {
            _setThreshold(uint8(action.param));
        } else if (k == ProposalKind.SET_PAUSE_THRESHOLD) {
            _setPauseThreshold(uint8(action.param));
        } else if (k == ProposalKind.SET_EXECUTION_DELAY) {
            uint64 oldDelay = executionDelay;
            executionDelay = action.param;
            emit ExecutionDelayUpdated(oldDelay, action.param);
        } else if (k == ProposalKind.SET_PAUSED) {
            bool nextPaused = action.param == 1;
            paused = nextPaused;
            emit PausedStateChanged(nextPaused);
        } else {
            revert InvalidAction();
        }
    }

    function _executeExternalCall(uint256 callIndex, CallSpec calldata c) internal {
        // EIP-150 63/64 gas guard: ensure relayer cannot silently starve subcall gas
        if (c.minGas > 0) {
            if (gasleft() < c.minGas + (c.minGas / 63) + 256) {
                revert InsufficientGasForCall();
            }
        }

        // Returnbomb-safe CALL: copy zero bytes on success; cap revert data to MAX_REVERT_BYTES
        address target = c.target;
        uint256 value = c.value;
        bytes calldata data = c.data;

        bool success;
        bytes memory revertData;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, data.offset, data.length)
            success := call(gas(), target, value, ptr, data.length, 0, 0)
            if iszero(success) {
                let rsize := returndatasize()
                if gt(rsize, 1024) { rsize := 1024 }
                revertData := ptr
                mstore(revertData, rsize)
                returndatacopy(add(revertData, 32), 0, rsize)
                mstore(0x40, add(add(revertData, 32), and(add(rsize, 31), not(31))))
            }
        }

        if (!success) {
            revert ExternalCallFailed(callIndex, revertData);
        }
    }

    function _addSigner(bytes32 newPubKey) internal {
        if (newPubKey == bytes32(0)) revert ZeroPubKey();
        if (_pubKeyToSlotPlusOne[newPubKey] != 0) revert SignerAlreadyActive();
        if (signerCount >= MAX_SIGNERS) revert SignerLimitReached();

        uint8 freeSlot = _findFirstFreeSlot();
        _slotToPubKey[freeSlot] = newPubKey;
        _pubKeyToSlotPlusOne[newPubKey] = freeSlot + 1;
        activeSlotMask |= uint64(1) << freeSlot;
        signerCount += 1;

        uint64 newEpoch = signerEpoch + 1;
        signerEpoch = newEpoch;
        emit SignerAdded(newPubKey, freeSlot, newEpoch);
    }

    function _removeSigner(bytes32 oldPubKey) internal {
        uint8 sp1 = _pubKeyToSlotPlusOne[oldPubKey];
        if (sp1 == 0) revert SignerNotActive();
        if (signerCount - 1 < threshold) revert InvalidThreshold();

        uint8 slot = sp1 - 1;
        delete _slotToPubKey[slot];
        delete _pubKeyToSlotPlusOne[oldPubKey];
        activeSlotMask &= ~(uint64(1) << slot);
        signerCount -= 1;

        uint64 newEpoch = signerEpoch + 1;
        signerEpoch = newEpoch;
        emit SignerRemoved(oldPubKey, slot, newEpoch);
    }

    function _replaceSigner(bytes32 oldPubKey, bytes32 newPubKey) internal {
        if (newPubKey == bytes32(0)) revert ZeroPubKey();
        uint8 sp1 = _pubKeyToSlotPlusOne[oldPubKey];
        if (sp1 == 0) revert SignerNotActive();
        if (_pubKeyToSlotPlusOne[newPubKey] != 0) revert SignerAlreadyActive();

        uint8 slot = sp1 - 1;
        delete _pubKeyToSlotPlusOne[oldPubKey];
        _slotToPubKey[slot] = newPubKey;
        _pubKeyToSlotPlusOne[newPubKey] = sp1;

        uint64 newEpoch = signerEpoch + 1;
        signerEpoch = newEpoch;
        emit SignerReplaced(oldPubKey, newPubKey, slot, newEpoch);
    }

    function _setThreshold(uint8 newThreshold) internal {
        if (newThreshold == 0 || newThreshold > signerCount) revert InvalidThreshold();
        if (pauseThreshold > newThreshold) revert InvalidPauseThreshold();

        uint8 oldThreshold = threshold;
        threshold = newThreshold;

        uint64 newEpoch = signerEpoch + 1;
        signerEpoch = newEpoch;
        emit ThresholdUpdated(oldThreshold, newThreshold, newEpoch);
    }

    function _setPauseThreshold(uint8 newPauseThreshold) internal {
        if (newPauseThreshold == 0 || newPauseThreshold > threshold) revert InvalidPauseThreshold();

        uint8 oldPauseThreshold = pauseThreshold;
        pauseThreshold = newPauseThreshold;

        uint64 newEpoch = signerEpoch + 1;
        signerEpoch = newEpoch;
        emit PauseThresholdUpdated(oldPauseThreshold, newPauseThreshold, newEpoch);
    }

    function _findFirstFreeSlot() internal view returns (uint8) {
        uint64 mask = activeSlotMask;
        for (uint8 s = 0; s < MAX_SIGNERS; ++s) {
            if ((mask & (uint64(1) << s)) == 0) return s;
        }
        revert SignerLimitReached();
    }
}
