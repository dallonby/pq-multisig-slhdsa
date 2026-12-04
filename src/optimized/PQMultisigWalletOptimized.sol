// SPDX-License-Identifier: MIT
pragma solidity ^0.8.39;

import {IPQMultisigWallet} from "../interfaces/IPQMultisigWallet.sol";
import {ISLHDSAVerifier} from "../interfaces/ISLHDSAVerifier.sol";

/// @title PQMultisigWalletOptimized
/// @notice Heavily assembly-optimized zero-ECDSA post-quantum EVM multisig wallet using
///         NIST FIPS 205 SLH-DSA-SHA2-128s for authentication and access control.
/// @dev 100% ABI-, event-, error-, digest-, and invariant-identical to `PQMultisigWalletPOC`.
///      Hardened after independent 4-agent adversarial red-team audit:
///      - Content-addressed deterministic `bytes32 proposalId` (`salt`) + idempotent `propose`
///        eliminates single-signer `nextProposalId` front-running DoS on timelocked vaults.
///      - Staged `approveCancel` / `approveCancelBatch` scales proposal cancellation up to 64-of-64.
///      - Explicit `quorumReached` bit eliminates `readyAt == 0` genesis-timestamp edge cases.
///      - Fork-agnostic post-`calldatacopy`, post-account-warming `minPreCallGas` pre-`CALL` guard
///        with zero hardcoded opcode gas prices (safe across Glamsterdam & L2s).
///      - Verifier root-of-trust pinning: rejects `0xef01` delegation designators (EIP-7702) at
///        deployment and verifies immutable `VERIFIER_CODEHASH` before every verification.
///      - Strict Solidity `"memory-safe"` compliance in `hashAction` (no `0x40` rewind).
///      - Full `Action` emitted in `ProposalCreated` / `DirectExecuted` for watchtower integrity.
contract PQMultisigWalletOptimized is IPQMultisigWallet {
    // =========================================================================
    // Constants & Cryptographic Domain Separation
    // =========================================================================

    uint8 public constant MAX_SIGNERS = 64;
    /// @dev Caps single-tx `emergencyPause` proofs comfortably below EIP-7825's 16,777,216 tx gas cap
    ///      (~770k gas per SLH-DSA-SHA2-128s proof => 16 proofs ~= 12.3M gas with fork headroom).
    uint8 public constant MAX_PAUSE_THRESHOLD = 16;
    uint256 public constant MAX_BATCH_CALLS = 32;
    uint64 public constant MAX_EXECUTION_DELAY = 30 days;
    uint256 internal constant MAX_REVERT_BYTES = 1024;
    uint256 internal constant SLH_SIG_BYTES = 7856;
    uint256 internal constant ERC1271_PROOF_STRIDE = 7888; // 32 + 7856

    bytes4 internal constant EIP1271_MAGICVALUE = 0x1626ba7e;
    bytes4 internal constant EIP1271_INVALID = 0xffffffff;
    bytes4 internal constant ERC721_RECEIVED = 0x150b7a02;
    bytes4 internal constant ERC1155_RECEIVED = 0xf23a6e61;
    bytes4 internal constant ERC1155_BATCH_RECEIVED = 0xbc197c81;
    bytes4 internal constant VERIFY_DIGEST32_SELECTOR = 0x057aa7f7;

    // Distinct FIPS 205 Pure SLH-DSA context strings (left-aligned bytes32 + exact lengths)
    bytes32 internal constant CTX_PROPOSAL_WORD = bytes32("PQMultisig:v1:Proposal");
    uint256 internal constant CTX_PROPOSAL_LEN = 22;
    bytes32 internal constant CTX_DIRECT_WORD = bytes32("PQMultisig:v1:Direct");
    uint256 internal constant CTX_DIRECT_LEN = 20;
    bytes32 internal constant CTX_CANCEL_WORD = bytes32("PQMultisig:v1:Cancel");
    uint256 internal constant CTX_CANCEL_LEN = 20;
    bytes32 internal constant CTX_PAUSE_WORD = bytes32("PQMultisig:v1:EmergencyPause");
    uint256 internal constant CTX_PAUSE_LEN = 28;
    bytes32 internal constant CTX_ERC1271_WORD = bytes32("PQMultisig:v1:ERC1271");
    uint256 internal constant CTX_ERC1271_LEN = 21;

    // Precomputed SHA-256 typehashes (identical to PQMultisigWalletPOC)
    bytes32 public constant TYPEHASH_DOMAIN =
        0xf49194ed873ea59b1995bdf082fa7cc9360c992f4807e1416ff0cc08489e7814;
    bytes32 public constant TYPEHASH_CALL =
        0xfd7a344b28bc555395f04ba940d03734ccb92d161bf26683ba08c2608a6a8e4c;
    bytes32 public constant TYPEHASH_ACTION =
        0x642bcde8682258fb50c77cfb781600b20a33180d75c7a79d3827b4e83cfd2de3;
    bytes32 public constant TYPEHASH_PROPOSAL_ID =
        0xb12af1c76b05d5857fa7618efb49b55b3966804075ff6dd4e9b901d66c373ebd;
    bytes32 public constant TYPEHASH_PROPOSAL =
        0xeebe56b672debafb95a669ac92c8d2f06b264427103dc85b154971fc0d3d6003;
    bytes32 public constant TYPEHASH_DIRECT =
        0x8067a3a27e8ee4b9efb5978bff5a40e1287803a3c6cd42cc798615670e3eb811;
    bytes32 public constant TYPEHASH_CANCEL =
        0x211cca581d1b8f6637449d9533d74703fe759962eb891c2a8b724b69e06fb47d;
    bytes32 public constant TYPEHASH_PAUSE =
        0xb3b9368c899cb211b4a51d405f42816e3e72153cc40baf33da6597a728a78ce3;
    bytes32 public constant TYPEHASH_ERC1271 =
        0x6ac17c4c8efd0d5065b7ecc2cdfdfdcb341495844ba6c573fe81a83c136a9d9e;

    // Bit shifts for packed `_config` slot (232 bits total)
    uint256 internal constant SHIFT_EPOCH = 0;          // 64 bits
    uint256 internal constant SHIFT_THRESHOLD = 64;     // 8 bits
    uint256 internal constant SHIFT_PAUSE_THRESH = 72;  // 8 bits
    uint256 internal constant SHIFT_SIGNER_COUNT = 80;  // 8 bits
    uint256 internal constant SHIFT_PAUSED = 88;        // 8 bits (0 or 1)
    uint256 internal constant SHIFT_DELAY = 96;         // 64 bits
    uint256 internal constant SHIFT_SLOT_MASK = 160;    // 64 bits
    uint256 internal constant SHIFT_LOCK = 224;         // 8 bits (1 = unlocked, 2 = locked)

    uint256 internal constant MASK_64 = 0xffffffffffffffff;
    uint256 internal constant MASK_8 = 0xff;

    // Bit shifts for packed `_nonces` slot (128 bits total)
    uint256 internal constant SHIFT_DIRECT_NONCE = 0;   // 64 bits
    uint256 internal constant SHIFT_PAUSE_NONCE = 64;   // 64 bits

    // Bit shifts for ProposalPacked.stateWord (168 bits total):
    //   approvalMask(64) | readyAt(64) << 64 | approvalCount(8) << 128 |
    //   quorumReached(8) << 136 | executed(8) << 144 | canceled(8) << 152 | cancelCount(8) << 160
    uint256 internal constant PSHIFT_READY_AT = 64;
    uint256 internal constant PSHIFT_APPROVAL_COUNT = 128;
    uint256 internal constant PSHIFT_QUORUM_REACHED = 136;
    uint256 internal constant PSHIFT_EXECUTED = 144;
    uint256 internal constant PSHIFT_CANCELED = 152;
    uint256 internal constant PSHIFT_CANCEL_COUNT = 160;

    // =========================================================================
    // Immutable Root of Trust
    // =========================================================================

    ISLHDSAVerifier public immutable override VERIFIER;
    bytes32 public immutable override VERIFIER_CODEHASH;

    // =========================================================================
    // Tightly Packed Storage Layout
    // =========================================================================

    /// @dev Single-slot packed wallet configuration + reentrancy lock.
    uint256 private _config;

    /// @dev Single-slot packed nonces (directNonce | pauseNonce).
    uint256 private _nonces;

    /// @dev Active slot [0..63] => 32-byte SLH-DSA public key.
    bytes32[64] private _slotToPubKey;

    /// @dev SLH-DSA pubkey => slot + 1 (0 means inactive).
    mapping(bytes32 => uint8) private _pubKeyToSlotPlusOne;

    /// @dev Packed proposal storage: normal approvals mutate ONLY `stateWord` (1 SSTORE);
    ///      `cancelMask` is a cold/untouched slot unless staged cancellation is used.
    struct ProposalPacked {
        bytes32 actionHash;
        uint256 metaWord;   // epoch(64) | deadline(64) << 64 (immutable once created)
        uint256 stateWord;  // approvalMask | readyAt | approvalCount | quorumReached | executed | canceled | cancelCount
        uint64 cancelMask;  // bitmask over active signer slots [0..63] for staged cancel approvals
    }

    mapping(bytes32 => ProposalPacked) private _proposals;

    // =========================================================================
    // Reentrancy Lock (Shares Warm `_config` Slot)
    // =========================================================================

    modifier nonReentrant() {
        uint256 cfg = _config;
        if (((cfg >> SHIFT_LOCK) & MASK_8) != 1) revert ReentrancyDetected();
        _config = (cfg & ~(MASK_8 << SHIFT_LOCK)) | (uint256(2) << SHIFT_LOCK);
        _;
        // Re-read `_config` so any governance mutation during execution is preserved
        uint256 postCfg = _config;
        _config = (postCfg & ~(MASK_8 << SHIFT_LOCK)) | (uint256(1) << SHIFT_LOCK);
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
        address v = address(verifier_);
        if (v == address(0)) revert InvalidVerifier();
        uint256 codeLen;
        uint256 prefix2;
        assembly ("memory-safe") {
            codeLen := extcodesize(v)
            if gt(codeLen, 1) {
                extcodecopy(v, 0x00, 0, 2)
                prefix2 := shr(240, mload(0x00))
            }
        }
        // Reject codeless addresses and EIP-7702 / 0xef01xx delegation designators so an ECDSA key
        // can never silently repoint the post-quantum verifier.
        if (codeLen == 0 || prefix2 == 0xef01) revert InvalidVerifier();
        uint256 count = initialSigners_.length;
        if (count == 0 || count > MAX_SIGNERS) revert InvalidSignerSet();
        if (threshold_ == 0 || threshold_ > count) revert InvalidThreshold();
        if (pauseThreshold_ == 0 || pauseThreshold_ > threshold_ || pauseThreshold_ > MAX_PAUSE_THRESHOLD) {
            revert InvalidPauseThreshold();
        }
        if (executionDelay_ > MAX_EXECUTION_DELAY) revert InvalidExecutionDelay();

        VERIFIER = verifier_;
        VERIFIER_CODEHASH = v.codehash;

        uint64 mask = 0;
        for (uint256 i = 0; i < count;) {
            bytes32 pk = initialSigners_[i];
            if (pk == bytes32(0)) revert ZeroPubKey();
            if (_pubKeyToSlotPlusOne[pk] != 0) revert DuplicateSigner();
            _slotToPubKey[i] = pk;
            _pubKeyToSlotPlusOne[pk] = uint8(i + 1);
            mask |= uint64(1) << uint64(i);
            unchecked {
                ++i;
            }
        }

        _config = uint256(1) // signerEpoch = 1
            | (uint256(threshold_) << SHIFT_THRESHOLD)
            | (uint256(pauseThreshold_) << SHIFT_PAUSE_THRESH)
            | (uint256(count) << SHIFT_SIGNER_COUNT)
            | (uint256(executionDelay_) << SHIFT_DELAY)
            | (uint256(mask) << SHIFT_SLOT_MASK)
            | (uint256(1) << SHIFT_LOCK);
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
        return interfaceId == 0x01ffc9a7
            || interfaceId == 0x1626ba7e
            || interfaceId == 0x150b7a02
            || interfaceId == 0x4e2312e0;
    }

    // =========================================================================
    // Packed Config & Nonce Views
    // =========================================================================

    function signerEpoch() external view override returns (uint64) {
        return uint64(_config);
    }

    function threshold() external view override returns (uint8) {
        return uint8(_config >> SHIFT_THRESHOLD);
    }

    function pauseThreshold() external view override returns (uint8) {
        return uint8(_config >> SHIFT_PAUSE_THRESH);
    }

    function signerCount() external view override returns (uint8) {
        return uint8(_config >> SHIFT_SIGNER_COUNT);
    }

    function paused() external view override returns (bool) {
        return ((_config >> SHIFT_PAUSED) & MASK_8) != 0;
    }

    function activeSlotMask() external view override returns (uint64) {
        return uint64(_config >> SHIFT_SLOT_MASK);
    }

    function executionDelay() external view override returns (uint64) {
        return uint64(_config >> SHIFT_DELAY);
    }

    function directNonce() external view override returns (uint64) {
        return uint64(_nonces >> SHIFT_DIRECT_NONCE);
    }

    function pauseNonce() external view override returns (uint64) {
        return uint64(_nonces >> SHIFT_PAUSE_NONCE);
    }

    function isSigner(bytes32 pubKey) external view override returns (bool) {
        return _pubKeyToSlotPlusOne[pubKey] != 0;
    }

    function signerSlotOf(bytes32 pubKey) external view override returns (bool active, uint8 slot) {
        uint8 sp1 = _pubKeyToSlotPlusOne[pubKey];
        if (sp1 == 0) return (false, 0);
        unchecked {
            return (true, sp1 - 1);
        }
    }

    function getSigners() external view override returns (bytes32[] memory signers) {
        uint256 cfg = _config;
        uint256 count = (cfg >> SHIFT_SIGNER_COUNT) & MASK_8;
        uint64 mask = uint64(cfg >> SHIFT_SLOT_MASK);
        signers = new bytes32[](count);
        uint256 idx = 0;
        for (uint256 slot = 0; slot < MAX_SIGNERS && mask != 0;) {
            if ((mask & 1) != 0) {
                signers[idx] = _slotToPubKey[slot];
                unchecked {
                    ++idx;
                }
            }
            mask >>= 1;
            unchecked {
                ++slot;
            }
        }
    }

    function getProposal(bytes32 proposalId) external view override returns (ProposalView memory v) {
        ProposalPacked storage p = _proposals[proposalId];
        uint256 meta = p.metaWord;
        uint256 st = p.stateWord;
        v.actionHash = p.actionHash;
        v.epoch = uint64(meta);
        v.deadline = uint64(meta >> 64);
        v.approvalMask = uint64(st);
        v.cancelMask = p.cancelMask;
        v.readyAt = uint64(st >> PSHIFT_READY_AT);
        v.approvalCount = uint8(st >> PSHIFT_APPROVAL_COUNT);
        v.cancelCount = uint8(st >> PSHIFT_CANCEL_COUNT);
        v.quorumReached = ((st >> PSHIFT_QUORUM_REACHED) & MASK_8) != 0;
        v.executed = ((st >> PSHIFT_EXECUTED) & MASK_8) != 0;
        v.canceled = ((st >> PSHIFT_CANCELED) & MASK_8) != 0;
    }

    function hasApproved(bytes32 proposalId, bytes32 pubKey) external view override returns (bool) {
        uint8 sp1 = _pubKeyToSlotPlusOne[pubKey];
        if (sp1 == 0) return false;
        ProposalPacked storage p = _proposals[proposalId];
        uint64 pEpoch = uint64(p.metaWord);
        if (pEpoch == 0 || pEpoch != uint64(_config)) return false;
        unchecked {
            return (uint64(p.stateWord) & (uint64(1) << uint64(sp1 - 1))) != 0;
        }
    }

    function hasApprovedCancel(bytes32 proposalId, bytes32 pubKey) external view override returns (bool) {
        uint8 sp1 = _pubKeyToSlotPlusOne[pubKey];
        if (sp1 == 0) return false;
        ProposalPacked storage p = _proposals[proposalId];
        uint64 pEpoch = uint64(p.metaWord);
        if (pEpoch == 0 || pEpoch != uint64(_config)) return false;
        unchecked {
            return (p.cancelMask & (uint64(1) << uint64(sp1 - 1))) != 0;
        }
    }

    // =========================================================================
    // Assembly SHA-256 Domain Hashing (Strict `"memory-safe"` Compliance)
    // =========================================================================

    function domainSeparator() public view override returns (bytes32 sep) {
        bytes32 typehash = TYPEHASH_DOMAIN;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, typehash)
            mstore(add(ptr, 32), chainid())
            mstore(add(ptr, 64), address())
            if iszero(staticcall(gas(), 2, ptr, 96, 0x00, 32)) { revert(0, 0) }
            sep := mload(0x00)
        }
    }

    function hashAction(Action calldata action) public view override returns (bytes32 h) {
        uint256 len = action.calls.length;
        bytes32 typehashCall = TYPEHASH_CALL;
        bytes32 typehashAction = TYPEHASH_ACTION;
        uint256 kind = uint256(action.kind);
        bytes32 signerA = action.signerA;
        bytes32 signerB = action.signerB;
        uint256 param = uint256(action.param);

        bytes32 callsHash;
        if (len == 0) {
            callsHash = 0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855;
        } else {
            // Allocate `callHashes` via standard Solidity memory (strict FMP monotonicity)
            bytes32[] memory callHashes = new bytes32[](len);
            for (uint256 i = 0; i < len;) {
                CallSpec calldata c = action.calls[i];
                address target = c.target;
                uint256 value = c.value;
                uint256 minPreCallGas = c.minPreCallGas;
                bytes calldata data = c.data;
                assembly ("memory-safe") {
                    let scratch := mload(0x40)
                    calldatacopy(scratch, data.offset, data.length)
                    if iszero(staticcall(gas(), 2, scratch, data.length, 0x00, 32)) { revert(0, 0) }
                    let dataHash := mload(0x00)

                    mstore(scratch, typehashCall)
                    mstore(add(scratch, 32), target)
                    mstore(add(scratch, 64), value)
                    mstore(add(scratch, 96), minPreCallGas)
                    mstore(add(scratch, 128), dataHash)
                    if iszero(staticcall(gas(), 2, scratch, 160, add(add(callHashes, 32), shl(5, i)), 32)) {
                        revert(0, 0)
                    }
                }
                unchecked {
                    ++i;
                }
            }
            assembly ("memory-safe") {
                if iszero(staticcall(gas(), 2, add(callHashes, 32), shl(5, len), 0x00, 32)) { revert(0, 0) }
                callsHash := mload(0x00)
            }
        }

        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, typehashAction)
            mstore(add(ptr, 32), kind)
            mstore(add(ptr, 64), len)
            mstore(add(ptr, 96), callsHash)
            mstore(add(ptr, 128), signerA)
            mstore(add(ptr, 160), signerB)
            mstore(add(ptr, 192), param)
            if iszero(staticcall(gas(), 2, ptr, 224, 0x00, 32)) { revert(0, 0) }
            h := mload(0x00)
        }
    }

    function computeProposalId(uint64 epoch, bytes32 actionHash, uint64 deadline, bytes32 salt)
        public
        view
        override
        returns (bytes32 pid)
    {
        bytes32 sep = domainSeparator();
        bytes32 th = TYPEHASH_PROPOSAL_ID;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, th)
            mstore(add(ptr, 32), sep)
            mstore(add(ptr, 64), epoch)
            mstore(add(ptr, 96), actionHash)
            mstore(add(ptr, 128), deadline)
            mstore(add(ptr, 160), salt)
            if iszero(staticcall(gas(), 2, ptr, 192, 0x00, 32)) { revert(0, 0) }
            pid := mload(0x00)
        }
    }

    function proposalDigest(uint64 epoch, bytes32 proposalId, bytes32 actionHash, uint64 deadline)
        public
        view
        override
        returns (bytes32 d)
    {
        bytes32 sep = domainSeparator();
        bytes32 th = TYPEHASH_PROPOSAL;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, th)
            mstore(add(ptr, 32), sep)
            mstore(add(ptr, 64), epoch)
            mstore(add(ptr, 96), proposalId)
            mstore(add(ptr, 128), actionHash)
            mstore(add(ptr, 160), deadline)
            if iszero(staticcall(gas(), 2, ptr, 192, 0x00, 32)) { revert(0, 0) }
            d := mload(0x00)
        }
    }

    function directDigest(uint64 epoch, uint64 nonce, bytes32 actionHash, uint64 deadline)
        public
        view
        override
        returns (bytes32 d)
    {
        bytes32 sep = domainSeparator();
        bytes32 th = TYPEHASH_DIRECT;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, th)
            mstore(add(ptr, 32), sep)
            mstore(add(ptr, 64), epoch)
            mstore(add(ptr, 96), nonce)
            mstore(add(ptr, 128), actionHash)
            mstore(add(ptr, 160), deadline)
            if iszero(staticcall(gas(), 2, ptr, 192, 0x00, 32)) { revert(0, 0) }
            d := mload(0x00)
        }
    }

    function cancelDigest(uint64 epoch, bytes32 proposalId) public view override returns (bytes32 d) {
        bytes32 sep = domainSeparator();
        bytes32 th = TYPEHASH_CANCEL;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, th)
            mstore(add(ptr, 32), sep)
            mstore(add(ptr, 64), epoch)
            mstore(add(ptr, 96), proposalId)
            if iszero(staticcall(gas(), 2, ptr, 128, 0x00, 32)) { revert(0, 0) }
            d := mload(0x00)
        }
    }

    function pauseDigest(uint64 epoch, uint64 nonce, uint64 deadline) public view override returns (bytes32 d) {
        bytes32 sep = domainSeparator();
        bytes32 th = TYPEHASH_PAUSE;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, th)
            mstore(add(ptr, 32), sep)
            mstore(add(ptr, 64), epoch)
            mstore(add(ptr, 96), nonce)
            mstore(add(ptr, 128), deadline)
            if iszero(staticcall(gas(), 2, ptr, 160, 0x00, 32)) { revert(0, 0) }
            d := mload(0x00)
        }
    }

    function erc1271Digest(uint64 epoch, bytes32 hash) public view override returns (bytes32 d) {
        bytes32 sep = domainSeparator();
        bytes32 th = TYPEHASH_ERC1271;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, th)
            mstore(add(ptr, 32), sep)
            mstore(add(ptr, 64), epoch)
            mstore(add(ptr, 96), hash)
            if iszero(staticcall(gas(), 2, ptr, 128, 0x00, 32)) { revert(0, 0) }
            d := mload(0x00)
        }
    }

    // =========================================================================
    // Staged Multisig Flow (Content-Addressed, Front-Run-Immune, Staged Cancel)
    // =========================================================================

    function propose(bytes32 salt, Action calldata action, uint64 deadline, SignerProof calldata proposerProof)
        external
        override
        nonReentrant
        returns (bytes32 proposalId)
    {
        if (deadline == 0) revert ZeroDeadline();
        if (block.timestamp > deadline) revert DeadlineExpired();

        _validateAction(action);
        bytes32 actionHash = hashAction(action);

        uint256 cfg = _config;
        uint64 epoch = uint64(cfg);
        proposalId = computeProposalId(epoch, actionHash, deadline, salt);
        ProposalPacked storage p = _proposals[proposalId];

        uint256 existingMeta = p.metaWord;
        if (uint64(existingMeta) != 0) {
            uint256 st = p.stateWord;
            if (((st >> PSHIFT_EXECUTED) & MASK_8) != 0) revert ProposalAlreadyExecuted();
            if (((st >> PSHIFT_CANCELED) & MASK_8) != 0) revert ProposalAlreadyCanceled();
            if (uint64(existingMeta) != epoch) revert StaleEpoch();
            if (uint64(existingMeta >> 64) != deadline) revert DeadlineExpired();
            if (p.actionHash != actionHash) revert ActionHashMismatch();

            bytes32 existingDigest = proposalDigest(epoch, proposalId, actionHash, deadline);
            _recordSingleApproval(proposalId, p, st, epoch, existingDigest, cfg, proposerProof);
            return proposalId;
        }

        uint8 sp1 = _pubKeyToSlotPlusOne[proposerProof.pubKey];
        if (sp1 == 0) revert SignerNotActive();

        bytes32 digest = proposalDigest(epoch, proposalId, actionHash, deadline);
        if (!_verifySingleSig(proposerProof.pubKey, digest, CTX_PROPOSAL_WORD, CTX_PROPOSAL_LEN, proposerProof.signature))
        {
            revert InvalidSignature();
        }

        uint64 bit;
        unchecked {
            bit = uint64(1) << uint64(sp1 - 1);
        }
        uint8 thresh = uint8(cfg >> SHIFT_THRESHOLD);
        uint64 delay = uint64(cfg >> SHIFT_DELAY);
        uint256 reached = thresh == 1 ? 1 : 0;
        uint64 readyAt = 0;
        if (reached != 0) {
            uint256 ready = block.timestamp + delay;
            if (ready > type(uint64).max) revert DeadlineExpired();
            readyAt = uint64(ready);
        }

        p.actionHash = actionHash;
        p.metaWord = uint256(epoch) | (uint256(deadline) << 64);
        p.stateWord = uint256(bit)
            | (uint256(readyAt) << PSHIFT_READY_AT)
            | (uint256(1) << PSHIFT_APPROVAL_COUNT)
            | (reached << PSHIFT_QUORUM_REACHED);

        emit ProposalCreated(proposalId, epoch, actionHash, deadline, proposerProof.pubKey, action);
        emit ProposalApproved(proposalId, epoch, proposerProof.pubKey, 1, readyAt);
    }

    function approve(bytes32 proposalId, SignerProof calldata proof) external override nonReentrant {
        uint256 cfg = _config;
        (ProposalPacked storage p, uint256 meta, uint256 st) = _loadActiveProposal(proposalId, uint64(cfg));
        uint64 pEpoch = uint64(meta);
        bytes32 digest = proposalDigest(pEpoch, proposalId, p.actionHash, uint64(meta >> 64));
        _recordSingleApproval(proposalId, p, st, pEpoch, digest, cfg, proof);
    }

    function approveBatch(bytes32 proposalId, SignerProof[] calldata proofs) external override nonReentrant {
        uint256 len = proofs.length;
        if (len == 0) revert InvalidProofCount();

        uint256 cfg = _config;
        (ProposalPacked storage p, uint256 meta, uint256 st) = _loadActiveProposal(proposalId, uint64(cfg));
        uint64 pEpoch = uint64(meta);
        bytes32 digest = proposalDigest(pEpoch, proposalId, p.actionHash, uint64(meta >> 64));
        _assertVerifierIntegrity();

        uint64 mask = uint64(st);
        uint64 batchSeen = 0;
        uint64 readyAt = uint64(st >> PSHIFT_READY_AT);
        uint8 count = uint8(st >> PSHIFT_APPROVAL_COUNT);
        uint256 reached = (st >> PSHIFT_QUORUM_REACHED) & MASK_8;

        uint256 callBuf = _initVerifierCallBuf(digest, CTX_PROPOSAL_WORD, CTX_PROPOSAL_LEN);

        for (uint256 i = 0; i < len;) {
            bytes32 pk = proofs[i].pubKey;
            uint8 sp1 = _pubKeyToSlotPlusOne[pk];
            if (sp1 == 0) revert SignerNotActive();

            uint64 bit;
            unchecked {
                bit = uint64(1) << uint64(sp1 - 1);
            }
            if ((batchSeen & bit) != 0) revert AlreadyApproved();
            batchSeen |= bit;
            if ((uint64(st) & bit) != 0) {
                unchecked {
                    ++i;
                }
                continue;
            }

            if (!_callVerifierWithBuf(callBuf, pk, proofs[i].signature)) {
                revert InvalidSignature();
            }

            mask |= bit;
            unchecked {
                ++count;
            }
            if (reached == 0 && count >= uint8(cfg >> SHIFT_THRESHOLD)) {
                uint256 ready = block.timestamp + uint64(cfg >> SHIFT_DELAY);
                if (ready > type(uint64).max) revert DeadlineExpired();
                reached = 1;
                readyAt = uint64(ready);
            }

            emit ProposalApproved(proposalId, pEpoch, pk, count, readyAt);
            unchecked {
                ++i;
            }
        }
        if (mask == uint64(st)) revert AlreadyApproved();

        // Single SSTORE preserving cancelCount (executed=0, canceled=0 guaranteed by _loadActiveProposal)
        p.stateWord = uint256(mask)
            | (uint256(readyAt) << PSHIFT_READY_AT)
            | (uint256(count) << PSHIFT_APPROVAL_COUNT)
            | (reached << PSHIFT_QUORUM_REACHED)
            | (st & (MASK_8 << PSHIFT_CANCEL_COUNT));
    }

    function executeProposal(bytes32 proposalId, Action calldata action) external override nonReentrant {
        uint256 cfg = _config;
        (ProposalPacked storage p, uint256 meta, uint256 st) = _loadActiveProposal(proposalId, uint64(cfg));
        uint64 pEpoch = uint64(meta);

        if (((st >> PSHIFT_QUORUM_REACHED) & MASK_8) == 0 || uint8(st >> PSHIFT_APPROVAL_COUNT) < uint8(cfg >> SHIFT_THRESHOLD)) {
            revert InsufficientApprovals();
        }
        if (block.timestamp < uint64(st >> PSHIFT_READY_AT)) revert TimelockNotElapsed();

        _validateAction(action);
        bytes32 actionHash = hashAction(action);
        if (actionHash != p.actionHash) revert ActionHashMismatch();

        // CEI: mark executed (single SSTORE) BEFORE external call
        p.stateWord = st | (uint256(1) << PSHIFT_EXECUTED);

        _dispatchAction(action, cfg);
        emit ProposalExecuted(proposalId, pEpoch, actionHash);
    }

    function approveCancel(bytes32 proposalId, SignerProof calldata proof) external override nonReentrant {
        uint256 cfg = _config;
        (ProposalPacked storage p, uint256 meta, uint256 st) = _loadActiveProposal(proposalId, uint64(cfg));
        uint64 pEpoch = uint64(meta);
        bytes32 digest = cancelDigest(pEpoch, proposalId);

        uint8 sp1 = _pubKeyToSlotPlusOne[proof.pubKey];
        if (sp1 == 0) revert SignerNotActive();

        uint64 cMask = p.cancelMask;
        uint64 bit;
        unchecked {
            bit = uint64(1) << uint64(sp1 - 1);
        }
        if ((cMask & bit) != 0) revert AlreadyApprovedCancel();

        if (!_verifySingleSig(proof.pubKey, digest, CTX_CANCEL_WORD, CTX_CANCEL_LEN, proof.signature)) {
            revert InvalidSignature();
        }

        uint8 newCount;
        unchecked {
            newCount = uint8(st >> PSHIFT_CANCEL_COUNT) + 1;
        }
        p.cancelMask = cMask | bit;

        uint256 nextSt = (st & ~(MASK_8 << PSHIFT_CANCEL_COUNT)) | (uint256(newCount) << PSHIFT_CANCEL_COUNT);
        emit ProposalCancelApproved(proposalId, pEpoch, proof.pubKey, newCount);

        if (newCount >= uint8(cfg >> SHIFT_THRESHOLD)) {
            nextSt |= uint256(1) << PSHIFT_CANCELED;
            emit ProposalCanceled(proposalId, pEpoch);
        }
        p.stateWord = nextSt;
    }

    function approveCancelBatch(bytes32 proposalId, SignerProof[] calldata proofs) external override nonReentrant {
        uint256 len = proofs.length;
        if (len == 0) revert InvalidProofCount();

        uint256 cfg = _config;
        (ProposalPacked storage p, uint256 meta, uint256 st) = _loadActiveProposal(proposalId, uint64(cfg));
        uint64 pEpoch = uint64(meta);
        bytes32 digest = cancelDigest(pEpoch, proposalId);
        _assertVerifierIntegrity();

        uint64 initialMask = p.cancelMask;
        uint64 cMask = initialMask;
        uint64 batchSeen = 0;
        uint8 cCount = uint8(st >> PSHIFT_CANCEL_COUNT);
        bool didCancel = false;

        uint256 callBuf = _initVerifierCallBuf(digest, CTX_CANCEL_WORD, CTX_CANCEL_LEN);

        for (uint256 i = 0; i < len;) {
            if (didCancel) break;
            bytes32 pk = proofs[i].pubKey;
            uint8 sp1 = _pubKeyToSlotPlusOne[pk];
            if (sp1 == 0) revert SignerNotActive();

            uint64 bit;
            unchecked {
                bit = uint64(1) << uint64(sp1 - 1);
            }
            if ((batchSeen & bit) != 0) revert AlreadyApprovedCancel();
            batchSeen |= bit;
            if ((initialMask & bit) != 0) {
                unchecked {
                    ++i;
                }
                continue;
            }

            if (!_callVerifierWithBuf(callBuf, pk, proofs[i].signature)) {
                revert InvalidSignature();
            }

            cMask |= bit;
            unchecked {
                ++cCount;
            }
            emit ProposalCancelApproved(proposalId, pEpoch, pk, cCount);
            if (cCount >= uint8(cfg >> SHIFT_THRESHOLD)) {
                didCancel = true;
                emit ProposalCanceled(proposalId, pEpoch);
            }
            unchecked {
                ++i;
            }
        }
        if (cMask == initialMask) revert AlreadyApprovedCancel();

        p.cancelMask = cMask;
        uint256 nextSt = (st & ~(MASK_8 << PSHIFT_CANCEL_COUNT)) | (uint256(cCount) << PSHIFT_CANCEL_COUNT);
        if (didCancel) {
            nextSt |= uint256(1) << PSHIFT_CANCELED;
        }
        p.stateWord = nextSt;
    }

    function cancelProposal(bytes32 proposalId, SignerProof[] calldata proofs) external override nonReentrant {
        uint256 cfg = _config;
        (ProposalPacked storage p, uint256 meta, uint256 st) = _loadActiveProposal(proposalId, uint64(cfg));
        uint64 pEpoch = uint64(meta);

        bytes32 digest = cancelDigest(pEpoch, proposalId);
        _verifyThresholdProofs(digest, CTX_CANCEL_WORD, CTX_CANCEL_LEN, uint8(cfg >> SHIFT_THRESHOLD), proofs);

        p.stateWord = st | (uint256(1) << PSHIFT_CANCELED);
        emit ProposalCanceled(proposalId, pEpoch);
    }

    // =========================================================================
    // Single-Transaction Atomic Flow & Emergency Circuit Breaker
    // =========================================================================

    function executeDirect(Action calldata action, uint64 deadline, SignerProof[] calldata proofs)
        external
        override
        nonReentrant
    {
        uint256 cfg = _config;
        if (uint64(cfg >> SHIFT_DELAY) != 0) revert TimelockActive();
        if (deadline == 0) revert ZeroDeadline();
        if (block.timestamp > deadline) revert DeadlineExpired();

        _validateAction(action);
        bytes32 actionHash = hashAction(action);

        uint64 epoch = uint64(cfg);
        uint256 nonces = _nonces;
        uint64 nonce = uint64(nonces >> SHIFT_DIRECT_NONCE);
        bytes32 digest = directDigest(epoch, nonce, actionHash, deadline);
        _verifyThresholdProofs(digest, CTX_DIRECT_WORD, CTX_DIRECT_LEN, uint8(cfg >> SHIFT_THRESHOLD), proofs);

        // Checked uint64 increment for 100% POC parity; consume BEFORE external call (CEI)
        uint64 nextNonce = nonce + 1;
        _nonces = (nonces & ~(MASK_64 << SHIFT_DIRECT_NONCE)) | (uint256(nextNonce) << SHIFT_DIRECT_NONCE);

        _dispatchAction(action, cfg);
        emit DirectExecuted(nonce, epoch, actionHash, action);
    }

    function emergencyPause(uint64 deadline, SignerProof[] calldata proofs) external override nonReentrant {
        uint256 cfg = _config;
        if (((cfg >> SHIFT_PAUSED) & MASK_8) != 0) revert AlreadyPaused();
        if (deadline == 0) revert ZeroDeadline();
        if (block.timestamp > deadline) revert DeadlineExpired();

        uint64 epoch = uint64(cfg);
        uint256 nonces = _nonces;
        uint64 nonce = uint64(nonces >> SHIFT_PAUSE_NONCE);
        bytes32 digest = pauseDigest(epoch, nonce, deadline);
        _verifyThresholdProofs(digest, CTX_PAUSE_WORD, CTX_PAUSE_LEN, uint8(cfg >> SHIFT_PAUSE_THRESH), proofs);

        uint64 nextNonce = nonce + 1;
        _nonces = (nonces & ~(MASK_64 << SHIFT_PAUSE_NONCE)) | (uint256(nextNonce) << SHIFT_PAUSE_NONCE);
        _config = cfg | (uint256(1) << SHIFT_PAUSED);

        emit EmergencyPaused(nonce, epoch);
        emit PausedStateChanged(true);
    }

    // =========================================================================
    // EIP-1271 Post-Quantum Smart-Contract Signature Verification
    // =========================================================================

    function isValidSignature(bytes32 hash, bytes calldata signature) external view override returns (bytes4) {
        uint256 cfg = _config;
        // Reject EIP-1271 whenever paused OR a timelock (`executionDelay > 0`) is active so
        // EIP-3009 (USDC transferWithAuthorization) / Permit2 calls can never bypass the timelock.
        if (((cfg >> SHIFT_PAUSED) & MASK_8) != 0 || uint64(cfg >> SHIFT_DELAY) != 0) return EIP1271_INVALID;
        if (address(VERIFIER).codehash != VERIFIER_CODEHASH) return EIP1271_INVALID;

        uint256 req = (cfg >> SHIFT_THRESHOLD) & MASK_8;
        uint256 expectedLen = 1 + req * ERC1271_PROOF_STRIDE;
        if (signature.length != expectedLen) return EIP1271_INVALID;
        if (uint8(signature[0]) != req) return EIP1271_INVALID;

        bytes32 digest = erc1271Digest(uint64(cfg), hash);
        uint256 callBuf = _initVerifierCallBuf(digest, CTX_ERC1271_WORD, CTX_ERC1271_LEN);
        uint64 seenMask = 0;

        for (uint256 i = 0; i < req;) {
            uint256 offset;
            unchecked {
                offset = 1 + i * ERC1271_PROOF_STRIDE;
            }
            bytes32 pk;
            assembly ("memory-safe") {
                pk := calldataload(add(signature.offset, offset))
            }
            uint8 sp1 = _pubKeyToSlotPlusOne[pk];
            if (sp1 == 0) return EIP1271_INVALID;

            uint64 bit;
            unchecked {
                bit = uint64(1) << uint64(sp1 - 1);
            }
            if ((seenMask & bit) != 0) return EIP1271_INVALID;
            seenMask |= bit;

            if (!_callVerifierWithBufRaw(callBuf, pk, signature, offset + 32)) {
                return EIP1271_INVALID;
            }
            unchecked {
                ++i;
            }
        }
        return EIP1271_MAGICVALUE;
    }

    // =========================================================================
    // Internal Proposal Helpers & Zero-Allocation Verifier Call Engine
    // =========================================================================

    function _loadActiveProposal(bytes32 proposalId, uint64 curEpoch)
        internal
        view
        returns (ProposalPacked storage p, uint256 meta, uint256 st)
    {
        p = _proposals[proposalId];
        meta = p.metaWord;
        uint64 pEpoch = uint64(meta);
        if (pEpoch == 0) revert ProposalNotFound();

        st = p.stateWord;
        if (((st >> PSHIFT_EXECUTED) & MASK_8) != 0) revert ProposalAlreadyExecuted();
        if (((st >> PSHIFT_CANCELED) & MASK_8) != 0) revert ProposalAlreadyCanceled();
        if (pEpoch != curEpoch) revert StaleEpoch();
        if (block.timestamp > uint64(meta >> 64)) revert DeadlineExpired();
    }

    function _recordSingleApproval(
        bytes32 proposalId,
        ProposalPacked storage p,
        uint256 st,
        uint64 pEpoch,
        bytes32 digest,
        uint256 cfg,
        SignerProof calldata proof
    ) internal {
        uint8 sp1 = _pubKeyToSlotPlusOne[proof.pubKey];
        if (sp1 == 0) revert SignerNotActive();

        uint64 mask = uint64(st);
        uint64 bit;
        unchecked {
            bit = uint64(1) << uint64(sp1 - 1);
        }
        if ((mask & bit) != 0) revert AlreadyApproved();

        if (!_verifySingleSig(proof.pubKey, digest, CTX_PROPOSAL_WORD, CTX_PROPOSAL_LEN, proof.signature)) {
            revert InvalidSignature();
        }

        uint8 newCount;
        unchecked {
            newCount = uint8(st >> PSHIFT_APPROVAL_COUNT) + 1;
        }
        uint64 readyAt = uint64(st >> PSHIFT_READY_AT);
        uint256 reached = (st >> PSHIFT_QUORUM_REACHED) & MASK_8;
        uint256 cancelCount = (st >> PSHIFT_CANCEL_COUNT) & MASK_8;

        if (reached == 0 && newCount >= uint8(cfg >> SHIFT_THRESHOLD)) {
            uint256 ready = block.timestamp + uint64(cfg >> SHIFT_DELAY);
            if (ready > type(uint64).max) revert DeadlineExpired();
            reached = 1;
            readyAt = uint64(ready);
        }

        p.stateWord = uint256(mask | bit)
            | (uint256(readyAt) << PSHIFT_READY_AT)
            | (uint256(newCount) << PSHIFT_APPROVAL_COUNT)
            | (reached << PSHIFT_QUORUM_REACHED)
            | (cancelCount << PSHIFT_CANCEL_COUNT);
        emit ProposalApproved(proposalId, pEpoch, proof.pubKey, newCount, readyAt);
    }

    function _initVerifierCallBuf(bytes32 digest, bytes32 ctxWord, uint256 ctxLen)
        internal
        pure
        returns (uint256 buf)
    {
        bytes4 sel = VERIFY_DIGEST32_SELECTOR;
        assembly ("memory-safe") {
            buf := mload(0x40)
            mstore(buf, sel)
            mstore(add(buf, 0x24), digest)
            mstore(add(buf, 0x44), 0x80)
            mstore(add(buf, 0x64), 0xc0)
            mstore(add(buf, 0x84), ctxLen)
            mstore(add(buf, 0xa4), ctxWord)
            mstore(add(buf, 0xc4), 7856)
            mstore(add(buf, 8084), 0)
            mstore(0x40, add(buf, 8128))
        }
    }

    function _callVerifierWithBuf(uint256 buf, bytes32 pk, bytes calldata sig) internal view returns (bool ok) {
        if (sig.length != SLH_SIG_BYTES) return false;
        address verifier = address(VERIFIER);
        assembly ("memory-safe") {
            mstore(add(buf, 0x04), pk)
            calldatacopy(add(buf, 0xe4), sig.offset, 7856)
            let success := staticcall(gas(), verifier, buf, 8100, 0x00, 32)
            if iszero(success) { revert(0, 0) }
            ok := and(gt(returndatasize(), 31), eq(mload(0x00), 1))
        }
    }

    function _callVerifierWithBufRaw(uint256 buf, bytes32 pk, bytes calldata packedSig, uint256 relOff)
        internal
        view
        returns (bool ok)
    {
        address verifier = address(VERIFIER);
        assembly ("memory-safe") {
            mstore(add(buf, 0x04), pk)
            calldatacopy(add(buf, 0xe4), add(packedSig.offset, relOff), 7856)
            let success := staticcall(gas(), verifier, buf, 8100, 0x00, 32)
            if iszero(success) { revert(0, 0) }
            ok := and(gt(returndatasize(), 31), eq(mload(0x00), 1))
        }
    }

    function _assertVerifierIntegrity() internal view {
        if (address(VERIFIER).codehash != VERIFIER_CODEHASH) revert InvalidVerifier();
    }

    function _verifySingleSig(bytes32 pk, bytes32 digest, bytes32 ctxWord, uint256 ctxLen, bytes calldata sig)
        internal
        view
        returns (bool)
    {
        _assertVerifierIntegrity();
        if (sig.length != SLH_SIG_BYTES) return false;
        uint256 buf = _initVerifierCallBuf(digest, ctxWord, ctxLen);
        return _callVerifierWithBuf(buf, pk, sig);
    }

    function _verifyThresholdProofs(
        bytes32 digest,
        bytes32 ctxWord,
        uint256 ctxLen,
        uint8 required,
        SignerProof[] calldata proofs
    ) internal view {
        if (proofs.length != required) revert InvalidProofCount();
        _assertVerifierIntegrity();
        uint256 callBuf = _initVerifierCallBuf(digest, ctxWord, ctxLen);
        uint64 seenMask = 0;

        for (uint256 i = 0; i < required;) {
            bytes32 pk = proofs[i].pubKey;
            uint8 sp1 = _pubKeyToSlotPlusOne[pk];
            if (sp1 == 0) revert SignerNotActive();

            uint64 bit;
            unchecked {
                bit = uint64(1) << uint64(sp1 - 1);
            }
            if ((seenMask & bit) != 0) revert DuplicateSigner();
            seenMask |= bit;

            if (!_callVerifierWithBuf(callBuf, pk, proofs[i].signature)) {
                revert InvalidSignature();
            }
            unchecked {
                ++i;
            }
        }
    }

    // =========================================================================
    // Action Validation & Dispatch
    // =========================================================================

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
            for (uint256 i = 0; i < len;) {
                _validateCallTarget(action.calls[i].target);
                unchecked {
                    ++i;
                }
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
        } else if (k == ProposalKind.SET_THRESHOLD) {
            if (
                action.calls.length != 0 || action.signerA != 0 || action.signerB != 0 || action.param == 0
                    || action.param > MAX_SIGNERS
            ) {
                revert InvalidAction();
            }
        } else if (k == ProposalKind.SET_PAUSE_THRESHOLD) {
            if (
                action.calls.length != 0 || action.signerA != 0 || action.signerB != 0 || action.param == 0
                    || action.param > MAX_PAUSE_THRESHOLD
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

    function _dispatchAction(Action calldata action, uint256 cfg) internal {
        ProposalKind k = action.kind;
        if (k == ProposalKind.CALL || k == ProposalKind.BATCH_CALL) {
            if (((cfg >> SHIFT_PAUSED) & MASK_8) != 0) revert WalletPaused();
            uint256 len = action.calls.length;
            for (uint256 i = 0; i < len;) {
                _executeExternalCall(i, action.calls[i]);
                unchecked {
                    ++i;
                }
            }
        } else if (k == ProposalKind.ADD_SIGNER) {
            _addSigner(action.signerA, cfg);
        } else if (k == ProposalKind.REMOVE_SIGNER) {
            _removeSigner(action.signerA, cfg);
        } else if (k == ProposalKind.REPLACE_SIGNER) {
            _replaceSigner(action.signerA, action.signerB, cfg);
        } else if (k == ProposalKind.SET_THRESHOLD) {
            _setThreshold(uint8(action.param), cfg);
        } else if (k == ProposalKind.SET_PAUSE_THRESHOLD) {
            _setPauseThreshold(uint8(action.param), cfg);
        } else if (k == ProposalKind.SET_EXECUTION_DELAY) {
            uint64 oldDelay = uint64(cfg >> SHIFT_DELAY);
            _config = (cfg & ~(MASK_64 << SHIFT_DELAY)) | (uint256(action.param) << SHIFT_DELAY);
            emit ExecutionDelayUpdated(oldDelay, action.param);
        } else if (k == ProposalKind.SET_PAUSED) {
            bool nextPaused = action.param == 1;
            _config = (cfg & ~(MASK_8 << SHIFT_PAUSED)) | (uint256(action.param) << SHIFT_PAUSED);
            emit PausedStateChanged(nextPaused);
        } else {
            revert InvalidAction();
        }
    }

    function _executeExternalCall(uint256 callIndex, CallSpec calldata c) internal {
        // Fork-agnostic pre-CALL gas guard (zero hardcoded opcode gas prices):
        // 1. Copy calldata to memory first so memory expansion & copy costs are paid under the
        //    active fork's gas schedule.
        // 2. If minPreCallGas > 0, dynamically warm `target` (and any EIP-7702 23-byte delegation
        //    target) so cold account-access costs (EIP-2929, Glamsterdam EIP-8038, etc.) are paid
        //    before reading gas().
        // 3. Enforce `gas() >= minPreCallGas` right at the warmed CALL site with zero overflow.
        address target = c.target;
        uint256 value = c.value;
        uint256 minPreCallGas = c.minPreCallGas;
        bytes calldata data = c.data;

        bool insufficientGas;
        bool success;
        bytes memory revertData;

        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, data.offset, data.length)

            if gt(minPreCallGas, 0) {
                let sz := extcodesize(target)
                if eq(sz, 23) {
                    extcodecopy(target, 0x00, 0, 23)
                    let designator := mload(0x00)
                    if eq(shr(232, designator), 0xef0100) {
                        // EXTCODEHASH warms the EIP-7702 delegate under EIP-2929 & Glamsterdam
                        // EIP-8038 and returns a 256-bit hash that optimizers cannot constant-fold
                        // away (a preimage of bytes32(uint256(1)) is cryptographically unreachable).
                        if eq(
                            extcodehash(and(shr(72, designator), 0xffffffffffffffffffffffffffffffffffffffff)),
                            1
                        ) {
                            insufficientGas := 1
                        }
                    }
                }
                if lt(gas(), minPreCallGas) {
                    insufficientGas := 1
                }
            }

            if iszero(insufficientGas) {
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
        }

        if (insufficientGas) revert InsufficientGasForCall();
        if (!success) revert ExternalCallFailed(callIndex, revertData);
    }

    function _addSigner(bytes32 newPubKey, uint256 cfg) internal {
        if (newPubKey == bytes32(0)) revert ZeroPubKey();
        if (_pubKeyToSlotPlusOne[newPubKey] != 0) revert SignerAlreadyActive();
        uint8 count = uint8(cfg >> SHIFT_SIGNER_COUNT);
        if (count >= MAX_SIGNERS) revert SignerLimitReached();

        uint64 mask = uint64(cfg >> SHIFT_SLOT_MASK);
        uint8 freeSlot = _ctz64(~mask);

        _slotToPubKey[freeSlot] = newPubKey;
        uint64 newEpoch = uint64(cfg) + 1;
        unchecked {
            _pubKeyToSlotPlusOne[newPubKey] = freeSlot + 1;
            uint64 newMask = mask | (uint64(1) << uint64(freeSlot));
            uint256 nextCfg = (cfg & ~MASK_64) | uint256(newEpoch);
            nextCfg = (nextCfg & ~(MASK_8 << SHIFT_SIGNER_COUNT)) | (uint256(count + 1) << SHIFT_SIGNER_COUNT);
            nextCfg = (nextCfg & ~(MASK_64 << SHIFT_SLOT_MASK)) | (uint256(newMask) << SHIFT_SLOT_MASK);
            _config = nextCfg;
        }
        emit SignerAdded(newPubKey, freeSlot, newEpoch);
    }

    function _removeSigner(bytes32 oldPubKey, uint256 cfg) internal {
        uint8 sp1 = _pubKeyToSlotPlusOne[oldPubKey];
        if (sp1 == 0) revert SignerNotActive();
        uint8 count = uint8(cfg >> SHIFT_SIGNER_COUNT);
        uint8 thresh = uint8(cfg >> SHIFT_THRESHOLD);
        if (count - 1 < thresh) revert InvalidThreshold();

        uint64 newEpoch = uint64(cfg) + 1;
        uint8 slot;
        unchecked {
            slot = sp1 - 1;
            delete _slotToPubKey[slot];
            delete _pubKeyToSlotPlusOne[oldPubKey];

            uint64 newMask = uint64(cfg >> SHIFT_SLOT_MASK) & ~(uint64(1) << uint64(slot));
            uint256 nextCfg = (cfg & ~MASK_64) | uint256(newEpoch);
            nextCfg = (nextCfg & ~(MASK_8 << SHIFT_SIGNER_COUNT)) | (uint256(count - 1) << SHIFT_SIGNER_COUNT);
            nextCfg = (nextCfg & ~(MASK_64 << SHIFT_SLOT_MASK)) | (uint256(newMask) << SHIFT_SLOT_MASK);
            _config = nextCfg;
        }
        emit SignerRemoved(oldPubKey, slot, newEpoch);
    }

    function _replaceSigner(bytes32 oldPubKey, bytes32 newPubKey, uint256 cfg) internal {
        if (newPubKey == bytes32(0)) revert ZeroPubKey();
        uint8 sp1 = _pubKeyToSlotPlusOne[oldPubKey];
        if (sp1 == 0) revert SignerNotActive();
        if (_pubKeyToSlotPlusOne[newPubKey] != 0) revert SignerAlreadyActive();

        uint64 newEpoch = uint64(cfg) + 1;
        uint8 slot;
        unchecked {
            slot = sp1 - 1;
            delete _pubKeyToSlotPlusOne[oldPubKey];
            _slotToPubKey[slot] = newPubKey;
            _pubKeyToSlotPlusOne[newPubKey] = sp1;
            _config = (cfg & ~MASK_64) | uint256(newEpoch);
        }
        emit SignerReplaced(oldPubKey, newPubKey, slot, newEpoch);
    }

    function _setThreshold(uint8 newThreshold, uint256 cfg) internal {
        uint8 count = uint8(cfg >> SHIFT_SIGNER_COUNT);
        uint8 pThresh = uint8(cfg >> SHIFT_PAUSE_THRESH);
        if (newThreshold == 0 || newThreshold > count) revert InvalidThreshold();
        if (pThresh > newThreshold) revert InvalidPauseThreshold();

        uint8 oldThreshold = uint8(cfg >> SHIFT_THRESHOLD);
        uint64 newEpoch = uint64(cfg) + 1;
        uint256 nextCfg = (cfg & ~MASK_64) | uint256(newEpoch);
        nextCfg = (nextCfg & ~(MASK_8 << SHIFT_THRESHOLD)) | (uint256(newThreshold) << SHIFT_THRESHOLD);
        _config = nextCfg;
        emit ThresholdUpdated(oldThreshold, newThreshold, newEpoch);
    }

    function _setPauseThreshold(uint8 newPauseThreshold, uint256 cfg) internal {
        uint8 thresh = uint8(cfg >> SHIFT_THRESHOLD);
        if (newPauseThreshold == 0 || newPauseThreshold > thresh || newPauseThreshold > MAX_PAUSE_THRESHOLD) {
            revert InvalidPauseThreshold();
        }

        uint8 oldPauseThreshold = uint8(cfg >> SHIFT_PAUSE_THRESH);
        uint64 newEpoch = uint64(cfg) + 1;
        uint256 nextCfg = (cfg & ~MASK_64) | uint256(newEpoch);
        nextCfg = (nextCfg & ~(MASK_8 << SHIFT_PAUSE_THRESH)) | (uint256(newPauseThreshold) << SHIFT_PAUSE_THRESH);
        _config = nextCfg;
        emit PauseThresholdUpdated(oldPauseThreshold, newPauseThreshold, newEpoch);
    }

    /// @dev O(log 64) count-trailing-zeros on a non-zero uint64 bitmask.
    function _ctz64(uint64 x) internal pure returns (uint8 r) {
        assembly ("memory-safe") {
            if iszero(x) { revert(0, 0) }
            let lsb := and(x, sub(0, x))
            if iszero(and(lsb, 0x00000000ffffffff)) { r := add(r, 32) }
            if iszero(and(lsb, 0x0000ffff0000ffff)) { r := add(r, 16) }
            if iszero(and(lsb, 0x00ff00ff00ff00ff)) { r := add(r, 8) }
            if iszero(and(lsb, 0x0f0f0f0f0f0f0f0f)) { r := add(r, 4) }
            if iszero(and(lsb, 0x3333333333333333)) { r := add(r, 2) }
            if iszero(and(lsb, 0x5555555555555555)) { r := add(r, 1) }
        }
    }
}
