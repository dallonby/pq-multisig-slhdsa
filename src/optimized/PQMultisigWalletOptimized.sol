// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPQMultisigWallet} from "../interfaces/IPQMultisigWallet.sol";
import {ISLHDSAVerifier} from "../interfaces/ISLHDSAVerifier.sol";

/// @title PQMultisigWalletOptimized
/// @notice Heavily assembly-optimized zero-ECDSA post-quantum EVM multisig wallet using
///         NIST FIPS 205 SLH-DSA-SHA2-128s for authentication and access control.
/// @dev 100% ABI-, event-, error-, digest-, and invariant-identical to `PQMultisigWalletPOC`.
///
///      Low-level optimizations:
///      1. Single-slot packed configuration (`_config`): packs `signerEpoch`, `threshold`,
///         `pauseThreshold`, `signerCount`, `paused`, `executionDelay`, `activeSlotMask`, and
///         `reentrancyLock` into ONE 256-bit storage slot (1 SLOAD/SSTORE per tx).
///      2. Single-slot packed nonces (`_nonces`): packs `nextProposalId`, `directNonce`, and
///         `pauseNonce` into ONE storage slot.
///      3. Single-SSTORE proposal mutation layout: `approve`, `executeProposal`, and
///         `cancelProposal` each mutate only ONE packed storage word (`ProposalPacked.stateWord`).
///      4. Zero-allocation assembly SHA-256 domain hashing directly in fixed scratch memory.
///      5. Single reused ABI buffer for external `VERIFIER.verifyDigest32` `staticcall`s:
///         writes the ABI header ONCE per multi-signature loop and streams 7,856-byte signatures
///         directly from calldata via `calldatacopy` with zero quadratic memory expansion.
///      6. O(log 64) binary bit-search for free signer slot allocation.
///      7. Returnbomb-safe assembly external `call` with EIP-150 63/64 `minGas` guard and
///         1,024-byte capped revert bubbling.
contract PQMultisigWalletOptimized is IPQMultisigWallet {
    // =========================================================================
    // Constants & Cryptographic Domain Separation
    // =========================================================================

    uint8 public constant MAX_SIGNERS = 64;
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

    // Bit shifts for packed `_nonces` slot (192 bits total)
    uint256 internal constant SHIFT_NEXT_PROPOSAL = 0;  // 64 bits
    uint256 internal constant SHIFT_DIRECT_NONCE = 64;  // 64 bits
    uint256 internal constant SHIFT_PAUSE_NONCE = 128;  // 64 bits

    // =========================================================================
    // Immutable Root of Trust
    // =========================================================================

    ISLHDSAVerifier public immutable override VERIFIER;

    // =========================================================================
    // Tightly Packed Storage Layout
    // =========================================================================

    /// @dev Single-slot packed wallet configuration + reentrancy lock.
    uint256 private _config;

    /// @dev Single-slot packed nonces (nextProposalId | directNonce | pauseNonce).
    uint256 private _nonces;

    /// @dev Active slot [0..63] => 32-byte SLH-DSA public key.
    bytes32[64] private _slotToPubKey;

    /// @dev SLH-DSA pubkey => slot + 1 (0 means inactive).
    mapping(bytes32 => uint8) private _pubKeyToSlotPlusOne;

    /// @dev Packed 3-word proposal layout where all post-creation mutations touch ONLY `stateWord`.
    struct ProposalPacked {
        bytes32 actionHash;
        uint256 metaWord;   // epoch(64) | deadline(64) << 64 (immutable once created)
        uint256 stateWord;  // approvalMask(64) | readyAt(64) << 64 | approvalCount(8) << 128 | executed(8) << 136 | canceled(8) << 144
    }

    mapping(uint64 => ProposalPacked) private _proposals;

    // =========================================================================
    // Reentrancy Lock (Shares Warm `_config` Slot!)
    // =========================================================================

    modifier nonReentrant() {
        uint256 cfg = _config;
        if (((cfg >> SHIFT_LOCK) & MASK_8) != 1) revert ReentrancyDetected();
        _config = (cfg & ~(MASK_8 << SHIFT_LOCK)) | (uint256(2) << SHIFT_LOCK);
        _;
        // Re-read `_config` so any governance mutation during execution is preserved!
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
        if (address(verifier_) == address(0) || address(verifier_).code.length == 0) {
            revert InvalidVerifier();
        }
        uint256 count = initialSigners_.length;
        if (count == 0 || count > MAX_SIGNERS) revert InvalidSignerSet();
        if (threshold_ == 0 || threshold_ > count) revert InvalidThreshold();
        if (pauseThreshold_ == 0 || pauseThreshold_ > threshold_) revert InvalidPauseThreshold();
        if (executionDelay_ > MAX_EXECUTION_DELAY) revert InvalidExecutionDelay();

        VERIFIER = verifier_;

        uint64 mask = 0;
        for (uint256 i = 0; i < count;) {
            bytes32 pk = initialSigners_[i];
            if (pk == bytes32(0)) revert ZeroPubKey();
            if (_pubKeyToSlotPlusOne[pk] != 0) revert DuplicateSigner();
            _slotToPubKey[i] = pk;
            _pubKeyToSlotPlusOne[pk] = uint8(i + 1);
            mask |= uint64(1) << i;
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
            | (uint256(1) << SHIFT_LOCK); // unlocked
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

    function nextProposalId() external view override returns (uint64) {
        return uint64(_nonces);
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

    function getProposal(uint64 proposalId) external view override returns (ProposalView memory v) {
        ProposalPacked storage p = _proposals[proposalId];
        uint256 meta = p.metaWord;
        uint256 st = p.stateWord;
        v.actionHash = p.actionHash;
        v.epoch = uint64(meta);
        v.deadline = uint64(meta >> 64);
        v.approvalMask = uint64(st);
        v.readyAt = uint64(st >> 64);
        v.approvalCount = uint8(st >> 128);
        v.executed = ((st >> 136) & MASK_8) != 0;
        v.canceled = ((st >> 144) & MASK_8) != 0;
    }

    function hasApproved(uint64 proposalId, bytes32 pubKey) external view override returns (bool) {
        uint8 sp1 = _pubKeyToSlotPlusOne[pubKey];
        if (sp1 == 0) return false;
        ProposalPacked storage p = _proposals[proposalId];
        uint64 pEpoch = uint64(p.metaWord);
        if (pEpoch == 0 || pEpoch != uint64(_config)) return false;
        unchecked {
            return (uint64(p.stateWord) & (uint64(1) << (sp1 - 1))) != 0;
        }
    }

    // =========================================================================
    // Assembly SHA-256 Domain Hashing (Zero `abi.encode` Allocations!)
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
            // sha256("") = 0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
            callsHash = 0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855;
        } else {
            uint256 basePtr;
            uint256 scratch;
            assembly ("memory-safe") {
                basePtr := mload(0x40)
                scratch := add(basePtr, shl(5, len))
                mstore(0x40, scratch)
            }
            for (uint256 i = 0; i < len;) {
                CallSpec calldata c = action.calls[i];
                address target = c.target;
                uint256 value = c.value;
                uint256 minGas = c.minGas;
                bytes calldata data = c.data;
                assembly ("memory-safe") {
                    // 1. dataHash = sha256(c.data)
                    calldatacopy(scratch, data.offset, data.length)
                    if iszero(staticcall(gas(), 2, scratch, data.length, 0x00, 32)) { revert(0, 0) }
                    let dataHash := mload(0x00)

                    // 2. callHash_i = sha256(TYPEHASH_CALL || target || value || minGas || dataHash)
                    mstore(scratch, typehashCall)
                    mstore(add(scratch, 32), target)
                    mstore(add(scratch, 64), value)
                    mstore(add(scratch, 96), minGas)
                    mstore(add(scratch, 128), dataHash)
                    if iszero(staticcall(gas(), 2, scratch, 160, add(basePtr, shl(5, i)), 32)) { revert(0, 0) }
                }
                unchecked {
                    ++i;
                }
            }
            assembly ("memory-safe") {
                if iszero(staticcall(gas(), 2, basePtr, shl(5, len), 0x00, 32)) { revert(0, 0) }
                callsHash := mload(0x00)
                // Restore free memory pointer cleanly
                mstore(0x40, basePtr)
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

    function proposalDigest(uint64 epoch, uint64 proposalId, bytes32 actionHash, uint64 deadline)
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

    function cancelDigest(uint64 epoch, uint64 proposalId, uint64 deadline) public view override returns (bytes32 d) {
        bytes32 sep = domainSeparator();
        bytes32 th = TYPEHASH_CANCEL;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, th)
            mstore(add(ptr, 32), sep)
            mstore(add(ptr, 64), epoch)
            mstore(add(ptr, 96), proposalId)
            mstore(add(ptr, 128), deadline)
            if iszero(staticcall(gas(), 2, ptr, 160, 0x00, 32)) { revert(0, 0) }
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

        uint256 nonces = _nonces;
        proposalId = uint64(nonces);
        if (expectedProposalId != proposalId) revert UnexpectedProposalId();

        _validateAction(action);
        bytes32 actionHash = hashAction(action);

        uint256 cfg = _config;
        uint64 epoch = uint64(cfg);
        uint8 sp1 = _pubKeyToSlotPlusOne[proposerProof.pubKey];
        if (sp1 == 0) revert SignerNotActive();

        bytes32 digest = proposalDigest(epoch, proposalId, actionHash, deadline);
        if (!_verifySingleSig(proposerProof.pubKey, digest, CTX_PROPOSAL_WORD, CTX_PROPOSAL_LEN, proposerProof.signature))
        {
            revert InvalidSignature();
        }

        // Increment nextProposalId in packed `_nonces`
        unchecked {
            _nonces = (nonces & ~MASK_64) | uint256(proposalId + 1);
        }

        uint64 bit;
        unchecked {
            bit = uint64(1) << (sp1 - 1);
        }
        uint8 thresh = uint8(cfg >> SHIFT_THRESHOLD);
        uint64 delay = uint64(cfg >> SHIFT_DELAY);
        uint64 readyAt = thresh == 1 ? uint64(block.timestamp) + delay : 0;

        ProposalPacked storage p = _proposals[proposalId];
        p.actionHash = actionHash;
        p.metaWord = uint256(epoch) | (uint256(deadline) << 64);
        p.stateWord = uint256(bit) | (uint256(readyAt) << 64) | (uint256(1) << 128);

        emit ProposalCreated(proposalId, epoch, actionHash, action.kind, deadline, proposerProof.pubKey);
        emit ProposalApproved(proposalId, epoch, proposerProof.pubKey, 1, readyAt);
    }

    function approve(uint64 proposalId, SignerProof calldata proof) external override nonReentrant {
        uint256 cfg = _config;
        uint64 curEpoch = uint64(cfg);

        ProposalPacked storage p = _proposals[proposalId];
        uint256 meta = p.metaWord;
        uint64 pEpoch = uint64(meta);
        if (pEpoch == 0) revert ProposalNotFound();

        uint256 st = p.stateWord;
        if (((st >> 136) & MASK_8) != 0) revert ProposalAlreadyExecuted();
        if (((st >> 144) & MASK_8) != 0) revert ProposalAlreadyCanceled();
        if (pEpoch != curEpoch) revert StaleEpoch();

        uint64 deadline = uint64(meta >> 64);
        if (block.timestamp > deadline) revert DeadlineExpired();

        uint8 sp1 = _pubKeyToSlotPlusOne[proof.pubKey];
        if (sp1 == 0) revert SignerNotActive();

        uint64 mask = uint64(st);
        uint64 bit;
        unchecked {
            bit = uint64(1) << (sp1 - 1);
        }
        if ((mask & bit) != 0) revert AlreadyApproved();

        bytes32 digest = proposalDigest(pEpoch, proposalId, p.actionHash, deadline);
        if (!_verifySingleSig(proof.pubKey, digest, CTX_PROPOSAL_WORD, CTX_PROPOSAL_LEN, proof.signature)) {
            revert InvalidSignature();
        }

        uint8 newCount;
        unchecked {
            newCount = uint8(st >> 128) + 1;
        }
        uint64 readyAt = uint64(st >> 64);
        if (readyAt == 0 && newCount >= uint8(cfg >> SHIFT_THRESHOLD)) {
            readyAt = uint64(block.timestamp) + uint64(cfg >> SHIFT_DELAY);
        }

        // Single SSTORE mutation for approvalMask, readyAt, and approvalCount!
        p.stateWord = uint256(mask | bit) | (uint256(readyAt) << 64) | (uint256(newCount) << 128);
        emit ProposalApproved(proposalId, pEpoch, proof.pubKey, newCount, readyAt);
    }

    function approveBatch(uint64 proposalId, SignerProof[] calldata proofs) external override nonReentrant {
        uint256 len = proofs.length;
        if (len == 0) revert InvalidProofCount();

        uint256 cfg = _config;
        uint64 curEpoch = uint64(cfg);

        ProposalPacked storage p = _proposals[proposalId];
        uint256 meta = p.metaWord;
        uint64 pEpoch = uint64(meta);
        if (pEpoch == 0) revert ProposalNotFound();

        uint256 st = p.stateWord;
        if (((st >> 136) & MASK_8) != 0) revert ProposalAlreadyExecuted();
        if (((st >> 144) & MASK_8) != 0) revert ProposalAlreadyCanceled();
        if (pEpoch != curEpoch) revert StaleEpoch();

        uint64 deadline = uint64(meta >> 64);
        if (block.timestamp > deadline) revert DeadlineExpired();

        bytes32 digest = proposalDigest(pEpoch, proposalId, p.actionHash, deadline);
        uint64 mask = uint64(st);
        uint64 readyAt = uint64(st >> 64);
        uint8 count = uint8(st >> 128);
        uint8 thresh = uint8(cfg >> SHIFT_THRESHOLD);
        uint64 delay = uint64(cfg >> SHIFT_DELAY);

        // Prepare single reusable ABI call buffer for all verifier calls in this batch!
        uint256 callBuf = _initVerifierCallBuf(digest, CTX_PROPOSAL_WORD, CTX_PROPOSAL_LEN);

        for (uint256 i = 0; i < len;) {
            bytes32 pk = proofs[i].pubKey;
            uint8 sp1 = _pubKeyToSlotPlusOne[pk];
            if (sp1 == 0) revert SignerNotActive();

            uint64 bit;
            unchecked {
                bit = uint64(1) << (sp1 - 1);
            }
            if ((mask & bit) != 0) revert AlreadyApproved();

            if (!_callVerifierWithBuf(callBuf, pk, proofs[i].signature)) {
                revert InvalidSignature();
            }

            mask |= bit;
            unchecked {
                ++count;
            }
            if (readyAt == 0 && count >= thresh) {
                readyAt = uint64(block.timestamp) + delay;
            }

            emit ProposalApproved(proposalId, pEpoch, pk, count, readyAt);
            unchecked {
                ++i;
            }
        }

        // Single SSTORE for the entire batch!
        p.stateWord = uint256(mask) | (uint256(readyAt) << 64) | (uint256(count) << 128);
    }

    function executeProposal(uint64 proposalId, Action calldata action) external override nonReentrant {
        uint256 cfg = _config;
        ProposalPacked storage p = _proposals[proposalId];
        uint256 meta = p.metaWord;
        uint64 pEpoch = uint64(meta);
        if (pEpoch == 0) revert ProposalNotFound();

        uint256 st = p.stateWord;
        if (((st >> 136) & MASK_8) != 0) revert ProposalAlreadyExecuted();
        if (((st >> 144) & MASK_8) != 0) revert ProposalAlreadyCanceled();
        if (pEpoch != uint64(cfg)) revert StaleEpoch();
        if (block.timestamp > uint64(meta >> 64)) revert DeadlineExpired();
        if (uint8(st >> 128) < uint8(cfg >> SHIFT_THRESHOLD)) revert InsufficientApprovals();
        uint64 readyAt = uint64(st >> 64);
        if (readyAt == 0 || block.timestamp < readyAt) revert TimelockNotElapsed();

        _validateAction(action);
        bytes32 actionHash = hashAction(action);
        if (actionHash != p.actionHash) revert ActionHashMismatch();

        // CEI: mark executed (single SSTORE) BEFORE external call
        p.stateWord = st | (uint256(1) << 136);

        _dispatchAction(action, cfg);
        emit ProposalExecuted(proposalId, pEpoch, actionHash);
    }

    function cancelProposal(uint64 proposalId, uint64 deadline, SignerProof[] calldata proofs)
        external
        override
        nonReentrant
    {
        if (deadline == 0) revert ZeroDeadline();
        if (block.timestamp > deadline) revert DeadlineExpired();

        uint256 cfg = _config;
        ProposalPacked storage p = _proposals[proposalId];
        uint256 meta = p.metaWord;
        uint64 pEpoch = uint64(meta);
        if (pEpoch == 0) revert ProposalNotFound();

        uint256 st = p.stateWord;
        if (((st >> 136) & MASK_8) != 0) revert ProposalAlreadyExecuted();
        if (((st >> 144) & MASK_8) != 0) revert ProposalAlreadyCanceled();
        if (pEpoch != uint64(cfg)) revert StaleEpoch();

        bytes32 digest = cancelDigest(pEpoch, proposalId, deadline);
        _verifyThresholdProofs(digest, CTX_CANCEL_WORD, CTX_CANCEL_LEN, uint8(cfg >> SHIFT_THRESHOLD), proofs);

        p.stateWord = st | (uint256(1) << 144);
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

        // CEI: consume directNonce BEFORE external call
        unchecked {
            _nonces = (nonces & ~(MASK_64 << SHIFT_DIRECT_NONCE)) | (uint256(nonce + 1) << SHIFT_DIRECT_NONCE);
        }

        _dispatchAction(action, cfg);
        emit DirectExecuted(nonce, epoch, actionHash);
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

        unchecked {
            _nonces = (nonces & ~(MASK_64 << SHIFT_PAUSE_NONCE)) | (uint256(nonce + 1) << SHIFT_PAUSE_NONCE);
        }
        _config = cfg | (uint256(1) << SHIFT_PAUSED);

        emit EmergencyPaused(nonce, epoch);
        emit PausedStateChanged(true);
    }

    // =========================================================================
    // EIP-1271 Post-Quantum Smart-Contract Signature Verification
    // =========================================================================

    function isValidSignature(bytes32 hash, bytes calldata signature) external view override returns (bytes4) {
        uint256 cfg = _config;
        if (((cfg >> SHIFT_PAUSED) & MASK_8) != 0) return EIP1271_INVALID;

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
                bit = uint64(1) << (sp1 - 1);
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
    // Zero-Allocation Assembly Verifier Call Engine
    // =========================================================================

    /// @dev Initializes ONE reusable 8,100-byte ABI call buffer for `VERIFIER.verifyDigest32`
    ///      at the free memory pointer (without expanding memory repeatedly across a loop).
    function _initVerifierCallBuf(bytes32 digest, bytes32 ctxWord, uint256 ctxLen)
        internal
        pure
        returns (uint256 buf)
    {
        bytes4 sel = VERIFY_DIGEST32_SELECTOR;
        assembly ("memory-safe") {
            buf := mload(0x40)
            mstore(buf, sel)
            // buf + 0x04 = publicKey (written per signature)
            mstore(add(buf, 0x24), digest)
            mstore(add(buf, 0x44), 0x80) // offset to ctx
            mstore(add(buf, 0x64), 0xc0) // offset to signature (ctx is always <= 32 bytes -> 64B slot)
            mstore(add(buf, 0x84), ctxLen)
            mstore(add(buf, 0xa4), ctxWord)
            mstore(add(buf, 0xc4), 7856) // SLH_SIG_BYTES
            // Zero the 16-byte ABI right-padding tail after 7856 bytes (7856 = 245*32 + 16)
            mstore(add(buf, 8084), 0)
            // Reserve buffer cleanly on free memory pointer so subsequent Solidity code never collides
            mstore(0x40, add(buf, 8128))
        }
    }

    function _callVerifierWithBuf(uint256 buf, bytes32 pk, bytes calldata sig) internal view returns (bool ok) {
        if (sig.length != SLH_SIG_BYTES) return false;
        address verifier = address(VERIFIER);
        assembly ("memory-safe") {
            mstore(add(buf, 0x04), pk)
            calldatacopy(add(buf, 0xe4), sig.offset, 7856)
            // Total ABI payload = 0xe4 (228) + 7872 (padded 7856) = 8100 bytes
            let success := staticcall(gas(), verifier, buf, 8100, 0x00, 32)
            // Never swallow verifier OOG/reverts (prevents gas-starvation false negatives)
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

    function _verifySingleSig(bytes32 pk, bytes32 digest, bytes32 ctxWord, uint256 ctxLen, bytes calldata sig)
        internal
        view
        returns (bool)
    {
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
        uint256 callBuf = _initVerifierCallBuf(digest, ctxWord, ctxLen);
        uint64 seenMask = 0;

        for (uint256 i = 0; i < required;) {
            bytes32 pk = proofs[i].pubKey;
            uint8 sp1 = _pubKeyToSlotPlusOne[pk];
            if (sp1 == 0) revert SignerNotActive();

            uint64 bit;
            unchecked {
                bit = uint64(1) << (sp1 - 1);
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
        if (c.minGas > 0) {
            if (gasleft() < c.minGas + (c.minGas / 63) + 256) {
                revert InsufficientGasForCall();
            }
        }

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

    function _addSigner(bytes32 newPubKey, uint256 cfg) internal {
        if (newPubKey == bytes32(0)) revert ZeroPubKey();
        if (_pubKeyToSlotPlusOne[newPubKey] != 0) revert SignerAlreadyActive();
        uint8 count = uint8(cfg >> SHIFT_SIGNER_COUNT);
        if (count >= MAX_SIGNERS) revert SignerLimitReached();

        uint64 mask = uint64(cfg >> SHIFT_SLOT_MASK);
        uint8 freeSlot = _ctz64(~mask);

        _slotToPubKey[freeSlot] = newPubKey;
        unchecked {
            _pubKeyToSlotPlusOne[newPubKey] = freeSlot + 1;
            uint64 newMask = mask | (uint64(1) << freeSlot);
            uint64 newEpoch = uint64(cfg) + 1;
            uint256 nextCfg = (cfg & ~MASK_64) | uint256(newEpoch);
            nextCfg = (nextCfg & ~(MASK_8 << SHIFT_SIGNER_COUNT)) | (uint256(count + 1) << SHIFT_SIGNER_COUNT);
            nextCfg = (nextCfg & ~(MASK_64 << SHIFT_SLOT_MASK)) | (uint256(newMask) << SHIFT_SLOT_MASK);
            _config = nextCfg;
            emit SignerAdded(newPubKey, freeSlot, newEpoch);
        }
    }

    function _removeSigner(bytes32 oldPubKey, uint256 cfg) internal {
        uint8 sp1 = _pubKeyToSlotPlusOne[oldPubKey];
        if (sp1 == 0) revert SignerNotActive();
        uint8 count = uint8(cfg >> SHIFT_SIGNER_COUNT);
        uint8 thresh = uint8(cfg >> SHIFT_THRESHOLD);
        if (count - 1 < thresh) revert InvalidThreshold();

        unchecked {
            uint8 slot = sp1 - 1;
            delete _slotToPubKey[slot];
            delete _pubKeyToSlotPlusOne[oldPubKey];

            uint64 newMask = uint64(cfg >> SHIFT_SLOT_MASK) & ~(uint64(1) << slot);
            uint64 newEpoch = uint64(cfg) + 1;
            uint256 nextCfg = (cfg & ~MASK_64) | uint256(newEpoch);
            nextCfg = (nextCfg & ~(MASK_8 << SHIFT_SIGNER_COUNT)) | (uint256(count - 1) << SHIFT_SIGNER_COUNT);
            nextCfg = (nextCfg & ~(MASK_64 << SHIFT_SLOT_MASK)) | (uint256(newMask) << SHIFT_SLOT_MASK);
            _config = nextCfg;
            emit SignerRemoved(oldPubKey, slot, newEpoch);
        }
    }

    function _replaceSigner(bytes32 oldPubKey, bytes32 newPubKey, uint256 cfg) internal {
        if (newPubKey == bytes32(0)) revert ZeroPubKey();
        uint8 sp1 = _pubKeyToSlotPlusOne[oldPubKey];
        if (sp1 == 0) revert SignerNotActive();
        if (_pubKeyToSlotPlusOne[newPubKey] != 0) revert SignerAlreadyActive();

        unchecked {
            uint8 slot = sp1 - 1;
            delete _pubKeyToSlotPlusOne[oldPubKey];
            _slotToPubKey[slot] = newPubKey;
            _pubKeyToSlotPlusOne[newPubKey] = sp1;

            uint64 newEpoch = uint64(cfg) + 1;
            _config = (cfg & ~MASK_64) | uint256(newEpoch);
            emit SignerReplaced(oldPubKey, newPubKey, slot, newEpoch);
        }
    }

    function _setThreshold(uint8 newThreshold, uint256 cfg) internal {
        uint8 count = uint8(cfg >> SHIFT_SIGNER_COUNT);
        uint8 pThresh = uint8(cfg >> SHIFT_PAUSE_THRESH);
        if (newThreshold == 0 || newThreshold > count) revert InvalidThreshold();
        if (pThresh > newThreshold) revert InvalidPauseThreshold();

        uint8 oldThreshold = uint8(cfg >> SHIFT_THRESHOLD);
        unchecked {
            uint64 newEpoch = uint64(cfg) + 1;
            uint256 nextCfg = (cfg & ~MASK_64) | uint256(newEpoch);
            nextCfg = (nextCfg & ~(MASK_8 << SHIFT_THRESHOLD)) | (uint256(newThreshold) << SHIFT_THRESHOLD);
            _config = nextCfg;
            emit ThresholdUpdated(oldThreshold, newThreshold, newEpoch);
        }
    }

    function _setPauseThreshold(uint8 newPauseThreshold, uint256 cfg) internal {
        uint8 thresh = uint8(cfg >> SHIFT_THRESHOLD);
        if (newPauseThreshold == 0 || newPauseThreshold > thresh) revert InvalidPauseThreshold();

        uint8 oldPauseThreshold = uint8(cfg >> SHIFT_PAUSE_THRESH);
        unchecked {
            uint64 newEpoch = uint64(cfg) + 1;
            uint256 nextCfg = (cfg & ~MASK_64) | uint256(newEpoch);
            nextCfg = (nextCfg & ~(MASK_8 << SHIFT_PAUSE_THRESH)) | (uint256(newPauseThreshold) << SHIFT_PAUSE_THRESH);
            _config = nextCfg;
            emit PauseThresholdUpdated(oldPauseThreshold, newPauseThreshold, newEpoch);
        }
    }

    /// @dev O(log 64) count-trailing-zeros on a non-zero uint64 bitmask.
    function _ctz64(uint64 x) internal pure returns (uint8 r) {
        assembly {
            if iszero(x) { revert(0, 0) }
            // Isolate lowest set bit: x & -x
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
