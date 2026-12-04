// SPDX-License-Identifier: MIT
pragma solidity ^0.8.39;

import {ISLHDSAVerifier} from "./interfaces/ISLHDSAVerifier.sol";
import {IPQMultisigWallet} from "./interfaces/IPQMultisigWallet.sol";
import {PQMultisigWalletOptimized} from "./optimized/PQMultisigWalletOptimized.sol";

/// @title PQMultisigFactory
/// @notice Deterministic CREATE2 factory for deploying immutable zero-ECDSA SLH-DSA-SHA2-128s
///         multisig wallets (`PQMultisigWalletOptimized`).
/// @dev Validates wallet configuration invariants inside `predictAddress` as well as `deployWallet`
///      so callers cannot pre-fund counterfactual addresses for undeployable parameters.
contract PQMultisigFactory {
    uint8 internal constant MAX_SIGNERS = 64;
    uint8 internal constant MAX_PAUSE_THRESHOLD = 16;
    uint64 internal constant MAX_EXECUTION_DELAY = 30 days;

    event WalletDeployed(
        address indexed wallet,
        address indexed verifier,
        bytes32 salt,
        uint8 threshold,
        uint8 pauseThreshold,
        uint64 executionDelay
    );

    /// @notice Deploy an immutable heavily assembly-optimized PQMultisigWalletOptimized via CREATE2.
    function deployWallet(
        ISLHDSAVerifier verifier,
        bytes32[] calldata initialSigners,
        uint8 threshold,
        uint8 pauseThreshold,
        uint64 executionDelay,
        bytes32 userSalt
    ) external returns (address wallet) {
        _validateConfig(verifier, initialSigners, threshold, pauseThreshold, executionDelay);

        bytes32 salt = _deriveSalt(verifier, initialSigners, threshold, pauseThreshold, executionDelay, userSalt);
        wallet = address(
            new PQMultisigWalletOptimized{salt: salt}(
                verifier, initialSigners, threshold, pauseThreshold, executionDelay
            )
        );
        emit WalletDeployed(wallet, address(verifier), salt, threshold, pauseThreshold, executionDelay);
    }

    /// @notice Predict the deterministic CREATE2 address for a validated wallet configuration.
    function predictAddress(
        ISLHDSAVerifier verifier,
        bytes32[] calldata initialSigners,
        uint8 threshold,
        uint8 pauseThreshold,
        uint64 executionDelay,
        bytes32 userSalt
    ) external view returns (address predicted) {
        _validateConfig(verifier, initialSigners, threshold, pauseThreshold, executionDelay);

        bytes32 salt = _deriveSalt(verifier, initialSigners, threshold, pauseThreshold, executionDelay, userSalt);
        bytes memory initCode = bytes.concat(
            type(PQMultisigWalletOptimized).creationCode,
            abi.encode(verifier, initialSigners, threshold, pauseThreshold, executionDelay)
        );
        bytes32 initHash = keccak256(initCode);
        predicted = address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, initHash)))));
    }

    function _validateConfig(
        ISLHDSAVerifier verifier,
        bytes32[] calldata initialSigners,
        uint8 threshold,
        uint8 pauseThreshold,
        uint64 executionDelay
    ) internal view {
        address v = address(verifier);
        if (v == address(0)) revert IPQMultisigWallet.InvalidVerifier();
        uint256 codeLen;
        uint256 prefix2;
        assembly ("memory-safe") {
            codeLen := extcodesize(v)
            if gt(codeLen, 1) {
                extcodecopy(v, 0x00, 0, 2)
                prefix2 := shr(240, mload(0x00))
            }
        }
        if (codeLen == 0 || prefix2 == 0xef01) revert IPQMultisigWallet.InvalidVerifier();
        uint256 count = initialSigners.length;
        if (count == 0 || count > MAX_SIGNERS) revert IPQMultisigWallet.InvalidSignerSet();
        if (threshold == 0 || threshold > count) revert IPQMultisigWallet.InvalidThreshold();
        if (pauseThreshold == 0 || pauseThreshold > threshold || pauseThreshold > MAX_PAUSE_THRESHOLD) {
            revert IPQMultisigWallet.InvalidPauseThreshold();
        }
        if (executionDelay > MAX_EXECUTION_DELAY) revert IPQMultisigWallet.InvalidExecutionDelay();

        for (uint256 i = 0; i < count;) {
            bytes32 pk = initialSigners[i];
            if (pk == bytes32(0)) revert IPQMultisigWallet.ZeroPubKey();
            for (uint256 j = 0; j < i;) {
                if (initialSigners[j] == pk) revert IPQMultisigWallet.DuplicateSigner();
                unchecked {
                    ++j;
                }
            }
            unchecked {
                ++i;
            }
        }
    }

    function _deriveSalt(
        ISLHDSAVerifier verifier,
        bytes32[] calldata initialSigners,
        uint8 threshold,
        uint8 pauseThreshold,
        uint64 executionDelay,
        bytes32 userSalt
    ) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(address(verifier), initialSigners, threshold, pauseThreshold, executionDelay, userSalt)
        );
    }
}
