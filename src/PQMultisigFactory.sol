// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ISLHDSAVerifier} from "./interfaces/ISLHDSAVerifier.sol";
import {PQMultisigWalletOptimized} from "./optimized/PQMultisigWalletOptimized.sol";

/// @title PQMultisigFactory
/// @notice Deterministic CREATE2 factory for deploying immutable zero-ECDSA SLH-DSA-SHA2-128s
///         multisig wallets (`PQMultisigWalletOptimized`).
contract PQMultisigFactory {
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
        bytes32 salt = _deriveSalt(verifier, initialSigners, threshold, pauseThreshold, executionDelay, userSalt);
        wallet = address(
            new PQMultisigWalletOptimized{salt: salt}(
                verifier, initialSigners, threshold, pauseThreshold, executionDelay
            )
        );
        emit WalletDeployed(wallet, address(verifier), salt, threshold, pauseThreshold, executionDelay);
    }

    /// @notice Predict the deterministic CREATE2 address for a wallet configuration.
    function predictAddress(
        ISLHDSAVerifier verifier,
        bytes32[] calldata initialSigners,
        uint8 threshold,
        uint8 pauseThreshold,
        uint64 executionDelay,
        bytes32 userSalt
    ) external view returns (address predicted) {
        bytes32 salt = _deriveSalt(verifier, initialSigners, threshold, pauseThreshold, executionDelay, userSalt);
        bytes memory initCode = abi.encodePacked(
            type(PQMultisigWalletOptimized).creationCode,
            abi.encode(verifier, initialSigners, threshold, pauseThreshold, executionDelay)
        );
        bytes32 initHash = keccak256(initCode);
        predicted = address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, initHash)))));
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
