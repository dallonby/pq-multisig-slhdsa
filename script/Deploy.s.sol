// SPDX-License-Identifier: MIT
pragma solidity ^0.8.39;

import {Script, console2} from "forge-std/Script.sol";
import {SLHDSASha2_128sOptimized} from "../src/optimized/SLHDSASha2_128sOptimized.sol";
import {PQMultisigFactory} from "../src/PQMultisigFactory.sol";

/// @title DeployPQMultisig
/// @notice Idempotent, deterministic CREATE2 deployment script for the shared stateless
///         `SLHDSASha2_128sOptimized` verifier and `PQMultisigFactory`.
/// @dev Uses salt `bytes32(0)` through Foundry's universal CREATE2 deployer
///      (`0x4e59b44847b379578588920cA78FbF26c0B4956C`) so identical compiler profiles yield the
///      exact same canonical addresses on Ethereum Mainnet, Base, Arbitrum, Optimism, and testnets.
contract DeployPQMultisig is Script {
    address internal constant CREATE2_DEPLOYER = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    bytes32 internal constant CANONICAL_SALT = bytes32(0);

    function predictAddresses() public pure returns (address verifierAddr, address factoryAddr) {
        verifierAddr = _predictCreate2(type(SLHDSASha2_128sOptimized).creationCode);
        factoryAddr = _predictCreate2(type(PQMultisigFactory).creationCode);
    }

    function run() external {
        (address predictedVerifier, address predictedFactory) = predictAddresses();

        vm.startBroadcast();

        address verifierAddr = predictedVerifier;
        if (verifierAddr.code.length == 0) {
            verifierAddr = address(new SLHDSASha2_128sOptimized{salt: CANONICAL_SALT}());
        }
        require(verifierAddr == predictedVerifier, "Unexpected verifier CREATE2 address");

        address factoryAddr = predictedFactory;
        if (factoryAddr.code.length == 0) {
            factoryAddr = address(new PQMultisigFactory{salt: CANONICAL_SALT}());
        }
        require(factoryAddr == predictedFactory, "Unexpected factory CREATE2 address");

        vm.stopBroadcast();

        console2.log("SLHDSASha2_128sOptimized:", verifierAddr);
        console2.logBytes32(verifierAddr.codehash);
        console2.log("PQMultisigFactory:       ", factoryAddr);
        console2.logBytes32(factoryAddr.codehash);
    }

    function _predictCreate2(bytes memory initCode) internal pure returns (address) {
        bytes32 hash = keccak256(
            abi.encodePacked(bytes1(0xff), CREATE2_DEPLOYER, CANONICAL_SALT, keccak256(initCode))
        );
        return address(uint160(uint256(hash)));
    }
}
