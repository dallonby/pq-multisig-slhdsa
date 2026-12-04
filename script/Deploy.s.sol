// SPDX-License-Identifier: MIT
pragma solidity ^0.8.39;

import {Script, console2} from "forge-std/Script.sol";
import {SLHDSASha2_128sOptimized} from "../src/optimized/SLHDSASha2_128sOptimized.sol";
import {PQMultisigFactory} from "../src/PQMultisigFactory.sol";

/// @title DeployPQMultisig
/// @notice Deterministic deployment script for the assembly-optimized FIPS 205 SLH-DSA-SHA2-128s
///         verifier and `PQMultisigFactory`.
contract DeployPQMultisig is Script {
    function run() external {
        vm.startBroadcast();

        SLHDSASha2_128sOptimized verifier = new SLHDSASha2_128sOptimized();
        PQMultisigFactory factory = new PQMultisigFactory();

        console2.log("SLHDSASha2_128sOptimized deployed:", address(verifier));
        console2.log("PQMultisigFactory deployed:       ", address(factory));

        vm.stopBroadcast();
    }
}
