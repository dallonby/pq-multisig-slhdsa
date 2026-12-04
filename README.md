# PQMultisig — Safe & Secure by Design Post-Quantum EVM Multisig (NIST FIPS 205 SLH-DSA-SHA2-128s)

A standalone, **zero-ECDSA** post-quantum EVM multisig wallet using **NIST FIPS 205 `SLH-DSA-SHA2-128s`** (Stateless Hash-Based Digital Signature Algorithm, NIST Security Category 1) exclusively for authentication and access control.

Implemented in **two behaviorally identical tiers**, compiled with Paradigm's **Solar** compiler in Foundry (`solar:0.3.1`), and cross-validated against **official NIST FIPS 205 ACVP test vectors**, differential fuzzing, adversarial exploit tests, and stateful Foundry invariants:

1. **Clean Solidity POC (Reference Spec)**:
   - `src/poc/SLHDSASha2_128sReference.sol` — textbook, zero-assembly FIPS 205 verifier.
   - `src/poc/PQMultisigWalletPOC.sol` — ultra-readable audit-first multisig wallet.
2. **Heavily Assembly-Optimized Production Contracts**:
   - `src/optimized/SLHDSASha2_128sOptimized.sol` — static <1 KB scratchpad Yul verifier with branchless direct-destination Merkle routing, single-`mstore` compressed `ADRS^c` updates, SWAR WOTS+ checksums, and fully unrolled WOTS+/FORS/XMSS hot paths (**~4.46× faster** than POC).
   - `src/optimized/PQMultisigWalletOptimized.sol` — single-slot packed configuration + reentrancy lock, single-SSTORE proposal mutations, zero-allocation SHA-256 domain hashing, and reusable ABI buffer for external verifier calls (**~4.04× faster** than POC).

## Benchmarks (Solar 0.8.39, EVM `cancun`)

| Operation | Clean Solidity POC | Assembly-Optimized | Improvement |
|---|---:|---:|---:|
| NIST ACVP `sigVer` (28/28 vectors, avg valid) | 2,766,767 gas | **620,273 gas** | **4.46× (-77.6%)** |
| NIST ACVP `sigGen` (28/28 vectors, avg valid) | 2,955,029 gas | **764,744 gas** | **3.86× (-74.1%)** |
| `propose` (1 SLH-DSA sig + proposal creation) | 2,863,286 gas | **818,978 gas** | **3.50× (-71.4%)** |
| `approve` (1 SLH-DSA sig + 1 SSTORE) | 2,961,153 gas | **761,095 gas** | **3.89× (-74.3%)** |
| `executeProposal` (1 ETH + external call) | 128,083 gas | **68,829 gas** | **1.86× (-46.3%)** |
| `executeDirect` (2-of-3 atomic batch) | 5,831,274 gas | **1,444,573 gas** | **4.04× (-75.2%)** |
| EIP-1271 `isValidSignature` (2-of-3 packed) | 5,262,103 gas | **1,209,518 gas** | **4.35× (-77.0%)** |

*(Runtime bytecode sizes: `SLHDSASha2_128sOptimized` = 5,003 B, `PQMultisigWalletOptimized` = 10,094 B, `PQMultisigFactory` = 11.4 KB — all far below the 24,576 B EIP-170 cap.)*

## Security-by-Design Guarantees

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the complete threat matrix and formal invariants (`INV-1`–`INV-9`):

- **Zero ECDSA**: `ecrecover` is absent; `msg.sender` holds zero signing or access authority. Any untrusted relayer may pay gas.
- **Immutable Vault**: No proxy, no upgradeability, no `delegatecall`, no `selfdestruct`, no forwarding `fallback()`. `VERIFIER` is `immutable`.
- **Hard Governance Separation**: External `CALL` / `BATCH_CALL` strictly forbid `target == address(this)` and `target == address(0)`. Governance changes (`ADD_SIGNER`, `REMOVE_SIGNER`, `REPLACE_SIGNER`, `SET_THRESHOLD`, `SET_PAUSE_THRESHOLD`, `SET_EXECUTION_DELAY`, `SET_PAUSED`) are explicitly typed and validated for zero unused fields.
- **Strict Cryptographic Domain Separation**: Distinct FIPS 205 Pure SLH-DSA `ctx` strings (`PQMultisig:v1:Proposal`, `Direct`, `Cancel`, `EmergencyPause`, `ERC1271`) + SHA-256 typehashes binding dynamic `block.chainid`, `address(this)`, `signerEpoch`, `nonce`/`proposalId`, `deadline`, and `actionHash`.
- **Epoch Invalidation**: Every signer-set or threshold mutation increments `signerEpoch`, atomically invalidating all prior-epoch pending proposals and signatures.
- **Anti-Duplicate Slot Bitmask**: Approvals deduplicate by signer slot (`uint64`), neutralizing re-randomized SLH-DSA signature reuse by the same signer.
- **Dual Execution Modes**: Staged async proposals (up to 64 signers + optional `executionDelay` timelock) and atomic single-tx `executeDirect` (strictly disabled when `executionDelay > 0`).
- **Non-Brickable Emergency Pause**: `emergencyPause` halts outgoing calls and EIP-1271 immediately while keeping full-quorum governance (`REMOVE_SIGNER`, `REPLACE_SIGNER`, `SET_PAUSED(0)`) live.
- **EVM Execution Hardening**: Storage reentrancy lock, strict Checks-Effects-Interactions, all-or-nothing atomic revert, EIP-150 `minGas` guard, returnbomb-capped revert bubbling (1,024 B), and OOG-reverting precompile checks inside the verifier.

## Repository Structure

```text
├── foundry.toml                                 # Configured with solc = "solar:0.3.1"
├── docs/THREAT_MODEL.md                         # Security architecture, threat matrix & formal invariants
├── src/
│   ├── interfaces/
│   │   ├── ISLHDSAVerifier.sol                  # FIPS 205 verifier interface
│   │   └── IPQMultisigWallet.sol                # Shared wallet interface, types, events, errors
│   ├── poc/
│   │   ├── SLHDSASha2_128sReference.sol         # Clean Solidity POC verifier
│   │   └── PQMultisigWalletPOC.sol              # Clean Solidity POC multisig wallet
│   ├── optimized/
│   │   ├── SLHDSASha2_128sOptimized.sol         # Heavily assembly-optimized FIPS 205 verifier
│   │   └── PQMultisigWalletOptimized.sol        # Heavily assembly-optimized multisig wallet
│   └── PQMultisigFactory.sol                    # Deterministic CREATE2 factory
├── script/Deploy.s.sol                          # Foundry deployment script
├── tools/
│   ├── slhdsa_128s.py                           # Zero-dependency Python FIPS 205 SLH-DSA-SHA2-128s library
│   ├── pq_multisig_cli.py                       # Off-chain keygen, digest, signing & verification CLI
│   ├── verify_acvp.py                           # Official NIST ACVP validator (66/66 vectors)
│   └── generate_test_fixtures.py                # Deterministic real-SLH-DSA Foundry fixture generator
└── test/
    ├── SLHDSAAcvp.t.sol                         # 56 NIST ACVP vectors + differential fuzz + OOG safety
    ├── PQMultisigSecurity.t.sol                 # End-to-end real SLH-DSA flows + adversarial attacks + gas
    ├── PQMultisigInvariant.t.sol                # Stateful differential invariant fuzzing (POC == Optimized)
    └── vectors/
        ├── acvp/                                # Official NIST ACVP FIPS 205 SLH-DSA-SHA2-128s JSON vectors
        └── multisig_fixtures.json               # Pre-signed real SLH-DSA multisig test vectors
```

## Quick Start

```bash
# 1. Build with Foundry + Solar compiler (Foundry >= v1.9.0)
forge build --sizes

# 2. Run the complete test suite (NIST ACVP, differential fuzz, adversarial security, invariants)
forge test -vv --gas-limit 1000000000

# 3. Validate Python FIPS 205 reference against all 66 official NIST ACVP vectors
python3 tools/verify_acvp.py

# 4. Generate a fresh post-quantum SLH-DSA-SHA2-128s signer keypair & sign a digest
python3 tools/pq_multisig_cli.py keygen --out signer0.json
python3 tools/pq_multisig_cli.py sign --keyfile signer0.json --digest 0x... --context direct
```
