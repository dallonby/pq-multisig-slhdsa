# PQMultisig — Safe & Secure by Design Post-Quantum EVM Multisig (NIST FIPS 205 SLH-DSA-SHA2-128s)

A standalone, **zero-ECDSA** post-quantum EVM multisig wallet using **NIST FIPS 205 `SLH-DSA-SHA2-128s`** (Stateless Hash-Based Digital Signature Algorithm, NIST Security Category 1) exclusively for authentication and access control.

Implemented in **two behaviorally identical tiers**, compiled and cross-verified under both Paradigm's **Solar** compiler (`solar:0.3.1`) and **`solc 0.8.39 --via-ir`**, and hardened through a **5-agent adversarial red-team audit** (4 specialist subagents + independent adversarial audit), **NIST FIPS 205 ACVP test vectors**, differential fuzzing, and stateful Foundry invariants:

1. **Clean Solidity POC (Reference Spec)**:
   - `src/poc/SLHDSASha2_128sReference.sol` — textbook, zero-assembly FIPS 205 verifier.
   - `src/poc/PQMultisigWalletPOC.sol` — ultra-readable audit-first multisig wallet.
2. **Heavily Assembly-Optimized Production Contracts**:
   - `src/optimized/SLHDSASha2_128sOptimized.sol` — static <1 KB scratchpad Yul verifier (for `verifyDigest32`/core verification) with branchless direct-destination Merkle routing, single-`mstore` compressed `ADRS^c` updates, SWAR WOTS+ checksums, and fully unrolled WOTS+/FORS/XMSS hot paths (**~4.46× faster** than POC).
   - `src/optimized/PQMultisigWalletOptimized.sol` — single-slot packed configuration + reentrancy lock, single-SSTORE proposal mutations, strict `"memory-safe"` assembly SHA-256 domain hashing, and reusable ABI buffer for external verifier calls (**~4.0× faster** than POC).

## Security-by-Design Guarantees (Red-Team Hardened)

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the complete threat matrix and formal invariants:

- **Zero ECDSA**: `ecrecover` is absent; `msg.sender` holds zero signing or access authority. Any untrusted relayer may pay gas.
- **Immutable Vault & Verifier Codehash Pinning**: No proxy, no upgradeability, no `delegatecall`, no `selfdestruct`, no forwarding `fallback()`. `VERIFIER` is `immutable`, rejects EIP-7702 (`0xef01`) delegated EOAs at construction/factory, and checks immutable `VERIFIER_CODEHASH` before every verification (while still fully supporting EIP-7702 delegated user wallets as call targets and relayers).
- **Content-Addressed Proposals (`bytes32 proposalId`) + Idempotent `propose`**: Proposal IDs derive deterministically from `(domainSeparator, epoch, actionHash, deadline, salt)` rather than a shared global counter—eliminating single-signer front-running DoS on timelocked vaults. Even mempool front-running with an identical salt seamlessly degrades into an approval.
- **Idempotent Batch Approvals & Staged Cancellation (`approveBatch` / `approveCancel` / `approveCancelBatch`)**: Scales timelocked proposal approval and cancellation up to `64-of-64` signers (1 SLH-DSA sig per tx) with mempool front-run immunity (`initialMask` idempotency and clean early exit on cancellation quorum) alongside single-tx `cancelProposal`.
- **Hard Governance Isolation & Watchtower Integrity**: External `CALL` / `BATCH_CALL` forbid `target == address(this)` and `target == address(0)`. Governance changes (`ADD_SIGNER`, `REMOVE_SIGNER`, `REPLACE_SIGNER`, `SET_THRESHOLD`, `SET_PAUSE_THRESHOLD`, `SET_EXECUTION_DELAY`, `SET_PAUSED`) are explicitly typed with zero unused fields, and full `Action` payloads are emitted in `ProposalCreated` / `DirectExecuted` logs so watchtowers never depend on raw calldata decoding.
- **Strict Cryptographic Domain Separation**: Distinct FIPS 205 Pure SLH-DSA `ctx` strings (`PQMultisig:v1:Proposal`, `Direct`, `Cancel`, `EmergencyPause`, `ERC1271`) + SHA-256 typehashes binding dynamic `block.chainid`, `address(this)`, `signerEpoch`, `proposalId`/nonces, `deadline`, and `actionHash`.
- **Epoch Invalidation & Slot-Bitmask Deduplication**: Every signer-set or threshold mutation increments `signerEpoch`, atomically invalidating all prior-epoch pending proposals and signatures. Approvals deduplicate by signer slot (`uint64`), neutralizing re-randomized SLH-DSA signature reuse.
- **Non-Brickable Emergency Pause**: `emergencyPause` halts outgoing calls and EIP-1271 immediately while keeping full-quorum governance (`REMOVE_SIGNER`, `REPLACE_SIGNER`, `SET_PAUSED(0)`) live. Always execute `REMOVE_SIGNER`/`REPLACE_SIGNER` **before** `SET_PAUSED(0)` during incident recovery.
- **EVM Execution Hardening & Fork Resilience (Glamsterdam-Ready)**: Storage reentrancy lock, strict Checks-Effects-Interactions, all-or-nothing atomic revert, fork-agnostic post-`calldatacopy` + dynamic target/EIP-7702 account-warming `minPreCallGas` pre-`CALL` guard with **zero hardcoded opcode gas prices** (resilient to Glamsterdam EIP-8037/8038/7904/2780 repricings and L2 gas schedules), 1,024-byte capped returnbomb defense, explicit `quorumReached` flag, and OOG-reverting precompile/verifier checks.
- **Hardened Off-Chain CLI & Secret Hygiene**: Atomic `0o600` `O_EXCL | O_NOFOLLOW` keyfile creation, mode enforcement on read, structured anti-blind-signing `sign-action` + digest subcommands, SHA-pinned Gitleaks CI scanning with SHA-256 integrity locks on allowlisted NIST ACVP vectors, and local pre-commit hook.

## Quick Start

```bash
# 1. Build with Foundry + Solar compiler (default) or Solc 0.8.39 --via-ir
forge build --sizes
FOUNDRY_PROFILE=solc forge build --sizes

# 2. Run the complete test suite under BOTH Solar 0.3.1 and Solc 0.8.39 --via-ir
forge test -vv --gas-limit 1000000000
FOUNDRY_PROFILE=solc forge test -vv --gas-limit 1000000000

# 3. Validate Python FIPS 205 reference against all 66 official NIST ACVP vectors
python3 -O tools/verify_acvp.py

# 4. Generate a fresh post-quantum keypair (atomic 0600, O_EXCL) & sign a structured Action JSON
python3 tools/pq_multisig_cli.py keygen --out signer0.json
python3 tools/pq_multisig_cli.py sign-action \
  --keyfile signer0.json --action-file action.json \
  --mode proposal --chain-id 1 --wallet 0x... --epoch 1 --deadline 1800000000 --salt 0x...
```
