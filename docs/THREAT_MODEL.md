# PQMultisig (SLH-DSA-SHA2-128s) — Security Architecture & Threat Model

## 1. Security Goals (Authentication & Access Control)
This project implements a **standalone, zero-ECDSA, post-quantum EVM multisig wallet** whose entire authentication and access-control root of trust is **NIST FIPS 205 `SLH-DSA-SHA2-128s`** (stateless hash-based signatures, NIST Category 1 — 128-bit post-quantum security relying solely on SHA-256).

### Core Design Principles
1. **Zero ECDSA / Zero `msg.sender` Trust**:
   - `ecrecover` is completely absent from the codebase.
   - `msg.sender` has **zero** authorization or authentication power. Any untrusted relayer or EOA may pay gas to broadcast signed payloads.
   - Even proposal creation (`propose`) requires a valid SLH-DSA signature from an active signer, preventing unauthenticated storage spam and DoS.
2. **Minimal Trusted Computing Base (Immutable Vault)**:
   - No proxy pattern, no upgradeability, no `delegatecall`, no `selfdestruct`, no arbitrary `fallback` forwarding, no external module hooks.
   - The SLH-DSA verifier address (`VERIFIER`) is `immutable` and verified to have non-empty runtime code at construction.
   - Key rotation, threshold changes, and emergency pause are built in as strongly-typed governance actions; migrating to a future algorithm or verifier version is done via explicit quorum-approved asset transfer to a newly deployed vault.
3. **Strict Cryptographic Domain Separation (FIPS 205 Pure Mode + SHA-256)**:
   - Every signature is verified under **FIPS 205 Algorithm 24 (`slh_verify`) Pure SLH-DSA** with distinct versioned context strings (`ctx`):
     - `PQMultisig:v1:Proposal` — creating or approving a staged proposal
     - `PQMultisig:v1:Direct` — single-transaction atomic execution (`executionDelay == 0` only)
     - `PQMultisig:v1:Cancel` — quorum cancellation of a pending proposal
     - `PQMultisig:v1:EmergencyPause` — immediate circuit-breaker pause
     - `PQMultisig:v1:ERC1271` — EIP-1271 off-chain signature verification
   - Every signed 32-byte message digest `M` uses SHA-256 over canonical ABI-encoded structured fields (no `abi.encodePacked` collisions), dynamically binding:
     - `block.chainid` (recomputed at call time — protects against chain forks)
     - `address(this)` (protects against cross-wallet replay)
     - `signerEpoch` (monotonically incremented on every signer-set or threshold change — atomically invalidates all stale proposals and in-flight signatures)
     - `proposalId` or `directNonce` or `pauseNonce` (strict replay protection)
     - `deadline` (mandatory non-zero expiration on all wallet actions)
     - `actionHash` (canonical SHA-256 commitment to `ProposalKind` and all typed parameters)
4. **Hard Separation Between External Calls and Governance**:
   - External calls (`CALL`, `BATCH_CALL`) **strictly forbid** `target == address(this)` and `target == address(0)` and use `CALL` only (never `DELEGATECALL`).
   - Governance operations (`ADD_SIGNER`, `REMOVE_SIGNER`, `REPLACE_SIGNER`, `SET_THRESHOLD`, `SET_PAUSE_THRESHOLD`, `SET_EXECUTION_DELAY`, `SET_PAUSED`) are dedicated `ProposalKind` variants with explicit typed parameters and cannot be triggered via opaque external calldata.
5. **Dual Execution Modes (Staged + Atomic Direct)**:
   - **Staged (`propose` -> `approve` / `approveBatch` -> `executeProposal`)**: Allows arbitrary quorum sizes (up to `MAX_SIGNERS = 64`) without hitting single-tx gas caps (e.g. EIP-7825 16.77M), supports air-gapped asynchronous signing, and enforces optional `executionDelay` timelocks.
   - **Atomic Direct (`executeDirect`)**: Allows single-transaction M-of-N execution when `executionDelay == 0`. Strictly reverts with `TimelockActive()` if `executionDelay > 0`, ensuring timelocks cannot be bypassed.
6. **Non-Brickable Emergency Pause**:
   - `emergencyPause` requires `pauseThreshold` distinct active signers (`1 <= pauseThreshold <= threshold`) and is exempt from `executionDelay` so defenders can halt outgoing funds immediately.
   - While `paused == true`, external calls (`CALL`, `BATCH_CALL`) and `ERC-1271` verification are blocked, **but full-quorum (`threshold`) governance actions (`REMOVE_SIGNER`, `REPLACE_SIGNER`, `SET_THRESHOLD`, `SET_PAUSED(false)`, etc.) remain enabled** so a compromised key or pause can never brick the vault.
7. **Relayer & EVM Execution Hardening**:
   - Strict Checks-Effects-Interactions (CEI) + storage reentrancy guard (`_locked` = 1/2).
   - **All-or-nothing atomicity**: Any failed subcall reverts the entire transaction, preventing a malicious relayer from burning a proposal via gas starvation.
   - **EIP-150 63/64 `minGas` guard**: Optional per-call `minGas` verified against `gasleft()` prior to the external call (`gasleft() >= minGas + (minGas / 63) + 256`).
   - **Returnbomb defense**: External call assembly discards unbounded success returndata (`retSize = 0`) and caps bubbled revert data to `MAX_REVERT_BYTES = 1024`.
   - **Non-reverting verifier contract**: Malformed signature lengths (`!= 7856`) or invalid `ctx` lengths (`> 255`) return `false` without reverting. Inside the verifier, SHA-256 precompile (`0x02`) call failures (which occur solely on OOG) explicitly `revert`, preventing gas-starvation forgery.

## 2. Formal Security Invariants
The Foundry invariant test suite continuously asserts all of the following across arbitrary state transitions:
- `INV-1` (No Lockout): `1 <= threshold <= signerCount <= MAX_SIGNERS (64)` ALWAYS holds.
- `INV-2` (Pause Quorum Bounds): `1 <= pauseThreshold <= threshold` ALWAYS holds.
- `INV-3` (Signer Bijection): Every active signer has `pubKey != bytes32(0)`, unique `pubKey`, unique bit slot in `[0, 63]`, and `popcount(activeSlotMask) == signerCount`.
- `INV-4` (Epoch Monotonicity): `signerEpoch` never decreases and increments on every signer-set or threshold mutation.
- `INV-5` (No Stale Execution): No proposal with `proposal.epoch != signerEpoch`, `executed == true`, `canceled == true`, `block.timestamp > deadline`, `approvalCount < threshold`, or `block.timestamp < readyAt` can ever execute.
- `INV-6` (No Duplicate Signer Weight): A single signer can contribute at most weight `1` to any proposal, direct execution, cancel, pause, or ERC-1271 check—even when generating multiple distinct randomized SLH-DSA signatures.
- `INV-7` (No Timelock Bypass): Whenever `executionDelay > 0`, `executeDirect` MUST revert.
- `INV-8` (Paused Blocks Outflow & ERC-1271): Whenever `paused == true`, external `CALL`/`BATCH_CALL` executions revert and `isValidSignature` returns `0xffffffff`.
- `INV-9` (POC vs. Assembly Equivalence): For all inputs, `SLHDSASha2_128sReference` and `SLHDSASha2_128sOptimized` produce identical boolean results, and `PQMultisigWalletPOC` and `PQMultisigWalletOptimized` produce identical state transitions and revert semantics.

## 3. Threat Matrix
| Threat | Mitigation |
|---|---|
| Quantum computer breaks ECDSA / secp256k1 | Zero ECDSA usage; pure FIPS 205 `SLH-DSA-SHA2-128s` + SHA-256 domain hashing |
| Signature malleability / re-randomized SLH-DSA sig reuse | Deduplication by `signerSlot` bitmap (`uint64`), NEVER by signature hash; exact 7,856-byte check |
| Cross-chain / hard-fork / cross-wallet replay | Dynamic `block.chainid` + `address(this)` in every SHA-256 digest |
| Cross-action replay (e.g. ERC-1271 or Cancel replayed as Execute) | Separate FIPS 205 `ctx` strings AND separate SHA-256 typehashes |
| Removed signer executing or approving old proposal | `signerEpoch` bump invalidates all prior-epoch proposals and signatures atomically |
| Blind-signed external call mutating wallet config | `target == address(this)` strictly forbidden in external calls; typed governance proposals only |
| Malicious relayer starving gas to consume proposal | Atomic revert on subcall failure + EIP-150 `minGas` check + OOG revert on SHA-256 precompile |
| Malicious target returning 10MB returndata (returnbomb) | Zero-copy success return buffer + 1024-byte capped revert bubbling |
| Unauthenticated proposal spam / storage DoS | `propose()` requires valid SLH-DSA signature from an active signer |
| Reentrancy during external call | CEI (`executed = true` / `nonce++` before call) + storage reentrancy lock |
| Compromised signer attempting permanent pause DoS | Full-quorum governance (`REMOVE_SIGNER` + `SET_PAUSED(false)`) remains live while paused |
| Signer key compromise (t < M keys) | Cannot meet quorum `M`; remaining honest signers remove/replace compromised key, bumping `signerEpoch` |
