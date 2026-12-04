# PQMultisig (SLH-DSA-SHA2-128s) — Security Architecture & Threat Model

## 1. Security Goals (Authentication & Access Control)
This project implements a **standalone, zero-ECDSA, post-quantum EVM multisig wallet** whose entire authentication and access-control root of trust is **NIST FIPS 205 `SLH-DSA-SHA2-128s`** (stateless hash-based signatures, NIST Category 1 — 128-bit post-quantum security relying solely on SHA-256).

### Core Design Principles (Red-Team Hardened)
1. **Zero ECDSA / Zero `msg.sender` Trust**:
   - `ecrecover` is completely absent from the codebase.
   - `msg.sender` has **zero** authorization or authentication power. Any untrusted relayer may pay gas to broadcast signed payloads.
   - Even proposal creation (`propose`) requires a valid SLH-DSA signature from an active signer, preventing unauthenticated storage spam and DoS.
2. **Minimal Trusted Computing Base (Immutable Vault & Pinned Verifier)**:
   - No proxy pattern, no upgradeability, no `delegatecall`, no `selfdestruct`, no arbitrary `fallback` forwarding, no external module hooks.
   - `VERIFIER` is `immutable`, rejects codeless addresses and `0xef01` delegation designators (EIP-7702 and `0xef01xx` revisions) at construction and in `PQMultisigFactory`, and pins `VERIFIER_CODEHASH = address(VERIFIER).codehash` verified before every signature check (designator-agnostic fail-closed protection against any post-deployment verifier bytecode mutation).
3. **Content-Addressed Proposals (`bytes32 proposalId`) + Idempotent `propose`**:
   - Eliminates single-signer sequential counter front-running DoS on timelocked wallets:
     `proposalId = sha256(abi.encode(TYPEHASH_PROPOSAL_ID, domainSeparator(), epoch, actionHash, deadline, salt))`
   - Honest signers choose a fresh 32-byte `salt` off-chain; compromised signers spamming proposals under other salts cannot collide with or invalidate pre-signed proposals or approvals.
   - If a compromised signer observes `(salt, action, deadline)` in the mempool and front-runs `propose` with their own valid signature, the honest signer's `propose(salt, ...)` seamlessly degrades into recording their approval instead of reverting.
4. **Idempotent Batch Approvals & Staged Cancellation (`approveBatch`, `approveCancel`, `approveCancelBatch`)**:
   - Scales approval and cancellation of timelocked proposals up to `64-of-64` signers (1 SLH-DSA signature per tx) alongside single-tx atomic `cancelProposal`.
   - Both `approveBatch` and `approveCancelBatch` idempotently skip signers already recorded on-chain (eliminating unauthenticated MEV mempool front-run griefing), and `approveCancelBatch` cleanly exits once cancellation quorum is reached (preventing rogue-signer or concurrent-canceler sabotage of emergency cancellations).
5. **Strict Cryptographic Domain Separation (FIPS 205 Pure Mode + SHA-256)**:
   - Every signature is verified under **FIPS 205 Algorithm 24 (`slh_verify`) Pure SLH-DSA** with distinct versioned context strings (`ctx`):
     - `PQMultisig:v1:Proposal` — creating or approving a staged proposal
     - `PQMultisig:v1:Direct` — single-transaction atomic execution (`executionDelay == 0` only)
     - `PQMultisig:v1:Cancel` — staged or atomic quorum cancellation of a pending proposal
     - `PQMultisig:v1:EmergencyPause` — immediate circuit-breaker pause
     - `PQMultisig:v1:ERC1271` — EIP-1271 off-chain signature verification
   - Every signed 32-byte message digest `M` uses SHA-256 over canonical ABI-encoded structured fields, dynamically binding `block.chainid` (hard-fork safe), `address(this)`, `signerEpoch`, `proposalId`/nonces, `deadline`, and `actionHash`.
6. **Hard Governance Isolation & Watchtower Visibility**:
   - External calls (`CALL`, `BATCH_CALL`) **strictly forbid** `target == address(this)` and `target == address(0)` and use `CALL` only.
   - Governance operations (`ADD_SIGNER`, `REMOVE_SIGNER`, `REPLACE_SIGNER`, `SET_THRESHOLD`, `SET_PAUSE_THRESHOLD`, `SET_EXECUTION_DELAY`, `SET_PAUSED`) are dedicated `ProposalKind` variants with zero unused fields permitted.
   - Full `Action` payloads are emitted in `ProposalCreated` and `DirectExecuted` logs so off-chain watchtowers do not depend on raw relayer calldata decoding (mitigating lazy-calldata negative nested offset obfuscation).
7. **Non-Brickable Emergency Pause**:
   - `emergencyPause` requires `pauseThreshold` distinct active signers (`1 <= pauseThreshold <= min(threshold, MAX_PAUSE_THRESHOLD = 16)`) and is exempt from `executionDelay`. Capping `MAX_PAUSE_THRESHOLD = 16` keeps atomic `emergencyPause` (~12.3M gas at 16 proofs) safely below EIP-7825's `16,777,216` per-transaction gas cap.
   - While `paused == true`, external calls (`CALL`, `BATCH_CALL`) and `ERC-1271` verification are blocked, **but full-quorum (`threshold`) governance actions remain live**.
   - While `executionDelay != 0` (timelocked vault), both `executeDirect` AND `isValidSignature` (ERC-1271) are disabled so EIP-3009 (`USDC.transferWithAuthorization`) and Permit2 calls can never bypass the timelock.
   - **Operational recovery ordering**: always execute `REMOVE_SIGNER` / `REPLACE_SIGNER` (bumping `signerEpoch`) **before** `SET_PAUSED(0)` when evicting a compromised signer with `pauseThreshold == 1`.
8. **EVM & Relayer Execution Hardening**:
   - Strict Checks-Effects-Interactions (CEI) + storage reentrancy lock (`_config` lock byte re-read post-body).
   - **All-or-nothing atomicity**: any failed subcall reverts the entire transaction.
   - **Fork-agnostic `minPreCallGas` pre-`CALL` guard (Glamsterdam-ready, zero hardcoded opcode prices)**: copies calldata to memory (`calldatacopy`) and dynamically warms `target` (`extcodesize`, plus EIP-7702 23-byte delegation targets) **before** enforcing `gas() >= minPreCallGas` with zero integer overflow. This is explicitly a **warmed pre-`CALL` execution gas floor** (not a callee-entry guarantee, since active-fork `CALL` base/value/state-creation charges and EIP-150 forwarding apply inside `CALL`). Zero fork-specific opcode prices (`2,600`, `9,000`, `25,000`, etc.) or EIP-150 ratios are baked into immutable bytecode, keeping deployments resilient across Glamsterdam (`EIP-8037`, `EIP-8038`, `EIP-7904`, `EIP-2780`), future EVM forks, and L2s. Signers size `CallSpec.minPreCallGas` at signing time for the live chain/fork.
   - **Explicit `quorumReached` flag**: eliminates `readyAt == 0` sentinel collision at `block.timestamp == 0`.
   - **Returnbomb defense**: discards unbounded success returndata (`retSize = 0`) and caps bubbled revert data to `MAX_REVERT_BYTES = 1024`.
   - **Verifier OOG safety**: malformed inputs return `false` without reverting; SHA-256 precompile or verifier `staticcall` failure (OOG) strictly reverts.

## 2. Formal Security Invariants
Continuously asserted across `PQMultisigWalletPOC` and `PQMultisigWalletOptimized`:
- `INV-1` (No Lockout): `1 <= threshold <= signerCount <= MAX_SIGNERS (64)` ALWAYS holds.
- `INV-2` (Pause Quorum Bounds): `1 <= pauseThreshold <= min(threshold, MAX_PAUSE_THRESHOLD (16))` ALWAYS holds (safely below EIP-7825's 16.77M tx gas cap).
- `INV-3` (Signer Bijection): Every active signer has `pubKey != bytes32(0)`, unique `pubKey`, unique bit slot in `[0, 63]`, and `popcount(activeSlotMask) == signerCount`.
- `INV-4` (Epoch Monotonicity): `signerEpoch` never decreases and increments on every signer-set or threshold mutation.
- `INV-5` (No Stale Execution): No proposal with `proposal.epoch != signerEpoch`, `executed == true`, `canceled == true`, `block.timestamp > deadline`, `!quorumReached`, `approvalCount < threshold`, or `block.timestamp < readyAt` can ever execute.
- `INV-6` (No Duplicate Signer Weight): A single signer can contribute at most weight `1` to any approval, cancel, direct execution, pause, or ERC-1271 check—even with re-randomized SLH-DSA signatures.
- `INV-7` (No Timelock Bypass): Whenever `executionDelay > 0`, `executeDirect` MUST revert and `isValidSignature` (ERC-1271) MUST return `0xffffffff`.
- `INV-8` (Paused Blocks Outflow & ERC-1271): Whenever `paused == true`, external `CALL`/`BATCH_CALL` executions revert and `isValidSignature` returns `0xffffffff`.
- `INV-9` (POC == Assembly & Solar == Solc Equivalence): Reference vs. Optimized verifiers and POC vs. Optimized wallets maintain identical semantics under both Solar 0.3.1 and `solc 0.8.39 --via-ir`.

## 3. Threat Matrix
| Threat | Mitigation |
|---|---|
| Quantum break of ECDSA / secp256k1 | Zero ECDSA usage; pure FIPS 205 `SLH-DSA-SHA2-128s` + SHA-256 domain hashing |
| Single-signer `proposalId` front-running DoS on timelocked vault | Content-addressed `bytes32 proposalId` (`salt`) + idempotent `propose` |
| Large-quorum timelocked cancellation hitting block gas limit | Staged `approveCancel` / `approveCancelBatch` (1 SLH-DSA sig per tx up to 64-of-64) |
| Signature malleability / re-randomized SLH-DSA sig reuse | Deduplication by `signerSlot` bitmap (`uint64`); exact 7,856-byte check |
| Cross-chain / hard-fork / cross-wallet / cross-action replay | Dynamic `block.chainid` + `address(this)` + separate FIPS 205 `ctx` & SHA-256 typehashes |
| Removed signer executing or approving old proposal | `signerEpoch` bump invalidates all prior-epoch proposals and signatures atomically |
| Relayer starving pre-`CALL` gas via large calldata or cold/EIP-7702 targets | Fork-agnostic post-`calldatacopy` + dynamic target/EIP-7702 warming `gas() >= minPreCallGas` pre-`CALL` floor (zero hardcoded opcode prices; signers size for active fork's `CALL` + EIP-150 costs) |
| EIP-7702 delegated EOA used as `VERIFIER` (ECDSA replacing PQ verifier) | Rejects `0xef01` verifier prefixes in constructors & Factory + pins immutable `VERIFIER_CODEHASH` checked before every verification |
| EVM hard-fork opcode repricing (e.g., Glamsterdam EIP-8037/8038/7904) | Zero hardcoded opcode/precompile gas assumptions across all immutable contracts; all precompile/verifier/external calls forward `gas()` dynamically |
| Relayer obfuscating calldata via negative nested ABI offsets | Full `Action` emitted directly in `ProposalCreated` / `DirectExecuted` logs |
| Malicious target returning 100 KB+ returndata (returnbomb) | Zero-copy success return buffer + 1,024-byte capped revert bubbling |
| Reentrancy during external call | CEI + storage reentrancy lock (`_config` re-read post-body) |
| Timelock bypass via ERC-1271 (USDC EIP-3009 / Permit2) | `isValidSignature` returns `0xffffffff` whenever `executionDelay != 0` or `paused == true` |
| Single-tx `emergencyPause` exceeding EIP-7825 16.77M tx gas cap | Hard cap `MAX_PAUSE_THRESHOLD = 16` (~12.3M gas) enforced in constructors, Factory, governance, and CLI |
| CTAP 2.1 silent YubiKey key rotation after adding a FIDO2 PIN / accidental overwrite | Mandatory `userVerification: "required"` on all FIDO2 ops + fail-closed `yubikey-init` (requires positive `0x2E NO_CREDENTIALS` or explicit `--overwrite`) |
| Off-chain keyfile TOCTOU / blind signing / repo secret leak | Atomic `0o600` `O_EXCL | O_NOFOLLOW` keygen, `sign-action` CLI (`minPreCallGas=0` contract-call warning), SHA-pinned Gitleaks CI + ACVP SHA-256 lock |
