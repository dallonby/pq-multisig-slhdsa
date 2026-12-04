# PQMultisig — Zero-ECDSA Post-Quantum EVM Multisig (`NIST FIPS 205 SLH-DSA-SHA2-128s`)

[![Gitleaks Secret Scan](https://github.com/dallonby/pq-multisig-slhdsa/actions/workflows/gitleaks.yml/badge.svg)](https://github.com/dallonby/pq-multisig-slhdsa/actions/workflows/gitleaks.yml)
![Standard: NIST FIPS 205](https://img.shields.io/badge/NIST-FIPS%20205%20SLH--DSA--SHA2--128s-0ea5e9)
![Zero ECDSA](https://img.shields.io/badge/ECDSA-Zero%20ecrecover-10b981)
![Compilers: Solar 0.3.1 + Solc 0.8.39](https://img.shields.io/badge/Compilers-Solar%200.3.1%20%7C%20Solc%200.8.39-8b5cf6)
![YubiKey Hardware-Backed](https://img.shields.io/badge/YubiKey-RAM--Only%20PQ%20Derivation-f59e0b)
[![Base Mainnet: Verified](https://img.shields.io/badge/Base%20Mainnet-Verified%20on%20Basescan%20%26%20Sourcify-0052ff)](https://basescan.org/address/0xc9e9D7Ce75359d1c338806a5DCd14f110c3e478A#code)
[![Ethereum Mainnet: Verified](https://img.shields.io/badge/Ethereum%20Mainnet-Verified%20on%20Etherscan%20%26%20Sourcify-627eea)](https://etherscan.io/address/0xc9e9D7Ce75359d1c338806a5DCd14f110c3e478A#code)

## What Is This? (Plain English)

**PQMultisig** is a shared, immutable Ethereum smart-contract vault — similar in concept to a **Safe (Gnosis Safe)** — where an `M-of-N` group of signers (for example, **2 of 3 people** or **3 of 5 devices**) must approve before any ETH, tokens, or contract calls can leave the vault.

- **Why "Post-Quantum"?** Every standard Ethereum wallet (MetaMask, Ledger, Safe) relies on elliptic-curve signatures (`ECDSA / secp256k1`). A sufficiently powerful future quantum computer could derive private keys from public keys and drain standard wallets. **This vault removes ECDSA completely (`ecrecover` is absent).** Instead, it verifies **NIST FIPS 205 (`SLH-DSA-SHA2-128s`, formerly SPHINCS+)** signatures directly on-chain using only **SHA-256** — a hash-based standard designed to remain secure even against quantum computers.
- **How signing works day-to-day:** Each signer holds a post-quantum key — ideally derived strictly in RAM from a physical **YubiKey** (so no secret key is ever saved to disk). To withdraw funds or change settings, signers inspect the exact transfer details offline, touch their YubiKey to produce a signature file, and **any** normal Ethereum account pays the gas to submit those signatures on-chain (the submitting account has zero permissions).
- **Built-in safety nets:**
  - **Immutable:** No admin key, no proxy, no `delegatecall`, no upgrade backdoor.
  - **Optional Timelock:** e.g. a 24-hour waiting window after quorum is reached before funds actually move.
  - **Non-Brickable Emergency Pause:** Any `pauseThreshold` signer (e.g. 1 of 3) can freeze outflows immediately if a key is suspected compromised, while full quorum (e.g. 2 of 3) stays live to remove/replace that signer and unpause.
  - **Lost-Device Recovery:** If one signer loses their YubiKey, the remaining quorum cleanly rotates in a replacement signer via `REPLACE_SIGNER`.

<p align="center">
  <img src="assets/pq-multisig-workflow.gif" alt="PQMultisig YubiKey & Zero-ECDSA Workflow" width="900" />
</p>

---

## Why This Exists & Two-Tier Architecture

Built in **two 100% ABI-, event-, error-, digest-, and invariant-identical tiers**, compiled and cross-verified under both Paradigm's **Solar** compiler (`solar:0.3.1`) and **`solc 0.8.39 --via-ir`**, and hardened through multi-agent adversarial red-team audits, official **NIST FIPS 205 ACVP test vectors**, differential fuzzing, and 4,096-call stateful Foundry invariants:

| Component | Tier | Runtime Size (Solar) | Avg Gas (Solar) | Purpose |
|---|---|---:|---:|---|
| `src/poc/SLHDSASha2_128sReference.sol` | Solidity POC | 2,890 B | ~2,618k (`verifyDigest32`) | Textbook, zero-assembly FIPS 205 audit specification |
| `src/optimized/SLHDSASha2_128sOptimized.sol` | Yul Assembly | 5,003 B | **~554k** (`verifyDigest32`) | Production verifier (~4.7× faster; <1 KB static scratchpad, unrolled WOTS+/FORS/XMSS, SWAR checksums) |
| `src/poc/PQMultisigWalletPOC.sol` | Solidity POC | 13,979 B | ~4,986k (`propose`) | Ultra-readable reference multisig state machine |
| `src/optimized/PQMultisigWalletOptimized.sol` | Yul Assembly | 12,545 B | **~893k** (`propose`) | Production vault (~5.6× faster; packed 1-slot config/lock, 1-SSTORE proposals, reusable verifier buffer) |
| `src/PQMultisigFactory.sol` | CREATE2 Factory | 14,247 B | — | Deterministic deployment + full config & EIP-7702 verifier validation in `predictAddress` and `deployWallet` |

---

## Canonical Deployments (Shared, Stateless, Immutable — Skip Step 2!)

Both `SLHDSASha2_128sOptimized` and `PQMultisigFactory` are **100% stateless, immutable, ownerless** singletons deployed via deterministic `CREATE2` (`salt = bytes32(0)` via `0x4e59b44847b379578588920cA78FbF26c0B4956C`, compiled with `solc 0.8.39 --via-ir`). Users on deployed networks can verify the bytecode & `VERIFIER_CODEHASH` and go straight to **Step 3 (`deployWallet`)**:

| Network | Chain ID | `SLHDSASha2_128sOptimized` (`VERIFIER`) | `PQMultisigFactory` (`FACTORY` v2) | Verification |
|---|---:|---|---|---|
| **Ethereum Mainnet** | `1` | [`0xc9e9D7Ce75359d1c338806a5DCd14f110c3e478A`](https://etherscan.io/address/0xc9e9D7Ce75359d1c338806a5DCd14f110c3e478A#code) | [`0x5d90213C1b3C826Db815a42039CF12A270d4BbaC`](https://etherscan.io/address/0x5d90213C1b3C826Db815a42039CF12A270d4BbaC#code) | **Etherscan Verified** ([Verifier](https://etherscan.io/address/0xc9e9D7Ce75359d1c338806a5DCd14f110c3e478A#code) · [Factory](https://etherscan.io/address/0x5d90213C1b3C826Db815a42039CF12A270d4BbaC#code)) · **Sourcify Exact Match** ([Verifier](https://repo.sourcify.dev/1/0xc9e9D7Ce75359d1c338806a5DCd14f110c3e478A) · [Factory](https://repo.sourcify.dev/1/0x5d90213C1b3C826Db815a42039CF12A270d4BbaC)) |
| **Base Mainnet** | `8453` | [`0xc9e9D7Ce75359d1c338806a5DCd14f110c3e478A`](https://basescan.org/address/0xc9e9D7Ce75359d1c338806a5DCd14f110c3e478A#code) | [`0x5d90213C1b3C826Db815a42039CF12A270d4BbaC`](https://basescan.org/address/0x5d90213C1b3C826Db815a42039CF12A270d4BbaC#code) | **Basescan Verified** ([Verifier](https://basescan.org/address/0xc9e9D7Ce75359d1c338806a5DCd14f110c3e478A#code) · [Factory](https://basescan.org/address/0x5d90213C1b3C826Db815a42039CF12A270d4BbaC#code)) · **Sourcify Exact Match** ([Verifier](https://repo.sourcify.dev/8453/0xc9e9D7Ce75359d1c338806a5DCd14f110c3e478A) · [Factory](https://repo.sourcify.dev/8453/0x5d90213C1b3C826Db815a42039CF12A270d4BbaC)) |

- **Canonical `VERIFIER_CODEHASH` (`solc 0.8.39 --via-ir`)**: `0xdf6137ce4331c57999b1e67172199fa41beb0e4e537c60ea8904829e13d46ac2`
- **Canonical v2 `FACTORY` codehash (`solc 0.8.39 --via-ir`)**: `0x974f6b430daa6300e715d626133da737f07bc629046919bddb16404e9c4d46b3` *(v2 hardens `isValidSignature` to return `0xffffffff` whenever `executionDelay != 0` and caps `MAX_PAUSE_THRESHOLD = 16` for EIP-7825's 16.77M tx gas cap; legacy v1 factory `0xF3D6612a463C79AdA1e6669EcDA7943FD641E0D5` is superseded)*
- Running `FOUNDRY_PROFILE=solc forge script script/Deploy.s.sol:DeployPQMultisig --broadcast` on any EVM chain deploys to the **exact same two addresses** (and automatically skips the already-deployed Verifier). See [AGENTS.md](AGENTS.md) for a complete agent-ready operations runbook.

---

## YubiKey Hardware-Backed Post-Quantum Signing (Zero Local Files on Disk)

Current YubiKeys do not execute FIPS 205 `SLH-DSA` inside their secure element — **but `tools/pq_multisig_cli.py` stores a discoverable (resident) FIDO2 `hmac-secret` credential directly inside the YubiKey itself, so you need ZERO local files on disk (no keyfiles, no metadata JSONs, nothing to back up or corrupt).**

Plug your YubiKey into **any computer** — even a brand-new laptop years from now — and pass your short label (e.g. `--yubikey-label rob`). The CLI prints the complete human-readable transaction payload **first**, prompts for your **YubiKey PIN + physical touch**, discovers the resident credential directly off the hardware, derives the 48-byte FIPS 205 seed strictly in RAM via **RFC 5869 `HKDF-SHA-512`**, produces and self-verifies the 7,856-byte signature, and zeroizes temporary buffers on exit.

### Two Zero-File Post-Quantum-Safe YubiKey Modes

| Mode | Hardware Primitive | Passphrase | Local Files Required | Best For |
|---|---|---|---|---|
| **`fido2` (Default & Recommended)** | Resident FIDO2 `hmac-secret` (**256-bit HMAC-SHA-256**, 128-bit PQ Grover strength) + PIN + touch | Optional (`--require-passphrase`) | **None (`0` files)** — credential lives inside the YubiKey | Daily / cold-storage 2-of-3 across separate YubiKeys (`pip install fido2`) |
| **`chalresp`** | OTP Slot 2 **HMAC-SHA1** + **mandatory `scrypt` passphrase** (≥12 chars, `N=32768`) | **Mandatory** (lifts 160-bit HMAC-SHA1 to full ≥128-bit PQ) | **None (`0` files)** — deterministic challenge from `--label` | **Zero ECC even over local USB** + clonable spare backup YubiKey (`brew install ykman`) |

> **Why we intentionally avoid PIV / `age-plugin-yubikey`:** PIV encryption wraps keys using classical P-256 / RSA, reintroducing harvest-now-decrypt-later exposure if an encrypted file is stolen. Both modes above rely purely on symmetric MACs (`HMAC-SHA-256` / `HMAC-SHA1` + `scrypt` + `HKDF-SHA-512`).
>
> **Safety guards:**
> - **Mandatory FIDO2 PIN (`userVerification: "required"`):** CTAP 2.1 authenticators store separate `hmac-secret` values for with-UV vs. without-UV. Requiring a FIDO2 PIN at both init and signing guarantees your derived public key can never silently change if you add a PIN later. Set a FIDO2 PIN on your YubiKey first (`ykman fido access change-pin` or Yubico Authenticator).
> - **Fail-closed overwrite protection:** `yubikey-init --label <name>` refuses to overwrite unless the YubiKey positively confirms no credential exists for that label (`CTAP2_ERR_NO_CREDENTIALS`), or `--overwrite` is explicitly passed.

**Recommended 2-of-3 hardware redundancy layout:**
- **Signer 0:** YubiKey #1 (`yubikey-init --label signer0`, FIDO2 PIN + touch — zero files)
- **Signer 1:** YubiKey #2 (`yubikey-init --label signer1`, FIDO2 PIN + touch — zero files)
- **Signer 2:** YubiKey #3 (`yubikey-init --label signer2`, stored in a separate physical location — zero files)

If a YubiKey is lost or damaged, the remaining 2 signers execute a `REPLACE_SIGNER` governance proposal to rotate in a new YubiKey — no single hardware device is a single point of failure, and there are zero local files to lose or corrupt.

### Joining a Vault as a Co-Signer (2 Minutes — No Foundry, No ETH, Zero Local Files)

If someone invited you to be a signer on a vault, you only need `git`, `python3`, and a YubiKey:

```bash
git clone https://github.com/dallonby/pq-multisig-slhdsa.git ~/pq-multisig-slhdsa
python3 -m venv ~/.pq-multisig-venv
~/.pq-multisig-venv/bin/pip install --quiet fido2

# Plug in your YubiKey, enter PIN if set, and touch when prompted (writes ZERO files to disk):
~/.pq-multisig-venv/bin/python3 -O ~/pq-multisig-slhdsa/tools/pq_multisig_cli.py yubikey-init \
  --label myname

# Sanity check — touch your YubiKey once more to confirm it reproduces the exact same public key:
~/.pq-multisig-venv/bin/python3 -O ~/pq-multisig-slhdsa/tools/pq_multisig_cli.py yubikey-pubkey \
  --label myname
```

Send **only** the printed `0x...` `publicKey` to the vault creator. You don't need to save or back up any file — just remember your short `--label` (and your YubiKey PIN).

---

## Getting Started

### 1. Prerequisites & Local Verification

- **Foundry** with **Solar `0.3.1`** (`foundryup -i nightly` or Foundry `>=1.10`) — or `solc 0.8.39` (`FOUNDRY_PROFILE=solc`)
- **Python 3.10+** (core signer, digest engine, and `build-calldata` ABI encoder require **zero external packages**)
- Optional for YubiKey signing:
  - FIDO2 mode: `pip install fido2`
  - Challenge-Response mode: `brew install ykman` (configure Slot 2 once with `ykman otp chalresp --generate --touch 2`)

Clone and run the full verification suite locally:

```bash
git clone --recursive https://github.com/dallonby/pq-multisig-slhdsa.git
cd pq-multisig-slhdsa

# Build & inspect EIP-170 / EIP-3860 contract sizes (Solar 0.3.1 default & Solc 0.8.39 --via-ir)
forge build --sizes
FOUNDRY_PROFILE=solc forge build --sizes

# Run all 34 tests (56 on-chain NIST ACVP vectors x2, differential fuzzing,
# adversarial regressions, and 4,096-call stateful differential invariants)
forge test -vv --gas-limit 1000000000
FOUNDRY_PROFILE=solc forge test -vv --gas-limit 1000000000

# Validate the standalone Python FIPS 205 implementation against all 66 official NIST ACVP vectors
python3 -O tools/verify_acvp.py
```

---

### 2. End-to-End Guide: Stash & Withdraw 1 ETH in a 2-of-3 Post-Quantum Vault

> **Safety checklist before mainnet:** Run this exact workflow on a testnet (e.g. Sepolia / Hoodi) first. On mainnet, deposit a tiny `0.001 ETH` test amount and complete a full withdrawal **before** sending 1 ETH. Losing quorum (`threshold`) signers permanently locks the vault by design.

#### Step 1 — Initialize Your 3 Post-Quantum Signers

**Option A — Zero-File Resident YubiKeys (Recommended — nothing stored on disk):**
```bash
# Plug in YubiKey #1 -> stores resident credential inside YubiKey, prints 32-byte publicKey
python3 -O tools/pq_multisig_cli.py yubikey-init --label signer0

# Swap to YubiKey #2
python3 -O tools/pq_multisig_cli.py yubikey-init --label signer1

# Swap to YubiKey #3 (or use --mode chalresp --slot 2 for a clonable spare YubiKey)
python3 -O tools/pq_multisig_cli.py yubikey-init --label signer2
```

**Option B — Air-Gapped Plaintext Keyfiles (`0600`, `O_EXCL | O_NOFOLLOW`, zero pip deps):**
```bash
python3 -O tools/pq_multisig_cli.py keygen --out signer0.json
python3 -O tools/pq_multisig_cli.py keygen --out signer1.json
python3 -O tools/pq_multisig_cli.py keygen --out signer2.json
```

Record the three 32-byte public keys as `PK0`, `PK1`, `PK2` (and verify any YubiKey anytime on any machine with `python3 -O tools/pq_multisig_cli.py yubikey-pubkey --label signer0`).

#### Step 2 — Set the Shared Verifier & Factory (Skip Deployment on Ethereum & Base!)

On **Ethereum Mainnet** and **Base Mainnet**, both singletons live at the **exact same canonical addresses**:

```bash
export RPC_URL="https://ethereum-rpc.publicnode.com"   # or https://mainnet.base.org
export VERIFIER="0xc9e9D7Ce75359d1c338806a5DCd14f110c3e478A"
export FACTORY="0x5d90213C1b3C826Db815a42039CF12A270d4BbaC"
```

On any other chain without a canonical deployment yet, deploy them once with deterministic `CREATE2` using a Foundry encrypted keystore (`cast wallet import relayer --interactive`) — never paste raw private keys into your shell:

```bash
FOUNDRY_PROFILE=solc forge script script/Deploy.s.sol:DeployPQMultisig \
  --rpc-url "$RPC_URL" \
  --account relayer \
  --broadcast \
  --verify --verifier sourcify
```

#### Step 3 — Deploy Your Immutable 2-of-3 Vault

Recommended cold-storage policy: `threshold = 2`, `pauseThreshold = 1`, `executionDelay = 86400` (24-hour timelock; set `0` if you prefer instant single-tx `executeDirect`):

```bash
export USER_SALT="0x$(openssl rand -hex 32)"

# Preview deterministic CREATE2 address (validates signers, thresholds, delay & non-EIP-7702 verifier)
export WALLET=$(cast call "$FACTORY" \
  "predictAddress(address,bytes32[],uint8,uint8,uint64,bytes32)(address)" \
  "$VERIFIER" "[$PK0,$PK1,$PK2]" 2 1 86400 "$USER_SALT" \
  --rpc-url "$RPC_URL")
echo "Predicted vault: $WALLET"

# Deploy vault
cast send "$FACTORY" \
  "deployWallet(address,bytes32[],uint8,uint8,uint64,bytes32)(address)" \
  "$VERIFIER" "[$PK0,$PK1,$PK2]" 2 1 86400 "$USER_SALT" \
  --rpc-url "$RPC_URL" --account relayer

# Verify on-chain invariants before funding
cast call "$WALLET" "VERIFIER()(address)" --rpc-url "$RPC_URL"
cast call "$WALLET" "VERIFIER_CODEHASH()(bytes32)" --rpc-url "$RPC_URL"
cast call "$WALLET" "getSigners()(bytes32[])" --rpc-url "$RPC_URL"
cast call "$WALLET" "threshold()(uint8)" --rpc-url "$RPC_URL"
cast call "$WALLET" "executionDelay()(uint64)" --rpc-url "$RPC_URL"
```

#### Step 4 — Deposit 1 ETH

Send ETH directly to `$WALLET` from any wallet, exchange, or `cast` (after testing with `0.001 ETH` first):

```bash
cast send "$WALLET" --value 1ether --rpc-url "$RPC_URL" --account relayer
```

#### Step 5 — Sign a Withdrawal Offline (Anti-Blind-Signing)

Create `withdraw.json` (amounts in wei; use `"minPreCallGas": 0` for plain EOA transfers, or a live-fork pre-`CALL` gas floor for gas-sensitive contract calls):

```json
{
  "kind": "CALL",
  "calls": [
    {
      "target": "0xYOUR_DESTINATION_ADDRESS",
      "value": "1000000000000000000",
      "minPreCallGas": 0,
      "data": "0x"
    }
  ],
  "signerA": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "signerB": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "param": 0
}
```

Collect **2 post-quantum signatures** offline (swap `--yubikey-label signer0` for `--keyfile signer0.json` if using keyfiles). The CLI prints every field (`target`, `value`, `minPreCallGas`, `data`, `deadline`, `salt`) **before** asking you to touch your YubiKey:

```bash
export CHAIN_ID=1
export EPOCH=$(cast call "$WALLET" "signerEpoch()(uint64)" --rpc-url "$RPC_URL")
export DEADLINE=$(( $(date +%s) + 604800 ))   # 7 days (must exceed executionDelay!)
export PROP_SALT="0x$(openssl rand -hex 32)"

# Signer 0 (YubiKey #1 — zero local files):
python3 -O tools/pq_multisig_cli.py sign-action \
  --yubikey-label signer0 --action-file withdraw.json --mode proposal \
  --chain-id "$CHAIN_ID" --wallet "$WALLET" --epoch "$EPOCH" \
  --deadline "$DEADLINE" --salt "$PROP_SALT" > proof0.json

# Signer 1 (YubiKey #2 — exact same withdraw.json, DEADLINE, and PROP_SALT):
python3 -O tools/pq_multisig_cli.py sign-action \
  --yubikey-label signer1 --action-file withdraw.json --mode proposal \
  --chain-id "$CHAIN_ID" --wallet "$WALLET" --epoch "$EPOCH" \
  --deadline "$DEADLINE" --salt "$PROP_SALT" > proof1.json
```

#### Step 6 — Relay Calldata with Any Untrusted EOA (`build-calldata`)

`build-calldata` ABI-encodes exact transaction calldata directly from your Action + proof JSONs (no manual tuple formatting):

```bash
export PID=$(python3 -c 'import json; print(json.load(open("proof0.json"))["proposalId"])')

# 1. Propose (Signer 0, ~893k gas)
cast send "$WALLET" \
  "$(python3 -O tools/pq_multisig_cli.py build-calldata propose \
      --action-file withdraw.json --salt "$PROP_SALT" --deadline "$DEADLINE" --proofs proof0.json)" \
  --rpc-url "$RPC_URL" --account relayer

# 2. Approve (Signer 1, ~804k gas) -> hits 2/2 quorum & starts 24h timelock
cast send "$WALLET" \
  "$(python3 -O tools/pq_multisig_cli.py build-calldata approve \
      --proposal-id "$PID" --proofs proof1.json)" \
  --rpc-url "$RPC_URL" --account relayer

# 3. After 24h timelock elapses, execute (~80k gas) -> sends 1 ETH!
cast send "$WALLET" \
  "$(python3 -O tools/pq_multisig_cli.py build-calldata execute-proposal \
      --proposal-id "$PID" --action-file withdraw.json)" \
  --rpc-url "$RPC_URL" --account relayer
```

<details>
<summary><strong>Zero-Timelock Single-Tx Alternative (<code>executionDelay == 0</code>)</strong></summary>

Sign with `--mode direct --nonce 0` on both YubiKeys, then broadcast in one transaction (~1.56M gas for 2-of-3):

```bash
cast send "$WALLET" \
  "$(python3 -O tools/pq_multisig_cli.py build-calldata execute-direct \
      --action-file withdraw.json --deadline "$DEADLINE" --proofs proof0.json proof1.json)" \
  --rpc-url "$RPC_URL" --account relayer
```
</details>

<details>
<summary><strong>Emergency Pause & Compromised-Signer Recovery</strong></summary>

1. Any `pauseThreshold` signer(s) compute `digest-pause` → `sign --context pause` → broadcast `build-calldata emergency-pause`. Outgoing `CALL`/`BATCH_CALL` and EIP-1271 halt immediately while **full-quorum post-quantum governance stays live**.
2. **Always execute `REMOVE_SIGNER` or `REPLACE_SIGNER` BEFORE `SET_PAUSED(0)`** — removing the compromised key bumps `signerEpoch`, atomically invalidating all prior-epoch pending proposals and preventing a re-pause race.
3. Collect fresh signatures under the new `signerEpoch` and execute `SET_PAUSED(0)`.
</details>

---

## CLI Command Reference (`tools/pq_multisig_cli.py`)

| Command | Purpose |
|---|---|
| `yubikey-init` | Initialize resident YubiKey SLH-DSA signer inside hardware (`--mode fido2` or `--mode chalresp`, **zero files on disk**) |
| `yubikey-pubkey` | Derive & print 32-byte SLH-DSA public key directly from YubiKey (`--label <name>`, zero files) |
| `keygen` | Generate `0600` `O_EXCL \| O_NOFOLLOW` plaintext keyfile (for air-gapped backups) |
| `sign-action` | Validate Action JSON, print full human-readable summary, and sign (`--yubikey-label` or `--keyfile`) |
| `sign` / `verify` | Sign or verify any 32-byte domain digest (`proposal`, `direct`, `cancel`, `pause`, `erc1271`) |
| `build-calldata` | Pure-stdlib ABI encoder for all 9 wallet entrypoints (`propose`, `approve`, `approve-batch`, `execute-proposal`, `approve-cancel`, `approve-cancel-batch`, `cancel-proposal`, `execute-direct`, `emergency-pause`) |
| `domain` / `hash-action` / `digest-*` | Offline SHA-256 domain & digest calculators (100% parity with Solidity) |
| `pack-erc1271` | Pack verified `PQMultisig:v1:ERC1271` proof JSONs into canonical `isValidSignature` bytes |

---

## Security-by-Design Guarantees

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for formal invariants (`INV-1`–`INV-9`) and the full threat matrix:

- **Zero ECDSA**: `ecrecover` is absent; `msg.sender` holds zero signing or access authority. Any untrusted relayer may pay gas.
- **Immutable Vault & Verifier Root-of-Trust Pinning**: No proxy, no upgradeability, no `delegatecall`, no `selfdestruct`, no forwarding `fallback()`. `VERIFIER` is `immutable`, rejects EIP-7702 (`0xef01`) delegated EOAs at construction/factory, and checks immutable `VERIFIER_CODEHASH` before every verification (while still fully supporting EIP-7702 delegated user wallets as call targets and relayers).
- **Content-Addressed Proposals (`bytes32 proposalId`) + Idempotent `propose`**: Eliminates single-signer counter front-running DoS on timelocked vaults; even mempool front-running with an identical salt seamlessly degrades into an approval.
- **Idempotent Batch Approvals & Staged Cancellation (`approveBatch`, `approveCancel`, `approveCancelBatch`)**: Scales approval and cancellation up to `64-of-64` signers with mempool front-run immunity (`initialMask` skipping + clean early exit on cancellation quorum) alongside single-tx `cancelProposal`.
- **Hard Governance Isolation & Watchtower Integrity**: External `CALL` / `BATCH_CALL` forbid `target == address(this)` and `target == address(0)`. Governance changes are explicitly typed with zero unused fields, and full `Action` payloads emit in `ProposalCreated` / `DirectExecuted` logs.
- **Strict Cryptographic Domain Separation**: Distinct FIPS 205 Pure SLH-DSA `ctx` strings (`PQMultisig:v1:Proposal`, `Direct`, `Cancel`, `EmergencyPause`, `ERC1271`) + SHA-256 typehashes binding dynamic `block.chainid`, `address(this)`, `signerEpoch`, `proposalId`/nonces, `deadline`, and `actionHash`.
- **Epoch Invalidation & Slot-Bitmask Deduplication**: Every signer-set or threshold mutation increments `signerEpoch`, invalidating all prior-epoch pending proposals and signatures; approvals deduplicate by signer slot (`uint64`).
- **Non-Brickable Emergency Pause**: `emergencyPause` halts outgoing calls and EIP-1271 immediately while keeping full-quorum post-quantum governance (`REMOVE_SIGNER`, `REPLACE_SIGNER`, `SET_PAUSED(0)`) live.
- **EVM Execution Hardening & Glamsterdam Fork Resilience**: Storage reentrancy lock, strict CEI, all-or-nothing atomicity, fork-agnostic post-`calldatacopy` + dynamic target/EIP-7702 account-warming `minPreCallGas` pre-`CALL` guard with **zero hardcoded opcode gas prices** (resilient to Glamsterdam EIP-8037/8038/7904/2780 repricings and L2s), 1,024-byte capped returnbomb defense, explicit `quorumReached` flag, and OOG-reverting precompile/verifier checks.
- **Hardened Off-Chain Tooling & Secret Hygiene**: RAM-only YubiKey derivation, TOCTOU-free `O_NOFOLLOW | O_NONBLOCK` + `fstat(fd)` keyfile handling, strict Action JSON schema validation, SHA-pinned Gitleaks CI with full-history git blob OID locks on allowlisted NIST ACVP vectors, and local pre-commit hook.

---

## License

MIT
