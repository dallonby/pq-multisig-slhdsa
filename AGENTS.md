# AGENTS.md — Operational Guide for PQMultisig (`SLH-DSA-SHA2-128s`)

This repository implements a standalone, **zero-ECDSA** post-quantum EVM multisig vault using **NIST FIPS 205 `SLH-DSA-SHA2-128s`**. Use this guide whenever assisting operators or co-signers with YubiKey setup, factory/vault deployment, withdrawals, token transfers, or governance changes.

---

## 1. Hard Agent Safety Rules (Never Violate)

1. **Never handle, request, log, or paste raw private keys or YubiKey PINs.**
   - Always use Foundry encrypted keystores (`--account <name>`) for gas-paying relayer accounts.
   - Never ask a user to paste a FIDO2 PIN, passphrase, or `secretKey` into chat or shell history.
2. **Never pass `--overwrite` to `yubikey-init` without explicit user confirmation.**
   - `yubikey-init` is fail-closed: it refuses to proceed unless the YubiKey positively reports `CTAP2_ERR_NO_CREDENTIALS (0x2E)` or a clean assertion list containing only other labels. Overwriting destroys the resident FIDO2 credential irreversibly.
3. **Require a YubiKey FIDO2 PIN BEFORE `yubikey-init`.**
   - `tools/pq_multisig_cli.py` enforces `"userVerification": "required"` on all FIDO2 calls so CTAP 2.1 authenticators always bind `hmac-secret` to `credRandomWithUV` (preventing silent key changes if a PIN is set later). Instruct users to configure a PIN first (via Yubico Authenticator or `ykman fido access change-pin`).
4. **Prevent blind signing.**
   - Always use `sign-action` (never raw `sign` for vault calls/governance) and confirm the human-readable `target`, `value`, `minPreCallGas`, decoded calldata, `chainId`, `wallet`, `epoch`, `deadline`, and `nonce`/`salt` with the user before they touch their YubiKey.
   - Warn explicitly when a contract call (`data != 0x`) uses `minPreCallGas == 0` (relayer gas-griefing risk if the target swallows inner OOG).
5. **Respect `zsh` interactive copy-paste safety.**
   - Do **not** include `#` comment lines inside copy-pasteable shell code blocks for macOS `zsh` users (`zsh` treats `#` as a command unless `INTERACTIVE_COMMENTS` is enabled).
6. **Keep secret hygiene strict.**
   - Never commit `*.json` keyfiles, `*.yk.json`, `.env`, `broadcast/`, or `cache/`. Run `gitleaks dir --config .gitleaks.toml src test script tools docs assets README.md AGENTS.md foundry.toml .github` before commits.
7. **Maintain two-tier & dual-compiler parity on code changes.**
   - Keep `src/poc/PQMultisigWalletPOC.sol` and `src/optimized/PQMultisigWalletOptimized.sol` 100% ABI-, event-, error-, digest-, and invariant-identical, and verify all tests under both Solar (`forge test --gas-limit 1000000000`) and `solc 0.8.39 --via-ir` (`FOUNDRY_PROFILE=solc forge test --gas-limit 1000000000`).

---

## 2. Canonical Deployments & Codehashes (`solc 0.8.39 --via-ir`, CREATE2 `salt = 0`)

Both contracts are stateless, immutable, ownerless singletons deployed via Foundry's universal CREATE2 deployer (`0x4e59b44847b379578588920cA78FbF26c0B4956C`):

| Contract | Canonical Address | Canonical Codehash (`solc 0.8.39 --via-ir`) | Notes |
|---|---|---|---|
| **`SLHDSASha2_128sOptimized`** (`VERIFIER`) | `0xc9e9D7Ce75359d1c338806a5DCd14f110c3e478A` | `0xdf6137ce4331c57999b1e67172199fa41beb0e4e537c60ea8904829e13d46ac2` | Live & verified on Ethereum Mainnet (`1`) & Base Mainnet (`8453`) |
| **`PQMultisigFactory` (v2 — Current)** | `0x5d90213C1b3C826Db815a42039CF12A270d4BbaC` | `0x974f6b430daa6300e715d626133da737f07bc629046919bddb16404e9c4d46b3` | Enforces ERC-1271 timelock block (`executionDelay != 0`) and `MAX_PAUSE_THRESHOLD = 16` (EIP-7825) |

> **Legacy v1 Factory note:** `0xF3D6612a463C79AdA1e6669EcDA7943FD641E0D5` was the initial deployment prior to adding the ERC-1271 timelock guard and `MAX_PAUSE_THRESHOLD = 16` cap. Always use the **v2 Factory (`0x5d90213C1b3C826Db815a42039CF12A270d4BbaC`)** for all new vaults.

### Deploying Canonical Singletons on Any EVM Chain (Idempotent)

`script/Deploy.s.sol` automatically skips any singleton already deployed at its canonical CREATE2 address (so running it on Base or Ethereum skips the already-live Verifier and deploys only the v2 Factory):

```bash
FOUNDRY_PROFILE=solc forge script script/Deploy.s.sol:DeployPQMultisig \
  --rpc-url "$RPC_URL" \
  --account "$RELAYER_ACCOUNT" \
  --broadcast \
  --verify --verifier etherscan --etherscan-api-key "$ETHERSCAN_API_KEY"
```

Always check `cast codesize` and `cast codehash` on both addresses after deployment.

---

## 3. Co-Signer YubiKey Onboarding (Zero Local Files)

Prerequisites for each co-signer: `git`, `python3` (3.10+), and a FIDO2 YubiKey with a **FIDO2 PIN already configured**.

```bash
git clone https://github.com/dallonby/pq-multisig-slhdsa.git ~/pq-multisig-slhdsa
python3 -m venv ~/.pq-multisig-venv
~/.pq-multisig-venv/bin/pip install --quiet fido2
```

Initialize the resident credential inside the YubiKey (writes zero files to disk):

```bash
~/.pq-multisig-venv/bin/python3 -O ~/pq-multisig-slhdsa/tools/pq_multisig_cli.py yubikey-init --label alice
```

Verify determinism (must print the exact same 32-byte `0x...` `publicKey`, 64 hex chars after `0x`):

```bash
~/.pq-multisig-venv/bin/python3 -O ~/pq-multisig-slhdsa/tools/pq_multisig_cli.py yubikey-pubkey --label alice
```

If an existing clone predates updates, pull first: `git -C ~/pq-multisig-slhdsa pull`.

---

## 4. Deploying a User Vault

Choose policy parameters:
- `initialSigners`: array of distinct non-zero 32-byte FIPS 205 public keys (`1..64`)
- `threshold`: execution quorum (`1 <= threshold <= initialSigners.length`)
- `pauseThreshold`: emergency pause quorum (`1 <= pauseThreshold <= min(threshold, 16)`) — capped at `16` so atomic `emergencyPause` fits comfortably under EIP-7825's `16,777,216` tx gas cap
- `executionDelay`: timelock in seconds (`0` for instant `executeDirect` + ERC-1271 enabled; `1..2592000` for timelocked proposals with `executeDirect` & ERC-1271 disabled)
- `userSalt`: random 32-byte hex (`0x$(openssl rand -hex 32)`). Reusing the **exact same** `(VERIFIER, initialSigners, threshold, pauseThreshold, executionDelay, USER_SALT)` on another chain deploys to the **exact same counterfactual vault address**.

```bash
export RPC_URL="https://mainnet.base.org"
export VERIFIER="0xc9e9D7Ce75359d1c338806a5DCd14f110c3e478A"
export FACTORY="0x5d90213C1b3C826Db815a42039CF12A270d4BbaC"
export USER_SALT="0x$(openssl rand -hex 32)"
export DELAY=86400

export WALLET=$(cast call "$FACTORY" \
  "predictAddress(address,bytes32[],uint8,uint8,uint64,bytes32)(address)" \
  "$VERIFIER" "[$PK0,$PK1,$PK2]" 2 1 "$DELAY" "$USER_SALT" \
  --rpc-url "$RPC_URL")
echo "Predicted WALLET=$WALLET USER_SALT=$USER_SALT"

cast send "$FACTORY" \
  "deployWallet(address,bytes32[],uint8,uint8,uint64,bytes32)(address)" \
  "$VERIFIER" "[$PK0,$PK1,$PK2]" 2 1 "$DELAY" "$USER_SALT" \
  --rpc-url "$RPC_URL" \
  --account "$RELAYER_ACCOUNT"
```

### Mandatory Post-Deploy Verification (Before Funding)

```bash
cast call "$WALLET" "VERIFIER()(address)" --rpc-url "$RPC_URL"
cast call "$WALLET" "VERIFIER_CODEHASH()(bytes32)" --rpc-url "$RPC_URL"
cast call "$WALLET" "getSigners()(bytes32[])" --rpc-url "$RPC_URL"
cast call "$WALLET" "threshold()(uint8)" --rpc-url "$RPC_URL"
cast call "$WALLET" "pauseThreshold()(uint8)" --rpc-url "$RPC_URL"
cast call "$WALLET" "executionDelay()(uint64)" --rpc-url "$RPC_URL"
```

Confirm `VERIFIER_CODEHASH` equals `0xdf6137ce4331c57999b1e67172199fa41beb0e4e537c60ea8904829e13d46ac2`, then fund with a tiny smoke-test amount first and complete one full withdrawal before moving real value.

---

## 5. Building Action JSONs

Every vault operation uses the exact `Action` schema validated by `_validateAction`:

### Native ETH Transfer (`CALL`)
```json
{
  "kind": "CALL",
  "calls": [
    {
      "target": "0xDESTINATION_ADDRESS",
      "value": "500000000000000",
      "minPreCallGas": 0,
      "data": "0x"
    }
  ],
  "signerA": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "signerB": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "param": 0
}
```

### ERC-20 Token Transfer (`CALL`, e.g., Base USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`)
Generate calldata with `cast calldata "transfer(address,uint256)" "$DEST" 1000000` (6 decimals for USDC -> `1000000` = `1.00 USDC`):
```json
{
  "kind": "CALL",
  "calls": [
    {
      "target": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      "value": "0",
      "minPreCallGas": 100000,
      "data": "0xa9059cbb..."
    }
  ],
  "signerA": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "signerB": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "param": 0
}
```
*(Set `minPreCallGas` to a live-chain gas floor for gas-sensitive contract calls; `0` is fine for plain EOA ETH transfers.)*

### Governance Actions (All use `"calls": []`)
| Action | `kind` | `signerA` | `signerB` | `param` |
|---|---|---|---|---|
| Add signer (e.g. 2-of-2 → 2-of-3) | `"ADD_SIGNER"` | `0xNEW_PK` | `0x00..00` | `0` |
| Remove signer | `"REMOVE_SIGNER"` | `0xOLD_PK` | `0x00..00` | `0` |
| Replace lost/compromised signer | `"REPLACE_SIGNER"` | `0xOLD_PK` | `0xNEW_PK` | `0` |
| Change execution threshold | `"SET_THRESHOLD"` | `0x00..00` | `0x00..00` | `1..signerCount` |
| Change pause threshold | `"SET_PAUSE_THRESHOLD"` | `0x00..00` | `0x00..00` | `1..min(threshold,16)` |
| Change timelock delay (seconds) | `"SET_EXECUTION_DELAY"` | `0x00..00` | `0x00..00` | `0..2592000` |
| Pause / unpause via full quorum | `"SET_PAUSED"` | `0x00..00` | `0x00..00` | `1` or `0` |

---

## 6. Signing & Executing Flows

Always query live chain state first:

```bash
export CHAIN_ID=$(cast chain-id --rpc-url "$RPC_URL")
export EPOCH=$(cast call "$WALLET" "signerEpoch()(uint64)" --rpc-url "$RPC_URL")
export DELAY=$(cast call "$WALLET" "executionDelay()(uint64)" --rpc-url "$RPC_URL")
export NONCE=$(cast call "$WALLET" "directNonce()(uint64)" --rpc-url "$RPC_URL")
```

### Flow A — Zero Timelock (`executionDelay == 0`): Single-Tx `executeDirect`
Note: Under EIP-7825 (`16,777,216` tx gas cap), single-tx `executeDirect` fits up to ~20 SLH-DSA proofs (~770k gas each); use Flow B for larger thresholds.

Every signer signs the **exact same** `action.json`, `CHAIN_ID`, `WALLET`, `EPOCH`, `NONCE`, and `DEADLINE`:

```bash
~/.pq-multisig-venv/bin/python3 -O tools/pq_multisig_cli.py sign-action \
  --yubikey-label signer0 --action-file action.json --mode direct \
  --chain-id "$CHAIN_ID" --wallet "$WALLET" --epoch "$EPOCH" \
  --deadline "$DEADLINE" --nonce "$NONCE" > proof0.json
```

Relayer submits once all `threshold` proof JSONs are collected (proof JSONs contain only public keys + signatures, zero secrets):

```bash
cast send "$WALLET" \
  "$(python3 -O tools/pq_multisig_cli.py build-calldata execute-direct \
      --action-file action.json --deadline "$DEADLINE" --proofs proof0.json proof1.json)" \
  --rpc-url "$RPC_URL" --account "$RELAYER_ACCOUNT"
```

### Flow B — Timelocked Vault (`executionDelay > 0`) or Large Threshold: Staged `propose` → `approve` → `executeProposal`

Generate one shared `PROP_SALT="0x$(openssl rand -hex 32)"` and `DEADLINE` (must be comfortably beyond `now + executionDelay`). Every signer signs with `--mode proposal --salt "$PROP_SALT"`:

```bash
~/.pq-multisig-venv/bin/python3 -O tools/pq_multisig_cli.py sign-action \
  --yubikey-label signer0 --action-file action.json --mode proposal \
  --chain-id "$CHAIN_ID" --wallet "$WALLET" --epoch "$EPOCH" \
  --deadline "$DEADLINE" --salt "$PROP_SALT" > proof0.json
```

Relayer submits 1 proof per tx (`propose`, then `approve` for each remaining signer, then `execute-proposal` after `readyAt`):

```bash
export PID=$(python3 -c 'import json; print(json.load(open("proof0.json"))["proposalId"])')

cast send "$WALLET" \
  "$(python3 -O tools/pq_multisig_cli.py build-calldata propose \
      --action-file action.json --salt "$PROP_SALT" --deadline "$DEADLINE" --proofs proof0.json)" \
  --rpc-url "$RPC_URL" --account "$RELAYER_ACCOUNT"

cast send "$WALLET" \
  "$(python3 -O tools/pq_multisig_cli.py build-calldata approve \
      --proposal-id "$PID" --proofs proof1.json)" \
  --rpc-url "$RPC_URL" --account "$RELAYER_ACCOUNT"

cast send "$WALLET" \
  "$(python3 -O tools/pq_multisig_cli.py build-calldata execute-proposal \
      --proposal-id "$PID" --action-file action.json)" \
  --rpc-url "$RPC_URL" --account "$RELAYER_ACCOUNT"
```

### Flow C — Emergency Pause & Compromised-Signer Recovery

1. Fetch `PAUSE_NONCE=$(cast call "$WALLET" "pauseNonce()(uint64)" --rpc-url "$RPC_URL")`.
2. `pauseThreshold` signer(s) compute `digest-pause` → `sign --context pause --yubikey-label <name>` → relay `build-calldata emergency-pause`.
3. **Critical ordering:** Always execute `REMOVE_SIGNER` or `REPLACE_SIGNER` (bumping `signerEpoch` and invalidating pending proposals + blocking the rogue key from re-pausing) **before** `SET_PAUSED(0)`.
4. Collect fresh signatures under the new `signerEpoch` and execute `SET_PAUSED(0)`.

---

## 7. Key Security Properties & Limits to Remember

- **ERC-1271 & Timelocks:** `isValidSignature` returns `0xffffffff` whenever `paused == true` **OR** `executionDelay != 0`, preventing EIP-3009 (USDC `transferWithAuthorization`) / Permit2 timelock bypasses.
- **EIP-7825 Per-Tx Gas Cap (`16,777,216` gas):** Each SLH-DSA proof costs ~770k gas on-chain. `MAX_PAUSE_THRESHOLD` is hard-capped at `16` (~12.3M gas). Staged `propose`/`approve` and `approveCancel` verify 1 signature per tx and scale to `64-of-64`.
- **Multi-Chain Independence:** Deploying to the same counterfactual address on multiple chains gives separate storage per chain; governance mutations (`ADD_SIGNER`, `REPLACE_SIGNER`, `SET_EXECUTION_DELAY`, etc.) must be executed on each chain independently.
- **YubiKey Threat Model:** The YubiKey derives the 48-byte SLH-DSA seed in host RAM on each signing call; sign only on trusted machines and keep YubiKeys unplugged when idle.
