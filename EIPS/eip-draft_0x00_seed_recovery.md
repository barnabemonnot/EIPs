---
eip: TBD
title: Seed-Proof Recovery for 0x00 Validators
description: Let ERC-2333 seed holders set an execution address for 0x00 validators locked at Izar, using a hash-based zero-knowledge proof
author: Barnabé Monnot (@barnabemonnot)
discussions-to: TBD
status: Draft
type: Standards Track
category: Core
created: 2026-12-31
requires: 2333, 2334, 7002, 7685, 8288, 8425, 8530
---

## Abstract

At the post-quantum consensus upgrade (Izar, [EIP-8530](./eip-8530.md)), validators with `0x00` (BLS) withdrawal credentials are exited, receive no execution address, and keep their balances locked in the beacon state. Izar drops their withdrawal credentials from live state, but the last pre-Izar beacon state still commits to them.

This EIP fixes `LEGACY_BLS_CREDENTIALS_ROOT`, a commitment to every `(validator_index, withdrawal_credentials)` pair with the `0x00` prefix in that state. The holder of the [ERC-2333](./eip-2333.md) seed behind a validator's BLS withdrawal key submits a hash-based zero-knowledge proof (a STARK) bound to an execution address of their choice. The proof shows that the seed derives a withdrawal key whose hash matches the validator's entry under the root. The execution layer verifies the proof against the constant root and forwards an [EIP-7685](./eip-7685.md) request. The consensus layer sets the execution address, and the existing withdrawal sweep pays out the balance.

No balance is burned or redistributed, and no ownership claim is adjudicated. Izar needs no change.

## Motivation

As of 2026-12-31 (slot 15994176), 8,538 mainnet validators held `0x00` credentials, totaling about 318.4k ETH. In the Izar specs:

- consensus-specs [#6014](https://github.com/ethereum/consensus-specs/commit/16d41698f890079bacc7e7f8e3b37661b4c55e67) removes `withdrawal_credentials` from `Validator` and disables `BLSToExecutionChange`;
- [#6019](https://github.com/ethereum/consensus-specs/commit/68c2a88552dd9ecd7f7e5150cbae07d52818fc8f) makes validators without an execution address non-withdrawable, so their balances are locked rather than swept to the zero address and burned. It notes that recovery "would need the old `0x00` withdrawal credentials … from a pre-Izar state".

This EIP is that recovery mechanism.

`0x00` credentials are `0x00 || sha256(withdrawal_pubkey)[1:]`. A BLS signature cannot tell the owner apart from a quantum adversary who has derived the secret key from a revealed public key. A proof of knowledge of the *seed* can. ERC-2333 derives every key from the seed through one-way functions (`HKDF_mod_r` and Lamport-based child derivation), so recovering a BLS secret key reveals nothing about the seed or about any ancestor key. For every validator whose keys came from ERC-2333 tooling (`staking-deposit-cli` and compatible wallets), only the seed holder can produce the proof.

[EIP-8425](./eip-8425.md) takes the same approach for secp256k1 accounts. This EIP reuses its proof-system conventions so that clients maintain one verifier stack.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174).

### Parameters

| Name | Value | Comment |
| --- | --- | --- |
| `LEGACY_BLS_CREDENTIALS_ROOT` | TBD (computed after Izar activates) | See [Commitment](#commitment) |
| `LEGACY_BLS_CREDENTIALS_DEPTH` | TBD | Merkle depth of the committed list |
| `VALIDATOR_RECOVERY_REQUEST_TYPE` | TBD | EIP-7685 type; must not collide with existing types |
| `VALIDATOR_RECOVERY_CONTRACT_ADDRESS` | TBD | Execution-layer system contract |
| `RECOVERY_VK_HASH` | TBD | leanSTARK verification key hash of the recovery program |
| `VALIDATOR_SEED_PROOF_GAS` | TBD | Interim backend only (EIP-8425 uses 2,000,000). Under [EIP-8288](./eip-8288.md) the dependency costs `LEANSTARK_VERIFICATION_GAS` (30,000) |
| `MAX_VALIDATOR_RECOVERY_REQUESTS_PER_BLOCK` | 16 | Dequeue cap, as in [EIP-7002](./eip-7002.md) |
| `RECOVERY_DOMAIN` | `"EIP-TBD/validator-recover/v1"` | ASCII |

### Commitment

Let `pre` be the `heze.BeaconState` passed to `upgrade_to_izar`, which is the last pre-Izar state. Define:

```python
class LegacyBLSCredential(Container):
    validator_index: ValidatorIndex
    withdrawal_credentials: Bytes32

def compute_legacy_bls_credentials_root(pre: heze.BeaconState) -> Root:
    entries = List[LegacyBLSCredential, VALIDATOR_REGISTRY_LIMIT](
        LegacyBLSCredential(validator_index=i, withdrawal_credentials=v.withdrawal_credentials)
        for i, v in enumerate(pre.validators)
        if v.withdrawal_credentials[:1] == BLS_WITHDRAWAL_PREFIX
    )
    return hash_tree_root(entries)
```

`LEGACY_BLS_CREDENTIALS_ROOT` is the result for mainnet's `pre`, fixed as a constant in the fork that activates this EIP. Anyone with that state can recompute it. It can also be checked against Izar's `historical_summaries`, which commit to the pre-Izar state root. Client teams MUST each recompute and agree on the value before scheduling the fork.

For each entry, the Merkle branch from the leaf `hash_tree_root(LegacyBLSCredential)` to the root, including the length mix-in, SHOULD be published alongside the constant. Claimants then need no archived state.

### Proof statement

Private witness:

- the ERC-2333 seed (32 to 64 bytes);
- a derivation path of `depth` uint32 indices (1 ≤ `depth` ≤ 255);
- the entry's position in the list and its Merkle branch.

Public inputs: `validator_index`, `execution_address`, `chain_id`.

The guest program:

1. computes `sk = derive_master_SK(seed)`, then `sk = derive_child_SK(sk, index)` along the path;
2. computes `pk = SkToPk(sk)` (compressed BLS12-381 G1) and `credentials = 0x00 || sha256(pk)[1:]`;
3. checks that `LegacyBLSCredential(validator_index, credentials)` is in `LEGACY_BLS_CREDENTIALS_ROOT` at the given position, using the branch;
4. outputs the journal.

```text
intent  = RECOVERY_DOMAIN || be32(chain_id) || LEGACY_BLS_CREDENTIALS_ROOT || be8(validator_index) || execution_address
journal = be8(validator_index) || execution_address || keccak256(intent)
```

The path is private and unrestricted. It covers the [ERC-2334](./eip-2334.md) path `m/12381/3600/i/0`, setups that use the signing key `m/12381/3600/i/0/0` as the withdrawal key, and custom paths. Because the derivation starts at the seed, knowing any derived key, including an ancestor of the withdrawal key, is not enough to produce a proof.

The credentials and the branch stay private, so the withdrawal public key is never revealed. The journal binds the validator, the destination address and the chain. A copied proof can only produce the same result.

### Proof system

The target verifier is leanSTARK, the hash-based proof system of leanVM, consumed through the `LEANSTARK_SCHEME` dependency of [EIP-8288](./eip-8288.md). The recovery program is identified by a pinned verification key hash (`RECOVERY_VK_HASH`, TBD). A `VALIDATOR_RECOVERY_CONTRACT_ADDRESS` call requires a verified `(LEANSTARK_SCHEME, keccak256(journal), RECOVERY_VK_HASH)` dependency in the same transaction, in place of verifying an inline proof.

Until leanSTARK's dependency encoding is specified, this draft uses EIP-8425's interim backend (a RISC Zero succinct STARK, Poseidon2 over Baby Bear, pinned image ID) for prototyping and test vectors only. This EIP SHOULD NOT activate on the interim backend. See [Rationale](#verifier-leanvm-as-the-vehicle).

### Execution layer

A system contract at `VALIDATOR_RECOVERY_CONTRACT_ADDRESS` follows the EIP-7002 queue pattern.

- **Input:** `be8(validator_index) || execution_address (20) || proof`.
- **Verification:** the client rebuilds the journal from the input, `chain_id` and `LEGACY_BLS_CREDENTIALS_ROOT`, then checks the matching leanSTARK dependency (or, on the interim backend, verifies the inline proof for `VALIDATOR_SEED_PROOF_GAS`). It reverts on failure, and otherwise enqueues `be8(validator_index) || execution_address` (28 bytes).
- **Fees:** the EIP-7002 excess-fee mechanism applies in addition to the verification charge.
- **Dequeue:** at the end of each block, up to `MAX_VALIDATOR_RECOVERY_REQUESTS_PER_BLOCK` requests are dequeued into the block's EIP-7685 requests under `VALIDATOR_RECOVERY_REQUEST_TYPE`.

The execution layer needs no beacon state. All membership checks happen inside the proof, against a constant.

### Consensus layer

```python
class ValidatorRecoveryRequest(Container):
    validator_index: ValidatorIndex
    execution_address: ExecutionAddress

def process_validator_recovery_request(state: BeaconState, request: ValidatorRecoveryRequest) -> None:
    if request.validator_index >= len(state.validators):
        return
    validator = state.validators[request.validator_index]
    if validator.version != BLS_VALIDATOR_VERSION:
        return
    if validator.execution_address != ExecutionAddress():
        return  # already recovered
    if request.execution_address == ExecutionAddress():
        return
    validator.execution_address = request.execution_address
    validator.version = ETH1_VALIDATOR_VERSION
```

Once `execution_address` is non-zero, Izar's `is_fully_withdrawable_validator` treats the validator as withdrawable at its existing `withdrawable_epoch`, and the sweep pays out the full balance. The consensus layer needs no new state, Merkle verification or signature checks. Requests that fail any check are skipped silently.

Validators that share one withdrawal key each need their own request and proof, because the journal binds `validator_index`.

### Coexistence with `BLSToExecutionChange`

This EIP does not depend on `BLSToExecutionChange`, and does not remove or delay it. If a fork keeps or restores a BLS conversion path for these validators, both paths stay open and the first one included wins. Either path sets the execution address, and the `!= ExecutionAddress()` check makes the second a no-op.

## Rationale

### Commitment source

Izar leaves three commitments to `0x00` credentials:

- **Last pre-Izar state** (used here). It covers exactly the validators locked at Izar, with their credentials at the fork. It can be recomputed from public data, and Izar's `historical_summaries` commit to it.
- **`genesis_validators_root`.** It covers only the ~21k genesis validators.
- **Deposit records.** Unsafe. The deposit contract does not check signatures, and the consensus layer treats deposits to an existing pubkey as top-ups that ignore their credentials. Anyone can therefore create a deposit record pairing a victim's pubkey with their own credentials. Ruling this out means proving a deposit was the *first* one processed for that pubkey, which the records alone cannot show.

A dedicated root over the 0x00 subset is chosen over proving directly into the pre-Izar state root. The branches are shorter, the guest is simpler, and the constant can be audited on its own.

### Seed as the witness

A proof of the withdrawal public key works only if that key was never revealed. A proof of the secret key offers nothing once a quantum adversary can derive it. The seed is the only witness that a quantum adversary cannot obtain from public data. Keeping credentials and branches private also avoids revealing the withdrawal public key.

### Verification on the execution layer

The execution layer already needs a STARK verifier for EIP-8425, and it has gas metering and fees to pay for ~220 KB proofs. Putting the verifier on the consensus layer would add its first STARK verifier and large beacon-block operations for a few thousand validators. The EIP-7002 queue is an audited way to forward authenticated execution-layer intents to the consensus layer. With the commitment fixed as a constant, the execution layer can check everything without beacon state.

### Verifier: leanVM as the vehicle

leanVM is the right long-term vehicle, and this EIP should wait for it rather than ship its own verifier:

- **Clients ship it anyway.** leanVM releases carry the leanXMSS and leanSPHINCS implementations used by Hegotá devnets ([EIP-8483](./eip-8483.md)) and by PQ consensus. Reusing leanSTARK adds a program, not a new consensus-critical proof system. A RISC Zero verifier would be a second, unrelated stack kept only for a few thousand validators.
- **Cheaper and FOCIL-compatible.** Under EIP-8288, a leanSTARK dependency is aggregated into the block's recursive proof and costs 30,000 gas, against about 2,000,000 gas and ~220 KB of calldata for an inline proof.
- **No urgency.** Locked balances are not at risk while they stay locked, so recovery can activate whenever leanVM is ready. EIP-8425 needs an interim backend because it must be usable at an emergency activation. This EIP does not.
- **Upgradable.** Fixing a bug in the recovery program, or a leanVM version change (leanVM releases have broken compatibility between versions), means publishing a new `RECOVERY_VK_HASH` in a later fork.

Open risks:

- leanVM is optimized for Poseidon-style hashing over a small field. This statement is dominated by SHA-256 (ERC-2333 Lamport derivation, credentials, SSZ branches) and one BLS12-381 scalar multiplication, which are non-native and may be expensive to prove. A cost benchmark on leanVM's general-purpose (RISC-V) target is needed before choosing it over a SHA-friendly zkVM.
- `LEANSTARK_SCHEME` is reserved but undefined in EIP-8288, and leanVM's RISC-V and zero-knowledge support was experimental as of November 2026. The leanVM spec is expected to be stable by end of January 2027. The prover, not the verifier, is the main implementation risk.
- The recovery proof must be zero-knowledge, because the seed and path are private. leanVM's aggregation use case does not require that, so zero-knowledge leanSTARK proofs need to be confirmed as supported.

If leanVM cannot prove this statement at an acceptable cost, the fallback is to verify a SHA-friendly zkVM proof inside leanVM (recursion), so clients still verify only leanSTARK.

### No nonce or tag

EIP-8425 needs a nonce and an HMAC tag because one seed can authorize successive delegations. Recovery here is one-shot and idempotent, so binding the validator and address in the journal is enough.

### No change to Izar

Because the commitment survives in the pre-Izar state, Izar can ship as specified (#6014, #6019). This EIP can activate in any later fork, once the root is computed and agreed.

### Protocol complexity

| Component | Work | Notes |
| --- | --- | --- |
| Consensus layer | One request type, a ~15-line processing function | No new state, no signature or Merkle checks |
| Execution layer: verifier | leanSTARK through EIP-8288: one pinned verification key hash on top of the leanVM stack clients already ship | Main risk moves to the prover cost of SHA-256 and BLS12-381 inside leanVM |
| Execution layer: queue | EIP-7002 pattern | Known design |
| Fork constant | `LEGACY_BLS_CREDENTIALS_ROOT`, recomputed by each client team | One-off coordination |
| Off-chain | Guest program (ERC-2333 derivation, BLS12-381 `SkToPk`, SHA-256, Merkle membership), prover tooling, published branches | Not part of client consensus code. A guest bug can be fixed with a new image ID |

## Backwards Compatibility

This EIP requires a hard fork on both layers. It changes nothing for validators that never submit a request.

## Test Cases

TBD. To cover:

- recomputing the root from a known pre-Izar state, including a known-answer vector;
- the standard `m/12381/3600/i/0` path from 32- and 64-byte seeds;
- the withdrawal key equal to the signing key path, and a custom path;
- a wrong seed, a wrong index, a wrong branch, or a mismatched address;
- a validator that has already recovered;
- a non-BLS validator index;
- several validators sharing a withdrawal key;
- a race with a BLS conversion, if one exists;
- per-block cap overflow;
- recovery before and after `withdrawable_epoch`.

## Reference Implementation

TBD: the recovery program for leanVM, with an interim RISC Zero guest and host following the `zk` assets of EIP-8425 for test vectors, plus a script that computes `LEGACY_BLS_CREDENTIALS_ROOT` and all branches from a beacon state.

Prover cost has not been measured. Each ERC-2333 child step expands two 255-chunk Lamport keys with HKDF-SHA-256 and hashes every chunk, so it costs on the order of a thousand SHA-256 compressions. The guest also performs one BLS12-381 G1 scalar multiplication. Expect each proof to need well beyond EIP-8425's 7M guest cycles for two BIP-32 steps. Proving happens once per claimant, off-chain. Verification cost does not depend on derivation depth.

## Security Considerations

### Race with a quantum adversary

If a BLS conversion path stays open after BLS is broken, an adversary can use it before the legitimate owner submits a seed proof. Leaving that path open is a deliberate policy choice: no owner loses access through any path. A fork could optionally delay post-Izar BLS conversions, with a seed proof for the same validator taking priority during the delay. This is left open.

### Coverage

Only validators whose withdrawal key was derived from an ERC-2333 seed can be recovered, and only by a holder of that seed. Randomly generated keys, keys from other derivation schemes, and HSM keys without a seed are not covered. Whoever holds the seed, including a custodian who generated keys for a staker, can recover the funds, which matches control today.

Validators with `0x01`/`0x02` credentials that name the zero address are also locked by #6019. They have no BLS commitment and are out of scope.

### Correctness of the constant

A wrong `LEGACY_BLS_CREDENTIALS_ROOT` would lock out legitimate owners. It cannot add entries an adversary controls unless the value is maliciously substituted. Independent recomputation by every client team, and checking against `historical_summaries`, address both risks.

### Seed exposure during proving

The prover must load the seed, which exposes every key derived from it to the prover host. Provers should run offline, and the seed must stay out of logs, crash dumps and backups. Delegated proving services must not receive the seed.

### Cryptographic assumptions

Soundness rests on:

- leanSTARK (or, on the interim backend, the conjectured ~97-bit FRI profile inherited from EIP-8425); quantum knowledge-soundness is still open;
- SHA-256, including the 248-bit truncated credential hash;
- the one-wayness of HKDF-SHA-256.

A 24-word mnemonic has 256 bits of entropy, about 128 bits against Grover search.

### Denial of service

Verification is paid in execution gas, requests are fee-limited and capped per block, and consensus-layer processing is constant-time.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
