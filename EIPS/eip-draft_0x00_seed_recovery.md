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
requires: 2333, 2334, 7002, 7685, 8141, 8288, 8530
---

## Abstract

At the post-quantum consensus upgrade (Izar, [EIP-8530](./eip-8530.md)), validators with `0x00` (BLS) withdrawal credentials are exited, receive no execution address, and keep their balances locked in the beacon state. Izar drops their withdrawal credentials from live state, but the last pre-Izar beacon state still commits to them.

This EIP fixes `LEGACY_BLS_CREDENTIALS_ROOT`, a commitment to every `(validator_index, withdrawal_credentials)` pair with the `0x00` prefix in that state. The holder of the [ERC-2333](./eip-2333.md) seed behind a validator's BLS withdrawal key submits a hash-based zero-knowledge proof (a STARK) bound to an execution address of their choice. The proof shows that the seed derives a withdrawal key whose hash matches the validator's entry under the root. The execution layer verifies the proof against the constant root, using leanPCS, and forwards an [EIP-7685](./eip-7685.md) request. The consensus layer sets the execution address, and the existing withdrawal sweep pays out the balance.

No balance is burned or redistributed, and no ownership claim is adjudicated. Izar needs no change.

## Motivation

As of 2026-12-31 (slot 15994176), 8,538 mainnet validators held `0x00` credentials, totaling about 318.4k ETH. In the Izar specs:

- consensus-specs [#6014](https://github.com/ethereum/consensus-specs/commit/16d41698f890079bacc7e7f8e3b37661b4c55e67) removes `withdrawal_credentials` from `Validator` and disables `BLSToExecutionChange`;
- [#6019](https://github.com/ethereum/consensus-specs/commit/68c2a88552dd9ecd7f7e5150cbae07d52818fc8f) makes validators without an execution address non-withdrawable, so their balances are locked rather than swept to the zero address and burned. It notes that recovery "would need the old `0x00` withdrawal credentials … from a pre-Izar state".

This EIP is that recovery mechanism.

`0x00` credentials are `0x00 || sha256(withdrawal_pubkey)[1:]`. A BLS signature cannot tell the owner apart from a quantum adversary who has derived the secret key from a revealed public key. A proof of knowledge of the *seed* can. ERC-2333 derives every key from the seed through one-way functions (`HKDF_mod_r` and Lamport-based child derivation), so recovering a BLS secret key reveals nothing about the seed or about any ancestor key. For every validator whose keys came from ERC-2333 tooling (`staking-deposit-cli` and compatible wallets), only the seed holder can produce the proof.

[EIP-8425](./eip-8425.md) takes the same approach for secp256k1 accounts, with an interim RISC Zero verifier. This EIP targets leanPCS instead (see [Rationale](#verifier-leanpcs)).

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174).

### Parameters

| Name | Value | Comment |
| --- | --- | --- |
| `LEGACY_BLS_CREDENTIALS_ROOT` | TBD (computed after Izar activates) | See [Commitment](#commitment) |
| `LEGACY_BLS_CREDENTIALS_DEPTH` | TBD | Merkle depth of the committed list |
| `VALIDATOR_RECOVERY_REQUEST_TYPE` | TBD | EIP-7685 type; must not collide with existing types |
| `VALIDATOR_RECOVERY_CONTRACT_ADDRESS` | TBD | Execution-layer system contract |
| `RECOVERY_PIOP_ID` | TBD (60 bytes) | Address of the recovery PIOP contract (20 bytes), then the commitment to the recovery circuit (40 bytes) |
| `LEANPCS_VERIFIER` | TBD | Protocol verifier defined by leanPCS |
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

The recovery circuit:

1. computes `sk = derive_master_SK(seed)`, then `sk = derive_child_SK(sk, index)` along the path;
2. computes `pk = SkToPk(sk)` (compressed BLS12-381 G1) and `credentials = 0x00 || sha256(pk)[1:]`;
3. checks that `LegacyBLSCredential(validator_index, credentials)` is in `LEGACY_BLS_CREDENTIALS_ROOT` at the given position, using the branch;
4. computes the journal below and exposes it as the only public value.

```text
intent  = RECOVERY_DOMAIN || be32(chain_id) || LEGACY_BLS_CREDENTIALS_ROOT || be8(validator_index) || execution_address
journal = be8(validator_index) || execution_address || keccak256(intent)
```

The path is private and unrestricted. It covers the [ERC-2334](./eip-2334.md) path `m/12381/3600/i/0`, setups that use the signing key `m/12381/3600/i/0/0` as the withdrawal key, and custom paths. Because the derivation starts at the seed, knowing any derived key, including an ancestor of the withdrawal key, is not enough to produce a proof.

The credentials and the branch stay private, so the withdrawal public key is never revealed. The journal binds the validator, the destination address and the chain. A copied proof can only produce the same result.

### Proof system

The proof is a STARK verified through leanPCS, a draft EIP that has no number yet. leanPCS splits the verification of a STARK in two:

- a **PIOP contract** runs the light part (the polynomial interactive oracle proof) in the EVM and derives the polynomial commitment openings that must hold;
- the block's recursive STARK ([EIP-8288](./eip-8288.md)) proves these openings for all transactions at once.

The transaction carries the proof in an [EIP-8141](./eip-8141.md) proof frame that targets `LEANPCS_VERIFIER`. The frame's claim is:

```text
key   = RECOVERY_PIOP_ID                                                   (60 bytes)
msg   = journal                                                            (60 bytes)
claim = len(key) (1 byte) || len(msg) (1 byte) || key || msg               (122 bytes)
```

The recovery PIOP contract:

- MUST accept only a proof that the [statement](#proof-statement) holds for `journal`, under the circuit committed to in `RECOVERY_PIOP_ID`;
- MUST absorb the whole claim into its transcript before it draws any challenge;
- MUST have code that cannot change.

The proof MUST be zero-knowledge. The leanPCS openings are not zero-knowledge by themselves, so the prover MUST mask every committed polynomial that holds witness data with fresh random entries, as leanPCS specifies for zero-knowledge applications.

### Execution layer

A system contract at `VALIDATOR_RECOVERY_CONTRACT_ADDRESS` follows the EIP-7002 queue pattern. Its code contains `LEGACY_BLS_CREDENTIALS_ROOT` and `RECOVERY_PIOP_ID`.

- **Input:** `be8(validator_index) || execution_address` (28 bytes).
- **Verification:** the contract rebuilds `journal` from the input, `CHAINID` and `LEGACY_BLS_CREDENTIALS_ROOT`, writes `claim` to memory and executes `HASCLAIM` with `LEANPCS_VERIFIER` as the verifier. It reverts if the result is `0`, and otherwise enqueues the 28-byte input.
- **Fees:** the EIP-7002 excess-fee mechanism applies. The proof itself is paid for by the gas of its proof frame.
- **Dequeue:** at the end of each block, up to `MAX_VALIDATOR_RECOVERY_REQUESTS_PER_BLOCK` requests are dequeued into the block's EIP-7685 requests under `VALIDATOR_RECOVERY_REQUEST_TYPE`.

A recovery transaction therefore has a proof frame for the claim, followed by a frame that calls the system contract. The claim does not depend on the transaction that carries it, so anyone can submit and pay for a finished proof.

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

A dedicated root over the 0x00 subset is chosen over proving directly into the pre-Izar state root. The branches are shorter, the circuit is simpler, and the constant can be audited on its own.

### Seed as the witness

A proof of the withdrawal public key works only if that key was never revealed. A proof of the secret key offers nothing once a quantum adversary can derive it. The seed is the only witness that a quantum adversary cannot obtain from public data. Keeping credentials and branches private also avoids revealing the withdrawal public key.

### Verification on the execution layer

leanPCS gives the execution layer a STARK verifier, with gas metering and fees to pay for proofs. Putting the verifier on the consensus layer would add its first STARK verifier for a few thousand validators. The EIP-7002 queue is an audited way to forward authenticated execution-layer intents to the consensus layer. With the commitment fixed as a constant, the execution layer can check everything without beacon state.

### Verifier: leanPCS

EIP-8288 was designed to aggregate whole STARKs for a general-purpose instruction set (`LEANSTARK_SCHEME`). That scheme remains reserved, and leanVM no longer develops the RISC-V machine it relied on. leanVM itself is a minimal machine for aggregation. It is not zero-knowledge, so it cannot prove a statement about a private seed directly. leanPCS is its intended replacement for STARKs from users, and it fits this EIP:

- **No new verifier.** This EIP adds a contract and a circuit, not a consensus-critical proof system. A RISC Zero verifier would be a separate stack kept only for a few thousand validators.
- **Zero-knowledge.** An application obtains it by masking its committed data, without a change to leanPCS.
- **Cheap.** As of December 2026, the leanPCS draft reports about 25,000 gas for a zero-knowledge Merkle membership proof, and between 38,000 and 59,000 gas for a proof that verifies a leanVM proof. An inline proof on EIP-8425's interim verifier costs about 2,000,000 gas and ~220 KB of calldata.
- **Conservative hashes.** leanPCS and leanVM work over binary fields and rely on Keccak-f, not on an arithmetization-friendly hash.
- **Upgradable.** Fixing a bug in the recovery circuit or its PIOP contract means setting a new `RECOVERY_PIOP_ID` in a later fork.

Locked balances are not at risk while they stay locked, so recovery can wait until leanPCS is ready. EIP-8425 needs an interim verifier because it must be usable at an emergency activation. This EIP does not.

Open risks:

- **Dependencies.** leanPCS is an early draft. It also depends on a binary-field multiplication opcode (`MULFIELD`), a Keccak-f permutation opcode (`KECCAKF1600`), and changes to EIP-8288. This EIP cannot activate before them.
- **Prover cost.** The statement combines thousands of SHA-256 compressions with one BLS12-381 scalar multiplication. SHA-256 is mostly bitwise and suits binary fields, except for its modular additions. BLS12-381 arithmetic is over a large prime field, and is likely to be expensive in a binary-field circuit. No benchmark of this statement exists yet.
- **Derivation depth.** A circuit has a fixed size, so supporting private paths of up to 255 steps would make every proof pay for 255 steps. A lower maximum, or a few circuits for different maximum depths, would be cheaper. Separate circuits would reveal which range the depth falls in. The bound is left open until the circuit is benchmarked.
- **A dedicated circuit.** leanPCS does not provide a general-purpose machine, so the statement needs its own circuit and PIOP contract. Both must be audited.

If a dedicated circuit is too expensive, the alternative is recursion. The claimant proves the statement with a zero-knowledge prover suited to SHA-256 and BLS12-381, then proves in leanVM that this first proof is valid, and submits the leanVM proof through leanPCS. The first proof already hides the seed, so the leanVM proof does not need to be zero-knowledge. The rest of this EIP stays the same, except for `RECOVERY_PIOP_ID`.

### No nonce or tag

EIP-8425 needs a nonce and an HMAC tag because one seed can authorize successive delegations. Recovery here is one-shot and idempotent, so binding the validator and address in the journal is enough.

### No change to Izar

Because the commitment survives in the pre-Izar state, Izar can ship as specified (#6014, #6019). This EIP can activate in any later fork, once the root is computed and agreed.

### Protocol complexity

| Component | Work | Notes |
| --- | --- | --- |
| Consensus layer | One request type, a ~15-line processing function | No new state, no signature or Merkle checks |
| Execution layer: verifier | None beyond leanPCS: one pinned `RECOVERY_PIOP_ID` | Depends on leanPCS and its opcodes |
| Execution layer: queue | [EIP-7002](./eip-7002.md) pattern, with one `HASCLAIM` check | Known design |
| Fork constant | `LEGACY_BLS_CREDENTIALS_ROOT`, recomputed by each client team | One-off coordination |
| Contract and circuit | Recovery circuit (ERC-2333 derivation, BLS12-381 `SkToPk`, SHA-256, Merkle membership) and its PIOP contract | Not part of client code, but a bug could let an attacker redirect locked balances. The main risk is prover cost |
| Off-chain | Prover tooling, published branches | |

## Backwards Compatibility

This EIP requires a hard fork on both layers. It changes nothing for validators that never submit a request.

## Test Cases

TBD. To cover:

- recomputing the root from a known pre-Izar state, including a known-answer vector;
- the standard `m/12381/3600/i/0` path from 32- and 64-byte seeds;
- the withdrawal key equal to the signing key path, and a custom path;
- a wrong seed, a wrong index, a wrong branch, or a mismatched address;
- a call without a matching claim, a claim under another `RECOVERY_PIOP_ID`, or a claim for another chain;
- a proof submitted by a third party, and the same proof submitted twice;
- a validator that has already recovered;
- a non-BLS validator index;
- several validators sharing a withdrawal key;
- a race with a BLS conversion, if one exists;
- per-block cap overflow;
- recovery before and after `withdrawable_epoch`.

## Reference Implementation

TBD: the recovery circuit, its PIOP contract and a prover for leanPCS, plus a script that computes `LEGACY_BLS_CREDENTIALS_ROOT` and all branches from a beacon state. The RISC Zero guest in the `zk` assets of EIP-8425 can serve as a starting point to prototype the statement and produce test vectors.

Prover cost has not been measured. Each ERC-2333 child step expands two 255-chunk Lamport keys with HKDF-SHA-256, hashes every chunk and compresses the result, which takes about two to three thousand SHA-256 compressions. The standard withdrawal path has four such steps. The circuit also performs one BLS12-381 G1 scalar multiplication. Proving happens once per claimant, off-chain.

## Security Considerations

### Race with a quantum adversary

If a BLS conversion path stays open after BLS is broken, an adversary can use it before the legitimate owner submits a seed proof. Leaving that path open is a deliberate policy choice: no owner loses access through any path. A fork could optionally delay post-Izar BLS conversions, with a seed proof for the same validator taking priority during the delay. This is left open.

### Coverage

Only validators whose withdrawal key was derived from an ERC-2333 seed can be recovered, and only by a holder of that seed. Randomly generated keys, keys from other derivation schemes, and HSM keys without a seed are not covered. Whoever holds the seed, including a custodian who generated keys for a staker, can recover the funds, which matches control today.

Validators with `0x01`/`0x02` credentials that name the zero address are also locked by #6019. They have no BLS commitment and are out of scope.

### Correctness of the constant

A wrong `LEGACY_BLS_CREDENTIALS_ROOT` would lock out legitimate owners. It cannot add entries an adversary controls unless the value is maliciously substituted. Independent recomputation by every client team, and checking against `historical_summaries`, address both risks.

### Seed exposure during proving

The prover must load the seed, which exposes every key derived from it to the prover host. Provers should run offline, and the seed must stay out of logs, crash dumps and backups. Delegated proving services must not receive the seed, or the unmasked data committed to in the proof. The claim does not depend on a transaction, so a claimant can complete the whole proof offline, including the proof of its openings, and move only the result to an online machine.

The proof is public forever, so its masking must be correct. Values opened through leanPCS are visible to everyone, and a proof with missing or reused randomness could leak information about the seed.

### Cryptographic assumptions

Soundness rests on:

- leanPCS, which targets 160-bit security, and the leanVM aggregation behind it, which targets 128-bit security (about 64 bits against quantum adversaries, with the proof still in progress);
- the soundness of the recovery circuit and its PIOP contract;
- SHA-256, including the 248-bit truncated credential hash;
- the one-wayness of HKDF-SHA-256.

A 24-word mnemonic has 256 bits of entropy, about 128 bits against Grover search.

### Denial of service

Verification is paid for in gas, requests are fee-limited and capped per block, and consensus-layer processing is constant-time.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
