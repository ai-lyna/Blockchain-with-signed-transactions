# Blockchain with Signed Transactions: ECDSA and EdDSA

## Overview

A blockchain is a distributed ledger whose integrity relies on two primitives:

- **hash functions**, to chain the blocks and build Merkle trees;
- **digital signatures**, to authenticate transactions and guarantee non-repudiation.

Bitcoin and Ethereum use **ECDSA** on the `secp256k1` curve, while Solana, Cardano and Stellar use **EdDSA** on the `Ed25519` curve.

This project builds a **minimal blockchain whose transactions can be signed with either scheme**, within the same network, to compare their mathematical foundations, their performance and their robustness against implementation errors.

### Objectives

- Understand and implement elliptic curve arithmetic over a finite field.
- Implement and compare ECDSA and EdDSA.
- Build a simplified blockchain: transactions, blocks, proof of work, chain validation.
- Analyze classic attacks on signatures, especially those related to nonces.

## Project structure

| Folder | Content |
|---|---|
| `blockchain/` | Accounts, wallets, transactions, blocks and chain |
| `crypto_algos/ECDSA/` | ECDSA implemented from scratch |
| `crypto_algos/ed25519/` | EdDSA (Ed25519) implemented from scratch |

## The blockchain

- **Transaction:** sender (public key), receiver, amount, nonce, timestamp, scheme type and signature.
- **Block:** up to 5 transactions, a Merkle root, a SHA-256 hash and a proof of work.
- **Validation:** checks the chaining, signatures, nonces and balances.
- **Protections:** account nonce against replay, balance check against double spending, "low-s" rule against ECDSA malleability.

## The signature algorithms

| | ECDSA | EdDSA |
|---|---|---|
| Curve | `secp256k1` (Weierstrass) | `Ed25519` (twisted Edwards) |
| Equation | y² = x³ + 7 | −x² + y² = 1 + d·x²·y² |
| Nonce | Deterministic (RFC 6979) | Derived from the private key and the message (RFC 8032) |
| Signing hash | SHA-256 | SHA-512 |

## Installation

Python 3 is required. Run all commands from the project's root folder.

```bash
pip install -r requirements.txt
```

## Demo

```bash
python main.py
```

The program creates 5 accounts, makes 3 transactions, mines a block and checks that the chain is valid.

## Tests

All tests run by pytest:

```bash
python -m pytest
```

Blockchain only:

```bash
python -m pytest blockchain
```

EdDSA only (includes the comparison with the `cryptography` library):

```bash
python -m pytest crypto_algos/ed25519
```

ECDSA :

```bash
python -m pytest crypto_algos/ECDSA 
```

## Security analysis: simulated attacks on EdDSA

| Attack | Command |
|---|---|
| Nonce reuse | `python crypto_algos/ed25519/scenario_attack_simuler/nonce_reuse_attack.py` |
| Nonce fault | `python crypto_algos/ed25519/scenario_attack_simuler/nonce_fault_attack.py` |
| Nonce bias | `python crypto_algos/ed25519/scenario_attack_simuler/nonce_Bias_attack.py` |
| Timing side channel | `python crypto_algos/ed25519/scenario_attack_simuler/timing_attack.py` |

## Security analysis: simulated attacks on ECDSA

| Attack | Command |
|---|---|
| Nonce reuse (recovers the private key, then forges a signature) | `python -m crypto_algos.ECDSA.attaque_nonce` |
| Signature malleability and the low-s countermeasure | `python -m pytest crypto_algos/ECDSA/tests/test_low_s.py -v` |

The nonce-reuse script runs two scenarios: with a repeated nonce the private key is recovered, and with the deterministic nonce of RFC 6979 the attack fails.

## Performance evaluation

Block validation throughput with each scheme:

```bash
python -m blockchain.performance
```

EdDSA key generation, signing and verification times, compared with the reference library:

```bash
python -m crypto_algos.ed25519.compare_scratch_lib
```
Chart generated: comparaison_eddsa.png

ECDSA key generation, signing and verification times, compared with the reference library `python-ecdsa` (also checks that both implementations give identical keys and signatures)

```
python -m crypto_algos.ECDSA.compar_ecdsa
```

Chart generated: comparaison_ecdsa.png

ECDSA and EdDSA side by side (also writes resultats.json):

```
python Algos_comparaison.py
```
Charts generated: performances.png and validation_blocs.png

