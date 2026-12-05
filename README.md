# Post-quantum ledger storage experiment

Code and results for the paper "Reducing Ledger Growth in Post-Quantum Blockchains: A Comparative Evaluation of Storage Optimization Techniques for ML-DSA and Falcon Signatures".

The experiment serializes simplified, Bitcoin-inspired ledgers of 10,000 transactions signed with ECDSA (secp256k1), ML-DSA-44/65/87 and Falcon-512/1024. It compares a public-key registry and lossless compression (per transaction, per block with zlib/LZMA/Zstandard, and whole ledger with Zstandard) at 1, 10 and 100 transactions per user, in two transaction orders, with three trials each (216 ledgers).

## Layout

```
README.md
requirements.txt
.gitignore
src/
    ledger_experiment.py        key generation, signing, ledger serialization, verification, size measurement
tests/
    check_env.py                every scheme signs and verifies; key and signature sizes
    roundtrip_check.py          decompresses every compressed form of one trial, checks byte equality, re-verifies signatures
    validate.py                 validation suite (130 checks): signatures, tampering, registry, compression,
                                size accounting, reproducibility, fair comparison, boundary conditions
results/
    baseline.csv                unoptimized ledgers (direct substitution), no compression
    registry.csv                registry ledgers, no compression
    compression.csv             unoptimized ledgers under each compression setting
    combined.csv                registry ledgers under each compression setting
    raw_runs.csv                individual trial results: every ledger, every trial
    summary.csv                 all of the above in one file (means, standard deviations, savings, ratio to ECDSA)
    environment.json            software versions and parameters of the run
logs/
    experiment_run.log          console output of the full run
    signature_verification.log  verified signatures per ledger
    decompression_roundtrip.log output of tests/roundtrip_check.py
    validation.log              output of tests/validate.py
configs/
    experiment.json             experiment settings (ledger size, block size, trials, seed, schemes,
                                reuse levels, orders, compression levels)
```

## Setup

Tested with Python 3.13.3 on Windows 11. liboqs 0.16.0 was built from source (MSVC, portable C, no AVX2).

```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python tests/check_env.py
```

## Running

```
python src/ledger_experiment.py                                        # full run (about 1 hour)
python src/ledger_experiment.py --n-tx 1000 --trials 1 --out results_test   # quick test
python tests/roundtrip_check.py                                        # decompression round trip, trial 0
python tests/validate.py                                               # validation suite, exit code 0 if all checks pass
```

Settings come from `configs/experiment.json`; command-line options override them. Runs are seeded, so the transaction data are reproducible; key pairs and signatures are freshly generated in each run.
